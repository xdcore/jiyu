//! An app's connections and UDP flows carried by a proxy's protocol, over any of its ways (crate::v2ray).

use crate::pool::Buffer;
use crate::tun::UdpFlow;
use crate::v2ray::{Outbound, Transport};
use crate::vmess::{Receiver, SEND, Sender};
use crate::{trojan, vmess};
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// How long the request waits for the app's first bytes, to go in one with them (Xray's): an app that waits
/// for the server to speak first has it go alone after
const FIRST: Duration = Duration::from_millis(100);
/// How long nothing may come for an app that has sent its all. A WebSocket has no way to tell the server so,
/// nor does the app tell us whether it still listens: most that end theirs do not
const HALF_CLOSED: Duration = Duration::from_secs(60);
const HALF_CLOSED_WEBSOCKET: Duration = Duration::from_secs(5);

/// Where a connection goes: an address, or a name the server looks up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

/// A proxy's protocol, with the user it is for.
#[derive(Clone)]
pub enum Client {
    Vmess(vmess::Client),
    Trojan(trojan::Client),
}

impl Client {
    pub fn name(&self) -> &'static str {
        match self {
            Client::Vmess(_) => "VMess",
            Client::Trojan(_) => "Trojan",
        }
    }

    /// The longest datagram the servers take.
    fn datagram(&self) -> usize {
        match self {
            Client::Vmess(_) => usize::MAX,
            Client::Trojan(_) => trojan::DATAGRAM,
        }
    }

    /// A connection to `target` (or a UDP flow) on `upstream`; its request goes with the first bytes sent.
    pub fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, upstream: S, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<S>>, Receiver<ReadHalf<S>>)> {
        match self {
            Client::Vmess(c) => c.connect(upstream, target, udp),
            Client::Trojan(c) => c.connect(upstream, target, udp),
        }
    }
}

/// Until nothing came or went for `idle` since `last`.
async fn quiet(last: &Mutex<Instant>, idle: Duration) {
    loop {
        let since = last.lock().unwrap().elapsed();
        if since >= idle {
            return;
        }
        tokio::time::sleep(idle - since).await;
    }
}

/// A TCP connection carried both ways: `local`'s bytes to `target` through `outbound`, and back.
pub async fn relay<L>(client: &Client, outbound: &Outbound, target: &Target, local: L) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let half_closed = if matches!(outbound.transport, Transport::WebSocket { .. }) { HALF_CLOSED_WEBSOCKET } else { HALF_CLOSED };
    let (mut send, mut receive) = client.connect(outbound.open().await?, target, false)?;
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let last = Mutex::new(Instant::now());
    let up = async {
        let mut buf = Buffer::default();
        let mut first = tokio::time::timeout(FIRST, buf.fill(&mut local_read, SEND)).await.ok();
        if first.is_none() {
            send.request().await?;
        }
        loop {
            let n = match first.take() {
                Some(n) => n?,
                None => buf.fill(&mut local_read, SEND).await?,
            };
            if n == 0 {
                return send.end().await;
            }
            send.send(buf.bytes()).await?;
            buf.take(n);
        }
    };
    let down = async {
        loop {
            let mut chunks = receive.receive_all().await?;
            if chunks.is_empty() {
                return local_write.shutdown().await;
            }
            *last.lock().unwrap() = Instant::now();
            let mut left = &mut chunks[..];
            while !left.is_empty() {
                match local_write.write_vectored(left).await? {
                    0 => return Err(io::ErrorKind::WriteZero.into()),
                    n => IoSlice::advance_slices(&mut left, n),
                }
            }
        }
    };
    tokio::pin!(up, down);
    // the server's end is the connection's; the app's leaves the answer its time
    tokio::select! {
        r = &mut down => r,
        r = &mut up => {
            r?;
            *last.lock().unwrap() = Instant::now();
            either(down, quiet(&last, half_closed)).await
        }
    }
}

async fn either(work: impl Future<Output = io::Result<()>>, end: impl Future<Output = ()>) -> io::Result<()> {
    tokio::select! { r = work => r, _ = end => Ok(()) }
}

/// A UDP flow carried both ways (its destination fixed) until either side ends it, or nothing comes or goes
/// for `idle`.
pub async fn relay_udp(client: &Client, outbound: &Outbound, mut flow: UdpFlow, idle: Duration) -> io::Result<()> {
    let (mut send, mut receive) = client.connect(outbound.open().await?, &Target::Ip(flow.dst), true)?;
    let reply = flow.reply();
    let last = Mutex::new(Instant::now());
    let up = async {
        while let Some(datagram) = flow.datagrams.recv().await {
            *last.lock().unwrap() = Instant::now();
            if datagram.len() <= client.datagram() {
                send.send(&datagram).await?;
            }
        }
        Ok(())
    };
    let down = async {
        loop {
            let datagram = receive.receive().await?;
            if datagram.is_empty() || !reply.send(datagram) {
                return Ok(());
            }
            *last.lock().unwrap() = Instant::now();
        }
    };
    let both = async { tokio::select! { r = up => r, r = down => r } };
    either(both, quiet(&last, idle)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2ray::Tls;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    const FIVE: Duration = Duration::from_secs(5);

    fn free() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// What the server's connections reach: all that comes goes back, over TCP and UDP.
    async fn echo() -> (SocketAddr, SocketAddr) {
        let (tcp, udp) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let at = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 1 << 16];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(&buf[..n], from).await;
            }
        });
        at
    }

    /// A server's process, its files in a folder of its own.
    struct Server(std::process::Child, std::path::PathBuf);
    impl Server {
        async fn start(program: &str, args: &[&str], config: Value, port: u16) -> Server {
            let dir = std::env::temp_dir().join(format!("jiyu-relay-{port}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("c.json"), config.to_string()).unwrap();
            let log = std::fs::File::create(dir.join("log")).unwrap();
            let child = std::process::Command::new(program).args(args).arg(dir.join("c.json")).current_dir(&dir).stderr(log.try_clone().unwrap()).stdout(log).spawn().expect(program);
            let server = Server(child, dir);
            for _ in 0..50 {
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    return server;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{program}: {}", std::fs::read_to_string(server.1.join("log")).unwrap());
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            if std::thread::panicking() {
                println!("{}", std::fs::read_to_string(self.1.join("log")).unwrap_or_default());
            }
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    /// A certificate for "front.test" and its key, PEM.
    fn identity() -> (String, String) {
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
        let identity = crate::tls::Identity::self_signed(&btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap()).unwrap();
        let text = |pem: Vec<u8>| String::from_utf8(pem).unwrap();
        (text(identity.cert.to_pem().unwrap()), text(identity.key.private_key_to_pem_pkcs8().unwrap()))
    }

    fn to(port: u16, tls: Option<Option<Vec<u8>>>, transport: Transport) -> Arc<Outbound> {
        let tls = tls.map(|ech| Tls { server_name: "front.test".into(), insecure: true, hello: crate::tls::hello("chrome"), tricks: Default::default(), ech });
        Arc::new(Outbound::new(vec![SocketAddr::from(([127, 0, 0, 1], port))], tls, transport, crate::mhr::plain_dial()))
    }

    fn ws() -> Transport {
        Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![("X-Extra".into(), "1".into())] }
    }

    fn start(client: &Client, way: &Arc<Outbound>, target: Target) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let (app, ours) = tokio::io::duplex(1 << 16);
        let (client, way) = (client.clone(), way.clone());
        (app, tokio::spawn(async move { relay(&client, &way, &target, ours).await }))
    }

    /// 3 MB each way at once on two connections side by side, one the site speaks first on, and datagrams.
    async fn carries(client: &Client, way: &Arc<Outbound>, (tcp, udp): (SocketAddr, SocketAddr), what: &str) {
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        let carry = || async {
            let (app, relayed) = start(client, way, Target::Name("localhost".into(), tcp.port()));
            let mut back = vec![0u8; big.len()];
            let (mut app_r, mut app_w) = tokio::io::split(app);
            let both = async { tokio::join!(async { app_w.write_all(&big).await?; app_w.shutdown().await }, app_r.read_exact(&mut back)) };
            let (w, r) = tokio::time::timeout(FIVE * 4, both).await.unwrap_or_else(|_| panic!("{what}: stuck"));
            if w.is_err() || r.is_err() {
                panic!("{what}: {w:?} {r:?}: {:?}", relayed.await);
            }
            assert!(back == big, "{what}");
            drop((app_r, app_w));
            tokio::time::timeout(FIVE * 2, relayed).await.unwrap_or_else(|_| panic!("{what}: no end")).unwrap().unwrap();
        };
        tokio::join!(carry(), carry());
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut app, _relayed) = start(client, way, Target::Ip(site.local_addr().unwrap()));
        let (mut taken, _) = tokio::time::timeout(FIVE, site.accept()).await.unwrap_or_else(|_| panic!("{what}: not asked for")).unwrap();
        taken.write_all(b"220 hi").await.unwrap();
        let mut greeting = [0; 6];
        tokio::time::timeout(FIVE, app.read_exact(&mut greeting)).await.unwrap_or_else(|_| panic!("{what}: no greeting")).unwrap();
        let (mut send, mut receive) = client.connect(way.open().await.unwrap(), &Target::Ip(udp), true).unwrap();
        for datagram in [&b"ping"[..], &[5u8; 1400], &[6u8; 8000]] {
            send.send(datagram).await.unwrap();
            assert!(tokio::time::timeout(FIVE, receive.receive()).await.unwrap_or_else(|_| panic!("{what}: no datagram")).unwrap() == datagram, "{what} UDP");
        }
    }

    /// VMess against sing-box's own server (the core's `srun`), every security and transport:
    /// `cargo test -p jiyu-net against_sing_box -- --ignored` with the core built in target/core (or $JIYU_CORE).
    #[tokio::test]
    #[ignore]
    async fn against_sing_box() {
        let core = std::env::var("JIYU_CORE").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/core/JiyuCli").into());
        let (cert, key) = identity();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let tls = |alpn: &str| json!({"enabled": true, "server_name": "front.test", "alpn": [alpn], "certificate": cert, "key": key});
        let ports = [free(), free(), free(), free()];
        let inbound = |i: usize, tls: Value, transport: Value| json!({"type": "vmess", "tag": i.to_string(), "listen": "127.0.0.1", "listen_port": ports[i], "users": [{"uuid": uuid, "alterId": 0}], "tls": tls, "transport": transport});
        let upgrade = json!({"type": "httpupgrade", "path": "/w", "host": "front.test"});
        let config = json!({"log": {"level": "warn"}, "outbounds": [{"type": "direct"}], "inbounds": [
            inbound(0, Value::Null, Value::Null),
            inbound(1, tls("http/1.1"), json!({"type": "ws", "path": "/w", "headers": {"Host": "front.test"}})),
            inbound(2, tls("h2"), json!({"type": "grpc", "service_name": "svc"})),
            inbound(3, tls("http/1.1"), upgrade)]});
        let _server = Server::start(&core, &["srun", "-c"], config, ports[0]).await;
        let at = echo().await;
        let ways = [
            to(ports[0], None, Transport::Tcp),
            to(ports[1], Some(None), ws()),
            to(ports[2], Some(None), Transport::Grpc { service: "svc".into() }),
            to(ports[3], Some(None), Transport::HttpUpgrade { path: "/w".into(), host: "front.test".into(), headers: vec![] }),
        ];
        for way in &ways {
            for (security, sealed) in [("aes-128-gcm", false), ("aes-128-gcm", true), ("chacha20-poly1305", false), ("chacha20-poly1305", true), ("none", false)] {
                let client = Client::Vmess(vmess::Client::new(uuid, security, sealed, false).unwrap());
                carries(&client, way, at, &format!("{:?} {security} {sealed}", way.transport)).await;
            }
        }
        // a user the server does not know: an error, not a wait
        let stranger = Client::Vmess(vmess::Client::new("b831381d-6324-4d53-ad4f-000000000000", "auto", false, true).unwrap());
        let (_app, relayed) = start(&stranger, &ways[2], Target::Ip(at.0));
        let refused = tokio::time::timeout(FIVE * 6, relayed).await;
        assert!(matches!(refused, Ok(Ok(Err(_)))), "{refused:?}");
    }

    /// Trojan against Xray's own server, every transport here, and ECH: `cargo test -p jiyu-net against_xray --
    /// --ignored` with Xray in target/xray (or $XRAY; service/tests/xray.sh builds it).
    #[tokio::test]
    #[ignore]
    async fn against_xray() {
        let xray = std::env::var("XRAY").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/xray").into());
        let made = std::process::Command::new(&xray).args(["tls", "ech", "--serverName", "cover.test"]).output().expect("xray tls ech");
        let made = String::from_utf8([made.stdout, made.stderr].concat()).unwrap();
        let mut lines = made.lines().map(str::trim).filter(|l| l.len() > 40);
        let (ech_config, ech_keys) = (lines.next().unwrap(), lines.next().unwrap());
        let (cert, key) = identity();
        let lines = |pem: &str| pem.lines().map(String::from).collect::<Vec<_>>();
        let tls = |ech: &str| json!({"certificates": [{"certificate": lines(&cert), "key": lines(&key)}], "echServerKeys": ech});
        let ports: Vec<u16> = (0..7).map(|_| free()).collect();
        let inbound = |i: usize, mut stream: Value| {
            if i > 1 {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = tls(if i == 6 { ech_keys } else { "" });
            }
            json!({"listen": "127.0.0.1", "port": ports[i], "protocol": "trojan", "settings": {"clients": [{"password": "pass word"}]}, "streamSettings": stream})
        };
        let config = json!({"log": {"loglevel": "info"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
            inbound(0, json!({"network": "raw"})),
            inbound(1, json!({"network": "grpc", "grpcSettings": {"serviceName": "svc"}})),
            inbound(2, json!({"network": "raw"})),
            inbound(3, json!({"network": "ws", "wsSettings": {"path": "/w"}})),
            inbound(4, json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/w"}})),
            inbound(5, json!({"network": "grpc", "grpcSettings": {"serviceName": "svc"}})),
            inbound(6, json!({"network": "raw"}))]});
        let _server = Server::start(&xray, &["run", "-c"], config, ports[0]).await;
        let at = echo().await;
        let grpc = || Transport::Grpc { service: "svc".into() };
        let ech = crate::ech::parse(ech_config).expect("an ECH config");
        let client = Client::Trojan(trojan::Client::new("pass word"));
        for way in [
            to(ports[0], None, Transport::Tcp),
            to(ports[1], None, grpc()),
            to(ports[2], Some(None), Transport::Tcp),
            to(ports[3], Some(None), ws()),
            to(ports[4], Some(None), Transport::HttpUpgrade { path: "/w".into(), host: "front.test".into(), headers: vec![] }),
            to(ports[5], Some(None), grpc()),
            to(ports[6], Some(Some(ech)), Transport::Tcp),
        ] {
            let tls = way.tls.as_ref().map(|t| t.ech.is_some());
            carries(&client, &way, at, &format!("{:?}, TLS (its ECH): {tls:?}", way.transport)).await;
        }
    }

    /// The request and the app's first bytes in one; an app that ends its side still gets the answer.
    #[tokio::test]
    async fn the_request_goes_with_the_first_bytes() {
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Client::Trojan(trojan::Client::new("p"));
        let way = to(site.local_addr().unwrap().port(), None, Transport::Tcp);
        let (mut app, relayed) = start(&client, &way, Target::Ip("1.2.3.4:80".parse().unwrap()));
        app.write_all(b"GET /").await.unwrap();
        let (mut taken, _) = site.accept().await.unwrap();
        let mut got = [0; 200];
        let n = taken.read(&mut got).await.unwrap();
        assert_eq!((n, &got[n - 7..n]), (56 + 2 + 1 + 7 + 2 + 5, &b"\r\nGET /"[..]), "in one");
        app.shutdown().await.unwrap();
        assert_eq!(taken.read(&mut got).await.unwrap(), 0);
        taken.write_all(b"late").await.unwrap();
        drop(taken);
        let mut answer = Vec::new();
        app.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"late");
        relayed.await.unwrap().unwrap();
    }
}
