//! An app's connections and UDP flows carried by a proxy's protocol, over any of its ways (crate::v2ray).

use crate::pool::Buffer;
use crate::tun::UdpFlow;
use crate::v2ray::{Outbound, Stream};
use crate::vmess::{Body, Receiver, SEND, Sender};
use crate::{http_proxy, mux, socks, trojan, vless, vmess};
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// How long the request waits for the app's first bytes, to go in one with them (Xray's): an app that waits
/// for the server to speak first has it go alone after
const FIRST: Duration = Duration::from_millis(100);
/// How long nothing may come for an app that has sent its all. A WebSocket (or XHTTP's POSTs) has no way to tell the
/// server so, nor does the app tell us whether it still listens: most that end theirs do not
pub(crate) const HALF_CLOSED: Duration = Duration::from_secs(60);
pub(crate) const NOT_HALF_CLOSED: Duration = Duration::from_secs(5);

/// Where a connection goes: an address, or a name the server looks up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

/// A stream to the server, a TCP connection's bytes or a UDP flow's datagrams each after its length, and what goes on it
/// before the first of them.
pub type Opening = (Stream, Buffer);
pub type Opens<'a> = Pin<Box<dyn Future<Output = io::Result<Opening>> + Send + 'a>>;

/// A protocol that makes such streams itself.
pub trait Protocol: Send + Sync {
    fn name(&self) -> &'static str;
    /// The longest datagram it carries; 0: TCP only.
    fn datagram(&self) -> usize;
    /// Whether a UDP flow to `port` is carried, where any is.
    fn takes(&self, _port: u16) -> bool {
        true
    }
    /// Whether a tunnel's datagrams go through it, not only an app's.
    fn tunnels(&self) -> bool {
        self.datagram() > 0
    }
    /// Whether the server can be told that no more is to come, the answer still open.
    fn half_closes(&self) -> bool {
        true
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> Opens<'a>;
}

/// A proxy's protocol, with the user it is for.
#[derive(Clone)]
pub enum Client {
    Other(Arc<dyn Protocol>),
    /// one of these whose connections share the server's
    Muxed(Arc<mux::Client>),
    Vmess(vmess::Client),
    Trojan(trojan::Client),
    Vless(vless::Client),
    Socks(socks::Client),
    Http(http_proxy::Client),
}

impl Client {
    pub fn name(&self) -> &'static str {
        match self {
            Client::Vmess(_) => "VMess",
            Client::Trojan(_) => "Trojan",
            Client::Vless(_) => "VLESS",
            Client::Socks(_) => "SOCKS",
            Client::Http(_) => "HTTP",
            Client::Other(p) => p.name(),
            Client::Muxed(m) => m.inner().name(),
        }
    }

    /// Whether it carries no UDP, or none that a tunnel could go by.
    pub fn tcp_only(&self) -> bool {
        match self {
            Client::Socks(c) => c.tcp_only(),
            Client::Http(_) => true,
            Client::Other(p) => !p.tunnels(),
            _ => false,
        }
    }

    /// Whether a UDP flow to `port` is carried.
    pub(crate) fn takes(&self, port: u16) -> bool {
        match self {
            Client::Vless(c) => c.takes(port),
            Client::Muxed(m) => m.takes(port),
            Client::Other(p) => p.datagram() > 0 && p.takes(port),
            _ => !self.tcp_only(),
        }
    }

    /// Whether its server may go by the name in a hello, instead of the address it is told, as Xray's do.
    pub(crate) fn reads_names(&self) -> bool {
        !matches!(self, Client::Other(p) if !p.tunnels())
    }

    /// The longest datagram the servers take.
    pub(crate) fn datagram(&self) -> usize {
        match self {
            Client::Muxed(m) => m.datagram(),
            Client::Vmess(_) => usize::MAX,
            Client::Trojan(_) => trojan::DATAGRAM,
            Client::Vless(c) => c.datagram(),
            Client::Socks(_) => socks::DATAGRAM,
            Client::Http(_) => 0,
            Client::Other(p) => p.datagram(),
        }
    }

    /// A connection to `target` (or a UDP flow) through `outbound`; its request goes with the first bytes sent.
    pub async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        match self {
            Client::Vmess(c) => c.connect(outbound.open().await?, target, udp),
            Client::Trojan(c) => c.connect(outbound.open().await?, target, udp),
            Client::Vless(c) => c.open(outbound, target, udp).await,
            Client::Socks(c) => c.open(outbound, target, udp).await,
            Client::Http(c) => c.open(outbound, target, udp).await,
            Client::Muxed(m) => m.open(outbound, target, udp).await,
            Client::Other(p) => {
                let (io, request) = p.open(outbound, target, udp).await?;
                let body = || if udp { Body::sized() } else { Body::raw() };
                let (read, write) = tokio::io::split(io);
                Ok((Sender::new(write, body(), request), Receiver::new(read, body())))
            }
        }
    }
}

/// Until nothing came or went for `idle` since `last`.
pub(crate) async fn quiet(last: &Mutex<Instant>, idle: Duration) {
    loop {
        let since = last.lock().unwrap().elapsed();
        if since >= idle {
            return;
        }
        tokio::time::sleep(idle - since).await;
    }
}

/// A TCP connection carried both ways: `local`'s bytes to `target` through `outbound`, and back. It is an app's, whose site's name the
/// server gets to read only where the user has it so (Settings > DNS).
pub async fn relay<L>(client: &Client, outbound: &Outbound, target: &Target, local: L) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    carry(client, outbound, target, local, client.reads_names() && crate::dns::remote_only()).await
}

/// `unread`: a hello goes in two records.
pub(crate) async fn carry<L>(client: &Client, outbound: &Outbound, target: &Target, local: L, unread: bool) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let half_closes = outbound.transport.half_closes() && match client {
        Client::Other(p) => p.half_closes(),
        Client::Muxed(m) => m.half_closes(),
        _ => true,
    };
    let half_closed = if half_closes { HALF_CLOSED } else { NOT_HALF_CLOSED };
    let elsewhere = match target {
        Target::Ip(to) => (outbound.instead)(*to).map(Target::Ip),
        _ => None,
    };
    let (mut send, mut receive) = client.open(outbound, elsewhere.as_ref().unwrap_or(target), false).await?;
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let last = Mutex::new(Instant::now());
    let up = async {
        let mut buf = Buffer::default();
        let mut first = tokio::time::timeout(FIRST, buf.fill(&mut local_read, SEND)).await.ok();
        if first.is_none() {
            send.request().await?;
        } else if unread && let Some(hello) = crate::fragment::in_two(buf.bytes()) {
            first = None;
            send.send(&hello).await?;
            buf.take(buf.len());
        }
        loop {
            let n = match first.take() {
                Some(n) => n?,
                None => buf.fill(&mut local_read, SEND).await?,
            };
            if n == 0 {
                return if half_closes { send.end().await } else { Ok(()) };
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
            write_chunks(&mut local_write, &mut chunks).await?;
        }
    };
    tokio::pin!(up, down);
    // the server's end is the connection's; the app's leaves the answer its time
    tokio::select! {
        r = &mut down => r,
        r = &mut up => {
            if let Err(e) = r {
                // the server's own reason, when it gave one before it closed
                return Err(tokio::time::timeout(FIRST, down).await.ok().and_then(Result::err).unwrap_or(e));
            }
            *last.lock().unwrap() = Instant::now();
            either(down, quiet(&last, half_closed)).await
        }
    }
}

pub(crate) async fn write_chunks(to: &mut (impl AsyncWrite + Unpin), mut chunks: &mut [IoSlice<'_>]) -> io::Result<()> {
    while !chunks.is_empty() {
        match to.write_vectored(chunks).await? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            n => IoSlice::advance_slices(&mut chunks, n),
        }
    }
    Ok(())
}

pub(crate) async fn either(work: impl Future<Output = io::Result<()>>, end: impl Future<Output = ()>) -> io::Result<()> {
    tokio::select! { r = work => r, _ = end => Ok(()) }
}

/// A UDP flow carried both ways (its destination fixed) until either side ends it, or nothing comes or goes
/// for `idle`.
pub async fn relay_udp(client: &Client, outbound: &Outbound, mut flow: UdpFlow, idle: Duration) -> io::Result<()> {
    if !client.takes(flow.dst.port()) {
        // an app that hears so goes back to TCP at once
        if let Some(first) = flow.datagrams.recv().await {
            flow.reject(&first);
        }
        return Ok(());
    }
    let (mut send, mut receive) = client.open(outbound, &Target::Ip(flow.dst), true).await?;
    let reply = flow.reply();
    let last = Mutex::new(Instant::now());
    let up = async {
        while let Some(datagram) = flow.datagrams.recv().await {
            *last.lock().unwrap() = Instant::now();
            // all that are there go in one write
            let mut next = Some(datagram);
            while let Some(datagram) = next {
                if datagram.len() <= client.datagram() {
                    send.put(&datagram);
                }
                next = if send.has_room() { flow.datagrams.next() } else { None };
            }
            send.request().await?;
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
pub(crate) mod tests {
    use super::*;
    use crate::v2ray::{Early, Tls, Transport};
    use crate::xhttp;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    const FIVE: Duration = Duration::from_secs(5);

    pub(crate) fn free() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// What the server's connections reach: all that comes goes back, over TCP and UDP.
    pub(crate) async fn echo() -> (SocketAddr, SocketAddr) {
        echo_on("127.0.0.1:0").await
    }

    pub(crate) async fn echo_on(at: &str) -> (SocketAddr, SocketAddr) {
        let (tcp, udp) = (TcpListener::bind(at).await.unwrap(), UdpSocket::bind(at).await.unwrap());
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
    pub(crate) struct Server(std::process::Child, std::path::PathBuf);
    impl Server {
        pub(crate) async fn start(program: &str, args: &[&str], config: Value, port: u16) -> Server {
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
    pub(crate) fn identity() -> (String, String) {
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
        let identity = crate::tls::Identity::self_signed(&btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap()).unwrap();
        let text = |pem: Vec<u8>| String::from_utf8(pem).unwrap();
        (text(identity.cert.to_pem().unwrap()), text(identity.key.private_key_to_pem_pkcs8().unwrap()))
    }

    pub(crate) fn to(port: u16, tls: Option<Option<Vec<u8>>>, transport: Transport) -> Arc<Outbound> {
        let tls = tls.map(|ech| Tls { server_name: "front.test".into(), insecure: true, hello: crate::tls::hello("chrome"), tricks: Default::default(), ech: ech.map(crate::ech::Key::new), reality: None, pins: vec![] });
        Arc::new(Outbound::new(vec![SocketAddr::from(([127, 0, 0, 1], port))], tls, transport, crate::mhr::plain_dial()))
    }

    fn ws() -> Transport {
        Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![("X-Extra".into(), "1".into())], early: None }
    }

    fn start(client: &Client, way: &Arc<Outbound>, target: Target) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let (app, ours) = tokio::io::duplex(1 << 16);
        let (client, way) = (client.clone(), way.clone());
        (app, tokio::spawn(async move { relay(&client, &way, &target, ours).await }))
    }

    /// 3 MB each way at once on two connections side by side, one the site speaks first on, and datagrams.
    pub(crate) async fn carries(client: &Client, way: &Arc<Outbound>, (tcp, udp): (SocketAddr, SocketAddr), what: &str) {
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
        let (mut send, mut receive) = client.open(way, &Target::Ip(udp), true).await.unwrap();
        for datagram in [&b"ping"[..], &[5u8; 1400], &[6u8; 8000][..client.datagram().min(8000)]] {
            send.send(datagram).await.unwrap();
            assert!(tokio::time::timeout(FIVE, receive.receive()).await.unwrap_or_else(|_| panic!("{what}: no datagram")).unwrap() == datagram, "{what} UDP");
        }
    }

    /// VMess against sing-box's own server (service/tests/servers.sh), every security and transport:
    /// `cargo test -p jiyu-net against_sing_box -- --ignored` with it in target/servers.
    #[tokio::test]
    #[ignore]
    async fn against_sing_box() {
        let core = crate::against::servers() + "/JiyuCli";
        let (cert, key) = identity();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let tls = |alpn: &str| json!({"enabled": true, "server_name": "front.test", "alpn": [alpn], "certificate": cert, "key": key});
        let ports = [free(), free(), free(), free(), free(), free()];
        let inbound = |i: usize, tls: Value, transport: Value| json!({"type": "vmess", "tag": i.to_string(), "listen": "127.0.0.1", "listen_port": ports[i], "users": [{"uuid": uuid, "alterId": 0}], "tls": tls, "transport": transport});
        let upgrade = json!({"type": "httpupgrade", "path": "/w", "host": "front.test"});
        let config = json!({"log": {"level": "warn"}, "outbounds": [{"type": "direct"}], "inbounds": [
            inbound(0, Value::Null, Value::Null),
            inbound(1, tls("http/1.1"), json!({"type": "ws", "path": "/w", "headers": {"Host": "front.test"}})),
            inbound(2, tls("h2"), json!({"type": "grpc", "service_name": "svc"})),
            inbound(3, tls("http/1.1"), upgrade),
            inbound(4, tls("http/1.1"), json!({"type": "ws", "path": "/w", "max_early_data": 64})),
            inbound(5, Value::Null, json!({"type": "ws", "path": "/w", "max_early_data": 4096, "early_data_header_name": "X-Early"}))]});
        let _server = Server::start(&core, &["srun", "-c"], config, ports[0]).await;
        let at = echo().await;
        let ways = [
            to(ports[0], None, Transport::Tcp),
            to(ports[1], Some(None), ws()),
            to(ports[2], Some(None), Transport::Grpc { service: "svc".into() }),
            to(ports[3], Some(None), Transport::HttpUpgrade { path: "/w".into(), host: "front.test".into(), headers: vec![] }),
        ];
        // early data as sing-box's own: at the path's end, and in a header of any name
        let early = |most, header: &str| Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![], early: Some(Early { most, header: header.into() }) };
        for way in [to(ports[4], Some(None), early(64, "")), to(ports[5], None, early(4096, "X-Early"))] {
            carries(&Client::Vmess(vmess::Client::new(uuid, "auto", false).unwrap()), &way, at, &format!("{:?}", way.transport)).await;
        }
        for way in &ways {
            for (security, sealed) in [("aes-128-gcm", false), ("aes-128-gcm", true), ("chacha20-poly1305", false), ("chacha20-poly1305", true), ("none", false)] {
                let client = Client::Vmess(vmess::Client::new(uuid, security, sealed).unwrap());
                carries(&client, way, at, &format!("{:?} {security} {sealed}", way.transport)).await;
            }
        }
        // a user the server does not know: an error, not a wait
        let stranger = Client::Vmess(vmess::Client::new("b831381d-6324-4d53-ad4f-000000000000", "auto", false).unwrap());
        let (_app, relayed) = start(&stranger, &ways[2], Target::Ip(at.0));
        let refused = tokio::time::timeout(FIVE * 6, relayed).await;
        assert!(matches!(refused, Ok(Ok(Err(_)))), "{refused:?}");
    }

    /// Trojan against Xray's own server, every transport here, and ECH; and VMess in TLS: `cargo test -p jiyu-net against_xray --
    /// --ignored` with Xray in target/servers.
    #[tokio::test]
    #[ignore]
    async fn against_xray() {
        let xray = crate::against::servers() + "/xray";
        let made = std::process::Command::new(&xray).args(["tls", "ech", "--serverName", "cover.test"]).output().expect("xray tls ech");
        let made = String::from_utf8([made.stdout, made.stderr].concat()).unwrap();
        let mut lines = made.lines().map(str::trim).filter(|l| l.len() > 40);
        let (ech_config, ech_keys) = (lines.next().unwrap(), lines.next().unwrap());
        let (cert, key) = identity();
        let lines = |pem: &str| pem.lines().map(String::from).collect::<Vec<_>>();
        let tls = |ech: &str| json!({"certificates": [{"certificate": lines(&cert), "key": lines(&key)}], "echServerKeys": ech});
        let ports: Vec<u16> = (0..9).map(|_| free()).collect();
        let inbound = |i: usize, mut stream: Value| {
            if i > 1 {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = tls(if i == 6 { ech_keys } else { "" });
            }
            let (protocol, user) = if i > 6 { ("vmess", json!({"id": "b831381d-6324-4d53-ad4f-8cda48b30811"})) } else { ("trojan", json!({"password": "pass word"})) };
            json!({"listen": "127.0.0.1", "port": ports[i], "protocol": protocol, "settings": {"clients": [user]}, "streamSettings": stream})
        };
        let config = json!({"log": {"loglevel": "info"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
            inbound(0, json!({"network": "raw"})),
            inbound(1, json!({"network": "grpc", "grpcSettings": {"serviceName": "svc"}})),
            inbound(2, json!({"network": "raw"})),
            inbound(3, json!({"network": "ws", "wsSettings": {"path": "/w"}})),
            inbound(4, json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/w"}})),
            inbound(5, json!({"network": "grpc", "grpcSettings": {"serviceName": "svc"}})),
            inbound(6, json!({"network": "raw"})),
            inbound(7, json!({"network": "raw"})),
            inbound(8, json!({"network": "ws", "wsSettings": {"path": "/w"}}))]});
        let _server = Server::start(&xray, &["run", "-c"], config, ports[0]).await;
        let at = echo().await;
        let grpc = || Transport::Grpc { service: "svc".into() };
        let ech = crate::ech::parse(ech_config).expect("an ECH config");
        for (way, security, sealed) in [(to(ports[7], Some(None), Transport::Tcp), "auto", true), (to(ports[8], Some(None), ws()), "auto", false), (to(ports[7], Some(None), Transport::Tcp), "chacha20-poly1305", true)] {
            let client = Client::Vmess(vmess::Client::new("b831381d-6324-4d53-ad4f-8cda48b30811", security, sealed).unwrap());
            carries(&client, &way, at, &format!("VMess {security} over {:?} in TLS", way.transport)).await;
        }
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

    /// TLS 1.3 of the app's own through `way`, 3 MB each way: what Vision is for. Told how many ways went direct.
    async fn carries_tls(client: &Client, way: &Arc<Outbound>, site: SocketAddr, what: &str) -> usize {
        let before = crate::sealed::WENT.load(std::sync::atomic::Ordering::Relaxed);
        let (app, relayed) = start(client, way, Target::Ip(site));
        let mut tls = tokio::time::timeout(FIVE, crate::tls::connect_unverified(app, "site.test", crate::tls::hello("firefox"))).await.unwrap_or_else(|_| panic!("{what}: no handshake")).unwrap_or_else(|e| panic!("{what}: {e}"));
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        for round in 0..2 {
            let mut back = vec![0u8; big.len()];
            let (mut r, mut w) = tokio::io::split(&mut tls);
            let both = async { tokio::join!(async { w.write_all(&big).await?; w.flush().await }, r.read_exact(&mut back)) };
            let (w, r) = tokio::time::timeout(FIVE * 4, both).await.unwrap_or_else(|_| panic!("{what}: stuck, round {round}"));
            if w.is_err() || r.is_err() {
                panic!("{what}: {w:?} {r:?}: {:?}", relayed.await);
            }
            assert!(back == big, "{what}");
        }
        let _ = tls.shutdown().await;
        drop(tls);
        tokio::time::timeout(FIVE * 2, relayed).await.unwrap_or_else(|_| panic!("{what}: no end")).unwrap().unwrap();
        crate::sealed::WENT.load(std::sync::atomic::Ordering::Relaxed) - before
    }

    /// A site in TLS 1.3 that sends back what comes.
    async fn tls_site() -> SocketAddr {
        use btls::ssl::{SslAcceptor, SslMethod};
        let (cert, key) = identity();
        let mut b = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
        b.clear_options(btls::ssl::SslOptions::NO_TLSV1_3);
        b.set_max_proto_version(Some(btls::ssl::SslVersion::TLS1_3)).unwrap();
        b.set_min_proto_version(Some(btls::ssl::SslVersion::TLS1_3)).unwrap();
        b.set_certificate(&btls::x509::X509::from_pem(cert.as_bytes()).unwrap()).unwrap();
        b.set_private_key(&btls::pkey::PKey::private_key_from_pem(key.as_bytes()).unwrap()).unwrap();
        let (acceptor, listener) = (b.build(), TcpListener::bind("127.0.0.1:0").await.unwrap());
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
                tokio::spawn(async move {
                    let mut tls = tokio_btls::SslStream::new(ssl, tcp).unwrap();
                    match std::pin::Pin::new(&mut tls).accept().await {
                        Ok(()) => {
                            let (mut r, mut w) = tokio::io::split(tls);
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        }
                        Err(e) => println!("the site: {e}"),
                    }
                });
            }
        });
        at
    }

    /// VLESS against Xray's own server: its encryption in each look, Vision over it, TLS and REALITY, XHTTP in
    /// every mode over HTTP/1.1, 2 and 3, and WebSocket's early data (as against_xray).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn vless_against_xray() {
        let xray = crate::against::servers() + "/xray";
        // what one of its commands prints after ": " or between quotes, in order
        let made = |args: &[&str]| -> Vec<String> {
            let out = std::process::Command::new(&xray).args(args).output().expect("xray");
            let out = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
            out.lines().filter_map(|l| l.split_once(": ")).map(|(_, v)| v.trim().trim_matches(['"', ',']).to_string()).filter(|v| v.len() > 20).collect()
        };
        let reality = made(&["x25519"]);
        let signs = made(&["mldsa65"]);
        let keys: Vec<String> = made(&["vlessenc"]).into_iter().filter(|k| k.starts_with("mlkem")).collect();
        // decryption and encryption, under X25519 and under ML-KEM-768
        let [x_server, x_client, m_server, m_client] = &keys[..] else { panic!("xray vlessenc says something else") };
        let look = |text: &str, look: &str| text.replace(".native.", &format!(".{look}."));
        let (cert, key) = identity();
        let lines = |pem: &str| pem.lines().map(String::from).collect::<Vec<_>>();
        let (id, vision) = ("b831381d-6324-4d53-ad4f-8cda48b30811", "xtls-rprx-vision");
        let tls = |alpn: &[&str]| json!({"alpn": alpn, "certificates": [{"certificate": lines(&cert), "key": lines(&key)}]});
        let site = tls_site().await;
        // the site REALITY fronts: one whose handshake is in records of its own, as most are
        let fronted = free();
        let reality_at = json!({"show": true, "target": format!("127.0.0.1:{fronted}"), "serverNames": ["front.test"], "privateKey": reality[0], "shortIds": ["0123ab"], "mldsa65Seed": signs[0]});
        let xhttp = |mode: &str, more: Value| {
            let mut x = json!({"path": "/x", "mode": mode});
            x.as_object_mut().unwrap().extend(more.as_object().cloned().unwrap_or_default());
            x
        };
        let streams = |network: &str, security: &str, alpn: &[&str], settings: (&str, Value)| {
            let mut s = json!({"network": network, "security": security, settings.0: settings.1});
            match security {
                "tls" => s["tlsSettings"] = tls(alpn),
                "reality" => s["realitySettings"] = reality_at.clone(),
                _ => {}
            }
            s
        };
        let none = || ("rawSettings", json!({}));
        let http_header = || ("rawSettings", json!({"header": {"type": "http", "request": {"path": ["/h"]}}}));
        let hidden = json!({"xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "pad", "xPaddingMethod": "tokenish", "sessionIDPlacement": "cookie", "seqPlacement": "query", "uplinkDataPlacement": "header",
            "sessionIDTable": "hex", "sessionIDLength": "16-20", "scMinPostsIntervalMs": 1});
        // the server's stream, flow and decryption; ours: the client, TLS, REALITY, the transport; whether Vision goes direct
        let ours = |flow: &str, encryption: &str| Client::Vless(vless::Client::new(id, flow, encryption).unwrap());
        let over = |settings: &Value, alpn: Option<&[&str]>, reality| {
            let alpn: Option<Vec<String>> = alpn.map(|a| a.iter().map(|a| a.to_string()).collect());
            Transport::Xhttp(Arc::new(xhttp::Config::parse(settings, "front.test", alpn.as_deref(), reality).unwrap()))
        };
        let early = Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![], early: Some(Early { most: 2048, header: "Sec-WebSocket-Protocol".into() }) };
        let header = Transport::Http { hosts: vec!["a.test".into(), "b.test".into()], paths: vec!["/h".into()], headers: vec![] };
        let h2 = &["h2", "http/1.1"][..];
        let mut all = vec![
            ("the encryption, 0-RTT", streams("raw", "none", &[], none()), "", m_server.clone(), ours("", m_client), "none", Transport::Tcp, 0),
            ("it, its exchange hidden", streams("raw", "none", &[], none()), "", look(x_server, "xorpub"), ours("", &look(x_client, "xorpub")), "none", Transport::Tcp, 0),
            ("it, all hidden", streams("raw", "none", &[], none()), "", look(m_server, "random"), ours("", &look(m_client, "random")), "none", Transport::Tcp, 0),
            ("it, 1-RTT", streams("raw", "none", &[], none()), "", m_server.replace(".600s.", ".0s."), ours("", &m_client.replace(".0rtt.", ".1rtt.")), "none", Transport::Tcp, 0),
            ("Vision in it", streams("raw", "none", &[], none()), vision, m_server.clone(), ours(vision, m_client), "none", Transport::Tcp, 2),
            ("Vision in it, all hidden", streams("raw", "none", &[], none()), vision, look(x_server, "random"), ours(vision, &look(x_client, "random")), "none", Transport::Tcp, 2),
            ("Vision in TLS", streams("raw", "tls", h2, none()), vision, "none".into(), ours(vision, "none"), "tls", Transport::Tcp, 2),
            ("Vision in REALITY", streams("raw", "reality", h2, none()), vision, "none".into(), ours(vision, "none"), "reality", Transport::Tcp, 2),
            ("REALITY", streams("raw", "reality", h2, none()), "", "none".into(), ours("", "none"), "reality", Transport::Tcp, 0),
            ("gRPC in REALITY", streams("grpc", "reality", h2, ("grpcSettings", json!({"serviceName": "svc"}))), "", "none".into(), ours("", "none"), "reality", Transport::Grpc { service: "svc".into() }, 0),
            ("XHTTP in REALITY", streams("xhttp", "reality", h2, ("xhttpSettings", xhttp("auto", json!({})))), "", "none".into(), ours("", "none"), "reality", over(&xhttp("auto", json!({})), Some(h2), true), 0),
            ("the subscription's: stream-up with the encryption", streams("xhttp", "none", &[], ("xhttpSettings", xhttp("stream-up", json!({})))), "", m_server.clone(), ours("", m_client), "none", over(&xhttp("stream-up", json!({"xPaddingBytes": "100-1000"})), None, false), 0),
            ("Vision in the encryption on XHTTP", streams("xhttp", "none", &[], ("xhttpSettings", xhttp("stream-up", json!({})))), vision, m_server.clone(), ours(vision, m_client), "none", over(&xhttp("stream-up", json!({})), None, false), 2),
            ("WebSocket's early data", streams("ws", "tls", &["http/1.1"], ("wsSettings", json!({"path": "/w"}))), "", "none".into(), ours("", "none"), "tls", early, 0),
            ("HTTPUpgrade", streams("httpupgrade", "none", &[], ("httpupgradeSettings", json!({"path": "/w"}))), "", "none".into(), ours("", "none"), "none", Transport::HttpUpgrade { path: "/w".into(), host: "front.test".into(), headers: vec![] }, 0),
            ("an HTTP header", streams("raw", "none", &[], http_header()), "", "none".into(), ours("", "none"), "none", header.clone(), 0),
            ("an HTTP header in TLS", streams("raw", "tls", h2, http_header()), "", "none".into(), ours("", "none"), "tls", header, 0),
        ];
        for mode in ["packet-up", "stream-up", "stream-one"] {
            for (what, security, alpn) in [("HTTP/1.1", "none", None), ("HTTP/1.1 in TLS", "tls", Some(&["http/1.1"][..])), ("HTTP/2", "tls", Some(h2)), ("HTTP/3", "tls", Some(&["h3"][..]))] {
                let stream = streams("xhttp", security, alpn.unwrap_or(&[]), ("xhttpSettings", xhttp(mode, json!({}))));
                all.push((Box::leak(format!("XHTTP {mode}, {what}").into_boxed_str()), stream, "", "none".into(), ours("", "none"), security, over(&xhttp(mode, json!({})), alpn, false), 0));
            }
        }
        all.push(("XHTTP with nothing in the open", streams("xhttp", "tls", h2, ("xhttpSettings", xhttp("packet-up", hidden.clone()))), "", "none".into(), ours("", "none"), "tls", over(&xhttp("packet-up", hidden), Some(h2), false), 0));
        let ports: Vec<u16> = all.iter().map(|_| free()).collect();
        let mut inbounds: Vec<Value> = all.iter().zip(&ports).map(|((_, stream, flow, decryption, ..), port)| json!({"listen": "127.0.0.1", "port": port, "protocol": "vless", "streamSettings": stream,
            "settings": {"clients": [{"id": id, "flow": flow}], "decryption": decryption}})).collect();
        // and its certificate long enough for ML-DSA-65's signature to take its place
        let mut front = streams("raw", "tls", h2, none());
        front["tlsSettings"]["certificates"][0]["certificate"] = json!(lines(&cert.repeat(20)));
        inbounds.push(json!({"listen": "127.0.0.1", "port": fronted, "protocol": "vless", "streamSettings": front, "settings": {"clients": [{"id": id}], "decryption": "none"}}));
        let config = json!({"log": {"loglevel": "info"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": inbounds});
        let _server = Server::start(&xray, &["run", "-c"], config, ports[0]).await;
        let at = echo().await;
        let only = std::env::var("ONLY").unwrap_or_default();
        // gRPC's without ML-DSA-65, which a config need not check
        let way = |port: u16, security: &str, transport: &Transport, reality_key: &str| {
            let signs = if matches!(transport, Transport::Grpc { .. }) { "" } else { &signs[1] };
            let mut way = Arc::into_inner(to(port, (security != "none").then_some(None), transport.clone())).unwrap();
            if security == "reality" {
                way.tls.as_mut().unwrap().reality = Some(crate::reality::Reality::new(reality_key, "0123ab", signs).unwrap());
            }
            way
        };
        // each in a task of its own, all at once; then one by one, as the ways gone direct are counted
        let mut running = Vec::new();
        for ((what, _, _, _, client, security, transport, direct), &port) in all.iter().zip(&ports).filter(|(a, _)| a.0.contains(&only)) {
            let (way, client) = (Arc::new(way(port, security, transport, &reality[1])), client.clone());
            let what: &'static str = what;
            let carried = { let (client, way) = (client.clone(), way.clone()); tokio::spawn(async move { carries(&client, &way, at, what).await }) };
            running.push((what, client, way, *direct, carried));
        }
        let mut failed = Vec::new();
        for (what, _, _, _, carried) in &mut running {
            if carried.await.is_err() {
                failed.push(*what);
            }
        }
        for (what, client, way, direct, _) in running.into_iter().filter(|r| !failed.contains(&r.0)).collect::<Vec<_>>() {
            let went = tokio::spawn(async move { carries_tls(&client, &way, site, what).await }).await;
            match went {
                Ok(went) if went == direct => println!("{what}: fine"),
                went => failed.push({ println!("{what}: {went:?} ways direct, not {direct}"); what }),
            }
        }
        assert!(failed.is_empty(), "{failed:?}");
        if !only.is_empty() {
            return;
        }
        // the download another way than the upload: over HTTP/2 to the same server, the GETs over HTTP/1.1 refused by none
        let at_mode = |name: &str| all.iter().zip(&ports).find(|(a, _)| a.0 == name).map(|(a, port)| (a, *port)).unwrap();
        let (a, port) = at_mode("XHTTP stream-up, HTTP/2");
        let mut two = way(port, "tls", &a.6, "");
        two.download = Some(Box::new(way(port, "tls", &a.6, "")));
        carries(&a.4, &Arc::new(two), at, "a download of its own").await;
        // the server refuses: told why, and soon
        let refused = |client: Client, way: Outbound| async move {
            let (mut app, relayed) = start(&client, &Arc::new(way), Target::Ip(at.0));
            app.write_all(b"hello").await.unwrap();
            let e = tokio::time::timeout(FIVE * 4, relayed).await.expect("an end").unwrap().expect_err("no");
            e.to_string()
        };
        let other = made(&["x25519"]);
        let e = refused(ours("", "none"), way(at_mode("REALITY").1, "reality", &Transport::Tcp, &other[1])).await;
        assert!(e.contains("itself answered"), "{e}");
        let stranger = Client::Vless(vless::Client::new("b831381d-6324-4d53-ad4f-000000000000", "", "none").unwrap());
        let e = refused(stranger, way(at_mode("REALITY").1, "reality", &Transport::Tcp, &reality[1])).await;
        assert!(e.contains("does it know the ID"), "{e}");
        let wrong = over(&json!({"path": "/other", "mode": "stream-up"}), None, false);
        let e = refused(ours("", "none"), way(at_mode("XHTTP stream-up, HTTP/1.1").1, "none", &wrong, "")).await;
        assert!(e.contains("HTTP 404"), "{e}");
        let keys: Vec<String> = made(&["vlessenc"]).into_iter().filter(|k| k.starts_with("mlkem")).collect();
        let e = refused(ours("", &keys[1]), way(at_mode("the encryption, 0-RTT").1, "none", &Transport::Tcp, "")).await;
        assert!(e.contains("another key"), "{e}");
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
