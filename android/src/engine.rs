//! Android hands us a nonblocking, headerless IP tunnel. The app UID is excluded
//! by VpnService so that the proxy's sockets and bootstrap DNS bypass this TUN.
use crate::routing::{Action, Routing};
use crate::traffic::Tun;
use jiyu_net::{dns, fragment::Tricks, ping, relay, stack::Stack, tun::UdpFlow};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

type Asked = (String, u16, tokio::sync::oneshot::Sender<std::io::Result<Box<dyn jiyu_net::inbound::Stream>>>);

/// The streams that the app asks its own running connection for (a URL test, the fetch route Proxy), until it ends: the app's
/// sockets are outside the VPN.
pub(crate) struct Live(mpsc::Receiver<Asked>);

impl Live {
    pub(crate) fn new() -> Self {
        let (live, dial) = Self::pair();
        jiyu_net::fetch::set_live(Some(dial));
        live
    }

    fn pair() -> (Self, jiyu_net::inbound::Dial) {
        let (ask, asked) = mpsc::channel(1);
        (Self(asked), Arc::new(move |host, port| {
            let ask = ask.clone();
            Box::pin(async move {
                let (reply, answer) = tokio::sync::oneshot::channel();
                let _ = ask.send((host, port, reply)).await;
                answer.await.unwrap_or_else(|_| Err(std::io::Error::other("The VPN is not connected.")))
            })
        }))
    }

    pub(crate) async fn asked(&mut self) -> Asked {
        match self.0.recv().await {
            Some(asked) => asked,
            // another connection took its place
            None => std::future::pending().await,
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) { jiyu_net::fetch::set_live(None); }
}

/// Opened on the connection's own runtime: what it shares between streams must outlive this one.
pub(crate) fn answer_live((host, port, reply): Asked, carrier: Carrier, routing: &Option<Arc<Routing>>) {
    let Some(routing) = routing else { return };
    let opening = carrier.explicit_dial(routing.clone())(host, port);
    tokio::spawn(async move { let _ = reply.send(opening.await); });
}

/// The delay of the settings' test address through the connection there is, as an app's request goes.
#[cfg(target_os = "android")]
pub(crate) async fn test_live(settings: serde_json::Value) -> Result<Duration, String> {
    jiyu_net::url_test::over(&settings, &jiyu_net::fetch::live()?).await
}

#[derive(Clone)]
pub(crate) enum Carrier {
    Chain(Arc<jiyu_net::chain::Chain>),
    Argo(Arc<jiyu_net::argo::Session>),
    Fragment(Arc<Tricks>),
    Mhr(Arc<crate::mhr::Mhr>),
    Direct,
    Tunnel(Arc<Stack>, crate::warp::DnsSender),
}

impl Carrier {
    async fn explicit_destinations(&self, routing: &Routing, tcp: bool, host: &str, port: u16) -> std::io::Result<Vec<(SocketAddr, Action)>> {
        use std::io::Error;
        if host.is_empty() || port == 0 { return Err(Error::other("Invalid proxy destination")); }
        let ip = host.parse::<std::net::IpAddr>().ok();
        let action = routing.explicit(tcp, SocketAddr::new(ip.unwrap_or([0, 0, 0, 0].into()), port), host);
        if action == Action::Block { return Err(Error::other("Blocked by a routing rule")); }
        let addresses = if let Some(ip) = ip {
            vec![ip]
        } else if matches!(action, Action::Direct | Action::DirectFragment) {
            routing.direct_dns.addresses(host).await.map_err(Error::other)?
        } else {
            let query = jiyu_net::ech::query(host, 1, 0);
            let answer = self.dns(routing, &query).await.ok_or_else(|| Error::other("Remote DNS failed"))?;
            jiyu_net::dns_message::addresses(&answer).into_iter().map(|(ip, _)| ip).collect()
        };
        Ok(addresses.into_iter().map(|ip| {
            let to = SocketAddr::new(ip, port);
            (to, routing.explicit(tcp, to, host))
        }).collect())
    }

    pub(crate) fn explicit_dial(self, routing: Arc<Routing>) -> jiyu_net::inbound::Dial {
        Arc::new(move |host, port| {
            let (carrier, routing) = (self.clone(), routing.clone());
            Box::pin(async move {
                use std::io::Error;
                if let Self::Mhr(mhr) = &carrier
                    && routing.explicit(true, SocketAddr::new(host.parse().unwrap_or([0, 0, 0, 0].into()), port), &host) == Action::Proxy
                {
                    if host.is_empty() || port == 0 { return Err(Error::other("Invalid proxy destination")); }
                    let mhr = mhr.clone();
                    let (client, stream) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move { mhr.named(stream, port, host).await; });
                    return Ok(Box::new(client) as Box<dyn jiyu_net::inbound::Stream>);
                }
                for (to, action) in carrier.explicit_destinations(&routing, true, &host, port).await? {
                    match action {
                        Action::Block | Action::NeedData => continue,
                        Action::DirectFragment => {
                            if let Ok(stream) = (jiyu_net::mhr::plain_dial())(to).await {
                                return Ok(Box::new(routing.fragment.wrap(stream)) as Box<dyn jiyu_net::inbound::Stream>);
                            }
                        }
                        Action::Direct => {
                            if let Ok(stream) = (jiyu_net::mhr::plain_dial())(to).await {
                                return Ok(Box::new(stream) as Box<dyn jiyu_net::inbound::Stream>);
                            }
                        }
                        Action::Proxy => {
                            let (client, stream) = tokio::io::duplex(64 * 1024);
                            tokio::spawn(carrier.tcp(stream, to));
                            return Ok(Box::new(client) as Box<dyn jiyu_net::inbound::Stream>);
                        }
                    }
                }
                Err(Error::other("No usable proxy destination"))
            })
        })
    }

    #[cfg(target_os = "android")]
    pub(crate) fn explicit_udp(self, routing: Arc<Routing>) -> jiyu_net::inbound::DatagramDial {
        Arc::new(move |host, port| {
            let (carrier, routing) = (self.clone(), routing.clone());
            Box::pin(async move {
                use jiyu_net::inbound::Datagrams;
                for (to, action) in carrier.explicit_destinations(&routing, false, &host, port).await? {
                    let result = match action {
                        Action::Block | Action::NeedData => continue,
                        Action::Direct | Action::DirectFragment => Datagrams::direct(&dns::Ways::plain(), to).await,
                        Action::Proxy => match &carrier {
                            Self::Mhr(_) => continue,
                            Self::Chain(c) if !c.now().exit.takes_udp(to.port()) => continue,
                            _ => Datagrams::through(&carrier, to).await,
                        }
                    };
                    if let Ok(socket) = result { return Ok(socket); }
                }
                Err(std::io::Error::other("No usable UDP proxy destination"))
            })
        })
    }

    async fn tcp(self, mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, dst: SocketAddr) {
        match self {
            Self::Chain(c) => { let _ = c.now().exit.tcp(stream, dst).await; }
            Self::Argo(session) => {
                let (client, way) = session.tunnel();
                let _ = relay::relay(client, way, &relay::Target::Ip(dst), stream).await;
            }
            Self::Fragment(tricks) => {
                if let Ok(out) = (jiyu_net::mhr::plain_dial())(dst).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tricks.wrap(out)).await;
                }
            }
            Self::Direct => {
                if let Ok(mut out) = (jiyu_net::mhr::plain_dial())(dst).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
                }
            }
            Self::Tunnel(stack, _) => {
                if let Ok(Ok(mut out)) = tokio::time::timeout(Duration::from_secs(12), stack.connect(dst)).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
                }
            }
            Self::Mhr(mhr) => mhr.tcp(stream, dst).await,
        }
    }

    async fn udp(self, flow: UdpFlow) {
        let idle = Duration::from_secs(60);
        match self {
            Self::Chain(c) => { let _ = c.now().exit.udp(flow).await; }
            Self::Argo(session) => {
                let (client, way) = session.tunnel();
                let _ = relay::relay_udp(client, way, flow, idle).await;
            }
            Self::Direct | Self::Fragment(_) => forward_udp(flow).await,
            Self::Mhr(mhr) => mhr.udp(flow).await,
            Self::Tunnel(_, _) => {},
        }
    }

    async fn dns(&self, routing: &Routing, query: &[u8]) -> Option<Vec<u8>> {
        let remote = &routing.remote_dns;
        if let Self::Mhr(mhr) = self { return mhr.answer(query); }
        if let Some(answer) = dns::answered(query) { return Some(answer); }
        if matches!(self, Self::Direct | Self::Fragment(_)) {
            return remote.ask(query).await.ok();
        }
        let kind = &remote.server().kind;
        if !matches!(kind, dns::Kind::Udp | dns::Kind::Local) {
            let key = match self {
                Self::Argo(session) => Arc::as_ptr(session) as usize,
                Self::Tunnel(stack, _) => Arc::as_ptr(stack) as usize,
                _ => 0,
            };
            let client = {
                let mut cache = routing.routed.lock().unwrap();
                if cache.as_ref().is_some_and(|(previous, _)| *previous != key) {
                    *cache = None;
                }
                cache.get_or_insert_with(|| (key, remote.through(Arc::new(self.clone())))).1.clone()
            };
            return client.ask(query).await.ok();
        }
        let to = remote.at().await.ok()?;

        let (client, way) = match self {
            Self::Chain(c) => return c.now().exit.dns(to, query).await,
            Self::Argo(session) => session.tunnel(),
            Self::Mhr(_) | Self::Direct | Self::Fragment(_) => unreachable!(),
            Self::Tunnel(_, send) => {
                let (reply, mut answer) = mpsc::channel(1);
                send.send((to, query.to_vec(), reply)).await.ok()?;
                let answer = answer.recv().await?;
                return (answer.len() >= 12 && answer[2] & 0x80 != 0 && answer[..2] == query[..2]).then_some(answer);
            }
        };
        let (mut send, mut recv) = client.open(way, &relay::Target::Ip(to), true).await.ok()?;
        send.send(query).await.ok()?;
        let answer = recv.receive().await.ok()?;
        (answer.len() >= 12 && answer[..2] == query[..2]).then(|| answer.to_vec())
    }
}

impl dns::Tunnel for Carrier {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
        let (client, relay) = tokio::io::duplex(64 * 1024);
        tokio::spawn(self.clone().tcp(relay, to));
        client
    }

    fn datagrams(&self, to: SocketAddr, socket: tokio::net::UdpSocket) -> tokio::task::JoinHandle<()> {
        let carrier = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            let (client, way) = match &carrier {
                Carrier::Chain(c) => return c.now().exit.carry(to, socket).await,
                Carrier::Argo(session) => session.tunnel(),
                Carrier::Tunnel(_, send) => {
                    let (reply, mut incoming) = mpsc::channel(64);
                    loop {
                        tokio::select! {
                            read = socket.recv(&mut buf) => {
                                let Ok(n) = read else { return };
                                if send.send((to, buf[..n].to_vec(), reply.clone())).await.is_err() { return }
                            }
                            packet = incoming.recv() => {
                                let Some(bytes) = packet else { return };
                                if socket.send(&bytes).await.is_err() { return }
                            }
                        }
                    }
                }
                _ => return,
            };
            let Ok((mut send, mut receive)) = client.open(way, &relay::Target::Ip(to), true).await else { return };
            let up = async {
                while let Ok(n) = socket.recv(&mut buf).await {
                    if send.send(&buf[..n]).await.is_err() { break }
                }
            };
            let down = async {
                while let Ok(packet) = receive.receive().await {
                    if packet.is_empty() || socket.send(&packet).await.is_err() { break }
                }
            };
            tokio::select! { _ = up => {}, _ = down => {} }
        })
    }
}

pub(crate) fn tcp_flow(
    carrier: Carrier, routing: Option<Arc<Routing>>,
    mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, src: SocketAddr, dst: SocketAddr,
) {
    tokio::spawn(async move {
        let Some(routing) = routing else { return carrier.tcp(stream, dst).await };
        let packages = routing.packages(true, src, dst);
        if dst.port() == 53 {
            while let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(60), stream.read_u16()).await {
                let mut query = vec![0; len.into()];
                if stream.read_exact(&mut query).await.is_err() { return }
                let Some(answer) = answer(&routing, &carrier, &query, true, src, dst, &packages).await else { return };
                if stream.write_u16(answer.len() as u16).await.is_err() || stream.write_all(&answer).await.is_err() { return }
            }
            return;
        }

        let (prefix, action) = routing.matcher.read_prefix(&mut stream, |data, done| {
            routing.flow(true, src, dst, &packages, data, done)
        }).await;
        let stream = jiyu_net::mhr::Rewind::new(prefix, stream);
        match action {
            Action::DirectFragment => Carrier::Fragment(routing.fragment.clone()).tcp(stream, routing.destination(dst)).await,
            Action::Direct => Carrier::Direct.tcp(stream, routing.destination(dst)).await,
            Action::Proxy => carrier.tcp(stream, routing.destination(dst)).await,
            _ => {}
        }
    });
}

pub(crate) fn udp_flow(carrier: Carrier, routing: Option<Arc<Routing>>, mut flow: UdpFlow) {
    tokio::spawn(async move {
        if let Some(routing) = routing {
            let (src, dst) = (flow.src, flow.dst);
            let packages = routing.packages(false, src, dst);
            if dst.port() == 53 {
                while let Ok(Some(query)) = tokio::time::timeout(Duration::from_secs(60), flow.datagrams.recv()).await {
                    if let Some(answer) = answer(&routing, &carrier, &query, false, src, dst, &packages).await
                        && !flow.send(&answer) { return }
                }
                return;
            }
            let Some(first) = flow.datagrams.peek().await else { return };
            match routing.flow(false, src, dst, &packages, first, true) {
                Action::Direct | Action::DirectFragment => {
                    flow.dst = routing.destination(dst);
                    return forward_udp(flow).await;
                }
                Action::Proxy => {
                    flow.dst = routing.destination(dst);
                    return carrier.udp(flow).await;
                }
                Action::Block => {
                    if let Some(first) = flow.datagrams.recv().await { flow.reject(&first); }
                    return;
                }
                Action::NeedData => return,
            }
        }
        carrier.udp(flow).await;
    });
}

/// A ping of an app's: by the rules through the connection, past it or refused.
pub(crate) fn ping(carrier: Carrier, routing: Option<Arc<Routing>>, packet: Vec<u8>, to_tun: mpsc::Sender<Vec<u8>>) {
    tokio::spawn(async move {
        let Some((from, asked, _)) = jiyu_net::packet::ping(&packet) else { return };
        let (asked, own) = (SocketAddr::new(asked.into(), 0), || ping::socket(true));
        let action = routing.as_ref().map_or(Action::Proxy, |r| r.ping((from, 0).into(), asked));
        let std::net::IpAddr::V4(to) = routing.as_ref().map_or(asked, |r| r.destination(asked)).ip() else { return };
        let answer = match (action, &carrier) {
            (Action::Direct | Action::DirectFragment, _) | (Action::Proxy, Carrier::Direct | Carrier::Fragment(_)) => ping::past(&packet, to, own()).await,
            (Action::Proxy, Carrier::Chain(chain)) => ping::through(&packet, to, &chain.now().exit, own).await,
            _ => ping::refused(&packet),
        };
        if let Some(answer) = answer {
            let _ = to_tun.send(answer).await;
        }
    });
}

async fn answer(routing: &Routing, carrier: &Carrier, query: &[u8], tcp: bool, src: SocketAddr, dst: SocketAddr, packages: &str) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(7),
        routing.ask(query, tcp, src, dst, packages, carrier.dns(routing, query))).await.ok().flatten()
        .or_else(|| jiyu_net::dns_message::servfail(query))
}

async fn forward_udp(flow: UdpFlow) {
    let bind = if flow.dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else { return };
    if socket.connect(flow.dst).await.is_err() { return }
    jiyu_net::tun::forward_udp(flow, socket).await;
}

pub(crate) async fn run(
    tun: Tun,
    mtu: u16,
    current: impl Fn() -> Carrier,
    routing: Option<Arc<Routing>>,
    ready: impl FnOnce(),
) -> Result<(), String> {
    let mut live = Live::new();
    ready();
    let packets = jiyu_net::stack::run(&tun, mtu,
        |stream, src, dst| tcp_flow(current(), routing.clone(), stream, src, dst),
        |flow| udp_flow(current(), routing.clone(), flow),
        |packet, to_tun| ping(current(), routing.clone(), packet, to_tun));
    let answers = async { loop { answer_live(live.asked().await, current(), &routing) } };
    tokio::select! {
        ended = packets => Err(match ended {
            Err(e) if e.kind() != std::io::ErrorKind::UnexpectedEof => "VPN read failed.".into(),
            _ => "VPN interface closed.".into(),
        }),
        () = answers => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles;
    use jiyu_net::packet;
    use std::os::fd::OwnedFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixDatagram};

    #[test]
    fn dns_inputs_match_desktop_and_reject_the_vpn_listener() {
        for value in ["1.1.1.1", "udp://1.1.1.1:5353", "tcp://1.1.1.1", "tls://one.one.one.one",
                      "https://1.1.1.1/dns-query", "quic://dns.test", "h3://dns.test/q", "local", "dhcp://"] {
            let settings = serde_json::json!({"remote-dns-address": value, "direct-dns-address": value});
            for client in crate::routing::dns_addresses(&settings).unwrap() {
                assert_eq!(*client.server(), dns::Server::parse(value).unwrap());
            }
        }
        for bad in ["tcp://", "ftp://1.1.1.1", "172.19.0.53", "udp://0.0.0.0", "127.0.0.1", "tls://1.1.1.1:0"] {
            assert!(crate::routing::dns_addresses(&serde_json::json!({"remote-dns-address":bad})).is_err());
        }
    }

    #[tokio::test]
    async fn the_app_asks_its_own_connection_until_it_ends() {
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", site.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = site.accept().await {
                let _ = tcp.read(&mut [0; 1024]).await;
                tcp.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            }
        });
        let (mut live, dial) = Live::pair();
        let settings = serde_json::json!({});
        let routing = Some(Arc::new(Routing::new(&settings, std::path::Path::new(".")).unwrap()));
        let connection = tokio::spawn(async move { loop { answer_live(live.asked().await, Carrier::Direct, &routing) } });
        let way = jiyu_net::fetch::Way::Live { dial: &dial, own: None, hello: jiyu_net::tls::hello("chrome") };
        let ask = || jiyu_net::fetch::get(&way, &url, &[], Duration::from_secs(5));
        assert_eq!(ask().await.unwrap().0, 204);
        connection.abort();
        assert!(connection.await.is_err());
        assert!(ask().await.unwrap_err().contains("not connected"));
    }

    #[tokio::test]
    async fn remote_dns_follows_the_replacement_tunnel() {
        let settings = serde_json::json!({"remote-dns-address":"tcp://192.0.2.1"});
        let routing = Routing::new(&settings, std::path::Path::new(".")).unwrap();
        let query = jiyu_net::ech::query("example.test", 1, 42);
        let client = "10.2.0.2".parse().unwrap();
        for _ in 0..2 {
            let (send, mut uplink) = mpsc::channel(8);
            let (_down, incoming) = mpsc::channel(8);
            let stack = Stack::new(&[(client, 32)], 1280, client, send, incoming);
            let carrier = Carrier::Tunnel(Arc::new(stack), mpsc::channel(1).0);
            tokio::select! {
                packet = uplink.recv() => {
                    let packet = packet.unwrap();
                    let ip = packet::parse(&packet).unwrap();
                    assert!(ip.syn && ip.flow.dst_port == 53);
                }
                _ = carrier.dns(&routing, &query) => panic!("no simulated DNS reply"),
                _ = tokio::time::sleep(Duration::from_secs(1)) => panic!("DNS used a stale tunnel"),
            }
        }
    }

    #[tokio::test]
    async fn remote_tcp_dns_is_framed_inside_the_proxy() {
        check_remote_dns(false).await;
    }

    #[tokio::test]
    async fn chain_carries_the_android_vpn_dns() {
        check_remote_dns(true).await;
    }

    /// The service's way to an imported config, with or without a chain.
    async fn start(tun: Tun, settings: &serde_json::Value, content: &str, routing: Option<Arc<Routing>>) -> tokio::task::JoinHandle<Result<(), String>> {
        use jiyu_net::chain::{Chain, Plan, active};
        let plan = if active(settings) { Plan::new(settings, content).unwrap() } else { Plan::single(settings, content) };
        let chain = Chain::open(&plan, dns::Ways::plain(), std::path::Path::new(""), jiyu_net::chain::quiet()).await.unwrap();
        tokio::spawn(run(tun, 1500, move || Carrier::Chain(chain.clone()), routing, || {}))
    }

    async fn check_remote_dns(chained: bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("trojan://password@{}?security=none", peer.local_addr().unwrap());
            let (_, entries) = profiles::import(url, "", "", serde_json::Value::Null, std::path::Path::new("")).await.unwrap();
            let content = profiles::single(&entries[0]);
            let mut settings = serde_json::json!({"remote-dns-address":"tcp://192.0.2.1:5353"});
            let routing = Arc::new(Routing::new(&settings, std::path::Path::new(".")).unwrap());
            let (app, tun) = UnixDatagram::pair().unwrap();
            let fd = OwnedFd::from(tun.into_std().unwrap());
            let tun = Tun::new(fd).unwrap();
            if chained {
                settings["chain-status"] = "unblocker".into();
                settings["unblocker"] = serde_json::json!({"mode":"fragment"});
            }
            let vpn = start(tun, &settings, &content, Some(routing)).await;
            let addr = "172.19.0.1".parse().unwrap();
            let listener = crate::routing::LISTENER.parse().unwrap();
            let q = jiyu_net::ech::query("a.test", 1, 1234);
            app.send(&packet::udp(addr, 4000, listener, 53, &q).unwrap()).await.unwrap();
            let (mut socket, _) = peer.accept().await.unwrap();
            let mut request = [0; 68];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[58..], b"\x01\x01\xc0\x00\x02\x01\x14\xe9\r\n");
            let mut query = vec![0; socket.read_u16().await.unwrap() as usize];
            socket.read_exact(&mut query).await.unwrap();
            assert_eq!(query[2..], q[2..]);
            let reply = jiyu_net::dns_message::fake_a(&query, "192.0.2.15".parse().unwrap()).unwrap();
            socket.write_u16(reply.len() as u16).await.unwrap();
            socket.write_all(&reply).await.unwrap();
            let mut buf = [0; 1500];
            let n = app.recv(&mut buf).await.unwrap();
            let response = packet::parse(&buf[..n]).unwrap();
            assert_eq!(response.payload[..2], q[..2]);
            assert_eq!(response.payload[2..], reply[2..]);
            vpn.abort();
        }).await.unwrap();
    }

    // Emulate Android's packet-oriented fd, with a second stack playing the
    // app and a loopback Trojan peer checking the actual wire requests.
    #[tokio::test]
    async fn tun_round_trip() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("trojan://password@{}?security=none", peer.local_addr().unwrap());
            let (_, entries) = profiles::import(url, "", "", serde_json::Value::Null, std::path::Path::new("")).await.unwrap();
            let content = profiles::single(&entries[0]);
            let (app, tun) = UnixDatagram::pair().unwrap();
            let fd = OwnedFd::from(tun.into_std().unwrap());
            let vpn = start(Tun::new(fd).unwrap(), &serde_json::json!({}), &content, None).await;
            let addr = "172.19.0.1".parse().unwrap();
            let to = "192.0.2.1:53".parse::<std::net::SocketAddr>().unwrap();
            let request = packet::udp(addr, 4000, to.ip(), to.port(), b"ask").unwrap();
            app.send(&request).await.unwrap();
            let (mut socket, _) = peer.accept().await.unwrap();
            let mut query = [0; 82];
            socket.read_exact(&mut query).await.unwrap();
            assert_eq!(query[58], 3);
            assert_eq!(&query[68..], b"\x01\xc0\x00\x02\x01\x00\x35\x00\x03\r\nask");
            socket.write_all(&query[68..]).await.unwrap();
            let mut buf = [0; 1500];
            let n = app.recv(&mut buf).await.unwrap();
            let reply = packet::parse(&buf[..n]).unwrap();
            assert_eq!((reply.flow.src, reply.flow.dst_port, reply.payload), (to.ip(), 4000, b"ask".as_slice()));

            // a proxy carries no ping, and says so
            app.send(&packet::icmp([172, 19, 0, 1].into(), [192, 0, 2, 1].into(), &[8, 0, 0, 0, 1, 2, 0, 1])).await.unwrap();
            let n = app.recv(&mut buf).await.unwrap();
            assert_eq!(packet::message(&buf[..n]).unwrap().2[..2], [3, packet::PROHIBITED]);

            let (send, mut packets) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
            let (inject, rx) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
            let stack = Stack::new(&[(addr, 30)], 1500, addr, send, rx);
            let pump = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(packet) = packets.recv() => { app.send(&packet).await.unwrap(); }
                        n = app.recv(&mut buf) => { inject.send(buf[..n.unwrap()].to_vec()).await.unwrap(); }
                    }
                }
            });
            let mut client = stack.connect(to).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let (mut socket, _) = peer.accept().await.unwrap();
            let mut request = [0; 72];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[58..], b"\x01\x01\xc0\x00\x02\x01\x00\x35\r\nping");
            socket.write_all(b"pong").await.unwrap();
            let mut response = [0; 4];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            pump.abort();
            vpn.abort();
        }).await.unwrap();
    }
}
