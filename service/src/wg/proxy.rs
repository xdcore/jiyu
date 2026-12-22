//! Layer-4 proxies on the Rust engine: what Jiyu TUN takes of the apps' TCP and UDP, each connection
//! carried to its address by a config's VMess, Trojan or VLESS, or Argo's VMess (signed in to here, its session
//! kept alive and signed out); the DNS rides on it too.

use super::plan::{Fixed, Proxy};
use jiyu_net::masque::Ech;
use jiyu_net::dns::{Client, Kind, Server, Ways};
use jiyu_net::argo::{self, Files, Reach, Refused, Session};
use jiyu_net::tun::UdpFlow;
use jiyu_net::relay::{self, Target};
use jiyu_net::v2ray::Outbound;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// A quiet UDP flow's end (sing-box's UDP timeouts are 5 minutes, 10 s for DNS)
const UDP_IDLE: Duration = Duration::from_secs(120);
const DNS_IDLE: Duration = Duration::from_secs(10);
/// The goodbye's time at a disconnect
const GOODBYE: Duration = Duration::from_secs(3);

/// The proxy the tunnel's connections go through now.
#[derive(Clone)]
enum Way {
    Fixed(Arc<(relay::Client, Outbound)>),
    Argo(Arc<Session>),
    Chain(Arc<jiyu_net::chain::Chain>),
}

impl Way {
    fn parts(&self) -> (&relay::Client, &Outbound) {
        match self {
            Way::Fixed(p) => (&p.0, &p.1),
            Way::Argo(s) => s.tunnel(),
            Way::Chain(_) => unreachable!("chains dispatch through their exit"),
        }
    }

    /// An error without Argo's server in it.
    fn hidden(&self, e: &std::io::Error) -> String {
        match self {
            Way::Fixed(_) | Way::Chain(_) => e.to_string(),
            Way::Argo(s) => s.hidden(&e.to_string()),
        }
    }
}

type Query = (Vec<u8>, oneshot::Sender<Vec<u8>>);

pub struct Carrier {
    way: RwLock<Way>,
    argo: Option<argo::Options>,
    reach: Reach,
    /// the user's remote DNS, through the tunnel
    remote_dns: Arc<Client>,
    /// the lookups' connection to the remote DNS, through the proxy, while there is one
    dns: Mutex<Option<mpsc::UnboundedSender<Query>>>,
    routed_dns: OnceLock<Arc<Client>>,
}

/// What an Argo sign-in of the service keeps in its folder.
fn files() -> Files {
    Files { list: crate::data_dir().join("argo_server_list"), warp: crate::data_dir().join("warp.json") }
}

/// Psiphon's program, its sockets past the tunnel.
fn module() -> jiyu_net::go::Module {
    jiyu_net::go::Module { program: crate::psiphon_path(), data: crate::data_dir(), past: Some((super::net::MARK, super::tunnel::past())) }
}

/// The delay of what a connect with these settings would run, or of Argo's public server `server`.
pub async fn delay(settings: &str, config: &str, server: &str) -> Result<std::time::Duration, String> {
    let s: serde_json::Value = serde_json::from_str(settings).map_err(|e| e.to_string())?;
    if server.is_empty() {
        return jiyu_net::url_test::delay(&s, config, &crate::data_dir(), Some(module().psiphon(&s))).await;
    }
    let (reach, remote) = (Reach::over(&s, super::tunnel::past()), argo::Remote::parse(s["argo"]["config"].as_str().unwrap_or(""))?);
    argo::delay(&argo::Options::from_settings(&s)?, &reach, &remote, server, s["connection-test-url"].as_str().unwrap_or("")).await
}

impl Carrier {
    /// Argo signed in to, or a config's server looked up: with no TUN yet, nothing to undo when it fails.
    /// `ways`: past the tunnel, for what is looked up before it: of the remote DNS, as the core (the
    /// network's own may answer with a filter's), then of the direct one.
    pub async fn start(proxy: &Proxy, ways: Ways, remote: &Server, (hello, tricks): &(&'static jiyu_net::tls::Hello, jiyu_net::fragment::Tricks), direct_dns: &Arc<Client>, remote_dns: &Arc<Client>) -> Result<Arc<Carrier>, String> {
        let (dial, udp) = (ways.tcp.clone(), ways.udp.clone());
        let servers = [Client::new(remote.clone(), ways.clone(), hello, tricks.clone(), Some(direct_dns.clone())), direct_dns.clone()];
        let past = servers.clone();
        let lookup = move |name: String| -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
            let servers = servers.clone();
            Box::pin(async move { jiyu_net::dns::lookup(&servers, &name).await })
        };
        let reach = Reach { dial, lookup: Arc::new(lookup) };
        let (way, argo) = match proxy {
            Proxy::Fragment(tricks) => (Way::Chain(jiyu_net::chain::Chain::fragment(ways, tricks.clone())), None),
            Proxy::Chain(plan) => {
                let factory = module().psiphon(&plan.settings);
                let chain = jiyu_net::chain::Chain::open(plan, ways, &crate::data_dir(), Some(factory)).await?;
                if chain.exit.tcp_only() && matches!(remote.kind, Kind::Quic | Kind::Http3(_)) {
                    return Err("This exit carries TCP only: choose TCP, TLS or HTTPS for Remote DNS".into());
                }
                (Way::Chain(chain), None)
            }
            Proxy::Argo(o) => (Way::Argo(argo::connect(o, &reach, &files()).await?), Some(o.clone())),
            Proxy::Fixed(v) => {
                let way = async |v: &Fixed| -> Result<Outbound, String> {
                    let mut tls = v.tls.clone();
                    match (&v.ech, &mut tls) {
                        (Ech::Off, _) | (_, None) => {}
                        (Ech::Config(list), Some(tls)) => tls.ech = Some(list.clone()),
                        (Ech::Lookup(name), Some(tls)) => tls.ech = Some(past[0].ech(name).await?),
                    }
                    let ips = match v.server.parse::<IpAddr>() {
                        Ok(ip) => vec![ip],
                        Err(_) => (reach.lookup)(v.server.clone()).await?,
                    };
                    let addresses = ips.into_iter().map(|ip| SocketAddr::new(ip, v.port)).collect();
                    let mut way = Outbound::new(addresses, tls, v.transport.clone(), reach.dial.clone());
                    way.udp = udp.clone();
                    Ok(way)
                };
                let mut main = way(v).await?;
                if let Some(download) = &v.download {
                    main.download = Some(Box::new(way(download).await?));
                }
                (Way::Fixed(Arc::new((v.client.clone(), main))), None)
            }
        };
        Ok(Arc::new(Carrier { way: RwLock::new(way), argo, reach, remote_dns: remote_dns.clone(), dns: Mutex::default(), routed_dns: OnceLock::new() }))
    }

    pub fn name(&self) -> String {
        match &*self.way.read().unwrap() {
            Way::Chain(_) => "a chain".into(),
            Way::Fixed(p) => format!("{} over {}", p.0.name(), transport(&p.1)),
            Way::Argo(s) => format!("Argo over {}", if s.grpc() { "gRPC" } else { "WebSocket" }),
        }
    }

    pub fn chain_dial(&self) -> Option<jiyu_net::mhr::Dial> {
        if let Way::Chain(chain) = self.way() { Some(chain.exit.dial()) } else { None }
    }

    fn way(&self) -> Way {
        self.way.read().unwrap().clone()
    }

    /// An app's connection, carried to the address it asked for.
    pub async fn tcp<S>(&self, stream: S, to: SocketAddr) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let way = self.way();
        if let Way::Chain(c) = &way { return c.exit.tcp(stream, to).await.map_err(|e| e.to_string()); }
        let (client, outbound) = way.parts();
        let carried = async { relay::relay(client, outbound, &Target::Ip(to), stream).await };
        match carried.await {
            // an app that closes or resets its connection is no failure of the tunnel
            Err(e) if !matches!(e.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof) => Err(way.hidden(&e)),
            _ => Ok(()),
        }
    }

    pub async fn udp(&self, flow: UdpFlow) -> Result<(), String> {
        let way = self.way();
        if let Way::Chain(c) = &way { return c.exit.udp(flow).await.map_err(|e| e.to_string()); }
        let (client, outbound) = way.parts();
        let idle = if flow.dst.port() == 53 { DNS_IDLE } else { UDP_IDLE };
        let carried = async { relay::relay_udp(client, outbound, flow, idle).await };
        carried.await.map_err(|e| way.hidden(&e))
    }

    pub async fn datagrams(self: &Arc<Self>, to: SocketAddr) -> std::io::Result<jiyu_net::inbound::Datagrams> {
        if let Way::Chain(chain) = self.way() && chain.exit.tcp_only() {
            return Err(std::io::Error::other("This carrier supports TCP only"));
        }
        jiyu_net::inbound::Datagrams::through(&CarrierDns(Arc::downgrade(self)), to).await
    }

    /// A lookup of the remote DNS through the proxy, over a connection the lookups share.
    pub async fn resolve(self: &Arc<Self>, query: &[u8]) -> Option<Vec<u8>> {
        if !matches!(self.remote_dns.server().kind, Kind::Udp | Kind::Local) {
            let client = self.routed_dns.get_or_init(|| self.remote_dns.through(Arc::new(CarrierDns(Arc::downgrade(self)))));
            return client.ask(query).await.ok();
        }
        if let Way::Chain(chain) = self.way() {
            let to = self.remote_dns.at().await.ok()?;
            return tokio::time::timeout(Duration::from_secs(5), chain.exit.dns(to, query)).await.ok().flatten();
        }
        for _ in 0..2 {
            let (answer, answered) = oneshot::channel();
            {
                let mut link = self.dns.lock().unwrap();
                let mut question = Some((query.to_vec(), answer));
                if let Some(running) = link.as_ref()
                    && let Err(mpsc::error::SendError(back)) = running.send(question.take().unwrap())
                {
                    question = Some(back);
                }
                if let Some(question) = question {
                    let (queries, asked) = mpsc::unbounded_channel();
                    let _ = queries.send(question);
                    let carrier = self.clone();
                    tokio::spawn(async move { carrier.dns_link(asked).await });
                    *link = Some(queries);
                }
            }
            match tokio::time::timeout(Duration::from_secs(5), answered).await {
                Ok(Ok(answer)) => return Some(answer),
                // the link ended under it: a new one
                Ok(Err(_)) => {}
                // a link that does not answer is given up
                Err(_) => *self.dns.lock().unwrap() = None,
            }
        }
        None
    }

    /// The lookups' connection, until it breaks or none came for a while.
    async fn dns_link(&self, mut asked: mpsc::UnboundedReceiver<Query>) {
        let way = self.way();
        let (client, outbound) = way.parts();
        let Ok(server) = self.remote_dns.at().await else { return };
        let Ok((mut send, mut receive)) = client.open(outbound, &Target::Ip(server), true).await else { return };
        // each under an id of the link's own, as two apps may ask with the same
        let pending: Mutex<HashMap<u16, ([u8; 2], oneshot::Sender<Vec<u8>>)>> = Mutex::default();
        let up = async {
            let mut id = 0u16;
            while let Ok(Some((mut query, answer))) = tokio::time::timeout(UDP_IDLE, asked.recv()).await {
                id = id.wrapping_add(1);
                {
                    let mut pending = pending.lock().unwrap();
                    pending.retain(|_, p| !p.1.is_closed());
                    pending.insert(id, ([query[0], query[1]], answer));
                }
                query[..2].copy_from_slice(&id.to_be_bytes());
                if send.send(&query).await.is_err() {
                    return;
                }
            }
        };
        let down = async {
            while let Ok(answer) = receive.receive().await {
                if answer.len() < 12 {
                    return;
                }
                if let Some((id, waiting)) = pending.lock().unwrap().remove(&u16::from_be_bytes([answer[0], answer[1]])) {
                    let mut answer = answer.to_vec();
                    answer[..2].copy_from_slice(&id);
                    let _ = waiting.send(answer);
                }
            }
        };
        tokio::select! { _ = up => {}, _ = down => {} }
    }

    /// Keeps Argo's session (hcore argoKeepAlive): told in use a minute after the connect and then every
    /// 15. One accepted before and now refused, or unanswered three times a minute apart, is over: a new
    /// sign-in takes its place under the running tunnel.
    pub async fn keep(self: Arc<Self>, say: impl Fn(i32, String)) {
        let Some(options) = &self.argo else { return };
        let (minute, quarter) = (Duration::from_secs(60), Duration::from_secs(15 * 60));
        let (mut accepted, mut refreshed, mut failures, mut wait) = (false, false, 0, minute);
        loop {
            tokio::time::sleep(wait).await;
            let Way::Argo(session) = self.way() else { return };
            let refused = match session.say("keepalive", minute).await {
                Ok(()) => {
                    (accepted, failures, wait) = (true, 0, quarter);
                    if !std::mem::replace(&mut refreshed, true) {
                        argo::refresh(options, &files()).await;
                    }
                    continue;
                }
                Err(e) => {
                    say(3, format!("Argo: {e}"));
                    e == Refused::Session
                }
            };
            failures += 1;
            if failures < 3 && !refused {
                wait = minute;
                continue;
            }
            (failures, wait) = (0, quarter);
            if !accepted {
                continue;
            }
            match argo::connect(options, &self.reach, &files()).await {
                Ok(session) => {
                    *self.way.write().unwrap() = Way::Argo(session);
                    *self.dns.lock().unwrap() = None;
                    (accepted, wait) = (false, minute);
                    say(2, "Argo: the session was over; signed in again".into());
                }
                Err(e) => {
                    wait = minute;
                    say(3, e);
                }
            }
        }
    }

    /// Argo's goodbye, through the tunnel before it closes.
    pub async fn goodbye(&self) {
        if let Way::Chain(c) = self.way() { c.goodbye().await; }
        if let Way::Argo(session) = self.way() {
            let _ = session.say("disconnect", GOODBYE).await;
        }
    }
}

struct CarrierDns(Weak<Carrier>);

impl jiyu_net::dns::Tunnel for CarrierDns {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
        let (client, other) = tokio::io::duplex(64 * 1024);
        if let Some(carrier) = self.0.upgrade() {
            tokio::spawn(async move { let _ = carrier.tcp(other, to).await; });
        }
        client
    }

    fn datagrams(&self, to: SocketAddr, socket: tokio::net::UdpSocket) -> tokio::task::JoinHandle<()> {
        let carrier = self.0.upgrade();
        tokio::spawn(async move {
            let Some(carrier) = carrier else { return };
            let way = carrier.way();
            if let Way::Chain(chain) = &way {
                return chain.exit.carry(to, socket).await;
            }
            let (client, outbound) = way.parts();
            let Ok((mut send, mut receive)) = client.open(outbound, &Target::Ip(to), true).await else { return };
            let up = async {
                let mut data = vec![0; 65535];
                while let Ok(n) = socket.recv(&mut data).await {
                    if send.send(&data[..n]).await.is_err() { break }
                }
            };
            let down = async {
                while let Ok(data) = receive.receive().await {
                    if data.is_empty() || socket.send(&data).await.is_err() { break }
                }
            };
            tokio::select! { _ = up => {}, _ = down => {} }
        })
    }
}

fn transport(outbound: &Outbound) -> String {
    use jiyu_net::v2ray::Transport;
    let over = match outbound.transport {
        Transport::Tcp => "TCP",
        Transport::Http { .. } => "TCP with an HTTP header",
        Transport::Xhttp(_) => "XHTTP",
        Transport::WebSocket { .. } => "WebSocket",
        Transport::HttpUpgrade { .. } => "HTTPUpgrade",
        Transport::Grpc { .. } => "gRPC",
        Transport::Kcp(_) => "mKCP",
        Transport::Dnstt(_) => "a DNS tunnel",
    };
    match &outbound.tls {
        Some(tls) => format!("{over} in {} ({})", if tls.reality.is_some() { "REALITY" } else { "TLS" }, tls.hello.name),
        None => over.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::adminbgservice::AdminBgStartRequest;
    use jiyu_net::relay::relay;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Each server of $CONFIG (own.rs's links_for_the_engine writes it), as a connect has it: a web request, a
    /// question over UDP, a download. `cargo test -p jiyu-service live -- --ignored --nocapture`; with DEVICE (the
    /// network's, wlan0) past a VPN that runs, as a connect goes.
    /// Servers are told by their place in the list alone; the times are to the first byte.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn live() {
        let config: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(std::env::var("CONFIG").unwrap()).unwrap()).unwrap();
        // ONLY=1,4: these alone, one after the other
        let only: Option<Vec<usize>> = std::env::var("ONLY").ok().map(|o| o.split(',').map(|n| n.parse().unwrap()).collect());
        let few = Arc::new(tokio::sync::Semaphore::new(if only.is_some() { 1 } else { 5 }));
        let device = std::env::var("DEVICE").ok();
        let ways = match device {
            None => Ways::plain(),
            Some(device) => {
                let (tcp, udp) = (device.clone(), device);
                Ways {
                    tcp: Arc::new(move |to| {
                        let device = tcp.clone();
                        Box::pin(async move {
                            let socket = tokio::net::TcpSocket::new_v4()?;
                            socket.bind_device(Some(device.as_bytes()))?;
                            let tcp = tokio::time::timeout(Duration::from_secs(8), socket.connect(to)).await.map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
                            let _ = tcp.set_nodelay(true);
                            Ok(tcp)
                        })
                    }),
                    udp: Arc::new(move |_| {
                        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
                        socket.set_nonblocking(true)?;
                        let socket = tokio::net::UdpSocket::from_std(socket)?;
                        socket.bind_device(Some(udp.as_bytes()))?;
                        Ok(socket)
                    }),
                }
            }
        };
        let each = config["outbounds"].as_array().unwrap().iter().cloned().enumerate().filter(|(i, _)| only.as_ref().is_none_or(|o| o.contains(&(i + 1)))).map(|(i, o)| {
            let (few, ways) = (few.clone(), ways.clone());
            (i, tokio::spawn(async move {
                let _turn = few.acquire().await.unwrap();
                let settings = serde_json::json!({"enable-tun": true, "chain-status": "off", "tls-fingerprint": "chrome"});
                let start = AdminBgStartRequest { settings_json: settings.to_string(), config_content: serde_json::json!({"outbounds": [o]}).to_string(), ..Default::default() };
                let plan = super::super::plan::plan(&start)?;
                let dns = Client::new(Server::parse("udp://1.1.1.1")?, ways.clone(), plan.dns_tls.0, Default::default(), None);
                let carrier = Carrier::start(plan.proxy.as_ref().unwrap(), ways, &plan.remote_dns, &plan.dns_tls, &dns, &dns).await?;
                let way = carrier.way();
                let (client, outbound) = way.parts();
                let get = async |host: &str, path: &str, most: usize| -> Result<(usize, u128, u128), String> {
                    let (mut app, ours) = tokio::io::duplex(1 << 16);
                    let (begin, target) = (std::time::Instant::now(), Target::Name(host.into(), 80));
                    let ask = async {
                        app.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
                        let (mut all, mut buf, mut first) = (0, vec![0; 1 << 16], 0);
                        while all < most {
                            match app.read(&mut buf).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    if all == 0 {
                                        first = begin.elapsed().as_millis();
                                    }
                                    all += n;
                                }
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                        Ok((all, first, begin.elapsed().as_millis()))
                    };
                    let carried = async {
                        relay(client, outbound, &target, ours).await.map_err(|e| e.to_string())?;
                        std::future::pending().await
                    };
                    tokio::time::timeout(Duration::from_secs(25), async { tokio::select! { r = ask => r, r = carried => r } }).await.map_err(|_| "no answer in 25 s".to_string())?
                };
                let web = get("www.gstatic.com", "/generate_204", usize::MAX).await;
                if web.as_ref().is_err() || web.as_ref().is_ok_and(|w| w.0 == 0) {
                    return Err(format!("{}: {}", carrier.name(), web.err().unwrap_or("nothing came".into())));
                }
                let again = get("www.gstatic.com", "/generate_204", usize::MAX).await.map(|w| w.1);
                let udp = async {
                    let (mut send, mut receive) = client.open(outbound, &Target::Ip("1.1.1.1:53".parse().unwrap()), true).await.map_err(|e| e.to_string())?;
                    send.send(&jiyu_net::ech::query("example.com", 1, 7)).await.map_err(|e| e.to_string())?;
                    receive.receive().await.map(<[u8]>::len).map_err(|e| e.to_string())
                };
                let udp = tokio::time::timeout(Duration::from_secs(10), udp).await.unwrap_or(Err("no answer".into()));
                let down = get("cachefly.cachefly.net", "/10mb.test", 10_000_000).await;
                let down = match down {
                    Ok((n, _, ms)) if n > 1_000_000 => format!("{:.1} MB/s", n as f64 / 1000.0 / ms as f64),
                    other => format!("{other:?}"),
                };
                Ok::<_, String>(format!("{}: {} ms, then {again:?} ms; UDP {udp:?} bytes; down {down}", carrier.name(), web?.1))
            }))
        }).collect::<Vec<_>>();
        let mut fine = 0;
        for (i, done) in each {
            let done = done.await.unwrap();
            fine += usize::from(done.is_ok());
            println!("{:>2} {done:?}", i + 1);
        }
        println!("{fine} of them carry");
    }
}
