//! Layer-4 proxies on the Rust engine: what Jiyu TUN takes of the apps' TCP and UDP, each connection
//! carried to its address by a config's VMess or Trojan, or Argo's VMess (signed in to here, its session
//! kept alive and signed out); the DNS rides on it too.

use super::plan::Proxy;
use jiyu_net::masque::Ech;
use jiyu_net::dns::{Client, Kind, Server, Ways};
use jiyu_net::argo::{self, Files, Reach, Refused, Session};
use jiyu_net::tun::UdpFlow;
use jiyu_net::relay::{self, Target};
use jiyu_net::v2ray::Outbound;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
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
}

impl Way {
    fn parts(&self) -> (&relay::Client, &Outbound) {
        match self {
            Way::Fixed(p) => (&p.0, &p.1),
            Way::Argo(s) => s.tunnel(),
        }
    }

    /// An error without Argo's server in it.
    fn hidden(&self, e: &std::io::Error) -> String {
        match self {
            Way::Fixed(_) => e.to_string(),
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
}

/// What an Argo sign-in of the service keeps in its folder.
fn files() -> Files {
    Files { list: crate::data_dir().join("argo_server_list"), warp: crate::data_dir().join("warp.json") }
}

impl Carrier {
    /// Argo signed in to, or a config's server looked up: with no TUN yet, nothing to undo when it fails.
    /// `ways`: past the tunnel, for what is looked up before it: of the remote DNS, as the core (the
    /// network's own may answer with a filter's), then of the direct one.
    pub async fn start(proxy: &Proxy, ways: Ways, remote: &Server, (hello, tricks): &(&'static jiyu_net::tls::Hello, jiyu_net::fragment::Tricks), direct_dns: &Arc<Client>, remote_dns: &Arc<Client>) -> Result<Arc<Carrier>, String> {
        let dial = ways.tcp.clone();
        let servers = [Client::new(remote.clone(), ways, hello, tricks.clone(), Some(direct_dns.clone())), direct_dns.clone()];
        let past = servers.clone();
        let lookup = move |name: String| -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
            let servers = servers.clone();
            Box::pin(async move { jiyu_net::dns::lookup(&servers, &name).await })
        };
        let reach = Reach { dial, lookup: Arc::new(lookup) };
        let (way, argo) = match proxy {
            Proxy::Argo(o) => (Way::Argo(argo::connect(o, &reach, &files()).await?), Some(o.clone())),
            Proxy::Fixed(v) => {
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
                (Way::Fixed(Arc::new((v.client.clone(), Outbound::new(addresses, tls, v.transport.clone(), reach.dial.clone())))), None)
            }
        };
        Ok(Arc::new(Carrier { way: RwLock::new(way), argo, reach, remote_dns: remote_dns.clone(), dns: Mutex::default() }))
    }

    pub fn name(&self) -> String {
        match &*self.way.read().unwrap() {
            Way::Fixed(p) => format!("{} over {}", p.0.name(), transport(&p.1)),
            Way::Argo(s) => format!("Argo over {}", if s.grpc() { "gRPC" } else { "WebSocket" }),
        }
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
        let (client, outbound) = way.parts();
        let idle = if flow.dst.port() == 53 { DNS_IDLE } else { UDP_IDLE };
        let carried = async { relay::relay_udp(client, outbound, flow, idle).await };
        carried.await.map_err(|e| way.hidden(&e))
    }

    /// A lookup of the remote DNS through the proxy, over a connection the lookups share.
    pub async fn resolve(self: &Arc<Self>, query: &[u8]) -> Option<Vec<u8>> {
        // one over TCP or HTTPS has such a connection itself, and the TUN takes it as an app's
        if self.remote_dns.server().kind != Kind::Udp {
            return self.remote_dns.ask(query).await.ok();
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
        let Ok(upstream) = outbound.open().await else { return };
        let Ok((mut send, mut receive)) = client.connect(upstream, &Target::Ip(server), true) else { return };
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
        if let Way::Argo(session) = self.way() {
            let _ = session.say("disconnect", GOODBYE).await;
        }
    }
}

fn transport(outbound: &Outbound) -> String {
    use jiyu_net::v2ray::Transport;
    let over = match outbound.transport {
        Transport::Tcp => "TCP",
        Transport::WebSocket { .. } => "WebSocket",
        Transport::HttpUpgrade { .. } => "HTTPUpgrade",
        Transport::Grpc { .. } => "gRPC",
    };
    match &outbound.tls {
        Some(tls) => format!("{over} in TLS ({})", tls.hello.name),
        None => over.into(),
    }
}
