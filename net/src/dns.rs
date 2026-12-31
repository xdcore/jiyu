//! The user's DNS servers, each asked the way its address says, as the core's: UDP (an IP alone, or
//! udp://), TCP (tcp://), TLS (tls://), QUIC (quic://), HTTPS over HTTP/2 (https://) or HTTP/3 (h3://), or
//! the network's own server (local, dhcp://). One way only: never another beside it, never another server.

use crate::fragment::Tricks;
use crate::h3;
use crate::mhr::Dial;
use crate::tls::Hello;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::{OnceCell, oneshot};

/// How long a question may take
const ANSWER: Duration = Duration::from_secs(5);
/// After how much silence a question over UDP goes again: the least RFC 1035 (4.2.1) has, so three times at most. Some networks drop most
/// of those about some names, and soon let one through
pub(crate) const AGAIN: Duration = Duration::from_secs(2);
/// How long the user's servers have for a name before this system's is asked
const THEIRS: Duration = Duration::from_secs(4);
const DEFAULT: &str = "1.1.1.1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Udp,
    Tcp,
    Tls,
    Quic,
    /// the URL's path and query
    Https(String),
    Http3(String),
    /// the network's own server, over UDP
    Local,
}

/// A DNS server as the settings name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub kind: Kind,
    /// an address, or a name to look up first
    pub host: String,
    pub port: u16,
}

impl Server {
    /// "1.1.1.1", "udp://1.1.1.1:53", "tls://dns.google", "https://1.1.1.1/dns-query"...; empty: the
    /// default. The error starts with "DNS: ".
    pub fn parse(text: &str) -> Result<Server, String> {
        let text = if text.trim().is_empty() { DEFAULT } else { text.trim() };
        let bad = || format!("DNS: {text} is not a server's address (1.1.1.1, or with udp://, tcp://, tls://, quic://, https://, h3://; local)");
        if text == "local" || text.starts_with("dhcp://") {
            return Ok(Server { kind: Kind::Local, host: "local".into(), port: 53 });
        }
        let text = text.split('#').next().unwrap_or("");
        let (scheme, rest) = text.split_once("://").unwrap_or(("udp", text));
        let path = || {
            let at = rest.find(['/', '?']).map_or("", |i| &rest[i..]);
            let uri: http::Uri = format!("https://h{at}").parse().map_err(|_| bad())?;
            Ok::<_, String>(match uri.path_and_query().map_or("/", |p| p.as_str()) {
                "/" => "/dns-query".into(),
                p => p.to_string(),
            })
        };
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "udp" => Kind::Udp,
            "tcp" => Kind::Tcp,
            "tls" => Kind::Tls,
            "quic" => Kind::Quic,
            "https" => Kind::Https(path()?),
            "h3" => Kind::Http3(path()?),
            _ => return Err(bad()),
        };
        let at = rest.split(['/', '?']).next().unwrap_or("");
        let default_port = match kind {
            Kind::Https(_) | Kind::Http3(_) => 443,
            Kind::Tls | Kind::Quic => 853,
            _ => 53,
        };
        let (host, port) = if let Ok(ip) = at.trim_matches(['[', ']']).parse::<IpAddr>() {
            (ip.to_string(), default_port)
        } else if let Ok(a) = at.parse::<SocketAddr>() {
            (a.ip().to_string(), a.port())
        } else {
            match at.split_once(':') {
                Some((host, port)) => (host.into(), port.parse().map_err(|_| bad())?),
                None => (at.into(), default_port),
            }
        };
        if host.is_empty() || host.contains(|c: char| !c.is_ascii_alphanumeric() && !".-:".contains(c)) {
            return Err(bad());
        }
        Ok(Server { kind, host, port })
    }

    /// The settings' server under `key` ("remote-dns-address", "direct-dns-address").
    pub fn from_settings(s: &serde_json::Value, key: &str) -> Result<Server, String> {
        Server::parse(s[key].as_str().unwrap_or(""))
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match self.kind {
            Kind::Udp => "udp",
            Kind::Tcp => "tcp",
            Kind::Tls => "tls",
            Kind::Quic => "quic",
            Kind::Https(_) => "https",
            Kind::Http3(_) => "h3",
            Kind::Local => return f.write_str("the network's DNS"),
        };
        write!(f, "{scheme}://{}", self.host)
    }
}

/// A UDP socket, not connected, for questions to an address: past a tunnel, or an ordinary one.
pub type Udp = Arc<dyn Fn(SocketAddr) -> std::io::Result<UdpSocket> + Send + Sync>;

/// The sockets a server is asked with.
#[derive(Clone)]
pub struct Ways {
    pub udp: Udp,
    pub tcp: Dial,
}

impl Ways {
    /// Ordinary sockets.
    pub fn plain() -> Ways {
        Ways {
            udp: Arc::new(|to| {
                let any: SocketAddr = if to.is_ipv4() { (std::net::Ipv4Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
                let socket = std::net::UdpSocket::bind(any)?;
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket)
            }),
            tcp: crate::mhr::plain_dial(),
        }
    }
}

/// Settings > DNS > Hosts, this process's: the addresses the user gave some names, before any server is asked.
static HOSTS: Mutex<Vec<(String, IpAddr)>> = Mutex::new(Vec::new());

/// Settings > DNS > Sites by Remote DNS alone, a static too (relay::relay).
static REMOTE_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub(crate) fn remote_only() -> bool {
    REMOTE_ONLY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Takes the settings' switch for that, and their "hosts", pairs of a name (or *.name, for those under it) and an address; one that is no such pair is left out.
pub fn set(settings: &serde_json::Value) {
    *SERVERS.lock().unwrap() = if settings["remote-dns-address"].is_string() { settings.clone() } else { serde_json::Value::Null };
    REMOTE_ONLY.store(settings["remote-dns-only"] != false, std::sync::atomic::Ordering::Relaxed);
    let pair = |pair: &serde_json::Value| Some((pair[0].as_str()?.trim().trim_end_matches('.').to_ascii_lowercase(), pair[1].as_str()?.trim().parse().ok()?));
    *HOSTS.lock().unwrap() = settings["hosts"].as_array().into_iter().flatten().filter_map(pair).filter(|(name, _)| is_host(name)).collect();
}

/// Whether Hosts takes it for a name.
pub fn is_host(name: &str) -> bool {
    crate::spoof::is_domain(name.trim().strip_prefix("*.").unwrap_or(name))
}

/// The addresses `name` has in Hosts; None: it is not there. Its own row goes before the *. of those above it, the nearest of them first.
pub fn hosted(name: &str) -> Option<Vec<IpAddr>> {
    let hosts = HOSTS.lock().unwrap();
    if hosts.is_empty() {
        return None;
    }
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let above = name.match_indices('.').map(|(at, _)| format!("*{}", &name[at..]));
    std::iter::once(name.clone()).chain(above).map(|key| hosts.iter().filter(|h| h.0 == key).map(|h| h.1).collect::<Vec<_>>()).find(|ips| !ips.is_empty())
}

/// The answer to a question of a name in Hosts. A browser also asks for its HTTPS record, which has addresses too: it has none.
pub fn answered(query: &[u8]) -> Option<Vec<u8>> {
    use crate::dns_message::{TYPE_A, TYPE_AAAA, empty, question, with_addresses};
    let question = question(query)?;
    let mut ips = hosted(&question.name)?;
    match question.qtype {
        TYPE_A | TYPE_AAAA => {
            ips.retain(|ip| ip.is_ipv4() == (question.qtype == TYPE_A));
            with_addresses(query, &ips, 60)
        }
        64 | 65 => empty(query),
        _ => None,
    }
}

/// The settings with the user's two servers, a static too, for `system`.
static SERVERS: Mutex<serde_json::Value> = Mutex::new(serde_json::Value::Null);

/// A name's addresses for what has no servers at hand: by Hosts, else the user's servers, else this system's, which are the network's
/// own, may answer with a filter's, and get nothing out while the kill switch holds.
pub async fn system(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let settings = SERVERS.lock().unwrap().clone();
    // boxed: every connect has it within, and the engine's stack is no bigger for it
    Box::pin(found(&settings, host, port)).await
}

async fn found(settings: &serde_json::Value, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    // an address, or a name of this computer's, is no server's to know
    let theirs = hosted(host).is_none() && host.contains('.') && host.parse::<IpAddr>().is_err() && !settings.is_null();
    if theirs && let Ok([direct, remote]) = Client::both(settings, &Ways::plain())
        && let Ok(Ok(ips)) = tokio::time::timeout(THEIRS, lookup(&[remote, direct], host)).await
    {
        return Ok(ips.into_iter().map(|ip| (ip, port).into()).collect());
    }
    by_system(host, port).await
}

/// By Hosts, else by this system alone.
async fn by_system(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    match hosted(host) {
        Some(ips) => Ok(ips.into_iter().map(|ip| (ip, port).into()).collect()),
        None => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
    }
}

type Waiting = Arc<Mutex<Option<HashMap<u16, oneshot::Sender<Vec<u8>>>>>>;

/// A VPN carrier for encrypted DNS and TCP. QUIC uses a connected loopback
/// datagram pair so Quinn never opens a direct connection to the resolver.
pub trait Tunnel: Send + Sync {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream;
    fn datagrams(&self, to: SocketAddr, socket: UdpSocket) -> tokio::task::JoinHandle<()>;
}

/// Ends what it forwards for when dropped.
pub struct Forwarder(tokio::task::JoinHandle<()>);

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The connection the questions share, while it lasts.
enum Link {
    /// TCP, or TLS on it: the questions waiting, by the id theirs has on the connection; None once it ended
    Stream { write: WriteHalf<crate::v2ray::Stream>, waiting: Waiting, next: u16 },
    H2(hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>),
    /// DNS over QUIC, or HTTP/3 with its control stream (its end would be the connection's)
    Quic { conn: quinn::Connection, _endpoint: quinn::Endpoint, _control: Option<quinn::SendStream>, _forward: Option<Forwarder> },
}

pub struct Client {
    server: Server,
    ways: Ways,
    tunnel: Option<Arc<dyn Tunnel>>,
    /// TLS's hello, a browser's, and the TLS tricks' fragments (QUIC's has none)
    hello: &'static Hello,
    tricks: Tricks,
    /// what looks up a server given by name; None: the system's resolver
    by: Option<Arc<Client>>,
    at: OnceCell<SocketAddr>,
    link: tokio::sync::Mutex<Option<Link>>,
}

impl Client {
    pub fn new(server: Server, ways: Ways, hello: &'static Hello, tricks: Tricks, by: Option<Arc<Client>>) -> Arc<Client> {
        Arc::new(Client { server, ways, tunnel: None, hello, tricks, by, at: OnceCell::new(), link: Default::default() })
    }

    /// Reuse the resolver configuration with a carrier-specific connection.
    /// Plain UDP is handled by the carrier's existing datagram path.
    pub fn through(&self, tunnel: Arc<dyn Tunnel>) -> Arc<Client> {
        Arc::new(Client {
            server: self.server.clone(), ways: self.ways.clone(), tunnel: Some(tunnel),
            hello: self.hello, tricks: self.tricks.clone(), by: self.by.clone(),
            at: self.at.clone(), link: Default::default(),
        })
    }

    /// The settings' two servers, the direct one first, both over `ways`: the remote one's own name is
    /// asked of the direct one, the direct one's of the system.
    pub fn both(s: &serde_json::Value, ways: &Ways) -> Result<[Arc<Client>; 2], String> {
        let hello = crate::tls::hello(s["tls-fingerprint"].as_str().unwrap_or(""));
        let tricks = Tricks::from_settings(s, false)?;
        let direct = Client::new(Server::from_settings(s, "direct-dns-address")?, ways.clone(), hello, tricks.clone(), None);
        let remote = Client::new(Server::from_settings(s, "remote-dns-address")?, ways.clone(), hello, tricks, Some(direct.clone()));
        Ok([direct, remote])
    }

    /// Where a program that speaks UDP alone asks it: at the server's own address, or at a socket of ours that asks it its
    /// way, as long as the second lives.
    pub async fn over_udp_alone(self: &Arc<Self>) -> Result<(SocketAddr, Option<Forwarder>), String> {
        if matches!(self.server.kind, Kind::Local | Kind::Udp) {
            return Ok((self.at().await?, None));
        }
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?);
        let (at, client) = (socket.local_addr().map_err(|e| e.to_string())?, self.clone());
        let forwarded = tokio::spawn(async move {
            let mut query = [0; 4096];
            while let Ok((n, from)) = socket.recv_from(&mut query).await {
                let (client, socket, query) = (client.clone(), socket.clone(), query[..n].to_vec());
                tokio::spawn(async move {
                    if let Ok(answer) = client.ask(&query).await {
                        let _ = socket.send_to(&answer, from).await;
                    }
                });
            }
        });
        Ok((at, Some(Forwarder(forwarded))))
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    /// The server's address, looked up once when it has a name.
    pub async fn at(&self) -> Result<SocketAddr, String> {
        self.at
            .get_or_try_init(|| async {
                let (host, port) = (self.server.host.as_str(), self.server.port);
                if self.server.kind == Kind::Local {
                    return network_server().map(|ip| SocketAddr::new(ip, port)).ok_or_else(|| "DNS: the network gave no DNS server".into());
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Ok(SocketAddr::new(ip, port));
                }
                let found = match &self.by {
                    Some(by) => Box::pin(by.addresses(host)).await?.first().map(|ip| SocketAddr::new(*ip, port)),
                    None => by_system(host, port).await.map_err(|e| format!("DNS {host}: {e}"))?.into_iter().min_by_key(SocketAddr::is_ipv6),
                };
                found.ok_or_else(|| format!("DNS {host}: no address"))
            })
            .await
            .copied()
    }

    /// The answer to a DNS message, under its own id: Hosts', else the server's.
    pub async fn ask(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        match answered(query) {
            Some(answer) => Ok(answer),
            None => self.ask_server(query).await,
        }
    }

    /// What the server itself says.
    pub async fn ask_server(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        if query.len() < 12 {
            return Err("not a DNS question".into());
        }
        let asked = async {
            let to = self.at().await?;
            if matches!(self.server.kind, Kind::Udp | Kind::Local) {
                return self.over_udp(to, query).await;
            }
            let mut failed = String::new();
            // the link may have ended since the last question: once more on a new one
            for _ in 0..2 {
                match self.over_link(to, query).await {
                    Ok(mut answer) if answer.len() >= 12 => {
                        answer[..2].copy_from_slice(&query[..2]);
                        return Ok(answer);
                    }
                    Ok(_) => failed = "an answer cut short".into(),
                    Err(e) => failed = e,
                }
                *self.link.lock().await = None;
            }
            Err(format!("{}: {failed}", self.server))
        };
        match tokio::time::timeout(ANSWER, asked).await {
            Ok(answer) => answer,
            Err(_) => {
                // a link that does not answer is given up
                if let Ok(mut link) = self.link.try_lock() {
                    *link = None;
                }
                Err(format!("no answer from {}", self.server))
            }
        }
    }

    async fn over_udp(&self, to: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
        if self.tunnel.is_some() { return Err("UDP DNS requires the carrier datagram path".into()); }
        let failed = |e: std::io::Error| format!("{}: {e}", self.server);
        let socket = (self.ways.udp)(to).map_err(failed)?;
        let mut buf = vec![0u8; 65535];
        loop {
            socket.send_to(query, to).await.map_err(failed)?;
            let again = tokio::time::Instant::now() + AGAIN;
            while let Ok(came) = tokio::time::timeout_at(again, socket.recv_from(&mut buf)).await {
                let (n, from) = came.map_err(failed)?;
                // the answer to this question (its id), not a stray one
                if from == to && n >= 12 && buf[..2] == query[..2] {
                    return Ok(buf[..n].to_vec());
                }
            }
        }
    }

    /// Over the link, made when there is none; questions wait for each other's sending only.
    async fn over_link(&self, to: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
        let mut shared = self.link.lock().await;
        let ended = match shared.as_ref() {
            Some(Link::Stream { waiting, .. }) => waiting.lock().unwrap().is_none(),
            Some(Link::Quic { conn, .. }) => conn.close_reason().is_some(),
            Some(Link::H2(sender)) => sender.is_closed(),
            None => true,
        };
        if ended {
            *shared = Some(self.connect(to).await?);
        }
        match shared.as_mut().unwrap() {
            Link::Stream { write, waiting, next } => {
                *next = next.wrapping_add(1);
                let (answer, answered) = oneshot::channel();
                match waiting.lock().unwrap().as_mut() {
                    Some(w) => {
                        w.retain(|_, waits| !waits.is_closed());
                        w.insert(*next, answer);
                    }
                    None => return Err("the connection ended".into()),
                }
                // under an id of the connection's own: two apps may ask with the same
                let message = [&(query.len() as u16).to_be_bytes()[..], &next.to_be_bytes(), &query[2..]].concat();
                write.write_all(&message).await.map_err(|e| e.to_string())?;
                write.flush().await.map_err(|e| e.to_string())?;
                drop(shared);
                answered.await.map_err(|_| "the connection ended".into())
            }
            Link::H2(sender) => {
                let mut sender = sender.clone();
                drop(shared);
                let Kind::Https(path) = &self.server.kind else { unreachable!() };
                // id 0, so that the server's cache can answer (RFC 8484)
                let body = [&[0, 0], &query[2..]].concat();
                let request = http::Request::post(format!("https://{}{path}", self.authority()))
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                    .map_err(|e| e.to_string())?;
                let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
                if response.status() != 200 {
                    return Err(format!("HTTP {}", response.status().as_u16()));
                }
                let body = http_body_util::Limited::new(response.into_body(), 65535);
                http_body_util::BodyExt::collect(body).await.map(|b| b.to_bytes().to_vec()).map_err(|e| e.to_string())
            }
            Link::Quic { conn, .. } => {
                let conn = conn.clone();
                drop(shared);
                let (mut send, mut receive) = conn.open_bi().await.map_err(|e| e.to_string())?;
                // id 0: RFC 9250 wants it, RFC 8484 likes it
                let body = [&[0, 0], &query[2..]].concat();
                let Kind::Http3(path) = &self.server.kind else {
                    send.write_all(&[&(body.len() as u16).to_be_bytes()[..], &body].concat()).await.map_err(|e| e.to_string())?;
                    let _ = send.finish();
                    let answer = receive.read_to_end(2 + 65535).await.map_err(|e| e.to_string())?;
                    return Ok(answer.get(2..).unwrap_or_default().to_vec());
                };
                let (authority, length) = (self.authority(), body.len().to_string());
                let fields = h3::request(&[
                    (":method", "POST"),
                    (":scheme", "https"),
                    (":authority", &authority),
                    (":path", path),
                    ("content-type", "application/dns-message"),
                    ("accept", "application/dns-message"),
                    ("content-length", &length),
                ]);
                send.write_all(&[h3::frame(h3::HEADERS, &fields), h3::frame(h3::DATA, &body)].concat()).await.map_err(|e| e.to_string())?;
                let _ = send.finish();
                let response = receive.read_to_end(2 * 65535).await.map_err(|e| e.to_string())?;
                let (mut left, mut status, mut answer) = (&response[..], None, Vec::new());
                while let Some((kind, a)) = h3::read_varint(left) {
                    let cut = || "an answer cut short".to_string();
                    let (length, b) = h3::read_varint(&left[a..]).ok_or_else(cut)?;
                    let payload = left[a + b..].get(..length as usize).ok_or_else(cut)?;
                    match kind {
                        // an interim answer's headers, then the answer's; its trailers have no status
                        h3::HEADERS => status = h3::status(payload).or(status),
                        h3::DATA => answer.extend_from_slice(payload),
                        _ => {}
                    }
                    left = &left[a + b + length as usize..];
                }
                if status == Some(200) { Ok(answer) } else { Err(format!("HTTP {}", status.unwrap_or(0))) }
            }
        }
    }

    /// The server's name in HTTP, its port where it is not HTTPS's.
    fn authority(&self) -> String {
        let host = if self.server.host.contains(':') { format!("[{}]", self.server.host) } else { self.server.host.clone() };
        if self.server.port == 443 { host } else { format!("{host}:{}", self.server.port) }
    }

    async fn over_quic(&self, to: SocketAddr, http3: bool) -> Result<Link, String> {
        let ssl = crate::tls::quic_ssl_checked(&self.server.host, self.hello, if http3 { b"\x02h3" } else { b"\x03doq" }).map_err(|e| e.to_string())?;
        let (socket, to, forward) = if let Some(tunnel) = &self.tunnel {
            let client = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
            let relay = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
            let peer = relay.local_addr().map_err(|e| e.to_string())?;
            relay.connect(client.local_addr().map_err(|e| e.to_string())?).await.map_err(|e| e.to_string())?;
            (client, peer, Some(Forwarder(tunnel.datagrams(to, relay))))
        } else {
            ((self.ways.udp)(to).map_err(|e| e.to_string())?, to, None)
        };
        let socket = socket.into_std().map_err(|e| e.to_string())?;
        let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime)).map_err(|e| e.to_string())?;
        let config = quinn::ClientConfig::new(crate::quic::Client::new(ssl));
        // quinn wants a name; the hello's is the SSL's own
        let conn = endpoint.connect_with(config, to, "dns").map_err(|e| e.to_string())?.await.map_err(|e| format!("QUIC: {e}"))?;
        let control = if http3 {
            let mut control = conn.open_uni().await.map_err(|e| e.to_string())?;
            control.write_all(&[vec![0], h3::frame(h3::SETTINGS, &[])].concat()).await.map_err(|e| e.to_string())?;
            Some(control)
        } else {
            None
        };
        Ok(Link::Quic { conn, _endpoint: endpoint, _control: control, _forward: forward })
    }

    async fn secure(&self, tcp: crate::roam::Roaming) -> Result<crate::v2ray::Stream, String> {
        if self.server.kind == Kind::Tcp { return Ok(Box::new(tcp)); }
        let alpn: &[u8] = if self.server.kind == Kind::Tls { b"\x03dot" } else { b"\x02h2" };
        Ok(Box::new(crate::tls::connect_alpn(self.tricks.wrap(tcp), &self.server.host, self.hello, false, Some(alpn), None)
            .await.map_err(|e| e.to_string())?))
    }

    async fn connect(&self, to: SocketAddr) -> Result<Link, String> {
        if let Kind::Quic | Kind::Http3(_) = self.server.kind {
            return self.over_quic(to, self.server.kind != Kind::Quic).await;
        }
        let stream = match &self.tunnel {
            Some(tunnel) => self.secure(crate::roam::Roaming::near(tunnel.stream(to))).await?,
            None => self.secure((self.ways.tcp)(to).await.map_err(|e| e.to_string())?).await?,
        };
        if let Kind::Tcp | Kind::Tls = self.server.kind {
            let (mut read, write) = tokio::io::split(stream);
            let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
            let answers = waiting.clone();
            tokio::spawn(async move {
                while let Ok(size) = read.read_u16().await {
                    let mut answer = vec![0u8; size.into()];
                    if size < 12 || read.read_exact(&mut answer).await.is_err() {
                        break;
                    }
                    if let Some(waits) = answers.lock().unwrap().as_mut().and_then(|w| w.remove(&u16::from_be_bytes([answer[0], answer[1]]))) {
                        let _ = waits.send(answer);
                    }
                }
                // those still waiting hear of the end
                answers.lock().unwrap().take();
            });
            return Ok(Link::Stream { write, waiting, next: 0 });
        }
        let (sender, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), hyper_util::rt::TokioIo::new(stream)).await.map_err(|e| format!("HTTP/2: {e}"))?;
        tokio::spawn(conn);
        Ok(Link::H2(sender))
    }

    /// The IPv4 addresses of `name`.
    pub async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        let found = crate::ech::a_records(&self.ask(&crate::ech::query(name, 1, random_id())).await?).unwrap_or_default();
        if found.is_empty() { Err("the DNS gives no address".into()) } else { Ok(found) }
    }

    pub(crate) async fn addresses_v6(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        let answer = self.ask(&crate::ech::query(name, 28, random_id())).await?;
        let found = crate::ech::address_records(&answer, 28).unwrap_or_default();
        if found.is_empty() { Err("the DNS gives no IPv6 address".into()) } else { Ok(found) }
    }

    /// `name`'s ECH config, in its HTTPS record; None: there is none.
    pub async fn ech(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let answer = self.ask(&crate::ech::query(name, 65, random_id())).await?;
        match (crate::ech::from_answer(&answer), answer[3] & 15) {
            (None, code) if !matches!(code, 0 | 3) => Err(format!("{} refused the question (code {code})", self.server)),
            (found, _) => Ok(found),
        }
    }
}

/// The network's own DNS server: the first resolved has from the network (DHCP's), or the system's file.
/// Asked before a tunnel is up, as both name the tunnel's then.
// shortcut: a change of network while connected keeps the old one; look again on a network change if it matters
#[cfg(target_os = "android")]
static NETWORK_DNS: Mutex<Option<IpAddr>> = Mutex::new(None);

#[cfg(target_os = "android")]
pub fn set_network_dns(address: &str) {
    *NETWORK_DNS.lock().unwrap() = address.parse().ok();
}

#[cfg(target_os = "android")]
fn network_server() -> Option<IpAddr> {
    *NETWORK_DNS.lock().unwrap()
}

#[cfg(windows)]
fn network_server() -> Option<IpAddr> {
    crate::windows::name_server(&[IpAddr::from([172, 19, 0, 53])])
}

#[cfg(all(unix, not(target_os = "android")))]
fn network_server() -> Option<IpAddr> {
    ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"].iter().find_map(|file| name_server(&std::fs::read_to_string(file).ok()?))
}

#[cfg(any(test, all(unix, not(target_os = "android"))))]
fn name_server(resolv_conf: &str) -> Option<IpAddr> {
    // resolved's own stub, and a tunnel's, ask back here
    let ours = ["127.0.0.53", "127.0.0.54", "172.19.0.53"].map(|ip| ip.parse::<IpAddr>().unwrap());
    let servers = resolv_conf.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok());
    servers.into_iter().find(|ip| !ours.contains(ip))
}

fn random_id() -> u16 {
    let mut id = [0u8; 2];
    let _ = getrandom::fill(&mut id);
    u16::from_be_bytes(id)
}

/// `name`'s IPv4 addresses from the first of `servers` that has them; two that are the same are one.
pub async fn lookup(servers: &[Arc<Client>], name: &str) -> Result<Vec<IpAddr>, String> {
    let mut why = String::new();
    for (i, client) in servers.iter().enumerate() {
        if servers[..i].iter().any(|c| c.server == client.server) {
            continue;
        }
        match client.addresses(name).await {
            Ok(found) => return Ok(found),
            Err(e) => why = e,
        }
    }
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    struct LocalTunnel;
    impl Tunnel for LocalTunnel {
        fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
            let (client, mut relay) = tokio::io::duplex(65536);
            tokio::spawn(async move {
                let mut tcp = tokio::net::TcpStream::connect(to).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut relay, &mut tcp).await;
            });
            client
        }
        fn datagrams(&self, to: SocketAddr, relay: UdpSocket) -> tokio::task::JoinHandle<()> {
            tokio::spawn(async move {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                udp.connect(to).await.unwrap();
                let (mut up, mut down) = ([0; 4096], [0; 4096]);
                loop {
                    tokio::select! {
                        Ok(n) = relay.recv(&mut up) => { udp.send(&up[..n]).await.unwrap(); }
                        Ok(n) = udp.recv(&mut down) => { relay.send(&down[..n]).await.unwrap(); }
                    }
                }
            })
        }
    }

    #[test]
    fn the_address_says_the_way() {
        let s = |t: &str| Server::parse(t).map(|s| (s.kind, s.host, s.port));
        let ip = || "1.1.1.1".to_string();
        assert_eq!(s("1.1.1.1"), Ok((Kind::Udp, ip(), 53)));
        assert_eq!(s(""), Ok((Kind::Udp, ip(), 53)));
        assert_eq!(s(" udp://1.1.1.1:5353 "), Ok((Kind::Udp, ip(), 5353)));
        assert_eq!(s("udp://[2001:4860:4860::8888]:5353"), Ok((Kind::Udp, "2001:4860:4860::8888".into(), 5353)));
        assert_eq!(s("2001:4860:4860::8888"), Ok((Kind::Udp, "2001:4860:4860::8888".into(), 53)));
        assert_eq!(s("tcp://1.1.1.1"), Ok((Kind::Tcp, ip(), 53)));
        assert_eq!(s("https://1.1.1.1/dns-query"), Ok((Kind::Https("/dns-query".into()), ip(), 443)));
        assert_eq!(s("https://1.1.1.1"), Ok((Kind::Https("/dns-query".into()), ip(), 443)));
        assert_eq!(s("https://dns.test:8443/q?a=b"), Ok((Kind::Https("/q?a=b".into()), "dns.test".into(), 8443)));
        assert_eq!(s("tls://1.1.1.1"), Ok((Kind::Tls, ip(), 853)));
        assert_eq!(s("quic://dns.test"), Ok((Kind::Quic, "dns.test".into(), 853)));
        assert_eq!(s("h3://1.1.1.1"), Ok((Kind::Http3("/dns-query".into()), ip(), 443)));
        assert_eq!(s("https://1.1.1.1/dns-query#fragment=30"), s("https://1.1.1.1/dns-query"));
        assert_eq!(s("local").unwrap().0, Kind::Local);
        assert_eq!(s("dhcp://auto").unwrap().0, Kind::Local);
        for bad in ["ftp://1.1.1.1", "tcp://", "1.1.1.1:x", "a b"] {
            assert!(Server::parse(bad).is_err_and(|e| e.starts_with("DNS: ")), "{bad}");
        }
        assert_eq!(name_server("# x\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nsearch lan\n"), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(name_server("nameserver 127.0.0.53\n"), None);
    }

    /// The names of Hosts are asked of nobody: the server here is none.
    #[tokio::test]
    async fn hosts_go_before_every_server() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        set(&serde_json::json!({"hosts": [["Tube.hosts.test ", " 192.0.2.7"], ["tube.hosts.test", "2001:db8::7"], ["*.tube.hosts.test", "192.0.2.8"], ["*.hosts.test", "192.0.2.9"],
            ["six.hosts.test", "2001:db8::6"], ["bad", "192.0.2.1"], ["bad.hosts.example", "nonsense"], "nonsense", ["", ""]]}));
        assert_eq!(HOSTS.lock().unwrap().len(), 5);
        assert_eq!(hosted("TUBE.hosts.test."), Some(vec![ip("192.0.2.7"), ip("2001:db8::7")]));
        assert_eq!((hosted("a.b.tube.hosts.test"), hosted("x.hosts.test")), (Some(vec![ip("192.0.2.8")]), Some(vec![ip("192.0.2.9")])));
        assert_eq!((hosted("hosts.test"), hosted("nothosts.test"), hosted("bad.hosts.example")), (None, None, None));
        let nobody = client("tcp://127.0.0.1:1".into(), None);
        assert_eq!(nobody.addresses("tube.hosts.test").await, Ok(vec![ip("192.0.2.7")]));
        assert_eq!(nobody.addresses_v6("tube.hosts.test").await, Ok(vec![ip("2001:db8::7")]));
        assert!(nobody.addresses("six.hosts.test").await.is_err(), "no IPv4 is given: none is asked for");
        assert_eq!(nobody.ech("tube.hosts.test").await, Ok(None));
        assert_eq!(system("tube.hosts.test", 443).await.unwrap()[0], "192.0.2.7:443".parse().unwrap());
        let query = crate::ech::query("tube.hosts.test", 1, 0xabcd);
        assert_eq!(answered(&query).unwrap()[..2], query[..2]);
        assert!(answered(&crate::ech::query("tube.hosts.test", 16, 1)).is_none(), "TXT is the server's");
        assert!(nobody.ask_server(&query).await.is_err());
        // through a chain, which would leave a name to the proxy
        let plain = crate::chain::Hop::plain();
        assert_eq!(plain.resolve(&serde_json::Value::Null, "tube.hosts.test").await, Ok(ip("192.0.2.7")));
    }

    /// An answer of one A record.
    fn answer(q: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut m = q.to_vec();
        (m[2], m[7]) = (0x81, 1);
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend(ip);
        m
    }

    fn client(text: String, by: Option<Arc<Client>>) -> Arc<Client> {
        Client::new(Server::parse(&text).unwrap(), Ways::plain(), crate::tls::hello("chrome"), Tricks::default(), by)
    }

    /// A question goes once, where its answer is only late; an answer to another is not taken.
    #[tokio::test]
    async fn udp_asks_once() {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dns = client(format!("udp://{}", udp.local_addr().unwrap()), None);
        let server = udp.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let mut stray = answer(&buf[..n], [6, 6, 6, 6]);
            stray[0] ^= 1;
            server.send_to(&stray, from).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1200)).await;
            server.send_to(&answer(&buf[..n], [104, 18, 0, 1]), from).await.unwrap();
        });
        assert_eq!(dns.addresses("slow.test").await, Ok(vec!["104.18.0.1".parse().unwrap()]));
        assert!(udp.try_recv_from(&mut [0u8; 512]).is_err(), "asked again");
    }

    /// One that is lost goes again. And a name that is nobody's in particular to look up is asked of the user's servers, not of this
    /// system's.
    #[tokio::test]
    async fn a_lost_question_goes_again_to_the_users_servers() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap().to_string();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                if count.fetch_add(1, SeqCst) % 2 == 1 {
                    udp.send_to(&answer(&buf[..n], [104, 18, 0, 1]), from).await.unwrap();
                }
            }
        });
        assert_eq!(client(format!("udp://{at}"), None).addresses("lost.test").await, Ok(vec!["104.18.0.1".parse().unwrap()]));
        assert_eq!(asked.load(SeqCst), 2);
        let settings = serde_json::json!({"remote-dns-address": at, "direct-dns-address": at});
        assert_eq!(found(&settings, "only.theirs.test", 443).await.unwrap(), ["104.18.0.1:443".parse().unwrap()]);
        assert_eq!(asked.load(SeqCst), 4);
        // none of theirs: an address, and a name of this computer's
        for (name, is) in [("192.0.2.7", "192.0.2.7"), ("localhost", "127.0.0.1")] {
            assert!(found(&settings, name, 9).await.unwrap().iter().any(|a| a.ip().to_string() == is));
        }
        assert_eq!(asked.load(SeqCst), 4);
    }

    /// Questions at once on one connection, answered out of order; a new one after the server closed it.
    #[tokio::test]
    async fn tcp_shares_a_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = client(format!("tcp://{}", listener.local_addr().unwrap()), None);
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = connections.clone();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, SeqCst);
                let mut questions = Vec::new();
                for _ in 0..3 {
                    let Ok(size) = tcp.read_u16().await else { break };
                    let mut q = vec![0u8; size.into()];
                    tcp.read_exact(&mut q).await.unwrap();
                    questions.push(q);
                }
                // three, then the last first; the connection closes
                for q in questions.iter().rev() {
                    let m = answer(q, [q[13], 0, 0, 1]);
                    tcp.write_all(&[&(m.len() as u16).to_be_bytes()[..], &m].concat()).await.unwrap();
                }
            }
        });
        for round in 1..=2 {
            let (a, b, c) = tokio::join!(dns.addresses("a.test"), dns.addresses("b.test"), dns.addresses("c.test"));
            assert_eq!([a, b, c].map(|r| r.unwrap()[0].to_string()), ["97.0.0.1", "98.0.0.1", "99.0.0.1"]);
            assert_eq!(connections.load(SeqCst), round);
            // the end is seen before the next round
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // the question's own id comes back
        let question = crate::ech::query("a.test", 1, 0xabcd);
        let (one, _, _) = tokio::join!(dns.ask(&question), dns.addresses("b.test"), dns.addresses("c.test"));
        assert_eq!(one.unwrap()[..2], [0xab, 0xcd]);
    }

    fn authority(what: &str) -> (std::path::PathBuf, crate::mhr::Authority) {
        let dir = std::env::temp_dir().join(format!("jiyu-{what}-{}", std::process::id()));
        let ca = crate::mhr::Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap();
        crate::tls::trust_for_tests(btls::x509::X509::from_pem(&ca.pem()).unwrap());
        (dir, ca)
    }

    /// DNS over TLS: the certificate checked for the server's address, the questions on one connection.
    #[tokio::test]
    async fn tls_shares_a_connection() {
        let (dir, ca) = authority("dot");
        let acceptor = ca.acceptor("127.0.0.1", b"\x03dot").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = client(format!("tls://{}", listener.local_addr().unwrap()), None);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
            std::pin::Pin::new(&mut tls).accept().await.unwrap();
            while let Ok(size) = tls.read_u16().await {
                let mut q = vec![0u8; size.into()];
                tls.read_exact(&mut q).await.unwrap();
                let m = answer(&q, [104, 18, 0, 3]);
                tls.write_all(&[&(m.len() as u16).to_be_bytes()[..], &m].concat()).await.unwrap();
            }
        });
        let dns = dns.through(Arc::new(LocalTunnel));
        for _ in 0..2 {
            assert_eq!(dns.addresses("a.test").await, Ok(vec!["104.18.0.3".parse().unwrap()]));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// DNS over QUIC and over HTTP/3, against quinn with another TLS library: one connection each, a
    /// certificate of another name refused.
    #[allow(deprecated)]
    #[tokio::test]
    async fn quic_and_http3() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
        let (dir, ca) = authority("doq");
        let (cert, key) = ca.leaf_der("127.0.0.1").unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key)))
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec(), b"h3".to_vec()];
        let config = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let at = endpoint.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = connections.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    seen.fetch_add(1, SeqCst);
                    let data = conn.handshake_data().unwrap().downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
                    let http3 = data.protocol.as_deref() == Some(b"h3");
                    while let Ok((mut send, mut receive)) = conn.accept_bi().await {
                        let asked = receive.read_to_end(1000).await.unwrap();
                        let out = if http3 {
                            // HEADERS, then DATA
                            let (_, a) = h3::read_varint(&asked).unwrap();
                            let (n, b) = h3::read_varint(&asked[a..]).unwrap();
                            assert!(asked[a + b..][..n as usize].windows(2).any(|w| w == b"/q"));
                            let data = &asked[a + b + n as usize..];
                            let (kind, a) = h3::read_varint(data).unwrap();
                            let (_, b) = h3::read_varint(&data[a..]).unwrap();
                            assert_eq!(kind, h3::DATA);
                            [h3::frame(h3::HEADERS, &[0, 0, 0xd9]), h3::frame(h3::DATA, &answer(&data[a + b..], [104, 18, 0, 5]))].concat()
                        } else {
                            assert_eq!((usize::from(asked[1]), &asked[2..4]), (asked.len() - 2, &[0, 0][..]));
                            let m = answer(&asked[2..], [104, 18, 0, 4]);
                            [&(m.len() as u16).to_be_bytes()[..], &m].concat()
                        };
                        send.write_all(&out).await.unwrap();
                        send.finish().unwrap();
                    }
                });
            }
        });
        for (text, ip) in [(format!("quic://{at}"), "104.18.0.4"), (format!("h3://{at}/q"), "104.18.0.5")] {
            connections.store(0, SeqCst);
            let dns = client(text.clone(), None);
            let via = dns.through(Arc::new(LocalTunnel));
            assert_eq!(via.addresses("via.test").await.unwrap()[0].to_string(), ip);
            connections.store(0, SeqCst);
            let (a, b) = tokio::join!(dns.addresses("a.test"), dns.addresses("b.test"));
            assert_eq!((a, b), (Ok(vec![ip.parse().unwrap()]), Ok(vec![ip.parse().unwrap()])), "{text}");
            assert_eq!(dns.ask(&crate::ech::query("a.test", 1, 0xabcd)).await.unwrap()[..2], [0xab, 0xcd], "{text}");
            assert_eq!(connections.load(SeqCst), 1, "{text}");
        }
        // localhost is the same server by a name its certificate does not have
        let named = client(format!("quic://localhost:{}", at.port()), None);
        assert!(named.addresses("a.test").await.is_err_and(|e| !e.starts_with("no answer")));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Each way against the real 1.1.1.1 and others, for an address and for Cloudflare's ECH key: `cargo test -p jiyu-net
    /// every_way -- --ignored --nocapture`, `PAST_TUNNEL=1` past a running VPN
    #[tokio::test]
    #[ignore]
    async fn every_way_for_real() {
        let servers = ["1.1.1.1", "tcp://1.1.1.1", "tls://1.1.1.1", "https://1.1.1.1/dns-query", "h3://1.1.1.1/dns-query", "quic://dns.adguard-dns.com", "tls://dns.google", "local"];
        let ask = |text: &'static str| async move {
            let ways = if std::env::var_os("PAST_TUNNEL").is_some() { crate::argo::past_tunnel() } else { Ways::plain() };
            let made = |text: &str, by| Client::new(Server::parse(text).unwrap(), ways.clone(), crate::tls::hello("chrome"), Tricks::default(), by);
            let dns = made(text, Some(made("1.1.1.1", None)));
            let mut took = Vec::new();
            for _ in 0..3 {
                let start = std::time::Instant::now();
                took.push(dns.addresses("example.com").await.map(|_| start.elapsed().as_millis()));
            }
            println!("{text}: {took:?}, ECH {:?}", crate::ech::shared(&[dns]).await.map(|key| key.list().len()));
        };
        futures_util::future::join_all(servers.map(ask)).await;
    }

    /// DNS over HTTPS by the server's name, itself looked up by the other server: POSTs of one HTTP/2
    /// connection, the certificate checked.
    #[tokio::test]
    async fn https_by_name() {
        use http_body_util::{BodyExt, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        let (dir, ca) = authority("doh");
        let acceptor = ca.acceptor("dns.test", b"\x02h2").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = connections.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, SeqCst);
                let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                tokio::spawn(async move {
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    let service = hyper::service::service_fn(|r: http::Request<hyper::body::Incoming>| async move {
                        assert_eq!((r.method().as_str(), r.uri().path(), r.headers()["content-type"].to_str().unwrap()), ("POST", "/q", "application/dns-message"));
                        let q = r.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(q[..2], [0, 0], "id 0");
                        Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(bytes::Bytes::from(answer(&q, [104, 18, 0, 2])))))
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), service).await;
                });
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct = client(udp.local_addr().unwrap().to_string(), None);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&answer(&buf[..n], [127, 0, 0, 1]), from).await.unwrap();
            }
        });
        let dns = client(format!("https://dns.test:{port}/q"), Some(direct.clone()));
        for _ in 0..2 {
            assert_eq!(dns.addresses("a.test").await, Ok(vec!["104.18.0.2".parse().unwrap()]));
        }
        assert_eq!(dns.ask(&crate::ech::query("a.test", 1, 0xabcd)).await.unwrap()[..2], [0xab, 0xcd]);
        assert_eq!(connections.load(SeqCst), 1);
        assert_eq!(dns.through(Arc::new(LocalTunnel)).addresses("via.test").await.unwrap()[0].to_string(), "104.18.0.2");
        // a certificate of another name: no answer, not a question in the clear
        let other = client(format!("https://other.test:{port}/q"), Some(direct));
        assert!(other.addresses("a.test").await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
