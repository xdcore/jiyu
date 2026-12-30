//! Psiphon: SSH to one of its servers, hidden in one of several ways, TCP only. Which server, way and edge of a CDN gets
//! through a network shows only by trying: many are tried at once, and the first that carries is kept until it ends.

mod conduit;
mod edges;
mod entry;
mod meek;
mod tactics;
mod udp;

pub(crate) use edges::public;
pub use edges::{CDNS, Cdn, scan};
pub use entry::{LIST_URL, PROTOCOLS, REGIONS, Server, called, country, read_servers, server_entries, server_runs};

use crate::chain::Hop;
use crate::fragment::Tricks;
use crate::front::{Http, Net};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::quic_way::{self, Obfs};
use crate::relay::{Opening, Protocol, Target};
use crate::ssh::{self, Keep, Mux, Turns};
use crate::tls::Hello;
use crate::v2ray::{Batched, Outbound, Stream, Tls, Transport};
use crate::{dns, shadowsocks};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use ring::{hkdf, hmac};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::time::Instant;

/// How many servers are tried at once at most, how long after one the next begins, and how long one may take: a filter
/// that drops a connection's packets says nothing of it
const AT_ONCE: usize = 40;
const EACH: Duration = Duration::from_millis(100);
const ONE: Duration = Duration::from_secs(15);
/// A hello that a filter drops is never answered
const HELLO: Duration = Duration::from_secs(4);
/// So many in a row at most that only closed the connection, of the first through a hop: it is the hop that closes their port
const SHUT: usize = 12;
/// Before all of them are tried again
const AGAIN: Duration = Duration::from_secs(5);
/// What the servers' own addresses have before the CDN's edges, which carry less, are tried beside them
const HEAD_START: Duration = Duration::from_secs(2);
/// And before volunteers' devices are, which are few for many and slower to come by; how many are asked for at once, how
/// long after one the next, and how long one may take
const LATER_START: Duration = Duration::from_secs(3);
const VOLUNTEERS: usize = 3;
const NEXT: Duration = Duration::from_millis(1500);
const VOLUNTEER: Duration = Duration::from_secs(75);
/// How long a connect waits for the first tunnel, less than the apps do for the connect, and the test of one server
const FIRST: Duration = Duration::from_secs(55);
const TEST: Duration = Duration::from_secs(30);
/// And how long an app's connection waits for the next
const TUNNEL: Duration = Duration::from_secs(180);
/// How long a tunnel may not answer: through meek an answer waits for the next request, and a request for a connection
const ANSWER: Duration = Duration::from_secs(8);
const MEEK_ANSWER: Duration = Duration::from_secs(40);
/// The list as it was when Jiyu was built, the file of the servers that other servers told of, and that of what worked
const BUILT_IN: &[u8] = include_bytes!("psiphon/server_list");
const LEARNED: &str = "servers";
const TACTICS: &str = "tactics.json";
const WORKED: &str = "worked.json";
/// What the servers ask of a client that is nobody's in particular
const NOBODY: &str = "FFFFFFFFFFFFFFFF";
/// The ways to a server's own address, those that carry the most first, and those through a CDN's edges
const STRAIGHT: [&str; 9] = [
    "OSSH", "QUIC-OSSH", "TLS-OSSH", "SHADOWSOCKS-OSSH", "SSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "UNFRONTED-MEEK-OSSH", CONJURE,
];
const FRONTED: [&str; 6] = [
    "FRONTED-MEEK-CDN-OSSH", "FRONTED-MEEK-CDN-QUIC-OSSH", "FRONTED-MEEK-CDN-HTTP-OSSH", "FRONTED-MEEK-OSSH", "FRONTED-MEEK-QUIC-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
];

/// And those over a volunteer's device (Conduit)
const CONDUIT: [&str; 2] = ["INPROXY-WEBRTC-OSSH", "INPROXY-WEBRTC-SSH"];

/// And one through addresses that are nobody's, only where Psiphon has it tried or the user wants it
const CONJURE: &str = "CONJURE-OSSH";

/// What this system is to its servers.
fn platform() -> &'static str {
    if cfg!(target_os = "android") { "Android" } else if cfg!(windows) { "Windows" } else { "Linux" }
}

/// The servers of the list built in.
pub fn built_in() -> Vec<Server> {
    read_servers(BUILT_IN).unwrap_or_default()
}

/// Whether a filter sees a name of the user's choice by this protocol ("": any of them): in a hello, in the open request of Meek straight to a
/// server, or on the way to Conduit's broker. By HTTP through a CDN it is the one the CDN knows the server by, and QUIC's hello is hidden.
pub fn takes_name(protocol: &str) -> bool {
    protocol.is_empty() || protocol == "TLS-OSSH" || CONDUIT.contains(&protocol) || protocol.contains("MEEK") && !(protocol.starts_with("FRONTED") && protocol.contains("HTTP-"))
}

/// The ports that servers have for a protocol, each with how many do, the most first; none for one that all have at the same.
pub fn ports(protocol: &str) -> &'static [(u16, usize)] {
    static ALL: std::sync::OnceLock<Vec<(&str, Vec<(u16, usize)>)>> = std::sync::OnceLock::new();
    // Auto: the list is not read for nothing
    if protocol.is_empty() {
        return &[];
    }
    let all = ALL.get_or_init(|| {
        let servers = built_in();
        let of = |protocol: &'static str| {
            let mut count = HashMap::new();
            servers.iter().filter_map(|s| s.port_of(protocol)).for_each(|port| *count.entry(port).or_default() += 1);
            let mut ports: Vec<(u16, usize)> = count.into_iter().collect();
            ports.sort_by_key(|&(port, n)| (std::cmp::Reverse(n), port));
            (protocol, ports)
        };
        STRAIGHT.map(of).into_iter().filter(|(_, ports)| ports.len() > 1).collect()
    });
    all.iter().find(|(name, _)| *name == protocol).map_or(&[], |(_, ports)| ports)
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// 32 bytes of a key of Psiphon's lists.
fn derived(secret: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(secret.as_bytes()).expand(&[], Length(32)).and_then(|k| k.fill(&mut key)).expect("a short key");
    key
}

/// The random of a ClientHello that a server with `key` takes for its own client's; it passes every other on to another
/// site. `timed`: of these minutes alone.
pub(crate) fn passthrough(key: &str, timed: bool) -> [u8; 32] {
    let mut salt = b"passthrough-obfuscation-key".to_vec();
    if timed {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        salt.extend(((now + 600) / 1200).to_le_bytes());
    }
    let mut random = [0; 32];
    random[..16].copy_from_slice(&random_bytes(16));
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &derived(key, &salt)), &random[..16]);
    random[16..].copy_from_slice(&tag.as_ref()[..16]);
    random
}

/// Settings > Psiphon, and what the TLS of every protocol is made with.
struct Options {
    /// "": any
    region: String,
    protocol: String,
    /// the servers' that are tried, of a protocol that has several; 0: any
    port: u16,
    server: String,
    /// the list the app got
    list: Vec<u8>,
    /// the one CDN it goes through, and nothing else; None: any, and its servers themselves
    cdn: Option<&'static Cdn>,
    choice: edges::Choice,
    hello: &'static Hello,
    tricks: Tricks,
}

impl Options {
    fn from_settings(s: &Value, region: Option<&str>) -> Result<Options, String> {
        use base64::Engine;
        let p = &s["unblocker"]["psiphon"];
        let text = |key: &str| p[key].as_str().unwrap_or_default().trim().to_string();
        let region = region.filter(|r| !r.is_empty()).map_or_else(|| text("region"), String::from);
        // one it no longer has is any
        let protocol = Some(text("protocol")).filter(|p| PROTOCOLS.contains(&p.as_str())).unwrap_or_default();
        let cdn = CDNS.iter().find(|c| c.name == text("cdn"));
        if let Some(cdn) = cdn && !protocol.is_empty() && !FRONTED.contains(&protocol.as_str()) {
            return Err(format!("{} goes through no CDN, and Settings > Psiphon says {} alone: set one of the two to Auto", called(&protocol), cdn.name));
        }
        let mut choice = edges::Choice::new(&text("edges"), &text("server-names"))?;
        if let Some(cdn) = cdn {
            choice.only(cdn);
        }
        Ok(Options {
            region: if region == "AUTO" { String::new() } else { region },
            protocol,
            cdn,
            port: p["port"].as_u64().and_then(|port| port.try_into().ok()).unwrap_or(0),
            server: text("server"),
            list: base64::engine::general_purpose::STANDARD.decode(text("server-list")).unwrap_or_default(),
            choice,
            hello: crate::tls::hello(s["tls-fingerprint"].as_str().unwrap_or("")),
            tricks: Tricks::from_settings(s, false)?.uncounted(),
        })
    }
}

/// How its servers are reached, a folder for what is learned of them, and who is told of it.
pub struct Place {
    pub hop: Hop,
    pub servers: [Arc<dns::Client>; 2],
    /// None: a test, of which nothing is, and which tries each server's own ways once
    pub data: Option<PathBuf>,
    /// it goes through another tunnel, which has gone round the filter already
    pub nested: bool,
    pub log: crate::chain::Log,
}

/// Something to try.
#[derive(Clone)]
struct Way {
    server: Arc<Server>,
    protocol: &'static str,
    /// of the CDN in front of it, and the name the hello has
    edge: Option<(IpAddr, String)>,
}

impl std::fmt::Display for Way {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.edge {
            None => write!(f, "{} {}", self.protocol, self.server.ip),
            Some((ip, name)) => write!(f, "{} {ip} {name}", self.protocol),
        }
    }
}

/// A tunnel that is there, and what its server says to a new client.
struct Found {
    way: Way,
    mux: Arc<Mux>,
    says: Value,
}

/// What a search is made with.
struct Finder {
    place: Place,
    options: Options,
    /// how many did not come up since one did, and why the last did not
    failed: Mutex<(usize, String)>,
    /// connections that only said that an edge is there, for what is tried with it first
    open: Mutex<HashMap<SocketAddr, crate::roam::Roaming>>,
    tactics: Mutex<tactics::Tactics>,
    /// edges that led somewhere, each with the name it did under; and connections to Conduit's brokers, by the broker's key
    edges: Mutex<VecDeque<(IpAddr, String)>>,
    posts: Mutex<HashMap<String, (Http, String)>>,
    /// between two addresses that are new to this network, whoever looks for them; and the look for a broker's
    pace: tokio::sync::Mutex<tokio::time::Interval>,
    looking: tokio::sync::Mutex<()>,
    /// a tunnel came up once
    came: std::sync::atomic::AtomicBool,
}

impl Finder {
    fn new(place: Place, options: Options) -> Finder {
        let mut pace = tokio::time::interval(edges::PACE);
        // never a burst for the time that nothing was looked for
        pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Finder { place, options, failed: Mutex::default(), open: Mutex::default(), tactics: Mutex::default(), edges: Mutex::default(), posts: Mutex::default(), pace: pace.into(), looking: Default::default(), came: Default::default() }
    }

    /// Takes note of what did not come up.
    fn count(&self, what: &dyn std::fmt::Display, e: &io::Error) {
        let mut failed = self.failed.lock().unwrap();
        let why = if e.kind() == io::ErrorKind::TimedOut { "no answer".to_string() } else { e.to_string() };
        *failed = (failed.0 + 1, format!("{what}: {why}"));
        (self.place.log)(0, format!("Psiphon: {}", failed.1));
    }

    /// Every connection of the apps' is a channel of the one that is made here.
    fn dial(&self) -> crate::mhr::Dial {
        crate::roam::little_waits(self.place.hop.dial())
    }

    fn outbound(&self, address: SocketAddr, tls: Option<Tls>) -> Outbound {
        let mut way = Outbound::new(vec![address], tls, Transport::Tcp, self.dial());
        way.chain = Some(self.place.hop.clone());
        way
    }

    /// A name for a server that has none to tell: the user's, or any.
    fn name(&self) -> String {
        let names = &self.options.choice.names;
        if !names.is_empty() {
            return names[crate::sealed::between(0, names.len() as u32) as usize].clone();
        }
        if let Some(name) = self.tactics.lock().unwrap().name() {
            return name;
        }
        let letters = random_bytes(crate::sealed::between(6, 13) as usize);
        let name: String = letters.iter().map(|b| char::from(b'a' + b % 26)).collect();
        format!("www.{name}.com")
    }

    fn quic_tls(name: &str, hello: &'static Hello) -> Tls {
        Tls { server_name: name.into(), insecure: true, hello, tricks: Tricks::default(), ech: None, reality: None, pins: vec![] }
    }

    /// TLS to `address` as the settings' browser makes it, whosever the certificate is: SSH's key tells the server. And
    /// whether it is for HTTP/2.
    async fn tls(&self, address: SocketAddr, name: &str, secret: Option<(&str, bool)>) -> io::Result<(Stream, bool)> {
        let tls = crate::spoof::again(|| async {
            let there = self.open.lock().unwrap().remove(&address);
            let tcp = match there { Some(tcp) => tcp, None => (self.dial())(address).await? }.roams();
            let mut ssl = crate::tls::unverified_ssl(name, self.options.hello)?;
            if let Some((key, timed)) = secret {
                crate::tls::set_random(&mut ssl, &passthrough(key, timed));
            }
            let made = async {
                let mut tls = crate::tls::TlsStream::new(ssl, Batched::new(self.options.tricks.begin(tcp, self.options.hello).await?)).map_err(other)?;
                Pin::new(&mut tls).connect().await.map_err(other)?;
                Ok(tls)
            };
            tokio::time::timeout(HELLO, made).await.map_err(|_| other("TLS: the hello is not answered"))?.map_err(|e: io::Error| other(format!("TLS: {e}")))
        }).await?;
        let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
        Ok((Box::new(tls), h2))
    }

    /// The connection SSH goes over.
    async fn carrier(self: &Arc<Self>, way: &Way, turns: &Option<Arc<Turns>>) -> io::Result<Stream> {
        let s = &way.server;
        let ip: IpAddr = s.ip.parse().map_err(other)?;
        let at = |port: Option<u16>| port.map(|port| SocketAddr::new(ip, port)).ok_or_else(|| other("the server says no port for it"));
        match way.protocol {
            "SSH" => self.outbound(at(s.port("sshport"))?, None).open().await,
            "OSSH" => self.outbound(at(s.port("sshobfuscatedport"))?, None).open().await,
            "TLS-OSSH" => {
                let port = s.port("tlsosshport").or(s.port("meekserverport"));
                Ok(self.tls(at(port)?, &self.name(), Some((s.text("meekobfuscatedkey"), true))).await?.0)
            }
            CONJURE => {
                let net = Net { hop: self.place.hop.clone(), servers: self.place.servers.clone(), hello: self.options.hello, tricks: self.options.tricks.clone() };
                crate::conjure::dial(&net, &crate::conjure::registrar(), &at(s.port("sshobfuscatedconjureport"))?.to_string()).await
            }
            "SHADOWSOCKS-OSSH" => {
                let io = self.outbound(at(s.port("sshshadowsocksport"))?, None).open().await?;
                Ok(Box::new(shadowsocks::bare(io, s.text("sshshadowsockskey")).map_err(other)?))
            }
            "QUIC-OSSH" => {
                let key = s.text("sshobfuscatedkey");
                let quic = quic_way::Way {
                    alpn: b"\x02h3".into(),
                    named: true,
                    obfs: Obfs::Psiphon(derived(key, b"quic-obfuscation-key")),
                    passthrough: Some(key.into()),
                    longest: Some(1439),
                    ..Default::default()
                };
                // a hello of one packet: nobody sees whose it is
                let tls = Self::quic_tls(&self.name(), crate::tls::hello("hellofirefox_120"));
                let made = quic.connect(&self.outbound(at(s.port("sshobfuscatedquicport"))?, Some(tls)), Arc::new(quinn::congestion::BbrConfig::default())).await?;
                Ok(Box::new(quic_way::Session::new(made, |_| None).stream().await?))
            }
            _ => self.meek(way, turns.clone().unwrap_or_default()).await,
        }
    }

    async fn meek(self: &Arc<Self>, way: &Way, turns: Arc<Turns>) -> io::Result<Stream> {
        let (s, protocol) = (&way.server, way.protocol.replacen("-CDN", "", 1));
        let plain = protocol.contains("HTTP-") || protocol == "UNFRONTED-MEEK-OSSH";
        // of a server with no CDN it is what a filter sees: in the hello, or in the request itself
        let (at, name) = match &way.edge {
            Some((ip, name)) => (SocketAddr::new(*ip, if plain { 80 } else { 443 }), name.clone()),
            None => {
                let at = SocketAddr::new(s.ip.parse().map_err(other)?, s.port("meekserverport").ok_or_else(|| other("the server says no port for it"))?);
                // a proxy's server may go by the name in an open request instead of the address, and no filter sees it there
                (at, if plain && self.place.nested { s.ip.clone() } else { self.name() })
            }
        };
        let host = s.hosts().first().map(ToString::to_string).filter(|_| way.edge.is_some());
        let config = meek::Config {
            host: host.unwrap_or_else(|| name.clone()),
            key: s.text("meekobfuscatedkey").into(),
            public: s.text("meekcookieencryptionpublickey").into(),
            protocol: protocol.clone(),
            // the server reads requests in the open with something that waits for more once it has several
            pipelined: way.edge.is_none() && !plain,
        };
        let timed = !s.has(&format!("{}-PASSTHROUGH", protocol.trim_end_matches("-OSSH")));
        let (finder, server, fronted) = (self.clone(), s.clone(), way.edge.is_some());
        let reach = move || -> Pin<Box<dyn Future<Output = io::Result<meek::Wire>> + Send>> {
            let (finder, server, name, protocol) = (finder.clone(), server.clone(), name.clone(), protocol.clone());
            Box::pin(async move {
                if protocol.contains("QUIC") {
                    let made = finder.outbound(at, Some(Self::quic_tls(&name, finder.options.hello)));
                    let (conn, _control) = tokio::time::timeout(HELLO, made.quic()).await??;
                    return Ok(meek::Wire::H3 { conn, _control });
                }
                let (io, h2) = if plain {
                    (finder.outbound(at, None).open().await?, false)
                } else {
                    finder.tls(at, &name, Some((server.text("meekobfuscatedkey"), timed)).filter(|_| !fronted)).await?
                };
                meek::Wire::new(io, h2).await
            })
        };
        meek::connect(config, Box::new(reach), turns).await
    }

    /// SSH over `way`, signed in to and greeted, and what the server says of itself.
    async fn connect(self: &Arc<Self>, way: &Way) -> io::Result<(Arc<Mux>, Value)> {
        use base64::Engine;
        let s = &way.server;
        let host_key = base64::engine::general_purpose::STANDARD.decode(s.text("sshhostkey")).map_err(|_| other("the server's key"))?;
        // where nothing is around SSH, the cipher that hides its packets' lengths
        let bare = matches!(way.protocol, "SSH" | "OSSH");
        let ciphers = if bare { ["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"] } else { ["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com"] };
        let session: String = random_bytes(16).iter().map(|b| format!("{b:02x}")).collect();
        let options = ssh::Options {
            user: s.text("sshusername").into(),
            password: Some(json!({"SessionId": session, "SshPassword": s.text("sshpassword")}).to_string()),
            key: None,
            host_keys: vec![host_key],
            version: "SSH-2.0-Go".into(),
            payload: String::new(),
            host_key_algorithms: ["rsa-sha2-256", "rsa-sha2-512"].map(String::from).into(),
            ciphers: ciphers.iter().chain(&["aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"]).map(|c| c.to_string()).collect(),
            macs: vec![],
            kex: vec![],
            udp: false,
            hidden: way.protocol.ends_with("OSSH").then(|| s.text("sshobfuscatedkey").into()),
        };
        let mut about = json!({
            "client_session_id": session, "server_secret": s.text("webserversecret"), "propagation_channel_id": NOBODY, "sponsor_id": NOBODY,
            "client_version": "1", "client_platform": platform(), "relay_protocol": way.protocol.replacen("-CDN", "", 1),
            "stored_tactics_tag": self.tactics.lock().unwrap().tag, "speed_test_samples": [],
        });
        let turns = way.protocol.contains("MEEK").then(Arc::<Turns>::default);
        let (io, volunteer) = if CONDUIT.contains(&way.protocol) {
            let (io, volunteer) = self.volunteer(s, way.protocol).await?;
            conduit::tell(&mut about, &volunteer);
            (io, Some(volunteer))
        } else {
            (self.carrier(way, &turns).await?, None)
        };
        let answer = if turns.is_some() { MEEK_ANSWER } else if volunteer.is_some() { ANSWER * 2 } else { ANSWER };
        let keep = Keep::psiphon(answer, turns, volunteer.map(|v| v.relay));
        let (mux, answer) = Mux::connect(io, &options, keep, "psiphon-handshake", about.to_string().as_bytes()).await?;
        let answer = answer.ok_or_else(|| other("the server refuses the handshake"))?;
        let says: Value = serde_json::from_slice(&answer).unwrap_or_default();
        let new = self.tactics.lock().unwrap().with(&says["tactics_payload"]);
        if let Some(new) = new {
            self.write(TACTICS, new.to_json().to_string());
            *self.tactics.lock().unwrap() = new;
        }
        Ok((mux, says))
    }

    /// The servers there are for the settings' region or server; why there are none.
    fn known(&self) -> Result<Vec<Arc<Server>>, String> {
        let o = &self.options;
        let learned = self.read(LEARNED);
        // the app's list may be older than the one built in
        let lists = [&o.list[..], BUILT_IN].map(|list| read_servers(list).unwrap_or_default());
        let port = if ports(&o.protocol).is_empty() { 0 } else { o.port };
        let there = |s: &Server| (o.region.is_empty() || s.region == o.region) && (port == 0 || s.port_of(&o.protocol) == Some(port));
        let wanted = |s: &Server| if o.server.is_empty() { there(s) } else { s.ip == o.server };
        let mut seen = HashSet::new();
        let all = [server_entries(&learned)].into_iter().chain(lists).flatten();
        let servers: Vec<_> = all.filter(|s| wanted(s) && s.runs(&o.protocol) && seen.insert(s.ip.clone())).map(Arc::new).collect();
        if servers.is_empty() {
            let place = match (&o.server[..], &o.region[..]) { ("", "") => String::new(), ("", region) => format!(" in {}", country(region)), (server, _) => format!(" at {server}") };
            let port = if port > 0 && o.server.is_empty() { format!(" on port {port}") } else { String::new() };
            return Err(format!("no server{place} that runs {}{port}", if o.protocol.is_empty() { "a protocol known here" } else { &o.protocol }));
        }
        Ok(servers)
    }

    /// Every server there is, whatever the settings want.
    fn known_any(&self) -> Vec<Arc<Server>> {
        let lists = [&self.options.list[..], BUILT_IN].map(|list| read_servers(list).unwrap_or_default());
        lists.into_iter().flatten().map(Arc::new).collect()
    }

    fn read(&self, file: &str) -> String {
        self.place.data.as_ref().and_then(|d| std::fs::read_to_string(d.join(file)).ok()).unwrap_or_default()
    }

    /// A file that is lost costs a search from nothing.
    fn write(&self, file: &str, content: String) {
        let Some(folder) = &self.place.data else { return };
        let new = folder.join(format!(".{file}"));
        let _ = std::fs::create_dir_all(folder).and_then(|()| std::fs::write(&new, content)).and_then(|()| std::fs::rename(&new, folder.join(file)));
    }

    /// What worked before with one of `servers` and `protocols`, the last first.
    fn kept(&self, servers: &[Arc<Server>], protocols: &[&'static str]) -> Vec<Way> {
        let all: Vec<[String; 4]> = serde_json::from_str(&self.read(WORKED)).unwrap_or_default();
        let way = |[ip, protocol, edge, name]: [String; 4]| {
            let server = servers.iter().find(|s| s.ip == ip)?.clone();
            let edge = if edge.is_empty() { None } else { Some((edge.parse().ok()?, name)) };
            Some(Way { server, protocol: protocols.iter().find(|p| **p == protocol)?, edge })
        };
        all.into_iter().filter_map(way).collect()
    }

    /// Keeps what worked, and the servers it told of.
    fn keep(&self, found: &Found) {
        let (edge, name) = found.way.edge.as_ref().map(|(ip, name)| (ip.to_string(), name.clone())).unwrap_or_default();
        let this = [found.way.server.ip.clone(), found.way.protocol.into(), edge, name];
        let mut all: Vec<[String; 4]> = serde_json::from_str(&self.read(WORKED)).unwrap_or_default();
        all.retain(|w| w[..3] != this[..3]);
        all.insert(0, this);
        all.truncate(12);
        self.write(WORKED, json!(all).to_string());
        let told: Vec<&str> = found.says["encoded_server_list"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !told.is_empty() {
            let (before, mut seen) = (self.read(LEARNED), HashSet::new());
            let lines = told.into_iter().chain(before.lines()).filter(|l| Server::read(l).is_some_and(|s| seen.insert(s.ip))).take(300);
            self.write(LEARNED, lines.collect::<Vec<_>>().join("\n"));
        }
    }

    /// The first tunnel that comes up of all the ways there are.
    async fn search(self: &Arc<Self>) -> Result<Found, String> {
        let (o, servers) = (&self.options, self.known()?);
        let tactics = self.tactics.lock().unwrap().clone();
        let takes = |p: &&'static str| (o.protocol == *p || o.protocol.is_empty() && tactics.takes(p)) && servers.iter().any(|s| s.runs(p)) && !(p.contains("QUIC") && self.place.hop.tcp_only());
        let any = o.cdn.is_none();
        let straight: Vec<_> = STRAIGHT.into_iter().filter(takes).filter(|_| any).collect();
        // of the CDN's with any protocol: the scanner's, which finds what the servers' own entries name as well
        let fronted: Vec<_> = FRONTED.into_iter().filter(takes).filter(|p| !o.protocol.is_empty() || !(any && self.place.nested) && p.contains("-CDN")).collect();
        let behind: Vec<_> = servers.iter().filter(|s| o.cdn.is_none_or(|cdn| s.cdn().name == cdn.name)).filter(|s| fronted.iter().any(|p| s.runs(p))).cloned().collect();
        if let Some(cdn) = o.cdn && behind.is_empty() {
            return Err(format!("no server behind {} for this now: get the server list again, or set the CDN to Auto", cdn.name));
        }
        let volunteers: Vec<_> = CONDUIT.into_iter().filter(takes).filter(|_| any).filter(|_| !self.place.nested || !o.protocol.is_empty() && !self.place.hop.tcp_only()).collect();
        let reached: Vec<_> = servers.iter().filter(|s| s.signed.is_some() && volunteers.iter().any(|p| s.runs(p))).cloned().collect();
        let all = [&straight[..], &fronted, &volunteers].concat();
        let kept = self.kept(&servers, &all);
        // the brokers are looked for behind that CDN
        kept.iter().filter(|w| w.server.cdn().name == CDNS[0].name).filter_map(|w| w.edge.clone()).for_each(|edge| self.edges.lock().unwrap().push_back(edge));
        // what worked last has no other before it
        let last = kept.first();
        let edges_first = straight.is_empty() || last.is_some_and(|w| w.edge.is_some());
        let volunteers_first = straight.is_empty() && fronted.is_empty() || last.is_some_and(|w| CONDUIT.contains(&w.protocol));
        let through_edges = async {
            tokio::time::sleep(if edges_first { Duration::ZERO } else { HEAD_START }).await;
            self.fronted(&behind, &fronted).await
        };
        let through_volunteers = async {
            tokio::time::sleep(if volunteers_first { Duration::ZERO } else { LATER_START }).await;
            self.volunteers(&reached, &volunteers).await
        };
        Ok(tokio::select! {
            Some(found) = self.straight(&servers, &straight), if !straight.is_empty() => found,
            found = through_edges, if !fronted.is_empty() => found,
            found = through_volunteers, if !reached.is_empty() => found,
            else => return Err(format!("{} needs UDP, which the hop before it does not carry", o.protocol)),
        })
    }

    /// The first tunnel over a volunteer's device to one of `servers`.
    async fn volunteers(self: &Arc<Self>, servers: &[Arc<Server>], protocols: &[&'static str]) -> Found {
        let mut first: VecDeque<Way> = self.kept(servers, protocols).into();
        let (mut running, mut tick) = (FuturesUnordered::new(), tokio::time::interval(NEXT));
        loop {
            tokio::select! {
                _ = tick.tick(), if running.len() < VOLUNTEERS => {
                    let way = first.pop_front().unwrap_or_else(|| {
                        let one = |n: usize| crate::sealed::between(0, n as u32) as usize;
                        // the first protocol is the one that more servers have
                        let protocol = protocols[if one(4) == 0 { one(protocols.len()) } else { 0 }];
                        let those: Vec<_> = servers.iter().filter(|s| s.runs(protocol)).collect();
                        Way { server: those[one(those.len())].clone(), protocol, edge: None }
                    });
                    running.push(async move {
                        let made = tokio::time::timeout(VOLUNTEER, self.connect(&way)).await;
                        (way, made.unwrap_or_else(|e| Err(e.into())))
                    });
                }
                Some((way, made)) = running.next() => match made {
                    Ok((mux, says)) => return Found { way, mux, says },
                    Err(e) => self.count(&way, &e),
                },
            }
        }
    }

    /// The first tunnel to one of `servers` at its own address; None: a test's, and none came up.
    async fn straight(self: &Arc<Self>, servers: &[Arc<Server>], protocols: &[&'static str]) -> Option<Found> {
        // some are for volunteers alone, unless the user wants that very one
        let tactics = self.tactics.lock().unwrap().clone();
        let open: Vec<_> = servers.iter().filter(|s| !self.options.server.is_empty() || !tactics.volunteers_only(s.text("providerid"))).cloned().collect();
        let servers = if open.is_empty() { servers } else { &open };
        let chosen = self.place.nested && !self.options.protocol.is_empty();
        let (nothing, mut shut) = (io::Error::from(io::ErrorKind::UnexpectedEof).to_string(), 0);
        loop {
            let mut plan = Plan { servers, protocols, first: self.kept(servers, protocols).into(), tries: HashMap::new(), tried: HashSet::new() };
            let (mut running, mut next) = (FuturesUnordered::new(), plan.next());
            let mut tick = tokio::time::interval(EACH);
            while next.is_some() || !running.is_empty() {
                tokio::select! {
                    _ = tick.tick(), if next.is_some() && running.len() < AT_ONCE => {
                        let way = std::mem::replace(&mut next, plan.next()).expect("asked above");
                        running.push(async move {
                            let made = tokio::time::timeout(ONE, self.connect(&way)).await;
                            (way, made.unwrap_or_else(|e| Err(e.into())))
                        });
                    }
                    Some((way, made)) = running.next() => match made {
                        Ok((mux, says)) => return Some(Found { way, mux, says }),
                        Err(e) => {
                            self.count(&way, &e);
                            shut = if e.to_string() == nothing { shut + 1 } else { 0 };
                            if shut == servers.len().clamp(3, SHUT) && chosen && !self.came.load(std::sync::atomic::Ordering::Relaxed) {
                                let port = way.server.tcp_port(way.protocol).unwrap_or_default();
                                self.count(&way.protocol, &other(format!("the hop before it closes port {port}. Choose another protocol, OSSH for one")));
                                return None;
                            }
                        }
                    },
                }
            }
            self.place.data.as_ref()?;
            tokio::time::sleep(AGAIN).await;
        }
    }
}

/// The ways a search goes through: what worked before, then a server for each protocol in turn, each time another.
struct Plan<'a> {
    servers: &'a [Arc<Server>],
    protocols: &'a [&'static str],
    first: VecDeque<Way>,
    /// how often each protocol was tried, and what was
    tries: HashMap<&'static str, usize>,
    tried: HashSet<(String, &'static str)>,
}

impl Plan<'_> {
    fn next(&mut self) -> Option<Way> {
        let way = self.first.pop_front().or_else(|| self.another())?;
        *self.tries.entry(way.protocol).or_default() += 1;
        self.tried.insert((way.server.ip.clone(), way.protocol));
        Some(way)
    }

    /// A server not tried yet with the protocol tried least of those that have one.
    fn another(&self) -> Option<Way> {
        let left = |p: &'static str| -> Vec<&Arc<Server>> { self.servers.iter().filter(|s| s.runs(p) && !self.tried.contains(&(s.ip.clone(), p))).collect() };
        let tries = |p: &'static str| self.tries.get(p).copied().unwrap_or(0);
        let (servers, protocol) = self.protocols.iter().map(|&p| (left(p), p)).filter(|(servers, _)| !servers.is_empty()).min_by_key(|&(_, p)| tries(p))?;
        Some(Way { server: servers[crate::sealed::between(0, servers.len() as u32) as usize].clone(), protocol, edge: None })
    }
}

/// Psiphon as a proxy's protocol: every connection a channel of the tunnel there is, or waits for the next.
pub struct Tunnel {
    now: watch::Receiver<Option<Arc<Mux>>>,
    finder: Arc<Finder>,
    task: tokio::task::JoinHandle<()>,
    /// UDP's channel on it, from the first flow on
    gateway: tokio::sync::Mutex<Option<Arc<udp::Gateway>>>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tunnel {
    /// Once a first tunnel is there; after it there is the next. `region`: another than the settings'.
    pub async fn open(settings: &Value, region: Option<&str>, place: Place) -> Result<Tunnel, String> {
        let within = if place.data.is_some() { FIRST } else { TEST };
        if let Some(folder) = &place.data {
            // what its core in Go kept there, up to 9.9.37
            let _ = std::fs::remove_dir_all(folder.join("psiphon/ca.psiphon.PsiphonTunnel.tunnel-core"));
        }
        let finder = Finder::new(place, Options::from_settings(settings, region)?);
        *finder.tactics.lock().unwrap() = tactics::Tactics::read(&finder.read(TACTICS));
        let finder = Arc::new(finder);
        finder.known()?;
        let (tell, now) = watch::channel(None);
        let search = finder.clone();
        let task = tokio::spawn(async move {
            loop {
                let began = Instant::now();
                let found = match search.search().await {
                    Ok(found) => found,
                    Err(e) => {
                        let mut failed = search.failed.lock().unwrap();
                        if failed.0 == 0 {
                            failed.1 = e;
                        }
                        return;
                    }
                };
                search.open.lock().unwrap().clear();
                let tried = std::mem::take(&mut *search.failed.lock().unwrap()).0;
                (search.place.log)(2, format!("Psiphon: connected by {} in {:.1} s, {tried} others tried", found.way, began.elapsed().as_secs_f32()));
                search.came.store(true, std::sync::atomic::Ordering::Relaxed);
                search.keep(&found);
                tell.send_replace(Some(found.mux.clone()));
                let to = found.way.edge.as_ref().map(|(ip, _)| *ip).or_else(|| found.way.server.ip.parse().ok());
                let why = tokio::select! {
                    why = found.mux.ended() => why,
                    () = search.place.hop.moved(to.expect("it was dialled")) => "another network".into(),
                };
                (search.place.log)(3, format!("Psiphon: the tunnel ended: {why}"));
                tell.send_replace(None);
            }
        });
        let tunnel = Tunnel { now, finder, task, gateway: Default::default() };
        let mut first = tunnel.now.clone();
        let there = tokio::time::timeout(within, first.wait_for(|mux| mux.is_some())).await.is_ok_and(|there| there.is_ok());
        if there { Ok(tunnel) } else { Err(tunnel.why()) }
    }

    /// Why there is no tunnel yet, as far as it is known.
    fn why(&self) -> String {
        match &*self.finder.failed.lock().unwrap() {
            (0, why) => format!("no tunnel: {why}"),
            (tried, last) => format!("no tunnel, {tried} tried; the last: {last}"),
        }
    }
}

impl Protocol for Tunnel {
    fn name(&self) -> &'static str {
        "Psiphon"
    }
    fn datagram(&self) -> usize {
        udp::LONGEST
    }
    /// QUIC on a stream is slower than what an app goes back to without it, and a name asked over TCP is not lost.
    fn takes(&self, port: u16) -> bool {
        !matches!(port, 53 | 443)
    }
    /// One in eight of its servers carries none, and WireGuard or QUIC in SSH would crawl.
    fn tunnels(&self) -> bool {
        false
    }
    /// As Keep::psiphon says.
    fn half_closes(&self) -> bool {
        false
    }
    fn open<'a>(&'a self, _: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(async move {
            let (mut now, until) = (self.now.clone(), Instant::now() + TUNNEL);
            loop {
                let there = now.wait_for(|mux| mux.as_ref().is_some_and(|m| m.over().is_none()));
                let Ok(Ok(mux)) = tokio::time::timeout_at(until, there).await.map(|r| r.map(|mux| mux.clone())) else { return Err(other(self.why())) };
                let mux = mux.expect("waited for");
                if udp {
                    let &Target::Ip(to) = target else { return Err(other("Psiphon: UDP goes to an address")) };
                    let mut gateway = self.gateway.lock().await;
                    if gateway.as_ref().is_none_or(|g| g.over() || !Arc::ptr_eq(&g.mux, &mux)) {
                        *gateway = udp::Gateway::open(&mux).await?;
                    }
                    let Some(gateway) = gateway.clone() else { continue };
                    let opening: Opening = (Box::new(gateway.flow(to)?), Buffer::default());
                    return Ok(opening);
                }
                if let Some(channel) = mux.open(target).await? {
                    let opening: Opening = (Box::new(channel), Buffer::default());
                    return Ok(opening);
                }
            }
        })
    }
}
