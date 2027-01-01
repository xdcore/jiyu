//! The running Rust engine: the TUN's packets through boringtun to the server over UDP (or TCP with
//! TunSafe's framing, bare or in a browser's TLS: Proton's Stealth), the app's noise before every handshake initiation, the reserved bytes of WARP,
//! a new socket and a handshake a second once the tunnel is over, as on a phone (`over`), the DNS of the TUN
//! answered by the rules, and each connection's bytes for the Traffic page.

use super::dns;
#[cfg(unix)]
use super::net::MARK;
use super::net::{self, DNS_IP, Netlink, RouteKind, TABLE, TUN};
use jiyu_net::fd::AsRawFd;
use jiyu_net::noise::Noise;
use jiyu_net::flow_rules::{self, Action as FlowAction};
use jiyu_net::offload::{self, Joiner, VIRTIO};
use jiyu_net::packet::{self, Flow};
use jiyu_net::ping;
use jiyu_net::roam::Roaming;
use jiyu_net::tun::Way;
use jiyu_net::tunsafe;
use jiyu_net::warp_link;
use super::plan::{Peer, Plan, Transport};
use super::rules::{self, Action, Rule};
use super::proxy::Carrier;
use super::lanes::{self, Lanes};
use super::redirect;
use super::tun::{self, Tun, partial_checksum};
use super::udp;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::{HashMap, HashSet};
use std::io::IoSlice;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::sync::{broadcast, watch};

/// A line of the engine's log: level as hcore's LogLevel (0 trace .. 4 error).
#[derive(Clone, Debug)]
pub struct Line {
    pub level: i32,
    pub text: String,
}

#[derive(Default)]
pub struct FlowStat {
    pub up: u64,
    pub down: u64,
    pub last_up: u64,
    pub last_down: u64,
    pub seen: Option<Instant>,
    pub ended: bool,
    pub pid: Option<u32>,
    pub process: String,
    /// by a rule that only the engine can judge: it goes direct from here
    pub direct: bool,
}

/// What the API reads: totals, connections, the names behind addresses.
#[derive(Default)]
pub struct Stats {
    pub up: AtomicU64,
    pub down: AtomicU64,
    /// what went through the local proxy, past the TUN or with none
    pub inbound: Arc<jiyu_net::stack::Counters>,
    pub flows: Mutex<HashMap<Flow, FlowStat>>,
    /// what the kernel counted last of what goes direct by its routes (`direct`)
    pub direct: Mutex<(u64, u64)>,
    pub names: Mutex<HashMap<IpAddr, String>>,
    /// lookups a rule refused, for the Traffic page: name and when
    pub blocked: Mutex<Vec<(String, Instant)>>,
}

impl Stats {
    /// A connection taken with no packet seen, anew should its addresses have been another's.
    #[cfg(unix)]
    pub(super) fn began(&self, flow: Flow) {
        self.flows.lock().unwrap().insert(flow, FlowStat { seen: Some(Instant::now()), ..Default::default() });
    }

    fn goes_direct(&self, protocol: u8, from: SocketAddr, to: SocketAddr) {
        let flow = Flow { protocol, src: from.ip(), src_port: from.port(), dst: to.ip(), dst_port: to.port() };
        self.flows.lock().unwrap().entry(flow).or_default().direct = true;
    }

    pub(super) fn outgoing(&self, flow: Flow, bytes: usize, ended: bool) {
        self.up.fetch_add(bytes as u64, Ordering::Relaxed);
        let mut flows = self.flows.lock().unwrap();
        let stat = flows.entry(flow).or_default();
        stat.up += bytes as u64;
        stat.seen = Some(Instant::now());
        stat.ended |= ended;
    }

    fn incoming(&self, packet: &[u8]) {
        self.arrived(packet, packet.len() as u64);
    }

    /// A packet of `bytes`, at least its headers in `packet`.
    fn arrived(&self, packet: &[u8], bytes: u64) {
        let Some(p) = packet::parse(packet) else {
            self.down.fetch_add(bytes, Ordering::Relaxed);
            return;
        };
        let f = p.flow;
        self.received(Flow { protocol: f.protocol, src: f.dst, src_port: f.dst_port, dst: f.src, dst_port: f.src_port }, bytes, p.tcp_end);
    }

    /// Bytes that came for `flow`, its app the source.
    pub(super) fn received(&self, flow: Flow, bytes: u64, ended: bool) {
        self.down.fetch_add(bytes, Ordering::Relaxed);
        if let Some(stat) = self.flows.lock().unwrap().get_mut(&flow) {
            stat.down += bytes;
            stat.seen = Some(Instant::now());
            stat.ended |= ended;
        }
    }
}

/// The connection to the server: a UDP socket, or a TCP stream that is dialed again when it breaks.
enum Link {
    Udp(tokio::net::UdpSocket),
    /// TCP or TLS: a stream dialed at the first packet
    /// (its frames are made in the Vec)
    Stream(tokio::sync::Mutex<Option<(tunsafe::Writer, tunsafe::Send, Vec<u8>)>>),
}

/// What the TUN gave since the last send: the tunnel's messages (MASQUE: packets), one after another.
#[derive(Default)]
struct Departures {
    data: Vec<u8>,
    used: usize,
    messages: Vec<Range<usize>>,
    /// a handshake's message, which goes its own way
    handshake: Option<Vec<u8>>,
    /// where a big packet's are made
    room: Vec<u8>,
}

/// Of an upload, not a download's ACKs: worth another thread, once there are many in a quarter of a second
const BIG: usize = 32 << 10;
const MUCH: u64 = 16 << 20;
/// Enough of them for a send: more wait for the next
const DEPARTURES: usize = 128 << 10;

impl Departures {
    /// The next message, made by `make` in a buffer of `size` bytes; it says how long it is.
    fn put(&mut self, size: usize, make: impl FnOnce(&mut [u8]) -> usize) {
        // only ever longer: what was used is written over, not cleared
        if self.data.len() < self.used + size {
            self.data.resize((self.used + size).next_power_of_two(), 0);
        }
        let length = make(&mut self.data[self.used..self.used + size]);
        if length > 0 {
            self.messages.push(self.used..self.used + length);
            self.used += length;
        }
    }

    fn clear(&mut self) {
        self.used = 0;
        self.messages.clear();
    }
}

/// Packets from the server on their way to the TUN, joined there.
struct Arrivals {
    data: Vec<u8>,
    used: usize,
    joiner: Joiner,
}

/// The packets joined at a time: they stay in the processor's cache
const ARRIVALS: usize = 256 << 10;

impl Arrivals {
    fn new() -> Arrivals {
        Arrivals { data: vec![0; ARRIVALS], used: 0, joiner: Joiner::default() }
    }

    fn fits(&self, size: usize) -> bool {
        self.used + size <= self.data.len()
    }

    /// The packet now at the buffer's first free `length` bytes.
    fn add(&mut self, length: usize) {
        self.joiner.add(&self.data, self.used..self.used + length);
        self.used += length;
    }
}

/// The second half of an upload, its sends, done by another lane when there is one: the batches go there and
/// come back to be filled again, in their order.
struct Stage {
    there: tokio::sync::mpsc::Sender<Departures>,
    /// the second lane's end
    work: Mutex<Option<tokio::sync::mpsc::Receiver<Departures>>>,
    back: tokio::sync::mpsc::UnboundedSender<Departures>,
    /// the first lane's: those back, and how many are away
    empty: tokio::sync::Mutex<(tokio::sync::mpsc::UnboundedReceiver<Departures>, usize)>,
}

/// The batches away at most: the second lane has one to work on and one that waits
const WAITING: usize = 2;

impl Stage {
    fn new() -> Stage {
        let (there, work) = tokio::sync::mpsc::channel(WAITING);
        let (back, empty) = tokio::sync::mpsc::unbounded_channel();
        Stage { there, work: Mutex::new(Some(work)), back, empty: tokio::sync::Mutex::new((empty, 0)) }
    }

    /// Hands `batch` over, an empty one taking its place, when there is a second lane (`two`). None: it is
    /// the caller's to send, all before it sent.
    async fn hand(&self, batch: &mut Departures, two: bool) -> Option<()> {
        let mut state = self.empty.lock().await;
        let (empty, away) = &mut *state;
        let mut spare = None;
        while *away > if two { WAITING } else { 0 } {
            spare = Some(empty.recv().await?);
            *away -= 1;
        }
        if !two {
            return None;
        }
        if spare.is_none()
            && let Ok(back) = empty.try_recv()
        {
            (spare, *away) = (Some(back), *away - 1);
        }
        match self.there.send(std::mem::replace(batch, spare.unwrap_or_default())).await {
            Ok(()) => *away += 1,
            Err(e) => {
                *batch = e.0;
                return None;
            }
        }
        Some(())
    }
}

struct Shared {
    tunn: Mutex<Tunn>,
    /// the TUN's queues, one a lane
    tun: Vec<Arc<Tun>>,
    /// the threads: more than the first only while they are needed
    lanes: Arc<Lanes>,
    /// what the first lane hands to the second, while there are two: an upload's batches to send
    to_send: Stage,
    /// the bytes of those big enough for it, since the last look
    big: AtomicU64,
    /// the lanes whose queues are read
    pumped: Mutex<HashSet<usize>>,
    peer: SocketAddr,
    transport: Transport,
    server_name: String,
    hello: Option<&'static jiyu_net::tls::Hello>,
    tricks: jiyu_net::fragment::Tricks,
    /// WireGuard over UDP: how fast a slow line takes an upload
    shape: Option<jiyu_net::shape::Shape>,
    /// Proton's TCP and Stealth, and over UDP while `shape` is on: the TUN's packets on their way to `send_waiting`
    waiting: Option<(Mutex<tunsafe::Waiting>, tokio::sync::Notify)>,
    link: tokio::sync::RwLock<Arc<Link>>,
    /// the socket's sends of many messages as one work
    gso: AtomicBool,
    // the link's generation: a reader of an older one stops
    generation: AtomicU64,
    /// the MTU is looked for (`measure`), for each generation once, by the lengths of the echoes that came back
    auto_mtu: bool,
    measured: AtomicU64,
    /// the tunnel's own IPv4 address
    address: Option<std::net::Ipv4Addr>,
    echoes: Mutex<Option<tokio::sync::mpsc::UnboundedSender<u16>>>,
    noise: Option<Noise>,
    reserved: Option<[u8; 3]>,
    /// Jiyu Stealth over UDP: what the messages look like on the wire
    veil: Option<Arc<jiyu_net::stealth::Veil>>,
    /// and over TCP: frames that hide how long a handshake is
    padded: bool,
    v6: net::V6,
    rules: Vec<Rule>,
    flow_rules: Option<flow_rules::Matcher>,
    direct_fragment: jiyu_net::fragment::Tricks,
    /// the user's DNS servers: the remote one through the tunnel (ordinary sockets, which the TUN
    /// takes), the direct one past it
    remote_dns: Arc<jiyu_net::dns::Client>,
    direct_dns: Arc<jiyu_net::dns::Client>,
    netlink: Mutex<Netlink>,
    // the routes the lookups added, by address
    routed: Mutex<HashMap<IpAddr, Action>>,
    tun_index: u32,
    stats: Arc<Stats>,
    log: broadcast::Sender<Line>,
    // handshakes: initiations unanswered since the last response, when that was (since boot), a first one done
    unanswered: AtomicU32,
    shaken: Mutex<Duration>,
    connected: AtomicBool,
    /// the tunnel is over, and another is on its way (`over`)
    reviving: AtomicBool,
    /// what reads the link there is
    reader: Mutex<Option<tokio::task::AbortHandle>>,
    began: Instant,
    keys: (StaticSecret, PublicKey, Option<[u8; 32]>, Option<u16>),
    stop: watch::Receiver<bool>,
    // the server's messages, from whichever link reads them, to the one task that handles them
    incoming: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// WARP over MASQUE: the TUN's packets go to its stream instead of WireGuard
    masque: Option<Arc<MasqueLink>>,
    /// MHR: the TUN's TCP is the kernel's, rewritten to the engine's listener (Jiyu TUN) on a TUN apart,
    /// else its packets go to the engine's own stack; its names get fake addresses
    kernel: Option<(jiyu_net::tun::Tcp, Vec<Arc<Tun>>)>,
    stack: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// a layer-4 proxy: the TUN's TCP goes as MHR's, its UDP by flow
    proxy: Option<Arc<Carrier>>,
    udp: Option<jiyu_net::tun::Udp>,
    fake: Option<Mutex<Fake>>,
    fake_dns: Option<jiyu_net::fake_dns::FakeDns>,
    router: bool,
}

/// MHR: each connection taken, served by the relay, by the name its address was looked up as.
async fn serve_mhr<S>(
    taker: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
    mut accepted: tokio::sync::mpsc::UnboundedReceiver<(S, SocketAddr, SocketAddr)>,
    relay: Arc<jiyu_net::mhr::Relay>,
    authority: Arc<jiyu_net::mhr::Authority>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let (stream, from, to) = tokio::select! {
            _ = stop.changed() => return,
            taken = accepted.recv() => match taken { Some(t) => t, None => return },
        };
        // the name its address was looked up as, for an app that sends none
        let name = taker.name_of(to);
        let (relay, authority, log) = (relay.clone(), authority.clone(), taker.clone());
        tokio::spawn(async move {
            let (stream, action) = log.tcp_route(stream, from, to).await;
            if action != FlowAction::Proxy {
                log.tcp_direct(stream, log.destination(to), action).await;
                return;
            }
            if let Err(e) = jiyu_net::mhr::serve(relay, authority, stream, to.port(), name.clone()).await {
                log.say(1, format!("MHR: {name}: {e}"));
            }
        });
    }
}

/// The fake addresses MHR's names get (198.18.0.0/15, as sing-box's fake IP), one per name.
#[derive(Default)]
struct Fake {
    by_name: HashMap<String, std::net::Ipv4Addr>,
    next: u32,
}

impl Fake {
    fn of(&mut self, name: &str) -> std::net::Ipv4Addr {
        if let Some(ip) = self.by_name.get(name) {
            return *ip;
        }
        // 198.18.0.2 on; past the range's end it starts over (a name asked again gets the newer one)
        let ip = std::net::Ipv4Addr::from(0xc612_0002 + self.next % 0x1_fffd);
        self.next += 1;
        self.by_name.retain(|_, v| *v != ip);
        self.by_name.insert(name.to_string(), ip);
        ip
    }
}

/// WARP's MASQUE tunnel: its send half (None while it is dialed again) and how to dial it.
struct MasqueLink {
    plan: super::plan::Masque,
    tricks: jiyu_net::fragment::Tricks,
    noise: Option<Noise>,
    /// where ECH's lookup goes, as the engine's direct lookups
    direct_dns: Arc<jiyu_net::dns::Client>,
    send: tokio::sync::Mutex<Option<jiyu_net::masque::Sender>>,
}

impl MasqueLink {
    async fn dial(&self) -> Result<jiyu_net::masque::Stream, String> {
        use jiyu_net::masque::Ech;
        let keys = self.plan.keys.as_ref().ok_or("MASQUE: no device")?;
        let options = &self.plan.options;
        let ech = match &options.ech {
            Ech::Off => None,
            Ech::Config(c) => Some(c.clone()),
            Ech::Lookup(name) => Some(jiyu_net::ech::key(std::slice::from_ref(&self.direct_dns), name).await?.list()),
        };
        jiyu_net::masque::open(options, keys, self.plan.hello, &self.tricks, ech, self.noise.as_ref(), marked_tcp, marked_std_udp).await
    }
}

/// The engine's threads until a Running holds them: dropped, also with the start cancelled (its caller
/// gone), they stop without waiting and the routing a half-done start left is undone. A runtime
/// dropped in an async context panics.
struct Threads(Option<tokio::runtime::Runtime>);

impl Drop for Threads {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
            net::down();
        }
    }
}

pub struct Running {
    pub stats: Arc<Stats>,
    pub log: broadcast::Sender<Line>,
    /// what was said since the start, for the first who listens
    pub early: Mutex<Option<broadcast::Receiver<Line>>>,
    pub name: String,
    pub system_proxy: Option<SocketAddr>,
    tun: bool,
    stop: watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    proxy: Option<Arc<Carrier>>,
    /// true once the engine has stopped (by stop, or by an error of its own)
    pub ended: watch::Receiver<bool>,
    ended_tx: Arc<watch::Sender<bool>>,
    // the tunnel's own threads, only while it runs: the service's one stays free
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    lanes: Arc<Lanes>,
    #[cfg(windows)]
    _host: (jiyu_net::windows::Ticks, Option<crate::firewall::Template>),
}

impl Drop for Running {
    fn drop(&mut self) {
        self.lanes.close();
        // a runtime dropped in an async context panics; this one lets its tasks go without waiting
        if let Some(runtime) = self.runtime.get_mut().unwrap().take() {
            runtime.shutdown_background();
        }
    }
}

/// A WireGuard's socket, on which Jiyu Stealth has said what a call begins with: before anything else goes there or reads it.
async fn new_udp(to: SocketAddr, veil: Option<&jiyu_net::stealth::Veil>) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = marked_udp(to)?;
    if let Some(veil) = veil {
        veil.join(&socket, false).await?;
    }
    Ok(socket)
}

fn new_tunn(keys: &(StaticSecret, PublicKey, Option<[u8; 32]>, Option<u16>)) -> Tunn {
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    Tunn::new(keys.0.clone(), keys.1, keys.2, keys.3, u32::from_le_bytes(index) >> 8, None)
}

/// Has a socket, on its way to `to`, bypass the TUN.
#[cfg(windows)]
use jiyu_net::windows::past as set_mark;

/// Has a socket bypass the TUN, wherever it goes.
#[cfg(unix)]
fn set_mark(socket: &impl AsRawFd, _to: IpAddr) -> std::io::Result<()> {
    let mark = MARK;
    // SAFETY: SO_MARK takes a u32
    let r = unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const u32).cast(), 4) };
    if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// A UDP socket that bypasses the TUN (the tunnel's own), connected to peer.
pub(crate) fn marked_udp(peer: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = std::net::UdpSocket::bind(bind)?;
    set_mark(&socket, peer.ip())?;
    socket.connect(peer)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// A socket for pings that bypasses the TUN.
pub(super) fn marked_ping() -> std::io::Result<ping::Socket> {
    let socket = ping::socket(true)?;
    #[cfg(unix)]
    set_mark(&socket, std::net::Ipv4Addr::UNSPECIFIED.into())?;
    #[cfg(windows)]
    let socket = socket.past();
    Ok(socket)
}

/// The ways past the TUN.
pub(super) fn past() -> jiyu_net::dns::Ways {
    jiyu_net::dns::Ways { udp: Arc::new(|to| marked_std_udp(to).and_then(tokio::net::UdpSocket::from_std)), tcp: Arc::new(|to| Box::pin(marked_tcp(to))) }
}

/// A UDP socket that bypasses the TUN, not connected: QUIC's, a lookup's.
pub(super) fn marked_std_udp(peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = std::net::UdpSocket::bind(bind)?;
    set_mark(&socket, peer.ip())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(super) async fn marked_tcp(peer: SocketAddr) -> std::io::Result<Roaming> {
    let socket = if peer.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    set_mark(&socket, peer.ip())?;
    socket.set_nodelay(true)?;
    jiyu_net::congestion::choose(&socket);
    let tcp = tokio::time::timeout(Duration::from_secs(5), socket.connect(peer)).await.map_err(|_| std::io::Error::other("TCP connect timed out"))??;
    Ok(Roaming::out(tcp))
}

/// Proton's UDP ping (go-vpn-lib): fe 01, the time, an HMAC of the server's key and the time; the
/// server answers fe 01 01.
async fn proton_ping(peer: SocketAddr, server_key: &[u8; 32]) -> bool {
    use sha2::{Digest, Sha256};
    let time = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as u32).to_le_bytes();
    let key = b"lci6UYRryo5rcQVpxfJ0fCs6UBY5eGyV";
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for (i, k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(server_key).chain_update(time).finalize();
    let mac = Sha256::new().chain_update(opad).chain_update(inner).finalize();
    let Ok(socket) = marked_udp(peer) else { return false };
    let mut ping = vec![0xfe, 0x01];
    ping.extend(time);
    ping.extend(mac);
    if socket.send(&ping).await.is_err() {
        return false;
    }
    let mut reply = [0u8; 16];
    matches!(tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut reply)).await, Ok(Ok(3)) if reply[..3] == [0xfe, 0x01, 0x01])
}

async fn resolve(peer: &Peer) -> Result<SocketAddr, String> {
    if let Ok(ip) = peer.host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, peer.port));
    }
    let host = &peer.host;
    jiyu_net::dns::system(host, peer.port).await.map_err(|e| format!("{host}: {e}"))?.into_iter().next().ok_or(format!("{host}: no address"))
}

/// Proton's pick (config/proton.go protonPick): every way probed at once, then server by server in
/// the list's order, the first protocol in order with a way that answered, on its port that answered
/// first; none answered, the first way all the same.
async fn proton_pick(peers: &[Peer]) -> Peer {
    if peers.len() == 1 {
        return peers[0].clone();
    }
    let mut set = tokio::task::JoinSet::new();
    for (i, peer) in peers.iter().cloned().enumerate() {
        set.spawn(async move {
            let Ok(address) = resolve(&peer).await else { return (i, false) };
            let alive = match peer.transport {
                Transport::Udp => proton_ping(address, &peer.public_key).await,
                // TLS too, as the core's TcpPortScanner: the connect alone
                Transport::Tcp | Transport::Tls => marked_tcp(address).await.is_ok(),
            };
            (i, alive)
        });
    }
    let mut answered_order = Vec::new();
    while let Some(Ok((i, alive))) = set.join_next().await {
        if alive {
            answered_order.push(i);
        }
    }
    let mut servers: Vec<[u8; 32]> = Vec::new();
    for p in peers {
        if !servers.contains(&p.public_key) {
            servers.push(p.public_key);
        }
    }
    for server in servers {
        for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
            if let Some(&i) = answered_order.iter().find(|&&i| peers[i].public_key == server && peers[i].transport == transport) {
                return peers[i].clone();
            }
        }
    }
    peers[0].clone()
}

type MhrParts = (Arc<jiyu_net::mhr::Relay>, Arc<jiyu_net::mhr::Authority>, SocketAddr);

/// The task that takes the apps' connections from `accepted`.
fn spawn_taker<S>(
    shared: &Arc<Shared>,
    stop: &watch::Receiver<bool>,
    accepted: tokio::sync::mpsc::UnboundedReceiver<(S, SocketAddr, SocketAddr)>,
    mhr: &Option<MhrParts>,
    proxy: &Option<Arc<Carrier>>,
) -> tokio::task::JoinHandle<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (shared, stop, mhr, proxy) = (shared.clone(), stop.clone(), mhr.clone(), proxy.clone());
    tokio::spawn(async move {
        match (mhr, proxy) {
            (Some((relay, authority, _)), _) => serve_mhr(shared, stop, accepted, relay, authority).await,
            (_, Some(proxy)) => carry(shared, stop, proxy, accepted).await,
            _ => {}
        }
    })
}

/// A proxy: each connection taken, carried.
async fn carry<S>(taker: Arc<Shared>, mut stop: watch::Receiver<bool>, proxy: Arc<Carrier>, mut accepted: tokio::sync::mpsc::UnboundedReceiver<(S, SocketAddr, SocketAddr)>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let (mut stream, from, to) = tokio::select! {
            _ = stop.changed() => return,
            taken = accepted.recv() => match taken { Some(t) => t, None => return },
        };
        let (proxy, log) = (proxy.clone(), taker.clone());
        let lane = taker.kernel.as_ref().map(|(tcp, _)| tcp.lane(from, to)).unwrap_or_default();
        taker.lanes.run(lane, async move {
            if to.port() == 53 && (to.ip() == DNS_IP || log.router || log.fake_dns.is_some()) {
                while let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(60), stream.read_u16()).await {
                    let mut query = vec![0; usize::from(len)];
                    if stream.read_exact(&mut query).await.is_err() { break }
                    let Some(answer) = log.answer(&query, true, from, to).await.or_else(|| dns::servfail(&query)) else { break };
                    if stream.write_u16(answer.len() as u16).await.is_err() || stream.write_all(&answer).await.is_err() { break }
                }
                return;
            }
            let target = log.destination(to);
            let (stream, action) = log.tcp_route(stream, from, to).await;
            if action != FlowAction::Proxy {
                log.tcp_direct(stream, target, action).await;
                return;
            }
            if let Err(e) = proxy.tcp(stream, target).await {
                log.say(1, format!("{}: {e}", log.name_of(to)));
            }
        });
    }
}

/// A packet as a TUN gave it, into `lane`'s queue of another, which then gets its connection's; into the
/// first should that one be put aside just now.
fn write_to(queues: &[Arc<Tun>], lane: usize, raw: &[u8]) {
    let parts = [IoSlice::new(raw)];
    if queues.get(lane).is_none_or(|queue| queue.write_parts(&parts).is_err()) && lane > 0 {
        let _ = queues[0].write_parts(&parts);
    }
}

impl Shared {
    /// Whether the packets go into WireGuard, with its handshakes and timers.
    fn wireguard(&self) -> bool {
        self.masque.is_none() && self.fake.is_none() && self.proxy.is_none()
    }

    fn destination(&self, to: SocketAddr) -> SocketAddr {
        self.fake_dns.as_ref().map_or(to, |dns| dns.destination(to))
    }

    /// The name an address was looked up as, else the address.
    fn name_of(&self, to: SocketAddr) -> String {
        self.stats.names.lock().unwrap().get(&to.ip()).cloned().unwrap_or_else(|| to.ip().to_string())
    }

    async fn owner(&self, tcp: bool, from: SocketAddr, to: SocketAddr) -> Option<std::path::PathBuf> {
        if self.flow_rules.as_ref().is_some_and(|r| r.needs_process) {
            super::api::owner(tcp, from, to).await
        } else {
            None
        }
    }

    async fn tcp_route<S: tokio::io::AsyncRead + Unpin>(
        &self, mut stream: S, from: SocketAddr, to: SocketAddr,
    ) -> (jiyu_net::mhr::Rewind<S>, FlowAction) {
        let (prefix, action) = if let Some(rules) = &self.flow_rules {
            let process = self.owner(true, from, to).await;
            let name = self.name_of(to);
            rules.read_prefix(&mut stream, |data, done| rules.action(
                true, from, self.destination(to), &name,
                flow_rules::Owner { process: process.as_deref(), ..Default::default() }, data, false, done,
            )).await
        } else {
            (Vec::new(), FlowAction::Proxy)
        };
        if matches!(action, FlowAction::Direct | FlowAction::DirectFragment) {
            self.stats.goes_direct(packet::TCP, from, to);
        }
        (jiyu_net::mhr::Rewind::new(prefix, stream), action)
    }

    async fn tcp_direct<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self, mut stream: S, to: SocketAddr, action: FlowAction,
    ) {
        if !matches!(action, FlowAction::Direct | FlowAction::DirectFragment) {
            return;
        }
        let to = if self.fake.is_some() && self.name_of(to).parse::<IpAddr>().is_err()
            && matches!(to.ip(), IpAddr::V4(ip) if (0xc612_0000..=0xc613_ffff).contains(&u32::from(ip)))
        {
            let Ok(addresses) = self.direct_dns.addresses(&self.name_of(to)).await else { return };
            let Some(ip) = addresses.into_iter().next() else { return };
            (ip, to.port()).into()
        } else {
            to
        };
        if let Ok(mut socket) = marked_tcp(to).await {
            if action == FlowAction::DirectFragment {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut self.direct_fragment.wrap(socket)).await;
            } else {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut socket).await;
            }
        }
    }

    async fn udp_route(&self, mut flow: jiyu_net::tun::UdpFlow, proxy: &Carrier) -> Result<(), String> {
        let (from, to) = (flow.src, flow.dst);
        let target = self.destination(to);
        if let Some(rules) = &self.flow_rules {
            let process = self.owner(false, from, to).await;
            let Some(first) = flow.datagrams.peek().await else { return Ok(()) };
            let action = rules.action(
                false, from, target, &self.name_of(to),
                flow_rules::Owner { process: process.as_deref(), ..Default::default() }, first, false, true,
            );
            match action {
                FlowAction::Direct | FlowAction::DirectFragment => {
                    self.stats.goes_direct(packet::UDP, from, to);
                    let socket = marked_udp(target).map_err(|e| e.to_string())?;
                    flow.dst = target;
                    jiyu_net::tun::forward_udp(flow, socket).await;
                    return Ok(());
                }
                FlowAction::Block | FlowAction::NeedData => {
                    if let Some(packet) = flow.datagrams.recv().await { flow.reject(&packet); }
                    return Ok(());
                }
                FlowAction::Proxy => {}
            }
        }
        flow.dst = target;
        proxy.udp(flow).await
    }

    /// A ping, where the packets end here: by the rules through the proxy, past it or refused.
    async fn ping(&self, packet: Vec<u8>) {
        let Some(p) = packet::parse(&packet) else { return };
        let (from, asked) = (SocketAddr::new(p.flow.src, 0), SocketAddr::new(p.flow.dst, 0));
        let target = self.destination(asked);
        let IpAddr::V4(to) = target.ip() else { return };
        self.stats.outgoing(p.flow, packet.len(), false);
        let action = self.flow_rules.as_ref().map_or(FlowAction::Proxy, |rules| rules.ping(from, target, &self.name_of(asked)));
        let answer = match (action, &self.proxy) {
            (FlowAction::Direct | FlowAction::DirectFragment, _) => {
                self.stats.goes_direct(p.flow.protocol, from, asked);
                ping::past(&packet, to, marked_ping()).await
            }
            // MHR carries web requests alone, whatever is before it
            (FlowAction::Proxy, Some(proxy)) if self.fake.is_none() => proxy.ping(&packet, to).await,
            _ => ping::refused(&packet),
        };
        if let Some(answer) = answer {
            self.stats.incoming(&answer);
            let _ = self.tun[0].write(&answer);
        }
    }

    fn say(&self, level: i32, text: String) {
        eprintln!("{}: {text}", crate::SERVICE);
        let _ = self.log.send(Line { level, text });
    }

    /// Sends a WireGuard message: the noise first before an initiation, the reserved bytes in. false: it did not go.
    async fn send_wg(self: &Arc<Self>, mut message: Vec<u8>) -> bool {
        if message.first() == Some(&1) {
            if self.unanswered.fetch_add(1, Ordering::SeqCst) >= warp_link::TRIES && !self.reviving.load(Ordering::SeqCst) {
                self.over(&format!("{} handshakes unanswered", warp_link::TRIES));
                return false;
            }
            if let (Some(noise), Transport::Udp) = (&self.noise, self.transport) {
                for (packet, delay) in noise.build() {
                    // a lost fake packet is no loss
                    let _ = self.send_raw(&packet).await;
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
                    }
                }
            }
        }
        if let Some(r) = self.reserved
            && message.len() >= 4
            && (1..=4).contains(&message[0])
        {
            message[1..4].copy_from_slice(&r);
        }
        if let Some(veil) = &self.veil {
            let mut packet = Vec::new();
            veil.seal(&message, &mut packet);
            message = packet;
        }
        self.send_raw(&message).await.inspect_err(|e| drop(self.failed(e))).is_ok()
    }

    async fn send_raw(self: &Arc<Self>, packet: &[u8]) -> std::io::Result<()> {
        self.send_many(packet, std::slice::from_ref(&(0..packet.len()))).await
    }

    /// Sends the messages, ranges of `data` one after another, in as few system calls as they allow.
    async fn send_many(self: &Arc<Self>, data: &[u8], messages: &[Range<usize>]) -> std::io::Result<()> {
        let link = self.link.read().await.clone();
        match &*link {
            Link::Udp(socket) => {
                let mut left = messages;
                while let Some(first) = left.first() {
                    let count = if self.gso.load(Ordering::Relaxed) { udp::run(left.iter().map(Range::len)) } else { 1 };
                    let part = &data[first.start..left[count - 1].end];
                    match socket.async_io(Interest::WRITABLE, || udp::send(socket.as_raw_fd(), part, first.len())).await {
                        // once more, one by one
                        Err(e) if count > 1 && udp::no_gso(&e) => {
                            self.gso.store(false, Ordering::Relaxed);
                            continue;
                        }
                        sent => sent?,
                    }
                    left = &left[count..];
                }
                Ok(())
            }
            Link::Stream(writer) => {
                let mut writer = writer.lock().await;
                if writer.is_none() {
                    let framer = if self.padded { tunsafe::Send::padded() } else { tunsafe::Send::default() };
                    *writer = Some((self.dial_tcp().await?, framer, Vec::new()));
                }
                let (stream, framer, frames) = writer.as_mut().unwrap();
                frames.clear();
                for message in messages {
                    if message.len() > (1 << 14) - 1 {
                        return Err(std::io::Error::other("a packet too long for TunSafe's frame"));
                    }
                    framer.frame_into(&data[message.clone()], frames);
                }
                let result = stream.write_all(frames).await;
                if result.is_err() {
                    *writer = None; // dialed again at the next packet
                }
                result
            }
        }
    }

    /// Sends what the TUN gave, or has the second lane send it while the first is full of an upload's
    /// encryption. A download stays on one: in two halves its packets came in smaller batches, for more CPU
    /// time and no more speed.
    async fn dispatch(self: &Arc<Self>, batch: &mut Departures) {
        if batch.messages.is_empty() && batch.handshake.is_none() {
            return;
        }
        let big = self.wireguard() && batch.used >= BIG;
        if big {
            self.big.fetch_add(batch.used as u64, Ordering::Relaxed);
        }
        if self.to_send.hand(batch, big && self.lanes.active() > 1).await.is_none() {
            self.depart(batch).await;
        }
    }

    /// The threads looked at: another readied before the connections go there, one given up after they left.
    fn balance(self: &Arc<Self>) {
        let before = self.lanes.active();
        let upload = self.big.swap(0, Ordering::Relaxed) >= MUCH;
        let Some(now) = self.lanes.tick(upload, |lane| self.open_lane(lane)) else { return };
        if let Some((_, listeners)) = self.kernel.as_ref().filter(|_| now < before) {
            for queue in [&self.tun[now], &listeners[now]] {
                let _ = queue.in_use(false);
            }
        }
        self.say(1, format!("threads: {now}"));
    }

    /// A lane's work, beside the connections moved there.
    fn open_lane(self: &Arc<Self>, lane: usize) {
        let handle = self.lanes.handle(lane);
        if let Some((_, listeners)) = &self.kernel {
            for queue in [&self.tun[lane], &listeners[lane]] {
                let _ = queue.in_use(true);
            }
            // those of a lane there was before still wait for their queues
            if !self.pumped.lock().unwrap().insert(lane) {
                return;
            }
            let (a, b) = (self.clone(), self.clone());
            handle.spawn(async move { a.pump(lane).await });
            handle.spawn(async move { b.replies(lane).await });
        }
        if let Some(mut work) = self.to_send.work.lock().unwrap().take() {
            let shared = self.clone();
            handle.spawn(async move {
                while let Some(mut batch) = work.recv().await {
                    shared.depart(&mut batch).await;
                    let _ = shared.to_send.back.send(batch);
                }
            });
        }
    }

    /// The packets of the TUN's queue of `lane`, until the engine stops; an error ends only the first's.
    async fn pump(self: &Arc<Self>, lane: usize) -> Option<std::io::Error> {
        let (mut buf, mut batch) = (vec![0u8; 65536 + VIRTIO], Departures::default());
        let mut stop = self.stop.clone();
        let tun = match self.tun[lane].reader(lane > 0) {
            Ok(tun) => tun,
            Err(e) => return Some(e),
        };
        // of the apps' TCP that goes through the tunnel; what ends here acknowledges to this host
        let (mut acks, tunnel) = (jiyu_net::acks::Acks::default(), self.kernel.is_none() && self.stack.is_none());
        let mut room = Vec::new();
        let mut leave = |raw: &mut [u8], batch: &mut Departures, waits: bool| match &self.waiting {
            Some((waiting, _)) if waits => {
                let put = |raw: Vec<u8>| waiting.lock().unwrap().put(raw, VIRTIO, jiyu_net::congestion::fewer_acks());
                if self.shape.is_none() {
                    return put(raw.to_vec());
                }
                // one by one, as a big one would fill a slow line for half a second
                let (header, packet) = raw.split_at_mut(VIRTIO);
                offload::split(header, packet, &mut room, |packet| put([&[0; VIRTIO][..], packet].concat()));
            }
            _ => self.outgoing(raw, batch),
        };
        loop {
            let due = acks.next();
            let mut next = tokio::select! {
                _ = stop.changed() => return None,
                r = tun.read(&mut buf) => match r {
                    Ok(n) => Some(n),
                    Err(e) => return Some(e),
                },
                () = async { tokio::time::sleep_until(due.unwrap()).await }, if due.is_some() => None,
            };
            let waits = self.waiting.is_some() && self.shape.as_ref().is_none_or(|shape| shape.on());
            while let Some(mut raw) = acks.due() {
                leave(&mut raw, &mut batch, waits);
            }
            let mut taken = 0;
            while let Some(n) = next {
                taken += n;
                if n >= VIRTIO && !(tunnel && acks.take(&buf[..n], VIRTIO)) {
                    leave(&mut buf[..n], &mut batch, waits);
                }
                next = if taken < DEPARTURES { tun.read_now(&mut buf) } else { None };
            }
            match &self.waiting {
                Some((_, more)) if waits => more.notify_one(),
                _ => self.dispatch(&mut batch).await,
            }
        }
    }

    /// Sends what waits for a stream, a little at a time, so that what is small never waits behind an upload for long.
    async fn send_waiting(self: Arc<Self>) {
        let Some((waiting, more)) = &self.waiting else { return };
        let (mut batch, mut stop) = (Departures::default(), self.stop.clone());
        loop {
            let waits = waiting.lock().unwrap().pause().is_some();
            let wait = self.shape.as_ref().filter(|_| batch.messages.is_empty()).and_then(|shape| shape.wait(tokio::time::Instant::now(), waits));
            if let Some(wait) = wait {
                tokio::select! {
                    _ = stop.changed() => return,
                    () = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            let (next, held) = {
                let mut waiting = waiting.lock().unwrap();
                (waiting.next(), waiting.held)
            };
            if let Some(mut raw) = next {
                self.outgoing(&mut raw, &mut batch);
                if batch.used < tunsafe::SOME { continue }
            }
            if batch.messages.is_empty() && batch.handshake.is_none() {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = more.notified() => {}
                    _ = tokio::time::sleep_until(held.unwrap_or_else(tokio::time::Instant::now)), if held.is_some() => {}
                }
                continue;
            }
            self.dispatch(&mut batch).await;
        }
    }

    /// The replies of the listener's queue of `lane`, back to their apps.
    async fn replies(self: &Arc<Self>, lane: usize) -> Option<std::io::Error> {
        let (tcp, listeners) = self.kernel.as_ref()?;
        let mut buf = vec![0u8; 65536 + VIRTIO];
        let mut stop = self.stop.clone();
        let tun = match listeners[lane].reader(lane > 0) {
            Ok(tun) => tun,
            Err(e) => return Some(e),
        };
        loop {
            let n = tokio::select! {
                _ = stop.changed() => return None,
                r = tun.read(&mut buf) => match r {
                    Ok(n) if n < VIRTIO => continue,
                    Ok(n) => n,
                    Err(e) => return Some(e),
                }
            };
            let (header, packet) = buf[..n].split_at_mut(VIRTIO);
            if let Some(lane) = tcp.rewrite(packet, partial_checksum(header), Way::Back) {
                self.stats.incoming(packet);
                write_to(&self.tun, lane, &buf[..n]);
            }
        }
    }

    /// Sends what the TUN gave.
    async fn depart(self: &Arc<Self>, batch: &mut Departures) {
        if let Some(message) = batch.handshake.take() {
            self.send_wg(message).await;
        }
        if batch.messages.is_empty() {
            return;
        }
        if let Some(shape) = &self.shape {
            shape.sent(batch.messages.iter().map(|m| jiyu_net::shape::cost(m.len())).sum());
        }
        if let Some(masque) = &self.masque {
            let mut send = masque.send.lock().await;
            for packet in &batch.messages {
                // a broken stream: dropped until the reader has dialed again
                let Some(stream) = send.as_mut() else { break };
                if stream.send(&batch.data[packet.clone()]).await.is_err() {
                    *send = None;
                }
            }
        } else if let Err(e) = self.send_many(&batch.data, &batch.messages).await {
            self.failed(&e);
        }
        batch.clear();
    }

    /// The stream link's writer, with its reader: TCP, or a browser's TLS on it for Stealth.
    async fn dial_tcp(self: &Arc<Self>) -> std::io::Result<tunsafe::Writer> {
        let tls = self.hello.map(|h| (self.server_name.as_str(), h));
        let (mut read, write) = jiyu_net::spoof::again(|| async { tunsafe::open(marked_tcp(self.peer).await?, tls, &self.tricks).await }).await?;
        let shared = self.clone();
        let generation = self.generation.load(Ordering::SeqCst);
        let mut stop = self.stop.clone();
        self.read_by(tokio::spawn(async move {
            let mut frames = tunsafe::Receive::default();
            loop {
                let packet = tokio::select! {
                    _ = stop.changed() => return,
                    r = frames.packet(&mut read) => r,
                };
                if shared.generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                let Ok(packet) = packet else { return shared.over("the server closed the connection") };
                if shared.incoming.send(packet).is_err() {
                    return;
                }
            }
        }));
        Ok(write)
    }

    /// The link's socket failed; whether it did, as a packet that is too long is lost alone.
    fn failed(self: &Arc<Self>, e: &std::io::Error) -> bool {
        if udp::lost_alone(e) {
            self.say(1, format!("WireGuard: send: {e}"));
            return false;
        }
        self.over(&e.to_string());
        true
    }

    /// The tunnel is over, for what `why` says. It is made again as a phone's is (warp_link's `kept`): after a second a new socket, which
    /// is a new flow to the NAT and the filter, and on it the noise and a handshake each second for 6 s; with no answer the same once
    /// more after 2 s, 4 s, up to 30.
    fn over(self: &Arc<Self>, why: &str) {
        if !self.wireguard() || self.reviving.swap(true, Ordering::SeqCst) {
            return;
        }
        self.say(2, format!("WireGuard: {why}: a new socket"));
        let (shared, mut stop) = (self.clone(), self.stop.clone());
        tokio::spawn(async move {
            let revive = async {
                let mut wait = 1;
                loop {
                    warp_link::rest(Duration::from_secs(wait)).await;
                    wait = (wait * 2).min(30);
                    if shared.rebind().await && shared.shake().await {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = stop.changed() => {}
                () = revive => {}
            }
            shared.reviving.store(false, Ordering::SeqCst);
        });
    }

    /// A handshake each second until one is answered; whether one was.
    async fn shake(self: &Arc<Self>) -> bool {
        for _ in 0..warp_link::SHAKE.as_secs() {
            let mut out = vec![0u8; 256];
            let message = match self.tunn.lock().unwrap().format_handshake_initiation(&mut out, true) {
                TunnResult::WriteToNetwork(b) => b.to_vec(),
                _ => return false,
            };
            if !self.send_wg(message).await {
                return false;
            }
            let next = Instant::now() + Duration::from_secs(1);
            while Instant::now() < next {
                if self.tunn.lock().unwrap().stats().0.is_some() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        false
    }

    /// `reader` in the place of the one before, whose link is no more.
    fn read_by(&self, reader: tokio::task::JoinHandle<()>) {
        if let Some(before) = self.reader.lock().unwrap().replace(reader.abort_handle()) {
            before.abort();
        }
    }

    /// A new socket (a new port: a new 5-tuple for the NAT and the filter) and a new session, whose
    /// first packets are the noise and an initiation, as at a first connect.
    async fn rebind(self: &Arc<Self>) -> bool {
        let link = match self.transport {
            Transport::Udp => match new_udp(self.peer, self.veil.as_deref()).await {
                Ok(socket) => Link::Udp(socket),
                Err(e) => {
                    self.say(1, format!("WireGuard: a new socket: {e}"));
                    return false;
                }
            },
            Transport::Tcp | Transport::Tls => Link::Stream(tokio::sync::Mutex::new(None)),
        };
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(shape) = &self.shape {
            shape.renew();
        }
        *self.link.write().await = Arc::new(link);
        *self.tunn.lock().unwrap() = new_tunn(&self.keys);
        if self.transport == Transport::Udp {
            self.clone().spawn_udp_reader();
        }
        true
    }

    /// Finds the longest packet that gets through here and gives the TUN that MTU; where no site answers it stays.
    async fn measure(self: Arc<Self>, src: std::net::Ipv4Addr) {
        let link = self.link.read().await.clone();
        let one_piece = |on| if let Link::Udp(socket) = &*link { packet::in_one_piece(socket, on) };
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        *self.echoes.lock().unwrap() = Some(tell);
        let mut batch = Departures::default();
        for echo in packet::echoes(src) {
            // each time, as a router's word on the last one would be this one's error
            one_piece(true);
            // as the TUN's own, but one by one: a long one is lost alone
            self.outgoing(&mut [&[0; VIRTIO][..], &echo].concat(), &mut batch);
            self.depart(&mut batch).await;
        }
        // no app's: not for the Traffic page (a ping of the user's is back there with its next packet)
        self.stats.flows.lock().unwrap().retain(|flow, _| flow.protocol != 1);
        let mut found = packet::Longest::new();
        while let Ok(Some(size)) = tokio::time::timeout_at(found.until, told.recv()).await {
            if !found.came(size) { break }
        }
        one_piece(false);
        // "too long" is no word on it
        self.gso.store(true, Ordering::Relaxed);
        *self.echoes.lock().unwrap() = None;
        let Some(most) = found.most else { return self.say(2, "MTU: no answer to the test; it stays".into()) };
        let set = tokio::task::spawn_blocking(move || net::set_mtu(most)).await;
        match set {
            Ok(Err(e)) => self.say(3, format!("MTU {most}: {e}")),
            _ => self.say(2, format!("MTU: {most} is the longest that gets through here")),
        }
    }

    /// `measure`, when nobody chose the MTU, once for each generation: a new one may be on another network.
    fn look_for_mtu(self: &Arc<Self>) {
        let generation = self.generation.load(Ordering::SeqCst);
        if self.auto_mtu && self.measured.swap(generation, Ordering::SeqCst) != generation
            && let Some(src) = self.address
        {
            tokio::spawn(self.clone().measure(src));
        }
    }

    /// Sends `shape`'s ping, past what waits; none while there is no session.
    async fn ask(self: &Arc<Self>, shape: &jiyu_net::shape::Shape, echo: &[u8]) {
        let mut out = vec![0; 256];
        let message = {
            let mut tunn = self.tunn.lock().unwrap();
            if tunn.stats().0.is_none() { return }
            match tunn.encapsulate(echo, &mut out) {
                TunnResult::WriteToNetwork(message) => message.to_vec(),
                _ => return,
            }
        };
        shape.sent(jiyu_net::shape::cost(message.len()));
        self.send_wg(message).await;
    }

    /// An echo of `measure`'s that came back, which is not the apps'.
    fn echoed(&self, packet: &[u8]) -> bool {
        let Some(size) = packet::echoed(packet) else { return false };
        if let (Some(shape), Some(number)) = (&self.shape, packet::answered(packet)) {
            shape.came(number, tokio::time::Instant::now());
            return true;
        }
        if let Some(tell) = &*self.echoes.lock().unwrap() {
            let _ = tell.send(size);
        }
        true
    }

    fn spawn_udp_reader(self: Arc<Self>) {
        let generation = self.generation.load(Ordering::SeqCst);
        let shared = self.clone();
        shared.read_by(tokio::spawn(async move {
            let link = self.link.read().await.clone();
            let Link::Udp(socket) = &*link else { return };
            udp::ready(socket.as_raw_fd());
            let (mut inbox, mut room) = (udp::Inbox::new(), Arrivals::new());
            let mut stop = self.stop.clone();
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    r = socket.readable() => if r.is_err() { return },
                }
                let mut read = false;
                let r = socket.try_io(Interest::READABLE, || {
                    let more = inbox.receive(socket.as_raw_fd())?;
                    read = true;
                    // all taken: to tokio as well, which then waits without asking the kernel again
                    if more { Ok(()) } else { Err(std::io::ErrorKind::WouldBlock.into()) }
                });
                if self.generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                if read {
                    self.receive(inbox.messages(), &mut room).await;
                } else if let Err(e) = r && e.kind() != std::io::ErrorKind::WouldBlock {
                    if self.failed(&e) { return }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }));
    }

    /// Messages from the server: decrypted into the TUN, and what WireGuard answers sent back.
    async fn receive<'a>(self: &Arc<Self>, messages: impl Iterator<Item = &'a mut [u8]>, room: &mut Arrivals) {
        let (mut to_network, mut shaken, mut bare) = (Vec::new(), false, Vec::new());
        let mut messages = messages.peekable();
        while messages.peek().is_some() {
            {
                let mut tunn = self.tunn.lock().unwrap();
                // a handshake's answer is made there too
                while let Some(message) = messages.next_if(|m| room.fits(m.len() + 256)) {
                    if message.is_empty() {
                        continue;
                    }
                    if self.reserved.is_some() && message.len() >= 4 && (1..=4).contains(&message[0]) {
                        message[1..4].fill(0);
                    }
                    let mut input: &[u8] = message;
                    if let Some(veil) = &self.veil {
                        if !veil.open(message, &mut bare) {
                            continue;
                        }
                        input = &bare;
                    }
                    let handshake = matches!(input[0], 1 | 2);
                    loop {
                        let used = room.used;
                        match tunn.decapsulate(None, input, &mut room.data[used..]) {
                            TunnResult::WriteToNetwork(b) => {
                                to_network.push(b.to_vec());
                                if handshake && !input.is_empty() {
                                    // before the timers see the new session, or it were one that slept
                                    *self.shaken.lock().unwrap() = warp_link::boottime();
                                    shaken = true;
                                }
                                input = &[]; // the queued packets, until Done
                            }
                            // the packet is at the buffer's start
                            TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                                let length = b.len();
                                if !self.echoed(b) {
                                    room.add(length);
                                }
                                break;
                            }
                            TunnResult::Err(_) | TunnResult::Done => break,
                        }
                    }
                }
            }
            self.arrive(room);
        }
        if shaken {
            self.unanswered.store(0, Ordering::SeqCst);
            if !self.connected.swap(true, Ordering::SeqCst) {
                self.say(2, format!("WireGuard: connected to {} in {} ms", self.peer, self.began.elapsed().as_millis()));
            }
            self.look_for_mtu();
        }
        for message in to_network {
            self.send_wg(message).await;
        }
    }

    /// Packets from the server into the TUN, those of a connection that follow each other as one.
    fn arrive(&self, room: &mut Arrivals) {
        room.joiner.finish(&mut room.data);
        for joined in &room.joiner.joined {
            let mut parts = vec![IoSlice::new(&joined.virtio)];
            parts.extend(room.joiner.pieces(joined).map(|r| IoSlice::new(&room.data[r])));
            self.stats.arrived(&parts[1], joined.length as u64);
            let _ = self.tun[0].write_parts(&parts);
        }
        room.joiner.clear();
        room.used = 0;
    }

    /// A packet from the TUN: a lookup to the engine's DNS answered here, anything else to the server, with
    /// the batch it is put in.
    fn outgoing(self: &Arc<Self>, raw: &mut [u8], batch: &mut Departures) {
        let (header, packet) = raw.split_at_mut(VIRTIO);
        let packet = &mut *packet;
        let parsed = packet::parse(packet);
        if let Some(p) = &parsed {
            if p.flow.protocol == packet::UDP && p.flow.dst_port == 53
                && (p.flow.dst == DNS_IP || self.router || self.fake_dns.is_some())
            {
                let (shared, query, flow) = (self.clone(), p.payload.to_vec(), p.flow);
                tokio::spawn(async move { shared.lookup(query, flow).await });
                return;
            }
            // IPv6 with no IPv6 address in the tunnel: dropped, never sent from the real one
            if p.flow.dst.is_ipv6() && !self.v6.tunnel {
                return;
            }
        }
        // a proxy's UDP: its flow's (the local network's multicast and broadcast have no server to go to)
        if let (Some(udp), Some(p)) = (&self.udp, &parsed)
            && !p.flow.dst.is_multicast()
            && p.flow.dst != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            && udp.take(packet)
        {
            self.stats.outgoing(p.flow, packet.len(), p.tcp_end);
            return;
        }
        if (self.kernel.is_some() || self.stack.is_some()) && packet::ping(packet).is_some() {
            let (shared, packet) = (self.clone(), packet.to_vec());
            tokio::spawn(async move { shared.ping(packet).await });
            return;
        }
        // the kernel's TCP: into the listener's TUN, rewritten; nothing else is carried
        if let Some((tcp, listeners)) = &self.kernel {
            let seen = parsed.map(|p| (p.flow, p.tcp_end));
            match (tcp.rewrite(packet, partial_checksum(header), Way::Out), seen) {
                (Some(lane), Some((flow, end))) => {
                    self.stats.outgoing(flow, packet.len(), end);
                    write_to(listeners, lane, raw);
                }
                // UDP refused at once, so QUIC falls back to TCP without waiting
                (None, Some((flow, _))) if flow.protocol == packet::UDP => {
                    if let Some(refused) = packet::port_unreachable(packet) {
                        let _ = self.tun[0].write(&refused);
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(p) = &parsed {
            self.stats.outgoing(p.flow, packet.len(), p.tcp_end);
        }
        let mut room = std::mem::take(&mut batch.room);
        if let Some(stack) = &self.stack {
            offload::split(header, packet, &mut room, |packet| {
                let _ = stack.try_send(packet.to_vec());
            });
        } else if self.masque.is_some() {
            offload::split(header, packet, &mut room, |packet| {
                batch.put(packet.len(), |out| {
                    out.copy_from_slice(packet);
                    packet.len()
                });
            });
        } else {
            let mut tunn = self.tunn.lock().unwrap();
            let mut handshake = None;
            let before = if self.veil.is_some() { jiyu_net::stealth::Veil::BEFORE } else { 0 };
            offload::split(header, packet, &mut room, |packet| {
                batch.put(packet.len() + 256, |out| match tunn.encapsulate(packet, &mut out[before..]) {
                    TunnResult::WriteToNetwork(message) if message[0] == 4 => {
                        if let Some(r) = self.reserved {
                            message[1..4].copy_from_slice(&r);
                        }
                        let size = before + message.len();
                        if let Some(veil) = &self.veil {
                            veil.dress(&mut out[..size]);
                        }
                        size
                    }
                    // no session yet: the packet waits in the tunnel for one
                    TunnResult::WriteToNetwork(message) => {
                        handshake = Some(message.to_vec());
                        0
                    }
                    _ => 0,
                });
            });
            batch.handshake = handshake.or(batch.handshake.take());
        }
        batch.room = room;
    }

    /// A lookup: refused when a rule blocks the name, asked of the direct DNS when one sends it
    /// direct, of the remote DNS through the tunnel otherwise; each address then routed the way the
    /// first rule that matches the name or the address says, before the answer goes back.
    async fn lookup(&self, query: Vec<u8>, flow: Flow) {
        if let Some(answer) = self.answer(&query, false, (flow.src, flow.src_port).into(), (flow.dst, flow.dst_port).into()).await
            && let Some(reply) = packet::udp(flow.dst, flow.dst_port, flow.src, flow.src_port, &answer)
        {
            let _ = self.tun[0].write(&reply);
        }
    }

    async fn answer(&self, query: &[u8], tcp: bool, from: SocketAddr, to: SocketAddr) -> Option<Vec<u8>> {
        let question = dns::question(query)?;
        let by_name = if let Some(rules) = &self.flow_rules {
            let process = self.owner(tcp, from, to).await;
            match rules.action(tcp, from, to, &question.name,
                flow_rules::Owner { process: process.as_deref(), ..Default::default() }, &[], true, true) {
                FlowAction::Block => Action::Block,
                FlowAction::Direct | FlowAction::DirectFragment => Action::Direct,
                _ => Action::Proxy,
            }
        } else {
            rules::decide(&self.rules, Some(&question.name), None)
        };
        // no IPv6 in the tunnel: no IPv6 address, so apps go straight to IPv4
        let answer = if question.qtype == dns::TYPE_AAAA && !self.v6.tunnel {
            dns::empty(query)
        } else {
            match by_name {
                Action::Block => {
                    self.stats.blocked.lock().unwrap().push((question.name.clone(), Instant::now()));
                    dns::refused(query)
                }
                Action::Direct => self.direct_dns.ask(query).await.ok(),
                // MHR carries no DNS: a name is all it needs, so it gets a fake address
                Action::Proxy if self.fake.is_some() => match question.qtype {
                    dns::TYPE_A => dns::fake_a(query, self.fake.as_ref().unwrap().lock().unwrap().of(&question.name)),
                    _ => dns::empty(query),
                },
                Action::Proxy => match &self.proxy {
                    Some(proxy) => proxy.resolve(query).await,
                    None => self.remote_dns.ask(query).await.ok(),
                },
            }
        };
        let mut answer = answer?;
        if let Some(fake) = self.fake_dns.as_ref().filter(|_| by_name == Action::Proxy) {
            if dns::addresses(&answer).iter().all(|(ip, _)| rules::decide(&self.rules, Some(&question.name), Some(*ip)) == Action::Proxy) {
                answer = fake.answer(query, &question.name, question.qtype, answer);
            }
        }
        let mut routes = Vec::new();
        {
            let mut names = self.stats.names.lock().unwrap();
            let mut routed = self.routed.lock().unwrap();
            for (ip, _ttl) in dns::addresses(&answer) {
                names.insert(ip, question.name.clone());
                if self.flow_rules.is_some() { continue; }
                let wanted = rules::decide(&self.rules, Some(&question.name), Some(ip));
                // the static routes already give the address its own rule's way
                let fixed = rules::decide(&self.rules, None, Some(ip));
                let current = routed.get(&ip).copied().unwrap_or(fixed);
                if wanted != current {
                    routed.insert(ip, wanted);
                    let kind = match wanted {
                        Action::Direct => RouteKind::Throw,
                        Action::Block => RouteKind::Prohibit,
                        Action::Proxy => RouteKind::Dev,
                    };
                    if self.v6.routes(ip, kind) {
                        routes.push((ip, if ip.is_ipv4() { 32 } else { 128 }, kind));
                    }
                }
            }
        }
        if !routes.is_empty() {
            let result = self.netlink.lock().unwrap().routes(&routes, TABLE, self.tun_index);
            if let Err(e) = result {
                self.say(3, format!("DNS: routes for {}: {e}", question.name));
            }
            // before the answer: the app's first packet to a direct address must pass the kill switch
            let direct: Vec<(IpAddr, u8)> = routes.iter().filter(|r| r.2 == RouteKind::Throw).map(|r| (r.0, r.1)).collect();
            #[cfg(unix)]
            crate::killswitch::allow_direct(&direct);
            #[cfg(windows)]
            let _ = direct;
        }
        Some(answer)
    }
}

struct Explicit {
    rules: Vec<Rule>,
    flow_rules: Option<flow_rules::Matcher>,
    direct_fragment: jiyu_net::fragment::Tricks,
    proxy: Option<Arc<Carrier>>,
    mhr: Option<MhrParts>,
    direct: Arc<jiyu_net::dns::Client>,
    remote: Arc<jiyu_net::dns::Client>,
}

impl Explicit {
    fn action(&self, tcp: bool, host: &str, to: SocketAddr) -> FlowAction {
        if let Some(rules) = &self.flow_rules {
            return rules.action(tcp, ([127, 0, 0, 1], 0).into(), to, host,
                flow_rules::Owner::default(), &[], false, true);
        }
        match rules::decide(&self.rules, host.parse::<IpAddr>().is_err().then_some(host), Some(to.ip())) {
            Action::Direct => FlowAction::Direct,
            Action::Block => FlowAction::Block,
            Action::Proxy => FlowAction::Proxy,
        }
    }

    async fn destinations(&self, tcp: bool, host: &str, port: u16) -> std::io::Result<Vec<(SocketAddr, FlowAction)>> {
        use std::io::Error;
        if host.is_empty() || port == 0 { return Err(Error::other("Invalid proxy destination")); }
        let ip = host.parse::<IpAddr>().ok();
        let action = self.action(tcp, host, SocketAddr::new(ip.unwrap_or([0, 0, 0, 0].into()), port));
        let ips = if action == FlowAction::Block {
            return Err(Error::other("Blocked by a routing rule"));
        } else if let Some(ip) = ip {
            vec![ip]
        } else if matches!(action, FlowAction::Direct | FlowAction::DirectFragment) {
            self.direct.addresses(host).await.map_err(Error::other)?
        } else if let Some(proxy) = &self.proxy {
            let query = jiyu_net::ech::query(host, 1, 0);
            let answer = proxy.resolve(&query).await.ok_or_else(|| Error::other("Remote DNS failed"))?;
            dns::addresses(&answer).into_iter().map(|(ip, _)| ip).collect()
        } else {
            self.remote.addresses(host).await.map_err(Error::other)?
        };
        Ok(ips.into_iter().map(|ip| (SocketAddr::new(ip, port), self.action(tcp, host, (ip, port).into()))).collect())
    }

    fn dial(self: &Arc<Self>) -> jiyu_net::inbound::Dial {
        let routes = self.clone();
        Arc::new(move |host, port| {
            let routes = routes.clone();
            Box::pin(async move {
                use std::io::Error;
                if let Some((relay, authority, _)) = &routes.mhr
                    && routes.action(true, &host, (host.parse::<IpAddr>().unwrap_or([0, 0, 0, 0].into()), port).into()) == FlowAction::Proxy
                {
                    if host.is_empty() || port == 0 { return Err(Error::other("Invalid proxy destination")); }
                    let (client, stream) = tokio::io::duplex(64 * 1024);
                    let (relay, authority) = (relay.clone(), authority.clone());
                    tokio::spawn(async move { let _ = jiyu_net::mhr::serve(relay, authority, stream, port, host).await; });
                    return Ok(Box::new(client) as Box<dyn jiyu_net::inbound::Stream>);
                }
                let mut failure = Error::other("No usable proxy destination");
                for (to, action) in routes.destinations(true, &host, port).await? {
                    let socket = match action {
                        FlowAction::Block | FlowAction::NeedData => continue,
                        FlowAction::Direct => marked_tcp(to).await,
                        FlowAction::DirectFragment => match marked_tcp(to).await {
                            Ok(socket) => return Ok(Box::new(routes.direct_fragment.wrap(socket)) as Box<dyn jiyu_net::inbound::Stream>),
                            Err(e) => Err(e),
                        },
                        FlowAction::Proxy if routes.proxy.is_some() => {
                            let proxy = routes.proxy.clone().expect("proxy checked");
                            let (client, stream) = tokio::io::duplex(64 * 1024);
                            tokio::spawn(async move { let _ = proxy.tcp(stream, to).await; });
                            return Ok(Box::new(client) as Box<dyn jiyu_net::inbound::Stream>);
                        }
                        FlowAction::Proxy => tokio::net::TcpStream::connect(to).await.map(Roaming::out),
                    };
                    match socket {
                        Ok(socket) => return Ok(Box::new(socket) as Box<dyn jiyu_net::inbound::Stream>),
                        Err(error) => failure = error,
                    }
                }
                Err(failure)
            })
        })
    }

    fn udp(self: &Arc<Self>) -> jiyu_net::inbound::DatagramDial {
        let routes = self.clone();
        Arc::new(move |host, port| {
            let routes = routes.clone();
            Box::pin(async move {
                use jiyu_net::inbound::Datagrams;
                for (to, action) in routes.destinations(false, &host, port).await? {
                    let result = match action {
                        FlowAction::Block | FlowAction::NeedData => continue,
                        FlowAction::Direct | FlowAction::DirectFragment => {
                            let mut ways = jiyu_net::dns::Ways::plain();
                            ways.udp = Arc::new(|to| marked_std_udp(to).and_then(tokio::net::UdpSocket::from_std));
                            Datagrams::direct(&ways, to).await
                        }
                        FlowAction::Proxy if routes.mhr.is_some() => continue,
                        FlowAction::Proxy => if let Some(proxy) = &routes.proxy {
                            proxy.datagrams(to).await
                        } else {
                            Datagrams::direct(&jiyu_net::dns::Ways::plain(), to).await
                        }
                    };
                    if let Ok(socket) = result { return Ok(socket); }
                }
                Err(std::io::Error::other("No usable UDP proxy destination"))
            })
        })
    }
}

impl Running {
    pub async fn start(plan: Plan) -> Result<Running, String> {
        // one thread, where what comes while it works goes on in fewer, bigger batches, for less CPU time than
        // two that wake each other for each; another only once it is full (lanes). MASQUE's HTTP/2 and QUIC
        // have tasks of their own beside the TUN's: two
        // shortcut: MASQUE does not nap nor grow; measure it and make it one lane if its CPU time matters
        let masque = plan.masque.is_some();
        let (runtime, clock) = lanes::runtime(if masque { 2 } else { 1 }, !masque).map_err(|e| format!("the engine's threads: {e}"))?;
        let mut threads = Threads(Some(runtime));
        let started = threads.0.as_ref().map(|r| r.spawn(Self::start_on(plan, clock))).expect("the runtime").await;
        match started {
            Ok(Ok(running)) => {
                *running.runtime.lock().unwrap() = threads.0.take();
                Ok(running)
            }
            Ok(Err(e)) => Err(e),
            Err(e) => Err(format!("the engine: {e}")),
        }
    }

    /// The start, on the engine's own runtime: its sockets, TUN and tasks are that runtime's.
    async fn start_on(plan: Plan, clock: lanes::Clock) -> Result<Running, String> {
        if plan.tun && !net::resolved_runs() {
            return Err("systemd-resolved is not running".into());
        }
        // before the first connection, which is by them from its start
        #[cfg(windows)]
        let host = (jiyu_net::windows::Ticks::fine(), tokio::task::spawn_blocking(net::sends).await.map_err(|e| e.to_string())?);
        let peer = if plan.proton { proton_pick(&plan.peers).await } else { plan.peers[0].clone() };
        let address = resolve(&peer).await?;
        // the DNS servers; one given by name is looked up now, before the names are the tunnel's
        let ways = past();
        let (hello, tricks) = plan.dns_tls.clone();
        let direct_dns = jiyu_net::dns::Client::new(plan.direct_dns.clone(), ways.clone(), hello, tricks, None);
        let remote_dns = jiyu_net::dns::Client::new(plan.remote_dns.clone(), if plan.remote_dns.kind == jiyu_net::dns::Kind::Local { ways.clone() } else { jiyu_net::dns::Ways::plain() }, hello, Default::default(), Some(direct_dns.clone()));
        direct_dns.at().await?;
        remote_dns.at().await?;
        // MASQUE's stream first: no TUN until the edge answers
        let masque = match &plan.masque {
            Some(m) => {
                let link = Arc::new(MasqueLink { plan: m.clone(), tricks: plan.tricks.clone(), noise: plan.noise.clone(), direct_dns: direct_dns.clone(), send: tokio::sync::Mutex::new(None) });
                let (send, receive) = link.dial().await?;
                let over = send.label();
                *link.send.lock().await = Some(send);
                Some((link, receive, over))
            }
            None => None,
        };
        let (log, early) = broadcast::channel(256);
        // a proxy's server, Argo's signed in to: no TUN until it answers
        let proxy = match &plan.proxy {
            Some(p) => {
                let log = log.clone();
                let say = Arc::new(move |level, text| {
                    // each way tried is no line of the system's journal
                    if level > 0 {
                        eprintln!("{}: {text}", crate::SERVICE);
                    }
                    let _ = log.send(Line { level, text });
                });
                Some(Carrier::start(p, ways, &plan.remote_dns, &plan.dns_tls, &direct_dns, &remote_dns, say).await?)
            }
            None => None,
        };
        // MHR's relay and CA, and a front that answers: no TUN until one does
        let mhr = match &plan.mhr {
            Some(m) => {
                let authority = Arc::new(jiyu_net::mhr::Authority::load(&m.certificate, &m.key)?);
                let dial: jiyu_net::mhr::Dial = proxy.as_ref().and_then(|p| p.chain_dial()).unwrap_or_else(|| Arc::new(|to| Box::pin(marked_tcp(to))));
                let relay = jiyu_net::mhr::Relay::new(m.options.clone(), dial);
                let front = relay.front().await.map_err(|e| format!("MHR: {e}"))?;
                Some((relay, authority, front))
            }
            None => None,
        };
        let mut bound = Vec::new();
        for listener in &plan.listeners {
            let socket = listener.bind().await.map_err(|e| format!("Proxy {}: {e}", listener.address))?;
            bound.push((listener.clone(), socket));
        }
        let inbound = Arc::new(Explicit {
            rules: plan.rules.clone(), flow_rules: plan.flow_rules.clone(),
            direct_fragment: plan.direct_fragment.clone(), proxy: proxy.clone(), mhr: mhr.clone(),
            direct: direct_dns.clone(), remote: remote_dns.clone(),
        });
        if !plan.tun {
            let stats = Arc::<Stats>::default();
            let mut tasks: Vec<_> = bound.into_iter().map(|(spec, listener)| spec.serve(listener, inbound.dial(), inbound.udp(), stats.inbound.clone())).collect();
            if let Some(carrier) = &proxy {
                let (carrier, log) = (carrier.clone(), log.clone());
                tasks.push(tokio::spawn(carrier.keep(move |level, text| { let _ = log.send(Line { level, text }); })));
            }
            let (stop, _) = watch::channel(false);
            let (ended_tx, ended) = watch::channel(false);
            return Ok(Running {
                stats, log, early: Mutex::new(Some(early)), name: plan.name, system_proxy: plan.system_proxy,
                tun: false, stop, tasks: Mutex::new(tasks), proxy, ended, ended_tx: Arc::new(ended_tx),
                runtime: Mutex::new(None), lanes: Lanes::new(clock, 1),
                #[cfg(windows)]
                _host: host,
            });
        }
        let keys = (StaticSecret::from(plan.private_key), PublicKey::from(peer.public_key), plan.preshared, plan.keepalive);
        let tunn = new_tunn(&keys);
        // a TUN left by an engine that died
        net::down();
        let takes_tcp = mhr.is_some() || proxy.is_some();
        // a proxy's connections on up to three threads (a fourth was 8% more speed for 17% more CPU time);
        // WireGuard's one tunnel in two halves; MHR's scripts answer far below what one thread does
        let wireguard = !takes_tcp && plan.masque.is_none();
        let lanes = Lanes::new(clock, if proxy.is_some() { 3 } else if wireguard { 2 } else { 1 });
        let queues = if takes_tcp { lanes.most() } else { 1 };
        let tun = Tun::open(TUN, queues).map_err(|e| format!("TUN: {e}"))?;
        let mut netlink = Netlink::open()?;
        let v6 = match net::up(&plan.addresses, plan.mtu, &plan.rules, &mut netlink, plan.router) {
            Ok(v6) => v6,
            Err(e) => {
                net::down();
                return Err(e);
            }
        };
        if let Err(e) = super::direct::start() {
            eprintln!("{}: what goes direct is not counted: {e}", crate::SERVICE);
        }
        let tun_index = netlink.index(TUN)?;
        let link = match peer.transport {
            Transport::Udp => Link::Udp(new_udp(address, plan.veil.as_deref()).await.map_err(|e| {
                net::down();
                if e.kind() == std::io::ErrorKind::TimedOut { warp_link::SILENT.into() } else { format!("WireGuard's socket: {e}") }
            })?),
            Transport::Tcp | Transport::Tls => Link::Stream(tokio::sync::Mutex::new(None)),
        };
        let (stop, stop_rx) = watch::channel(false);
        let (ended_tx, ended) = watch::channel(false);
        let stats = Arc::new(Stats::default());
        let (incoming, mut incoming_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        // MHR: the kernel's TCP on a listener of the engine's, else the stack the TUN's packets go to,
        // and what it sends back and takes
        let tun_v4 = plan.addresses.iter().find_map(|(ip, _)| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        });
        let (mut kernel, mut stack_in, mut stack, mut by_kernel, mut by_stack) = (None, None, None, None, None);
        if takes_tcp {
            let apart = tun_v4.filter(|_| !(v6.tunnel && (plan.router || plan.fake_dns))).map(|ip| {
                let (listeners, listener) = tun::apart(ip, plan.mtu, queues)?;
                let (tcp, accepted) = jiyu_net::tun::Tcp::new(listener).map_err(|e| e.to_string())?;
                Ok::<_, String>(((tcp, listeners), accepted))
            });
            match apart {
                Some(Ok((tcp, accepted))) => (kernel, by_kernel) = (Some(tcp), Some(accepted)),
                failed => {
                    if let Some(Err(e)) = failed {
                        eprintln!("{}: Jiyu TUN: {e}; the engine's own stack takes the TCP", crate::SERVICE);
                    }
                    let (to_stack, from_tun) = tokio::sync::mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
                    let (to_tun, from_stack) = tokio::sync::mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
                    let (s, accepted) = jiyu_net::stack::Stack::inbound(plan.mtu, to_tun, from_tun);
                    (stack_in, stack, by_stack) = (Some(to_stack), Some((s, from_stack)), Some(accepted));
                }
            }
        }
        // this host's own apps' TCP past the TUN, which then has only what the host forwards; where it cannot
        // be had, the TUN has it all
        let redirected = if takes_tcp {
            redirect::start(stats.clone()).map_err(|e| eprintln!("{}: the loopback: {e}; the TUN takes the TCP", crate::SERVICE)).ok()
        } else {
            None
        };
        // a proxy's UDP: its flows, and their replies on the way back
        let (udp, flows) = match proxy {
            Some(_) if mhr.is_none() => {
                let (to_tun, replies) = tokio::sync::mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
                let (udp, flows) = jiyu_net::tun::Udp::new(to_tun);
                (Some(udp), Some((flows, replies)))
            }
            _ => (None, None),
        };
        let shape = (wireguard && peer.transport == Transport::Udp && tun_v4.is_some() && jiyu_net::congestion::smooth_upload()).then(Default::default);
        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            tun,
            lanes: lanes.clone(),
            to_send: Stage::new(),
            big: AtomicU64::new(0),
            pumped: Mutex::default(),
            peer: address,
            transport: peer.transport,
            server_name: peer.server_name.clone(),
            hello: peer.hello,
            tricks: peer.tricks.clone(),
            waiting: (shape.is_some() || wireguard && peer.transport != Transport::Udp).then(Default::default),
            shape,
            link: tokio::sync::RwLock::new(Arc::new(link)),
            gso: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            auto_mtu: plan.auto_mtu,
            measured: AtomicU64::new(u64::MAX),
            address: tun_v4,
            echoes: Mutex::default(),
            noise: plan.noise.clone(),
            reserved: plan.reserved,
            veil: plan.veil.clone(),
            padded: plan.padded,
            v6,
            rules: plan.rules,
            flow_rules: plan.flow_rules,
            direct_fragment: plan.direct_fragment,
            remote_dns,
            direct_dns,
            netlink: Mutex::new(netlink),
            routed: Mutex::new(HashMap::new()),
            tun_index,
            stats: stats.clone(),
            log: log.clone(),
            unanswered: AtomicU32::new(0),
            shaken: Mutex::new(warp_link::boottime()),
            connected: AtomicBool::new(false),
            reviving: AtomicBool::new(false),
            reader: Mutex::default(),
            began: Instant::now(),
            keys,
            stop: stop_rx.clone(),
            incoming,
            masque: masque.as_ref().map(|m| m.0.clone()),
            fake: mhr.as_ref().map(|_| Mutex::default()),
            fake_dns: (plan.fake_dns && mhr.is_none()).then(Default::default),
            router: plan.router,
            proxy: proxy.clone(),
            udp,
            kernel,
            stack: stack_in,
        });
        let transport = match peer.hello {
            _ if plan.masque.is_some() => format!("MASQUE in TLS ({})", plan.masque.as_ref().unwrap().hello.name),
            _ if plan.mhr.is_some() => "MHR".into(),
            Some(h) => format!("TLS ({})", h.name),
            None if peer.transport == Transport::Udp => "UDP".into(),
            None => "TCP".into(),
        };
        if !shared.wireguard() && shared.masque.is_none() {
            let what = proxy.as_ref().map_or_else(|| "MHR".to_string(), |p| p.name());
            let over = match (&redirected, &shared.kernel) {
                (Some(_), _) => "the kernel's TCP on the loopback",
                (_, Some(_)) => "the kernel's TCP",
                _ => "the engine's own stack",
            };
            shared.say(2, format!("Rust engine: {what}, {over}, MTU {}, {} rules", plan.mtu, shared.rules.len()));
        } else {
            shared.say(2, format!("Rust engine: WireGuard to {address} over {transport}, MTU {}, {} rules", plan.mtu, shared.rules.len()));
        }
        if peer.transport == Transport::Udp {
            shared.clone().spawn_udp_reader();
        }
        let ended_tx = Arc::new(ended_tx);
        // WireGuard's and MASQUE's go into the TUN from there, and are counted in it
        // shortcut: what a rule sends direct from the local proxy is not counted then; count it in `Explicit` if it is missed
        let counters = if takes_tcp { shared.stats.inbound.clone() } else { Arc::default() };
        let mut tasks: Vec<_> = bound.into_iter().map(|(spec, listener)| spec.serve(listener, inbound.dial(), inbound.udp(), counters.clone())).collect();
        // MASQUE's packets into the TUN; a stream that ends is dialed again, 1 s to 30 s apart
        if let Some((link, mut receive, over)) = masque {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            shared.connected.store(true, Ordering::SeqCst);
            shared.say(2, format!("MASQUE: connected over {over} in {} ms", shared.began.elapsed().as_millis()));
            tasks.push(tokio::spawn(async move {
                let delay = link.plan.options.reconnect_delay;
                let mut room = Arrivals::new();
                loop {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            packets = receive.receive() => match packets {
                                Some(packets) => {
                                    for packet in packets.iter().filter(|p| p.len() <= ARRIVALS) {
                                        if !room.fits(packet.len()) {
                                            shared.arrive(&mut room);
                                        }
                                        let used = room.used;
                                        room.data[used..used + packet.len()].copy_from_slice(packet);
                                        room.add(packet.len());
                                    }
                                    shared.arrive(&mut room);
                                }
                                None => break,
                            }
                        }
                    }
                    *link.send.lock().await = None;
                    shared.say(3, "MASQUE: the tunnel ended; connecting again".into());
                    let mut wait = delay.unwrap_or(Duration::from_secs(1));
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            _ = tokio::time::sleep(wait) => {}
                        }
                        match link.dial().await {
                            Ok((send, r)) => {
                                let over = send.label();
                                *link.send.lock().await = Some(send);
                                receive = r;
                                shared.say(2, format!("MASQUE: connected again over {over}"));
                                break;
                            }
                            Err(e) => {
                                shared.say(3, e);
                                // the hop's delay, else 1 s doubling to 30 s (the core's reconnectBackoff)
                                if delay.is_none() {
                                    wait = (wait * 2).min(Duration::from_secs(30));
                                }
                            }
                        }
                    }
                }
            }));
        }
        if let Some((_, _, front)) = &mhr {
            shared.say(2, format!("MHR: the Google front {front} answered in {} ms", shared.began.elapsed().as_millis()));
        }
        if !shared.wireguard() {
            shared.connected.store(true, Ordering::SeqCst);
        }
        // what was taken of the apps' TCP, served by MHR's relay or carried by the proxy
        if let Some((accept, accepted)) = redirected {
            tasks.extend([accept, spawn_taker(&shared, &stop_rx, accepted, &mhr, &proxy)]);
        }
        match (by_kernel, by_stack) {
            (Some(accepted), _) => tasks.push(spawn_taker(&shared, &stop_rx, accepted, &mhr, &proxy)),
            (_, Some(accepted)) => tasks.push(spawn_taker(&shared, &stop_rx, accepted, &mhr, &proxy)),
            _ => {}
        }
        // the listener's replies, back to their apps
        if shared.kernel.is_some() {
            let shared = shared.clone();
            tasks.push(tokio::spawn(async move {
                if let Some(e) = shared.replies(0).await {
                    shared.say(4, format!("Jiyu TUN: {e}"));
                }
            }));
        }
        // the engine's own stack: its packets into the TUN
        if let Some((stack, mut from_stack)) = stack {
            let (out, mut stop) = (shared.clone(), stop_rx.clone());
            tasks.push(tokio::spawn(async move {
                // the stack lives as long as this task
                let _stack = stack;
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        packet = from_stack.recv() => match packet {
                            Some(packet) => {
                                out.stats.incoming(&packet);
                                let _ = out.tun[0].write(&packet);
                            }
                            None => return,
                        }
                    }
                }
            }));
        }
        if let (Some(proxy), Some((mut flows, mut replies))) = (proxy.clone(), flows) {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            let keeper = (proxy.clone(), shared.clone());
            tasks.push(tokio::spawn(async move { keeper.0.keep(move |level, text| keeper.1.say(level, text)).await }));
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        Some(flow) = flows.recv() => {
                            let (proxy, log) = (proxy.clone(), shared.clone());
                            shared.lanes.run(Arc::default(), async move {
                                let to = flow.dst;
                                if let Err(e) = log.udp_route(flow, &proxy).await {
                                    log.say(1, format!("UDP {}: {e}", log.name_of(to)));
                                }
                            });
                        }
                        Some(reply) = replies.recv() => {
                            shared.stats.incoming(&reply);
                            let _ = shared.tun[0].write(&reply);
                        }
                    }
                }
            }));
        }
        // the server's messages
        {
            let shared = shared.clone();
            tasks.push(tokio::spawn(async move {
                // none on UDP, whose reader takes its messages itself: no room for them then
                let Some(first) = incoming_rx.recv().await else { return };
                let (mut messages, mut room) = (vec![first], Arrivals::new());
                while !messages.is_empty() {
                    shared.receive(messages.iter_mut().map(Vec::as_mut_slice), &mut room).await;
                    messages.clear();
                    incoming_rx.recv_many(&mut messages, 64).await;
                }
            }));
        }
        // the TUN's packets
        {
            let (shared, ended_tx) = (shared.clone(), ended_tx.clone());
            tasks.push(tokio::spawn(async move {
                if let Some(e) = shared.pump(0).await {
                    shared.say(4, format!("TUN: {e}"));
                    let _ = ended_tx.send(true);
                }
            }));
        }
        if shared.waiting.is_some() {
            tasks.push(tokio::spawn(shared.clone().send_waiting()));
        }
        // WireGuard's timers: keepalives, handshake retries and rekeys; the flows' ends
        {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(250));
                let mut n = 0u64;
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        _ = tick.tick() => {}
                    }
                    let runs = shared.wireguard() && !shared.reviving.load(Ordering::SeqCst);
                    let veil = shared.veil.as_ref().filter(|_| runs);
                    for message in veil.and_then(|veil| veil.due()).into_iter().flatten() {
                        // a lost one is said again, and the next are in time too
                        let _ = shared.send_raw(&message).await;
                    }
                    let (message, slept) = if !runs { (None, false) } else {
                        let mut tunn = shared.tunn.lock().unwrap();
                        let (mut out, mut rest) = (vec![0u8; 256], vec![0u8; 256]);
                        let slept = warp_link::slept(&tunn, *shared.shaken.lock().unwrap());
                        let mut message = match tunn.update_timers(&mut out) {
                            TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                            _ => None,
                        };
                        if message.is_none() && veil.is_some_and(|veil| veil.rests())
                            && let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&[], &mut rest)
                        {
                            message = Some(b.to_vec());
                        }
                        (message.filter(|_| !slept), slept)
                    };
                    if slept {
                        shared.over("the computer slept");
                    }
                    if let Some(message) = message {
                        shared.send_wg(message).await;
                    }
                    if let (Some(shape), Some(src)) = (shared.shape.as_ref().filter(|_| runs), shared.address)
                        && let Some(ask) = shape.tick(tokio::time::Instant::now())
                    {
                        shared.ask(shape, &packet::echo(src, ask)).await;
                    }
                    shared.balance();
                    n += 1;
                    if n % 8 == 0 {
                        expire_flows(&shared.stats);
                    }
                    if n % 40 == 0 {
                        jiyu_net::pool::give_back(8 << 20);
                    }
                }
            }));
        }
        // the first handshake now, not at the first packet
        let mut answered = true;
        // Proton's servers and Jiyu's own, udp or tcp
        let waited = plan.proton || shared.veil.is_some() || shared.padded;
        if waited {
            // a server that is filtered here, or is of another version, is said at the connect, as on a phone; `over` waits meanwhile
            shared.reviving.store(true, Ordering::SeqCst);
            answered = shared.shake().await;
            shared.reviving.store(false, Ordering::SeqCst);
        }
        let first = if !shared.wireguard() || waited { None } else {
            let mut tunn = shared.tunn.lock().unwrap();
            let mut out = vec![0u8; 256];
            match tunn.format_handshake_initiation(&mut out, false) {
                TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                _ => None,
            }
        };
        if let Some(message) = first {
            shared.send_wg(message).await;
        }
        let running = Running { stats, log, early: Mutex::new(Some(early)), name: plan.name, system_proxy: plan.system_proxy, tun: true, stop, tasks: Mutex::new(tasks), proxy, ended, ended_tx, runtime: Mutex::new(None), lanes, #[cfg(windows)] _host: host };
        if !answered {
            running.stop().await;
            return Err(if plan.proton { format!("Proton: {}", jiyu_net::proton::SILENT) } else {
                warp_link::SILENT.into()
            });
        }
        Ok(running)
    }

    /// Stops the engine and undoes its routing.
    pub async fn stop(&self) {
        if let Some(proxy) = &self.proxy {
            proxy.goodbye().await;
        }
        let _ = self.stop.send(true);
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        for task in &tasks { task.abort(); }
        for task in tasks { let _ = task.await; }
        if self.tun { net::down(); }
        #[cfg(windows)]
        jiyu_net::spoof::rest();
        let _ = self.ended_tx.send(true);
        if let Some(runtime) = self.runtime.lock().unwrap().take() {
            runtime.shutdown_background();
        }
    }
}

/// Ended TCP connections go after a moment, quiet ones after a while.
fn expire_flows(stats: &Stats) {
    let now = Instant::now();
    stats.flows.lock().unwrap().retain(|flow, s| {
        let idle = s.seen.map_or(Duration::MAX, |t| now - t);
        let limit = if s.ended { Duration::from_secs(2) } else if flow.protocol == packet::TCP { Duration::from_secs(300) } else { Duration::from_secs(60) };
        idle < limit
    });
    stats.blocked.lock().unwrap().retain(|(_, t)| now - *t < Duration::from_secs(30));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Batches sent by two lanes, then one, then two again: never one before another.
    #[tokio::test]
    async fn sends_keep_their_order() {
        let stage = Arc::new(Stage::new());
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut work = stage.work.lock().unwrap().take().unwrap();
        let (second, log) = (stage.clone(), sent.clone());
        tokio::spawn(async move {
            while let Some(mut batch) = work.recv().await {
                tokio::time::sleep(Duration::from_millis(1)).await;
                log.lock().unwrap().push(batch.used);
                batch.clear();
                let _ = second.back.send(batch);
            }
        });
        let mut batch = Departures::default();
        for i in 1..=60 {
            batch.used = i;
            if stage.hand(&mut batch, i % 7 < 5).await.is_none() {
                sent.lock().unwrap().push(batch.used);
                batch.clear();
            }
            assert_eq!(batch.used, 0, "an empty one in its place");
        }
        stage.hand(&mut batch, false).await;
        assert_eq!(*sent.lock().unwrap(), (1..=60).collect::<Vec<_>>());
    }
}
