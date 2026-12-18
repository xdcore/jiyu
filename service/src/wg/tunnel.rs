//! The running Rust engine: the TUN's packets through boringtun to the server over UDP (or TCP with
//! TunSafe's framing, bare or in a browser's TLS: Proton's Stealth), the app's noise before every handshake initiation, the reserved bytes of WARP,
//! a new socket after handshakes go unanswered (the WireGuard fork's rebind), the DNS of the TUN
//! answered by the rules, and each connection's bytes for the Traffic page.

use super::dns;
use super::net::{self, DNS_IP, MARK, Netlink, RouteKind, TABLE, TUN};
use jiyu_net::noise::Noise;
use jiyu_net::packet::{self, Flow};
use jiyu_net::tun::Way;
use jiyu_net::tunsafe;
use super::plan::{Peer, Plan, Transport};
use super::rules::{self, Action, Rule};
use super::proxy::Carrier;
use super::tun::{self, Tun, partial_checksum};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, watch};

/// The handshake rebind (the fork's h_handshake_rebind.go): after this many unanswered initiations
/// with no session to lose, twice as many with one; at most once per RekeyAttemptTime.
const EARLY_REBIND: u32 = 3;
const LIVE_REBIND: u32 = 6;
const REKEY_ATTEMPT: Duration = Duration::from_secs(90);
/// WireGuard's RejectAfterTime: a session older than this has nothing to lose
const REJECT_AFTER: Duration = Duration::from_secs(180);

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
}

/// What the API reads: totals, connections, the names behind addresses.
#[derive(Default)]
pub struct Stats {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub flows: Mutex<HashMap<Flow, FlowStat>>,
    pub names: Mutex<HashMap<IpAddr, String>>,
    /// lookups a rule refused, for the Traffic page: name and when
    pub blocked: Mutex<Vec<(String, Instant)>>,
}

impl Stats {
    fn outgoing(&self, flow: Flow, bytes: usize, ended: bool) {
        self.up.fetch_add(bytes as u64, Ordering::Relaxed);
        let mut flows = self.flows.lock().unwrap();
        let stat = flows.entry(flow).or_default();
        stat.up += bytes as u64;
        stat.seen = Some(Instant::now());
        stat.ended |= ended;
    }

    fn incoming(&self, packet: &[u8]) {
        self.down.fetch_add(packet.len() as u64, Ordering::Relaxed);
        let Some(p) = packet::parse(packet) else { return };
        let f = p.flow;
        let key = Flow { protocol: f.protocol, src: f.dst, src_port: f.dst_port, dst: f.src, dst_port: f.src_port };
        if let Some(stat) = self.flows.lock().unwrap().get_mut(&key) {
            stat.down += packet.len() as u64;
            stat.seen = Some(Instant::now());
            stat.ended |= p.tcp_end;
        }
    }
}

/// The connection to the server: a UDP socket, or a TCP stream that is dialed again when it breaks.
enum Link {
    Udp(tokio::net::UdpSocket),
    /// TCP or TLS: a stream dialed at the first packet
    Stream(tokio::sync::Mutex<Option<(tunsafe::Writer, tunsafe::Send)>>),
}

struct Shared {
    tunn: Mutex<Tunn>,
    tun: Tun,
    peer: SocketAddr,
    transport: Transport,
    server_name: String,
    hello: Option<&'static jiyu_net::tls::Hello>,
    tricks: jiyu_net::fragment::Tricks,
    link: tokio::sync::RwLock<Arc<Link>>,
    // the link's generation: a reader of an older one stops
    generation: AtomicU64,
    noise: Option<Noise>,
    reserved: Option<[u8; 3]>,
    v6: net::V6,
    rules: Vec<Rule>,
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
    // handshakes: initiations unanswered since the last response, the last rebind, a first one done
    unanswered: AtomicU32,
    last_rebind: Mutex<Option<Instant>>,
    connected: AtomicBool,
    began: Instant,
    keys: (StaticSecret, PublicKey, Option<[u8; 32]>, Option<u16>),
    stop: watch::Receiver<bool>,
    // the server's messages, from whichever link reads them, to the one task that handles them
    incoming: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// WARP over MASQUE: the TUN's packets go to its stream instead of WireGuard
    masque: Option<Arc<MasqueLink>>,
    /// MHR: the TUN's TCP is the kernel's, rewritten to the engine's listener (Jiyu TUN) on a TUN apart,
    /// else its packets go to the engine's own stack; its names get fake addresses
    kernel: Option<(jiyu_net::tun::Tcp, Tun)>,
    stack: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    /// a layer-4 proxy: the TUN's TCP goes as MHR's, its UDP by flow
    proxy: Option<Arc<Carrier>>,
    udp: Option<jiyu_net::tun::Udp>,
    fake: Option<Mutex<Fake>>,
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
        let (stream, _, to) = tokio::select! {
            _ = stop.changed() => return,
            taken = accepted.recv() => match taken { Some(t) => t, None => return },
        };
        // the name its address was looked up as, for an app that sends none
        let name = taker.name_of(to);
        let (relay, authority, log) = (relay.clone(), authority.clone(), taker.clone());
        tokio::spawn(async move {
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
            Ech::Lookup(name) => Some(self.direct_dns.ech(name).await?),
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
    pub name: String,
    stop: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    proxy: Option<Arc<Carrier>>,
    /// true once the engine has stopped (by stop, or by an error of its own)
    pub ended: watch::Receiver<bool>,
    ended_tx: Arc<watch::Sender<bool>>,
    // the tunnel's own threads, only while it runs: the service's one thread stays free, and the
    // server's packets and the TUN's go side by side
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        // a runtime dropped in an async context panics; this one lets its tasks go without waiting
        if let Some(runtime) = self.runtime.get_mut().unwrap().take() {
            runtime.shutdown_background();
        }
    }
}

fn new_tunn(keys: &(StaticSecret, PublicKey, Option<[u8; 32]>, Option<u16>)) -> Result<Tunn, String> {
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    Tunn::new(keys.0.clone(), keys.1, keys.2, keys.3, u32::from_le_bytes(index) >> 8, None).map_err(|e| format!("WireGuard: {e}"))
}

fn set_mark(fd: i32) -> std::io::Result<()> {
    let mark = MARK;
    // SAFETY: SO_MARK takes a u32
    let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const u32).cast(), 4) };
    if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// A UDP socket that bypasses the TUN (the tunnel's own), connected to peer.
pub(crate) fn marked_udp(peer: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = std::net::UdpSocket::bind(bind)?;
    set_mark(socket.as_raw_fd())?;
    socket.connect(peer)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// A UDP socket that bypasses the TUN, not connected: QUIC's, a lookup's.
pub(super) fn marked_std_udp(peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = std::net::UdpSocket::bind(bind)?;
    set_mark(socket.as_raw_fd())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(super) async fn marked_tcp(peer: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if peer.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    set_mark(socket.as_raw_fd())?;
    socket.set_nodelay(true)?;
    tokio::time::timeout(Duration::from_secs(5), socket.connect(peer)).await.map_err(|_| std::io::Error::other("TCP connect timed out"))?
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
    let host = format!("{}:{}", peer.host, peer.port);
    tokio::net::lookup_host(host.clone()).await.map_err(|e| format!("{host}: {e}"))?.next().ok_or(format!("{host}: no address"))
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
        let (stream, _, to) = tokio::select! {
            _ = stop.changed() => return,
            taken = accepted.recv() => match taken { Some(t) => t, None => return },
        };
        let (proxy, log) = (proxy.clone(), taker.clone());
        tokio::spawn(async move {
            if let Err(e) = proxy.tcp(stream, to).await {
                log.say(1, format!("{}: {e}", log.name_of(to)));
            }
        });
    }
}

impl Shared {
    /// Whether the packets go into WireGuard, with its handshakes and timers.
    fn wireguard(&self) -> bool {
        self.masque.is_none() && self.fake.is_none() && self.proxy.is_none()
    }

    /// The name an address was looked up as, else the address.
    fn name_of(&self, to: SocketAddr) -> String {
        self.stats.names.lock().unwrap().get(&to.ip()).cloned().unwrap_or_else(|| to.ip().to_string())
    }

    fn say(&self, level: i32, text: String) {
        eprintln!("{}: {text}", crate::SERVICE);
        let _ = self.log.send(Line { level, text });
    }

    /// Sends a WireGuard message: the noise first before an initiation, the reserved bytes in.
    async fn send_wg(self: &Arc<Self>, mut message: Vec<u8>) {
        if message.first() == Some(&1) {
            // after a rebind the new session's own initiation goes, not the old one's
            if self.on_initiation().await {
                let mut tunn = self.tunn.lock().unwrap();
                let mut out = vec![0u8; 256];
                if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, false) {
                    message = b.to_vec();
                }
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
        if let Err(e) = self.send_raw(&message).await {
            self.say(1, format!("WireGuard: send: {e}"));
        }
    }

    async fn send_raw(self: &Arc<Self>, packet: &[u8]) -> std::io::Result<()> {
        let link = self.link.read().await.clone();
        match &*link {
            Link::Udp(socket) => socket.send(packet).await.map(|_| ()),
            Link::Stream(writer) => {
                let mut writer = writer.lock().await;
                if writer.is_none() {
                    *writer = Some((self.dial_tcp().await?, tunsafe::Send::default()));
                }
                if packet.len() > (1 << 14) - 1 {
                    return Err(std::io::Error::other("a packet too long for TunSafe's frame"));
                }
                let (stream, framer) = writer.as_mut().unwrap();
                let frame = framer.frame(packet);
                let result = stream.write_all(&frame).await;
                if result.is_err() {
                    *writer = None; // dialed again at the next packet
                }
                result
            }
        }
    }

    /// The stream link's writer, with its reader: TCP, or a browser's TLS on it for Stealth.
    async fn dial_tcp(self: &Arc<Self>) -> std::io::Result<tunsafe::Writer> {
        let tls = self.hello.map(|h| (self.server_name.as_str(), h));
        let (mut read, write) = tunsafe::open(marked_tcp(self.peer).await?, tls, &self.tricks).await?;
        let shared = self.clone();
        let generation = self.generation.load(Ordering::SeqCst);
        let mut stop = self.stop.clone();
        tokio::spawn(async move {
            let mut frames = tunsafe::Receive::default();
            loop {
                let packet = tokio::select! {
                    _ = stop.changed() => return,
                    r = frames.packet(&mut read) => r,
                };
                let Ok(packet) = packet else { return };
                if shared.generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                if shared.incoming.send(packet).is_err() {
                    return;
                }
            }
        });
        Ok(write)
    }

    /// An initiation goes out: unanswered ones count up to a rebind; whether one was done.
    async fn on_initiation(self: &Arc<Self>) -> bool {
        let unanswered = self.unanswered.fetch_add(1, Ordering::SeqCst) + 1;
        let stale = {
            let tunn = self.tunn.lock().unwrap();
            tunn.stats().0.is_none_or(|d| d > REJECT_AFTER)
        };
        if (stale && unanswered > EARLY_REBIND) || unanswered > LIVE_REBIND {
            let due = self.last_rebind.lock().unwrap().is_none_or(|t| t.elapsed() >= REKEY_ATTEMPT);
            if due {
                *self.last_rebind.lock().unwrap() = Some(Instant::now());
                self.unanswered.store(0, Ordering::SeqCst);
                return self.rebind(unanswered - 1).await;
            }
        }
        false
    }

    /// A new socket (a new port: a new 5-tuple for the NAT and the filter) and a new session, whose
    /// first packets are the noise and an initiation, as at a first connect.
    async fn rebind(self: &Arc<Self>, unanswered: u32) -> bool {
        let link = match self.transport {
            Transport::Udp => match marked_udp(self.peer) {
                Ok(socket) => Link::Udp(socket),
                Err(e) => {
                    self.say(3, format!("WireGuard: a new socket: {e}"));
                    return false;
                }
            },
            Transport::Tcp | Transport::Tls => Link::Stream(tokio::sync::Mutex::new(None)),
        };
        self.generation.fetch_add(1, Ordering::SeqCst);
        *self.link.write().await = Arc::new(link);
        if let Ok(tunn) = new_tunn(&self.keys) {
            *self.tunn.lock().unwrap() = tunn;
        }
        self.say(2, format!("WireGuard: {unanswered} handshakes unanswered: a new socket"));
        if self.transport == Transport::Udp {
            self.clone().spawn_udp_reader();
        }
        true
    }

    fn spawn_udp_reader(self: Arc<Self>) {
        let generation = self.generation.load(Ordering::SeqCst);
        tokio::spawn(async move {
            let link = self.link.read().await.clone();
            let Link::Udp(socket) = &*link else { return };
            let mut buf = vec![0u8; 65536];
            let mut stop = self.stop.clone();
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    r = socket.recv(&mut buf) => match r {
                        Ok(n) => {
                            if self.generation.load(Ordering::SeqCst) != generation {
                                return;
                            }
                            if self.incoming.send(buf[..n].to_vec()).is_err() {
                                return;
                            }
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            }
        });
    }

    /// A message from the server: decrypted into the TUN, and what WireGuard answers sent back. out
    /// is the one task's buffer, kept from message to message.
    async fn receive(self: &Arc<Self>, mut message: Vec<u8>, out: &mut [u8]) {
        if message.is_empty() {
            return;
        }
        if self.reserved.is_some() && message.len() >= 4 && (1..=4).contains(&message[0]) {
            message[1..4].fill(0);
        }
        let response = message[0] == 2;
        let (mut to_network, mut to_tun) = (Vec::new(), Vec::new());
        {
            let mut tunn = self.tunn.lock().unwrap();
            let mut input: &[u8] = &message;
            loop {
                match tunn.decapsulate(None, input, out) {
                    TunnResult::WriteToNetwork(b) => {
                        to_network.push(b.to_vec());
                        input = &[]; // the queued packets, until Done
                    }
                    TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                        to_tun.push(b.to_vec());
                        break;
                    }
                    TunnResult::Err(_) | TunnResult::Done => break,
                }
            }
        }
        if response {
            self.unanswered.store(0, Ordering::SeqCst);
            if !self.connected.swap(true, Ordering::SeqCst) {
                self.say(2, format!("WireGuard: connected to {} in {} ms", self.peer, self.began.elapsed().as_millis()));
            }
        }
        for message in to_network {
            self.send_wg(message).await;
        }
        for packet in to_tun {
            self.stats.incoming(&packet);
            let _ = self.tun.write(&packet).await;
        }
    }

    /// A packet from the TUN: a lookup to the engine's DNS answered here, anything else to the server.
    async fn outgoing(self: &Arc<Self>, raw: &mut [u8]) {
        let (header, packet) = raw.split_at_mut(self.tun.header);
        let packet = &mut *packet;
        let parsed = packet::parse(packet);
        if let Some(p) = &parsed {
            if p.flow.protocol == packet::UDP && p.flow.dst == DNS_IP && p.flow.dst_port == 53 {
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
        // the kernel's TCP: into the listener's TUN, rewritten; nothing else is carried
        if let Some((tcp, listeners)) = &self.kernel {
            let seen = parsed.map(|p| (p.flow, p.tcp_end));
            match (tcp.rewrite(packet, partial_checksum(header), Way::Out), seen) {
                (Some(()), Some((flow, end))) => self.stats.outgoing(flow, packet.len(), end),
                // UDP refused at once, so QUIC falls back to TCP without waiting
                (None, Some((flow, _))) if flow.protocol == packet::UDP => {
                    if let Some(refused) = packet::port_unreachable(packet) {
                        let _ = self.tun.write(&refused).await;
                    }
                    return;
                }
                _ => return,
            }
            let _ = listeners.write_back(raw).await;
            return;
        }
        if let Some(p) = &parsed {
            self.stats.outgoing(p.flow, packet.len(), p.tcp_end);
        }
        if let Some(stack) = &self.stack {
            let _ = stack.send(packet.to_vec());
            return;
        }
        if let Some(masque) = &self.masque {
            let mut send = masque.send.lock().await;
            // a broken stream: dropped until the reader has dialed again
            if let Some(stream) = send.as_mut()
                && stream.send(packet).await.is_err()
            {
                *send = None;
            }
            return;
        }
        let message = {
            let mut tunn = self.tunn.lock().unwrap();
            let mut out = vec![0u8; packet.len() + 256];
            match tunn.encapsulate(packet, &mut out) {
                TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                _ => None,
            }
        };
        if let Some(message) = message {
            self.send_wg(message).await;
        }
    }

    /// A lookup: refused when a rule blocks the name, asked of the direct DNS when one sends it
    /// direct, of the remote DNS through the tunnel otherwise; each address then routed the way the
    /// first rule that matches the name or the address says, before the answer goes back.
    async fn lookup(&self, query: Vec<u8>, flow: Flow) {
        let Some(question) = dns::question(&query) else { return };
        let by_name = rules::decide(&self.rules, Some(&question.name), None);
        // no IPv6 in the tunnel: no IPv6 address, so apps go straight to IPv4
        let answer = if question.qtype == dns::TYPE_AAAA && !self.v6.tunnel {
            dns::empty(&query)
        } else {
            match by_name {
                Action::Block => {
                    self.stats.blocked.lock().unwrap().push((question.name.clone(), Instant::now()));
                    dns::refused(&query)
                }
                Action::Direct => self.direct_dns.ask(&query).await.ok(),
                // MHR carries no DNS: a name is all it needs, so it gets a fake address
                Action::Proxy if self.fake.is_some() => match question.qtype {
                    dns::TYPE_A => dns::fake_a(&query, self.fake.as_ref().unwrap().lock().unwrap().of(&question.name)),
                    _ => dns::empty(&query),
                },
                Action::Proxy => match &self.proxy {
                    Some(proxy) => proxy.resolve(&query).await,
                    None => self.remote_dns.ask(&query).await.ok(),
                },
            }
        };
        let Some(answer) = answer else { return };
        let mut routes = Vec::new();
        {
            let mut names = self.stats.names.lock().unwrap();
            let mut routed = self.routed.lock().unwrap();
            for (ip, _ttl) in dns::addresses(&answer) {
                names.insert(ip, question.name.clone());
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
            crate::killswitch::allow_direct(&direct);
        }
        if let Some(reply) = packet::udp(flow.dst, flow.dst_port, flow.src, flow.src_port, &answer) {
            let _ = self.tun.write(&reply).await;
        }
    }
}

impl Running {
    pub async fn start(plan: Plan) -> Result<Running, String> {
        // where connections end here (a proxy's, MHR's) they and the TUN's packets take turns on one thread:
        // what comes meanwhile goes on in fewer, bigger packets, for less CPU time than two threads that
        // wake each other for each. WireGuard's packets stay one by one: two threads, a quarter faster
        // at their limit, cost the same on a line of 200 Mbit/s
        let workers = if plan.proxy.is_some() || plan.mhr.is_some() { 1 } else { 2 };
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).thread_name("jiyu-wg").enable_all().build().map_err(|e| format!("the engine's threads: {e}"))?;
        let mut threads = Threads(Some(runtime));
        let started = threads.0.as_ref().map(|r| r.spawn(Self::start_on(plan))).expect("the runtime").await;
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
    async fn start_on(plan: Plan) -> Result<Running, String> {
        if !net::resolved_runs() {
            return Err("systemd-resolved is not running".into());
        }
        let peer = if plan.proton { proton_pick(&plan.peers).await } else { plan.peers[0].clone() };
        let address = resolve(&peer).await?;
        // the DNS servers; one given by name is looked up now, before the names are the tunnel's
        let ways = jiyu_net::dns::Ways { udp: Arc::new(|to| marked_std_udp(to).and_then(tokio::net::UdpSocket::from_std)), tcp: Arc::new(|to| Box::pin(marked_tcp(to))) };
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
        // MHR's relay and CA, and a front that answers: no TUN until one does
        let mhr = match &plan.mhr {
            Some(m) => {
                let authority = Arc::new(jiyu_net::mhr::Authority::load(&m.certificate, &m.key)?);
                let dial: jiyu_net::mhr::Dial = Arc::new(|to| Box::pin(marked_tcp(to)));
                let relay = jiyu_net::mhr::Relay::new(m.options.clone(), dial);
                let front = relay.front().await.map_err(|e| format!("MHR: {e}"))?;
                Some((relay, authority, front))
            }
            None => None,
        };
        // a proxy's server, Argo's signed in to: no TUN until it answers
        let proxy = match &plan.proxy {
            Some(p) => Some(Carrier::start(p, ways, &plan.remote_dns, &plan.dns_tls, &direct_dns, &remote_dns).await?),
            None => None,
        };
        let (log, _) = broadcast::channel(256);
        let keys = (StaticSecret::from(plan.private_key), PublicKey::from(peer.public_key), plan.preshared, plan.keepalive);
        let tunn = new_tunn(&keys)?;
        // a TUN left by an engine that died
        net::down();
        let takes_tcp = mhr.is_some() || proxy.is_some();
        let tun = Tun::open(TUN, takes_tcp).map_err(|e| format!("TUN: {e}"))?;
        let mut netlink = Netlink::open()?;
        let v6 = match net::up(&plan.addresses, plan.mtu, &plan.rules, &mut netlink) {
            Ok(v6) => v6,
            Err(e) => {
                net::down();
                return Err(e);
            }
        };
        let tun_index = netlink.index(TUN)?;
        let link = match peer.transport {
            Transport::Udp => Link::Udp(marked_udp(address).map_err(|e| {
                net::down();
                format!("WireGuard's socket: {e}")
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
            let apart = tun_v4.map(|ip| {
                let (listeners, listener) = tun::apart(ip, plan.mtu)?;
                let (tcp, accepted) = jiyu_net::tun::Tcp::new(listener).map_err(|e| e.to_string())?;
                Ok::<_, String>(((tcp, listeners), accepted))
            });
            match apart {
                Some(Ok((tcp, accepted))) => {
                    if let Err(e) = tun.offload() {
                        eprintln!("{}: the TUN's offloads: {e}", crate::SERVICE);
                    }
                    (kernel, by_kernel) = (Some(tcp), Some(accepted));
                }
                failed => {
                    if let Some(Err(e)) = failed {
                        eprintln!("{}: Jiyu TUN: {e}; the engine's own stack takes the TCP", crate::SERVICE);
                    }
                    let (to_stack, from_tun) = tokio::sync::mpsc::unbounded_channel();
                    let (to_tun, from_stack) = tokio::sync::mpsc::unbounded_channel();
                    let (s, accepted) = jiyu_net::stack::Stack::inbound(plan.mtu, to_tun, from_tun);
                    (stack_in, stack, by_stack) = (Some(to_stack), Some((s, from_stack)), Some(accepted));
                }
            }
        }
        // a proxy's UDP: its flows, and their replies on the way back
        let (udp, flows) = match proxy {
            Some(_) => {
                let (to_tun, replies) = tokio::sync::mpsc::unbounded_channel();
                let (udp, flows) = jiyu_net::tun::Udp::new(to_tun);
                (Some(udp), Some((flows, replies)))
            }
            None => (None, None),
        };
        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            tun,
            peer: address,
            transport: peer.transport,
            server_name: peer.server_name.clone(),
            hello: peer.hello,
            tricks: peer.tricks.clone(),
            link: tokio::sync::RwLock::new(Arc::new(link)),
            generation: AtomicU64::new(0),
            noise: plan.noise.clone(),
            reserved: plan.reserved,
            v6,
            rules: plan.rules,
            remote_dns,
            direct_dns,
            netlink: Mutex::new(netlink),
            routed: Mutex::new(HashMap::new()),
            tun_index,
            stats: stats.clone(),
            log: log.clone(),
            unanswered: AtomicU32::new(0),
            last_rebind: Mutex::new(None),
            connected: AtomicBool::new(false),
            began: Instant::now(),
            keys,
            stop: stop_rx.clone(),
            incoming,
            masque: masque.as_ref().map(|m| m.0.clone()),
            fake: mhr.as_ref().map(|_| Mutex::default()),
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
            let over = if shared.kernel.is_some() { "the kernel's TCP" } else { "the engine's own stack" };
            shared.say(2, format!("Rust engine: {what}, {over}, MTU {}, {} rules", plan.mtu, shared.rules.len()));
        } else {
            shared.say(2, format!("Rust engine: WireGuard to {address} over {transport}, MTU {}, {} rules", plan.mtu, shared.rules.len()));
        }
        if peer.transport == Transport::Udp {
            shared.clone().spawn_udp_reader();
        }
        let ended_tx = Arc::new(ended_tx);
        let mut tasks = Vec::new();
        // MASQUE's packets into the TUN; a stream that ends is dialed again, 1 s to 30 s apart
        if let Some((link, mut receive, over)) = masque {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            shared.connected.store(true, Ordering::SeqCst);
            shared.say(2, format!("MASQUE: connected over {over} in {} ms", shared.began.elapsed().as_millis()));
            tasks.push(tokio::spawn(async move {
                let delay = link.plan.options.reconnect_delay;
                loop {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            packets = receive.receive() => match packets {
                                Some(packets) => for packet in packets {
                                    shared.stats.incoming(&packet);
                                    let _ = shared.tun.write(&packet).await;
                                },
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
        match (by_kernel, by_stack) {
            (Some(accepted), _) => tasks.push(spawn_taker(&shared, &stop_rx, accepted, &mhr, &proxy)),
            (_, Some(accepted)) => tasks.push(spawn_taker(&shared, &stop_rx, accepted, &mhr, &proxy)),
            _ => {}
        }
        // the listener's replies, back to their apps
        if shared.kernel.is_some() {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            tasks.push(tokio::spawn(async move {
                let Some((tcp, listeners)) = &shared.kernel else { return };
                let mut buf = vec![0u8; 65536 + listeners.header];
                loop {
                    let n = tokio::select! {
                        _ = stop.changed() => return,
                        r = listeners.read(&mut buf) => match r {
                            Ok(n) if n < listeners.header => continue,
                            Ok(n) => n,
                            Err(e) => return shared.say(4, format!("Jiyu TUN: {e}")),
                        }
                    };
                    let (header, packet) = buf[..n].split_at_mut(listeners.header);
                    if tcp.rewrite(packet, partial_checksum(header), Way::Back).is_some() {
                        shared.stats.incoming(packet);
                        let _ = shared.tun.write_back(&buf[..n]).await;
                    }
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
                                let _ = out.tun.write(&packet).await;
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
                            tokio::spawn(async move {
                                let to = flow.dst;
                                if let Err(e) = proxy.udp(flow).await {
                                    log.say(1, format!("UDP {}: {e}", log.name_of(to)));
                                }
                            });
                        }
                        Some(reply) = replies.recv() => {
                            shared.stats.incoming(&reply);
                            let _ = shared.tun.write(&reply).await;
                        }
                    }
                }
            }));
        }
        // the server's messages
        {
            let shared = shared.clone();
            tasks.push(tokio::spawn(async move {
                let mut out = vec![0u8; 65536 + 64];
                while let Some(message) = incoming_rx.recv().await {
                    shared.receive(message, &mut out).await;
                }
            }));
        }
        // the TUN's packets
        {
            let (shared, mut stop, ended_tx) = (shared.clone(), stop_rx.clone(), ended_tx.clone());
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65536 + shared.tun.header];
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        r = shared.tun.read(&mut buf) => match r {
                            Ok(n) if n < shared.tun.header => {}
                            Ok(n) => shared.outgoing(&mut buf[..n]).await,
                            Err(e) => {
                                shared.say(4, format!("TUN: {e}"));
                                let _ = ended_tx.send(true);
                                return;
                            }
                        }
                    }
                }
            }));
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
                    let message = if !shared.wireguard() { None } else {
                        let mut tunn = shared.tunn.lock().unwrap();
                        let mut out = vec![0u8; 256];
                        match tunn.update_timers(&mut out) {
                            TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                            _ => None,
                        }
                    };
                    if let Some(message) = message {
                        shared.send_wg(message).await;
                    }
                    n += 1;
                    if n % 8 == 0 {
                        expire_flows(&shared.stats);
                    }
                }
            }));
        }
        // the first handshake now, not at the first packet
        let first = if !shared.wireguard() { None } else {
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
        Ok(Running { stats, log, name: plan.name, stop, tasks, proxy, ended, ended_tx, runtime: Mutex::new(None) })
    }

    /// Stops the engine and undoes its routing.
    pub async fn stop(&self) {
        if let Some(proxy) = &self.proxy {
            proxy.goodbye().await;
        }
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
        net::down();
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
