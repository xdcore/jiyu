//! The running Rust engine: the TUN's packets through boringtun to the server over UDP (or TCP with
//! TunSafe's framing, bare or in a browser's TLS: Proton's Stealth), the app's noise before every handshake initiation, the reserved bytes of WARP,
//! a new socket after handshakes go unanswered (the WireGuard fork's rebind), the DNS of the TUN
//! answered by the rules, and each connection's bytes for the Traffic page.

use super::dns;
use super::net::{self, DNS_IP, MARK, Netlink, RouteKind, TABLE, TUN};
use jiyu_net::noise::Noise;
use jiyu_net::packet::{self, Flow};
use jiyu_net::tunsafe;
use super::plan::{Peer, Plan, Transport};
use super::rules::{self, Action, Rule};
use super::tun::Tun;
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
    remote_dns: SocketAddr,
    direct_dns: SocketAddr,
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
}

/// WARP's MASQUE stream: its send half (None while it is dialed again) and how to dial it.
struct MasqueLink {
    plan: super::plan::Masque,
    send: tokio::sync::Mutex<Option<jiyu_net::masque::Sender>>,
}

impl MasqueLink {
    async fn dial(&self) -> Result<jiyu_net::masque::Stream, String> {
        let keys = self.plan.keys.as_ref().ok_or("MASQUE: no device")?;
        let tcp = marked_tcp(self.plan.edge).await.map_err(|e| format!("MASQUE: {}: {e}", self.plan.edge))?;
        jiyu_net::masque::connect(tcp, keys, &self.plan.server_name, self.plan.hello, self.plan.insecure).await
    }
}

pub struct Running {
    pub stats: Arc<Stats>,
    pub log: broadcast::Sender<Line>,
    pub name: String,
    stop: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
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

async fn marked_tcp(peer: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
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

impl Shared {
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
    async fn outgoing(self: &Arc<Self>, packet: &[u8]) {
        if let Some(p) = packet::parse(packet) {
            if p.flow.protocol == packet::UDP && p.flow.dst == DNS_IP && p.flow.dst_port == 53 {
                let (shared, query, flow) = (self.clone(), p.payload.to_vec(), p.flow);
                tokio::spawn(async move { shared.lookup(query, flow).await });
                return;
            }
            // IPv6 with no IPv6 address in the tunnel: dropped, never sent from the real one
            if p.flow.dst.is_ipv6() && !self.v6.tunnel {
                return;
            }
            self.stats.outgoing(p.flow, packet.len(), p.tcp_end);
        }
        if let Some(masque) = &self.masque {
            let mut send = masque.send.lock().await;
            // a broken stream: dropped until the reader has dialed again
            if let Some(stream) = send.as_mut()
                && jiyu_net::masque::send(stream, packet).await.is_err()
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
                Action::Direct => exchange(self.direct_dns, &query, true).await,
                Action::Proxy => exchange(self.remote_dns, &query, false).await,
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
        }
        if let Some(reply) = packet::udp(flow.dst, flow.dst_port, flow.src, flow.src_port, &answer) {
            let _ = self.tun.write(&reply).await;
        }
    }
}

/// One lookup of a DNS server: through the tunnel (an ordinary socket, which the TUN takes), or
/// directly (marked).
async fn exchange(server: SocketAddr, query: &[u8], direct: bool) -> Option<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    if direct {
        set_mark(socket.as_raw_fd()).ok()?;
    }
    socket.connect(server).ok()?;
    socket.set_nonblocking(true).ok()?;
    let socket = tokio::net::UdpSocket::from_std(socket).ok()?;
    let mut buf = vec![0u8; 65535];
    for _ in 0..2 {
        socket.send(query).await.ok()?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            // the answer to this query (its id), not a stray one
            if n >= 12 && buf[..2] == query[..2] {
                return Some(buf[..n].to_vec());
            }
        }
    }
    None
}

impl Running {
    pub async fn start(plan: Plan) -> Result<Running, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("jiyu-wg").enable_all().build().map_err(|e| format!("the engine's threads: {e}"))?;
        let started = runtime.spawn(Self::start_on(plan)).await;
        match started {
            Ok(Ok(running)) => {
                *running.runtime.lock().unwrap() = Some(runtime);
                Ok(running)
            }
            Ok(Err(e)) => {
                runtime.shutdown_background();
                Err(e)
            }
            Err(e) => {
                runtime.shutdown_background();
                Err(format!("the engine: {e}"))
            }
        }
    }

    /// The start, on the engine's own runtime: its sockets, TUN and tasks are that runtime's.
    async fn start_on(plan: Plan) -> Result<Running, String> {
        if !net::resolved_runs() {
            return Err("systemd-resolved is not running".into());
        }
        let peer = if plan.proton { proton_pick(&plan.peers).await } else { plan.peers[0].clone() };
        let address = resolve(&peer).await?;
        // MASQUE's stream first: no TUN until the edge answers
        let masque = match &plan.masque {
            Some(m) => {
                let link = Arc::new(MasqueLink { plan: m.clone(), send: tokio::sync::Mutex::new(None) });
                let (send, receive) = link.dial().await?;
                *link.send.lock().await = Some(send);
                Some((link, receive))
            }
            None => None,
        };
        let (log, _) = broadcast::channel(256);
        let keys = (StaticSecret::from(plan.private_key), PublicKey::from(peer.public_key), plan.preshared, plan.keepalive);
        let tunn = new_tunn(&keys)?;
        // a TUN left by an engine that died
        net::down();
        let tun = Tun::open(TUN).map_err(|e| format!("TUN: {e}"))?;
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
            remote_dns: plan.remote_dns,
            direct_dns: plan.direct_dns,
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
        });
        let transport = match peer.hello {
            _ if plan.masque.is_some() => format!("MASQUE, HTTP/2 in TLS ({})", plan.masque.as_ref().unwrap().hello.name),
            Some(h) => format!("TLS ({})", h.name),
            None if peer.transport == Transport::Udp => "UDP".into(),
            None => "TCP".into(),
        };
        shared.say(2, format!("Rust engine: WireGuard to {address} over {transport}, MTU {}, {} rules", plan.mtu, shared.rules.len()));
        if peer.transport == Transport::Udp {
            shared.clone().spawn_udp_reader();
        }
        let ended_tx = Arc::new(ended_tx);
        let mut tasks = Vec::new();
        // MASQUE's packets into the TUN; a stream that ends is dialed again, 1 s to 30 s apart
        if let Some((link, mut receive)) = masque {
            let (shared, mut stop) = (shared.clone(), stop_rx.clone());
            shared.connected.store(true, Ordering::SeqCst);
            shared.say(2, format!("MASQUE: connected to {} in {} ms", link.plan.edge, shared.began.elapsed().as_millis()));
            tasks.push(tokio::spawn(async move {
                loop {
                    let mut pending = Vec::new();
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            packets = jiyu_net::masque::receive(&mut receive, &mut pending) => match packets {
                                Some(packets) => for packet in packets {
                                    shared.stats.incoming(&packet);
                                    let _ = shared.tun.write(&packet).await;
                                },
                                None => break,
                            }
                        }
                    }
                    *link.send.lock().await = None;
                    shared.say(3, "MASQUE: the stream ended; connecting again".into());
                    let mut wait = Duration::from_secs(1);
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            _ = tokio::time::sleep(wait) => {}
                        }
                        match link.dial().await {
                            Ok((send, r)) => {
                                *link.send.lock().await = Some(send);
                                receive = r;
                                shared.say(2, "MASQUE: connected again".into());
                                break;
                            }
                            Err(e) => {
                                shared.say(3, e);
                                wait = (wait * 2).min(Duration::from_secs(30));
                            }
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
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        r = shared.tun.read(&mut buf) => match r {
                            Ok(n) => shared.outgoing(&buf[..n]).await,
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
                    let message = if shared.masque.is_some() { None } else {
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
        let first = if shared.masque.is_some() { None } else {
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
        Ok(Running { stats, log, name: plan.name, stop, tasks, ended, ended_tx, runtime: Mutex::new(None) })
    }

    /// Stops the engine and undoes its routing.
    pub async fn stop(&self) {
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
