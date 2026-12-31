//! Jiyu Stealth's server: WireGuard that only Jiyu speaks (jiyu_net::stealth), by UDP and by TCP, the second in a browser's TLS or behind a
//! Cloudflare Worker (worker.js). Its TLS port is VMess's too, where their settings have that one: once TLS is off, the first
//! bytes tell whose a connection is; and whoever has no key finds a web server there, with its site. One thread has the UDP, the TUN and every tunnel, so nothing waits for a
//! lock and a small packet goes on at once; the TCP ways' TLS and WebSockets are on others.

use base64::Engine as _;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use jiyu_net::offload::{self, Joiner, VIRTIO};
use jiyu_net::serve;
use jiyu_net::stealth::{self, Veil};
use jiyu_net::tunsafe;
use jiyu_net::turn;
use jiyu_net::v2ray::Stream;
use jiyu_serverside::{Front, HOST, Kind, escaped, files, in_tls, listen, port, random, text, users, vmess};
use quinn_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tun::Tun;

const SERVICE: &str = HOST;

/// The service's own TUN, as it is.
#[allow(dead_code)]
#[path = "../../../service/src/wg/tun.rs"]
mod tun;

/// What it asks of the system, and what this server does.
mod net {
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub const TUN: &str = "jiyu0";
    /// The users' addresses, the first the server's
    pub const NETWORK: [u8; 3] = [10, 74, 30];
    /// With what goes around it a packet is 1489 bytes at most, whole on every usual line, PPPoE's 1492 too
    const MTU: &str = "1420";

    pub fn run(program: &str, args: &[&str]) -> Result<(), String> {
        let output = Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| format!("{program}: {e}"))?;
        if output.status.success() { Ok(()) } else { Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim())) }
    }

    fn nft(rules: &str) -> Result<(), String> {
        let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("nft: {e} (install nftables)"))?;
        child.stdin.take().expect("piped").write_all(rules.as_bytes()).map_err(|e| e.to_string())?;
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        if output.status.success() { Ok(()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&output.stderr).trim())) }
    }

    /// What a firewall of iptables' (ufw's, Docker's) would drop of what is forwarded.
    const FORWARD: [&[&str]; 2] = [&["-i", TUN, "-j", "ACCEPT"], &["-o", TUN, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]];

    /// The TUN's address, and its packets on to the internet as the server's own; never into the server's own network, nor
    /// from one user to another.
    pub fn up() -> Result<(), String> {
        let [a, b, c] = NETWORK;
        run("ip", &["addr", "replace", &format!("{a}.{b}.{c}.1/24"), "dev", TUN])?;
        run("ip", &["link", "set", "dev", TUN, "mtu", MTU, "up"])?;
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))?;
        nft(&format!("table inet jiyu_stealth {{}}
            delete table inet jiyu_stealth
            table inet jiyu_stealth {{
                chain forward {{
                    type filter hook forward priority filter; policy accept;
                    iifname \"{TUN}\" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
                    iifname \"{TUN}\" tcp flags syn tcp option maxseg size set rt mtu
                    oifname \"{TUN}\" tcp flags syn tcp option maxseg size set rt mtu
                }}
                chain out {{
                    type nat hook postrouting priority srcnat; policy accept;
                    ip saddr {a}.{b}.{c}.0/24 oifname != \"{TUN}\" masquerade
                }}
            }}"))?;
        for rule in FORWARD {
            if run("iptables", &[&["-C", "FORWARD"], rule].concat()).is_err() {
                // without iptables nothing of its is in the way
                let _ = run("iptables", &[&["-I", "FORWARD"], rule].concat());
            }
        }
        Ok(())
    }

    pub fn down() {
        let _ = nft("delete table inet jiyu_stealth\n");
        for rule in FORWARD {
            let _ = run("iptables", &[&["-D", "FORWARD"], rule].concat());
        }
    }
}

/// Of a TUN's packets at a time: more wait for the next
const DEPARTURES: usize = 128 << 10;
/// The packets joined on their way to the TUN: they stay in the processor's cache
const ARRIVALS: usize = 256 << 10;
/// A datagram, or as many as the kernel joined
const SLOT: usize = 1 << 16;
/// The bytes and the datagrams one send may have
const BYTES: usize = 65_000;
/// Packets that wait for a TCP way: more are dropped, as on a full line, so that their connections go slower
// shortcut: in their order; where uploads and calls share one, jiyu_net::tunsafe::Waiting has the small ones go first
const WAITING: usize = 128;
/// How long a TCP connection's first message may take
const FIRST: Duration = Duration::from_secs(60);
/// A TCP way with nothing in it so long has nobody at its end: they say something each 25 s
const SILENT: Duration = Duration::from_secs(180);

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn main() -> std::process::ExitCode {
    jiyu_serverside::main(Kind {
        name: SERVICE,
        new: || json!({"host": "", "port": 3478, "tls_port": 443, "worker": "", "domain": "", "certificate": "", "key": "", "site": "", "private_key": b64(&random::<32>()), "users": []}),
        user,
        links,
        run,
    })
}

fn user(settings: &Value) -> Result<Value, String> {
    let [a, b, c] = net::NETWORK;
    let taken = |address: &str| users(settings).iter().any(|user| user["address"] == address);
    let address = (2..255).map(|d| format!("{a}.{b}.{c}.{d}")).find(|address| !taken(address)).ok_or("no address is left for another user")?;
    Ok(json!({"private_key": b64(&random::<32>()), "address": address}))
}

/// By UDP, by TLS, which asks for the name its certificate has, and by the Worker once the settings have its name.
fn links(settings: &Value, user: &Value) -> Vec<String> {
    let Ok(private) = jiyu_net::proton::key(text(settings, "private_key")) else { return vec![] };
    let public = PublicKey::from(&StaticSecret::from(private));
    let link = |host: &str, port: &Value, way: &str, name: &str| {
        let name = if name.is_empty() { String::new() } else { format!("&host={name}") };
        format!("jiyu://{}@{host}:{port}?publickey={}&address={}/32&way={way}{name}&keepalive=25#{}%20{way}",
            escaped(text(user, "private_key")), escaped(&b64(public.as_bytes())), text(user, "address"), escaped(text(user, "name")))
    };
    let (host, worker) = (text(settings, "host"), text(settings, "worker"));
    let mut links = vec![link(host, &settings["port"], "udp", ""), link(host, &settings["tls_port"], "tcp", text(settings, "domain"))];
    if !worker.is_empty() {
        links.push(link(worker, &json!(443), "worker", ""));
    }
    links
}

/// Where a user is now.
#[derive(Clone)]
enum Place {
    /// its address, and ours that it speaks to
    Udp(SocketAddr, Option<IpAddr>),
    /// an empty message there: what came was nobody's
    Stream(mpsc::Sender<Vec<u8>>),
}

struct User {
    name: String,
    tunn: Tunn,
    /// what goes to them is a stream of its own
    veil: Veil,
    address: Ipv4Addr,
    at: Option<Place>,
}

/// The UDP socket.
struct Wire {
    socket: UdpSocket,
    state: UdpSocketState,
}

impl Wire {
    fn new(port: u16) -> std::io::Result<Wire> {
        use std::os::fd::AsRawFd;
        // shortcut: IPv4 alone; for users with IPv6 bind a second one
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
        let state = UdpSocketState::new((&socket).into())?;
        jiyu_net::warp_link::roomy(&socket);
        // quinn's are never cut, WireGuard's may be: one too long for some line on the way were lost for good
        let value = libc::IP_PMTUDISC_OMIT;
        // SAFETY: setsockopt with an int
        unsafe { libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, (&raw const value).cast(), 4) };
        Ok(Wire { socket: UdpSocket::from_std(socket)?, state })
    }

    /// Sends `data` as datagrams of `size` bytes, the last with what is left. A full socket loses them, as a full line does.
    fn send(&self, to: SocketAddr, from: Option<IpAddr>, data: &[u8], size: usize) {
        let transmit = |contents, segment_size| Transmit { destination: to, ecn: None, contents, segment_size, src_ip: from };
        let several = data.len() > size;
        let sent = self.state.try_send((&self.socket).into(), &transmit(data, several.then_some(size)));
        // a network card that cannot cut them itself: one by one
        if several && sent.is_err_and(|e| e.kind() != std::io::ErrorKind::WouldBlock) {
            for one in data.chunks(size) {
                let _ = self.state.try_send((&self.socket).into(), &transmit(one, None));
            }
        }
    }
}

struct Server {
    private: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    /// for what comes, and what goes to nobody known
    veil: Veil,
    turn: turn::Server,
    wire: Wire,
    tun: Arc<Tun>,
    users: Vec<User>,
    by_key: HashMap<[u8; 32], usize>,
    /// by the number its messages are to
    by_index: HashMap<u32, usize>,
    by_address: HashMap<Ipv4Addr, usize>,
    /// packets on their way to the TUN
    room: Vec<u8>,
    used: usize,
    joiner: Joiner,
    /// packets on their way to the users: whose each is
    out: Vec<u8>,
    filled: usize,
    going: Vec<(Range<usize>, usize)>,
    /// where a big packet's are made, and a message
    split: Vec<u8>,
    message: Vec<u8>,
}

impl Server {
    fn new(settings: &Value, port: u16, tun: Arc<Tun>) -> Result<Server, String> {
        let private = StaticSecret::from(jiyu_net::proton::key(text(settings, "private_key"))?);
        let public = PublicKey::from(&private);
        let limiter = Arc::new(RateLimiter::new(&public, 100));
        // its realm goes over the wire in the clear: never the domain, which a filter would learn there. The address, where the server's card has another
        let turn = turn::Server::new(public.as_bytes(), "", text(settings, "host").parse().ok());
        let mut server = Server {
            veil: Veil::new(public.as_bytes()), turn, private, public, limiter,
            wire: Wire::new(port).map_err(|e| format!("UDP port {port}: {e}"))?, tun,
            users: vec![], by_key: HashMap::new(), by_index: HashMap::new(), by_address: HashMap::new(),
            room: vec![0; ARRIVALS], used: 0, joiner: Joiner::default(),
            out: vec![0; 2 * DEPARTURES], filled: 0, going: vec![], split: vec![], message: vec![],
        };
        for user in users(settings) {
            let name = text(user, "name").to_string();
            let key = PublicKey::from(&StaticSecret::from(jiyu_net::proton::key(text(user, "private_key")).map_err(|e| format!("{name}: {e}"))?));
            let address: Ipv4Addr = text(user, "address").parse().map_err(|_| format!("{name}: the address is none"))?;
            // 24 bits, as boringtun has its own 8 after them
            let index = loop {
                let index = u32::from_le_bytes(random()) >> 8;
                if !server.by_index.contains_key(&index) {
                    break index;
                }
            };
            let place = server.users.len();
            server.by_index.insert(index, place);
            server.by_key.insert(key.to_bytes(), place);
            server.by_address.insert(address, place);
            let tunn = Tunn::new(server.private.clone(), key, None, None, index, Some(server.limiter.clone()));
            server.users.push(User { name, tunn, veil: Veil::new(server.public.as_bytes()), address, at: None });
        }
        Ok(server)
    }

    /// A message of WireGuard's own to where someone is, `who` where that is known.
    fn send(&mut self, who: Option<usize>, to: &Place, message: &[u8]) {
        match to {
            Place::Udp(to, from) => {
                who.map_or(&self.veil, |who| &self.users[who].veil).seal(message, &mut self.split);
                self.wire.send(*to, *from, &self.split, self.split.len());
            }
            Place::Stream(stream) => drop(stream.try_send(message.to_vec())),
        }
    }

    /// Whose a message is.
    fn whose(&mut self, from: &Place, message: &[u8]) -> Option<usize> {
        let index = match Tunn::parse_incoming_packet(message).ok()? {
            Packet::HandshakeInit(init) => {
                // its MACs first: a stranger's costs next to nothing
                let (ip, mut cookie) = (match from { Place::Udp(from, _) => Some(from.ip()), Place::Stream(_) => None }, [0u8; 64]);
                match self.limiter.verify_packet(ip, message, &mut cookie) {
                    Ok(_) => {}
                    Err(TunnResult::WriteToNetwork(cookie)) => {
                        let cookie = cookie.to_vec();
                        self.send(None, from, &cookie);
                        return None;
                    }
                    Err(_) => return None,
                }
                let who = parse_handshake_anon(&self.private, &self.public, &init).ok()?;
                return self.by_key.get(&who.peer_static_public).copied();
            }
            Packet::HandshakeResponse(p) => p.receiver_idx,
            Packet::PacketCookieReply(p) => p.receiver_idx,
            Packet::PacketData(p) => p.receiver_idx,
        };
        self.by_index.get(&(index >> 8)).copied()
    }

    /// A message that came: its packet to the TUN's batch, and what WireGuard answers sent back.
    fn take(&mut self, from: &Place, message: &[u8]) {
        let Some(who) = self.whose(from, message) else {
            if let Place::Stream(stream) = from {
                let _ = stream.try_send(vec![]);
            }
            return;
        };
        if self.used + message.len() + 256 > self.room.len() {
            self.arrive();
        }
        let ip = match from { Place::Udp(from, _) => Some(from.ip()), Place::Stream(_) => None };
        let (mut input, mut answers) = (message, Vec::new());
        loop {
            let user = &mut self.users[who];
            match user.tunn.decapsulate(ip, input, &mut self.room[self.used..]) {
                TunnResult::WriteToNetwork(answer) => {
                    answers.push(answer.to_vec());
                    input = &[]; // the queued packets, until Done
                }
                TunnResult::WriteToTunnelV4(packet, source) => {
                    let length = packet.len();
                    if source == user.address {
                        self.joiner.add(&self.room, self.used..self.used + length);
                        self.used += length;
                    }
                    break;
                }
                TunnResult::Done | TunnResult::WriteToTunnelV6(..) => break,
                TunnResult::Err(_) => return,
            }
        }
        // it is theirs, wherever it came from: they may have moved
        let user = &mut self.users[who];
        let same = match (&user.at, from) {
            (Some(Place::Udp(a, b)), Place::Udp(c, d)) => (a, b) == (c, d),
            (Some(Place::Stream(a)), Place::Stream(b)) => a.same_channel(b),
            _ => false,
        };
        if !same {
            user.at = Some(from.clone());
        }
        if message[0] == 1 {
            eprintln!("{}: a handshake by {}", user.name, if matches!(from, Place::Udp(..)) { "UDP" } else { "TCP" });
        }
        for answer in answers {
            self.send(Some(who), from, &answer);
        }
    }

    /// The packets that came into the TUN, those of a connection that follow each other as one.
    fn arrive(&mut self) {
        self.joiner.finish(&mut self.room);
        for joined in &self.joiner.joined {
            let mut parts = vec![IoSlice::new(&joined.virtio)];
            parts.extend(self.joiner.pieces(joined).map(|r| IoSlice::new(&self.room[r])));
            let _ = self.tun.write_parts(&parts);
        }
        self.joiner.clear();
        self.used = 0;
    }

    /// A packet of the TUN's to whom it is for, with the batch.
    fn give(&mut self, raw: &mut [u8]) {
        let (header, packet) = raw.split_at_mut(VIRTIO);
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return;
        }
        let to = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).expect("4 bytes"));
        let Some(&who) = self.by_address.get(&to) else { return };
        let Some(at) = self.users[who].at.clone() else { return };
        let (User { tunn, veil, .. }, out, filled, going) = (&mut self.users[who], &mut self.out, &mut self.filled, &mut self.going);
        let mut handshake = None;
        offload::split(header, packet, &mut self.split, |packet| {
            if out.len() < *filled + packet.len() + 256 {
                out.resize((*filled + packet.len() + 256).next_power_of_two(), 0);
            }
            let TunnResult::WriteToNetwork(message) = tunn.encapsulate(packet, &mut out[*filled + Veil::BEFORE..]) else { return };
            match &at {
                // no session: the packet waits in the tunnel for one
                _ if message[0] != 4 => handshake = Some(message.to_vec()),
                Place::Stream(stream) => drop(stream.try_send(message.to_vec())),
                Place::Udp(..) => {
                    let size = Veil::BEFORE + message.len();
                    veil.dress(&mut out[*filled..*filled + size]);
                    going.push((*filled..*filled + size, who));
                    *filled += size;
                }
            }
        });
        if let Some(message) = handshake {
            self.send(Some(who), &at, &message);
        }
    }

    /// Sends the batch, in as few system calls as it allows: a run of one user's datagrams of one length, the last of which may be shorter.
    fn depart(&mut self) {
        let most = self.wire.state.max_gso_segments();
        let mut left = &self.going[..];
        while let Some((first, who)) = left.first() {
            let mut count = 1;
            while count < left.len().min(most) && left[count].1 == *who && left[count - 1].0.len() == first.len()
                && left[count].0.len() <= first.len() && left[count].0.end - first.start <= BYTES
            {
                count += 1;
            }
            if let Some(Place::Udp(to, from)) = self.users[*who].at {
                self.wire.send(to, from, &self.out[first.start..left[count - 1].0.end], first.len());
            }
            left = &left[count..];
        }
        self.going.clear();
        self.filled = 0;
    }

    /// What is due by WireGuard's clocks.
    fn tick(&mut self) {
        let mut out = [0u8; 256];
        for who in 0..self.users.len() {
            let TunnResult::WriteToNetwork(message) = self.users[who].tunn.update_timers(&mut out) else { continue };
            if let Some(at) = self.users[who].at.clone() {
                self.send(Some(who), &at, message);
            }
        }
    }
}

fn run(settings: Value) -> Result<(), String> {
    let port = port(&settings)?;
    let streams = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    let engine = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    engine.block_on(async {
        let tun = Tun::open(net::TUN, 1).map_err(|e| format!("a TUN: {e} (as root?)"))?.remove(0);
        let server = Server::new(&settings, port, tun)?;
        let (give, came) = mpsc::channel(1024);
        let ways = Arc::new(Ways::new(&settings, stealth::path(server.public.as_bytes()), give)?);
        let mut listening = tokio::task::JoinSet::new();
        streams.spawn(ways.front.clone().keep());
        let tls_port = settings["tls_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).unwrap_or(port);
        // a Worker brings no TLS; with none that port is closed to TCP
        let bare = Some(port).filter(|_| !text(&settings, "worker").is_empty());
        for at in [tls_port].into_iter().chain(bare.filter(|bare| *bare != tls_port)) {
            let ways = ways.clone();
            listening.spawn_on(listen(at, move |tcp| stream(tcp, ways.clone(), bare == Some(at))), streams.handle());
        }
        net::up()?;
        eprintln!("Jiyu Stealth on UDP port {port} and TLS port {tls_port}{}, {} users", bare.map(|p| format!(", a Worker's on TCP port {p}")).unwrap_or_default(), server.users.len());
        let ended = tokio::select! {
            r = carry(server, came) => r,
            Some(r) = listening.join_next() => r.map_err(|e| e.to_string()).and_then(|r| r),
            r = stopped() => r,
        };
        net::down();
        ended
    })?;
    streams.shutdown_background();
    Ok(())
}

async fn stopped() -> Result<(), String> {
    let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    tokio::select! { _ = end.recv() => Ok(()), r = tokio::signal::ctrl_c() => r.map_err(|e| e.to_string()) }
}

/// Everything both ways, for good.
async fn carry(mut server: Server, mut came: mpsc::Receiver<(Vec<u8>, Place)>) -> Result<(), String> {
    let reader = server.tun.reader(false).map_err(|e| format!("the TUN: {e}"))?;
    let (mut slots, mut packet) = (vec![0u8; BATCH_SIZE * SLOT], vec![0u8; SLOT + VIRTIO]);
    let mut metas = [RecvMeta::default(); BATCH_SIZE];
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut ticks = 0u32;
    loop {
        tokio::select! {
            r = server.wire.socket.readable() => {
                r.map_err(|e| e.to_string())?;
                let wire = &server.wire;
                let read = wire.socket.try_io(Interest::READABLE, || {
                    let mut each = slots.chunks_exact_mut(SLOT).map(IoSliceMut::new);
                    let mut into: [IoSliceMut; BATCH_SIZE] = std::array::from_fn(|_| each.next().expect("as many slots"));
                    wire.state.recv((&wire.socket).into(), &mut into, &mut metas)
                });
                // an error is a word on a datagram sent before, or that there is none
                let mut message = std::mem::take(&mut server.message);
                for (slot, meta) in slots.chunks_exact(SLOT).zip(&metas).take(read.unwrap_or(0)) {
                    let from = Place::Udp(meta.addr, meta.dst_ip);
                    for datagram in slot[..meta.len].chunks(meta.stride.max(1)) {
                        if server.veil.open(datagram, &mut message) {
                            server.take(&from, &message);
                        } else if let Some(answer) = server.turn.answer(datagram, meta.addr, meta.dst_ip) {
                            server.wire.send(meta.addr, meta.dst_ip, &answer, answer.len());
                        }
                    }
                }
                server.message = message;
                server.arrive();
            }
            n = reader.read(&mut packet) => {
                let (mut next, mut taken) = (Some(n.map_err(|e| format!("the TUN: {e}"))?), 0);
                while let Some(n) = next {
                    taken += n;
                    if n > VIRTIO {
                        server.give(&mut packet[..n]);
                    }
                    next = if taken < DEPARTURES { reader.read_now(&mut packet) } else { None };
                }
                server.depart();
            }
            Some((message, from)) = came.recv() => {
                let mut next = Some((message, from));
                for _ in 0..64 {
                    let Some((message, from)) = next else { break };
                    server.take(&from, &message);
                    next = came.try_recv().ok();
                }
                if let Some((message, from)) = next {
                    server.take(&from, &message);
                }
                server.arrive();
            }
            _ = tick.tick() => {
                server.tick();
                ticks += 1;
                if ticks % 4 == 0 {
                    server.limiter.reset_count();
                    server.turn.tick();
                }
            }
        }
    }
}

/// What takes the TCP connections.
struct Ways {
    front: Arc<Front>,
    /// where a Worker's WebSocket is
    path: String,
    give: mpsc::Sender<(Vec<u8>, Place)>,
    websocket: Option<Arc<vmess::Server>>,
    grpc: Option<Arc<vmess::Server>>,
}

impl Ways {
    /// With VMess's two servers, where they are set up for the same TLS port.
    fn new(settings: &Value, path: String, give: mpsc::Sender<(Vec<u8>, Place)>) -> Result<Ways, String> {
        let guest = |over_grpc: bool| {
            let theirs = jiyu_serverside::settings(vmess::kind(over_grpc).name)?;
            Ok::<_, String>(theirs.filter(|theirs| theirs["port"] == settings["tls_port"]))
        };
        let guests = [guest(false)?, guest(true)?];
        // shortcut: one certificate for the port, which may have both names; tell them apart by the hello's name when two are needed
        let mut all = [settings].into_iter().chain(guests.iter().flatten()).filter_map(files);
        let first = all.next();
        if all.any(|other| Some(other) != first) {
            return Err(format!("the settings of the servers have two certificates, and port {} one: give all the same, with every name", settings["tls_port"]));
        }
        let made = |guest: &Option<Value>, over_grpc| guest.as_ref().map(|s| vmess::Server::new(s, over_grpc)).transpose();
        // who offers both, a browser or a CDN, is given what is here
        let alpn: &[u8] = if guests[0].is_some() && guests[1].is_none() { b"\x08http/1.1" } else { b"\x02h2\x08http/1.1" };
        Ok(Ways { front: Front::new(first, settings, alpn)?, path, give, websocket: made(&guests[0], false)?, grpc: made(&guests[1], true)? })
    }
}

/// A TCP connection. Whose it is its first bytes say, once TLS is off: a frame of TunSafe's with a message of WireGuard's, else a web server
/// has it. No request begins as that frame does, with the zeros of its length and of the message's type.
/// `bare`: a Worker comes here too, whose client's TLS ended there.
async fn stream(tcp: TcpStream, ways: Arc<Ways>, bare: bool) -> std::io::Result<()> {
    let ((tls, site), in_tls) = (ways.front.now(), in_tls(&tcp).await?);
    if !in_tls && !bare {
        return serve::refuse(Box::new(tcp)).await;
    }
    let (head, io) = serve::first(if in_tls { tls.accept(tcp).await? } else { Box::new(tcp) }).await?;
    // an initiation, or the data of a session that a connection before this one began
    if in_tls && matches!(head, [0, 148, 1, 0] | [..0x40, _, 4, 0]) {
        return match frames(io, &ways.give).await? {
            Some(io) => serve::refuse(io).await,
            None => Ok(()),
        };
    }
    let (websocket, grpc) = (ways.websocket.as_ref().filter(|_| in_tls), ways.grpc.as_ref().filter(|_| in_tls));
    let paths: Vec<&str> = [ways.path.as_str()].into_iter().chain(websocket.map(|vmess| vmess.place.as_str())).collect();
    let each = |io| if let Some(vmess) = grpc { vmess.spawn(io) };
    match (serve::http(head, io, &paths, grpc.map(|vmess| vmess.place.as_str()), &site, each).await?, websocket) {
        (Some((1, io)), Some(vmess)) => vmess.one(io).await,
        (Some((_, io)), _) => frames(io, &ways.give).await.map(drop),
        (None, _) => Ok(()),
    }
}

/// TunSafe's frames on a stream. Who it is only the engine knows, by WireGuard's own keys: the stream comes back where it says that it is nobody.
async fn frames(io: Stream, give: &mpsc::Sender<(Vec<u8>, Place)>) -> std::io::Result<Option<Stream>> {
    let (read, mut write) = tokio::io::split(io);
    let mut read = tokio::io::BufReader::with_capacity(1 << 16, read);
    let (send, mut waiting) = mpsc::channel::<Vec<u8>>(WAITING);
    let place = Place::Stream(send);
    let up = async {
        let (mut frames, mut within) = (tunsafe::Receive::default(), FIRST);
        loop {
            let message = tokio::time::timeout(within, frames.packet(&mut read)).await??;
            within = SILENT;
            // what only pads the one before it is of no type
            if matches!(message.first(), Some(1..=4)) && give.send((message, place.clone())).await.is_err() {
                return Ok(false);
            }
        }
    };
    let down = async {
        let (mut frames, mut batch, mut data, mut known) = (tunsafe::Send::padded(), Vec::new(), Vec::new(), false);
        while waiting.recv_many(&mut batch, 32).await > 0 {
            data.clear();
            for message in batch.drain(..) {
                if !message.is_empty() {
                    known = true;
                    frames.frame_into(&message, &mut data);
                } else if !known {
                    return Ok(true);
                }
            }
            write.write_all(&data).await?;
            write.flush().await?;
        }
        Ok::<_, std::io::Error>(false)
    };
    let nobodys = tokio::select! { r = up => r, r = down => r }?;
    Ok(nobodys.then(|| Box::new(read.into_inner().unsplit(write)) as Stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The links say to Jiyu itself all that the server has.
    #[test]
    fn links_are_read_back() {
        let mut settings = json!({"host": "192.0.2.1", "port": 3074, "tls_port": 443, "worker": "a.workers.dev", "domain": "a.test", "private_key": b64(&[7; 32]), "users": []});
        let mut one = user(&settings).unwrap();
        one["name"] = json!("a friend");
        settings["users"] = json!([one.clone()]);
        assert_eq!((text(&one, "address"), text(&user(&settings).unwrap(), "address")), ("10.74.30.2", "10.74.30.3"));
        let links = links(&settings, &one);
        for (link, (way, server, port, name)) in links.iter().zip([("udp", "192.0.2.1", 3074, None), ("tcp", "192.0.2.1", 443, Some("a.test")), ("worker", "a.workers.dev", 443, None)]) {
            let read = jiyu_net::import::parse(link).unwrap();
            let e = &read["endpoints"][0];
            assert_eq!((&e["private_key"], &e["address"][0]), (&one["private_key"], &json!("10.74.30.2/32")), "{link}");
            assert_eq!((&e["stealth"]["way"], &e["peers"][0]["address"], &e["peers"][0]["port"]), (&json!(way), &json!(server), &json!(port)));
            assert_eq!(e["stealth"]["host"].as_str().filter(|host| !host.is_empty()), name);
            // a list numbers its names
            assert!(text(e, "tag").starts_with(&format!("a friend {way}")), "{}", e["tag"]);
            jiyu_net::chain::supported(&json!({"endpoints": [e]}).to_string(), &Value::Null).unwrap();
        }
        assert_eq!(links.len(), 3);
    }
}
