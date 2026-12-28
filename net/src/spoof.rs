//! The SNI spoof, for a server behind a CDN on a network that lets only some names through: once the connection is made
//! and before its own ClientHello, the filter sees another for a name it lets through, a browser's as the connection's own
//! is, which the server never takes. Why it does not is the mode:
//! - seq (after patterniha's SNI-Spoofing): its bytes come before the connection's first, which the server has passed.
//! - timestamp: it was sent, by its timestamp, long before the connection's last packet.
//! - ack: what it acknowledges is older than any window.
//! - no-ack: it has no ACK flag, which every packet of a connection has.
//! - ttl (after patterniha's Xray-core, transport/internet/decoy): it dies on the way, a hop or two before the server. It
//!   is the connection's own first segment, whose pages then get the real ClientHello: the kernel sends that when no
//!   acknowledgement comes.
//!
//! What the fake packet has is a ClientHello, or a plain HTTP request (seq and ttl alone): a filter that takes the connection for
//! HTTP by its first packet leaves it to its HTTP engine, which does not read the TLS after it.
//!
//! All but ttl send packets of our own, on a raw socket: root's. The fake one is never cut, and the real one only by the
//! TLS tricks, where the user has them on. A filter that reads every ClientHello, not the first alone, is past none of
//! them: that takes the tricks.

use crate::fragment::{Masked, Tricks};
use crate::packet::Change;
use crate::tls::Hello;
use crate::warp_link::boottime;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, Write};
use std::mem::ManuallyDrop;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Asked for by the test, at any of Cloudflare's addresses: the first that does not open without the spoof
const TEST_NAMES: [&str; 2] = ["discord.com", "www.cloudflare.com"];
/// How often a TTL has to work in the test: one near the server's end of the way works now and then
const TRIES: usize = 4;
const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
/// Nearer than this, a TTL would not pass the filter either
const NEAREST: u8 = 4;
/// How long a measured way is taken for the same
const LIFETIME: Duration = Duration::from_secs(6 * 3600);

/// The modes of Settings > Spoof as they are stored.
pub const MODES: [&str; 5] = ["seq", "ttl", "timestamp", "ack", "no-ack"];

/// Why the server does not take the fake ClientHello.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    /// its bytes are before the connection's first
    Seq,
    /// it dies on the way
    Ttl,
    /// its timestamp is older than the connection's last (PAWS, RFC 7323)
    Timestamp,
    /// what it acknowledges is older than any window (RFC 5961)
    Ack,
    /// it has no ACK flag, which every packet of a connection has (RFC 9293)
    NoAck,
}

/// Settings > Spoof.
#[derive(Clone, Debug, PartialEq)]
pub struct Spoof {
    mode: Mode,
    /// what the fake packet asks for
    name: String,
    /// by HTTP, not by a ClientHello
    http: bool,
    /// where the connections go, in place of the server's own address
    pub ip: Option<Ipv4Addr>,
    /// the ttl way's TTL; None: `less` hops before the server, or as many as work
    ttl: Option<u8>,
    less: u8,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Spoof: {e}"))
}

/// Whether a ClientHello may ask for it: a name with a dot, no address.
pub fn is_domain(name: &str) -> bool {
    let name = name.trim();
    let label = |l: &str| (1..64).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    name.len() <= 253 && name.contains('.') && name.split('.').all(label) && name.parse::<IpAddr>().is_err()
}

impl Spoof {
    /// None: switched off. Err: what the user has to set.
    pub fn from_settings(s: &Value) -> Result<Option<Arc<Spoof>>, String> {
        let s = &s["spoof"];
        if s["enabled"] != true {
            return Ok(None);
        }
        let text = |k: &str| s[k].as_str().unwrap_or("").trim();
        let name = text("domain").to_ascii_lowercase();
        if !is_domain(&name) {
            return Err("Spoof: enter a domain the network lets through, like example.com".into());
        }
        let ip = match text("ip") {
            "" => None,
            ip => Some(ip.parse().map_err(|_| "Spoof: enter a valid IPv4 address without a port")?),
        };
        let ttl = match text("ttl") {
            "" => None,
            ttl => Some(ttl.parse().ok().filter(|t| (1..=64).contains(t)).ok_or("Spoof: a TTL is a number from 1 to 64")?),
        };
        let mode = match text("mode") {
            "ttl" => Mode::Ttl,
            "timestamp" => Mode::Timestamp,
            "ack" => Mode::Ack,
            "no-ack" => Mode::NoAck,
            _ => Mode::Seq,
        };
        let http = s["http"] == true && matches!(mode, Mode::Seq | Mode::Ttl);
        Ok(Some(Arc::new(Spoof { mode, name, http, ip, ttl, less: if s["less"] == 1 { 1 } else { 2 } })))
    }

    /// Whether its packets are ours, on a raw socket.
    pub fn wants_root(&self) -> bool {
        self.mode != Mode::Ttl
    }
}

impl Tricks {
    /// `tcp`, a connection of the kernel's to the server itself that nothing was sent on yet, with these fragments on
    /// its writes and the spoof before them.
    pub async fn begin<S: AsyncRead + AsyncWrite + AsRawFd + Unpin>(&self, tcp: S, hello: &'static Hello) -> io::Result<Masked<Spoofed<S>>> {
        let stage = match &self.spoof {
            None => Stage::Over,
            Some(spoof) if spoof.wants_root() => {
                dropped(&socket(&tcp), spoof, hello).await?;
                Stage::Over
            }
            Some(spoof) => Stage::Taking { spoof: spoof.clone(), hello, held: vec![], ends: vec![] },
        };
        Ok(self.wrap(Spoofed { inner: tcp, stage }))
    }
}

/// `of`'s socket, for the calls std has; it stays `of`'s.
fn socket(of: &impl AsRawFd) -> ManuallyDrop<TcpStream> {
    // SAFETY: ManuallyDrop never closes it, and every caller holds `of` meanwhile
    ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(of.as_raw_fd()) })
}

fn v4(address: io::Result<SocketAddr>) -> io::Result<SocketAddrV4> {
    match address? {
        SocketAddr::V4(a) => Ok(a),
        // shortcut: IPv4 only, as Argo; IPv6 wants its own header, option names and hop limit
        SocketAddr::V6(_) => Err(other("IPv4 only")),
    }
}

fn set(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: setsockopt with an int
    let r = unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), 4) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn get<const N: usize>(fd: RawFd, level: i32, name: i32) -> io::Result<[u8; N]> {
    let (mut value, mut size) = ([0; N], N as libc::socklen_t);
    // SAFETY: getsockopt into a buffer of that size
    let r = unsafe { libc::getsockopt(fd, level, name, value.as_mut_ptr().cast(), &mut size) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(value) }
}

/// What the kernel says of a connection (struct tcp_info, by its places: libc's ends before the newer ones).
struct Info([u8; 240]);

impl Info {
    fn of(socket: &TcpStream) -> io::Result<Info> {
        get(socket.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO).map(Info)
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_ne_bytes(self.0[at..at + 4].try_into().expect("4 bytes"))
    }
    fn u64(&self, at: usize) -> u64 {
        u64::from_ne_bytes(self.0[at..at + 8].try_into().expect("8 bytes"))
    }
    fn established(&self) -> bool {
        self.0[0] == 1
    }
    /// Whether both sides put timestamps on their packets.
    fn stamped(&self) -> bool {
        self.0[5] & 1 != 0
    }
    fn mss(&self) -> usize {
        self.u32(16).clamp(256, 1460) as usize
    }
    /// The round trip and how much it varies.
    fn rtt(&self) -> (Duration, Duration) {
        (Duration::from_micros(self.u32(68).into()), Duration::from_micros(self.u32(72).into()))
    }
    fn retransmitted(&self) -> (u32, u64) {
        (self.u32(100), self.u64(208))
    }
    fn acknowledged(&self) -> u64 {
        self.u64(120)
    }
    fn segments_in(&self) -> u32 {
        self.u32(140)
    }
    /// Bytes this side has not sent once.
    fn not_sent(&self) -> u32 {
        self.u32(144)
    }
    /// What this side takes; 0 before Linux 6.2.
    fn takes(&self) -> u32 {
        self.u32(232)
    }
}

/// Every way but the ttl one, whole: packets of ours that the server drops.
async fn dropped(socket: &TcpStream, spoof: &Spoof, hello: &Hello) -> io::Result<()> {
    /// A home router's connection tracking still takes an ACK this old (Linux's MAXACKWINCONST); a server's kernel takes
    /// none older than the largest window it was told, which is less
    const PAST: u32 = 66_000;
    let (from, to) = (v4(socket.local_addr())?, v4(socket.peer_addr())?);
    let info = Info::of(socket)?;
    let mut change = Change { ttl: socket.ttl()? as u8, seq: 1, ack: Some(0), stamp: 0, push: false };
    let fake = if spoof.http { request(&spoof.name, 0)? } else { fake(&spoof.name, hello, info.mss(), usize::MAX)? };
    match spoof.mode {
        Mode::Timestamp if !info.stamped() => return Err(other("the server uses no TCP timestamps: pick another mode")),
        // from before the connection's first packet, by no more than one that was late on its way
        Mode::Timestamp => change.stamp = (2 * info.rtt().0 + SECOND).as_millis() as u32,
        Mode::Ack => change.ack = Some(PAST.max(info.takes() + 1)),
        Mode::NoAck => change.ack = None,
        Mode::Seq | Mode::Ttl => change.seq = 1u32.wrapping_sub(fake.len() as u32),
    }
    let raw = raw(socket, from, to)?;
    let parts: Vec<&[u8]> = fake.chunks(info.mss()).collect();
    // one that is lost is sent again
    for _ in 0..2 {
        for (i, (part, sample)) in parts.iter().zip(samples(socket, from, to, parts.len()).await?).enumerate() {
            let change = Change { seq: change.seq.wrapping_add((i * info.mss()) as u32), push: i + 1 == parts.len(), ..change };
            let packet = crate::packet::forged(&sample, change, part).ok_or_else(|| other("not the kernel's packet"))?;
            // SAFETY: a send from a buffer that lives through it
            if unsafe { libc::send(raw.as_raw_fd(), packet.as_ptr().cast(), packet.len(), libc::MSG_NOSIGNAL) } < 0 {
                return Err(other(format!("the fake packet: {}", io::Error::last_os_error())));
            }
        }
        if spoof.mode == Mode::NoAck {
            continue;
        }
        // the server's acknowledgement of what it had: the fake one has passed the filter
        let until = Instant::now() + SECOND;
        while Instant::now() < until {
            tokio::time::sleep(2 * MS).await;
            let now = Info::of(socket)?;
            if !now.established() {
                return Err(other("the connection was reset after the fake packet"));
            }
            if now.segments_in() != info.segments_in() {
                return Ok(());
            }
        }
    }
    if spoof.mode == Mode::NoAck {
        // no server answers it: sent twice, and the time one takes to get there
        tokio::time::sleep((info.rtt().0 / 2).clamp(5 * MS, 200 * MS)).await;
        return Ok(());
    }
    Err(other("the server did not answer the fake packet, a router on the way may drop it: try the TTL mode"))
}

/// `count` packets of the kernel's own on this connection, with no data, which ours are made from: whatever this system
/// puts in its packets is in ours. They die at the first router, and each leaves its place among the connection's packets
/// (IP's ID) to one of ours, so the filter sees none missing and none twice.
async fn samples(socket: &TcpStream, from: SocketAddrV4, to: SocketAddrV4, count: usize) -> io::Result<Vec<Vec<u8>>> {
    const REPAIR: i32 = 19;
    let (fd, tap, own) = (socket.as_raw_fd(), tap(from, to)?, socket.ttl()?);
    socket.set_ttl(1)?;
    // out of repair, the kernel sends one
    let asked = (0..count).try_for_each(|_| [1, 0].into_iter().try_for_each(|v| set(fd, libc::IPPROTO_TCP, REPAIR, v)));
    socket.set_ttl(own)?;
    asked.map_err(other)?;
    let (mut samples, until): (Vec<Vec<u8>>, _) = (vec![], Instant::now() + SECOND / 2);
    while samples.len() < count {
        let mut packet = [0u8; 128];
        // SAFETY: a read into a buffer of that size
        let n = unsafe { libc::recv(tap.as_raw_fd(), packet.as_mut_ptr().cast(), packet.len(), 0) };
        match packet.get(..usize::try_from(n).unwrap_or(0)) {
            // a bridge or a VLAN shows one twice
            Some(p) if p.len() >= 40 && p[8] == 1 => {
                if samples.iter().all(|s| s[4..6] != p[4..6]) {
                    samples.push(p.to_vec());
                }
            }
            Some([_, ..]) => {}
            _ if Instant::now() > until => return Err(other("the kernel's own packets were not seen")),
            _ => tokio::time::sleep(MS).await,
        }
    }
    // its close waits for the kernel, which this thread's other connections would too
    std::thread::spawn(move || drop(tap));
    Ok(samples)
}

/// Sees what this host sends on the connection, from the IP header on.
fn tap(from: SocketAddrV4, to: SocketAddrV4) -> io::Result<OwnedFd> {
    // SAFETY: a new socket, ours alone
    let tap = unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(root());
        }
        OwnedFd::from_raw_fd(fd)
    };
    // TCP, to the server's address, between the two ports: the packet whole, or nothing of it
    let of = |code, k, jf| libc::sock_filter { code, jt: 0, jf, k };
    let ports = u32::from(from.port()) << 16 | u32::from(to.port());
    let mut only = [
        of(0x30, 9, 0), of(0x15, 6, 6),
        of(0x20, 16, 0), of(0x15, u32::from(*to.ip()), 4),
        of(0xb1, 0, 0), of(0x40, 0, 0), of(0x15, ports, 1),
        of(0x06, 0xffff, 0), of(0x06, 0, 0),
    ];
    let filter = libc::sock_fprog { len: only.len() as _, filter: only.as_mut_ptr() };
    // SAFETY: an address of which all zeros is one
    let mut all: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    (all.sll_family, all.sll_protocol) = (libc::AF_PACKET as _, (libc::ETH_P_ALL as u16).to_be());
    // SAFETY: setsockopt with a program that lives through it, and bind with an address of its size
    let failed = unsafe {
        libc::setsockopt(tap.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, (&raw const filter).cast(), size_of_val(&filter) as _) < 0
            || libc::bind(tap.as_raw_fd(), (&raw const all).cast(), size_of_val(&all) as _) < 0
    };
    if failed { Err(other(io::Error::last_os_error())) } else { Ok(tap) }
}

fn root() -> io::Error {
    other(format!("this mode works only in the VPN service, as root: {}", io::Error::last_os_error()))
}

/// A raw socket for whole IP packets between the two, on `socket`'s way out.
fn raw(socket: &TcpStream, from: SocketAddrV4, to: SocketAddrV4) -> io::Result<OwnedFd> {
    // SAFETY: a new socket, ours alone
    let raw = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, libc::IPPROTO_RAW);
        if fd < 0 {
            return Err(root());
        }
        OwnedFd::from_raw_fd(fd)
    };
    let fd = raw.as_raw_fd();
    same_way(socket, fd)?;
    type Call = unsafe extern "C" fn(i32, *const libc::sockaddr, libc::socklen_t) -> i32;
    for (call, address) in [(libc::bind as Call, from), (libc::connect as Call, to)] {
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(address.ip().octets()) },
            sin_zero: [0; 8],
        };
        // SAFETY: bind and connect with an IPv4 address of its size
        if unsafe { call(fd, (&raw const address).cast(), size_of_val(&address) as _) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(raw)
}

/// The mark and the interface `from` leaves by, on `to` too.
fn same_way(from: &TcpStream, to: RawFd) -> io::Result<()> {
    // Android marks every socket itself as it connects, and lets no app do it
    if cfg!(target_os = "android") {
        return Ok(());
    }
    let mark = i32::from_ne_bytes(get(from.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK)?);
    if mark != 0 {
        set(to, libc::SOL_SOCKET, libc::SO_MARK, mark)?;
    }
    let device: [u8; libc::IFNAMSIZ] = get(from.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE)?;
    if device[0] != 0 {
        // SAFETY: setsockopt with a name that ends in a zero
        let r = unsafe { libc::setsockopt(to, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, device.as_ptr().cast(), device.len() as _) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// How far the servers of a network are from here.
#[derive(Default)]
struct Way {
    /// one measures, the others wait for it
    measuring: tokio::sync::Mutex<()>,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    /// the lowest TTL that gets there; 0: not measured
    hops: u8,
    at: Duration,
    /// taken off beside the setting's: after a packet that got there all the same, or connections that got no answer. A
    /// box near the server may see the packet too, and end the connection for it
    more: u8,
    /// connections in a row that got no answer
    failed: u8,
}

impl Known {
    fn ttl(&self, less: u8) -> Option<u8> {
        self.hops.checked_sub(less + self.more).filter(|&t| t > 0 && self.hops >= NEAREST)
    }
}

/// By this side's address, which tells networks apart, and the server's /24.
static WAYS: LazyLock<Mutex<HashMap<(Ipv4Addr, [u8; 3]), Arc<Way>>>> = LazyLock::new(Mutex::default);

fn way(from: SocketAddrV4, to: SocketAddrV4) -> Arc<Way> {
    let [a, b, c, _] = to.ip().octets();
    WAYS.lock().unwrap().entry((*from.ip(), [a, b, c])).or_default().clone()
}

impl Way {
    /// The TTL for a packet that dies `less` hops before `socket`'s server.
    async fn ttl(&self, socket: &TcpStream, less: u8) -> io::Result<u8> {
        let _one = self.measuring.lock().await;
        let fresh = |k: &Known| k.hops > 0 && boottime().saturating_sub(k.at) < LIFETIME;
        if !fresh(&self.known.lock().unwrap()) {
            let hops = measure(socket).await?.ok_or_else(|| other("the hops to the server could not be measured"))?;
            let mut known = self.known.lock().unwrap();
            *known = Known { hops, at: boottime(), ..Known::default() };
        }
        let known = self.known.lock().unwrap();
        known.ttl(less).ok_or_else(|| other(format!("the server is only {} hops away, too near for the TTL mode", known.hops)))
    }

    /// What became of a connection whose packet went `ttl`: Ok(true) it was answered, Ok(false) not, Err the packet got to
    /// the server. The next ones go a hop less after that, or after two in a row that were not answered; when nothing is
    /// left of the way it is measured again.
    fn told(&self, ttl: u8, less: u8, what: Result<bool, ()>) {
        let mut known = self.known.lock().unwrap();
        // one of a burst that went before the others told
        if known.ttl(less) != Some(ttl) {
            return;
        }
        known.failed = if what == Ok(false) { known.failed + 1 } else { 0 };
        if what.is_err() || known.failed >= 2 {
            (known.more, known.failed) = (known.more + 1, 0);
            if known.ttl(less).is_none_or(|t| t < NEAREST) {
                *known = Known::default();
            }
        }
    }
}

/// The lowest TTL a connection to `socket`'s server opens with: some at once, then every one below their answer.
async fn measure(socket: &TcpStream) -> io::Result<Option<u8>> {
    const COARSE: [u8; 5] = [4, 6, 12, 20, 24];
    let (from, to) = (v4(socket.local_addr())?, v4(socket.peer_addr())?);
    let wait = (2 * Info::of(socket)?.rtt().0 + 100 * MS).min(2500 * MS);
    let open = |ttl: u8| async move {
        let probe = tokio::net::TcpSocket::new_v4()?;
        same_way(socket, probe.as_raw_fd())?;
        probe.bind(SocketAddr::from((*from.ip(), 0)))?;
        self::socket(&probe).set_ttl(ttl.into())?;
        // a reset at its end: nothing of it stays at the server
        let linger = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: setsockopt with a linger
        unsafe { libc::setsockopt(probe.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const linger).cast(), size_of_val(&linger) as _) };
        probe.connect(to.into()).await.map(|_| ttl)
    };
    let round = |ttls: Vec<u8>| async move {
        let (began, mut lowest) = (Instant::now(), None);
        let mut until = began + wait;
        let mut probes: FuturesUnordered<_> = ttls.into_iter().map(open).collect();
        while let Ok(Some(opened)) = tokio::time::timeout_at(until.into(), probes.next()).await {
            let Ok(ttl) = opened else { continue };
            if lowest.is_none() {
                // a lower one that also gets there is not far behind
                until = until.min(Instant::now() + (began.elapsed() / 4).max(20 * MS));
            }
            lowest = Some(lowest.map_or(ttl, |l: u8| l.min(ttl)));
        }
        lowest
    };
    let mut hops = round(COARSE.to_vec()).await;
    if hops.is_none() {
        hops = round(vec![30]).await;
    }
    let Some(found) = hops else { return Ok(None) };
    // 30 alone: the coarse ones that should have got there were lost, so none of them tells anything
    let below = COARSE.into_iter().filter(|&t| t < found && found < 30).max().unwrap_or(0);
    // two of each: a balancer on the way gives one server ways of several lengths
    Ok(Some(round((below + 1..found).flat_map(|t| [t, t]).collect()).await.unwrap_or(found)))
}

/// A ClientHello as `hello` for `name`, of no more than `most` bytes: a longer one goes without its end. Chrome's
/// extensions are shuffled and its length varies, and it takes two packets: the name is whole in the first (`mss`), for a
/// filter that joins none.
fn fake(name: &str, hello: &Hello, mss: usize, most: usize) -> io::Result<Vec<u8>> {
    let seen = |fake: &[u8]| fake.windows(name.len()).position(|w| w == name.as_bytes()).is_some_and(|at| at + name.len() <= mss.min(most));
    let mut made: Option<Vec<u8>> = None;
    for _ in 0..16 {
        let next = crate::tls::client_hello(name, hello)?;
        if seen(&next) && made.as_ref().is_none_or(|m| next.len() < m.len()) {
            made = Some(next);
        }
        if made.as_ref().is_some_and(|m| m.len() <= most) {
            break;
        }
    }
    let mut made = made.ok_or_else(|| other("the domain is too long"))?;
    made.truncate(most);
    Ok(made)
}

/// A web request for `name`, of `length` bytes where that is not 0: a cookie makes it as long.
fn request(name: &str, length: usize) -> io::Result<Vec<u8>> {
    let head = format!("GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n");
    let (cookie, end) = ("Cookie: id=", "\r\n\r\n");
    if length == 0 {
        return Ok((head + "\r\n").into_bytes());
    }
    let left = length.checked_sub(head.len() + cookie.len() + end.len()).ok_or_else(|| other("the domain is too long"))?;
    let id: String = crate::noise::random_bytes(left.div_ceil(2)).iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{head}{cookie}{}{end}", &id[..left]).into_bytes())
}

/// Sent the ttl way; what its answer will tell.
struct Sent {
    /// none: the TTL was set
    way: Option<Arc<Way>>,
    ttl: u8,
    less: u8,
    at: Instant,
    /// what is acknowledged once the fake packet's bytes are
    acknowledged: u64,
    before: (u32, u64),
}

impl Sent {
    fn told(&self, what: Result<bool, ()>) {
        if let Some(way) = &self.way {
            way.told(self.ttl, self.less, what);
        }
    }
}

/// The ttl way, whole: `held` is the ClientHello as the tricks cut it, `ends` where each of its writes ended, and when.
/// What the fake one's length covers goes again as one segment, so of the tricks only the records are left there.
async fn decoy(socket: ManuallyDrop<TcpStream>, spoof: Arc<Spoof>, hello: &'static Hello, held: Vec<u8>, ends: Vec<(usize, Instant)>) -> io::Result<Sent> {
    let (way, ttl) = match spoof.ttl {
        Some(ttl) => (None, ttl),
        None => {
            let way = way(v4(socket.local_addr())?, v4(socket.peer_addr())?);
            let ttl = way.ttl(&socket, spoof.less).await?;
            (Some(way), ttl)
        }
    };
    let info = Info::of(&socket)?;
    // the real one goes again in this one's length: as long as its first packet would be, or it were cut
    let fake = if spoof.http { request(&spoof.name, held.len().min(info.mss()))? } else { fake(&spoof.name, hello, info.mss(), held.len())? };
    let mut pages = Pages::of(&fake)?;
    let own = socket.ttl()?;
    socket.set_ttl(ttl.into())?;
    let went = pages.send(&socket, &info).await;
    if went.is_ok() {
        pages.fill(&held[..fake.len()]);
    }
    socket.set_ttl(own)?;
    went?;
    let at = Instant::now();
    // the rest in the tricks' pieces, with their pauses
    let (mut from, mut before) = (fake.len(), None);
    for (end, written) in ends.into_iter().filter(|(end, _)| *end > fake.len()) {
        if let Some(before) = before.replace(written) {
            tokio::time::sleep(written - before).await;
        }
        while from < end {
            match (&*socket).write(&held[from..end]) {
                Ok(n) => from += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::time::sleep(MS).await,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(Sent { way, ttl, less: spoof.less, at, acknowledged: info.acknowledged() + fake.len() as u64, before: info.retransmitted() })
}

/// Memory that a segment sent from it holds itself, no copy: what is in it when the segment goes again is what goes.
/// Shared, so that no fork makes it two; the segment's hold on it outlives ours.
struct Pages {
    at: *mut libc::c_void,
    size: usize,
}

// SAFETY: the memory is its own
unsafe impl Send for Pages {}
// SAFETY: written only through &mut
unsafe impl Sync for Pages {}

impl Pages {
    fn of(data: &[u8]) -> io::Result<Pages> {
        // SAFETY: new memory of this size
        let at = unsafe { libc::mmap(std::ptr::null_mut(), data.len(), libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
        if at == libc::MAP_FAILED {
            return Err(other(io::Error::last_os_error()));
        }
        let mut pages = Pages { at, size: data.len() };
        pages.fill(data);
        Ok(pages)
    }

    fn fill(&mut self, data: &[u8]) {
        assert_eq!(data.len(), self.size);
        // SAFETY: as long as the memory, which nothing else of this process has
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.at.cast(), self.size) };
    }

    /// Sends it, by a pipe as the kernel wants it (memfd_create would do without, but older Androids end an app for it),
    /// and waits until it has left this host.
    async fn send(&self, socket: &TcpStream, info: &Info) -> io::Result<()> {
        const MEMORY: i32 = 55;
        let fd = socket.as_raw_fd();
        let (from, to) = io::pipe()?;
        // SAFETY: the memory lives through it, and its pages are held by the pipe after it
        let piped = unsafe { libc::vmsplice(to.as_raw_fd(), &libc::iovec { iov_base: self.at, iov_len: self.size }, 1, 0) };
        if piped != self.size as isize {
            return Err(other(format!("the fake packet: {}", io::Error::last_os_error())));
        }
        let (mut left, until) = (self.size, Instant::now() + SECOND);
        while left > 0 {
            // SAFETY: from one open file to another
            let n = unsafe { libc::splice(from.as_raw_fd(), std::ptr::null_mut(), fd, std::ptr::null_mut(), left, libc::SPLICE_F_NONBLOCK) };
            match io::Error::last_os_error() {
                _ if n > 0 => left -= n as usize,
                e if n < 0 && e.kind() != io::ErrorKind::WouldBlock => return Err(other(format!("the fake packet: {e}"))),
                _ if Instant::now() > until => return Err(other("the fake packet did not go out")),
                _ => tokio::time::sleep(MS).await,
            }
        }
        loop {
            // SK_MEMINFO_WMEM_ALLOC: what the queues below still hold
            let memory = get::<36>(fd, libc::SOL_SOCKET, MEMORY).map_or(0, |m| u32::from_ne_bytes([m[8], m[9], m[10], m[11]]));
            if memory == 0 && Info::of(socket)?.not_sent() == 0 {
                break;
            }
            if Instant::now() > until {
                return Err(other("the fake packet did not go out"));
            }
            tokio::time::sleep(MS).await;
        }
        // a shaper or a virtual interface may hold it still, with the memory given back
        let (rtt, varies) = info.rtt();
        tokio::time::sleep((rtt + varies).clamp(5 * MS, 500 * MS)).await;
        Ok(())
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: what mmap gave, once
        unsafe { libc::munmap(self.at, self.size) };
    }
}

/// A connection with the spoof on its first flight.
pub struct Spoofed<S> {
    inner: S,
    stage: Stage,
}

enum Stage {
    /// the ttl way: the ClientHello is taken until it is flushed
    Taking { spoof: Arc<Spoof>, hello: &'static Hello, held: Vec<u8>, ends: Vec<(usize, Instant)> },
    Sending(Pin<Box<dyn Future<Output = io::Result<Sent>> + Send>>),
    Sent(Sent),
    Over,
}

impl<S: std::fmt::Debug> std::fmt::Debug for Spoofed<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Spoofed({:?})", self.inner)
    }
}

impl<S: AsRawFd> Spoofed<S> {
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Stage::Taking { spoof, hello, held, ends } = &mut self.stage && !held.is_empty() {
            let sending = decoy(socket(&self.inner), spoof.clone(), hello, std::mem::take(held), std::mem::take(ends));
            self.stage = Stage::Sending(Box::pin(sending));
        }
        if let Stage::Sending(sending) = &mut self.stage {
            let sent = ready!(sending.as_mut().poll(cx));
            self.stage = Stage::Over;
            self.stage = Stage::Sent(sent?);
        }
        Poll::Ready(Ok(()))
    }

    /// What the first answer tells: acknowledged with nothing sent again, the fake packet itself got there.
    fn answered(&mut self, any: bool) -> io::Result<()> {
        let Stage::Sent(sent) = std::mem::replace(&mut self.stage, Stage::Over) else { return Ok(()) };
        if Info::of(&socket(&self.inner)).is_ok_and(|i| i.acknowledged() >= sent.acknowledged && i.retransmitted() == sent.before) {
            sent.told(Err(()));
            return Err(other(format!("TTL {} is too high, the fake packet reached the server{}", sent.ttl, if sent.way.is_some() { "; the next one goes a hop less" } else { "" })));
        }
        sent.told(Ok(any));
        Ok(())
    }
}

impl<S> Drop for Spoofed<S> {
    fn drop(&mut self) {
        // one given up at once tells nothing
        if let Stage::Sent(sent) = &self.stage && sent.at.elapsed() > SECOND {
            sent.told(Ok(false));
        }
    }
}

impl<S: AsyncRead + AsRawFd + Unpin> AsyncRead for Spoofed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Stage::Over = this.stage {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        ready!(this.poll_sent(cx))?;
        let before = buf.filled().len();
        let read = ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
        this.answered(read.is_ok() && buf.filled().len() > before)?;
        Poll::Ready(read)
    }
}

impl<S: AsyncWrite + AsRawFd + Unpin> AsyncWrite for Spoofed<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Stage::Taking { held, ends, .. } = &mut this.stage {
            held.extend_from_slice(buf);
            ends.push((held.len(), Instant::now()));
            return Poll::Ready(Ok(buf.len()));
        }
        ready!(this.poll_sent(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_sent(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_sent(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Opens `name` at `to`, past `spoof` where there is one.
async fn open(reach: &crate::argo::Reach, to: SocketAddr, name: &str, hello: &'static Hello, spoof: Option<Spoof>) -> io::Result<()> {
    let tricks = Tricks { spoof: spoof.map(Arc::new), ..Default::default() };
    let shake = async { crate::tls::connect_alpn(tricks.begin((reach.dial)(to).await?, hello).await?, name, hello, false, None, None).await };
    tokio::time::timeout(4 * SECOND, shake).await.map_err(|_| other("no answer"))?.map(drop)
}

/// What the settings' page tests: the hops to the spoof's address, and which TTLs work there. The one to set, and what to
/// say. A TTL works when the packet gets to the filter and not to the server: a name that opens anyway still does with it,
/// and does not when the fake one asks for a name that is blocked. Where this network lets neither of the two test names
/// through, when one opens with it.
pub async fn test(settings: &Value, reach: &crate::argo::Reach) -> Result<(u8, String), String> {
    let spoof = Spoof::from_settings(settings)?.ok_or("Spoof: switched off")?;
    let hello = crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or(""));
    let [first, second] = TEST_NAMES;
    let ip = match spoof.ip {
        Some(ip) => ip,
        None => crate::dns::lookup(&reach.servers, second).await?.into_iter().find_map(|ip| if let IpAddr::V4(ip) = ip { Some(ip) } else { None }).ok_or("Spoof: no address to test")?,
    };
    let to = SocketAddr::from((ip, 443));
    let tcp = (reach.dial)(to).await.map_err(|e| format!("{ip} does not answer: {e}"))?;
    let hops = measure(&socket(&tcp)).await.map_err(|e| e.to_string())?.ok_or_else(|| format!("The hops to {ip} could not be measured."))?;
    drop(tcp);
    let plain = async |name| open(reach, to, name, hello, None).await.is_ok() || open(reach, to, name, hello, None).await.is_ok();
    // `name` with a fake one for `shown`
    let opens = async |name, shown: &str, ttl| open(reach, to, name, hello, Some(Spoof { mode: Mode::Ttl, ttl: Some(ttl), name: shown.into(), ..(*spoof).clone() })).await.is_ok();
    let always = async |name, ttl| {
        for _ in 0..TRIES {
            if !opens(name, &spoof.name, ttl).await {
                return false;
            }
        }
        true
    };
    let (one, two) = tokio::join!(plain(first), plain(second));
    let name = if two { second } else { first };
    let works = async |ttl| always(name, ttl).await && (one || !two || !opens(second, first, ttl).await && !opens(second, first, ttl).await);
    let works: Vec<u8> = futures_util::stream::iter((NEAREST..hops).map(|ttl| async move { (ttl, works(ttl).await) })).buffered(12).filter_map(|(ttl, w)| async move { w.then_some(ttl) }).collect().await;
    let Some(best) = (if !one && two { past_filter(&works) } else { middle(&works) }) else {
        return Err(format!("{hops} hops to {ip}: no TTL works there. Try another domain or address."));
    };
    let list = works.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    let what = match (one, two) {
        (true, _) => format!("{list} do no harm. This network does not block {first}, so whether the filter sees the packet is not known"),
        (_, true) => format!("the filter sees the fake packet and the server does not with {list}"),
        _ => format!("{first}, which this network blocks, opens with {list}"),
    };
    let after = if !one && two && !opens(first, &spoof.name, best).await {
        format!(" The filter also reads the name after it: {first} stays blocked, and only Settings > Fragment may open it. The spoof is for a network that lets only some names through.")
    } else {
        String::new()
    };
    Ok((best, format!("{hops} hops to {ip}. TTL: {what}. Set to {best}.{after}")))
}

/// Of the `ttls` that get to the filter, the second hop: the filter is where it is for every server, and another server may
/// be nearer than the one tested.
fn past_filter(ttls: &[u8]) -> Option<u8> {
    let first = *ttls.first()?;
    Some(if ttls.contains(&(first + 1)) { first + 1 } else { first })
}

/// The middle of the longest row of `ttls`, as far from both ends of what works as it can be: the nearer to the server
/// where it has two.
fn middle(ttls: &[u8]) -> Option<u8> {
    let rows = ttls.chunk_by(|a, b| a + 1 == *b);
    rows.max_by_key(|r| r.len()).map(|r| r[r.len() / 2])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_fake_hello_is_the_same_browsers_and_no_longer() {
        for hello in &crate::tls::HELLOS {
            let real = crate::tls::client_hello("a.server.of.argo.example.com", hello).unwrap();
            for name in ["a.ir", &format!("{}.example.com", "long".repeat(12))] {
                let fake = fake(name, hello, 1400, real.len()).unwrap_or_else(|e| panic!("{} {name}: {e}", hello.name));
                assert!(fake.len() <= real.len() && fake[..fake.len().min(1400)].windows(name.len()).any(|w| w == name.as_bytes()));
            }
        }
        assert!(fake(&"long.".repeat(40), &crate::tls::HELLOS[0], 1400, 100).is_err());
    }

    #[test]
    fn the_fake_request_is_whole_and_as_long_as_asked() {
        for length in [0, 200, 517, 518, 1460] {
            let made = String::from_utf8(request("let.through", length).unwrap()).unwrap();
            assert!(length == 0 || made.len() == length, "{length}: {}", made.len());
            assert!(made.starts_with("GET / HTTP/1.1\r\nHost: let.through\r\n") && made.ends_with("\r\n\r\n") && made.matches("\r\n\r\n").count() == 1);
        }
        assert!(request("let.through", 60).is_err());
    }

    #[test]
    fn what_the_settings_say() {
        let of = |v: Value| Spoof::from_settings(&json!({ "spoof": v }));
        assert_eq!(of(json!({"enabled": false, "domain": "nonsense"})), Ok(None));
        assert_eq!(of(json!({"enabled": true, "domain": " Auth.Vercel.com ", "mode": "seq", "ip": ""})).unwrap().as_deref(),
            Some(&Spoof { mode: Mode::Seq, name: "auth.vercel.com".into(), http: false, ip: None, ttl: None, less: 2 }));
        assert_eq!(of(json!({"enabled": true, "domain": "a.ir", "mode": "ttl", "ip": "188.114.98.0", "less": 1, "ttl": " 9 "})).unwrap().as_deref(),
            Some(&Spoof { mode: Mode::Ttl, name: "a.ir".into(), http: false, ip: Some(Ipv4Addr::new(188, 114, 98, 0)), ttl: Some(9), less: 1 }));
        let modes = MODES.map(|m| of(json!({"enabled": true, "domain": "a.ir", "mode": m})).unwrap().unwrap().mode);
        assert_eq!(modes, [Mode::Seq, Mode::Ttl, Mode::Timestamp, Mode::Ack, Mode::NoAck]);
        let http = MODES.map(|m| of(json!({"enabled": true, "domain": "a.ir", "mode": m, "http": true})).unwrap().unwrap().http);
        assert_eq!(http, [true, true, false, false, false]);
        for bad in [json!({"enabled": true}), json!({"enabled": true, "domain": "localhost"}), json!({"enabled": true, "domain": "1.1.1.1"}), json!({"enabled": true, "domain": "a..b"}), json!({"enabled": true, "domain": "a.ir", "ip": "1.1.1.1:443"}), json!({"enabled": true, "domain": "a.ir", "ttl": "0"}), json!({"enabled": true, "domain": "a.ir", "ttl": "99"})] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_ttl_that_does_not_work_goes_a_hop_less() {
        let way = Way::default();
        let ttl = || way.known.lock().unwrap().ttl(2);
        *way.known.lock().unwrap() = Known { hops: 14, ..Default::default() };
        assert_eq!(ttl(), Some(12));
        way.told(12, 2, Ok(false));
        way.told(12, 2, Ok(true));
        way.told(12, 2, Ok(false));
        assert_eq!(ttl(), Some(12), "not two in a row");
        for _ in 0..5 {
            way.told(12, 2, Ok(false)); // a burst's are one
        }
        assert_eq!(ttl(), Some(11));
        way.told(11, 2, Err(()));
        assert_eq!(ttl(), Some(10));
        for t in (4..=10).rev() {
            assert_eq!(ttl(), Some(t));
            way.told(t, 2, Ok(false));
            way.told(t, 2, Ok(false));
        }
        assert_eq!(way.known.lock().unwrap().hops, 0, "measured again");
        assert_eq!((middle(&[7, 8, 9, 10, 13]), middle(&[9]), middle(&[4, 5, 9, 10, 11]), middle(&[])), (Some(9), Some(9), Some(10), None));
        assert_eq!((past_filter(&[9, 10, 11, 12, 13]), past_filter(&[9, 13]), past_filter(&[])), (Some(10), Some(9), None));
    }

    /// Through the filter of service/tests/spoof.sh, which lets only let-through.example.com by, to a server four hops away.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn past_a_filter() {
        use crate::v2ray::{Outbound, Tls, Transport};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const NAME: &str = "blocked-site.example.org";
        let to: SocketAddr = "10.77.4.2:443".parse().unwrap();
        let shake = |tricks: Value, spoof: Option<Spoof>, hello: &'static str| async move {
            let tricks = Tricks { spoof: spoof.map(Arc::new), ..Tricks::from_settings(&json!({ "tls-tricks": tricks }), false).unwrap() };
            let tls = Tls { server_name: NAME.into(), insecure: true, hello: crate::tls::hello(hello), tricks, ech: None, reality: None, pins: vec![] };
            let began = Instant::now();
            let mut io = Outbound::new(vec![to], Some(tls), Transport::Tcp, crate::mhr::plain_dial()).open().await?;
            let took = began.elapsed();
            io.write_all(b"hello").await?;
            io.flush().await?;
            let mut said = vec![0; NAME.len()];
            io.read_exact(&mut said).await?;
            assert_eq!(said, NAME.as_bytes(), "the server's name");
            Ok::<_, io::Error>(took)
        };
        let spoof = |mode: Mode, name: &str, less: u8| Some(Spoof { mode, name: name.into(), http: false, ip: None, ttl: None, less });
        let http = |mode: Mode, name: &str| Some(Spoof { http: true, ..spoof(mode, name, 2).unwrap() });
        let off = json!({});
        let plain = shake(off.clone(), None, "chrome").await;
        assert!(plain.is_err(), "the filter let it through");
        for mode in [Mode::Seq, Mode::Timestamp, Mode::Ack, Mode::NoAck] {
            assert!(shake(off.clone(), spoof(mode, "another.example.com", 2), "chrome").await.is_err(), "{mode:?}: a fake name that is not let through");
        }
        for mode in [Mode::Seq, Mode::Ttl] {
            assert!(shake(off.clone(), http(mode, "another.example.com"), "chrome").await.is_err(), "{mode:?}: a request for a name that is not let through");
        }
        let records = json!({"enable-fragment": true, "fragment-size": "10-30", "fragment-sleep": "0"});
        let slow = json!({"enable-fragment": true, "fragment-size": "100-200", "fragment-sleep": "2-5"});
        let both = json!({"enable-fragment": true, "fragment-method": "sni", "enable-segment-fragment": true, "segment-packets": "1-3", "segment-size": "50-100", "segment-sleep": "1"});
        let long = format!("{}.let-through.example.com", "long".repeat(10));
        for hello in ["chrome", "firefox", "hellochrome_120"] {
            for (what, tricks) in [("", &off), (", records", &records), (", slow records", &slow), (", SNI cut and segments", &both)] {
                for (way, spoof) in [
                    ("seq", spoof(Mode::Seq, "let-through.example.com", 2)), ("timestamp", spoof(Mode::Timestamp, "let-through.example.com", 2)),
                    ("ack", spoof(Mode::Ack, "let-through.example.com", 2)), ("no ack", spoof(Mode::NoAck, "let-through.example.com", 2)),
                    ("ttl", spoof(Mode::Ttl, "let-through.example.com", 2)), ("ttl, one hop", spoof(Mode::Ttl, "let-through.example.com", 1)), ("ttl, a long name", spoof(Mode::Ttl, &long, 2)),
                    ("seq, HTTP", http(Mode::Seq, "let-through.example.com")), ("ttl, HTTP", http(Mode::Ttl, "let-through.example.com")), ("ttl, HTTP for a long name", http(Mode::Ttl, &long)),
                ] {
                    let took = shake(tricks.clone(), spoof, hello).await.unwrap_or_else(|e| panic!("{hello}{what}, {way}: {e}"));
                    println!("{hello}{what}, {way}: {} ms", took.as_millis());
                }
            }
        }
        let known = WAYS.lock().unwrap().values().next().unwrap().clone();
        assert_eq!(known.known.lock().unwrap().hops, 4);
        // measured too far: it says so, and the next ones go a hop less until it is right
        known.known.lock().unwrap().hops = 6;
        let mut said = vec![];
        for _ in 0..3 {
            said.push(shake(off.clone(), spoof(Mode::Ttl, "let-through.example.com", 1), "firefox").await.map_err(|e| e.to_string()));
        }
        assert!(said[0].as_ref().unwrap_err().contains("TTL 5 is too high") && said[1].as_ref().unwrap_err().contains("TTL 4 is too high"), "{said:?}");
        assert!(said[2].is_ok(), "{said:?}");
        let set = shake(off.clone(), Some(Spoof { ttl: Some(9), ..spoof(Mode::Ttl, "let-through.example.com", 2).unwrap() }), "firefox").await.unwrap_err().to_string();
        assert!(set.contains("TTL 9 is too high"), "{set}");
    }

    const FAKE: &str = "www.speedtest.net";

    /// `way`: a mode, with a TTL after "ttl" if one is set ("ttl10"), and "-http" at its end where the packet has a web request;
    /// "none", or "fragment", which has no fake packet.
    fn settings(way: &str) -> Value {
        let (way, http) = way.strip_suffix("-http").map_or((way, false), |way| (way, true));
        let (mode, ttl) = if way.starts_with("ttl") { way.split_at(3) } else { (way, "") };
        let on = MODES.contains(&mode);
        json!({
            "tls-tricks": {"enable-fragment": mode == "fragment"},
            "spoof": {"enabled": on, "mode": mode, "domain": FAKE, "http": http, "ip": "", "ttl": ttl}, "remote-dns-address": "local", "direct-dns-address": "local",
            "region": "ir", "argo": {"network": "public", "protocol": "B", "spoof": on},
        })
    }

    /// WAYS, or those this process may use.
    fn ways() -> Vec<String> {
        // SAFETY: only reads the process's own user
        let root = unsafe { libc::geteuid() } == 0;
        std::env::var("WAYS").map_or_else(|_| MODES.into_iter().chain(["seq-http", "ttl-http"]).filter(|m| root || m.starts_with("ttl")).map(str::to_string).collect(), |w| w.split(',').map(str::to_string).collect())
    }

    /// Each way on this network, past a VPN that runs; as root, or only the ttl way is there. For each, a site that opens
    /// anyway, with a fake name that is let through (it must open: the server drops the packet) and with one that is not
    /// (it must not: the filter reads such packets).
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "the internet"]
    async fn live() {
        const EACH: usize = 12;
        let reach = crate::argo::Reach::past_tunnel(&settings("ttl")).unwrap();
        let found = test(&settings("ttl"), &reach).await;
        println!("{found:?}");
        let ways: Vec<String> = ways().into_iter().map(|w| match w.strip_prefix("ttl") {
            Some(rest) if !rest.starts_with(|c: char| c.is_ascii_digit()) => format!("ttl{}{rest}", found.as_ref().map_or(10, |f| f.0)),
            _ => w,
        }).collect();
        let [blocked, open_one] = TEST_NAMES;
        let to = SocketAddr::from((crate::dns::lookup(&reach.servers, open_one).await.unwrap().into_iter().find(IpAddr::is_ipv4).unwrap(), 443));
        let jobs = (0..EACH).flat_map(|_| ways.iter().flat_map(|way| [(way, FAKE), (way, blocked)])).map(|(way, shown)| {
            let (reach, spoof) = (&reach, Spoof { name: shown.into(), ..(*Spoof::from_settings(&settings(way)).unwrap().unwrap()).clone() });
            async move { ((way, shown), open(reach, to, open_one, crate::tls::hello("chrome"), Some(spoof)).await) }
        });
        let all: Vec<_> = futures_util::stream::iter(jobs).buffer_unordered(16).collect().await;
        for way in &ways {
            // and what the user wants of it, which only a way that ends the filter's reading gives
            let past = futures_util::future::join_all((0..EACH).map(|_| open(&reach, to, blocked, crate::tls::hello("chrome"), Some((*Spoof::from_settings(&settings(way)).unwrap().unwrap()).clone())))).await;
            println!("{way:12} the blocked site itself {:2} of {EACH} opened", past.iter().filter(|r| r.is_ok()).count());
            for (shown, what) in [(FAKE, "let through"), (blocked, "blocked")] {
                let of: Vec<_> = all.iter().filter(|(k, _)| *k == (way, shown)).map(|(_, r)| r).collect();
                let why: std::collections::BTreeSet<_> = of.iter().filter_map(|r| r.as_ref().err().map(|e| e.to_string())).collect();
                println!("{way:12} a fake name {what:12} {:2} of {EACH} opened {why:?}", of.iter().filter(|r| r.is_ok()).count());
            }
        }
    }

    /// SERVERS (5) of Argo's servers by each way and by none, side by side; ARGO_LIST: their list's file.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "the internet"]
    async fn live_argo() {
        let remote = crate::argo::Remote::parse(&std::fs::read_to_string(std::env::var("ARGO_LIST").expect("ARGO_LIST")).unwrap()).unwrap();
        let (ways, reach) = ([vec!["none".to_string()], ways()].concat(), crate::argo::Reach::past_tunnel(&settings("none")).unwrap());
        let servers: Vec<_> = remote.servers("ir").into_iter().take(std::env::var("SERVERS").map_or(5, |n| n.parse().unwrap())).collect();
        let jobs = servers.iter().flat_map(|server| ways.iter().map(move |way| (way, server))).map(|(way, server)| {
            let (o, reach, remote) = (crate::argo::Options::from_settings(&settings(way)).unwrap(), &reach, &remote);
            async move { (way, crate::argo::delay(&o, reach, remote, &server.server, "").await) }
        });
        let all: Vec<_> = futures_util::stream::iter(jobs).buffer_unordered(12).collect().await;
        for way in &ways {
            let of: Vec<_> = all.iter().filter(|(k, _)| *k == way).map(|(_, r)| r.as_ref().map(|d| d.as_millis())).collect();
            println!("Argo, {way:10} {} of {}: {of:?}", of.iter().filter(|r| r.is_ok()).count(), of.len());
        }
    }
}
