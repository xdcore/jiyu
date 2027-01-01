//! The SNI spoof, for a network that lets only some names through, before every TLS that Jiyu opens over TCP (`Tricks::begin`):
//! once the connection is made and before its own ClientHello, the filter sees another for a name it lets through, a browser's
//! as the connection's own is, which the server never takes. Why it does not is the mode:
//! - seq (after patterniha's SNI-Spoofing): its bytes come before the connection's first, which the server has passed.
//! - ghost (after mado3ein's SNiBypass): seq's in one packet that also ends the connection (RST), for a filter that stops reading
//!   there; then, after a ClientHello, TLS's own word that it is over.
//! - timestamp: it was sent, by its timestamp, long before the connection's last packet.
//! - ack: what it acknowledges is older than any window.
//! - no-ack: it has no ACK flag, which every packet of a connection has.
//! - md5sig: it has an MD5 signature (RFC 2385), which Linux drops where none was agreed on. A server that takes it all the same
//!   answers, and is left without the spoof.
//! - badsum: its checksum is wrong.
//! - ttl (after patterniha's Xray-core, transport/internet/decoy): it dies on the way, a hop or two before the server. It
//!   is the connection's own first segment, whose pages then get the real ClientHello: the kernel sends that when no
//!   acknowledgement comes.
//!
//! What the fake packet has is a ClientHello, or a plain HTTP request: a filter that takes the connection for
//! HTTP by its first packet leaves it to its HTTP engine, which does not read the TLS after it.
//!
//! All but ttl send packets of our own, on a raw socket: root's. The fake one is never cut, and the real one only by the
//! TLS tricks, where the user has them on. A filter that reads every ClientHello, not the first alone, is past none of
//! them: that takes the tricks.
//!
//! It is on for every config, so it may end none: what a mode cannot do here the ttl one does, and what that cannot (IPv6, a
//! server too near) goes without it.

use crate::fd::{AsRawFd, RawFd};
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
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// what this file asks of the system is here for Linux and Android, and there for Windows
#[cfg(windows)]
#[path = "spoof_windows.rs"]
mod system;
#[cfg(windows)]
pub use system::rest;
#[cfg(windows)]
pub(crate) use system::Low;
#[cfg(windows)]
use system::{Info, Pages, is_root, out, raw, same_way, samples, stream};
#[cfg(windows)]
pub(crate) use system::ends_at_once;

/// Asked for by the test, at any of Cloudflare's addresses: the first that does not open without the spoof
const TEST_NAMES: [&str; 2] = ["discord.com", "www.cloudflare.com"];
/// How often a TTL has to work in the test: one near the server's end of the way works now and then
const TRIES: usize = 4;
const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
/// Nearer than this, a TTL would not pass the filter either
const NEAREST: u8 = 4;
/// The TTL where nothing is measured: past the owner's network's filter, nine hops away, and short of a server abroad
const USUAL: u8 = 10;
/// How often a connection is made again for `again`: from the farthest server to the nearest filter
pub(crate) const AGAIN: usize = 16;
/// How long what is known of a server's network is taken for the same, and how long it goes without the spoof
const LIFETIME: Duration = Duration::from_secs(6 * 3600);
const PAUSE: Duration = Duration::from_secs(600);

/// The name of a new install, and where none is set
pub const DOMAIN: &str = "chatgpt.com";

/// The modes of Settings > Spoof as they are stored.
pub const MODES: [&str; 8] = ["seq", "ttl", "timestamp", "ack", "no-ack", "ghost", "md5sig", "badsum"];

/// Why the server does not take the fake ClientHello.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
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
    /// as Seq, and a RST counts by its number too (RFC 5961)
    Ghost,
    /// it has a signature that was not agreed on (RFC 2385)
    Md5Sig,
    /// its checksum is wrong
    BadSum,
}

/// The ttl mode's TTL.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Ttl {
    /// this many hops before the server, which are counted first
    Before(u8),
    /// this, or for a server that is nearer as many as work
    From(u8),
    /// this alone: the page's test of it
    Only(u8),
}

/// Settings > Spoof.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Spoof {
    mode: Mode,
    /// what the fake packet asks for
    name: String,
    /// by HTTP, not by a ClientHello
    http: bool,
    ttl: Ttl,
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
        let name = Some(text("domain")).filter(|d| !d.is_empty()).unwrap_or(DOMAIN).to_ascii_lowercase();
        if !is_domain(&name) {
            return Err("Spoof: enter a domain the network lets through, like example.com".into());
        }
        let mode = match text("mode") {
            "ttl" => Mode::Ttl,
            "timestamp" => Mode::Timestamp,
            "ack" => Mode::Ack,
            "no-ack" => Mode::NoAck,
            "ghost" => Mode::Ghost,
            "md5sig" => Mode::Md5Sig,
            "badsum" => Mode::BadSum,
            _ => Mode::Seq,
        };
        let ttl = match text("ttl") {
            ttl if mode == Mode::Ttl && !ttl.is_empty() => Ttl::From(ttl.parse().ok().filter(|t| (1..=64).contains(t)).ok_or("Spoof: a TTL is a number from 1 to 64")?),
            _ => Ttl::Before(if s["less"] == 1 { 1 } else { 2 }),
        };
        // the driver has to see a connection open to know its timestamps
        #[cfg(windows)]
        if mode != Mode::Ttl {
            is_root();
        }
        Ok(Some(Arc::new(Spoof { mode, name, http: s["http"] == true, ttl })))
    }

    /// For one who looks for a server among many: to count the hops takes some twenty connections to each.
    pub(crate) fn uncounted(&self) -> Arc<Spoof> {
        Arc::new(Spoof { ttl: if let Ttl::Before(_) = self.ttl { Ttl::From(USUAL) } else { self.ttl }, ..self.clone() })
    }

    /// Whether its packets are ours, on a raw socket.
    pub fn wants_root(&self) -> bool {
        self.mode != Mode::Ttl
    }
}

/// Whether a connection failed by its spoof, which the next one has another way: a TTL that was too high goes a hop less. So the
/// caller makes it at once.
pub(crate) fn failed(e: &impl std::fmt::Display) -> bool {
    e.to_string().contains(NEXT)
}
const NEXT: &str = "; the next one goes ";

/// What `open` makes, made again at once each time that its spoof is why it failed.
pub async fn again<T, E: std::fmt::Display, F: Future<Output = Result<T, E>>>(open: impl Fn() -> F) -> Result<T, E> {
    for _ in 0..AGAIN {
        match open().await {
            Err(e) if failed(&e) => {}
            made => return made,
        }
    }
    open().await
}

/// Whether packets of our own may go out.
#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY: only reads the process's own user
    static ROOT: LazyLock<bool> = LazyLock::new(|| unsafe { libc::geteuid() } == 0);
    *ROOT
}

/// The two ends of a connection of the kernel's that has a way for a filter to be on: not a stream inside a tunnel, nor one to this host.
// shortcut: IPv4 only; IPv6 wants its own header, option names and hop limit
fn ends(of: &impl AsRawFd) -> Option<(SocketAddrV4, SocketAddrV4)> {
    if of.as_raw_fd() < 0 {
        return None;
    }
    let socket = socket(of);
    match (socket.local_addr().ok()?, socket.peer_addr().ok()?) {
        (SocketAddr::V4(from), SocketAddr::V4(to)) if !to.ip().is_loopback() => Some((from, to)),
        _ => None,
    }
}

impl Tricks {
    /// `tcp`, a connection of the kernel's to the server itself that nothing was sent on yet, with these fragments on
    /// its writes and the spoof before them.
    pub async fn begin<S: AsyncRead + AsyncWrite + AsRawFd + Unpin>(&self, tcp: S, hello: &'static Hello) -> io::Result<Masked<Spoofed<S>>> {
        let stage = match self.spoof.as_ref().and_then(|spoof| Some((spoof, ends(&tcp)?))) {
            None => Stage::Over,
            Some((spoof, ends)) => match if spoof.wants_root() && is_root() { dropped(&socket(&tcp), ends, spoof, hello).await? } else { None } {
                Some(stage) => stage,
                None => Stage::Taking { spoof: spoof.clone(), ends, hello, held: Held::default() },
            },
        };
        Ok(self.wrap(Spoofed { inner: tcp, stage }))
    }
}

/// `of`'s socket, for the calls std has; it stays `of`'s.
fn socket(of: &impl AsRawFd) -> ManuallyDrop<TcpStream> {
    ManuallyDrop::new(stream(of.as_raw_fd()))
}

#[cfg(unix)]
fn stream(fd: RawFd) -> TcpStream {
    // SAFETY: ManuallyDrop never closes it, and every caller holds what has it meanwhile
    unsafe { TcpStream::from_raw_fd(fd) }
}

/// What a socket sends from now on dies at the first router, until it is dropped.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct Low {
    fd: RawFd,
    option: (i32, i32),
    own: i32,
}

#[cfg(unix)]
impl Low {
    /// None: no socket of the kernel's.
    pub(crate) fn new(fd: RawFd) -> Option<Low> {
        let option = match i32::from_ne_bytes(get(fd, libc::SOL_SOCKET, libc::SO_DOMAIN).ok()?) {
            libc::AF_INET => (libc::IPPROTO_IP, libc::IP_TTL),
            libc::AF_INET6 => (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
            _ => return None,
        };
        let own = i32::from_ne_bytes(get(fd, option.0, option.1).ok()?);
        set(fd, option.0, option.1, 1).ok()?;
        Some(Low { fd, option, own })
    }

    /// Whether what was written waits here still, for the kernel's pace: its TTL is the socket's as it goes.
    pub(crate) fn waits(&self) -> bool {
        get(self.fd, libc::IPPROTO_TCP, libc::TCP_INFO).map(Info).is_ok_and(|i| i.established() && i.not_sent() > 0)
    }
}

#[cfg(unix)]
impl Drop for Low {
    fn drop(&mut self) {
        let _ = set(self.fd, self.option.0, self.option.1, self.own);
    }
}

#[cfg(unix)]
fn set(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: setsockopt with an int
    let r = unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), 4) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(unix)]
fn get<const N: usize>(fd: RawFd, level: i32, name: i32) -> io::Result<[u8; N]> {
    let (mut value, mut size) = ([0; N], N as libc::socklen_t);
    // SAFETY: getsockopt into a buffer of that size
    let r = unsafe { libc::getsockopt(fd, level, name, value.as_mut_ptr().cast(), &mut size) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(value) }
}

/// What the kernel says of a connection (struct tcp_info, by its places: libc's ends before the newer ones).
#[cfg(unix)]
struct Info([u8; 240]);

#[cfg(unix)]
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

/// What came of the packets of ours to a server's network.
#[derive(Clone, Copy, Default)]
struct Raw {
    /// it does not answer them
    silent: bool,
    /// connections in a row that were reset for them, or whose server took them
    resets: u8,
    at: Duration,
}

/// This side's address, which tells networks apart, the server's /24, and the spoof: another name may fare otherwise.
type Place = (Ipv4Addr, [u8; 3], Spoof);
static RAW: LazyLock<Mutex<HashMap<Place, Raw>>> = LazyLock::new(Mutex::default);

/// Every way but the ttl one, whole: packets of ours that the server drops. None: it cannot be done here, and none went.
async fn dropped(socket: &TcpStream, (from, to): (SocketAddrV4, SocketAddrV4), spoof: &Spoof, hello: &Hello) -> io::Result<Option<Stage>> {
    /// A home router's connection tracking still takes an ACK this old (Linux's MAXACKWINCONST); a server's kernel takes
    /// none older than the largest window it was told, which is less
    const PAST: u32 = 66_000;
    let key = (*from.ip(), network(to), spoof.clone());
    let known = RAW.lock().unwrap().get(&key).copied().unwrap_or_default();
    let since = boottime().saturating_sub(known.at);
    if known.resets >= 2 && since < PAUSE {
        return Ok(Some(Stage::Over));
    }
    // Windows does not tell of a server's answer to them
    let silent = cfg!(windows) || spoof.mode == Mode::NoAck || known.silent && since < LIFETIME;
    let learned = |raw: Raw| {
        RAW.lock().unwrap().insert(key.clone(), Raw { at: boottime(), ..raw });
    };
    let info = Info::of(socket)?;
    let (rst, signed, wrong_sum) = (spoof.mode == Mode::Ghost, spoof.mode == Mode::Md5Sig, spoof.mode == Mode::BadSum);
    // the signature has its place from the data's
    let room = info.mss() - if signed { 20 } else { 0 };
    let mut change = Change { ttl: socket.ttl()? as u8, seq: 1, ack: Some(0), stamp: 0, push: false, reset: rst, shut: rst, signed, wrong_sum };
    // all but seq's has the numbers of the real ClientHello's bytes: over its whole first packet, as the ttl way's, for a
    // filter that skips what it had
    let length = if spoof.mode == Mode::Seq || rst { 0 } else { room };
    let fake = if spoof.http { request(&spoof.name, length)? } else { fake(&spoof.name, hello, room, &[if rst { room } else { usize::MAX }])? };
    match spoof.mode {
        Mode::Timestamp if !info.stamped() => return Ok(None),
        // from before the connection's first packet, by no more than one that was late on its way
        Mode::Timestamp => change.stamp = (2 * info.rtt().0 + SECOND).as_millis() as u32,
        Mode::Ack => change.ack = Some(PAST.max(info.takes() + 1)),
        Mode::NoAck => change.ack = None,
        Mode::Md5Sig | Mode::BadSum => {}
        Mode::Seq | Mode::Ghost | Mode::Ttl => change.seq = 1u32.wrapping_sub(fake.len() as u32),
    }
    let Ok(raw) = raw(socket, from, to) else { return Ok(None) };
    let parts: Vec<&[u8]> = fake.chunks(room).collect();
    // what follows a RST with a ClientHello; the connection does without it
    let close_notify = async || {
        if rst && !spoof.http && let Ok(samples) = samples(socket, from, to, 1).await {
            let packet = crate::packet::forged(&samples[0], Change { push: true, reset: false, ..change }, &[21, 3, 3, 0, 2, 1, 0]);
            let _ = packet.map(|packet| out(&raw, packet));
        }
    };
    let mut went = false;
    // one that is lost is sent again
    for _ in 0..2 {
        let samples = match samples(socket, from, to, parts.len()).await {
            Ok(samples) => samples,
            Err(_) if !went => return Ok(None),
            Err(e) => return Err(e),
        };
        #[cfg(windows)]
        if spoof.mode == Mode::Timestamp && !went && !samples.iter().all(|sample| system::has_stamps(sample)) {
            return Ok(None);
        }
        for (i, (part, sample)) in parts.iter().zip(samples).enumerate() {
            let change = Change { seq: change.seq.wrapping_add((i * room) as u32), push: i + 1 == parts.len() && !rst, ..change };
            let packet = crate::packet::forged(&sample, change, part).ok_or_else(|| other("not the kernel's packet"))?;
            if let Err(e) = out(&raw, packet) {
                if !went {
                    return Ok(None);
                }
                return Err(other(format!("the fake packet: {e}")));
            }
            went = true;
        }
        if silent {
            continue;
        }
        // the server's acknowledgement of what it had: the fake one has passed the filter
        let (rtt, varies) = info.rtt();
        let until = Instant::now() + (2 * rtt + 4 * varies + 50 * MS).min(SECOND);
        while Instant::now() < until {
            tokio::time::sleep(2 * MS).await;
            let now = Info::of(socket)?;
            // these two are dropped in silence: an answer is the server's that took it
            let taken = (signed || wrong_sum) && now.segments_in() != info.segments_in();
            if taken || !now.established() {
                let resets = known.resets.saturating_add(1);
                learned(Raw { resets, ..known });
                return Err(other(format!("the {} the fake packet{NEXT}{}", if taken { "server took" } else { "connection was reset after" }, if resets < 2 { "the same way" } else { "without it" })));
            }
            if now.segments_in() != info.segments_in() {
                if known.resets > 0 {
                    learned(Raw { resets: 0, ..known });
                }
                close_notify().await;
                return Ok(Some(Stage::Over));
            }
        }
    }
    if !silent {
        learned(Raw { silent: true, resets: 0, ..known });
    }
    close_notify().await;
    // some servers do not answer: sent twice, and the time one takes to get there
    tokio::time::sleep((info.rtt().0 / 2).clamp(5 * MS, 200 * MS)).await;
    Ok(Some(if spoof.mode == Mode::NoAck { Stage::Over } else { Stage::Unheard(key) }))
}

/// `count` packets of the kernel's own on this connection, with no data, which ours are made from: whatever this system
/// puts in its packets is in ours. They die at the first router, and each leaves its place among the connection's packets
/// (IP's ID) to one of ours, so the filter sees none missing and none twice.
#[cfg(unix)]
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
#[cfg(unix)]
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

#[cfg(unix)]
fn root() -> io::Error {
    other(format!("this mode works only in the VPN service, as root: {}", io::Error::last_os_error()))
}

/// A raw socket for whole IP packets between the two, on `socket`'s way out.
#[cfg(unix)]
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

/// Sends a whole packet by it; the kernel fills in its length and the IP checksum.
#[cfg(unix)]
fn out(raw: &OwnedFd, packet: Vec<u8>) -> io::Result<()> {
    // SAFETY: a send from a buffer that lives through it
    let sent = unsafe { libc::send(raw.as_raw_fd(), packet.as_ptr().cast(), packet.len(), libc::MSG_NOSIGNAL) };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The mark and the interface `from` leaves by, on `to` too.
#[cfg(unix)]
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

/// The TTL to the servers of a network.
#[derive(Default)]
struct Way {
    /// one measures, the others wait for it
    measuring: tokio::sync::Mutex<()>,
    known: Mutex<Known>,
}

#[derive(Clone, Copy, Default)]
struct Known {
    /// goes down a hop after a packet that got there all the same, or connections that got no answer: a box near the server
    /// may see the packet too, and end the connection for it. 0: they go without
    ttl: u8,
    /// None: not known
    at: Option<Duration>,
    /// connections in a row that got no answer
    failed: u8,
}

/// What became of a connection with a fake packet.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    Answered,
    Unanswered,
    /// the packet got to the server
    Reached,
    /// it was ended for the packet, before the server had any of the real one
    Reset,
}

static WAYS: LazyLock<Mutex<HashMap<Place, Arc<Way>>>> = LazyLock::new(Mutex::default);

fn network(of: SocketAddrV4) -> [u8; 3] {
    let [a, b, c, _] = of.ip().octets();
    [a, b, c]
}

fn way((from, to): (SocketAddrV4, SocketAddrV4), spoof: &Spoof) -> Arc<Way> {
    WAYS.lock().unwrap().entry((*from.ip(), network(to), spoof.clone())).or_default().clone()
}

impl Way {
    /// The TTL for a packet that does not get to `socket`'s server; None: it goes without one, as the server is too near.
    async fn ttl(&self, socket: &TcpStream, setting: Ttl) -> Option<u8> {
        let _one = self.measuring.lock().await;
        let known = *self.known.lock().unwrap();
        let lasts = if known.ttl == 0 { PAUSE } else { LIFETIME };
        let ttl = if known.at.is_some_and(|at| boottime().saturating_sub(at) < lasts) {
            known.ttl
        } else {
            let ttl = match setting {
                Ttl::From(ttl) | Ttl::Only(ttl) => ttl,
                // not every network lets them be counted
                Ttl::Before(less) => measure(socket).await.ok().flatten().map_or(USUAL, |hops| if hops >= NEAREST { hops - less } else { 0 }),
            };
            *self.known.lock().unwrap() = Known { ttl, at: Some(boottime()), failed: 0 };
            ttl
        };
        (ttl > 0).then_some(ttl)
    }

    /// The next ones go a hop less after a packet that was one hop too many, or after two in a row that were not answered.
    fn told(&self, ttl: u8, setting: Ttl, what: Fate) {
        let mut known = self.known.lock().unwrap();
        // one of a burst that went before the others told
        if known.ttl != ttl {
            return;
        }
        known.failed = if what == Fate::Unanswered { known.failed + 1 } else { 0 };
        if matches!(what, Fate::Reached | Fate::Reset) || known.failed >= 2 {
            (known.ttl, known.failed) = (ttl - 1, 0);
            if known.ttl == 0 || known.ttl < NEAREST && what != Fate::Reached {
                // nothing is left of the way: what was counted is wrong by now, or the spoof is no help there
                *known = if what == Fate::Reached && matches!(setting, Ttl::Before(_)) { Known::default() } else { Known { ttl: 0, at: Some(boottime()), failed: 0 } };
            }
        }
    }
}

/// A reset at a socket's end: nothing of it stays at the server.
#[cfg(unix)]
pub(crate) fn ends_at_once(socket: &impl AsRawFd) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: setsockopt with a linger
    unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const linger).cast(), size_of_val(&linger) as _) };
}

/// The lowest TTL a connection to `socket`'s server opens with: some at once, then every one below their answer.
async fn measure(socket: &TcpStream) -> io::Result<Option<u8>> {
    const COARSE: [u8; 5] = [4, 6, 12, 20, 24];
    let (from, to) = ends(socket).ok_or_else(|| other("IPv4 only"))?;
    let wait = (2 * Info::of(socket)?.rtt().0 + 100 * MS).min(2500 * MS);
    let open = |ttl: u8| async move {
        let probe = tokio::net::TcpSocket::new_v4()?;
        same_way(socket, probe.as_raw_fd())?;
        probe.bind(SocketAddr::from((*from.ip(), 0)))?;
        self::socket(&probe).set_ttl(ttl.into())?;
        ends_at_once(&probe);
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

/// A ClientHello as `hello` for `name`, no longer than the first of `ends` that has room for the name: a longer one goes without its
/// end. Chrome's extensions are shuffled and its length varies, and it takes two packets: the name is whole in the first (`mss`), for
/// a filter that joins none.
fn fake(name: &str, hello: &Hello, mss: usize, ends: &[usize]) -> io::Result<Vec<u8>> {
    let mut made = vec![];
    for _ in 0..16 {
        let next = crate::tls::client_hello(name, hello)?;
        if let Some(at) = next.windows(name.len()).position(|w| w == name.as_bytes()) {
            made.push((at + name.len(), next));
        }
    }
    let fits = |end: usize| made.iter().filter(move |m| m.0 <= end.min(mss)).min_by_key(|m| m.1.len());
    let (end, (_, fake)) = ends.iter().find_map(|&end| Some((end, fits(end)?))).ok_or_else(|| other("the domain is too long"))?;
    Ok(fake[..fake.len().min(end)].to_vec())
}

/// A web request for `name`, of `length` bytes where that is not 0: a cookie makes it as long, or the path where there is no room for one.
fn request(name: &str, length: usize) -> io::Result<Vec<u8>> {
    let made = |cookie: &str| format!("GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n{cookie}\r\n");
    let id = |n: usize| -> String { crate::noise::random_bytes(n.div_ceil(2)).iter().map(|b| format!("{b:02x}")).collect::<String>()[..n].into() };
    let cookie = |id: &str| format!("Cookie: id={id}\r\n");
    Ok(if length == 0 {
        made("")
    } else if let Some(left) = length.checked_sub(made(&cookie("")).len()) {
        made(&cookie(&id(left)))
    } else {
        short(name, &id(length.checked_sub(short(name, "").len()).ok_or_else(|| other("the domain is too long"))?))
    }.into_bytes())
}

/// The shortest of them.
fn short(name: &str, path: &str) -> String {
    format!("GET /{path} HTTP/1.1\r\nHost: {name}\r\n\r\n")
}

/// Sent the ttl way; what its answer will tell.
struct Sent {
    way: Arc<Way>,
    ttl: u8,
    setting: Ttl,
    at: Instant,
    /// what is acknowledged once the fake packet's bytes are
    acknowledged: u64,
    before: (u32, u64),
}

impl Sent {
    fn told(&self, what: Fate) {
        if !matches!(self.setting, Ttl::Only(_)) {
            self.way.told(self.ttl, self.setting, what);
        }
    }

    /// Err: acknowledged with nothing sent again, the fake packet itself got there. Or, with `early`, before the real one is there,
    /// the connection is over: a filter that does not let the fake name through, or a box near the server, ended it.
    fn check(&self, socket: &TcpStream, early: bool) -> io::Result<()> {
        let Ok(info) = Info::of(socket) else { return Ok(()) };
        let (fate, why) = if info.acknowledged() >= self.acknowledged && info.retransmitted() == self.before {
            (Fate::Reached, "is too high, the fake packet reached the server")
        } else if early && !info.established() {
            (Fate::Reset, "is no good, the connection was reset after the fake packet")
        } else {
            return Ok(());
        };
        self.told(fate);
        let next = if matches!(self.setting, Ttl::Only(_)) { String::new() } else { format!("{NEXT}a hop less") };
        Err(other(format!("TTL {} {why}{next}", self.ttl)))
    }
}

/// The ClientHello as the tricks cut it.
#[derive(Default)]
struct Held {
    bytes: Vec<u8>,
    /// where each of its writes ended, when it came, and whether it is to die on its way (crate::fragment's disorder)
    writes: Vec<(usize, Instant, bool)>,
}

/// The ttl way, whole. The fake packet is as long as the first of the tricks' pieces that has room for it: those go again as one
/// segment, and the others as they were cut. None: it went without one.
async fn decoy(socket: ManuallyDrop<TcpStream>, ends: (SocketAddrV4, SocketAddrV4), spoof: Arc<Spoof>, hello: &'static Hello, held: Held) -> io::Result<Option<Sent>> {
    let Held { bytes, writes } = held;
    // this process may be none for the mode that is set
    let setting = if spoof.wants_root() && !is_root() { Ttl::From(USUAL) } else { spoof.ttl };
    let (mut from, mut sent) = (0, None);
    // what a hop in a chain carries may be no TLS
    if bytes[0] == 22 {
        let way = if let Ttl::Only(_) = setting { Arc::default() } else { way(ends, &spoof) };
        if let Some(ttl) = way.ttl(&socket, setting).await {
            let info = Info::of(&socket)?;
            let pieces: Vec<usize> = writes.iter().map(|w| w.0).collect();
            // the real one goes again in this one's length: with no tricks as long as its first packet would be, or it were cut
            let fake = if spoof.http {
                let least = short(&spoof.name, "").len();
                let end = pieces.into_iter().find(|&end| end >= least).ok_or_else(|| other("the domain is too long"))?;
                request(&spoof.name, end.min(info.mss()))?
            } else {
                fake(&spoof.name, hello, info.mss(), &pieces)?
            };
            let mut pages = Pages::of(&fake)?;
            let own = socket.ttl()?;
            socket.set_ttl(ttl.into())?;
            let went = pages.send(&socket, &info).await;
            if went.is_ok() {
                pages.fill(&bytes[..fake.len()])?;
            }
            socket.set_ttl(own)?;
            if went? {
                from = fake.len();
                let went = Sent { way, ttl, setting, at: Instant::now(), acknowledged: info.acknowledged() + fake.len() as u64, before: info.retransmitted() };
                // a server ends the connection at once for a web request
                went.check(&socket, true)?;
                sent = Some(went);
            }
        }
    }
    // the rest in the tricks' pieces, with their pauses
    let mut before = None;
    for (end, written, dies) in writes {
        if end <= from {
            continue;
        }
        if let Some(before) = before.replace(written) {
            tokio::time::sleep(written - before).await;
        }
        // where the fake one took its place the first piece comes late anyway
        let low = if dies && sent.is_none() { Low::new(socket.as_raw_fd()) } else { None };
        while from < end {
            match (&*socket).write(&bytes[from..end]) {
                Ok(n) => from += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::time::sleep(MS).await,
                Err(e) => {
                    if let Some(sent) = &sent {
                        sent.check(&socket, true)?;
                    }
                    return Err(e);
                }
            }
        }
        while low.as_ref().is_some_and(Low::waits) {
            tokio::time::sleep(MS).await;
        }
    }
    Ok(sent)
}

/// Memory that a segment sent from it holds itself, no copy: what is in it when the segment goes again is what goes.
/// Shared, so that no fork makes it two; the segment's hold on it outlives ours.
#[cfg(unix)]
struct Pages {
    at: *mut libc::c_void,
    size: usize,
}

// SAFETY: the memory is its own
#[cfg(unix)]
unsafe impl Send for Pages {}
// SAFETY: written only through &mut
#[cfg(unix)]
unsafe impl Sync for Pages {}

#[cfg(unix)]
impl Pages {
    fn of(data: &[u8]) -> io::Result<Pages> {
        // SAFETY: new memory of this size
        let at = unsafe { libc::mmap(std::ptr::null_mut(), data.len(), libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
        if at == libc::MAP_FAILED {
            return Err(other(io::Error::last_os_error()));
        }
        let mut pages = Pages { at, size: data.len() };
        pages.fill(data)?;
        Ok(pages)
    }

    fn fill(&mut self, data: &[u8]) -> io::Result<()> {
        assert_eq!(data.len(), self.size);
        // SAFETY: as long as the memory, which nothing else of this process has
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.at.cast(), self.size) };
        Ok(())
    }

    /// Sends it, by a pipe as the kernel wants it (memfd_create would do without, but older Androids end an app for it),
    /// and waits until it has left this host. false: this system has no such way, and nothing went.
    async fn send(&self, socket: &TcpStream, info: &Info) -> io::Result<bool> {
        const MEMORY: i32 = 55;
        let fd = socket.as_raw_fd();
        let (from, to) = io::pipe()?;
        // SAFETY: the memory lives through it, and its pages are held by the pipe after it
        let piped = unsafe { libc::vmsplice(to.as_raw_fd(), &libc::iovec { iov_base: self.at, iov_len: self.size }, 1, 0) };
        if piped != self.size as isize {
            return Ok(false);
        }
        let (mut left, until) = (self.size, Instant::now() + SECOND);
        while left > 0 {
            // SAFETY: from one open file to another
            let n = unsafe { libc::splice(from.as_raw_fd(), std::ptr::null_mut(), fd, std::ptr::null_mut(), left, libc::SPLICE_F_NONBLOCK) };
            match io::Error::last_os_error() {
                _ if n > 0 => left -= n as usize,
                e if n < 0 && e.kind() != io::ErrorKind::WouldBlock && left == self.size && Info::of(socket)?.established() => return Ok(false),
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
        Ok(true)
    }
}

#[cfg(unix)]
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
    Taking { spoof: Arc<Spoof>, ends: (SocketAddrV4, SocketAddrV4), hello: &'static Hello, held: Held },
    Sending(Pin<Box<dyn Future<Output = io::Result<Option<Sent>>> + Send>>),
    Sent(Sent),
    /// nothing was heard of the packets that went: the first answer tells
    Unheard(Place),
    Over,
}

impl<S: AsRawFd> AsRawFd for Spoofed<S> {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

impl<S: std::fmt::Debug> std::fmt::Debug for Spoofed<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Spoofed({:?})", self.inner)
    }
}

impl<S: AsRawFd> Spoofed<S> {
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Stage::Taking { spoof, ends, hello, held } = &mut self.stage && !held.bytes.is_empty() {
            let sending = decoy(socket(&self.inner), *ends, spoof.clone(), hello, std::mem::take(held));
            self.stage = Stage::Sending(Box::pin(sending));
        }
        if let Stage::Sending(sending) = &mut self.stage {
            let sent = ready!(sending.as_mut().poll(cx));
            self.stage = Stage::Over;
            self.stage = sent?.map_or(Stage::Over, Stage::Sent);
        }
        Poll::Ready(Ok(()))
    }

    /// What the first answer tells.
    fn answered(&mut self, any: bool) -> io::Result<()> {
        let sent = match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Sent(sent) => sent,
            // it may have been the server's to the fake packet after all: the next one waits for that again
            Stage::Unheard(place) if !any => {
                RAW.lock().unwrap().remove(&place);
                return Ok(());
            }
            _ => return Ok(()),
        };
        sent.check(&socket(&self.inner), false)?;
        sent.told(if any { Fate::Answered } else { Fate::Unanswered });
        Ok(())
    }
}

impl<S> Drop for Spoofed<S> {
    fn drop(&mut self) {
        // one given up at once tells nothing
        if let Stage::Sent(sent) = &self.stage && sent.at.elapsed() > SECOND {
            sent.told(Fate::Unanswered);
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
        if let Stage::Taking { held, .. } = &mut this.stage {
            held.bytes.extend_from_slice(buf);
            held.writes.push((held.bytes.len(), Instant::now(), socket(&this.inner).ttl().is_ok_and(|ttl| ttl == 1)));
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

/// What the settings' page tests: the hops to Cloudflare, at Argo's address where one is set, and which TTLs work there. The one to set, and what to
/// say. A TTL works when the packet gets to the filter and not to the server: a name that opens anyway still does with it,
/// and does not when the fake one asks for a name that is blocked. Where this network lets neither of the two test names
/// through, when one opens with it.
pub async fn test(settings: &Value, reach: &crate::argo::Reach) -> Result<(u8, String), String> {
    let spoof = Spoof::from_settings(settings)?.ok_or("Spoof: switched off")?;
    let hello = crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or(""));
    let [first, second] = TEST_NAMES;
    let ip = match settings["argo"]["ip"].as_str().and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok()) {
        Some(ip) => ip,
        None => crate::dns::lookup(&reach.servers, second).await?.into_iter().find_map(|ip| if let IpAddr::V4(ip) = ip { Some(ip) } else { None }).ok_or("Spoof: no address to test")?,
    };
    let to = SocketAddr::from((ip, 443));
    let tcp = (reach.dial)(to).await.map_err(|e| format!("{ip} does not answer: {e}"))?;
    let hops = measure(&socket(&tcp)).await.map_err(|e| e.to_string())?.ok_or_else(|| format!("The hops to {ip} could not be measured."))?;
    drop(tcp);
    let plain = async |name| open(reach, to, name, hello, None).await.is_ok() || open(reach, to, name, hello, None).await.is_ok();
    // `name` with a fake one for `shown`
    let opens = async |name, shown: &str, ttl| open(reach, to, name, hello, Some(Spoof { mode: Mode::Ttl, ttl: Ttl::Only(ttl), name: shown.into(), ..(*spoof).clone() })).await.is_ok();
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
                let fake = fake(name, hello, 1400, &[real.len()]).unwrap_or_else(|e| panic!("{} {name}: {e}", hello.name));
                assert!(fake.len() <= real.len() && fake[..fake.len().min(1400)].windows(name.len()).any(|w| w == name.as_bytes()));
            }
        }
        assert!(fake(&"long.".repeat(40), &crate::tls::HELLOS[0], 1400, &[100]).is_err());
        // as long as the first of the tricks' pieces that the name is in
        let firefox = crate::tls::hello("firefox");
        for (pieces, length) in [(&[50, 300, 517][..], 300), (&[400, 517], 400)] {
            let fake = fake("a.ir", firefox, 1400, pieces).unwrap();
            assert!(fake.len() == length && fake.windows(4).any(|w| w == b"a.ir"), "{pieces:?}: {}", fake.len());
        }
    }

    #[test]
    fn the_fake_request_is_whole_and_as_long_as_asked() {
        for length in [0, 37, 38, 100, 125, 126, 127, 128, 200, 517, 518, 1460] {
            let made = String::from_utf8(request("let.through", length).unwrap()).unwrap();
            assert!(length == 0 || made.len() == length, "{length}: {}", made.len());
            assert!(made.starts_with("GET /") && made.contains(" HTTP/1.1\r\nHost: let.through\r\n") && made.ends_with("\r\n\r\n") && made.matches("\r\n\r\n").count() == 1);
        }
        assert!(request("let.through", 36).is_err());
    }

    #[test]
    fn what_the_settings_say() {
        let of = |v: Value| Spoof::from_settings(&json!({ "spoof": v }));
        assert_eq!(of(json!({"enabled": false, "domain": "nonsense"})), Ok(None));
        assert_eq!(of(json!({"enabled": true, "domain": " Auth.Vercel.com ", "mode": "seq", "ip": ""})).unwrap().as_deref(),
            Some(&Spoof { mode: Mode::Seq, name: "auth.vercel.com".into(), http: false, ttl: Ttl::Before(2) }));
        let ttl = of(json!({"enabled": true, "domain": "", "mode": "ttl", "less": 1, "ttl": " 9 "})).unwrap().unwrap();
        assert_eq!((&*ttl, ttl.uncounted().ttl), (&Spoof { mode: Mode::Ttl, name: DOMAIN.into(), http: false, ttl: Ttl::From(9) }, Ttl::From(9)));
        // another mode's is not read
        let seq = of(json!({"enabled": true, "mode": "seq", "less": 1, "ttl": "99"})).unwrap().unwrap();
        assert_eq!((seq.ttl, seq.uncounted().ttl), (Ttl::Before(1), Ttl::From(USUAL)));
        let modes = MODES.map(|m| of(json!({"enabled": true, "domain": "a.ir", "mode": m})).unwrap().unwrap().mode);
        assert_eq!(modes, [Mode::Seq, Mode::Ttl, Mode::Timestamp, Mode::Ack, Mode::NoAck, Mode::Ghost, Mode::Md5Sig, Mode::BadSum]);
        let http = MODES.map(|m| of(json!({"enabled": true, "domain": "a.ir", "mode": m, "http": true})).unwrap().unwrap().http);
        assert_eq!(http, [true; 8]);
        for bad in [json!({"enabled": true, "domain": "localhost"}), json!({"enabled": true, "domain": "1.1.1.1"}), json!({"enabled": true, "domain": "a..b"}), json!({"enabled": true, "mode": "ttl", "ttl": "0"}), json!({"enabled": true, "mode": "ttl", "ttl": "99"})] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_ttl_that_does_not_work_goes_a_hop_less() {
        let (way, counted) = (Way::default(), Ttl::Before(2));
        let known = |ttl: u8| *way.known.lock().unwrap() = Known { ttl, at: Some(boottime()), failed: 0 };
        let ttl = || { let known = way.known.lock().unwrap(); known.at.map(|_| known.ttl) };
        known(12);
        way.told(12, counted, Fate::Unanswered);
        way.told(12, counted, Fate::Answered);
        way.told(12, counted, Fate::Unanswered);
        assert_eq!(ttl(), Some(12), "not two in a row");
        for _ in 0..5 {
            way.told(12, counted, Fate::Unanswered); // a burst's are one
        }
        assert_eq!(ttl(), Some(11));
        way.told(11, counted, Fate::Reached);
        assert_eq!(ttl(), Some(10));
        for t in (4..=10).rev() {
            assert_eq!(ttl(), Some(t));
            way.told(t, counted, Fate::Unanswered);
            way.told(t, counted, Fate::Unanswered);
        }
        assert_eq!(ttl(), Some(0), "none works: without one for a while");
        known(2);
        way.told(2, counted, Fate::Reached);
        assert_eq!(ttl(), Some(1), "to one that is near");
        way.told(1, counted, Fate::Reached);
        assert_eq!(ttl(), None, "nearer than it was: counted again");
        known(1);
        way.told(1, Ttl::From(10), Fate::Reached);
        assert_eq!(ttl(), Some(0), "nothing to count");
        for t in (4..=9).rev() {
            known(t);
            way.told(t, counted, Fate::Reset);
            assert_eq!(ttl(), Some(if t == 4 { 0 } else { t - 1 }), "ended for the packet: less at once, and none in the end");
        }
        assert_eq!((middle(&[7, 8, 9, 10, 13]), middle(&[9]), middle(&[4, 5, 9, 10, 11]), middle(&[])), (Some(9), Some(9), Some(10), None));
        assert_eq!((past_filter(&[9, 10, 11, 12, 13]), past_filter(&[9, 13]), past_filter(&[])), (Some(10), Some(9), None));
    }

    const NAME: &str = "blocked-site.example.org";
    const SERVER: &str = "10.77.4.2:443";
    const ALL: [Mode; 8] = [Mode::Seq, Mode::Ttl, Mode::Timestamp, Mode::Ack, Mode::NoAck, Mode::Ghost, Mode::Md5Sig, Mode::BadSum];

    fn spoof(mode: Mode, name: &str, less: u8) -> Option<Spoof> {
        Some(Spoof { mode, name: name.into(), http: false, ttl: Ttl::Before(less) })
    }
    fn http(mode: Mode, name: &str) -> Option<Spoof> {
        Some(Spoof { http: true, ..spoof(mode, name, 2).unwrap() })
    }

    /// A connection to one of spoof.sh's servers, which says the name it was asked for.
    async fn shake(to: &str, tricks: &Value, spoof: Option<Spoof>, hello: &str) -> io::Result<Duration> {
        use crate::v2ray::{Outbound, Tls, Transport};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tricks = Tricks { spoof: spoof.map(Arc::new), ..Tricks::from_settings(&json!({ "tls-tricks": tricks }), false).unwrap() };
        let tls = Tls { server_name: NAME.into(), insecure: true, hello: crate::tls::hello(hello), tricks, ech: None, reality: None, pins: vec![] };
        let began = Instant::now();
        let mut io = Outbound::new(vec![to.parse().unwrap()], Some(tls), Transport::Tcp, crate::mhr::plain_dial()).open().await?;
        let took = began.elapsed();
        io.write_all(b"hello").await?;
        io.flush().await?;
        let mut said = vec![0; NAME.len()];
        io.read_exact(&mut said).await?;
        assert_eq!(said, NAME.as_bytes(), "the server's name");
        Ok(took)
    }

    /// The servers of spoof.sh that no spoof, or not every one, gets on with: a config that worked without it does with it.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn ends_no_connection() {
        let (off, disorder) = (json!({}), json!({"enable-fragment": true, "fragment-method": "disorder"}));
        for (what, to) in [("which says nothing to a fake packet", "10.77.5.2:443"), ("that resets for one", "10.77.6.2:443"), ("without timestamps", "10.77.7.2:443"),
            ("past a filter that blocks the fake name", "10.77.8.2:443"),
            ("behind a home router's NAT", "10.77.9.2:443"), ("that takes a signature for nothing", "10.77.10.2:443"),
            ("next to us", "10.77.1.1:443"), ("on IPv6", "[fd77::1]:443")] {
            // Linux's NAT lets no packet without an ACK flag by, no old RST and no wrong checksum: the filter sees none, and blocks the name
            for mode in ALL.into_iter().filter(|mode| !matches!(mode, Mode::NoAck | Mode::Ghost | Mode::BadSum) || !what.contains("home router")) {
                for made in [spoof(mode, "let-through.example.com", 2), http(mode, "let-through.example.com")] {
                    let mut took = vec![];
                    for n in 1..=3 {
                        let tricks = if n == 3 { &disorder } else { &off };
                        // where packets are lost a reset may come when nobody waits for it: known from then on
                        let mut tries = if std::env::var_os("LOSS").is_some() { 3 } else { 1 };
                        took.push(loop {
                            tries -= 1;
                            match shake(to, tricks, made.clone(), "firefox").await {
                                Ok(took) => break took.as_millis(),
                                Err(e) => assert!(tries > 0, "a server {what}, {mode:?}, connection {n}: {e}"),
                            }
                        });
                    }
                    println!("a server {what}, {mode:?}, HTTP {}: {took:?} ms", made.unwrap().http);
                }
            }
        }
        // a TTL with nothing counted, and one the user set, for a server nearer than that
        for ttl in [USUAL, 5] {
            let took = shake(SERVER, &off, Some(Spoof { ttl: Ttl::From(ttl), ..http(Mode::Ttl, "let-through.example.com").unwrap() }), "firefox").await.unwrap_or_else(|e| panic!("TTL {ttl}: {e}"));
            println!("TTL {ttl} set, 4 hops there: {} ms", took.as_millis());
        }
        // many at once, as a browser opens them
        for mode in ALL {
            for (what, tricks) in [("", &off), (", disorder", &disorder)] {
                let (began, all) = (Instant::now(), (0..200).map(|_| shake(SERVER, tricks, http(mode, "let-through.example.com"), "chrome")));
                let failed: Vec<_> = futures_util::future::join_all(all).await.into_iter().filter_map(Result::err).map(|e| e.to_string()).collect();
                println!("200 at once, {mode:?}{what}: {} ms, failed {failed:?}", began.elapsed().as_millis());
                assert!(failed.is_empty());
            }
        }
    }

    /// Each mode with each content, as the page stores it, under a name of its own: spoof.sh looks at what of it is on the wire.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn each_mode_is_itself() {
        for (mode, http) in MODES.into_iter().flat_map(|mode| [(mode, false), (mode, true)]) {
            let name = format!("{mode}-{}.let-through.example.com", if http { "http" } else { "hello" });
            let spoof = Spoof::from_settings(&json!({"spoof": {"enabled": true, "mode": mode, "domain": name, "http": http}})).unwrap().unwrap();
            shake(SERVER, &json!({}), Some((*spoof).clone()), "chrome").await.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    /// LOSS= percent on the way: nearly all connections are made, each packet that is lost sent again.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn on_a_line_that_loses() {
        for (what, tricks) in [("", json!({})), (", disorder", json!({"enable-fragment": true, "fragment-method": "disorder"}))] {
            for mode in ALL {
                let all = (0..150).map(|_| shake(SERVER, &tricks, http(mode, "let-through.example.com"), "chrome"));
                let made = futures_util::future::join_all(all).await;
                let why: std::collections::BTreeSet<_> = made.iter().filter_map(|r| r.as_ref().err().map(|e| e.to_string())).collect();
                let good = made.iter().filter(|r| r.is_ok()).count();
                println!("{mode:?}{what}: {good} of 150 {why:?}");
                assert!(good >= 142, "{mode:?}{what}");
            }
        }
    }

    /// What dials by itself has the spoof too: each hello gets past the filter to a server that is no server of theirs.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn before_every_tls() {
        let to: SocketAddr = SERVER.parse().unwrap();
        crate::dns::set(&json!({"hosts": [[NAME, "10.77.4.2"]]}));
        for mode in MODES {
            for tricks in [json!({}), json!({"enable-fragment": true, "fragment-method": "disorder"}), json!({"enable-fragment": true, "fragment-size": "10-30", "fragment-sleep": "1-2"})] {
                for on in [true, false] {
                    let s = json!({"spoof": {"enabled": on, "mode": mode, "domain": "let-through.example.com", "http": true}, "tls-tricks": tricks});
                    let (tricks, hello) = (Tricks::from_settings(&s, false).unwrap(), crate::tls::hello("chrome"));
                    if !on && !tricks.is_off() {
                        continue;
                    }
                    let what = format!("{mode}, {tricks:?}");
                    let stealth = again(|| async { crate::tunsafe::open(crate::mhr::plain_dial()(to).await?, Some((NAME, hello)), &tricks).await }).await;
                    assert_eq!(stealth.is_ok(), on, "Proton's Stealth, {what}: {:?}", stealth.err());
                    let private = btls::ec::EcKey::generate(&btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap()).unwrap().private_key_to_der().unwrap();
                    let keys = crate::masque::Keys { private, edge_key: vec![], v4: String::new(), v6: String::new(), edge_v4: String::new(), edge_v6: String::new(), edge_h2: String::new() };
                    let masque = again(|| async { crate::masque::connect_h2(crate::mhr::plain_dial()(to).await.unwrap(), &keys, NAME, hello, true, &tricks, None).await.map(|_| ()) }).await.unwrap_err();
                    // past its TLS, to a server that has no HTTP/2
                    assert_eq!(!masque.contains("TLS"), on, "MASQUE, {what}: {masque}");
                    let api = crate::https::request("GET", &format!("https://{NAME}/"), &[], None, Duration::from_secs(9), hello, &tricks).await.unwrap_err();
                    assert_eq!(api.to_lowercase().contains("certificate"), on, "WARP's API, {what}: {api}");
                }
            }
        }
    }

    /// A config alone, one behind the Fragment hop, which cuts nothing here, and the profile Fragment, whose sites get none.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn through_chains() {
        use crate::chain::{Chain, Plan};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let config = json!({"outbounds": [{"type": "trojan", "server": "10.77.4.2", "server_port": 443, "password": "p", "tls": {"enabled": true, "server_name": NAME, "insecure": true}}]}).to_string();
        for (mode, on) in MODES.into_iter().map(|m| (m, true)).chain([("seq", false)]) {
            let spoof = json!({"enabled": on, "mode": mode, "domain": "let-through.example.com", "http": true});
            let cut = json!({"fragment-size": "3000"});
            for (what, settings, config) in [
                ("alone", json!({"spoof": spoof, "tls-tricks": {}}), config.as_str()),
                ("behind Fragment", json!({"spoof": spoof, "tls-tricks": cut, "chain-status": "unblocker", "unblocker": {"mode": "fragment"}}), &config),
                ("Fragment itself", json!({"spoof": spoof, "tls-tricks": cut, "builtin-profile": "fragment"}), ""),
                ("Fragment itself, disorder", json!({"tls-tricks": {"fragment-method": "disorder"}, "builtin-profile": "fragment"}), ""),
            ] {
                let plan = if what == "behind Fragment" { Plan::new(&settings, config).unwrap() } else { Plan::single(&settings, config) };
                let chain = Chain::open(&plan, crate::dns::Ways::plain(), std::path::Path::new(""), crate::chain::quiet()).await.unwrap();
                let (mut ours, theirs) = tokio::io::duplex(1 << 16);
                let exit = chain.exit.clone();
                let going = tokio::spawn(async move { exit.tcp(theirs, SERVER.parse().unwrap()).await });
                let said = if what.starts_with("Fragment itself") {
                    // an app's own TLS
                    crate::tls::connect_unverified(ours, NAME, crate::tls::hello("chrome")).await.is_ok()
                } else {
                    let mut said = vec![0; NAME.len()];
                    ours.write_all(b"hello").await.unwrap();
                    ours.read_exact(&mut said).await.is_ok() && said == NAME.as_bytes()
                };
                going.abort();
                assert_eq!(said, on && what != "Fragment itself" || what.ends_with("disorder"), "{mode}, {what}, the spoof on: {on}");
            }
        }
    }

    /// Through the filter of service/tests/spoof.sh, which lets only let-through.example.com by, to a server four hops away.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/spoof.sh"]
    async fn past_a_filter() {
        let shake = |tricks: Value, spoof: Option<Spoof>, hello: &'static str| async move { shake(SERVER, &tricks, spoof, hello).await };
        let off = json!({});
        let plain = shake(off.clone(), None, "chrome").await;
        assert!(plain.is_err(), "the filter let it through");
        for mode in ALL.into_iter().filter(|&mode| mode != Mode::Ttl) {
            assert!(shake(off.clone(), spoof(mode, "another.example.com", 2), "chrome").await.is_err(), "{mode:?}: a fake name that is not let through");
        }
        for mode in ALL {
            assert!(shake(off.clone(), http(mode, "another.example.com"), "chrome").await.is_err(), "{mode:?}: a request for a name that is not let through");
        }
        let records = json!({"enable-fragment": true, "fragment-size": "10-30", "fragment-sleep": "0"});
        let slow = json!({"enable-fragment": true, "fragment-size": "100-200", "fragment-sleep": "2-5"});
        let both = json!({"enable-fragment": true, "fragment-method": "sni", "enable-segment-fragment": true, "segment-packets": "1-3", "segment-size": "50-100", "segment-sleep": "1"});
        let disorder = json!({"enable-fragment": true, "fragment-method": "disorder"});
        // the real name alone, its second half first
        let hellos = std::env::var("HELLO").map_or_else(|_| vec!["chrome", "firefox", "hellochrome_120"], |h| vec![&*h.leak()]);
        for &hello in &hellos {
            let took = shake(disorder.clone(), None, hello).await.unwrap_or_else(|e| panic!("{hello}, disorder alone: {e}"));
            println!("{hello}, disorder alone: {} ms", took.as_millis());
        }
        let long = format!("{}.let-through.example.com", "long".repeat(10));
        for hello in hellos {
            for (what, tricks) in [("", &off), (", records", &records), (", slow records", &slow), (", SNI cut and segments", &both), (", disorder", &disorder)] {
                for (way, spoof) in [
                    ("seq", spoof(Mode::Seq, "let-through.example.com", 2)), ("timestamp", spoof(Mode::Timestamp, "let-through.example.com", 2)),
                    ("ack", spoof(Mode::Ack, "let-through.example.com", 2)), ("no ack", spoof(Mode::NoAck, "let-through.example.com", 2)),
                    ("ghost", spoof(Mode::Ghost, "let-through.example.com", 2)), ("ghost, HTTP", http(Mode::Ghost, "let-through.example.com")),
                    ("md5sig", spoof(Mode::Md5Sig, "let-through.example.com", 2)), ("md5sig, HTTP", http(Mode::Md5Sig, "let-through.example.com")), ("badsum", spoof(Mode::BadSum, "let-through.example.com", 2)), ("badsum, HTTP", http(Mode::BadSum, "let-through.example.com")),
                    ("ttl", spoof(Mode::Ttl, "let-through.example.com", 2)), ("ttl, one hop", spoof(Mode::Ttl, "let-through.example.com", 1)), ("ttl, a long name", spoof(Mode::Ttl, &long, 2)),
                    ("seq, HTTP", http(Mode::Seq, "let-through.example.com")), ("ttl, HTTP", http(Mode::Ttl, "let-through.example.com")), ("ttl, HTTP for a long name", http(Mode::Ttl, &long)),
                    ("timestamp, HTTP", http(Mode::Timestamp, "let-through.example.com")), ("ack, HTTP", http(Mode::Ack, "let-through.example.com")), ("no ack, HTTP", http(Mode::NoAck, "let-through.example.com")),
                ] {
                    let took = shake(tricks.clone(), spoof, hello).await.unwrap_or_else(|e| panic!("{hello}{what}, {way}: {e}"));
                    println!("{hello}{what}, {way}: {} ms", took.as_millis());
                }
            }
        }
        let known = |made: &Option<Spoof>| way(("10.77.1.2:1".parse().unwrap(), "10.77.4.2:443".parse().unwrap()), made.as_ref().unwrap());
        assert_eq!(known(&spoof(Mode::Ttl, "let-through.example.com", 1)).known.lock().unwrap().ttl, 3);
        // measured too far: the connection is made again, a hop less each time, until it is right
        for (hops, made) in [5, 6, 9].into_iter().flat_map(|hops| [(hops, spoof(Mode::Ttl, "let-through.example.com", 1)), (hops, Some(Spoof { ttl: Ttl::Before(1), ..http(Mode::Ttl, "let-through.example.com").unwrap() }))]) {
            let known = known(&made);
            *known.known.lock().unwrap() = Known { ttl: hops - 1, at: Some(boottime()), failed: 0 };
            let took = shake(off.clone(), made, "firefox").await.unwrap_or_else(|e| panic!("{hops} hops measured, 4 there: {e}"));
            println!("{hops} hops measured, 4 there: {} ms", took.as_millis());
            assert_eq!(known.known.lock().unwrap().ttl, 3);
        }
        let set = shake(off.clone(), Some(Spoof { ttl: Ttl::Only(9), ..spoof(Mode::Ttl, "let-through.example.com", 2).unwrap() }), "firefox").await.unwrap_err().to_string();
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
            "spoof": {"enabled": on, "mode": mode, "domain": FAKE, "http": http, "ttl": ttl}, "remote-dns-address": "local", "direct-dns-address": "local",
            "region": "ir", "argo": {"network": "public", "protocol": "B"},
        })
    }

    /// WAYS, or those this process may use.
    fn ways() -> Vec<String> {
        let root = is_root();
        std::env::var("WAYS").map_or_else(|_| MODES.iter().flat_map(|m| [m.to_string(), format!("{m}-http")]).filter(|m| root || m.starts_with("ttl")).collect(), |w| w.split(',').map(str::to_string).collect())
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
        // SITE: another server's, which may take the packets otherwise
        let site = std::env::var("SITE");
        let open_one = site.as_deref().unwrap_or(open_one);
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
