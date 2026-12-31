//! A WebRTC data channel to a volunteer's device, as Psiphon's Conduit and Tor's Snowflake have one: ICE (RFC 8445) on this
//! device's own UDP sockets, DTLS by BoringSSL, which is Chrome's, and on it SCTP with one channel (RFC 8831, 8832). Ours
//! is the side that offers; the offer and its answer go by whoever knows both.

use crate::noise::random_bytes;
use btls::ssl::{ErrorCode, Ssl, SslContext, SslMethod, SslOptions, SslStream, SslVerifyMode};
use bytes::Bytes;
use ring::hmac;
use sctp_proto::{Association, AssociationHandle, DatagramEvent, Endpoint, EndpointConfig, Event, Payload, PayloadProtocolIdentifier as Kind, ReliabilityType, ServerConfig, StreamEvent, TransportConfig};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

/// How long STUN servers may take to say our address, and after the first how long another has to
const STUN: Duration = Duration::from_millis(1500);
const SECOND: Duration = Duration::from_millis(150);
/// Between two checks of an address of theirs, and later; NATs open only as both sides send
const CHECK: Duration = Duration::from_millis(200);
const LATER: Duration = Duration::from_millis(600);
/// How long the channel has to open, and how long nothing may come before the other side counts as gone
const OPEN: Duration = Duration::from_secs(20);
const GONE: Duration = Duration::from_secs(30);
const ALIVE: Duration = Duration::from_millis(2500);
/// A DTLS packet, less than what every way takes
const MTU: usize = 1200;
/// What waits to be sent before the writer waits too, and what waits to be read before no more is
const SENDING: usize = 512 << 10;
const READING: usize = 2 << 20;
/// SCTP's window: what the other side may have on its way
const WINDOW: u32 = 8 << 20;
/// The longest message sent; any peer takes one of 64 KB
pub(crate) const MESSAGE: usize = 16 << 10;

pub(crate) const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub(crate) const ASK: u16 = 0x001;
pub(crate) const ANSWER: u16 = 0x101;
pub(crate) const USERNAME: u16 = 0x06;
pub(crate) const INTEGRITY: u16 = 0x08;
pub(crate) const MAPPED: u16 = 0x20;
const PRIORITY: u16 = 0x24;
const CHOSEN: u16 = 0x25;
const FINGERPRINT: u16 = 0x8028;
const CONTROLLING: u16 = 0x802a;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("WebRTC: {e}"))
}

/// A STUN message (RFC 8489); with a key, signed as ICE has it.
pub(crate) fn stun(kind: u16, id: &[u8; 12], attributes: &[(u16, &[u8])], key: Option<&[u8]>) -> Vec<u8> {
    let mut m = [&kind.to_be_bytes()[..], &[0, 0], &COOKIE, id].concat();
    let add = |m: &mut Vec<u8>, kind: u16, value: &[u8]| {
        m.extend(kind.to_be_bytes());
        m.extend((value.len() as u16).to_be_bytes());
        m.extend(value);
        m.resize(m.len().next_multiple_of(4), 0);
        // the length so far, of all after the header
        let length = (m.len() as u16 - 20).to_be_bytes();
        m[2..4].copy_from_slice(&length);
    };
    attributes.iter().for_each(|(kind, value)| add(&mut m, *kind, value));
    if let Some(key) = key {
        // both cover the message with its length as if they were in it
        let signed = |m: &mut Vec<u8>, more: u16| { let length = (m.len() as u16 - 20 + more).to_be_bytes(); m[2..4].copy_from_slice(&length); };
        signed(&mut m, 24);
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &m);
        add(&mut m, INTEGRITY, tag.as_ref());
        signed(&mut m, 8);
        let sum = crc32fast::hash(&m) ^ 0x5354_554e;
        add(&mut m, FINGERPRINT, &sum.to_be_bytes());
    }
    m
}

/// A STUN message's kind and ID.
pub(crate) fn stun_head(m: &[u8]) -> Option<(u16, [u8; 12])> {
    let head = m.first_chunk::<20>()?;
    let whole = usize::from(u16::from_be_bytes([head[2], head[3]])) + 20 == m.len();
    (whole && head[4..8] == COOKIE).then(|| (u16::from_be_bytes([head[0], head[1]]), head[8..].try_into().expect("12 bytes")))
}

/// Where an attribute's value is.
pub(crate) fn attribute(m: &[u8], wanted: u16) -> Option<std::ops::Range<usize>> {
    let mut at = 20;
    while let Some(&[a, b, c, d]) = m.get(at..).and_then(|m| m.first_chunk::<4>()) {
        let length = usize::from(u16::from_be_bytes([c, d]));
        if u16::from_be_bytes([a, b]) == wanted {
            return (at + 4 + length <= m.len()).then(|| at + 4..at + 4 + length);
        }
        at += 4 + length.next_multiple_of(4);
    }
    None
}

/// Whether it was signed with `key`.
pub(crate) fn signed(m: &[u8], key: &[u8]) -> bool {
    let Some(tag) = attribute(m, INTEGRITY).filter(|t| t.len() == 20) else { return false };
    let mut before = m[..tag.start - 4].to_vec();
    let length = (tag.end as u16 - 20).to_be_bytes();
    before[2..4].copy_from_slice(&length);
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &before, &m[tag]).is_ok()
}

/// XOR-MAPPED-ADDRESS' value, to and from an address.
pub(crate) fn mapped(at: SocketAddr, id: &[u8; 12]) -> Vec<u8> {
    let mask = [&COOKIE[..], id].concat();
    let ip = match at.ip() { IpAddr::V4(ip) => ip.octets().to_vec(), IpAddr::V6(ip) => ip.octets().to_vec() };
    let port = at.port() ^ 0x2112;
    [&[0, if ip.len() == 4 { 1 } else { 2 }][..], &port.to_be_bytes(), &ip.iter().zip(&mask).map(|(a, b)| a ^ b).collect::<Vec<_>>()].concat()
}

pub(crate) fn unmapped(value: &[u8], id: &[u8; 12]) -> Option<SocketAddr> {
    let mask = [&COOKIE[..], id].concat();
    let ip: Vec<u8> = value.get(4..)?.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    let ip = match ip.len() { 4 => IpAddr::from(<[u8; 4]>::try_from(ip).ok()?), 16 => IpAddr::from(<[u8; 16]>::try_from(ip).ok()?), _ => return None };
    Some(SocketAddr::new(ip, u16::from_be_bytes([value[2], value[3]]) ^ 0x2112))
}

/// What the network does with this device's UDP: a NAT that has another port for each address is the hard one, through which
/// only an open one reaches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nat {
    Unknown,
    /// one port for all, or none in the way
    Easy,
    Hard,
}

/// Whether an address is of a network of its own.
pub(crate) fn private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64,
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.segments()[0] & 0xfe00 == 0xfc00 || v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// An offer, with the sockets it speaks of.
pub(crate) struct Offer {
    pub sdp: String,
    pub nat: Nat,
    /// the kinds of addresses in it: "host", "srflx"
    pub kinds: Vec<&'static str>,
    sockets: Vec<UdpSocket>,
    /// a tunnel before it, which gives each address of theirs a socket of its own
    through: Option<crate::chain::Hop>,
    identity: crate::tls::Identity,
    ufrag: String,
    pwd: String,
}

fn fingerprint(cert: &btls::x509::X509Ref) -> io::Result<String> {
    let digest = cert.digest(btls::hash::MessageDigest::sha256()).map_err(other)?;
    Ok(digest.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

/// Letters ICE takes.
fn letters(n: usize) -> String {
    random_bytes(n).iter().map(|b| char::from(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"[usize::from(b & 63)])).collect()
}

impl Offer {
    /// An offer whose addresses are this device's: what `servers` say of it, and those that are no private network's (`all`:
    /// those too). `udp`: past a tunnel, if one is there.
    pub async fn make(udp: &crate::dns::Udp, servers: &[SocketAddr], all: bool) -> io::Result<Offer> {
        let anywhere: [SocketAddr; 2] = ["1.1.1.1:3478".parse().expect("one"), "[2606:4700:4700::1111]:3478".parse().expect("one")];
        let (mut sockets, mut addresses) = (vec![], vec![]);
        let mut add = |kind: &'static str, at: SocketAddr, n: usize| addresses.push((kind, at, n));
        for (n, to) in anywhere.into_iter().enumerate() {
            let Ok(socket) = udp(servers.iter().copied().find(|s| s.is_ipv4() == to.is_ipv4()).unwrap_or(to)) else { continue };
            crate::warp_link::roomy(&socket);
            // which of its addresses this device has there: one more socket says it, that sends nothing
            let from = async { let ask = udp(to).ok()?; ask.connect(to).await.ok()?; Some(ask.local_addr().ok()?.ip()) }.await;
            let port = socket.local_addr()?.port();
            match from {
                Some(ip) if all || !private(&ip) => add("host", SocketAddr::new(ip, port), n),
                // the tests' own network
                None if all && n == 0 => add("host", SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port), n),
                None if n == 1 => continue,
                _ => {}
            }
            sockets.push(socket);
        }
        let v4: Vec<SocketAddr> = servers.iter().copied().filter(SocketAddr::is_ipv4).collect();
        let mut nat = Nat::Unknown;
        if let Some(socket) = sockets.iter().find(|s| s.local_addr().is_ok_and(|a| a.is_ipv4())).filter(|_| !v4.is_empty()) {
            let seen = reflexive(socket, &v4).await;
            seen.iter().take(1).for_each(|at| add("srflx", *at, 0));
            // the same device seen with two ports
            nat = match &seen[..] { [] | [_] => Nat::Unknown, [a, b, ..] => if a == b { Nat::Easy } else { Nat::Hard } };
        }
        if sockets.is_empty() {
            return Err(other("this device has no network for UDP"));
        }
        Offer::new(&addresses, nat, sockets, None)
    }

    /// The same behind a tunnel, whose address is what one of `servers` says of it: a port for each address it goes to, so the hard NAT.
    pub async fn through(hop: &crate::chain::Hop, servers: &[SocketAddr]) -> io::Result<Offer> {
        let mut asked: futures_util::stream::FuturesUnordered<_> = servers.iter().filter(|s| s.is_ipv4()).map(|&server| async move {
            let (socket, peer) = hop.socket(server).ok()?;
            reflexive(&socket, &[peer]).await.first().copied()
        }).collect();
        while let Some(seen) = futures_util::StreamExt::next(&mut asked).await {
            if let Some(at) = seen {
                return Offer::new(&[("srflx", at, 0)], Nat::Hard, vec![], Some(hop.clone()));
            }
        }
        Err(other("no STUN server answers through the hop before it"))
    }

    fn new(addresses: &[(&'static str, SocketAddr, usize)], nat: Nat, sockets: Vec<UdpSocket>, through: Option<crate::chain::Hop>) -> io::Result<Offer> {
        let (mut candidates, mut kinds) = (vec![], vec![]);
        for &(kind, at, n) in addresses {
            let weight = if kind == "host" { 126u32 } else { 100 };
            let priority = (weight << 24) + ((65535 - n as u32) << 8) + 255;
            let related = match (kind, at.is_ipv4()) { ("host", _) => "", (_, true) => " raddr 0.0.0.0 rport 9", (_, false) => " raddr :: rport 9" };
            let line = format!("a=candidate:{} 1 udp {priority} {} {} typ {kind}{related}\r\n", crc32fast::hash(format!("{kind}{}", at.ip()).as_bytes()), at.ip(), at.port());
            if !candidates.contains(&line) {
                candidates.push(line);
                if !kinds.contains(&kind) { kinds.push(kind) }
            }
        }
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).map_err(other)?;
        let key = btls::ec::EcKey::generate(&group).and_then(|k| k.private_key_to_der()).map_err(other)?;
        let identity = crate::tls::Identity::self_signed(&key)?;
        let (ufrag, pwd) = (letters(8), letters(32));
        let session = u64::from_be_bytes(random_bytes(8).try_into().expect("8 bytes")) >> 1;
        let sdp = format!(
            "v=0\r\no=- {session} 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=extmap-allow-mixed\r\na=msid-semantic: WMS\r\n\
             m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n{}a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n\
             a=fingerprint:sha-256 {}\r\na=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n",
            candidates.concat(),
            fingerprint(&identity.cert)?,
        );
        Ok(Offer { sdp, nat, kinds, sockets, through, identity, ufrag, pwd })
    }

    /// The channel, once it is open: `label` its name, and whether what is lost is sent again, all in its order.
    pub async fn connect(self, answer: &str, label: &str, reliable: bool) -> io::Result<Channel> {
        let theirs = Answer::read(answer).ok_or_else(|| other("not an answer"))?;
        let shared = Arc::new(Shared { state: Mutex::default(), told: Notify::new() });
        let mut peer = Peer::new(self, theirs, label.into(), reliable, shared.clone())?;
        let driver = shared.clone();
        tokio::spawn(async move {
            let why = tokio::select! {
                e = peer.run() => e.to_string(),
                _ = crate::quic_way::woke(GONE) => "WebRTC: the device slept".into(),
            };
            let mut s = driver.state.lock().unwrap();
            s.over = Some(why);
            s.wake();
        });
        let channel = Channel(shared);
        std::future::poll_fn(|cx| {
            let mut s = channel.0.state.lock().unwrap();
            match (&s.over, s.open) {
                (Some(why), _) => Poll::Ready(Err(io::Error::other(why.clone()))),
                (None, true) => Poll::Ready(Ok(())),
                (None, false) => {
                    s.reader = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }).await?;
        Ok(channel)
    }
}

/// What STUN servers say this socket's address is, in the order they answer.
async fn reflexive(socket: &UdpSocket, servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let id: [u8; 12] = random_bytes(12).try_into().expect("12 bytes");
    let (ask, began) = (stun(ASK, &id, &[], None), Instant::now());
    let (mut seen, mut heard, mut until) = (vec![], vec![], began + STUN);
    let (mut buf, mut sends) = ([0; 1500], [0, 200, 600].map(|ms| began + Duration::from_millis(ms)).into_iter().peekable());
    while seen.len() < servers.len().min(2) {
        let next = sends.peek().map_or(until, |at| until.min(*at));
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                let m = &buf[..n];
                if stun_head(m) == Some((ANSWER, id)) && !heard.contains(&from) && let Some(at) = attribute(m, MAPPED).and_then(|v| unmapped(&m[v], &id)) {
                    heard.push(from);
                    seen.push(at);
                    until = until.min(Instant::now() + SECOND);
                }
            }
            _ = tokio::time::sleep_until(next.into()) => {
                if next == until {
                    break;
                }
                sends.next();
                for server in servers.iter().filter(|s| !heard.contains(s)) {
                    let _ = socket.send_to(&ask, server).await;
                }
            }
        }
    }
    seen
}

/// What an answer says of the other side.
#[derive(Debug, PartialEq)]
struct Answer {
    ufrag: String,
    pwd: String,
    fingerprint: String,
    /// it waits for our hello
    passive: bool,
    addresses: Vec<SocketAddr>,
}

impl Answer {
    fn read(sdp: &str) -> Option<Answer> {
        let of = |name: &str| sdp.lines().find_map(|l| l.trim().strip_prefix("a=")?.strip_prefix(name)?.strip_prefix(':')).map(str::trim);
        let (kind, fingerprint) = of("fingerprint")?.split_once(' ')?;
        let mut addresses = vec![];
        for line in sdp.lines().filter_map(|l| l.trim().strip_prefix("a=candidate:")) {
            // its foundation, component, transport, priority, address and port; a browser's may be a name of its own network's
            let mut f = line.split_whitespace().skip(1);
            let (component, transport, _, ip, port) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
            if component == "1" && transport.eq_ignore_ascii_case("udp") && let (Ok(ip), Ok(port)) = (ip.parse::<IpAddr>(), port.parse()) && port > 0 {
                let at = SocketAddr::new(ip, port);
                if !addresses.contains(&at) { addresses.push(at) }
            }
        }
        // what a volunteer may have us send to is bounded
        addresses.truncate(16);
        kind.eq_ignore_ascii_case("sha-256").then_some(Answer { ufrag: of("ice-ufrag")?.into(), pwd: of("ice-pwd")?.into(), fingerprint: fingerprint.trim().to_ascii_uppercase(), passive: of("setup") == Some("passive"), addresses })
    }
}

/// The packets of a DTLS connection: BoringSSL reads and writes one at a time.
#[derive(Default)]
struct Packets {
    came: VecDeque<Vec<u8>>,
    out: Vec<Vec<u8>>,
}

impl Read for Packets {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self.came.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        let n = packet.len().min(buf.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok(n)
    }
}
impl Write for Packets {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        self.out.push(packet.to_vec());
        Ok(packet.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An address of theirs, from a socket of ours.
struct Pair {
    socket: usize,
    to: SocketAddr,
    /// of our checks; those of an address share it
    id: [u8; 12],
    next: Instant,
    sent: u32,
}

struct Peer {
    sockets: Vec<UdpSocket>,
    ours: (String, String),
    theirs: Answer,
    tie: [u8; 8],
    pairs: Vec<Pair>,
    /// the one that all goes by, and whether they know
    chosen: Option<usize>,
    agreed: bool,
    dtls: SslStream<Packets>,
    /// the handshake is done, and they are who the answer says
    met: bool,
    endpoint: Endpoint,
    association: Option<(AssociationHandle, Association)>,
    label: String,
    reliable: bool,
    /// the channel's number
    stream: u16,
    shared: Arc<Shared>,
    began: Instant,
    heard: Instant,
}

/// What a channel's driver and its owner share.
struct Shared {
    state: Mutex<State>,
    told: Notify,
}

#[derive(Default)]
struct State {
    open: bool,
    /// messages to send, and all of their bytes; and those that came
    out: VecDeque<Bytes>,
    sending: usize,
    came: VecDeque<Vec<u8>>,
    reading: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
    over: Option<String>,
    left: bool,
}

impl State {
    fn wake(&mut self) {
        [self.reader.take(), self.writer.take()].into_iter().flatten().for_each(Waker::wake);
    }
}

impl Peer {
    fn new(offer: Offer, theirs: Answer, label: String, reliable: bool, shared: Arc<Shared>) -> io::Result<Peer> {
        let mut context = SslContext::builder(SslMethod::dtls()).map_err(other)?;
        context.set_certificate(&offer.identity.cert).map_err(other)?;
        context.set_private_key(&offer.identity.key).map_err(other)?;
        context.set_options(SslOptions::NO_QUERY_MTU);
        if !theirs.passive {
            // a device whose hello is made to look like a browser's says that it has ciphers which it has not: what all have first
            context.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
            context.set_cipher_list("ECDHE+AESGCM:ECDHE+AES:ECDHE+CHACHA20").map_err(other)?;
        }
        // pion wants an answer to its use_srtp, though no media is sent, and may offer any one of these
        context.set_tlsext_use_srtp("SRTP_AEAD_AES_128_GCM:SRTP_AEAD_AES_256_GCM:SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32").map_err(other)?;
        // whose certificate it is the fingerprint says
        context.set_verify_callback(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT, |_, _| true);
        let mut ssl = Ssl::new(&context.build()).map_err(other)?;
        ssl.set_mtu(MTU as u32).map_err(other)?;
        // SAFETY: the SSL is ours, and has said nothing yet.
        unsafe {
            let ssl = foreign_types::ForeignType::as_ptr(&ssl);
            if theirs.passive { btls_sys::SSL_set_connect_state(ssl) } else { btls_sys::SSL_set_accept_state(ssl) }
        }
        let mut config = EndpointConfig::new();
        // DTLS adds 37 bytes, SCTP's heads 28
        config.max_payload_size((MTU - 37 - 28) as u32);
        let mut server = ServerConfig::new();
        server.transport = Arc::new(TransportConfig::default().with_max_receive_buffer_size(WINDOW).with_max_receive_message_size(1 << 20).with_rto_initial_ms(1000).with_rto_min_ms(400).with_rto_max_ms(10_000));
        let now = Instant::now();
        let mut peer = Peer {
            sockets: offer.sockets,
            ours: (offer.ufrag, offer.pwd),
            tie: random_bytes(8).try_into().expect("8 bytes"),
            pairs: vec![],
            chosen: None,
            agreed: false,
            dtls: SslStream::new(ssl, Packets::default()).map_err(other)?,
            met: false,
            endpoint: Endpoint::new(Arc::new(config), Some(Arc::new(server))),
            association: None,
            label,
            reliable,
            // DTLS' server has the odd ones
            stream: u16::from(!theirs.passive),
            theirs,
            shared,
            began: now,
            heard: now,
        };
        for mut to in std::mem::take(&mut peer.theirs.addresses) {
            if let Some(hop) = &offer.through {
                let Ok((socket, near)) = hop.socket(to) else { continue };
                peer.sockets.push(socket);
                to = near;
            }
            peer.pair(to, now);
        }
        Ok(peer)
    }

    /// Checks an address of theirs, once.
    fn pair(&mut self, to: SocketAddr, now: Instant) {
        // of a tunnel's, the last is this address' own
        let Some(socket) = self.sockets.iter().rposition(|s| s.local_addr().is_ok_and(|a| a.is_ipv4() == to.is_ipv4())) else { return };
        if self.pairs.len() < 32 && !self.pairs.iter().any(|p| p.to == to) {
            let after = CHECK / 10 * self.pairs.iter().filter(|p| p.sent == 0).count() as u32;
            self.pairs.push(Pair { socket, to, id: random_bytes(12).try_into().expect("12 bytes"), next: now + after, sent: 0 });
        }
    }

    /// The connection, until it is over: why. They are told of it, so that a volunteer's place is free for another at once.
    async fn run(&mut self) -> io::Error {
        let why = self.carry().await;
        let _ = self.dtls.shutdown();
        self.send();
        why
    }

    async fn carry(&mut self) -> io::Error {
        let mut buf = vec![0; 2048];
        loop {
            let now = Instant::now();
            let next = match self.work(now) {
                Ok(next) => next,
                Err(e) => return e,
            };
            tokio::select! {
                (socket, r) = receive(&self.sockets, &mut buf) => {
                    // all that is there goes on together, up to 64
                    let (mut got, mut left) = (r.ok().map(|(n, from)| (socket, n, from)), 64);
                    while let Some((socket, n, from)) = got {
                        if let Err(e) = self.take(socket, from, &buf[..n], Instant::now()) {
                            return e;
                        }
                        left -= 1;
                        // one that is taken from the socket is never left
                        got = (0..self.sockets.len()).filter(|_| left > 0).find_map(|i| self.sockets[i].try_recv_from(&mut buf).ok().map(|(n, from)| (i, n, from)));
                    }
                }
                _ = self.shared.told.notified() => {}
                _ = tokio::time::sleep_until(next.into()) => {}
            }
        }
    }

    /// All that is due; when the next is.
    fn work(&mut self, now: Instant) -> io::Result<Instant> {
        let mut next = now + Duration::from_secs(1);
        if !self.shared.state.lock().unwrap().open && now - self.began > OPEN {
            return Err(other(match (self.chosen, self.met) {
                (None, _) => "the volunteer's device is not reached",
                (_, false) => "the volunteer's device does not answer DTLS",
                _ => "the channel does not open",
            }));
        }
        if self.chosen.is_some() && now - self.heard > GONE {
            return Err(other("the volunteer's device is gone"));
        }
        for i in 0..self.pairs.len() {
            let settled = self.agreed && self.chosen.is_some();
            if settled && self.chosen != Some(i) || !settled && self.pairs[i].sent > 60 {
                continue;
            }
            if self.pairs[i].next <= now {
                self.check(i, self.chosen == Some(i));
                let wait = match self.pairs[i].sent {
                    _ if settled => ALIVE + ALIVE / 5 * crate::sealed::between(0, 4),
                    0..15 => CHECK,
                    _ => LATER,
                };
                self.pairs[i].next = now + wait;
            }
            next = next.min(self.pairs[i].next);
        }
        self.dtls_time(&mut next, now);
        self.meet()?;
        self.channel(now)?;
        if let Some((_, a)) = &self.association && let Some(at) = a.poll_timeout() {
            next = next.min(at);
        }
        self.send();
        Ok(next.max(now + Duration::from_millis(1)))
    }

    fn check(&mut self, i: usize, chosen: bool) {
        let name = format!("{}:{}", self.theirs.ufrag, self.ours.0);
        let priority = ((110u32 << 24) + (65535 << 8) + 255).to_be_bytes();
        let mut attributes = vec![(USERNAME, name.as_bytes()), (CONTROLLING, &self.tie[..]), (PRIORITY, &priority[..])];
        if chosen {
            attributes.push((CHOSEN, &[]));
        }
        let pair = &mut self.pairs[i];
        pair.sent += 1;
        // a full socket is as a packet lost
        let _ = self.sockets[pair.socket].try_send_to(&stun(ASK, &pair.id, &attributes, Some(self.theirs.pwd.as_bytes())), pair.to);
    }

    fn take(&mut self, socket: usize, from: SocketAddr, packet: &[u8], now: Instant) -> io::Result<()> {
        match packet.first() {
            Some(0..4) => {
                match stun_head(packet) {
                    Some((ASK, id)) if signed(packet, self.ours.1.as_bytes()) => {
                        let answer = stun(ANSWER, &id, &[(MAPPED, &mapped(from, &id))], Some(self.ours.1.as_bytes()));
                        let _ = self.sockets[socket].try_send_to(&answer, from);
                        self.heard = now;
                        if self.chosen.is_none() {
                            // an address they did not say, or one whose way is open now: checked at once
                            self.pair(from, now);
                            self.pairs.iter_mut().filter(|p| p.to == from).for_each(|p| (p.next, p.sent) = (p.next.min(now), p.sent.min(15)));
                        }
                    }
                    Some((ANSWER, id)) if signed(packet, self.theirs.pwd.as_bytes()) => {
                        self.heard = now;
                        let Some(i) = self.pairs.iter().position(|p| p.id == id && p.to == from) else { return Ok(()) };
                        match self.chosen {
                            // the first that works: said to them at once, with an ID of its own
                            None => {
                                self.chosen = Some(i);
                                self.pairs[i].id = random_bytes(12).try_into().expect("12 bytes");
                                self.pairs[i].next = now;
                            }
                            Some(chosen) => self.agreed |= chosen == i,
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            // DTLS, of them or of nobody: it tells which
            Some(20..64) => {
                self.heard = now;
                self.dtls.get_mut().came.push_back(packet.to_vec());
                self.meet()?;
                self.read(now)
            }
            _ => Ok(()),
        }
    }

    /// A packet DTLS sent and has no answer to is sent again.
    fn dtls_time(&mut self, next: &mut Instant, now: Instant) {
        if self.met || self.chosen.is_none() {
            return;
        }
        // SAFETY: the SSL is ours, and `left` a timeval of this frame's.
        unsafe {
            let ssl = foreign_types::ForeignTypeRef::as_ptr(self.dtls.ssl());
            let mut left: btls_sys::timeval = std::mem::zeroed();
            if btls_sys::DTLSv1_get_timeout(ssl, &mut left) == 1 {
                let left = Duration::from_secs(left.tv_sec as u64) + Duration::from_micros(left.tv_usec as u64);
                if left.is_zero() {
                    btls_sys::DTLSv1_handle_timeout(ssl);
                }
                *next = (*next).min(now + left.max(Duration::from_millis(5)));
            }
        }
    }

    /// The DTLS handshake, as far as it goes.
    fn meet(&mut self) -> io::Result<()> {
        // one that hands us the first word of it waits for theirs
        if self.met || self.chosen.is_none() {
            return Ok(());
        }
        match self.dtls.do_handshake() {
            Ok(()) => {
                let cert = self.dtls.ssl().peer_certificate().ok_or_else(|| other("no certificate"))?;
                if fingerprint(&cert)? != self.theirs.fingerprint {
                    return Err(other("another device than the one that answered"));
                }
                self.met = true;
                Ok(())
            }
            Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => Ok(()),
            Err(e) => Err(other(format!("DTLS: {e}"))),
        }
    }

    /// What came by DTLS, to SCTP.
    fn read(&mut self, now: Instant) -> io::Result<()> {
        if !self.met {
            return Ok(());
        }
        let from = self.pairs[self.chosen.expect("met by it")].to;
        let mut buf = [0; 2048];
        loop {
            match self.dtls.ssl_read(&mut buf) {
                Ok(0) => return Err(other("the volunteer's device closed the connection")),
                Ok(n) => match self.endpoint.handle(now, from, None, None, Bytes::copy_from_slice(&buf[..n])) {
                    Some((handle, DatagramEvent::NewAssociation(a))) => {
                        self.association.get_or_insert((handle, a));
                    }
                    Some((handle, DatagramEvent::AssociationEvent(event))) => {
                        if let Some((ours, a)) = &mut self.association && *ours == handle {
                            a.handle_event(event);
                        }
                    }
                    None => {}
                },
                Err(e) if e.code() == ErrorCode::ZERO_RETURN => return Err(other("the volunteer's device closed the connection")),
                Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => return Ok(()),
                Err(e) => return Err(other(format!("DTLS: {e}"))),
            }
        }
    }

    /// The channel's messages, both ways.
    fn channel(&mut self, now: Instant) -> io::Result<()> {
        let mut s = self.shared.state.lock().unwrap();
        if s.left {
            return Err(other("closed"));
        }
        let Some((handle, a)) = &mut self.association else { return Ok(()) };
        if a.poll_timeout().is_some_and(|at| at <= now) {
            a.handle_timeout(now);
        }
        while let Some(event) = a.poll_endpoint_event() {
            if let Some(event) = self.endpoint.handle_event(*handle, event) {
                a.handle_event(event);
            }
        }
        while let Some(event) = a.poll() {
            match event {
                Event::Connected => {
                    // DATA_CHANNEL_OPEN: ordered or not, with no second try or with all
                    let kind = if self.reliable { 0x00 } else { 0x81 };
                    let open = [&[3, kind, 0, 0, 0, 0, 0, 0][..], &(self.label.len() as u16).to_be_bytes(), &[0, 0], self.label.as_bytes()].concat();
                    let mut stream = a.open_stream(self.stream, Kind::Binary).map_err(other)?;
                    stream.write_with_ppi(&open, Kind::Dcep).map_err(other)?;
                    if !self.reliable {
                        stream.set_reliability_params(true, ReliabilityType::Rexmit, 0).map_err(other)?;
                    }
                    stream.set_buffered_amount_low_threshold(SENDING / 2).map_err(other)?;
                    s.open = true;
                    s.wake();
                }
                Event::HandshakeFailed { reason } | Event::AssociationLost { reason } => return Err(other(format!("SCTP: {reason}"))),
                Event::Stream(StreamEvent::Finished { id }) if id == self.stream => return Err(other("the volunteer's device closed the channel")),
                _ => {}
            }
        }
        if !s.open {
            return Ok(());
        }
        let mut stream = a.stream(self.stream).map_err(|_| other("the channel is closed"))?;
        while s.reading < READING && let Ok(Some(chunks)) = stream.read_sctp() {
            if chunks.ppi == Kind::Dcep || chunks.is_empty() {
                continue;
            }
            let mut message = vec![0; chunks.len()];
            let n = chunks.read(&mut message).map_err(other)?;
            message.truncate(n);
            s.reading += n;
            s.came.push_back(message);
            if let Some(reader) = s.reader.take() {
                reader.wake();
            }
        }
        while stream.buffered_amount().is_ok_and(|n| n < SENDING) && let Some(message) = s.out.pop_front() {
            s.sending -= message.len();
            stream.write_chunk(&message).map_err(other)?;
        }
        if s.sending < SENDING && let Some(writer) = s.writer.take() {
            writer.wake();
        }
        Ok(())
    }

    /// Everything on its way out, by the pair that was chosen.
    fn send(&mut self) {
        let Some(chosen) = self.chosen else { return };
        let now = Instant::now();
        if let Some((_, a)) = &mut self.association {
            while let Some(transmit) = a.poll_transmit(now) {
                let Payload::RawEncode(packets) = transmit.payload else { continue };
                for packet in packets {
                    let _ = self.dtls.write(&packet);
                }
            }
        }
        let (socket, to) = (&self.sockets[self.pairs[chosen].socket], self.pairs[chosen].to);
        for packet in self.dtls.get_mut().out.drain(..) {
            // what the socket does not take is lost, as on the way: SCTP slows down by it
            let _ = socket.try_send_to(&packet, to);
        }
    }
}

/// The next packet on any of `sockets`.
async fn receive(sockets: &[UdpSocket], buf: &mut [u8]) -> (usize, io::Result<(usize, SocketAddr)>) {
    std::future::poll_fn(|cx| {
        for (i, socket) in sockets.iter().enumerate() {
            let mut read = ReadBuf::new(buf);
            if let Poll::Ready(r) = socket.poll_recv_from(cx, &mut read) {
                return Poll::Ready((i, r.map(|from| (read.filled().len(), from))));
            }
        }
        Poll::Pending
    }).await
}

/// An open channel, of messages.
pub(crate) struct Channel(Arc<Shared>);

impl Drop for Channel {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().left = true;
        self.0.told.notify_one();
    }
}

impl Channel {
    pub fn poll_send(&self, cx: &mut Context<'_>, message: &[u8]) -> Poll<io::Result<()>> {
        let mut s = self.0.state.lock().unwrap();
        if let Some(why) = &s.over {
            return Poll::Ready(Err(io::Error::other(why.clone())));
        }
        if s.sending >= SENDING {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if s.out.is_empty() {
            self.0.told.notify_one();
        }
        s.sending += message.len();
        s.out.push_back(Bytes::copy_from_slice(message));
        Poll::Ready(Ok(()))
    }

    pub fn poll_receive(&self, cx: &mut Context<'_>) -> Poll<io::Result<Vec<u8>>> {
        let mut s = self.0.state.lock().unwrap();
        let Some(message) = s.came.pop_front() else {
            if let Some(why) = &s.over {
                return Poll::Ready(Err(io::Error::other(why.clone())));
            }
            s.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        if s.reading >= READING {
            self.0.told.notify_one();
        }
        s.reading -= message.len();
        Poll::Ready(Ok(message))
    }
}

/// A channel's messages as a stream of their bytes.
pub(crate) struct Bytewise {
    channel: Channel,
    read: Vec<u8>,
    at: usize,
}

impl Bytewise {
    pub fn new(channel: Channel) -> Bytewise {
        Bytewise { channel, read: vec![], at: 0 }
    }
}

impl AsyncRead for Bytewise {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while s.at == s.read.len() {
            (s.read, s.at) = (ready!(s.channel.poll_receive(cx))?, 0);
        }
        let n = buf.remaining().min(s.read.len() - s.at);
        buf.put_slice(&s.read[s.at..s.at + n]);
        s.at += n;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Bytewise {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let part = &data[..data.len().min(MESSAGE)];
        if part.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.channel.poll_send(cx, part))?;
        Poll::Ready(Ok(part.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5769's sample request, and its answer over IPv4 and IPv6.
    #[test]
    fn stun_is_the_rfcs() {
        let hex = |t: &str| -> Vec<u8> { let t: String = t.split_whitespace().collect(); (0..t.len() / 2).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()).collect() };
        let ask = hex("000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36
                       000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf");
        let key = b"VOkJxbRl1RmTxUk/WvJxBt";
        let id: [u8; 12] = hex("b7e7a701bc34d686fa87dfae").try_into().unwrap();
        assert_eq!(stun_head(&ask), Some((ASK, id)));
        assert!(signed(&ask, key) && !signed(&ask, b"another"));
        assert_eq!(&ask[attribute(&ask, USERNAME).unwrap()], b"evtj:h6vY");
        let v4 = hex("0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96");
        assert!(signed(&v4, key));
        assert_eq!(unmapped(&v4[attribute(&v4, MAPPED).unwrap()], &id), Some("192.0.2.1:32853".parse().unwrap()));
        let v6 = hex("010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c");
        assert_eq!(unmapped(&v6[attribute(&v6, MAPPED).unwrap()], &id), Some("[2001:db8:1234:5678:11:2233:4455:6677]:32853".parse().unwrap()));
        // ours, read as those are
        for at in ["1.2.3.4:5", "[2001:db8::9]:65535"].map(|a| a.parse::<SocketAddr>().unwrap()) {
            let ours = stun(ANSWER, &id, &[(MAPPED, &mapped(at, &id))], Some(key));
            assert!(signed(&ours, key) && stun_head(&ours) == Some((ANSWER, id)));
            assert_eq!(unmapped(&ours[attribute(&ours, MAPPED).unwrap()], &id), Some(at));
            let end = ours.len() - 4;
            let mut before = ours[..end - 4].to_vec();
            before[2..4].copy_from_slice(&((ours.len() - 20) as u16).to_be_bytes());
            assert_eq!(ours[end..], (crc32fast::hash(&before) ^ 0x5354_554e).to_be_bytes(), "its fingerprint");
        }
    }

    #[test]
    fn answers() {
        let sdp = "v=0\r\na=setup:active\r\na=ice-ufrag:ab\r\na=ice-pwd:cd\r\na=fingerprint:sha-256 aa:BB\r\na=candidate:1 1 udp 2130706431 192.0.2.1 5 typ host\r\n\
            a=candidate:1 2 udp 2130706431 192.0.2.1 6 typ host\r\na=candidate:2 1 tcp 1 192.0.2.1 9 typ host\r\na=candidate:3 1 UDP 7 x.local 7 typ host\r\na=candidate:4 1 udp 7 2001:db8::1 7 typ srflx raddr :: rport 9\r\n";
        let answer = Answer { ufrag: "ab".into(), pwd: "cd".into(), fingerprint: "AA:BB".into(), passive: false, addresses: vec!["192.0.2.1:5".parse().unwrap(), "[2001:db8::1]:7".parse().unwrap()] };
        assert_eq!(Answer::read(sdp), Some(answer));
        assert_eq!(Answer::read("v=0"), None);
    }

    /// Pion's device, which Snowflake's and Conduit's volunteers have: its process, and the answer to `offer`.
    fn volunteer(offer: &str, args: &[&str]) -> (std::process::Child, String) {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut child = std::process::Command::new(crate::against::servers() + "/volunteer").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(if std::env::var_os("TRACE").is_some() { Stdio::inherit() } else { Stdio::null() }).spawn().expect("target/servers/volunteer");
        child.stdin.take().unwrap().write_all(offer.as_bytes()).unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        (child, serde_json::from_str(&line).unwrap())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "target/servers"]
    async fn a_channel_to_pion() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let udp = crate::dns::Ways::plain().udp;
        let offer = Offer::make(&udp, &[], true).await.unwrap();
        let (mut child, answer) = volunteer(&offer.sdp, &[]);
        let began = Instant::now();
        let channel = offer.connect(&answer, "a name", true).await.unwrap();
        println!("open in {:?}", began.elapsed());
        let (mut r, mut w) = tokio::io::split(Bytewise::new(channel));
        let big: Vec<u8> = (0..20_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        let (mut back, began) = (vec![0; big.len()], Instant::now());
        let (sent, came) = tokio::time::timeout(Duration::from_secs(50), async { tokio::join!(w.write_all(&big), r.read_exact(&mut back)) }).await.expect("stuck");
        sent.unwrap();
        came.unwrap();
        assert!(back == big);
        println!("20 MB each way in {:?}", began.elapsed());
        // it goes away
        let _ = child.kill();
        let _ = child.wait();

        // messages, whose losses are nobody's
        let offer = Offer::make(&udp, &[], true).await.unwrap();
        let (mut child, answer) = volunteer(&offer.sdp, &[]);
        let channel = offer.connect(&answer, "", false).await.unwrap();
        for i in 0..50u8 {
            std::future::poll_fn(|cx| channel.poll_send(cx, &[i; 900])).await.unwrap();
        }
        let first = std::future::poll_fn(|cx| channel.poll_receive(cx)).await.unwrap();
        assert_eq!((first.len(), first[0]), (900, 0));
        let _ = child.kill();
        let _ = child.wait();

        // not the device that answered, and one that is not there
        let offer = Offer::make(&udp, &[], true).await.unwrap();
        let (mut child, answer) = volunteer(&offer.sdp, &[]);
        let at = answer.find("sha-256 ").unwrap() + 8;
        let other = format!("{}{}{}", &answer[..at], if &answer[at..at + 2] == "00" { "01" } else { "00" }, &answer[at + 2..]);
        let why = offer.connect(&other, "", true).await.err().unwrap().to_string();
        assert!(why.contains("another device"), "{why}");
        let _ = child.kill();
        let _ = child.wait();
    }
}
