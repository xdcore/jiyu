//! Soar (getlantern/soar, its SPEC.md version 1): TCP connections in DNS questions to a server that opens each where it
//! says, sealed both ways and each answer bound to its question, over several resolvers (crate::dnstt::ways). An answer
//! proves what its question carried arrived; what came is acknowledged. The server holds a question that brings nothing
//! until it has something, so some are always there while a connection is open.
//!
//! CottenMax, which CottenDNS's servers have beside their own protocol, is this under another zone: with a secret that both
//! sides share the server's key is made of it, and each place to connect to has a tag by it.

use crate::dns;
use crate::dnstt::ways::Ways;
use crate::dnstt::wire::{Wire, in_order, name, placed};
use crate::dnstt::{Tube, addresses};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::relay::{Protocol, Target};
use crate::v2ray::Outbound;
use boringtun::x25519;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit};
use ring::hmac;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Semaphore, mpsc};

/// Names of a length every network passes, and as long as they can be
const SHORT: usize = 101;
const LONG: usize = 253;
/// What is in a question beside frames: the session, the number, the header, the tag
const OVERHEAD: usize = 2 + 2 + 1 + 8;
/// The sizes of an answer that are tried, over 512 bytes and 48 for each
const SIZES: [u8; 2] = [15, 6];
/// Tenths of a second the server may hold a question
const HOLD: u8 = 5;
/// What the server may send of a connection that its app has not read, and what it takes at first
const WINDOW: u64 = 1 << 20;
const THEIRS: u64 = 1 << 15;
/// An app's bytes sent and not known to be there
const AHEAD: usize = 1 << 17;
const HANDSHAKE: Duration = Duration::from_secs(30);
const AGAIN: Duration = Duration::from_millis(700);
/// So many questions lost one after the other, for so long, and a resolver may be dropping their record without a word. The
/// time as well: many at once are given up that the server only holds
const DEAF: u32 = 6;
const DEAF_FOR: Duration = Duration::from_secs(2);
/// How long after the other record got through this one has to, before it is left: longer than the server holds a question
const CHANGE: Duration = Duration::from_secs(1);
const STUCK: Duration = Duration::from_secs(20);
/// The server forgets a session that says nothing for two minutes
const IDLE: Duration = Duration::from_secs(90);
const QUESTIONS: u32 = 512;
const ACK: Duration = Duration::from_millis(5);

#[derive(Clone)]
pub(crate) struct Client(Arc<Inner>);

struct Inner {
    wire: Wire,
    key: [u8; 32],
    resolvers: Vec<SocketAddr>,
    /// the resolvers, when they are asked over TCP
    tcp: Vec<dns::Server>,
    copies: usize,
    records: &'static [u16],
    /// CottenMax's secret
    secret: Option<String>,
    tunnel: Mutex<Option<mpsc::Sender<Asked>>>,
    /// the DNS servers asked over HTTPS, by their name
    https: Mutex<HashMap<String, Arc<dns::Client>>>,
}

/// A connection asked for: the app's end of it, where to, and why it ended.
struct Asked(DuplexStream, String, Arc<OnceLock<String>>);

/// The server's key, in base64 or hex.
pub(crate) fn key(text: &str) -> Option<[u8; 32]> {
    crate::tunnel_links::hex(text).or_else(|| crate::tunnel_links::base64(text.trim())?.try_into().ok())
}

/// The records a tunnel asks for, TXT, AAAA and A, the best first. Only Jiyu's own server knows its A records, which the config
/// then says by `jiyu_a`: no other is ever asked for one.
pub(crate) fn records(jiyu_a: &str) -> Result<&'static [u16], String> {
    match jiyu_a {
        "" => Ok(&[16, 28]),
        "fallback" => Ok(&[16, 28, 1]),
        "only" => Ok(&[1]),
        other => Err(format!("Soar: jiyu_a is fallback or only, not {other}")),
    }
}

/// The public key of CottenMax's server, made of the secret it shares with its users.
fn shared_key(secret: &str) -> [u8; 32] {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut seed = [0; 32];
    let secret = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &[]).extract(secret.as_bytes());
    secret.expand(&[b"CottenDNS CottenMax signing identity v1"], ring::hkdf::HKDF_SHA256).and_then(|made| made.fill(&mut seed)).expect("32 bytes");
    Ed25519KeyPair::from_seed_unchecked(&seed).expect("any 32 bytes").public_key().as_ref().try_into().expect("32 bytes")
}

/// Where a connection goes, with the tag that lets it.
fn tagged(secret: &str, to: &str) -> String {
    use base64::Engine as _;
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()), &[b"CottenMax stream admission v1\0", to.as_bytes()].concat());
    format!("{}@{to}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tag.as_ref()[..16]))
}

impl Client {
    pub fn parse(o: &Value) -> Result<Client, String> {
        let s = |k: &str| o[k].as_str().unwrap_or("").trim();
        let secret = o["secret"].as_str().filter(|s| !s.is_empty()).map(String::from);
        let domain = if secret.is_some() { format!("cottenmax-v1.{}", s("domain").to_ascii_lowercase()) } else { s("domain").into() };
        let domain: Vec<Vec<u8>> = domain.trim_end_matches('.').split('.').map(|l| l.as_bytes().to_vec()).collect();
        let wire = Wire { domain, short: true, client_id: 0, padding: (0, 0), name: LONG, labels: 0, label: 63..=63, record: 16, answer: 1232 };
        if wire.most() < 34 {
            return Err("Soar: the domain is too long".into());
        }
        let resolvers = addresses(s("resolvers"));
        if resolvers.is_empty() {
            return Err("Soar: no resolver".into());
        }
        let tcp = if s("tcp") == "only" { resolvers.iter().map(|r| dns::Server::parse(&format!("tcp://{r}"))).collect::<Result<_, _>>()? } else { Vec::new() };
        let records = records(s("jiyu_a"))?;
        let key = match &secret {
            Some(secret) => shared_key(secret),
            None => key(s("key")).ok_or("Soar: the server's public key is 32 bytes, in base64 or hex")?,
        };
        Ok(Client(Arc::new(Inner { wire, key, resolvers, tcp, copies: o["copies"].as_u64().unwrap_or(1) as usize, records, secret, tunnel: Default::default(), https: Default::default() })))
    }

    /// A connection on the tunnel there is.
    fn ask(&self, to: String) -> Result<Tube, Asked> {
        let (near, far) = tokio::io::duplex(1 << 16);
        let over = Arc::new(OnceLock::new());
        let asked = Asked(far, to, over.clone());
        match self.0.tunnel.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(opens) => opens.try_send(asked).map_err(|e| e.into_inner())?,
            None => return Err(asked),
        }
        Ok(Tube::new(near, over, true))
    }

    /// Makes the tunnel, where there is none.
    fn ready(&self, outbound: &Outbound) -> io::Result<()> {
        let mut tunnel = self.0.tunnel.lock().unwrap_or_else(|e| e.into_inner());
        if tunnel.as_ref().is_some_and(|t| !t.is_closed()) {
            return Ok(());
        }
        let ways = dns::Ways { udp: outbound.udp.clone(), tcp: outbound.dial.clone() };
        let clients = self.0.tcp.iter().map(|s| dns::Client::new(s.clone(), ways.clone(), crate::tls::hello(""), Default::default(), None)).collect();
        let (ways, answers) = Ways::new(outbound, &self.0.resolvers, clients, self.0.copies)?;
        let (opens, queue) = mpsc::channel(256);
        *tunnel = Some(opens);
        tokio::spawn(run(Arc::downgrade(&self.0), self.0.wire.clone(), self.0.records, self.0.key, ways, answers, queue));
        Ok(())
    }

    /// A DNS server's HTTPS, on a connection every question to it shares.
    fn https(&self, to: &str) -> io::Result<Arc<dns::Client>> {
        let mut all = self.0.https.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = all.get(to) {
            return Ok(client.clone());
        }
        let server = dns::Server::parse(&format!("https://{to}/dns-query")).map_err(io::Error::other)?;
        let soar = Arc::downgrade(&self.0);
        let tcp: crate::mhr::Dial = Arc::new(move |at| {
            let soar = soar.upgrade().map(Client);
            Box::pin(async move {
                let (near, mut far) = tokio::io::duplex(64 << 10);
                let mut tube = soar.and_then(|s| s.ask(at.to_string()).ok()).ok_or_else(|| io::Error::other("the DNS tunnel is over"))?;
                tokio::spawn(async move { tokio::io::copy_bidirectional(&mut far, &mut tube).await });
                Ok(crate::roam::Roaming::near(near))
            })
        });
        let client = dns::Client::new(server, dns::Ways { udp: dns::Ways::plain().udp, tcp }, crate::tls::hello(""), Default::default(), None);
        all.insert(to.into(), client.clone());
        Ok(client)
    }

    /// Answers DNS over TCP by the same server's HTTPS: Soar's servers open ports 80 and 443 alone.
    async fn resolve(self, mut pipe: DuplexStream, to: String) -> io::Result<()> {
        let client = self.https(&to)?;
        loop {
            let mut question = vec![0; pipe.read_u16().await?.into()];
            pipe.read_exact(&mut question).await?;
            let mut answer = client.ask(&question).await.map_err(io::Error::other)?;
            // HTTPS has no ID, for its caches
            answer.iter_mut().zip(&question).take(2).for_each(|(a, q)| *a = *q);
            pipe.write_all(&[&(answer.len() as u16).to_be_bytes()[..], &answer].concat()).await?;
        }
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "Soar"
    }
    fn datagram(&self) -> usize {
        0
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, _: bool) -> crate::relay::Opens<'a> {
        Box::pin(async move {
            let (host, port) = match target {
                Target::Ip(at) => (if at.is_ipv6() { format!("[{}]", at.ip()) } else { at.ip().to_string() }, at.port()),
                Target::Name(name, port) => (name.clone(), *port),
            };
            self.ready(outbound)?;
            // CottenMax's goes to any port
            if port != 53 || self.0.secret.is_some() {
                let to = format!("{host}:{port}");
                let to = self.0.secret.as_ref().map_or(to.clone(), |secret| tagged(secret, &to));
                if to.len() > 255 {
                    return Err(io::Error::other("a name too long"));
                }
                let tube = self.ask(to).map_err(|_| io::Error::other("too many connections wait for the DNS tunnel"))?;
                return Ok((Box::new(tube) as _, Buffer::default()));
            }
            let (near, far) = tokio::io::duplex(1 << 14);
            tokio::spawn(self.clone().resolve(far, host));
            Ok((Box::new(near) as _, Buffer::default()))
        })
    }
}

fn put(out: &mut Vec<u8>, v: u64) {
    match v {
        0..0x40 => out.push(v as u8),
        0x40..0x4000 => out.extend((v as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend((v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn size(v: u64) -> usize {
    match v { 0..0x40 => 1, 0x40..0x4000 => 2, 0x4000..0x4000_0000 => 4, _ => 8 }
}

fn take(b: &mut &[u8]) -> Option<u64> {
    let n = 1 << (b.first()? >> 6);
    let (v, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(v.iter().fold(0, |v, b| v << 8 | u64::from(*b)) & (u64::MAX >> (66 - 8 * n)) )
}

/// One direction's keys.
#[derive(Clone)]
struct Keys {
    key: [u8; 32],
    iv: [u8; 12],
    hp: [u8; 32],
}

/// Both, up and down, from what both sides made and said.
fn keys(shared: &[u8], transcript: &[u8]) -> [Keys; 2] {
    let sign = |key: &[u8], of: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), of).as_ref().to_vec();
    let prk = sign(transcript, shared);
    let one = |what: &str| sign(&prk, &[b"soar v1 ", what.as_bytes(), &[1]].concat());
    ["up", "down"].map(|dir| Keys {
        key: one(&format!("{dir} key")).try_into().expect("32 bytes"),
        iv: one(&format!("{dir} iv"))[..12].try_into().expect("12"),
        hp: one(&format!("{dir} hp")).try_into().expect("32 bytes"),
    })
}

fn transcript(ours: &[u8], theirs: &[u8], session: [u8; 2]) -> Vec<u8> {
    [b"soar v1 hello", ours, theirs, &session].concat()
}

impl Keys {
    fn nonce(&self, number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        nonce[4..].iter_mut().zip(number.to_be_bytes()).for_each(|(n, b)| *n ^= b);
        nonce
    }

    fn mask(&self, sealed: &[u8]) -> [u8; 2] {
        let mut mask = [0; 2];
        ChaCha20::new(&self.hp.into(), sealed[..12].into()).apply_keystream(&mut mask);
        mask
    }

    /// The bytes sealed, and the 8 of the tag that are sent.
    fn sealed(&self, number: u64, ad: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut out = plain.to_vec();
        let tag = ChaCha20Poly1305::new(&self.key.into()).encrypt_in_place_detached(&self.nonce(number).into(), ad, &mut out).expect("a short packet");
        out.extend_from_slice(&tag[..8]);
        out
    }

    /// The number as it is sent, and the sealed bytes after it. `ad` stands after `before` and the number.
    fn seal(&self, number: u64, before: &[u8], after: &[u8], plain: &[u8]) -> Vec<u8> {
        let short = (number as u16).to_be_bytes();
        let sealed = self.sealed(number, &[before, &short, after].concat(), plain);
        let mask = self.mask(&sealed);
        [&[short[0] ^ mask[0], short[1] ^ mask[1]][..], &sealed].concat()
    }

    /// What `seal` made, `largest` the greatest number that came: its number and bytes.
    fn open(&self, largest: Option<u64>, before: &[u8], after: &[u8], packet: &[u8]) -> Option<(u64, Vec<u8>)> {
        let (short, sealed) = packet.split_at_checked(2).filter(|(_, s)| s.len() >= 12)?;
        let mask = self.mask(sealed);
        let short = [short[0] ^ mask[0], short[1] ^ mask[1]];
        let number = whole(largest, u16::from_be_bytes(short));
        let mut plain = sealed[..sealed.len() - 8].to_vec();
        let mut cipher = ChaCha20::new(&self.key.into(), &self.nonce(number).into());
        cipher.seek(64);
        cipher.apply_keystream(&mut plain);
        // no library checks half a tag: made again, and compared
        let again = self.sealed(number, &[before, &short, after].concat(), &plain);
        let differ = again.iter().zip(sealed).fold(0, |all, (a, b)| all | (a ^ b));
        (differ == 0).then_some((number, plain))
    }
}

/// A packet's whole number from its last 16 bits.
fn whole(largest: Option<u64>, short: u16) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let near = expected & !0xffff | u64::from(short);
    if near + 0x8000 <= expected && near < (1 << 62) - 0x10000 {
        near + 0x10000
    } else if near > expected + 0x8000 && near >= 0x10000 {
        near - 0x10000
    } else {
        near
    }
}

/// An answer's code, its question, and the bytes its records carry.
pub(crate) fn answer(message: &[u8]) -> Option<(u8, &[u8], Vec<u8>)> {
    let short = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
    if message.get(2)? & 0x82 != 0x80 || short(4)? != 1 {
        return None;
    }
    let mut at = name(message, 12)?.1 + 4;
    let question = message.get(12..at)?;
    let (mut text, mut found, mut parts, mut numbered) = (Vec::new(), false, Vec::new(), Vec::new());
    for _ in 0..short(6)? {
        at = name(message, at)?.1;
        let (kind, n) = (short(at)?, usize::from(short(at + 8)?));
        let mut record = message.get(at + 10..at + 10 + n)?;
        at += 10 + n;
        match kind {
            16 => {
                found = true;
                while let Some((n, rest)) = record.split_first() {
                    let (part, rest) = rest.split_at_checked((*n).into())?;
                    text.extend_from_slice(part);
                    record = rest;
                }
            }
            28 if n == 16 => parts.push(record),
            1 if asks(question) == 1 => numbered.push(record),
            _ => {}
        }
    }
    if !numbered.is_empty() {
        text = in_order(message, &numbered)?;
    } else if !found && !parts.is_empty() {
        text = placed(parts)?;
    }
    Some((message[3] & 15, question, text))
}

#[derive(Debug, PartialEq)]
enum Frame<'a> {
    Ping,
    Reset(u64, u64),
    Most(u64, u64),
    Close,
    Opened(u64),
    Data { id: u64, from: u64, data: &'a [u8], end: bool },
}

/// The frames of a packet of the server's; None: one is no frame of a server's, or cut.
fn frames(mut b: &[u8]) -> Option<Vec<Frame<'_>>> {
    let mut all = Vec::new();
    while let Some((&kind, rest)) = b.split_first() {
        b = rest;
        all.push(match kind {
            0 => break,
            1 => Frame::Ping,
            3 => Frame::Reset(take(&mut b)?, take(&mut b)?),
            4 => Frame::Most(take(&mut b)?, take(&mut b)?),
            5 => { take(&mut b)?; Frame::Close }
            7 => { let id = take(&mut b)?; take(&mut b)?; Frame::Opened(id) }
            8..=15 => {
                let id = take(&mut b)?;
                let from = if kind & 4 != 0 { take(&mut b)? } else { 0 };
                let n = if kind & 2 != 0 { take(&mut b)? as usize } else { b.len() };
                let (data, rest) = b.split_at_checked(n)?;
                b = rest;
                Frame::Data { id, from, data, end: kind & 1 != 0 }
            }
            _ => return None,
        });
    }
    Some(all)
}

/// Numbers, as ranges: from, and up to.
#[derive(Default)]
struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    fn add(&mut self, from: u64, to: u64) {
        let at = self.0.partition_point(|r| r.1 < from);
        let end = self.0.partition_point(|r| r.0 <= to);
        let one = self.0[at..end].iter().fold((from, to), |a, r| (a.0.min(r.0), a.1.max(r.1)));
        self.0.splice(at..end, [one]);
    }

    /// An ACK of the newest, in as many bytes as there are.
    fn ack(&self, room: usize) -> Vec<u8> {
        let (mut body, mut count, mut before) = (Vec::new(), 0, 0);
        for &(from, to) in self.0.iter().rev().take(16) {
            let mut one = Vec::new();
            put(&mut one, if count == 0 { to - 1 } else { before - to - 1 });
            put(&mut one, to - from - 1);
            if 2 + body.len() + one.len() > room {
                break;
            }
            body.extend(one);
            (count, before) = (count + 1, from);
        }
        [&[2, count as u8][..], &body].concat()
    }
}

/// Numbers that got no answer, the greatest first, as many as there is room for; those said.
fn lost(all: &BTreeSet<u64>, room: usize) -> (Vec<u8>, Vec<u64>) {
    let (mut body, mut said) = (Vec::new(), Vec::<u64>::new());
    for &n in all.iter().rev().take(32) {
        let mut one = Vec::new();
        put(&mut one, said.last().map_or(n, |before| before - n - 1));
        if 2 + body.len() + one.len() > room {
            break;
        }
        body.extend(one);
        said.push(n);
    }
    ([&[6, said.len() as u8][..], &body].concat(), said)
}

/// What a packet carried that is to be said again if it is lost.
enum Said {
    Ack,
    Lost(Vec<u64>),
    Most(u64),
    Reset(u64),
    Data { id: u64, from: u64, to: u64, end: bool },
}

struct Packet {
    said: Vec<Said>,
    /// the questions out that carry it
    out: usize,
    /// a try of a long name, and of an answer's size, by the way it goes
    long: Option<usize>,
    size: Option<(usize, usize)>,
}

/// Whether something passes a way: a few tries, and after a failure not again for a while.
#[derive(Default)]
struct Try {
    good: bool,
    passed: u32,
    failed: u32,
    out: u32,
    until: Option<Instant>,
}

impl Try {
    fn wanted(&self) -> bool {
        !self.good && self.out < 3 && self.until.is_none_or(|at| at < Instant::now())
    }
    fn told(&mut self, passed: bool) {
        self.out = self.out.saturating_sub(1);
        if passed { self.passed += 1 } else { self.failed += 1 }
        self.good |= self.passed >= 3;
        if self.failed >= 3 && self.failed > self.passed {
            *self = Try { until: Some(Instant::now() + Duration::from_secs(60)), ..Try::default() };
        }
    }
}

#[derive(Default)]
struct Path {
    long: Try,
    sizes: [Try; SIZES.len()],
    /// the records it may be asked for, the best first, and the one it is: a later one where those before are refused, or
    /// dropped
    records: &'static [u16],
    at: usize,
    /// the questions for that one lost since one was answered, and when the first was asked
    silent: u32,
    since: Option<Instant>,
    /// then every other question is for one of the others, in turn; the best of them that it answers, and since when
    turn: usize,
    other: Option<(usize, Instant)>,
}

/// The record a question is for: before its class.
fn asks(question: &[u8]) -> u16 {
    let n = question.len();
    u16::from_be_bytes([question[n - 4], question[n - 3]])
}

impl Path {
    fn of(records: &'static [u16], at: usize) -> Path {
        Path { records, at, ..Path::default() }
    }

    fn deaf(&self) -> bool {
        self.silent >= DEAF && self.since.is_some_and(|s| s.elapsed() >= DEAF_FOR)
    }

    /// The record of its next question.
    fn record(&mut self) -> u16 {
        self.turn = if self.deaf() { self.turn + 1 } else { 0 };
        let others = self.records.len() - 1;
        if self.turn % 2 == 0 || others == 0 {
            return self.records[self.at];
        }
        let other = self.turn / 2 % others;
        self.records[other + usize::from(other >= self.at)]
    }

    fn refused(&mut self, record: u16) {
        if record == self.records[self.at] && self.at + 1 < self.records.len() {
            *self = Path::of(self.records, self.at + 1);
        }
    }

    fn answered(&mut self, record: u16, asked: Instant) {
        if record == self.records[self.at] {
            (self.silent, self.since, self.other) = (0, None, None);
        } else if self.deaf() && let Some(at) = self.records.iter().position(|r| *r == record) && self.other.is_none_or(|o| at < o.0) {
            self.other = Some((at, asked));
        }
    }

    /// Lost after one for another record got through: it is the record. Else it may be the network, which comes back, and a
    /// question for AAAA brings three fifths of what one for TXT does.
    fn missed(&mut self, record: u16, asked: Instant) {
        if record != self.records[self.at] {
            return;
        }
        self.silent += 1;
        self.since.get_or_insert(asked);
        if let Some((at, since)) = self.other && asked >= since && since.elapsed() >= CHANGE {
            *self = Path::of(self.records, at);
        }
    }
}

struct Link {
    /// what comes, to its writer; None once there is no more
    incoming: Option<mpsc::UnboundedSender<Vec<u8>>>,
    over: Arc<OnceLock<String>>,
    came: BTreeMap<u64, Vec<u8>>,
    expected: u64,
    granted: u64,
    last: Option<u64>,
    /// the app's bytes from `base` on, sent up to `next`, those to be sent again, those that are there
    left: VecDeque<u8>,
    base: u64,
    next: u64,
    again: Vec<(u64, u64)>,
    there: Ranges,
    limit: u64,
    window: Arc<Semaphore>,
    /// the app said its last; that is sent; it is there
    ends: bool,
    end_sent: bool,
    ended: bool,
}

impl Link {
    /// The next piece for the server, in as many bytes: from, the bytes, and whether they are the last.
    fn piece(&mut self, id: u64, room: usize) -> Option<(u64, Vec<u8>, bool)> {
        let all = self.base + self.left.len() as u64;
        let (from, to, again) = match self.again.last() {
            Some(&(from, to)) => (from, to, true),
            None => (self.next, all.min(self.limit), false),
        };
        let head = 1 + size(id) + if from > 0 { size(from) } else { 0 } + 2;
        let most = room.checked_sub(head)? as u64;
        let to = to.min(from + most);
        let end = self.ends && !self.end_sent && to == all;
        if to <= from && !end || most == 0 && !end {
            return None;
        }
        let to = to.max(from);
        if again {
            let one = self.again.last_mut().expect("there");
            one.0 = to;
            if one.0 >= one.1 {
                self.again.pop();
            }
        } else {
            self.next = to;
        }
        self.end_sent |= end;
        let at = (from - self.base) as usize;
        Some((from, self.left.range(at..at + (to - from) as usize).copied().collect(), end))
    }

    fn arrived(&mut self, from: u64, to: u64) {
        self.there.add(from.max(self.base), to.max(self.base));
        if let Some(&(first, end)) = self.there.0.first() && first <= self.base && end > self.base {
            self.left.drain(..(end - self.base) as usize);
            self.window.add_permits((end - self.base) as usize);
            self.base = end;
            self.there.0.remove(0);
        }
        // what was to be sent again and is there after all
        let base = self.base;
        self.again.retain_mut(|r| { r.0 = r.0.max(base); r.0 < r.1 });
    }
}

struct Tunnel {
    ways: Ways,
    /// a name's length: short and long
    wires: [Wire; 2],
    paths: Vec<Path>,
    key: [u8; 32],
    session: [u8; 2],
    up: Keys,
    down: Keys,
    next: u64,
    largest: Option<u64>,
    /// the packets not answered, and the number and question of each question asked, when and which way
    packets: HashMap<u64, Packet>,
    asked: HashMap<u16, (u64, Vec<u8>, Instant, usize)>,
    /// the server's packets that came, and those that want an acknowledgement
    came: BTreeSet<u64>,
    wants: Ranges,
    owed: Option<Instant>,
    lost: BTreeSet<u64>,
    control: VecDeque<Said>,
    links: BTreeMap<u64, Link>,
    last: u64,
    turn: u64,
    /// how many packets more the server has
    backlog: u32,
    active: Instant,
    heard: Instant,
    polled: Instant,
}

/// The tunnel, from its handshake to its end.
async fn run(client: std::sync::Weak<Inner>, wire: Wire, records: &'static [u16], key: [u8; 32], mut ways: Ways, mut answers: mpsc::Receiver<(usize, Vec<u8>)>, mut opens: mpsc::Receiver<Asked>) {
    let long = wire;
    let zone: usize = long.domain.iter().map(|l| l.len() + 1).sum();
    // room for a hello, and for some bytes beside a packet's own
    let short = Wire { name: SHORT.max(zone + 60).min(LONG), ..long.clone() };
    let why = match hello(&short, records, key, &mut ways, &mut answers).await {
        Err(why) => why.to_string(),
        Ok((session, [up, down], paths)) => {
            let now = Instant::now();
            let mut t = Tunnel {
                ways, wires: [short, long], paths, key, session, up, down, next: 0, largest: None, packets: HashMap::new(), asked: HashMap::new(), came: BTreeSet::new(), wants: Ranges::default(),
                owed: None, lost: BTreeSet::new(), control: VecDeque::new(), links: BTreeMap::new(), last: 0, turn: 0, backlog: 0, active: now, heard: now, polled: now,
            };
            let why = t.live(client, &mut answers, &mut opens).await.err().unwrap_or("the tunnel ended").to_string();
            for link in t.links.values() {
                let _ = link.over.set(format!("Soar: {why}"));
            }
            why
        }
    };
    opens.close();
    while let Ok(asked) = opens.try_recv() {
        let _ = asked.2.set(format!("Soar: {why}"));
    }
}

/// Makes a session: its number and keys, and what is known of each way by then.
async fn hello(wire: &Wire, records: &'static [u16], key: [u8; 32], ways: &mut Ways, answers: &mut mpsc::Receiver<(usize, Vec<u8>)>) -> Result<([u8; 2], [Keys; 2], Vec<Path>), &'static str> {
    let ours = x25519::StaticSecret::from(<[u8; 32]>::try_from(random_bytes(32)).expect("32 bytes"));
    let public = x25519::PublicKey::from(&ours).to_bytes();
    let hello = [&[0, 0][..], &public].concat();
    let (start, mut any) = (Instant::now(), false);
    let mut paths: Vec<Path> = (0..ways.len()).map(|_| Path::of(records, 0)).collect();
    while start.elapsed() < HANDSHAKE {
        for (way, path) in paths.iter_mut().enumerate() {
            // nothing came so far, of the one question a round
            (path.silent, path.since) = (DEAF, Some(start));
            let wire = Wire { record: path.record(), ..wire.clone() };
            ways.ask_way(way, |id| wire.question(id, &[], &hello, false));
        }
        let until = tokio::time::Instant::now() + AGAIN;
        while let Ok(Some((way, message))) = tokio::time::timeout_at(until, answers.recv()).await {
            let Some((code, question, said)) = answer(&message).filter(|_| ways.known(way, &message)) else { continue };
            if code == 5 {
                paths[way].refused(asks(question));
            }
            let Some((theirs, rest)) = said.split_at_checked(32).filter(|_| said.len() >= 98) else { continue };
            let session = [rest[0], rest[1]];
            let transcript = transcript(&public, theirs, session);
            if !signed(&key, &transcript, &rest[2..66]) {
                any = true;
                continue;
            }
            ways.answered(&message);
            let shared = ours.diffie_hellman(&x25519::PublicKey::from(<[u8; 32]>::try_from(theirs).expect("32 bytes")));
            if shared.as_bytes() == &[0; 32] {
                return Err("the server's key is none");
            }
            // those that said nothing yet are likely as this one; of one that refused a record that is known
            paths.iter_mut().for_each(|p| p.answered(if p.at > 0 { p.records[p.at] } else { asks(question) }, Instant::now()));
            return Ok((session, keys(shared.as_bytes(), &transcript), paths));
        }
        ways.check();
    }
    Err(if any { "the server answers, but with another key than the config's" } else { "no answer from the server through these resolvers" })
}

fn signed(key: &[u8; 32], what: &[u8], signature: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key).verify(what, signature).is_ok()
}

impl Tunnel {
    async fn live(&mut self, client: std::sync::Weak<Inner>, answers: &mut mpsc::Receiver<(usize, Vec<u8>)>, opens: &mut mpsc::Receiver<Asked>) -> Result<(), &'static str> {
        let (data, mut from) = mpsc::channel::<(u64, Vec<u8>)>(8);
        let (read, mut consumed) = mpsc::unbounded_channel::<(u64, u64)>();
        let (broken, mut broke) = mpsc::unbounded_channel::<u64>();
        #[cfg(test)]
        let (start, mut last) = (Instant::now(), Instant::now());
        loop {
            self.send();
            tokio::select! {
                Some((way, message)) = answers.recv() => {
                    self.take(way, &message)?;
                    while let Ok((way, message)) = answers.try_recv() {
                        self.take(way, &message)?;
                    }
                }
                Some(asked) = opens.recv() => self.open(asked, &data, &read, &broken),
                Some((id, bytes)) = from.recv() => if let Some(link) = self.links.get_mut(&id) {
                    link.ends |= bytes.is_empty();
                    link.left.extend(bytes);
                    self.active = Instant::now();
                },
                Some((id, total)) = consumed.recv() => if let Some(link) = self.links.get_mut(&id) {
                    link.granted = total + WINDOW;
                    self.control.push_back(Said::Most(id));
                },
                Some(id) = broke.recv() => if self.links.remove(&id).is_some() {
                    self.control.push_back(Said::Reset(id));
                },
                _ = tokio::time::sleep(self.wait()) => {}
            }
            for id in self.ways.check() {
                self.missed(id);
            }
            self.links.retain(|_, l| !(l.ended && l.incoming.is_none()));
            #[cfg(test)]
            if std::env::var("TRACE").is_ok() && last.elapsed() > Duration::from_millis(500) {
                last = Instant::now();
                eprintln!("soar {:.1}s backlog {} out {} links {} next {} lost {} {}", start.elapsed().as_secs_f32(), self.backlog, self.ways.out(), self.links.len(), self.next, self.lost.len(), self.ways.state());
            }
            let now = Instant::now();
            if self.asked.len() > 2048 {
                self.asked.retain(|_, a| now - a.2 < Duration::from_secs(20));
            }
            if self.links.is_empty() && self.control.is_empty() {
                if now - self.heard > IDLE || client.strong_count() == 0 {
                    return Ok(());
                }
            } else if now - self.heard > STUCK {
                return Err("the server stopped answering");
            }
        }
    }

    fn open(&mut self, Asked(pipe, to, over): Asked, data: &mpsc::Sender<(u64, Vec<u8>)>, read: &mpsc::UnboundedSender<(u64, u64)>, broken: &mpsc::UnboundedSender<u64>) {
        let id = self.last;
        self.last += 1;
        let (mut from, mut write) = tokio::io::split(pipe);
        let (incoming, mut came) = mpsc::unbounded_channel::<Vec<u8>>();
        let window = Arc::new(Semaphore::new(AHEAD));
        let left = [&[to.len() as u8], to.as_bytes()].concat().into();
        self.links.insert(id, Link {
            incoming: Some(incoming), over, came: BTreeMap::new(), expected: 0, granted: WINDOW, last: None, left, base: 0, next: 0, again: vec![], there: Ranges::default(), limit: THEIRS,
            window: window.clone(), ends: false, end_sent: false, ended: false,
        });
        self.control.push_back(Said::Most(id));
        (self.active, self.heard) = (Instant::now(), if self.links.len() == 1 { Instant::now() } else { self.heard });
        let data = data.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                let n = from.read(&mut buf).await.unwrap_or(0);
                match window.acquire_many(n as u32).await {
                    Ok(leave) => leave.forget(),
                    Err(_) => return,
                }
                if data.send((id, buf[..n].to_vec())).await.is_err() || n == 0 {
                    return;
                }
            }
        });
        let (read, broken) = (read.clone(), broken.clone());
        tokio::spawn(async move {
            let (mut total, mut told) = (0, 0);
            while let Some(bytes) = came.recv().await {
                if write.write_all(&bytes).await.is_err() {
                    let _ = broken.send(id);
                    return;
                }
                total += bytes.len() as u64;
                if total - told >= WINDOW / 2 {
                    told = total;
                    let _ = read.send((id, total));
                }
            }
            let _ = write.shutdown().await;
        });
    }

    /// A packet to these ways, its name long or not. `data`: the server is to answer it at once.
    fn ask(&mut self, ways: &[usize], long: bool, class: u8, mut frames: Vec<u8>, said: Vec<Said>, data: bool) {
        let wire = &self.wires[usize::from(long)];
        let number = self.next;
        self.next += 1;
        // tries are of a whole name, and are not held
        let (fill, hold) = if !data && long && frames.is_empty() { (wire.most() - OVERHEAD, 0) } else { (4, HOLD) };
        frames.resize(frames.len().max(fill), 0);
        let plain = [&[hold << 4 | class][..], &frames].concat();
        let packet = [&self.session[..], &self.up.seal(number, &self.session, &[], &plain)].concat();
        for &way in ways {
            let wire = Wire { record: self.paths[way].record(), ..wire.clone() };
            let mut question = Vec::new();
            let id = self.ways.ask_way(way, |id| {
                question = wire.question(id, &[], &packet, false);
                question.clone()
            });
            // the question alone: what is after it is EDNS
            self.asked.insert(id, (number, question[12..question.len() - 11].to_vec(), Instant::now(), way));
        }
        self.packets.insert(number, Packet { said, out: ways.len(), long: None, size: None });
    }

    /// The frames that are to go, in as many bytes; whether there is one the server answers at once.
    fn frames(&mut self, room: usize) -> (Vec<u8>, Vec<Said>, bool) {
        let (mut out, mut said, mut data) = (Vec::new(), Vec::new(), false);
        if self.owed.take().is_some() {
            out = self.wants.ack(room / 2);
            said.push(Said::Ack);
        }
        if !self.lost.is_empty() && room - out.len() >= 10 {
            let (frame, numbers) = lost(&self.lost, (room - out.len()) / 2 + 4);
            numbers.iter().for_each(|n| { self.lost.remove(n); });
            out.extend(frame);
            said.push(Said::Lost(numbers));
        }
        while room - out.len() >= 1 + 8 + 8 && let Some(one) = self.control.pop_front() {
            match one {
                Said::Most(id) => {
                    let Some(link) = self.links.get(&id) else { continue };
                    out.push(4);
                    put(&mut out, id);
                    put(&mut out, link.granted);
                }
                Said::Reset(id) => {
                    out.push(3);
                    put(&mut out, id);
                    put(&mut out, 0);
                }
                _ => continue,
            }
            data = true;
            said.push(one);
        }
        // the connections take turns
        let ids: Vec<u64> = self.links.range(self.turn..).chain(self.links.range(..self.turn)).map(|l| *l.0).collect();
        for id in ids {
            let link = self.links.get_mut(&id).expect("there");
            while let Some((from, bytes, end)) = link.piece(id, room - out.len()) {
                out.push(8 | 2 | if from > 0 { 4 } else { 0 } | u8::from(end));
                put(&mut out, id);
                if from > 0 {
                    put(&mut out, from);
                }
                put(&mut out, bytes.len() as u64);
                said.push(Said::Data { id, from, to: from + bytes.len() as u64, end });
                out.extend(bytes);
                data = true;
                self.turn = id + 1;
            }
            if room - out.len() < 12 {
                break;
            }
        }
        (out, said, data)
    }

    /// The questions that are to go now.
    fn send(&mut self) {
        for way in 0..if self.links.is_empty() { 0 } else { self.paths.len() } {
            // full names, with nothing in them that is missed
            while self.paths[way].long.wanted() {
                self.paths[way].long.out += 1;
                self.ask(&[way], true, 0, vec![], vec![], false);
                self.packets.get_mut(&(self.next - 1)).expect("just sent").long = Some(way);
            }
        }
        while self.ways.room() {
            let data = !self.control.is_empty() || self.links.values().any(|l| !l.again.is_empty() || l.next < (l.base + l.left.len() as u64).min(l.limit) || l.ends && !l.end_sent);
            let owed = self.owed.is_some_and(|at| at.elapsed() >= ACK) || self.lost.len() > 16;
            let polls = match self.active.elapsed().as_secs() {
                _ if self.links.is_empty() => 0,
                0..20 => (2 + self.backlog).min(QUESTIONS),
                _ => 1,
            };
            // those out may all be at resolvers that are silent
            let patience = Duration::from_millis(if self.active.elapsed().as_secs() < 6 { 300 } else { 1500 });
            let quiet = polls > 0 && self.heard.max(self.polled).elapsed() > patience;
            if !(data || owed || quiet || self.ways.out() < polls) {
                break;
            }
            let ways = self.ways.pick();
            if ways.is_empty() {
                break;
            }
            self.polled = Instant::now();
            let long = ways.iter().all(|w| self.paths[*w].long.good);
            let room = self.wires[usize::from(long)].most() - OVERHEAD;
            let (frames, said, data) = self.frames(room);
            // the largest answers that pass all of them, or a try of larger ones on the first, when there is much to come
            // and small ones while another record is tried: what passes is known of the silent one
            let good = |p: &Path| p.sizes.iter().position(|t| t.good && !p.deaf()).unwrap_or(SIZES.len());
            let mut size = ways.iter().map(|w| good(&self.paths[*w])).max().expect("one");
            let mut tried = None;
            if self.backlog > 2 && let Some(larger) = self.paths[ways[0]].sizes[..size].iter().position(Try::wanted) {
                (size, tried) = (larger, Some((ways[0], larger)));
                self.paths[ways[0]].sizes[larger].out += 1;
            }
            self.ask(&ways, long, SIZES.get(size).copied().unwrap_or(0), if frames.is_empty() { vec![0; 4] } else { frames }, said, data);
            self.packets.get_mut(&(self.next - 1)).expect("just sent").size = tried;
        }
        for way in self.ways.silent() {
            self.ask(&[way], false, 0, vec![0; 4], vec![], false);
        }
    }

    /// A question got no answer.
    fn missed(&mut self, id: u16) {
        let Some(&(number, ref question, at, way)) = self.asked.get(&id) else { return };
        self.paths[way].missed(asks(question), at);
        let Some(packet) = self.packets.get_mut(&number) else { return };
        packet.out -= 1;
        if packet.out > 0 {
            return;
        }
        let packet = self.packets.remove(&number).expect("there");
        self.lost.insert(number);
        if let Some(way) = packet.long {
            self.paths[way].long.told(false);
        }
        if let Some((way, size)) = packet.size {
            self.paths[way].sizes[size].told(false);
        }
        for said in packet.said {
            match said {
                Said::Ack => { self.owed.get_or_insert(Instant::now()); }
                Said::Lost(numbers) => self.lost.extend(numbers),
                Said::Data { id, from, to, end } => if let Some(link) = self.links.get_mut(&id) {
                    if from < to && to > link.base {
                        link.again.push((from.max(link.base), to));
                    }
                    link.end_sent &= !end;
                },
                other => self.control.push_back(other),
            }
        }
        // an old one the server has long dropped says nothing
        while self.lost.len() > 256 {
            self.lost.pop_first();
        }
    }

    /// What an answer brings.
    fn take(&mut self, way: usize, message: &[u8]) -> Result<(), &'static str> {
        if !self.ways.known(way, message) {
            return Ok(());
        }
        let Some((code, question, sealed)) = answer(message) else { return Ok(()) };
        let Some(&(number, ref asked, at, _)) = self.asked.get(&u16::from_be_bytes([message[0], message[1]])) else { return Ok(()) };
        if !question.eq_ignore_ascii_case(asked) {
            return Ok(());
        }
        match code {
            0 => {}
            3 if sealed.len() == 64 && signed(&self.key, &[&b"soar v1 unknown session"[..], &asked.to_ascii_lowercase()].concat(), &sealed) => return Err("the server no longer knows this session"),
            5 => {
                self.paths[way].refused(asks(asked));
                return Ok(());
            }
            _ => return Ok(()),
        }
        let Some((theirs, plain)) = self.down.open(self.largest, &[], &number.to_be_bytes(), &sealed).filter(|p| p.1.len() >= 2) else { return Ok(()) };
        self.paths[way].answered(asks(asked), at);
        self.ways.answered(message);
        self.heard = Instant::now();
        self.largest = self.largest.max(Some(theirs));
        self.backlog = plain[1].into();
        if let Some(packet) = self.packets.remove(&number) {
            self.arrived(packet, message.len());
        }
        if !self.came.insert(theirs) {
            return Ok(());
        }
        while self.came.len() > 1 << 14 {
            self.came.pop_first();
        }
        let frames = frames(&plain[2..]).ok_or("the server sent what is no frame")?;
        if !frames.is_empty() {
            self.active = self.heard;
            self.wants.add(theirs, theirs + 1);
            if self.wants.0.len() > 64 {
                self.wants.0.remove(0);
            }
            self.owed.get_or_insert(self.heard);
        }
        for frame in frames {
            match frame {
                Frame::Close => return Err("the server ended the session"),
                Frame::Ping | Frame::Opened(_) => {}
                Frame::Most(id, most) => if let Some(link) = self.links.get_mut(&id) {
                    link.limit = link.limit.max(most);
                },
                Frame::Reset(id, code) => if let Some(link) = self.links.remove(&id) {
                    // all of it came before: it only reads no more
                    if link.incoming.is_some() {
                        let _ = link.over.set(if code == 1 { "Soar: its server cannot reach that, or does not let us" } else { "Soar: the server ended the connection" }.into());
                    }
                },
                Frame::Data { id, from, data, end } => {
                    let Some(link) = self.links.get_mut(&id) else { continue };
                    let to = from + data.len() as u64;
                    if to > link.granted || link.last.is_some_and(|last| to > last || end && to != last) {
                        return Err("the server sent more than it may");
                    }
                    if end {
                        link.last = Some(to);
                    }
                    if to > link.expected {
                        let known = link.came.get(&from).map_or(0, Vec::len);
                        if data.len() > known {
                            link.came.insert(from, data.to_vec());
                        }
                    }
                    while let Some(first) = link.came.first_entry().filter(|e| *e.key() <= link.expected) {
                        let (at, mut bytes) = first.remove_entry();
                        let old = (link.expected - at) as usize;
                        if bytes.len() > old {
                            link.expected += (bytes.len() - old) as u64;
                            bytes.drain(..old);
                            let _ = link.incoming.as_ref().map(|i| i.send(bytes));
                        }
                    }
                    if link.last == Some(link.expected) {
                        link.incoming = None;
                    }
                }
            }
        }
        Ok(())
    }

    /// The server has a packet of ours, and answered it in as many bytes.
    fn arrived(&mut self, packet: Packet, bytes: usize) {
        if let Some(way) = packet.long {
            self.paths[way].long.told(true);
        }
        if let Some((way, size)) = packet.size {
            // a small answer, as there was no more to send, says nothing of large ones
            let one = &mut self.paths[way].sizes[size];
            if bytes > 512 { one.told(true) } else { one.out -= 1 }
        }
        for said in packet.said {
            if let Said::Data { id, from, to, end } = said && let Some(link) = self.links.get_mut(&id) {
                link.arrived(from, to);
                link.ended |= end;
            }
        }
    }

    fn wait(&self) -> Duration {
        let busy = !self.links.is_empty() || self.ways.out() > 0;
        let ack = self.owed.map(|at| ACK.saturating_sub(at.elapsed()));
        let wait = ack.unwrap_or(Duration::from_millis(if busy { 50 } else { 1000 }));
        wait.max(Duration::from_millis(if self.ways.room() { 1 } else { 10 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(v: &Value) -> Vec<u8> {
        let t = v.as_str().unwrap();
        (0..t.len() / 2).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// Soar's own test vectors (getlantern/soar, testdata/vectors.json, Apache-2.0): what a client makes and reads.
    #[test]
    fn its_vectors() {
        let all: Value = serde_json::from_str(include_str!("soar_vectors.json")).unwrap();
        let list = |k: &str| all[k].as_array().unwrap().clone();
        let array = |v: &Value| <[u8; 32]>::try_from(bytes(v)).unwrap();
        for v in list("varint") {
            let (value, encoded) = (v["value"].as_u64().unwrap(), bytes(&v["encoded"]));
            let mut out = Vec::new();
            put(&mut out, value);
            assert_eq!((&out, size(value), take(&mut &encoded[..])), (&encoded, encoded.len(), Some(value)));
        }
        for v in list("packet_number") {
            let largest = v["largest"].as_u64().filter(|_| v["have_largest"] == true);
            assert_eq!(whole(largest, v["truncated"].as_u64().unwrap() as u16), v["pn"].as_u64().unwrap(), "{v}");
        }
        let h = &all["handshake"];
        let ours = x25519::StaticSecret::from(array(&h["client_ephemeral_private"]));
        let reply = bytes(&h["hello_reply"]);
        let public = x25519::PublicKey::from(&ours).to_bytes();
        assert_eq!(public.to_vec(), bytes(&h["client_ephemeral_public"]));
        let said = transcript(&public, &reply[..32], [reply[32], reply[33]]);
        assert_eq!(said, bytes(&h["transcript"]));
        assert!(signed(&array(&h["server_public_key"]), &said, &reply[34..98]) && !signed(&[7; 32], &said, &reply[34..98]));
        let shared = ours.diffie_hellman(&x25519::PublicKey::from(<[u8; 32]>::try_from(&reply[..32]).unwrap()));
        let [up, down] = keys(shared.as_bytes(), &said);
        for (keys, name) in [(&up, "up"), (&down, "down")] {
            assert_eq!((keys.key.to_vec(), keys.iv.to_vec(), keys.hp.to_vec()), (bytes(&h[name]["key"]), bytes(&h[name]["iv"]), bytes(&h[name]["hp"])));
        }
        for v in list("packets") {
            let (number, plain, payload) = (v["pn"].as_u64().unwrap(), bytes(&v["plaintext"]), bytes(&v["payload"]));
            if v["direction"] == "up" {
                let session = (v["sid"].as_u64().unwrap() as u16).to_be_bytes();
                assert_eq!([&session[..], &up.seal(number, &session, &[], &plain)].concat(), payload, "{v}");
            } else {
                let answered = v["up_pn"].as_u64().unwrap().to_be_bytes();
                assert_eq!(down.open(v["largest_received"].as_u64(), &[], &answered, &payload), Some((number, plain)), "{v}");
            }
        }
        for v in list("bad_packets").iter().filter(|v| v["direction"] == "down") {
            let answered = v["up_pn"].as_u64().unwrap().to_be_bytes();
            assert_eq!(down.open(v["largest_received"].as_u64(), &[], &answered, &bytes(&v["payload"])), None, "{v}");
        }
        for v in list("frames") {
            let encoded = bytes(&v["encoded"]);
            let theirs = v["frames"].as_array().unwrap();
            let kinds: Vec<&str> = theirs.iter().map(|f| f["type"].as_str().unwrap()).collect();
            // those a client sends
            match kinds[..] {
                ["ack"] => {
                    let mut ranges = Ranges::default();
                    theirs[0]["ranges"].as_array().unwrap().iter().for_each(|r| ranges.add(r[0].as_u64().unwrap(), r[1].as_u64().unwrap()));
                    assert_eq!(ranges.ack(1000), encoded, "{v}");
                    continue;
                }
                ["lost"] => {
                    let numbers: BTreeSet<u64> = theirs[0]["pns"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap()).collect();
                    assert_eq!(lost(&numbers, 1000).0, encoded, "{v}");
                    continue;
                }
                _ if kinds.iter().any(|k| ["ack", "lost"].contains(k)) => continue,
                _ => {}
            }
            let ours = frames(&encoded).unwrap_or_else(|| panic!("{v}"));
            assert_eq!(ours.len(), theirs.len(), "{v}");
            for (ours, theirs) in ours.iter().zip(theirs) {
                let n = |k: &str| theirs[k].as_u64().unwrap_or(0);
                let same = match ours {
                    Frame::Ping => theirs["type"] == "ping",
                    Frame::Close => theirs["type"] == "close",
                    Frame::Reset(id, code) => theirs["type"] == "reset_stream" && (*id, *code) == (n("id"), n("code")),
                    Frame::Most(id, most) => theirs["type"] == "max_stream_data" && (*id, *most) == (n("id"), n("max")),
                    Frame::Opened(id) => theirs["type"] == "opened" && *id == n("id"),
                    Frame::Data { id, from, data, end } => theirs["type"] == "stream" && (*id, *from, *data, *end) == (n("id"), n("offset"), &bytes(&theirs["data"])[..], theirs["fin"] == true),
                };
                assert!(same, "{ours:?} {theirs}");
            }
        }
        for v in list("dns").iter().filter(|v| v["message"].is_string()) {
            let message = bytes(&v["message"]);
            match (v["kind"].as_str().unwrap(), v["subkind"].as_str()) {
                ("query", _) if v["build"] == true && v["edns_size"] == 1232 => {
                    let domain = all["zone"].as_str().unwrap().split('.').map(|l| l.as_bytes().to_vec()).collect();
                    let wire = Wire { domain, short: true, client_id: 0, padding: (0, 0), name: LONG, labels: 0, label: 63..=63, record: v["qtype"].as_u64().unwrap() as u16, answer: 1232 };
                    assert_eq!(wire.question(v["txn"].as_u64().unwrap() as u16, &[], &bytes(&v["payload"]), false), message, "{v}");
                }
                ("answer", Some("carrier" | "unknown_session")) => {
                    let (_, question, carried) = answer(&message).unwrap_or_else(|| panic!("{v}"));
                    assert_eq!(carried, bytes(&v["payload"]), "{v}");
                    if v["subkind"] == "unknown_session" {
                        let signed_message = [&b"soar v1 unknown session"[..], &question.to_ascii_lowercase()].concat();
                        assert!(signed(&array(&h["server_public_key"]), &signed_message, &carried), "{v}");
                    }
                }
                _ => {}
            }
        }
    }

    #[test]
    fn a_dropped_record_is_told_from_a_dead_network() {
        let ago = |ms: u64| Instant::now().checked_sub(Duration::from_millis(ms)).unwrap();
        let next = |path: &mut Path| [(); 4].map(|_| path.record());
        let deaf = |records: &'static [u16], at: usize| {
            let mut path = Path::of(records, at);
            (0..DEAF).for_each(|_| path.missed(records[at], ago(5000)));
            path
        };
        let (two, three): (&[u16], &[u16]) = (&[16, 28], &[16, 28, 1]);
        // many at once are no silence yet
        let mut path = Path::of(two, 0);
        (0..50).for_each(|_| path.missed(16, ago(300)));
        assert_eq!(next(&mut path), [16; 4]);
        // the network is back: what was lost before that, or a moment ago, says nothing
        let mut path = deaf(two, 0);
        assert_eq!(next(&mut path), [28, 16, 28, 16]);
        path.answered(28, ago(1500));
        path.missed(16, ago(1600));
        path.other = Some((1, ago(500)));
        path.missed(16, ago(400));
        path.answered(16, ago(300));
        assert_eq!(next(&mut path), [16; 4]);
        // TXT alone is lost; or, later, AAAA
        for (at, other) in [(0, 28), (1, 16)] {
            let mut path = deaf(two, at);
            path.answered(other, ago(1500));
            path.missed(two[at], ago(1400));
            assert_eq!(next(&mut path), [other; 4]);
        }
        // the better of two that answer, whichever did first
        let mut path = deaf(three, 0);
        assert_eq!(next(&mut path), [28, 16, 1, 16]);
        path.answered(1, ago(1500));
        path.answered(28, ago(1400));
        path.answered(1, ago(1300));
        path.missed(16, ago(1200));
        assert_eq!(next(&mut path), [28; 4]);
        // refused: the next, as far as there are any
        for (records, last) in [(two, 28), (three, 1), (&[1], 1)] {
            let mut path = Path::of(records, 0);
            [1, 16, 28, 1].iter().for_each(|r| path.refused(*r));
            assert_eq!(next(&mut path), [last; 4]);
        }
        // only A: nothing else, however silent
        assert_eq!(next(&mut deaf(&[1], 0)), [1; 4]);
    }

    /// As CottenDNS makes them (internal/cottenmax/keys.go, 2026-11-04).
    #[test]
    fn cottenmax_is_this_with_a_secret() {
        let o = serde_json::json!({"domain": "V.example.com", "resolvers": "192.0.2.1", "secret": "test secret"});
        let client = Client::parse(&o).unwrap();
        assert_eq!(Some(client.0.key), key("bYCUJFCwUbV8PKi39+pGWWePgmCIOP52EcY67R7d2js="));
        assert_eq!(client.0.wire.domain.join(&b'.'), b"cottenmax-v1.v.example.com");
        assert_eq!(tagged("test secret", "example.com:443"), "1mHUkfDU9c7pGzoBDWBZ1g@example.com:443");
    }

    #[test]
    fn a_records_by_the_configs_word_alone() {
        let parse = |word: Value| Client::parse(&serde_json::json!({"domain": "t.example.com", "resolvers": "192.0.2.1", "key": "ab".repeat(32), "jiyu_a": word})).map(|c| c.0.records);
        assert_eq!([parse(Value::Null), parse("".into()), parse("fallback".into()), parse("only".into())], [Ok(&[16, 28][..]), Ok(&[16, 28]), Ok(&[16, 28, 1]), Ok(&[1])]);
        assert!(parse("yes".into()).unwrap_err().contains("jiyu_a"));
        // an address put in the answer to a question for TXT is none of it
        let injected = [&[0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0][..], b"\x01t\0\0\x10\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x0a\x0a\x22\x22"].concat();
        assert_eq!(answer(&injected).unwrap().2, b"");
    }

    #[test]
    fn numbers_as_ranges() {
        let mut r = Ranges::default();
        [(5, 6), (1, 2), (3, 4), (2, 3), (9, 12), (6, 9)].iter().for_each(|&(a, b)| r.add(a, b));
        assert_eq!(r.0, [(1, 4), (5, 12)]);
        // the newest where there is no room for all
        assert_eq!(r.ack(4), [2, 1, 11, 6]);
        assert_eq!(r.ack(6), [2, 2, 11, 6, 0, 2]);
    }
}
