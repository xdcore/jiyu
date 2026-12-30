//! MasterDNS (MasterDnsVPN, which StormDNS and CottenDNS come from): connections in DNS questions, each byte of them
//! acknowledged on its own, over several resolvers (crate::dnstt::ways). A question is encrypted; an answer is not: a
//! resolver can read what comes, which TLS inside it alone hides. The server answers at once, with nothing if it has
//! nothing, so it is asked again and again.

use crate::dnstt::ways::Ways;
use crate::dnstt::wire::{name, word};
use crate::dnstt::{Tube, addresses};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::relay::{Protocol, Target};
use crate::v2ray::Outbound;
use btls::symm::{self, Cipher};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Semaphore, mpsc};

// packets, as the server numbers them
const UP_TEST: u8 = 0x01;
const UP_RESULT: u8 = 0x02;
const DOWN_TEST: u8 = 0x03;
const DOWN_RESULT: u8 = 0x04;
const BEGIN: u8 = 0x05;
const ACCEPT: u8 = 0x06;
const PING: u8 = 0x07;
const DATA: u8 = 0x0F;
const DATA_ACK: u8 = 0x10;
const DATA_MISSING: u8 = 0x11;
const RESEND: u8 = 0x12;
const PACKED: u8 = 0x13;
const NO_MORE: u8 = 0x16;
const RESET: u8 = 0x18;
const CONNECT: u8 = 0x1A;
const REFUSED: std::ops::RangeInclusive<u8> = 0x1C..=0x2E;
const CONNECTED: u8 = 0x30;
const CLOSE: u8 = 0x36;
const BUSY: u8 = 0x37;
const UNKNOWN: u8 = 0xFF;

/// Bytes of a question's name, as text
const NAME: usize = 253;
/// The header before data
const HEADER: usize = 11;
/// What a test asks an answer to carry
const DOWN: [usize; 5] = [1150, 900, 650, 400, 200];
const TEST: Duration = Duration::from_secs(4);
const AGAIN: Duration = Duration::from_millis(700);
/// A connection's units under way, and what of the server's its app may leave unread
const AHEAD: usize = 256;
const UNREAD: usize = 2 << 20;
const WINDOW: u16 = 2000;
const STUCK: Duration = Duration::from_secs(40);
const QUESTIONS: f32 = 512.0;
/// The least share of answers that is to have something in it
const FULL: f32 = 0.4;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    None,
    Xor,
    ChaCha20,
    Aes(u16),
}

pub(crate) struct Client {
    domains: Vec<Vec<Vec<u8>>>,
    method: Method,
    key: Vec<u8>,
    resolvers: Vec<SocketAddr>,
    copies: usize,
    tunnel: Mutex<Option<(mpsc::Sender<Asked>, Arc<OnceLock<String>>)>>,
}

/// A connection asked for: the app's end of it, where to, and why it ended.
struct Asked(DuplexStream, Vec<u8>, Arc<OnceLock<String>>);

impl Client {
    pub fn parse(o: &Value) -> Result<Client, String> {
        let s = |k: &str| o[k].as_str().unwrap_or("").trim();
        let labels = |d: &str| d.to_ascii_lowercase().trim_end_matches('.').split('.').map(|l| l.as_bytes().to_vec()).collect::<Vec<_>>();
        let domains: Vec<_> = [s("domain")].into_iter().chain(s("more_domains").split([',', ' '])).filter(|d| !d.is_empty()).map(labels).collect();
        // keys as the server makes them: a digest, or the text itself with zeros after it
        let text = s("key").as_bytes();
        let padded = |n: usize| { let mut key = text.to_vec(); key.resize(n, 0); key };
        let sha256 = || ring::digest::digest(&ring::digest::SHA256, text).as_ref().to_vec();
        let (method, key) = match o["method"].as_u64().unwrap_or(1) {
            0 => (Method::None, vec![]),
            1 => (Method::Xor, padded(32)),
            2 => (Method::ChaCha20, sha256()),
            3 => (Method::Aes(128), crate::vmess::md5(&[text]).to_vec()),
            4 => (Method::Aes(192), padded(24)),
            5 => (Method::Aes(256), sha256()),
            n => return Err(format!("MasterDNS: no encryption {n}")),
        };
        let client = Client { domains, method, key, resolvers: addresses(s("resolvers")), copies: o["copies"].as_u64().unwrap_or(1) as usize, tunnel: Default::default() };
        if client.resolvers.is_empty() {
            return Err("MasterDNS: no resolver".into());
        }
        if client.domains.is_empty() || client.most() < 30 {
            return Err("MasterDNS: no domain, or one too long".into());
        }
        Ok(client)
    }

    /// The most bytes of data in a question, under any of the domains.
    fn most(&self) -> usize {
        let domain = self.domains.iter().map(|d| d.iter().map(|l| l.len() + 1).sum::<usize>()).max().unwrap_or(NAME);
        let letters = NAME.saturating_sub(domain) * 63 / 64;
        let bytes = letters / 11 * 7 + [0, 0, 1, 1, 2, 3, 3, 4, 5, 5, 6][letters % 11];
        let sealed = match self.method { Method::None | Method::Xor => 0, Method::ChaCha20 => 16, Method::Aes(_) => 12 + 16 };
        // the server's own limit for a client
        bytes.saturating_sub(sealed + HEADER).min(150)
    }

    fn seal(&self, packet: &[u8]) -> Vec<u8> {
        match self.method {
            Method::None => packet.to_vec(),
            Method::Xor => packet.iter().zip(self.key.iter().cycle()).map(|(b, k)| b ^ k).collect(),
            Method::ChaCha20 => {
                let mut out = random_bytes(16);
                // the counter's end would be past the stream's
                out[3] &= 0x7f;
                let mut cipher = ChaCha20::new(self.key.as_slice().into(), out[4..].into());
                cipher.seek(64 * u64::from(u32::from_le_bytes([out[0], out[1], out[2], out[3]])));
                out.extend_from_slice(packet);
                cipher.apply_keystream(&mut out[16..]);
                out
            }
            Method::Aes(bits) => {
                let cipher = match bits { 128 => Cipher::aes_128_gcm(), 192 => Cipher::aes_192_gcm(), _ => Cipher::aes_256_gcm() };
                let (nonce, mut tag) = (random_bytes(12), [0; 16]);
                let sealed = symm::encrypt_aead(cipher, &self.key, Some(&nonce), &[], packet, &mut tag).expect("a short packet");
                [nonce, sealed, tag.to_vec()].concat()
            }
        }
    }

    /// The question that carries `packet`, under one of the domains.
    fn question(&self, id: u16, packet: &[u8]) -> Vec<u8> {
        let letters = base36(&self.seal(packet));
        let domain = &self.domains[usize::from(random_bytes(1)[0]) % self.domains.len()];
        let mut out = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]].concat();
        let mut add = |label: &[u8]| {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        };
        // a name has 254 bytes at the most, the last zero apart
        let mut room = 254usize.saturating_sub(letters.len() + letters.len().div_ceil(63) + domain.iter().map(|l| l.len() + 1).sum::<usize>());
        let mut rest = &letters[..];
        while !rest.is_empty() {
            let mut n = rest.len().min(63);
            // the filter's word in no label whole, as with no cipher the same bytes have it each time; the server joins them
            if room > 0 && let Some(at) = word(&rest[..n]) {
                (n, room) = (at + 2, room - 1);
            }
            add(&rest[..n]);
            rest = &rest[n..];
        }
        domain.iter().for_each(|label| add(label));
        // TXT, and EDNS: 4096 bytes
        out.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        out
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "MasterDNS"
    }
    fn datagram(&self) -> usize {
        0
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, _: bool) -> crate::relay::Opens<'a> {
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(1 << 16);
            let over = Arc::new(OnceLock::new());
            let mut asked = Some(Asked(far, crate::trojan::address(target)?, over.clone()));
            let mut kept = self.tunnel.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((opens, _)) = kept.as_ref() {
                match opens.try_send(asked.take().expect("there")) {
                    Ok(()) => return Ok((Box::new(Tube::new(near, over, true)) as _, Buffer::default())),
                    Err(mpsc::error::TrySendError::Full(_)) => return Err(io::Error::other("too many connections wait for the DNS tunnel")),
                    Err(mpsc::error::TrySendError::Closed(back)) => asked = Some(back),
                }
            }
            let (ways, answers) = Ways::new(outbound, &self.resolvers, Vec::new(), self.copies)?;
            let (opens, queue) = mpsc::channel(256);
            opens.try_send(asked.expect("there")).expect("room for the first");
            let client = Client { domains: self.domains.clone(), method: self.method, key: self.key.clone(), resolvers: self.resolvers.clone(), copies: self.copies, tunnel: Default::default() };
            *kept = Some((opens, Default::default()));
            tokio::spawn(run(client, ways, answers, queue));
            Ok((Box::new(Tube::new(near, over, true)) as _, Buffer::default()))
        })
    }
}

/// Bytes as the server reads them in a name: seven at a time, in eleven letters.
fn base36(data: &[u8]) -> Vec<u8> {
    const LETTERS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::with_capacity(data.len() * 11 / 7 + 2);
    for block in data.chunks(7) {
        let mut value = block.iter().fold(0u64, |v, b| v << 8 | u64::from(*b));
        let start = out.len();
        out.resize(start + [0, 2, 4, 5, 7, 8, 10, 11][block.len()], 0);
        for letter in out[start..].iter_mut().rev() {
            *letter = LETTERS[(value % 36) as usize];
            value /= 36;
        }
    }
    out
}

/// What a kind of packet has in its header: a stream and number, a fragment, a kind of compression.
fn parts(kind: u8) -> (bool, bool, bool) {
    let test = matches!(kind, UP_TEST | DOWN_RESULT);
    let dns = matches!(kind, 0x32..=0x35);
    let numbered = test || dns || matches!(kind, 0x09..=0x12 | 0x14..=0x31);
    (numbered, test || dns || matches!(kind, DATA | RESEND | CONNECT), test || matches!(kind, DATA | RESEND | PACKED | 0x32 | 0x33))
}

fn check(header: &[u8]) -> u8 {
    let mut sum = (header.len() as u8).wrapping_mul(17).wrapping_add(0x5D);
    for (i, b) in header.iter().enumerate() {
        sum = sum.wrapping_add(b.wrapping_add(i as u8)) ^ (b << (i & 3));
    }
    sum
}

#[derive(Default)]
struct Packet {
    session: u8,
    cookie: u8,
    kind: u8,
    stream: u16,
    number: u16,
    fragment: (u8, u8),
    data: Vec<u8>,
}

impl Packet {
    fn bytes(&self) -> Vec<u8> {
        let (numbered, fragment, compressed) = parts(self.kind);
        let mut out = vec![self.session, self.kind];
        if numbered {
            out.extend(self.stream.to_be_bytes());
            out.extend(self.number.to_be_bytes());
        }
        if fragment {
            out.extend([self.fragment.0, self.fragment.1]);
        }
        if compressed {
            out.push(0);
        }
        out.push(self.cookie);
        out.push(check(&out));
        out.extend_from_slice(&self.data);
        out
    }

    fn read(b: &[u8]) -> Option<Packet> {
        let mut p = Packet { session: *b.first()?, kind: *b.get(1)?, ..Default::default() };
        let (numbered, fragment, compressed) = parts(p.kind);
        let mut at = 2;
        if numbered {
            p.stream = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
            p.number = u16::from_be_bytes([*b.get(4)?, *b.get(5)?]);
            at = 6;
        }
        if fragment {
            p.fragment = (*b.get(at)?, *b.get(at + 1)?);
            at += 2;
        }
        if compressed {
            // none was asked for
            b.get(at).filter(|c| **c == 0)?;
            at += 1;
        }
        p.cookie = *b.get(at)?;
        p.data = b.get(at + 2..)?.to_vec();
        (check(&b[..=at]) == b[at + 1]).then_some(p)
    }
}

/// The packet an answer carries, from its TXT records in any order.
fn answer(message: &[u8]) -> Option<Packet> {
    let short = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
    if message.get(2)? & 0x82 != 0x80 || message.get(3)? & 0x0f != 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..short(4)? {
        at = name(message, at)?.1 + 4;
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for _ in 0..short(6)? {
        at = name(message, at)?.1;
        let (kind, size) = (short(at)?, usize::from(short(at + 8)?));
        let mut record = message.get(at + 10..at + 10 + size)?;
        at += 10 + size;
        if kind != 16 {
            continue;
        }
        let mut text = Vec::with_capacity(size);
        while let Some((n, rest)) = record.split_first() {
            let (part, rest) = rest.split_at_checked((*n).into())?;
            text.extend_from_slice(part);
            record = rest;
        }
        parts.push(text);
    }
    if parts.len() == 1 {
        return Packet::read(&parts[0]);
    }
    // the first says how many there are, before the header; each its number
    parts.sort_by_key(|p| p.first().copied());
    let count = usize::from(*parts.first().filter(|p| p[0] == 0)?.get(1)?);
    if parts.len() != count || parts.iter().enumerate().any(|(i, p)| usize::from(p[0]) != i) {
        return None;
    }
    let whole = parts.iter().enumerate().flat_map(|(i, p)| &p[if i == 0 { 2 } else { 1 }..]).copied().collect::<Vec<_>>();
    Packet::read(&whole)
}

/// a after b, on a counter that comes round again
fn after(a: u16, b: u16) -> bool {
    (a.wrapping_sub(b) as i16) > 0
}

/// Something to be said until it is acknowledged.
struct Said {
    packet: Packet,
    due: Instant,
    wait: Duration,
    times: u32,
}

struct Link {
    /// what comes, to its writer; None once there is no more
    incoming: Option<mpsc::UnboundedSender<Vec<u8>>>,
    unread: Arc<AtomicUsize>,
    /// what may be sent yet, a permit each unit
    window: Arc<Semaphore>,
    /// the app's end, till the server is connected to where it goes
    pipe: Option<DuplexStream>,
    over: Arc<OnceLock<String>>,
    /// units of ours by their number
    sent: VecDeque<(u16, Said)>,
    next: u16,
    /// the app said its last, and the server knows
    ended: bool,
    ends: bool,
    // the server's
    came: BTreeMap<u16, Vec<u8>>,
    expected: u16,
    /// the numbers past a gap: since when each is missing, or was last said to be
    missing: HashMap<u16, Instant>,
}

struct Tunnel {
    client: Client,
    ways: Ways,
    session: u8,
    cookie: u8,
    up: usize,
    links: HashMap<u16, Link>,
    last: u16,
    /// what is said once, and again now and then: connects, ends
    control: Vec<Said>,
    /// acknowledgements in blocks: new ones, and those said already, which go along again
    acks: VecDeque<[u8; 7]>,
    said: VecDeque<[u8; 7]>,
    turn: bool,
    // how long an acknowledgement takes
    srtt: f32,
    variation: f32,
    want: f32,
    full: f32,
    asked: Instant,
    active: Instant,
    heard: Instant,
}

/// The tunnel, from its tests to its end.
async fn run(client: Client, mut ways: Ways, mut answers: mpsc::Receiver<(usize, Vec<u8>)>, mut opens: mpsc::Receiver<Asked>) {
    let begun = begin(&client, &mut ways, &mut answers).await;
    let (session, cookie, up) = match begun {
        Ok(begun) => begun,
        Err(why) => {
            opens.close();
            while let Ok(asked) = opens.try_recv() {
                let _ = asked.2.set(format!("MasterDNS: {why}"));
            }
            return;
        }
    };
    let now = Instant::now();
    let mut t = Tunnel {
        client, ways, session, cookie, up, links: HashMap::new(), last: 0, control: Vec::new(), acks: VecDeque::new(), said: VecDeque::new(), turn: false,
        srtt: 0.0, variation: 0.0, want: 1.0, full: 1.0, asked: now, active: now, heard: now,
    };
    let (data, mut from) = mpsc::channel::<(u16, Vec<u8>)>(8);
    let (broken, mut broke) = mpsc::unbounded_channel::<u16>();
    let mut wanted = true;
    let why = loop {
        t.send();
        tokio::select! {
            Some((way, message)) = answers.recv() => {
                let mut bad = t.take(way, &message, &data, &broken).err();
                while bad.is_none() && let Ok((way, message)) = answers.try_recv() {
                    bad = t.take(way, &message, &data, &broken).err();
                }
                if let Some(why) = bad { break why }
            }
            asked = opens.recv(), if wanted => match asked {
                Some(asked) => t.open(asked),
                None => wanted = false,
            },
            Some((id, bytes)) = from.recv() => t.push(id, bytes),
            Some(id) = broke.recv() => t.reset(id),
            _ = tokio::time::sleep(t.wait()) => {}
        }
        t.ways.check();
        if t.heard.elapsed() > STUCK {
            break "the server stopped answering";
        }
        if !wanted && t.links.is_empty() && t.control.is_empty() {
            // told, so that it does not keep our place: it has 255
            for _ in 0..3 {
                let bye = Packet { session, cookie, kind: CLOSE, ..Default::default() }.bytes();
                t.ways.ask(|id| t.client.question(id, &bye));
            }
            return;
        }
    };
    for link in t.links.into_values() {
        let _ = link.over.set(format!("MasterDNS: {why}"));
    }
}

/// Tests how much each resolver lets through, leaves out those that let too little, and begins a session: its number and
/// cookie, and the most bytes of a question.
async fn begin(client: &Client, ways: &mut Ways, answers: &mut mpsc::Receiver<(usize, Vec<u8>)>) -> Result<(u8, u8, usize), &'static str> {
    let most = client.most();
    let ups = [most, most * 2 / 3, most * 2 / 5].map(|n| n.max(20));
    let code = random_bytes(4);
    let test = |kind: u8, up: usize, down: usize| {
        let mut data = [&[0][..], &code, &(down as u16).to_be_bytes(), &random_bytes(up)].concat();
        if kind == UP_TEST {
            data.drain(5..7);
        }
        data.truncate(up);
        Packet { kind, fragment: (0, 1), data, ..Default::default() }.bytes()
    };
    // the most that passed, up and down, by way
    let mut passed = vec![(0usize, 0usize); client.resolvers.len()];
    let start = Instant::now();
    let mut asked: Option<Instant> = None;
    loop {
        let whole = passed.iter().all(|p| *p == (ups[0], DOWN[0]));
        let some = passed.iter().any(|p| p.0 > 0 && p.1 > 0);
        if whole || some && start.elapsed() > TEST / 2 || start.elapsed() > TEST * 4 {
            break;
        }
        if asked.is_none_or(|at| at.elapsed() >= AGAIN) {
            asked = Some(Instant::now());
            for (way, p) in passed.iter().enumerate() {
                for up in ups.into_iter().filter(|up| *up > p.0) {
                    ways.ask_way(way, |id| client.question(id, &test(UP_TEST, up, 0)));
                }
                // with as long a question as data's, whose name the answer has too
                for down in DOWN.into_iter().filter(|down| *down > p.1) {
                    ways.ask_way(way, |id| client.question(id, &test(DOWN_TEST, p.0.max(ups[2]), down)));
                }
            }
        }
        let left = AGAIN.saturating_sub(asked.map_or(AGAIN, |at| at.elapsed()));
        if let Ok(Some((way, message))) = tokio::time::timeout(left, answers.recv()).await
            && ways.known(way, &message)
            && let Some(p) = answer(&message)
            && p.data.len() >= 6
            && p.data[..4] == code[..]
        {
            ways.answered(&message);
            let size = usize::from(u16::from_be_bytes([p.data[4], p.data[5]]));
            match p.kind {
                UP_RESULT => passed[way].0 = passed[way].0.max(size),
                DOWN_RESULT if p.data.len() == size => passed[way].1 = passed[way].1.max(size),
                _ => {}
            }
        }
    }
    // what all that let it through carry together
    let best = |sizes: &[usize], of: fn(&(usize, usize)) -> usize| sizes.iter().copied().max_by_key(|s| s * passed.iter().filter(|p| of(p) >= *s).count()).unwrap_or(0);
    let (up, down) = (best(&ups, |p| p.0), best(&DOWN, |p| p.1));
    if !passed.iter().any(|p| p.0 >= up && p.1 >= down) {
        return Err("no answer from the server through these resolvers");
    }
    for (way, p) in passed.iter().enumerate() {
        if p.0 < up || p.1 < down {
            ways.leave(way);
        }
    }
    let begin = [&[0, 0][..], &(up as u16).to_be_bytes(), &(down as u16).to_be_bytes(), &code].concat();
    let begin = Packet { kind: BEGIN, data: begin, ..Default::default() }.bytes();
    for _ in 0..12 {
        ways.ask(|id| client.question(id, &begin));
        let until = tokio::time::Instant::now() + AGAIN;
        while let Ok(Some((way, message))) = tokio::time::timeout_at(until, answers.recv()).await {
            let Some(p) = answer(&message).filter(|_| ways.known(way, &message)) else { continue };
            ways.answered(&message);
            match p.kind {
                ACCEPT if p.data.len() >= 7 && p.data[3..7] == code[..] => {
                    // the most a question may bring this server
                    let up = p.data.get(8).map_or(up, |most| up.min(usize::from(*most).max(20)));
                    return Ok((p.data[0], p.data[1], up));
                }
                BUSY => return Err("the server is full"),
                _ => {}
            }
        }
        ways.check();
    }
    Err("the server answers, but does not take us: is the key its own?")
}

impl Tunnel {
    fn packet(&self, kind: u8, stream: u16, number: u16) -> Packet {
        Packet { session: self.session, cookie: self.cookie, kind, stream, number, ..Default::default() }
    }

    /// How long until something not acknowledged is said again.
    fn rto(&self) -> Duration {
        if self.srtt == 0.0 { Duration::from_millis(600) } else { Duration::from_secs_f32((self.srtt + (4.0 * self.variation).max(0.1)).clamp(0.25, 4.0)) }
    }

    fn open(&mut self, Asked(pipe, target, over): Asked) {
        loop {
            // 0 is the session's own
            self.last = self.last.checked_add(1).unwrap_or(1);
            if !self.links.contains_key(&self.last) {
                break;
            }
        }
        let (id, now) = (self.last, Instant::now());
        self.links.insert(id, Link {
            incoming: None, unread: Default::default(), window: Arc::new(Semaphore::new(AHEAD)), pipe: Some(pipe), over, sent: VecDeque::new(), next: 0,
            ended: false, ends: false, came: BTreeMap::new(), expected: 0, missing: HashMap::new(),
        });
        let count = target.chunks(self.up).len() as u8;
        for (i, part) in target.chunks(self.up).enumerate() {
            let packet = Packet { fragment: (i as u8, count), data: part.to_vec(), ..self.packet(CONNECT, id, 0) };
            self.control.push(Said { packet, due: now, wait: self.rto(), times: 0 });
        }
        self.active = now;
    }

    /// The server is connected: the app's bytes go, and what comes is its own.
    fn start(&mut self, id: u16, data: &mpsc::Sender<(u16, Vec<u8>)>, broken: &mpsc::UnboundedSender<u16>) {
        let up = self.up;
        let Some(link) = self.links.get_mut(&id) else { return };
        let Some(pipe) = link.pipe.take() else { return };
        let (mut read, mut write) = tokio::io::split(pipe);
        let (incoming, mut came) = mpsc::unbounded_channel::<Vec<u8>>();
        link.incoming = Some(incoming);
        let (window, data) = (link.window.clone(), data.clone());
        tokio::spawn(async move {
            let mut buf = vec![0; up];
            loop {
                match window.acquire().await {
                    Ok(permit) => permit.forget(),
                    Err(_) => return,
                }
                let n = read.read(&mut buf).await.unwrap_or(0);
                if data.send((id, buf[..n].to_vec())).await.is_err() || n == 0 {
                    return;
                }
            }
        });
        let (unread, broken) = (link.unread.clone(), broken.clone());
        tokio::spawn(async move {
            while let Some(bytes) = came.recv().await {
                if write.write_all(&bytes).await.is_err() {
                    let _ = broken.send(id);
                    return;
                }
                unread.fetch_sub(bytes.len(), Ordering::Relaxed);
            }
            let _ = write.shutdown().await;
        });
        self.deliver(id);
    }

    /// The app's bytes for the server; none: its last were said.
    fn push(&mut self, id: u16, data: Vec<u8>) {
        let (rto, now, session, cookie) = (self.rto(), Instant::now(), self.session, self.cookie);
        let Some(link) = self.links.get_mut(&id) else { return };
        if data.is_empty() {
            link.ends = true;
            self.end(id);
        } else {
            let packet = Packet { session, cookie, kind: DATA, stream: id, number: link.next, data, ..Default::default() };
            link.sent.push_back((link.next, Said { packet, due: now, wait: rto, times: 0 }));
            link.next = link.next.wrapping_add(1);
        }
        self.active = now;
    }

    /// Tells the server that no more is to come, once it has all: it may end the connection at that.
    fn end(&mut self, id: u16) {
        let Some(link) = self.links.get(&id) else { return };
        if link.ends && !link.ended && link.sent.is_empty() && !self.control.iter().any(|c| c.packet.kind == NO_MORE && c.packet.stream == id) {
            self.control.push(Said { packet: self.packet(NO_MORE, id, 0), due: Instant::now(), wait: self.rto(), times: 0 });
        }
    }

    /// Ends a connection both ways.
    fn reset(&mut self, id: u16) {
        if self.links.remove(&id).is_some() {
            self.control.retain(|c| c.packet.stream != id);
            self.control.push(Said { packet: self.packet(RESET, id, 0), due: Instant::now(), wait: self.rto(), times: 0 });
        }
    }

    fn deliver(&mut self, id: u16) {
        let Some(link) = self.links.get_mut(&id) else { return };
        let Some(incoming) = &link.incoming else { return };
        while let Some(bytes) = link.came.remove(&link.expected) {
            link.missing.remove(&link.expected);
            link.expected = link.expected.wrapping_add(1);
            link.unread.fetch_add(bytes.len(), Ordering::Relaxed);
            let _ = incoming.send(bytes);
        }
    }

    fn acknowledge(&mut self, kind: u8, p: &Packet) {
        let ([a, b], [c, d]) = (p.stream.to_be_bytes(), p.number.to_be_bytes());
        self.acks.push_back([kind, a, b, c, d, p.fragment.0, p.fragment.1]);
    }

    /// What an answer brings.
    fn take(&mut self, way: usize, message: &[u8], data: &mpsc::Sender<(u16, Vec<u8>)>, broken: &mpsc::UnboundedSender<u16>) -> Result<(), &'static str> {
        if !self.ways.known(way, message) {
            return Ok(());
        }
        // none of the server's: a censor's, whose true one may come yet
        let Some(p) = answer(message) else { return Ok(()) };
        self.ways.answered(message);
        if p.kind == UNKNOWN {
            return Err("the server no longer knows this session");
        }
        if p.session != self.session || p.cookie != self.cookie {
            return Ok(());
        }
        self.heard = Instant::now();
        let some = p.kind == PACKED || p.stream != 0;
        self.full += (if some { 1.0 } else { 0.0 } - self.full) / 16.0;
        let step = if self.full >= FULL || some && self.want < 32.0 { 1.0 } else { -1.0 };
        self.want = (self.want + step).clamp(if some { 1.0 } else { 0.0 }, QUESTIONS);
        if some {
            self.active = self.heard;
        }
        if p.kind == PACKED {
            for block in p.data.chunks_exact(7) {
                let p = Packet { kind: block[0], stream: u16::from_be_bytes([block[1], block[2]]), number: u16::from_be_bytes([block[3], block[4]]), fragment: (block[5], block[6]), ..Default::default() };
                self.hear(p, data, broken);
            }
        } else {
            self.hear(p, data, broken);
        }
        Ok(())
    }

    fn hear(&mut self, p: Packet, data: &mpsc::Sender<(u16, Vec<u8>)>, broken: &mpsc::UnboundedSender<u16>) {
        let id = p.stream;
        match p.kind {
            DATA | RESEND => {
                let Some(link) = self.links.get_mut(&id) else { return self.reset_unknown(id) };
                let ahead = p.number.wrapping_sub(link.expected);
                // an app that does not read has the server wait: what is not acknowledged comes again
                if ahead < WINDOW && (link.unread.load(Ordering::Relaxed) > UNREAD || link.incoming.is_none() && link.pipe.is_none()) {
                    return;
                }
                if ahead < WINDOW {
                    link.missing.remove(&p.number);
                    link.came.entry(p.number).or_insert_with(|| p.data.clone());
                    let now = Instant::now();
                    let mut gap = link.expected;
                    while after(p.number, gap) && link.missing.len() < 64 {
                        if !link.came.contains_key(&gap) {
                            link.missing.entry(gap).or_insert(now);
                        }
                        gap = gap.wrapping_add(1);
                    }
                } else if !after(link.expected, p.number) {
                    return;
                }
                self.acknowledge(DATA_ACK, &p);
                self.deliver(id);
            }
            DATA_ACK => {
                let Some(link) = self.links.get_mut(&id) else { return };
                if let Some(at) = link.sent.iter().position(|s| s.0 == p.number) {
                    let (_, said) = link.sent.remove(at).expect("there");
                    link.window.add_permits(1);
                    // one said twice says nothing of the time
                    if said.times == 1 {
                        let took = (Instant::now() + said.wait).saturating_duration_since(said.due).as_secs_f32();
                        self.variation = if self.srtt == 0.0 { took / 2.0 } else { self.variation * 0.75 + (took - self.srtt).abs() * 0.25 };
                        self.srtt = if self.srtt == 0.0 { took } else { self.srtt * 0.875 + took * 0.125 };
                    }
                    self.end(id);
                }
            }
            DATA_MISSING => {
                if let Some((_, said)) = self.links.get_mut(&id).and_then(|l| l.sent.iter_mut().find(|s| s.0 == p.number)) {
                    said.due = Instant::now();
                }
            }
            CONNECTED => {
                self.acknowledge(p.kind + 1, &p);
                self.control.retain(|c| !(c.packet.kind == CONNECT && c.packet.stream == id));
                self.start(id, data, broken);
            }
            kind if REFUSED.contains(&kind) && kind % 2 == 0 => {
                self.acknowledge(kind + 1, &p);
                self.control.retain(|c| c.packet.stream != id);
                if let Some(link) = self.links.remove(&id) {
                    let _ = link.over.set(format!("MasterDNS: its server cannot reach that: {}", match kind {
                        0x1E => "its rules forbid it",
                        0x20 => "no network",
                        0x22 => "no such host",
                        0x24 => "refused",
                        0x26 => "no answer",
                        0x2C => "its own proxy wants a login",
                        0x2E => "its own proxy is down",
                        _ => "it failed",
                    }));
                }
            }
            NO_MORE => {
                self.acknowledge(p.kind + 1, &p);
                if let Some(link) = self.links.get_mut(&id) && link.pipe.is_none() {
                    link.incoming = None;
                    self.gone(id);
                }
            }
            RESET | 0x14 => {
                self.acknowledge(p.kind + 1, &p);
                self.control.retain(|c| c.packet.stream != id);
                if let Some(link) = self.links.remove(&id) {
                    let _ = link.over.set("MasterDNS: the server ended the connection".into());
                }
            }
            // the acknowledgement of a control packet is the number after its own
            kind => {
                self.control.retain(|c| !(c.packet.kind + 1 == kind && c.packet.stream == id && c.packet.fragment.0 == p.fragment.0));
                if kind == NO_MORE + 1 && let Some(link) = self.links.get_mut(&id) {
                    link.ended = true;
                    self.gone(id);
                }
            }
        }
    }

    /// A connection both sides said their last on.
    fn gone(&mut self, id: u16) {
        if self.links.get(&id).is_some_and(|l| l.ended && l.incoming.is_none() && l.pipe.is_none()) {
            self.links.remove(&id);
        }
    }

    /// Data on a connection that is no more: the server is told, once at a time.
    fn reset_unknown(&mut self, id: u16) {
        if id != 0 && !self.control.iter().any(|c| c.packet.kind == RESET && c.packet.stream == id) {
            self.control.push(Said { packet: self.packet(RESET, id, 0), due: Instant::now(), wait: self.rto(), times: 0 });
        }
    }

    /// The next packet that is to go, if one is.
    fn next(&mut self, now: Instant) -> Option<Packet> {
        let again = |said: &mut Said| {
            said.times += 1;
            // the first time at the pace of the way, then slower
            if said.times > 1 {
                said.wait = (said.wait * 3 / 2).min(Duration::from_secs(5));
            }
            said.due = now + said.wait;
        };
        if let Some(said) = self.control.iter_mut().find(|c| c.due <= now) {
            again(said);
            let p = Packet { data: said.packet.data.clone(), ..said.packet };
            // an end is told for a while, not for good
            self.control.retain(|c| c.times < 12 || c.packet.kind == CONNECT);
            return Some(p);
        }
        let late = Duration::from_secs_f32((self.srtt * 0.6).clamp(0.12, 1.0));
        for (id, link) in &mut self.links {
            for (number, since) in link.missing.iter_mut().filter(|m| now - *m.1 > late).take(8) {
                let ([a, b], [c, d]) = (id.to_be_bytes(), number.to_be_bytes());
                self.acks.push_back([DATA_MISSING, a, b, c, d, 0, 0]);
                // said, and again after as long as it takes to come
                *since = now + late * 2;
            }
        }
        // acknowledgements and data take turns
        self.turn = !self.turn;
        for acks in [self.turn, !self.turn] {
            if acks && !self.acks.is_empty() {
                let room = (self.up / 7).clamp(1, 20);
                let mut blocks: Vec<[u8; 7]> = self.acks.drain(..self.acks.len().min(room)).collect();
                let old = self.said.len();
                self.said.extend(&blocks);
                // in the room left, the last ones again: a question may be lost
                blocks.extend(self.said.iter().take(old).rev().take(room - blocks.len()).filter(|b| b[0] != DATA_MISSING));
                while self.said.len() > 64 {
                    self.said.pop_front();
                }
                return Some(Packet { data: blocks.concat(), ..self.packet(PACKED, 0, 0) });
            }
            if !acks && let Some((_, said)) = self.links.values_mut().filter_map(|l| l.sent.iter_mut().find(|s| s.1.due <= now)).min_by_key(|s| s.1.due) {
                again(said);
                let kind = if said.times > 1 { RESEND } else { DATA };
                return Some(Packet { kind, data: said.packet.data.clone(), ..said.packet });
            }
        }
        None
    }

    fn send(&mut self) {
        let now = Instant::now();
        while self.ways.room() {
            let packet = match self.next(now) {
                Some(packet) => packet,
                None if (self.ways.out() as f32) < self.want || now - self.asked >= self.rest() => {
                    Packet { data: [&b"PO:"[..], &random_bytes(4)].concat(), ..self.packet(PING, 0, 0) }
                }
                None => break,
            };
            let bytes = packet.bytes();
            self.ways.ask(|id| self.client.question(id, &bytes));
            self.asked = now;
        }
        self.ways.probe(|id| self.client.question(id, &Packet { session: self.session, cookie: self.cookie, kind: PING, data: b"PO:probe".to_vec(), ..Default::default() }.bytes()));
    }

    /// How long after a question the next is asked, with nothing to say: the server has no other way to say anything.
    fn rest(&self) -> Duration {
        Duration::from_millis(match self.active.elapsed().as_secs() {
            _ if self.links.is_empty() => 10_000,
            0..6 => 100,
            6..20 => 500,
            _ => 3000,
        })
    }

    fn wait(&self) -> Duration {
        let now = Instant::now();
        let due = self.control.iter().map(|c| c.due).chain(self.links.values().flat_map(|l| l.sent.iter().map(|s| s.1.due))).min();
        let wait = (self.asked + self.rest()).min(due.unwrap_or(now + STUCK)).saturating_duration_since(now);
        let gaps = self.links.values().any(|l| !l.missing.is_empty());
        wait.clamp(Duration::from_millis(if self.ways.room() { 1 } else { 10 }), Duration::from_millis(if gaps { 50 } else { 500 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filters_word_is_in_no_label() {
        let client = Client::parse(&serde_json::json!({"domain": "t.example.com", "resolvers": "127.0.0.1", "method": 0})).unwrap();
        let digits = |n: usize| random_bytes(n).iter().map(|b| b % 10 + b'0').collect::<Vec<u8>>();
        let blocks = (client.most() + HEADER) / 7;
        // at each place it can have: eleven letters are seven bytes, so no more than "jo" begins them
        for at in (0..blocks * 11 - 4).filter(|at| at % 11 != 0 && at % 11 != 9) {
            let mut letters = digits(blocks * 11);
            letters[at..at + 4].copy_from_slice(b"v2ra");
            let bytes: Vec<u8> = letters.chunks(11).flat_map(|c| u64::from_str_radix(std::str::from_utf8(c).unwrap(), 36).unwrap().to_be_bytes()[1..].to_vec()).collect();
            let question = client.question(1, &bytes);
            let (labels, end) = name(&question, 12).unwrap();
            assert!(labels.iter().all(|l| word(l).is_none()), "at {at}");
            assert!(end - 12 <= 255, "a name of {}", end - 12);
            assert_eq!(labels[..labels.len() - 3].concat(), letters);
        }
    }
}
