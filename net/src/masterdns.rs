//! MasterDNS (MasterDnsVPN, which StormDNS and CottenDNS come from): connections in DNS questions, each byte of them
//! acknowledged on its own, over several resolvers (crate::dnstt::ways). A question is encrypted; an answer is not: a
//! resolver can read what comes, which TLS inside it alone hides. The server answers at once, with nothing if it has
//! nothing, so it is asked again and again.
//!
//! CottenDNS's servers take that too, and a format of their own, which a config asks for by name: answers encrypted and bound
//! to their question, in any of several records, downloads with error correction, and a list of the server's other domains.

use crate::dnstt::ways::Ways;
use crate::dnstt::wire::{name, placed, word};
use crate::dnstt::{Tube, addresses};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::relay::{Protocol, Target};
use crate::v2ray::Outbound;
use btls::symm::{self, Cipher};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use ring::hmac;
use serde_json::Value;
use std::cell::RefCell;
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
const SHARD: u8 = 0x38;
const DOMAINS: u8 = 0x39;
const UNKNOWN: u8 = 0xFF;

/// Bytes of a question's name, as text
const NAME: usize = 253;
/// The header before data
const HEADER: usize = 11;
/// What a test asks an answer to carry, as much as there may be room for in its record
const DOWN: [usize; 5] = [1150, 900, 650, 400, 200];
const DOWN_AAAA: [usize; 5] = [1150, 900, 430, 200, 80];
const DOWN_A: [usize; 5] = [700, 400, 130, 80, 30];
const DOWN_CNAME: [usize; 4] = [100, 70, 45, 30];
/// The records CottenDNS answers in
const RECORDS: [(&str, u16); 6] = [("txt", 16), ("cname", 5), ("a", 1), ("aaaa", 28), ("null", 10), ("https", 65)];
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
const SILENT: &str = "no answer from the server through these resolvers";

type Labels = Vec<Vec<u8>>;

fn labels(domain: &str) -> Labels {
    domain.to_ascii_lowercase().trim_end_matches('.').split('.').map(|l| l.as_bytes().to_vec()).collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    None,
    Xor,
    ChaCha20,
    Aes(u16),
}

#[derive(Clone)]
pub(crate) struct Client {
    /// those asked under; they come first here, and after them those for when no answer comes: till then nobody sees these
    domains: Vec<Labels>,
    groups: Arc<Mutex<VecDeque<Vec<Labels>>>>,
    method: Method,
    key: Vec<u8>,
    /// CottenDNS's own format, and what opens its answers; with neither it is MasterDNS's
    own: bool,
    back: Option<Vec<u8>>,
    record: u16,
    resolvers: Vec<SocketAddr>,
    copies: usize,
    tunnel: Arc<Mutex<Option<mpsc::Sender<Asked>>>>,
}

/// A connection asked for: the app's end of it, where to, and why it ended.
struct Asked(DuplexStream, Vec<u8>, Arc<OnceLock<String>>);

impl Client {
    pub fn parse(o: &Value) -> Result<Client, String> {
        let s = |k: &str| o[k].as_str().unwrap_or("").trim();
        let all = |text: &str| text.split([',', ' ']).filter(|d| !d.is_empty()).map(labels).collect::<Vec<Labels>>();
        let domains = [all(s("domain")), all(s("more_domains"))].concat();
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
        let own = s("engine") == "cottendns";
        // the answers' key is another one, so that no question of ours comes back as an answer
        let back = (own && method != Method::None).then(|| {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), b"CottenDNS downstream v1\0").as_ref()[..key.len()].to_vec()
        });
        let record = match s("record") {
            "" => 16,
            _ if !own => return Err("MasterDNS answers in TXT records alone".into()),
            name => RECORDS.iter().find(|r| r.0 == name).ok_or_else(|| format!("CottenDNS: no record {name}"))?.1,
        };
        let groups = Arc::new(Mutex::new([domains.clone()].into_iter().chain(all(s("spare_domains")).into_iter().map(|d| vec![d])).collect()));
        let client = Client { domains, groups, method, key, own, back, record, resolvers: addresses(s("resolvers")), copies: o["copies"].as_u64().unwrap_or(1) as usize, tunnel: Default::default() };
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
        bytes.saturating_sub(sealed + HEADER + usize::from(self.own)).min(150)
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
            Method::Aes(_) => {
                let (nonce, mut tag) = (random_bytes(12), [0; 16]);
                let sealed = symm::encrypt_aead(self.aes(), &self.key, Some(&nonce), &[], packet, &mut tag).expect("a short packet");
                [nonce, sealed, tag.to_vec()].concat()
            }
        }
    }

    /// An answer's bytes as they were before the server sealed them for the question `of`.
    fn opened(&self, sealed: Vec<u8>, of: &[u8]) -> Option<Vec<u8>> {
        let Some(key) = &self.back else { return Some(sealed) };
        match self.method {
            Method::None => Some(sealed),
            Method::Xor => Some(sealed.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k).collect()),
            Method::ChaCha20 => {
                let (nonce, mut data) = (sealed.get(..16)?, sealed.get(16..)?.to_vec());
                let mut cipher = ChaCha20::new(key.as_slice().into(), nonce[4..].into());
                cipher.try_seek(64 * u64::from(u32::from_le_bytes(nonce[..4].try_into().expect("4 bytes")))).ok()?;
                cipher.try_apply_keystream(&mut data).ok()?;
                Some(data)
            }
            Method::Aes(_) => {
                let (nonce, rest) = sealed.split_at_checked(12)?;
                let (data, tag) = rest.split_at_checked(rest.len().checked_sub(16)?)?;
                symm::decrypt_aead(self.aes(), key, Some(nonce), of, data, tag).ok()
            }
        }
    }

    fn aes(&self) -> Cipher {
        match self.method { Method::Aes(128) => Cipher::aes_128_gcm(), Method::Aes(192) => Cipher::aes_192_gcm(), _ => Cipher::aes_256_gcm() }
    }

    /// The first byte of what begins a session: how the server is to answer.
    fn mode(&self) -> u8 {
        if self.back.is_some() { 0x80 } else { 0 }
    }

    fn down(&self) -> &'static [usize] {
        match self.record { 5 => &DOWN_CNAME, 1 => &DOWN_A, 28 => &DOWN_AAAA, _ => &DOWN }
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
        // the record, and EDNS: 4096 bytes
        out.push(0);
        out.extend_from_slice(&self.record.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        out
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        if self.own { "CottenDNS" } else { "MasterDNS" }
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
            if let Some(opens) = kept.as_ref() {
                match opens.try_send(asked.take().expect("there")) {
                    Ok(()) => return Ok((Box::new(Tube::new(near, over, true)) as _, Buffer::default())),
                    Err(mpsc::error::TrySendError::Full(_)) => return Err(io::Error::other("too many connections wait for the DNS tunnel")),
                    Err(mpsc::error::TrySendError::Closed(back)) => asked = Some(back),
                }
            }
            let (ways, answers) = Ways::new(outbound, &self.resolvers, Vec::new(), self.copies)?;
            let (opens, queue) = mpsc::channel(256);
            opens.try_send(asked.expect("there")).expect("room for the first");
            let domains = self.groups.lock().unwrap_or_else(|e| e.into_inner())[0].clone();
            let client = Client { domains, tunnel: Default::default(), ..self.clone() };
            *kept = Some(opens);
            tokio::spawn(run(client, ways, answers, queue));
            Ok((Box::new(Tube::new(near, over, true)) as _, Buffer::default()))
        })
    }
}

/// Where the domains a server told of are kept, a line each after a digest of its key; none till a chain has its folder.
static LEARNED: OnceLock<std::path::PathBuf> = OnceLock::new();

pub(crate) fn folder(data: &std::path::Path) {
    if !data.as_os_str().is_empty() {
        let _ = LEARNED.set(data.join("cottendns_domains.txt"));
    }
}

impl Client {
    /// A question, kept to know its answer by.
    fn noted(&self, id: u16, packet: &[u8], asks: &RefCell<&mut HashMap<u16, (Vec<u8>, Instant)>>) -> Vec<u8> {
        let question = self.question(id, packet);
        if self.back.is_some() {
            asks.borrow_mut().insert(id, (question[12..question.len() - 11].to_vec(), Instant::now()));
        }
        question
    }

    /// Goes over to the next of the spare domains, for the connects after this one too; whether there is one.
    fn turn(&mut self) -> bool {
        let mut groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
        groups.rotate_left(1);
        self.domains.clone_from(&groups[0]);
        groups.len() > 1
    }

    /// Takes the domains the server tells of, a line each, as spare ones, with those it told of before, and keeps them.
    fn learned(&self, told: &[u8]) {
        let Some(file) = LEARNED.get().filter(|_| self.own) else { return };
        let mark = ring::digest::digest(&ring::digest::SHA256, &self.key).as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut lines: Vec<String> = std::fs::read_to_string(file).unwrap_or_default().lines().map(str::to_string).collect();
        let old = lines.len();
        for domain in String::from_utf8_lossy(told).lines().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase()) {
            let line = format!("{mark} {domain}");
            if domain.contains('.') && domain.len() < 200 && domain.split('.').all(|l| (1..64).contains(&l.len())) && !domain.contains(char::is_whitespace) && !lines.contains(&line) && lines.len() < 256 {
                lines.push(line);
            }
        }
        if lines.len() > old {
            let _ = std::fs::write(file, lines.join("\n"));
        }
        let mut groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
        for domain in lines.iter().filter_map(|l| l.strip_prefix(&mark)?.strip_prefix(' ')).map(labels) {
            if !groups.iter().flatten().any(|d| *d == domain) {
                groups.push_back(vec![domain]);
            }
        }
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

/// Bytes out of such letters, as a CNAME brings them.
fn from_base36(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 7 / 11 + 1);
    for block in text.chunks(11) {
        let n = [0, 2, 4, 5, 7, 8, 10, 11].iter().position(|l| *l == block.len())?;
        let value = block.iter().try_fold(0u64, |v, l| Some(v * 36 + u64::from((*l as char).to_digit(36)?)))?;
        out.extend_from_slice(&value.to_be_bytes()[8 - n..]);
    }
    Some(out)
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
    session: u16,
    cookie: u8,
    kind: u8,
    stream: u16,
    number: u16,
    fragment: (u8, u8),
    data: Vec<u8>,
}

impl Packet {
    /// `own`: CottenDNS's format, a session's number in two bytes.
    fn bytes(&self, own: bool) -> Vec<u8> {
        let (numbered, fragment, compressed) = parts(self.kind);
        let mut out = self.session.to_be_bytes()[usize::from(!own)..].to_vec();
        out.push(self.kind);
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

    fn read(b: &[u8], own: bool) -> Option<Packet> {
        let short = |at: usize| Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]));
        let mut at = 1 + usize::from(own);
        let mut p = Packet { session: if own { short(0)? } else { (*b.first()?).into() }, kind: *b.get(at)?, ..Default::default() };
        let (numbered, fragment, compressed) = parts(p.kind);
        at += 1;
        if numbered || p.kind == SHARD {
            p.stream = short(at)?;
            at += 2;
        }
        if numbered {
            p.number = short(at)?;
            at += 2;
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

/// The question's section, and the packet that an answer carries in the records `client` asks for, in any order.
fn answer<'a>(message: &'a [u8], client: &Client) -> Option<(&'a [u8], Packet)> {
    let short = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
    if message.get(2)? & 0x82 != 0x80 || message.get(3)? & 0x0f != 0 || short(4)? != 1 {
        return None;
    }
    let (labels, end) = name(message, 12)?;
    let mut at = end + 4;
    let question = message.get(12..at)?;
    let (mut parts, mut addresses, mut whole): (Vec<Vec<u8>>, Vec<&[u8]>, _) = (Vec::new(), Vec::new(), None);
    for _ in 0..short(6)? {
        at = name(message, at)?.1;
        let (kind, size) = (short(at)?, usize::from(short(at + 8)?));
        let (start, mut record) = (at + 10, message.get(at + 10..at + 10 + size)?);
        at += 10 + size;
        match kind {
            16 if client.record == 16 => {
                let mut text = Vec::with_capacity(size);
                while let Some((n, rest)) = record.split_first() {
                    let (part, rest) = rest.split_at_checked((*n).into())?;
                    text.extend_from_slice(part);
                    record = rest;
                }
                parts.push(text);
            }
            1 | 28 if client.record == kind && (size == 4 || size == 16) => addresses.push(record),
            10 if client.record == 10 => whole = Some(record.to_vec()),
            // its priority, no name, and one parameter of a private number
            65 if client.record == 65 && record.starts_with(&[0, 1, 0, 255, 0]) => whole = Some(record.get(7..)?.to_vec()),
            // in the place of addresses too, where the server makes none or they have no room for it
            5 if client.record != 16 => {
                let labels = name(message, start)?.0;
                let under = |d: &&Labels| labels.len() > d.len() && labels[labels.len() - d.len()..].iter().zip(*d).all(|(a, b)| a.eq_ignore_ascii_case(b));
                let domain = client.domains.iter().find(under)?;
                whole = Some(from_base36(&labels[..labels.len() - domain.len()].concat().to_ascii_lowercase())?);
            }
            _ => {}
        }
    }
    if !addresses.is_empty() {
        whole = Some(placed(addresses)?);
    }
    let sealed = match whole {
        Some(whole) => whole,
        None if client.back.is_some() => {
            // each has its number and how many there are
            parts.sort_by_key(|p| p.first().copied());
            parts.dedup();
            if parts.is_empty() || parts.iter().enumerate().any(|(i, p)| p.len() < 3 || usize::from(p[0]) != i || usize::from(p[1]) != parts.len()) {
                return None;
            }
            parts.iter().flat_map(|p| &p[2..]).copied().collect()
        }
        None if parts.len() == 1 => parts.remove(0),
        None => {
            // the first says how many there are, before the header; each its number
            parts.sort_by_key(|p| p.first().copied());
            let count = usize::from(*parts.first().filter(|p| p.first() == Some(&0))?.get(1)?);
            if parts.len() != count || parts.iter().enumerate().any(|(i, p)| p.first().map(|n| usize::from(*n)) != Some(i)) {
                return None;
            }
            parts.iter().enumerate().flat_map(|(i, p)| &p[if i == 0 { 2 } else { 1 }..]).copied().collect()
        }
    };
    let of = [&labels.join(&b'.').to_ascii_lowercase()[..], &[0], &question[question.len() - 4..]].concat();
    Some((question, Packet::read(&client.opened(sealed, &of)?, client.own)?))
}

/// Shards of a connection's packets that came, by block: as many as there were packets bring all of them back.
#[derive(Default)]
struct Blocks(BTreeMap<u32, Block>);

struct Block {
    data: usize,
    shards: Vec<Option<Vec<u8>>>,
    done: bool,
}

impl Blocks {
    /// The packets this one brings, which are numbered on their own: its own at once, and the lost ones once they can be had.
    fn take(&mut self, frame: &[u8]) -> Vec<Packet> {
        let Some((head, shard)) = frame.split_at_checked(9) else { return Vec::new() };
        let (block, [at, data, parity]) = (u32::from_be_bytes([head[0], head[1], head[2], head[3]]), [head[4], head[5], head[6]].map(usize::from));
        if data == 0 || parity == 0 || at >= data + parity || data + parity > 256 || shard.len() != usize::from(u16::from_be_bytes([head[7], head[8]])) {
            return Vec::new();
        }
        // its length, a number, a fragment, and the bytes
        let packet = |s: &[u8]| {
            let unit = s.get(2..2 + usize::from(u16::from_be_bytes([*s.first()?, *s.get(1)?])))?;
            Some(Packet { kind: DATA, number: u16::from_be_bytes([*unit.first()?, *unit.get(1)?]), fragment: (*unit.get(2)?, 0), data: unit[3..].to_vec(), ..Default::default() })
        };
        let one = self.0.entry(block).or_insert_with(|| Block { data, shards: vec![None; data + parity], done: false });
        if one.done || one.data != data || one.shards.len() != data + parity || one.shards[at].is_some() || one.shards.iter().flatten().any(|s| s.len() != shard.len()) {
            return Vec::new();
        }
        one.shards[at] = Some(shard.to_vec());
        let mut packets: Vec<Packet> = if at < data { packet(shard).into_iter().collect() } else { Vec::new() };
        if one.shards.iter().flatten().count() >= data {
            let lost = (0..data).filter(|i| one.shards[*i].is_none());
            if let Some(whole) = crate::erasure::restored(data, &one.shards) {
                packets.extend(lost.filter_map(|i| packet(&whole[i])));
            }
            (one.done, one.shards) = (true, vec![None; data + parity]);
        }
        while self.0.len() > 64 {
            self.0.pop_first();
        }
        packets
    }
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
    blocks: Blocks,
}

struct Tunnel {
    client: Client,
    ways: Ways,
    session: u16,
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
    /// each question asked, where an answer is bound to its own: no old one is taken for a new one's
    asks: HashMap<u16, (Vec<u8>, Instant)>,
}

/// The tunnel, from its tests to its end.
async fn run(mut client: Client, mut ways: Ways, mut answers: mpsc::Receiver<(usize, Vec<u8>)>, mut opens: mpsc::Receiver<Asked>) {
    let called = client.name();
    // the domains its server told of before
    client.learned(&[]);
    let mut begun = begin(&client, &mut ways, &mut answers).await;
    // once a connect, as the apps do not wait for more: the next one begins where this one ended
    if begun == Err(SILENT) && client.turn() {
        begun = begin(&client, &mut ways, &mut answers).await;
    }
    let (session, cookie, up) = match begun {
        Ok(begun) => begun,
        Err(why) => {
            opens.close();
            while let Ok(asked) = opens.try_recv() {
                let _ = asked.2.set(format!("{called}: {why}"));
            }
            return;
        }
    };
    let now = Instant::now();
    let mut t = Tunnel {
        client, ways, session, cookie, up, links: HashMap::new(), last: 0, control: Vec::new(), acks: VecDeque::new(), said: VecDeque::new(), turn: false,
        srtt: 0.0, variation: 0.0, want: 1.0, full: 1.0, asked: now, active: now, heard: now, asks: HashMap::new(),
    };
    if t.client.own {
        // three times at the most: a server that tells of none says nothing
        t.control.push(Said { packet: Packet { data: random_bytes(7), ..t.packet(DOMAINS, 0, 0) }, due: now, wait: Duration::from_secs(3), times: 9 });
    }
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
                let bye = Packet { session, cookie, kind: CLOSE, ..Default::default() }.bytes(t.client.own);
                t.ways.ask(|id| t.client.question(id, &bye));
            }
            return;
        }
    };
    for link in t.links.into_values() {
        let _ = link.over.set(format!("{called}: {why}"));
    }
}

/// Tests how much each resolver lets through, leaves out those that let too little, and begins a session: its number and
/// cookie, and the most bytes of a question.
async fn begin(client: &Client, ways: &mut Ways, answers: &mut mpsc::Receiver<(usize, Vec<u8>)>) -> Result<(u16, u8, usize), &'static str> {
    let down_sizes = client.down();
    let most = client.most();
    let ups = [most, most * 2 / 3, most * 2 / 5].map(|n| n.max(20));
    let code = random_bytes(4);
    let test = |kind: u8, up: usize, down: usize| {
        let mut data = [&[client.mode()][..], &code, &(down as u16).to_be_bytes(), &random_bytes(up)].concat();
        if kind == UP_TEST {
            data.drain(5..7);
        }
        data.truncate(up);
        // 255: none yet
        Packet { session: if client.own { 255 } else { 0 }, kind, fragment: (0, 1), data, ..Default::default() }.bytes(client.own)
    };
    // the most that passed, up and down, by way
    let mut passed = vec![(0usize, 0usize); client.resolvers.len()];
    let start = Instant::now();
    let mut asked: Option<Instant> = None;
    // not as long where there are other domains to try
    let patience = if client.groups.lock().unwrap_or_else(|e| e.into_inner()).len() > 1 { TEST * 3 / 2 } else { TEST * 4 };
    loop {
        let whole = passed.iter().all(|p| *p == (ups[0], down_sizes[0]));
        let some = passed.iter().any(|p| p.0 > 0 && p.1 > 0);
        if whole || some && start.elapsed() > TEST / 2 || start.elapsed() > patience {
            break;
        }
        if asked.is_none_or(|at| at.elapsed() >= AGAIN) {
            asked = Some(Instant::now());
            for (way, p) in passed.iter().enumerate() {
                for up in ups.into_iter().filter(|up| *up > p.0) {
                    ways.ask_way(way, |id| client.question(id, &test(UP_TEST, up, 0)));
                }
                // with as long a question as data's, whose name the answer has too
                for down in down_sizes.iter().copied().filter(|down| *down > p.1) {
                    ways.ask_way(way, |id| client.question(id, &test(DOWN_TEST, p.0.max(ups[2]), down)));
                }
            }
        }
        let left = AGAIN.saturating_sub(asked.map_or(AGAIN, |at| at.elapsed()));
        if let Ok(Some((way, message))) = tokio::time::timeout(left, answers.recv()).await
            && ways.known(way, &message)
            && let Some((_, p)) = answer(&message, client)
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
    let (up, down) = (best(&ups, |p| p.0), best(down_sizes, |p| p.1));
    if !passed.iter().any(|p| p.0 >= up && p.1 >= down) {
        return Err(SILENT);
    }
    for (way, p) in passed.iter().enumerate() {
        if p.0 < up || p.1 < down {
            ways.leave(way);
        }
    }
    let begin = [&[client.mode(), 0][..], &(up as u16).to_be_bytes(), &(down as u16).to_be_bytes(), &code].concat();
    let begin = Packet { kind: BEGIN, data: begin, ..Default::default() }.bytes(client.own);
    for _ in 0..12 {
        ways.ask(|id| client.question(id, &begin));
        let until = tokio::time::Instant::now() + AGAIN;
        while let Ok(Some((way, message))) = tokio::time::timeout_at(until, answers.recv()).await {
            let Some((_, p)) = answer(&message, client).filter(|_| ways.known(way, &message)) else { continue };
            ways.answered(&message);
            match p.kind {
                ACCEPT => {
                    let (session, rest) = p.data.split_at_checked(1 + usize::from(client.own)).unwrap_or_default();
                    if rest.len() < 6 || rest[2..6] != code[..] {
                        continue;
                    }
                    // the most a question may bring this server
                    let up = rest.get(7).map_or(up, |most| up.min(usize::from(*most).max(20)));
                    return Ok((session.iter().fold(0, |n, b| n << 8 | u16::from(*b)), rest[0], up));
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
            ended: false, ends: false, came: BTreeMap::new(), expected: 0, missing: HashMap::new(), blocks: Blocks::default(),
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
        let Some((question, p)) = answer(message, &self.client) else { return Ok(()) };
        let id = u16::from_be_bytes([message[0], message[1]]);
        if self.client.back.is_some() && !self.asks.remove(&id).is_some_and(|asked| asked.0.eq_ignore_ascii_case(question)) {
            return Ok(());
        }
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
        let most = if self.links.is_empty() { 1.0 } else { QUESTIONS };
        self.want = (self.want + step).clamp(if some { 1.0 } else { 0.0 }, most);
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
            SHARD => {
                let Some(link) = self.links.get_mut(&id) else { return self.reset_unknown(id) };
                for packet in link.blocks.take(&p.data) {
                    self.hear(Packet { stream: id, ..packet }, data, broken);
                }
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
                    let _ = link.over.set(format!("{}: its server cannot reach that: {}", self.client.name(), match kind {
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
                    let _ = link.over.set(format!("{}: the server ended the connection", self.client.name()));
                }
            }
            // the acknowledgement of a control packet is the number after its own
            kind => {
                if kind == DOMAINS + 1 {
                    self.client.learned(&p.data);
                }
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
            let (bytes, asks) = (packet.bytes(self.client.own), RefCell::new(&mut self.asks));
            self.ways.ask(|id| self.client.noted(id, &bytes, &asks));
            self.asked = now;
        }
        let ping = Packet { session: self.session, cookie: self.cookie, kind: PING, data: b"PO:probe".to_vec(), ..Default::default() }.bytes(self.client.own);
        let asks = RefCell::new(&mut self.asks);
        self.ways.probe(|id| self.client.noted(id, &ping, &asks));
        if self.asks.len() > 2048 {
            self.asks.retain(|_, a| a.1.elapsed() < Duration::from_secs(20));
        }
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

    /// CottenDNS's answer, made here as its server does: taken for its own question alone, and never unsealed.
    #[test]
    fn an_answer_is_bound_to_its_question() {
        let o = |engine: &str| serde_json::json!({"domain": "t.example.com", "resolvers": "127.0.0.1", "method": 3, "key": "k", "engine": engine});
        let client = Client::parse(&o("cottendns")).unwrap();
        let question = client.question(7, b"something");
        let frame = Packet { session: 300, cookie: 9, kind: PING + 1, data: b"PO".to_vec(), ..Default::default() }.bytes(true);
        // the question again in other letters' case, as some resolvers ask, and one TXT record
        let message = |question: &[u8], text: &[u8]| {
            let (mut out, n) = (question[..question.len() - 11].to_ascii_uppercase(), text.len() as u8);
            out[..12].copy_from_slice(&[0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            [&out[..], &[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0, 0, n + 1, n], text].concat()
        };
        let of = |question: &[u8]| {
            let name = name(question, 12).unwrap().0.join(&b'.').to_ascii_lowercase();
            [&name[..], &[0, 0, 16, 0, 1]].concat()
        };
        let sealed = |key: &[u8], of: &[u8]| {
            let (nonce, mut tag) = ([5; 12], [0; 16]);
            let data = symm::encrypt_aead(Cipher::aes_128_gcm(), key, Some(&nonce), of, &frame, &mut tag).unwrap();
            [&[0, 1][..], &nonce, &data, &tag].concat()
        };
        let back = client.back.clone().unwrap();
        let (_, p) = answer(&message(&question, &sealed(&back, &of(&question))), &client).unwrap();
        assert_eq!((p.session, p.cookie, p.kind, &p.data[..]), (300, 9, PING + 1, &b"PO"[..]));
        // another question's, one sealed as ours are, and one in the open
        let other = client.question(7, b"something");
        assert!(answer(&message(&other, &sealed(&back, &of(&question))), &client).is_none());
        assert!(answer(&message(&question, &sealed(&client.key, &of(&question))), &client).is_none());
        assert!(answer(&message(&question, &frame), &client).is_none());
        // MasterDNS's own answers are as they were, and it has one record
        let master = Client::parse(&o("")).unwrap();
        let frame = Packet { session: 200, cookie: 9, kind: PING + 1, data: b"PO".to_vec(), ..Default::default() }.bytes(false);
        assert_eq!(answer(&message(&question, &frame), &master).unwrap().1.session, 200);
        let mut cname = o("");
        cname["record"] = "cname".into();
        assert!(Client::parse(&cname).is_err());
    }

    #[test]
    fn letters_are_read_back() {
        for n in 0..40 {
            let data = random_bytes(n);
            assert_eq!(from_base36(&base36(&data)).unwrap(), data);
        }
        assert!(from_base36(b"abc").is_none() && from_base36(b"a-").is_none());
    }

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
