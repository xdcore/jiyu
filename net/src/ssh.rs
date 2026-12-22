//! SSH's client: one connection to the server, and a direct-tcpip channel on it for each of the app's.

use crate::framing::over_tcp;
use crate::noise::random_bytes;
use crate::pool::{self, Buffer};
use crate::relay::{Opening, Protocol, Target};
use crate::ssh_keys::{Fields, HOST_KEYS, UserKey, number, other, string, verify};
use crate::v2ray::{Outbound, Stream};
use btls::symm::{Cipher, Crypter, Mode};
use ring::aead::chacha20_poly1305_openssh::{OpeningKey, SealingKey};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::{agreement, digest, hmac};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

const DISCONNECT: u8 = 1;
const SERVICE: u8 = 5;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_ASK: u8 = 30;
const KEX_ANSWER: u8 = 31;
const AUTH: u8 = 50;
const AUTH_FAILED: u8 = 51;
const AUTH_DONE: u8 = 52;
const GLOBAL: u8 = 80;
const GLOBAL_FAILED: u8 = 82;
const OPEN: u8 = 90;
const OPENED: u8 = 91;
const OPEN_FAILED: u8 = 92;
const WINDOW: u8 = 93;
const DATA: u8 = 94;
const MORE_DATA: u8 = 95;
const END: u8 = 96;
const CLOSE: u8 = 97;
const REQUEST: u8 = 98;
const REQUEST_FAILED: u8 = 100;

/// What a channel takes before the app has, and its longest message (OpenSSH's own)
const ROOM: u32 = 2 << 20;
const MESSAGE: u32 = 32 << 10;
/// What waits to be written before the apps' writes do
const WAITING: usize = 128 << 10;
const HANDSHAKE: Duration = Duration::from_secs(20);
/// How long a connection no app is on is kept
const IDLE: Duration = Duration::from_secs(60);

const KEX: [&str; 4] = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"];
const CIPHERS: [&str; 6] = ["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"];
const MACS: [&str; 3] = ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"];

/// What seals one direction.
enum Keys {
    None,
    Gcm(LessSafeKey, [u8; 12]),
    Chacha(Box<(SealingKey, OpeningKey)>),
    Ctr(Crypter, hmac::Key),
}

impl Keys {
    fn new(cipher: &str, mac: &str, mode: Mode, derive: impl Fn(u8, usize) -> Vec<u8>) -> io::Result<Keys> {
        let gcm = |algorithm: &'static ring::aead::Algorithm| -> io::Result<Keys> {
            let key = UnboundKey::new(algorithm, &derive(1, algorithm.key_len())).map_err(|_| other("a key"))?;
            Ok(Keys::Gcm(LessSafeKey::new(key), derive(0, 12).try_into().expect("12")))
        };
        let (ctr, size) = match cipher {
            "aes128-gcm@openssh.com" => return gcm(&AES_128_GCM),
            "aes256-gcm@openssh.com" => return gcm(&AES_256_GCM),
            "chacha20-poly1305@openssh.com" => {
                let key: [u8; 64] = derive(1, 64).try_into().expect("64");
                return Ok(Keys::Chacha(Box::new((SealingKey::new(&key), OpeningKey::new(&key)))));
            }
            "aes128-ctr" => (Cipher::aes_128_ctr(), 16),
            "aes192-ctr" => (Cipher::aes_192_ctr(), 24),
            _ => (Cipher::aes_256_ctr(), 32),
        };
        let (algorithm, length) = match mac {
            "hmac-sha2-256" => (hmac::HMAC_SHA256, 32),
            "hmac-sha2-512" => (hmac::HMAC_SHA512, 64),
            _ => (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20),
        };
        Ok(Keys::Ctr(Crypter::new(ctr, mode, &derive(1, size), Some(&derive(0, 16)))?, hmac::Key::new(algorithm, &derive(2, length))))
    }

    fn tag(&self) -> usize {
        match self {
            Keys::None => 0,
            Keys::Ctr(_, mac) => mac.algorithm().digest_algorithm().output_len(),
            _ => 16,
        }
    }

    /// The zeros a packet of `length` is filled with: to the cipher's block, 4 at least.
    fn padding(&self, length: usize) -> usize {
        let (block, counted) = match self {
            Keys::None => (8, 5 + length),
            Keys::Ctr(..) => (16, 5 + length),
            Keys::Gcm(..) => (16, 1 + length),
            Keys::Chacha(_) => (8, 1 + length),
        };
        let pad = block - counted % block;
        if pad < 4 { pad + block } else { pad }
    }

    fn nonce(count: &mut [u8; 12]) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(*count);
        let next = u64::from_be_bytes(count[4..].try_into().unwrap()).wrapping_add(1);
        count[4..].copy_from_slice(&next.to_be_bytes());
        nonce
    }

    fn mac(mac: &hmac::Key, seq: u32, packet: &[u8]) -> hmac::Tag {
        let mut context = hmac::Context::with_key(mac);
        context.update(&seq.to_be_bytes());
        context.update(packet);
        context.sign()
    }

    /// Seals a packet, the room for its tag at its end.
    fn seal(&mut self, seq: u32, packet: &mut [u8]) -> io::Result<()> {
        let (packet, tag) = packet.split_at_mut(packet.len() - self.tag());
        match self {
            Keys::None => {}
            Keys::Gcm(key, count) => {
                let (length, body) = packet.split_at_mut(4);
                let made = key.seal_in_place_separate_tag(Self::nonce(count), Aad::from(&*length), body).map_err(|_| other("a packet too long"))?;
                tag.copy_from_slice(made.as_ref());
            }
            Keys::Chacha(keys) => keys.0.seal_in_place(seq, packet, tag.try_into().expect("16")),
            Keys::Ctr(cipher, mac) => {
                tag.copy_from_slice(Self::mac(mac, seq, packet).as_ref());
                cipher.update(&packet.to_vec(), packet)?;
            }
        }
        Ok(())
    }

    /// A packet's length from its first bytes; asked once for each.
    fn length(&mut self, seq: u32, head: &mut [u8]) -> io::Result<usize> {
        let first: [u8; 4] = (&*head).try_into().expect("4");
        let length = match self {
            Keys::Chacha(keys) => keys.1.decrypt_packet_length(seq, first),
            Keys::Ctr(cipher, _) => {
                cipher.update(&first, head)?;
                (&*head).try_into().expect("4")
            }
            _ => first,
        };
        Ok(u32::from_be_bytes(length) as usize)
    }

    fn open(&mut self, seq: u32, packet: &mut [u8]) -> io::Result<()> {
        let (packet, tag) = packet.split_at_mut(packet.len() - self.tag());
        let right = match self {
            Keys::None => true,
            Keys::Gcm(key, count) => {
                let (length, body) = packet.split_at_mut(4);
                let tag = ring::aead::Tag::try_from(&*tag).expect("16");
                key.open_in_place_separate_tag(Self::nonce(count), Aad::from(&*length), tag, body, 0..).is_ok()
            }
            Keys::Chacha(keys) => keys.1.open_in_place(seq, packet, (&*tag).try_into().expect("16")).is_ok(),
            Keys::Ctr(cipher, mac) => {
                let body = &mut packet[4..];
                cipher.update(&body.to_vec(), body)?;
                btls::memcmp::eq(Self::mac(mac, seq, packet).as_ref(), tag)
            }
        };
        if right { Ok(()) } else { Err(other("a packet that was changed on its way")) }
    }
}

/// The packets to the server.
struct Out {
    data: Buffer,
    keys: Keys,
    seq: u32,
}

impl Out {
    fn put(&mut self, payload: &[&[u8]]) -> io::Result<()> {
        let length: usize = payload.iter().map(|p| p.len()).sum();
        let (pad, start) = (self.keys.padding(length), self.data.len());
        self.data.put(&((1 + length + pad) as u32).to_be_bytes());
        self.data.put(&[pad as u8]);
        payload.iter().for_each(|part| self.data.put(part));
        self.data.put(&random_bytes(pad));
        self.data.put(&[0; 64][..self.keys.tag()]);
        self.keys.seal(self.seq, &mut self.data.bytes_mut()[start..])?;
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }
}

/// And from it.
struct In {
    data: Buffer,
    keys: Keys,
    seq: u32,
    length: Option<usize>,
}

impl In {
    /// The next packet's payload, where it is in `data`.
    fn poll(&mut self, io: &mut Stream, cx: &mut Context<'_>) -> Poll<io::Result<Range<usize>>> {
        loop {
            if self.length.is_none() && self.data.len() >= 4 {
                let length = self.keys.length(self.seq, &mut self.data.bytes_mut()[..4])?;
                if !(5..=65_000).contains(&length) {
                    return Poll::Ready(Err(other("a packet of no such length")));
                }
                self.length = Some(length);
            }
            if let Some(length) = self.length {
                let whole = 4 + length + self.keys.tag();
                if self.data.len() >= whole {
                    let packet = &mut self.data.bytes_mut()[..whole];
                    self.keys.open(self.seq, packet)?;
                    let pad = usize::from(packet[4]);
                    if pad + 2 > length {
                        return Poll::Ready(Err(other("a packet of nothing")));
                    }
                    (self.length, self.seq) = (None, self.seq.wrapping_add(1));
                    let at = self.data.take(whole).start;
                    return Poll::Ready(Ok(at + 5..at + 4 + length - pad));
                }
            }
            if ready!(self.data.poll_fill(io, cx, pool::SIZE))? == 0 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSH: the server closed the connection")));
            }
        }
    }
}

/// What the config wants of the server.
pub(crate) struct Options {
    pub user: String,
    pub password: Option<String>,
    pub key: Option<UserKey>,
    /// the server's keys; none: any
    pub host_keys: Vec<Vec<u8>>,
    pub version: String,
    /// what goes before it: bytes a filter reads, and the server passes over
    pub payload: String,
    /// names of these kinds; none: all there are here
    pub host_key_algorithms: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub kex: Vec<String>,
    pub udp: bool,
}

/// `all` as far as `asked` names them, in its order.
fn offered(asked: &[String], all: &[&'static str], what: &str) -> Result<Vec<&'static str>, String> {
    let of: Vec<_> = if asked.is_empty() { all.to_vec() } else { asked.iter().filter_map(|a| all.iter().find(|n| *n == a).copied()).collect() };
    if of.is_empty() { Err(format!("SSH with no {what} known here")) } else { Ok(of) }
}

struct Offer {
    kex: Vec<&'static str>,
    keys: Vec<&'static str>,
    ciphers: Vec<&'static str>,
    macs: Vec<&'static str>,
}

/// A key exchange, the first or one the server asks for later.
enum Step {
    Idle,
    Offered(Vec<u8>),
    Asked { offers: Vec<u8>, private: agreement::EphemeralPrivateKey, public: Vec<u8>, chosen: [String; 6], skip: bool },
    Answered(Keys),
}

struct Kex {
    offer: Offer,
    host_keys: Vec<Vec<u8>>,
    /// both sides' versions, as they are hashed
    versions: Vec<u8>,
    session: Vec<u8>,
    strict: bool,
    step: Step,
}

impl Kex {
    /// Whether only its own messages may go.
    fn busy(&self) -> bool {
        matches!(self.step, Step::Offered(_) | Step::Asked { .. })
    }

    fn start(&mut self, out: &mut Out) -> io::Result<()> {
        let list = |names: &[&str]| string(names.join(","));
        let first = if self.session.is_empty() { &["kex-strict-c-v00@openssh.com"][..] } else { &[] };
        let (ciphers, macs, none) = (list(&self.offer.ciphers), list(&self.offer.macs), list(&["none"]));
        let ours = [vec![KEXINIT], random_bytes(16), list(&[&self.offer.kex, first].concat()), list(&self.offer.keys), ciphers.clone(), ciphers, macs.clone(), macs, none.clone(), none, vec![0; 4 + 4 + 1 + 4]].concat();
        out.put(&[&ours])?;
        self.step = Step::Offered(ours);
        Ok(())
    }

    fn message(&mut self, message: &[u8], out: &mut Out, read: &mut (&mut Keys, &mut u32)) -> io::Result<()> {
        match (message[0], std::mem::replace(&mut self.step, Step::Idle)) {
            (KEXINIT, step @ (Step::Idle | Step::Offered(_))) => {
                self.step = step;
                if matches!(self.step, Step::Idle) {
                    self.start(out)?;
                }
                let Step::Offered(ours) = std::mem::replace(&mut self.step, Step::Idle) else { unreachable!() };
                let mut theirs = Fields(&message[17.min(message.len())..]);
                let mut lists = vec![];
                for _ in 0..10 {
                    lists.push(theirs.text()?.split(',').map(String::from).collect::<Vec<_>>());
                }
                let follows = theirs.u8()? != 0;
                if self.session.is_empty() {
                    self.strict = lists[0].iter().any(|n| n == "kex-strict-s-v00@openssh.com");
                    if self.strict && *read.1 != 1 {
                        return Err(other("packets before the key exchange"));
                    }
                }
                let o = &self.offer;
                let choose = |ours: &[&str], theirs: &[String], what: &str| {
                    ours.iter().find(|n| theirs.iter().any(|t| t == *n)).map(|n| n.to_string()).ok_or_else(|| other(format!("no {what} in common: the server has {}", theirs.join(", "))))
                };
                let sealed = |cipher: &str, macs: &[String]| if cipher.ends_with("-ctr") { choose(&o.macs, macs, "MAC") } else { Ok(String::new()) };
                let (up, down) = (choose(&o.ciphers, &lists[2], "cipher")?, choose(&o.ciphers, &lists[3], "cipher")?);
                let chosen = [choose(&o.kex, &lists[0], "key exchange")?, choose(&o.keys, &lists[1], "host key")?, sealed(&up, &lists[4])?, sealed(&down, &lists[5])?, up, down];
                // a guess of theirs that is not what was chosen is not answered
                let skip = follows && (lists[0].first() != Some(&chosen[0]) || lists[1].first() != Some(&chosen[1]));
                let algorithm = match chosen[0].as_str() {
                    "ecdh-sha2-nistp256" => &agreement::ECDH_P256,
                    "ecdh-sha2-nistp384" => &agreement::ECDH_P384,
                    _ => &agreement::X25519,
                };
                let private = agreement::EphemeralPrivateKey::generate(algorithm, &ring::rand::SystemRandom::new()).map_err(|_| other("a key"))?;
                let public = private.compute_public_key().map_err(|_| other("a key"))?.as_ref().to_vec();
                out.put(&[&[KEX_ASK], &string(&public)])?;
                self.step = Step::Asked { offers: [string(ours), string(message)].concat(), private, public, chosen, skip };
            }
            (_, Step::Asked { offers, private, public, chosen, skip: true }) => self.step = Step::Asked { offers, private, public, chosen, skip: false },
            (KEX_ANSWER, Step::Asked { offers, private, public, chosen: [kex, key_kind, mac_up, mac_down, up, down], .. }) => {
                let mut answer = Fields(&message[1..]);
                let (key, theirs, signature) = (answer.string()?, answer.string()?, answer.string()?);
                let peer = agreement::UnparsedPublicKey::new(private.algorithm(), theirs);
                let secret = agreement::agree_ephemeral(private, &peer, number).map_err(|_| other("the server's half of the key"))?;
                let hash = if kex.ends_with("384") { &digest::SHA384 } else { &digest::SHA256 };
                let all = [&self.versions[..], &offers, &string(key), &string(public), &string(theirs), &secret].concat();
                let hashed = digest::digest(hash, &all);
                verify(&key_kind, key, signature, hashed.as_ref())?;
                if !self.host_keys.is_empty() && !self.host_keys.iter().any(|k| k == key) {
                    return Err(other("the server's key is not the config's host_key"));
                }
                if self.session.is_empty() {
                    self.session = hashed.as_ref().to_vec();
                }
                // 0: the start of the counter, 1: the key, 2: the MAC's
                let derive = |of: u8, length: usize| -> Vec<u8> {
                    let start = [&secret[..], hashed.as_ref()].concat();
                    let mut key = digest::digest(hash, &[&start[..], &[of], &self.session].concat()).as_ref().to_vec();
                    while key.len() < length {
                        key.extend_from_slice(digest::digest(hash, &[&start[..], &key].concat()).as_ref());
                    }
                    key.truncate(length);
                    key
                };
                out.put(&[&[NEWKEYS]])?;
                out.keys = Keys::new(&up, &mac_up, Mode::Encrypt, |of, length| derive(b'A' + 2 * of, length))?;
                if self.strict {
                    out.seq = 0;
                }
                self.step = Step::Answered(Keys::new(&down, &mac_down, Mode::Decrypt, |of, length| derive(b'B' + 2 * of, length))?);
            }
            (NEWKEYS, Step::Answered(keys)) => {
                *read.0 = keys;
                if self.strict {
                    *read.1 = 0;
                }
            }
            (kind, _) => return Err(other(format!("a message {kind} out of its order"))),
        }
        Ok(())
    }
}

/// A connection before its channels.
struct Link {
    io: Stream,
    out: Out,
    read: In,
    kex: Kex,
}

impl Link {
    async fn send(&mut self, payload: &[&[u8]]) -> io::Result<()> {
        self.out.put(payload)?;
        self.flush().await
    }

    async fn flush(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| pool::drain(&mut self.io, &mut self.out.data, cx)).await?;
        tokio::io::AsyncWriteExt::flush(&mut self.io).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let at = std::future::poll_fn(|cx| self.read.poll(&mut self.io, cx)).await?;
            let message = self.read.data.at(at).to_vec();
            match message[0] {
                DISCONNECT => return Err(parted(&message)),
                // to be passed over, but where one could be another's
                2..=4 if self.kex.strict && self.kex.session.is_empty() => return Err(other("a message in the key exchange")),
                2..=4 | 7 => {}
                KEXINIT..=49 => {
                    self.kex.message(&message, &mut self.out, &mut (&mut self.read.keys, &mut self.read.seq))?;
                    self.flush().await?;
                    if matches!(self.kex.step, Step::Idle) {
                        return Ok(message);
                    }
                }
                _ => return Ok(message),
            }
        }
    }

    async fn new(io: Stream, options: &Options, offer: Offer) -> io::Result<Link> {
        let out = Out { data: Buffer::default(), keys: Keys::None, seq: 0 };
        let read = In { data: Buffer::default(), keys: Keys::None, seq: 0, length: None };
        let kex = Kex { offer, host_keys: options.host_keys.clone(), versions: vec![], session: vec![], strict: false, step: Step::Idle };
        let mut link = Link { io, out, read, kex };
        link.out.data.put(format!("{}{}\r\n", options.payload, options.version).as_bytes());
        link.flush().await?;
        // lines of a greeting may come first
        let version = loop {
            if let Some(end) = link.read.data.bytes().iter().position(|b| *b == b'\n') {
                let line = link.read.data.take(end + 1);
                let line = link.read.data.at(line).trim_ascii_end().to_vec();
                if line.starts_with(b"SSH-") {
                    break line;
                }
            } else if link.read.data.len() > 8192 || link.read.data.fill(&mut link.io, 8192).await? == 0 {
                return Err(other("not an SSH server"));
            }
        };
        if !version.starts_with(b"SSH-2.0-") && !version.starts_with(b"SSH-1.99-") {
            return Err(other("a server of SSH 1"));
        }
        link.kex.versions = [string(&options.version), string(version)].concat();
        link.kex.start(&mut link.out)?;
        link.flush().await?;
        link.receive().await?;
        link.sign_in(options).await?;
        Ok(link)
    }

    async fn sign_in(&mut self, options: &Options) -> io::Result<()> {
        self.send(&[&[SERVICE], &string("ssh-userauth")]).await?;
        self.receive().await?;
        let request = |method: &str, more: &[u8]| [&[AUTH][..], &string(&options.user), &string("ssh-connection"), &string(method), more].concat();
        let mut ways = vec![];
        if let Some(password) = &options.password {
            ways.push(request("password", &[&[0][..], &string(password)].concat()));
        }
        if let Some(key) = &options.key {
            let asked = request("publickey", &[&[1][..], &string(&key.algorithm), &string(&key.public)].concat());
            let signature = key.sign(&[string(&self.kex.session), asked.clone()].concat())?;
            ways.push([asked, string(signature)].concat());
        }
        if ways.is_empty() {
            ways.push(request("none", &[]));
        }
        let mut wanted = String::new();
        for way in ways {
            self.send(&[&way]).await?;
            loop {
                let answer = self.receive().await?;
                match answer[0] {
                    AUTH_DONE => return Ok(()),
                    AUTH_FAILED => {
                        wanted = Fields(&answer[1..]).text()?;
                        break;
                    }
                    // the server's greeting, or its keys' change
                    53 | GLOBAL | NEWKEYS => {}
                    kind => return Err(other(format!("the server answers the sign-in with {kind}"))),
                }
            }
        }
        Err(other(format!("the server refuses the user or the password; it takes {wanted}")))
    }
}

fn parted(message: &[u8]) -> io::Error {
    let mut fields = Fields(&message[1..]);
    let _ = fields.u32();
    other(format!("the server ended it: {}", fields.text().unwrap_or_default()))
}

#[derive(Default)]
struct Channel {
    /// the server's number of it, once it is open
    theirs: Option<u32>,
    /// what the server takes, all and in a message
    window: u32,
    most: u32,
    read: VecDeque<Vec<u8>>,
    /// how far the first of them was read, what the app took since the server was told, and what the server may send
    at: usize,
    taken: u32,
    room: u32,
    reader: Option<Waker>,
    /// the server's end, and that it closed it
    ended: bool,
    closed: bool,
    /// ours, and that the app is gone
    end_sent: bool,
    close_sent: bool,
    dropped: bool,
    refused: Option<String>,
}

struct State {
    out: Out,
    /// messages that wait for a key exchange's end
    held: Vec<Vec<u8>>,
    busy: bool,
    channels: HashMap<u32, Channel>,
    next: u32,
    driver: Option<Waker>,
    writers: Vec<Waker>,
    over: Option<String>,
    heard: Instant,
    /// since when an answer is waited for that every server gives at once
    asked: Option<Instant>,
    used: Instant,
}

impl State {
    fn put(&mut self, message: &[&[u8]]) -> io::Result<()> {
        if self.busy {
            self.held.push(message.concat());
            return Ok(());
        }
        if let Some(driver) = self.driver.take() {
            driver.wake();
        }
        self.out.put(message)
    }

    /// Asks whether the server is still there.
    fn ask(&mut self) -> io::Result<()> {
        if self.asked.is_none() {
            self.asked = Some(Instant::now());
            self.put(&[&[GLOBAL], &string("keepalive@openssh.com"), &[1]])?;
        }
        Ok(())
    }

    fn wake_writers(&mut self) {
        self.writers.drain(..).for_each(Waker::wake);
    }

    fn close(&mut self, id: u32) -> io::Result<()> {
        let Some(c) = self.channels.get_mut(&id) else { return Ok(()) };
        if let (Some(theirs), false) = (c.theirs, c.close_sent) {
            c.close_sent = true;
            self.put(&[&[CLOSE], &theirs.to_be_bytes()])?;
        }
        if self.channels.get(&id).is_some_and(|c| c.dropped && (c.closed || c.refused.is_some())) {
            self.channels.remove(&id);
            self.used = Instant::now();
        }
        Ok(())
    }

    /// A message for the channels; Data's is not copied before.
    fn message(&mut self, message: &[u8]) -> io::Result<()> {
        let mut m = Fields(&message[1..]);
        match message[0] {
            DISCONNECT => return Err(parted(message)),
            GLOBAL => {
                m.string()?;
                if m.u8()? != 0 {
                    self.put(&[&[GLOBAL_FAILED]])?;
                }
                return Ok(());
            }
            OPEN => {
                m.string()?;
                let theirs = m.u32()?;
                return self.put(&[&[OPEN_FAILED], &theirs.to_be_bytes(), &1u32.to_be_bytes(), &string("no"), &string("")]);
            }
            OPENED..=REQUEST => {}
            // answers to what was asked, and what nobody has to know
            _ => return Ok(()),
        }
        let id = m.u32()?;
        // one that was dropped, its end on its way to the server
        let Some(c) = self.channels.get_mut(&id) else { return Ok(()) };
        if let Some(reader) = c.reader.take() {
            reader.wake();
        }
        match message[0] {
            OPENED => {
                (c.theirs, c.window, c.most) = (Some(m.u32()?), m.u32()?, m.u32()?.min(MESSAGE));
                if c.dropped {
                    self.close(id)?;
                }
            }
            OPEN_FAILED => {
                m.u32()?;
                c.refused = Some(m.text()?);
                self.close(id)?;
            }
            WINDOW => {
                c.window = c.window.saturating_add(m.u32()?);
                self.wake_writers();
            }
            DATA | MORE_DATA => {
                if message[0] == MORE_DATA {
                    m.u32()?;
                }
                let data = m.string()?;
                c.room = c.room.checked_sub(data.len() as u32).ok_or_else(|| other("more than the server may send"))?;
                if !c.dropped && message[0] == DATA && !data.is_empty() {
                    c.read.push_back(data.to_vec());
                }
            }
            END => c.ended = true,
            CLOSE => {
                (c.ended, c.closed) = (true, true);
                self.close(id)?;
                self.wake_writers();
            }
            REQUEST => {
                m.string()?;
                if let (Some(theirs), true) = (c.theirs, m.u8()? != 0) {
                    self.put(&[&[REQUEST_FAILED], &theirs.to_be_bytes()])?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A connection with its channels, until it is over.
struct Mux(Mutex<State>);

/// Reads and writes it.
struct Driver {
    mux: Arc<Mux>,
    io: Stream,
    read: In,
    kex: Kex,
    sending: Buffer,
    flushed: bool,
    tick: tokio::time::Interval,
}

impl Driver {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.sending.is_empty() {
                let mut s = self.mux.0.lock().unwrap();
                if !s.driver.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    s.driver = Some(cx.waker().clone());
                }
                if !s.out.data.is_empty() {
                    std::mem::swap(&mut self.sending, &mut s.out.data);
                    self.flushed = false;
                    s.wake_writers();
                }
            }
            let written = pool::drain(&mut self.io, &mut self.sending, cx)?.is_ready();
            if written && !self.flushed {
                self.flushed = Pin::new(&mut self.io).poll_flush(cx)?.is_ready();
            }
            if self.tick.poll_tick(cx).is_ready() {
                let mut s = self.mux.0.lock().unwrap();
                if s.asked.is_some_and(|at| at.elapsed() > Duration::from_secs(8)) {
                    return Poll::Ready(Err(other("the server does not answer")));
                }
                // no app on it for long, or none to come
                if s.channels.is_empty() && (s.used.elapsed() > IDLE || Arc::strong_count(&self.mux) == 1) {
                    s.over = Some("closed".into());
                    return Poll::Ready(Ok(()));
                }
                if s.heard.elapsed() > Duration::from_secs(15) {
                    s.ask()?;
                }
                continue;
            }
            match self.read.poll(&mut self.io, cx) {
                Poll::Ready(at) => {
                    let at = at?;
                    let mut s = self.mux.0.lock().unwrap();
                    (s.heard, s.asked) = (Instant::now(), None);
                    let message = self.read.data.at(at);
                    if !(KEXINIT..AUTH).contains(&message[0]) {
                        s.message(message)?;
                        continue;
                    }
                    let message = message.to_vec();
                    self.kex.message(&message, &mut s.out, &mut (&mut self.read.keys, &mut self.read.seq))?;
                    s.busy = self.kex.busy();
                    if !s.busy {
                        for held in std::mem::take(&mut s.held) {
                            s.out.put(&[&held])?;
                        }
                        s.wake_writers();
                    }
                }
                // what a message's answer put there since
                Poll::Pending if written && !self.mux.0.lock().unwrap().out.data.is_empty() => {}
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Mux {
    fn start(link: Link) -> Arc<Mux> {
        let now = Instant::now();
        let state = State { out: link.out, held: vec![], busy: false, channels: HashMap::new(), next: 0, driver: None, writers: vec![], over: None, heard: now, asked: None, used: now };
        let mux = Arc::new(Mux(Mutex::new(state)));
        let mut driver = Driver { mux: mux.clone(), io: link.io, read: link.read, kex: link.kex, sending: Buffer::default(), flushed: true, tick: tokio::time::interval(Duration::from_secs(4)) };
        tokio::spawn(async move {
            let ended = tokio::select! {
                r = std::future::poll_fn(|cx| driver.poll(cx)) => r,
                _ = crate::quic_way::woke(IDLE) => Err(other("the device slept")),
            };
            let mut s = driver.mux.0.lock().unwrap();
            s.over = Some(ended.err().map_or("closed".into(), |e| e.to_string()));
            s.wake_writers();
            for channel in s.channels.values_mut() {
                if let Some(reader) = channel.reader.take() {
                    reader.wake();
                }
            }
        });
        mux
    }

    /// A channel to `target`; None: the connection is over.
    async fn open(self: &Arc<Mux>, target: &Target) -> io::Result<Option<Connection>> {
        let (host, port) = match target {
            Target::Ip(a) => (a.ip().to_string(), a.port()),
            Target::Name(name, port) => (name.clone(), *port),
        };
        let id = {
            let mut s = self.0.lock().unwrap();
            if s.over.is_some() {
                return Ok(None);
            }
            let id = s.next;
            s.next = s.next.wrapping_add(1);
            s.channels.insert(id, Channel { room: ROOM, ..Default::default() });
            s.put(&[&[OPEN], &string("direct-tcpip"), &id.to_be_bytes(), &ROOM.to_be_bytes(), &MESSAGE.to_be_bytes(), &string(host), &u32::from(port).to_be_bytes(), &string("0.0.0.0"), &0u32.to_be_bytes()])?;
            if s.heard.elapsed() > Duration::from_secs(5) {
                s.ask()?;
            }
            id
        };
        let connection = Connection { mux: self.clone(), id };
        std::future::poll_fn(|cx| {
            let mut s = self.0.lock().unwrap();
            let over = s.over.clone();
            let c = s.channels.get_mut(&id).expect("ours");
            if let Some(why) = c.refused.as_ref().map(|why| format!("the server cannot reach it: {why}")).or(over) {
                return Poll::Ready(Err(other(why)));
            }
            if c.theirs.is_some() {
                return Poll::Ready(Ok(()));
            }
            c.reader = Some(cx.waker().clone());
            Poll::Pending
        }).await?;
        Ok(Some(connection))
    }
}

/// A channel as the app's connection.
struct Connection {
    mux: Arc<Mux>,
    id: u32,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut s = self.mux.0.lock().unwrap();
        if let Some(c) = s.channels.get_mut(&self.id) {
            c.dropped = true;
            c.read.clear();
        }
        let _ = s.close(self.id);
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        let over = s.over.clone();
        let c = s.channels.get_mut(&self.id).expect("ours");
        let Some(first) = c.read.front() else {
            if c.ended {
                return Poll::Ready(Ok(()));
            }
            if let Some(why) = over {
                return Poll::Ready(Err(other(why)));
            }
            c.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let n = buf.remaining().min(first.len() - c.at);
        buf.put_slice(&first[c.at..c.at + n]);
        c.at += n;
        if c.at == first.len() {
            c.read.pop_front();
            c.at = 0;
        }
        c.taken += n as u32;
        if c.taken >= ROOM / 2 && !c.closed && let Some(theirs) = c.theirs {
            let more = std::mem::take(&mut c.taken);
            c.room += more;
            s.put(&[&[WINDOW], &theirs.to_be_bytes(), &more.to_be_bytes()])?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.mux.0.lock().unwrap();
        if let Some(why) = &s.over {
            return Poll::Ready(Err(other(why)));
        }
        let full = s.busy || s.out.data.len() >= WAITING;
        let c = s.channels.get_mut(&self.id).expect("ours");
        let Some(theirs) = c.theirs.filter(|_| !c.closed && !c.end_sent) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = data.len().min(c.window.min(c.most) as usize);
        if n == 0 && data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if full || n == 0 {
            if !s.writers.iter().any(|w| w.will_wake(cx.waker())) {
                s.writers.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        c.window -= n as u32;
        s.put(&[&[DATA], &theirs.to_be_bytes(), &(n as u32).to_be_bytes(), &data[..n]])?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        let c = s.channels.get_mut(&self.id).expect("ours");
        if let (Some(theirs), false) = (c.theirs, c.end_sent || c.close_sent) {
            c.end_sent = true;
            s.put(&[&[END], &theirs.to_be_bytes()])?;
        }
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct Client {
    options: Options,
    mux: tokio::sync::Mutex<Option<Arc<Mux>>>,
}

impl Client {
    pub fn new(options: Options) -> Result<Client, String> {
        Self::offer(&options)?;
        Ok(Client { options, mux: Default::default() })
    }

    fn offer(o: &Options) -> Result<Offer, String> {
        // the kinds of the keys the config knows the server by
        let known: Vec<String> = o.host_keys.iter().filter_map(|k| Fields(k).text().ok()).collect();
        let keys: Vec<_> = HOST_KEYS.iter().filter(|(_, kind)| known.is_empty() || known.iter().any(|k| k == kind)).map(|(name, _)| *name).collect();
        Ok(Offer { kex: offered(&o.kex, &KEX, "key exchange")?, keys: offered(&o.host_key_algorithms, &keys, "host key")?, ciphers: offered(&o.ciphers, &CIPHERS, "cipher")?, macs: offered(&o.macs, &MACS, "MAC")? })
    }

    async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<Opening> {
        let mut request = Buffer::default();
        let target = if udp {
            let (to, head) = over_tcp(target)?;
            request.put(&head);
            to
        } else {
            target.clone()
        };
        loop {
            let mux = {
                let mut kept = self.mux.lock().await;
                match kept.as_ref().filter(|m| m.0.lock().unwrap().over.is_none()) {
                    Some(mux) => mux.clone(),
                    None => {
                        let made = async { Link::new(outbound.open().await?, &self.options, Self::offer(&self.options).map_err(other)?).await };
                        let link = tokio::time::timeout(HANDSHAKE, made).await.map_err(|_| other("the server did not answer"))??;
                        kept.insert(Mux::start(link)).clone()
                    }
                }
            };
            if let Some(connection) = mux.open(&target).await? {
                return Ok((Box::new(connection), request));
            }
        }
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "SSH"
    }
    fn datagram(&self) -> usize {
        if self.options.udp { 15000 } else { 0 }
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packets_of_every_cipher() {
        for (cipher, mac) in CIPHERS.iter().flat_map(|c| MACS.iter().map(move |m| (*c, *m))).filter(|(c, m)| c.ends_with("-ctr") || *m == MACS[0]) {
            let derive = |of: u8, length: usize| (0..length).map(|i| i as u8 ^ of.wrapping_mul(77)).collect::<Vec<u8>>();
            let mut out = Out { data: Buffer::default(), keys: Keys::new(cipher, mac, Mode::Encrypt, derive).unwrap(), seq: u32::MAX - 1 };
            let sent: Vec<Vec<u8>> = [1, 15, 16, 17, 300, 32_777].map(|n| vec![n as u8; n]).into();
            sent.iter().for_each(|m| out.put(&[&m[..1], &m[1..]]).unwrap());
            let sealed = out.data.bytes().to_vec();
            for changed in [false, true] {
                let mut sealed = sealed.clone();
                // in the second packet
                sealed[40] ^= u8::from(changed);
                let (near, mut far) = tokio::io::duplex(777);
                tokio::spawn(async move { tokio::io::AsyncWriteExt::write_all(&mut far, &sealed).await });
                let mut io: Stream = Box::new(near);
                let mut read = In { data: Buffer::default(), keys: Keys::new(cipher, mac, Mode::Decrypt, derive).unwrap(), seq: u32::MAX - 1, length: None };
                let mut got = vec![];
                let end = loop {
                    match std::future::poll_fn(|cx| read.poll(&mut io, cx)).await {
                        Ok(at) => got.push(read.data.at(at).to_vec()),
                        Err(e) => break e.to_string(),
                    }
                };
                if changed {
                    assert!(got.len() <= 1 && !end.contains("closed"), "{cipher} {mac}: {} {end}", got.len());
                } else {
                    assert!(got == sent && end.contains("closed"), "{cipher} {mac}: {} {end}", got.len());
                }
            }
        }
    }
}
