//! Shadowsocks' client: the AEAD ciphers (SIP004) and the 2022 edition (SIP022, with a chain of keys, SIP023), over TCP or
//! one of its plugins (crate::sip003), and UDP.

use crate::framing::{Codec, Flow, Framed, Packets, over_tcp};
use crate::noise::{Range as Numbers, random_bytes};
use crate::pool::Buffer;
use crate::relay::{Opening, Protocol, Target};
use crate::sip003::Plugin;
use crate::trojan::address;
use crate::v2ray::Outbound;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use btls::symm::{Cipher, decrypt_aead, encrypt_aead};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::AeadInPlace;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

const TAG: usize = 16;
/// A chunk's data at most
const CHUNK: usize = 0x3fff;
/// A UDP answer's age at most, of the 2022 edition
const OLD: u64 = 30;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Shadowsocks: {e}"))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Aes128,
    Aes192,
    Aes256,
    Chacha,
    XChacha,
}

/// A cipher with its key.
enum Key {
    Ring(LessSafeKey),
    Aes192(Vec<u8>),
    XChacha(XChaCha20Poly1305),
}

impl Kind {
    fn key_size(self) -> usize {
        match self {
            Kind::Aes128 => 16,
            Kind::Aes192 => 24,
            _ => 32,
        }
    }

    fn key(self, key: &[u8]) -> Key {
        let ring = |of| Key::Ring(LessSafeKey::new(UnboundKey::new(of, key).expect("the cipher's key length")));
        match self {
            Kind::Aes128 => ring(&aead::AES_128_GCM),
            Kind::Aes256 => ring(&aead::AES_256_GCM),
            Kind::Chacha => ring(&aead::CHACHA20_POLY1305),
            Kind::Aes192 => Key::Aes192(key.to_vec()),
            Kind::XChacha => Key::XChacha(chacha20poly1305::KeyInit::new(key.into())),
        }
    }
}

impl Key {
    /// `data` sealed at the end of `out`.
    fn seal(&self, nonce: &[u8], data: &[&[u8]], out: &mut Buffer) {
        let start = out.len();
        data.iter().for_each(|d| out.put(d));
        let sealed = &mut out.bytes_mut()[start..];
        let mut tag = [0; TAG];
        match self {
            Key::Ring(key) => tag.copy_from_slice(key.seal_in_place_separate_tag(Nonce::try_assume_unique_for_key(&nonce[..12]).expect("12 bytes"), Aad::empty(), sealed).expect("a short chunk").as_ref()),
            Key::XChacha(key) => tag.copy_from_slice(&key.encrypt_in_place_detached(nonce.into(), b"", sealed).expect("a short chunk")),
            Key::Aes192(key) => {
                let done = encrypt_aead(Cipher::aes_192_gcm(), key, Some(&nonce[..12]), &[], sealed, &mut tag).expect("AES-192-GCM");
                sealed.copy_from_slice(&done);
            }
        }
        out.put(&tag);
    }

    /// `data` opened in place: its length without the tag.
    fn open(&self, nonce: &[u8], data: &mut [u8]) -> io::Result<usize> {
        let bad = || other("bytes that do not open (wrong password or cipher?)");
        let size = data.len().checked_sub(TAG).ok_or_else(bad)?;
        match self {
            Key::Ring(key) => drop(key.open_in_place(Nonce::try_assume_unique_for_key(&nonce[..12]).expect("12 bytes"), Aad::empty(), data).map_err(|_| bad())?),
            Key::XChacha(key) => {
                let (data, tag) = data.split_at_mut(size);
                key.decrypt_in_place_detached(nonce.into(), b"", data, (&*tag).into()).map_err(|_| bad())?;
            }
            Key::Aes192(key) => {
                let done = decrypt_aead(Cipher::aes_192_gcm(), key, Some(&nonce[..12]), &[], &data[..size], &data[size..]).map_err(|_| bad())?;
                data[..size].copy_from_slice(&done);
            }
        }
        Ok(size)
    }
}

/// A way's key with its count.
struct Counted {
    key: Key,
    count: [u8; 24],
}

impl Counted {
    /// The next nonce: a little-endian count.
    fn seal(&mut self, data: &[&[u8]], out: &mut Buffer) {
        self.key.seal(&self.count, data, out);
        self.step();
    }
    fn open(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let size = self.key.open(&self.count, data)?;
        self.step();
        Ok(size)
    }
    fn step(&mut self) {
        for byte in &mut self.count {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return;
            }
        }
    }
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// AES with no mode: a block by itself.
enum Block {
    Aes128(aes::Aes128),
    Aes256(aes::Aes256),
}

impl Block {
    fn new(key: &[u8]) -> Block {
        if key.len() == 16 { Block::Aes128(aes::Aes128::new(key.into())) } else { Block::Aes256(aes::Aes256::new(key.into())) }
    }
    fn encrypt(&self, block: &mut [u8]) {
        match self {
            Block::Aes128(b) => b.encrypt_block(block.into()),
            Block::Aes256(b) => b.encrypt_block(block.into()),
        }
    }
    fn decrypt(&self, block: &mut [u8]) {
        match self {
            Block::Aes128(b) => b.decrypt_block(block.into()),
            Block::Aes256(b) => b.decrypt_block(block.into()),
        }
    }
}

/// A server's cipher and key.
#[derive(Clone)]
pub(crate) struct Method {
    /// None: the bytes as they are
    kind: Option<Kind>,
    /// the 2022 edition
    new: bool,
    key: Vec<u8>,
    /// the 2022 edition's keys before the user's own, the outermost first
    before: Vec<Vec<u8>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Method {
    pub fn new(name: &str, password: &str) -> Result<Method, String> {
        let kind = match name.to_ascii_lowercase().as_str() {
            "none" | "plain" => return Ok(Method { kind: None, new: false, key: vec![], before: vec![] }),
            "aes-128-gcm" | "aead_aes_128_gcm" | "2022-blake3-aes-128-gcm" => Kind::Aes128,
            "aes-192-gcm" | "aead_aes_192_gcm" => Kind::Aes192,
            "aes-256-gcm" | "aead_aes_256_gcm" | "2022-blake3-aes-256-gcm" => Kind::Aes256,
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" | "2022-blake3-chacha20-poly1305" => Kind::Chacha,
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Kind::XChacha,
            other => return Err(format!("Shadowsocks with the cipher {other}")),
        };
        if name.to_ascii_lowercase().starts_with("2022-") {
            use base64::Engine;
            let key = |text: &str| {
                let text = text.trim().trim_end_matches('=').replace('-', "+").replace('_', "/");
                base64::engine::general_purpose::STANDARD_NO_PAD.decode(text).ok().filter(|k| k.len() == kind.key_size()).ok_or(format!("Shadowsocks: {name} needs a key of {} bytes in base64", kind.key_size()))
            };
            let mut keys = password.split(':').map(key).collect::<Result<Vec<_>, _>>()?;
            let own = keys.pop().ok_or("Shadowsocks without a key")?;
            if !keys.is_empty() && kind == Kind::Chacha {
                return Err("Shadowsocks: a chain of keys is for AES".into());
            }
            return Ok(Method { kind: Some(kind), new: true, key: own, before: keys });
        }
        // OpenSSL's EVP_BytesToKey with MD5
        let (mut key, mut last) = (Vec::new(), Vec::new());
        while key.len() < kind.key_size() {
            last = btls::hash::hash(btls::hash::MessageDigest::md5(), &[&last[..], password.as_bytes()].concat()).map_err(|e| e.to_string())?.to_vec();
            key.extend_from_slice(&last);
        }
        key.truncate(kind.key_size());
        Ok(Method { kind: Some(kind), new: false, key, before: vec![] })
    }

    /// The key of the bytes after `salt`.
    fn session(&self, kind: Kind, salt: &[u8]) -> Key {
        if self.new {
            let key = crate::blake3::derive_key(b"shadowsocks 2022 session subkey", &[&self.key[..], salt].concat());
            return kind.key(&key[..kind.key_size()]);
        }
        let mut key = vec![0; kind.key_size()];
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(&self.key);
        secret.expand(&[b"ss-subkey"], Length(key.len())).and_then(|k| k.fill(&mut key)).expect("a short key");
        kind.key(&key)
    }

    /// Who the user is, to each server on the way: the next key's hash, under this one's.
    fn identities(&self) -> impl Iterator<Item = (&Vec<u8>, [u8; 16])> {
        let next = self.before.iter().skip(1).chain([&self.key]);
        self.before.iter().zip(next).map(|(key, next)| (key, crate::blake3::digest(next)[..16].try_into().expect("16 bytes")))
    }
}

/// A TCP connection's chunks.
struct Chunks {
    method: Method,
    kind: Kind,
    /// where the connection is for, until it is asked
    ask: Option<Vec<u8>>,
    salt: Vec<u8>,
    write: Option<Counted>,
    read: Option<Counted>,
    /// the size of the data whose length was read
    data: Option<usize>,
}

impl Chunks {
    /// The request, with the first of the app's bytes: how many.
    fn ask(&mut self, data: &[u8], out: &mut Buffer) -> usize {
        let Some(address) = self.ask.take() else { return 0 };
        self.salt = random_bytes(self.kind.key_size());
        out.put(&self.salt);
        let mut write = Counted { key: self.method.session(self.kind, &self.salt), count: [0; 24] };
        let taken;
        if self.method.new {
            for (key, mut who) in self.method.identities() {
                let sub = crate::blake3::derive_key(b"shadowsocks 2022 identity subkey", &[&key[..], &self.salt].concat());
                Block::new(&sub[..key.len()]).encrypt(&mut who);
                out.put(&who);
            }
            taken = data.len().min(CHUNK);
            let padding = if taken == 0 { random_bytes(Numbers { from: 1, to: 900 }.rand() as usize) } else { vec![] };
            let size = (address.len() + 2 + padding.len() + taken) as u16;
            write.seal(&[&[0], &now().to_be_bytes(), &size.to_be_bytes()], out);
            write.seal(&[&address, &(padding.len() as u16).to_be_bytes(), &padding, &data[..taken]], out);
        } else {
            taken = data.len().min(CHUNK - address.len());
            write.seal(&[&((address.len() + taken) as u16).to_be_bytes()], out);
            write.seal(&[&address, &data[..taken]], out);
        }
        self.write = Some(write);
        taken
    }

    /// What comes before the data's own chunk: the salt, its header's of the 2022 edition, and a chunk's length.
    fn head(&self) -> (usize, usize) {
        let first = self.read.is_none();
        let header = if first && self.method.new { 1 + 8 + self.salt.len() } else { 0 };
        (if first { self.salt.len() } else { 0 }, header + 2 + TAG)
    }
}

impl Codec for Chunks {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        if self.ask.is_some() {
            return Ok(self.ask(data, out));
        }
        let write = self.write.as_mut().expect("made with the request");
        let data = &data[..data.len().min(CHUNK)];
        write.seal(&[&(data.len() as u16).to_be_bytes()], out);
        write.seal(&[data], out);
        Ok(data.len())
    }

    fn greet(&mut self, out: &mut Buffer) -> io::Result<()> {
        self.ask(&[], out);
        Ok(())
    }

    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        let (salt, head) = self.head();
        if there.len() < salt + head {
            return Ok(None);
        }
        if self.read.is_none() {
            self.read = Some(Counted { key: self.method.session(self.kind, &there[..salt]), count: [0; 24] });
        }
        let first = salt > 0;
        let read = self.read.as_mut().expect("made above");
        let header = &mut there[salt..salt + head];
        let size = read.open(header)?;
        let header = &header[..size];
        if first && self.method.new && (header[0] != 1 || header[9..9 + self.salt.len()] != self.salt) {
            return Err(other("an answer to another request"));
        }
        let size = usize::from(u16::from_be_bytes([header[size - 2], header[size - 1]]));
        self.data = Some(salt + head);
        Ok(Some(salt + head + size + TAG))
    }

    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        let at = self.data.take().expect("its length was read");
        let size = self.read.as_mut().expect("as was the salt").open(&mut frame[at..])?;
        Ok(at..at + size)
    }
}

/// `io` with the 2017 edition's ChaCha20 over it, and no address before the bytes: Psiphon's servers are where they go.
pub(crate) fn bare<S>(io: S, password: &str) -> Result<Framed<S, impl Codec + use<S>>, String> {
    let method = Method::new("chacha20-ietf-poly1305", password)?;
    Ok(Framed::new(io, Chunks { method, kind: Kind::Chacha, ask: Some(vec![]), salt: vec![0; 32], write: None, read: None, data: None }))
}

/// UDP: a packet a datagram.
struct Datagrams {
    socket: UdpSocket,
    method: Method,
    to: Vec<u8>,
    /// the 2022 edition's session and the packet's number, and the server's session with its key
    session: [u8; 8],
    packet: u64,
    server: Option<([u8; 8], Key)>,
}

/// Where the data is after a SOCKS address.
fn after_address(b: &[u8]) -> Option<usize> {
    let size = match b {
        [1, ..] => 1 + 4 + 2,
        [4, ..] => 1 + 16 + 2,
        [3, n, ..] => 2 + usize::from(*n) + 2,
        _ => return None,
    };
    (b.len() >= size).then_some(size)
}

impl Datagrams {
    fn pack(&mut self, data: &[u8]) -> Vec<u8> {
        let Some(kind) = self.method.kind else { return [&self.to[..], data].concat() };
        let mut out = Buffer::default();
        if !self.method.new {
            let salt = random_bytes(kind.key_size());
            out.put(&salt);
            self.method.session(kind, &salt).seal(&[0; 24], &[&self.to, data], &mut out);
            return out.bytes().to_vec();
        }
        let mut head = [0; 16];
        head[..8].copy_from_slice(&self.session);
        head[8..].copy_from_slice(&self.packet.to_be_bytes());
        self.packet += 1;
        // no padding
        let main = [&[0][..], &now().to_be_bytes(), &[0, 0], &self.to].concat();
        if kind == Kind::Chacha {
            let nonce = random_bytes(24);
            out.put(&nonce);
            Kind::XChacha.key(&self.method.key).seal(&nonce, &[&head, &main, data], &mut out);
            return out.bytes().to_vec();
        }
        let mut sealed = head;
        Block::new(self.method.before.first().unwrap_or(&self.method.key)).encrypt(&mut sealed);
        out.put(&sealed);
        for (key, mut who) in self.method.identities() {
            who.iter_mut().zip(&head).for_each(|(a, b)| *a ^= b);
            Block::new(key).encrypt(&mut who);
            out.put(&who);
        }
        self.method.session(kind, &self.session).seal(&head[4..], &[&main, data], &mut out);
        out.bytes().to_vec()
    }

    /// The data of a packet of the server's to this flow.
    fn unpack(&mut self, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        let Some(kind) = self.method.kind else { return Some(packet.split_off(after_address(&packet)?)) };
        if !self.method.new {
            if packet.len() < kind.key_size() {
                return None;
            }
            let mut data = packet.split_off(kind.key_size());
            let size = self.method.session(kind, &packet).open(&[0; 24], &mut data).ok()?;
            data.truncate(size);
            return Some(data.split_off(after_address(&data)?));
        }
        let mut data;
        let main = if kind == Kind::Chacha {
            if packet.len() < 24 {
                return None;
            }
            data = packet.split_off(24);
            let size = Kind::XChacha.key(&self.method.key).open(&packet, &mut data).ok()?;
            data.truncate(size);
            data.get(16..)?
        } else {
            if packet.len() < 16 {
                return None;
            }
            data = packet.split_off(16);
            Block::new(&self.method.key).decrypt(&mut packet);
            let session: [u8; 8] = packet[..8].try_into().ok()?;
            if self.server.as_ref().is_none_or(|s| s.0 != session) {
                self.server = Some((session, self.method.session(kind, &session)));
            }
            let size = self.server.as_ref()?.1.open(&packet[4..], &mut data).ok()?;
            data.truncate(size);
            &data[..]
        };
        // the server's, the time, whose session it answers, and the padding
        let (time, rest) = (u64::from_be_bytes(main.get(1..9)?.try_into().ok()?), main.get(9..)?);
        if main[0] != 1 || time.abs_diff(now()) > OLD || rest.get(..8)? != self.session {
            return None;
        }
        let rest = rest.get(10 + usize::from(u16::from_be_bytes([rest[8], *rest.get(9)?]))..)?;
        Some(rest[after_address(rest)?..].to_vec())
    }
}

impl Flow for Datagrams {
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<()>> {
        ready!(self.socket.poll_send_ready(cx))?;
        let packet = self.pack(datagram);
        // one that finds no room is lost
        let _ = self.socket.try_send(&packet);
        Poll::Ready(Ok(()))
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            // a flow that waits holds no memory
            ready!(self.socket.poll_recv_ready(cx))?;
            let mut packet = vec![0; 65536];
            match self.socket.try_recv(&mut packet) {
                Ok(n) => packet.truncate(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
            if let Some(data) = self.unpack(packet) {
                return Poll::Ready(Ok(Some(data)));
            }
        }
    }
}

pub(crate) struct Client {
    pub method: Method,
    pub plugin: Plugin,
    /// UDP goes over a connection of sing-box's kind
    pub over_tcp: bool,
}

impl Client {
    async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<Opening> {
        let mut request = Buffer::default();
        if udp && !self.over_tcp {
            let server = *outbound.addresses.first().ok_or_else(|| other("the server has no address"))?;
            let (socket, peer): (_, SocketAddr) = outbound.datagrams(server)?;
            socket.connect(peer).await?;
            let session = random_bytes(8).try_into().expect("8 bytes");
            let flow = Datagrams { socket, method: self.method.clone(), to: address(target)?, session, packet: 0, server: None };
            return Ok((Box::new(Packets::new(flow)), request));
        }
        let io = self.plugin.connect(outbound).await?;
        let (target, head) = if udp { over_tcp(target)? } else { (target.clone(), vec![]) };
        let to = address(&target)?;
        let Some(kind) = self.method.kind else {
            request.put(&to);
            request.put(&head);
            return Ok((io, request));
        };
        request.put(&head);
        let chunks = Chunks { method: self.method.clone(), kind, ask: Some(to), salt: vec![0; kind.key_size()], write: None, read: None, data: None };
        Ok((Box::new(Framed::new(io, chunks)), request))
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "Shadowsocks"
    }
    fn datagram(&self) -> usize {
        15000
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_of_passwords() {
        // python3: hashlib.md5(b"foobar").digest() and md5 of that and the password again
        let m = Method::new("aes-256-gcm", "foobar").unwrap();
        assert_eq!(m.key.iter().map(|b| format!("{b:02x}")).collect::<String>(), "3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf");
        assert_eq!(Method::new("aes-128-gcm", "foobar").unwrap().key.len(), 16);
        let key = "AAAAAAAAAAAAAAAAAAAAAA==";
        assert_eq!(Method::new("2022-blake3-aes-128-gcm", &format!("{key}:{key}")).unwrap().before.len(), 1);
        for (method, password) in [("2022-blake3-aes-256-gcm", key), ("2022-blake3-aes-128-gcm", "not base64!"), ("rc4-md5", "x")] {
            assert!(Method::new(method, password).is_err(), "{method}");
        }
    }
}
