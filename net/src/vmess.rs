//! VMess's client as sing-vmess makes it (hiddify-sing-box replace/sing-vmess): the AEAD header (no
//! alterId), then chunks in AES-128-GCM or ChaCha20-Poly1305, their length masked (SHAKE128) or sealed
//! (authenticated_length), or none's bytes as they are. TCP and plain UDP (command 2, a datagram a
//! chunk) over any stream: TCP, TLS, WebSocket or gRPC (crate::v2ray).

use crate::tun::UdpFlow;
use btls::hash::MessageDigest;
use btls::symm::{Cipher, Crypter, Mode};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

const TAG: usize = 16;
/// sing-vmess's WriteChunkSize: its reader takes chunks up to 16 KiB
const CHUNK: usize = 15000;
/// An app's bytes sent at once at most: more chunks to a write for a connection that is busy
const SEND: usize = 4 * CHUNK;
/// What a connection's reads take at once: at first, and once it is busy (the longest chunk fits)
const READ_FIRST: usize = 16 << 10;
const READ: usize = 68 << 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Security {
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

/// Where a connection goes: an address, or a name the server looks up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

#[derive(Clone)]
pub struct Client {
    key: [u8; 16],
    security: Security,
    /// authenticated_length: the chunks' length sealed, not masked
    sealed_length: bool,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = btls::hash::Hasher::new(MessageDigest::md5()).expect("md5");
    for p in parts {
        h.update(p).expect("md5");
    }
    h.finish().expect("md5")[..16].try_into().unwrap()
}

/// HMAC whose hash is the HMAC of the keys before it, SHA-256 at the bottom (sing-vmess's hMacCreator).
fn nested_hmac(keys: &[&[u8]], message: &[u8]) -> [u8; 32] {
    let Some((key, inner_keys)) = keys.split_last() else {
        return ring::digest::digest(&ring::digest::SHA256, message).as_ref().try_into().unwrap();
    };
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&nested_hmac(inner_keys, key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |x: u8| block.iter().map(|b| b ^ x).collect::<Vec<u8>>();
    let mut inner = pad(0x36);
    inner.extend_from_slice(message);
    let mut outer = pad(0x5c);
    outer.extend_from_slice(&nested_hmac(inner_keys, &inner));
    nested_hmac(inner_keys, &outer)
}

/// sing-vmess's KDF(key, salt, path...)
fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = vec![b"VMess AEAD KDF", salt.as_bytes()];
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

fn gcm(key: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key).expect("a 16-byte key"))
}

fn seal(cipher: &LessSafeKey, nonce: &[u8], aad: &[u8], data: &mut Vec<u8>) {
    let nonce = Nonce::try_assume_unique_for_key(&nonce[..12]).expect("12 bytes");
    cipher.seal_in_place_append_tag(nonce, Aad::from(aad), data).expect("seal");
}

fn open<'a>(cipher: &LessSafeKey, nonce: &[u8], aad: &[u8], data: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
    let nonce = Nonce::try_assume_unique_for_key(&nonce[..12]).expect("12 bytes");
    cipher.open_in_place(nonce, Aad::from(aad), data).map_err(|_| other("vmess: a chunk that does not open (wrong UUID or security?)"))
}

/// SHAKE128 of a nonce, two bytes at a time: the masks of the chunks' lengths (FIPS 202).
struct Shake {
    state: [u64; 25],
    at: usize,
}

const RATE: usize = 168;

impl Shake {
    fn new(seed: &[u8; 16]) -> Shake {
        let mut state = [0u64; 25];
        state[0] = u64::from_le_bytes(seed[..8].try_into().unwrap());
        state[1] = u64::from_le_bytes(seed[8..].try_into().unwrap());
        state[2] = 0x1f;
        state[RATE / 8 - 1] ^= 1 << 63;
        keccak(&mut state);
        Shake { state, at: 0 }
    }

    fn next(&mut self) -> u16 {
        if self.at == RATE {
            keccak(&mut self.state);
            self.at = 0;
        }
        let lane = self.state[self.at / 8].to_le_bytes();
        let mask = u16::from_be_bytes([lane[self.at % 8], lane[self.at % 8 + 1]]);
        self.at += 2;
        mask
    }
}

/// Keccak-f[1600]
fn keccak(a: &mut [u64; 25]) {
    const ROTATE: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const LANE: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
    let mut lfsr = 1u8;
    for _ in 0..24 {
        let c: [u64; 5] = std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        for (i, lane) in a.iter_mut().enumerate() {
            *lane ^= c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
        }
        let mut last = a[1];
        for (&lane, &by) in LANE.iter().zip(&ROTATE) {
            last = std::mem::replace(&mut a[lane], last.rotate_left(by));
        }
        for row in a.chunks_exact_mut(5) {
            let r: [u64; 5] = std::array::from_fn(|x| row[x]);
            for x in 0..5 {
                row[x] = r[x] ^ (!r[(x + 1) % 5] & r[(x + 2) % 5]);
            }
        }
        // the round's constant, from its LFSR
        for j in 0..7 {
            if lfsr & 1 == 1 {
                a[0] ^= 1 << ((1u32 << j) - 1);
            }
            lfsr = (lfsr << 1) ^ if lfsr & 0x80 == 0 { 0 } else { 0x71 };
        }
    }
}

/// A cipher with a counter in its nonce's first two bytes.
struct Counted {
    cipher: LessSafeKey,
    nonce: [u8; 12],
    count: u16,
}

impl Counted {
    fn new(cipher: LessSafeKey, nonce: &[u8; 16]) -> Counted {
        Counted { cipher, nonce: nonce[..12].try_into().unwrap(), count: 0 }
    }

    fn next(&mut self) -> [u8; 12] {
        self.nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        self.nonce
    }
}

/// How a chunk says its length.
enum Length {
    /// no chunks: the bytes as they are
    Raw,
    Plain,
    Masked(Box<Shake>),
    Sealed(Counted),
}

/// One way of a connection: its chunks' lengths and cipher.
struct Body {
    length: Length,
    cipher: Option<Counted>,
}

/// What a connection's ciphers are made of: the request's key and nonce, and its options.
#[derive(Clone, Copy)]
struct Keys {
    key: [u8; 16],
    nonce: [u8; 16],
    security: Security,
    sealed_length: bool,
    udp: bool,
}

impl Keys {
    /// The header's option byte (sing-vmess dialRaw).
    fn option(&self) -> u8 {
        match self.security {
            Security::None => u8::from(self.udp),
            _ => 0x01 | 0x04 | if self.sealed_length { 0x10 } else { 0 },
        }
    }

    /// The key and nonce of the server's way.
    fn response(&self) -> ([u8; 16], [u8; 16]) {
        let half = |x: &[u8]| -> [u8; 16] { ring::digest::digest(&ring::digest::SHA256, x).as_ref()[..16].try_into().unwrap() };
        (half(&self.key), half(&self.nonce))
    }

    /// The body under `key` and `nonce`; a sealed length is under the request's either way.
    fn body(&self, key: &[u8; 16], nonce: &[u8; 16]) -> Body {
        let aead = |key: &[u8]| match self.security {
            Security::Chacha20Poly1305 => {
                let first = md5(&[key]);
                let second = md5(&[&first]);
                LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, &[first, second].concat()).expect("a 32-byte key"))
            }
            _ => gcm(key),
        };
        if self.security == Security::None {
            return Body { length: if self.udp { Length::Plain } else { Length::Raw }, cipher: None };
        }
        let length = if self.sealed_length {
            Length::Sealed(Counted::new(aead(&kdf(&self.key, "auth_len", &[])[..16]), &self.nonce))
        } else {
            Length::Masked(Box::new(Shake::new(nonce)))
        };
        Body { length, cipher: Some(Counted::new(aead(key), nonce)) }
    }
}

impl Body {
    /// `data` as it goes on the wire, added to `out`; empty data is the end (v2ray reads an empty
    /// chunk as it).
    fn chunk(&mut self, data: &[u8], out: &mut Vec<u8>) {
        if data.is_empty() && self.cipher.is_none() {
            return;
        }
        let size = (data.len() + if self.cipher.is_some() { TAG } else { 0 }) as u16;
        match &mut self.length {
            Length::Raw => {}
            Length::Plain => out.extend(size.to_be_bytes()),
            Length::Masked(shake) => out.extend((size ^ shake.next()).to_be_bytes()),
            Length::Sealed(c) => {
                let mut length = (size - TAG as u16).to_be_bytes();
                let nonce = Nonce::assume_unique_for_key(c.next());
                let tag = c.cipher.seal_in_place_separate_tag(nonce, Aad::empty(), &mut length).expect("seal");
                out.extend(length);
                out.extend(tag.as_ref());
            }
        }
        let start = out.len();
        out.extend_from_slice(data);
        if let Some(c) = &mut self.cipher {
            let nonce = Nonce::assume_unique_for_key(c.next());
            let tag = c.cipher.seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[start..]).expect("seal");
            out.extend(tag.as_ref());
        }
    }

    /// How many bytes before a chunk's data say its length.
    fn prefix(&self) -> usize {
        match self.length {
            Length::Raw => 0,
            Length::Plain | Length::Masked(_) => 2,
            Length::Sealed(_) => 2 + TAG,
        }
    }

    /// A chunk's size on the wire after its prefix, its tag with it.
    fn size(&mut self, prefix: &mut [u8]) -> io::Result<usize> {
        if let Length::Sealed(c) = &mut self.length {
            let nonce = c.next();
            let length = open(&c.cipher, &nonce, &[], prefix)?;
            return Ok(usize::from(u16::from_be_bytes([length[0], length[1]])) + TAG);
        }
        let mask = if let Length::Masked(shake) = &mut self.length { shake.next() } else { 0 };
        Ok(usize::from(u16::from_be_bytes([prefix[0], prefix[1]]) ^ mask))
    }

    /// Opens a whole chunk in place: its data's length, at its start.
    fn open(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        let Some(c) = &mut self.cipher else { return Ok(chunk.len()) };
        let nonce = c.next();
        Ok(open(&c.cipher, &nonce, &[], chunk)?.len())
    }
}

/// A connection's way out, its request written.
pub struct Sender<W> {
    upstream: W,
    body: Body,
    out: Vec<u8>,
}

/// Its way back: the server's header is read with the first chunk.
pub struct Receiver<R> {
    upstream: R,
    keys: Keys,
    body: Option<Body>,
    /// what was read and not taken yet is at start..end; the chunks are opened in it
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// the size of the part (the server's header, or a chunk) whose length is known
    part: Option<usize>,
    /// the stream's end, and the empty chunk's
    eof: bool,
    over: bool,
    /// an error that came after bytes: told once they are taken
    failed: Option<io::Error>,
}

impl Client {
    /// A client for the user's `uuid` with sing-box's security names (auto: AES-128-GCM on this CPU, or
    /// none under TLS, which seals it all already) and authenticated_length.
    pub fn new(uuid: &str, security: &str, sealed_length: bool, tls: bool) -> Result<Client, String> {
        let id = parse_uuid(uuid).ok_or("vmess: a user ID that is not a UUID")?;
        let security = match security {
            "" | "auto" if tls => Security::None,
            "" | "auto" if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) => Security::Aes128Gcm,
            "" | "auto" | "chacha20-poly1305" => Security::Chacha20Poly1305,
            "aes-128-gcm" => Security::Aes128Gcm,
            "none" | "zero" => Security::None,
            other => return Err(format!("vmess: the security {other}")),
        };
        Ok(Client { key: md5(&[&id, b"c48619fe-8f02-49e0-b9e9-edf763e17e21"]), security, sealed_length })
    }

    /// Writes the request for `target` (UDP: plain, a datagram a chunk) on `upstream`.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, mut upstream: S, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<S>>, Receiver<ReadHalf<S>>)> {
        let mut random = [0u8; 16 + 16 + 1 + 1 + 4 + 8 + 15];
        getrandom::fill(&mut random).map_err(other)?;
        let request_nonce: [u8; 16] = random[..16].try_into().unwrap();
        let request_key: [u8; 16] = random[16..32].try_into().unwrap();
        let (response_byte, padding) = (random[32], usize::from(random[33] % 16));
        let keys = Keys { key: request_key, nonce: request_nonce, security: self.security, sealed_length: self.sealed_length, udp };
        let mut header = vec![1u8];
        header.extend(request_nonce);
        header.extend(request_key);
        header.push(response_byte);
        header.push(keys.option());
        header.push(((padding as u8) << 4) | match self.security {
            Security::Aes128Gcm => 3,
            Security::Chacha20Poly1305 => 4,
            Security::None => 5,
        });
        header.push(0);
        header.push(if udp { 2 } else { 1 });
        address(&mut header, target)?;
        header.extend_from_slice(&random[38..38 + padding]);
        header.extend(fnv1a(&header).to_be_bytes());
        // the AEAD header: auth ID, its length sealed, the nonce, the header sealed
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(other)?.as_secs();
        let mut id = now.to_be_bytes().to_vec();
        id.extend_from_slice(&random[34..38]);
        id.extend(crc32fast::hash(&id).to_be_bytes());
        let mut ecb = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, &kdf(&self.key, "AES Auth ID Encryption", &[])[..16], None).map_err(other)?;
        ecb.pad(false);
        let mut auth = vec![0u8; 32];
        let n = ecb.update(&id, &mut auth).map_err(other)?;
        auth.truncate(n);
        let connection_nonce = &random[38 + 15 - 8..38 + 15];
        let mut length = (header.len() as u16).to_be_bytes().to_vec();
        let at = |salt: &str| kdf(&self.key, salt, &[&auth, connection_nonce]);
        seal(&gcm(&at("VMess Header AEAD Key_Length")[..16]), &at("VMess Header AEAD Nonce_Length"), &auth, &mut length);
        seal(&gcm(&at("VMess Header AEAD Key")[..16]), &at("VMess Header AEAD Nonce"), &auth, &mut header);
        let mut request = auth;
        request.extend(length);
        request.extend_from_slice(connection_nonce);
        request.extend(header);
        upstream.write_all(&request).await?;
        upstream.flush().await?;
        let (read, write) = tokio::io::split(upstream);
        let body = keys.body(&request_key, &request_nonce);
        Ok((Sender { upstream: write, body, out: Vec::new() }, Receiver::new(read, keys)))
    }
}

impl<W: AsyncWrite + Unpin> Sender<W> {
    /// Sends `data` as chunks (UDP: one datagram, one chunk); empty is the end.
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if matches!(self.body.length, Length::Raw) {
            self.upstream.write_all(data).await?;
            return self.upstream.flush().await;
        }
        self.out.clear();
        if data.is_empty() {
            self.body.chunk(data, &mut self.out);
        }
        for part in data.chunks(CHUNK) {
            self.body.chunk(part, &mut self.out);
        }
        self.upstream.write_all(&self.out).await?;
        self.upstream.flush().await
    }
}

impl<R: AsyncRead + Unpin> Receiver<R> {
    fn new(upstream: R, keys: Keys) -> Receiver<R> {
        Receiver { upstream, keys, body: None, buf: vec![0; READ_FIRST], start: 0, end: 0, part: None, eof: false, over: false, failed: None }
    }

    /// The next chunk from the server (UDP: a datagram); empty at its end.
    pub async fn receive(&mut self) -> io::Result<&[u8]> {
        loop {
            if let Some(chunk) = self.chunk()? {
                return Ok(&self.buf[chunk]);
            }
            if self.ended()? {
                return Ok(&[]);
            }
            self.fill().await?;
        }
    }

    /// Every chunk that is there, waiting for one at least; none at the server's end.
    async fn receive_all(&mut self) -> io::Result<Vec<IoSlice<'_>>> {
        let mut chunks: Vec<Range<usize>> = Vec::new();
        while !self.over {
            while let Some(chunk) = self.chunk()? {
                if chunk.is_empty() {
                    self.over = true;
                    break;
                }
                chunks.push(chunk);
            }
            if !chunks.is_empty() || self.over || self.ended()? {
                break;
            }
            self.fill().await?;
        }
        Ok(chunks.into_iter().map(|chunk| IoSlice::new(&self.buf[chunk])).collect())
    }

    /// Whether the stream ended where it may: between chunks.
    fn ended(&self) -> io::Result<bool> {
        match self.eof {
            false => Ok(false),
            true if self.body.is_none() => Err(other("vmess: the server closed the connection")),
            true if self.start < self.end || self.part.is_some() => Err(io::ErrorKind::UnexpectedEof.into()),
            true => Ok(true),
        }
    }

    /// The next chunk, opened, when all of it is there; the server's header is read before the first.
    fn chunk(&mut self) -> io::Result<Option<Range<usize>>> {
        loop {
            let unread = &mut self.buf[self.start..self.end];
            match (self.part, &mut self.body) {
                (Some(size), _) if unread.len() < size => return Ok(None),
                (None, None) => {
                    let Some(length) = unread.get_mut(..2 + TAG) else { return Ok(None) };
                    let (key, nonce) = self.keys.response();
                    let length = open(&gcm(&kdf(&key, "AEAD Resp Header Len Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header Len IV", &[]), &[], length)?;
                    self.part = Some(usize::from(u16::from_be_bytes([length[0], length[1]])) + TAG);
                    self.start += 2 + TAG;
                }
                (Some(size), None) => {
                    let (key, nonce) = self.keys.response();
                    open(&gcm(&kdf(&key, "AEAD Resp Header Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header IV", &[]), &[], &mut unread[..size])?;
                    self.body = Some(self.keys.body(&key, &nonce));
                    self.part = None;
                    self.start += size;
                }
                (None, Some(body)) => {
                    if matches!(body.length, Length::Raw) {
                        let all = self.start..self.end;
                        self.start = self.end;
                        return Ok((!all.is_empty()).then_some(all));
                    }
                    let prefix = body.prefix();
                    let Some(length) = unread.get_mut(..prefix) else { return Ok(None) };
                    self.part = Some(body.size(length)?);
                    self.start += prefix;
                }
                (Some(size), Some(body)) => {
                    let data = self.start..self.start + body.open(&mut unread[..size])?;
                    self.part = None;
                    self.start += size;
                    return Ok(Some(data));
                }
            }
        }
    }

    /// Reads what the stream has, waiting for a byte at least, its end or an error.
    async fn fill(&mut self) -> io::Result<()> {
        if let Some(e) = self.failed.take() {
            return Err(e);
        }
        // a read that filled the buffer: the connection is busy
        let busy = self.end == self.buf.len();
        self.buf.copy_within(self.start..self.end, 0);
        (self.start, self.end) = (0, self.end - self.start);
        let part = self.part.unwrap_or(0);
        if busy || part > self.buf.len() {
            self.buf.resize((self.buf.len() * 2).max(part).min(READ), 0);
        }
        let before = self.end;
        std::future::poll_fn(|cx| {
            // a TLS record or a WebSocket message a read: all that are there go on together
            while self.end < self.buf.len() {
                let mut room = ReadBuf::new(&mut self.buf[self.end..]);
                match Pin::new(&mut self.upstream).poll_read(cx, &mut room) {
                    Poll::Ready(Ok(())) if room.filled().is_empty() => {
                        self.eof = true;
                        break;
                    }
                    Poll::Ready(Ok(())) => self.end += room.filled().len(),
                    Poll::Ready(Err(e)) if self.end == before => return Poll::Ready(Err(e)),
                    Poll::Ready(Err(e)) => {
                        self.failed = Some(e);
                        break;
                    }
                    Poll::Pending if self.end == before => return Poll::Pending,
                    Poll::Pending => break,
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }
}

/// sing's PortThenAddress: the port, then 1 IPv4, 3 IPv6 or 2 a name with its length.
fn address(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target {
        Target::Ip(a) => {
            out.extend(a.port().to_be_bytes());
            match a.ip() {
                IpAddr::V4(v4) => {
                    out.push(1);
                    out.extend(v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(3);
                    out.extend(v6.octets());
                }
            }
        }
        Target::Name(name, port) => {
            let len = u8::try_from(name.len()).map_err(|_| other("vmess: a name over 255 bytes"))?;
            out.extend(port.to_be_bytes());
            out.push(2);
            out.push(len);
            out.extend(name.as_bytes());
        }
    }
    Ok(())
}

fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193))
}

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: String = text.trim().chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// How long a connection whose app has sent its all may stay with no answer
const HALF_CLOSED: Duration = Duration::from_secs(60);

/// A TCP connection carried both ways: `local`'s bytes to `target` through `upstream`, and back.
pub async fn relay<S, L>(client: &Client, upstream: S, target: &Target, local: L) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: AsyncRead + AsyncWrite + Unpin,
{
    let (mut send, mut receive) = client.connect(upstream, target, false).await?;
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let up = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = local_read.read(&mut buf).await?;
            send.send(&buf[..n]).await?;
            // the end: v2ray reads the empty chunk as it, sing-vmess only the stream's close
            if n == 0 {
                return send.upstream.shutdown().await;
            }
            if n == CHUNK {
                buf.resize(SEND, 0);
            }
        }
    };
    let down = async {
        loop {
            let mut chunks = receive.receive_all().await?;
            if chunks.is_empty() {
                return local_write.shutdown().await;
            }
            let mut left = &mut chunks[..];
            while !left.is_empty() {
                match local_write.write_vectored(left).await? {
                    0 => return Err(io::ErrorKind::WriteZero.into()),
                    n => IoSlice::advance_slices(&mut left, n),
                }
            }
        }
    };
    tokio::pin!(up, down);
    // the server's end is the connection's; the app's leaves the answer its time
    tokio::select! {
        r = &mut down => r,
        r = &mut up => {
            r?;
            tokio::time::timeout(HALF_CLOSED, down).await.unwrap_or(Ok(()))
        }
    }
}

/// A UDP flow carried both ways (plain UDP, its destination fixed) until either side ends it, or
/// nothing comes or goes for `idle`.
pub async fn relay_udp<S>(client: &Client, upstream: S, mut flow: UdpFlow, idle: Duration) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut send, mut receive) = client.connect(upstream, &Target::Ip(flow.dst), true).await?;
    let reply = flow.reply();
    let last = std::sync::Mutex::new(Instant::now());
    let up = async {
        while let Some(datagram) = flow.datagrams.recv().await {
            *last.lock().unwrap() = Instant::now();
            send.send(&datagram).await?;
        }
        io::Result::Ok(())
    };
    let down = async {
        loop {
            let datagram = receive.receive().await?;
            if datagram.is_empty() || !reply.send(datagram) {
                return io::Result::Ok(());
            }
            *last.lock().unwrap() = Instant::now();
        }
    };
    let quiet = async {
        loop {
            let since = last.lock().unwrap().elapsed();
            if since >= idle {
                return;
            }
            tokio::time::sleep(idle - since).await;
        }
    };
    tokio::select! { r = up => r, r = down => r, _ = quiet => Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_parts() {
        assert_eq!(parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap()[..2], [0xb8, 0x31]);
        assert!(parse_uuid("not a uuid").is_none());
        // FNV-1a 32 of "a" (its published value)
        assert_eq!(fnv1a(b"a"), 0xe40c292c);
        let mut out = Vec::new();
        address(&mut out, &Target::Name("ab.c".into(), 443)).unwrap();
        assert_eq!(out, [1, 187, 2, 4, b'a', b'b', b'.', b'c']);
    }

    #[test]
    fn shake128_is_fips_202s() {
        // python3: hashlib.shake_128(bytes(range(16))).digest(400), its first bytes and those past a block
        let mut shake = Shake::new(&std::array::from_fn(|i| i as u8));
        let out: Vec<u8> = (0..200).flat_map(|_| shake.next().to_be_bytes()).collect();
        assert_eq!(out[..8], SHAKE_FIRST);
        assert_eq!(out[392..], SHAKE_LAST);
    }
    const SHAKE_FIRST: [u8; 8] = [152, 72, 25, 70, 222, 133, 198, 112];
    const SHAKE_LAST: [u8; 8] = [95, 116, 158, 62, 133, 237, 37, 1];

    /// A stream that gives `data` `piece` bytes a read.
    fn pieces(data: &[u8], piece: usize) -> impl AsyncRead + Unpin {
        struct Pieces(Vec<u8>, usize);
        impl AsyncRead for Pieces {
            fn poll_read(mut self: Pin<&mut Self>, _: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                let n = self.1.min(self.0.len()).min(buf.remaining());
                buf.put_slice(&self.0.drain(..n).collect::<Vec<_>>());
                Poll::Ready(Ok(()))
            }
        }
        Pieces(data.to_vec(), piece)
    }

    /// Bytes that came before an error are not lost with it, and a chunk cut short is one.
    #[tokio::test]
    async fn an_error_after_bytes_waits_for_them() {
        let keys = Keys { key: [7; 16], nonce: [9; 16], security: Security::Aes128Gcm, sealed_length: false, udp: false };
        let mut wire = Vec::new();
        keys.body(&[7; 16], &[9; 16]).chunk(b"last words", &mut wire);
        struct Broken(Vec<u8>);
        impl AsyncRead for Broken {
            fn poll_read(mut self: Pin<&mut Self>, _: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                if self.0.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                buf.put_slice(&std::mem::take(&mut self.0));
                Poll::Ready(Ok(()))
            }
        }
        let mut r = Receiver { body: Some(keys.body(&[7; 16], &[9; 16])), ..Receiver::new(Broken(wire.clone()), keys) };
        assert_eq!(&*r.receive_all().await.unwrap()[0], b"last words");
        assert_eq!(r.receive_all().await.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        let mut r = Receiver { body: Some(keys.body(&[7; 16], &[9; 16])), ..Receiver::new(pieces(&wire[..9], 4), keys) };
        assert_eq!(r.receive_all().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn chunks_round_trip() {
        for security in [Security::Aes128Gcm, Security::Chacha20Poly1305, Security::None] {
            for (sealed_length, udp) in [(false, false), (true, false), (false, true)] {
                let keys = Keys { key: [7; 16], nonce: [9; 16], security, sealed_length, udp };
                let mut w = keys.body(&[7; 16], &[9; 16]);
                let (mut wire, long) = (Vec::new(), vec![3u8; 40000]);
                w.chunk(b"hello", &mut wire);
                w.chunk(&long, &mut wire);
                w.chunk(&[], &mut wire);
                let receiver = |wire| Receiver { body: Some(keys.body(&[7; 16], &[9; 16])), ..Receiver::new(wire, keys) };
                if security != Security::None || udp {
                    let mut r = receiver(pieces(&wire, 7));
                    assert_eq!(r.receive().await.unwrap(), b"hello", "{security:?}");
                    assert_eq!(r.receive().await.unwrap(), long, "{security:?}");
                    assert!(r.receive().await.unwrap().is_empty(), "{security:?}: the end");
                }
                // whole or in pieces, the same bytes, then the end each time it is asked
                for piece in [1, 5000, 1 << 20] {
                    let mut r = receiver(pieces(&wire, piece));
                    let mut got = Vec::new();
                    loop {
                        let chunks = r.receive_all().await.unwrap();
                        if chunks.is_empty() {
                            break;
                        }
                        chunks.iter().for_each(|c| got.extend_from_slice(c));
                    }
                    assert!(got == [&b"hello"[..], &long].concat(), "{security:?} in pieces of {piece}");
                    assert!(r.receive_all().await.unwrap().is_empty());
                }
            }
        }
    }

    /// VMess against sing-box's own server (the core's `srun`), every security and transport, TCP and UDP:
    /// `cargo test -p jiyu-net vmess -- --ignored` with the core built in target/core (or $JIYU_CORE).
    #[tokio::test]
    #[ignore]
    async fn against_sing_box() {
        let core = std::env::var("JIYU_CORE").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/core/JiyuCli").into());
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_at = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_at = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = udp_echo.recv_from(&mut buf).await.unwrap();
                udp_echo.send_to(&buf[..n], from).await.unwrap();
            }
        });
        let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (port, ws_port, grpc_port) = (free(), free(), free());
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
        let identity = crate::tls::Identity::self_signed(&btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap()).unwrap();
        let text = |pem: Vec<u8>| String::from_utf8(pem).unwrap();
        let tls = |alpn: &str| serde_json::json!({"enabled": true, "server_name": "argo.test", "alpn": [alpn],
            "certificate": text(identity.cert.to_pem().unwrap()), "key": text(identity.key.private_key_to_pem_pkcs8().unwrap())});
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let dir = std::env::temp_dir().join(format!("jiyu-vmess-{port}"));
        std::fs::create_dir_all(&dir).unwrap();
        let config = serde_json::json!({
            "log": {"level": "warn"},
            "inbounds": [
                {"type": "vmess", "tag": "tcp", "listen": "127.0.0.1", "listen_port": port, "users": [{"uuid": uuid, "alterId": 0}]},
                {"type": "vmess", "tag": "ws", "listen": "127.0.0.1", "listen_port": ws_port, "users": [{"uuid": uuid, "alterId": 0}],
                 "tls": tls("http/1.1"), "transport": {"type": "ws", "path": "/w", "headers": {"Host": "argo.test"}}},
                {"type": "vmess", "tag": "grpc", "listen": "127.0.0.1", "listen_port": grpc_port, "users": [{"uuid": uuid, "alterId": 0}],
                 "tls": tls("h2"), "transport": {"type": "grpc", "service_name": "svc"}}
            ],
            "outbounds": [{"type": "direct"}]
        });
        std::fs::write(dir.join("c.json"), config.to_string()).unwrap();
        struct Server(std::process::Child);
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
            }
        }
        let _server = Server(
            std::process::Command::new(&core)
                .args(["srun", "-c"])
                .arg(dir.join("c.json"))
                .current_dir(&dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("the core"),
        );
        for _ in 0..50 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        use crate::v2ray::{Outbound, Tls, Transport};
        let to = |port: u16, tls: bool, transport: Transport| {
            let tls = tls.then(|| Tls { server_name: "argo.test".into(), insecure: true, hello: crate::tls::hello("chrome"), tricks: Default::default() });
            std::sync::Arc::new(Outbound::new(vec![SocketAddr::from(([127, 0, 0, 1], port))], tls, transport, crate::mhr::plain_dial()))
        };
        let ways = [
            to(port, false, Transport::Tcp),
            to(ws_port, true, Transport::WebSocket { path: "/w".into(), host: "argo.test".into(), headers: vec![("X-Extra".into(), "1".into())] }),
            to(grpc_port, true, Transport::Grpc { service: "svc".into() }),
        ];
        let five = Duration::from_secs(5);
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        for way in &ways {
            for (security, sealed) in [("aes-128-gcm", false), ("aes-128-gcm", true), ("chacha20-poly1305", false), ("chacha20-poly1305", true), ("none", false)] {
                let what = format!("{:?} {security} {sealed}", way.transport);
                let client = Client::new(uuid, security, sealed, false).unwrap();
                // TCP, 3 MB each way at once, two connections side by side
                let carry = || async {
                    let (app, ours) = tokio::io::duplex(1 << 16);
                    let way_is_ws = matches!(way.transport, Transport::WebSocket { .. });
                    let (client, way) = (client.clone(), way.clone());
                    let target = Target::Name("localhost".into(), echo_at.port());
                    let relayed = tokio::spawn(async move { relay(&client, way.open().await?, &target, ours).await });
                    let mut back = vec![0u8; big.len()];
                    let (mut app_r, mut app_w) = tokio::io::split(app);
                    let both = async { tokio::join!(async { app_w.write_all(&big).await?; app_w.shutdown().await }, app_r.read_exact(&mut back)) };
                    let (w, r) = tokio::time::timeout(five * 4, both).await.unwrap_or_else(|_| panic!("{what}: stuck"));
                    if w.is_err() || r.is_err() {
                        panic!("{what}: {w:?} {r:?}: {:?}", relayed.await);
                    }
                    assert!(back == big, "{what}");
                    drop((app_r, app_w));
                    // a WebSocket is not half closed: its end is not waited for
                    if !way_is_ws {
                        tokio::time::timeout(five, relayed).await.unwrap_or_else(|_| panic!("{what}: no end")).unwrap().unwrap();
                    }
                };
                tokio::join!(carry(), carry());
                // UDP: datagrams there and back, whole
                let (mut send, mut receive) = client.connect(way.open().await.unwrap(), &Target::Ip(udp_at), true).await.unwrap();
                for datagram in [&b"ping"[..], &[5u8; 1400][..]] {
                    send.send(datagram).await.unwrap();
                    assert_eq!(tokio::time::timeout(five, receive.receive()).await.unwrap().unwrap(), datagram, "{what} UDP");
                }
            }
        }
        // a user the server does not know: an error, not a wait
        let stranger = Client::new("b831381d-6324-4d53-ad4f-000000000000", "auto", false, true).unwrap();
        let (_app, ours) = tokio::io::duplex(64);
        let refused = tokio::time::timeout(Duration::from_secs(30), relay(&stranger, ways[2].open().await.unwrap(), &Target::Ip(echo_at), ours)).await;
        assert!(matches!(refused, Ok(Err(_))), "{refused:?}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
