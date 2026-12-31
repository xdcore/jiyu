//! VMess's client as sing-vmess makes it (hiddify-sing-box replace/sing-vmess): the AEAD header, or the one before it for a
//! user with alterId (MD5 and AES-CFB), then chunks in AES-128-GCM or ChaCha20-Poly1305, their length masked (SHAKE128) or sealed
//! (authenticated_length), or none's bytes as they are. TCP and plain UDP (command 2, a datagram a
//! chunk) over any stream: TCP, TLS, WebSocket or gRPC (crate::v2ray).

use crate::pool::{self, Buffer};
use crate::relay::Target;
use btls::hash::MessageDigest;
use btls::symm::{Cipher, Crypter, Mode};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

mod accept;
pub use accept::{Request, Users};

const TAG: usize = 16;
/// sing-vmess's WriteChunkSize: its reader takes chunks up to 16 KiB
pub(crate) const CHUNK: usize = 15000;
/// An app's bytes sent at once at most: more chunks to a write for a connection that is busy
pub(crate) const SEND: usize = 4 * CHUNK;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Security {
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

#[derive(Clone)]
pub struct Client {
    key: [u8; 16],
    security: Security,
    /// authenticated_length: the chunks' length sealed, not masked
    sealed_length: bool,
    /// the ID a server of alterId knows the user by, in the old header
    alter: Option<[u8; 16]>,
}

/// AES-128 in CFB, a stream's bytes in order.
struct Cfb {
    block: aes::Aes128,
    last: [u8; 16],
    at: usize,
}

impl Cfb {
    fn new(key: &[u8; 16], iv: [u8; 16]) -> Cfb {
        use aes::cipher::{BlockEncrypt, KeyInit};
        let block = aes::Aes128::new(key.into());
        let mut last = iv;
        block.encrypt_block((&mut last).into());
        Cfb { block, last, at: 0 }
    }

    /// `sealing`: the bytes are plain, and what comes out feeds the next.
    fn apply(&mut self, data: &mut [u8], sealing: bool) {
        use aes::cipher::BlockEncrypt;
        for byte in data {
            if self.at == 16 {
                self.block.encrypt_block((&mut self.last).into());
                self.at = 0;
            }
            let came = *byte;
            *byte ^= self.last[self.at];
            self.last[self.at] = if sealing { *byte } else { came };
            self.at += 1;
        }
    }
}

fn hmac_md5(key: &[u8; 16], message: &[u8]) -> [u8; 16] {
    let pad = |x: u8| -> [u8; 64] { std::array::from_fn(|i| key.get(i).copied().unwrap_or(0) ^ x) };
    md5(&[&pad(0x5c), &md5(&[&pad(0x36), message])])
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

pub(crate) fn md5(parts: &[&[u8]]) -> [u8; 16] {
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
    /// Trojan's datagrams, each after the address it goes to (or is from), its length and a line's end
    Addressed(Vec<u8>),
    /// XUDP's (Xray's common/xudp): a Mux connection's frames, the first with the address they go to
    Xudp { to: Vec<u8>, skip: bool },
}

/// One way of a connection: its chunks' lengths and cipher.
pub(crate) struct Body {
    length: Length,
    cipher: Option<Counted>,
    /// Xray's clients' global padding, of masked chunks alone: how much is in the one being read
    padding: Option<usize>,
}

/// What a connection's ciphers are made of: the request's key and nonce, and its options.
#[derive(Clone, Copy)]
struct Keys {
    key: [u8; 16],
    nonce: [u8; 16],
    security: Security,
    sealed_length: bool,
    udp: bool,
    /// chunks with no cipher whose lengths are masked still, and the padding: a server's clients alone
    masked: bool,
    padding: bool,
    /// the old header's, with the byte the server answers with
    old: Option<u8>,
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
        if self.old.is_some() {
            return (md5(&[&self.key]), md5(&[&self.nonce]));
        }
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
            let length = if self.masked { Length::Masked(Box::new(Shake::new(nonce))) } else if self.udp { Length::Plain } else { Length::Raw };
            return Body { length, cipher: None, padding: None };
        }
        let length = if self.sealed_length {
            Length::Sealed(Counted::new(aead(&kdf(&self.key, "auth_len", &[])[..16]), &self.nonce))
        } else {
            Length::Masked(Box::new(Shake::new(nonce)))
        };
        Body { length, cipher: Some(Counted::new(aead(key), nonce)), padding: self.padding.then_some(0) }
    }
}

impl Body {
    /// The connection's bytes as they are.
    pub(crate) fn raw() -> Body {
        Body { length: Length::Raw, cipher: None, padding: None }
    }

    /// Trojan's datagrams to `address`.
    pub(crate) fn datagrams(address: Vec<u8>) -> Body {
        Body { length: Length::Addressed(address), cipher: None, padding: None }
    }

    /// A datagram after its length (VLESS's).
    pub(crate) fn sized() -> Body {
        Body { length: Length::Plain, cipher: None, padding: None }
    }

    /// XUDP's datagrams to `to`, a port and an address.
    pub(crate) fn xudp(to: Vec<u8>) -> Body {
        Body { length: Length::Xudp { to, skip: false }, cipher: None, padding: None }
    }

    /// `data` as it goes on the wire, added to `out`; empty data is the end (v2ray reads an empty
    /// chunk as it).
    fn chunk(&mut self, data: &[u8], out: &mut Buffer) {
        if data.is_empty() && self.cipher.is_none() {
            return;
        }
        let padding = match (&mut self.length, self.padding) {
            (Length::Masked(shake), Some(_)) => shake.next() % 64,
            _ => 0,
        };
        let size = (data.len() + if self.cipher.is_some() { TAG } else { 0 }) as u16 + padding;
        match &mut self.length {
            Length::Raw => {}
            Length::Plain => out.put(&size.to_be_bytes()),
            Length::Masked(shake) => out.put(&(size ^ shake.next()).to_be_bytes()),
            Length::Addressed(address) => {
                out.put(address);
                out.put(&size.to_be_bytes());
                out.put(b"\r\n");
            }
            Length::Xudp { to, .. } => {
                // the frame's own length, its session (0), new or keep, with data; UDP to where
                let new = !to.is_empty();
                out.put(&(if new { 5 + to.len() as u16 } else { 4 }).to_be_bytes());
                out.put(&[0, 0, if new { 1 } else { 2 }, 1]);
                if new {
                    out.put(&[2]);
                    out.put(&std::mem::take(to));
                }
                out.put(&size.to_be_bytes());
            }
            Length::Sealed(c) => {
                let mut length = (size - TAG as u16).to_be_bytes();
                let nonce = Nonce::assume_unique_for_key(c.next());
                let tag = c.cipher.seal_in_place_separate_tag(nonce, Aad::empty(), &mut length).expect("seal");
                out.put(&length);
                out.put(tag.as_ref());
            }
        }
        let start = out.len();
        out.put(data);
        if let Some(c) = &mut self.cipher {
            let nonce = Nonce::assume_unique_for_key(c.next());
            let tag = c.cipher.seal_in_place_separate_tag(nonce, Aad::empty(), &mut out.bytes_mut()[start..]).expect("seal");
            out.put(tag.as_ref());
        }
        if padding > 0 {
            out.put(&crate::noise::random_bytes(padding.into()));
        }
    }

    /// How many bytes before a chunk's data say its length, as far as those there tell.
    fn prefix(&self, there: &[u8]) -> io::Result<usize> {
        Ok(match self.length {
            Length::Raw => 0,
            Length::Plain | Length::Masked(_) => 2,
            Length::Sealed(_) => 2 + TAG,
            // the address's kind, itself, its port; the length and the line's end
            Length::Addressed(_) => match there {
                [] => 1,
                [1, ..] => 1 + 4 + 6,
                [4, ..] => 1 + 16 + 6,
                [3] => 2,
                [3, name, ..] => 2 + usize::from(*name) + 6,
                _ => return Err(other("trojan: a datagram from no kind of address")),
            },
            // the frame's length and it, then its data's length when it has any
            Length::Xudp { .. } => match there {
                [high, low, rest @ ..] => {
                    let frame = usize::from(u16::from_be_bytes([*high, *low]));
                    if frame < 4 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    2 + frame + if rest.get(3).is_some_and(|options| options & 1 == 1) { 2 } else { 0 }
                }
                _ => 2,
            },
        })
    }

    /// A chunk's size on the wire after its prefix, its tag with it.
    fn size(&mut self, prefix: &mut [u8]) -> io::Result<usize> {
        if let Length::Sealed(c) = &mut self.length {
            let nonce = c.next();
            let length = open(&c.cipher, &nonce, &[], prefix)?;
            return Ok(usize::from(u16::from_be_bytes([length[0], length[1]])) + TAG);
        }
        if let (Length::Addressed(_), [.., high, low, b'\r', b'\n']) = (&self.length, &*prefix) {
            return Ok(usize::from(u16::from_be_bytes([*high, *low])));
        }
        if let Length::Xudp { skip, .. } = &mut self.length {
            // kept on (2), or alive (4, with data that is no datagram); the end, or another session
            *skip = match prefix[4] {
                2 => false,
                4 => true,
                _ => return Err(io::ErrorKind::UnexpectedEof.into()),
            };
            return Ok(if prefix[5] & 1 == 1 { usize::from(u16::from_be_bytes([prefix[prefix.len() - 2], prefix[prefix.len() - 1]])) } else { 0 });
        }
        let mask = match (&mut self.length, &mut self.padding) {
            (Length::Masked(shake), Some(padding)) => {
                *padding = usize::from(shake.next() % 64);
                shake.next()
            }
            (Length::Masked(shake), None) => shake.next(),
            _ => 0,
        };
        Ok(usize::from(u16::from_be_bytes([prefix[0], prefix[1]]) ^ mask))
    }

    /// Opens a whole chunk in place: its data's length, at its start.
    fn open(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        let Some(c) = &mut self.cipher else { return Ok(chunk.len()) };
        let nonce = c.next();
        let size = chunk.len().checked_sub(self.padding.unwrap_or(0)).ok_or_else(|| other("vmess: a chunk shorter than its padding"))?;
        Ok(open(&c.cipher, &nonce, &[], &mut chunk[..size])?.len())
    }
}

/// A connection's way out.
pub struct Sender<W> {
    upstream: W,
    body: Body,
    /// what goes out next: the request, until something goes with it
    out: Buffer,
}

/// What the server's bytes are: VMess's and VLESS's begin with a header of its own.
enum Opening {
    Header(Keys),
    /// VLESS's: a version and addons, then the body
    Answer(Option<Body>),
    Body(Body),
}

/// Its way back.
pub struct Receiver<R> {
    upstream: R,
    opening: Opening,
    /// what was read and not taken yet; the chunks are opened in it
    buf: Buffer,
    /// the size of the part (the server's header, or a chunk) whose length is known
    part: Option<usize>,
    /// the stream's end, and the empty chunk's
    eof: bool,
    over: bool,
    /// an error that came after bytes: told once they are taken
    failed: Option<io::Error>,
}

impl Client {
    /// A client for the user's `uuid` with sing-box's security names (auto: AES-128-GCM on this CPU, in TLS
    /// too: sing-box has none there, which Xray's servers refuse since 26.11) and authenticated_length.
    pub fn new(uuid: &str, security: &str, sealed_length: bool) -> Result<Client, String> {
        let id = parse_uuid(uuid).ok_or("vmess: a user ID that is not a UUID")?;
        let security = match security {
            "" | "auto" if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) => Security::Aes128Gcm,
            "" | "auto" | "chacha20-poly1305" => Security::Chacha20Poly1305,
            "aes-128-gcm" => Security::Aes128Gcm,
            "none" | "zero" => Security::None,
            other => return Err(format!("vmess: the security {other}")),
        };
        Ok(Client { key: md5(&[&id, b"c48619fe-8f02-49e0-b9e9-edf763e17e21"]), security, sealed_length, alter: None })
    }

    /// The same user of a server with alterId, whatever its number: the first of its other IDs.
    pub fn with_alter_id(self, uuid: &str) -> Client {
        let alter = parse_uuid(uuid).map(|id| md5(&[&id, b"16167dc8-16b6-4e6d-b8bb-65dd68113a81"]));
        Client { alter, ..self }
    }

    /// A connection to `target` (UDP: plain, a datagram a chunk) on `upstream`; the request goes with the
    /// first bytes sent.
    pub fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, upstream: S, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<S>>, Receiver<ReadHalf<S>>)> {
        let mut random = [0u8; 16 + 16 + 1 + 1 + 4 + 8 + 15];
        getrandom::fill(&mut random).map_err(other)?;
        let request_nonce: [u8; 16] = random[..16].try_into().unwrap();
        let request_key: [u8; 16] = random[16..32].try_into().unwrap();
        let (response_byte, padding) = (random[32], usize::from(random[33] % 16));
        let keys = Keys { key: request_key, nonce: request_nonce, security: self.security, sealed_length: self.sealed_length, udp, masked: false, padding: false, old: self.alter.map(|_| response_byte) };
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
        if crate::mux::is_cool(target) {
            header.push(3);
        } else {
            header.push(if udp { 2 } else { 1 });
            address(&mut header, target)?;
        }
        header.extend_from_slice(&random[38..38 + padding]);
        header.extend(fnv1a(&header).to_be_bytes());
        // the AEAD header: auth ID, its length sealed, the nonce, the header sealed
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(other)?.as_secs();
        if let Some(alter) = &self.alter {
            let time = now.to_be_bytes();
            Cfb::new(&self.key, md5(&[&time, &time, &time, &time])).apply(&mut header, true);
            let mut request = Buffer::default();
            request.put(&hmac_md5(alter, &time));
            request.put(&header);
            let (read, write) = tokio::io::split(upstream);
            return Ok((Sender::new(write, keys.body(&request_key, &request_nonce), request), Receiver::opening(read, Opening::Header(keys))));
        }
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
        let mut request = Buffer::default();
        for part in [&auth[..], &length, connection_nonce, &header] {
            request.put(part);
        }
        let (read, write) = tokio::io::split(upstream);
        Ok((Sender::new(write, keys.body(&request_key, &request_nonce), request), Receiver::opening(read, Opening::Header(keys))))
    }
}

impl<W: AsyncWrite + Unpin> Sender<W> {
    pub(crate) fn new(upstream: W, body: Body, request: Buffer) -> Sender<W> {
        Sender { upstream, body, out: request }
    }

    /// Sends `data` as chunks (UDP: one datagram, one chunk), the request before the first.
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.out.is_empty() && matches!(self.body.length, Length::Raw) {
            self.upstream.write_all(data).await?;
            return self.upstream.flush().await;
        }
        let whole = matches!(self.body.length, Length::Addressed(_) | Length::Xudp { .. });
        for part in data.chunks(if whole { usize::MAX } else { CHUNK }) {
            self.body.chunk(part, &mut self.out);
        }
        self.request().await
    }

    /// Puts a datagram with what `request` sends: one write for all that are there.
    pub(crate) fn put(&mut self, datagram: &[u8]) {
        self.body.chunk(datagram, &mut self.out);
    }

    /// Whether more may go with it.
    pub(crate) fn has_room(&self) -> bool {
        self.out.len() < CHUNK
    }

    /// Sends the request alone, when nothing goes with it, and what was put.
    pub(crate) async fn request(&mut self) -> io::Result<()> {
        let sent = self.upstream.write_all(self.out.bytes()).await;
        self.out.clear();
        sent?;
        self.upstream.flush().await
    }

    /// The end of what is sent: v2ray reads the empty chunk as it, sing-vmess only the stream's close.
    pub(crate) async fn end(&mut self) -> io::Result<()> {
        self.body.chunk(&[], &mut self.out);
        self.request().await?;
        self.upstream.shutdown().await
    }
}

impl<R: AsyncRead + Unpin> Receiver<R> {
    pub(crate) fn new(upstream: R, body: Body) -> Receiver<R> {
        Receiver::opening(upstream, Opening::Body(body))
    }

    /// With VLESS's answer before the body.
    pub(crate) fn answered(upstream: R, body: Body) -> Receiver<R> {
        Receiver::opening(upstream, Opening::Answer(Some(body)))
    }

    fn opening(upstream: R, opening: Opening) -> Receiver<R> {
        Receiver { upstream, opening, buf: Buffer::default(), part: None, eof: false, over: false, failed: None }
    }

    /// The next chunk from the server (UDP: a datagram); empty at its end.
    pub async fn receive(&mut self) -> io::Result<&[u8]> {
        loop {
            if let Some(chunk) = self.chunk()? {
                return Ok(self.buf.at(chunk));
            }
            if self.ended()? {
                return Ok(&[]);
            }
            self.fill().await?;
        }
    }

    /// Every chunk that is there, waiting for one at least; none at the server's end.
    pub(crate) async fn receive_all(&mut self) -> io::Result<Vec<IoSlice<'_>>> {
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
        Ok(chunks.into_iter().map(|chunk| IoSlice::new(self.buf.at(chunk))).collect())
    }

    /// Whether the stream ended where it may: between chunks.
    fn ended(&self) -> io::Result<bool> {
        match self.eof {
            false => Ok(false),
            true if matches!(self.opening, Opening::Header(_)) => Err(other("vmess: the server closed the connection")),
            true if matches!(self.opening, Opening::Answer(_)) => Err(crate::vless::closed()),
            true if !self.buf.is_empty() || self.part.is_some() => Err(io::ErrorKind::UnexpectedEof.into()),
            true => Ok(true),
        }
    }

    /// The next chunk, opened, when all of it is there; the server's header is read before the first.
    fn chunk(&mut self) -> io::Result<Option<Range<usize>>> {
        loop {
            let unread = self.buf.bytes_mut();
            match (self.part, &mut self.opening) {
                (Some(size), _) if unread.len() < size => return Ok(None),
                // the old header: its first byte the request's, its last the length of a command to skip
                (None, Opening::Header(keys)) if let Some(byte) = keys.old => {
                    let Some(head) = unread.get(..4) else { return Ok(None) };
                    let (key, nonce) = keys.response();
                    let mut head: [u8; 4] = head.try_into().expect("4 bytes");
                    Cfb::new(&key, nonce).apply(&mut head, false);
                    if head[0] != byte {
                        return Err(other("vmess: an answer that is not to this request (wrong UUID?)"));
                    }
                    if unread.len() < 4 + usize::from(head[3]) {
                        return Ok(None);
                    }
                    self.opening = Opening::Body(keys.body(&key, &nonce));
                    self.buf.take(4 + usize::from(head[3]));
                }
                (None, Opening::Header(keys)) => {
                    let Some(length) = unread.get_mut(..2 + TAG) else { return Ok(None) };
                    let (key, nonce) = keys.response();
                    let length = open(&gcm(&kdf(&key, "AEAD Resp Header Len Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header Len IV", &[]), &[], length)?;
                    self.part = Some(usize::from(u16::from_be_bytes([length[0], length[1]])) + TAG);
                    self.buf.take(2 + TAG);
                }
                (Some(size), Opening::Header(keys)) => {
                    let (key, nonce) = keys.response();
                    open(&gcm(&kdf(&key, "AEAD Resp Header Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header IV", &[]), &[], &mut unread[..size])?;
                    self.opening = Opening::Body(keys.body(&key, &nonce));
                    self.part = None;
                    self.buf.take(size);
                }
                (_, Opening::Answer(body)) => {
                    let Some(length) = crate::vless::answer(unread)? else { return Ok(None) };
                    self.opening = Opening::Body(body.take().expect("one answer"));
                    self.buf.take(length);
                }
                (None, Opening::Body(body)) => {
                    if matches!(body.length, Length::Raw) {
                        let there = unread.len();
                        let all = self.buf.take(there);
                        return Ok((!all.is_empty()).then_some(all));
                    }
                    let prefix = body.prefix(unread)?;
                    let Some(length) = unread.get_mut(..prefix) else { return Ok(None) };
                    let size = body.size(length)?;
                    self.buf.take(prefix);
                    // an empty datagram is nothing; an empty chunk is the end
                    self.part = (size > 0 || !matches!(body.length, Length::Addressed(_) | Length::Xudp { .. })).then_some(size);
                }
                (Some(size), Opening::Body(body)) => {
                    let length = body.open(&mut unread[..size])?;
                    self.part = None;
                    let chunk = self.buf.take(size);
                    if matches!(body.length, Length::Xudp { skip: true, .. }) {
                        continue;
                    }
                    return Ok(Some(chunk.start..chunk.start + length));
                }
            }
        }
    }

    /// Reads what the stream has, waiting for a byte at least, its end or an error.
    async fn fill(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_fill(cx)).await
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.failed.take() {
            return Poll::Ready(Err(e));
        }
        let before = self.buf.len();
        // a TLS record or a WebSocket message a read: all that are there go on together
        while self.buf.len() < pool::SIZE {
            match self.buf.poll_fill(&mut self.upstream, cx, pool::SIZE) {
                Poll::Ready(Ok(0)) => {
                    self.eof = true;
                    break;
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) if self.buf.len() == before => {
                    let unanswered = matches!(self.opening, Opening::Answer(_));
                    return Poll::Ready(Err(if unanswered { crate::vless::refused(e) } else { e }));
                }
                Poll::Ready(Err(e)) => {
                    self.failed = Some(e);
                    break;
                }
                Poll::Pending if self.buf.len() == before => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// A connection's ways as one stream of its bytes, for what goes on it to be another protocol's.
pub(crate) struct Both<W, R> {
    send: Sender<W>,
    receive: Receiver<R>,
    /// what is left of the chunk that is there
    chunk: Range<usize>,
}

impl<W, R> Both<W, R> {
    /// `first` goes with the first bytes sent.
    pub(crate) fn new((mut send, receive): (Sender<W>, Receiver<R>), first: &[u8]) -> Both<W, R> {
        if !first.is_empty() {
            send.body.chunk(first, &mut send.out);
        }
        Both { send, receive, chunk: 0..0 }
    }
}

impl<W: Unpin, R: AsyncRead + Unpin> AsyncRead for Both<W, R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while s.chunk.is_empty() {
            match s.receive.chunk()? {
                Some(chunk) if chunk.is_empty() => s.receive.over = true,
                Some(chunk) => s.chunk = chunk,
                None => {}
            }
            if s.chunk.is_empty() {
                if s.receive.over || s.receive.ended()? {
                    return Poll::Ready(Ok(()));
                }
                ready!(s.receive.poll_fill(cx))?;
            }
        }
        let n = s.chunk.len().min(buf.remaining());
        buf.put_slice(s.receive.buf.at(s.chunk.start..s.chunk.start + n));
        s.chunk.start += n;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin, R: Unpin> AsyncWrite for Both<W, R> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = &mut self.get_mut().send;
        // the request waits here for what goes with it
        if s.out.len() >= CHUNK {
            ready!(pool::drain(&mut s.upstream, &mut s.out, cx))?;
        }
        let data = &data[..data.len().min(SEND - s.out.len())];
        for part in data.chunks(CHUNK) {
            s.body.chunk(part, &mut s.out);
        }
        let _ = pool::drain(&mut s.upstream, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = &mut self.get_mut().send;
        ready!(pool::drain(&mut s.upstream, &mut s.out, cx))?;
        Pin::new(&mut s.upstream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = &mut self.get_mut().send;
        ready!(pool::drain(&mut s.upstream, &mut s.out, cx))?;
        Pin::new(&mut s.upstream).poll_shutdown(cx)
    }
}

/// sing's PortThenAddress: the port, then 1 IPv4, 3 IPv6 or 2 a name with its length.
pub(crate) fn address(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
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
            let len = u8::try_from(name.len()).map_err(|_| other("a name over 255 bytes"))?;
            out.extend(port.to_be_bytes());
            out.push(2);
            out.push(len);
            out.extend(name.as_bytes());
        }
    }
    Ok(())
}

pub(crate) fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193))
}

pub(crate) fn parse_uuid(text: &str) -> Option<[u8; 16]> {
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
        let keys = Keys { key: [7; 16], nonce: [9; 16], security: Security::Aes128Gcm, sealed_length: false, udp: false, masked: false, padding: false, old: None };
        let mut wire = Buffer::default();
        keys.body(&[7; 16], &[9; 16]).chunk(b"last words", &mut wire);
        let wire = wire.bytes().to_vec();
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
        let mut r = Receiver::new(Broken(wire.clone()), keys.body(&[7; 16], &[9; 16]));
        assert_eq!(&*r.receive_all().await.unwrap()[0], b"last words");
        assert_eq!(r.receive_all().await.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        let mut r = Receiver::new(pieces(&wire[..9], 4), keys.body(&[7; 16], &[9; 16]));
        assert_eq!(r.receive_all().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn chunks_round_trip() {
        for security in [Security::Aes128Gcm, Security::Chacha20Poly1305, Security::None] {
            for (sealed_length, udp, more) in [(false, false, false), (true, false, false), (false, true, false), (false, true, true)] {
                // masks with no cipher, padding with one: what Xray's clients ask of a server
                let keys = Keys { key: [7; 16], nonce: [9; 16], security, sealed_length, udp, masked: more, padding: more, old: None };
                let mut w = keys.body(&[7; 16], &[9; 16]);
                let (mut wire, long) = (Buffer::default(), vec![3u8; 40000]);
                w.chunk(b"hello", &mut wire);
                w.chunk(&long, &mut wire);
                w.chunk(&[], &mut wire);
                let wire = wire.bytes().to_vec();
                let receiver = |wire| Receiver::new(wire, keys.body(&[7; 16], &[9; 16]));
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
}
