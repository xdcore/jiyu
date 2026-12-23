//! VLESS's own encryption (Xray's proxy/vless/encryption, "mlkem768x25519plus"): a server known by its
//! X25519 or ML-KEM-768 key, maybe through relays with keys of their own, a fresh key from both for every
//! session, and the connection's bytes in records that look like TLS 1.3's. For servers with no TLS of their
//! own in front. A session's ticket makes the next connections 0-RTT.

use crate::blake3;
use crate::pool::{self, Buffer};
use btls::symm::{Cipher, Crypter, Mode};
use btls_sys as sys;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const TAG: usize = 16;
/// A record's data at most, and how many are made at once: they fit a pooled buffer, sealed
const RECORD: usize = 8192;
const RECORDS: usize = 7;
const MLKEM_KEY: usize = 1184;
const MLKEM_SEALED: usize = 1088;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("VLESS encryption: {e}"))
}

/// Xray's RandBetween: from..to, from when there is nothing between them.
pub(crate) fn between(from: u32, to: u32) -> u32 {
    let (from, to) = (from.min(to), from.max(to));
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    from + u32::from_le_bytes(b) % (to - from).max(1)
}

/// In any order.
pub(crate) fn shuffle<T>(all: &mut [T]) {
    (1..all.len()).rev().for_each(|i| all.swap(i, between(0, i as u32 + 1) as usize));
}

/// Whether what is under a connection's layer is to be read, and written, with nothing more of the layer's:
/// Vision, above it, says when the apps' own TLS is enough.
#[derive(Clone, Debug, Default)]
pub struct Direct(Arc<[AtomicBool; 2]>);

impl Direct {
    pub fn read(&self) -> bool {
        self.0[0].load(Ordering::Relaxed)
    }
    pub fn write(&self) -> bool {
        self.0[1].load(Ordering::Relaxed)
    }
    pub fn read_now(&self) {
        #[cfg(test)]
        WENT.fetch_add(1, Ordering::Relaxed);
        self.0[0].store(true, Ordering::Relaxed);
    }
    pub fn write_now(&self) {
        #[cfg(test)]
        WENT.fetch_add(1, Ordering::Relaxed);
        self.0[1].store(true, Ordering::Relaxed);
    }
}

/// How many ways went direct.
#[cfg(test)]
pub static WENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A chance in a hundred, and the numbers it is from and to.
type Chance = [u32; 3];

/// A server's key: X25519's 32 bytes or ML-KEM-768's 1184.
struct Key {
    bytes: Vec<u8>,
    hash: [u8; 32],
}

impl Key {
    /// What its exchange takes in the hello.
    fn exchanged(&self) -> usize {
        if self.bytes.len() == 32 { 32 } else { MLKEM_SEALED }
    }

    /// A secret for it alone, and what tells it the secret.
    fn exchange(&self) -> io::Result<([u8; 32], Vec<u8>)> {
        let mut secret = [0u8; 32];
        if let Ok(theirs) = <&[u8; 32]>::try_from(&self.bytes[..]) {
            let (ours, private) = x25519();
            // SAFETY: three arrays of 32 bytes
            if unsafe { sys::X25519(secret.as_mut_ptr(), private.as_ptr(), theirs.as_ptr()) } != 1 {
                return Err(other("a key that is no X25519 one"));
            }
            return Ok((secret, ours.to_vec()));
        }
        let mut sealed = vec![0u8; MLKEM_SEALED];
        // SAFETY: a plain struct that parsing fills; the sizes are ML-KEM-768's
        unsafe {
            let mut key: Box<sys::MLKEM768_public_key> = Box::new(std::mem::zeroed());
            let mut from = sys::CBS { data: self.bytes.as_ptr(), len: self.bytes.len() };
            if sys::MLKEM768_parse_public_key(&mut *key, &mut from) != 1 {
                return Err(other("a key that is no ML-KEM-768 one"));
            }
            sys::MLKEM768_encap(sealed.as_mut_ptr(), secret.as_mut_ptr(), &*key);
        }
        Ok((secret, sealed))
    }
}

/// A new X25519 pair: public, private.
pub(crate) fn x25519() -> ([u8; 32], [u8; 32]) {
    let (mut public, mut private) = ([0u8; 32], [0u8; 32]);
    // SAFETY: two arrays of 32 bytes
    unsafe { sys::X25519_keypair(public.as_mut_ptr(), private.as_mut_ptr()) };
    (public, private)
}

struct Ticket {
    until: Instant,
    key: [u8; 64],
    ticket: [u8; 16],
}

/// A config's "encryption", and its session with the server.
pub struct Encryption {
    keys: Vec<Key>,
    /// xorpub: the keys' exchange looks random; random: the records' headers too
    masked: bool,
    random: bool,
    zero_rtt: bool,
    lengths: Vec<Chance>,
    gaps: Vec<Chance>,
    ticket: Mutex<Option<Ticket>>,
}

impl Encryption {
    /// "mlkem768x25519plus.native.0rtt.<padding>.<keys>"; None: "none".
    pub fn parse(text: &str) -> Result<Option<Arc<Encryption>>, String> {
        use base64::Engine as _;
        let text = text.trim();
        if matches!(text, "" | "none") {
            return Ok(None);
        }
        let parts: Vec<&str> = text.split('.').collect();
        let ["mlkem768x25519plus", look, rtt, rest @ ..] = &parts[..] else { return Err("VLESS: an unknown encryption".into()) };
        let (masked, random) = match *look {
            "native" => (false, false),
            "xorpub" => (true, false),
            "random" => (true, true),
            other => return Err(format!("VLESS: the encryption's look {other}")),
        };
        let zero_rtt = match *rtt {
            "0rtt" => true,
            "1rtt" => false,
            other => return Err(format!("VLESS: the encryption's {other}")),
        };
        let (mut keys, mut padding) = (Vec::new(), Vec::new());
        for part in rest {
            if part.len() < 20 {
                let chance: Vec<u32> = part.split('-').filter_map(|n| n.parse().ok()).collect();
                padding.push(Chance::try_from(chance).map_err(|_| "VLESS: the encryption's padding")?);
                continue;
            }
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).unwrap_or_default();
            if bytes.len() != 32 && bytes.len() != MLKEM_KEY {
                return Err("VLESS: an encryption key that is neither X25519's nor ML-KEM-768's".into());
            }
            keys.push(Key { hash: blake3::digest(&bytes), bytes });
        }
        if keys.is_empty() {
            return Err("VLESS: an encryption with no key".into());
        }
        let (mut lengths, mut gaps): (Vec<Chance>, Vec<Chance>) = (vec![[100, 111, 1111], [50, 0, 3333]], vec![[75, 0, 111]]);
        if let Some(first) = padding.first() {
            if first[0] < 100 || first[1].min(first[2]) < 35 {
                return Err("VLESS: the encryption's first padding is too short".into());
            }
            lengths = padding.iter().step_by(2).copied().collect();
            gaps = padding.iter().skip(1).step_by(2).copied().collect();
            if lengths.iter().map(|l| u64::from(l[1].max(l[2]))).sum::<u64>() > 18 + 65535 {
                return Err("VLESS: the encryption's padding is too long".into());
            }
        }
        Ok(Some(Arc::new(Encryption { keys, masked, random, zero_rtt, lengths, gaps, ticket: Mutex::default() })))
    }

    /// The hello's start, the keys' exchange: an IV, then each server's, the next one's hash after it; and
    /// the last one's secret.
    fn exchange(&self) -> io::Result<([u8; 16], Vec<u8>, [u8; 32])> {
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).map_err(other)?;
        let (mut hello, mut secret, mut last) = (iv.to_vec(), [0; 32], None::<Crypter>);
        for (i, key) in self.keys.iter().enumerate() {
            let (shared, mut sealed) = key.exchange()?;
            debug_assert_eq!(sealed.len(), key.exchanged());
            secret = shared;
            if self.masked {
                xor(&mut ctr(&key.bytes, &iv), &mut sealed);
            }
            if let Some(last) = &mut last {
                xor(last, &mut sealed[..32]);
            }
            hello.extend(sealed);
            if let Some(next) = self.keys.get(i + 1) {
                let mut hash = next.hash;
                let mut stream = ctr(&secret, &iv);
                xor(&mut stream, &mut hash);
                hello.extend(hash);
                last = Some(stream);
            }
        }
        Ok((iv, hello, secret))
    }

    /// The handshake on `io`: none of it waited for with a ticket. `direct` is for Vision above.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(self: &Arc<Self>, io: S, direct: Direct) -> io::Result<Sealed<S>> {
        self.shake(io, direct).await.map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => other("the server closed the connection (another key?)"),
            _ => e,
        })
    }

    async fn shake<S: AsyncRead + AsyncWrite + Unpin>(self: &Arc<Self>, mut io: S, direct: Direct) -> io::Result<Sealed<S>> {
        let aes = has_aes();
        let (iv, mut hello, secret) = self.exchange()?;
        let mut shared = Aead::new(&iv, &secret, aes);
        let ticket = if self.zero_rtt { self.ticket.lock().unwrap().as_ref().filter(|t| Instant::now() < t.until).map(|t| (t.key, t.ticket)) } else { None };
        if let Some((key, ticket)) = ticket {
            shared.append(&mut hello, &32u16.to_be_bytes());
            let start = hello.len();
            shared.append(&mut hello, &ticket);
            let united = [&key[..], &secret].concat();
            let seal = Aead::new(&hello[start..], &united, aes);
            let mask = self.random.then(|| Mask::new(ctr(&united, &iv), 0));
            let mut out = Buffer::default();
            out.put(&hello);
            return Ok(Sealed { io, config: Some(self.clone()), united, aes, seal, open: None, opening: Opening::Random, out, read: Buffer::default(), opened: 0, masks: (mask, None), direct });
        }
        // SAFETY: a plain struct that generating fills, and the public key's room
        let mut ours = vec![0u8; MLKEM_KEY];
        let private = unsafe {
            let mut private: Box<sys::MLKEM768_private_key> = Box::new(std::mem::zeroed());
            sys::MLKEM768_generate_key(ours.as_mut_ptr(), std::ptr::null_mut(), &mut *private);
            Private(private)
        };
        let (public, x_private) = x25519();
        ours.extend(public);
        shared.append(&mut hello, &((ours.len() + TAG) as u16).to_be_bytes());
        shared.append(&mut hello, &ours);
        let picked = |all: &[Chance]| -> Vec<u32> { all.iter().map(|c| if c[0] >= between(0, 100) { between(c[1], c[2]) } else { 0 }).collect() };
        let (mut lengths, gaps) = (picked(&self.lengths), picked(&self.gaps));
        let padding = lengths.iter().sum::<u32>() as usize;
        lengths[0] += hello.len() as u32;
        shared.append(&mut hello, &((padding - 2 - TAG) as u16).to_be_bytes());
        shared.append(&mut hello, &vec![0; padding - 2 - 2 * TAG]);
        // the padding goes a piece at a time, so that no two connections begin alike
        let mut left = &hello[..];
        for (i, &length) in lengths.iter().enumerate() {
            let (now, later) = left.split_at(length as usize);
            left = later;
            if !now.is_empty() {
                io.write_all(now).await?;
                io.flush().await?;
            }
            if let Some(&gap) = gaps.get(i).filter(|g| **g > 0) {
                tokio::time::sleep(Duration::from_millis(gap.into())).await;
            }
        }

        let mut theirs = vec![0u8; MLKEM_SEALED + 32 + TAG];
        io.read_exact(&mut theirs).await?;
        shared.open_with([0xff; 12], &mut theirs, &[]).map_err(|_| other("the server has another key"))?;
        theirs.truncate(MLKEM_SEALED + 32);
        let mut key = [0u8; 64];
        // SAFETY: the sizes are ML-KEM-768's and X25519's
        let agreed = unsafe {
            sys::MLKEM768_decap(key.as_mut_ptr(), theirs.as_ptr(), MLKEM_SEALED, &*private.0) == 1
                && sys::X25519(key[32..].as_mut_ptr(), x_private.as_ptr(), theirs[MLKEM_SEALED..].as_ptr()) == 1
        };
        if !agreed {
            return Err(other("the server's keys"));
        }
        let united = [&key[..], &secret].concat();
        let (seal, mut open) = (Aead::new(&ours, &united, aes), Aead::new(&theirs, &united, aes));
        let mut sealed_ticket = [0u8; 16 + TAG];
        io.read_exact(&mut sealed_ticket).await?;
        open.open(&mut sealed_ticket, &[])?;
        let ticket: [u8; 16] = sealed_ticket[..16].try_into().unwrap();
        // it begins with how many seconds it is good for
        let seconds = u16::from_be_bytes([ticket[0], ticket[1]]);
        if self.zero_rtt && seconds > 0 {
            *self.ticket.lock().unwrap() = Some(Ticket { until: Instant::now() + Duration::from_secs(seconds.into()), key, ticket });
        }
        let mut length = [0u8; 2 + TAG];
        io.read_exact(&mut length).await?;
        open.open(&mut length, &[])?;
        let padding = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let masks = if self.random { (Some(Mask::new(ctr(&united, &iv), 0)), Some(Mask::new(ctr(&united, &ticket), padding))) } else { (None, None) };
        Ok(Sealed { io, config: None, united, aes, seal, open: Some(open), opening: Opening::Padding(padding), out: Buffer::default(), read: Buffer::default(), opened: 0, masks, direct })
    }
}

struct Private(Box<sys::MLKEM768_private_key>);
// SAFETY: bytes, with nothing of a thread's
unsafe impl Send for Private {}

/// Whether the processor has AES-GCM: ChaCha20-Poly1305 is faster without.
fn has_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes");
    #[allow(unreachable_code)]
    false
}

/// AES-256-CTR under a key made of `key`.
fn ctr(key: &[u8], iv: &[u8; 16]) -> Crypter {
    Crypter::new(Cipher::aes_256_ctr(), Mode::Encrypt, &blake3::derive_key(b"VLESS", key), Some(iv)).expect("AES-256-CTR")
}

fn xor(stream: &mut Crypter, data: &mut [u8]) {
    let mut out = vec![0; data.len() + 16];
    let n = stream.update(data, &mut out).expect("AES-256-CTR");
    data.copy_from_slice(&out[..n]);
}

struct Aead {
    key: LessSafeKey,
    count: u128,
}

impl Aead {
    fn new(context: &[u8], key: &[u8], aes: bool) -> Aead {
        let kind = if aes { &aead::AES_256_GCM } else { &aead::CHACHA20_POLY1305 };
        Aead { key: LessSafeKey::new(UnboundKey::new(kind, &blake3::derive_key(context, key)).expect("a 32-byte key")), count: 0 }
    }

    // shortcut: no new key after 2^96 records, Xray's: no connection lives so long
    fn next(&mut self) -> Nonce {
        self.count += 1;
        Nonce::assume_unique_for_key(self.count.to_be_bytes()[4..].try_into().unwrap())
    }

    /// Adds `data`, sealed, to `out`.
    fn append(&mut self, out: &mut Vec<u8>, data: &[u8]) {
        let start = out.len();
        out.extend_from_slice(data);
        let nonce = self.next();
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[start..]).expect("seal");
        out.extend_from_slice(tag.as_ref());
    }

    fn open(&mut self, data: &mut [u8], header: &[u8]) -> io::Result<()> {
        let nonce = self.next();
        self.open_under(nonce, data, header)
    }

    fn open_with(&self, nonce: [u8; 12], data: &mut [u8], header: &[u8]) -> io::Result<()> {
        self.open_under(Nonce::assume_unique_for_key(nonce), data, header)
    }

    fn open_under(&self, nonce: Nonce, data: &mut [u8], header: &[u8]) -> io::Result<()> {
        self.key.open_in_place(nonce, Aad::from(header), data).map(|_| ()).map_err(|_| other("a record that does not open"))
    }
}

/// Records' headers (23 3 3 and a length) masked, wherever they fall in what goes by: ours, and under
/// Vision the apps' own.
struct Mask {
    stream: Crypter,
    /// what is left before the next header
    skip: usize,
    header: [u8; 5],
    there: usize,
}

// SAFETY: the cipher's context is this one's alone
unsafe impl Send for Mask {}

impl Mask {
    fn new(stream: Crypter, skip: usize) -> Mask {
        Mask { stream, skip, header: [0; 5], there: 0 }
    }

    /// `out`: the headers are plain before it, else after.
    fn apply(&mut self, mut data: &mut [u8], out: bool) {
        while data.len() > self.skip {
            data = &mut std::mem::take(&mut data)[std::mem::take(&mut self.skip)..];
            let n = data.len().min(5 - self.there);
            let (part, rest) = std::mem::take(&mut data).split_at_mut(n);
            let plain = part.to_vec();
            xor(&mut self.stream, part);
            self.header[self.there..self.there + n].copy_from_slice(if out { &plain } else { part });
            self.there += n;
            data = rest;
            if self.there < 5 {
                return;
            }
            self.there = 0;
            self.skip = record(&self.header);
        }
        self.skip -= data.len();
    }
}

/// The length a record's header says, 0 when it is none.
fn record(header: &[u8]) -> usize {
    if header[..3] == [23, 3, 3] { usize::from(u16::from_be_bytes([header[3], header[4]])) } else { 0 }
}

enum Opening {
    /// 0-RTT: the server's 16 random bytes, its key's
    Random,
    /// 1-RTT: what is left of its hello
    Padding(usize),
    Records,
}

/// A connection in the encryption's records.
pub struct Sealed<S> {
    io: S,
    /// with a ticket the server has not taken yet: whose it is
    config: Option<Arc<Encryption>>,
    united: Vec<u8>,
    aes: bool,
    seal: Aead,
    open: Option<Aead>,
    opening: Opening,
    out: Buffer,
    read: Buffer,
    /// what of a record opened in `read`, at its start, is not taken yet; its tag is after it
    opened: usize,
    masks: (Option<Mask>, Option<Mask>),
    direct: Direct,
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Sealed<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        let data = &data[..data.len().min(RECORD * RECORDS)];
        if s.direct.write() {
            let Some(mask) = &mut s.masks.0 else { return Pin::new(&mut s.io).poll_write(cx, data) };
            s.out.put(data);
            mask.apply(s.out.bytes_mut(), true);
        } else {
            for part in data.chunks(RECORD) {
                let start = s.out.len();
                let length = ((part.len() + TAG) as u16).to_be_bytes();
                let header = [23, 3, 3, length[0], length[1]];
                s.out.put(&header);
                s.out.put(part);
                let nonce = s.seal.next();
                let tag = s.seal.key.seal_in_place_separate_tag(nonce, Aad::from(header), &mut s.out.bytes_mut()[start + 5..]).expect("seal");
                s.out.put(tag.as_ref());
                if let Some(mask) = &mut s.masks.0 {
                    mask.apply(&mut s.out.bytes_mut()[start..], true);
                }
            }
        }
        // sent now as far as it goes; the rest before the next write, or at the flush
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> Sealed<S> {
    /// Opens the next record, when all of it is there.
    fn next(&mut self) -> io::Result<bool> {
        loop {
            match self.opening {
                Opening::Random => {
                    if self.read.len() < 16 {
                        return Ok(false);
                    }
                    let random = self.read.take(16);
                    let random: [u8; 16] = self.read.at(random).try_into().unwrap();
                    self.open = Some(Aead::new(&random, &self.united, self.aes));
                    if self.masks.0.is_some() {
                        let mut mask = Mask::new(ctr(&self.united, &random), 0);
                        mask.apply(self.read.bytes_mut(), false);
                        self.masks.1 = Some(mask);
                    }
                    self.opening = Opening::Records;
                }
                Opening::Padding(length) => {
                    if self.read.len() < length {
                        return Ok(false);
                    }
                    self.open.as_mut().expect("1-RTT's key").open(&mut self.read.bytes_mut()[..length], &[])?;
                    self.read.take(length);
                    self.opening = Opening::Records;
                }
                Opening::Records => {
                    let there = self.read.bytes_mut();
                    if there.len() < 5 {
                        return Ok(false);
                    }
                    let (header, data) = there.split_at_mut(5);
                    let length = record(header);
                    // TLS 1.3's longest record
                    if !(TAG + 1..=16640).contains(&length) {
                        // the server no longer has the ticket's session: the next connection makes a new one
                        if let Some(config) = self.config.take() {
                            let mut ticket = config.ticket.lock().unwrap();
                            if ticket.as_ref().is_some_and(|t| self.united.starts_with(&t.key)) {
                                *ticket = None;
                            }
                            return Err(other("the server has forgotten the session"));
                        }
                        return Err(other("not a record from the server"));
                    }
                    self.config = None;
                    if data.len() < length {
                        return Ok(false);
                    }
                    self.open.as_mut().expect("the server's key").open(&mut data[..length], header)?;
                    self.read.take(5);
                    self.opened = length - TAG;
                    return Ok(true);
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Sealed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            let direct = s.direct.read();
            // one record at a time: what follows may be no more of them
            if s.opened > 0 || direct && !s.read.is_empty() {
                let n = if s.opened > 0 { s.opened } else { s.read.len() }.min(buf.remaining());
                buf.put_slice(&s.read.bytes()[..n]);
                s.read.take(n);
                if s.opened > 0 {
                    s.opened -= n;
                    if s.opened == 0 {
                        s.read.take(TAG);
                    }
                }
                s.read.rest();
                return Poll::Ready(Ok(()));
            }
            if direct && s.masks.1.is_none() {
                return Pin::new(&mut s.io).poll_read(cx, buf);
            }
            if !direct && s.next()? {
                continue;
            }
            let n = ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE))?;
            if n == 0 {
                let between = matches!(s.opening, Opening::Records) && s.read.is_empty();
                return Poll::Ready(if between { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) });
            }
            if let Some(mask) = &mut s.masks.1 {
                let start = s.read.len() - n;
                mask.apply(&mut s.read.bytes_mut()[start..], false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_config_says() {
        use base64::Engine as _;
        let key = |n: usize| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![1u8; n]);
        for none in ["", "none"] {
            assert!(Encryption::parse(none).unwrap().is_none());
        }
        let e = Encryption::parse(&format!("mlkem768x25519plus.random.0rtt.100-111-1111.75-0-111.50-0-3333.{}.{}", key(32), key(1184))).unwrap().unwrap();
        assert_eq!((e.keys.len(), e.masked, e.random, e.zero_rtt), (2, true, true, true));
        assert_eq!((&e.lengths[..], &e.gaps[..]), (&[[100, 111, 1111], [50, 0, 3333]][..], &[[75, 0, 111]][..]));
        for bad in ["aes-128-gcm".into(), "mlkem768x25519plus.native.0rtt".into(), format!("mlkem768x25519plus.other.0rtt.{}", key(32)), format!("mlkem768x25519plus.native.1rtt.{}", key(33)), format!("mlkem768x25519plus.native.1rtt.100-1-2.{}", key(32))] {
            assert!(Encryption::parse(&bad).is_err(), "{bad}");
        }
    }

    /// However the bytes are cut, the same headers are masked, and come back.
    #[test]
    fn masks_follow_the_records() {
        let wire: Vec<u8> = [&[9u8; 7][..], &[23, 3, 3, 0, 20], &[1; 20], &[23, 3, 3, 1, 0], &[2; 256], &[23, 3, 3, 0, 17], &[3; 17]].concat();
        let masked = |piece: usize| {
            let mut data = wire.clone();
            let mut mask = Mask::new(ctr(b"k", &[5; 16]), 7);
            data.chunks_mut(piece).for_each(|p| mask.apply(p, true));
            data
        };
        let whole = masked(1 << 20);
        assert_eq!((&whole[..7], &whole[12..32]), (&wire[..7], &wire[12..32]));
        assert_ne!(whole[7..12], wire[7..12]);
        for piece in [1, 2, 3, 7, 64] {
            assert!(masked(piece) == whole, "{piece}");
            let mut back = whole.clone();
            let mut mask = Mask::new(ctr(b"k", &[5; 16]), 7);
            back.chunks_mut(piece).for_each(|p| mask.apply(p, false));
            assert!(back == wire, "{piece} back");
        }
    }
}
