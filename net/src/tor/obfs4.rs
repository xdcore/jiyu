//! obfs4: bytes that look like nothing. A key exchange of keys drawn as random bytes (Elligator 2), known to who has the bridge's
//! certificate alone, then frames of NaCl's box whose lengths are hidden, and which end each write at a length this bridge draws.

use crate::framing::{Codec, Framed};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::sealed::between;
use crate::v2ray::Stream;
use btls::bn::{BigNum, BigNumContext, BigNumContextRef, BigNumRef};
use poly1305::universal_hash::KeyInit;
use ring::hmac;
use salsa20::cipher::{KeyIvInit, StreamCipher};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const PROTOCOL: &[u8] = b"ntor-curve25519-sha256-1";
/// A handshake's most, and what each side adds that means nothing
const HANDSHAKE: usize = 8192;
const PADDING: Range<u32> = 77..8129;
/// A frame's most, its length and seal, and what a packet in it says first
const FRAME: usize = 1448;
const SEAL: usize = 2 + 16;
const HEAD: usize = 3;
const PAYLOAD: usize = FRAME - SEAL - HEAD;
/// The bridge's lengths, in a packet of its own
const SEED: usize = 24;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("obfs4: {e}"))
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    c.sign().as_ref().try_into().expect("32 bytes")
}

/// Curve25519's field, as far as a key and the random bytes that stand for it want it.
struct Field {
    p: BigNum,
    a: BigNum,
    context: BigNumContext,
}

type Bn<T> = Result<T, btls::error::ErrorStack>;

impl Field {
    fn new() -> Bn<Field> {
        Ok(Field { p: BigNum::from_hex_str("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")?, a: BigNum::from_u32(486662)?, context: BigNumContext::new()? })
    }
    fn of(&mut self, f: impl FnOnce(&mut BigNumRef, &BigNumRef, &mut BigNumContextRef) -> Bn<()>) -> Bn<BigNum> {
        let mut r = BigNum::new()?;
        f(&mut r, &self.p, &mut self.context)?;
        Ok(r)
    }
    fn mul(&mut self, a: &BigNumRef, b: &BigNumRef) -> Bn<BigNum> {
        self.of(|r, p, c| r.mod_mul(a, b, p, c))
    }
    fn add(&mut self, a: &BigNumRef, b: &BigNumRef) -> Bn<BigNum> {
        self.of(|r, p, c| r.mod_add(a, b, p, c))
    }
    fn negative(&mut self, a: &BigNumRef) -> Bn<BigNum> {
        let zero = BigNum::new()?;
        self.of(|r, p, c| r.mod_sub(&zero, a, p, c))
    }
    fn invert(&mut self, a: &BigNumRef) -> Bn<BigNum> {
        self.of(|r, p, c| r.mod_inverse(a, p, c))
    }
    /// `a` to the power of (p + `plus`) / 2^`shift`.
    fn power(&mut self, a: &BigNumRef, plus: i32, shift: i32) -> Bn<BigNum> {
        let mut e = BigNum::new()?;
        let by = BigNum::from_u32(plus.unsigned_abs())?;
        if plus < 0 { e.checked_sub(&self.p, &by)? } else { e.checked_add(&self.p, &by)? }
        let mut half = BigNum::new()?;
        half.rshift(&e, shift)?;
        self.of(|r, p, c| r.mod_exp(a, &half, p, c))
    }
    /// The number whose square `a` is, if there is one.
    fn root(&mut self, a: &BigNumRef) -> Bn<Option<BigNum>> {
        let r = self.power(a, 3, 3)?;
        let two = BigNum::from_u32(2)?;
        let i = self.power(&two, -1, 2)?;
        for r in [self.mul(&r, &i)?, r] {
            if self.mul(&r, &r)?.ucmp(a) == std::cmp::Ordering::Equal {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// The bytes that stand for the key `u`; half of all keys have some. `random` decides which of the two, and the bits left over.
    fn hide(&mut self, u: &[u8; 32], random: u8) -> Bn<Option<[u8; 32]>> {
        let u = number(u)?;
        let a = self.a.to_owned()?;
        let more = self.add(&u, &a)?;
        let both = self.mul(&u, &more)?;
        let twice = self.add(&both, &both)?;
        let square = self.negative(&twice)?;
        let Some(root) = self.root(&square)? else { return Ok(None) };
        let inverse = self.invert(&root)?;
        let r = self.mul(if random & 1 == 1 { &more } else { &u }, &inverse)?;
        // of it and its negative the smaller
        let negative = self.negative(&r)?;
        let mut out = bytes(if r.ucmp(&negative) == std::cmp::Ordering::Less { &r } else { &negative })?;
        out[31] |= random & 0xc0;
        Ok(Some(out))
    }

    /// The key that `hidden` stands for.
    fn show(&mut self, hidden: &[u8; 32]) -> Bn<[u8; 32]> {
        let mut r = *hidden;
        r[31] &= 63;
        let (r, a) = (number(&r)?, self.a.to_owned()?);
        let square = self.mul(&r, &r)?;
        let twice = self.add(&square, &square)?;
        let one = BigNum::from_u32(1)?;
        let below = self.add(&one, &twice)?;
        let inverse = self.invert(&below)?;
        let up = self.mul(&a, &inverse)?;
        let d = self.negative(&up)?;
        // d^3 + A d^2 + d
        let more = self.add(&d, &a)?;
        let more = self.mul(&more, &d)?;
        let more = self.add(&more, &one)?;
        let curve = self.mul(&more, &d)?;
        let is = curve.num_bits() == 0 || self.root(&curve)?.is_some();
        if is {
            return bytes(&d);
        }
        let sum = self.add(&d, &a)?;
        bytes(&*self.negative(&sum)?)
    }
}

fn number(little: &[u8; 32]) -> Bn<BigNum> {
    let mut big = *little;
    big.reverse();
    BigNum::from_slice(&big)
}
fn bytes(n: &BigNumRef) -> Bn<[u8; 32]> {
    let mut out: [u8; 32] = n.to_vec_padded(32)?.try_into().expect("32 bytes");
    out.reverse();
    Ok(out)
}

/// A key of ours: private, public, and the random bytes that stand for the public one.
fn key() -> Bn<([u8; 32], [u8; 32], [u8; 32])> {
    let mut field = Field::new()?;
    loop {
        let private: [u8; 32] = random_bytes(32).try_into().expect("32 bytes");
        // with a point of a small order added, or a filter would see that these are keys: random bytes are of no such order
        let point = curve25519_dalek::EdwardsPoint::mul_base_clamped(private) + curve25519_dalek::constants::EIGHT_TORSION[between(0, 8) as usize];
        let public = point.to_montgomery().0;
        if let Some(hidden) = field.hide(&public, random_bytes(1)[0])? {
            return Ok((private, public, hidden));
        }
    }
}

/// The key exchange's secret and what the bridge proves itself with; None where a key is no key.
fn agree(private: &[u8; 32], public: &[u8; 32], theirs: &[u8; 32], bridge: &[u8; 32], id: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let with = |key: &[u8; 32]| {
        let mut shared = [0; 32];
        // SAFETY: three buffers of 32 bytes
        (unsafe { btls_sys::X25519(shared.as_mut_ptr(), private.as_ptr(), key.as_ptr()) } == 1).then_some(shared)
    };
    let common = [&bridge[..], bridge, public, theirs, PROTOCOL, id].concat();
    let secret = [&with(theirs)?[..], &with(bridge)?, &common].concat();
    let named = |what: &[u8]| [PROTOCOL, what].concat();
    let verify = mac(&named(b":key_verify"), &[&secret]);
    Some((mac(&named(b":key_extract"), &[&secret]), mac(&named(b":mac"), &[&verify, &common, b"Server"])))
}

/// SipHash-2-4 of all that was drawn before: the numbers both sides hide lengths with, and draw them.
#[derive(Clone)]
struct Draws {
    v: [u64; 4],
    last: u64,
    length: u8,
}

impl Draws {
    fn new(seed: &[u8]) -> Draws {
        let part = |i: usize| u64::from_le_bytes(seed[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        let (a, b) = (part(0), part(1));
        Draws { v: [a ^ 0x736f6d6570736575, b ^ 0x646f72616e646f6d, a ^ 0x6c7967656e657261, b ^ 0x7465646279746573], last: part(2), length: 0 }
    }
    fn rounds(v: &mut [u64; 4], n: usize) {
        for _ in 0..n {
            v[0] = v[0].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(13) ^ v[0];
            v[0] = v[0].rotate_left(32);
            v[2] = v[2].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(16) ^ v[2];
            v[0] = v[0].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(21) ^ v[0];
            v[2] = v[2].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(17) ^ v[2];
            v[2] = v[2].rotate_left(32);
        }
    }
    fn next(&mut self) -> [u8; 8] {
        self.v[3] ^= self.last;
        Self::rounds(&mut self.v, 2);
        self.v[0] ^= self.last;
        self.length = self.length.wrapping_add(8);
        let (mut v, end) = (self.v, u64::from(self.length) << 56);
        v[3] ^= end;
        Self::rounds(&mut v, 2);
        v[0] ^= end;
        v[2] ^= 0xff;
        Self::rounds(&mut v, 4);
        self.last = v[0] ^ v[1] ^ v[2] ^ v[3];
        self.last.to_le_bytes()
    }
    /// As Go's math/rand draws them from such a source.
    fn wide(&mut self) -> u64 {
        u64::from_be_bytes(self.next()) & (1 << 63) - 1
    }
    fn below(&mut self, n: u32) -> u32 {
        if n.is_power_of_two() {
            return (self.wide() >> 32) as u32 & (n - 1);
        }
        let most = (1u32 << 31) - 1 - (1u32 << 31) % n;
        loop {
            let v = (self.wide() >> 32) as u32;
            if v <= most {
                return v % n;
            }
        }
    }
}

/// Which lengths a bridge's writes end at, and how often each.
struct Lengths(Vec<(usize, f64)>);

impl Lengths {
    fn new(seed: &[u8], most: usize) -> Lengths {
        let mut draws = Draws::new(seed);
        let mut all = vec![0; most + 1];
        for i in 0..=most {
            let j = draws.below(i as u32 + 1) as usize;
            all[i] = all[j];
            all[j] = i;
        }
        all.truncate(draws.below((most as u32 + 1).min(100)) as usize + 1);
        let mut sum = 0.0;
        Lengths(all.into_iter().map(|length| {
            sum += loop {
                let f = draws.wide() as f64 / (1u64 << 63) as f64;
                if f < 1.0 { break f }
            };
            (length, sum)
        }).collect())
    }
    fn draw(&self) -> usize {
        let at = f64::from(between(0, u32::MAX)) / f64::from(u32::MAX) * self.0.last().map_or(0.0, |l| l.1);
        self.0.iter().find(|l| l.1 >= at).map_or(0, |l| l.0)
    }
}

/// One way's keys.
struct Side {
    key: [u8; 32],
    nonce: [u8; 24],
    lengths: Draws,
}

impl Side {
    fn new(keys: &[u8]) -> Side {
        let mut nonce = [0; 24];
        nonce[..16].copy_from_slice(&keys[32..48]);
        Side { key: keys[..32].try_into().expect("32 bytes"), nonce, lengths: Draws::new(&keys[48..72]) }
    }
    fn mask(&mut self) -> u16 {
        let block = self.lengths.next();
        u16::from_be_bytes([block[0], block[1]])
    }
    /// The cipher of the next frame, and its seal's key.
    fn next(&mut self) -> (salsa20::XSalsa20, poly1305::Poly1305) {
        let count = u64::from_be_bytes(self.nonce[16..].try_into().expect("8 bytes")) + 1;
        self.nonce[16..].copy_from_slice(&count.to_be_bytes());
        let mut cipher = salsa20::XSalsa20::new(&self.key.into(), &self.nonce.into());
        let mut once = [0; 32];
        cipher.apply_keystream(&mut once);
        (cipher, poly1305::Poly1305::new(&once.into()))
    }
}

struct Frames {
    up: Side,
    down: Side,
    lengths: Lengths,
}

impl Frames {
    /// A frame with a packet of `data` and `padding` zeros after it.
    fn packet(&mut self, data: &[u8], padding: usize, out: &mut Buffer) {
        let mut frame = [0; FRAME];
        let size = SEAL + HEAD + data.len() + padding;
        frame[SEAL + 1..SEAL + HEAD].copy_from_slice(&(data.len() as u16).to_be_bytes());
        frame[SEAL + HEAD..SEAL + HEAD + data.len()].copy_from_slice(data);
        let (mut cipher, seal) = self.up.next();
        cipher.apply_keystream(&mut frame[SEAL..size]);
        let tag = seal.compute_unpadded(&frame[SEAL..size]);
        frame[2..SEAL].copy_from_slice(&tag);
        frame[..2].copy_from_slice(&((size - 2) as u16 ^ self.up.mask()).to_be_bytes());
        out.put(&frame[..size]);
    }
}

impl Codec for Frames {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let n = data.len().min(PAYLOAD);
        self.packet(&data[..n], 0, out);
        if n == data.len() {
            // the write ends here: at a length of this bridge's
            let (tail, wanted) = ((SEAL + HEAD + n) % FRAME, self.lengths.draw());
            let short = (wanted + FRAME - tail) % FRAME;
            if short > SEAL + HEAD {
                self.packet(&[], short - SEAL - HEAD, out);
            } else if short > 0 {
                self.packet(&[], PAYLOAD, out);
                self.packet(&[], short, out);
            }
        }
        Ok(n)
    }

    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        let Some((length, _)) = there.split_first_chunk::<2>() else { return Ok(None) };
        let length = usize::from(u16::from_be_bytes(*length) ^ self.down.mask());
        if !(SEAL - 2..=FRAME - 2).contains(&length) {
            return Err(other("a frame of a wrong length"));
        }
        Ok(Some(2 + length))
    }

    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        let (mut cipher, seal) = self.down.next();
        let tag = seal.compute_unpadded(&frame[SEAL..]);
        if !btls::memcmp::eq(&tag, &frame[2..SEAL]) {
            return Err(other("a frame with a wrong seal"));
        }
        cipher.apply_keystream(&mut frame[SEAL..]);
        let packet = &frame[SEAL..];
        let Some((&[kind, high, low], said)) = packet.split_first_chunk::<HEAD>() else { return Err(other("an empty frame")) };
        let n = usize::from(u16::from_be_bytes([high, low]));
        let said = said.get(..n).ok_or_else(|| other("a packet longer than its frame"))?;
        match kind {
            0 => Ok(SEAL + HEAD..SEAL + HEAD + n),
            1 if n == SEED => {
                self.lengths = Lengths::new(said, FRAME);
                Ok(0..0)
            }
            _ => Ok(0..0),
        }
    }
}

/// Writes that go one frame at a time, each some milliseconds after another: what `iat-mode` asks for.
struct Paced<S> {
    io: S,
    /// by how many tenths of a millisecond; None: at once
    waits: Option<Lengths>,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Paced<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Paced<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        let Some(waits) = &s.waits else { return Pin::new(&mut s.io).poll_write(cx, data) };
        if let Some(wait) = &mut s.wait {
            ready!(wait.as_mut().poll(cx));
            s.wait = None;
        }
        let n = ready!(Pin::new(&mut s.io).poll_write(cx, &data[..data.len().min(FRAME)]))?;
        s.wait = Some(Box::pin(tokio::time::sleep(Duration::from_micros(100 * waits.draw() as u64))));
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// The bridge's name and key, of its line's `cert`.
pub(super) fn certificate(cert: &str) -> Option<([u8; 20], [u8; 32])> {
    use base64::Engine;
    let all = base64::engine::general_purpose::STANDARD_NO_PAD.decode(cert.trim_end_matches('=')).ok()?;
    let (id, key) = all.split_first_chunk::<20>()?;
    Some((*id, key.try_into().ok()?))
}

/// obfs4 on `io`, with the bridge of this certificate.
pub(super) async fn dial(mut io: Stream, cert: &str, iat_mode: &str) -> io::Result<Stream> {
    let (id, bridge) = certificate(cert).ok_or_else(|| other("the bridge's cert is not whole"))?;
    let hour = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_secs()) / 3600).to_string();
    let named = [&bridge[..], &id].concat();
    let (private, public, hidden) = key().map_err(other)?;
    let mut hello = [&hidden[..], &random_bytes(between(PADDING.start, PADDING.end) as usize), &mac(&named, &[&hidden])[..16]].concat();
    let sum = mac(&named, &[&hello, hour.as_bytes()]);
    hello.extend_from_slice(&sum[..16]);
    io.write_all(&hello).await?;
    let (mut came, mut mark) = (Vec::with_capacity(HANDSHAKE), None);
    let end = loop {
        if came.len() >= HANDSHAKE {
            return Err(other("an answer that is not the bridge's"));
        }
        if io.read_buf(&mut came).await? == 0 {
            return Err(other("the bridge closed the connection: its line may be old"));
        }
        if came.len() < 96 {
            continue;
        }
        let mark = *mark.get_or_insert_with(|| mac(&named, &[&came[..32]]));
        if let Some(at) = came[64..].windows(16).position(|w| w == &mark[..16]).map(|at| 64 + at + 16) && came.len() >= at + 16 {
            if mac(&named, &[&came[..at], hour.as_bytes()])[..16] != came[at..at + 16] {
                return Err(other("an answer with a wrong seal"));
            }
            break at + 16;
        }
    };
    let theirs = Field::new().and_then(|mut f| f.show(came[..32].try_into().expect("32 bytes"))).map_err(other)?;
    let (secret, proof) = agree(&private, &public, &theirs, &bridge, &id).ok_or_else(|| other("a key that is none"))?;
    if !btls::memcmp::eq(&proof, &came[32..64]) {
        return Err(other("another bridge than the line's"));
    }
    let keys = keys(&secret);
    let seed = random_bytes(SEED);
    let waits = matches!(iat_mode, "1" | "2").then(|| Lengths::new(ring::digest::digest(&ring::digest::SHA256, &seed).as_ref(), 100));
    let frames = Frames { up: Side::new(&keys[..72]), down: Side::new(&keys[72..144]), lengths: Lengths::new(&seed, FRAME) };
    Ok(Box::new(Framed::after(Paced { io, waits, wait: None }, frames, came, end)))
}

/// Both ways' keys: ours, then theirs.
fn keys(secret: &[u8; 32]) -> Vec<u8> {
    let extracted = mac(&[PROTOCOL, b":key_extract"].concat(), &[secret]);
    let (mut out, mut last) = (Vec::with_capacity(160), vec![]);
    for i in 1..=5u8 {
        last = mac(&extracted, &[&last, PROTOCOL, b":key_expand", &[i]]).to_vec();
        out.extend_from_slice(&last);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// What lyrebird's own code makes of the same.
    #[test]
    fn as_lyrebird_does() {
        for line in include_str!("obfs4_vectors").lines() {
            let words: Vec<&str> = line.split(' ').collect();
            match words[0] {
                "show" => assert_eq!(Field::new().unwrap().show(&hex(words[1]).try_into().unwrap()).unwrap()[..], hex(words[2])),
                "hide" => {
                    let u: [u8; 32] = hex(words[1]).try_into().unwrap();
                    let mut field = Field::new().unwrap();
                    match field.hide(&u, 0x40).unwrap() {
                        Some(hidden) => {
                            assert_eq!((words[2], hidden[31] & 0xc0, field.show(&hidden).unwrap()), ("true", 0x40, u));
                            // the other of the two too
                            let hidden = field.hide(&u, 1).unwrap().unwrap();
                            assert_eq!(field.show(&hidden).unwrap(), u);
                        }
                        None => assert_eq!(words[2], "false"),
                    }
                }
                "draws" => {
                    let mut draws = Draws::new(&hex(words[1]));
                    words[2..].iter().for_each(|w| assert_eq!(draws.next()[..], hex(w)));
                }
                "lengths" => {
                    let lengths = Lengths::new(&hex(words[1]), words[2].parse().unwrap()).0;
                    let said: Vec<usize> = words[3].split(',').map(|n| n.parse().unwrap()).collect();
                    assert_eq!(lengths.iter().map(|l| l.0).collect::<Vec<_>>(), said);
                    let sum: f64 = words[4].parse().unwrap();
                    assert!((lengths.last().unwrap().1 - sum).abs() < 1e-9, "{:?} {sum}", lengths.last());
                }
                "keys" => assert_eq!(keys(&hex(words[1]).try_into().unwrap())[..144], hex(words[2])[..]),
                _ => panic!("{line}"),
            }
        }
    }

    #[test]
    fn keys_of_ours() {
        // drawn as random bytes are: of points of every order, not of keys' own alone
        let mut others = 0;
        for _ in 0..24 {
            let (private, public, hidden) = key().unwrap();
            assert_eq!(Field::new().unwrap().show(&hidden).unwrap(), public);
            let point = curve25519_dalek::MontgomeryPoint(public).to_edwards(0).unwrap();
            others += usize::from(!point.is_torsion_free());
            // the same key for them
            let (theirs, secret) = crate::sealed::x25519();
            let (mut a, mut b) = ([0; 32], [0; 32]);
            unsafe { btls_sys::X25519(a.as_mut_ptr(), private.as_ptr(), theirs.as_ptr()); btls_sys::X25519(b.as_mut_ptr(), secret.as_ptr(), public.as_ptr()) };
            assert_eq!(a, b);
        }
        // seven in eight
        assert!(others > 8, "{others}");
    }
}
