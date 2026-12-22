//! Noise_NK_25519_ChaChaPoly_BLAKE2s as dnstt uses it: the client knows the server's key, the server not the client's.
//! Each message goes after its length.

use blake2::{Blake2s256, Digest};
use boringtun::x25519::{PublicKey, StaticSecret};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

/// The most of a message's text
const MOST: usize = 4096;
const TAG: usize = 16;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let pad = |with: u8| { let mut p = [with; 64]; p.iter_mut().zip(key).for_each(|(p, k)| *p ^= k); p };
    let inner = hash(&[&[&pad(0x36)[..]], parts].concat());
    hash(&[&pad(0x5c), &inner])
}

fn hkdf(key: &[u8; 32], input: &[u8]) -> [[u8; 32]; 2] {
    let secret = hmac(key, &[input]);
    let first = hmac(&secret, &[&[1]]);
    [first, hmac(&secret, &[&first, &[2]])]
}

pub struct Cipher {
    key: LessSafeKey,
    count: u64,
}

impl Cipher {
    fn new(key: &[u8; 32]) -> Cipher {
        Cipher { key: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32 bytes")), count: 0 }
    }

    fn nonce(&mut self) -> Nonce {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.count.to_le_bytes());
        self.count += 1;
        Nonce::assume_unique_for_key(nonce)
    }

    fn seal(&mut self, with: &[u8], text: &[u8]) -> Vec<u8> {
        let (nonce, mut out) = (self.nonce(), text.to_vec());
        self.key.seal_in_place_append_tag(nonce, Aad::from(with), &mut out).expect("a short message");
        out
    }

    fn open(&mut self, with: &[u8], mut sealed: Vec<u8>) -> Option<Vec<u8>> {
        let nonce = self.nonce();
        let size = self.key.open_in_place(nonce, Aad::from(with), &mut sealed).ok()?.len();
        sealed.truncate(size);
        Some(sealed)
    }

    /// `text` as messages, each after its length.
    pub fn messages(&mut self, text: &[u8]) -> Vec<u8> {
        text.chunks(MOST).flat_map(|text| framed(&self.seal(&[], text))).collect()
    }

    /// The text of every whole message at the front of `buffer`, taken off it.
    pub fn read(&mut self, buffer: &mut Vec<u8>) -> Result<Vec<u8>, &'static str> {
        let mut text = Vec::new();
        while let Some(message) = message(buffer) {
            text.extend(self.open(&[], message).ok_or("a message that does not open")?);
        }
        Ok(text)
    }
}

fn framed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes()[..], message].concat()
}

fn message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    let size = 2 + usize::from(u16::from_be_bytes([*buffer.first()?, *buffer.get(1)?]));
    (buffer.len() >= size).then(|| buffer.drain(..size).skip(2).collect())
}

/// The handshake begun, its first message sent.
pub struct Handshake {
    chain: [u8; 32],
    hash: [u8; 32],
    ours: StaticSecret,
}

impl Handshake {
    pub fn new(server: [u8; 32]) -> (Handshake, Vec<u8>) {
        let secret: [u8; 32] = crate::noise::random_bytes(32).try_into().expect("32 bytes");
        let ours = StaticSecret::from(secret);
        let mut h = Handshake { chain: hash(&[b"Noise_NK_25519_ChaChaPoly_BLAKE2s"]), hash: [0; 32], ours };
        h.hash = h.chain;
        h.mix(b"dnstt 2020-04-13");
        h.mix(&server);
        let public = PublicKey::from(&h.ours).to_bytes();
        h.mix(&public);
        let mut cipher = h.agree(server);
        let tag = cipher.seal(&h.hash, &[]);
        h.mix(&tag);
        let first = framed(&[&public[..], &tag].concat());
        (h, first)
    }

    fn mix(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    fn agree(&mut self, theirs: [u8; 32]) -> Cipher {
        let [chain, key] = hkdf(&self.chain, self.ours.diffie_hellman(&PublicKey::from(theirs)).as_bytes());
        self.chain = chain;
        Cipher::new(&key)
    }

    /// The server's answer at the front of `buffer`, once it is whole: what seals ours and what opens its messages.
    pub fn finish(&mut self, buffer: &mut Vec<u8>) -> Option<Result<(Cipher, Cipher), &'static str>> {
        let answer = message(buffer)?;
        Some((|| {
            let (theirs, tag) = answer.split_at_checked(32).filter(|a| a.1.len() == TAG).ok_or("not a tunnel's answer")?;
            let theirs: [u8; 32] = theirs.try_into().expect("32 bytes");
            self.mix(&theirs);
            let mut cipher = self.agree(theirs);
            cipher.open(&self.hash, tag.to_vec()).ok_or("the server's key is not the one in the config")?;
            let [send, receive] = hkdf(&self.chain, &[]);
            Ok((Cipher::new(&send), Cipher::new(&receive)))
        })())
    }
}
