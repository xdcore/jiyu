//! AmneziaWG (amneziawg-go v3): WireGuard whose messages a filter does not know. Junk before each handshake, random
//! bytes in front of every message, types out of the config's ranges, and version 3's: the headers enciphered, the
//! payloads of any length, a tunnel's own rekey times. boringtun makes and reads the WireGuard under it.

use crate::noise::{Range, expand, random_bytes};
use blake2::digest::{Digest, FixedOutput, KeyInit, Update};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, Payload};
use serde_json::Value;
use std::ops;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The messages' lengths, by type less one: an initiation's, its response's, a cookie's; data's is its least
const SIZES: [usize; 4] = [148, 92, 64, 32];
/// Data's header: its type, receiver and counter
const HEADER: usize = 16;
/// The packets' length until longer ones went (DefaultUdpWindow)
const WINDOW: usize = 500;
const COOKIE_LIFE: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, PartialEq)]
pub struct Awg {
    /// before each handshake: these packets, then `junk` of random bytes, each of a size in `size`
    special: Vec<String>,
    junk: u32,
    size: Range,
    pads: [usize; 4],
    types: [Range; 4],
    key: Option<[u8; 32]>,
    addition: Option<Range>,
    trailers: bool,
    rekey: Option<Range>,
}

impl Awg {
    /// A config's `awg`; None when it sets nothing.
    // shortcut: rekey_timeout, keepalive_timeout and max_handshake_attempts are the client's own habits, which the server
    // does not need told: WireGuard's stay. disable_cookies is the server's
    pub fn parse(v: &Value) -> Result<Option<Arc<Awg>>, String> {
        let bad = |k: &str| format!("AmneziaWG: a value of {k} it cannot take");
        let text = |k: &str| match &v[k] {
            Value::String(s) => s.trim().to_string(),
            Value::Number(n) if n.as_u64() != Some(0) => n.to_string(),
            _ => String::new(),
        };
        let range = |k: &str| match text(k).as_str() {
            "" => Ok(None),
            t => Range::parse(t).map(Some).ok_or_else(|| bad(k)),
        };
        let number = |k: &str| match text(k).as_str() {
            "" => Ok(0),
            t => t.parse::<u16>().map(usize::from).map_err(|_| bad(k)),
        };
        if let Some(other) = ["ip", "id", "ib"].into_iter().find(|k| !text(k).is_empty()) {
            return Err(format!("Not supported here: AmneziaWG's {other}"));
        }
        let mut special = vec![];
        for packet in ["i1", "i2", "i3", "i4", "i5"].map(text).into_iter().filter(|p| !p.is_empty()) {
            expand(&packet).map_err(|e| format!("AmneziaWG: {e}"))?;
            special.push(packet);
        }
        let key = match text("header_protection_key").as_str() {
            "" => None,
            t if t.len() == 64 => Some((0..32).map(|i| u8::from_str_radix(t.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<Vec<_>>>().and_then(|k| k.try_into().ok()).ok_or_else(|| bad("header_protection_key"))?),
            t => Some(crate::proton::key(t).map_err(|_| bad("header_protection_key"))?),
        };
        let mut types = [Range::default(); 4];
        for (i, k) in ["h1", "h2", "h3", "h4"].into_iter().enumerate() {
            types[i] = range(k)?.filter(|r| r.to > 0).unwrap_or(Range { from: i as u32 + 1, to: i as u32 + 1 });
        }
        let awg = Awg {
            special,
            junk: number("jc")? as u32,
            size: Range { from: number("jmin")? as u32, to: number("jmax")?.max(number("jmin")?) as u32 },
            pads: [number("s1")?, number("s2")?, number("s3")?, number("s4")?],
            types,
            key,
            addition: range("content_padding_addition")?.filter(|r| r.to > 0),
            trailers: v["random_trailers"] == true,
            // no key is used past the server's end of it
            rekey: match range("reject_after_time")?.filter(|r| r.to > 0) {
                Some(end) => Some(range("rekey_after_time")?.unwrap_or(Range { from: 120, to: 120 })).map(|r| Range { from: r.from.min(end.from.saturating_sub(15)), to: r.to.min(end.from.saturating_sub(15)) }),
                None => range("rekey_after_time")?.filter(|r| r.to > 0),
            },
        };
        if awg.key.is_some() && awg.pads.iter().any(|p| *p < 12) {
            return Err("AmneziaWG: header_protection_key needs s1 to s4 of 12 or more".into());
        }
        let plain = Awg { special: vec![], junk: 0, size: Range::default(), pads: [0; 4], types: [1, 2, 3, 4].map(|n| Range { from: n, to: n }), key: None, addition: None, trailers: false, rekey: None };
        Ok((awg != plain).then(|| Arc::new(awg)))
    }

    /// Whether something goes first that is to look like another protocol's.
    pub fn pretends(&self) -> bool {
        !self.special.is_empty()
    }

    /// Whether a WARP peer's reserved bytes fit its messages, where WireGuard's are.
    pub fn takes_reserved(&self) -> bool {
        self.pads == [0; 4] && self.key.is_none() && self.types.iter().all(|t| t.to <= 255)
    }

    /// The age at which a tunnel's key is changed; None: WireGuard's own.
    pub fn rekey(&self) -> Option<Duration> {
        self.rekey.map(|r| Duration::from_secs(r.rand().into()))
    }

    fn cipher(&self, pad: &[u8]) -> Option<ChaCha20> {
        Some(ChaCha20::new(&self.key?.into(), pad.get(..12)?.into()))
    }
}

/// WireGuard's MAC: BLAKE2s of 16 bytes, keyed.
fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <blake2::Blake2sMac<blake2::digest::consts::U16> as KeyInit>::new_from_slice(key).expect("a key of 32 bytes at most");
    parts.iter().for_each(|p| Update::update(&mut mac, p));
    mac.finalize_fixed().into()
}

pub(crate) fn label(label: &[u8; 8], public: &[u8; 32]) -> [u8; 32] {
    blake2::Blake2s256::new().chain_update(label).chain_update(public).finalize().into()
}

/// A tunnel's messages between boringtun and the wire. The types are in the handshake's MACs, so those are made anew,
/// and the cookie one of them is keyed with is kept here.
pub struct Session {
    awg: Arc<Awg>,
    /// the server's MACs' key, its cookies', and ours
    to: [u8; 32],
    cookies: [u8; 32],
    own: [u8; 32],
    /// the last MAC sent, which a cookie answers
    last: [u8; 16],
    cookie: Option<([u8; 16], Instant)>,
    window: usize,
    /// without the special packets
    bare: bool,
}

impl Session {
    pub fn new(awg: Arc<Awg>, server: &[u8; 32], own: &[u8; 32], bare: bool) -> Session {
        Session { bare, to: label(b"mac1----", server), cookies: label(b"cookie--", server), own: label(b"mac1----", own), awg, last: [0; 16], cookie: None, window: WINDOW }
    }

    /// What goes before a handshake.
    pub fn junk(&self) -> Vec<Vec<u8>> {
        let special = self.awg.special.iter().filter(|_| !self.bare).filter_map(|t| expand(t).ok());
        special.chain((0..self.awg.junk).map(|_| random_bytes(self.awg.size.rand() as usize))).collect()
    }

    /// Bytes after a packet to go that are not its own: the other side cuts it at the length in its header.
    pub fn pad(&mut self, packet: &mut Vec<u8>) {
        let size = self.awg.pads[3] + SIZES[3] + packet.len();
        self.window = self.window.max(size);
        let room = (self.window - size) as u32;
        let more = match self.awg.addition {
            Some(range) => range.rand().min(room),
            None if self.awg.trailers => Range { from: 0, to: room }.rand(),
            None => return,
        };
        packet.resize(packet.len() + more as usize, 0);
    }

    /// WireGuard's `message` as AmneziaWG's, in `out`.
    pub fn seal(&mut self, message: &[u8], out: &mut Vec<u8>) {
        out.clear();
        let Some(kind) = message.first().map(|k| usize::from(*k).wrapping_sub(1)).filter(|k| *k < 4) else { return };
        let pad = self.awg.pads[kind];
        out.resize(pad, 0);
        let _ = getrandom::fill(out);
        out.extend_from_slice(message);
        let (pad, message) = out.split_at_mut(pad);
        message[..4].copy_from_slice(&self.awg.types[kind].rand().to_le_bytes());
        if kind < 2 && message.len() == SIZES[kind] {
            let at = SIZES[kind] - 32;
            self.last = mac(&self.to, &[&message[..at]]);
            message[at..at + 16].copy_from_slice(&self.last);
            let second = self.cookie.filter(|c| c.1.elapsed() < COOKIE_LIFE).map_or([0; 16], |c| mac(&c.0, &[&message[..at + 16]]));
            message[at + 16..].copy_from_slice(&second);
        }
        if let Some(mut cipher) = self.awg.cipher(pad) {
            let header = if kind == 3 { HEADER } else { message.len() };
            cipher.apply_keystream(&mut message[..header]);
        }
        if kind < 3 && self.awg.trailers {
            let room = self.window.saturating_sub(out.len()) as u32;
            out.extend(random_bytes(Range { from: 0, to: room }.rand() as usize));
        }
    }

    /// Where WireGuard's message is in `packet`, made so in place; None for what is no message, and for a cookie, kept.
    pub fn open(&mut self, packet: &mut [u8]) -> Option<ops::Range<usize>> {
        let mut keystream = [0u8; 4];
        let mut cipher = self.awg.cipher(packet);
        if self.awg.key.is_some() {
            cipher.as_mut()?.apply_keystream(&mut keystream);
        }
        let (kind, first) = (0..4).find_map(|kind| {
            let (pad, least) = (self.awg.pads[kind], self.awg.pads[kind] + SIZES[kind]);
            if packet.len() < least || kind < 3 && packet.len() > least && !self.awg.trailers {
                return None;
            }
            let first: [u8; 4] = std::array::from_fn(|i| packet[pad + i] ^ keystream[i]);
            let range = self.awg.types[kind];
            (range.from..=range.to).contains(&u32::from_le_bytes(first)).then_some((kind, first))
        })?;
        let start = self.awg.pads[kind];
        let end = if kind == 3 { packet.len() } else { start + SIZES[kind] };
        let message = &mut packet[start..end];
        if let Some(mut cipher) = cipher {
            let header = if kind == 3 { HEADER } else { message.len() };
            cipher.apply_keystream(&mut message[4..header]);
        }
        message[..4].copy_from_slice(&first);
        if kind < 2 {
            let at = SIZES[kind] - 32;
            if mac(&self.own, &[&message[..at]])[..] != message[at..at + 16] {
                return None;
            }
            message[..4].copy_from_slice(&(kind as u32 + 1).to_le_bytes());
            let first = mac(&self.own, &[&message[..at]]);
            message[at..at + 16].copy_from_slice(&first);
        }
        if kind == 2 {
            let cipher = <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(&self.cookies.into());
            let cookie = cipher.decrypt(message[8..32].into(), Payload { msg: &message[32..64], aad: &self.last }).ok()?;
            self.cookie = Some((cookie.try_into().ok()?, Instant::now()));
            return None;
        }
        message[..4].copy_from_slice(&(kind as u32 + 1).to_le_bytes());
        self.window = self.window.max(end);
        Some(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use serde_json::json;

    /// Both sides of a tunnel on boringtun, everything between them as `config` has it.
    fn talks(config: Value) {
        let awg = Awg::parse(&config).unwrap().unwrap_or_else(|| panic!("{config} sets something"));
        let keys = [[5u8; 32], [6u8; 32]];
        let public = keys.map(|k| PublicKey::from(&StaticSecret::from(k)).to_bytes());
        let mut tunns = [0, 1].map(|i| Tunn::new(StaticSecret::from(keys[i]), PublicKey::from(public[1 - i]), None, None, i as u32, None));
        let mut ends = [0, 1].map(|i| Session::new(awg.clone(), &public[1 - i], &public[i], false));
        let packet = crate::packet::udp("10.0.0.1".parse().unwrap(), 9, "10.0.0.2".parse().unwrap(), 9, &[7; 100]).unwrap();
        let (mut out, mut wire, mut got) = (vec![0; 2048], Vec::new(), 0);
        let mut padded = packet.clone();
        ends[0].pad(&mut padded);
        // the handshake, then the packet that waited for it, there and back
        let mut next = match tunns[0].encapsulate(&padded, &mut out) { TunnResult::WriteToNetwork(b) => b.to_vec(), _ => panic!() };
        let mut to = 1;
        for _ in 0..6 {
            ends[1 - to].seal(&next, &mut wire);
            let kind = usize::from(next[0]) - 1;
            assert!(wire.len() >= next.len() + awg.pads[kind] && (awg.trailers || wire.len() == next.len() + awg.pads[kind]));
            let at = ends[to].open(&mut wire).unwrap_or_else(|| panic!("{config}: message {} not read", kind + 1));
            next = match tunns[to].decapsulate(None, &wire[at], &mut out) {
                TunnResult::WriteToNetwork(b) => b.to_vec(),
                TunnResult::WriteToTunnelV4(p, _) => {
                    assert_eq!(p, packet);
                    got += 1;
                    let mut back = packet.clone();
                    ends[to].pad(&mut back);
                    let TunnResult::WriteToNetwork(b) = tunns[to].encapsulate(&back, &mut out) else { panic!() };
                    b.to_vec()
                }
                TunnResult::Done => match tunns[to].encapsulate(&packet, &mut out) { TunnResult::WriteToNetwork(b) => b.to_vec(), _ => panic!() },
                other => panic!("{config}: {other:?}"),
            };
            to = 1 - to;
        }
        assert!(got >= 2, "{config}: {got}");
    }

    #[test]
    fn every_version_is_read_back() {
        talks(json!({"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 90, "h1": "1234567", "h2": "7654321", "h3": "3", "h4": "99999999"}));
        talks(json!({"s1": 15, "s2": 20, "s3": 9, "s4": 7, "h1": "100-200", "h2": "300-400", "h3": "500-600", "h4": "700-4294967295"}));
        let key = "0f".repeat(32);
        talks(json!({"s1": 12, "s2": 13, "s3": 14, "s4": 15, "header_protection_key": key, "random_trailers": true, "h1": 9, "h2": 10, "h3": 11, "h4": "12-15"}));
        talks(json!({"s1": 12, "s2": 12, "s3": 12, "s4": 12, "header_protection_key": key, "content_padding_addition": "1-40"}));
    }

    #[test]
    fn a_config_says_what_it_cannot() {
        assert_eq!(Awg::parse(&Value::Null).unwrap(), None);
        assert_eq!(Awg::parse(&json!({"h1": "1", "h2": "2", "h3": 3, "h4": 4, "s1": 0})).unwrap(), None, "plain WireGuard");
        for wrong in [json!({"h1": "9-3"}), json!({"i1": "<q 3>"}), json!({"header_protection_key": "00"}), json!({"header_protection_key": "0f".repeat(32), "s1": 12}), json!({"ip": "quic"}), json!({"s1": 70000})] {
            assert!(Awg::parse(&wrong).is_err(), "{wrong}");
        }
        let rekey = |v: Value| Awg::parse(&v).unwrap().unwrap().rekey().unwrap().as_secs();
        assert_eq!(rekey(json!({"rekey_after_time": 60})), 60);
        assert_eq!(rekey(json!({"reject_after_time": "100-120"})), 85, "before the server drops the key");
        let session = Session::new(Awg::parse(&json!({"jc": 3, "jmin": 10, "jmax": 20, "i1": "<b 0x0102><r 4>"})).unwrap().unwrap(), &[0; 32], &[0; 32], false);
        let junk = session.junk();
        assert_eq!((junk.len(), &junk[0][..2], junk[0].len()), (4, &[1u8, 2][..], 6));
        assert!(junk[1..].iter().all(|p| (10..=20).contains(&p.len())));
    }
}
