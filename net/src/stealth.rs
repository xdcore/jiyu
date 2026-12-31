//! Jiyu Stealth: WireGuard as only Jiyu and its own server (jiyu_serverside) speak it. Over UDP each packet has the look of a QUIC
//! connection's that is under way: the short header (RFC 9000, 17.3.1), its flags and number masked by what follows (RFC 9001,
//! 5.4), and with no connection ID, as a browser's own has none: WireGuard's receiver is masked too, or a number that is one more after
//! every two minutes would tell what this is. It is 7 bytes shorter than WireGuard's, and nothing in it is the same in two packets but QUIC's own fixed bit. Over TCP it
//! is Proton's Stealth, TunSafe's frames in a browser's TLS (crate::tunsafe), or the same frames in a WebSocket, which a
//! Cloudflare Worker passes on.

use crate::noise::{Range, random_bytes};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ring::aead::quic;
use serde_json::Value;

/// WireGuard's messages' lengths, by type: an initiation's, its answer's, a cookie's
const SIZES: [usize; 3] = [148, 92, 64];
const DATA: u8 = 4;
/// Its data's header: type, receiver, counter
const LONG: usize = 16;
/// Ours: the flags, the receiver, the counter's low half. A key lives 180 s, too little for 2^32 packets
const SHORT: usize = 1 + 4 + 4;
const TAG: usize = 16;
/// The least data of a packet, an IP header: what is shorter is a keepalive, and what follows its tag random
const LEAST: usize = 20;
/// Before a handshake's message: the flags, and the nonce it is enciphered with
const START: usize = 1 + 12;

/// How a config's server is reached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    Udp,
    Tcp,
    /// a Worker's WebSocket
    Worker,
}

/// A WireGuard config's `stealth`.
#[derive(Clone, Debug, PartialEq)]
pub struct Stealth {
    pub way: Way,
    /// the name TLS asks for: the Worker's, where the server's address is not it, or any site's
    pub host: String,
}

impl Stealth {
    /// None when it has none.
    pub fn parse(v: &Value) -> Result<Option<Stealth>, String> {
        if v.is_null() {
            return Ok(None);
        }
        let way = match v["way"].as_str().unwrap_or("") {
            "" | "udp" => Way::Udp,
            "tcp" => Way::Tcp,
            "worker" => Way::Worker,
            other => return Err(format!("Jiyu Stealth: the way {other}")),
        };
        Ok(Some(Stealth { way, host: v["host"].as_str().unwrap_or("").trim().into() }))
    }
}

/// Where the server's WebSocket is: only who knows its key asks for it.
pub fn path(server: &[u8; 32]) -> String {
    let name: String = crate::awg::label(b"jiyu-ws-", server)[..12].iter().map(|b| format!("{b:02x}")).collect();
    format!("/{name}")
}

/// How many random bytes follow a handshake's message, whose length would tell what it is. An initiation is 201 to 541 bytes with them and its
/// answer 145 to 485, so that neither tells which it is: a game's own lengths, and never too long for the least line there is (576).
fn padding() -> usize {
    Range { from: 40, to: 380 }.rand() as usize
}

/// WireGuard's messages between boringtun and the wire. Its keys are of the server's public key, which never goes over the wire.
pub struct Veil {
    /// each gives 5 bytes: the first the flags' and the receiver's, the second the counter's
    masks: [quic::HeaderProtectionKey; 2],
    handshake: [u8; 32],
}

impl Veil {
    pub fn new(server: &[u8; 32]) -> Veil {
        // a change to what goes over the wire has labels of its own, so that the two versions do not half understand each other
        let keys = crate::awg::label(b"jiyu-m2-", server);
        let mask = |key| quic::HeaderProtectionKey::new(&quic::AES_128, key).expect("a key of 16 bytes");
        Veil { masks: [mask(&keys[..16]), mask(&keys[16..])], handshake: crate::awg::label(b"jiyu-h2-", server) }
    }

    fn mask(&self, packet: &[u8]) -> [u8; SHORT] {
        let [a, b] = self.masks.each_ref().map(|key| key.new_mask(&packet[SHORT..SHORT + 16]).expect("a sample of 16 bytes"));
        [a[0], a[1], a[2], a[3], a[4], b[0], b[1], b[2], b[3]]
    }

    fn flags(kind: u8, mask: [u8; SHORT]) -> u8 {
        0x40 | kind ^ mask[0] & 0x1f
    }

    /// A data message made a packet where it is: how long that is.
    pub fn shorten(&self, message: &mut [u8]) -> usize {
        let id_and_number: [u8; 8] = message[4..12].try_into().expect("8 bytes");
        message.copy_within(LONG.., SHORT);
        let mask = self.mask(message);
        message[0] = Self::flags(DATA, mask);
        message[1..SHORT].iter_mut().zip(id_and_number).zip(&mask[1..]).for_each(|((to, b), m)| *to = b ^ m);
        message.len() - (LONG - SHORT)
    }

    /// WireGuard's `message` as a packet, in `out`.
    pub fn seal(&self, message: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if message.first() == Some(&DATA) {
            out.extend_from_slice(message);
            let size = self.shorten(out);
            out.truncate(size);
            if size < SHORT + LEAST + TAG {
                out.extend(random_bytes(Range { from: 0, to: (SHORT + LEAST + TAG - 1 - size) as u32 }.rand() as usize));
            }
            return;
        }
        out.extend(random_bytes(START));
        out.extend_from_slice(message);
        let nonce: [u8; 12] = out[1..START].try_into().expect("12 bytes");
        ChaCha20::new(&self.handshake.into(), &nonce.into()).apply_keystream(&mut out[START..]);
        out.extend(random_bytes(padding()));
        out[0] = Self::flags(message[0], self.mask(out));
    }

    /// WireGuard's message of `packet`, in `out`; false for what is none.
    pub fn open(&self, packet: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        if packet.len() < SHORT + TAG || packet[0] & 0xe0 != 0x40 {
            return false;
        }
        let mask = self.mask(packet);
        match (packet[0] ^ mask[0]) & 0x1f {
            DATA => {
                out.extend([DATA, 0, 0, 0]);
                out.extend(packet[1..SHORT].iter().zip(&mask[1..]).map(|(b, m)| b ^ m));
                out.extend([0; 4]);
                let end = if packet.len() < SHORT + LEAST + TAG { SHORT + TAG } else { packet.len() };
                out.extend_from_slice(&packet[SHORT..end]);
                true
            }
            kind @ 1..DATA => {
                let Some(message) = packet.get(START..START + SIZES[usize::from(kind) - 1]) else { return false };
                out.extend_from_slice(message);
                let nonce: [u8; 12] = packet[1..START].try_into().expect("12 bytes");
                ChaCha20::new(&self.handshake.into(), &nonce.into()).apply_keystream(out);
                out[..4] == [kind, 0, 0, 0]
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use serde_json::json;

    /// Both sides of a tunnel on boringtun: every message goes through as a packet, of which a filter can say nothing.
    #[test]
    fn a_tunnel_in_quics_look() {
        let keys = [[5u8; 32], [6u8; 32]];
        let public = keys.map(|k| PublicKey::from(&StaticSecret::from(k)).to_bytes());
        let mut tunns = [0, 1].map(|i| Tunn::new(StaticSecret::from(keys[i]), PublicKey::from(public[1 - i]), None, Some(25), 7 + i as u32, None));
        let veil = Veil::new(&public[1]);
        let packet = crate::packet::udp("10.0.0.1".parse().unwrap(), 9, "10.0.0.2".parse().unwrap(), 9, &[7; 100]).unwrap();
        let (mut out, mut wire, mut message, mut got, mut lengths) = (vec![0; 2048], Vec::new(), Vec::new(), 0, Vec::new());
        let TunnResult::WriteToNetwork(first) = tunns[0].encapsulate(&packet, &mut out) else { panic!() };
        let (mut next, mut to) = (first.to_vec(), 1);
        for _ in 0..40 {
            veil.seal(&next, &mut wire);
            assert_eq!(wire[0] & 0xc0, 0x40, "QUIC's short header");
            if next[0] == 4 && next.len() > 32 {
                assert_eq!(wire.len(), next.len() - 7);
            } else {
                lengths.push(wire.len());
            }
            assert!(veil.open(&wire, &mut message));
            assert_eq!(message, next, "WireGuard's own message");
            next = match tunns[to].decapsulate(None, &message, &mut out) {
                TunnResult::WriteToNetwork(b) => b.to_vec(),
                other => {
                    got += usize::from(matches!(other, TunnResult::WriteToTunnelV4(p, _) if *p == packet));
                    let TunnResult::WriteToNetwork(b) = tunns[to].encapsulate(&packet, &mut out) else { panic!() };
                    b.to_vec()
                }
            };
            to = 1 - to;
        }
        assert!(got > 30, "{got}");
        assert!(lengths.len() >= 3 && !lengths.contains(&148) && !lengths.contains(&32), "{lengths:?}");
        assert!(!Veil::new(&public[0]).open(&wire, &mut message) || message != next, "another server's key");
    }

    /// Of many packets with the same content no byte stands still, and a session's number that is one more changes nothing one could see.
    #[test]
    fn no_byte_tells_what_it_is() {
        let veil = Veil::new(&[9; 32]);
        let (mut wire, mut same, mut both) = (Vec::new(), [(0u8, 0xffu8); 60], (0u32, u32::MAX));
        for i in 0..2000u32 {
            let mut data = [&[4u8, 0, 0, 0, 1 + (i / 200) as u8, 2, 3, 4][..], &u64::from(i).to_le_bytes()].concat();
            data.extend(random_bytes(60));
            veil.seal(&data, &mut wire);
            wire.iter().zip(&mut same).for_each(|(b, s)| *s = (s.0 | b, s.1 & b));
            let [receiver, counter] = [1, 5].map(|at| u32::from_le_bytes(wire[at..at + 4].try_into().unwrap()));
            both = (both.0 | receiver ^ counter, both.1 & (receiver ^ counter));
        }
        assert_eq!(both, (u32::MAX, 0), "one mask for the two would show what they are together");
        for (i, (any, all)) in same.into_iter().enumerate() {
            match i {
                0 => assert_eq!((any, all), (0x5f, 0x40), "the flags but for the spin bit, which a connection may leave alone"),
                _ => assert_eq!((any, all), (0xff, 0), "byte {i}"),
            }
        }
    }

    #[test]
    fn garbage_is_none() {
        let (veil, mut out) = (Veil::new(&[9; 32]), Vec::new());
        for i in 0..20_000 {
            assert!(!veil.open(&random_bytes(i % 1500), &mut out) || out[0] == 4, "a handshake of random bytes");
        }
        for short in 0..40 {
            veil.open(&vec![0x40; short], &mut out);
        }
        // what goes before a handshake as noise
        assert!(!veil.open(&crate::noise::expand("<b 0x000100002112a442><r 12>").unwrap(), &mut out));
    }

    #[test]
    fn a_config_says_its_way() {
        assert_eq!(Stealth::parse(&Value::Null).unwrap(), None);
        assert_eq!(Stealth::parse(&json!({})).unwrap().unwrap().way, Way::Udp);
        assert_eq!(Stealth::parse(&json!({"way": "worker", "host": "a.test"})).unwrap().unwrap(), Stealth { way: Way::Worker, host: "a.test".into() });
        assert!(Stealth::parse(&json!({"way": "icmp"})).is_err());
        assert_eq!(path(&[1; 32]).len(), 25);
    }
}
