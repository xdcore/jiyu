//! Jiyu Stealth: WireGuard as only Jiyu and its own server (jiyu_serverside) speak it. Over UDP it has the look of a video call by a
//! TURN server: what goes before (crate::turn), then each packet in the channel (RFC 8656, 12.4) with RTP's header (RFC 3550, 5.1), after which
//! a call has ciphertext (SRTP) and so has this: WireGuard's own header, 7 bytes shorter and masked as QUIC's is (RFC 9001, 5.4), and its data. All
//! of the header is masked anew in each packet, the receiver too, or a number that is one more after every two minutes would tell what this
//! is. Over TCP it is Proton's Stealth, TunSafe's frames in a browser's TLS (crate::tunsafe), or the same frames in a WebSocket, which a
//! Cloudflare Worker passes on.

use crate::noise::{Range, random_bytes};
use crate::turn::{self, CHANNEL};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ring::aead::quic;
use serde_json::Value;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

/// WireGuard's messages' lengths, by type: an initiation's, its answer's, a cookie's
const SIZES: [usize; 3] = [148, 92, 64];
const DATA: u8 = 4;
/// Its data's header: type, receiver, counter
const LONG: usize = 16;
/// The channel's number and the length of what is in it, and RTP's header
const CALL: usize = 4 + 12;
/// Ours after that: the type, the receiver, the counter's low half. A key lives 180 s, too little for 2^32 packets
const SHORT: usize = 1 + 4 + 4;
const HEAD: usize = CALL + SHORT;
const TAG: usize = 16;
/// The least data of a packet, an IP header: what is shorter is a keepalive, and what follows its tag random
const LEAST: usize = 20;
/// Before a handshake's message: the type, and the nonce it is enciphered with
const START: usize = CALL + 1 + 12;
/// RTP's version, with no extension; the first type that is a call's own to give, video's as a rule, and its clock
const VERSION: u8 = 0x80;
const VIDEO: u8 = 96;
const FRAMES: u64 = 30;
const CLOCK: u32 = 90_000;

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

/// How many random bytes follow a handshake's message, whose length would tell what it is: a call's own lengths, and never too long for the
/// least line there is (576).
fn padding() -> usize {
    Range { from: 40, to: 380 }.rand() as usize
}

/// WireGuard's messages between boringtun and the wire, for one tunnel, as what this side sends is one stream of a call. Its keys are of the
/// server's public key, which never goes over the wire.
pub struct Veil {
    /// each gives 5 bytes: the first the type's and the receiver's, the second the counter's
    masks: [quic::HeaderProtectionKey; 2],
    handshake: [u8; 32],
    turn: turn::Client,
    /// RTP's: whose stream it is, the number of the next packet, and the time it began at, by its own clock
    source: AtomicU32,
    number: AtomicU32,
    time: AtomicU32,
    began: Instant,
    /// when the next keepalive is due, in ms after `began`
    rest: AtomicU64,
}

impl Veil {
    /// The room `dress` needs before a data message.
    pub const BEFORE: usize = HEAD - LONG;

    pub fn new(server: &[u8; 32]) -> Veil {
        // a change to what goes over the wire has labels of its own, so that the two versions do not half understand each other
        let keys = crate::awg::label(b"jiyu-m3-", server);
        let mask = |key| quic::HeaderProtectionKey::new(&quic::AES_128, key).expect("a key of 16 bytes");
        let veil = Veil {
            masks: [mask(&keys[..16]), mask(&keys[16..])], handshake: crate::awg::label(b"jiyu-h3-", server), turn: turn::Client::new(turn::secret(server)),
            source: AtomicU32::default(), number: AtomicU32::default(), time: AtomicU32::default(), began: Instant::now(), rest: AtomicU64::default(),
        };
        veil.begin();
        veil
    }

    /// A stream of its own for a new socket.
    fn begin(&self) {
        let any = || Range { from: 1, to: u32::MAX }.rand();
        self.source.store(any(), Relaxed);
        self.time.store(any(), Relaxed);
        // the lower half, as SRTP would have it: the first packets may be lost, and the count of rounds with them (RFC 3711, 3.3.1)
        self.number.store(any() & 0x7fff, Relaxed);
        self.rests();
    }

    /// What a call's client says to its TURN server first, on a connected socket that nobody else reads yet. For each new socket.
    /// `slowly`: by a way whose answers take seconds.
    pub async fn join(&self, socket: &tokio::net::UdpSocket, slowly: bool) -> std::io::Result<()> {
        self.turn.join(socket, if slowly { crate::turn::JOIN_SLOWLY } else { crate::turn::JOIN }).await?;
        self.begin();
        Ok(())
    }

    /// What such a client says now and then, to go on the socket as it is. To be asked by a timer.
    pub fn due(&self) -> Option<[Vec<u8>; 2]> {
        self.turn.due()
    }

    /// Whether it is time for a keepalive, which comes at no regular time. To be asked by a timer.
    pub fn rests(&self) -> bool {
        let (now, due) = (self.began.elapsed().as_millis() as u64, self.rest.load(Relaxed));
        if now >= due {
            self.rest.store(now + u64::from(Range { from: 15_000, to: 25_000 }.rand()), Relaxed);
        }
        now >= due
    }

    fn mask(&self, packet: &[u8]) -> [u8; SHORT] {
        let [a, b] = self.masks.each_ref().map(|key| key.new_mask(&packet[HEAD..HEAD + 16]).expect("a sample of 16 bytes"));
        [a[0], a[1], a[2], a[3], a[4], b[0], b[1], b[2], b[3]]
    }

    /// The channel's and RTP's headers, for all of `packet`.
    fn call(&self, packet: &mut [u8]) {
        let frame = self.began.elapsed().as_millis() as u64 * FRAMES / 1000;
        let time = self.time.load(Relaxed).wrapping_add((frame as u32).wrapping_mul(CLOCK / FRAMES as u32));
        // a frame's last packet is marked, and is as a rule not a full one
        let last = if packet.len() < 1000 { 0x80 } else { 0 };
        let length = (packet.len() - 4) as u16;
        packet[..2].copy_from_slice(&CHANNEL);
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[4..6].copy_from_slice(&[VERSION, VIDEO | last]);
        packet[6..8].copy_from_slice(&(self.number.fetch_add(1, Relaxed) as u16).to_be_bytes());
        packet[8..12].copy_from_slice(&time.to_be_bytes());
        packet[12..CALL].copy_from_slice(&self.source.load(Relaxed).to_be_bytes());
    }

    /// `packet`, which has BEFORE bytes of room and then a data message, made what goes over the wire.
    pub fn dress(&self, packet: &mut [u8]) {
        let id_and_number: [u8; 8] = packet[Self::BEFORE + 4..Self::BEFORE + 12].try_into().expect("8 bytes");
        let mask = self.mask(packet);
        self.call(packet);
        packet[CALL] = DATA ^ mask[0];
        packet[CALL + 1..HEAD].iter_mut().zip(id_and_number).zip(&mask[1..]).for_each(|((to, b), m)| *to = b ^ m);
    }

    /// WireGuard's `message` as a packet, in `out`.
    pub fn seal(&self, message: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if message.first() == Some(&DATA) {
            out.resize(Self::BEFORE, 0);
            out.extend_from_slice(message);
            let least = HEAD + LEAST + TAG;
            if out.len() < least {
                out.extend(random_bytes(Range { from: 0, to: (least - 1 - out.len()) as u32 }.rand() as usize));
            }
            return self.dress(out);
        }
        out.extend(random_bytes(START));
        out.extend_from_slice(message);
        let nonce: [u8; 12] = out[CALL + 1..START].try_into().expect("12 bytes");
        ChaCha20::new(&self.handshake.into(), &nonce.into()).apply_keystream(&mut out[START..]);
        out.extend(random_bytes(padding()));
        self.call(out);
        out[CALL] = message[0] ^ self.mask(out)[0];
    }

    /// WireGuard's message of `packet`, in `out`; false for what is none.
    pub fn open(&self, packet: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        if packet.len() < HEAD + TAG || packet[..2] != CHANNEL || packet[2..4] != ((packet.len() - 4) as u16).to_be_bytes() || packet[4] != VERSION {
            return false;
        }
        let mask = self.mask(packet);
        match packet[CALL] ^ mask[0] {
            DATA => {
                out.extend([DATA, 0, 0, 0]);
                out.extend(packet[CALL + 1..HEAD].iter().zip(&mask[1..]).map(|(b, m)| b ^ m));
                out.extend([0; 4]);
                let end = if packet.len() < HEAD + LEAST + TAG { HEAD + TAG } else { packet.len() };
                out.extend_from_slice(&packet[HEAD..end]);
                true
            }
            kind @ 1..DATA => {
                let Some(message) = packet.get(START..START + SIZES[usize::from(kind) - 1]) else { return false };
                out.extend_from_slice(message);
                let nonce: [u8; 12] = packet[CALL + 1..START].try_into().expect("12 bytes");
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
    fn a_tunnel_in_a_calls_look() {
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
            assert_eq!((&wire[..2], usize::from(u16::from_be_bytes([wire[2], wire[3]])), wire[4]), (&CHANNEL[..], wire.len() - 4, 0x80), "a channel's, with RTP in it");
            if next[0] == 4 && next.len() > 32 {
                assert_eq!(wire.len(), next.len() + 9);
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
        let first = veil.number.load(Relaxed) as u16;
        let (mut wire, mut same, mut both) = (Vec::new(), [(0u8, 0xffu8); 80], (0u32, u32::MAX));
        for i in 0..2000u32 {
            let mut data = [&[4u8, 0, 0, 0, 1 + (i / 200) as u8, 2, 3, 4][..], &u64::from(i).to_le_bytes()].concat();
            data.extend(random_bytes(60));
            veil.seal(&data, &mut wire);
            assert_eq!(u16::from_be_bytes([wire[6], wire[7]]), first.wrapping_add(i as u16), "RTP's number goes on past every session of WireGuard's");
            wire.iter().zip(&mut same).for_each(|(b, s)| *s = (s.0 | b, s.1 & b));
            let [receiver, counter] = [CALL + 1, CALL + 5].map(|at| u32::from_le_bytes(wire[at..at + 4].try_into().unwrap()));
            both = (both.0 | receiver ^ counter, both.1 & (receiver ^ counter));
        }
        assert_eq!(both, (u32::MAX, 0), "one mask for the two would show what they are together");
        for (i, (any, all)) in same.into_iter().enumerate() {
            match i {
                // the channel, the length, the version, the type, and later whose stream it is
                0..=5 | 12..CALL => assert_eq!(any, all, "byte {i}"),
                // RTP's number and time go on as they do
                6..12 => {}
                _ => assert_eq!((any, all), (0xff, 0), "byte {i}"),
            }
        }
    }

    #[test]
    fn garbage_is_none() {
        let (veil, mut out) = (Veil::new(&[9; 32]), Vec::new());
        for i in 0..20_000 {
            let mut packet = random_bytes(i % 1500);
            if packet.len() > CALL { veil.call(&mut packet) }
            assert!(!veil.open(&packet, &mut out) || out[0] == 4, "a handshake of random bytes");
        }
        for short in 0..40 {
            veil.open(&vec![0x40; short], &mut out);
        }
        assert!(!veil.rests(), "a keepalive is not due at once");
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
