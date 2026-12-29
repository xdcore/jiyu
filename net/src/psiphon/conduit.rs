//! Psiphon's Conduit ("in-proxy"): a volunteer's device in another country carries the connection to a server. A broker pairs
//! the two: it is asked over HTTPS through a CDN, in packets of Noise that are hidden once more under a key all clients have;
//! then WebRTC goes to the device, and Psiphon's own SSH on that, so the volunteer sees none of it.

use super::edges::{CDNS, drawn};
use super::entry::Server;
use super::{Finder, Way, other};
use crate::cbor::Cbor;
use crate::front::Http;
use crate::noise::random_bytes;
use crate::sealed::between;
use crate::v2ray::Stream;
use crate::webrtc::{self, Channel, Nat, Offer};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use blake2::{Blake2b512, Digest};
use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a broker may take to pair us, and for the rest that it is asked
const PAIR: Duration = Duration::from_secs(30);
const ASK: Duration = Duration::from_secs(12);
/// Before each try of a CDN that is not that of Psiphon's own servers
const OTHERS: Duration = Duration::from_secs(4);
const FRONTED: &str = "FRONTED-MEEK-CDN-OSSH";

const SESSION_PACKET: u8 = 1;
const ROUND_TRIP: u8 = 2;
const OFFER: u8 = 7;
const PAIRED: u8 = 8;
const RELAYED: u8 = 9;
const RELAY: u8 = 10;

/// The fields of a server's entry by number, and how Go packs each: '=' as it is, 'x' hex, '6' base64, 'r' that with no padding, 'n' a
/// number written as text.
const PACKED: [(&str, i64, u8); 44] = [
    ("tag", 1, b'6'), ("ipAddress", 2, b'='), ("webServerPort", 3, b'n'), ("webServerSecret", 4, b'x'), ("webServerCertificate", 5, b'='), ("sshPort", 6, b'='),
    ("sshUsername", 7, b'='), ("sshPassword", 8, b'x'), ("sshHostKey", 9, b'6'), ("sshObfuscatedPort", 10, b'='), ("sshObfuscatedQUICPort", 11, b'='),
    ("limitQUICVersions", 12, b'='), ("sshObfuscatedTapdancePort", 13, b'='), ("sshObfuscatedConjurePort", 14, b'='), ("sshObfuscatedKey", 15, b'x'),
    ("capabilities", 16, b'='), ("region", 17, b'='), ("providerID", 18, b'x'), ("frontingProviderID", 19, b'x'), ("tlsOSSHPort", 20, b'='),
    ("meekServerPort", 21, b'='), ("meekCookieEncryptionPublicKey", 22, b'6'), ("meekObfuscatedKey", 23, b'x'), ("meekFrontingHost", 24, b'='),
    ("meekFrontingHosts", 25, b'='), ("meekFrontingDomain", 26, b'='), ("meekFrontingAddresses", 27, b'='), ("meekFrontingAddressesRegex", 28, b'='),
    ("meekFrontingDisableSNI", 29, b'='), ("tacticsRequestPublicKey", 30, b'6'), ("tacticsRequestObfuscatedKey", 31, b'6'), ("configurationVersion", 32, b'='),
    ("signature", 33, b'6'), ("disableHTTPTransforms", 34, b'='), ("disableObfuscatedQUICTransforms", 35, b'='), ("disableOSSHTransforms", 36, b'='),
    ("disableOSSHPrefix", 37, b'='), ("inproxySessionPublicKey", 38, b'r'), ("inproxySessionRootObfuscationSecret", 39, b'r'), ("inproxySSHPort", 40, b'='),
    ("inproxyOSSHPort", 41, b'='), ("inproxyQUICPort", 42, b'='), ("inproxyMeekPort", 43, b'='), ("inproxyTlsOSSHPort", 44, b'='),
];

fn hex(text: &str) -> Option<Vec<u8>> {
    (text.len() % 2 == 0 && text.is_ascii()).then(|| (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()).collect()).flatten()
}

/// A server's signed entry as a broker reads it.
fn packed(entry: &serde_json::Map<String, Value>) -> Option<Vec<u8>> {
    let (mut known, mut others) = (vec![], vec![]);
    for (name, value) in entry {
        let Some((_, key, how)) = PACKED.iter().find(|(n, ..)| n == name) else {
            others.push((Cbor::Text(name.clone()), value.into()));
            continue;
        };
        let text = value.as_str().unwrap_or_default();
        let value = match how {
            b'x' => Cbor::Bytes(hex(text)?),
            b'6' => Cbor::Bytes(STANDARD.decode(text).ok()?),
            b'r' => Cbor::Bytes(STANDARD_NO_PAD.decode(text).ok()?),
            b'n' => Cbor::Int(text.parse().ok()?),
            _ => value.into(),
        };
        known.push((Cbor::Int(*key), value));
    }
    Some(Cbor::fields([(1, Some(Cbor::Map(known))), (2, (!others.is_empty()).then_some(Cbor::Map(others)))]).to_vec())
}

/// Go's Varint, and Uvarint.
fn varint(n: i64) -> Vec<u8> {
    uvarint(((n << 1) ^ (n >> 63)) as u64)
}
fn uvarint(mut n: u64) -> Vec<u8> {
    let mut out = vec![];
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}
/// A Uvarint at the front of `data`, and what is after it.
fn read_uvarint(data: &[u8]) -> Option<(u64, &[u8])> {
    let end = data.iter().take(10).position(|b| b & 0x80 == 0)?;
    Some((data[..=end].iter().rev().fold(0, |n, b| n << 7 | u64::from(b & 0x7f)), &data[end + 1..]))
}

/// A message of theirs, after what it is.
fn record(kind: u8, value: &Cbor) -> Vec<u8> {
    let value = value.to_vec();
    [&[1, kind][..], &uvarint(value.len() as u64), &value].concat()
}
fn read_record(kind: u8, data: &[u8]) -> Option<Cbor> {
    let (length, value) = read_uvarint(data.strip_prefix(&[1, kind])?)?;
    (length == value.len() as u64).then(|| Cbor::read(value)).flatten()
}

fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Blake2b512::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}
fn hmac(key: &[u8; 64], parts: &[&[u8]]) -> [u8; 64] {
    let pad = |with: u8| -> [u8; 128] { std::array::from_fn(|i| key.get(i).copied().unwrap_or(0) ^ with) };
    let inner = hash(&[&[&pad(0x36)[..]], parts].concat());
    hash(&[&pad(0x5c), &inner])
}
fn hkdf(key: &[u8; 64], input: &[u8]) -> [[u8; 64]; 2] {
    let secret = hmac(key, &[input]);
    let first = hmac(&secret, &[&[1]]);
    [first, hmac(&secret, &[&first, &[2]])]
}

fn chacha(key: &[u8; 64]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key[..32]).expect("32 bytes"))
}
fn counted(n: u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

/// Noise_XK_25519_ChaChaPoly_BLAKE2b, the initiator's side.
struct Noise {
    chain: [u8; 64],
    hash: [u8; 64],
    key: Option<LessSafeKey>,
    count: u64,
    /// ours for this session, public and private, and those that last
    once: ([u8; 32], [u8; 32]),
    own: ([u8; 32], [u8; 32]),
}

impl Noise {
    fn new(prologue: &[u8], server: &[u8; 32]) -> (Noise, Vec<u8>) {
        let mut start = [0; 64];
        start[..33].copy_from_slice(b"Noise_XK_25519_ChaChaPoly_BLAKE2b");
        let mut n = Noise { chain: start, hash: start, key: None, count: 0, once: crate::sealed::x25519(), own: crate::sealed::x25519() };
        n.mix(prologue);
        n.mix(server);
        let public = n.once.0;
        n.mix(&public);
        n.agree(&n.once.1.clone(), server);
        let tag = n.seal(&[]);
        (n, [&public[..], &tag].concat())
    }

    fn mix(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    fn agree(&mut self, ours: &[u8; 32], theirs: &[u8; 32]) {
        let mut shared = [0; 32];
        // SAFETY: three buffers of 32 bytes
        unsafe { btls_sys::X25519(shared.as_mut_ptr(), ours.as_ptr(), theirs.as_ptr()) };
        let [chain, key] = hkdf(&self.chain, &shared);
        (self.chain, self.key, self.count) = (chain, Some(chacha(&key)), 0);
    }

    fn seal(&mut self, text: &[u8]) -> Vec<u8> {
        let mut out = text.to_vec();
        self.key.as_ref().expect("agreed").seal_in_place_append_tag(counted(self.count), Aad::from(&self.hash), &mut out).expect("a short message");
        self.count += 1;
        self.mix(&out);
        out
    }

    /// Takes their answer, and makes the last message with `first` in it; the keys that seal and open what follows.
    fn finish(mut self, answer: &[u8], first: &[u8]) -> io::Result<(Vec<u8>, LessSafeKey, LessSafeKey)> {
        let (theirs, sealed) = answer.split_first_chunk::<32>().filter(|(_, tag)| tag.len() == 16).ok_or_else(|| other("the broker's answer"))?;
        self.mix(theirs);
        self.agree(&self.once.1.clone(), theirs);
        self.key.as_ref().expect("agreed").open_in_place(counted(0), Aad::from(&self.hash), &mut sealed.to_vec()).map_err(|_| other("a broker of another key"))?;
        self.count = 1;
        self.mix(sealed);
        let mut last = self.seal(&self.own.0.clone());
        self.agree(&self.own.1.clone(), theirs);
        last.extend(self.seal(first));
        let [up, down] = hkdf(&self.chain, &[]);
        Ok((last, chacha(&up), chacha(&down)))
    }
}

/// An Ed25519 public key as X25519's.
fn montgomery(key: &[u8; 32]) -> Option<[u8; 32]> {
    use btls::bn::{BigNum, BigNumContext};
    let mut y = *key;
    y[31] &= 0x7f;
    y.reverse();
    let made = || -> Result<BigNum, btls::error::ErrorStack> {
        let mut context = BigNumContext::new()?;
        let (p, one, y) = (BigNum::from_hex_str("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")?, BigNum::from_u32(1)?, BigNum::from_slice(&y)?);
        let (mut above, mut below, mut inverse, mut u) = (BigNum::new()?, BigNum::new()?, BigNum::new()?, BigNum::new()?);
        above.mod_add(&one, &y, &p, &mut context)?;
        below.mod_sub(&one, &y, &p, &mut context)?;
        inverse.mod_inverse(&below, &p, &mut context)?;
        u.mod_mul(&above, &inverse, &p, &mut context)?;
        Ok(u)
    };
    let mut u: [u8; 32] = made().ok()?.to_vec_padded(32).ok()?.try_into().ok()?;
    u.reverse();
    Some(u)
}

/// A broker, as the tactics tell of it.
#[derive(Clone)]
pub(super) struct Spec {
    /// as the tactics have it, for what is known of it
    name: String,
    key: [u8; 32],
    secret: [u8; 32],
    /// patterns of the names of edges it is behind, and the Host they know it by
    fronts: Vec<(String, String)>,
}

impl Spec {
    pub fn read(v: &Value) -> Option<Spec> {
        let bytes = |name: &str| -> Option<[u8; 32]> { STANDARD_NO_PAD.decode(v[name].as_str()?).ok()?.try_into().ok() };
        let fronts: Vec<_> = v["BrokerFrontingSpecs"].as_array()?.iter().flat_map(|f| {
            let host = f["Host"].as_str().unwrap_or_default().to_string();
            f["Addresses"].as_array().into_iter().flatten().filter_map(|a| Some((a.as_str()?.to_string(), host.clone()))).collect::<Vec<_>>()
        }).filter(|(_, host)| !host.is_empty()).collect();
        Some(Spec { name: v["BrokerPublicKey"].as_str()?.into(), key: montgomery(&bytes("BrokerPublicKey")?)?, secret: bytes("BrokerRootObfuscationSecret")?, fronts }).filter(|s| !s.fronts.is_empty())
    }

    /// The key a direction's packets are hidden under.
    fn hides(&self, up: bool) -> LessSafeKey {
        // Psiphon has the two names the other way round
        let of: &[u8] = if up { b"in-proxy-session-packet-responder-to-initiator" } else { b"in-proxy-session-packet-intiator-to-responder" };
        let mut key = [0; 32];
        let (salt, length) = (ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &[]), super::Length(32));
        salt.extract(&self.secret).expand(&[of], length).and_then(|k| k.fill(&mut key)).expect("a short key");
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).expect("32 bytes"))
    }

    fn hide(&self, packet: &Cbor) -> Vec<u8> {
        let nonce: [u8; 12] = random_bytes(12).try_into().expect("12 bytes");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let padding = between(0, 257) as usize;
        let mut text = [varint(now as i64), uvarint(padding as u64), vec![0; padding], record(SESSION_PACKET, packet)].concat();
        self.hides(true).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut text).expect("a short packet");
        [&nonce[..], &text].concat()
    }

    fn unhide(&self, packet: &[u8]) -> Option<Cbor> {
        let (nonce, text) = packet.split_first_chunk::<12>()?;
        let mut text = text.to_vec();
        let text = self.hides(false).open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut text).ok()?;
        let (padding, rest) = read_uvarint(text)?;
        read_record(SESSION_PACKET, rest.get(usize::try_from(padding).ok()?..)?)
    }
}

/// What a broker answers to a packet.
async fn ask(http: &Http, host: &str, body: Vec<u8>, within: Duration) -> io::Result<Vec<u8>> {
    match http.ask("POST", host, "/inproxy-broker", &[], body, within).await.map_err(|e| io::Error::new(e.kind(), format!("the broker: {e}")))? {
        (200, answer) => Ok(answer),
        (status, _) => Err(other(format!("the broker answered HTTP {status}"))),
    }
}

/// A session with a broker, begun: it is known to be there.
struct Begun {
    http: Http,
    spec: Spec,
    host: String,
    id: Vec<u8>,
    noise: Noise,
    answer: Vec<u8>,
}

/// And one that has been asked for something.
struct Broker {
    http: Http,
    spec: Spec,
    host: String,
    id: Vec<u8>,
    seal: LessSafeKey,
    open: LessSafeKey,
    count: Mutex<u64>,
}

impl Begun {
    async fn new(http: Http, spec: Spec, host: String) -> io::Result<Begun> {
        let id = random_bytes(32);
        let prologue = Cbor::fields([(1, Some(Cbor::Text("psiphon-inproxy-session".into()))), (2, Some(Cbor::Int(1))), (3, Some(Cbor::Bytes(id.clone())))]).to_vec();
        let (noise, first) = Noise::new(&prologue, &spec.key);
        let packet = Cbor::fields([(1, Some(Cbor::Bytes(id.clone()))), (3, Some(Cbor::Bytes(first)))]);
        let answer = ask(&http, &host, spec.hide(&packet), ASK).await?;
        let answer = spec.unhide(&answer).and_then(|p| p.get(3)?.bytes().map(<[u8]>::to_vec)).ok_or_else(|| other("no broker answers there"))?;
        Ok(Begun { http, spec, host, id, noise, answer })
    }

    /// Asks for the first thing.
    async fn ask(self, kind: u8, request: &Cbor, answers: u8, within: Duration) -> io::Result<(Broker, Cbor)> {
        let (trip, request) = round_trip(kind, request);
        let (last, seal, open) = self.noise.finish(&self.answer, &request)?;
        let packet = Cbor::fields([(1, Some(Cbor::Bytes(self.id.clone()))), (3, Some(Cbor::Bytes(last)))]);
        let broker = Broker { http: self.http, spec: self.spec, host: self.host, id: self.id, seal, open, count: Mutex::new(0) };
        let answer = broker.send(&packet, &trip, answers, within).await?;
        Ok((broker, answer))
    }
}

/// A request with a name of its own, which its answer has too.
fn round_trip(kind: u8, request: &Cbor) -> (Vec<u8>, Vec<u8>) {
    let trip = random_bytes(32);
    let whole = Cbor::fields([(1, Some(Cbor::Bytes(trip.clone()))), (2, Some(Cbor::Bytes(record(kind, request))))]);
    (trip, record(ROUND_TRIP, &whole))
}

impl Broker {
    async fn ask(&self, kind: u8, request: &Cbor, answers: u8, within: Duration) -> io::Result<Cbor> {
        let (trip, mut request) = round_trip(kind, request);
        let count = { let mut count = self.count.lock().unwrap(); *count += 1; *count - 1 };
        self.seal.seal_in_place_append_tag(counted(count), Aad::empty(), &mut request).expect("a short message");
        let packet = Cbor::fields([(1, Some(Cbor::Bytes(self.id.clone()))), (2, (count > 0).then_some(Cbor::Int(count as i64))), (3, Some(Cbor::Bytes(request)))]);
        self.send(&packet, &trip, answers, within).await
    }

    async fn send(&self, packet: &Cbor, trip: &[u8], answers: u8, within: Duration) -> io::Result<Cbor> {
        let answer = ask(&self.http, &self.host, self.spec.hide(packet), within).await?;
        let read = || {
            let packet = self.spec.unhide(&answer)?;
            let mut sealed = packet.get(3)?.bytes()?.to_vec();
            let count = match packet.get(2) { Some(Cbor::Int(n)) => *n as u64, _ => 0 };
            let whole = read_record(ROUND_TRIP, self.open.open_in_place(counted(count), Aad::empty(), &mut sealed).ok()?)?;
            (whole.get(1)?.bytes()? == trip).then(|| read_record(answers, whole.get(2)?.bytes()?)).flatten()
        };
        read().ok_or_else(|| other("the broker answers what was not asked, or forgot us"))
    }
}

/// What a tunnel over a volunteer's device tells its server, and how the broker tells it whose it is.
pub(super) struct Volunteer {
    pub id: String,
    pub packet: String,
    pub relay: crate::ssh::Relay,
}

impl Finder {
    /// A stream to `server` that a volunteer's device carries.
    pub(super) async fn volunteer(self: &Arc<Self>, server: &Server, protocol: &str) -> io::Result<(Stream, Volunteer)> {
        let tactics = self.tactics.lock().unwrap().clone();
        let port = server.port(if protocol.ends_with("-OSSH") { "inproxyosshport" } else { "inproxysshport" }).ok_or_else(|| other("the server says no port for it"))?;
        let entry = server.signed.as_ref().and_then(|e| packed(e)).ok_or_else(|| other("the server's entry is not signed"))?;
        let shares: Vec<Cbor> = tactics.texts("InproxyCommonCompartmentIDs").iter().filter_map(|id| STANDARD_NO_PAD.decode(id).ok()).map(Cbor::Bytes).collect();
        let brokers: Vec<Spec> = tactics.value("InproxyBrokerSpecs").as_array().into_iter().flatten().filter_map(Spec::read).collect();
        if brokers.is_empty() || shares.is_empty() {
            return Err(other("no broker of Conduit's is known yet"));
        }
        let spec = &brokers[between(0, brokers.len() as u32) as usize];
        let offering = async {
            let names = tactics.texts("InproxySTUNServerAddresses");
            let servers = self.stun(&names).await;
            match self.place.hop.here() {
                // a server of a network of its own is a test's
                Some(udp) => Offer::make(udp, &servers, server.ip.parse().is_ok_and(|ip| webrtc::private(&ip))).await,
                None => Offer::through(&self.place.hop, &servers).await,
            }
        };
        let (begun, offer) = tokio::join!(self.broker(spec), offering);
        let (begun, offer) = (begun?, offer?);
        let secret = random_bytes(32);
        // the first messages each way are longer than what is in them
        let shaping = Cbor::fields([(2, Some(Cbor::Int(PADDED.into()))), (4, Some(Cbor::Int(MOST_PADDING.into())))]);
        let kinds = offer.kinds.iter().map(|k| Cbor::Int(if *k == "host" { 1 } else { 3 })).collect();
        // how the NAT maps, and how it filters
        let nat = match offer.nat { Nat::Unknown => 0, Nat::Easy => 1 << 2 | 3, Nat::Hard => 3 << 2 | 3 };
        let nobody = hex(super::NOBODY).expect("hex");
        let about = Cbor::Map([(6, Cbor::Bytes(nobody.clone())), (7, Cbor::Bytes(nobody)), (8, Cbor::Int(1)), (9, Cbor::Text(super::platform().into())), (14, Cbor::Bytes(random_bytes(16)))].into_iter().map(|(k, v)| (Cbor::Int(k), v)).collect());
        let request = Cbor::fields([
            (1, Some(Cbor::fields([(1, Some(about)), (2, Some(Cbor::Int(2))), (3, (nat > 0).then_some(Cbor::Int(nat)))]))),
            (2, Some(Cbor::List(shares.into_iter().take(10).collect()))),
            (4, Some(Cbor::fields([(1, Some(Cbor::Int(1))), (2, Some(Cbor::Text(offer.sdp.clone())))]))),
            (5, Some(Cbor::List(kinds))),
            (6, Some(Cbor::Bytes(secret))),
            (7, Some(Cbor::Bool(true))),
            (8, Some(shaping)),
            (9, Some(Cbor::Bytes(entry))),
            (11, Some(Cbor::Text(format!("{}:{port}", server.ip)))),
        ]);
        let (broker, paired) = begun.ask(OFFER, &request, PAIRED, PAIR).await?;
        let on = |field| paired.get(field) == Some(&Cbor::Bool(true));
        if on(1) || on(2) || on(7) {
            return Err(other(if on(7) { "the broker wants a newer client" } else if on(1) { "the broker has enough of us for now" } else { "no volunteer is free" }));
        }
        let (Some(id), Some(answer)) = (paired.get(3).and_then(Cbor::bytes), paired.get(5).and_then(|a| a.get(2)?.text())) else { return Err(other("the broker names no volunteer")) };
        let label: String = random_bytes(between(1, 60) as usize).iter().map(|b| format!("{b:02x}")).collect();
        let channel = offer.connect(answer, &label, true).await?;
        let packet = paired.get(6).and_then(Cbor::bytes).unwrap_or_default();
        let (named, broker) = (id.to_vec(), Arc::new(broker));
        let relay: crate::ssh::Relay = Arc::new(move |request: Vec<u8>| {
            let (named, broker) = (named.clone(), broker.clone());
            Box::pin(async move {
                let packet = Cbor::read(&request)?.get(1)?.bytes()?.to_vec();
                let ask = Cbor::fields([(1, Some(Cbor::Bytes(named))), (2, Some(Cbor::Bytes(packet)))]);
                let answer = broker.ask(RELAYED, &ask, RELAY, ASK).await.ok()?;
                Some(Cbor::fields([(1, Some(Cbor::Bytes(answer.get(1)?.bytes()?.to_vec())))]).to_vec())
            })
        });
        let volunteer = Volunteer { id: STANDARD_NO_PAD.encode(id), packet: STANDARD_NO_PAD.encode(packet), relay };
        Ok((Box::new(Padded { channel, padded: between(0, PADDED + 1), done: false, theirs_done: false, read: vec![], at: 0 }), volunteer))
    }

    /// Addresses of three of these STUN servers.
    async fn stun(&self, names: &[&str]) -> Vec<SocketAddr> {
        let first = between(0, names.len().max(1) as u32) as usize;
        let some = names.iter().cycle().skip(first).take(names.len().min(3));
        let asked = some.filter_map(|name| name.rsplit_once(':')).map(|(host, port)| async move {
            let port: u16 = port.parse().ok()?;
            let ip = match host.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => tokio::time::timeout(Duration::from_secs(2), crate::dns::lookup(&self.place.servers, host)).await.ok()?.ok()?.into_iter().find(IpAddr::is_ipv4)?,
            };
            Some(SocketAddr::new(ip, port))
        });
        futures_util::future::join_all(asked).await.into_iter().flatten().collect()
    }

    /// A session with this broker, through the first edge that leads to it.
    async fn broker(self: &Arc<Self>, spec: &Spec) -> io::Result<Begun> {
        // one looks for all: the edge it finds leads to every broker
        let _alone = self.looking.lock().await;
        let kept = self.posts.lock().unwrap().get(&spec.name).filter(|(http, _)| !http.is_closed()).cloned();
        if let Some((http, host)) = kept && let Ok(begun) = Begun::new(http, spec.clone(), host).await {
            return Ok(begun);
        }
        // most of Psiphon's own fronted servers are behind the same CDN, under the same names
        let own = spec.fronts.iter().find(|(pattern, _)| pattern.contains("akamai"));
        let servers: Vec<_> = self.known_any().into_iter().filter(|s| s.runs(FRONTED) && s.cdn().name == CDNS[0].name).collect();
        let first = self.edges.lock().unwrap().iter().map(|edge| Way { server: servers.first().cloned().unwrap_or_default(), protocol: FRONTED, edge: Some(edge.clone()) }).collect();
        let through_ours = async {
            let (_, host) = own.expect("asked below");
            self.through_edges(&servers, &[FRONTED], first, &|way| Box::pin(async move {
                let (ip, name) = way.edge.ok_or_else(|| other("no edge"))?;
                let begun = self.begin(ip, &name, spec, host).await?;
                let mut edges = self.edges.lock().unwrap();
                edges.retain(|(known, _)| *known != ip);
                edges.push_front((ip, name));
                Ok(begun)
            })).await
        };
        let through_others = async {
            let others: Vec<_> = spec.fronts.iter().filter(|(pattern, _)| !pattern.contains("akamai")).collect();
            let mut turn = 0;
            loop {
                tokio::time::sleep(OTHERS).await;
                let Some((pattern, host)) = others.get(turn % others.len().max(1)) else { std::future::pending().await };
                turn += 1;
                let made = async {
                    let name = drawn(&regex_syntax::parse(pattern).map_err(other)?);
                    let ips = crate::dns::lookup(&self.place.servers, &name).await.map_err(other)?;
                    let ip = ips.into_iter().find(super::edges::public).ok_or_else(|| other("the DNS server has no address of an edge"))?;
                    self.begin(ip, &name, spec, host).await
                };
                match made.await {
                    Ok(begun) => return begun,
                    Err(e) => self.count(&format!("the broker behind {pattern}"), &e),
                }
            }
        };
        let begun = tokio::select! {
            begun = through_ours, if own.is_some() && !servers.is_empty() => begun,
            begun = through_others => begun,
        };
        self.posts.lock().unwrap().insert(spec.name.clone(), (begun.http.clone(), begun.host.clone()));
        Ok(begun)
    }

    async fn begin(&self, ip: IpAddr, name: &str, spec: &Spec, host: &str) -> io::Result<Begun> {
        let (io, h2) = self.tls(SocketAddr::new(ip, 443), name, None).await?;
        Begun::new(Http::new(io, h2).await?, spec.clone(), host.into()).await
    }
}

/// The messages a side makes longer at first, at most, and by how much
const PADDED: u32 = 6;
const MOST_PADDING: u32 = 1200;

/// A channel as a stream: each message begins with how much of it means nothing, until one says that no more do.
struct Padded {
    channel: Channel,
    padded: u32,
    done: bool,
    theirs_done: bool,
    read: Vec<u8>,
    at: usize,
}

impl AsyncRead for Padded {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while s.at == s.read.len() {
            (s.read, s.at) = (ready!(s.channel.poll_receive(cx))?, 0);
            if !s.theirs_done {
                let (n, rest) = read_uvarint(&s.read).ok_or_else(|| other("the volunteer's device: a message with no padding"))?;
                // zigzag: a negative one ends them
                s.theirs_done = n & 1 == 1;
                let padding = if s.theirs_done { 0 } else { (n >> 1) as usize };
                s.at = s.read.len() - rest.len() + padding;
                if s.at > s.read.len() {
                    return Poll::Ready(Err(other("the volunteer's device: more padding than there is")));
                }
            }
        }
        let n = buf.remaining().min(s.read.len() - s.at);
        buf.put_slice(&s.read[s.at..s.at + n]);
        s.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Padded {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        let part = &data[..data.len().min(webrtc::MESSAGE)];
        if part.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if s.done {
            ready!(s.channel.poll_send(cx, part))?;
            return Poll::Ready(Ok(part.len()));
        }
        let padding = if s.padded == 0 { -1 } else { i64::from(between(0, MOST_PADDING + 1)) };
        ready!(s.channel.poll_send(cx, &[varint(padding), random_bytes(padding.max(0) as usize), part.to_vec()].concat()))?;
        (s.done, s.padded) = (s.padded == 0, s.padded.saturating_sub(1));
        Poll::Ready(Ok(part.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a tunnel says of the volunteer in its handshake.
pub(super) fn tell(about: &mut Value, volunteer: &Volunteer) {
    let map = about.as_object_mut().expect("one");
    map.extend([("inproxy_connection_id".to_string(), json!(volunteer.id)), ("inproxy_relay_packet".to_string(), json!(volunteer.packet))]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_keys() {
        assert_eq!((varint(-1), varint(300), uvarint(300)), (vec![1], vec![0xd8, 4], vec![0xac, 2]));
        assert_eq!(read_uvarint(&[0xac, 2, 9]), Some((300, &[9u8][..])));
        assert_eq!(read_uvarint(&[0x80; 12]), None);
        // RFC 7748's base point: Ed25519's, y = 4/5, is X25519's 9
        let mut base = [0x66; 32];
        base[0] = 0x58;
        assert_eq!(montgomery(&base).map(|u| (u[0], u[1..].iter().all(|b| *b == 0))), Some((9, true)));
    }

    /// `LAB=public,secret` of a responder of Psiphon's own on 127.0.0.1:23999.
    #[tokio::test]
    #[ignore = "Psiphon's own code"]
    async fn a_session() {
        let lab = std::env::var("LAB").unwrap();
        let (key, secret) = lab.split_once(',').unwrap();
        let spec = Spec::read(&json!({"BrokerPublicKey": key, "BrokerRootObfuscationSecret": secret, "BrokerFrontingSpecs": [{"Host": "h.test", "Addresses": ["a"]}]})).unwrap();
        let io = tokio::net::TcpStream::connect("127.0.0.1:23999").await.unwrap();
        let begun = Begun::new(Http::new(Box::new(io), false).await.unwrap(), spec, "h.test".into()).await.unwrap();
        let offer = Cbor::fields([(11, Some(Cbor::Text("1.2.3.4:5".into())))]);
        let (broker, answer) = begun.ask(OFFER, &offer, PAIRED, ASK).await.unwrap();
        assert_eq!(answer.get(2), Some(&Cbor::Bool(true)));
        for _ in 0..3 {
            assert_eq!(broker.ask(OFFER, &offer, PAIRED, ASK).await.unwrap().get(2), Some(&Cbor::Bool(true)));
        }
    }
}
