//! What goes before Jiyu Stealth's packets on a UDP socket, and beside them: a call's client at its TURN server (RFC 8656, as coturn
//! answers it). The client asks for a relay, is told to say who it is, says it, and binds a channel; from then on all is in that channel
//! (crate::stealth). The server keeps nothing of it: what a packet is for WireGuard says. Whoever does not know the server's key is
//! told what any TURN server with passwords tells them.

use crate::noise::{Range, random_bytes};
use crate::webrtc::{ANSWER, ASK, INTEGRITY, MAPPED, USERNAME, attribute, mapped, signed, stun, stun_head, unmapped};
use base64::Engine as _;
use ring::hmac;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Requests, their answers and refusals; and what is no request
const ALLOCATE: u16 = 0x003;
const REFRESH: u16 = 0x004;
const BIND: u16 = 0x009;
const SUCCESS: u16 = 0x100;
const REFUSAL: u16 = 0x110;

const CODE: u16 = 0x09;
const CHANNEL_NUMBER: u16 = 0x0c;
const LIFETIME: u16 = 0x0d;
const PEER: u16 = 0x12;
const REALM: u16 = 0x14;
const NONCE: u16 = 0x15;
const RELAYED: u16 = 0x16;
const TRANSPORT: u16 = 0x19;

/// The first channel, which is the only one of most clients
pub(crate) const CHANNEL: [u8; 2] = [0x40, 0];
/// An allocation's life in seconds, which clients and servers take where nothing else is said
const LIFE: u32 = 600;
/// A request goes again after half a second, then a second, two (RFC 8489, 6.2.1), and is over after as long again
const AGAIN: [u64; 3] = [500, 1000, 2000];
/// All of `join`, and by a way whose answers take seconds
pub(crate) const JOIN: Duration = Duration::from_secs(5);
pub(crate) const JOIN_SLOWLY: Duration = Duration::from_secs(20);

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("TURN: {e}"))
}

fn sha1(key: &[u8], text: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), text)
}

/// The key that messages of `user` are signed with: the password is made of the name, as a call's own service and its TURN server do
/// (coturn's use-auth-secret), here with a secret that is the server's key's.
fn key(secret: &[u8; 32], user: &[u8], realm: &[u8]) -> Vec<u8> {
    let password = base64::engine::general_purpose::STANDARD.encode(sha1(secret, user));
    btls::hash::hash(btls::hash::MessageDigest::md5(), &[user, b":", realm, b":", password.as_bytes()].concat()).map(|h| h.to_vec()).unwrap_or_default()
}

/// A message as a TURN client and coturn have it: without the fingerprint that ICE adds to a signed one.
fn message(kind: u16, id: &[u8; 12], attributes: &[(u16, &[u8])], key: Option<&[u8]>) -> Vec<u8> {
    let mut m = stun(kind, id, attributes, key);
    if key.is_some() {
        m.truncate(m.len() - 8);
        let length = (m.len() as u16 - 20).to_be_bytes();
        m[2..4].copy_from_slice(&length);
    }
    m
}

/// The client's side of a socket.
pub(crate) struct Client {
    secret: [u8; 32],
    joined: Mutex<Option<Joined>>,
}

struct Joined {
    user: Vec<u8>,
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
    peer: SocketAddr,
    renew: Instant,
}

impl Joined {
    fn request(&self, kind: u16, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let who = [(USERNAME, &self.user[..]), (REALM, &self.realm), (NONCE, &self.nonce)];
        message(kind, &id(), &[attributes, &who].concat(), Some(&self.key))
    }

    fn bind(&self) -> Vec<u8> {
        let id = id();
        let (number, peer) = ([CHANNEL[0], CHANNEL[1], 0, 0], mapped(self.peer, &id));
        let all = [(CHANNEL_NUMBER, &number[..]), (PEER, &peer), (USERNAME, &self.user), (REALM, &self.realm), (NONCE, &self.nonce)];
        message(BIND, &id, &all, Some(&self.key))
    }
}

fn id() -> [u8; 12] {
    random_bytes(12).try_into().expect("12 bytes")
}

/// Before the permission that a bound channel has is over, which is after five minutes
fn renewal() -> Instant {
    Instant::now() + Duration::from_secs(Range { from: 200, to: 280 }.rand().into())
}

impl Client {
    pub(crate) fn new(secret: [u8; 32]) -> Client {
        Client { secret, joined: Mutex::default() }
    }

    /// The whole dialogue, on a connected socket that nobody else reads.
    pub(crate) async fn join(&self, socket: &UdpSocket, within: Duration) -> io::Result<()> {
        tokio::time::timeout(within, self.talk(socket)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the TURN server does not answer"))?
    }

    async fn talk(&self, socket: &UdpSocket) -> io::Result<()> {
        // UDP, by its number
        let wanted: (u16, &[u8]) = (TRANSPORT, &[17, 0, 0, 0]);
        let refusal = ask(socket, &stun(ALLOCATE, &id(), &[wanted], None)).await?;
        let text = |kind| attribute(&refusal, kind).map(|at| refusal[at].to_vec()).ok_or_else(|| other("an answer that says no realm"));
        // a name as services give them out: till when it is good, and whose it is
        let till = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |now| now.as_secs()) + 86_400;
        let user = format!("{till}:{}", random_bytes(6).iter().map(|b| format!("{b:02x}")).collect::<String>()).into_bytes();
        let (realm, nonce) = (text(REALM)?, text(NONCE)?);
        let mut joined = Joined { key: key(&self.secret, &user, &realm), user, realm, nonce, peer: SocketAddr::from(([0, 0, 0, 0], 0)), renew: renewal() };
        let given = ask(socket, &joined.request(ALLOCATE, &[wanted])).await?;
        let id = stun_head(&given).expect("looked at in ask").1;
        let relay = attribute(&given, RELAYED).and_then(|at| unmapped(&given[at], &id)).filter(|_| signed(&given, &joined.key));
        let relay = relay.ok_or_else(|| other("this server is not Jiyu's, or of another key"))?;
        // the other one of the call has a relay at the same server, as is usual
        joined.peer = SocketAddr::new(relay.ip(), Range { from: 49152, to: 65535 }.rand() as u16);
        ask(socket, &joined.bind()).await?;
        *self.joined.lock().unwrap() = Some(joined);
        Ok(())
    }

    /// What renews the allocation and the channel, once it is time.
    pub(crate) fn due(&self) -> Option<[Vec<u8>; 2]> {
        let mut joined = self.joined.lock().unwrap();
        let joined = joined.as_mut().filter(|joined| joined.renew <= Instant::now())?;
        joined.renew = renewal();
        Some([joined.request(REFRESH, &[(LIFETIME, &LIFE.to_be_bytes())]), joined.bind()])
    }
}

/// The answer to `request`, which goes again while there is none.
async fn ask(socket: &UdpSocket, request: &[u8]) -> io::Result<Vec<u8>> {
    let id = stun_head(request).map(|(_, id)| id);
    let mut buf = [0u8; 1500];
    let mut wait = AGAIN.into_iter();
    loop {
        // refused where nobody listens yet: the next may be heard
        let _ = socket.send(request).await;
        let heard = async {
            loop {
                match socket.recv(&mut buf).await {
                    Ok(n) if stun_head(&buf[..n]).map(|(_, id)| id) == id => return n,
                    Ok(_) => {}
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        };
        let n = match wait.next() {
            Some(ms) => tokio::time::timeout(Duration::from_millis(ms), heard).await.ok(),
            None => Some(heard.await),
        };
        if let Some(n) = n {
            return Ok(buf[..n].to_vec());
        }
    }
}

/// The server's side of all sockets.
pub struct Server {
    secret: [u8; 32],
    realm: String,
    /// this server's own address, where its network gives it another
    address: Option<IpAddr>,
    /// each address has a nonce of its own, for as long as this runs
    nonces: hmac::Key,
    /// the answers to those who have not said who they are that may still go in this second
    left: u32,
}

/// Answers in a second to whom nobody knows: a sender's address may be another's, who is not to be flooded from here
const STRANGERS: u32 = 500;

impl Server {
    /// `server`: its public key. `realm`: its name.
    pub fn new(server: &[u8; 32], realm: &str, address: Option<IpAddr>) -> Server {
        let realm = if realm.is_empty() { "turn" } else { realm }.to_string();
        Server { secret: secret(server), realm, address, nonces: hmac::Key::new(hmac::HMAC_SHA256, &random_bytes(32)), left: STRANGERS }
    }

    /// Once a second.
    pub fn tick(&mut self) {
        self.left = STRANGERS;
    }

    /// The answer to what `from` sent to `at`, an address of this server's; None: it is no request, or gets none.
    pub fn answer(&mut self, packet: &[u8], from: SocketAddr, at: Option<IpAddr>) -> Option<Vec<u8>> {
        let (kind, id) = stun_head(packet)?;
        // a request's two bits of class are 0
        if kind & 0x110 != 0 {
            return None;
        }
        let user = attribute(packet, USERNAME).filter(|_| kind != ASK).map(|at| key(&self.secret, &packet[at], self.realm.as_bytes()));
        let nonce: String = hmac::sign(&self.nonces, from.to_string().as_bytes()).as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
        let Some(key) = user.filter(|key| attribute(packet, INTEGRITY).is_some() && signed(packet, key)) else {
            self.left = self.left.checked_sub(1)?;
            return Some(match kind {
                ASK => stun(ANSWER, &id, &[(MAPPED, &mapped(from, &id))], None),
                _ => stun(kind | REFUSAL, &id, &[(CODE, b"\0\0\x04\x01Unauthorized"), (NONCE, nonce.as_bytes()), (REALM, self.realm.as_bytes())], None),
            });
        };
        let life = LIFE.to_be_bytes();
        let attributes: Vec<(u16, Vec<u8>)> = match kind {
            ALLOCATE => {
                let port = u16::from_be_bytes(*sha1(&self.secret, from.to_string().as_bytes()).as_ref().first_chunk().expect("20 bytes"));
                let relay = SocketAddr::new(self.address.or(at)?, port | 0xc000);
                vec![(RELAYED, mapped(relay, &id)), (MAPPED, mapped(from, &id)), (LIFETIME, life.into())]
            }
            REFRESH => vec![(LIFETIME, life.into())],
            _ => vec![],
        };
        let attributes: Vec<(u16, &[u8])> = attributes.iter().map(|(kind, value)| (*kind, &value[..])).collect();
        Some(message(kind | SUCCESS, &id, &attributes, Some(&key)))
    }
}

pub(crate) fn secret(server: &[u8; 32]) -> [u8; 32] {
    crate::awg::label(b"jiyu-tu-", server)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dialogue over real sockets, its first request lost; then what a stranger is told, who does not know the key.
    #[tokio::test]
    async fn a_client_joins_and_a_stranger_does_not() {
        let (key, at) = ([9; 32], IpAddr::from([192, 0, 2, 1]));
        let there = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = there.local_addr().unwrap();
        let kinds = std::sync::Arc::new(Mutex::new(vec![]));
        let seen = kinds.clone();
        tokio::spawn(async move {
            let (mut server, mut buf, mut lost) = (Server::new(&key, "a.test", Some(at)), [0; 1500], false);
            loop {
                let (n, from) = there.recv_from(&mut buf).await.unwrap();
                if !std::mem::replace(&mut lost, true) { continue }
                let answer = server.answer(&buf[..n], from, None).unwrap();
                assert!(server.answer(&answer, from, None).is_none(), "two servers would answer each other for ever");
                seen.lock().unwrap().extend([&buf[..n], &answer].map(|m| stun_head(m).unwrap().0));
                there.send_to(&answer, from).await.unwrap();
            }
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(to).await.unwrap();
        let client = Client::new(secret(&key));
        client.join(&socket, JOIN).await.unwrap();
        assert_eq!(*kinds.lock().unwrap(), [0x003, 0x113, 0x003, 0x103, 0x009, 0x109]);
        assert!(client.due().is_none());
        client.joined.lock().unwrap().as_mut().unwrap().renew = Instant::now();
        let [refresh, bind] = client.due().unwrap();
        assert!(client.due().is_none());

        let mut server = Server::new(&key, "a.test", Some(at));
        let from: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let kind = |m: Option<Vec<u8>>| m.map(|m| stun_head(&m).unwrap().0);
        assert_eq!([refresh, bind].map(|m| kind(server.answer(&m, from, None))), [Some(0x104), Some(0x109)]);
        let asked = server.answer(&stun(ASK, &[1; 12], &[], None), from, None).unwrap();
        assert_eq!(unmapped(&asked[attribute(&asked, MAPPED).unwrap()], &[1; 12]), Some(from), "STUN is for everybody");
        assert!(Client::new(secret(&[8; 32])).join(&socket, JOIN).await.unwrap_err().to_string().contains("not Jiyu's"));
        // each second has an end to it, for strangers
        let ask = stun(ALLOCATE, &[1; 12], &[], None);
        assert_eq!((0..2 * STRANGERS).filter(|_| server.answer(&ask, from, None).is_some()).count() as u32, STRANGERS - 1);
        server.tick();
        assert_eq!(kind(server.answer(&ask, from, None)), Some(0x113));
        for n in 0..2000 {
            server.answer(&random_bytes(n % 200), from, None);
        }
    }
}
