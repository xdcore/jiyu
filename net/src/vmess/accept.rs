//! VMess's server side: whose request a connection begins with, and where it is for. The AEAD header alone, as every client has it
//! since 2022.

use super::*;
use aes::cipher::{BlockDecrypt, KeyInit};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::io::AsyncReadExt;

/// How far a client's clock may be from ours, in seconds; its request is remembered as long, so that nobody sends it again
const CLOCK: u64 = 120;

struct User {
    key: [u8; 16],
    /// what its requests' first 16 bytes are sealed with
    auth: aes::Aes128,
}

/// The users a server knows, and their requests of late.
pub struct Users {
    users: Vec<User>,
    seen: Mutex<HashMap<[u8; 16], u64>>,
}

/// What a user asks for, and the connection both ways.
pub struct Request<S> {
    pub user: usize,
    pub target: Target,
    pub udp: bool,
    pub send: Sender<WriteHalf<S>>,
    pub receive: Receiver<ReadHalf<S>>,
}

impl Users {
    pub fn new<'a>(ids: impl IntoIterator<Item = &'a str>) -> Result<Users, String> {
        let user = |id: &str| {
            let key = Client::new(id, "", false)?.key;
            Ok(User { key, auth: aes::Aes128::new_from_slice(&kdf(&key, "AES Auth ID Encryption", &[])[..16]).expect("16 bytes") })
        };
        Ok(Users { users: ids.into_iter().map(user).collect::<Result<_, String>>()?, seen: Mutex::default() })
    }

    /// Whose `auth` is, which no other request had.
    fn whose(&self, auth: &[u8; 16], now: u64) -> io::Result<usize> {
        let (user, time) = self.users.iter().enumerate().find_map(|(i, user)| {
            let mut plain = *auth;
            user.auth.decrypt_block((&mut plain).into());
            let (id, sum) = plain.split_at(12);
            (crc32fast::hash(id).to_be_bytes() == *sum).then(|| (i, u64::from_be_bytes(id[..8].try_into().expect("8 bytes"))))
        }).ok_or_else(|| other("vmess: a user that is not ours"))?;
        if now.abs_diff(time) > CLOCK {
            return Err(other(format!("vmess: a clock {} s from ours", now.abs_diff(time))));
        }
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|_, at| *at + 2 * CLOCK >= now);
        if seen.insert(*auth, now).is_some() {
            return Err(other("vmess: a request sent again"));
        }
        Ok(user)
    }

    /// The request `io` begins with; the server's own answer goes with the first bytes sent.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(&self, io: S) -> io::Result<Request<S>> {
        let (mut read, write) = tokio::io::split(io);
        let mut start = [0u8; 16 + 2 + TAG + 8];
        read.read_exact(&mut start).await?;
        let auth: [u8; 16] = start[..16].try_into().expect("16 bytes");
        let nonce: [u8; 8] = start[16 + 2 + TAG..].try_into().expect("8 bytes");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(other)?.as_secs();
        let user = self.whose(&auth, now)?;
        let at = |salt: &str| kdf(&self.users[user].key, salt, &[&auth, &nonce]);
        let length = open(&gcm(&at("VMess Header AEAD Key_Length")[..16]), &at("VMess Header AEAD Nonce_Length"), &auth, &mut start[16..16 + 2 + TAG])?;
        let mut header = vec![0u8; usize::from(u16::from_be_bytes([length[0], length[1]])) + TAG];
        read.read_exact(&mut header).await?;
        let header = open(&gcm(&at("VMess Header AEAD Key")[..16]), &at("VMess Header AEAD Nonce"), &auth, &mut header)?;
        let (keys, byte, target, udp) = parse(header)?;
        let (key, nonce) = keys.response();
        let mut answer = Buffer::default();
        let mut length = 4u16.to_be_bytes().to_vec();
        seal(&gcm(&kdf(&key, "AEAD Resp Header Len Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header Len IV", &[]), &[], &mut length);
        // its byte, and no option nor command
        let mut head = vec![byte, 0, 0, 0];
        seal(&gcm(&kdf(&key, "AEAD Resp Header Key", &[])[..16]), &kdf(&nonce, "AEAD Resp Header IV", &[]), &[], &mut head);
        answer.put(&length);
        answer.put(&head);
        Ok(Request { user, target, udp, send: Sender::new(write, keys.body(&key, &nonce), answer), receive: Receiver::new(read, keys.body(&keys.key, &keys.nonce)) })
    }
}

/// A header's keys, the byte its answer has, where the connection goes and whether it is UDP.
fn parse(header: &[u8]) -> io::Result<(Keys, u8, Target, bool)> {
    let bad = || other("vmess: a header that is not whole");
    let sum = header.len().checked_sub(4).filter(|&n| n >= 38).ok_or_else(bad)?;
    if fnv1a(&header[..sum]).to_be_bytes() != header[sum..] {
        return Err(bad());
    }
    let (options, command) = (header[34], header[37]);
    let security = match header[35] & 0x0f {
        3 => Security::Aes128Gcm,
        4 => Security::Chacha20Poly1305,
        5 => Security::None,
        other => return Err(self::other(format!("vmess: the security {other}"))),
    };
    let (chunks, masked, padding, sealed_length) = (options & 0x01 != 0, options & 0x04 != 0, options & 0x08 != 0, options & 0x10 != 0);
    // shortcut: a sealed length with padding is an experiment of Xray's that no client has on by itself
    if security != Security::None && (!chunks || !masked || padding && sealed_length) {
        return Err(other(format!("vmess: the options {options:#x}")));
    }
    let udp = match command {
        1 => false,
        2 => true,
        // shortcut: Xray's clients send UDP but DNS and QUIC this way (XUDP), Jiyu none; read it in crate::mux if others are to play over it
        3 => return Err(other("vmess: Mux")),
        _ => return Err(bad()),
    };
    let keys = Keys {
        key: header[17..33].try_into().expect("16 bytes"),
        nonce: header[1..17].try_into().expect("16 bytes"),
        security,
        sealed_length,
        udp: chunks,
        masked: chunks && masked,
        padding,
        old: None,
    };
    let at = &header[38..sum];
    let port = u16::from_be_bytes(at.get(..2).ok_or_else(bad)?.try_into().expect("2 bytes"));
    let target = match at.get(2).ok_or_else(bad)? {
        1 => Target::Ip(SocketAddr::new(IpAddr::from(<[u8; 4]>::try_from(at.get(3..7).ok_or_else(bad)?).expect("4 bytes")), port)),
        3 => Target::Ip(SocketAddr::new(IpAddr::from(<[u8; 16]>::try_from(at.get(3..19).ok_or_else(bad)?).expect("16 bytes")), port)),
        2 => {
            let size = usize::from(*at.get(3).ok_or_else(bad)?);
            let name = std::str::from_utf8(at.get(4..4 + size).ok_or_else(bad)?).map_err(other)?;
            // some clients send an address as a name
            name.parse::<IpAddr>().map_or_else(|_| Target::Name(name.into(), port), |ip| Target::Ip(SocketAddr::new(ip, port)))
        }
        _ => return Err(bad()),
    };
    Ok((keys, header[33], target, udp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const OTHER: &str = "a831381d-6324-4d53-ad4f-8cda48b30811";

    #[tokio::test]
    async fn our_own_client_is_understood() {
        let users = Users::new([OTHER, ID]).unwrap();
        for (security, sealed, udp) in [("auto", true, false), ("auto", false, true), ("chacha20-poly1305", true, true), ("none", false, false), ("none", false, true)] {
            let what = format!("{security}, sealed {sealed}, UDP {udp}");
            let (near, far) = tokio::io::duplex(1 << 20);
            let to = Target::Name("ab.c".into(), 443);
            let (mut send, mut receive) = Client::new(ID, security, sealed).unwrap().connect(near, &to, udp).unwrap();
            let big: Vec<u8> = (0..40_000u32).map(|i| (i >> 4) as u8).collect();
            send.send(&big[..1000]).await.unwrap();
            let mut request = users.accept(far).await.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!((request.user, &request.target, request.udp), (1, &to, udp), "{what}");
            assert_eq!(request.receive.receive().await.unwrap(), &big[..1000], "{what}");
            send.send(&big).await.unwrap();
            request.send.send(&big).await.unwrap();
            for from in [&mut request.receive as &mut dyn Got, &mut receive] {
                assert!(from.got(big.len()).await == big, "{what}");
            }
        }
    }

    /// Either side's receiver, till so many bytes came.
    trait Got {
        fn got(&mut self, size: usize) -> Pin<Box<dyn Future<Output = Vec<u8>> + '_>>;
    }
    impl<R: AsyncRead + Unpin> Got for Receiver<R> {
        fn got(&mut self, size: usize) -> Pin<Box<dyn Future<Output = Vec<u8>> + '_>> {
            Box::pin(async move {
                let mut all = Vec::new();
                while all.len() < size {
                    all.extend_from_slice(self.receive().await.unwrap());
                }
                all
            })
        }
    }

    #[tokio::test]
    async fn strangers_and_old_requests_are_refused() {
        let users = Users::new([ID]).unwrap();
        let asked = |id: &'static str| async move {
            let (near, mut far) = tokio::io::duplex(1 << 16);
            let (mut send, _receive) = Client::new(id, "auto", true).unwrap().connect(near, &Target::Name("ab.c".into(), 443), false).unwrap();
            send.send(b"hello").await.unwrap();
            drop((send, _receive));
            let mut all = Vec::new();
            far.read_to_end(&mut all).await.unwrap();
            all
        };
        let why = |request: Vec<u8>| {
            let users = &users;
            async move {
                let (mut near, far) = tokio::io::duplex(1 << 16);
                tokio::io::AsyncWriteExt::write_all(&mut near, &request).await.unwrap();
                drop(near);
                users.accept(far).await.err().map(|e| e.to_string())
            }
        };
        assert!(why(asked(OTHER).await).await.unwrap().contains("not ours"));
        let request = asked(ID).await;
        assert_eq!(why(request.clone()).await, None);
        assert!(why(request).await.unwrap().contains("sent again"));
        let mut spoiled = asked(ID).await;
        spoiled[50] ^= 1;
        assert!(why(spoiled).await.is_some());
        assert!(users.whose(&[0; 16], 0).is_err());
    }
}
