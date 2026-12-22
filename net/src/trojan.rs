//! Trojan's client (trojan-gfw's protocol, as hiddify-sing-box transport/trojan and Xray's proxy/trojan
//! make it): the password's SHA-224 in hex and the destination, once, before the connection's own bytes;
//! UDP's datagrams each with their address and length. TLS under it does the hiding (crate::v2ray).

use crate::pool::Buffer;
use crate::relay::Target;
use crate::vmess::{Body, Receiver, Sender};
use std::io;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

/// Xray's server ends a connection with a longer datagram in it
pub const DATAGRAM: usize = 8192;

#[derive(Clone)]
pub struct Client {
    key: String,
}

impl Client {
    pub fn new(password: &str) -> Client {
        let hash = btls::hash::hash(btls::hash::MessageDigest::sha224(), password.as_bytes()).expect("sha224");
        Client { key: hash.iter().map(|b| format!("{b:02x}")).collect() }
    }

    /// A connection to `target` on `upstream`; the request goes with the first bytes sent.
    pub fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, upstream: S, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<S>>, Receiver<ReadHalf<S>>)> {
        let address = address(target)?;
        let mut request = Buffer::default();
        for part in [self.key.as_bytes(), b"\r\n", &[if udp { 3 } else { 1 }], &address, b"\r\n"] {
            request.put(part);
        }
        let body = || if udp { Body::datagrams(address.clone()) } else { Body::raw() };
        let (read, write) = tokio::io::split(upstream);
        Ok((Sender::new(write, body(), request), Receiver::new(read, body())))
    }
}

/// SOCKS5's: 1 IPv4, 4 IPv6 or 3 a name with its length, then the port.
pub(crate) fn address(target: &Target) -> io::Result<Vec<u8>> {
    let (mut out, port) = match target {
        Target::Ip(a) => match a.ip() {
            IpAddr::V4(v4) => ([&[1][..], &v4.octets()].concat(), a.port()),
            IpAddr::V6(v6) => ([&[4][..], &v6.octets()].concat(), a.port()),
        },
        Target::Name(name, port) => {
            let length = u8::try_from(name.len()).map_err(|_| io::Error::other("trojan: a name over 255 bytes"))?;
            ([&[3, length][..], name.as_bytes()].concat(), *port)
        }
    };
    out.extend(port.to_be_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_request_is_trojans() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let (mut send, mut receive) = Client::new("password").connect(near, &Target::Name("ab.c".into(), 443), false).unwrap();
        send.send(b"GET").await.unwrap();
        send.send(b" /").await.unwrap();
        // python3: hashlib.sha224(b"password").hexdigest()
        let wanted = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x04ab.c\x01\xbb\r\nGET /";
        let mut got = vec![0; wanted.len()];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(got, wanted);
        far.write_all(b"answer").await.unwrap();
        assert_eq!(receive.receive().await.unwrap(), b"answer");
        drop(far);
        assert!(receive.receive().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn datagrams_keep_their_bounds() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let target = Target::Ip("1.2.3.4:53".parse().unwrap());
        let (mut send, mut receive) = Client::new("password").connect(near, &target, true).unwrap();
        send.send(b"ask").await.unwrap();
        let to = b"\x01\x01\x02\x03\x04\x00\x35";
        let wanted = [&b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x03"[..], to, b"\r\n", to, b"\x00\x03\r\nask"].concat();
        let mut got = vec![0; wanted.len()];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(got, wanted);
        // from an IPv6 address, from a name, an empty one (none of the flow's), in pieces
        let (v6, long) = ([&[4][..], &[9; 16], &[0, 53]].concat(), vec![5u8; 9000]);
        let wire = [&v6[..], b"\x00\x02\r\nhi", b"\x03\x03a.b\x00\x35\x00\x03\r\nyou", &to[..], b"\x00\x00\r\n", to, &9000u16.to_be_bytes(), b"\r\n", &long].concat();
        tokio::spawn(async move {
            for piece in wire.chunks(7) {
                far.write_all(piece).await.unwrap();
                tokio::task::yield_now().await;
            }
            far.write_all(b"\x09").await.unwrap();
            far
        });
        for wanted in [&b"hi"[..], b"you", &long] {
            assert_eq!(receive.receive().await.unwrap(), wanted);
        }
        assert!(receive.receive().await.is_err(), "no address of any kind");
    }
}
