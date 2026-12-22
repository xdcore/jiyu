//! A SOCKS proxy as the server (4, 4a, and 5 with its UDP): the handshake, then the connection's own bytes.

use crate::pool::Buffer;
use crate::relay::Target;
use crate::v2ray::{Io, Outbound, Stream};
use crate::vmess::{Body, Receiver, Sender};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;

const HANDSHAKE: Duration = Duration::from_secs(15);
/// The longest datagram carried: what goes in one chunk of a Sender
pub const DATAGRAM: usize = 15000;

#[derive(Clone, Copy, PartialEq)]
enum Version {
    V4,
    V4a,
    V5,
}

#[derive(Clone)]
pub struct Client {
    version: Version,
    username: String,
    password: String,
    /// the config has it for TCP alone
    pub tcp: bool,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("SOCKS: {e}"))
}

impl Client {
    pub fn new(version: &str, username: &str, password: &str) -> Result<Client, String> {
        let version = match version {
            "" | "5" => Version::V5,
            "4" => Version::V4,
            "4a" => Version::V4a,
            other => return Err(format!("SOCKS version {other}")),
        };
        if username.len() > 255 || password.len() > 255 || username.contains('\0') {
            return Err("SOCKS: a username or password it cannot carry".into());
        }
        Ok(Client { version, username: username.into(), password: password.into(), tcp: false })
    }

    pub fn tcp_only(&self) -> bool {
        self.tcp || self.version != Version::V5
    }

    /// A connection to `target`, or a UDP flow, through the server.
    pub async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        let opened = async {
            if udp && self.tcp_only() {
                return Err(other("this one has no UDP"));
            }
            let mut io = outbound.open().await?;
            if !udp {
                self.connect(&mut io, target).await?;
                return Ok((io, Body::raw()));
            }
            self.greet(&mut io).await?;
            let mut relay = self.ask(&mut io, 3, &Target::Ip((Ipv4Addr::UNSPECIFIED, 0).into())).await?;
            if relay.ip().is_unspecified() {
                // shortcut: the server's first address; the one that answered, when a server of several needs it
                relay.set_ip(outbound.addresses.first().ok_or_else(|| other("the server has no address"))?.ip());
            }
            let (socket, peer) = outbound.datagrams(relay)?;
            socket.connect(peer).await?;
            let header = [&[0, 0, 0][..], &crate::trojan::address(target)?].concat();
            Ok((Box::new(Associated { control: io, socket, header, read: Vec::new(), at: 0 }) as Stream, Body::sized()))
        };
        let (io, body) = tokio::time::timeout(HANDSHAKE, opened).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS: the server did not answer"))??;
        let (read, write) = tokio::io::split(io);
        let same = if udp { Body::sized() } else { Body::raw() };
        Ok((Sender::new(write, same, Buffer::default()), Receiver::new(read, body)))
    }

    /// The handshake for a connection to `target` on `io`; the connection's own bytes come after it.
    pub(crate) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, io: &mut S, target: &Target) -> io::Result<()> {
        if self.version != Version::V5 {
            return self.connect_4(io, target).await;
        }
        self.greet(io).await?;
        self.ask(io, 1, target).await.map(|_| ())
    }

    async fn connect_4<S: AsyncRead + AsyncWrite + Unpin>(&self, io: &mut S, target: &Target) -> io::Result<()> {
        let (ip, port, name) = match target {
            Target::Ip(a) => match a.ip().to_canonical() {
                IpAddr::V4(ip) => (ip, a.port(), None),
                IpAddr::V6(_) => return Err(other("version 4 has no IPv6")),
            },
            // 0.0.0.x says the name follows
            Target::Name(name, port) if self.version == Version::V4a && !name.contains('\0') => (Ipv4Addr::new(0, 0, 0, 1), *port, Some(name)),
            Target::Name(..) => return Err(other("version 4 takes no names")),
        };
        let mut request = [&[4, 1][..], &port.to_be_bytes(), &ip.octets(), self.username.as_bytes(), &[0]].concat();
        if let Some(name) = name {
            request.extend_from_slice(name.as_bytes());
            request.push(0);
        }
        write(io, &request).await?;
        let mut answer = [0; 8];
        io.read_exact(&mut answer).await?;
        match answer[1] {
            90 => Ok(()),
            code => Err(other(format!("the server refused the connection ({code})"))),
        }
    }

    async fn greet<S: AsyncRead + AsyncWrite + Unpin>(&self, io: &mut S) -> io::Result<()> {
        let user = !self.username.is_empty();
        write(io, if user { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
        let mut answer = [0; 2];
        io.read_exact(&mut answer).await?;
        match answer {
            [5, 0] => Ok(()),
            [5, 2] if user => {
                let (name, password) = (self.username.as_bytes(), self.password.as_bytes());
                write(io, &[&[1, name.len() as u8][..], name, &[password.len() as u8], password].concat()).await?;
                io.read_exact(&mut answer).await?;
                if answer[1] == 0 { Ok(()) } else { Err(other("the server refused the username or password")) }
            }
            [5, 0xff | 2] => Err(other("the server wants a username and password")),
            _ => Err(other("the server does not speak SOCKS5")),
        }
    }

    /// Asks for `command`; the address the server bound for it.
    async fn ask<S: AsyncRead + AsyncWrite + Unpin>(&self, io: &mut S, command: u8, target: &Target) -> io::Result<SocketAddr> {
        write(io, &[&[5, command, 0][..], &crate::trojan::address(target)?].concat()).await?;
        let mut head = [0; 4];
        io.read_exact(&mut head).await?;
        if head[1] != 0 {
            let why = match head[1] {
                2 => "not allowed by its rules",
                3 => "the network is unreachable",
                4 => "the host is unreachable",
                5 => "the connection was refused",
                6 => "no answer from the host",
                7 => "it does not support this",
                8 => "it does not support this kind of address",
                _ => "it failed",
            };
            return Err(other(format!("the server says: {why}")));
        }
        let ip = match head[3] {
            1 => IpAddr::from(io.read_u32().await?.to_be_bytes()),
            4 => IpAddr::from(io.read_u128().await?.to_be_bytes()),
            // a name is of no use for a connection, and a UDP relay by name is the server's own
            3 => {
                let mut name = vec![0; io.read_u8().await?.into()];
                io.read_exact(&mut name).await?;
                std::str::from_utf8(&name).ok().and_then(|n| n.parse().ok()).unwrap_or(Ipv4Addr::UNSPECIFIED.into())
            }
            _ => return Err(other("an answer with no kind of address")),
        };
        Ok(SocketAddr::new(ip, io.read_u16().await?))
    }
}

async fn write<S: AsyncWrite + Unpin>(io: &mut S, data: &[u8]) -> io::Result<()> {
    io.write_all(data).await?;
    io.flush().await
}

/// A UDP flow of the server's: datagrams after their length to its user, in the relay's header on the wire.
/// It lasts while the connection that asked for it does.
struct Associated {
    control: Stream,
    socket: UdpSocket,
    header: Vec<u8>,
    /// a datagram with its length, taken as far as `at`
    read: Vec<u8>,
    at: usize,
}

/// Where a relayed datagram's data begins.
fn data(packet: &[u8]) -> Option<usize> {
    let start = match packet {
        // a part of a datagram is dropped, as every client does
        [_, _, 0, 1, ..] => 10,
        [_, _, 0, 4, ..] => 22,
        [_, _, 0, 3, n, ..] => 7 + usize::from(*n),
        _ => return None,
    };
    (packet.len() > start).then_some(start)
}

impl AsyncRead for Associated {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while s.at == s.read.len() {
            let mut byte = [0];
            if Pin::new(&mut s.control).poll_read(cx, &mut ReadBuf::new(&mut byte)).is_ready() {
                return Poll::Ready(Ok(()));
            }
            // a flow that waits holds no memory
            ready!(s.socket.poll_recv_ready(cx))?;
            let mut packet = vec![0; 65536];
            match s.socket.try_recv(&mut packet) {
                Ok(n) => packet.truncate(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
            if let Some(start) = data(&packet) {
                // the length takes the place of the header's last two bytes
                let size = (packet.len() - start) as u16;
                packet[start - 2..start].copy_from_slice(&size.to_be_bytes());
                (s.read, s.at) = (packet, start - 2);
            }
        }
        let n = buf.remaining().min(s.read.len() - s.at);
        buf.put_slice(&s.read[s.at..s.at + n]);
        s.at += n;
        if s.at == s.read.len() {
            (s.read, s.at) = (Vec::new(), 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Associated {
    /// A Sender writes whole datagrams, each after its length.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        let Some(size) = buf.get(..2).map(|b| 2 + usize::from(u16::from_be_bytes([b[0], b[1]]))).filter(|&n| n <= buf.len()) else {
            return Poll::Ready(if buf.is_empty() { Ok(0) } else { Err(io::ErrorKind::InvalidInput.into()) });
        };
        ready!(s.socket.poll_send(cx, &[&s.header[..], &buf[2..size]].concat()))?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().control).poll_shutdown(cx)
    }
}

const _: fn() = || {
    fn is<T: Io>() {}
    is::<Associated>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2ray::Transport;
    use tokio::net::{TcpListener, TcpStream};

    fn to(server: SocketAddr) -> Outbound {
        Outbound::new(vec![server], None, Transport::Tcp, crate::mhr::plain_dial())
    }

    async fn read(io: &mut TcpStream, wanted: &[u8]) {
        let mut got = vec![0; wanted.len()];
        io.read_exact(&mut got).await.unwrap();
        assert_eq!(got, wanted);
    }

    #[tokio::test]
    async fn version_5_with_a_password_carries_tcp_and_udp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port().to_be_bytes();
        let server = tokio::spawn(async move {
            let hello = async |io: &mut TcpStream| {
                read(io, &[5, 2, 0, 2]).await;
                io.write_all(&[5, 2]).await.unwrap();
                read(io, b"\x01\x04user\x04pass").await;
                io.write_all(&[1, 0]).await.unwrap();
            };
            let (mut tcp, _) = listener.accept().await.unwrap();
            hello(&mut tcp).await;
            read(&mut tcp, b"\x05\x01\x00\x03\x04ab.c\x01\xbb").await;
            // the answer and the site's first bytes in one
            tcp.write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00hello").await.unwrap();
            read(&mut tcp, b"GET").await;
            let (mut control, _) = listener.accept().await.unwrap();
            hello(&mut control).await;
            read(&mut control, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            // bound to every address: the server's own is meant
            control.write_all(&[&[5, 0, 0, 1, 0, 0, 0, 0][..], &port].concat()).await.unwrap();
            let mut packet = [0; 64];
            let (n, from) = relay.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..n], b"\0\0\0\x01\x01\x02\x03\x04\0\x35ask");
            relay.send_to(b"\0\0\x01\x01\x01\x02\x03\x04\0\x35part", from).await.unwrap();
            for answer in ["one", "two"] {
                relay.send_to(&[b"\0\0\0\x01\x01\x02\x03\x04\0\x35", answer.as_bytes()].concat(), from).await.unwrap();
            }
            // both are there before the connection that holds them ends
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let client = Client::new("", "user", "pass").unwrap();
        let (mut send, mut receive) = client.open(&to(at), &Target::Name("ab.c".into(), 443), false).await.unwrap();
        assert_eq!(receive.receive().await.unwrap(), b"hello");
        send.send(b"GET").await.unwrap();
        let (mut send, mut receive) = client.open(&to(at), &Target::Ip("1.2.3.4:53".parse().unwrap()), true).await.unwrap();
        send.send(b"ask").await.unwrap();
        for answer in ["one", "two"] {
            assert_eq!(receive.receive().await.unwrap(), answer.as_bytes(), "each datagram its own");
        }
        server.await.unwrap();
        assert!(receive.receive().await.unwrap().is_empty(), "over with its connection");
    }

    #[tokio::test]
    async fn version_4a_and_refusals() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            read(&mut tcp, b"\x04\x01\x00\x50\x00\x00\x00\x01me\0ab.c\0").await;
            tcp.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
            for answer in [&[5, 0xff][..], &[5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0]] {
                let (mut tcp, _) = listener.accept().await.unwrap();
                read(&mut tcp, &[5, 1, 0]).await;
                tcp.write_all(answer).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let old = Client::new("4a", "me", "").unwrap();
        old.open(&to(at), &Target::Name("ab.c".into(), 80), false).await.unwrap();
        assert!(old.tcp_only() && old.open(&to(at), &Target::Name("ab.c".into(), 80), true).await.is_err());
        let new = Client::new("5", "", "").unwrap();
        for why in ["username", "refused"] {
            let refused = new.open(&to(at), &Target::Ip("1.2.3.4:80".parse().unwrap()), false).await.err().unwrap();
            assert!(refused.to_string().contains(why), "{refused}");
        }
        assert!(Client::new("6", "", "").is_err());
    }
}
