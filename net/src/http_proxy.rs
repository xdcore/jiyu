//! An HTTP proxy as the server: CONNECT, over TLS or not, then the connection's own bytes. TCP only.
// shortcut: HTTP/1.1 only; HTTP/2 comes with Naive's CONNECT

use crate::mhr::Rewind;
use crate::pool::Buffer;
use crate::relay::Target;
use crate::v2ray::{Outbound, Stream, head};
use crate::vmess::{Body, Receiver, Sender};
use base64::Engine as _;
use bytes::BytesMut;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

const HANDSHAKE: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct Client {
    /// the request's lines after the first, the destination's Host left out when they have their own
    headers: String,
    own_host: bool,
    /// asked for in place of the destination, which Host then says
    path: String,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("HTTP proxy: {e}"))
}

impl Client {
    pub fn new(username: &str, password: &str, path: &str, headers: &[(String, String)]) -> Result<Client, String> {
        let own_host = headers.iter().any(|h| h.0.eq_ignore_ascii_case("host"));
        if own_host && !path.is_empty() {
            return Err("HTTP proxy: a Host header and a path at once".into());
        }
        // a line break or a space here would be another request
        let bad = |s: &str| s.bytes().any(|b| b.is_ascii_control());
        if bad(path) || path.contains(' ') || headers.iter().any(|h| bad(&h.0) || bad(&h.1) || h.0.contains([' ', ':'])) {
            return Err("HTTP proxy: a bad path or header".into());
        }
        let mut lines = String::from("Proxy-Connection: Keep-Alive\r\n");
        for (name, value) in headers {
            lines += &format!("{name}: {value}\r\n");
        }
        if !username.is_empty() {
            let user = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
            lines += &format!("Proxy-Authorization: Basic {user}\r\n");
        }
        Ok(Client { headers: lines, own_host, path: path.into() })
    }

    fn request(&self, target: &Target) -> io::Result<String> {
        let to = match target {
            Target::Ip(a) => a.to_string(),
            Target::Name(name, _) if name.bytes().any(|b| b.is_ascii_control() || b == b' ') => return Err(other("a bad name")),
            Target::Name(name, port) => format!("{name}:{port}"),
        };
        let asked = if self.path.is_empty() { &to } else { &self.path };
        let host = if self.own_host { String::new() } else { format!("Host: {to}\r\n") };
        Ok(format!("CONNECT {asked} HTTP/1.1\r\n{host}{}\r\n", self.headers))
    }

    /// A connection to `target` through the server.
    pub async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        if udp {
            return Err(other("it carries no UDP"));
        }
        let request = self.request(target)?;
        let opened = async {
            let mut io = outbound.base(Some(b"\x08http/1.1")).await?;
            io.write_all(request.as_bytes()).await?;
            io.flush().await?;
            let mut read = BytesMut::with_capacity(4096);
            loop {
                if let Some(head) = head(&mut read)? {
                    let status = head.lines().next().unwrap_or("");
                    return match status.split(' ').nth(1) {
                        Some(code) if code.len() == 3 && code.starts_with('2') => Ok(Box::new(Rewind::new(read.to_vec(), io)) as Stream),
                        Some("407") => Err(other("the server wants a username and password, or refused them")),
                        _ => Err(other(format!("the server answered {status}"))),
                    };
                }
                if io.read_buf(&mut read).await? == 0 {
                    return Err(other("the server closed the connection"));
                }
            }
        };
        let io = tokio::time::timeout(HANDSHAKE, opened).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy: the server did not answer"))??;
        let (read, write) = tokio::io::split(io);
        Ok((Sender::new(write, Body::raw(), Buffer::default()), Receiver::new(read, Body::raw())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2ray::Transport;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connects_with_its_user_and_keeps_early_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = Outbound::new(vec![listener.local_addr().unwrap()], None, Transport::Tcp, crate::mhr::plain_dial());
        tokio::spawn(async move {
            // python3: base64.b64encode(b"me:pw")
            let wanted = "CONNECT ab.c:443 HTTP/1.1\r\nHost: ab.c:443\r\nProxy-Connection: Keep-Alive\r\nX-A: b\r\nProxy-Authorization: Basic bWU6cHc=\r\n\r\n";
            for answer in ["HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\nhello", "HTTP/1.1 407 No\r\n\r\n", "HTTP/1.1 503 Busy\r\n\r\n"] {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut got = vec![0; wanted.len()];
                tcp.read_exact(&mut got).await.unwrap();
                assert_eq!(String::from_utf8(got).unwrap(), wanted);
                tcp.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let client = Client::new("me", "pw", "", &[("X-A".into(), "b".into())]).unwrap();
        let target = Target::Name("ab.c".into(), 443);
        let (_send, mut receive) = client.open(&way, &target, false).await.unwrap();
        assert_eq!(receive.receive().await.unwrap(), b"hello");
        for why in ["username", "503 Busy"] {
            let refused = client.open(&way, &target, false).await.err().unwrap();
            assert!(refused.to_string().contains(why), "{refused}");
        }
        assert!(client.open(&way, &target, true).await.is_err());
    }

    #[test]
    fn a_path_a_host_and_what_is_refused() {
        let target = Target::Ip("[::1]:80".parse().unwrap());
        let path = Client::new("", "", "/p", &[]).unwrap().request(&target).unwrap();
        assert_eq!(path, "CONNECT /p HTTP/1.1\r\nHost: [::1]:80\r\nProxy-Connection: Keep-Alive\r\n\r\n");
        let host = Client::new("", "", "", &[("host".into(), "cdn.test".into())]).unwrap().request(&target).unwrap();
        assert_eq!(host, "CONNECT [::1]:80 HTTP/1.1\r\nProxy-Connection: Keep-Alive\r\nhost: cdn.test\r\n\r\n");
        assert!(Client::new("", "", "/a\r\nX: y", &[]).is_err());
        assert!(Client::new("", "", "", &[("A".into(), "b\r\nX: y".into())]).is_err());
        assert!(Client::new("", "", "/p", &[("Host".into(), "a".into())]).is_err());
        assert!(Client::new("", "", "", &[]).unwrap().request(&Target::Name("a b".into(), 1)).is_err());
    }
}
