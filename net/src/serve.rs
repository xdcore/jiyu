//! The server's side of what Jiyu speaks, for jiyu_serverside: TLS, a WebSocket or gRPC on it, and VMess, whose connections go on to
//! the internet from here. Whoever asks for none of these is answered as by any web server, with its site.

use crate::dns;
use crate::mhr::{Rewind, pieces::{SERVICE, Sessions}};
use crate::pool::Buffer;
use crate::relay::{HALF_CLOSED, NOT_HALF_CLOSED, Target, either, quiet, write_chunks};
use crate::site::Site;
use crate::v2ray::{Batched, Gun, Stream, WINDOW, WebSocket, accepted, grpc_path};
use crate::vmess::{Request, SEND, Users};
use btls::x509::{X509Builder, X509NameBuilder};
use btls::ssl::{AlpnError, Ssl, SslAcceptor, SslFiletype, SslMethod, select_next_proto};
use bytes::{Bytes, BytesMut};
use http::header::{CONNECTION, DATE, HeaderValue, UPGRADE};
use http::{Method, Request as Asked, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// How long a client may take to say what it wants, and a site to answer
const HANDSHAKE: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(5);
/// How long a stranger's connection stays with nothing asked
const REST: Duration = Duration::from_secs(75);
/// A UDP flow's life with nothing in it. The client ends its own sooner; a tunnel in MHR is left to be silent
const IDLE: Duration = Duration::from_secs(3600);

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn late(_: tokio::time::error::Elapsed) -> io::Error {
    io::ErrorKind::TimedOut.into()
}

/// A server's TLS.
#[derive(Clone)]
pub struct Tls(SslAcceptor);

impl Tls {
    /// With the certificate (its chain, PEM) and key in these files, or one of its own making for `name`, which a client is to take unverified.
    /// `alpn`: the protocols on it, as TLS writes them; none asked for is as good.
    pub fn new(files: Option<(&str, &str)>, name: &str, alpn: &'static [u8]) -> Result<Tls, String> {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(|e| e.to_string())?;
        match files {
            Some((chain, key)) => {
                b.set_certificate_chain_file(chain).map_err(|e| format!("the certificate {chain}: {e}"))?;
                b.set_private_key_file(key, SslFiletype::PEM).map_err(|e| format!("the certificate's key {key}: {e}"))?;
            }
            None => {
                own_certificate(&mut b, if name.is_empty() { "localhost" } else { name }).map_err(|e| e.to_string())?;
            }
        }
        b.set_alpn_select_callback(move |_, offered| select_next_proto(alpn, offered).ok_or(AlpnError::NOACK));
        Ok(Tls(b.build()))
    }

    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug + 'static>(&self, io: S) -> io::Result<Stream> {
        let mut tls = crate::tls::TlsStream::new(Ssl::new(self.0.context()).map_err(other)?, Batched::new(io)).map_err(other)?;
        tokio::time::timeout(HANDSHAKE, Pin::new(&mut tls).accept()).await.map_err(late)?.map_err(other)?;
        Ok(Box::new(tls))
    }
}

/// A certificate as a new machine's software makes one: for a name, by itself, for a year.
fn own_certificate(tls: &mut btls::ssl::SslAcceptorBuilder, name: &str) -> Result<(), btls::error::ErrorStack> {
    use btls::asn1::Asn1Time;
    let key = btls::pkey::PKey::from_ec_key(btls::ec::EcKey::generate(&*btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1)?)?)?;
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", name)?;
    let subject = subject.build();
    let mut serial = [0u8; 16];
    let _ = getrandom::fill(&mut serial);
    // a positive number
    serial[0] = serial[0] & 0x7f | 1;
    let mut b = X509Builder::new()?;
    b.set_version(2)?;
    let serial = btls::bn::BigNum::from_slice(&serial)?.to_asn1_integer()?;
    b.set_serial_number(&serial)?;
    let (from, to) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(365)?);
    b.set_not_before(&from)?;
    b.set_not_after(&to)?;
    b.set_subject_name(&subject)?;
    b.set_issuer_name(&subject)?;
    b.set_pubkey(&key)?;
    let names = btls::x509::extension::SubjectAlternativeName::new().dns(name).build(&b.x509v3_context(None, None))?;
    b.append_extension(&names)?;
    b.sign(&key, btls::hash::MessageDigest::sha256())?;
    tls.set_certificate(&b.build())?;
    tls.set_private_key(&key)
}

/// What a connection begins with, which stays in it: several protocols on one port are told apart by it. No request of HTTP's is shorter.
pub async fn first(mut io: Stream) -> io::Result<([u8; 4], Stream)> {
    // all that came at once: hyper looks at the first bytes it gets, then not again before a request's end
    let mut read = Vec::with_capacity(4096);
    let all = async {
        while read.len() < 4 {
            if io.read_buf(&mut read).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(HANDSHAKE, all).await.map_err(late)??;
    Ok((*read.first_chunk().expect("4 bytes"), Box::new(Rewind::new(read, io))))
}

/// A connection that began with `head`, as a web server has it: `site` to whoever asks, till it asks for a WebSocket at one of `paths`: which,
/// and it. `each` of the streams of the gRPC `service` goes its own way. None: it is over.
pub async fn http(head: [u8; 4], io: Stream, paths: &[&str], service: Option<&str>, site: &Site, each: impl Fn(Stream)) -> io::Result<Option<(usize, Stream)>> {
    // HTTP/2's preface: no other request begins so, POST and PUT but nearly
    if &head == b"PRI " { http2(io, service, site, each).await.map(|()| None) } else { http1(io, paths, site).await }
}

/// Tells who sent what is no request that it is none, as a web server does.
pub async fn refuse(io: Stream) -> io::Result<()> {
    http1(Box::new(Rewind::new(vec![0], io)), &[], &Site::default()).await.map(drop)
}

/// jiyu-mhr's sessions: in each is gRPC, and `each` of its streams goes its own way.
pub fn sessions(each: impl Fn(Stream) + Clone + Send + Sync + 'static) -> Arc<Sessions> {
    Sessions::new(move |io| {
        let each = each.clone();
        tokio::spawn(async move {
            let (head, io) = first(io).await?;
            http(head, io, &[], Some(SERVICE), &Site::default(), each).await
        });
    })
}

/// A connection to jiyu-mhr: what is posted at `path` is a piece of one of the `sessions`, all else is a web server's to answer, a request
/// there that is no piece too.
pub async fn pieces(io: Stream, path: &str, sessions: &Arc<Sessions>, site: &Site) -> io::Result<()> {
    let answer = |asked: Asked<Incoming>| async move {
        let (method, at) = (asked.method().clone(), asked.uri().path().to_string());
        if method == Method::POST && at == path
            && let Ok(body) = Limited::new(asked.into_body(), Sessions::MOST).collect().await
            && let Some(answer) = sessions.answer(body.to_bytes()).await
        {
            return Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(answer))));
        }
        Ok(site.answer(&method, &at).map(Full::new))
    };
    http1_builder().serve_connection(TokioIo::new(io), hyper::service::service_fn(answer)).await.map_err(other)
}

fn http1_builder() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(REST).title_case_headers(true);
    builder
}

async fn http1(io: Stream, paths: &[&str], site: &Site) -> io::Result<Option<(usize, Stream)>> {
    let taken = Mutex::new(None);
    let answer = |mut asked: Asked<Incoming>| {
        let header = |name: &str| asked.headers().get(name).and_then(|v| v.to_str().ok());
        let upgrade = header("upgrade").is_some_and(|to| to.eq_ignore_ascii_case("websocket")) && asked.method() == Method::GET && asked.version() == http::Version::HTTP_11;
        let key = header("sec-websocket-key").filter(|_| upgrade).and_then(|key| HeaderValue::try_from(accepted(key).ok()?).ok());
        // any other request there is told what it is told everywhere
        let answer = match paths.iter().position(|path| *path == asked.uri().path()).zip(key) {
            Some((which, key)) => {
                *taken.lock().unwrap() = Some((which, hyper::upgrade::on(&mut asked)));
                let mut answer = Response::new(Full::default());
                *answer.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
                answer.headers_mut().extend([(UPGRADE, HeaderValue::from_static("websocket")), (CONNECTION, HeaderValue::from_static("Upgrade"))]);
                answer.headers_mut().insert("sec-websocket-accept", key);
                answer
            }
            None => site.answer(asked.method(), asked.uri().path()).map(Full::new),
        };
        async move { Ok::<_, std::convert::Infallible>(answer) }
    };
    http1_builder().serve_connection(TokioIo::new(io), hyper::service::service_fn(answer)).with_upgrades().await.map_err(other)?;
    let Some((which, socket)) = taken.into_inner().unwrap() else { return Ok(None) };
    let socket = socket.await.map_err(other)?.downcast::<TokioIo<Stream>>().map_err(|_| other("an upgrade of another's"))?;
    Ok(Some((which, Box::new(WebSocket::answered(socket.io.into_inner(), BytesMut::from(socket.read_buf))))))
}

async fn http2(io: Stream, service: Option<&str>, site: &Site, each: impl Fn(Stream)) -> io::Result<()> {
    let path = service.map(grpc_path);
    let mut builder = h2::server::Builder::new();
    builder.initial_window_size(WINDOW).initial_connection_window_size(WINDOW * 4);
    let mut connection = tokio::time::timeout(HANDSHAKE, builder.handshake(io)).await.map_err(late)?.map_err(other)?;
    let (mut known, mut ending) = (false, false);
    loop {
        // a user's stays, whatever is on it; a stranger's is told to go, then has as long again for what is on its way
        let call = match tokio::time::timeout(REST, connection.accept()).await {
            Ok(Some(call)) => call,
            Ok(None) => return Ok(()),
            Err(_) if known => continue,
            Err(_) if ending => return Ok(()),
            Err(_) => {
                ending = true;
                connection.graceful_shutdown();
                continue;
            }
        };
        let (asked, mut respond) = call.map_err(other)?;
        // a stream that was reset meanwhile is its own trouble, here and below
        if asked.method() == Method::POST && Some(asked.uri().path()) == path.as_deref() {
            known = true;
            let answer = Response::builder().header("content-type", "application/grpc").body(()).map_err(other)?;
            if let Ok(send) = respond.send_response(answer, false) {
                each(Box::new(Gun::answered(asked.into_body(), send)));
            }
            continue;
        }
        let (mut answer, body): (_, Bytes) = site.answer(asked.method(), asked.uri().path()).into_parts();
        answer.headers.insert(DATE, HeaderValue::try_from(httpdate::fmt_http_date(std::time::SystemTime::now())).map_err(other)?);
        let bare = asked.method() == Method::HEAD || body.is_empty();
        if let Ok(mut send) = respond.send_response(Response::from_parts(answer, ()), bare) && !bare {
            let _ = send.send_data(body, true);
        }
    }
}

/// The way out to the internet.
pub struct Out {
    dns: [Arc<dns::Client>; 2],
    /// a server's own network, and itself, are its users' too: for tests
    pub private: bool,
}

/// Whether `ip` is on the internet.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || a == 0 || a >= 240 || a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public(v4.into()),
            None => v6.segments()[0] & 0xe000 == 0x2000,
        },
    }
}

impl Out {
    /// Names are asked of `server` (as Settings > DNS has one; empty: 1.1.1.1).
    pub fn new(server: &str) -> Result<Out, String> {
        let settings = serde_json::json!({"remote-dns-address": server, "direct-dns-address": server});
        Ok(Out { dns: dns::Client::both(&settings, &dns::Ways::plain())?, private: false })
    }

    async fn addresses(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        let mut found: Vec<SocketAddr> = match target {
            Target::Ip(to) => vec![*to],
            // no DNS server's to say (RFC 6761)
            Target::Name(name, port) if name == "localhost" => vec![(Ipv4Addr::LOCALHOST, *port).into()],
            Target::Name(name, port) => dns::lookup(&self.dns, name).await.map_err(other)?.into_iter().map(|ip| SocketAddr::new(ip, *port)).collect(),
        };
        found.retain(|to| self.private || public(to.ip()));
        // a server with no IPv6 has that at least
        found.sort_by_key(SocketAddr::is_ipv6);
        if found.is_empty() { Err(other(format!("{target:?}: no address on the internet"))) } else { Ok(found) }
    }

    async fn tcp(&self, target: &Target) -> io::Result<TcpStream> {
        let mut why = other("no address");
        for to in self.addresses(target).await? {
            match tokio::time::timeout(CONNECT, TcpStream::connect(to)).await.map_err(late).and_then(|r| r) {
                Ok(tcp) => {
                    tcp.set_nodelay(true)?;
                    return Ok(tcp);
                }
                Err(e) => why = e,
            }
        }
        Err(why)
    }

    async fn udp(&self, target: &Target) -> io::Result<UdpSocket> {
        let to = self.addresses(target).await?[0];
        let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(to).await?;
        Ok(socket)
    }
}

/// A VMess connection, from its request to its end.
pub async fn vmess(io: Stream, users: &Users, out: &Out) -> io::Result<()> {
    let request = tokio::time::timeout(HANDSHAKE, users.accept(io)).await.map_err(late)??;
    if request.udp { datagrams(out.udp(&request.target).await?, request).await } else { bytes(out.tcp(&request.target).await?, request).await }
}

async fn bytes(tcp: TcpStream, request: Request<Stream>) -> io::Result<()> {
    let Request { mut send, mut receive, .. } = request;
    let ((mut from, mut to), last) = (tcp.into_split(), Mutex::new(Instant::now()));
    let up = async {
        loop {
            let mut chunks = receive.receive_all().await?;
            if chunks.is_empty() {
                return to.shutdown().await;
            }
            *last.lock().unwrap() = Instant::now();
            write_chunks(&mut to, &mut chunks).await?;
        }
    };
    let down = async {
        let mut buf = Buffer::default();
        loop {
            let n = buf.fill(&mut from, SEND).await?;
            if n == 0 {
                return send.end().await;
            }
            *last.lock().unwrap() = Instant::now();
            send.send(buf.bytes()).await?;
            buf.take(n);
        }
    };
    tokio::pin!(up, down);
    // one way over, the other has its time
    tokio::select! {
        r = &mut down => {
            r?;
            *last.lock().unwrap() = Instant::now();
            either(up, quiet(&last, NOT_HALF_CLOSED)).await
        }
        r = &mut up => {
            r?;
            *last.lock().unwrap() = Instant::now();
            either(down, quiet(&last, HALF_CLOSED)).await
        }
    }
}

async fn datagrams(socket: UdpSocket, request: Request<Stream>) -> io::Result<()> {
    let Request { mut send, mut receive, .. } = request;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        tokio::select! {
            datagram = receive.receive() => {
                let datagram = datagram?;
                if datagram.is_empty() {
                    return Ok(());
                }
                // one that does not go is lost, as any may be
                let _ = socket.send(datagram).await;
            }
            // an error is a word on one sent before
            n = socket.recv(&mut buf) => if let Ok(n) = n && n > 0 && n <= crate::vmess::CHUNK {
                send.send(&buf[..n]).await?;
            },
            () = tokio::time::sleep(IDLE) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::Client;
    use crate::v2ray::{Outbound, Transport};

    #[test]
    fn a_servers_own_network_is_not_its_users() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.1"] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "100.128.0.1", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(public(ip.parse().unwrap()), "{ip}");
        }
    }

    /// A server of ours on a port of its own, with a certificate of its own making.
    pub(crate) async fn server(id: &'static str, over_grpc: bool, private: bool) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let tls = Tls::new(None, "", if over_grpc { b"\x02h2" } else { b"\x08http/1.1" }).unwrap();
        let shared = Arc::new((Users::new([id]).unwrap(), Out { private, ..Out::new("").unwrap() }));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (tls, shared) = (tls.clone(), shared.clone());
                tokio::spawn(async move {
                    let work = async {
                        let io = tls.accept(tcp).await?;
                        let (head, io) = first(io).await?;
                        let each = |stream| {
                            let shared = shared.clone();
                            tokio::spawn(async move { vmess(stream, &shared.0, &shared.1).await.inspect_err(|e| println!("the server: {e}")) });
                        };
                        let (paths, service): (&[&str], _) = if over_grpc { (&[], Some("svc")) } else { (&["/w"], None) };
                        match http(head, io, paths, service, &Site::default(), each).await? {
                            Some((_, io)) => vmess(io, &shared.0, &shared.1).await,
                            None => Ok(()),
                        }
                    };
                    let _ = work.await.inspect_err(|e| println!("the server: {e}"));
                });
            }
        });
        at
    }

    /// Our own client through our own server, over each transport: 3 MB each way, a site that speaks first, datagrams.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vmess_against_itself() {
        const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let echo = crate::relay::tests::echo().await;
        for over_grpc in [false, true] {
            let at = server(ID, over_grpc, true).await;
            let transport = if over_grpc { Transport::Grpc { service: "svc".into() } } else { Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![], early: None } };
            let way: Arc<Outbound> = crate::relay::tests::to(at.port(), Some(None), transport);
            for (security, sealed) in [("auto", true), ("chacha20-poly1305", false), ("none", false)] {
                let client = Client::Vmess(crate::vmess::Client::new(ID, security, sealed).unwrap());
                crate::relay::tests::carries(&client, &way, echo, &format!("{security}, gRPC {over_grpc}")).await;
            }
        }
    }

    /// The server's own network is not reached, nor a server by another path.
    #[tokio::test]
    async fn what_is_not_the_users_is_refused() {
        const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let (tcp, _) = crate::relay::tests::echo().await;
        let at = server(ID, false, false).await;
        let to = |path: &str| crate::relay::tests::to(at.port(), Some(None), Transport::WebSocket { path: path.into(), host: "front.test".into(), headers: vec![], early: None });
        let client = crate::vmess::Client::new(ID, "auto", true).unwrap();
        let (mut send, mut receive) = client.connect(to("/w").open().await.unwrap(), &Target::Ip(tcp), false).unwrap();
        send.send(b"hello").await.unwrap();
        assert!(receive.receive().await.is_err(), "the server's own loopback");
        assert!(to("/other").open().await.err().unwrap().to_string().contains("404"));
    }
}
