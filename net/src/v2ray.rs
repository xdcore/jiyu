//! V2Ray's transports under a proxy's protocol, as sing-box makes them (hiddify-sing-box transport/
//! v2raywebsocket, v2rayhttpupgrade, v2raygrpclite): TCP, with TLS as the browser's hello and the TLS
//! tricks' fragments, or REALITY, and on that WebSocket, its upgrade alone (HTTPUpgrade), gRPC's "gun"
//! tunnel, its connections sharing one of HTTP/2, or XHTTP (crate::xhttp).

use crate::fragment::Tricks;
use crate::mhr::{Dial, Rewind};
use crate::pool::{self, Buffer};
use crate::reality::Reality;
use crate::sealed::Direct;
use crate::tls::{Hello, TlsStream};
use crate::xhttp;
use bytes::{Buf, Bytes, BytesMut};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// How long TLS and the transport's own handshake may take
const HANDSHAKE: Duration = Duration::from_secs(15);
/// HTTP/2's pings on a gRPC connection, and how long one's answer may take: a connection that a
/// network change cut is given up, not waited on
const PING: Duration = Duration::from_secs(20);
const PONG: Duration = Duration::from_secs(10);
/// A WebSocket message's data at most
const MESSAGE: usize = 16 << 10;
/// A gRPC message's data at most: the message in one HTTP/2 frame
const GUN_MESSAGE: usize = MESSAGE - 16;
/// A WebSocket's messages made at once at most, their headers fit the buffer with them
const BATCH: usize = 64 << 10;
pub(crate) const WINDOW: u32 = 4 << 20;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Stream = Box<dyn Io>;

#[derive(Clone, Debug, PartialEq)]
pub enum Transport {
    Tcp,
    /// the request and the answer of a web server before the connection's own bytes (Xray's raw with an HTTP
    /// header, sing-box's http with no TLS): any of the hosts and paths
    Http { hosts: Vec<String>, paths: Vec<String>, headers: Vec<(String, String)> },
    WebSocket { path: String, host: String, headers: Vec<(String, String)>, early: Option<Early> },
    /// a WebSocket's upgrade, the connection's own bytes after it
    /// (with no early data: Xray's server loses what comes in one read with the request)
    HttpUpgrade { path: String, host: String, headers: Vec<(String, String)> },
    Grpc { service: String },
    Xhttp(Arc<xhttp::Config>),
    /// mKCP: a reliable stream of its own over UDP
    Kcp(Arc<crate::kcp::Config>),
    /// a tunnel in DNS questions, through resolvers
    Dnstt(Arc<crate::dnstt::Config>),
}

impl Transport {
    /// Whether the server can be told that no more is to come, the answer still open.
    pub fn half_closes(&self) -> bool {
        match self {
            Transport::WebSocket { .. } | Transport::Kcp(_) | Transport::Dnstt(_) => false,
            Transport::Xhttp(c) => c.mode != xhttp::Mode::PacketUp,
            _ => true,
        }
    }
}

/// The first bytes sent with a WebSocket's upgrade: `most` at most, in `header`, or at the path's end with
/// none. Xray's is in Sec-WebSocket-Protocol, sing-box's where its config says.
#[derive(Clone, Debug, PartialEq)]
pub struct Early {
    pub most: usize,
    pub header: String,
}

#[derive(Clone)]
pub struct Tls {
    pub server_name: String,
    pub insecure: bool,
    pub hello: &'static Hello,
    pub tricks: Tricks,
    /// what the server name is hidden with
    pub ech: Option<crate::ech::Key>,
    /// the server is told so in the hello, and the site it fronts is another's
    pub reality: Option<Reality>,
    /// the server's certificate is one of these (SHA-256), whoever signed it
    pub pins: Vec<[u8; 32]>,
}

impl Tls {
    async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug>(&self, io: S, alpn: Option<&[u8]>) -> io::Result<TlsStream<S>> {
        let ech = self.ech.as_ref().map(crate::ech::Key::list);
        let made = match &self.reality {
            Some(reality) => crate::reality::connect(io, &self.server_name, self.hello, reality).await,
            None => crate::tls::connect_alpn(io, &self.server_name, self.hello, self.insecure || !self.pins.is_empty(), alpn, ech.as_deref()).await,
        };
        if let (Err(e), Some(key)) = (&made, &self.ech) && let Some(now) = crate::tls::ech_now(e) {
            key.renew(now.clone());
        }
        let made = made?;
        if self.reality.is_none() && !self.pins.is_empty() && !self.pinned(made.ssl().peer_certificate()) {
            return Err(other("TLS: the server's certificate is not the one the config has"));
        }
        Ok(made)
    }

    fn pinned(&self, cert: Option<btls::x509::X509>) -> bool {
        let Some(hash) = cert.and_then(|c| c.digest(btls::hash::MessageDigest::sha256()).ok()) else { return false };
        self.pins.iter().any(|pin| pin[..] == hash[..])
    }
}

type ByThread<T> = Arc<Mutex<HashMap<tokio::runtime::Id, T>>>;

/// A server and the way to it.
#[derive(Clone)]
pub struct Outbound {
    /// the server's addresses, tried in order
    pub addresses: Vec<SocketAddr>,
    pub tls: Option<Tls>,
    pub transport: Transport,
    pub dial: Dial,
    /// gRPC's connections, one a runtime (a thread of its taker's), shared while it has room
    grpc: ByThread<Arc<tokio::sync::Mutex<Option<Grpc>>>>,
    /// XHTTP's, as many
    mux: ByThread<xhttp::Mux>,
    /// XHTTP over HTTP/3's sockets
    pub udp: crate::dns::Udp,
    pub(crate) chain: Option<crate::chain::Hop>,
    pub udp_noise: Option<Arc<crate::noise::Noise>>,
    /// the way XHTTP's download goes, when another
    pub download: Option<Box<Outbound>>,
    /// another address for one that the server refuses
    pub instead: fn(SocketAddr) -> Option<SocketAddr>,
    /// an answer takes seconds and each packet costs something, as by MHR: gRPC's connections are not asked now and then if they are alive
    pub slow: bool,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Outbound {
    pub fn new(addresses: Vec<SocketAddr>, tls: Option<Tls>, transport: Transport, dial: Dial) -> Outbound {
        Outbound { addresses, tls, transport, dial, grpc: Default::default(), mux: Default::default(), chain: None, udp: crate::dns::Ways::plain().udp, udp_noise: None, download: None, instead: |_| None, slow: false }
    }

    /// Where the connections are that this thread's streams share.
    pub(crate) fn mux<T>(&self, f: impl FnOnce(&mut xhttp::Mux) -> T) -> T {
        f(self.mux.lock().unwrap().entry(tokio::runtime::Handle::current().id()).or_default())
    }

    /// A new stream to the server.
    pub async fn open(&self) -> io::Result<Stream> {
        tokio::time::timeout(HANDSHAKE, async {
            match &self.transport {
                Transport::Tcp => self.base(None).await,
                Transport::Http { hosts, paths, headers } => {
                    let any = |all: &[String], default: &str| all.get(crate::sealed::between(0, all.len() as u32) as usize).filter(|s| !s.is_empty()).map_or_else(|| default.to_string(), Clone::clone);
                    let host = any(hosts, &self.addresses.first().map(ToString::to_string).unwrap_or_default());
                    // a browser's, as Xray's; a longer request also keeps a server's first read of it free of ours
                    let more = [
                        ("Sec-CH-UA", "\"Chromium\";v=\"144\", \"Not:A-Brand\";v=\"24\", \"Google Chrome\";v=\"144\""),
                        ("Sec-CH-UA-Mobile", "?0"),
                        ("Sec-CH-UA-Platform", "\"Windows\""),
                        ("Sec-Fetch-Mode", "no-cors"),
                        ("Sec-Fetch-Dest", "empty"),
                        ("Sec-Fetch-Site", "none"),
                        ("Sec-Fetch-User", "?1"),
                        ("Accept-Encoding", "gzip, deflate"),
                        ("Connection", "keep-alive"),
                        ("Pragma", "no-cache"),
                    ];
                    let request = request(&any(paths, "/"), &host, &more, headers)?;
                    let mut io = self.base(None).await?;
                    // with the first bytes: nothing is flushed here
                    io.write_all(request.as_bytes()).await?;
                    Ok(Box::new(Answered { io, read: BytesMut::new(), answered: false }) as Stream)
                }
                Transport::WebSocket { path, host, headers, early } => {
                    let io = self.base(Some(b"\x08http/1.1")).await?;
                    Ok(match early {
                        None => Box::new(WebSocket::connect(io, path, host, headers).await?) as Stream,
                        Some(early) => Box::new(EarlyWebSocket { state: Some(State::Waiting(io)), path: path.clone(), host: host.clone(), headers: headers.clone(), early: early.clone(), reader: None }),
                    })
                }
                Transport::HttpUpgrade { path, host, headers } => {
                    let mut io = self.base(Some(b"\x08http/1.1")).await?;
                    let read = upgrade(&mut io, path, host, headers).await?;
                    Ok(Box::new(Rewind::new(read.to_vec(), io)) as Stream)
                }
                Transport::Grpc { service } => self.gun(service).await,
                Transport::Xhttp(config) => self.xhttp(config).await,
                Transport::Dnstt(config) => crate::dnstt::connect(self, config),
                Transport::Kcp(config) => {
                    let address = *self.addresses.first().ok_or_else(|| other("the server has no address"))?;
                    let io = crate::kcp::connect(self, address, config).await?;
                    Ok(match &self.tls {
                        None => Box::new(io) as Stream,
                        Some(tls) => Box::new(tls.connect(Batched::new(io), None).await?),
                    })
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server did not answer"))?
    }

    /// A new stream to the server; with `direct`, one whose TLS is left when that says so.
    pub(crate) async fn open_under(&self, direct: Option<&Direct>) -> io::Result<Stream> {
        if direct.is_none() {
            return self.open().await;
        }
        if self.transport != Transport::Tcp || self.tls.is_none() {
            return Err(other("VLESS: Vision is for TLS or REALITY on TCP"));
        }
        let opening = tokio::time::timeout(HANDSHAKE, self.base_under(None, direct));
        opening.await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server did not answer"))?
    }

    /// TCP, with TLS when the server has it.
    pub(crate) async fn base(&self, alpn: Option<&[u8]>) -> io::Result<Stream> {
        self.base_under(alpn, None).await
    }

    async fn base_under(&self, alpn: Option<&[u8]>, direct: Option<&Direct>) -> io::Result<Stream> {
        match self.base_once(alpn, direct).await {
            // the server's ECH key is another since the connect: it told which
            Err(e) if crate::tls::ech_now(&e).is_some() => self.base_once(alpn, direct).await,
            made => made,
        }
    }

    async fn base_once(&self, alpn: Option<&[u8]>, direct: Option<&Direct>) -> io::Result<Stream> {
        let (mut failed, mut at, mut again) = (other("the server has no address"), 0, 0);
        while let Some(&address) = self.addresses.get(at) {
            at += 1;
            let tcp = match (self.dial)(address).await {
                Ok(tcp) => tcp.roams(),
                Err(e) => {
                    failed = e;
                    continue;
                }
            };
            let Some(tls) = &self.tls else {
                // what reads TCP bare has a buffer of its own
                return Ok(if self.transport == Transport::Tcp { Box::new(tcp) } else { Box::new(Batched::new(tcp)) });
            };
            // above the tricks: they still see a write for each flush
            let made = async { tls.connect(Batched::new(tls.tricks.begin(tcp, tls.hello).await?), alpn).await };
            match (made.await, direct) {
                (Ok(tls), None) => return Ok(Box::new(tls)),
                (Ok(tls), Some(_)) if tls.ssl().version2() != Some(btls::ssl::SslVersion::TLS1_3) => return Err(other("VLESS: Vision needs TLS 1.3, which the server does not have")),
                (Ok(tls), Some(direct)) => return Ok(Box::new(Pierced { tls, direct: direct.clone() })),
                (Err(e), _) => {
                    if crate::spoof::failed(&e) && again < crate::spoof::AGAIN {
                        (at, again) = (at - 1, again + 1);
                    }
                    failed = e;
                }
            }
        }
        Err(failed)
    }

    /// A socket for datagrams to `to`, and the address to send them to.
    pub(crate) fn datagrams(&self, to: SocketAddr) -> io::Result<(tokio::net::UdpSocket, SocketAddr)> {
        match &self.chain {
            Some(hop) => hop.socket(to),
            None => Ok(((self.udp)(to)?, to)),
        }
    }

    /// An HTTP/3 connection to the server, and its control stream.
    pub(crate) async fn quic(&self) -> io::Result<(quinn::Connection, quinn::SendStream)> {
        let tls = self.tls.as_ref().filter(|t| t.pins.is_empty()).ok_or_else(|| other("HTTP/3 without TLS, or with a pinned certificate"))?;
        let mut failed = other("the server has no address");
        for &address in &self.addresses {
            // shortcut: over QUIC a server's new ECH key is not learned, a new connect gets it; read it in crate::quic if it matters
            let ssl = crate::tls::quic_ssl_to(&tls.server_name, tls.hello, tls.insecure, tls.ech.as_ref().map(crate::ech::Key::list).as_deref())?;
            let mut config = quinn::ClientConfig::new(crate::quic::Client::new(ssl));
            let mut transport = quinn::TransportConfig::default();
            transport.keep_alive_interval(Some(Duration::from_secs(10)));
            transport.stream_receive_window(quinn::VarInt::from_u32(WINDOW * 2)).receive_window(quinn::VarInt::from_u32(WINDOW * 5));
            transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            config.transport_config(Arc::new(transport));
            let (socket, address) = self.datagrams(address)?;
            let socket = socket.into_std()?;
            if let Some(noise) = &self.udp_noise {
                crate::masque::send_noise(&socket, address, noise).await;
            }
            let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime))?;
            // quinn wants a name; the hello's is the SSL's own
            let made = async {
                let conn = endpoint.connect_with(config, address, "xhttp").map_err(other)?.await.map_err(other)?;
                let mut control = conn.open_uni().await.map_err(other)?;
                control.write_all(&[vec![0], crate::h3::frame(crate::h3::SETTINGS, &[])].concat()).await.map_err(other)?;
                Ok::<_, io::Error>((conn, control))
            };
            match made.await {
                Ok(made) => return Ok(made),
                Err(e) => failed = other(format!("QUIC: {e}")),
            }
        }
        Err(failed)
    }

    async fn gun(&self, service: &str) -> io::Result<Stream> {
        let shared = self.grpc.lock().unwrap().entry(tokio::runtime::Handle::current().id()).or_default().clone();
        let mut shared = shared.lock().await;
        if let Some(grpc) = shared.as_ref()
            && let Some(sender) = grpc.ready().await
        {
            return self.call(sender, grpc.open.clone(), service);
        }
        let grpc = Grpc::connect(self.base(Some(b"\x02h2")).await?, self.slow).await?;
        let sender = grpc.ready().await.ok_or_else(|| other("gRPC: the server closed the connection"))?;
        let stream = self.call(sender, grpc.open.clone(), service);
        *shared = Some(grpc);
        stream
    }

    fn call(&self, mut sender: h2::client::SendRequest<Bytes>, open: Arc<()>, service: &str) -> io::Result<Stream> {
        let port = self.addresses.first().map_or(443, SocketAddr::port);
        // Go's ParseSocksaddrHostPort(name, port).String(): the port always there
        let host = self.tls.as_ref().map_or_else(|| self.addresses.first().map(ToString::to_string).unwrap_or_default(), |t| format!("{}:{port}", t.server_name));
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        let request = http::Request::post(format!("{scheme}://{host}{}", grpc_path(service)))
            .header("content-type", "application/grpc")
            // a browser's, as Xray's: Go's own is what a CDN takes for a program
            .header("user-agent", &*crate::tls::user_agent())
            .header("te", "trailers")
            .body(())
            .map_err(other)?;
        let (answer, send) = sender.send_request(request, false).map_err(other)?;
        Ok(Box::new(Gun { answer: Some(answer), receive: None, send, data: Bytes::new(), left: 0, server: false, _open: open }))
    }
}

/// sing-box's grpcname.Path: "/service/Tun", its name escaped; a name that starts with "/" is Xray's
/// whole path, its last part the stream's name.
pub(crate) fn grpc_path(service: &str) -> String {
    let escape = |s: &str| -> String {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
    };
    let Some(custom) = service.strip_prefix('/') else { return format!("/{}/Tun", escape(service)) };
    let (names, stream) = custom.rsplit_once('/').unwrap_or(("", custom));
    let names: Vec<String> = names.split('/').map(escape).collect();
    format!("/{}/{}", names.join("/"), escape(stream.split('|').next().unwrap_or("")))
}

/// An HTTP/2 connection on `io`, and whether it has ended.
pub(crate) async fn h2_connect(io: Stream) -> io::Result<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>)> {
    h2_connect_as(io, h2_builder()).await
}

fn h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(WINDOW).initial_connection_window_size(WINDOW * 4).enable_push(false);
    builder
}

/// The same with the settings of `builder`.
pub(crate) async fn h2_connect_as(io: Stream, builder: h2::client::Builder) -> io::Result<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>)> {
    let (sender, mut conn) = builder.handshake(io).await.map_err(other)?;
    let mut pings = conn.ping_pong().ok_or_else(|| other("HTTP/2: no pings"))?;
    let closed = Arc::new(AtomicBool::new(false));
    let ended = closed.clone();
    tokio::spawn(async move {
        let alive = async {
            loop {
                // at once after the device's sleep, which the server may not have waited for
                tokio::select! { _ = tokio::time::sleep(PING) => {}, _ = crate::quic_way::woke(PING) => {} }
                if !matches!(tokio::time::timeout(PONG, pings.ping(h2::Ping::opaque())).await, Ok(Ok(_))) {
                    return;
                }
            }
        };
        // the connection ends with its last stream and sender, or with no answer to a ping
        tokio::select! { _ = conn => {}, _ = alive => {} }
        ended.store(true, Ordering::Relaxed);
    });
    Ok((sender, closed))
}

/// Room for some of `size` bytes in a stream's window: h2 holds what the window does not take yet.
pub(crate) fn reserve(send: &mut h2::SendStream<Bytes>, size: usize, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
    send.reserve_capacity(size.min(BATCH));
    while send.capacity() == 0 {
        match ready!(send.poll_capacity(cx)) {
            Some(capacity) => capacity.map_err(other)?,
            None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        };
    }
    Poll::Ready(Ok(send.capacity()))
}

/// TLS that Vision leaves: either way is the socket's own once it says so.
struct Pierced<S> {
    tls: TlsStream<S>,
    direct: Direct,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Pierced<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        // what is left of the last record is TLS's still; it reads no further than a record's end
        if s.direct.read() && s.tls.ssl().pending() == 0 {
            return Pin::new(s.tls.get_mut()).poll_read(cx, buf);
        }
        Pin::new(&mut s.tls).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Pierced<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.direct.write() { Pin::new(s.tls.get_mut()).poll_write(cx, data) } else { Pin::new(&mut s.tls).poll_write(cx, data) }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.direct.write() { Pin::new(s.tls.get_mut()).poll_flush(cx) } else { Pin::new(&mut s.tls).poll_flush(cx) }
    }
    /// With no close_notify after the apps' own TLS.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.direct.write() { Pin::new(s.tls.get_mut()).poll_shutdown(cx) } else { Pin::new(&mut s.tls).poll_shutdown(cx) }
    }
}

/// An HTTP/2 connection that gRPC's streams share.
struct Grpc {
    sender: h2::client::SendRequest<Bytes>,
    /// one held by each open stream
    open: Arc<()>,
}

impl Grpc {
    async fn connect(io: Stream, slow: bool) -> io::Result<Grpc> {
        let sender = if slow {
            let (sender, conn) = h2_builder().handshake(io).await.map_err(other)?;
            tokio::spawn(conn);
            sender
        } else {
            h2_connect(io).await?.0
        };
        Ok(Grpc { sender, open: Arc::new(()) })
    }

    /// The connection, while it lives and has room for one more stream.
    async fn ready(&self) -> Option<h2::client::SendRequest<Bytes>> {
        if Arc::strong_count(&self.open) > self.sender.current_max_send_streams() {
            return None;
        }
        tokio::time::timeout(Duration::from_secs(5), self.sender.clone().ready()).await.ok()?.ok()
    }
}

/// gRPC's "gun": each message a length-prefixed protobuf with the data in its field 1.
pub(crate) struct Gun {
    answer: Option<h2::client::ResponseFuture>,
    receive: Option<h2::RecvStream>,
    send: h2::SendStream<Bytes>,
    data: Bytes,
    /// what is left of the message being read
    left: usize,
    /// ours is the server's side, whose end has a word on how it went
    server: bool,
    _open: Arc<()>,
}

impl Gun {
    /// The server's side of a call it took.
    pub(crate) fn answered(receive: h2::RecvStream, send: h2::SendStream<Bytes>) -> Gun {
        Gun { answer: None, receive: Some(receive), send, data: Bytes::new(), left: 0, server: true, _open: Arc::default() }
    }
}

/// A message's header in `data`, taken off it: its data's length. None: not all there yet.
fn gun_header(data: &mut Bytes) -> io::Result<Option<usize>> {
    let (mut length, mut shift) = (0usize, 0);
    if data.len() < 5 {
        return Ok(None);
    }
    // an empty message has not even the field (gRPC's own library, as Xray's server)
    if data[1..5] == [0; 4] {
        data.advance(5);
        return Ok(Some(0));
    }
    if data.get(5).is_some_and(|&tag| tag != 0x0a) {
        return Err(other("gRPC: a message of another kind"));
    }
    // 5 bytes of gRPC's, the field's tag, then a varint
    for (i, &b) in data.iter().enumerate().skip(6) {
        if shift > 28 {
            return Err(other("gRPC: a message too long"));
        }
        length |= usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            data.advance(i + 1);
            return Ok(Some(length));
        }
    }
    Ok(None)
}

impl AsyncRead for Gun {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if let Some(answer) = &mut s.answer {
            let response = ready!(Pin::new(answer).poll(cx)).map_err(other)?;
            s.answer = None;
            if response.status() != 200 {
                return Poll::Ready(Err(other(format!("gRPC: the server answered HTTP {}", response.status()))));
            }
            s.receive = Some(response.into_body());
        }
        loop {
            if s.left > 0 && !s.data.is_empty() {
                let n = s.left.min(s.data.len()).min(buf.remaining());
                buf.put_slice(&s.data[..n]);
                s.data.advance(n);
                s.left -= n;
                return Poll::Ready(Ok(()));
            }
            if s.left == 0
                && let Some(length) = gun_header(&mut s.data)?
            {
                s.left = length;
                continue;
            }
            let Some(receive) = &mut s.receive else { return Poll::Ready(Ok(())) };
            match ready!(receive.poll_data(cx)) {
                Some(data) => {
                    let data = data.map_err(other)?;
                    let _ = receive.flow_control().release_capacity(data.len());
                    // a message's header may be cut between two
                    s.data = if s.data.is_empty() { data } else { [&s.data[..], &data].concat().into() };
                }
                None => {
                    s.receive = None;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for Gun {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &buf[..buf.len().min(GUN_MESSAGE)];
        let mut varint = Vec::with_capacity(3);
        let mut n = data.len();
        while n >= 0x80 {
            varint.push(n as u8 | 0x80);
            n >>= 7;
        }
        varint.push(n as u8);
        let size = 6 + varint.len() + data.len();
        // one message over the window at most
        ready!(reserve(&mut s.send, size, cx))?;
        let mut message = BytesMut::with_capacity(size);
        message.extend_from_slice(&[0]);
        message.extend_from_slice(&((size - 5) as u32).to_be_bytes());
        message.extend_from_slice(&[0x0a]);
        message.extend_from_slice(&varint);
        message.extend_from_slice(data);
        s.send.send_data(message.freeze(), false).map_err(other)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.server {
            return Poll::Ready(s.send.send_trailers([(http::HeaderName::from_static("grpc-status"), http::HeaderValue::from_static("0"))].into_iter().collect()).map_err(other));
        }
        Poll::Ready(s.send.send_data(Bytes::new(), true).map_err(other))
    }
}

/// The socket's reads and writes in larger ones: a busy connection's TLS records go some at a time, not
/// each in a system call or two of its own. A quiet one has no buffer.
#[derive(Debug)]
pub(crate) struct Batched<S> {
    io: S,
    read: Buffer,
    write: Buffer,
}

impl<S: AsyncWrite + Unpin> Batched<S> {
    pub(crate) fn new(io: S) -> Batched<S> {
        Batched { io, read: Buffer::default(), write: Buffer::default() }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        pool::drain(&mut self.io, &mut self.write, cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Batched<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.read.is_empty() {
            if buf.remaining() >= pool::SIZE {
                return Pin::new(&mut s.io).poll_read(cx, buf);
            }
            ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE))?;
        }
        let n = s.read.len().min(buf.remaining());
        buf.put_slice(&s.read.bytes()[..n]);
        s.read.take(n);
        s.read.rest();
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Batched<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.write.len() + data.len() > pool::SIZE {
            ready!(s.drain(cx))?;
        }
        // enough for a system call of its own
        if data.len() >= pool::SIZE / 2 {
            ready!(s.drain(cx))?;
            return Pin::new(&mut s.io).poll_write(cx, data);
        }
        s.write.put(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

/// A WebSocket: binary messages, a client's masked, pings answered.
pub struct WebSocket<S> {
    io: S,
    read: BytesMut,
    /// what is left of the message being read
    left: u64,
    /// ours is the server's side: what comes is masked, the next byte by the first of these
    server: bool,
    mask: [u8; 4],
    out: Buffer,
    /// random bytes not used yet, the next frames' masks
    masks: BytesMut,
    closed: bool,
}

/// A WebSocket's upgrade at `path` under `host`, with `headers` (Host among them is `host`'s, User-Agent a
/// browser's when there is none): what was read after the server's answer.
async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, path: &str, host: &str, headers: &[(String, String)]) -> io::Result<BytesMut> {
    use base64::Engine as _;
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).map_err(other)?;
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    let more = [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", &key)];
    let request = request(path, host, &more, headers)?;
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    let mut read = BytesMut::with_capacity(4096);
    loop {
        if upgraded(&mut read, &key)? {
            return Ok(read);
        }
        if io.read_buf(&mut read).await? == 0 {
            return Err(other("WebSocket: the server closed the connection"));
        }
    }
}

/// A GET, with a browser's User-Agent when `headers` have none.
fn request(path: &str, host: &str, more: &[(&str, &str)], headers: &[(String, String)]) -> io::Result<String> {
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut request = format!("GET {slash}{path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in more {
        request += &format!("{name}: {value}\r\n");
    }
    if !headers.iter().any(|h| h.0.eq_ignore_ascii_case("user-agent")) {
        request += &format!("User-Agent: {}\r\n", crate::tls::user_agent());
    }
    for (name, value) in headers.iter().filter(|h| !h.0.eq_ignore_ascii_case("host")) {
        request += &format!("{name}: {value}\r\n");
    }
    request += "\r\n";
    // a path or header with a line break in it would be another request
    if request.matches("\r\n").count() != request.matches(['\r', '\n']).count() / 2 || path.contains(['\r', '\n', ' ']) || headers.iter().any(|h| h.0.contains(['\r', '\n']) || h.1.contains(['\r', '\n'])) {
        return Err(other("a bad path or header"));
    }
    Ok(request)
}

/// Takes the head of an HTTP answer off `read`, once it is all there.
pub(crate) fn head(read: &mut BytesMut) -> io::Result<Option<String>> {
    let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if read.len() > 64 << 10 { Err(other("an answer too long")) } else { Ok(None) };
    };
    Ok(Some(String::from_utf8_lossy(&read.split_to(end + 4)).into_owned()))
}

/// What a server says to a client's `key`.
pub(crate) fn accepted(key: &str) -> io::Result<String> {
    use base64::Engine as _;
    let mut sha1 = btls::hash::Hasher::new(btls::hash::MessageDigest::sha1()).map_err(other)?;
    sha1.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()).map_err(other)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sha1.finish().map_err(other)?))
}

/// `data` under a mask, or out of it.
fn masked(data: &mut [u8], mask: [u8; 4]) {
    let (words, rest) = data.as_chunks_mut::<4>();
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ u32::from_ne_bytes(mask)).to_ne_bytes();
    }
    for (b, m) in rest.iter_mut().zip(mask) {
        *b ^= m;
    }
}

/// Whether the answer to the upgrade with `key` is all there, taken off `read`; an error when it is no yes.
fn upgraded(read: &mut BytesMut, key: &str) -> io::Result<bool> {
    let Some(head) = head(read)? else { return Ok(false) };
    let status = head.lines().next().unwrap_or("");
    if status.split(' ').nth(1) != Some("101") {
        return Err(other(format!("WebSocket: the server answered {status}")));
    }
    let wanted = accepted(key)?;
    if !head.lines().filter_map(|l| l.split_once(':')).any(|(n, v)| n.eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == wanted) {
        return Err(other("WebSocket: the server's answer is not to this request"));
    }
    Ok(true)
}

/// A connection whose request goes with its first bytes: the answer's head is before the server's.
struct Answered<S> {
    io: S,
    read: BytesMut,
    answered: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while !s.answered {
            if let Some(head) = head(&mut s.read)? {
                if !head.starts_with("HTTP/") {
                    return Poll::Ready(Err(other("HTTP: not a web server's answer")));
                }
                s.answered = true;
                break;
            }
            let mut space = [0u8; 4096];
            let mut space = ReadBuf::new(&mut space);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut space))?;
            if space.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            s.read.extend_from_slice(space.filled());
        }
        if s.read.is_empty() {
            return Pin::new(&mut s.io).poll_read(cx, buf);
        }
        let n = s.read.len().min(buf.remaining());
        buf.put_slice(&s.read.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

enum State<S> {
    /// for the first bytes
    Waiting(S),
    Connecting(Pin<Box<dyn Future<Output = io::Result<WebSocket<S>>> + Send>>),
    Open(WebSocket<S>),
}

/// A WebSocket whose upgrade has the first bytes sent in it: one way less to wait for.
struct EarlyWebSocket<S> {
    /// None: the upgrade failed
    state: Option<State<S>>,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    early: Early,
    /// who reads before there is an upgrade
    reader: Option<Waker>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> EarlyWebSocket<S> {
    /// The WebSocket, once the server has answered; pending while there is no upgrade either.
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut WebSocket<S>>> {
        if let Some(State::Connecting(connecting)) = &mut self.state {
            let made = ready!(connecting.as_mut().poll(cx));
            self.state = None;
            self.state = Some(State::Open(made?));
        }
        match &mut self.state {
            Some(State::Open(ws)) => Poll::Ready(Ok(ws)),
            Some(_) => Poll::Pending,
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for EarlyWebSocket<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if matches!(s.state, Some(State::Waiting(_))) {
            s.reader = Some(cx.waker().clone());
        }
        let ws = ready!(s.poll_open(cx))?;
        Pin::new(ws).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for EarlyWebSocket<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        use base64::Engine as _;
        let s = self.get_mut();
        if matches!(s.state, Some(State::Waiting(_))) && !data.is_empty() {
            let Some(State::Waiting(io)) = s.state.take() else { unreachable!() };
            let n = data.len().min(s.early.most);
            let first = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data[..n]);
            let (mut path, host, mut headers) = (s.path.clone(), s.host.clone(), s.headers.clone());
            if s.early.header.is_empty() { path += &first } else { headers.push((s.early.header.clone(), first)) }
            s.state = Some(State::Connecting(Box::pin(async move { WebSocket::connect(io, &path, &host, &headers).await })));
            if let Some(reader) = s.reader.take() {
                reader.wake();
            }
            return Poll::Ready(Ok(n));
        }
        let ws = ready!(s.poll_open(cx))?;
        Pin::new(ws).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if matches!(s.state, Some(State::Waiting(_))) {
            return Poll::Ready(Ok(()));
        }
        let ws = ready!(s.poll_open(cx))?;
        Pin::new(ws).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// The upgrade, then a WebSocket on `io`.
    pub async fn connect(mut io: S, path: &str, host: &str, headers: &[(String, String)]) -> io::Result<WebSocket<S>> {
        let read = upgrade(&mut io, path, host, headers).await?;
        Ok(WebSocket::on(io, read, false))
    }

    /// The server's side, on `io` once it was `accepted`, with what came after the request.
    // shortcut: a client's early data (ed= in its path) is not read, so our links have none
    pub(crate) fn answered(io: S, read: BytesMut) -> WebSocket<S> {
        WebSocket::on(io, read, true)
    }

    fn on(io: S, read: BytesMut, server: bool) -> WebSocket<S> {
        WebSocket { io, read, left: 0, server, mask: [0; 4], out: Buffer::default(), masks: BytesMut::new(), closed: false }
    }

    /// A message of one frame, put where it goes out next.
    fn frame(&mut self, opcode: u8, data: &[u8]) {
        let hidden = if self.server { 0 } else { 0x80 };
        self.out.put(&[0x80 | opcode]);
        match data.len() {
            n @ 0..=125 => self.out.put(&[hidden | n as u8]),
            n => {
                self.out.put(&[hidden | 126]);
                self.out.put(&(n as u16).to_be_bytes());
            }
        }
        if self.server {
            return self.out.put(data);
        }
        // random bytes for many frames at a time: a draw each was a seventh of an upload's CPU time
        if self.masks.is_empty() {
            let mut random = [0u8; 256];
            let _ = getrandom::fill(&mut random);
            self.masks.extend_from_slice(&random);
        }
        let mask: [u8; 4] = self.masks.split_to(4)[..].try_into().unwrap();
        self.out.put(&mask);
        let start = self.out.len();
        self.out.put(data);
        masked(&mut self.out.bytes_mut()[start..], mask);
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        pool::drain(&mut self.io, &mut self.out, cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocket<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            if s.left > 0 {
                let most = usize::try_from(s.left).unwrap_or(usize::MAX).min(buf.remaining());
                let n = if s.read.is_empty() {
                    // the message's data straight to the caller
                    let mut part = buf.take(most);
                    ready!(Pin::new(&mut s.io).poll_read(cx, &mut part))?;
                    let n = part.filled().len();
                    if n == 0 && most > 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    // SAFETY: `part` is buf's own unfilled room, n bytes of it filled
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    n
                } else {
                    let n = most.min(s.read.len());
                    buf.put_slice(&s.read[..n]);
                    s.read.advance(n);
                    n
                };
                s.left -= n as u64;
                if s.server {
                    let filled = buf.filled_mut();
                    let at = filled.len() - n;
                    masked(&mut filled[at..], s.mask);
                    s.mask.rotate_left(n % 4);
                }
                return Poll::Ready(Ok(()));
            }
            if s.closed {
                return Poll::Ready(Ok(()));
            }
            // a frame's header, once all of it is there, and a control frame's data
            let mut wanted = 2;
            if s.read.len() >= 2 {
                let (opcode, short) = (s.read[0] & 0x0f, s.read[1] & 0x7f);
                if (s.read[1] & 0x80 != 0) != s.server {
                    return Poll::Ready(Err(other("WebSocket: a masked frame from the server, or a bare one from a client")));
                }
                let header = match short {
                    126 => 4,
                    127 => 10,
                    _ => 2,
                } + if s.server { 4 } else { 0 };
                wanted = header;
                if s.read.len() >= header {
                    let length = match short {
                        126 => u64::from(u16::from_be_bytes([s.read[2], s.read[3]])),
                        127 => u64::from_be_bytes(s.read[2..10].try_into().unwrap()),
                        n => u64::from(n),
                    };
                    if s.server {
                        s.mask = s.read[header - 4..header].try_into().unwrap();
                    }
                    if opcode < 8 {
                        s.read.advance(header);
                        s.left = length;
                        continue;
                    }
                    if length > 125 {
                        return Poll::Ready(Err(other("WebSocket: a control frame too long")));
                    }
                    let whole = header + length as usize;
                    wanted = whole;
                    if s.read.len() >= whole {
                        let mut frame = s.read.split_to(whole);
                        if s.server {
                            masked(&mut frame[header..], s.mask);
                        }
                        match opcode {
                            8 => s.closed = true,
                            9 => {
                                s.frame(10, &frame[header..]);
                                // what does not go now goes with the next message
                                if s.drain(cx)?.is_ready() {
                                    let _ = Pin::new(&mut s.io).poll_flush(cx)?;
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                }
            }
            // no more than the header: what follows it goes straight to the caller
            let mut space = [0u8; 14 + 125];
            let mut header = ReadBuf::new(&mut space[..wanted - s.read.len()]);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut header))?;
            s.closed = header.filled().is_empty();
            s.read.extend_from_slice(header.filled());
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocket<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        let data = &buf[..buf.len().min(BATCH)];
        for message in data.chunks(MESSAGE) {
            s.frame(2, message);
        }
        // sent now as far as it goes; the rest before the next message, or at the flush
        let _ = s.drain(cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    /// Flushed, not closed: a WebSocket closes both ways at once, and the answer may still come.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a CDN sees of gRPC: a browser's name, as of every other transport.
    #[tokio::test]
    async fn grpc_says_it_is_a_browser() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::handshake(listener.accept().await.unwrap().0).await.unwrap();
            let (request, _answer) = h2.accept().await.unwrap().unwrap();
            request.headers()["user-agent"].to_str().unwrap().to_string()
        });
        let _stream = Outbound::new(vec![at], None, Transport::Grpc { service: "s".into() }, crate::mhr::plain_dial()).open().await.unwrap();
        let said = server.await.unwrap();
        assert!(said == *crate::tls::user_agent() && said.starts_with("Mozilla/5.0 ("), "{said}");
    }

    #[test]
    fn grpc_paths_are_sing_boxs() {
        assert_eq!(grpc_path("GunService"), "/GunService/Tun");
        assert_eq!(grpc_path("a b/c"), "/a%20b%2Fc/Tun");
        assert_eq!(grpc_path("/my/path/Name|Multi"), "/my/path/Name");
        assert_eq!(grpc_path("/Name"), "//Name");
    }

    #[test]
    fn gun_headers_come_in_pieces() {
        let mut data = Bytes::from_static(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 0x0a, 0x80]);
        assert_eq!(gun_header(&mut data).unwrap(), Some(0), "an empty message");
        assert_eq!(gun_header(&mut data).unwrap(), None);
        data = [&data[..], &[0x02, 9]].concat().into();
        assert_eq!((gun_header(&mut data).unwrap(), &data[..]), (Some(256), &[9][..]));
    }

    #[tokio::test]
    async fn a_websocket_reads_fragments_and_answers_pings() {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let mut ws = WebSocket::on(client, BytesMut::new(), false);
        // "he" + a ping "p" + "llo", then a close
        server.write_all(&[0x02, 2, b'h', b'e', 0x89, 1, b'p', 0x80, 3, b'l', b'l', b'o', 0x88, 0]).await.unwrap();
        let mut got = Vec::new();
        ws.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        ws.write_all(&[7u8; 300]).await.unwrap();
        let mut pong = [0u8; 7];
        server.read_exact(&mut pong).await.unwrap();
        assert_eq!((pong[0], pong[1], pong[6] ^ pong[2]), (0x8a, 0x81, b'p'));
        let mut message = [0u8; 8 + 300];
        server.read_exact(&mut message).await.unwrap();
        assert_eq!((&message[..4], message[8 + 299] ^ message[4 + 3]), (&[0x82, 0xfe, 1, 44][..], 7));
        // a long write in messages of 16 KB, each with a mask of its own, an odd end masked too
        let long: Vec<u8> = (0..40003u32).map(|i| (i >> 3) as u8).collect();
        ws.write_all(&long).await.unwrap();
        let (mut sent, mut masks) = (Vec::new(), Vec::new());
        while sent.len() < long.len() {
            let mut header = [0u8; 8];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header[..2], [0x82, 0xfe]);
            let mut data = vec![0u8; usize::from(u16::from_be_bytes([header[2], header[3]]))];
            server.read_exact(&mut data).await.unwrap();
            sent.extend(data.iter().enumerate().map(|(i, b)| b ^ header[4 + i % 4]));
            masks.push(header[4..].to_vec());
        }
        assert!(sent == long);
        assert!(masks.len() == 3 && masks[0] != masks[1] && masks[1] != masks[2], "{masks:?}");
    }
}
