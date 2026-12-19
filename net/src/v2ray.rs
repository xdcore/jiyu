//! V2Ray's transports under a proxy's protocol, as sing-box makes them (hiddify-sing-box transport/
//! v2raywebsocket, v2rayhttpupgrade, v2raygrpclite): TCP, with TLS as the browser's hello and the TLS
//! tricks' fragments, and on that WebSocket, its upgrade alone (HTTPUpgrade), or gRPC's "gun" tunnel, its
//! connections sharing one of HTTP/2.

use crate::fragment::Tricks;
use crate::mhr::{Dial, Rewind};
use crate::pool::{self, Buffer};
use crate::tls::Hello;
use bytes::{Buf, Bytes, BytesMut};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// sing-box's DefaultBrowserAgent, where the options have no User-Agent
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36";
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
const WINDOW: u32 = 4 << 20;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Stream = Box<dyn Io>;

#[derive(Clone, Debug, PartialEq)]
pub enum Transport {
    Tcp,
    WebSocket { path: String, host: String, headers: Vec<(String, String)> },
    /// a WebSocket's upgrade, the connection's own bytes after it
    HttpUpgrade { path: String, host: String, headers: Vec<(String, String)> },
    Grpc { service: String },
}

#[derive(Clone)]
pub struct Tls {
    pub server_name: String,
    pub insecure: bool,
    pub hello: &'static Hello,
    pub tricks: Tricks,
    /// an ECHConfigList the server name is hidden in
    pub ech: Option<Vec<u8>>,
}

/// A server and the way to it.
pub struct Outbound {
    /// the server's addresses, tried in order
    pub addresses: Vec<SocketAddr>,
    pub tls: Option<Tls>,
    pub transport: Transport,
    pub dial: Dial,
    /// gRPC's connections, one a runtime (a thread of its taker's), shared while it has room
    grpc: std::sync::Mutex<HashMap<tokio::runtime::Id, Arc<tokio::sync::Mutex<Option<Grpc>>>>>,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Outbound {
    pub fn new(addresses: Vec<SocketAddr>, tls: Option<Tls>, transport: Transport, dial: Dial) -> Outbound {
        Outbound { addresses, tls, transport, dial, grpc: Default::default() }
    }

    /// A new stream to the server.
    pub async fn open(&self) -> io::Result<Stream> {
        tokio::time::timeout(HANDSHAKE, async {
            match &self.transport {
                Transport::Tcp => self.base(None).await,
                Transport::WebSocket { path, host, headers } => Ok(Box::new(WebSocket::connect(self.base(Some(b"\x08http/1.1")).await?, path, host, headers).await?) as Stream),
                Transport::HttpUpgrade { path, host, headers } => {
                    let mut io = self.base(Some(b"\x08http/1.1")).await?;
                    let read = upgrade(&mut io, path, host, headers).await?;
                    Ok(Box::new(Rewind::new(read.to_vec(), io)) as Stream)
                }
                Transport::Grpc { service } => self.gun(service).await,
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server did not answer"))?
    }

    /// TCP, with TLS when the server has it.
    async fn base(&self, alpn: Option<&[u8]>) -> io::Result<Stream> {
        let mut failed = other("the server has no address");
        for &address in &self.addresses {
            let tcp = match (self.dial)(address).await {
                Ok(tcp) => tcp,
                Err(e) => {
                    failed = e;
                    continue;
                }
            };
            let tcp = crate::roam::Roaming::new(tcp);
            let Some(tls) = &self.tls else {
                // what reads TCP bare has a buffer of its own
                return Ok(if self.transport == Transport::Tcp { Box::new(tcp) } else { Box::new(Batched::new(tcp)) });
            };
            // above the tricks: they still see a write for each flush
            match crate::tls::connect_alpn(Batched::new(tls.tricks.wrap(tcp)), &tls.server_name, tls.hello, tls.insecure, alpn, tls.ech.as_deref()).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(e) => failed = e,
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
        let grpc = Grpc::connect(self.base(Some(b"\x02h2")).await?).await?;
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
            .header("user-agent", "grpc-go/1.48.0")
            .header("te", "trailers")
            .body(())
            .map_err(other)?;
        let (answer, send) = sender.send_request(request, false).map_err(other)?;
        Ok(Box::new(Gun { answer: Some(answer), receive: None, send, data: Bytes::new(), left: 0, _open: open }))
    }
}

/// sing-box's grpcname.Path: "/service/Tun", its name escaped; a name that starts with "/" is Xray's
/// whole path, its last part the stream's name.
fn grpc_path(service: &str) -> String {
    let escape = |s: &str| -> String {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
    };
    let Some(custom) = service.strip_prefix('/') else { return format!("/{}/Tun", escape(service)) };
    let (names, stream) = custom.rsplit_once('/').unwrap_or(("", custom));
    let names: Vec<String> = names.split('/').map(escape).collect();
    format!("/{}/{}", names.join("/"), escape(stream.split('|').next().unwrap_or("")))
}

/// An HTTP/2 connection that gRPC's streams share.
struct Grpc {
    sender: h2::client::SendRequest<Bytes>,
    /// one held by each open stream
    open: Arc<()>,
}

impl Grpc {
    async fn connect(io: Stream) -> io::Result<Grpc> {
        let (sender, mut conn) = h2::client::Builder::new()
            .initial_window_size(WINDOW)
            .initial_connection_window_size(WINDOW * 4)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(other)?;
        let mut pings = conn.ping_pong().ok_or_else(|| other("gRPC: no pings"))?;
        tokio::spawn(async move {
            let alive = async {
                loop {
                    tokio::time::sleep(PING).await;
                    if !matches!(tokio::time::timeout(PONG, pings.ping(h2::Ping::opaque())).await, Ok(Ok(_))) {
                        return;
                    }
                }
            };
            // the connection ends with its last stream and sender, or with no answer to a ping
            tokio::select! { _ = conn => {}, _ = alive => {} }
        });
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
struct Gun {
    answer: Option<h2::client::ResponseFuture>,
    receive: Option<h2::RecvStream>,
    send: h2::SendStream<Bytes>,
    data: Bytes,
    /// what is left of the message being read
    left: usize,
    _open: Arc<()>,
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
        // h2 holds what the window does not take yet: one message over it at most
        s.send.reserve_capacity(size);
        while s.send.capacity() == 0 {
            match ready!(s.send.poll_capacity(cx)) {
                Some(capacity) => capacity.map_err(other)?,
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
        }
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
        Poll::Ready(self.get_mut().send.send_data(Bytes::new(), true).map_err(other))
    }
}

/// The socket's reads and writes in larger ones: a busy connection's TLS records go some at a time, not
/// each in a system call or two of its own. A quiet one has no buffer.
#[derive(Debug)]
struct Batched<S> {
    io: S,
    read: Buffer,
    write: Buffer,
}

impl<S: AsyncWrite + Unpin> Batched<S> {
    fn new(io: S) -> Batched<S> {
        Batched { io, read: Buffer::default(), write: Buffer::default() }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        drain(&mut self.io, &mut self.write, cx)
    }
}

/// Writes what is in `out`, all of it.
fn drain<S: AsyncWrite + Unpin>(io: &mut S, out: &mut Buffer, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    while !out.is_empty() {
        let n = ready!(Pin::new(&mut *io).poll_write(cx, out.bytes()))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        out.take(n);
    }
    out.rest();
    Poll::Ready(Ok(()))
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
        if data.len() >= pool::SIZE {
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

/// A WebSocket's client side: binary messages, masked, pings answered.
pub struct WebSocket<S> {
    io: S,
    read: BytesMut,
    /// what is left of the message being read
    left: u64,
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
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut request = format!("GET {slash}{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n");
    if !headers.iter().any(|h| h.0.eq_ignore_ascii_case("user-agent")) {
        request += &format!("User-Agent: {USER_AGENT}\r\n");
    }
    for (name, value) in headers.iter().filter(|h| !h.0.eq_ignore_ascii_case("host")) {
        request += &format!("{name}: {value}\r\n");
    }
    request += "\r\n";
    // a path or header with a line break in it would be another request
    if request.matches("\r\n").count() != request.matches(['\r', '\n']).count() / 2 || path.contains(['\r', '\n', ' ']) || headers.iter().any(|h| h.0.contains(['\r', '\n']) || h.1.contains(['\r', '\n'])) {
        return Err(other("WebSocket: a bad path or header"));
    }
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    let mut read = BytesMut::with_capacity(4096);
    let end = loop {
        if let Some(i) = read.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if read.len() > 64 << 10 {
            return Err(other("WebSocket: an answer too long"));
        }
        if io.read_buf(&mut read).await? == 0 {
            return Err(other("WebSocket: the server closed the connection"));
        }
    };
    let head = read.split_to(end);
    let head = String::from_utf8_lossy(&head);
    let status = head.lines().next().unwrap_or("");
    if status.split(' ').nth(1) != Some("101") {
        return Err(other(format!("WebSocket: the server answered {status}")));
    }
    let mut sha1 = btls::hash::Hasher::new(btls::hash::MessageDigest::sha1()).map_err(other)?;
    sha1.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()).map_err(other)?;
    let wanted = base64::engine::general_purpose::STANDARD.encode(sha1.finish().map_err(other)?);
    if !head.lines().filter_map(|l| l.split_once(':')).any(|(n, v)| n.eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == wanted) {
        return Err(other("WebSocket: the server's answer is not to this request"));
    }
    Ok(read)
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// The upgrade, then a WebSocket on `io`.
    pub async fn connect(mut io: S, path: &str, host: &str, headers: &[(String, String)]) -> io::Result<WebSocket<S>> {
        let read = upgrade(&mut io, path, host, headers).await?;
        Ok(WebSocket { io, read, left: 0, out: Buffer::default(), masks: BytesMut::new(), closed: false })
    }

    /// A message of one frame, put where it goes out next.
    fn frame(&mut self, opcode: u8, data: &[u8]) {
        // random bytes for many frames at a time: a draw each was a seventh of an upload's CPU time
        if self.masks.is_empty() {
            let mut random = [0u8; 256];
            let _ = getrandom::fill(&mut random);
            self.masks.extend_from_slice(&random);
        }
        let mask: [u8; 4] = self.masks.split_to(4)[..].try_into().unwrap();
        self.out.put(&[0x80 | opcode]);
        match data.len() {
            n @ 0..=125 => self.out.put(&[0x80 | n as u8]),
            n => {
                self.out.put(&[0x80 | 126]);
                self.out.put(&(n as u16).to_be_bytes());
            }
        }
        self.out.put(&mask);
        let start = self.out.len();
        self.out.put(data);
        let (words, rest) = self.out.bytes_mut()[start..].as_chunks_mut::<4>();
        for word in words {
            *word = (u32::from_ne_bytes(*word) ^ u32::from_ne_bytes(mask)).to_ne_bytes();
        }
        for (b, m) in rest.iter_mut().zip(mask) {
            *b ^= m;
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        drain(&mut self.io, &mut self.out, cx)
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
                return Poll::Ready(Ok(()));
            }
            if s.closed {
                return Poll::Ready(Ok(()));
            }
            // a frame's header, once all of it is there, and a control frame's data
            let mut wanted = 2;
            if s.read.len() >= 2 {
                let (opcode, short) = (s.read[0] & 0x0f, s.read[1] & 0x7f);
                if s.read[1] & 0x80 != 0 {
                    return Poll::Ready(Err(other("WebSocket: a masked frame from the server")));
                }
                let header = match short {
                    126 => 4,
                    127 => 10,
                    _ => 2,
                };
                wanted = header;
                if s.read.len() >= header {
                    let length = match short {
                        126 => u64::from(u16::from_be_bytes([s.read[2], s.read[3]])),
                        127 => u64::from_be_bytes(s.read[2..10].try_into().unwrap()),
                        n => u64::from(n),
                    };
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
                        let frame = s.read.split_to(whole);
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
            let mut space = [0u8; 10 + 125];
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
        let mut ws = WebSocket { io: client, read: BytesMut::new(), left: 0, out: Buffer::default(), masks: BytesMut::new(), closed: false };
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
