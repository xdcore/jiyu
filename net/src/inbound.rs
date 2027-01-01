//! Shared explicit proxy listener. The platform supplies routing and the upstream stream.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, combinators::UnsyncBoxBody};
use hyper::{Request, Response, StatusCode, body::Incoming, header, service::service_fn};
use hyper_util::rt::TokioIo;
use crate::stack::Counters;
use std::{future::Future, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, pin::Pin, sync::{Arc, atomic::Ordering::Relaxed}, task::{Context, Poll, ready}, time::Duration};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf}, net::{TcpListener, TcpStream, UdpSocket}, task::{JoinHandle, JoinSet}};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Connection = Box<dyn Stream>;
pub type Dial = Arc<dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<Connection>> + Send>> + Send + Sync>;
pub type DatagramDial = Arc<dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<Datagrams>> + Send>> + Send + Sync>;

/// An upstream whose bytes are counted.
struct Counted(Connection, Arc<Counters>);

impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        self.1.down.fetch_add((buf.filled().len() - before) as u64, Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        self.1.up.fetch_add(n as u64, Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub struct Datagrams {
    socket: UdpSocket,
    forwarder: Option<JoinHandle<()>>,
}

impl Datagrams {
    pub async fn direct(ways: &crate::dns::Ways, to: SocketAddr) -> io::Result<Self> {
        let socket = (ways.udp)(to)?;
        socket.connect(to).await?;
        Ok(Self { socket, forwarder: None })
    }

    pub async fn through(tunnel: &dyn crate::dns::Tunnel, to: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(upstream.local_addr()?).await?;
        upstream.connect(socket.local_addr()?).await?;
        let forwarder = tunnel.datagrams(to, upstream);
        Ok(Self { socket, forwarder: Some(forwarder) })
    }
}

impl Drop for Datagrams {
    fn drop(&mut self) {
        if let Some(task) = &self.forwarder { task.abort(); }
    }
}

#[derive(Clone, Debug)]
pub struct Listener {
    pub address: SocketAddr,
    pub password: Option<String>,
}

impl Listener {
    pub fn from_settings(settings: &serde_json::Value, tun: bool, system: bool) -> Result<Vec<Self>, String> {
        let on = |key| settings[key].as_bool().unwrap_or(false);
        let port = |key, default| {
            settings[key].as_u64().map_or(Ok(default), |p| u16::try_from(p).map_err(|_| format!("Invalid {key}")))
        };
        let password = settings["lan-sharing-password"].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
        let mut listeners = Vec::new();
        if settings["enable-mixed-port"].as_bool().unwrap_or(true) && (!tun || system || on("local-proxy-in-vpn")) {
            let port = port("mixed-port", 12334)?;
            if port != 0 {
                listeners.push(Self { address: ([127, 0, 0, 1], port).into(), password: if on("local-proxy-auth") && !system { password.clone() } else { None } });
            }
        }
        if system && listeners.is_empty() {
            return Err("System Proxy needs an enabled local proxy port".into());
        }
        if on("allow-connection-from-lan") {
            let port = port("lan-sharing-port", 12338)?;
            if port != 0 {
                listeners.push(Self { address: ([0, 0, 0, 0], port).into(), password });
            }
        }
        Ok(listeners)
    }

    pub async fn bind(&self) -> io::Result<TcpListener> {
        TcpListener::bind(self.address).await
    }

    /// `counters`: what goes through it, which no TUN sees.
    pub fn serve(self, listener: TcpListener, dial: Dial, datagrams: DatagramDial, counters: Arc<Counters>) -> JoinHandle<()> {
        let counted = counters.clone();
        let dial: Dial = Arc::new(move |host, port| {
            let (upstream, counters) = (dial(host, port), counted.clone());
            Box::pin(async move { Ok(Box::new(Counted(upstream.await?, counters)) as Connection) })
        });
        tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept(), if connections.len() < 512 => {
                        let Ok((mut stream, peer)) = accepted else { break };
                        let (dial, datagrams, counters, password) = (dial.clone(), datagrams.clone(), counters.clone(), self.password.clone());
                        connections.spawn(async move {
                            let mut protocol = [0];
                            if !matches!(tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut protocol)).await, Ok(Ok(1))) {
                                return;
                            }
                            if matches!(protocol[0], 4 | 5) {
                                match tokio::time::timeout(Duration::from_secs(20), socks(&mut stream, dial, password)).await {
                                    Ok(Ok(Socks::Tcp(mut upstream))) => { let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await; }
                                    Ok(Ok(Socks::Udp(port))) => { let _ = associate(&mut stream, peer, port, datagrams, counters).await; }
                                    _ => {}
                                }
                            } else {
                                let service = service_fn(move |request| http(request, dial.clone(), password.clone()));
                                let mut builder = hyper::server::conn::http1::Builder::new();
                                builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
                                let _ = builder.serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        })
    }
}

async fn bytes(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = stream.read_u8().await?;
    let mut bytes = vec![0; usize::from(len)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn terminated(stream: &mut TcpStream) -> io::Result<String> {
    let mut bytes = Vec::new();
    for _ in 0..256 {
        let byte = stream.read_u8().await?;
        if byte == 0 { return String::from_utf8(bytes).map_err(io::Error::other); }
        bytes.push(byte);
    }
    Err(io::Error::other("SOCKS4 field is too long"))
}

enum Socks { Tcp(Connection), Udp(u16) }

async fn socks(stream: &mut TcpStream, dial: Dial, password: Option<String>) -> io::Result<Socks> {
    let version = stream.read_u8().await?;
    let (host, port) = if version == 5 {
        let methods = bytes(stream).await?;
        let method = if password.is_some() { 2 } else { 0 };
        if !methods.contains(&method) {
            stream.write_all(&[5, 255]).await?;
            return Err(io::Error::other("SOCKS authentication method unavailable"));
        }
        stream.write_all(&[5, method]).await?;
        if let Some(password) = password {
            let valid = stream.read_u8().await? == 1
                && bytes(stream).await? == b"hiddify"
                && bytes(stream).await? == password.as_bytes();
            stream.write_all(&[1, u8::from(!valid)]).await?;
            if !valid { return Err(io::Error::other("Invalid proxy credentials")); }
        }
        let mut command = [0; 4];
        stream.read_exact(&mut command).await?;
        if command[0] != 5 || command[2] != 0 || !matches!(command[1], 1 | 3) {
            socks_reply(stream, 5, false, 7).await?;
            return Err(io::Error::other("Unsupported SOCKS command"));
        }
        let host = match command[3] {
            1 => Ipv4Addr::from(stream.read_u32().await?).to_string(),
            4 => std::net::Ipv6Addr::from(stream.read_u128().await?).to_string(),
            3 => String::from_utf8(bytes(stream).await?).map_err(io::Error::other)?,
            _ => {
                socks_reply(stream, 5, false, 8).await?;
                return Err(io::Error::other("Unsupported SOCKS address"));
            }
        };
        let port = stream.read_u16().await?;
        if command[1] == 3 { return Ok(Socks::Udp(port)); }
        (host, port)
    } else {
        if stream.read_u8().await? != 1 || password.is_some() {
            socks_reply(stream, 4, false, 0).await?;
            return Err(io::Error::other("SOCKS4 command or authentication unavailable"));
        }
        let port = stream.read_u16().await?;
        let address = stream.read_u32().await?;
        terminated(stream).await?;
        let host = if address >> 8 == 0 && address != 0 { terminated(stream).await? } else { Ipv4Addr::from(address).to_string() };
        (host, port)
    };
    let upstream = dial(host, port).await;
    socks_reply(stream, version, upstream.is_ok(), 5).await?;
    upstream.map(Socks::Tcp)
}

async fn socks_reply(stream: &mut TcpStream, version: u8, ok: bool, error: u8) -> io::Result<()> {
    if version == 5 {
        stream.write_all(&[5, if ok { 0 } else { error }, 0, 1, 0, 0, 0, 0, 0, 0]).await
    } else {
        stream.write_all(&[0, if ok { 90 } else { 91 }, 0, 0, 0, 0, 0, 0]).await
    }
}

/// A UDP association is bound to the peer of the authenticated control stream.
async fn associate(stream: &mut TcpStream, peer: SocketAddr, port: u16, dial: DatagramDial, counters: Arc<Counters>) -> io::Result<()> {
    use std::collections::HashMap;
    use tokio::sync::mpsc;

    let IpAddr::V4(address) = stream.local_addr()?.ip() else {
        return socks_reply(stream, 5, false, 8).await;
    };
    let socket = Arc::new(UdpSocket::bind((address, 0)).await?);
    let bind = socket.local_addr()?;
    let mut reply = vec![5, 0, 0, 1];
    reply.extend(address.octets());
    reply.extend(bind.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let mut flows = HashMap::<(String, u16), mpsc::Sender<Vec<u8>>>::new();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; 65535];
    let mut source_port = port;
    loop {
        tokio::select! {
            _ = stream.read_u8() => return Ok(()),
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            packet = socket.recv_from(&mut buffer) => {
                let (size, source) = packet?;
                if source.ip() != peer.ip() || (source_port != 0 && source_port != source.port()) { continue; }
                let packet = &buffer[..size];
                let Some((host, port, header)) = udp_target(packet) else { continue };
                source_port = source.port();
                let key = (host, port);
                let payload = packet[header..].to_vec();
                if let Some(flow) = flows.get(&key) && !flow.is_closed() {
                    let _ = flow.try_send(payload);
                    continue;
                }
                flows.retain(|_, flow| !flow.is_closed());
                if flows.len() >= 64 { continue; }
                let (send, mut receive) = mpsc::channel::<Vec<u8>>(16);
                let _ = send.try_send(payload);
                flows.insert(key.clone(), send);
                let (socket, dial, counters, header) = (socket.clone(), dial.clone(), counters.clone(), packet[..header].to_vec());
                tasks.spawn(async move {
                    let Ok(Ok(upstream)) = tokio::time::timeout(Duration::from_secs(15), dial(key.0, key.1)).await else { return };
                    let start = header.len();
                    let mut reply = header;
                    reply.resize(65535, 0);
                    loop {
                        tokio::select! {
                            Some(data) = receive.recv() => {
                                if upstream.socket.send(&data).await.is_err() { break }
                                counters.up.fetch_add(data.len() as u64, Relaxed);
                            }
                            result = upstream.socket.recv(&mut reply[start..]) => {
                                let Ok(n) = result else { break };
                                counters.down.fetch_add(n as u64, Relaxed);
                                if socket.send_to(&reply[..start + n], source).await.is_err() { break }
                            }
                            _ = tokio::time::sleep(Duration::from_secs(120)) => break,
                        }
                    }
                });
            }
        }
    }
}

fn udp_target(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.get(..3)? != [0, 0, 0] { return None }
    let (host, at) = match *packet.get(3)? {
        1 => (Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(4..8)?).ok()?).to_string(), 8),
        4 => (Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(4..20)?).ok()?).to_string(), 20),
        3 => {
            let at = 5 + usize::from(*packet.get(4)?);
            (std::str::from_utf8(packet.get(5..at)?).ok()?.to_owned(), at)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?);
    (port != 0 && !host.is_empty()).then_some((host, port, at + 2))
}

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
fn response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|e| match e {}).boxed_unsync());
    *response.status_mut() = status;
    response
}

fn strip_hop_headers(headers: &mut http::HeaderMap) {
    for value in headers.get_all(header::CONNECTION).iter().cloned().collect::<Vec<_>>() {
        if let Ok(tokens) = value.to_str() {
            for name in tokens.split(',').map(str::trim) { headers.remove(name); }
        }
    }
    for key in ["connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade"] {
        headers.remove(key);
    }
}

async fn http(mut request: Request<Incoming>, dial: Dial, password: Option<String>) -> Result<Response<Body>, std::convert::Infallible> {
    if let Some(password) = password {
        let valid = request.headers().get(header::PROXY_AUTHORIZATION).and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(method, _)| method.eq_ignore_ascii_case("basic"))
            .and_then(|(_, token)| STANDARD.decode(token).ok())
            .is_some_and(|decoded| decoded == format!("hiddify:{password}").as_bytes());
        if !valid {
            let mut reply = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            reply.headers_mut().insert(header::PROXY_AUTHENTICATE, header::HeaderValue::from_static("Basic realm=\"Jiyu\""));
            return Ok(reply);
        }
    }
    let connect = request.method() == hyper::Method::CONNECT;
    let Some(authority) = request.uri().authority().cloned() else { return Ok(response(StatusCode::BAD_REQUEST)) };
    if (!connect && request.uri().scheme_str() != Some("http")) || (connect && authority.port_u16().is_none()) {
        return Ok(response(StatusCode::BAD_REQUEST));
    }
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    let port = authority.port_u16().unwrap_or(80);
    let Ok(Ok(mut upstream)) = tokio::time::timeout(Duration::from_secs(15), dial(host, port)).await else {
        return Ok(response(StatusCode::BAD_GATEWAY));
    };
    if connect {
        let upgraded = hyper::upgrade::on(request);
        tokio::spawn(async move {
            if let Ok(stream) = upgraded.await {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(stream), &mut upstream).await;
            }
        });
        return Ok(response(StatusCode::OK));
    }
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await else {
        return Ok(response(StatusCode::BAD_GATEWAY));
    };
    tokio::spawn(async move { let _ = connection.await; });
    *request.uri_mut() = request.uri().path_and_query().map_or("/", |path| path.as_str()).parse().expect("valid origin form");
    strip_hop_headers(request.headers_mut());
    if let Ok(host) = header::HeaderValue::from_str(authority.as_str()) {
        request.headers_mut().insert(header::HOST, host);
    }
    let reply = match sender.send_request(request).await {
        Ok(mut reply) => {
            strip_hop_headers(reply.headers_mut());
            reply.map(|body| body.boxed_unsync())
        }
        Err(_) => response(StatusCode::BAD_GATEWAY),
    };
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn start(password: Option<&str>) -> impl Future<Output = (SocketAddr, JoinHandle<()>, Arc<Counters>)> {
        let password = password.map(str::to_owned);
        async move {
            let config = Listener { address: ([127, 0, 0, 1], 0).into(), password };
            let listener = config.bind().await.unwrap();
            let address = listener.local_addr().unwrap();
            let dial: Dial = Arc::new(|host, port| Box::pin(async move {
                Ok(Box::new(TcpStream::connect((host.as_str(), port)).await?) as Connection)
            }));
            let udp: DatagramDial = Arc::new(|host, port| Box::pin(async move {
                Datagrams::direct(&crate::dns::Ways::plain(), SocketAddr::new(host.parse().unwrap(), port)).await
            }));
            let counters = Arc::<Counters>::default();
            (address, config.serve(listener, dial, udp, counters.clone()), counters)
        }
    }

    async fn read_header(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn http_forward_and_connect() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (proxy, task, counters) = start(Some("secret")).await;
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = origin.local_addr().unwrap();
            let upstream = tokio::spawn(async move {
                let (mut stream, _) = origin.accept().await.unwrap();
                let header = read_header(&mut stream).await;
                assert!(header.starts_with("GET /path?x=1 HTTP/1.1\r\n"));
                assert!(!header.to_ascii_lowercase().contains("proxy-authorization"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                let (mut stream, _) = origin.accept().await.unwrap();
                let mut payload = [0; 4];
                stream.read_exact(&mut payload).await.unwrap();
                stream.write_all(&payload).await.unwrap();
            });
            let mut http = TcpStream::connect(proxy).await.unwrap();
            http.write_all(format!("GET http://{to}/path?x=1 HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(read_header(&mut http).await.starts_with("HTTP/1.1 407"));
            let auth = STANDARD.encode("hiddify:secret");
            http.write_all(format!("GET http://{to}/path?x=1 HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(read_header(&mut http).await.starts_with("HTTP/1.1 200"));
            let mut body = [0; 2];
            http.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"ok");
            // its headers too, as they go to the site
            let (up, down) = (counters.up.load(Relaxed), counters.down.load(Relaxed));
            assert!(up > 20 && down == 40, "{up} {down}");
            http.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(read_header(&mut http).await.starts_with("HTTP/1.1 200"));
            http.write_all(b"ping").await.unwrap();
            let mut payload = [0; 4];
            http.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            assert_eq!((counters.up.load(Relaxed), counters.down.load(Relaxed)), (up + 4, down + 4));
            upstream.await.unwrap();
            task.abort();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn socks_connect_and_udp_associate() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (proxy, task, counters) = start(None).await;
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = origin.local_addr().unwrap().port();
            let mut socks = TcpStream::connect(proxy).await.unwrap();
            socks.write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8]).await.unwrap();
            let mut reply = [0; 12];
            socks.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[5, 0, 5, 0]);
            let (mut upstream, _) = origin.accept().await.unwrap();
            socks.write_all(b"x").await.unwrap();
            assert_eq!(upstream.read_u8().await.unwrap(), b'x');

            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = origin.local_addr().unwrap().port();
            let mut control = TcpStream::connect(proxy).await.unwrap();
            control.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            control.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
            let relay = SocketAddr::from(([reply[6], reply[7], reply[8], reply[9]], u16::from_be_bytes([reply[10], reply[11]])));
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let packet = [0, 0, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8, b'y'];
            client.send_to(&packet, relay).await.unwrap();
            let mut data = [0; 32];
            let (n, from) = origin.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..n], b"y");
            origin.send_to(b"z", from).await.unwrap();
            let (n, from) = client.recv_from(&mut data).await.unwrap();
            assert_eq!(from, relay);
            assert_eq!(&data[..n - 1], &packet[..packet.len() - 1]);
            assert_eq!(data[n - 1], b'z');
            // one byte by TCP and one by UDP, and one back
            assert_eq!((counters.up.load(Relaxed), counters.down.load(Relaxed)), (2, 1));
            task.abort();
        }).await.unwrap();
    }
}
