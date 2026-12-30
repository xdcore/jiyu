//! WARP over MASQUE, as the core's (transport/masque, connect-ip-go): a WARP device whose key is an
//! ECDSA one enrolled for MASQUE, TLS to Cloudflare's edge with that key's certificate and the edge's key
//! pinned, then CONNECT-IP: over HTTP/2 a CONNECT with cf-connect-proto: cf-connect-ip and IP packets in
//! DATAGRAM capsules on its stream; over HTTP/3 (QUIC, crate::quic) an extended CONNECT with :protocol
//! cf-connect-ip and IP packets in QUIC datagrams. ECH hides the server name when asked for; an edge
//! that rejects it gets a second try without, as the core's.

use crate::h3::{read_varint, varint};
use bytes::Bytes;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const API: &str = "https://api.cloudflareclient.com/v0a4471/";
/// The edge's certificate key, for a profile that has none (cloudflare MASQUEEndpointPublicKey)
pub const EDGE_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";
/// The edge's server name and HTTP/2 address (cloudflare ConnectSNI, DefaultEndpointH2V4)
pub const SERVER_NAME: &str = "consumer-masque.cloudflareclient.com";
pub const H2_EDGE: &str = "162.159.198.2:443";
/// The HTTP/3 edge of a device saved before its enrollment's endpoint was kept
pub const H3_EDGE_V4: &str = "162.159.198.1";
pub const H3_EDGE_V6: &str = "2606:4700:103::1";
const PORT: u16 = 443;
const CONNECT_AUTHORITY: &str = "cloudflareaccess.com:443";

fn b64(v: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(v)
}

pub(crate) fn unb64(t: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(t.trim()).ok()
}

/// A device's MASQUE key and what Cloudflare answered its enrollment.
#[derive(Clone, Debug, PartialEq)]
pub struct Keys {
    /// the ECDSA P-256 key, SEC1 DER
    pub private: Vec<u8>,
    /// the edge's certificate key, SubjectPublicKeyInfo DER
    pub edge_key: Vec<u8>,
    pub v4: String,
    pub v6: String,
    /// the HTTP/3 edge the enrollment gave (its address, port 443 then; "" for a device saved before)
    pub edge_v4: String,
    pub edge_v6: String,
    /// a link's own HTTP/2 edge; "": Cloudflare's
    pub edge_h2: String,
}

impl Keys {
    pub fn to_json(&self) -> Value {
        json!({"private": b64(&self.private), "edge_key": b64(&self.edge_key), "v4": self.v4, "v6": self.v6, "edge_v4": self.edge_v4, "edge_v6": self.edge_v6})
    }

    pub fn from_json(v: &Value) -> Option<Keys> {
        let t = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        Some(Keys { private: unb64(t("private"))?, edge_key: unb64(t("edge_key"))?, v4: t("v4").into(), v6: t("v6").into(), edge_v4: t("edge_v4").into(), edge_v6: t("edge_v6").into(), edge_h2: String::new() })
    }
}

/// An endpoint's address, written as "ip:port", "[ip]:port" or "ip" (the core's endpointHost); "" if none.
fn endpoint_host(text: &str) -> String {
    text.parse::<SocketAddr>().map(|a| a.ip()).or_else(|_| text.parse::<IpAddr>()).map(|ip| ip.to_string()).unwrap_or_default()
}

/// Enrolls a new ECDSA key for MASQUE on device `id` (cloudflare EnrollKey), as WARP's Android app.
pub async fn enroll(id: &str, token: &str, tricks: &crate::fragment::Tricks) -> Result<Keys, String> {
    let e = |e: btls::error::ErrorStack| format!("MASQUE: {e}");
    let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).map_err(e)?;
    let key = btls::ec::EcKey::generate(&group).map_err(e)?;
    let private = key.private_key_to_der().map_err(e)?;
    let public = btls::pkey::PKey::from_ec_key(key).map_err(e)?.public_key_to_der().map_err(e)?;
    let body = json!({"name": "PC", "key": b64(&public), "key_type": "secp256r1", "tunnel_type": "masque"});
    let headers = [
        ("user-agent", "WARP for Android".to_string()),
        ("cf-client-version", "a-6.35-4471".to_string()),
        ("content-type", "application/json; charset=UTF-8".to_string()),
        ("authorization", format!("Bearer {token}")),
    ];
    let (status, answer) = crate::warp::api("PATCH", &format!("{API}reg/{id}"), &headers, body.to_string().into_bytes(), tricks).await?;
    if status != 200 {
        return Err(format!("MASQUE: Cloudflare refused the key ({status})"));
    }
    let answer: Value = serde_json::from_slice(&answer).map_err(|e| format!("MASQUE: {e}"))?;
    let answer = answer.get("result").unwrap_or(&answer);
    let text = |p: &str| answer.pointer(p).and_then(Value::as_str).unwrap_or("").to_string();
    let edge_key = unb64(&text("/config/peers/0/public_key")).or_else(|| unb64(EDGE_KEY)).ok_or("MASQUE: no edge key")?;
    let keys = Keys {
        private,
        edge_key,
        v4: text("/config/interface/addresses/v4"),
        v6: text("/config/interface/addresses/v6"),
        edge_v4: endpoint_host(&text("/config/peers/0/endpoint/v4")),
        edge_v6: endpoint_host(&text("/config/peers/0/endpoint/v6")),
        edge_h2: String::new(),
    };
    if keys.v4.is_empty() && keys.v6.is_empty() {
        return Err("MASQUE: Cloudflare's answer has no address".into());
    }
    Ok(keys)
}

/// A packet as a DATAGRAM capsule.
pub fn capsule(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 4);
    varint(0, &mut out);
    varint(packet.len() as u64, &mut out);
    out.extend_from_slice(packet);
    out
}

/// The DATAGRAM capsules' packets at the start of `buf`, taken out of it; other capsules skipped.
pub fn packets(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let (mut out, mut i) = (Vec::new(), 0);
    while let Some((kind, a)) = read_varint(&buf[i..]) {
        let Some((len, b)) = read_varint(&buf[i + a..]) else { break };
        let (start, end) = (i + a + b, i + a + b + len as usize);
        if end > buf.len() {
            break;
        }
        if kind == 0 {
            out.push(buf[start..end].to_vec());
        }
        i = end;
    }
    buf.drain(..i);
    out
}

/// The HTTP version: both at once (the first through kept), HTTP/3 or HTTP/2 (the hop's vhttp).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Auto,
    H3,
    H2,
}

/// Where ECH's config comes from: none, given, or the HTTPS record of a name.
#[derive(Clone, Debug, PartialEq)]
pub enum Ech {
    Off,
    Config(Vec<u8>),
    Lookup(String),
}

/// The WARP hop's MASQUE options (ChainWarpMasqueOptions, seconds for the times).
#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    pub mode: Mode,
    pub server_name: String,
    pub insecure: bool,
    pub ech: Ech,
    pub use_ipv6: bool,
    /// QUIC's keepalive (the core's 30 s when unset)
    pub keepalive: Duration,
    /// QUIC's packet size with path MTU discovery off, as quic-go's InitialPacketSize; 0: discovered
    pub packet_size: u16,
    /// between dials of a broken tunnel; None: 1 s doubling to 30 s
    pub reconnect_delay: Option<Duration>,
}

impl Default for Options {
    fn default() -> Options {
        Options::from_settings(&Value::Null).expect("the defaults")
    }
}

impl Options {
    /// From the WARP hop's `masque` block; none is all defaults (HTTP version auto).
    pub fn from_settings(m: &Value) -> Result<Options, String> {
        let text = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let num = |k: &str| m.get(k).and_then(Value::as_u64).unwrap_or(0);
        let flag = |k: &str| m.get(k).and_then(Value::as_bool).unwrap_or(false);
        let mode = match text("vhttp").as_str() {
            "" | "auto" => Mode::Auto,
            "h3" => Mode::H3,
            "h2" => Mode::H2,
            other => return Err(format!("MASQUE: unknown HTTP version {other} (h3, h2 or auto)")),
        };
        let server_name = Some(text("server-name")).filter(|n| !n.is_empty()).unwrap_or_else(|| SERVER_NAME.into());
        let ech = match (flag("ech-enabled"), text("ech-config")) {
            (false, _) => Ech::Off,
            (true, c) if c.is_empty() => Ech::Lookup(Some(text("ech-query-server-name")).filter(|n| !n.is_empty()).unwrap_or_else(|| server_name.clone())),
            (true, c) => Ech::Config(crate::ech::parse(&c).ok_or("MASQUE: the ECH config does not parse")?),
        };
        Ok(Options {
            mode,
            server_name,
            insecure: flag("tls-insecure"),
            ech,
            use_ipv6: flag("use-ipv6"),
            keepalive: Duration::from_secs(match num("udp-keepalive") {
                0 => 30,
                s => s,
            }),
            packet_size: num("udp-initial-packet-size").min(u64::from(u16::MAX)) as u16,
            reconnect_delay: Some(num("reconnect-delay")).filter(|&s| s > 0).map(Duration::from_secs),
        })
    }

    /// The edge of an HTTP version: HTTP/2's is Cloudflare's fixed one (no IPv6 one, as the core's),
    /// HTTP/3's the device's.
    pub fn edge(&self, keys: &Keys, http3: bool) -> Result<SocketAddr, String> {
        let ip = match (http3, self.use_ipv6) {
            (false, false) if keys.edge_h2.is_empty() => return Ok(h2_edge()),
            (false, false) => keys.edge_h2.as_str(),
            (false, true) => return Err("MASQUE: HTTP/2 has no IPv6 edge".into()),
            (true, false) => Some(keys.edge_v4.as_str()).filter(|e| !e.is_empty()).unwrap_or(H3_EDGE_V4),
            (true, true) => Some(keys.edge_v6.as_str()).filter(|e| !e.is_empty()).unwrap_or(H3_EDGE_V6),
        };
        ip.parse::<SocketAddr>().or_else(|_| ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, PORT))).map_err(|_| format!("MASQUE: edge {ip}"))
    }
}

/// The tunnel's send half.
pub enum Sender {
    H2(h2::SendStream<Bytes>),
    H3(H3Link),
}

/// The tunnel's receive half.
pub enum Receiver {
    H2(h2::RecvStream, Vec<u8>),
    H3(H3Link),
}

pub type Stream = (Sender, Receiver);

/// A CONNECT-IP request over HTTP/3: its connection, the request's quarter stream ID that prefixes its
/// datagrams, and what keeps it open (closed when both halves are gone).
#[derive(Clone)]
pub struct H3Link {
    conn: quinn::Connection,
    quarter: u64,
    _open: Arc<Open>,
}

struct Open {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    // our control stream and the request's: finished, they would end the tunnel
    _control: quinn::SendStream,
    _request: quinn::SendStream,
}

impl Drop for Open {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl Sender {
    /// What the tunnel runs over, for the log.
    pub fn label(&self) -> String {
        match self {
            Sender::H2(_) => "HTTP/2".into(),
            Sender::H3(link) => format!("HTTP/3 to {}", link.conn.remote_address()),
        }
    }

    /// Sends one packet: on HTTP/2 waiting for the stream's window; on HTTP/3 one too big for a datagram
    /// on this path is dropped, as a router would.
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        match self {
            Sender::H2(stream) => send(stream, packet).await,
            Sender::H3(link) => {
                let mut d = Vec::with_capacity(packet.len() + 9);
                varint(link.quarter, &mut d);
                d.push(0);
                d.extend_from_slice(packet);
                match link.conn.send_datagram(d.into()) {
                    Ok(()) | Err(quinn::SendDatagramError::TooLarge) => Ok(()),
                    Err(e) => Err(format!("MASQUE: {e}")),
                }
            }
        }
    }
}

impl Receiver {
    /// The next packets (None: the tunnel ended).
    pub async fn receive(&mut self) -> Option<Vec<Vec<u8>>> {
        match self {
            Receiver::H2(stream, pending) => receive(stream, pending).await,
            Receiver::H3(link) => loop {
                let d = link.conn.read_datagram().await.ok()?;
                let Some((quarter, a)) = read_varint(&d) else { continue };
                let Some((context, b)) = read_varint(&d[a..]) else { continue };
                if quarter == link.quarter && context == 0 {
                    return Some(vec![d[a + b..].to_vec()]);
                }
            },
        }
    }
}

/// How long the TLS (or QUIC) handshake and the CONNECT's answer may each take: a filtered edge answers nothing.
const STEP_TIME: Duration = Duration::from_secs(10);

/// Opens the tunnel as the options ask: HTTP/2 over a TCP connection from `tcp`, HTTP/3 over a UDP socket
/// from `udp` (both made by the caller: marked past a tunnel), both at once in auto, the first through
/// kept; `noise` goes before QUIC's first packet. An ECH config the edge rejects is dropped for a second
/// try.
#[allow(clippy::too_many_arguments)]
pub async fn open<T, F>(
    options: &Options,
    keys: &Keys,
    hello: &'static crate::tls::Hello,
    tricks: &crate::fragment::Tricks,
    ech: Option<Vec<u8>>,
    noise: Option<&crate::noise::Noise>,
    tcp: T,
    udp: impl Fn(SocketAddr) -> std::io::Result<std::net::UdpSocket>,
) -> Result<Stream, String>
where
    T: Fn(SocketAddr) -> F,
    F: std::future::Future<Output = std::io::Result<crate::roam::Roaming>>,
{
    let (tcp, udp) = (&tcp, &udp);
    let h2 = async {
        let edge = options.edge(keys, false)?;
        let attempt = |ech: Option<Vec<u8>>| async move {
            crate::spoof::again(|| async {
                let stream = tokio::time::timeout(STEP_TIME, tcp(edge)).await.map_err(|_| format!("MASQUE: {edge}: no answer"))?.map_err(|e| format!("MASQUE: {edge}: {e}"))?;
                connect_h2(stream, keys, &options.server_name, hello, options.insecure, tricks, ech.as_deref()).await
            }).await
        };
        match attempt(ech.clone()).await {
            Err(e) if ech.is_some() && crate::tls::ech_rejected(&e) => attempt(None).await,
            r => r,
        }
    };
    let h3 = async {
        let edge = options.edge(keys, true)?;
        let attempt = |ech: Option<Vec<u8>>| async move {
            let socket = udp(edge).map_err(|e| format!("MASQUE: UDP: {e}"))?;
            // A chained socket reaches its edge through the first hop's datagram relay.
            let edge = socket.peer_addr().unwrap_or(edge);
            if let Some(noise) = noise {
                send_noise(&socket, edge, noise).await;
            }
            connect_h3(socket, edge, keys, options, hello, ech.as_deref()).await
        };
        match attempt(ech.clone()).await {
            Err(e) if ech.is_some() && crate::tls::ech_rejected(&e) => attempt(None).await,
            r => r,
        }
    };
    match options.mode {
        Mode::H2 => h2.await,
        Mode::H3 => h3.await,
        Mode::Auto => {
            tokio::pin!(h2, h3);
            tokio::select! {
                r = &mut h3 => match r {
                    Ok(s) => Ok(s),
                    Err(e3) => h2.await.map_err(|e2| format!("{e3}; {e2}")),
                },
                r = &mut h2 => match r {
                    Ok(s) => Ok(s),
                    Err(e2) => h3.await.map_err(|e3| format!("{e3}; {e2}")),
                },
            }
        }
    }
}

/// The UDP noise before a handshake, as WireGuard's.
pub(crate) async fn send_noise(socket: &std::net::UdpSocket, to: SocketAddr, noise: &crate::noise::Noise) {
    for (packet, wait) in noise.build() {
        let _ = socket.send_to(&packet, to);
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(wait.into())).await;
        }
    }
}

/// Opens the CONNECT-IP stream over `tcp` (connected to the edge), in `hello`'s TLS with the device's
/// certificate, the edge's key pinned (`insecure`: any), the TLS tricks' fragments and the spoof on its TCP, `ech`'s
/// config offered.
pub async fn connect_h2(
    tcp: crate::roam::Roaming,
    keys: &Keys,
    server_name: &str,
    hello: &'static crate::tls::Hello,
    insecure: bool,
    tricks: &crate::fragment::Tricks,
    ech: Option<&[u8]>,
) -> Result<Stream, String> {
    let identity = crate::tls::Identity::self_signed(&keys.private).map_err(|e| e.to_string())?;
    let pinned = (!insecure).then_some(keys.edge_key.as_slice());
    let shake = async { crate::tls::connect_pinned_or_any(tricks.begin(tcp, hello).await?, server_name, hello, pinned, &identity, ech).await };
    let tls = tokio::time::timeout(STEP_TIME, shake)
        .await
        .map_err(|_| "MASQUE: no answer to TLS's handshake".to_string())?
        .map_err(|e| format!("MASQUE: {e}"))?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(4 << 20)
        .initial_connection_window_size(8 << 20)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|e| format!("MASQUE: HTTP/2: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(CONNECT_AUTHORITY)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .body(())
        .map_err(|e| e.to_string())?;
    let (response, send) = client.send_request(request, false).map_err(|e| format!("MASQUE: {e}"))?;
    let response = tokio::time::timeout(STEP_TIME, response).await.map_err(|_| "MASQUE: no answer to CONNECT".to_string())?.map_err(|e| format!("MASQUE: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("MASQUE: the edge answered {}", response.status()));
    }
    Ok((Sender::H2(send), Receiver::H2(response.into_body(), Vec::new())))
}

/// A varint read off a QUIC stream.
async fn read_stream_varint(r: &mut quinn::RecvStream) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b[..1]).await.map_err(|e| e.to_string())?;
    let n = 1usize << (b[0] >> 6);
    r.read_exact(&mut b[1..n]).await.map_err(|e| e.to_string())?;
    Ok(read_varint(&b[..n]).expect("a whole varint").0)
}

/// An HTTP/3 frame: its type and payload.
async fn read_frame(r: &mut quinn::RecvStream) -> Result<(u64, Vec<u8>), String> {
    let kind = read_stream_varint(r).await?;
    let len = read_stream_varint(r).await?;
    if len > 1 << 20 {
        return Err(format!("an HTTP/3 frame of {len} bytes"));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await.map_err(|e| e.to_string())?;
    Ok((kind, payload))
}

/// The server's unidirectional streams: its control stream's SETTINGS handed over, every stream read to
/// its end (a peer's control stream may not be stopped).
async fn peer_streams(conn: quinn::Connection, settings: tokio::sync::oneshot::Sender<Vec<(u64, u64)>>) {
    let settings = Arc::new(std::sync::Mutex::new(Some(settings)));
    while let Ok(mut r) = conn.accept_uni().await {
        let settings = settings.clone();
        tokio::spawn(async move {
            if read_stream_varint(&mut r).await == Ok(0)
                && let Ok((crate::h3::SETTINGS, payload)) = read_frame(&mut r).await
                && let Some(tx) = settings.lock().unwrap().take()
            {
                let _ = tx.send(crate::h3::settings(&payload));
            }
            let mut buf = [0u8; 4096];
            while let Ok(Some(_)) = r.read(&mut buf).await {}
        });
    }
}

/// CONNECT-IP's route advertisement, as the core's: every IPv4 and IPv6 address, any protocol.
fn routes_capsule() -> Vec<u8> {
    let mut ranges = vec![4];
    ranges.extend_from_slice(&[0; 4]);
    ranges.extend_from_slice(&[0xff; 4]);
    ranges.extend_from_slice(&[0, 6]);
    ranges.extend_from_slice(&[0; 16]);
    ranges.extend_from_slice(&[0xff; 16]);
    ranges.push(0);
    let mut capsule = Vec::new();
    varint(3, &mut capsule);
    varint(ranges.len() as u64, &mut capsule);
    capsule.extend_from_slice(&ranges);
    capsule
}

/// Opens CONNECT-IP over HTTP/3 to `edge` from `socket`: QUIC in `hello`'s TLS with the device's
/// certificate, the edge's key pinned (unless insecure), `ech`'s config offered.
pub async fn connect_h3(socket: std::net::UdpSocket, edge: SocketAddr, keys: &Keys, options: &Options, hello: &crate::tls::Hello, ech: Option<&[u8]>) -> Result<Stream, String> {
    let e = |e: &dyn std::fmt::Display| format!("MASQUE: HTTP/3: {e}");
    let identity = crate::tls::Identity::self_signed(&keys.private).map_err(|x| e(&x))?;
    let pinned = (!options.insecure).then_some(keys.edge_key.as_slice());
    let ssl = crate::tls::quic_ssl(&options.server_name, hello, pinned, &identity, ech).map_err(|x| format!("MASQUE: {x}"))?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(options.keepalive));
    transport.datagram_receive_buffer_size(Some(4 << 20));
    transport.datagram_send_buffer_size(4 << 20);
    if options.packet_size > 0 {
        transport.initial_mtu(options.packet_size.max(1200));
        transport.mtu_discovery_config(None);
    } else {
        // a 1280-byte packet and QUIC's overhead in one datagram from the start; less, and discovery lowers it
        transport.initial_mtu(1350);
    }
    let mut config = quinn::ClientConfig::new(crate::quic::Client::new(ssl));
    config.transport_config(Arc::new(transport));
    socket.set_nonblocking(true).map_err(|x| e(&x))?;
    let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime)).map_err(|x| e(&x))?;
    let connecting = endpoint.connect_with(config, edge, &options.server_name).map_err(|x| e(&x))?;
    let conn = tokio::time::timeout(STEP_TIME, connecting).await.map_err(|_| "MASQUE: no answer to QUIC's handshake".to_string())?.map_err(|x| e(&x))?;
    let (settings_tx, settings_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(peer_streams(conn.clone(), settings_tx));
    let opened = async {
        let mut control = conn.open_uni().await.map_err(|x| e(&x))?;
        control.write_all(&crate::h3::control_stream()).await.map_err(|x| e(&x))?;
        // as connect-ip-go: the request once the edge's SETTINGS say it takes datagrams
        let settings = settings_rx.await.map_err(|_| "MASQUE: the edge sent no HTTP/3 SETTINGS".to_string())?;
        if !settings.iter().any(|&(k, v)| (k == crate::h3::H3_DATAGRAM || k == crate::h3::H3_DATAGRAM_00) && v == 1) || conn.max_datagram_size().is_none() {
            return Err("MASQUE: the edge takes no HTTP/3 datagrams".to_string());
        }
        let (mut request, mut response) = conn.open_bi().await.map_err(|x| e(&x))?;
        let fields = crate::h3::request(&[
            (":method", "CONNECT"),
            (":protocol", "cf-connect-ip"),
            (":scheme", "https"),
            (":authority", CONNECT_AUTHORITY.trim_end_matches(":443")),
            (":path", "/"),
            ("capsule-protocol", "?1"),
            ("user-agent", ""),
        ]);
        request.write_all(&crate::h3::frame(crate::h3::HEADERS, &fields)).await.map_err(|x| e(&x))?;
        let status = loop {
            match read_frame(&mut response).await.map_err(|x| e(&x))? {
                (crate::h3::HEADERS, section) => break crate::h3::status(&section),
                // reserved and unknown frames before the answer
                _ => continue,
            }
        };
        match status {
            Some(s) if (200..300).contains(&s) => {}
            Some(s) => return Err(format!("MASQUE: the edge answered {s}")),
            None => return Err("MASQUE: the edge's answer has no status this reads".into()),
        }
        request.write_all(&crate::h3::frame(crate::h3::DATA, &routes_capsule())).await.map_err(|x| e(&x))?;
        Ok((control, request, response))
    };
    let (control, request, mut response) = tokio::time::timeout(STEP_TIME, opened).await.map_err(|_| "MASQUE: no answer to CONNECT".to_string())??;
    let quarter = request.id().index();
    // the edge's capsules on the stream are read and let go; its end is the tunnel's
    let watched = conn.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(Some(_)) = response.read(&mut buf).await {}
        watched.close(0x100u32.into(), b"");
    });
    let link = H3Link { conn: conn.clone(), quarter, _open: Arc::new(Open { conn, _endpoint: endpoint, _control: control, _request: request }) };
    Ok((Sender::H3(link.clone()), Receiver::H3(link)))
}

/// Sends one packet, waiting for the stream's window.
pub async fn send(stream: &mut h2::SendStream<Bytes>, packet: &[u8]) -> Result<(), String> {
    let frame = capsule(packet);
    stream.reserve_capacity(frame.len());
    while stream.capacity() < frame.len() {
        match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err("MASQUE: the stream ended".into()),
        }
    }
    stream.send_data(Bytes::from(frame), false).map_err(|e| e.to_string())
}

/// The next packets from the stream (None: it ended), `pending` keeping a capsule split across frames.
pub async fn receive(stream: &mut h2::RecvStream, pending: &mut Vec<u8>) -> Option<Vec<Vec<u8>>> {
    loop {
        let data = stream.data().await?.ok()?;
        let _ = stream.flow_control().release_capacity(data.len());
        pending.extend_from_slice(&data);
        let packets = packets(pending);
        if !packets.is_empty() {
            return Some(packets);
        }
    }
}

/// Where the HTTP/2 edge is: the default one, as the core's EnrollWARP gives every device.
pub fn h2_edge() -> SocketAddr {
    H2_EDGE.parse().unwrap()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn capsules_carry_packets() {
        let mut stream = [capsule(&[1, 2, 3]), vec![0x01, 0x02, 9, 9], capsule(&vec![7; 300])].concat();
        let tail = stream.split_off(stream.len() - 10);
        let first = packets(&mut stream);
        assert_eq!(first, vec![vec![1, 2, 3]], "the unknown capsule skipped, the split one kept");
        stream.extend(tail);
        assert_eq!(packets(&mut stream), vec![vec![7; 300]]);
        assert!(stream.is_empty());
        let mut big = Vec::new();
        varint(16384, &mut big);
        assert_eq!(read_varint(&big), Some((16384, 4)));
    }

    #[test]
    fn keys_are_kept_whole() {
        let k = Keys { private: vec![1, 2], edge_key: unb64(EDGE_KEY).unwrap(), v4: "172.16.0.2".into(), v6: String::new(), edge_v4: "162.159.198.1".into(), edge_v6: String::new(), edge_h2: String::new() };
        assert_eq!(Keys::from_json(&k.to_json()), Some(k));
    }

    /// An ECHConfigList and the server keys for it, its outer name `public`.
    pub(crate) fn ech_keys(public: &str) -> (Vec<u8>, *mut btls_sys::SSL_ECH_KEYS) {
        let public = std::ffi::CString::new(public).unwrap();
        // SAFETY: BoringSSL's ECH and HPKE calls, each result checked
        unsafe {
            let key = btls_sys::EVP_HPKE_KEY_new();
            assert_eq!(btls_sys::EVP_HPKE_KEY_generate(key, btls_sys::EVP_hpke_x25519_hkdf_sha256()), 1);
            let (mut config, mut config_len) = (std::ptr::null_mut(), 0usize);
            assert_eq!(btls_sys::SSL_marshal_ech_config(&mut config, &mut config_len, 1, key, public.as_ptr(), 0), 1);
            let keys = btls_sys::SSL_ECH_KEYS_new();
            assert_eq!(btls_sys::SSL_ECH_KEYS_add(keys, 1, config, config_len, key), 1);
            let (mut list, mut list_len) = (std::ptr::null_mut(), 0usize);
            assert_eq!(btls_sys::SSL_ECH_KEYS_marshal_retry_configs(keys, &mut list, &mut list_len), 1);
            let out = std::slice::from_raw_parts(list, list_len).to_vec();
            btls_sys::OPENSSL_free(list.cast());
            btls_sys::OPENSSL_free(config.cast());
            btls_sys::EVP_HPKE_KEY_free(key);
            (out, keys)
        }
    }

    fn ec_key() -> Vec<u8> {
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
        btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap()
    }

    /// The device's keys with this edge key, for a local edge.
    fn keys(edge_key: Vec<u8>) -> Keys {
        Keys { private: ec_key(), edge_key, v4: "172.16.0.2".into(), v6: String::new(), edge_v4: String::new(), edge_v6: String::new(), edge_h2: String::new() }
    }

    /// A local HTTP/2 edge in TLS that asks for a client certificate and echoes each packet inverted; with
    /// `ech`, it takes ECH and checks the hidden name came in it. Its address and key.
    async fn h2_edge(ech: Option<*mut btls_sys::SSL_ECH_KEYS>) -> (SocketAddr, Vec<u8>) {
        use btls::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
        use foreign_types::ForeignTypeRef;
        let server_id = crate::tls::Identity::self_signed(&ec_key()).unwrap();
        let edge_key = server_id.key.public_key_to_der().unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&server_id.cert).unwrap();
        acceptor.set_private_key(&server_id.key).unwrap();
        acceptor.set_alpn_select_callback(|_, _| Ok(b"h2"));
        acceptor.set_verify_callback(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT, |_, _| true);
        if let Some(keys) = ech {
            // SAFETY: the context takes its own reference to the keys
            assert_eq!(unsafe { btls_sys::SSL_CTX_set1_ech_keys(acceptor.as_ptr(), keys) }, 1);
        }
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let ech = ech.is_some();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
                    let mut tls = tokio_btls::SslStream::new(ssl, tcp).unwrap();
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    assert!(tls.ssl().peer_certificate().is_some(), "the client's certificate");
                    if ech {
                        // SAFETY: a live connection's SSL
                        assert_eq!(unsafe { btls_sys::SSL_ech_accepted(tls.ssl().as_ptr()) }, 1, "ECH taken");
                        assert_eq!(tls.ssl().servername(btls::ssl::NameType::HOST_NAME), Some("edge.test"), "the inner name");
                    }
                    let mut h2 = h2::server::handshake(tls).await.unwrap();
                    while let Some(Ok((request, mut respond))) = h2.accept().await {
                        assert_eq!((request.method(), request.headers()["cf-connect-proto"].to_str().unwrap()), (&http::Method::CONNECT, "cf-connect-ip"));
                        let mut send = respond.send_response(http::Response::new(()), false).unwrap();
                        let mut body = request.into_body();
                        tokio::spawn(async move {
                            let mut pending = Vec::new();
                            while let Some(packets) = receive(&mut body, &mut pending).await {
                                for p in packets {
                                    let echoed: Vec<u8> = p.iter().map(|b| b ^ 0xff).collect();
                                    send.send_data(Bytes::from(capsule(&echoed)), false).unwrap();
                                }
                            }
                        });
                    }
                });
            }
        });
        (address, edge_key)
    }

    /// The CONNECT reaches the edge with Cloudflare's headers, a packet goes each way, and a wrong pinned
    /// key is refused.
    #[tokio::test]
    async fn a_packet_each_way_through_connect() {
        let (address, edge_key) = h2_edge(None).await;
        let keys = keys(edge_key);
        let chrome = crate::tls::hello("chrome");
        let (mut send_half, mut recv) = connect_h2(crate::roam::Roaming::new(tokio::net::TcpStream::connect(address).await.unwrap()), &keys, "edge.test", chrome, false, &Default::default(), None).await.unwrap();
        send_half.send(&[1, 2, 3]).await.unwrap();
        assert_eq!(recv.receive().await, Some(vec![vec![0xfe, 0xfd, 0xfc]]));
        let wrong = Keys { edge_key: unb64(EDGE_KEY).unwrap(), ..keys };
        assert!(connect_h2(crate::roam::Roaming::new(tokio::net::TcpStream::connect(address).await.unwrap()), &wrong, "edge.test", chrome, false, &Default::default(), None).await.is_err(), "another edge key");
    }

    /// Real ECH: an edge with ECH keys sees the server name only inside it.
    #[tokio::test]
    async fn the_server_name_goes_in_ech() {
        let (list, ech) = ech_keys("public.test");
        let (address, edge_key) = h2_edge(Some(ech)).await;
        // SAFETY: the context holds its own reference
        unsafe { btls_sys::SSL_ECH_KEYS_free(ech) };
        let keys = keys(edge_key);
        for name in ["chrome", "firefox"] {
            let (mut send_half, mut recv) =
                connect_h2(crate::roam::Roaming::new(tokio::net::TcpStream::connect(address).await.unwrap()), &keys, "edge.test", crate::tls::hello(name), false, &Default::default(), Some(&list)).await.unwrap();
            send_half.send(&[9]).await.unwrap();
            assert_eq!(recv.receive().await, Some(vec![vec![0xf6]]), "{name}");
        }
    }

    /// A QUIC edge on another TLS library (rustls), as Cloudflare's is: it asks for the client's
    /// certificate, takes the extended CONNECT, echoes each datagram inverted. Its address and key.
    async fn h3_edge() -> (SocketAddr, Vec<u8>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, UnixTime};
        use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
        use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme, client::danger::HandshakeSignatureValid};
        #[derive(Debug)]
        struct AnyClient;
        impl ClientCertVerifier for AnyClient {
            fn root_hint_subjects(&self) -> &[DistinguishedName] {
                &[]
            }
            fn verify_client_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
                Ok(ClientCertVerified::assertion())
            }
            fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519]
            }
        }
        let server_key = ec_key();
        let server_id = crate::tls::Identity::self_signed(&server_key).unwrap();
        let edge_key = server_id.key.public_key_to_der().unwrap();
        // the classical groups are enough for a local edge
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AnyClient))
            .with_single_cert(vec![CertificateDer::from(server_id.cert.to_der().unwrap())], PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(server_key)))
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let endpoint = quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    assert!(conn.peer_identity().is_some(), "the client's certificate");
                    let mut control = conn.open_uni().await.unwrap();
                    let mut settings = Vec::new();
                    for (k, v) in [(crate::h3::H3_DATAGRAM, 1), (crate::h3::ENABLE_CONNECT_PROTOCOL, 1)] {
                        varint(k, &mut settings);
                        varint(v, &mut settings);
                    }
                    control.write_all(&[vec![0], crate::h3::frame(crate::h3::SETTINGS, &settings)].concat()).await.unwrap();
                    let theirs = conn.clone();
                    tokio::spawn(async move {
                        while let Ok(mut r) = theirs.accept_uni().await {
                            tokio::spawn(async move {
                                let mut b = [0u8; 512];
                                while let Ok(Some(_)) = r.read(&mut b).await {}
                            });
                        }
                    });
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                    let (kind, section) = read_frame(&mut recv).await.unwrap();
                    assert_eq!(kind, crate::h3::HEADERS);
                    assert!(section.windows(13).any(|w| w == b"cf-connect-ip"), "the extended CONNECT's protocol");
                    send.write_all(&crate::h3::frame(crate::h3::HEADERS, &[0, 0, 0xd9])).await.unwrap();
                    let (kind, data) = read_frame(&mut recv).await.unwrap();
                    assert_eq!((kind, read_varint(&data).map(|v| v.0)), (crate::h3::DATA, Some(3)), "the route advertisement");
                    let quarter = send.id().index();
                    while let Ok(d) = conn.read_datagram().await {
                        let (q, a) = read_varint(&d).unwrap();
                        assert_eq!((q, d[a]), (quarter, 0), "the request's datagrams, context 0");
                        let mut back = d[..a + 1].to_vec();
                        back.extend(d[a + 1..].iter().map(|b| b ^ 0xff));
                        conn.send_datagram(back.into()).unwrap();
                    }
                    drop(control);
                });
            }
        });
        (address, edge_key)
    }

    /// MASQUE over HTTP/3, in both browsers' TLS: a packet each way; a wrong pinned key refused.
    #[tokio::test]
    async fn a_packet_each_way_over_http3() {
        let (address, edge_key) = h3_edge().await;
        let keys = keys(edge_key);
        let options = Options { server_name: "edge.test".into(), ..Default::default() };
        for name in ["chrome", "firefox"] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let (mut send_half, mut recv) = connect_h3(socket, address, &keys, &options, crate::tls::hello(name), None).await.unwrap();
            send_half.send(&[1, 2, 3]).await.unwrap();
            assert_eq!(recv.receive().await, Some(vec![vec![0xfe, 0xfd, 0xfc]]), "{name}");
            let big = vec![7u8; 1280];
            send_half.send(&big).await.unwrap();
            assert_eq!(recv.receive().await, Some(vec![vec![0xf8; 1280]]), "a full 1280-byte packet in one datagram");
        }
        let wrong = Keys { edge_key: unb64(EDGE_KEY).unwrap(), ..keys };
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(connect_h3(socket, address, &wrong, &options, crate::tls::hello("chrome"), None).await.is_err(), "another edge key");
    }

    /// open(): auto with no HTTP/2 edge takes HTTP/3; ECH the edge does not take is dropped for a second try.
    #[tokio::test]
    async fn open_falls_back_on_its_own() {
        let (address, edge_key) = h3_edge().await;
        let mut keys = keys(edge_key);
        keys.edge_v4 = address.to_string();
        let (list, ech) = ech_keys("public.test");
        // SAFETY: not used by anything
        unsafe { btls_sys::SSL_ECH_KEYS_free(ech) };
        let options = Options { server_name: "edge.test".into(), ech: Ech::Config(list.clone()), ..Default::default() };
        assert_eq!(options.mode, Mode::Auto);
        let refused = |_: SocketAddr| async { Err::<crate::roam::Roaming, _>(std::io::Error::other("no HTTP/2 here")) };
        let udp = |edge: SocketAddr| {
            assert_eq!(edge, address, "the device's HTTP/3 edge");
            std::net::UdpSocket::bind("127.0.0.1:0")
        };
        let (mut send_half, mut recv) = open(&options, &keys, crate::tls::hello("chrome"), &Default::default(), Some(list), None, refused, udp).await.unwrap();
        send_half.send(&[1]).await.unwrap();
        assert_eq!(recv.receive().await, Some(vec![vec![0xfe]]));
    }

    #[test]
    fn options_from_the_hop() {
        let o = Options::from_settings(&Value::Null).unwrap();
        assert_eq!((o.mode, o.server_name.as_str(), &o.ech, o.keepalive, o.packet_size), (Mode::Auto, SERVER_NAME, &Ech::Off, Duration::from_secs(30), 0));
        let o = Options::from_settings(&json!({"vhttp": "h3", "ech-enabled": true, "server-name": "a.example", "udp-keepalive": 10, "use-ipv6": true})).unwrap();
        assert_eq!((o.mode, &o.ech, o.keepalive), (Mode::H3, &Ech::Lookup("a.example".into()), Duration::from_secs(10)));
        let k = keys(Vec::new());
        assert_eq!(o.edge(&k, true), Ok(SocketAddr::new(H3_EDGE_V6.parse().unwrap(), 443)), "a device with no edge kept: Cloudflare's");
        assert!(o.edge(&k, false).is_err(), "no IPv6 HTTP/2 edge");
        let o = Options::from_settings(&json!({"ech-enabled": true, "ech-query-server-name": "cloudflare-ech.com"})).unwrap();
        assert_eq!(o.ech, Ech::Lookup("cloudflare-ech.com".into()));
        assert!(Options::from_settings(&json!({"ech-enabled": true, "ech-config": "AAAA"})).is_err());
        assert!(Options::from_settings(&json!({"vhttp": "h4"})).is_err());
        assert_eq!(endpoint_host("[2606:4700:103::1]:0"), "2606:4700:103::1");
        assert_eq!(endpoint_host("162.159.198.1"), "162.159.198.1");
    }
}
