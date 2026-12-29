//! ArgoVPN's networks as its app 3.3.0 speaks (hiddify-core v2/argo, hcore/argo.go): the server of the
//! network picked (public from Argo's signed list, the user's bridge block or falcon domain), the one
//! that answers first, a sign-in there for the tunnel's UUID, then VMess over TLS with WebSocket (A) or
//! gRPC (B), and the session's keepalives and goodbye through the tunnel.

use crate::ech::Key;
use crate::fragment::Tricks;
use crate::mhr::Dial;
use crate::tls::Hello;
use crate::v2ray::{Outbound, Tls, Transport, USER_AGENT};
use crate::relay::{Client, Target, relay};
use crate::vmess;
use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use ring::{aead, digest, hmac};
use serde_json::{Map, Value};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

// the public keys in ArgoVPN 3.3.0 (base64 SubjectPublicKeyInfo DER)
const BRIDGE_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwVEhfRU709R1WPT3cVgu2beUJGJ7OHk27uQjfc6PxpLdg+GKqm/t8c2GMH6FCgcRsB+s8FH+YD8gXiiE5b4g/Q==";
const AUTH_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/M4JOwjHadx2ZsZZOATv0sT+YCtleYy4BPBBYA1KKypT59gVc5y1geVIbV6ssktTGnWE7q2BQsKG6QLZ13Xzdc/uYHm8hcQewlsUrh5i3qs9kyZSHXV9TqPna4sKX9pVxMxO+PfUWABzygRgDdpP3x/Y8my7oh3NVbRKrWrabcAtuyL3mdQGCWHooaVQfYttLWBuCSDUF8C5AnDUNQ5DnOrQFt8bKMQoqt7aj97Ecf2TiU0jxUAKt5QpmuS+Yjrny6/U7aCFU9iP+uQFwKNBRpxwlR/OS4mIq9gCWkrI7FWJ2i4AGU878IwiwGKYwvJK2Pyk3+6fW4dVg7+K+6B7QIDAQAB";
/// The signers of the remote configuration, by key id
const CONFIG_KEYS: [(&str, &str); 3] = [
    ("snowcfg", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEe9JfBCUoFo1vmiYHLNz0EbAN/xkzFlBrdBFbCGCQ4N41Cjt6c7vNi6dAfJSdn/a39m5AkbBcn9a/ITxMxZNHJQ=="),
    ("snowcfg-f", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfMH+QlcC9f0wsbsHWJYcei+cp4rO2WnTzHcdhQF3OJFP58+I1O/Z/HTJE9GXUZ5SV3WPQgJF8V/YFoObjvmZtw=="),
    ("snowcfg-b", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvOr0llysYNMT+F4fRE0S7Bh/s29X8EXyKIbcZFwXmm2KebR9YvG+nBasKrH0QzZLgxdNDggIqgTdU0wAJXtMJA=="),
];
/// All have the remote configuration
const MIRRORS: [&str; 3] = [
    "https://raw.githubusercontent.com/legend-wizard/browse/refs/heads/main/data6.br",
    "https://s3.amazonaws.com/argovpn/browse/data6.br",
    "https://akeptumbesnow.com/repo6",
];
const MAX_INFLATED: u64 = 1 << 20;
const MAX_ENVELOPE: usize = 256 << 10;

/// Of a connect's all: the app gives it a minute
const CONNECT: Duration = Duration::from_secs(55);
const FETCH: Duration = Duration::from_secs(40);
const PROBE: Duration = Duration::from_secs(10);
const SIGN_IN: Duration = Duration::from_secs(20);
/// Servers tried at once
const PROBES: usize = 4;
/// Sign-ins tried: a filter resets some handshakes to an address that answered a moment ago
const SIGN_INS: usize = 3;
/// Downloads tried at each mirror
const DOWNLOADS: usize = 3;

/// A server's record, and once signed in the session there.
#[derive(Clone, Default, PartialEq)]
pub struct Conn {
    /// grpc (B), else WebSocket (A)
    pub grpc: bool,
    profile: String,
    falcon_version: i64,
    /// the name or address to look up and dial
    pub server: String,
    ip: Option<IpAddr>,
    /// the TLS's name and the URL's host
    host: String,
    port: u16,
    uuid: String,
    token: String,
    headers: Vec<(String, String)>,
    ws_path: String,
    grpc_service: String,
}

// a bridge, the user's domain and the session are secrets: never printed
impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Conn(grpc: {})", self.grpc)
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers.iter().find(|h| h.0 == name).map_or("", |h| h.1.as_str())
}

impl Conn {
    fn parse(text: &str) -> Result<Conn, String> {
        let v: Map<String, Value> = serde_json::from_str(text).map_err(|e| format!("a connection record that does not read: {e}"))?;
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Ok(Conn {
            grpc: false,
            profile: text("profile"),
            falcon_version: v.get("falconVersion").and_then(Value::as_i64).unwrap_or(0),
            server: text("server"),
            ip: None,
            host: text("hostName"),
            port: v.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
            uuid: text("uuid"),
            token: text("token"),
            headers: v.get("headers").and_then(Value::as_object).map(|h| h.iter().filter_map(|(n, v)| Some((n.clone(), v.as_str()?.to_string()))).collect()).unwrap_or_default(),
            ws_path: text("wsPath"),
            grpc_service: text("grpcServiceName"),
        })
    }

    /// The rules the app applies to every record before the sign-in.
    fn prepare(&mut self, grpc: bool) -> Result<(), String> {
        if self.server.is_empty() || self.port == 0 {
            return Err("the server's record has no server or port".into());
        }
        self.grpc = grpc; // the value inside the record is always ignored
        let host = match header(&self.headers, "Host") {
            h if h.is_empty() || h.eq_ignore_ascii_case("AUTO") => self.server.clone(),
            h => h.to_string(),
        };
        self.headers.retain(|h| h.0 != "Host");
        self.headers.push(("Host".into(), host.clone()));
        self.host = host;
        Ok(())
    }

    fn user_agent(&self) -> String {
        match header(&self.headers, "User-Agent") {
            "" => USER_AGENT.into(),
            agent => agent.into(),
        }
    }

    fn url(&self) -> String {
        if self.port == 443 { format!("https://{}/", self.host) } else { format!("https://{}:{}/", self.host, self.port) }
    }

    /// text without the server's names and address: it is shown and logged, and a bridge or the user's
    /// domain is a secret.
    fn hidden(&self, text: &str) -> String {
        let ip = self.ip.map(|ip| ip.to_string()).unwrap_or_default();
        [&self.server, &self.host, &ip].into_iter().filter(|s| !s.is_empty()).fold(text.to_string(), |t, secret| t.replace(secret.as_str(), "server"))
    }
}

/// As Android's Base64.DEFAULT reads: white space inside, padding or none.
fn decode_b64(text: &str) -> Result<Vec<u8>, String> {
    const LENIENT: GeneralPurpose =
        GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone));
    let text: String = text.split_whitespace().collect();
    LENIENT.decode(text.trim_end_matches('=')).map_err(|e| format!("base64: {e}"))
}

fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data).take(MAX_INFLATED + 1).read_to_end(&mut out).map_err(|e| format!("inflate: {e}"))?;
    if out.len() as u64 > MAX_INFLATED { Err("the inflated data is too large".into()) } else { Ok(out) }
}

/// An ECDSA P-256 signature of `message` by `key` (SubjectPublicKeyInfo).
fn verify(key: &str, message: &[u8], signature: &[u8]) -> Result<(), String> {
    let der = decode_b64(key)?;
    // the key's last 65 bytes are its point
    let point = der.len().checked_sub(65).map(|at| &der[at..]).ok_or("not an ECDSA key")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point).verify(message, signature).map_err(|_| "the signature does not verify".to_string())
}

/// The server in a bridge block. `template` is the remote configuration's "bridge_template", or empty.
fn parse_bridge(block: &str, template: &str, key: &str) -> Result<Conn, String> {
    let bad = || "the bridge is empty or not a bridge block".to_string();
    let body: String = block.replace("BEGIN ARGO VPN BRIDGE BLOCK", "").replace("END ARGO VPN BRIDGE BLOCK", "").replace('-', "");
    let raw = decode_b64(&body).ok().filter(|r| !r.is_empty()).ok_or_else(bad)?;
    let envelope: Value = serde_json::from_slice(&inflate(&raw).map_err(|_| bad())?).map_err(|_| bad())?;
    if envelope["version"] != 1 {
        return Err(format!("bridge version {} is not supported", envelope["version"]));
    }
    let text = |k: &str| envelope[k].as_str().unwrap_or("");
    // the signature is of the payload's base64, not of the JSON in it
    verify(key, text("payload").as_bytes(), &decode_b64(text("signature"))?).map_err(|e| format!("the bridge: {e}"))?;
    let payload = String::from_utf8(decode_b64(text("payload"))?).map_err(|_| bad())?;
    let mut conn = Conn::parse(&payload)?;
    if conn.headers.is_empty() && !template.is_empty() {
        conn.headers = Conn::parse(template)?.headers;
    }
    Ok(conn)
}

/// The record of the user's own domain, of "falcon_template".
fn falcon(domain: &str, template: &str) -> Result<Conn, String> {
    if template.is_empty() {
        return Err("the list has no falcon template".into());
    }
    let t = Conn::parse(template)?;
    if t.falcon_version != 1 {
        return Err(format!("falcon version {} is not supported", t.falcon_version));
    }
    Ok(Conn { server: domain.trim().into(), port: t.port, headers: t.headers, ..Default::default() })
}

/// Argo's remote configuration, its signature checked.
#[derive(Default)]
pub struct Remote {
    pub serial: u64,
    parameters: Map<String, Value>,
}

impl Remote {
    /// Argo's list as it is got and kept, v1.<key id>.<serial>.<issued at>.<payload>.<signature>.
    pub fn parse(body: &str) -> Result<Remote, String> {
        Remote::signed(body, &CONFIG_KEYS)
    }

    fn signed(body: &str, keys: &[(&str, &str)]) -> Result<Remote, String> {
        let body = body.trim_matches([' ', '\t', '\r', '\n']);
        let fields: Vec<&str> = body.split('.').collect();
        let &["v1", id, serial, _, payload, signature] = fields.as_slice() else { return Err("not Argo's server list".into()) };
        if body.len() > MAX_ENVELOPE {
            return Err("Argo's server list is too large".into());
        }
        let key = keys.iter().find(|k| k.0 == id).ok_or_else(|| format!("the list's key {id:?} is not trusted"))?.1;
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|e| format!("the list's signature: {e}"))?;
        verify(key, &body.as_bytes()[..body.rfind('.').unwrap_or(0)], &signature).map_err(|e| format!("the list: {e}"))?;
        let serial = serial.parse::<u64>().ok().filter(|s| *s > 0).ok_or("the list has a bad serial")?;
        // the payload: zlib, its bytes inverted and in reverse
        let data: Vec<u8> = decode_b64(payload)?.iter().rev().map(|b| !b).collect();
        let doc: Value = serde_json::from_slice(&inflate(&data)?).map_err(|e| format!("the list: {e}"))?;
        let parameters = doc["parameters"].as_object().filter(|p| !p.is_empty()).ok_or("the list is empty")?.clone();
        Ok(Remote { serial, parameters })
    }

    fn parameter(&self, name: &str) -> &str {
        self.parameters.get(name).and_then(Value::as_str).unwrap_or("")
    }

    /// The public servers for the settings' region, by name.
    pub fn servers(&self, region: &str) -> Vec<Conn> {
        let profile = if region == "ir" { "ir" } else { "global" };
        let of = |(name, v): (&String, &Value)| name.starts_with("server_").then(|| Conn::parse(v.as_str()?).ok()).flatten().filter(|c| c.profile == profile);
        let mut servers: Vec<Conn> = self.parameters.iter().filter_map(of).collect();
        servers.sort_by(|a, b| a.server.cmp(&b.server));
        servers
    }
}

/// One sign-in: `header` sent as Authorization, the answer opened with the rest.
struct Auth {
    header: String,
    key: [u8; 32],
    iv: [u8; 12],
    aad: hmac::Tag,
}

/// A request as the Authorization it is sent in: RSA-OAEP, 1 to 32 random bytes after it, gzip, base64.
fn seal(request: &str, auth_key: &str) -> Result<String, String> {
    let rsa = btls::rsa::Rsa::public_key_from_der(&decode_b64(auth_key)?).map_err(|e| e.to_string())?;
    let size = rsa.size() as usize;
    let mut padded = vec![0u8; size];
    // SAFETY: BoringSSL writes padded's length and reads request's; no label; EVP_sha256 is static
    let done = unsafe {
        let sha256 = btls_sys::EVP_sha256();
        btls_sys::RSA_padding_add_PKCS1_OAEP_mgf1(padded.as_mut_ptr(), size, request.as_ptr(), request.len(), std::ptr::null(), 0, sha256, sha256)
    };
    if done != 1 {
        return Err("sealing the request".into());
    }
    let mut sealed = vec![0u8; size];
    rsa.public_encrypt(&padded, &mut sealed, btls::rsa::Padding::NONE).map_err(|e| format!("sealing the request: {e}"))?;
    let mut tail = [0u8; 33];
    getrandom::fill(&mut tail).map_err(|e| e.to_string())?;
    sealed.extend_from_slice(&tail[1..2 + usize::from(tail[0]) % 32]);
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&sealed).map_err(|e| e.to_string())?;
    Ok(STANDARD_NO_PAD.encode(gzip.finish().map_err(|e| e.to_string())?))
}

/// HKDF-SHA256's Expand, one block of it.
fn expand(key: &[u8], info: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &[info.as_bytes(), &[1]].concat())
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

impl Auth {
    fn new(grpc: bool, auth_key: &str) -> Result<Auth, String> {
        let mut random = [0u8; 64];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let (salt, secret) = random.split_at(32);
        let request = format!(
            r#"{{"t":{},"request":"auth","protocol":"{}","version":3,"secret":"{}","salt":"{}"}}"#,
            now_ms(),
            if grpc { "B" } else { "A" },
            STANDARD_NO_PAD.encode(secret),
            STANDARD_NO_PAD.encode(salt)
        );
        Auth::derive(salt, secret, seal(&request, auth_key)?, auth_key)
    }

    fn derive(salt: &[u8], secret: &[u8], header: String, auth_key: &str) -> Result<Auth, String> {
        let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), secret);
        let (key, iv) = (expand(prk.as_ref(), "Argo-AES-Key"), expand(prk.as_ref(), "Argo-AES-IV"));
        // the public key's DER as the pseudo random key: only expanded
        let mac = expand(&decode_b64(auth_key)?, "Argo-RSA-MAC-Key");
        let aad = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, mac.as_ref()), header.as_bytes());
        Ok(Auth { header, key: key.as_ref().try_into().unwrap(), iv: iv.as_ref()[..12].try_into().unwrap(), aad })
    }

    /// The server's answer, put into conn: its session, its path, its headers.
    fn open(&self, body: &str, conn: &mut Conn) -> Result<(), String> {
        let mut data = decode_b64(body)?;
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &self.key).expect("a 32-byte key"));
        let plain = key.open_in_place(aead::Nonce::assume_unique_for_key(self.iv), aead::Aad::from(self.aad.as_ref()), &mut data).map_err(|_| "the server's answer does not open".to_string())?;
        let plain = std::str::from_utf8(plain).map_err(|e| e.to_string())?;
        let answer = Conn::parse(plain)?;
        if answer.uuid.is_empty() || answer.token.is_empty() {
            return Err("the server's answer has no session".into());
        }
        (conn.uuid, conn.token) = (answer.uuid, answer.token);
        if !answer.ws_path.is_empty() {
            conn.ws_path = answer.ws_path;
        }
        if !answer.grpc_service.is_empty() {
            conn.grpc_service = answer.grpc_service;
        }
        // these replace the headers; the TLS's name stays
        if serde_json::from_str::<Value>(plain).is_ok_and(|v| v["headers"].is_object()) {
            conn.headers = answer.headers;
        }
        Ok(())
    }
}

/// What a session message's answer says: an odd length is the server's yes.
fn accepted(body: &[u8]) -> Result<(), Refused> {
    if body.len() % 2 == 1 { Ok(()) } else { Err(Refused::Session) }
}

/// Why a session message did not go through.
#[derive(Debug, PartialEq)]
pub enum Refused {
    /// the server does not know the session (any more)
    Session,
    Failed(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Session => f.write_str("the server no longer accepts the session"),
            Refused::Failed(e) => f.write_str(e),
        }
    }
}

/// How a process reaches Argo's servers: its sockets and its DNS.
#[derive(Clone)]
pub struct Reach {
    pub dial: Dial,
    pub servers: [Arc<crate::dns::Client>; 2],
}

impl Reach {
    /// On an app's own sockets, past a tunnel that runs.
    pub fn past_tunnel(core: &Value) -> Result<Reach, String> {
        Reach::over(core, past_tunnel())
    }

    /// On sockets of `ways`.
    pub fn over(core: &Value, ways: crate::dns::Ways) -> Result<Reach, String> {
        // the remote server first, as the core: the direct one, the network's own, may answer with a filter's
        let [direct, remote] = crate::dns::Client::both(core, &ways)?;
        Ok(Reach { dial: ways.tcp, servers: [remote, direct] })
    }
}

/// An app's own sockets, past a tunnel that runs: bound to the network's interface (as the core's tests).
pub fn past_tunnel() -> crate::dns::Ways {
    let interface = default_interface();
    let to = interface.clone();
    crate::dns::Ways {
        udp: Arc::new(move |server| {
            let socket = (crate::dns::Ways::plain().udp)(server)?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(i) = &interface {
                let _ = socket.bind_device(Some(i.as_bytes()));
            }
            Ok(socket)
        }),
        tcp: Arc::new(move |address| {
            let interface = to.clone();
            Box::pin(async move {
                let socket = if address.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if let Some(i) = &interface {
                    let _ = socket.bind_device(Some(i.as_bytes()));
                }
                let _ = socket.set_nodelay(true);
                crate::congestion::choose(&socket);
                let tcp = tokio::time::timeout(Duration::from_secs(5), socket.connect(address)).await.map_err(|_| std::io::Error::other("TCP connect timed out"))??;
                Ok(crate::roam::Roaming::out(tcp))
            })
        }),
    }
}

/// The interface of the main table's default route: a tunnel's is in a table of its own.
pub fn default_interface() -> Option<String> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    let of = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000")).then(|| Some((f.get(6)?.parse::<u32>().ok()?, f[0].to_string())))?
    };
    routes.lines().skip(1).filter_map(of).min().map(|r| r.1)
}

/// Settings > Argo, and the TLS every handshake of it makes.
#[derive(Clone)]
pub struct Options {
    /// public, bridge or falcon
    network: String,
    pub grpc: bool,
    bridge: String,
    domain: String,
    /// where every server is reached, whatever its name says: an address of its CDN's
    ip: Option<IpAddr>,
    server: String,
    preferred: Vec<String>,
    /// the remote configuration the app got
    config: String,
    region: String,
    /// how a new one is got while no tunnel runs
    fetch: String,
    hello: &'static Hello,
    tricks: Tricks,
    /// the settings want ECH
    ech: bool,
    /// the core's settings, for the fetch route
    core: Arc<Value>,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Options({}, grpc: {})", self.network, self.grpc)
    }
}

impl Options {
    /// From the core's settings JSON; Err: what the user has to set.
    pub fn from_settings(s: &Value) -> Result<Options, String> {
        let a = &s["argo"];
        let text = |k: &str| a[k].as_str().unwrap_or("").to_string();
        let ech = s["tls-tricks"]["enable-ech"] == true;
        let with = s["tls-tricks"]["ech-with"].as_str().filter(|_| ech).unwrap_or("");
        let mut tricks = Tricks::from_settings(s, with == "fragment")?;
        if a["spoof"] == true || with == "spoof" {
            tricks.spoof = crate::spoof::Spoof::from_settings(s)?;
            if with == "spoof" && tricks.spoof.is_none() {
                return Err("ECH is combined with the spoof: turn that on in Settings > Spoof".into());
            }
        }
        let o = Options {
            network: text("network"),
            grpc: text("protocol") == "B",
            bridge: text("bridge"),
            domain: text("domain"),
            // the spoof has an address of its own, and this one is not read then
            ip: match (&tricks.spoof, text(if a["ip"].is_null() && a["network"] == "falcon" { "falcon-ip" } else { "ip" }).trim()) {
                (Some(spoof), _) => spoof.ip.map(IpAddr::V4),
                (None, "") => None,
                (None, ip) => Some(IpAddr::V4(ip.parse().map_err(|_| "Argo: enter a valid IPv4 address without a port")?)),
            },
            server: text("server"),
            preferred: a["preferred"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(Into::into)).collect(),
            config: text("config"),
            region: s["region"].as_str().unwrap_or("").into(),
            fetch: a["fetch"]["mode"].as_str().unwrap_or("").into(),
            hello: crate::tls::hello(s["tls-fingerprint"].as_str().unwrap_or("")),
            tricks,
            ech,
            core: Arc::new(s.clone()),
        };
        if o.ech {
            o.hello.takes_ech()?;
        }
        match o.network.as_str() {
            "bridge" => parse_bridge(&o.bridge, "", BRIDGE_KEY).map(|_| ()).map_err(|e| format!("Argo: {e}"))?,
            "falcon" if o.domain.trim().is_empty() => return Err("Argo: set your domain in Settings > Argo".into()),
            _ => {}
        }
        Ok(o)
    }

    /// What its servers' names are hidden with, as they are all at Cloudflare.
    async fn key(&self, reach: &Reach) -> Result<Option<Key>, String> {
        if self.ech { crate::ech::shared(&reach.servers).await.map(Some) } else { Ok(None) }
    }

    /// The same, and where DNS does not give it over the fetch route: another connection's then, for this one.
    async fn key_or_fetched(&self, reach: &Reach, warp: &Path) -> Result<Option<Key>, String> {
        let why = match self.key(reach).await {
            Ok(key) => return Ok(key),
            Err(e) => e,
        };
        let fetched = async { crate::ech::fetched(&crate::fetch::Route::open(&self.core, &self.fetch, warp).await?).await };
        let fetched = tokio::time::timeout(Duration::from_secs(30), fetched).await.unwrap_or_else(|_| Err("no answer in 30 s".into()));
        fetched.map(Some).map_err(|e| format!("{why}. Nor did Argo's download route: {e}"))
    }

    /// Whether only root's process can connect.
    pub fn wants_root(&self) -> bool {
        self.tricks.spoof.as_ref().is_some_and(|s| s.wants_root())
    }

    /// Behind another hop, `first`: no filter sees its handshakes, and its connections are not the kernel's to the server.
    pub fn nested(&mut self, first: &str) -> Result<(), String> {
        match self.tricks.spoof.take() {
            Some(_) if first == "fragment" => Err("Argo: its Spoof does not go through the Fragment hop: turn the hop off, Settings > Fragment works with it".into()),
            _ => Ok(()),
        }
    }

    /// The records of the network picked, in the order to try them, at the address set.
    fn servers(&self, remote: &Remote) -> Result<Vec<Conn>, String> {
        let mut servers = self.records(remote)?;
        servers.iter_mut().for_each(|s| s.ip = self.ip);
        Ok(servers)
    }

    fn records(&self, remote: &Remote) -> Result<Vec<Conn>, String> {
        match self.network.as_str() {
            "bridge" => return Ok(vec![parse_bridge(&self.bridge, remote.parameter("bridge_template"), BRIDGE_KEY)?]),
            "falcon" => return Ok(vec![falcon(&self.domain, remote.parameter("falcon_template"))?]),
            _ => {}
        }
        let mut servers = remote.servers(&self.region);
        if servers.is_empty() {
            return Err("no public server for this region".into());
        }
        // a server picked that the list no longer has is no pick
        if let Some(picked) = servers.iter().find(|s| s.server == self.server) {
            return Ok(vec![picked.clone()]);
        }
        // those the app's test found working, the fastest first, then the others in any order
        let mut random = vec![0u8; servers.len()];
        let _ = getrandom::fill(&mut random);
        let mut ranked: Vec<_> = servers.drain(..).zip(random).map(|(s, r)| (self.preferred.iter().position(|p| *p == s.server).unwrap_or(usize::MAX), r, s)).collect();
        ranked.sort_by_key(|(rank, random, _)| (*rank, *random));
        Ok(ranked.into_iter().map(|r| r.2).collect())
    }
}

/// The first of `items` `ask` answers, `at_once` of them asked at a time, in their order; the others then
/// end. With no answer, the first error.
async fn first<T, R, F>(items: Vec<T>, at_once: usize, ask: impl Fn(T) -> F) -> Result<R, String>
where
    F: Future<Output = Result<R, String>>,
{
    let mut answers = std::pin::pin!(futures_util::stream::iter(items).map(ask).buffer_unordered(at_once.max(1)));
    let mut why = None;
    while let Some(answer) = answers.next().await {
        match answer {
            Ok(r) => return Ok(r),
            Err(e) => why = why.or(Some(e)),
        }
    }
    Err(why.unwrap_or_else(|| "nothing to ask".into()))
}

/// A WebSocket opened at the server's root under its own name, as the app looks for a server: the address
/// of the first that upgrades. All its addresses at once: a filter can hold some of a CDN's and let
/// the others through.
async fn probe(o: &Options, reach: &Reach, key: &Option<Key>, server: &Conn) -> Result<IpAddr, String> {
    let ask = async {
        let addresses = match server.ip.or_else(|| server.server.parse().ok()) {
            Some(ip) => vec![ip],
            None => crate::dns::lookup(&reach.servers, &server.server).await?,
        };
        let addresses: Vec<IpAddr> = addresses.into_iter().filter(IpAddr::is_ipv4).collect();
        if addresses.is_empty() {
            return Err("the server has no IPv4 address".into());
        }
        let at_once = addresses.len();
        first(addresses, at_once, |ip| async move {
            let tls = Tls { server_name: server.server.clone(), insecure: false, hello: o.hello, tricks: o.tricks.clone(), ech: key.clone(), reality: None, pins: vec![] };
            let host = if server.port == 443 { server.server.clone() } else { format!("{}:{}", server.server, server.port) };
            let way = Outbound::new(vec![SocketAddr::new(ip, server.port)], Some(tls), Transport::WebSocket { path: "/".into(), host, headers: vec![], early: None }, reach.dial.clone());
            way.open().await.map(|_| ip).map_err(|e| e.to_string())
        })
        .await
    };
    tokio::time::timeout(PROBE, ask).await.map_err(|_| "no answer in 10 s".to_string())?
}

/// Signs in at the first of `servers` that answers.
async fn sign_in(o: &Options, reach: &Reach, key: &Option<Key>, servers: Vec<Conn>) -> Result<Session, String> {
    let mut conn = first(servers, PROBES, |mut server| async move {
        match probe(o, reach, key, &server).await {
            Ok(ip) => {
                server.ip = Some(ip);
                Ok(server)
            }
            Err(e) => Err(server.hidden(&e)),
        }
    })
    .await
    .map_err(|e| format!("no server answered: {e}"))?;
    conn.prepare(o.grpc)?;
    let mut why = String::new();
    for _ in 0..SIGN_INS {
        match tokio::time::timeout(SIGN_IN, authenticate(o, reach, key, &mut conn, AUTH_KEY, false)).await {
            Ok(Ok(())) => return Session::new(o, reach, key, conn),
            Ok(Err(e)) => why = e,
            Err(_) => why = "no answer in 20 s".into(),
        }
    }
    Err(format!("sign in: {}", conn.hidden(&why)))
}

/// The sign-in's exchange, in the tunnel's own TLS: its hello, its ALPN, its fragments.
async fn authenticate(o: &Options, reach: &Reach, key: &Option<Key>, conn: &mut Conn, auth_key: &str, insecure: bool) -> Result<(), String> {
    let auth = Auth::new(conn.grpc, auth_key)?;
    let ip = conn.ip.ok_or("the server's address is not known")?;
    let tcp = (reach.dial)(SocketAddr::new(ip, conn.port)).await.map_err(|e| e.to_string())?;
    let alpn: &[u8] = if conn.grpc { b"\x02h2" } else { b"\x08http/1.1" };
    let tcp = o.tricks.begin(tcp, o.hello).await.map_err(|e| e.to_string())?;
    let ech = key.as_ref().map(Key::list);
    let tls = crate::tls::connect_alpn(tcp, &conn.host, o.hello, insecure, Some(alpn), ech.as_deref()).await.map_err(|e| e.to_string())?;
    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    let body = get(tls, h2, conn, &auth.header).await?;
    auth.open(std::str::from_utf8(&body).map_err(|e| e.to_string())?, conn)
}

async fn get<S>(io: S, h2: bool, conn: &Conn, authorization: &str) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (uri, host, _) = crate::https::target(&conn.url())?;
    let headers = [("authorization", authorization.to_string()), ("user-agent", conn.user_agent())];
    let (status, _, body) = crate::https::send_on(io, h2, &uri, &host, "GET", &headers, None).await?;
    if (200..300).contains(&status) { Ok(body) } else { Err(format!("the server answered HTTP {status}")) }
}

/// Its servers refuse the two addresses that Vercel has its customers' own domains at, so none of those sites opens; each of Vercel's
/// addresses serves all of them (2026-12-29).
fn instead(to: SocketAddr) -> Option<SocketAddr> {
    let refused = ["76.76.21.21", "216.198.79.1"].iter().any(|ip| to.ip() == ip.parse::<IpAddr>().expect("one"));
    refused.then(|| SocketAddr::new([76, 76, 21, 22].into(), to.port()))
}

/// A session at a server: the tunnel.
pub struct Session {
    conn: Conn,
    client: Client,
    way: Outbound,
    hello: &'static Hello,
}

impl Session {
    fn new(o: &Options, reach: &Reach, key: &Option<Key>, conn: Conn) -> Result<Session, String> {
        let ip = conn.ip.ok_or("the server's address is not known")?;
        let tls = Tls { server_name: conn.host.clone(), insecure: false, hello: o.hello, tricks: o.tricks.clone(), ech: key.clone(), reality: None, pins: vec![] };
        let transport = if conn.grpc {
            Transport::Grpc { service: conn.grpc_service.clone() }
        } else {
            let host = match header(&conn.headers, "Host") {
                "" => conn.host.clone(),
                h => h.to_string(),
            };
            Transport::WebSocket { path: conn.ws_path.clone(), host, headers: conn.headers.clone(), early: None }
        };
        let client = Client::Vmess(vmess::Client::new(&conn.uuid, "none", false)?);
        let mut way = Outbound::new(vec![SocketAddr::new(ip, conn.port)], Some(tls), transport, reach.dial.clone());
        way.instead = instead;
        Ok(Session { client, way, conn, hello: o.hello })
    }

    /// The tunnel's two parts, for what rides on it.
    pub fn tunnel(&self) -> (&Client, &Outbound) {
        (&self.client, &self.way)
    }

    /// text without the server's names and address.
    pub fn hidden(&self, text: &str) -> String {
        self.conn.hidden(text)
    }

    pub fn grpc(&self) -> bool {
        self.conn.grpc
    }

    /// A connection of this process's own through the tunnel.
    async fn through(self: &Arc<Self>, target: Target) -> tokio::io::DuplexStream {
        let (ours, inner) = tokio::io::duplex(64 << 10);
        let session = self.clone();
        tokio::spawn(async move {
            let _ = relay(&session.client, &session.way, &target, inner).await;
        });
        ours
    }

    /// Tells the server the session is in use ("keepalive") or over ("disconnect"), through the tunnel.
    pub async fn say(self: &Arc<Self>, kind: &str, within: Duration) -> Result<(), Refused> {
        let ask = async {
            let id = digest::digest(&digest::SHA256, format!("{}{}", self.conn.uuid, self.conn.token).as_bytes());
            let id: String = id.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            let header = seal(&format!(r#"{{"t":{},"request":"{kind}","version":3,"sessionId":"{id}"}}"#, now_ms()), AUTH_KEY)?;
            let io = self.through(Target::Name(self.conn.host.clone(), self.conn.port)).await;
            let tls = crate::tls::connect(io, &self.conn.host, self.hello).await.map_err(|e| e.to_string())?;
            let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
            get(tls, h2, &self.conn, &header).await
        };
        let failed = |e: &str| Refused::Failed(format!("{kind}: {}", self.conn.hidden(e)));
        match tokio::time::timeout(within, ask).await {
            Ok(Ok(body)) => accepted(&body),
            Ok(Err(e)) => Err(failed(&e)),
            Err(_) => Err(failed("no answer")),
        }
    }

    /// How long `url` (https) takes to answer through the tunnel, a new connection for it.
    async fn ask(self: &Arc<Self>, url: &str) -> Result<Duration, String> {
        let (uri, host, port) = crate::https::target(url)?;
        let start = Instant::now();
        let ask = async {
            let io = self.through(Target::Name(host.clone(), port)).await;
            crate::https::exchange(io, &uri, &host, "GET", &[("user-agent", USER_AGENT.into())], None, self.hello).await
        };
        tokio::time::timeout(Duration::from_secs(5), ask).await.map_err(|_| "no answer in 5 s".to_string())?.map(|_| start.elapsed())
    }
}

/// The remote configurations got before, the process's own in `file` and the app's: the newer.
fn saved(o: &Options, file: &Path) -> Option<Remote> {
    let own = std::fs::read_to_string(file).unwrap_or_default();
    [own.as_str(), o.config.as_str()].into_iter().filter_map(|body| Remote::parse(body).ok()).max_by_key(|r| r.serial)
}

/// A remote configuration of serial `at_least` or above, from the mirror that answers first over the
/// fetch `route` of the core's settings, kept in `file`. `warp` is where a WARP route's device is.
pub async fn fetch(core: &Value, route: &str, warp: &Path, at_least: u64, file: &Path) -> Result<Remote, String> {
    let opened = crate::fetch::Route::open(core, route, warp).await?;
    let (body, remote) = first((0..MIRRORS.len()).collect(), MIRRORS.len(), |mirror: usize| {
        let opened = &opened;
        async move {
            let mut why = String::new();
            for _ in 0..DOWNLOADS {
                match opened.get(MIRRORS[mirror], &[("accept", "*/*".into()), ("user-agent", USER_AGENT.into())], Duration::from_secs(10)).await {
                    Ok((200, _, body)) => {
                        let body = String::from_utf8(body).map_err(|_| "Argo's server list is not text".to_string())?;
                        let remote = Remote::parse(&body)?;
                        return if remote.serial >= at_least { Ok((body, remote)) } else { Err("there is no newer server list".into()) };
                    }
                    Ok((status, ..)) => why = format!("the mirror answered HTTP {status}"),
                    Err(e) => why = e,
                }
            }
            Err(why)
        }
    })
    .await?;
    // written aside and renamed: a half-written list would fail its signature at every connect
    let tmp = file.with_extension("tmp");
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, file)).map_err(|e| format!("saving Argo's server list: {e}"))?;
    Ok(remote)
}

/// Where a process keeps what Argo needs: the list it got, and a WARP fetch route's device.
#[derive(Clone, Debug)]
pub struct Files {
    pub list: PathBuf,
    pub warp: PathBuf,
}

/// Finds a server that answers and signs in there: the list kept first; a new one is got when there is
/// none yet, or when nothing in it worked.
pub async fn connect(o: &Options, reach: &Reach, files: &Files) -> Result<Arc<Session>, String> {
    let all = async {
        let key = o.key_or_fetched(reach, &files.warp).await?;
        let try_list = async |remote: &Remote| sign_in(o, reach, &key, o.servers(remote)?).await;
        let (mut at_least, mut failed) = (1, None);
        if let Some(kept) = saved(o, &files.list) {
            match try_list(&kept).await {
                Ok(session) => return Ok(session),
                Err(e) => (at_least, failed) = (kept.serial + 1, Some(e)),
            }
        }
        let latest = tokio::time::timeout(FETCH, fetch(&o.core, &o.fetch, &files.warp, at_least, &files.list)).await.unwrap_or_else(|_| Err("no answer in 40 s".into()));
        match (latest, failed) {
            (Ok(latest), _) => try_list(&latest).await,
            (Err(_), Some(failed)) => Err(failed),
            // the block alone may do: its template is optional
            (Err(_), None) if o.network == "bridge" => try_list(&Remote::default()).await,
            (Err(e), None) => Err(format!("get the server list: {e}")),
        }
    };
    tokio::time::timeout(CONNECT, all).await.unwrap_or_else(|_| Err("no connection in 55 s".into())).map(Arc::new).map_err(|e| format!("Argo: {e}"))
}

/// Refreshes the list kept while the tunnel runs, for the next connect.
pub async fn refresh(o: &Options, files: &Files) {
    if let Some(kept) = saved(o, &files.list) {
        let _ = tokio::time::timeout(FETCH, fetch(&o.core, "", &files.warp, kept.serial + 1, &files.list)).await;
    }
}

/// A public server's delay as a connect would have it: signed in, three requests of `url` through a tunnel
/// of its own, two answered, their median; then signed out.
pub async fn delay(o: &Options, reach: &Reach, remote: &Remote, server: &str, url: &str) -> Result<Duration, String> {
    let mut record = remote.servers(&o.region).into_iter().find(|s| s.server == server).ok_or("the list no longer has it")?;
    record.ip = o.ip;
    // its servers close port 80
    let url = if url.is_empty() { "https://1.1.1.1".into() } else { url.replacen("http://", "https://", 1) };
    // shortcut: a test asks DNS alone, as each would open a fetch route of its own; share one key among them if DNS fails often
    let key = o.key(reach).await.map_err(|e| format!("Argo: {e}"))?;
    let mut why = String::new();
    // one lost handshake is no dead server
    for _ in 0..2 {
        let session = match sign_in(o, reach, &key, vec![record.clone()]).await {
            Ok(session) => Arc::new(session),
            Err(e) => {
                why = e;
                continue;
            }
        };
        let mut answers = Vec::new();
        for _ in 0..3 {
            match session.ask(&url).await {
                Ok(delay) => answers.push(delay),
                Err(e) => why = session.hidden(&e),
            }
        }
        // nothing waits for the goodbye
        tokio::spawn(async move { session.say("disconnect", Duration::from_secs(3)).await });
        if answers.len() >= 2 {
            answers.sort();
            return Ok(answers[answers.len() / 2]);
        }
    }
    Err(format!("Argo: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use btls::ec::{EcGroup, EcKey};
    use btls::nid::Nid;
    use btls::pkey::Private;

    fn signer() -> (EcKey<Private>, String) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = EcKey::generate(&group).unwrap();
        let public = STANDARD_NO_PAD.encode(key.public_key_to_der().unwrap());
        (key, public)
    }

    fn sign(key: &EcKey<Private>, message: &str) -> Vec<u8> {
        let hash = digest::digest(&digest::SHA256, message.as_bytes());
        btls::ecdsa::EcdsaSig::sign(hash.as_ref(), key).unwrap().to_der().unwrap()
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(data).unwrap();
        z.finish().unwrap()
    }

    fn options(network: &str) -> Options {
        Options::from_settings(&serde_json::json!({"argo": {"network": network, "domain": "my.test", "bridge": ""}, "region": "ir", "tls-fingerprint": "hellochrome_155"})).unwrap()
    }

    #[test]
    fn argos_own_keys_read() {
        for key in [BRIDGE_KEY, CONFIG_KEYS[0].1, CONFIG_KEYS[1].1, CONFIG_KEYS[2].1] {
            assert_eq!(verify(key, b"", b"").unwrap_err(), "the signature does not verify");
        }
        // the request fits OAEP's 190 bytes
        Auth::new(true, AUTH_KEY).unwrap();
    }

    /// hiddify-core argo_test.go's vector, of an implementation apart from both
    #[test]
    fn keys_derive_as_the_cores() {
        let a = Auth::derive(&[1; 32], &[2; 32], "hdr".into(), AUTH_KEY).unwrap();
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&a.key), "3227ce10197c78d0f570bf461672e64a5d02f433f4359cc03c2e6a3277f5233d");
        assert_eq!(hex(&a.iv), "a87789ca7884cb6da8bd6b56");
        assert_eq!(hex(a.aad.as_ref()), "8e47b4fc7f1c60a6e0f2bccc9209c81442cccfc12c9501ed6b571e0d2acf4c96");
    }

    #[test]
    fn a_bridge_is_read_only_signed() {
        let (key, public) = signer();
        let payload = base64::engine::general_purpose::STANDARD.encode(r#"{"protocol":"A","server":"bridge.test","port":443}"#);
        let block = |signed: &str, version: i32| {
            let envelope = serde_json::json!({"version": version, "payload": payload, "signature": base64::engine::general_purpose::STANDARD.encode(sign(&key, signed))});
            format!("-----BEGIN ARGO VPN BRIDGE BLOCK-----\n{}\n-----END ARGO VPN BRIDGE BLOCK-----", base64::engine::general_purpose::STANDARD.encode(deflate(envelope.to_string().as_bytes())))
        };
        let mut c = parse_bridge(&block(&payload, 1), r#"{"headers":{"Host":"front.test"}}"#, &public).unwrap();
        c.prepare(true).unwrap();
        assert_eq!((c.server.as_str(), c.host.as_str(), c.grpc), ("bridge.test", "front.test", true));
        assert!(parse_bridge(&block("other", 1), "", &public).is_err(), "a forged bridge");
        assert!(parse_bridge(&block(&payload, 2), "", &public).is_err(), "version 2");
        assert!(parse_bridge("", "", &public).is_err());
    }

    #[tokio::test]
    async fn falcon_manual_ip_skips_lookup_and_keeps_domain() {
        let mut remote = Remote::default();
        remote.parameters.insert("falcon_template".into(), r#"{"falconVersion":1,"port":8443,"headers":{"Host":"AUTO"}}"#.into());
        let settings = |network: &str, ip: &str| Options::from_settings(&serde_json::json!({
            "argo": {"network": network, "domain": "falcon.test", "ip": ip}
        }));
        let o = settings("falcon", " 192.0.2.7 ").unwrap();
        let mut server = o.servers(&remote).unwrap().remove(0);
        server.prepare(false).unwrap();
        assert_eq!((&*server.server, &*server.host), ("falcon.test", "falcon.test"));
        // no socket for DNS: an address that is set needs none
        let ways = crate::dns::Ways {
            udp: Arc::new(|_| Err(std::io::Error::other("DNS called"))),
            tcp: Arc::new(|addr| Box::pin(async move {
                assert_eq!(addr, "192.0.2.7:8443".parse::<SocketAddr>().unwrap());
                Err(std::io::Error::other("stop before TLS"))
            })),
        };
        let reach = Reach::over(&Value::Null, ways).unwrap();
        assert!(probe(&o, &reach, &None, &server).await.unwrap_err().contains("stop before TLS"));
        let auto = settings("falcon", " ").unwrap();
        assert!(probe(&auto, &reach, &None, &auto.servers(&remote).unwrap()[0]).await.unwrap_err().contains("DNS called"));
        for bad in ["example.com", "::1", "192.0.2.7:443"] {
            assert!(settings("falcon", bad).is_err() && settings("public", bad).is_err());
        }
        // the spoof's address in its place, on every network; its own is not even read
        let spoofed = |on: bool, ticked: bool, ip: &str| Options::from_settings(&serde_json::json!({
            "spoof": {"enabled": on, "domain": "let.through", "ip": ip}, "argo": {"network": "falcon", "domain": "falcon.test", "ip": if on && ticked { "nonsense" } else { "192.0.2.7" }, "spoof": ticked}
        })).unwrap();
        for (on, ticked, ip, goes) in [(true, true, "192.0.2.9", Some("192.0.2.9")), (true, true, "", None), (true, false, "192.0.2.9", Some("192.0.2.7")), (false, true, "192.0.2.9", Some("192.0.2.7"))] {
            let o = spoofed(on, ticked, ip);
            assert_eq!((o.tricks.spoof.is_some(), o.servers(&remote).unwrap()[0].ip), (on && ticked, goes.map(|ip| ip.parse().unwrap())));
        }
    }

    #[tokio::test]
    async fn ech_alone_or_with_a_trick() {
        use crate::fragment::Hello as Cut;
        let settings = |fingerprint: &str, with: &str, spoof: bool| serde_json::json!({
            "tls-fingerprint": fingerprint, "spoof": {"enabled": spoof, "domain": "let.through"}, "argo": {"network": "public"},
            "tls-tricks": {"enable-ech": true, "ech-with": with, "fragment-size": "1-3"},
        });
        let cut = |o: &Options| (o.ech, o.tricks.hello != Cut::Off, o.tricks.spoof.is_some());
        for (with, wanted) in [("", (true, false, false)), ("fragment", (true, true, false)), ("spoof", (true, false, true))] {
            assert_eq!(cut(&Options::from_settings(&settings("hellochrome_120", with, true)).unwrap()), wanted, "{with}");
        }
        assert!(Options::from_settings(&settings("", "spoof", false)).unwrap_err().contains("Settings > Spoof"));
        assert!(Options::from_settings(&settings("hellofirefox_105", "", false)).unwrap_err().contains("the fingerprint firefox 105 has none"));
        // off, nothing of it counts
        let mut off = settings("hellofirefox_105", "fragment", false);
        off["tls-tricks"]["enable-ech"] = false.into();
        assert_eq!(cut(&Options::from_settings(&off).unwrap()), (false, false, false));
        // DNS that does not answer, and then a route that is off: both are said
        let ways = crate::dns::Ways { udp: Arc::new(|_| Err(std::io::Error::other("no DNS here"))), tcp: crate::mhr::plain_dial() };
        let mut s = settings("", "", false);
        s["argo"]["fetch"]["mode"] = "nowhere".into();
        let o = Options::from_settings(&s).unwrap();
        let why = o.key_or_fetched(&Reach::over(&s, ways).unwrap(), Path::new("")).await.err().unwrap();
        assert!(why.starts_with("ECH: DNS did not give its key: ") && why.contains("no DNS here") && why.ends_with("the fetch route nowhere"), "{why}");
    }

    #[test]
    fn falcon_takes_the_users_domain() {
        let mut c = falcon(" my.test ", r#"{"falconVersion":1,"port":443,"headers":{"Host":"AUTO"}}"#).unwrap();
        c.prepare(false).unwrap();
        assert_eq!((c.host.as_str(), c.url().as_str(), c.user_agent().as_str()), ("my.test", "https://my.test/", USER_AGENT));
        assert_eq!(c.hidden("my.test: refused"), "server: refused");
        assert!(falcon("my.test", r#"{"falconVersion":2,"port":443}"#).is_err());
        let none = serde_json::json!({"argo": {"network": "falcon"}});
        assert_eq!(Options::from_settings(&none).unwrap_err(), "Argo: set your domain in Settings > Argo");
    }

    #[test]
    fn the_list_is_read_only_signed() {
        let (key, public) = signer();
        let servers = |s: &str| format!(r#"{{"parameters":{{{s}"server_9":"{{\"profile\":\"global\",\"server\":\"g.test\",\"port\":443}}","x":"1"}}}}"#);
        let ir = |n: u8, name: &str| format!(r#""server_{n}":"{{\"profile\":\"ir\",\"server\":\"{name}\",\"port\":443}}","#);
        let data: Vec<u8> = deflate(servers(&[ir(1, "b.test"), ir(2, "a.test"), ir(3, "c.test")].concat()).as_bytes()).iter().rev().map(|b| !b).collect();
        let head = format!("v1.test.7.1700000000.{}", base64::engine::general_purpose::STANDARD.encode(data));
        let body = format!("{head}.{}\n", URL_SAFE_NO_PAD.encode(sign(&key, &head)));
        let keys = [("test", public.as_str())];
        let r = Remote::signed(&body, &keys).unwrap();
        let names = |v: Vec<Conn>| v.into_iter().map(|c| c.server).collect::<Vec<_>>();
        assert_eq!((r.serial, names(r.servers("ir")), names(r.servers("other"))), (7, vec!["a.test".into(), "b.test".into(), "c.test".into()], vec!["g.test".to_string()]));
        assert!(Remote::signed(&body.replacen(".7.", ".8.", 1), &keys).is_err(), "an altered list");
        assert!(Remote::parse(&body).is_err(), "a key not Argo's");
        // the preferred first, in their order; a picked one alone; one picked that is gone, none
        let mut o = options("public");
        o.preferred = vec!["c.test".into(), "a.test".into()];
        assert_eq!(names(o.servers(&r).unwrap()), ["c.test", "a.test", "b.test"]);
        o.server = "b.test".into();
        assert_eq!(names(o.servers(&r).unwrap()), ["b.test"]);
        o.server = "gone.test".into();
        assert_eq!(o.servers(&r).unwrap().len(), 3);
    }

    /// A server written from the app's side of the protocol, over TLS: the sign-in in the tunnel's own
    /// ALPN, both protocols, and what its answer leaves in the record.
    #[tokio::test]
    async fn signs_in_over_either_protocol() {
        use btls::rsa::{Padding, Rsa};
        let rsa = Rsa::generate(2048).unwrap();
        let auth_key = STANDARD_NO_PAD.encode(rsa.public_key_to_der().unwrap());
        let open = move |header: &str, auth_key: &str| -> (Value, Auth) {
            let mut blob = Vec::new();
            flate2::read::GzDecoder::new(&STANDARD_NO_PAD.decode(header).unwrap()[..]).read_to_end(&mut blob).unwrap();
            assert!((257..=288).contains(&blob.len()), "1 to 32 bytes after it");
            let mut block = vec![0u8; 256];
            rsa.private_decrypt(&blob[..256], &mut block, Padding::NONE).unwrap();
            // OAEP undone by hand: the seed, then the data after its 01
            let mgf = |seed: &[u8], n: usize| (0..n.div_ceil(32) as u32).flat_map(|i| digest::digest(&digest::SHA256, &[seed, &i.to_be_bytes()].concat()).as_ref().to_vec()).take(n).collect::<Vec<u8>>();
            let (seed, db) = block[1..].split_at(32);
            let seed: Vec<u8> = seed.iter().zip(mgf(db, 32)).map(|(a, b)| a ^ b).collect();
            let db: Vec<u8> = db.iter().zip(mgf(&seed, db.len())).map(|(a, b)| a ^ b).collect();
            assert_eq!(db[..32], *digest::digest(&digest::SHA256, b"").as_ref(), "OAEP with SHA-256, no label");
            let at = 32 + db[32..].iter().position(|b| *b == 1).unwrap() + 1;
            let q: Value = serde_json::from_slice(&db[at..]).unwrap();
            let b = |k: &str| STANDARD_NO_PAD.decode(q[k].as_str().unwrap()).unwrap();
            let auth = Auth::derive(&b("salt"), &b("secret"), header.into(), auth_key).unwrap();
            (q, auth)
        };
        let open = Arc::new(open);
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let identity = crate::tls::Identity::self_signed(&EcKey::generate(&group).unwrap().private_key_to_der().unwrap()).unwrap();
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).unwrap();
        acceptor.set_private_key(&identity.key).unwrap();
        acceptor.set_certificate(&identity.cert).unwrap();
        acceptor.set_alpn_select_callback(|_, offered| btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", offered).ok_or(btls::ssl::AlpnError::NOACK));
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_key = auth_key.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                Pin::new(&mut tls).accept().await.unwrap();
                let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
                let (open, key) = (open.clone(), server_key.clone());
                let service = hyper::service::service_fn(move |r: http::Request<hyper::body::Incoming>| {
                    let (q, auth) = open(r.headers()["authorization"].to_str().unwrap(), &key);
                    let protocol = if r.version() == http::Version::HTTP_2 { "B" } else { "A" };
                    assert_eq!((q["request"].as_str(), q["protocol"].as_str(), q["version"].as_i64()), (Some("auth"), Some(protocol), Some(3)));
                    assert_eq!(r.headers()["user-agent"], USER_AGENT);
                    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &auth.key).unwrap());
                    let mut answer = br#"{"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","token":"tok","wsPath":"/w","grpcServiceName":"svc","headers":{"Host":"front.test","X":"1"}}"#.to_vec();
                    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(auth.iv), aead::Aad::from(auth.aad.as_ref()), &mut answer).unwrap();
                    let body = http_body_util::Full::new(bytes::Bytes::from(base64::engine::general_purpose::STANDARD.encode(answer)));
                    async move { Ok::<_, std::convert::Infallible>(http::Response::new(body)) }
                });
                let io = hyper_util::rt::TokioIo::new(tls);
                if h2 {
                    tokio::spawn(hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new()).serve_connection(io, service));
                } else {
                    tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(io, service));
                }
            }
        });
        let reach = Reach::over(&Value::Null, crate::dns::Ways::plain()).unwrap();
        for grpc in [false, true] {
            let mut conn = Conn { server: "localhost".into(), port, ip: Some("127.0.0.1".parse().unwrap()), ..Default::default() };
            conn.prepare(grpc).unwrap();
            authenticate(&options("public"), &reach, &None, &mut conn, &auth_key, true).await.unwrap();
            assert_eq!((conn.token.as_str(), conn.host.as_str(), header(&conn.headers, "X")), ("tok", "localhost", "1"));
            let session = Session::new(&options("public"), &reach, &None, conn).unwrap();
            let wanted = if grpc {
                Transport::Grpc { service: "svc".into() }
            } else {
                Transport::WebSocket { path: "/w".into(), host: "front.test".into(), headers: vec![("Host".into(), "front.test".into()), ("X".into(), "1".into())], early: None }
            };
            assert_eq!(session.way.transport, wanted);
        }
        assert_eq!((accepted(b"odd"), accepted(b"even")), (Ok(()), Err(Refused::Session)));
    }

    #[tokio::test]
    async fn the_first_answer_wins_and_the_first_error_shows() {
        let ask = |ms: i64| async move {
            tokio::time::sleep(Duration::from_millis(ms.unsigned_abs())).await;
            if ms > 0 { Ok(ms) } else { Err(format!("{ms}")) }
        };
        assert_eq!(first(vec![200, -1, 20], 3, ask).await, Ok(20));
        assert_eq!(first(vec![-20, -1], 2, ask).await, Err::<i64, _>("-1".into()));
    }

    /// The real thing, as the core's TestArgoLive, over WebSocket and gRPC: the list got, a public server
    /// signed in to, requests and the session's messages through the tunnel. Needs the internet:
    /// `cargo test -p jiyu-net argo_live -- --ignored --nocapture` (REGION, FETCH: a fetch route's mode;
    /// SETTINGS: more of the core's settings, as JSON).
    /// Through a VPN that runs; with PAST_TUNNEL=1 past it, as a connect goes (a kill switch that is on
    /// lets only the app and the service out)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn argo_live() {
        let var = |k: &str, or: &str| std::env::var(k).unwrap_or(or.into());
        let reach = |s: &Value| Reach::over(s, if std::env::var_os("PAST_TUNNEL").is_some() { past_tunnel() } else { crate::dns::Ways::plain() }).unwrap();
        let dir = std::env::temp_dir().join(format!("jiyu-argo-{}", std::process::id()));
        let files = Files { list: dir.join("argo_server_list"), warp: dir.join("warp.json") };
        for protocol in ["A", "B"] {
            let s = serde_json::json!({"argo": {"network": "public", "protocol": protocol, "fetch": {"mode": var("FETCH", "")}}, "region": var("REGION", "ir"), "tls-fingerprint": "hellochrome_155"});
            let mut s = s;
            for (k, v) in serde_json::from_str::<Value>(&var("SETTINGS", "{}")).unwrap().as_object().unwrap() {
                s[k] = v.clone();
            }
            // the Spoof page's values: the ttl mode, which needs no root
            if let Ok(spoof) = std::env::var("SPOOF") {
                (s["spoof"], s["argo"]["spoof"]) = (serde_json::from_str(&spoof).unwrap(), true.into());
                let (ttl, says) = crate::spoof::test(&s, &reach(&s)).await.unwrap();
                println!("{protocol}: {says}");
                s["spoof"]["ttl"] = ttl.to_string().into();
            }
            let o = Options::from_settings(&s).unwrap();
            let reach = reach(&s);
            let start = Instant::now();
            let session = connect(&o, &reach, &files).await.unwrap_or_else(|e| panic!("{protocol}: {e}"));
            println!("{protocol}: signed in after {} ms", start.elapsed().as_millis());
            for _ in 0..3 {
                println!("{protocol}: a request in {:?}", session.ask("https://1.1.1.1").await.map(|d| d.as_millis()));
            }
            println!("{protocol}: by name in {:?}", session.ask("https://www.google.com/generate_204").await.map(|d| d.as_millis()));
            // DNS over the tunnel's UDP
            let (client, way) = session.tunnel();
            let dns = async {
                let (mut send, mut receive) = client.open(way, &Target::Ip("1.1.1.1:53".parse().unwrap()), true).await?;
                send.send(&crate::ech::query("example.com", 1, 7)).await?;
                receive.receive().await.map(<[u8]>::len)
            };
            println!("{protocol}: DNS over UDP: {:?}", tokio::time::timeout(Duration::from_secs(10), dns).await);
            println!("{protocol}: keepalive {:?}, disconnect {:?}", session.say("keepalive", Duration::from_secs(20)).await, session.say("disconnect", Duration::from_secs(20)).await);
        }
        // a server of the list tested, as the app's page does
        let remote = Remote::parse(&std::fs::read_to_string(&files.list).unwrap()).unwrap();
        let o = Options::from_settings(&serde_json::json!({"argo": {"network": "public"}, "region": var("REGION", "ir")})).unwrap();
        let reach = Reach::over(&serde_json::json!({"remote-dns-address": "1.1.1.1"}), crate::dns::Ways::plain()).unwrap();
        let servers = remote.servers(&o.region);
        println!("{} servers; tests of three: {:?}", servers.len(), futures_util::future::join_all(servers.iter().take(3).map(|s| delay(&o, &reach, &remote, &s.server, "http://cp.cloudflare.com"))).await);
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
