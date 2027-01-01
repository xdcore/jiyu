//! MHR (MasterHttpRelay, as the core's protocol/hiddify/mhr): web requests relayed by the user's Google
//! Apps Script deployments, reached by domain fronting, so the network sees only HTTPS to a Google front
//! in www.google.com's TLS. The script fetches each request (a batch at once) and answers in JSON. It
//! carries requests, not connections: inbound, serve() ends an app's TLS with a certificate of the
//! install's CA (Authority) and relays each HTTP/1.1 request; the app's own fetches relay directly.

use crate::fragment::Tricks;
use crate::roam::Roaming;
use crate::tls::Hello;
use base64::Engine as _;
use btls::asn1::Asn1Time;
use btls::bn::{BigNum, MsbOption};
use btls::hash::MessageDigest;
use btls::nid::Nid;
use btls::pkey::{PKey, Private};
use btls::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use btls::x509::{X509, X509Builder, X509NameBuilder};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot};

pub mod pieces;

const SCRIPT_HOST: &str = "script.google.com";
/// How long the first request waits for others to share its call: a page's requests come together
const BATCH_WINDOW: Duration = Duration::from_millis(5);
const BATCH_MAX: usize = 40;
/// Script runs at once per deployment, under Apps Script's 30 per account
const IN_FLIGHT_PER_DEPLOYMENT: usize = 16;
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a deployment that failed (its quota, a wrong ID) is left out
const DEPLOYMENT_REST: Duration = Duration::from_secs(600);
const MAX_ANSWER: usize = 64 << 20;
/// The script's payload limit is 50 MB, in base64
pub const MAX_REQUEST_BODY: usize = 32 << 20;
const HANDSHAKE_WAIT: Duration = Duration::from_secs(15);
const IDLE_WAIT: Duration = Duration::from_secs(120);
/// A site's certificate lives under what browsers take (398 days); one made is used this long
const LEAF_LIFETIME: u32 = 90;
const LEAF_REUSE: Duration = Duration::from_secs(80 * 86400);
const MAX_LEAVES: usize = 4096;

/// The front with the scanner off and none given
pub const DEFAULT_FRONT: &str = "216.239.38.120";
/// Fronts that answer on most networks (google.com's anycast addresses), tried first
const SEEDS: [&str; 4] = ["216.239.38.120", "216.239.36.120", "216.239.34.120", "216.239.32.120"];
/// Google's front ranges, those www.google.com resolves into
const RANGES: [&str; 11] = [
    "216.239.32.0/19", "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19", "66.102.0.0/20",
    "108.177.0.0/17", "173.194.0.0/16", "209.85.128.0/17",
];

/// Request headers not sent on: the connection's, or the exit's own. Accept-Encoding goes too: the
/// exit decodes what it gets, so the body comes back plain.
const HOP: [&str; 12] =
    ["connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding"];
/// Answer headers written here or misleading: the body is decoded, and Alt-Svc would send the browser
/// to HTTP/3, which no relay carries.
const ANSWER_SKIP: [&str; 8] = ["connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding", "alt-svc", "trailer", "upgrade"];

/// How TCP to a front is made: the service marks its own past its tunnel.
pub type Dial = Arc<dyn Fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<Roaming>> + Send>> + Send + Sync>;

/// TCP as it is, 5 s to connect.
pub fn plain_dial() -> Dial {
    Arc::new(|to| {
        Box::pin(async move {
            let tcp = tokio::time::timeout(Duration::from_secs(5), crate::congestion::connect(to)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer"))??;
            let _ = tcp.set_nodelay(true);
            Ok(Roaming::out(tcp))
        })
    })
}

/// The front scanner's knobs, over its defaults.
#[derive(Clone, Debug, PartialEq)]
pub struct Scanner {
    pub max_rtt: Duration,
    pub timeout: Duration,
    pub count: usize,
    pub concurrency: usize,
    pub cidrs: Vec<(IpAddr, u8)>,
}

/// Settings > MHR as the core's MHROptions, with the settings' fingerprint and TLS tricks.
#[derive(Clone, Debug)]
pub struct Options {
    pub ids: Vec<String>,
    pub auth_key: String,
    /// the front given; None: the scanner finds one
    pub front: Option<SocketAddr>,
    pub server_names: Vec<String>,
    pub scanner: Scanner,
    pub hello: &'static Hello,
    pub tricks: Tricks,
}

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = text.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, prefix))
}

impl Options {
    /// From the core's settings: their "mhr" block (config/mhr.go MHROptions), fingerprint and TLS
    /// tricks, checked as mhrOutbound checks them.
    pub fn from_settings(s: &Value) -> Result<Options, String> {
        let m = s.get("mhr").unwrap_or(&Value::Null);
        let text = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let list = |k: &str| -> Vec<String> {
            m.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default()
        };
        let ids = list("deployment-ids");
        if ids.is_empty() {
            return Err("MHR: add your Apps Script deployment ID in Settings > MHR".into());
        }
        if let Some(url) = ids.iter().find(|id| id.contains(['/', '?', '#'])) {
            return Err(format!("MHR: paste the deployment ID only, not the URL: {url}"));
        }
        let auth_key = text("auth-key");
        if auth_key.is_empty() {
            return Err("MHR: no key; open Settings > MHR".into());
        }
        let front = match text("front-address").as_str() {
            "" => None,
            f => Some(f.parse::<SocketAddr>().or_else(|_| f.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 443))).map_err(|_| format!("MHR: the front {f} is not an address"))?),
        };
        let mut server_names = list("server-names");
        if server_names.is_empty() {
            server_names.push("www.google.com".into());
        }
        let sc = m.get("scanner").unwrap_or(&Value::Null);
        let num = |k: &str| sc.get(k).and_then(Value::as_u64).filter(|&n| n > 0);
        let scanner = Scanner {
            max_rtt: Duration::from_millis(num("max-rtt").unwrap_or(2000)),
            timeout: Duration::from_millis(num("timeout").unwrap_or(3000)),
            count: num("count").unwrap_or(128) as usize,
            concurrency: num("concurrency").unwrap_or(16) as usize,
            cidrs: sc.get("cidrs").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).filter_map(cidr).collect()).unwrap_or_default(),
        };
        let hello = crate::tls::hello(s.get("tls-fingerprint").and_then(Value::as_str).unwrap_or(""));
        Ok(Options { ids, auth_key, front, server_names, scanner, hello, tricks: Tricks::from_settings(s, false)? })
    }
}

/// Whether the profile the settings name is MHR with no server of the user's own behind it (`pieces`): web requests alone.
pub fn web_alone(s: &Value) -> bool {
    s["builtin-profile"] == "mhr" && s["mhr"]["server"].as_str().is_none_or(|line| line.trim().is_empty())
}

/// One request for the script (Code.gs): method, URL, headers, body, its type.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub content_type: String,
}

impl Request {
    /// As Code.gs reads it; the exit never follows redirects (the app does).
    fn to_json(&self) -> Value {
        let mut v = json!({"m": self.method, "u": self.url, "r": false});
        if !self.headers.is_empty() {
            let mut h = serde_json::Map::new();
            for (name, value) in &self.headers {
                match h.get_mut(name) {
                    Some(Value::String(v)) => *v = format!("{v}, {value}"),
                    _ => drop(h.insert(name.clone(), json!(value))),
                }
            }
            v["h"] = Value::Object(h);
        }
        if !self.body.is_empty() {
            v["b"] = json!(base64::engine::general_purpose::STANDARD.encode(&self.body));
            if !self.content_type.is_empty() {
                v["ct"] = json!(self.content_type);
            }
        }
        v
    }
}

/// The script's answer to one request: status, headers (a list's values each), body.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn scalar(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

fn answer_of(v: &Value) -> Result<Answer, String> {
    if let Some(e) = v.get("e").filter(|e| !e.is_null()) {
        return Err(format!("MHR exit: {}", scalar(e)));
    }
    let mut headers = Vec::new();
    for (name, value) in v.get("h").and_then(Value::as_object).into_iter().flatten() {
        match value {
            Value::Array(items) => headers.extend(items.iter().map(|i| (name.clone(), scalar(i)))),
            Value::Null => {}
            other => headers.push((name.clone(), scalar(other))),
        }
    }
    let body = base64::engine::general_purpose::STANDARD.decode(v.get("b").and_then(Value::as_str).unwrap_or("")).map_err(|_| "MHR: the body is not base64".to_string())?;
    Ok(Answer { status: v.get("s").and_then(Value::as_u64).unwrap_or(0) as u16, headers, body })
}

fn snippet(content: &[u8]) -> String {
    let text = String::from_utf8_lossy(content).split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() > 160 { format!("{}…", text.chars().take(160).collect::<String>()) } else { text }
}

const UNAUTHORIZED: &str = "the script refused the key: AUTH_KEY in Code.gs and the key in the app differ";

/// The script's JSON for `expected` requests: each one's answer or error. Apps Script answers its own
/// errors (a wrong ID, a quota used up, a script that does not run) with an HTML page.
fn parse_answer(content: &[u8], expected: usize) -> Result<Vec<Result<Answer, String>>, String> {
    let trimmed = content.trim_ascii();
    if trimmed.first() != Some(&b'{') {
        return Err(format!("the script did not answer JSON: {}", snippet(trimmed)));
    }
    let v: Value = serde_json::from_slice(trimmed).map_err(|e| format!("read the script's JSON: {e}"))?;
    if v.get("e").and_then(Value::as_str) == Some("unauthorized") {
        return Err(UNAUTHORIZED.into());
    }
    if expected == 1 {
        return Ok(vec![answer_of(&v)]);
    }
    if let Some(e) = v.get("e").filter(|e| !e.is_null()) {
        return Err(format!("the script: {}", scalar(e)));
    }
    let queue = v.get("q").and_then(Value::as_array).cloned().unwrap_or_default();
    if queue.len() != expected {
        return Err(format!("the script answered {} of {expected} requests", queue.len()));
    }
    Ok(queue.iter().map(answer_of).collect())
}

/// Why a call failed: the front (the scanner looks again, another deployment would fail the same) or
/// the deployment (another one is tried, this one rests).
enum Failure {
    Front(String),
    Deployment(String),
}

struct Call {
    request: Request,
    done: oneshot::Sender<Result<Answer, String>>,
}

struct Deployment {
    id: String,
    rests_until: Mutex<Option<Instant>>,
}

type H2 = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

/// The relay: the requests, batched, to the deployments through the Google front.
pub struct Relay {
    options: Options,
    dial: Dial,
    /// the front in use, the scanner's (None until it finds one)
    current: tokio::sync::Mutex<Option<SocketAddr>>,
    h2: tokio::sync::Mutex<Option<H2>>,
    names: AtomicUsize,
    deployments: Vec<Deployment>,
    next: AtomicUsize,
    queue: mpsc::UnboundedSender<Call>,
}

impl Relay {
    pub fn new(options: Options, dial: Dial) -> Arc<Relay> {
        let (queue, calls) = mpsc::unbounded_channel();
        let slots = Arc::new(Semaphore::new(IN_FLIGHT_PER_DEPLOYMENT * options.ids.len()));
        let deployments = options.ids.iter().map(|id| Deployment { id: id.clone(), rests_until: Mutex::new(None) }).collect();
        let relay = Arc::new(Relay {
            options,
            dial,
            current: Default::default(),
            h2: Default::default(),
            names: AtomicUsize::new(0),
            deployments,
            next: AtomicUsize::new(0),
            queue,
        });
        tokio::spawn(batches(Arc::downgrade(&relay), calls, slots));
        relay
    }

    /// Relays one request and waits for its answer.
    pub async fn fetch(&self, request: Request) -> Result<Answer, String> {
        let (done, answer) = oneshot::channel();
        self.queue.send(Call { request, done }).map_err(|_| "MHR: closed".to_string())?;
        answer.await.map_err(|_| "MHR: closed".to_string())?
    }

    /// The same in a run of its own: the script answers all of a run's requests at once, so one that waits holds up the others.
    async fn alone(&self, request: Request) -> Result<Answer, String> {
        let (done, answer) = oneshot::channel();
        self.send(vec![Call { request, done }]).await;
        answer.await.map_err(|_| "MHR: closed".to_string())?
    }

    /// The front in use: the one given, or the scanner's.
    pub async fn front(&self) -> Result<SocketAddr, String> {
        if let Some(front) = self.options.front {
            return Ok(front);
        }
        // held through a scan: the calls waiting share its result
        let mut current = self.current.lock().await;
        if let Some(front) = *current {
            return Ok(front);
        }
        let found = scan(&self.options, &self.dial).await?;
        *current = Some(found);
        Ok(found)
    }

    async fn front_failed(&self) {
        *self.current.lock().await = None;
        *self.h2.lock().await = None;
    }

    fn server_name(&self) -> &str {
        &self.options.server_names[self.names.fetch_add(1, Ordering::Relaxed) % self.options.server_names.len()]
    }

    /// TCP and TLS to the front as a Google name, its certificate checked; `http1`: offering only HTTP/1.1.
    async fn connect(&self, http1: bool) -> Result<crate::tls::TlsStream<crate::fragment::Masked<crate::spoof::Spoofed<Roaming>>>, Failure> {
        let front = self.front().await.map_err(Failure::Front)?;
        let name = self.server_name().to_string();
        let tls = crate::spoof::again(|| async {
            let io = self.options.tricks.begin((self.dial)(front).await?, self.options.hello).await?;
            if http1 { crate::tls::connect_http1(io, &name, self.options.hello).await } else { crate::tls::connect(io, &name, self.options.hello).await }
        });
        tls.await.map_err(|e| Failure::Front(format!("TLS with the Google front {front} as {name}: {e}")))
    }

    async fn h2(&self) -> Result<H2, Failure> {
        let mut h2 = self.h2.lock().await;
        if let Some(sender) = h2.as_ref().filter(|s| !s.is_closed()) {
            return Ok(sender.clone());
        }
        let tls = self.connect(false).await?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err(Failure::Front("the Google front did not take HTTP/2".into()));
        }
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(15))
            .timer(hyper_util::rt::TokioTimer::new())
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| Failure::Front(format!("HTTP/2 with the Google front: {e}")))?;
        tokio::spawn(conn);
        *h2 = Some(sender.clone());
        Ok(sender)
    }

    /// One request to the front: its status, Location and body.
    async fn once(&self, http1: bool, method: &str, url: &http::Uri, body: Option<Vec<u8>>) -> Result<(u16, Option<String>, Vec<u8>), Failure> {
        let mut request = http::Request::builder().method(method);
        if let Some(body) = &body {
            request = request.header(http::header::CONTENT_TYPE, "application/json").header(http::header::CONTENT_LENGTH, body.len());
        }
        let response = if http1 {
            let tls = self.connect(true).await?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(|e| Failure::Deployment(format!("HTTP/1.1: {e}")))?;
            tokio::spawn(conn);
            let authority = url.authority().map_or(SCRIPT_HOST, |a| a.as_str());
            let request = request
                .uri(url.path_and_query().map_or("/", |p| p.as_str()))
                .header(http::header::HOST, authority)
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .map_err(|e| Failure::Deployment(e.to_string()))?;
            sender.send_request(request).await.map_err(|e| Failure::Deployment(format!("HTTP/1.1: {e}")))?
        } else {
            let mut sender = self.h2().await?;
            let request = request.uri(url.clone()).body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| Failure::Deployment(e.to_string()))?;
            match sender.send_request(request).await {
                Ok(response) => response,
                Err(e) => {
                    *self.h2.lock().await = None;
                    return Err(Failure::Deployment(format!("HTTP/2: {e}")));
                }
            }
        };
        let status = response.status().as_u16();
        let location = response.headers().get(http::header::LOCATION).and_then(|l| l.to_str().ok()).map(str::to_string);
        let content = Limited::new(response.into_body(), MAX_ANSWER).collect().await.map_err(|e| Failure::Deployment(format!("read the script's answer: {e}")))?.to_bytes();
        Ok((status, location, content.to_vec()))
    }

    /// POSTs to the script, following its redirect (to script.googleusercontent.com, through the same
    /// front) as a browser's client does: a 302's next request is a GET.
    async fn post(&self, http1: bool, url: &str, body: Vec<u8>) -> Result<Vec<u8>, Failure> {
        let (mut method, mut url, mut body) = ("POST", url.parse::<http::Uri>().map_err(|e| Failure::Deployment(e.to_string()))?, Some(body));
        for _ in 0..5 {
            let (status, location, content) = self.once(http1, method, &url, body.clone()).await?;
            match (status, location) {
                (301..=303 | 307 | 308, Some(location)) => {
                    if status <= 303 {
                        (method, body) = ("GET", None);
                    }
                    url = match location.parse::<http::Uri>() {
                        Ok(u) if u.scheme().is_some() => u,
                        _ => format!("https://{}{location}", url.authority().map_or(SCRIPT_HOST, |a| a.as_str())).parse().map_err(|_| Failure::Deployment(format!("a redirect to {location}")))?,
                    };
                }
                // Google may refuse the redirect's other name on a connection opened as www.google.com
                (421, _) => return Err(Failure::Deployment("421 Misdirected Request".into())),
                _ => return Ok(content),
            }
        }
        Err(Failure::Deployment("too many redirects".into()))
    }

    /// Runs deployment `id` once with the batch: one request alone, several in a list ("q").
    async fn call(&self, id: &str, batch: &[Call]) -> Result<Vec<Result<Answer, String>>, Failure> {
        let body = if let [only] = batch {
            let mut v = only.request.to_json();
            v["k"] = json!(self.options.auth_key);
            v
        } else {
            json!({"k": self.options.auth_key, "q": batch.iter().map(|c| c.request.to_json()).collect::<Vec<_>>()})
        };
        let body = body.to_string().into_bytes();
        let url = format!("https://{SCRIPT_HOST}/macros/s/{id}/exec");
        let run = async {
            match self.post(false, &url, body.clone()).await {
                Err(Failure::Deployment(_)) => self.post(true, &url, body).await,
                r => r,
            }
        };
        let content = tokio::time::timeout(CALL_TIMEOUT, run).await.map_err(|_| Failure::Deployment("the script did not answer in 60 s".into()))??;
        parse_answer(&content, batch.len()).map_err(Failure::Deployment)
    }

    /// The next deployment not resting nor tried; a resting one when all rest (a quota comes back at its
    /// own time).
    fn pick(&self, tried: &[bool]) -> Option<usize> {
        let now = Instant::now();
        let mut resting = None;
        for _ in 0..self.deployments.len() {
            let i = self.next.fetch_add(1, Ordering::Relaxed) % self.deployments.len();
            if tried[i] {
                continue;
            }
            if self.deployments[i].rests_until.lock().unwrap().is_none_or(|t| now >= t) {
                return Some(i);
            }
            resting.get_or_insert(i);
        }
        resting
    }

    /// Calls a deployment with the batch, another when that one fails.
    async fn send(&self, batch: Vec<Call>) {
        let mut tried = vec![false; self.deployments.len()];
        let mut first = None;
        while let Some(i) = self.pick(&tried) {
            tried[i] = true;
            match self.call(&self.deployments[i].id, &batch).await {
                Ok(answers) => {
                    for (call, answer) in batch.into_iter().zip(answers) {
                        let _ = call.done.send(answer);
                    }
                    return;
                }
                Err(Failure::Front(e)) => {
                    first.get_or_insert(e);
                    self.front_failed().await;
                    break;
                }
                Err(Failure::Deployment(e)) => {
                    first.get_or_insert(e);
                    *self.deployments[i].rests_until.lock().unwrap() = Some(Instant::now() + DEPLOYMENT_REST);
                }
            }
        }
        let e = first.unwrap_or_else(|| "no deployment to call".into());
        for call in batch {
            let _ = call.done.send(Err(format!("MHR: {e}")));
        }
    }
}

/// Gathers the requests that come within BATCH_WINDOW of the first into one call.
async fn batches(relay: Weak<Relay>, mut calls: mpsc::UnboundedReceiver<Call>, slots: Arc<Semaphore>) {
    while let Some(first) = calls.recv().await {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + BATCH_WINDOW;
        while batch.len() < BATCH_MAX {
            match tokio::time::timeout_at(deadline, calls.recv()).await {
                Ok(Some(call)) => batch.push(call),
                _ => break,
            }
        }
        let Ok(slot) = slots.clone().acquire_owned().await else { return };
        let Some(relay) = relay.upgrade() else { return };
        tokio::spawn(async move {
            relay.send(batch).await;
            drop(slot);
        });
    }
}

fn random_u128() -> u128 {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    u128::from_le_bytes(b)
}

/// An address drawn from a range.
fn random_in((ip, prefix): (IpAddr, u8)) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let host = if prefix >= 32 { 0 } else { (random_u128() as u32) >> prefix };
            IpAddr::V4((u32::from(v4) & !(u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)) | host).into())
        }
        IpAddr::V6(v6) => {
            let host = if prefix >= 128 { 0 } else { random_u128() >> prefix };
            IpAddr::V6((u128::from(v6) & !(u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)) | host).into())
        }
    }
}

/// A probe as the relay connects: TLS as the first server name, Google's certificate checked, HTTP/2 taken.
async fn probe(options: &Options, dial: &Dial, to: SocketAddr) -> Result<Duration, String> {
    let start = Instant::now();
    let shake = async {
        let tcp = dial(to).await.map_err(|e| e.to_string())?;
        let tls = crate::tls::connect(options.tricks.wrap(tcp), &options.server_names[0], options.hello).await.map_err(|e| e.to_string())?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err("no HTTP/2".to_string());
        }
        Ok(())
    };
    tokio::time::timeout(options.scanner.timeout, shake).await.map_err(|_| "no answer".to_string())??;
    Ok(start.elapsed())
}

/// Finds a Google front that answers here: the seeds first, then addresses drawn from the ranges
/// (the settings', else Google's), `concurrency` at once; the first under max RTT is taken.
// shortcut: no per-network memory of fronts or deep search, as the core's edgescan has; add them if a
// fresh scan at each start turns out slow
pub async fn scan(options: &Options, dial: &Dial) -> Result<SocketAddr, String> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let ranges: Vec<(IpAddr, u8)> = if options.scanner.cidrs.is_empty() { RANGES.iter().filter_map(|r| cidr(r)).collect() } else { options.scanner.cidrs.clone() };
    let port = 443;
    let seeds = if options.scanner.cidrs.is_empty() { SEEDS.iter().filter_map(|s| s.parse().ok()).collect() } else { Vec::new() };
    let drawn = (0..options.scanner.count.saturating_sub(seeds.len())).map(|i| random_in(ranges[i % ranges.len()]));
    let mut candidates = seeds.into_iter().chain(drawn).map(|ip| SocketAddr::new(ip, port));
    let mut probes = FuturesUnordered::new();
    loop {
        while probes.len() < options.scanner.concurrency.max(1) {
            let Some(to) = candidates.next() else { break };
            probes.push(async move { (to, probe(options, dial, to).await) });
        }
        match probes.next().await {
            Some((to, Ok(rtt))) if rtt <= options.scanner.max_rtt => return Ok(to),
            Some(_) => {}
            None => return Err("no Google front answered; set one in Settings > MHR".into()),
        }
    }
}

/// The CA the apps trust, which signs a certificate for each site an app opens through MHR: the relay
/// carries requests, not TLS, so their TLS ends here.
pub struct Authority {
    cert: X509,
    key: PKey<Private>,
    /// one key for every site's certificate: making one is the slow part
    leaf_key: PKey<Private>,
    leaves: Mutex<HashMap<String, (X509, Instant)>>,
}

fn e(e: impl std::fmt::Display) -> String {
    format!("MHR: {e}")
}

fn ec_key() -> Result<PKey<Private>, String> {
    let group = btls::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(e)?;
    PKey::from_ec_key(btls::ec::EcKey::generate(&group).map_err(e)?).map_err(e)
}

fn serial() -> Result<btls::asn1::Asn1Integer, String> {
    let mut n = BigNum::new().map_err(e)?;
    n.rand(127, MsbOption::MAYBE_ZERO, false).map_err(e)?;
    n.to_asn1_integer().map_err(e)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Writes `content` to `path` through a new file renamed over it, with `mode`; on Windows as its folder lets others read it.
fn write_new(path: &Path, content: &[u8], #[cfg_attr(windows, allow(unused_variables))] mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let temporary = dir.join(format!(".mhr-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    let mut f = options.write(true).create(true).truncate(true).open(&temporary)?;
    io::Write::write_all(&mut f, content)?;
    f.sync_all()?;
    std::fs::rename(&temporary, path)
}

impl Authority {
    /// The CA at these paths, made first when either file is missing (as the core's ensureMHRAuthority):
    /// a P-256 key, ten years, for this device only.
    pub fn ensure(certificate: &Path, key: &Path) -> Result<Authority, String> {
        if !(certificate.exists() && key.exists()) {
            let k = ec_key()?;
            let mut suffix = [0u8; 4];
            let _ = getrandom::fill(&mut suffix);
            let mut name = X509NameBuilder::new().map_err(e)?;
            name.append_entry_by_nid(Nid::COMMONNAME, &format!("Jiyu MHR CA {}", suffix.iter().map(|b| format!("{b:02x}")).collect::<String>())).map_err(e)?;
            name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "Jiyu MHR (this device only)").map_err(e)?;
            let name = name.build();
            let mut b = X509Builder::new().map_err(e)?;
            b.set_version(2).map_err(e)?;
            let number = serial()?;
            b.set_serial_number(&number).map_err(e)?;
            b.set_subject_name(&name).map_err(e)?;
            b.set_issuer_name(&name).map_err(e)?;
            let (from, to) = (Asn1Time::from_unix(now_unix() - 86400).map_err(e)?, Asn1Time::days_from_now(3650).map_err(e)?);
            b.set_not_before(&from).map_err(e)?;
            b.set_not_after(&to).map_err(e)?;
            b.set_pubkey(&k).map_err(e)?;
            let constraints = BasicConstraints::new().critical().ca().pathlen(0).build().map_err(e)?;
            let usage = KeyUsage::new().critical().key_cert_sign().crl_sign().digital_signature().build().map_err(e)?;
            b.append_extension(&constraints).map_err(e)?;
            b.append_extension(&usage).map_err(e)?;
            b.sign(&k, MessageDigest::sha256()).map_err(e)?;
            write_new(key, &k.private_key_to_pem_pkcs8().map_err(e)?, 0o600).map_err(e)?;
            write_new(certificate, &b.build().to_pem().map_err(e)?, 0o644).map_err(e)?;
        }
        Authority::load(certificate, key)
    }

    pub fn load(certificate: &Path, key: &Path) -> Result<Authority, String> {
        let cert = X509::from_pem(&std::fs::read(certificate).map_err(|x| e(format!("read the CA certificate: {x}")))?).map_err(|x| e(format!("the CA certificate: {x}")))?;
        let key = PKey::private_key_from_pem(&std::fs::read(key).map_err(|x| e(format!("read the CA key: {x}")))?).map_err(|x| e(format!("the CA key: {x}")))?;
        Ok(Authority { cert, key, leaf_key: ec_key()?, leaves: Mutex::new(HashMap::new()) })
    }

    /// The certificate of `name` (a host name or an address), signed by the CA.
    fn leaf(&self, name: &str) -> Result<X509, String> {
        let name = name.trim_end_matches('.').trim_matches(['[', ']']).to_ascii_lowercase();
        if name.is_empty() {
            return Err("MHR: no server name".into());
        }
        let mut leaves = self.leaves.lock().unwrap();
        if let Some((leaf, made)) = leaves.get(&name)
            && made.elapsed() < LEAF_REUSE
        {
            return Ok(leaf.clone());
        }
        let mut b = X509Builder::new().map_err(e)?;
        b.set_version(2).map_err(e)?;
        let number = serial()?;
        b.set_serial_number(&number).map_err(e)?;
        let mut subject = X509NameBuilder::new().map_err(e)?;
        // a common name past 64 characters is not one; the alternative name is what browsers read
        if name.len() <= 64 {
            subject.append_entry_by_nid(Nid::COMMONNAME, &name).map_err(e)?;
        }
        b.set_subject_name(&subject.build()).map_err(e)?;
        b.set_issuer_name(self.cert.subject_name()).map_err(e)?;
        let (from, to) = (Asn1Time::from_unix(now_unix() - 3600).map_err(e)?, Asn1Time::days_from_now(LEAF_LIFETIME).map_err(e)?);
        b.set_not_before(&from).map_err(e)?;
        b.set_not_after(&to).map_err(e)?;
        b.set_pubkey(&self.leaf_key).map_err(e)?;
        let san = {
            let mut san = SubjectAlternativeName::new();
            if name.parse::<IpAddr>().is_ok() { san.ip(&name) } else { san.dns(&name) };
            san.build(&b.x509v3_context(Some(&self.cert), None)).map_err(e)?
        };
        b.append_extension(&san).map_err(e)?;
        let usage = KeyUsage::new().digital_signature().build().map_err(e)?;
        let extended = ExtendedKeyUsage::new().server_auth().build().map_err(e)?;
        b.append_extension(&usage).map_err(e)?;
        b.append_extension(&extended).map_err(e)?;
        b.sign(&self.key, MessageDigest::sha256()).map_err(e)?;
        let leaf = b.build();
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        leaves.insert(name, (leaf.clone(), Instant::now()));
        Ok(leaf)
    }

    /// The certificate and key (DER) of `name`, for the tests' servers on another TLS library.
    #[cfg(test)]
    pub(crate) fn leaf_der(&self, name: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        Ok((self.leaf(name)?.to_der().map_err(e)?, self.leaf_key.ec_key().and_then(|k| k.private_key_to_der()).map_err(e)?))
    }

    /// A TLS server as `name`, for the tests' local ones (`alpn` in wire format).
    pub fn acceptor(&self, name: &str, alpn: &'static [u8]) -> Result<btls::ssl::SslAcceptor, String> {
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).map_err(e)?;
        let leaf = self.leaf(name)?;
        acceptor.set_certificate(&leaf).map_err(e)?;
        acceptor.set_private_key(&self.leaf_key).map_err(e)?;
        acceptor.add_extra_chain_cert(self.cert.clone()).map_err(e)?;
        acceptor.set_alpn_select_callback(move |_, offered| btls::ssl::select_next_proto(alpn, offered).ok_or(btls::ssl::AlpnError::NOACK));
        Ok(acceptor.build())
    }

    /// The CA's certificate, PEM: what an app is to trust.
    pub fn pem(&self) -> Vec<u8> {
        self.cert.to_pem().unwrap_or_default()
    }
}

/// A stream whose first bytes were read already, given back first.
pub struct Rewind<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Rewind<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Rewind<S> {
        Rewind { prefix, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S> std::fmt::Debug for Rewind<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("mhr::Rewind")
    }
}

/// Answers an app's connection to `port` (one taken inbound): a TLS one ended with a certificate of
/// the authority for its server name (`fallback` when it sends none: the name its address was looked
/// up as, else the address), then each HTTP/1.1 request on it relayed.
pub async fn serve<S>(relay: Arc<Relay>, authority: Arc<Authority>, mut stream: S, port: u16, fallback: String) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE_WAIT, stream.read(&mut first)).await.map_err(|_| "nothing sent".to_string())?.map_err(|x| x.to_string())?;
    if n == 0 {
        return Ok(());
    }
    let stream = Rewind::new(first.to_vec(), stream);
    if first[0] != 0x16 {
        return http(relay, TokioIo::new(stream), "http", fallback, port).await;
    }
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).map_err(e)?;
    acceptor.set_alpn_select_callback(|_, offered| btls::ssl::select_next_proto(b"\x08http/1.1", offered).ok_or(btls::ssl::AlpnError::NOACK));
    // the fallback's certificate from the start, a named site's in its place
    let leaf = authority.leaf(&fallback)?;
    acceptor.set_certificate(&leaf).map_err(e)?;
    acceptor.set_private_key(&authority.leaf_key).map_err(e)?;
    acceptor.add_extra_chain_cert(authority.cert.clone()).map_err(e)?;
    let named = authority.clone();
    acceptor.set_servername_callback(move |ssl, _| {
        let Some(name) = ssl.servername(btls::ssl::NameType::HOST_NAME).map(str::to_string) else { return Ok(()) };
        let leaf = named.leaf(&name).map_err(|_| btls::ssl::SniError::ALERT_FATAL)?;
        ssl.set_certificate(&leaf).map_err(|_| btls::ssl::SniError::ALERT_FATAL)?;
        Ok(())
    });
    let acceptor = acceptor.build();
    let ssl = btls::ssl::Ssl::new(acceptor.context()).map_err(e)?;
    let mut tls = tokio_btls::SslStream::new(ssl, stream).map_err(e)?;
    tokio::time::timeout(HANDSHAKE_WAIT, Pin::new(&mut tls).accept())
        .await
        .map_err(|_| "no TLS handshake".to_string())?
        .map_err(|x| format!("TLS with the app (does it trust the MHR CA?): {x}"))?;
    let host = tls.ssl().servername(btls::ssl::NameType::HOST_NAME).map_or(fallback, str::to_string);
    http(relay, TokioIo::new(tls), "https", host, port).await
}

async fn http<I>(relay: Arc<Relay>, io: TokioIo<I>, scheme: &'static str, host: String, port: u16) -> Result<(), String>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        let (relay, host) = (relay.clone(), host.clone());
        async move { Ok::<_, Infallible>(answer(&relay, request, scheme, &host, port).await) }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(IDLE_WAIT)
        .serve_connection(io, service)
        .await
        .map_err(|x| x.to_string())
}

fn text(status: u16, message: &str) -> http::Response<Full<Bytes>> {
    let mut r = http::Response::new(Full::new(Bytes::from(format!("{message}\n"))));
    *r.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_GATEWAY);
    r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

/// Relays one request and makes its response: an error page when it failed.
async fn answer(relay: &Relay, request: http::Request<hyper::body::Incoming>, scheme: &str, fallback: &str, port: u16) -> http::Response<Full<Bytes>> {
    if request.method() == http::Method::CONNECT || request.headers().contains_key(http::header::UPGRADE) {
        let kind = request.headers().get(http::header::UPGRADE).and_then(|u| u.to_str().ok()).map_or_else(|| request.method().to_string(), str::to_string);
        return text(501, &format!("MHR carries plain requests only, not {kind}"));
    }
    let (parts, body) = request.into_parts();
    let body = match Limited::new(body, MAX_REQUEST_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(x) if x.downcast_ref::<http_body_util::LengthLimitError>().is_some() => return text(413, "MHR sends at most 32 MB"),
        Err(x) => return text(400, &format!("read the request: {x}")),
    };
    let host = parts.headers.get(http::header::HOST).and_then(|h| h.to_str().ok()).or(parts.uri.authority().map(|a| a.as_str())).unwrap_or(fallback);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = if !host.contains(':') && port != 0 && port != default_port { format!(":{port}") } else { String::new() };
    let url = format!("{scheme}://{host}{port}{}", parts.uri.path_and_query().map_or("/", |p| p.as_str()));
    let headers = parts.headers.iter().filter(|(name, _)| !HOP.contains(&name.as_str())).filter_map(|(n, v)| Some((n.to_string(), v.to_str().ok()?.to_string()))).collect();
    let content_type = if body.is_empty() { String::new() } else { parts.headers.get(http::header::CONTENT_TYPE).and_then(|c| c.to_str().ok()).unwrap_or("").to_string() };
    let request = Request { method: parts.method.to_string(), url, headers, body: body.to_vec(), content_type };
    let answer = match relay.fetch(request).await {
        Ok(a) => a,
        Err(x) => return text(502, &x),
    };
    let mut response = http::Response::new(Full::new(Bytes::from(answer.body)));
    // a status out of range is 200 (the core's); an interim one cannot end a request
    *response.status_mut() = match answer.status {
        100..=199 => http::StatusCode::BAD_GATEWAY,
        s => http::StatusCode::from_u16(s).unwrap_or(http::StatusCode::OK),
    };
    for (name, value) in answer.headers {
        if ANSWER_SKIP.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (http::HeaderName::from_bytes(name.as_bytes()), http::HeaderValue::from_str(&value)) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What the script answers to a run.
    pub(crate) type Script = Arc<dyn Fn(Value) -> Pin<Box<dyn Future<Output = String> + Send>> + Send + Sync>;

    #[test]
    fn options_as_the_core_checks_them() {
        assert!(Options::from_settings(&json!({})).is_err(), "no deployment");
        assert!(Options::from_settings(&json!({"mhr": {"deployment-ids": ["https://script.google.com/macros/s/X/exec"], "auth-key": "k"}})).is_err(), "a URL");
        assert!(Options::from_settings(&json!({"mhr": {"deployment-ids": ["AKfy"]}})).is_err(), "no key");
        let o = Options::from_settings(&json!({"mhr": {"deployment-ids": [" AKfy ", ""], "auth-key": "k", "front-address": "216.239.38.120", "scanner": {"count": 9, "cidrs": ["1.2.3.0/24", "x"]}}})).unwrap();
        assert_eq!((o.ids, o.front, o.server_names), (vec!["AKfy".to_string()], Some("216.239.38.120:443".parse().unwrap()), vec!["www.google.com".to_string()]));
        assert_eq!((o.scanner.count, o.scanner.concurrency, o.scanner.cidrs.len()), (9, 16, 1));
    }

    #[test]
    fn requests_and_answers_as_code_gs_has_them() {
        let r = Request { method: "POST".into(), url: "https://a.example/x".into(), headers: vec![("accept".into(), "a".into()), ("accept".into(), "b".into())], body: b"hi".to_vec(), content_type: "text/plain".into() };
        assert_eq!(r.to_json(), json!({"m": "POST", "u": "https://a.example/x", "r": false, "h": {"accept": "a, b"}, "b": "aGk=", "ct": "text/plain"}));
        let one = parse_answer(br#" {"s": 404, "h": {"set-cookie": ["a=1", "b=2"], "x": 5}, "b": "aGk="} "#, 1).unwrap();
        assert_eq!(one, vec![Ok(Answer { status: 404, headers: vec![("set-cookie".into(), "a=1".into()), ("set-cookie".into(), "b=2".into()), ("x".into(), "5".into())], body: b"hi".to_vec() })]);
        let two = parse_answer(br#"{"q": [{"s": 200, "b": ""}, {"e": "fetch failed"}]}"#, 2).unwrap();
        assert_eq!(two[1], Err("MHR exit: fetch failed".into()));
        assert!(parse_answer(b"<html>quota</html>", 1).unwrap_err().contains("did not answer JSON"));
        assert_eq!(parse_answer(br#"{"e": "unauthorized"}"#, 3).unwrap_err(), UNAUTHORIZED);
        assert!(parse_answer(br#"{"q": []}"#, 2).is_err());
    }

    #[test]
    fn addresses_drawn_stay_in_their_range() {
        for _ in 0..100 {
            let IpAddr::V4(ip) = random_in(cidr("142.250.0.0/15").unwrap()) else { panic!() };
            assert_eq!(ip.octets()[0], 142);
            assert!(ip.octets()[1] & 0xfe == 250);
            let IpAddr::V6(ip) = random_in(cidr("2607:f8b0::/32").unwrap()) else { panic!() };
            assert_eq!(ip.segments()[..2], [0x2607, 0xf8b0]);
        }
    }

    /// A made CA kept and loaded again, signing certificates an app takes for names and addresses.
    #[tokio::test]
    async fn the_ca_signs_what_an_app_trusts() {
        let dir = std::env::temp_dir().join(format!("jiyu-mhr-ca-{}", std::process::id()));
        let (cert, key) = (dir.join("ca.crt"), dir.join("ca.key"));
        let ca = Authority::ensure(&cert, &key).unwrap();
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&key).unwrap().permissions()) & 0o777, 0o600);
        assert_eq!(Authority::ensure(&cert, &key).unwrap().pem(), ca.pem(), "kept, not made again");
        let leaf = ca.leaf("Example.COM.").unwrap();
        let mut store = btls::x509::store::X509StoreBuilder::new().unwrap();
        store.add_cert(ca.cert.clone()).unwrap();
        let store = store.build();
        let mut chain = btls::stack::Stack::new().unwrap();
        let _ = chain.push(ca.cert.clone());
        let mut context = btls::x509::X509StoreContext::new().unwrap();
        let ok = context.init(&store, &leaf, &chain, |c| c.verify_cert()).unwrap();
        assert!(ok, "the leaf verifies under the CA");
        assert_eq!(ca.leaf("example.com").unwrap().to_der().unwrap(), leaf.to_der().unwrap(), "kept per name");
        assert!(ca.leaf("1.2.3.4").is_ok() && ca.leaf("[2001:db8::1]").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A front whose script says what it was asked. Its address, and how many script runs it had with how many requests.
    async fn front(ca: &Authority, key: &'static str) -> (SocketAddr, Arc<Mutex<Vec<usize>>>) {
        let one = |r: &Value| {
            let said = format!("you asked {} {}", r["m"].as_str().unwrap(), r["u"].as_str().unwrap());
            json!({"s": 200, "h": {"x-seen": r["h"].clone().to_string(), "content-encoding": "gzip"}, "b": base64::engine::general_purpose::STANDARD.encode(said)})
        };
        let script = move |v: Value| {
            let answer = match v.get("q") {
                Some(q) => json!({"q": q.as_array().unwrap().iter().map(one).collect::<Vec<_>>()}),
                None => one(&v),
            };
            Box::pin(async move { answer.to_string() }) as Pin<Box<dyn Future<Output = String> + Send>>
        };
        front_of(ca, key, Arc::new(script)).await
    }

    /// A Google front as Apps Script answers through it: a POST to the deployment runs the script, then is redirected to
    /// script.googleusercontent.com, whose GET has what it said.
    pub(crate) async fn front_of(ca: &Authority, key: &'static str, script: Script) -> (SocketAddr, Arc<Mutex<Vec<usize>>>) {
        let acceptor = ca.acceptor("www.google.com", b"\x02h2\x08http/1.1").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let runs = Arc::new(Mutex::new(Vec::new()));
        let said: Arc<Mutex<Vec<Option<String>>>> = Default::default();
        let counted = runs.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, runs, said, script) = (acceptor.clone(), counted.clone(), said.clone(), script.clone());
                tokio::spawn(async move {
                    let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
                    let mut tls = tokio_btls::SslStream::new(ssl, tcp).unwrap();
                    if Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                        let (runs, said, script) = (runs.clone(), said.clone(), script.clone());
                        async move {
                            let path = request.uri().path().to_string();
                            let query = request.uri().query().unwrap_or("").to_string();
                            let body = request.into_body().collect().await.unwrap().to_bytes();
                            let mut response = http::Response::new(Full::new(Bytes::new()));
                            if path == "/macros/s/AKfy/exec" {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                assert_eq!(v["k"], key, "the key");
                                runs.lock().unwrap().push(v.get("q").and_then(Value::as_array).map_or(1, Vec::len));
                                let answer = script(v).await;
                                let id = said.lock().unwrap().len();
                                said.lock().unwrap().push(Some(answer));
                                *response.status_mut() = http::StatusCode::FOUND;
                                response.headers_mut().insert("location", format!("https://script.googleusercontent.com/macros/echo?id={id}").parse().unwrap());
                            } else {
                                assert_eq!(path, "/macros/echo");
                                let answer = said.lock().unwrap()[query.trim_start_matches("id=").parse::<usize>().unwrap()].take().unwrap();
                                *response.body_mut() = Full::new(Bytes::from(answer));
                            }
                            Ok::<_, Infallible>(response)
                        }
                    });
                    // the relay goes over to HTTP/1.1 once HTTP/2 failed
                    if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), service).await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), service).await;
                    }
                });
            }
        });
        (address, runs)
    }

    fn relay_to(front: SocketAddr) -> Arc<Relay> {
        let options = Options::from_settings(&json!({"mhr": {"deployment-ids": ["AKfy"], "auth-key": "secret", "front-address": front.to_string()}})).unwrap();
        Relay::new(options, plain_dial())
    }

    /// Requests relayed through a front: one alone, a page's at once in one script run, and an app's
    /// TLS connection ended with the CA's certificate, its requests answered.
    #[tokio::test]
    async fn requests_go_through_the_front() {
        let dir = std::env::temp_dir().join(format!("jiyu-mhr-front-{}", std::process::id()));
        let ca = Arc::new(Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap());
        crate::tls::trust_for_tests(ca.cert.clone());
        let (address, runs) = front(&ca, "secret").await;
        let relay = relay_to(address);
        let answer = relay.fetch(Request { method: "GET".into(), url: "https://a.example/".into(), ..Default::default() }).await.unwrap();
        assert_eq!((answer.status, answer.body.as_slice()), (200, b"you asked GET https://a.example/".as_slice()));
        let page: Vec<_> = (0..3).map(|i| relay.fetch(Request { method: "GET".into(), url: format!("https://a.example/{i}"), ..Default::default() })).collect();
        let answers = futures_util::future::join_all(page).await;
        assert!(answers.iter().enumerate().all(|(i, a)| a.as_ref().unwrap().body == format!("you asked GET https://a.example/{i}").into_bytes()));
        assert_eq!(*runs.lock().unwrap(), vec![1, 3], "the page's requests in one run");

        // an app's connection to a site, as the engine takes it
        let (app, served) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(relay.clone(), ca.clone(), served, 443, "198.18.0.9".into()));
        let mut tls = crate::tls::connect_unverified(app, "site.example", crate::tls::hello("chrome")).await.unwrap();
        let shown = tls.ssl().peer_certificate().unwrap();
        assert_eq!(shown.issuer_name().to_der().unwrap(), ca.cert.subject_name().to_der().unwrap(), "the CA's certificate");
        use tokio::io::AsyncWriteExt;
        tls.write_all(b"POST /p?q=1 HTTP/1.1\r\nHost: site.example\r\nAccept-Encoding: gzip\r\nContent-Length: 2\r\n\r\nhi").await.unwrap();
        let mut got = vec![0u8; 4096];
        let n = tls.read(&mut got).await.unwrap();
        let got = String::from_utf8_lossy(&got[..n]).to_string();
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.ends_with("you asked POST https://site.example/p?q=1"), "{got}");
        assert!(!got.to_ascii_lowercase().contains("content-encoding"), "the body comes back decoded: {got}");
        assert!(!got.contains("accept-encoding"), "not sent on: {got}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
