//! XHTTP (Xray's transport/internet/splithttp): a connection as HTTP requests that any server or CDN in the
//! way passes on. The server's bytes are a GET's answer; ours are one request's body (stream-up), or a POST
//! for each piece (packet-up), or the same request's (stream-one). Over HTTP/1.1, each of them a connection
//! of its own, or HTTP/2 or 3, many on a few connections (xmux).

use crate::h3;
use crate::pool::{self, Buffer};
use crate::sealed::between;
use crate::v2ray::{Outbound, Stream, USER_AGENT, h2_connect, reserve};
use bytes::{Buf, Bytes};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf};
use tokio::sync::OnceCell;

/// POSTs on their way at once: the next waits for one's answer
const POSTS: usize = 8;
/// An idle HTTP/1.1 connection's life, for the next POST, and how many are kept
const IDLE: Duration = Duration::from_secs(60);
const KEPT: usize = 8;
/// An answer's head at most
const HEAD: usize = 64 << 10;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("XHTTP: {e}"))
}

type Range = (u32, u32);

fn pick(range: Range) -> u32 {
    between(range.0, range.1)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Version {
    H1,
    H2,
    H3,
}

/// Where in a request something is put.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    Path,
    Query,
    Header,
    Cookie,
    Body,
    /// a URL's query in a header, as the Referer's
    QueryInHeader,
}

#[derive(Clone, Debug, PartialEq)]
struct Padding {
    length: Range,
    place: Place,
    key: String,
    header: String,
    /// random letters, as long once HPACK has coded them; else X's
    tokenish: bool,
}

/// How many requests a connection is for, and how many connections there are.
#[derive(Clone, Debug, PartialEq)]
struct Xmux {
    concurrency: Range,
    connections: Range,
    uses: Range,
    requests: Range,
    seconds: Range,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub mode: Mode,
    pub version: Version,
    https: bool,
    host: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    /// None: v2ray's own HTTP transport, which has none
    padding: Option<Padding>,
    method: String,
    session: (Place, String),
    /// the letters and length of a session's name; None: a UUID
    names: Option<(String, Range)>,
    seq: (Place, String),
    data: (Place, String),
    /// a header's or cookie's part of the data
    part: Range,
    grpc: bool,
    post: Range,
    interval: Range,
    xmux: Xmux,
}

impl Config {
    /// Xray's xhttpSettings, whose names may be in sing-box's way too (x_padding_bytes), with what "extra"
    /// had among them. `host`: the request's when they have none; `alpn`: TLS's, if it is in any; `reality`.
    pub fn parse(settings: &Value, host: &str, alpn: Option<&[String]>, reality: bool) -> Result<Config, String> {
        let all: HashMap<String, &Value> = settings.as_object().into_iter().flatten().map(|(k, v)| (k.replace('_', "").to_lowercase(), v)).collect();
        let get = |k: &str| all.get(k).copied().unwrap_or(&Value::Null);
        let text = |k: &str| match get(k) {
            Value::String(s) => s.trim().to_string(),
            _ => String::new(),
        };
        let or = |k: &str, default: &str| Some(text(k)).filter(|t| !t.is_empty()).unwrap_or_else(|| default.into());
        let flag = |k: &str| get(k) == &Value::Bool(true);
        let range = |v: &Value, default: Range| -> Result<Range, String> {
            let number = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok());
            let found = match v {
                Value::Null => return Ok(default),
                Value::Number(_) => number(v).map(|n| (n, n)),
                Value::String(s) if s.trim().is_empty() => return Ok(default),
                Value::String(s) => {
                    let (a, b) = s.split_once('-').unwrap_or((s, s));
                    a.trim().parse().ok().zip(b.trim().parse().ok())
                }
                Value::Object(o) => o.get("from").map_or(Some(0), number).zip(o.get("to").map_or(Some(0), number)),
                _ => None,
            };
            let (a, b) = found.ok_or_else(|| format!("XHTTP: {v} is not a range"))?;
            Ok(if b.max(a) == 0 { default } else { (a.min(b), a.max(b)) })
        };
        let place = |k: &str, default: Place| {
            Ok(match text(k).as_str() {
                "" => default,
                "path" => Place::Path,
                "query" => Place::Query,
                "header" => Place::Header,
                "cookie" => Place::Cookie,
                "body" | "auto" => Place::Body,
                "queryInHeader" => Place::QueryInHeader,
                other => return Err(format!("XHTTP: {k} {other}")),
            })
        };
        let version = match alpn {
            _ if reality => Version::H2,
            None => Version::H1,
            Some([one]) if one == "http/1.1" => Version::H1,
            Some([one]) if one == "h3" => Version::H3,
            Some(_) => Version::H2,
        };
        let download = !get("download").is_null();
        let mode = match text("mode").as_str() {
            "" | "auto" if !reality => Mode::PacketUp,
            "" | "auto" if download => Mode::StreamUp,
            "" | "auto" | "stream-one" => Mode::StreamOne,
            "packet-up" => Mode::PacketUp,
            "stream-up" => Mode::StreamUp,
            other => return Err(format!("XHTTP: the mode {other}")),
        };
        if mode == Mode::StreamOne && download {
            return Err("XHTTP: a download of its own in stream-one".into());
        }
        let mut headers = Vec::new();
        let mut host = Some(text("host")).filter(|h| !h.is_empty()).unwrap_or_else(|| host.into());
        for (name, value) in get("headers").as_object().into_iter().flatten() {
            let value = value.as_str().or_else(|| value.get(0)?.as_str()).unwrap_or("").to_string();
            if name.eq_ignore_ascii_case("host") {
                if text("host").is_empty() && !value.is_empty() {
                    host = value;
                }
            } else {
                headers.push((name.clone(), value));
            }
        }
        let by_default = |place: Place, k: &str, header: &str, cookie: &str| or(k, if place == Place::Header { header } else { cookie });
        let session = place(if all.contains_key("sessionidplacement") { "sessionidplacement" } else { "sessionplacement" }, Place::Path)?;
        let session_key = if all.contains_key("sessionidkey") { "sessionidkey" } else { "sessionkey" };
        let seq = place("seqplacement", Place::Path)?;
        let data = place("uplinkdataplacement", Place::Body)?;
        if mode != Mode::PacketUp && data != Place::Body {
            return Err("XHTTP: the data in headers or cookies, but not in packet-up".into());
        }
        let length = range(get("xpaddingbytes"), (100, 1000))?;
        let padding = if flag("xpaddingobfsmode") {
            let place = place("xpaddingplacement", Place::QueryInHeader)?;
            Padding { length, place, key: or("xpaddingkey", "x_padding"), header: or("xpaddingheader", "X-Padding"), tokenish: text("xpaddingmethod") == "tokenish" }
        } else {
            Padding { length, place: Place::QueryInHeader, key: "x_padding".into(), header: "Referer".into(), tokenish: false }
        };
        let table = match text("sessionidtable").as_str() {
            "" => None,
            table => {
                let (digits, upper, lower) = ("0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz");
                let table = match table {
                    "ALPHABET" => upper.into(),
                    "alphabet" => lower.into(),
                    "Alphabet" => format!("{upper}{lower}"),
                    "BASE36" => format!("{digits}{upper}"),
                    "base36" => format!("{digits}{lower}"),
                    "Base62" => format!("{digits}{upper}{lower}"),
                    "HEX" => format!("{digits}ABCDEF"),
                    "hex" => format!("{digits}abcdef"),
                    "number" => digits.into(),
                    other => other.to_string(),
                };
                let length = range(get("sessionidlength"), (0, 0))?;
                if length.0 == 0 || !table.is_ascii() {
                    return Err("XHTTP: the session names' letters or length".into());
                }
                Some((table, length))
            }
        };
        let m = get("xmux");
        let of = |name: &str| m.as_object().into_iter().flatten().find(|(k, _)| k.replace('_', "").eq_ignore_ascii_case(name)).map_or(&Value::Null, |(_, v)| v);
        let set = ["maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs"].map(|k| range(of(k), (0, 0)));
        let [concurrency, connections, uses, requests, seconds] = set;
        let mut xmux = Xmux { concurrency: concurrency?, connections: connections?, uses: uses?, requests: requests?, seconds: seconds? };
        let none = (0, 0);
        if [xmux.concurrency, xmux.connections, xmux.uses, xmux.requests, xmux.seconds] == [none; 5] {
            xmux = Xmux { connections: (3, 3), requests: (600, 900), seconds: (1800, 3000), ..xmux };
        }
        let path = text("path");
        let (path, query) = path.split_once('?').unwrap_or((&path, ""));
        let mut path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        if (session == Place::Path || seq == Place::Path) && !path.ends_with('/') {
            path.push('/');
        }
        let config = Config {
            mode,
            version,
            https: alpn.is_some() || reality,
            host,
            path,
            query: query.into(),
            headers,
            padding: Some(padding),
            method: or("uplinkhttpmethod", "POST").to_uppercase(),
            session: (session, by_default(session, session_key, "X-Session", "x_session")),
            names: table,
            seq: (seq, by_default(seq, "seqkey", "X-Seq", "x_seq")),
            data: (data, by_default(data, "uplinkdatakey", "X-Data", "x_data")),
            part: range(get("uplinkchunksize"), if data == Place::Cookie { (2048, 3072) } else { (3000, 4000) })?,
            grpc: !flag("nogrpcheader"),
            post: range(get("scmaxeachpostbytes"), (1_000_000, 1_000_000))?,
            interval: range(get("scminpostsintervalms"), (30, 30))?,
            xmux,
        };
        config.plain()?;
        Ok(config)
    }

    /// v2ray's HTTP transport, over HTTP/2: one request, its body and answer the connection's.
    pub fn v2ray_http(settings: &Value, host: &str) -> Result<Config, String> {
        let mut config = Config::parse(&serde_json::json!({"mode": "stream-one", "host": host, "headers": settings["headers"], "xmux": {"maxConcurrency": 100}}), host, Some(&["h2".into()]), false)?;
        let path = settings["path"].as_str().unwrap_or("");
        config.path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
        config.method = settings["method"].as_str().filter(|m| !m.is_empty()).unwrap_or("PUT").into();
        (config.padding, config.grpc) = (None, false);
        config.plain()?;
        Ok(config)
    }

    /// Nothing in what the config says may end a line, or a part of one.
    fn plain(&self) -> Result<(), String> {
        let one = |s: &str| s.bytes().all(|b| b > b' ' && b != 127);
        let fine = [&self.host, &self.path, &self.query, &self.method, &self.session.1, &self.seq.1, &self.data.1].iter().all(|s| one(s))
            && self.headers.iter().all(|(k, v)| !k.is_empty() && one(k) && v.bytes().all(|b| b >= b' ' && b != 127))
            && self.padding.as_ref().is_none_or(|p| one(&p.key) && one(&p.header))
            && self.names.as_ref().is_none_or(|n| one(&n.0));
        if fine { Ok(()) } else { Err("XHTTP: a path, host or header with what one may not have".into()) }
    }

    fn name(&self) -> String {
        let mut random = [0u8; 64];
        let _ = getrandom::fill(&mut random);
        if let Some((table, length)) = &self.names {
            let table = table.as_bytes();
            return (0..pick(*length) as usize).map(|_| table[between(0, table.len() as u32) as usize] as char).collect();
        }
        random[6] = random[6] & 0x0f | 0x40;
        random[8] = random[8] & 0x3f | 0x80;
        let hex: String = random[..16].iter().map(|b| format!("{b:02x}")).collect();
        [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-")
    }

    /// A request of `session`'s: the `seq`th POST, or one whose body is our stream.
    fn request(&self, method: &str, session: &str, seq: Option<u64>, streams: bool) -> Request {
        let mut r = Request { method: method.into(), path: self.path.clone(), query: self.query.clone(), headers: Vec::new(), cookies: Vec::new() };
        // Xray's, a fetch of Chrome's
        let ours = [
            ("User-Agent", USER_AGENT),
            ("Sec-CH-UA", "\"Not(A:Brand\";v=\"8\", \"Chromium\";v=\"144\", \"Google Chrome\";v=\"144\""),
            ("Sec-CH-UA-Mobile", "?0"),
            ("Sec-CH-UA-Platform", "\"Windows\""),
            ("DNT", "1"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Sec-Fetch-Mode", "cors"),
            ("Sec-Fetch-Dest", "empty"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Priority", "u=1, i"),
            ("Cache-Control", "no-cache"),
            ("Pragma", "no-cache"),
            ("Accept", "*/*"),
        ];
        let given = |name: &str| self.headers.iter().any(|h| h.0.eq_ignore_ascii_case(name));
        // with a User-Agent of the config's own, none of a browser it may not be
        let browser = !given("user-agent") && self.padding.is_some();
        r.headers.extend(ours.iter().filter(|h| browser && !given(h.0)).map(|h| (h.0.to_string(), h.1.to_string())));
        r.headers.extend(self.headers.iter().cloned());
        if let Some(p) = &self.padding {
            let padding = padding(pick(p.length) as usize, p.tokenish);
            match p.place {
                Place::QueryInHeader => {
                    let scheme = if self.https { "https" } else { "http" };
                    r.headers.push((p.header.clone(), format!("{scheme}://{}{}?{}={padding}", self.host, self.path, p.key)));
                }
                place => r.put(place, if place == Place::Header { &p.header } else { &p.key }, &padding),
            }
        }
        if !session.is_empty() {
            r.put(self.session.0, &self.session.1, session);
        }
        if let Some(seq) = seq {
            r.put(self.seq.0, &self.seq.1, &seq.to_string());
        }
        if streams && self.grpc {
            r.headers.push(("Content-Type".into(), "application/grpc".into()));
        }
        r
    }

    /// The `seq`th POST, and its body.
    fn post(&self, session: &str, seq: u64, data: Vec<u8>) -> (Request, Vec<u8>) {
        use base64::Engine as _;
        let mut r = self.request(&self.method, session, Some(seq), false);
        if self.data.0 == Place::Body {
            return (r, data);
        }
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
        let (mut left, mut i) = (&text[..], 0);
        while !left.is_empty() {
            let (part, rest) = left.split_at((pick(self.part).max(64) as usize).min(left.len()));
            let name = if self.data.0 == Place::Cookie { format!("{}_{i}", self.data.1) } else { format!("{}-{i}", self.data.1) };
            r.put(self.data.0, &name, part);
            (left, i) = (rest, i + 1);
        }
        (r, Vec::new())
    }

    /// How much one POST takes: in headers or cookies, what a server takes of those (8 KB by default).
    fn most(&self) -> usize {
        let most = pick(self.post).max(1) as usize;
        if self.data.0 == Place::Body { most } else { most.min(4096) }
    }
}

/// X's, or letters and digits that HPACK's Huffman codes in `length` bytes, give or take 2 (Xray's
/// GenerateTokenishPaddingBase62).
fn padding(length: usize, tokenish: bool) -> String {
    if !tokenish || length == 0 {
        return "X".repeat(length);
    }
    const LETTERS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let bits = |b: u8| match b {
        b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9' | b'A' | b'b' | b'd' | b'f' | b'g' | b'h' | b'l' | b'm' | b'n' | b'p' | b'r' | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    };
    let (mut out, mut coded) = (String::new(), 0);
    while coded + 7 < length * 8 {
        let b = LETTERS[between(0, LETTERS.len() as u32) as usize];
        coded += bits(b);
        out.push(b as char);
    }
    out
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    cookies: Vec<String>,
}

impl Request {
    fn put(&mut self, place: Place, name: &str, value: &str) {
        match place {
            Place::Path => {
                if !self.path.ends_with('/') {
                    self.path.push('/');
                }
                self.path += value;
            }
            Place::Query => {
                if !self.query.is_empty() {
                    self.query.push('&');
                }
                self.query += &format!("{name}={value}");
            }
            Place::Cookie => self.cookies.push(format!("{name}={value}")),
            _ => self.headers.push((name.into(), value.into())),
        }
    }

    fn target(&self) -> String {
        if self.query.is_empty() { self.path.clone() } else { format!("{}?{}", self.path, self.query) }
    }

    fn headers(&self) -> impl Iterator<Item = (&str, String)> {
        let cookies = (!self.cookies.is_empty()).then(|| ("Cookie", self.cookies.join("; ")));
        self.headers.iter().map(|(k, v)| (k.as_str(), v.clone())).chain(cookies)
    }

    /// HTTP/1.1's, `body`: its length, or None for one in chunks.
    fn h1(&self, host: &str, body: Option<usize>, close: bool) -> String {
        let mut out = format!("{} {} HTTP/1.1\r\nHost: {host}\r\n", self.method, self.target());
        for (name, value) in self.headers() {
            out += &format!("{name}: {value}\r\n");
        }
        match body {
            None => out += "Transfer-Encoding: chunked\r\n",
            Some(0) if self.method == "GET" => {}
            Some(n) => out += &format!("Content-Length: {n}\r\n"),
        }
        out + if close { "Connection: close\r\n\r\n" } else { "\r\n" }
    }

    fn h2(&self, c: &Config) -> io::Result<http::Request<()>> {
        let scheme = if c.https { "https" } else { "http" };
        let mut r = http::Request::builder().method(self.method.as_str()).uri(format!("{scheme}://{}{}", c.host, self.target()));
        for (name, value) in self.headers() {
            r = r.header(name, value);
        }
        r.body(()).map_err(other)
    }

    fn h3(&self, c: &Config) -> Vec<u8> {
        let target = self.target();
        let headers: Vec<(String, String)> = self.headers().map(|(k, v)| (k.to_lowercase(), v)).collect();
        let mut fields = vec![(":method", self.method.as_str()), (":authority", &c.host), (":scheme", "https"), (":path", &target)];
        fields.extend(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        h3::frame(h3::HEADERS, &h3::request(&fields))
    }
}

/// An HTTP/2 or 3 connection.
enum Conn {
    H2 { sender: h2::client::SendRequest<Bytes>, closed: Arc<AtomicBool> },
    H3 { conn: quinn::Connection, _control: quinn::SendStream },
}

impl Conn {
    fn closed(&self) -> bool {
        match self {
            Conn::H2 { closed, .. } => closed.load(Ordering::Relaxed),
            Conn::H3 { conn, .. } => conn.close_reason().is_some(),
        }
    }
}

/// A connection, made with its first request, and what it is good for.
struct Shared {
    conn: OnceCell<Conn>,
    requests: AtomicI64,
    until: Option<Instant>,
}

impl Shared {
    fn done(&self) -> bool {
        self.requests.load(Ordering::Relaxed) <= 0 || self.until.is_some_and(|t| Instant::now() > t) || self.conn.get().is_some_and(Conn::closed)
    }
}

/// The connections streams share on a thread (Xray's XmuxManager): each with the streams it may yet have,
/// and one `Arc` for each that is on it.
#[derive(Default)]
pub(crate) struct Mux {
    all: Vec<(Arc<Shared>, i64, Arc<()>)>,
    /// how many there are to be, and how many streams on one: drawn once
    limits: Option<(u32, u32)>,
    /// HTTP/1.1's connections between two POSTs
    idle: Arc<Mutex<Vec<(Instant, Stream)>>>,
}

impl Mux {
    fn pick(&mut self, x: &Xmux) -> (Arc<Shared>, Arc<()>) {
        let (connections, concurrency) = *self.limits.get_or_insert_with(|| (pick(x.connections), pick(x.concurrency)));
        self.all.retain(|(shared, uses, _)| *uses != 0 && !shared.done());
        let free: Vec<usize> = (0..self.all.len()).filter(|&i| concurrency == 0 || Arc::strong_count(&self.all[i].2) <= concurrency as usize).collect();
        let i = if free.is_empty() || self.all.len() < connections as usize {
            let many = |range: Range| Some(pick(range)).filter(|n| *n > 0);
            let shared = Shared {
                conn: OnceCell::new(),
                requests: AtomicI64::new(many(x.requests).map_or(i64::MAX, i64::from)),
                until: many(x.seconds).map(|s| Instant::now() + Duration::from_secs(s.into())),
            };
            self.all.push((Arc::new(shared), many(x.uses).map_or(-1, i64::from), Arc::new(())));
            self.all.len() - 1
        } else {
            free[between(0, free.len() as u32) as usize]
        };
        let (shared, uses, running) = &mut self.all[i];
        if *uses > 0 {
            *uses -= 1;
        }
        (shared.clone(), running.clone())
    }
}

type Reading = Box<dyn AsyncRead + Unpin + Send>;

/// One request's two ways.
struct Opened {
    down: Reading,
    up: Option<Box<dyn AsyncWrite + Unpin + Send>>,
    running: Option<Arc<()>>,
}

impl Outbound {
    async fn shared(&self, shared: &Shared, config: &Config) -> io::Result<()> {
        let make = || async {
            Ok::<_, io::Error>(if config.version == Version::H3 {
                let (conn, control) = self.quic().await?;
                Conn::H3 { conn, _control: control }
            } else {
                let (sender, closed) = h2_connect(self.base(None).await?).await?;
                Conn::H2 { sender, closed }
            })
        };
        shared.conn.get_or_try_init(make).await.map(|_| ())
    }

    /// Opens a request on a connection of its own or a shared one; `streams`: its body is to come.
    async fn request(&self, config: &Config, request: &Request, streams: bool) -> io::Result<Opened> {
        if config.version == Version::H1 {
            let mut io = self.base(Some(b"\x08http/1.1")).await?;
            let head = request.h1(&config.host, if streams { None } else { Some(0) }, true);
            if !streams {
                io.write_all(head.as_bytes()).await?;
                io.flush().await?;
                return Ok(Opened { down: Box::new(Answer::new(io)), up: None, running: None });
            }
            let (read, write) = tokio::io::split(io);
            let mut up = Chunks { io: write, out: Buffer::default() };
            up.out.put(head.as_bytes());
            return Ok(Opened { down: Box::new(Answer::new(read)), up: Some(Box::new(up)), running: None });
        }
        let (shared, running) = self.mux(|mux| mux.pick(&config.xmux));
        shared.requests.fetch_sub(1, Ordering::Relaxed);
        self.shared(&shared, config).await?;
        let (down, up): (Reading, Box<dyn AsyncWrite + Unpin + Send>) = match shared.conn.get().expect("just made") {
            Conn::H2 { sender, .. } => {
                let mut sender = sender.clone().ready().await.map_err(other)?;
                let (answer, send) = sender.send_request(request.h2(config)?, !streams).map_err(other)?;
                (Box::new(H2Down::new(answer)), Box::new(H2Up(send)))
            }
            Conn::H3 { conn, .. } => {
                let (mut send, receive) = conn.open_bi().await.map_err(other)?;
                send.write_all(&request.h3(config)).await.map_err(other)?;
                if !streams {
                    let _ = send.finish();
                }
                (Box::new(H3Down::new(receive)), Box::new(H3Up { io: send, out: Buffer::default() }))
            }
        };
        Ok(Opened { down, up: streams.then_some(up), running: Some(running) })
    }

    /// One POST, until the server has taken it.
    async fn post(&self, config: &Config, (request, body): (Request, Vec<u8>)) -> io::Result<()> {
        if config.version == Version::H1 {
            let idle = self.mux(|mux| mux.idle.clone());
            let message = [request.h1(&config.host, Some(body.len()), false).as_bytes(), &body].concat();
            loop {
                let kept = {
                    let mut idle = idle.lock().unwrap();
                    idle.retain(|(since, _)| since.elapsed() < IDLE);
                    idle.pop()
                };
                let was_kept = kept.is_some();
                let mut io = match kept {
                    Some((_, io)) => io,
                    None => self.base(Some(b"\x08http/1.1")).await?,
                };
                let said = async {
                    io.write_all(&message).await?;
                    io.flush().await?;
                    let mut answer = Answer::new(&mut io);
                    tokio::io::copy(&mut answer, &mut tokio::io::sink()).await?;
                    Ok::<_, io::Error>(answer.again())
                };
                match said.await {
                    Ok(again) => {
                        let mut idle = idle.lock().unwrap();
                        if again && idle.len() < KEPT {
                            idle.push((Instant::now(), io));
                        }
                        return Ok(());
                    }
                    // the server closed it meanwhile: the server knows a POST that came twice by its number
                    Err(e) if was_kept && e.kind() != io::ErrorKind::Other => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let Opened { mut down, up, running: _running } = self.request(config, &request, !body.is_empty()).await?;
        if let Some(mut up) = up {
            up.write_all(&body).await?;
            up.shutdown().await?;
        }
        tokio::io::copy(&mut down, &mut tokio::io::sink()).await.map(|_| ())
    }

    /// A new connection to the proxy's server through the requests.
    pub(crate) async fn xhttp(&self, config: &Arc<Config>) -> io::Result<Stream> {
        if config.mode == Mode::StreamOne {
            let Opened { down, up, running } = self.request(config, &config.request(&config.method, "", None, true), true).await?;
            return Ok(Box::new(Xhttp { down, up: Up::Stream(up.expect("a body")), aside: None, _running: (running, None) }));
        }
        let session = config.name();
        let from = self.download.as_deref().unwrap_or(self);
        let down_config = match &from.transport {
            crate::v2ray::Transport::Xhttp(c) => c.clone(),
            _ => return Err(other("the download goes another way than XHTTP")),
        };
        let get = down_config.request("GET", &session, None, false);
        let down = from.request(&down_config, &get, false);
        if config.mode == Mode::PacketUp {
            let Opened { down, running, .. } = down.await?;
            let (way, config) = (Arc::new(self.clone()), config.clone());
            let up = Packets { most: config.most(), interval: config.interval, way, config, session, pending: Vec::new(), seq: 0, sleep: None, posts: FuturesUnordered::new(), reader: None, failed: None };
            return Ok(Box::new(Xhttp { down, up: Up::Packets(up), aside: None, _running: (running, None) }));
        }
        // both at once: the server waits for the second, whichever it is
        let post = config.request(&config.method, &session, None, true);
        let (down, up) = tokio::try_join!(down, self.request(config, &post, true))?;
        Ok(Box::new(Xhttp { down: down.down, up: Up::Stream(up.up.expect("a body")), aside: Some(up.down), _running: (down.running, up.running) }))
    }
}

enum Up {
    Stream(Box<dyn AsyncWrite + Unpin + Send>),
    Packets(Packets),
}

struct Xhttp {
    down: Reading,
    up: Up,
    /// the upload's own answer: padding now and then, or why the server will not have it
    aside: Option<Reading>,
    _running: (Option<Arc<()>>, Option<Arc<()>>),
}

impl AsyncRead for Xhttp {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if let Up::Packets(packets) = &mut s.up {
            packets.reader = Some(cx.waker().clone());
            packets.go(cx)?;
        }
        while let Some(aside) = &mut s.aside {
            let mut space = [0u8; 1024];
            let mut space = ReadBuf::new(&mut space);
            match Pin::new(aside).poll_read(cx, &mut space) {
                Poll::Pending => break,
                Poll::Ready(Ok(())) if space.filled().is_empty() => s.aside = None,
                Poll::Ready(Ok(())) => {}
                // the download's end tells of the connection's; only a refusal is news
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Other => return Poll::Ready(Err(e)),
                Poll::Ready(Err(_)) => s.aside = None,
            }
        }
        Pin::new(&mut s.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for Xhttp {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().up {
            Up::Stream(up) => Pin::new(up).poll_write(cx, data),
            Up::Packets(up) => Pin::new(up).poll_write(cx, data),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().up {
            Up::Stream(up) => Pin::new(up).poll_flush(cx),
            Up::Packets(up) => Pin::new(up).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().up {
            Up::Stream(up) => Pin::new(up).poll_shutdown(cx),
            Up::Packets(up) => Pin::new(up).poll_shutdown(cx),
        }
    }
}

/// packet-up's way out: what is written gathers, and goes as POSTs, some on their way at once, none sooner
/// after the one before than the config has it. They go on as the connection is read.
struct Packets {
    way: Arc<Outbound>,
    config: Arc<Config>,
    session: String,
    most: usize,
    interval: Range,
    pending: Vec<u8>,
    seq: u64,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    posts: FuturesUnordered<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    reader: Option<Waker>,
    failed: Option<(io::ErrorKind, String)>,
}

impl Packets {
    fn go(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        loop {
            while let Poll::Ready(Some(done)) = self.posts.poll_next_unpin(cx) {
                if let Err(e) = done {
                    self.failed = Some((e.kind(), e.to_string()));
                }
            }
            if let Some((kind, e)) = &self.failed {
                return Err(io::Error::new(*kind, e.clone()));
            }
            if let Some(sleep) = &mut self.sleep {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Ok(());
                }
                self.sleep = None;
            }
            if self.pending.is_empty() || self.posts.len() >= POSTS {
                return Ok(());
            }
            let data = std::mem::take(&mut self.pending);
            let (way, config) = (self.way.clone(), self.config.clone());
            let post = config.post(&self.session, self.seq, data);
            self.seq += 1;
            self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(pick(self.interval).into()))));
            self.posts.push(Box::pin(async move { way.post(&config, post).await }));
        }
    }
}

impl AsyncWrite for Packets {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.pending.len() >= s.most {
            s.go(cx)?;
            if s.pending.len() >= s.most {
                return Poll::Pending;
            }
        }
        let n = data.len().min(s.most - s.pending.len());
        s.pending.extend_from_slice(&data[..n]);
        s.go(cx)?;
        // the reader, which keeps them going, hears of the new one if it is another's
        if let Some(reader) = s.reader.take_if(|r| !r.will_wake(cx.waker())) {
            reader.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().go(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        s.go(cx)?;
        if s.pending.is_empty() && s.posts.is_empty() { Poll::Ready(Ok(())) } else { Poll::Pending }
    }
}

/// HTTP/1.1's body in chunks, the request before the first.
struct Chunks {
    io: WriteHalf<Stream>,
    out: Buffer,
}

impl AsyncWrite for Chunks {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        // the chunk, its length and the request fit the buffer
        let data = &data[..data.len().min(pool::SIZE - 8192)];
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        s.out.put(format!("{:x}\r\n", data.len()).as_bytes());
        s.out.put(data);
        s.out.put(b"\r\n");
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    /// The body's end, not the connection's: the answer is on it too.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.out.put(b"0\r\n\r\n");
        let _ = self.poll_flush(cx)?;
        Poll::Ready(Ok(()))
    }
}

/// What is left of an HTTP/1.1 answer.
#[derive(Debug, PartialEq)]
enum Left {
    Head,
    /// a chunk's length, or the line's end after one
    Chunk,
    InChunk(u64),
    Length(u64),
    ToEnd,
    /// the empty chunk's trailers
    Trailers,
    Nothing,
}

/// An HTTP/1.1 answer's body.
pub(crate) struct Answer<R> {
    io: R,
    read: Buffer,
    left: Left,
    /// the server keeps the connection
    keeps: bool,
    /// what its head sets, "name=value"
    pub cookie: Option<String>,
}

impl<R> Answer<R> {
    pub fn new(io: R) -> Answer<R> {
        Answer { io, read: Buffer::default(), left: Left::Head, keeps: true, cookie: None }
    }

    /// Whether its head came.
    pub fn answered(&self) -> bool {
        self.left != Left::Head
    }

    /// Goes on to the answer after it.
    pub fn next(&mut self) {
        self.left = Left::Head;
    }

    /// Whether the connection, its answer read, is good for another request.
    fn again(&self) -> bool {
        self.keeps && self.left == Left::Nothing && self.read.is_empty()
    }

    /// Takes the next line or head there is; false: more has to be read.
    fn step(&mut self) -> io::Result<bool> {
        let there = self.read.bytes();
        if self.left == Left::Head {
            let Some(end) = there.windows(4).position(|w| w == b"\r\n\r\n") else {
                return if there.len() > HEAD { Err(other("an answer too long")) } else { Ok(false) };
            };
            let head = String::from_utf8_lossy(&there[..end]).to_string();
            let status = head.split(' ').nth(1).unwrap_or("").split('\r').next().unwrap_or("").to_string();
            self.read.take(end + 4);
            if status.starts_with('1') {
                return Ok(true);
            }
            if status != "200" && status != "206" {
                return Err(refused(&status));
            }
            let field = |name: &str| head.lines().skip(1).filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim());
            let of = |name: &str| field(name).map(str::to_lowercase);
            self.cookie = field("set-cookie").map(cookie);
            self.keeps = of("connection").is_none_or(|c| c != "close");
            self.left = if of("transfer-encoding").is_some_and(|t| t.contains("chunked")) {
                Left::Chunk
            } else if let Some(length) = of("content-length") {
                Left::Length(length.parse().map_err(other)?)
            } else {
                Left::ToEnd
            };
            return Ok(true);
        }
        let Some(end) = there.iter().take(HEAD).position(|b| *b == b'\n') else {
            return if there.len() >= HEAD { Err(other("a chunk's length")) } else { Ok(false) };
        };
        let line = String::from_utf8_lossy(&there[..end]).trim().to_string();
        self.read.take(end + 1);
        if self.left == Left::Trailers {
            if line.is_empty() {
                self.left = Left::Nothing;
            }
        } else if !line.is_empty() {
            let length = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| other("a chunk's length"))?;
            self.left = if length == 0 { Left::Trailers } else { Left::InChunk(length) };
        }
        Ok(true)
    }
}

/// What a Set-Cookie sets.
fn cookie(field: &str) -> String {
    field.split(';').next().unwrap_or_default().trim().to_string()
}

fn refused(status: &str) -> io::Error {
    other(format!("the server answered HTTP {status}"))
}

impl<R: AsyncRead + Unpin> AsyncRead for Answer<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            let left = match s.left {
                Left::InChunk(0) => {
                    s.left = Left::Chunk;
                    continue;
                }
                Left::Nothing | Left::Length(0) => {
                    s.left = Left::Nothing;
                    return Poll::Ready(Ok(()));
                }
                Left::InChunk(n) | Left::Length(n) => n,
                Left::ToEnd => u64::MAX,
                Left::Head | Left::Chunk | Left::Trailers => {
                    if s.step()? {
                        continue;
                    }
                    s.read.rest();
                    if ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE))? == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    continue;
                }
            };
            let most = usize::try_from(left).unwrap_or(usize::MAX).min(buf.remaining());
            if s.read.is_empty() && most < pool::SIZE / 2 {
                // many small chunks in one read
                if ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE))? == 0 {
                    return Poll::Ready(if s.left == Left::ToEnd { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) });
                }
            }
            let n = if s.read.is_empty() {
                s.read.rest();
                let mut part = buf.take(most);
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                // SAFETY: `part` is buf's own unfilled room, n bytes of it filled
                unsafe { buf.assume_init(n) };
                buf.advance(n);
                n
            } else {
                let n = most.min(s.read.len());
                buf.put_slice(&s.read.bytes()[..n]);
                s.read.take(n);
                s.read.rest();
                n
            };
            match &mut s.left {
                Left::InChunk(left) | Left::Length(left) if n > 0 => *left -= n as u64,
                Left::InChunk(_) | Left::Length(_) if most > 0 => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                _ => {}
            }
            return Poll::Ready(Ok(()));
        }
    }
}

pub(crate) struct H2Down {
    answer: Option<h2::client::ResponseFuture>,
    receive: Option<h2::RecvStream>,
    data: Bytes,
    pub cookie: Option<String>,
}

impl H2Down {
    pub fn new(answer: h2::client::ResponseFuture) -> H2Down {
        H2Down { answer: Some(answer), receive: None, data: Bytes::new(), cookie: None }
    }

    pub fn answered(&self) -> bool {
        self.answer.is_none()
    }
}

impl AsyncRead for H2Down {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if let Some(answer) = &mut s.answer {
            let response = ready!(Pin::new(answer).poll(cx)).map_err(broken)?;
            s.answer = None;
            if response.status() != 200 && response.status() != 206 {
                return Poll::Ready(Err(refused(response.status().as_str())));
            }
            s.cookie = response.headers().get("set-cookie").and_then(|c| c.to_str().ok()).map(cookie);
            s.receive = Some(response.into_body());
        }
        while s.data.is_empty() {
            let Some(receive) = &mut s.receive else { return Poll::Ready(Ok(())) };
            match ready!(receive.poll_data(cx)) {
                Some(data) => {
                    s.data = data.map_err(broken)?;
                    let _ = receive.flow_control().release_capacity(s.data.len());
                }
                None => s.receive = None,
            }
        }
        let n = s.data.len().min(buf.remaining());
        buf.put_slice(&s.data[..n]);
        s.data.advance(n);
        Poll::Ready(Ok(()))
    }
}

/// A stream the server reset, or a connection that broke.
fn broken(e: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, format!("HTTP/2: {e}"))
}

pub(crate) struct H2Up(pub h2::SendStream<Bytes>);

impl AsyncWrite for H2Up {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let send = &mut self.get_mut().0;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(reserve(send, data.len(), cx))?.min(data.len());
        send.send_data(Bytes::copy_from_slice(&data[..n]), false).map_err(broken)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().0.send_data(Bytes::new(), true).map_err(broken))
    }
}

pub(crate) struct H3Up {
    io: quinn::SendStream,
    out: Buffer,
}

impl H3Up {
    pub fn new(io: quinn::SendStream) -> H3Up {
        H3Up { io, out: Buffer::default() }
    }
}

impl AsyncWrite for H3Up {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        let data = &data[..data.len().min(pool::SIZE - 16)];
        let mut header = Vec::with_capacity(9);
        h3::varint(h3::DATA, &mut header);
        h3::varint(data.len() as u64, &mut header);
        s.out.put(&header);
        s.out.put(data);
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        pool::drain(&mut s.io, &mut s.out, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

pub(crate) struct H3Down {
    io: quinn::RecvStream,
    read: Buffer,
    /// what is left of the DATA frame
    left: u64,
    pub answered: bool,
    pub cookie: Option<String>,
}

impl H3Down {
    pub fn new(io: quinn::RecvStream) -> H3Down {
        H3Down { io, read: Buffer::default(), left: 0, answered: false, cookie: None }
    }
}

impl AsyncRead for H3Down {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            let there = s.read.bytes();
            if s.left > 0 && !there.is_empty() {
                let n = usize::try_from(s.left).unwrap_or(usize::MAX).min(there.len()).min(buf.remaining());
                buf.put_slice(&there[..n]);
                s.read.take(n);
                s.read.rest();
                s.left -= n as u64;
                return Poll::Ready(Ok(()));
            }
            if s.left == 0
                && let Some((kind, a)) = h3::read_varint(there)
                && let Some((length, b)) = h3::read_varint(&there[a..])
            {
                if kind == h3::DATA {
                    s.read.take(a + b);
                    s.left = length;
                    continue;
                }
                let length = usize::try_from(length).ok().filter(|n| *n <= HEAD).ok_or_else(|| other("an HTTP/3 frame too long"))?;
                if there.len() >= a + b + length {
                    if kind == h3::HEADERS && !s.answered {
                        let head = &there[a + b..a + b + length];
                        match h3::status(head) {
                            Some(200 | 206) => {
                                s.answered = true;
                                s.cookie = h3::fields(head).and_then(|f| f.into_iter().find(|(name, _)| name == "set-cookie")).map(|(_, value)| cookie(&value));
                            }
                            Some(100..=199) => {}
                            status => return Poll::Ready(Err(refused(&status.map_or("with no status".into(), |s| s.to_string())))),
                        }
                    }
                    s.read.take(a + b + length);
                    continue;
                }
            }
            s.read.rest();
            if ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE))? == 0 {
                return Poll::Ready(if s.left == 0 && s.read.is_empty() { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    fn config(settings: Value) -> Config {
        Config::parse(&settings, "h.test", None, false).unwrap()
    }

    #[test]
    fn what_a_config_says() {
        let c = config(json!({"mode": "stream-up", "path": "a?x=1", "xPaddingBytes": "100-200", "headers": {"X-A": "b"}}));
        assert_eq!((c.mode, c.version, &c.path[..], &c.query[..], &c.host[..]), (Mode::StreamUp, Version::H1, "/a/", "x=1", "h.test"));
        assert_eq!((c.padding.unwrap().length, c.xmux.connections), ((100, 200), (3, 3)));
        // sing-box's names, and a range as an object
        let c = config(json!({"x_padding_bytes": {"from": 5, "to": 9}, "sc_max_each_post_bytes": 1000, "xmux": {"max_concurrency": "16-32"}}));
        assert_eq!((c.mode, c.padding.unwrap().length, c.post, c.xmux.concurrency, c.xmux.connections), (Mode::PacketUp, (5, 9), (1000, 1000), (16, 32), (0, 0)));
        let over = |alpn: &[&str], reality| {
            let alpn: Vec<String> = alpn.iter().map(|a| a.to_string()).collect();
            let c = Config::parse(&json!({}), "h", Some(&alpn), reality).unwrap();
            (c.version, c.mode)
        };
        assert_eq!(over(&["h2", "http/1.1"], false), (Version::H2, Mode::PacketUp));
        assert_eq!(over(&["h3"], false), (Version::H3, Mode::PacketUp));
        assert_eq!(over(&["http/1.1"], false), (Version::H1, Mode::PacketUp));
        assert_eq!(over(&[], true), (Version::H2, Mode::StreamOne), "REALITY's auto");
        for bad in [json!({"mode": "x"}), json!({"path": "/a b"}), json!({"path": "/a\r\nHost: x"}), json!({"headers": {"A": "b\r\nC: d"}}), json!({"mode": "stream-one", "download": {}}), json!({"xPaddingBytes": "a-b"}), json!({"uplinkDataPlacement": "cookie", "mode": "stream-up"})] {
            assert!(Config::parse(&bad, "h", None, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn requests_are_xrays() {
        let c = config(json!({"mode": "packet-up", "path": "/p?k=v", "xPaddingBytes": 100}));
        let r = c.request("POST", "sid", Some(3), false);
        let text = r.h1("h.test", Some(5), false);
        assert!(text.starts_with("POST /p/sid/3?k=v HTTP/1.1\r\nHost: h.test\r\nUser-Agent: Mozilla/5.0"), "{text}");
        assert!(text.contains(&format!("\r\nReferer: http://h.test/p/?x_padding={}\r\n", "X".repeat(100))) && text.ends_with("Content-Length: 5\r\n\r\n"), "{text}");
        let text = c.request("POST", "sid", None, true).h1("h.test", None, true);
        assert!(text.contains("\r\nContent-Type: application/grpc\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"), "{text}");
        // everything somewhere else
        let c = config(json!({"xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "pad", "xPaddingMethod": "tokenish", "xPaddingBytes": 50, "sessionIDPlacement": "cookie",
            "seqPlacement": "query", "uplinkDataPlacement": "header", "uplinkHTTPMethod": "get", "sessionIDTable": "hex", "sessionIDLength": 8, "uplinkChunkSize": 64, "headers": {"User-Agent": "me"}}));
        assert!(c.name().len() == 8 && c.name().bytes().all(|b| b.is_ascii_hexdigit()));
        let (r, body) = c.post("sid", 7, vec![0xff; 60]);
        let text = r.h1("h.test", Some(body.len()), false);
        assert!(text.starts_with("GET /?x_seq=7 HTTP/1.1\r\n") && body.is_empty() && !text.contains("Mozilla") && !text.contains("Content-Length"), "{text}");
        assert!(text.contains(&format!("\r\nX-Data-0: {}\r\nX-Data-1: {}\r\n", "_".repeat(64), "_".repeat(16))), "{text}");
        assert!(text.contains("\r\nCookie: pad=") && text.contains("; x_session=sid\r\n"), "{text}");
        assert!((50..=90).contains(&padding(50, true).len()));
        let name = config(json!({})).name();
        assert!(name.len() == 36 && name.as_bytes()[14] == b'4' && vmess_reads(&name), "{name}");
    }

    fn vmess_reads(uuid: &str) -> bool {
        crate::vmess::parse_uuid(uuid).is_some()
    }

    /// However the answer is cut: chunks, their extensions and trailers; a length; to the end; a refusal.
    #[tokio::test]
    async fn answers_are_read() {
        for (wire, wanted, again) in [
            (&b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nA;x=y\r\n0123456789\r\n0\r\nT: 1\r\n\r\n"[..], Ok("abc0123456789"), true),
            (b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nabcd", Ok("abcd"), true),
            (b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nConnection: close\r\n\r\n", Ok(""), false),
            (b"HTTP/1.1 200 OK\r\n\r\nto the end", Ok("to the end"), false),
            (b"HTTP/1.1 404 Not Found\r\n\r\n", Err("XHTTP: the server answered HTTP 404"), false),
            (b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nabcd", Err("unexpected end of file"), false),
        ] {
            for piece in [1, 2, 5, 1000] {
                let (near, mut far) = tokio::io::duplex(1 << 16);
                let send = async {
                    for part in wire.chunks(piece) {
                        far.write_all(part).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    drop(far);
                };
                let mut answer = Answer::new(near);
                let mut got = String::new();
                let (_, read) = tokio::join!(send, answer.read_to_string(&mut got));
                assert_eq!(read.map(|_| got).map_err(|e| e.to_string()), wanted.map(String::from).map_err(String::from), "{piece}");
                assert_eq!(answer.again(), again);
            }
        }
    }

    /// Xray's defaults: three connections, the streams spread on them; and a connection's uses.
    #[test]
    fn connections_are_shared() {
        let mut mux = Mux::default();
        let x = config(json!({})).xmux;
        let taken: Vec<_> = (0..9).map(|_| mux.pick(&x)).collect();
        assert_eq!(mux.all.len(), 3);
        taken[0].0.requests.store(0, Ordering::Relaxed);
        mux.pick(&x);
        assert!(mux.all.len() == 3 && !mux.all.iter().any(|s| Arc::ptr_eq(&s.0, &taken[0].0)), "a used up one is replaced");
        let mut mux = Mux::default();
        let x = config(json!({"xmux": {"maxConcurrency": 2, "cMaxReuseTimes": 3}})).xmux;
        let held: Vec<_> = (0..3).map(|_| mux.pick(&x)).collect();
        assert_eq!(mux.all.len(), 2, "two streams at once on one");
        drop(held);
        (0..3).for_each(|_| drop(mux.pick(&x)));
        (0..3).for_each(|_| drop(mux.pick(&x)));
        assert!(mux.all.iter().all(|s| s.1 <= 3));
    }
}
