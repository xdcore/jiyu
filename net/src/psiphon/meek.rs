//! Meek: SSH's bytes in HTTP requests and their answers, straight to a server or through a CDN that has one behind it.
//!
//! The server takes a session's requests one after another: it reads one's body whole, then answers with what comes for the
//! client, until nothing has for 10 ms. So nothing reaches it while an answer goes on, and what comes for the client waits
//! for the next request. A second request sent while the first is answered waits there, and goes on at once; but where they
//! are read in one order only, no more than that one may, as two on their way at once may come in any. A request that the connection broke under
//! is asked again: the server knows one it has read by its body's sum, and answers again from the byte it is told.

use crate::h3;
use crate::noise::random_bytes;
use crate::pool::{self, Buffer};
use crate::ssh::Turns;
use crate::v2ray::Stream;
use crate::xhttp::{Answer, H2Down, H3Down};
use base64::Engine;
use bytes::Bytes;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, ReadHalf, WriteHalf};
use tokio::time::Instant;

/// A request's body at most: what HTTP/2 lets one have at first, and a byte less than the server does. One more would wait
/// for a way there and back
const MOST: usize = (64 << 10) - 1;
/// What the server takes for one of many, whose answer it keeps short
const LONG: usize = 8 << 10;
/// How many requests a server is asked at once with nothing between that may change their order
const AHEAD: usize = 8;
/// From something said to the next request with nothing to say, twice as long after each, and at most
const GAP: Duration = Duration::from_millis(15);
/// And at least, once nothing more came and nobody waits for anything
const QUIET_GAP: Duration = Duration::from_millis(500);
const LONGEST_GAP: Duration = Duration::from_secs(5);
/// What the app is given to answer what came: its request would wait for that of one with nothing to say
const REACT: Duration = Duration::from_millis(20);
/// How long a little waits for more to go with it: while others are on their way, or something just came for SSH to answer
const GATHER: Duration = Duration::from_millis(3);
/// Silence in the answer asked for first, after which its connection is over; and how long one is asked for again: the
/// server forgets a session after 45 s
const SILENCE: Duration = Duration::from_secs(10);
const PATIENCE: Duration = Duration::from_secs(35);

type Future<T> = Pin<Box<dyn std::future::Future<Output = io::Result<T>> + Send>>;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// A server, or what is in front of it.
pub(super) struct Config {
    /// what the Host header names
    pub host: String,
    /// its meekObfuscatedKey and meekCookieEncryptionPublicKey
    pub key: String,
    pub public: String,
    pub protocol: String,
    /// it reads the requests of an HTTP/1.1 connection one after another, however many there are
    pub pipelined: bool,
}

/// A connection for requests.
pub(super) enum Wire {
    H1 { read: Answer<ReadHalf<Stream>>, write: WriteHalf<Stream>, out: Buffer },
    H2(h2::client::SendRequest<Bytes>),
    H3 { conn: quinn::Connection, _control: quinn::SendStream },
}

impl Wire {
    pub async fn new(io: Stream, h2: bool) -> io::Result<Wire> {
        if h2 {
            return Ok(Wire::H2(crate::v2ray::h2_connect(io).await?.0));
        }
        let (read, write) = tokio::io::split(io);
        Ok(Wire::H1 { read: Answer::new(read), write, out: Buffer::default() })
    }
}

/// How another connection is made.
pub(super) type Reach = Box<dyn Fn() -> Future<Wire> + Send + Sync>;

/// A request not answered whole yet.
struct Asked {
    body: Bytes,
    answer: Down,
    /// which connection it is on
    line: usize,
    /// its answer's bytes that came, and the first of them
    came: usize,
    first: Vec<u8>,
    /// it is asked again, and may be answered with the answer before it once more
    doubtful: bool,
}

enum Down {
    /// on the connection, after those asked before it
    H1,
    H2(H2Down),
    H3Asking(Future<quinn::RecvStream>),
    H3(H3Down),
    /// none: its connection broke, or took no more requests
    Lost,
}

/// NaCl's box for `public`, its nonce zeros, after the key it was made with.
fn sealed(text: &[u8], public: &[u8; 32]) -> Vec<u8> {
    use poly1305::universal_hash::KeyInit;
    use salsa20::cipher::{KeyIvInit, StreamCipher};
    let (ours, private) = crate::sealed::x25519();
    let mut shared = [0; 32];
    // SAFETY: three buffers of 32 bytes
    unsafe { btls_sys::X25519(shared.as_mut_ptr(), private.as_ptr(), public.as_ptr()) };
    let key = salsa20::hsalsa::<salsa20::cipher::consts::U10>(&shared.into(), &[0; 16].into());
    let mut cipher = salsa20::XSalsa20::new(&key, &[0; 24].into());
    let (mut once, mut text) = ([0; 32], text.to_vec());
    cipher.apply_keystream(&mut once);
    cipher.apply_keystream(&mut text);
    let tag = poly1305::Poly1305::new(&once.into()).compute_unpadded(&text);
    [&ours[..], &tag, &text].concat()
}

/// The cookie a session begins with: "name=value".
fn cookie(config: &Config) -> io::Result<String> {
    let base64 = base64::engine::general_purpose::STANDARD;
    let public = base64.decode(&config.public).ok().and_then(|k| k.try_into().ok()).ok_or_else(|| other("the server's meek key"))?;
    let says = serde_json::json!({"v": 3, "t": config.protocol}).to_string();
    let (mut message, mut up, _) = crate::ssh::hide(&config.key, 256)?;
    let text = sealed(says.as_bytes(), &public);
    let mut hidden = vec![0; text.len()];
    up.update(&text, &mut hidden)?;
    message.extend(hidden);
    Ok(format!("{}={}", char::from(b'A' + random_bytes(1)[0] % 26), base64.encode(message)))
}

/// A session of the server's: what is written comes out there, and the other way.
/// `turns`: how SSH's channels do.
pub(super) async fn connect(config: Config, reach: Reach, turns: Arc<Turns>) -> io::Result<Stream> {
    let wire = reach().await?;
    let (near, app) = tokio::io::duplex(256 << 10);
    let now = Instant::now();
    let mut meek = Meek {
        cookie: cookie(&config)?, config, reach, turns, known: false, lines: [Line { wire: Some(wire), dial: None }, Line::default()],
        asked: VecDeque::new(), app, ended: false, up: Buffer::default(), since: None, down: Buffer::default(), last: vec![], gap: GAP,
        sent: now, heard: now, took: now, lost: None, tries: 0, timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
    };
    let why = Arc::new(OnceLock::new());
    let session = Session { io: near, why: why.clone() };
    tokio::spawn(async move {
        if let Err(e) = std::future::poll_fn(|cx| meek.poll(cx)).await {
            let _ = why.set(e.to_string());
        }
    });
    Ok(Box::new(session))
}

/// SSH's side of a session, with what ended it.
struct Session {
    io: DuplexStream,
    why: Arc<OnceLock<String>>,
}

impl AsyncRead for Session {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        Poll::Ready(match self.why.get().filter(|_| buf.filled().len() == before) {
            Some(why) => Err(other(why)),
            None => Ok(()),
        })
    }
}

impl AsyncWrite for Session {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A connection, or one that is being made.
#[derive(Default)]
struct Line {
    wire: Option<Wire>,
    dial: Option<Future<Wire>>,
}

struct Meek {
    config: Config,
    reach: Reach,
    turns: Arc<Turns>,
    /// what names the session, and whether the server gave it
    cookie: String,
    known: bool,
    /// the second only where a request may not follow another on the same
    lines: [Line; 2],
    asked: VecDeque<Asked>,
    /// SSH's side, and whether it is done
    app: DuplexStream,
    ended: bool,
    /// what it wrote, since when, and what is for it
    up: Buffer,
    since: Option<Instant>,
    down: Buffer,
    /// how the last whole answer began
    last: Vec<u8>,
    gap: Duration,
    /// the last request, and the last byte of the oldest answer or its turn
    sent: Instant,
    heard: Instant,
    /// the last bytes for the app
    took: Instant,
    /// since when the request there is waits for a connection to be asked again on, and how many were tried
    lost: Option<Instant>,
    tries: u32,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl Meek {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut wake = Instant::now() + LONGEST_GAP;
            let _ = pool::drain(&mut self.app, &mut self.down, cx)?;
            if self.down.is_empty() && self.listen(cx)? {
                continue;
            }
            if !self.ended && self.up.len() < MOST {
                let most = MOST - self.up.len();
                if let Poll::Ready(n) = self.up.poll_fill(&mut self.app, cx, most)? {
                    self.ended = n == 0;
                    self.since.get_or_insert_with(Instant::now);
                    continue;
                }
            }
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            if self.dialled(cx)? || self.again(&mut wake)? || self.ask(&mut wake)? {
                continue;
            }
            let mut broken = None;
            for (i, line) in self.lines.iter_mut().enumerate() {
                if let Some(Wire::H1 { write, out, .. }) = &mut line.wire
                    && let Poll::Ready(Err(e)) = pool::drain(write, out, cx).map_ok(|()| Pin::new(write).poll_flush(cx))
                {
                    broken = Some((i, e));
                }
            }
            if self.asked.front().is_some_and(|a| !matches!(a.answer, Down::Lost)) {
                if self.heard.elapsed() > SILENCE {
                    broken = Some((self.asked[0].line, io::ErrorKind::TimedOut.into()));
                }
                wake = wake.min(self.heard + SILENCE);
            }
            if let Some((line, e)) = broken {
                self.broken(line, e)?;
                continue;
            }
            self.timer.as_mut().reset(wake);
            if std::future::Future::poll(self.timer.as_mut(), cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    /// Takes what there is of the oldest answer; false: nothing.
    fn listen(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        // one the server closes while nothing is asked on it
        for (i, line) in self.lines.iter_mut().enumerate() {
            if let Some(Wire::H1 { read, out, .. }) = &mut line.wire
                && out.is_empty()
                && !self.asked.iter().any(|a| a.line == i)
                && self.down.poll_fill(read, cx, 1).is_ready()
            {
                line.wire = None;
            }
        }
        let Some(asked) = self.asked.front_mut() else { return Ok(false) };
        let line = asked.line;
        let mut from: &mut (dyn AsyncRead + Unpin + Send) = match (&mut asked.answer, &mut self.lines[line].wire) {
            (Down::H1, Some(Wire::H1 { read, .. })) => read,
            (Down::H1 | Down::Lost, _) => return Ok(false),
            (Down::H2(down), _) => down,
            (Down::H3(down), _) => down,
            (Down::H3Asking(asking), _) => {
                match asking.as_mut().poll(cx) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Ok(io)) => asked.answer = Down::H3(H3Down::new(io)),
                    Poll::Ready(Err(e)) => self.broken(line, e)?,
                }
                return Ok(true);
            }
        };
        let read = self.down.poll_fill(&mut from, cx, pool::SIZE);
        let cookie = match (&mut asked.answer, &mut self.lines[line].wire) {
            (Down::H1, Some(Wire::H1 { read, .. })) => read.cookie.take(),
            (Down::H2(down), _) => down.cookie.take(),
            (Down::H3(down), _) => down.cookie.take(),
            _ => None,
        };
        if let Some(cookie) = cookie.filter(|_| !self.known) {
            (self.cookie, self.known) = (cookie, true);
        }
        let n = match read {
            Poll::Pending => return Ok(false),
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => {
                self.broken(line, e)?;
                return Ok(true);
            }
        };
        (self.heard, self.tries) = (Instant::now(), 0);
        if asked.first.len() < 32 {
            let more = &self.down.bytes()[..n.min(32 - asked.first.len())];
            asked.first.extend_from_slice(more);
        }
        asked.came += n;
        if asked.doubtful {
            // the server had not read it, and gives the answer it gave last
            if !self.last.is_empty() && asked.first.starts_with(&self.last) {
                self.down.clear();
            } else if n > 0 && self.last.starts_with(&asked.first) {
                return Err(other("meek: an answer that may be another's"));
            } else {
                asked.doubtful = false;
            }
        }
        if n > 0 {
            (self.gap, self.took) = (GAP, self.heard);
            return Ok(true);
        }
        let done = self.asked.pop_front().expect("looked at above");
        if done.came == 0 && self.known && self.turns.waiting.load(Ordering::Relaxed) == 0 {
            self.gap = self.gap.max(QUIET_GAP);
        }
        self.last = done.first;
        if let Some(Wire::H1 { read, .. }) = &mut self.lines[line].wire {
            read.next();
        }
        if !self.known {
            return Err(other("meek: an answer of no server of Psiphon's"));
        }
        Ok(true)
    }

    /// A connection is over: what was asked on it is asked again on another, one after another. The server has the answer to
    /// one alone; had it come to the next already, SSH finds the bytes that are missing.
    fn broken(&mut self, line: usize, e: io::Error) -> io::Result<()> {
        self.lines[line].wire = None;
        let first = self.asked.front().is_some_and(|a| a.line == line);
        let (lost, there): (Vec<_>, Vec<_>) = self.asked.iter_mut().partition(|a| a.line == line);
        if lost.is_empty() {
            return Ok(());
        }
        let since = *self.lost.get_or_insert_with(Instant::now);
        // one on another connection goes on without what the first still had, and a session the server has not named is none
        if first && !there.is_empty() || !self.known || since.elapsed() > PATIENCE || e.to_string().contains("HTTP 4") {
            return Err(e);
        }
        lost.into_iter().for_each(|a| a.answer = Down::Lost);
        Ok(())
    }

    /// Takes the connections that are there now; false: none is.
    fn dialled(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        for line in &mut self.lines {
            let Some(Poll::Ready(made)) = line.dial.as_mut().map(|dial| dial.as_mut().poll(cx)) else { continue };
            line.dial = None;
            match made {
                Ok(wire) => line.wire = Some(wire),
                Err(e) if self.lost.is_some_and(|since| since.elapsed() > PATIENCE) => return Err(e),
                Err(_) => self.sent = Instant::now(),
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// The connection to use where any will do: one that is there.
    fn either(&self) -> usize {
        usize::from(self.lines[0].wire.is_none() && self.lines[1].wire.is_some())
    }

    /// Whether there is a connection at `line`; else one is made, a while after the second in a row that failed.
    fn there(&mut self, line: usize, wake: &mut Instant) -> bool {
        if self.lines[line].wire.is_none() && self.lines[line].dial.is_none() {
            let at = self.sent + Duration::from_millis(250) * (1 << self.tries.min(5));
            if self.tries > 1 && Instant::now() < at {
                *wake = at.min(*wake);
                return false;
            }
            self.lines[line].dial = Some((self.reach)());
            self.tries += 1;
            // for the new one to be looked at
            *wake = Instant::now();
        }
        self.lines[line].wire.is_some()
    }

    /// Asks again what a connection broke under, once there is another.
    fn again(&mut self, wake: &mut Instant) -> io::Result<bool> {
        let line = self.either();
        if !matches!(self.asked.front(), Some(Asked { answer: Down::Lost, .. })) || !self.there(line, wake) {
            return Ok(false);
        }
        self.heard = Instant::now();
        let mut asked = self.asked.pop_front().expect("looked at above");
        let body = if asked.came > 0 { Bytes::new() } else { asked.body.clone() };
        (asked.line, asked.doubtful) = (line, body.is_empty() && asked.came == 0);
        asked.answer = self.put(line, &body, Some(asked.came));
        self.asked.push_front(asked);
        self.lost = self.asked.iter().any(|a| matches!(a.answer, Down::Lost)).then_some(self.heard);
        Ok(true)
    }

    /// Sends a request; lost: the connection takes no more, whatever comes of those before it there.
    fn put(&mut self, line: usize, body: &Bytes, from: Option<usize>) -> Down {
        self.send(line, body, from).unwrap_or_else(|_| {
            self.lines[line].wire = None;
            self.lost.get_or_insert_with(Instant::now);
            Down::Lost
        })
    }

    /// How many requests the server has not begun to answer.
    fn unanswered(&self) -> usize {
        let mut seen = [false; 2];
        let answered = |a: &&Asked| match (&a.answer, &self.lines[a.line].wire) {
            // only the first of a connection can be
            (Down::H1, Some(Wire::H1 { read, .. })) => !std::mem::replace(&mut seen[a.line], true) && read.answered(),
            (Down::H2(down), _) => down.answered(),
            (Down::H3(down), _) => down.answered,
            _ => false,
        };
        self.asked.len() - self.asked.iter().filter(answered).count()
    }

    /// The connection for the next request, beside those that are on their way; None: it has to wait for one of them.
    fn line(&self, unanswered: usize) -> Option<usize> {
        let Some(last) = self.asked.back() else { return Some(self.either()) };
        match &self.lines[last.line].wire {
            _ if !self.known || self.lost.is_some() => None,
            Some(Wire::H1 { .. }) if self.config.pipelined => (unanswered < AHEAD).then_some(last.line),
            _ if unanswered > 0 => None,
            Some(Wire::H1 { .. }) => (self.asked.len() == 1).then_some(1 - last.line),
            _ => Some(last.line),
        }
    }

    /// Sends the next request, if it is time; `wake`: when it will be.
    fn ask(&mut self, wake: &mut Instant) -> io::Result<bool> {
        let unanswered = self.unanswered();
        let Some(line) = self.line(unanswered) else { return Ok(false) };
        // one with nothing to say, with others before it: to a server that has said nothing to those yet, which then hears it
        // the sooner once there is something
        if self.up.is_empty() && (!self.known || !self.asked.is_empty() && unanswered < self.asked.len()) {
            return Ok(false);
        }
        let mut at = (self.sent + self.gap).max(self.took + REACT);
        if let Some(since) = self.since.filter(|_| !self.up.is_empty()) {
            at = if self.up.len() >= MOST / 4 { since } else if unanswered == 0 { since.max(self.took + GATHER) } else { since + GATHER };
        }
        if at > Instant::now() {
            *wake = at.min(*wake);
            return Ok(false);
        }
        if !self.there(line, wake) {
            return Ok(false);
        }
        let mut length = self.up.len();
        // the answer to a long one ends with the first thing the server has to say, and it has more to say here than one: how
        // much it takes, for a piece each. That to a short one goes on until it has said it all
        if !self.config.pipelined && (LONG..LONG * 3).contains(&length) && self.turns.starved.load(Ordering::Relaxed) {
            length = LONG - 1;
        }
        let taken = self.up.take(length);
        let body = Bytes::copy_from_slice(self.up.at(taken));
        self.up.rest();
        self.since = self.since.filter(|_| !self.up.is_empty());
        // no two of the same length after each other
        self.gap = if body.is_empty() { (self.gap * 2).min(LONGEST_GAP) * crate::sealed::between(80, 121) / 100 } else { GAP };
        self.sent = Instant::now();
        if self.asked.is_empty() {
            self.heard = self.sent;
        }
        let answer = self.put(line, &body, None);
        self.asked.push_back(Asked { body, answer, line, came: 0, first: vec![], doubtful: false });
        Ok(true)
    }

    /// A request on the connection at `line`; `from`: it is asked again, its answer from that byte on.
    fn send(&mut self, line: usize, body: &Bytes, from: Option<usize>) -> io::Result<Down> {
        let (length, range) = (body.len().to_string(), from.map(|n| format!("bytes={n}-")));
        let agent = crate::tls::user_agent();
        let mut fields = vec![("user-agent", &*agent), ("content-length", &length), ("content-type", "application/octet-stream"), ("cookie", &self.cookie)];
        fields.extend(range.as_ref().map(|r| ("range", r.as_str())));
        match self.lines[line].wire.as_mut().expect("asked for") {
            Wire::H1 { out, .. } => {
                let mut head = format!("POST / HTTP/1.1\r\nHost: {}\r\n", self.config.host);
                for (name, value) in fields {
                    // as browsers write them
                    let name = name.split('-').map(|w| w[..1].to_uppercase() + &w[1..]).collect::<Vec<_>>().join("-");
                    head += &format!("{name}: {value}\r\n");
                }
                out.put(head.as_bytes());
                out.put(b"\r\n");
                out.put(body);
                Ok(Down::H1)
            }
            Wire::H2(sender) => {
                let mut request = http::Request::post(format!("https://{}/", self.config.host));
                for (name, value) in fields {
                    request = request.header(name, value);
                }
                let (answer, mut send) = sender.send_request(request.body(()).map_err(other)?, body.is_empty()).map_err(other)?;
                if !body.is_empty() {
                    send.send_data(body.clone(), true).map_err(other)?;
                }
                Ok(Down::H2(H2Down::new(answer)))
            }
            Wire::H3 { conn, .. } => {
                let mut all = vec![(":method", "POST"), (":authority", self.config.host.as_str()), (":scheme", "https"), (":path", "/")];
                all.extend(fields);
                let mut message = h3::frame(h3::HEADERS, &h3::request(&all));
                if !body.is_empty() {
                    message.extend(h3::frame(h3::DATA, body));
                }
                let conn = conn.clone();
                Ok(Down::H3Asking(Box::pin(async move {
                    let (mut send, receive) = conn.open_bi().await.map_err(other)?;
                    send.write_all(&message).await.map_err(other)?;
                    let _ = send.finish();
                    Ok(receive)
                })))
            }
        }
    }
}
