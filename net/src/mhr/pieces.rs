//! MHR with a server of the user's own behind it, which carries what the script's requests alone cannot: any connection, any datagram.
//! After meek: a stream of bytes each way, in pieces, each piece a request of its own to jiyu-mhr (jiyu_serverside), which the script
//! fetches as it does any page. In the stream is VMess over gRPC, so Google sees neither sites nor what is said.
//!
//! The script, and the relay after an error, may send a request twice, and many on their way at once come in any order. So each has a
//! number: the server takes what goes up in their order, and a number that comes again gets the answer it got.
//!
//! Each costs one of the fetches Google gives an account for a day. So the server holds one with nothing to answer till there is something,
//! and once nobody has said anything for a while the next waits, longer each time, as Psiphon's meek does: a tunnel nobody uses is silent.

use super::{Options, Relay, Request};
use crate::relay;
use crate::v2ray::{Outbound, Stream, Transport};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

/// gRPC's service in the stream
pub const SERVICE: &str = "jiyu";
/// Before a request's piece: its session, its number, the lowest number that waits for an answer still, and the longest answer wanted, with
/// this bit when it is to be answered at once: after a piece this long more may be to go up, which may wait for that
const HEAD: usize = 36;
const AT_ONCE: u32 = 1 << 31;
const LONG: usize = 16 << 10;
/// Before an answer's piece: where in the stream it begins, with this bit when the stream ends there
const PLACE: usize = 8;
const ENDS: u64 = 1 << 63;
/// A piece at most
const UP: usize = 256 << 10;
const DOWN: usize = 1 << 20;
/// Requests at once at most: an account may run 30 scripts
const MOST: usize = 8;
/// A piece that took this long waited for the line, and all that comes after it waits behind it
const FULL: Duration = Duration::from_secs(4);
/// How much is on its way at first, and at least
const FLIGHT: usize = 256 << 10;
const LEAST: usize = 64 << 10;
/// How long what goes up waits for more to go with it, twice as long for each piece on its way
const GATHER: Duration = Duration::from_millis(50);
/// And what goes down, at the server
const GATHER_DOWN: Duration = Duration::from_millis(60);
/// The server answers by then, if with nothing: the script's fetch ends after a minute
const HOLD: Duration = Duration::from_secs(25);
/// Silence after which a request with nothing to send waits: so long at first, twice as long after each that got nothing, and at most.
/// What goes up ends it at once; what comes for the client waits for the next request
const LIVELY: Duration = Duration::from_secs(20);
const GAP: Duration = Duration::from_secs(15);
const LONGEST_GAP: Duration = Duration::from_secs(300);
/// How long a request is sent again before the session is given up, and a session that says nothing kept: past the longest gap
const PATIENCE: Duration = Duration::from_secs(60);
const FORGET: Duration = Duration::from_secs(720);
/// How far the numbers on their way may be apart
const APART: u64 = 64;
/// What the server keeps for a client till it is known to have it
const ROOM: usize = 8 << 20;
/// What waits between gRPC and the pieces: more only queues
const BETWEEN: usize = 64 << 10;
/// Sessions at once at most
const SESSIONS: usize = 256;

/// The user's server, as jiyu-mhr prints it: http://ID@ADDRESS:PORT/PATH
#[derive(Clone, Debug, PartialEq)]
pub struct Own {
    url: String,
    id: String,
}

impl Own {
    /// Settings > MHR's; None: there is none, and MHR carries web requests alone.
    pub fn from_settings(s: &Value) -> Result<Option<Own>, String> {
        let line = s["mhr"]["server"].as_str().unwrap_or("").trim();
        if line.is_empty() {
            return Ok(None);
        }
        let parts = line.split_once("://").filter(|(scheme, _)| matches!(*scheme, "http" | "https")).and_then(|(scheme, rest)| Some((scheme, rest.split_once('@')?)));
        let own = parts.map(|(scheme, (id, rest))| Own { url: format!("{scheme}://{rest}"), id: id.into() });
        let whole = |own: &Own| own.url.parse::<http::Uri>().is_ok_and(|u| u.host().is_some() && u.path().len() > 1) && crate::vmess::Client::new(&own.id, "auto", false).is_ok();
        own.filter(whole).map(Some).ok_or("MHR: your server's line is not whole: paste all that jiyu-mhr printed".into())
    }

    /// The way through it: a proxy like any other.
    pub(crate) async fn open(&self, settings: &Value, dial: super::Dial) -> Result<(relay::Client, Outbound), String> {
        let relay = Relay::new(Options::from_settings(settings)?, dial);
        // the front's scan is no part of a handshake
        relay.front().await?;
        let url = self.url.clone();
        let dial: super::Dial = Arc::new(move |_| {
            let (relay, url) = (relay.clone(), url.clone());
            Box::pin(async move { Ok(crate::roam::Roaming::near(begin(relay, url).await.map_err(io::Error::other)?)) })
        });
        // no address of it is ever dialled
        let mut way = Outbound::new(vec![SocketAddr::from(([127, 0, 0, 1], 80))], None, Transport::Grpc { service: SERVICE.into() }, dial);
        // a request that fails tells as much as a ping, each of which would cost a fetch
        way.slow = true;
        drop(way.open().await.map_err(|e| e.to_string())?);
        Ok((relay::Client::Vmess(crate::vmess::Client::new(&self.id, "auto", false)?), way))
    }
}

/// A session of the client's.
struct Session {
    relay: Arc<Relay>,
    url: String,
    id: [u8; 16],
}

impl Session {
    /// One request till it is answered: where its piece of the stream down begins, and the piece, `most` at most.
    async fn ask(&self, n: u64, low: u64, most: u32, piece: &[u8]) -> Result<(u64, Vec<u8>), String> {
        let body = [&self.id[..], &n.to_be_bytes(), &low.to_be_bytes(), &most.to_be_bytes(), piece].concat();
        let request = Request { method: "POST".into(), url: self.url.clone(), body, content_type: "application/octet-stream".into(), ..Default::default() };
        let (mut failing, mut wait) = (None, Duration::from_millis(500));
        loop {
            let why = match self.relay.alone(request.clone()).await {
                Ok(mut a) if a.status == 200 && a.body.len() >= PLACE => {
                    let piece = a.body.split_off(PLACE);
                    return Ok((u64::from_be_bytes(a.body.try_into().expect("8 bytes")), piece));
                }
                Ok(a) if (400..500).contains(&a.status) && n == 0 => return Err("MHR: your server does not know this line: paste the one that jiyu-mhr prints now".into()),
                Ok(a) if (400..500).contains(&a.status) => return Err("MHR: your server has ended the session".into()),
                Ok(a) => format!("MHR: your server answered {}", a.status),
                Err(e) => e,
            };
            // whoever connects is told at once; the relay has tried its ways already
            if n == 0 || failing.get_or_insert_with(Instant::now).elapsed() > PATIENCE {
                return Err(why);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(8));
        }
    }
}

/// A new session: what is written comes out at the server, and the other way.
async fn begin(relay: Arc<Relay>, url: String) -> Result<DuplexStream, String> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|e| e.to_string())?;
    let session = Arc::new(Session { relay, url, id });
    // answered at once: the server is there, and it is ours
    session.ask(0, 0, 0, &[]).await?;
    let (near, app) = tokio::io::duplex(BETWEEN);
    tokio::spawn(async move { carry(session, near).await });
    Ok(app)
}

/// Whether a request with nothing to send goes now.
struct Quiet {
    spoke: Instant,
    gap: Duration,
    till: Option<Instant>,
}

impl Quiet {
    fn new(now: Instant) -> Quiet {
        Quiet { spoke: now, gap: GAP, till: None }
    }

    /// The last request there was got nothing.
    fn nothing(&mut self, now: Instant) {
        if now - self.spoke >= LIVELY {
            self.till = Some(now + self.gap);
            self.gap = (self.gap * 2).min(LONGEST_GAP);
        }
    }
}

/// How much may be on its way, by how long it takes: what a slow line has not taken yet holds up all that comes after it.
struct Flight {
    bytes: usize,
    /// a piece at most
    whole: usize,
    /// it was too much once: from there it grows slowly
    steady: bool,
}

impl Flight {
    fn new(whole: usize) -> Flight {
        Flight { bytes: FLIGHT, whole, steady: false }
    }

    /// A long piece is there, after `time`.
    fn came(&mut self, len: usize, time: Duration) {
        if time > FULL {
            (self.bytes, self.steady) = ((self.bytes / 2).max(LEAST), true);
        } else {
            self.bytes = (self.bytes + if self.steady { len / 4 } else { len }).min(MOST * self.whole);
        }
    }
}

async fn carry(session: Arc<Session>, io: DuplexStream) -> Result<(), String> {
    let (mut read, mut write) = tokio::io::split(io);
    let (mut up, mut down) = (BytesMut::new(), BytesMut::new());
    // since when the first byte of `up` waits
    let mut since = None;
    let mut asked = FuturesUnordered::new();
    // the numbers not answered yet: how long a piece went with each, how much was wanted, and when
    let mut waiting = BTreeMap::<u64, (usize, usize, Instant)>::new();
    let (mut next, mut rising, mut falling) = (1, Flight::new(UP), Flight::new(DOWN));
    // pieces of the stream down that came before their turn, how far it is, and where it ends
    let (mut early, mut at, mut end) = (BTreeMap::new(), 0, None);
    let mut quiet = Quiet::new(Instant::now());
    loop {
        if end == Some(at) && down.is_empty() {
            return Ok(());
        }
        let pieces = waiting.values().filter(|(len, ..)| *len > 0).count();
        let due = since.map(|since: Instant| since + GATHER * (1 << pieces.min(4)));
        // two at least, so that one goes over the line while the script runs for the other; a short one may be held, not on its way
        let whole = (rising.bytes / 2).min(UP);
        let away: usize = waiting.values().map(|(len, ..)| *len).filter(|len| *len >= LONG).sum();
        // what is not read yet waits where a page's first bytes are let by a long upload's
        let held = away > 0 && away + whole > rising.bytes;
        let ready = !held && (up.len() >= whole || due.is_some_and(|due| due <= Instant::now()));
        let (n, low): (u64, u64) = (next, waiting.first_key_value().map_or(next, |(n, _)| *n));
        let rests = quiet.till.filter(|till| *till > Instant::now());
        if end.is_none() && n - low < APART && (waiting.len() < (falling.bytes / DOWN).max(1) && rests.is_none() || ready && waiting.len() < MOST) {
            let piece = up.split_to(if held { 0 } else { up.len().min(whole) }).freeze();
            if !piece.is_empty() {
                quiet = Quiet::new(Instant::now());
            }
            since = (!up.is_empty()).then(Instant::now);
            let (at_once, most) = (if piece.len() >= LONG { AT_ONCE } else { 0 }, falling.bytes.min(DOWN));
            waiting.insert(n, (piece.len(), most, Instant::now()));
            next += 1;
            let session = session.clone();
            asked.push(async move { (n, session.ask(n, low, most as u32 | at_once, &piece).await) });
            continue;
        }
        up.reserve(64 << 10);
        tokio::select! {
            n = read.read_buf(&mut up), if up.len() < whole && !held => match n {
                // shortcut: the server hears nothing of it and forgets the session by itself (FORGET); tell it, if what it keeps open till then matters
                Ok(0) | Err(_) => return Ok(()),
                Ok(_) => { since.get_or_insert_with(Instant::now); }
            },
            n = write.write_buf(&mut down), if !down.is_empty() => { n.map_err(|e| e.to_string())?; }
            Some((n, answer)) = asked.next() => {
                let (sent, most, asked) = waiting.remove(&n).expect("asked once");
                let (place, piece) = answer?;
                if sent >= LONG {
                    rising.came(sent, asked.elapsed());
                }
                if piece.len() >= most / 2 {
                    falling.came(piece.len(), asked.elapsed());
                } else if piece.is_empty() && falling.bytes > DOWN {
                    falling.bytes = (falling.bytes - DOWN).max(DOWN);
                }
                if !piece.is_empty() {
                    quiet = Quiet::new(Instant::now());
                } else if waiting.is_empty() {
                    quiet.nothing(Instant::now());
                }
                if place & ENDS != 0 {
                    end = Some(place & !ENDS);
                } else if !piece.is_empty() {
                    early.insert(place, piece);
                }
                while let Some(piece) = early.remove(&at) {
                    at += piece.len() as u64;
                    down.extend_from_slice(&piece);
                }
            }
            () = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() && !ready && !held => {}
            () = tokio::time::sleep_until(rests.unwrap_or_else(Instant::now)), if rests.is_some() => {}
        }
    }
}

/// The server's sessions.
pub struct Sessions {
    all: Mutex<HashMap<[u8; 16], Arc<Kept>>>,
    /// what takes a new one's stream
    begun: Box<dyn Fn(Stream) + Send + Sync>,
}

struct Kept {
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    /// pieces up that came before their turn, and the number whose turn it is
    early: BTreeMap<u64, Bytes>,
    turn: u64,
    up: mpsc::UnboundedSender<Bytes>,
    /// what is for the client, where in the stream it begins, and how far it was given
    down: BytesMut,
    from: u64,
    given: u64,
    /// which request got what, as it may come again: where that begins, and its length
    got: BTreeMap<u64, (u64, usize)>,
    /// the lowest number somebody waits for, and the highest that came
    low: u64,
    newest: u64,
    /// and the longest answer that one wants: no more waits unsent, or a page beside a download waits behind it
    wanted: usize,
    over: bool,
    heard: Instant,
}

impl State {
    /// Takes request `n` in; false: it is no client's of ours.
    fn take(&mut self, n: u64, low: u64, most: usize, piece: Bytes) -> bool {
        if n > self.turn + APART || low > n {
            return false;
        }
        if n >= self.newest {
            self.wanted = most;
        }
        (self.heard, self.low, self.newest) = (Instant::now(), self.low.max(low), self.newest.max(n));
        if n >= self.turn {
            self.early.insert(n, piece);
        }
        while let Some(piece) = self.early.remove(&self.turn) {
            self.turn += 1;
            if !piece.is_empty() {
                let _ = self.up.send(piece);
            }
        }
        // what was answered for good is not asked for again
        self.got = self.got.split_off(&self.low);
        let needed = self.got.values().filter(|(_, len)| *len > 0).map(|(at, _)| *at).min().unwrap_or(self.given);
        self.down.advance((needed - self.from) as usize);
        self.from = needed;
        true
    }

    fn unsent(&self) -> usize {
        self.down.len() - (self.given - self.from) as usize
    }

    /// The answer to `n`, if it has one by now, `most` bytes at most. `late`: with nothing too.
    fn answer(&mut self, n: u64, most: usize, late: bool) -> Option<Vec<u8>> {
        // one that the client has the answer of, come again on its way: nobody reads this
        if n < self.low {
            return Some(self.given.to_be_bytes().to_vec());
        }
        let (at, len) = match self.got.get(&n) {
            Some(got) => *got,
            None => {
                let len = self.unsent().min(most);
                if len == 0 {
                    if self.over {
                        return Some((self.given | ENDS).to_be_bytes().to_vec());
                    }
                    // one is held at a time, the last; the first of all only asks whether we are here
                    if !late && n != 0 && self.newest == n {
                        return None;
                    }
                }
                self.got.insert(n, (self.given, len));
                self.given += len as u64;
                (self.given - len as u64, len)
            }
        };
        // where one that got nothing stood may be let go already
        let skip = at.saturating_sub(self.from) as usize;
        Some([&at.to_be_bytes()[..], if len == 0 { &[] } else { &self.down[skip..skip + len] }].concat())
    }
}

impl Sessions {
    pub fn new(begun: impl Fn(Stream) + Send + Sync + 'static) -> Arc<Sessions> {
        Arc::new(Sessions { all: Mutex::default(), begun: Box::new(begun) })
    }

    /// A request's body at most.
    pub const MOST: usize = HEAD + UP;

    /// The answer to a request's body, once there is one; None: it is no request of ours.
    pub async fn answer(self: &Arc<Self>, body: Bytes) -> Option<Vec<u8>> {
        let (head, piece) = (body.get(..HEAD)?, body.slice(HEAD..));
        let number = |at: usize| u64::from_be_bytes(head[at..at + 8].try_into().expect("8 bytes"));
        let (n, low) = (number(16), number(24));
        let most = u32::from_be_bytes(head[32..].try_into().expect("4 bytes"));
        let hold = if most & AT_ONCE == 0 { HOLD } else { Duration::ZERO };
        let most = ((most & !AT_ONCE) as usize).min(DOWN);
        let kept = self.session(head[..16].try_into().expect("16 bytes"), n == 0)?;
        if !kept.state.lock().unwrap().take(n, low, most, piece) {
            return None;
        }
        kept.changed.notify_waiters();
        let (until, mut gathered) = (Instant::now() + hold, false);
        loop {
            let changed = kept.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = kept.state.lock().unwrap();
                let little = (1..most).contains(&state.unsent()) && !state.got.contains_key(&n);
                if (gathered || !little) && let Some(answer) = state.answer(n, most, until <= Instant::now()) {
                    drop(state);
                    // there is room again
                    kept.changed.notify_waiters();
                    return Some(answer);
                }
                gathered = little;
            }
            if gathered {
                tokio::time::sleep(GATHER_DOWN).await;
                continue;
            }
            tokio::select! { () = changed => {}, () = tokio::time::sleep_until(until) => {} }
        }
    }

    fn session(self: &Arc<Self>, id: [u8; 16], new: bool) -> Option<Arc<Kept>> {
        let mut all = self.all.lock().unwrap();
        if let Some(kept) = all.get(&id) {
            return Some(kept.clone());
        }
        if !new || all.len() >= SESSIONS {
            return None;
        }
        let (up, pieces) = mpsc::unbounded_channel();
        let state = State { early: BTreeMap::new(), turn: 0, up, down: BytesMut::new(), from: 0, given: 0, got: BTreeMap::new(), low: 0, newest: 0, wanted: 0, over: false, heard: Instant::now() };
        let kept = Arc::new(Kept { state: Mutex::new(state), changed: Notify::new() });
        all.insert(id, kept.clone());
        tokio::spawn(keep(Arc::downgrade(self), id, kept.clone(), pieces));
        Some(kept)
    }
}

/// A session of the server's, from its first request till it is over and its client had time to hear so.
async fn keep(sessions: Weak<Sessions>, id: [u8; 16], kept: Arc<Kept>, mut pieces: mpsc::UnboundedReceiver<Bytes>) {
    let (near, far) = tokio::io::duplex(BETWEEN);
    let (mut read, mut write) = tokio::io::split(near);
    let up = async {
        let mut far = Some(far);
        while let Some(piece) = pieces.recv().await {
            // by now it has something to say: who takes it waits for that a few seconds only
            if let (Some(far), Some(sessions)) = (far.take(), sessions.upgrade()) {
                (sessions.begun)(Box::new(far));
            }
            if write.write_all(&piece).await.is_err() {
                return;
            }
        }
    };
    let down = async {
        let mut buf = vec![0; 64 << 10];
        loop {
            let changed = kept.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let full = {
                let state = kept.state.lock().unwrap();
                state.unsent() >= state.wanted.max(LEAST) || state.down.len() >= ROOM
            };
            if full {
                changed.await;
                continue;
            }
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => kept.state.lock().unwrap().down.extend_from_slice(&buf[..n]),
            }
            kept.changed.notify_waiters();
        }
    };
    let silent = async {
        while kept.state.lock().unwrap().heard.elapsed() < FORGET {
            tokio::time::sleep(FORGET / 10).await;
        }
    };
    tokio::select! { () = up => {}, () = down => {}, () = silent => {} }
    kept.state.lock().unwrap().over = true;
    kept.changed.notify_waiters();
    tokio::time::sleep(HOLD).await;
    if let Some(sessions) = sessions.upgrade() {
        sessions.all.lock().unwrap().remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mhr::{Authority, plain_dial, tests::front_of};
    use crate::serve::{self, Out};
    use crate::site::Site;
    use base64::Engine;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    /// jiyu-mhr as its program is, on a port of its own, and its sessions.
    async fn server() -> (SocketAddr, Arc<Sessions>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let mut out = Out::new("").unwrap();
        out.private = true;
        let shared = Arc::new((crate::vmess::Users::new([ID]).unwrap(), out));
        let sessions = serve::sessions(move |io| {
            let shared = shared.clone();
            tokio::spawn(async move { serve::vmess(io, &shared.0, &shared.1).await });
        });
        let all = sessions.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let sessions = sessions.clone();
                tokio::spawn(async move { serve::pieces(Box::new(tcp), "/secret", &sessions, &Site::default()).await });
            }
        });
        (at, all)
    }

    /// A web request as UrlFetchApp makes it.
    async fn fetched(method: &str, url: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let url: http::Uri = url.parse().unwrap();
        let tcp = tokio::net::TcpStream::connect(url.authority().unwrap().as_str()).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let request = http::Request::builder().method(method).uri(url.path()).header("host", url.authority().unwrap().as_str()).body(Full::new(Bytes::from(body))).unwrap();
        let answer = sender.send_request(request).await.unwrap();
        (answer.status().as_u16(), answer.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    /// Code.gs with one request. `bad`: of ten runs one sends its request twice at once, one again once it was answered, and one's
    /// answer is lost, with an error page of Google's in its place; and each takes its own time.
    async fn script(asked: Value, bad: bool, run: usize) -> String {
        let base64 = base64::engine::general_purpose::STANDARD;
        let fetch = || fetched(asked["m"].as_str().unwrap(), asked["u"].as_str().unwrap(), base64.decode(asked["b"].as_str().unwrap_or("")).unwrap());
        let some_time = || async { if bad { tokio::time::sleep(Duration::from_millis(crate::sealed::between(1, 120).into())).await } };
        some_time().await;
        let (status, body) = match run % 10 {
            3 if bad => tokio::join!(fetch(), fetch()).1,
            5 if bad => {
                let first = fetch().await;
                let again = fetch().await;
                assert!(first == again || again.1.len() == PLACE, "a number that comes again gets the answer it got, or nothing");
                first
            }
            7 if bad => {
                fetch().await;
                return "<html>Exceeded maximum execution time</html>".into();
            }
            _ => fetch().await,
        };
        some_time().await;
        json!({"s": status, "h": {}, "b": base64.encode(body)}).to_string()
    }

    /// Bytes and datagrams through a script to our server, whole, where all goes well and where much does not; idle it asks for nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn anything_goes_through_the_script() {
        let dir = std::env::temp_dir().join(format!("jiyu-mhr-pieces-{}", std::process::id()));
        let ca = Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap();
        crate::tls::trust_for_tests(btls::x509::X509::from_pem(&ca.pem()).unwrap());
        let (at, sessions) = server().await;
        let echo = crate::relay::tests::echo().await;
        for bad in [false, true] {
            let runs = Arc::new(AtomicUsize::new(0));
            let counted = runs.clone();
            let (front, _) = front_of(&ca, "k", Arc::new(move |asked| Box::pin(script(asked, bad, counted.fetch_add(1, Relaxed))))).await;
            let settings = |line: String| json!({"mhr": {"deployment-ids": ["AKfy"], "auth-key": "k", "front-address": front.to_string(), "server": line}});
            let s = settings(format!("http://{ID}@{at}/secret"));
            let own = Own::from_settings(&s).unwrap().unwrap();
            let (client, way) = own.open(&s, plain_dial()).await.unwrap();
            crate::relay::tests::carries(&client, &Arc::new(way), echo, &format!("bad: {bad}")).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            let before = runs.load(Relaxed);
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(runs.load(Relaxed) - before <= 1, "an idle session has one request there, held");
            println!("bad: {bad}: {before} runs");

            let wrong = settings(format!("http://{ID}@{at}/another"));
            let why = Own::from_settings(&wrong).unwrap().unwrap().open(&wrong, plain_dial()).await.err().unwrap();
            assert!(why.contains("does not know this line") || bad, "{why}");
        }
        assert_eq!(sessions.all.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Whoever has no session is told at the users' path what a web server tells anywhere.
    #[tokio::test]
    async fn a_stranger_finds_a_web_server() {
        let (at, _) = server().await;
        for body in [vec![], vec![0; HEAD - 1], [&[7; 16][..], &5u64.to_be_bytes(), &5u64.to_be_bytes(), &[0; 4]].concat(), vec![1; 2 * Sessions::MOST]] {
            let post = async |path: &str| fetched("POST", &format!("http://{at}{path}"), body.clone()).await;
            assert_eq!(post("/secret").await, post("/nothing").await, "{} bytes", body.len());
        }
        let get = async |path: &str| fetched("GET", &format!("http://{at}{path}"), vec![]).await;
        assert_eq!(get("/secret").await, get("/nothing").await);
    }

    #[test]
    fn a_line_is_whole_or_refused() {
        let own = |line: &str| Own::from_settings(&json!({"mhr": {"server": line}}));
        assert_eq!(own("  ").unwrap(), None);
        assert_eq!(own(&format!(" http://{ID}@192.0.2.1:8000/ab ")).unwrap().unwrap(), Own { url: "http://192.0.2.1:8000/ab".into(), id: ID.into() });
        assert!(own(&format!("http://{ID}@[2001:db8::1]:8000/ab")).unwrap().is_some());
        for line in ["192.0.2.1:8000", "http://192.0.2.1:8000/ab", "http://x@192.0.2.1:8000/ab", &format!("http://{ID}@192.0.2.1:8000"), &format!("http://{ID}@192.0.2.1:8000/"), &format!("vmess://{ID}@192.0.2.1:8000/ab")] {
            assert!(own(line).is_err(), "{line}");
        }
    }

    /// A day with nobody there, and how soon a first byte is answered: a request every five minutes, and at once after something was said.
    #[test]
    fn nobody_there_is_silence() {
        let began = Instant::now();
        let (mut quiet, mut now, mut asked) = (Quiet::new(began), began, vec![]);
        while now - began < Duration::from_secs(86_400) {
            now = quiet.till.map_or(now, |till| till.max(now));
            asked.push((now - began).as_secs());
            now += HOLD;
            quiet.nothing(now);
        }
        assert_eq!(asked[..7], [0, 40, 95, 180, 325, 590, 915]);
        assert!(asked.len() < 275, "{} of 20,000", asked.len());
        let mut quiet = Quiet::new(now);
        quiet.nothing(now + LIVELY / 2);
        assert!(quiet.till.is_none() && LONGEST_GAP + HOLD + PATIENCE < FORGET);
    }

    /// What is on its way grows while it is quick, to eight whole pieces, and shrinks to what a slow line takes.
    #[test]
    fn a_slow_line_has_little_on_its_way() {
        let mut flight = Flight::new(UP);
        for _ in 0..9 {
            flight.came(UP, FULL);
        }
        assert_eq!(flight.bytes, MOST * UP);
        for _ in 0..9 {
            flight.came(UP, FULL * 2);
        }
        assert_eq!(flight.bytes, LEAST);
    }

    /// A number that comes again gets what it got; one that its client is done with takes nothing from the stream.
    #[test]
    fn what_comes_again_takes_nothing() {
        let (up, mut pieces) = mpsc::unbounded_channel();
        let mut s = State { early: BTreeMap::new(), turn: 0, up, down: BytesMut::new(), from: 0, given: 0, got: BTreeMap::new(), low: 0, newest: 0, wanted: 0, over: false, heard: Instant::now() };
        let said = |at: u64, piece: &[u8]| Some([&at.to_be_bytes()[..], piece].concat());
        assert!(s.take(0, 0, DOWN, Bytes::new()));
        assert_eq!(s.answer(0, DOWN, false), said(0, b""));
        // out of order, and the first of them twice
        assert!(s.take(2, 1, DOWN, Bytes::from_static(b"two")) && pieces.try_recv().is_err());
        assert!(s.take(1, 1, DOWN, Bytes::from_static(b"one")) && s.take(1, 1, DOWN, Bytes::from_static(b"one")));
        assert_eq!((pieces.try_recv().unwrap(), pieces.try_recv().unwrap(), pieces.try_recv().is_err()), (Bytes::from_static(b"one"), Bytes::from_static(b"two"), true));
        // the last is held, one before it is not
        assert_eq!((s.answer(2, DOWN, false), s.answer(1, DOWN, false)), (None, said(0, b"")));
        s.down.extend_from_slice(b"hello");
        assert_eq!((s.answer(2, DOWN, false), s.answer(2, DOWN, false)), (said(0, b"hello"), said(0, b"hello")));
        // 2 was answered, as the client says by its lowest: what it got is let go, and its copy gets nothing of what is next
        assert!(s.take(3, 3, DOWN, Bytes::new()) && s.down.is_empty());
        s.down.extend_from_slice(b"more");
        assert!(s.take(2, 1, DOWN, Bytes::from_static(b"two")) && pieces.try_recv().is_err());
        assert_eq!((s.answer(2, DOWN, false), s.answer(3, DOWN, false)), (said(5, b""), said(5, b"more")));
        // 5 got nothing, then 4 what came after; 5 comes again once that is let go
        assert!(s.take(5, 4, DOWN, Bytes::new()));
        assert_eq!(s.answer(5, DOWN, true), said(9, b""));
        s.down.extend_from_slice(b"late");
        assert_eq!(s.answer(4, DOWN, false), said(9, b"late"));
        assert!(s.take(5, 5, DOWN, Bytes::new()) && s.down.is_empty());
        assert_eq!(s.answer(5, DOWN, true), said(9, b""));
        s.over = true;
        assert!(s.take(6, 6, DOWN, Bytes::new()));
        assert_eq!(s.answer(6, DOWN, false), said(13 | ENDS, b""));
        assert!(!s.take(6 + APART + 2, 7, DOWN, Bytes::new()) && !s.take(7, 8, DOWN, Bytes::new()), "no client's numbers");
    }
}
