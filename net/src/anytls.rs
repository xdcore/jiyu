//! AnyTLS' client (its version 2, as sing-anytls): connections one after another on TLS sessions kept for the next, whose
//! first packets are cut and padded as a scheme says, which the server may change.

use crate::framing::over_tcp;
use crate::noise::Range;
use crate::pool::Buffer;
use crate::relay::{Opening, Protocol, Target};
use crate::v2ray::{Outbound, Stream};
use crate::warp_link::boottime;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const WASTE: u8 = 0;
const OPEN: u8 = 1;
const DATA: u8 = 2;
const END: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const SCHEME: u8 = 6;
const OPENED: u8 = 7;
const BEAT: u8 = 8;
const BEAT_BACK: u8 = 9;
const SERVER: u8 = 10;

/// A frame's header: what it is, whose, and its length
const HEAD: usize = 7;
/// What of the app's bytes goes in one packet
const PACKET: usize = 48 << 10;
/// How long a server may say nothing to a connection on a kept session, which may be long dead
const ANSWER: Duration = Duration::from_secs(3);
const WRITE: Duration = Duration::from_secs(5);

const DEFAULT: &[u8] = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("AnyTLS: {e}"))
}

fn lines(text: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(text).split('\n').filter_map(|line| line.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect()
}

fn head(command: u8, id: u32, length: usize) -> [u8; HEAD] {
    let ([a, b, c, d], [high, low]) = (id.to_be_bytes(), (length as u16).to_be_bytes());
    [command, a, b, c, d, high, low]
}

fn frame(command: u8, id: u32, data: &[u8]) -> Vec<u8> {
    [&head(command, id, data.len())[..], data].concat()
}

/// How a session's first packets go: each one's TLS records by their sizes, None a point to stop at when all is sent.
struct Scheme {
    md5: String,
    stop: u32,
    packets: HashMap<String, Vec<Option<Range>>>,
}

impl Scheme {
    fn new(text: &[u8]) -> Option<Scheme> {
        let packets = lines(text);
        // one below 0 is never reached
        let stop = packets.get("stop")?.parse::<i64>().ok()? as u32;
        let size = |item: &str| {
            if item == "c" {
                return Some(None);
            }
            let (a, b) = item.split_once('-')?;
            let (a, b) = (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?);
            let (from, to) = (a.min(b), a.max(b));
            // the longest is never taken
            (from > 0 && to <= 1 << 20).then_some(Some(Range { from, to: from.max(to - 1) }))
        };
        let packets = packets.iter().map(|(k, v)| (k.clone(), v.split(',').filter_map(size).collect())).collect();
        Some(Scheme { md5: crate::vmess::md5(&[text]).iter().map(|b| format!("{b:02x}")).collect(), stop, packets })
    }

    fn sizes(&self, packet: u32) -> Vec<Option<usize>> {
        self.packets.get(&packet.to_string()).into_iter().flatten().map(|size| size.map(|s| s.rand() as usize)).collect()
    }
}

/// A packet as the records it goes in, filled to these sizes with waste.
fn cut(mut data: &[u8], sizes: Vec<Option<usize>>) -> Vec<Vec<u8>> {
    let mut records = vec![];
    for size in sizes {
        let Some(size) = size else {
            if data.is_empty() {
                return records;
            }
            continue;
        };
        if data.len() > size {
            records.push(data[..size].to_vec());
            data = &data[size..];
            continue;
        }
        let mut record = std::mem::take(&mut data).to_vec();
        // the headers of a record that is waste alone do not count, as in the first of these clients
        let head = if record.is_empty() { 0 } else { HEAD };
        let mut left = size - record.len();
        while left > head {
            let n = (left - head).min(0xffff);
            record.extend(frame(WASTE, 0, &vec![0; n]));
            left -= head + n;
        }
        records.push(record);
    }
    if !data.is_empty() {
        records.push(data.to_vec());
    }
    records
}

/// A TLS connection to the server, for one of the app's at a time.
struct Session {
    io: Stream,
    scheme: Arc<Mutex<Arc<Scheme>>>,
    /// the packets sent; None once they go as they are
    packets: Option<u32>,
    /// records on their way out, each written and flushed alone
    out: VecDeque<Buffer>,
    /// an answer is among them, which the reader sends, and who else waits to write
    beat: bool,
    writer: Option<Waker>,
    read: Buffer,
    /// the connection on it, what is left of a frame of its bytes, and of one nobody wants
    id: u32,
    left: usize,
    skip: usize,
    /// the server said anything since that connection was opened, or ended it
    answered: bool,
    over: bool,
    version: u32,
    idle_since: Duration,
}

impl Session {
    fn new(io: Stream, scheme: Arc<Mutex<Arc<Scheme>>>) -> Session {
        Session { io, scheme, packets: Some(0), out: VecDeque::new(), beat: false, writer: None, read: Buffer::default(), id: 0, left: 0, skip: 0, answered: false, over: false, version: 0, idle_since: Duration::ZERO }
    }

    fn packet(&mut self, data: &[&[u8]]) {
        let mut whole = Buffer::default();
        data.iter().for_each(|part| whole.put(part));
        if let Some(sent) = &mut self.packets {
            *sent += 1;
            let scheme = self.scheme.lock().unwrap().clone();
            if *sent < scheme.stop {
                for record in cut(whole.bytes(), scheme.sizes(*sent)) {
                    let mut out = Buffer::default();
                    out.put(&record);
                    self.out.push_back(out);
                }
                return;
            }
            self.packets = None;
        }
        self.out.push_back(whole);
    }

    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(record) = self.out.front_mut() {
            ready!(crate::pool::drain(&mut self.io, record, cx))?;
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.out.pop_front();
        }
        self.beat = false;
        Poll::Ready(Ok(()))
    }

    async fn write(&mut self) -> io::Result<()> {
        tokio::time::timeout(WRITE, std::future::poll_fn(|cx| self.poll_out(cx))).await.map_err(|_| other("the server takes nothing"))?
    }

    /// Up to the next bytes of the connection there is; false: its end.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            if self.beat && self.poll_out(cx)?.is_pending() && let Some(writer) = self.writer.take() {
                // the socket now wakes this side alone: that one asks again
                writer.wake();
            }
            if self.left > 0 {
                return Poll::Ready(Ok(true));
            }
            if self.over {
                return Poll::Ready(Ok(false));
            }
            if self.skip > 0 && !self.read.is_empty() {
                let n = self.skip.min(self.read.len());
                self.read.take(n);
                self.skip -= n;
                continue;
            }
            if self.skip == 0 && let Some(&[command, a, b, c, d, high, low]) = self.read.bytes().first_chunk::<HEAD>() {
                let (id, length) = (u32::from_be_bytes([a, b, c, d]), usize::from(u16::from_be_bytes([high, low])));
                // these are read whole
                let whole = matches!(command, ALERT | SCHEME | OPENED | SERVER);
                if !whole || self.read.len() >= HEAD + length {
                    self.read.take(HEAD);
                    self.answered = true;
                    let body = if whole { self.read.take(length) } else { 0..0 };
                    let body = self.read.at(body);
                    let text = || String::from_utf8_lossy(body);
                    match command {
                        DATA if id == self.id => self.left = length,
                        END if id == self.id => (self.over, self.skip) = (true, length),
                        ALERT => return Poll::Ready(Err(other(text()))),
                        OPENED if id == self.id && length > 0 => return Poll::Ready(Err(other(text()))),
                        SCHEME => {
                            if let Some(new) = Scheme::new(body) {
                                *self.scheme.lock().unwrap() = Arc::new(new);
                            }
                        }
                        SERVER => self.version = lines(body).get("v").and_then(|v| v.parse().ok()).unwrap_or(0),
                        BEAT => {
                            self.skip = length;
                            self.packet(&[&frame(BEAT_BACK, id, &[])]);
                            self.beat = true;
                        }
                        _ if whole => {}
                        _ => self.skip = length,
                    }
                    continue;
                }
            }
            if ready!(self.read.poll_fill(&mut self.io, cx, 16 << 10))? == 0 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "AnyTLS: the server closed the connection")));
            }
        }
    }

    /// Whether it is still there, as far as this side was told.
    fn lives(&mut self) -> bool {
        (self.id, self.over) = (self.id + 1, false);
        let quiet = self.poll_next(&mut Context::from_waker(Waker::noop())).is_pending();
        self.answered = false;
        quiet
    }
}

/// Sessions with no connection on them, the last used at the end.
struct Idle {
    sessions: Mutex<Vec<Session>>,
    timeout: Duration,
    /// kept past it
    least: usize,
}

impl Idle {
    fn old(&self, session: &Session) -> bool {
        boottime().saturating_sub(session.idle_since) >= self.timeout
    }

    fn take(&self) -> Option<Session> {
        loop {
            let (mut session, more) = {
                let mut sessions = self.sessions.lock().unwrap();
                (sessions.pop()?, sessions.len())
            };
            if (more < self.least || !self.old(&session)) && session.lives() {
                return Some(session);
            }
        }
    }

    fn put(&self, mut session: Session) {
        session.idle_since = boottime();
        self.sessions.lock().unwrap().push(session);
    }

    fn close_old(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        while sessions.len() > self.least && self.old(&sessions[0]) {
            sessions.remove(0);
        }
    }
}

pub(crate) struct Client {
    password: String,
    metadata: String,
    scheme: Arc<Mutex<Arc<Scheme>>>,
    idle: Arc<Idle>,
}

impl Client {
    pub fn new(password: &str, metadata: &str, timeout: Duration, least: usize) -> Client {
        let scheme = Arc::new(Mutex::new(Arc::new(Scheme::new(DEFAULT).expect("the default scheme"))));
        Client { password: password.into(), metadata: metadata.into(), scheme, idle: Arc::new(Idle { sessions: Mutex::default(), timeout, least }) }
    }

    async fn connect(&self, outbound: &Outbound) -> io::Result<Session> {
        use sha2::Digest;
        let mut io = tokio::time::timeout(Duration::from_secs(15), outbound.base(None)).await.map_err(|_| other("the server did not answer"))??;
        let pad = self.scheme.lock().unwrap().sizes(0).first().copied().flatten().unwrap_or(0).min(0xffff);
        io.write_all(&[&sha2::Sha256::digest(&self.password)[..], &(pad as u16).to_be_bytes(), &vec![0; pad]].concat()).await?;
        io.flush().await?;
        Ok(Session::new(io, self.scheme.clone()))
    }

    async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<Opening> {
        let mut request = Buffer::default();
        let target = if udp {
            let (to, head) = over_tcp(target)?;
            request.put(&head);
            to
        } else {
            target.clone()
        };
        let address = crate::trojan::address(&target)?;
        loop {
            let kept = self.idle.take();
            let reused = kept.is_some();
            let mut session = match kept {
                Some(session) => session,
                None => self.connect(outbound).await?,
            };
            if reused {
                // two packets, where a new session's settings take both with them
                session.packet(&[&frame(OPEN, session.id, &[])]);
                session.packet(&[&frame(DATA, session.id, &address)]);
            } else {
                session.id = 1;
                let settings = format!("client={}\npadding-md5={}\nv=2", self.metadata, self.scheme.lock().unwrap().md5);
                session.packet(&[&frame(SETTINGS, 0, settings.as_bytes()), &frame(OPEN, 1, &[]), &frame(DATA, 1, &address)]);
            }
            match session.write().await {
                Ok(()) => {
                    let answer = (reused && session.version >= 2).then(|| Box::pin(tokio::time::sleep(ANSWER)));
                    return Ok((Box::new(Connection { session: Some(session), idle: Arc::downgrade(&self.idle), answer }), request));
                }
                Err(_) if reused => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "AnyTLS"
    }
    fn datagram(&self) -> usize {
        // sing's UDP buffers have 16 KB
        15000
    }
    fn half_closes(&self) -> bool {
        false
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}

/// A connection of the app's; its session is the next one's after it.
struct Connection {
    /// None once it failed
    session: Option<Session>,
    idle: Weak<Idle>,
    answer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Connection {
    fn poll<T>(&mut self, poll: impl FnOnce(&mut Session) -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(session) = &mut self.session else { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())) };
        let done = poll(session);
        if matches!(done, Poll::Ready(Err(_))) {
            self.session = None;
        }
        done
    }

    fn out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(|session| {
            let sent = session.poll_out(cx);
            session.writer = sent.is_pending().then(|| cx.waker().clone());
            sent
        })
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let (Some(mut session), Ok(runtime)) = (self.session.take(), tokio::runtime::Handle::try_current()) else { return };
        let idle = self.idle.clone();
        runtime.spawn(async move {
            if !session.over {
                session.packet(&[&frame(END, session.id, &[])]);
            }
            session.skip += std::mem::take(&mut session.left);
            let sent = session.write().await;
            let Some(kept) = idle.upgrade().filter(|_| sent.is_ok()) else { return };
            kept.put(session);
            let timeout = kept.timeout;
            drop(kept);
            tokio::time::sleep(timeout).await;
            if let Some(kept) = idle.upgrade() {
                kept.close_old();
            }
        });
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let read = s.poll(|session| {
            if !ready!(session.poll_next(cx))? {
                return Poll::Ready(Ok(()));
            }
            if !session.read.is_empty() {
                let n = session.left.min(session.read.len()).min(buf.remaining());
                let taken = session.read.take(n);
                buf.put_slice(session.read.at(taken));
                session.left -= n;
                return Poll::Ready(Ok(()));
            }
            let mut part = buf.take(session.left);
            ready!(Pin::new(&mut session.io).poll_read(cx, &mut part))?;
            let n = part.filled().len();
            // SAFETY: `part` is buf's own unfilled room, n bytes of it filled
            unsafe { buf.assume_init(n) };
            buf.advance(n);
            session.left -= n;
            Poll::Ready(if n == 0 && buf.remaining() > 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) })
        });
        if let Some(answer) = &mut s.answer {
            if read.is_ready() || s.session.as_ref().is_some_and(|session| session.answered) {
                s.answer = None;
            } else if answer.as_mut().poll(cx).is_ready() {
                // the others kept are as old
                if let Some(idle) = s.idle.upgrade() {
                    idle.sessions.lock().unwrap().clear();
                }
                s.session = None;
                return Poll::Ready(Err(other("the server does not answer")));
            }
        }
        read
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.out(cx))?;
        let data = &data[..data.len().min(PACKET)];
        s.poll(|session| {
            if !data.is_empty() {
                session.packet(&[&head(DATA, session.id, data.len()), data]);
                let _ = session.poll_out(cx)?;
            }
            Poll::Ready(Ok(data.len()))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().out(cx)
    }

    /// Its end would be the answer's too: it is told when the connection is dropped.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().out(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn a_packet_is_cut_and_padded() {
        let scheme = Scheme::new(DEFAULT).unwrap();
        assert_eq!((scheme.md5.as_str(), scheme.stop), ("75cff2ad89aadf5e257059ee571ebe11", 8));
        assert_eq!((scheme.sizes(0), scheme.sizes(2).len(), scheme.sizes(9).len()), (vec![Some(30)], 9, 0));
        assert!(scheme.sizes(4)[0].is_some_and(|n| (500..1000).contains(&n)));
        let lengths = |data: usize, sizes: &[Option<usize>]| cut(&vec![1; data], sizes.to_vec()).iter().map(Vec::len).collect::<Vec<_>>();
        assert_eq!(lengths(50, &[Some(100), None, Some(9)]), [100]);
        assert_eq!(lengths(150, &[Some(100), None, Some(90), None, Some(9)]), [100, 90]);
        assert_eq!(lengths(150, &[Some(100)]), [100, 50]);
        // no room for a frame of waste; and a record of it alone
        assert_eq!(lengths(95, &[Some(100), Some(500)]), [95, 507]);
        assert_eq!(lengths(5, &[]), [5]);
        assert_eq!(cut(&[1; 3], vec![Some(11)]), [[1, 1, 1, WASTE, 0, 0, 0, 0, 0, 1, 0]]);
        // more than one frame has
        assert_eq!(lengths(1, &[Some(200_000)]), [200_000]);
        for text in [&b""[..], b"stop=x", b"1=2-3"] {
            assert!(Scheme::new(text).is_none());
        }
        assert_eq!(Scheme::new(b"stop=-1\n1=5,0-9,9-4").unwrap().sizes(1).len(), 1);
    }

    fn connection(io: Stream) -> (Connection, Arc<Idle>) {
        let client = Client::new("p", "", Duration::from_secs(30), 0);
        let mut session = Session::new(io, client.scheme.clone());
        (session.id, session.packets) = (1, None);
        (Connection { session: Some(session), idle: Arc::downgrade(&client.idle), answer: None }, client.idle)
    }

    #[tokio::test]
    async fn frames_of_every_kind_however_they_are_cut() {
        for piece in [1, 5, 1000] {
            let (near, mut far) = tokio::io::duplex(piece);
            let (mut near, idle) = connection(Box::new(near));
            let sent = [
                frame(SERVER, 0, b"v=2"), frame(OPENED, 1, b""), frame(DATA, 1, b"one"), frame(WASTE, 0, &[0; 300]), frame(DATA, 7, b"not ours"),
                frame(SCHEME, 0, b"stop=1"), frame(BEAT, 5, b""), frame(DATA, 1, &[9; 5000]), frame(77, 0, b"?"), frame(END, 1, b""),
            ].concat();
            let server = tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(&mut far);
                let mut beat = [0; HEAD];
                let (sent, _) = tokio::join!(write.write_all(&sent), read.read_exact(&mut beat));
                sent.unwrap();
                assert_eq!(beat, *frame(BEAT_BACK, 5, b""));
                far
            });
            let mut got = Vec::new();
            near.read_to_end(&mut got).await.unwrap();
            assert!(got == [&b"one"[..], &[9; 5000]].concat(), "{piece}");
            assert_eq!(near.session.as_ref().unwrap().version, 2);
            assert_eq!(near.session.as_ref().unwrap().scheme.lock().unwrap().stop, 1);
            let far = server.await.unwrap();
            // the next connection's, until the server closes it
            drop(near);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let session = idle.take().expect("kept");
            assert_eq!(session.id, 2);
            idle.put(session);
            drop(far);
            assert!(idle.take().is_none());
        }
        for refusal in [frame(OPENED, 1, b"no route"), frame(ALERT, 0, b"no route")] {
            let (near, mut far) = tokio::io::duplex(100);
            let (mut near, _idle) = connection(Box::new(near));
            far.write_all(&refusal).await.unwrap();
            assert!(near.read(&mut [0; 9]).await.unwrap_err().to_string().contains("no route"));
        }
    }
}
