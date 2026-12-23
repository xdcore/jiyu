//! Many of the apps' connections on one through a proxy: Xray's Mux (Mux.Cool, its common/mux) and sing-box's multiplex
//! (sing-mux: smux, yamux or HTTP/2, the first packets padded or not). An open costs no handshake, and an observer sees
//! fewer connections; one lost packet holds up all that share it.

use crate::framing::{Codec, Flow, Framed, Headed, Packets};
use crate::pool::{self, Buffer};
use crate::relay::{self, Target};
use crate::v2ray::{Outbound, Stream};
use crate::vmess::{Body, Both, Receiver, Sender};
use crate::xhttp::{H2Down, H2Up};
use bytes::Bytes;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

/// Where a connection goes that is a Mux of Xray's; VMess and VLESS have a command for it
const COOL: (&str, u16) = ("v1.mux.cool", 9527);
const SING: (&str, u16) = ("sp.mux.sing-box.arpa", 444);
const BRUTAL: &str = "_BrutalBwExchange";
/// A connection of the server's with no stream on it is closed after this
const IDLE: Duration = Duration::from_secs(60);
/// How long the server may say nothing at all to one that was opened: later ones have another connection
const ANSWER: Duration = Duration::from_secs(8);
/// Streams a connection of Xray's Mux has in its life, as Xray's client
const LIFE: usize = 1024;
/// What waits for an app that is slow, before nothing more is read: neither smux nor Mux.Cool can stop one stream
const HELD: usize = 2 << 20;
/// A stream's window in yamux: what the protocol has it begin with, ours, and what it may grow to
const YAMUX: u32 = 256 << 10;
const FIRST: u32 = 1 << 20;
const MOST: u32 = 6 << 20;
/// What of a stream's goes in one frame, and what waits to go before no app may add to it
const FRAME: usize = 32 << 10;
const WAITING: usize = 56 << 10;
/// Xray takes a datagram with its frame's head in one of its buffers, sing-box one in its own
const COOL_DATAGRAM: usize = 8192 - 666;
const SING_DATAGRAM: usize = 15000;
/// The packets sing-mux pads each way
const PADDED: usize = 16;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Mux: {e}"))
}

pub(crate) fn is_cool(target: &Target) -> bool {
    matches!(target, Target::Name(name, _) if name == COOL.0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Cool,
    Smux,
    Yamux,
    Http2,
}

/// Which connections go in one of the server's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Share {
    /// each its own
    Not,
    /// this many streams to a connection
    Of(usize),
}

/// A proxy whose connections share a few of the server's.
pub struct Client {
    inner: relay::Client,
    kind: Kind,
    /// connections at most, and the streams each has before another is made (sing-mux); 0: `tcp` says it
    connections: usize,
    least: usize,
    tcp: Share,
    /// UDP's own connections; None: with TCP's
    udp: Option<Share>,
    /// QUIC's flows: refused, so apps use TCP; or past the Mux
    refuse_quic: bool,
    quic_past: bool,
    padding: bool,
    /// bytes a second the server may send, with TCP Brutal
    brutal: Option<u64>,
    slots: [Slots; 2],
}

type Slots = Arc<Mutex<Vec<Arc<Slot>>>>;

/// A connection of the server's, or one being made, and the streams on it.
#[derive(Default)]
struct Slot {
    made: tokio::sync::OnceCell<Result<Session, String>>,
    streams: AtomicUsize,
    used: AtomicUsize,
    idle: Mutex<Option<Instant>>,
}

enum Session {
    Frames(Arc<Mux>),
    Http2(h2::client::SendRequest<Bytes>, Arc<AtomicBool>),
}

impl Slot {
    fn over(&self) -> bool {
        match self.made.get() {
            None => false,
            Some(Err(_)) => true,
            Some(Ok(Session::Frames(mux))) => mux.0.lock().unwrap().over.is_some(),
            Some(Ok(Session::Http2(_, closed))) => closed.load(Ordering::Relaxed),
        }
    }

    /// Whether another stream does well on it.
    fn takes(&self, kind: Kind) -> bool {
        (kind != Kind::Cool || self.used.load(Ordering::Relaxed) < LIFE)
            && !matches!(self.made.get(), Some(Ok(Session::Frames(mux))) if !mux.0.lock().unwrap().well())
    }

    fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }
}

/// A stream's place on a connection.
struct Held(Arc<Slot>);

impl Drop for Held {
    fn drop(&mut self) {
        if self.0.streams.fetch_sub(1, Ordering::Relaxed) == 1 {
            *self.0.idle.lock().unwrap() = Some(Instant::now());
        }
    }
}

impl Client {
    /// `inner` with the `multiplex` of its config: sing-box's own, or with the protocol "mux.cool" Xray's.
    pub fn new(inner: relay::Client, o: &Value) -> Result<relay::Client, String> {
        if o["enabled"] != true {
            return Ok(inner);
        }
        let known = ["enabled", "protocol", "max_connections", "min_streams", "max_streams", "padding", "brutal", "concurrency", "xudp_concurrency", "xudp_proxy_udp443"];
        if let Some(k) = o.as_object().into_iter().flatten().map(|(k, _)| k).find(|k| !known.contains(&k.as_str())) {
            return Err(format!("Mux with {k}"));
        }
        let number = |k: &str| o[k].as_i64().or_else(|| o[k].as_str()?.trim().parse().ok()).unwrap_or(0);
        let count = |k: &str| usize::try_from(number(k)).unwrap_or(0);
        let kind = match o["protocol"].as_str().unwrap_or("") {
            "" | "h2mux" => Kind::Http2,
            "smux" => Kind::Smux,
            "yamux" => Kind::Yamux,
            "mux.cool" => Kind::Cool,
            other => return Err(format!("Mux with the protocol {other}")),
        };
        let mut client = Client {
            inner,
            kind,
            connections: count("max_connections"),
            least: count("min_streams"),
            tcp: Share::Of(count("max_streams")),
            udp: None,
            refuse_quic: false,
            quic_past: false,
            padding: o["padding"] == true,
            brutal: (o["brutal"]["enabled"] == true).then(|| o["brutal"]["down_mbps"].as_u64().unwrap_or(0) * 125_000),
            slots: Default::default(),
        };
        if kind == Kind::Cool {
            let share = |k: &str| match number(k) {
                ..0 => Some(Share::Not),
                0 => None,
                n => Some(Share::Of(n as usize)),
            };
            client.tcp = share("concurrency").unwrap_or(Share::Of(8));
            client.udp = share("xudp_concurrency");
            match o["xudp_proxy_udp443"].as_str().unwrap_or("") {
                "" | "reject" => client.refuse_quic = true,
                "allow" => {}
                "skip" => client.quic_past = true,
                other => return Err(format!("Mux with xudp_proxy_udp443 {other}")),
            }
            // a server breaks a Mux of Vision's that has a TCP connection in it
            if matches!(&client.inner, relay::Client::Vless(c) if c.vision()) {
                client.udp.get_or_insert(client.tcp);
                client.tcp = Share::Not;
            }
        } else if client.connections == 0 && client.tcp == Share::Of(0) {
            client.tcp = Share::Of(8);
        }
        if client.brutal.is_some() {
            (client.connections, client.least) = (1, 0);
        }
        Ok(relay::Client::Muxed(Arc::new(client)))
    }

    pub(crate) fn inner(&self) -> &relay::Client {
        &self.inner
    }

    pub(crate) fn half_closes(&self) -> bool {
        matches!(self.kind, Kind::Yamux | Kind::Http2) || self.tcp == Share::Not
    }

    pub(crate) fn datagram(&self) -> usize {
        match (self.kind, self.udp.unwrap_or(self.tcp)) {
            (Kind::Cool, Share::Not) => self.inner.datagram(),
            (Kind::Cool, _) => COOL_DATAGRAM,
            _ => SING_DATAGRAM,
        }
    }

    /// Whether a UDP flow to `port` is carried.
    pub(crate) fn takes(&self, port: u16) -> bool {
        !(self.refuse_quic && port == 443) && (self.share(true, port) != Share::Not || self.inner.takes(port))
    }

    fn share(&self, udp: bool, port: u16) -> Share {
        match udp {
            true if self.quic_past && port == 443 => Share::Not,
            true => self.udp.unwrap_or(self.tcp),
            false => self.tcp,
        }
    }

    pub(crate) async fn open(self: &Arc<Self>, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        let port = match target {
            Target::Ip(a) => a.port(),
            Target::Name(_, port) => *port,
        };
        let share = self.share(udp, port);
        if share == Share::Not {
            return Box::pin(self.inner.open(outbound, target, udp)).await;
        }
        let slots = &self.slots[usize::from(udp && self.udp.is_some())];
        let mut failed = None;
        // a connection that ended since the last stream is no reason to fail this one
        for _ in 0..3 {
            let held = self.pick(slots, share);
            let slot = &held.0;
            let made = slot.made.get_or_init(|| async { self.connect(outbound).await.map_err(|e| e.to_string()) }).await;
            let opened = match made {
                Err(why) => Err(io::Error::other(why.clone())),
                Ok(Session::Frames(mux)) => mux.open(target, udp).map(|(io, first)| (io as Stream, first)),
                Ok(Session::Http2(sender, _)) => http2(sender.clone()).await.and_then(|io| sing(io, target, udp)),
            };
            match opened {
                Ok((io, request)) => {
                    let body = || if udp { Body::sized() } else { Body::raw() };
                    let (read, write) = tokio::io::split(Box::new(Placed { io, _held: held }) as Stream);
                    return Ok((Sender::new(write, body(), request), Receiver::new(read, body())));
                }
                Err(e) => {
                    slots.lock().unwrap().retain(|s| !Arc::ptr_eq(s, slot));
                    // the one that made it says why; those that waited for it do not each ask again
                    if made.is_err() {
                        return Err(e);
                    }
                    failed = Some(e);
                }
            }
        }
        Err(failed.expect("tried"))
    }

    /// The connection the next stream goes on (sing-mux's selectSession): the one with the fewest, unless another is due.
    fn pick(&self, slots: &Slots, share: Share) -> Held {
        let mut all = slots.lock().unwrap();
        all.retain(|s| !s.over());
        let count = all.len();
        let kept = all.iter().filter(|s| s.takes(self.kind)).min_by_key(|s| s.streams()).filter(|s| {
            let n = s.streams();
            n == 0 || if self.connections > 0 { count >= self.connections || n < self.least } else { matches!(share, Share::Of(most) if n < most) }
        });
        let slot = kept.cloned().unwrap_or_else(|| {
            let slot = Arc::new(Slot::default());
            all.push(slot.clone());
            tokio::spawn(close_idle(Arc::downgrade(slots), Arc::downgrade(&slot)));
            slot
        });
        slot.streams.fetch_add(1, Ordering::Relaxed);
        slot.used.fetch_add(1, Ordering::Relaxed);
        Held(slot)
    }

    async fn connect(&self, outbound: &Outbound) -> io::Result<Session> {
        let (name, port) = if self.kind == Kind::Cool { COOL } else { SING };
        let both = Box::pin(self.inner.open(outbound, &Target::Name(name.into(), port), false)).await?;
        // it goes with the first bytes of the first stream
        let protocol = match self.kind {
            Kind::Smux => 0,
            Kind::Yamux => 1,
            _ => 2,
        };
        let more = crate::sealed::between(256, 768) as u16;
        let first = match (self.kind, self.padding) {
            (Kind::Cool, _) => vec![],
            (_, false) => vec![0, protocol],
            (_, true) => [&[1, protocol, 1][..], &more.to_be_bytes(), &vec![0; more.into()]].concat(),
        };
        let mut io: Stream = Box::new(Both::new(both, &first));
        if self.padding && self.kind != Kind::Cool {
            io = Box::new(Framed::new(io, Padding::default()));
        }
        let session = if self.kind == Kind::Http2 {
            let mut builder = h2::client::Builder::new();
            builder.enable_push(false).max_frame_size(64 << 10).initial_window_size(4 << 20).initial_connection_window_size(16 << 20);
            let (sender, closed) = crate::v2ray::h2_connect_as(io, builder).await?;
            Session::Http2(sender, closed)
        } else {
            Session::Frames(Mux::start(io, self.kind))
        };
        if let Some(rate) = self.brutal.filter(|_| self.kind != Kind::Cool) {
            // a server without it says so, and sends as it would
            let _ = tokio::time::timeout(ANSWER, brutal(&session, rate)).await;
        }
        Ok(session)
    }
}

/// Tells the server how fast it may send.
// shortcut: our own sending stays the system's: Brutal there wants a kernel module (tcp-brutal) no one's phone has
async fn brutal(session: &Session, rate: u64) -> io::Result<()> {
    let target = Target::Name(BRUTAL.into(), 0);
    let (mut io, request) = match session {
        Session::Frames(mux) => mux.open(&target, false)?,
        Session::Http2(sender, _) => sing(http2(sender.clone()).await?, &target, false)?,
    };
    io.write_all(&[request.bytes(), &rate.to_be_bytes()].concat()).await?;
    io.flush().await?;
    let mut answer = [0; 9];
    io.read_exact(&mut answer).await.map(drop)
}

async fn close_idle(slots: Weak<Mutex<Vec<Arc<Slot>>>>, slot: Weak<Slot>) {
    loop {
        tokio::time::sleep(IDLE / 4).await;
        let (Some(slots), Some(slot)) = (slots.upgrade(), slot.upgrade()) else { return };
        let mut all = slots.lock().unwrap();
        let idle = slot.streams() == 0 && slot.idle.lock().unwrap().is_some_and(|since| since.elapsed() >= IDLE);
        if idle || slot.over() {
            all.retain(|s| !Arc::ptr_eq(s, &slot));
            return;
        }
    }
}

/// A stream with its place, given up with it.
struct Placed {
    io: Stream,
    _held: Held,
}

impl AsyncRead for Placed {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Placed {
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

/// A CONNECT of h2mux's.
async fn http2(sender: h2::client::SendRequest<Bytes>) -> io::Result<Stream> {
    let mut sender = sender.ready().await.map_err(other)?;
    let request = http::Request::connect("localhost").body(()).map_err(other)?;
    let (answer, send) = sender.send_request(request, false).map_err(other)?;
    Ok(Box::new(tokio::io::join(H2Down::new(answer), H2Up(send))))
}

/// A stream of sing-mux's to `target`, and what goes on it first; the server's yes or no comes before its first bytes.
fn sing(io: Stream, target: &Target, udp: bool) -> io::Result<(Stream, Buffer)> {
    let mut request = Buffer::default();
    request.put(&[0, udp.into()]);
    request.put(&crate::trojan::address(target)?);
    let answer = |there: &[u8]| match there {
        [] => Ok(None),
        [0, ..] => Ok(Some(1)),
        [_, rest @ ..] => {
            // the reason after its length, 7 bits a byte
            let Some(end) = rest.iter().position(|b| b & 0x80 == 0) else { return Ok(None) };
            let length = rest[..=end].iter().rev().fold(0usize, |n, b| n << 7 | usize::from(b & 0x7f));
            match rest[end + 1..].get(..length.min(1 << 12)) {
                Some(why) => Err(other(format!("the server refuses: {}", String::from_utf8_lossy(why)))),
                None => Ok(None),
            }
        }
    };
    Ok((Box::new(Headed::new(io, Box::new(answer))), request))
}

/// sing-mux's padding: the first packets each way in frames, with some more after each.
#[derive(Default)]
struct Padding {
    sent: usize,
    read: usize,
    /// the frame that is being read is one of them
    padded: bool,
}

impl Codec for Padding {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        if self.sent == PADDED {
            let n = data.len().min(FRAME);
            out.put(&data[..n]);
            return Ok(n);
        }
        self.sent += 1;
        let n = data.len().min(0xffff);
        let more = crate::sealed::between(256, 768) as usize;
        out.put(&(n as u16).to_be_bytes());
        out.put(&(more as u16).to_be_bytes());
        out.put(&data[..n]);
        out.put(&[0; 768][..more]);
        Ok(n)
    }

    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        self.padded = self.read < PADDED;
        if !self.padded {
            return Ok(Some(there.len()));
        }
        let Some(&[a, b, c, d]) = there.first_chunk::<4>() else { return Ok(None) };
        self.read += 1;
        Ok(Some(4 + usize::from(u16::from_be_bytes([a, b])) + usize::from(u16::from_be_bytes([c, d]))))
    }

    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        Ok(if self.padded { 4..4 + usize::from(u16::from_be_bytes([frame[0], frame[1]])) } else { 0..frame.len() })
    }
}

/// What a frame says.
#[derive(Default)]
struct Said {
    /// None: nobody's
    stream: Option<u32>,
    data: usize,
    end: bool,
    reset: bool,
    window: u32,
    /// yamux's, and whether it is the answer to ours
    ping: Option<(u32, bool)>,
    leaves: bool,
}

impl Kind {
    /// The frame at the start of `there`: the length of what says so, and it; None until all of that is there.
    fn frame(self, there: &[u8]) -> io::Result<Option<(usize, Said)>> {
        match self {
            Kind::Cool => {
                let Some(&[high, low]) = there.first_chunk::<2>() else { return Ok(None) };
                let length = usize::from(u16::from_be_bytes([high, low]));
                if !(4..=512).contains(&length) {
                    return Err(other("not a Mux server's frame"));
                }
                let Some(frame) = there.get(2..2 + length) else { return Ok(None) };
                let (id, status) = (u16::from_be_bytes([frame[0], frame[1]]), frame[2]);
                let mut said = Said { stream: matches!(status, 2 | 3).then_some(id.into()), end: status == 3, reset: status == 3 && frame[3] & 2 != 0, ..Default::default() };
                if !(1..=4).contains(&status) {
                    return Err(other("a frame of an unknown status"));
                }
                if frame[3] & 1 == 0 {
                    return Ok(Some((2 + length, said)));
                }
                let Some(size) = there.get(2 + length..4 + length) else { return Ok(None) };
                said.data = u16::from_be_bytes([size[0], size[1]]).into();
                Ok(Some((4 + length, said)))
            }
            Kind::Smux => {
                let Some(&[version, command, low, high, a, b, c, d]) = there.first_chunk::<8>() else { return Ok(None) };
                if version != 1 || command > 3 {
                    return Err(other("not an smux server's frame"));
                }
                let stream = (command == 1 || command == 2).then_some(u32::from_le_bytes([a, b, c, d]));
                Ok(Some((8, Said { stream, data: u16::from_le_bytes([low, high]).into(), end: command == 1, ..Default::default() })))
            }
            _ => {
                let Some(&[version, kind, _, flags, a, b, c, d, e, f, g, h]) = there.first_chunk::<12>() else { return Ok(None) };
                if version != 0 || kind > 3 {
                    return Err(other("not a yamux server's frame"));
                }
                let (id, length) = (u32::from_be_bytes([a, b, c, d]), u32::from_be_bytes([e, f, g, h]));
                let of_stream = Said { stream: Some(id), end: flags & 4 != 0, reset: flags & 8 != 0, ..Default::default() };
                let said = match kind {
                    0 => Said { data: length as usize, ..of_stream },
                    1 => Said { window: length, ..of_stream },
                    2 => Said { ping: Some((length, flags & 2 != 0)), ..Default::default() },
                    _ => Said { leaves: true, ..Default::default() },
                };
                Ok(Some((12, said)))
            }
        }
    }
}

#[derive(Default)]
struct Channel {
    /// Mux.Cool's: where to, until the first frame has said it
    first: Vec<u8>,
    udp: bool,
    read: VecDeque<Vec<u8>>,
    /// how far the first of them was read, all that waits, and a datagram that is not whole yet
    at: usize,
    held: usize,
    part: Vec<u8>,
    /// yamux's: what the server takes, what it may send in all, what of that the app took since it was told, and when
    window: u32,
    size: u32,
    taken: u32,
    told: Option<Instant>,
    reader: Option<Waker>,
    /// the server's end; a stream it broke; ours
    ended: bool,
    reset: bool,
    end_sent: bool,
}

struct State {
    kind: Kind,
    out: Buffer,
    channels: HashMap<u32, Channel>,
    next: u32,
    driver: Option<Waker>,
    writers: Vec<Waker>,
    over: Option<String>,
    leaves: bool,
    heard: Instant,
    /// since when a word of the server's is due
    asked: Option<Instant>,
    /// a ping's way there and back
    trip: Duration,
}

impl State {
    /// Whether a new stream does well here: the server is heard, and no slow app keeps all from being read.
    fn well(&self) -> bool {
        !self.leaves && !self.asked.is_some_and(|at| at.elapsed() > ANSWER) && !self.clogged()
    }

    fn clogged(&self) -> bool {
        self.kind != Kind::Yamux && self.channels.values().any(|c| c.held >= HELD)
    }

    fn put(&mut self, parts: &[&[u8]]) {
        if let Some(driver) = self.driver.take() {
            driver.wake();
        }
        parts.iter().for_each(|p| self.out.put(p));
    }

    fn yamux(&mut self, kind: u8, flags: u8, id: u32, length: u32, data: &[u8]) {
        self.put(&[&[0, kind, 0, flags], &id.to_be_bytes(), &length.to_be_bytes(), data]);
    }

    /// The bytes of a stream in one frame; Mux.Cool's first also says where to, and may have none.
    fn data(&mut self, id: u32, data: &[u8]) {
        let length = (data.len() as u16).to_be_bytes();
        match self.kind {
            Kind::Cool => {
                let first = std::mem::take(&mut self.channels.get_mut(&id).expect("ours").first);
                let head = [&((4 + first.len()) as u16).to_be_bytes()[..], &(id as u16).to_be_bytes(), &[if first.is_empty() { 2 } else { 1 }, u8::from(!data.is_empty())], &first].concat();
                self.put(&[&head, if data.is_empty() { &[] } else { &length }, data]);
            }
            Kind::Smux => self.put(&[&[1, 2, length[1], length[0]], &id.to_le_bytes(), data]),
            _ => self.yamux(0, 0, id, data.len() as u32, data),
        }
    }

    /// The stream's end, for both ways.
    fn close(&mut self, id: u32) {
        let Some(c) = self.channels.remove(&id) else { return };
        match self.kind {
            _ if c.reset || self.over.is_some() => {}
            // it never began
            Kind::Cool if !c.first.is_empty() => {}
            Kind::Cool => self.put(&[&[0, 4], &(id as u16).to_be_bytes(), &[3, 0]]),
            Kind::Smux => self.put(&[&[1, 1, 0, 0], &id.to_le_bytes()]),
            _ if c.ended && c.end_sent => {}
            // with nothing more to come it is an end, else the server is to stop
            _ => self.yamux(1, if c.ended { 4 } else { 8 }, id, 0, &[]),
        }
        // it may have been what kept all from being read
        if let Some(driver) = self.driver.take() {
            driver.wake();
        }
    }

    fn said(&mut self, said: &Said) {
        if let Some((what, answer)) = said.ping {
            match answer {
                true => self.trip = self.asked.map_or(self.trip, |at| at.elapsed()),
                false => self.yamux(2, 2, 0, what, &[]),
            }
        }
        self.leaves |= said.leaves;
        (self.heard, self.asked) = (Instant::now(), None);
        let Some(id) = said.stream else { return };
        let Some(c) = self.channels.get_mut(&id) else {
            // Xray's: data for a stream that is no more asks for its end once more
            if self.kind == Kind::Cool && said.data > 0 && !said.end {
                self.put(&[&[0, 4], &(id as u16).to_be_bytes(), &[3, 0]]);
            }
            return;
        };
        c.window = c.window.saturating_add(said.window);
        c.ended |= said.end || said.reset;
        c.reset |= said.reset;
        if c.ended && let Some(reader) = c.reader.take() {
            reader.wake();
        }
        if said.window > 0 || said.reset {
            self.wake_writers();
        }
    }

    /// Some of what a stream's frame has; `last`: its end.
    fn came(&mut self, id: Option<u32>, data: &[u8], last: bool) {
        let Some(c) = id.and_then(|id| self.channels.get_mut(&id)) else { return };
        if c.udp && self.kind == Kind::Cool {
            c.part.extend_from_slice(data);
            if !last {
                return;
            }
            c.held += c.part.len();
            c.read.push_back(std::mem::take(&mut c.part));
        } else {
            c.held += data.len();
            c.read.push_back(data.to_vec());
        }
        if let Some(reader) = c.reader.take() {
            reader.wake();
        }
    }

    fn wake_writers(&mut self) {
        self.writers.drain(..).for_each(Waker::wake);
    }

    fn wait_to_write(&mut self, cx: &Context<'_>) {
        if !self.writers.iter().any(|w| w.will_wake(cx.waker())) {
            self.writers.push(cx.waker().clone());
        }
    }

    /// An app took `n` bytes: yamux's server is told of the room once half of it is, and has twice as much where that was
    /// gone in a few ways there and back.
    fn took(&mut self, id: u32, n: usize) {
        let (clogged, kind, trip) = (self.clogged(), self.kind, self.trip);
        let c = self.channels.get_mut(&id).expect("ours");
        c.held -= n;
        if kind != Kind::Yamux {
            if clogged && let Some(driver) = self.driver.take() {
                driver.wake();
            }
            return;
        }
        c.taken += n as u32;
        if c.taken < c.size / 2 || c.ended {
            return;
        }
        let mut more = std::mem::take(&mut c.taken);
        if c.size < MOST && c.told.replace(Instant::now()).is_some_and(|at| at.elapsed() < trip * 4) {
            let size = (c.size * 2).min(MOST);
            more += size - c.size;
            c.size = size;
        }
        self.yamux(1, 0, id, more, &[]);
    }
}

/// A connection of the server's with its streams, in frames.
struct Mux(Mutex<State>);

/// Reads and writes it.
struct Driver {
    mux: Arc<Mux>,
    io: Stream,
    read: Buffer,
    /// what is left of a frame's data, and whose it is
    left: usize,
    to: Option<u32>,
    sending: Buffer,
    flushed: bool,
    tick: tokio::time::Interval,
}

impl Driver {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut clogged = false;
            if self.sending.is_empty() {
                let mut s = self.mux.0.lock().unwrap();
                if !s.driver.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    s.driver = Some(cx.waker().clone());
                }
                if !s.out.is_empty() {
                    std::mem::swap(&mut self.sending, &mut s.out);
                    self.flushed = false;
                    s.wake_writers();
                }
                clogged = s.clogged();
            }
            let written = pool::drain(&mut self.io, &mut self.sending, cx)?.is_ready();
            if written && !self.flushed {
                self.flushed = Pin::new(&mut self.io).poll_flush(cx)?.is_ready();
            }
            if self.tick.poll_tick(cx).is_ready() {
                let mut s = self.mux.0.lock().unwrap();
                if s.channels.is_empty() && (s.leaves || Arc::strong_count(&self.mux) == 1) {
                    return Poll::Ready(Err(other("closed")));
                }
                if s.kind == Kind::Yamux {
                    if s.asked.is_some_and(|at| at.elapsed() > ANSWER) {
                        return Poll::Ready(Err(other("the server does not answer")));
                    }
                    if s.asked.is_none() && s.heard.elapsed() > ANSWER * 2 {
                        s.ping();
                    }
                }
                continue;
            }
            if clogged {
                return Poll::Pending;
            }
            match self.read.poll_fill(&mut self.io, cx, pool::SIZE) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(other("the server closed the connection"))),
                Poll::Ready(Ok(_)) => self.take()?,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // what a frame's answer put there since
                Poll::Pending if written && !self.mux.0.lock().unwrap().out.is_empty() => {}
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// What came, to those it is for.
    fn take(&mut self) -> io::Result<()> {
        let mut s = self.mux.0.lock().unwrap();
        loop {
            if self.left > 0 {
                let n = self.left.min(self.read.len());
                if n == 0 {
                    break;
                }
                self.left -= n;
                let part = self.read.take(n);
                s.came(self.to, self.read.at(part), self.left == 0);
                continue;
            }
            let Some((length, said)) = s.kind.frame(self.read.bytes())? else { break };
            self.read.take(length);
            s.said(&said);
            (self.left, self.to) = (said.data, said.stream);
        }
        self.read.rest();
        Ok(())
    }
}

impl State {
    fn ping(&mut self) {
        self.asked = Some(Instant::now());
        self.yamux(2, 1, 0, 1, &[]);
    }
}

impl Mux {
    fn start(io: Stream, kind: Kind) -> Arc<Mux> {
        let now = Instant::now();
        let mut state = State { kind, out: Buffer::default(), channels: HashMap::new(), next: 0, driver: None, writers: vec![], over: None, leaves: false, heard: now, asked: None, trip: Duration::from_millis(100) };
        if kind == Kind::Yamux {
            state.ping();
        }
        let mux = Arc::new(Mux(Mutex::new(state)));
        let mut driver = Driver { mux: mux.clone(), io, read: Buffer::default(), left: 0, to: None, sending: Buffer::default(), flushed: true, tick: tokio::time::interval(Duration::from_secs(4)) };
        tokio::spawn(async move {
            let ended = tokio::select! {
                r = std::future::poll_fn(|cx| driver.poll(cx)) => r,
                _ = crate::quic_way::woke(IDLE) => Err(other("the device slept")),
            };
            let mut s = driver.mux.0.lock().unwrap();
            s.over = Some(ended.err().map_or("closed".into(), |e| e.to_string()));
            s.wake_writers();
            for channel in s.channels.values_mut() {
                if let Some(reader) = channel.reader.take() {
                    reader.wake();
                }
            }
        });
        mux
    }

    /// A stream to `target`, and what goes on it first.
    fn open(self: &Arc<Mux>, target: &Target, udp: bool) -> io::Result<(Stream, Buffer)> {
        let mut s = self.0.lock().unwrap();
        if let Some(why) = &s.over {
            return Err(io::Error::other(why.clone()));
        }
        let kind = s.kind;
        // smux's begin at 3, yamux's at 1, both odd; Mux.Cool's are one after another
        s.next += match kind {
            Kind::Cool => 1,
            Kind::Yamux if s.next == 0 => 1,
            Kind::Smux if s.next == 0 => 3,
            _ => 2,
        };
        let id = s.next;
        let mut channel = Channel { udp, window: YAMUX, size: FIRST, ..Default::default() };
        if kind == Kind::Cool {
            channel.first = vec![if udp { 2 } else { 1 }];
            crate::vmess::address(&mut channel.first, target)?;
        }
        s.channels.insert(id, channel);
        match kind {
            Kind::Smux => s.put(&[&[1, 0, 0, 0], &id.to_le_bytes()]),
            Kind::Yamux => {
                s.yamux(1, 1, id, FIRST - YAMUX, &[]);
                if s.asked.is_none() && s.heard.elapsed() > Duration::from_secs(5) {
                    s.ping();
                }
            }
            _ => {}
        }
        if kind != Kind::Yamux {
            s.asked.get_or_insert_with(Instant::now);
        }
        drop(s);
        let connection = Connection { mux: self.clone(), id };
        match (kind, udp) {
            (Kind::Cool, false) => Ok((Box::new(connection), Buffer::default())),
            (Kind::Cool, true) => Ok((Box::new(Packets::new(connection)), Buffer::default())),
            _ => sing(Box::new(connection), target, udp),
        }
    }
}

/// A stream as the app's connection.
struct Connection {
    mux: Arc<Mux>,
    id: u32,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.mux.0.lock().unwrap().close(self.id);
    }
}

impl Connection {
    /// The first of what came; None at the end.
    fn first<'a>(&self, s: &'a mut State, cx: &Context<'_>) -> Poll<io::Result<Option<&'a mut Channel>>> {
        let over = s.over.clone();
        let c = s.channels.get_mut(&self.id).expect("ours");
        if !c.read.is_empty() {
            return Poll::Ready(Ok(Some(c)));
        }
        if c.reset {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "Mux: the server broke the connection")));
        }
        if c.ended {
            return Poll::Ready(Ok(None));
        }
        if let Some(why) = over {
            return Poll::Ready(Err(io::Error::other(why)));
        }
        c.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        let mut taken = 0;
        let Some(c) = ready!(self.first(&mut s, cx))? else { return Poll::Ready(Ok(())) };
        while buf.remaining() > 0 && let Some(first) = c.read.front() {
            let n = buf.remaining().min(first.len() - c.at);
            buf.put_slice(&first[c.at..c.at + n]);
            (c.at, taken) = (c.at + n, taken + n);
            if c.at == first.len() {
                c.read.pop_front();
                c.at = 0;
            }
        }
        s.took(self.id, taken);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.mux.0.lock().unwrap();
        if let Some(why) = &s.over {
            return Poll::Ready(Err(io::Error::other(why.clone())));
        }
        let kind = s.kind;
        let c = s.channels.get_mut(&self.id).expect("ours");
        if c.reset || c.end_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // the server is done with it, and what it sent may still be on its way to the app
        if c.ended && kind != Kind::Yamux {
            return Poll::Ready(Ok(data.len()));
        }
        let mut n = 0;
        while n < data.len() && s.out.len() < WAITING {
            let most = match kind {
                Kind::Cool => 8192,
                Kind::Smux => FRAME.min(pool::SIZE - s.out.len() - 16),
                _ => FRAME.min(pool::SIZE - s.out.len() - 16).min(s.channels[&self.id].window as usize),
            };
            let part = &data[n..data.len().min(n + most)];
            if part.is_empty() {
                break;
            }
            if kind == Kind::Yamux {
                s.channels.get_mut(&self.id).expect("ours").window -= part.len() as u32;
            }
            s.data(self.id, part);
            n += part.len();
        }
        if n == 0 && !data.is_empty() {
            s.wait_to_write(cx);
            return Poll::Pending;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        // the app waits for the site to speak first
        if s.channels.get(&self.id).is_some_and(|c| !c.first.is_empty()) {
            s.data(self.id, &[]);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        if s.kind == Kind::Yamux && s.over.is_none() {
            let c = s.channels.get_mut(&self.id).expect("ours");
            if !c.reset && !std::mem::replace(&mut c.end_sent, true) {
                s.yamux(1, 4, self.id, 0, &[]);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Flow for Connection {
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<()>> {
        let mut s = self.mux.0.lock().unwrap();
        if let Some(why) = &s.over {
            return Poll::Ready(Err(io::Error::other(why.clone())));
        }
        if s.channels[&self.id].ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if s.out.len() >= WAITING {
            s.wait_to_write(cx);
            return Poll::Pending;
        }
        s.data(self.id, datagram);
        Poll::Ready(Ok(()))
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        let mut s = self.mux.0.lock().unwrap();
        let Some(c) = ready!(self.first(&mut s, cx))? else { return Poll::Ready(Ok(None)) };
        let datagram = c.read.pop_front().expect("there");
        s.took(self.id, datagram.len());
        Poll::Ready(Ok(Some(datagram)))
    }
}
