//! VLESS's client, after Xray's (proxy/vless, and Vision in proxy/proxy.go): the user's ID and where to, once,
//! before the connection's own bytes. Over TLS or REALITY with the Vision flow those are padded while the apps'
//! own TLS begins, and once that is under way go as they are, with no second encryption; a server with
//! neither may have VLESS's own encryption (crate::sealed).

use crate::pool::{self, Buffer};
use crate::relay::Target;
use crate::sealed::{Direct, Encryption, between};
use crate::v2ray::{Outbound, Stream};
use crate::vmess::{self, Body, Receiver, Sender};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

/// Xray's server takes a datagram with its length in one of its buffers
pub const DATAGRAM: usize = 8192 - 2;
/// and Vision's, in XUDP's frames
const XUDP_DATAGRAM: usize = 8192 - 666;
const FLOW: &str = "xtls-rprx-vision";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Flow {
    None,
    Vision { udp443: bool },
}

#[derive(Clone)]
pub struct Client {
    id: [u8; 16],
    flow: Flow,
    encryption: Option<Arc<Encryption>>,
}

/// Xray's user ID: a UUID, or any text of 1 to 30 bytes, which names one (version 5).
fn user(text: &str) -> Option<[u8; 16]> {
    if !(1..=30).contains(&text.len()) {
        return if text.len() > 36 { None } else { vmess::parse_uuid(text) };
    }
    let hash = btls::hash::hash(btls::hash::MessageDigest::sha1(), &[&[0; 16], text.as_bytes()].concat()).ok()?;
    let mut id: [u8; 16] = hash[..16].try_into().ok()?;
    id[6] = id[6] & 0x0f | 0x50;
    id[8] = id[8] & 0x3f | 0x80;
    Some(id)
}

impl Client {
    pub fn new(id: &str, flow: &str, encryption: &str) -> Result<Client, String> {
        let flow = match flow.trim() {
            "" | "none" => Flow::None,
            FLOW => Flow::Vision { udp443: false },
            "xtls-rprx-vision-udp443" => Flow::Vision { udp443: true },
            other => return Err(format!("VLESS: the flow {other}")),
        };
        Ok(Client { id: user(id.trim()).ok_or("VLESS: a user ID that is not one")?, flow, encryption: Encryption::parse(encryption)? })
    }

    pub fn vision(&self) -> bool {
        self.flow != Flow::None
    }

    pub fn encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// The longest datagram the server takes.
    pub fn datagram(&self) -> usize {
        if self.vision() { XUDP_DATAGRAM } else { DATAGRAM }
    }

    /// Whether the server carries a UDP flow to `port`: with Vision QUIC is left to the apps' TCP, unless the
    /// config says otherwise, as Xray's client.
    pub fn takes(&self, port: u16) -> bool {
        self.flow != Flow::Vision { udp443: false } || port != 443
    }

    /// A connection to `target` (or a UDP flow) through `outbound`; the request goes with the first bytes sent.
    pub async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        let direct = Direct::default();
        let mut io = outbound.open_under(if self.vision() && !self.encrypted() { Some(&direct) } else { None }).await?;
        if let Some(encryption) = &self.encryption {
            io = Box::new(encryption.handshake(io, direct.clone()).await?);
        }
        self.start(io, direct, target, udp)
    }

    fn start(&self, mut io: Stream, direct: Direct, target: &Target, udp: bool) -> io::Result<(Sender<WriteHalf<Stream>>, Receiver<ReadHalf<Stream>>)> {
        let mut request = vec![0];
        request.extend(self.id);
        if self.vision() {
            // the addons' length, then protobuf's field 1
            request.extend([2 + FLOW.len() as u8, 0x0a, FLOW.len() as u8]);
            request.extend(FLOW.as_bytes());
        } else {
            request.push(0);
        }
        match (udp, self.vision()) {
            (false, _) if crate::mux::is_cool(target) => request.push(3),
            (false, _) | (true, false) => {
                request.push(if udp { 2 } else { 1 });
                vmess::address(&mut request, target)?;
            }
            // Vision's datagrams are a Mux connection's
            (true, true) => request.push(3),
        }
        let body = || -> io::Result<Body> {
            Ok(match (udp, self.vision()) {
                (false, _) => Body::raw(),
                (true, false) => Body::sized(),
                (true, true) => {
                    let mut to = Vec::new();
                    vmess::address(&mut to, target)?;
                    Body::xudp(to)
                }
            })
        };
        let mut out = Buffer::default();
        if self.vision() {
            io = Box::new(Vision::new(io, self.id, request, direct));
        } else {
            out.put(&request);
        }
        let (read, write) = tokio::io::split(io);
        let receiver = if self.vision() { Receiver::new(read, body()?) } else { Receiver::answered(read, body()?) };
        Ok((Sender::new(write, body()?, out), receiver))
    }
}

/// The length of the server's answer to the request, at the start of `there` (its version, its addons),
/// once it is all there.
pub(crate) fn answer(there: &[u8]) -> io::Result<Option<usize>> {
    match there {
        [0, length, rest @ ..] if rest.len() >= usize::from(*length) => Ok(Some(2 + usize::from(*length))),
        [] | [0] | [0, ..] => Ok(None),
        _ => Err(io::Error::other("VLESS: not a VLESS server's answer")),
    }
}

/// Xray's buffer: what Vision pads, and counts, is in pieces of it
const PIECE: usize = 8192;
/// A frame's command, its content's and padding's lengths
const FRAME: usize = 5;
const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
/// The pieces looked at for a TLS handshake
const LOOKED_AT: i32 = 8;
const DATA_RECORD: [u8; 3] = [23, 3, 3];

/// What passed tells of the apps' connection (Xray's TrafficState): TLS, and which.
struct Seen {
    left: i32,
    tls: bool,
    tls12: bool,
    /// TLS 1.3, with a suite the direct way is for
    direct: bool,
    server_hello: i64,
    suite: u16,
}

impl Seen {
    fn look(&mut self, piece: &[u8]) {
        if self.left <= 0 {
            return;
        }
        self.left -= 1;
        if let [22, 3, minor, high, low, kind, ..] = *piece {
            if kind == 2 && minor == 3 {
                self.server_hello = i64::from(u16::from_be_bytes([high, low])) + 5;
                (self.tls, self.tls12) = (true, true);
                if piece.len() >= 79 && self.server_hello >= 79 {
                    let after = 44 + usize::from(piece[43]);
                    if let Some(&[a, b]) = piece.get(after..after + 2) {
                        self.suite = u16::from_be_bytes([a, b]);
                    }
                }
            } else if kind == 1 {
                self.tls = true;
            }
        }
        if self.server_hello > 0 {
            let end = piece.len().min(self.server_hello as usize);
            self.server_hello -= piece.len() as i64;
            // supported_versions: TLS 1.3
            if piece[..end].windows(6).any(|w| w == [0, 0x2b, 0, 2, 3, 4]) {
                self.direct = matches!(self.suite, 0x1301..=0x1304);
                self.left = 0;
            } else if self.server_hello <= 0 {
                self.left = 0;
            }
        }
    }
}

/// Whether `data` is whole TLS records of data, and nothing else.
fn whole_records(mut data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    while let [23, 3, 3, high, low, rest @ ..] = data {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let Some(after) = rest.get(length..).filter(|_| length > 0) else { return false };
        data = after;
    }
    data.is_empty()
}

/// Where the server's frames are.
enum Reading {
    /// its answer to the request
    Answer,
    /// the first: they begin with the user's ID, or there are none
    First,
    Frame,
    /// what is left of a frame's content and padding, and its command
    Content(usize, usize, u8),
    Padding(usize, u8),
    /// no more of them
    Plain,
}

/// The Vision flow on a connection: frames with padding, until the apps' TLS has begun.
struct Vision<S> {
    io: S,
    id: [u8; 16],
    /// the request and the user's ID, before the first frame
    first: Vec<u8>,
    direct: Direct,
    seen: Seen,
    padding: bool,
    /// the frame that says so is on its way: what comes after it goes as it is
    then_direct: bool,
    out: Buffer,
    reading: Reading,
    read: Buffer,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Vision<S> {
    fn new(io: S, id: [u8; 16], request: Vec<u8>, direct: Direct) -> Vision<S> {
        let seen = Seen { left: LOOKED_AT, tls: false, tls12: false, direct: false, server_hello: -1, suite: 0 };
        Vision { io, id, first: [&request[..], &id].concat(), direct, seen, padding: true, then_direct: false, out: Buffer::default(), reading: Reading::Answer, read: Buffer::default() }
    }

    /// A frame of `content` (XtlsPadding, with Xray's own testseed).
    fn frame(&mut self, content: &[u8], command: u8, long: bool) {
        let padding = if content.len() < 900 && long { between(0, 500) as usize + 900 - content.len() } else { between(0, 256) as usize };
        let padding = padding.min(PIECE - 21 - content.len());
        self.out.put(&std::mem::take(&mut self.first));
        self.out.put(&[command]);
        self.out.put(&(content.len() as u16).to_be_bytes());
        self.out.put(&(padding as u16).to_be_bytes());
        self.out.put(content);
        self.out.put(&[0; PIECE][..padding]);
    }

    /// `data` in frames, the last of them when the apps' TLS has begun or is none (VisionWriter).
    fn pad(&mut self, data: &[u8]) {
        data.chunks(PIECE).for_each(|piece| self.seen.look(piece));
        let whole = whole_records(data);
        let mut pieces = Vec::new();
        for piece in data.chunks(PIECE) {
            // a frame's content, with its header and the ID, is in one piece
            if piece.len() < PIECE - 21 {
                pieces.push(piece);
                continue;
            }
            let at = piece.windows(3).rposition(|w| w == DATA_RECORD).filter(|i| (21..=PIECE - 21).contains(i)).unwrap_or(PIECE / 2);
            pieces.extend([&piece[..at], &piece[at..]]);
        }
        let last = if self.seen.direct { DIRECT } else { END };
        let (mut long, mut over) = (self.seen.tls, false);
        let count = pieces.len();
        for (i, piece) in pieces.into_iter().enumerate() {
            if over {
                self.out.put(piece);
                continue;
            }
            if self.seen.tls && piece.len() >= 6 && piece[..3] == DATA_RECORD && whole {
                self.then_direct = self.seen.direct;
                self.padding = false;
                long = false;
                self.frame(piece, if i + 1 == count { last } else { CONTINUE }, true);
            } else if !self.seen.tls12 && self.seen.left <= 1 {
                // no TLS this knows: what is after it goes as it is
                (self.padding, over) = (false, true);
                self.frame(piece, END, long);
            } else {
                self.frame(piece, if i + 1 == count && !self.padding { last } else { CONTINUE }, long);
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Vision<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        if std::mem::take(&mut s.then_direct) {
            s.direct.write_now();
        }
        if !s.padding {
            return Pin::new(&mut s.io).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &data[..data.len().min(vmess::SEND)];
        s.pad(data);
        // sent now as far as it goes; the rest before the next write, or at the flush
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        // the request goes alone: padded as if there were more
        if !s.first.is_empty() {
            s.frame(&[], CONTINUE, true);
        }
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        if std::mem::take(&mut s.then_direct) {
            s.direct.write_now();
        }
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Vision<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            let there = s.read.bytes();
            match s.reading {
                Reading::Answer => {
                    if let Some(length) = answer(there)? {
                        s.read.take(length);
                        s.reading = Reading::First;
                        continue;
                    }
                }
                Reading::First => {
                    let n = there.len().min(16);
                    if there[..n] != s.id[..n] {
                        s.reading = Reading::Plain;
                        continue;
                    }
                    if n == 16 {
                        s.read.take(16);
                        s.reading = Reading::Frame;
                        continue;
                    }
                }
                Reading::Frame => {
                    if let [command, a, b, c, d, ..] = *there {
                        s.read.take(FRAME);
                        s.reading = Reading::Content(u16::from_be_bytes([a, b]).into(), u16::from_be_bytes([c, d]).into(), command);
                        continue;
                    }
                }
                Reading::Content(0, padding, command) => {
                    s.reading = Reading::Padding(padding, command);
                    continue;
                }
                Reading::Content(length, padding, command) => {
                    if !there.is_empty() {
                        let n = length.min(there.len()).min(buf.remaining());
                        s.seen.look(&there[..n]);
                        buf.put_slice(&there[..n]);
                        s.read.take(n);
                        s.read.rest();
                        s.reading = Reading::Content(length - n, padding, command);
                        return Poll::Ready(Ok(()));
                    }
                }
                Reading::Padding(0, command) => {
                    s.reading = if command == CONTINUE { Reading::Frame } else { Reading::Plain };
                    if command == DIRECT {
                        s.direct.read_now();
                    }
                    continue;
                }
                Reading::Padding(left, command) => {
                    if !there.is_empty() {
                        let n = left.min(there.len());
                        s.read.take(n);
                        s.reading = Reading::Padding(left - n, command);
                        continue;
                    }
                }
                Reading::Plain => {
                    if there.is_empty() {
                        s.read.rest();
                        return Pin::new(&mut s.io).poll_read(cx, buf);
                    }
                    let n = there.len().min(buf.remaining());
                    s.seen.look(&there[..n]);
                    buf.put_slice(&there[..n]);
                    s.read.take(n);
                    return Poll::Ready(Ok(()));
                }
            }
            s.read.rest();
            // one read at a time: what follows the last frame may be another layer's
            let unanswered = matches!(s.reading, Reading::Answer);
            if ready!(s.read.poll_fill(&mut s.io, cx, pool::SIZE)).map_err(|e| if unanswered { refused(e) } else { e })? == 0 {
                return Poll::Ready(match s.reading {
                    Reading::Frame | Reading::First if s.read.is_empty() => Ok(()),
                    Reading::Answer if s.read.is_empty() => Err(closed()),
                    _ => Err(io::ErrorKind::UnexpectedEof.into()),
                });
            }
        }
    }
}

/// An error before the server's answer: a connection reset is its no.
pub(crate) fn refused(e: io::Error) -> io::Error {
    if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe) { closed() } else { e }
}

pub(crate) fn closed() -> io::Error {
    io::Error::other("VLESS: the server closed the connection before it answered (does it know the ID?)")
}
