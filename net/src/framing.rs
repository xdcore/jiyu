//! What the proxies' protocols share between a server's stream and an app's: a header before the bytes, and UDP
//! flows as a stream of datagrams, each after its length (what crate::vmess's Sender and Receiver take).

use crate::pool::{self, Buffer};
use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Finds where a server's header ends in the bytes there are: None when more is to come, an error when it refuses.
pub(crate) type Header = Box<dyn FnMut(&[u8]) -> io::Result<Option<usize>> + Send>;

/// A stream whose first bytes back are a header.
pub(crate) struct Headed<S> {
    io: S,
    header: Option<Header>,
    /// what came after the header with it, taken as far as `at`
    read: Vec<u8>,
    at: usize,
}

impl<S> Headed<S> {
    pub fn new(io: S, header: Header) -> Headed<S> {
        Headed { io, header: Some(header), read: Vec::new(), at: 0 }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Headed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while let Some(header) = &mut s.header {
            let mut more = [0; 4096];
            let mut more = ReadBuf::new(&mut more);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut more))?;
            if more.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection")));
            }
            s.read.extend_from_slice(more.filled());
            if let Some(end) = header(&s.read)? {
                (s.header, s.at) = (None, end);
            } else if s.read.len() > 1 << 16 {
                return Poll::Ready(Err(io::Error::other("the server's answer has no end")));
            }
        }
        if s.at < s.read.len() {
            let n = buf.remaining().min(s.read.len() - s.at);
            buf.put_slice(&s.read[s.at..s.at + n]);
            s.at += n;
            if s.at == s.read.len() {
                (s.read, s.at) = (Vec::new(), 0);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut s.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Headed<S> {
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

/// A stream that begins with some bytes of ours, which go with the first that are written.
pub(crate) struct Begins<S> {
    io: S,
    out: Buffer,
}

impl<S> Begins<S> {
    pub fn new(io: S, first: &[u8]) -> Begins<S> {
        let mut out = Buffer::default();
        out.put(first);
        Begins { io, out }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Begins<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Begins<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.out.is_empty() {
            return Pin::new(&mut s.io).poll_write(cx, data);
        }
        if s.out.len() > 32 << 10 {
            ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        }
        let part = &data[..data.len().min(32 << 10)];
        s.out.put(part);
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(part.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

/// How a protocol cuts a stream in frames.
pub(crate) trait Codec: Send + Unpin {
    /// The start of `data` as a frame added to `out`: how much of it that is.
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize>;
    /// Where the frame at the start of `there` ends; None when more is to come to tell, Some(0) at the stream's end.
    /// Asked once more only for the next frame.
    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>>;
    /// What is the app's of a whole frame, made so in place.
    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>>;
    /// What goes first when the app says nothing.
    fn greet(&mut self, _: &mut Buffer) -> io::Result<()> {
        Ok(())
    }
}

/// A stream in a protocol's frames.
pub(crate) struct Framed<S, C> {
    pub io: S,
    codec: C,
    out: Buffer,
    /// what was read: the app's part of the last frame, then what is not opened yet
    data: Vec<u8>,
    plain: Range<usize>,
    unread: Range<usize>,
    frame: Option<usize>,
}

impl<S, C> Framed<S, C> {
    pub fn new(io: S, codec: C) -> Framed<S, C> {
        Framed { io, codec, out: Buffer::default(), data: Vec::new(), plain: 0..0, unread: 0..0, frame: None }
    }

    /// One whose first bytes, from `at` on, were read already.
    pub fn after(io: S, codec: C, data: Vec<u8>, at: usize) -> Framed<S, C> {
        Framed { unread: at..data.len(), data, ..Framed::new(io, codec) }
    }
}

impl<S: AsyncRead + Unpin, C: Codec> AsyncRead for Framed<S, C> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            if !s.plain.is_empty() {
                let n = s.plain.len().min(buf.remaining());
                buf.put_slice(&s.data[s.plain.start..s.plain.start + n]);
                s.plain.start += n;
                return Poll::Ready(Ok(()));
            }
            if s.frame.is_none() && !s.unread.is_empty() {
                s.frame = s.codec.frame(&mut s.data[s.unread.clone()])?;
            }
            match s.frame {
                Some(0) => return Poll::Ready(Ok(())),
                Some(size) if size <= s.unread.len() => {
                    let at = s.unread.start;
                    let plain = s.codec.open(&mut s.data[at..at + size])?;
                    (s.plain, s.unread.start, s.frame) = (at + plain.start..at + plain.end, at + size, None);
                    continue;
                }
                _ => {}
            }
            if s.unread.is_empty() {
                // a quiet stream holds no memory
                let mut few = [0; 2048];
                let mut few = ReadBuf::new(&mut few);
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut few))?;
                if few.filled().is_empty() {
                    return Poll::Ready(Ok(()));
                }
                s.data.clear();
                s.data.extend_from_slice(few.filled());
                s.unread = 0..s.data.len();
                continue;
            }
            s.data.copy_within(s.unread.clone(), 0);
            s.unread = 0..s.unread.len();
            let wanted = s.frame.unwrap_or(0).max(s.unread.len() + 4096).max(32 << 10);
            s.data.resize(wanted, 0);
            let mut more = ReadBuf::new(&mut s.data[s.unread.end..]);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut more))?;
            match more.filled().len() {
                0 => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                n => s.unread.end += n,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin, C: Codec> AsyncWrite for Framed<S, C> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        let mut taken = 0;
        while taken < data.len() && s.out.len() < 48 << 10 {
            taken += s.codec.seal(&data[taken..], &mut s.out)?;
        }
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        s.codec.greet(&mut s.out)?;
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

/// A UDP flow of a protocol that keeps its datagrams' bounds itself.
pub(crate) trait Flow: Send + Unpin {
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<()>>;
    /// The next datagram; None at the flow's end.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>>;
}

/// It as a stream.
pub(crate) struct Packets<F> {
    flow: F,
    /// a datagram, after its length, taken as far as `at` (which counts the length)
    read: Vec<u8>,
    at: usize,
}

impl<F> Packets<F> {
    pub fn new(flow: F) -> Packets<F> {
        Packets { flow, read: Vec::new(), at: 2 }
    }
}

impl<F: Flow> AsyncRead for Packets<F> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while s.at == s.read.len() + 2 {
            (s.read, s.at) = (Vec::new(), 2);
            match ready!(s.flow.poll_receive(cx))? {
                Some(datagram) if datagram.is_empty() || datagram.len() > 0xffff => {}
                Some(datagram) => (s.read, s.at) = (datagram, 0),
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = (s.read.len() as u16).to_be_bytes();
        if s.at < 2 {
            let n = buf.remaining().min(2 - s.at);
            buf.put_slice(&length[s.at..s.at + n]);
            s.at += n;
        }
        if s.at >= 2 {
            let left = &s.read[s.at - 2..];
            let n = buf.remaining().min(left.len());
            buf.put_slice(&left[..n]);
            s.at += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl<F: Flow> AsyncWrite for Packets<F> {
    /// A Sender writes whole datagrams, each after its length.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let Some(size) = buf.get(..2).map(|b| 2 + usize::from(u16::from_be_bytes([b[0], b[1]]))).filter(|&n| n <= buf.len()) else {
            return Poll::Ready(if buf.is_empty() { Ok(0) } else { Err(io::ErrorKind::InvalidInput.into()) });
        };
        ready!(self.get_mut().flow.poll_send(cx, &buf[2..size]))?;
        Poll::Ready(Ok(size))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// sing-box's UDP over TCP, the second version: where the connection is asked for, and what goes on it first. The
/// datagrams follow each after its length.
pub(crate) fn over_tcp(target: &crate::relay::Target) -> io::Result<(crate::relay::Target, Vec<u8>)> {
    let to = crate::relay::Target::Name("sp.v2.udp-over-tcp.arpa".into(), 0);
    Ok((to, [&[1][..], &crate::trojan::address(target)?].concat()))
}

/// A part of a datagram too long for one message.
pub(crate) struct Piece {
    pub packet: u16,
    pub index: u8,
    pub total: u8,
    pub data: Vec<u8>,
}

/// Datagrams whose pieces are on their way, the last few.
#[derive(Default)]
pub(crate) struct Pieces(VecDeque<(u16, Vec<Option<Vec<u8>>>)>);

impl Pieces {
    /// The datagram this piece makes whole.
    pub fn add(&mut self, piece: Piece) -> Option<Vec<u8>> {
        if piece.total <= 1 {
            return Some(piece.data);
        }
        if piece.index >= piece.total {
            return None;
        }
        self.0.retain(|(packet, parts)| *packet != piece.packet || parts.len() == usize::from(piece.total));
        let at = match self.0.iter().position(|(packet, _)| *packet == piece.packet) {
            Some(at) => at,
            None => {
                if self.0.len() == 16 {
                    self.0.pop_front();
                }
                self.0.push_back((piece.packet, vec![None; piece.total.into()]));
                self.0.len() - 1
            }
        };
        self.0[at].1[usize::from(piece.index)] = Some(piece.data);
        if self.0[at].1.iter().any(Option::is_none) {
            return None;
        }
        Some(self.0.remove(at)?.1.into_iter().flatten().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_header_in_pieces_and_what_follows() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut io = Headed::new(near, Box::new(|b| match b {
            [0, ..] => Err(io::Error::other("refused")),
            [n, ..] if b.len() > usize::from(*n) => Ok(Some(1 + usize::from(*n))),
            _ => Ok(None),
        }));
        let writer = tokio::spawn(async move {
            for part in [&[3u8, 9][..], &[9, 9, b'h'], b"i"] {
                far.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            far
        });
        let mut got = [0; 2];
        io.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
        drop(writer.await.unwrap());
        assert_eq!(io.read(&mut got).await.unwrap(), 0);
        let (near, mut far) = tokio::io::duplex(64);
        let mut io = Headed::new(near, Box::new(|_| Err(io::Error::other("refused"))));
        far.write_all(b"no").await.unwrap();
        assert!(io.read(&mut got).await.is_err());
    }

    /// Frames of a length and that many bytes; one of 255 is the end.
    struct Lengths;
    impl Codec for Lengths {
        fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
            let n = data.len().min(200);
            out.put(&[n as u8]);
            out.put(&data[..n]);
            Ok(n)
        }
        fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(there.first().map(|n| if *n == 255 { 0 } else { 1 + usize::from(*n) }))
        }
        fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
            Ok(1..frame.len())
        }
    }

    #[tokio::test]
    async fn frames_however_they_are_cut() {
        let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        for piece in [1, 199, 5000] {
            let (near, far) = tokio::io::duplex(piece);
            let (mut near, mut far) = (Framed::new(near, Lengths), Framed::new(far, Lengths));
            let sent = data.clone();
            tokio::spawn(async move {
                near.write_all(&sent).await.unwrap();
                near.flush().await.unwrap();
                near.io.write_all(&[255]).await.unwrap();
                near.io.write_all(b"nothing of it").await.unwrap();
            });
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.unwrap();
            assert!(got == data, "{piece}");
        }
        let (near, mut far) = tokio::io::duplex(64);
        far.write_all(&[9, 1]).await.unwrap();
        drop(far);
        assert!(Framed::new(near, Lengths).read(&mut [0; 9]).await.is_err(), "cut short");
    }

    struct Back(VecDeque<Vec<u8>>);
    impl Flow for Back {
        fn poll_send(&mut self, _: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<()>> {
            self.0.push_back(datagram.to_vec());
            Poll::Ready(Ok(()))
        }
        fn poll_receive(&mut self, _: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
            Poll::Ready(Ok(self.0.pop_front()))
        }
    }

    #[tokio::test]
    async fn datagrams_after_their_lengths() {
        let mut io = Packets::new(Back(VecDeque::new()));
        io.write_all(b"\0\x03one\0\x05three").await.unwrap();
        // however little is read at a time
        let mut got = Vec::new();
        loop {
            let mut few = [0; 1];
            if io.read(&mut few).await.unwrap() == 0 {
                break;
            }
            got.push(few[0]);
        }
        assert_eq!(got, b"\0\x03one\0\x05three");
        io.write_all(b"\0\x03one").await.unwrap();
        let mut all = [0; 64];
        assert_eq!(io.read(&mut all).await.unwrap(), 5);
        assert!(io.write_all(b"\0\x09one").await.is_err());
    }

    #[test]
    fn pieces_in_any_order() {
        let piece = |packet, index, total, data: &[u8]| Piece { packet, index, total, data: data.to_vec() };
        let mut pieces = Pieces::default();
        assert_eq!(pieces.add(piece(1, 0, 1, b"whole")).unwrap(), b"whole");
        assert_eq!(pieces.add(piece(2, 1, 2, b"b")), None);
        assert_eq!(pieces.add(piece(3, 0, 3, b"x")), None);
        assert_eq!(pieces.add(piece(2, 0, 2, b"a")).unwrap(), b"ab");
        assert_eq!(pieces.add(piece(3, 9, 3, b"x")), None);
        assert_eq!(pieces.0.len(), 1);
    }
}
