//! NaiveProxy's client: CONNECT over HTTP/2 in a browser's TLS, or HTTP/3, the first bytes each way in frames padded to
//! any length. All of a server's connections share one.

use crate::framing::over_tcp;
use crate::h3;
use crate::noise::{Range, random_bytes};
use crate::pool::{self, Buffer};
use crate::quic_way::{Session, Shared, Way};
use crate::relay::{Opening, Protocol, Target};
use crate::v2ray::{Io, Outbound};
use crate::xhttp::{H2Down, H2Up, H3Down, H3Up};
use bytes::Bytes;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The frames padded each way
const PADDED: usize = 8;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Naive: {e}"))
}

type Http2 = (h2::client::SendRequest<Bytes>, Arc<AtomicBool>);

pub(crate) struct Client {
    pub headers: Vec<(String, String)>,
    /// the server takes UDP over a connection of sing-box's kind
    pub udp: bool,
    pub quic: Option<(Way, Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>)>,
    pub http2: tokio::sync::Mutex<Option<Http2>>,
    pub session: Shared,
}

/// Characters HPACK has no short code for, then any number of one that has: a header of a random length.
fn padding() -> String {
    let head = random_bytes(16).into_iter().map(|b| b"!#$()+<>?@[]^`{}"[usize::from(b & 15)] as char);
    head.chain(std::iter::repeat_n('~', Range { from: 14, to: 45 }.rand() as usize)).collect()
}

impl Client {
    fn fields(&self) -> Vec<(String, String)> {
        let own = [("user-agent", crate::tls::user_agent().to_string()), ("padding", padding()), ("padding-type-request", "1, 0".into())];
        own.into_iter().map(|(k, v)| (k.to_string(), v)).chain(self.headers.iter().cloned()).collect()
    }

    async fn http2(&self, outbound: &Outbound) -> io::Result<h2::client::SendRequest<Bytes>> {
        let mut kept = self.http2.lock().await;
        if let Some((sender, _)) = kept.as_ref().filter(|(_, closed)| !closed.load(Ordering::Relaxed))
            && let Ok(ready) = sender.clone().ready().await
        {
            return Ok(ready);
        }
        // Chrome's settings
        let mut builder = h2::client::Builder::new();
        builder.header_table_size(65536).enable_push(false).initial_window_size(6 << 20).max_header_list_size(256 << 10).initial_connection_window_size(15 << 20);
        let made = tokio::time::timeout(std::time::Duration::from_secs(15), async { crate::v2ray::h2_connect_as(outbound.base(None).await?, builder).await });
        let made = made.await.map_err(|_| other("the server did not answer"))??;
        let sender = made.0.clone();
        *kept = Some(made);
        sender.ready().await.map_err(other)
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
        let authority = match &target {
            Target::Ip(a) => a.to_string(),
            Target::Name(name, port) => format!("{name}:{port}"),
        };
        if let Some((way, congestion)) = &self.quic {
            let session = self.session.get(async {
                let conn = way.connect(outbound, congestion.clone()).await?;
                let mut control = conn.open_uni().await.map_err(other)?;
                control.write_all(&[vec![0], h3::frame(h3::SETTINGS, &[])].concat()).await?;
                let held = conn.clone();
                tokio::spawn(async move {
                    held.closed().await;
                    drop(control);
                });
                Ok(Session::new(conn, |_| None))
            }).await?;
            let (mut send, receive) = session.conn.open_bi().await.map_err(other)?;
            let fields = self.fields();
            let fields: Vec<(&str, &str)> = [(":method", "CONNECT"), (":authority", authority.as_str())].into_iter().chain(fields.iter().map(|(k, v)| (k.as_str(), v.as_str()))).collect();
            send.write_all(&h3::frame(h3::HEADERS, &h3::request(&fields))).await?;
            let io = tokio::io::join(H3Down::new(receive), H3Up::new(send));
            return Ok((Box::new(Padded::new(io, Some(session))), request));
        }
        let mut sender = self.http2(outbound).await?;
        let mut head = http::Request::connect(&authority);
        for (name, value) in self.fields() {
            head = head.header(name, value);
        }
        let (answer, send) = sender.send_request(head.body(()).map_err(other)?, false).map_err(other)?;
        Ok((Box::new(Padded::new(tokio::io::join(H2Down::new(answer), H2Up(send)), None)), request))
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "Naive"
    }
    fn datagram(&self) -> usize {
        if self.udp { 15000 } else { 0 }
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}

/// A connection's bytes, the first frames each way with padding after them.
struct Padded<S> {
    io: S,
    sent: usize,
    out: Buffer,
    read: usize,
    /// a frame's header as far as it is there
    head: Vec<u8>,
    /// what is left of a frame, and of its padding
    left: usize,
    pad: usize,
    _session: Option<Arc<Session>>,
}

impl<S> Padded<S> {
    fn new(io: S, session: Option<Arc<Session>>) -> Padded<S> {
        Padded { io, sent: 0, out: Buffer::default(), read: 0, head: Vec::new(), left: 0, pad: 0, _session: session }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Padded<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        loop {
            if s.left > 0 {
                let mut part = buf.take(s.left);
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                // SAFETY: `part` is buf's own unfilled room, n bytes of it filled
                unsafe { buf.assume_init(n) };
                buf.advance(n);
                s.left -= n;
                return Poll::Ready(if n == 0 && buf.remaining() > 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) });
            }
            if s.pad == 0 && s.read == PADDED {
                return Pin::new(&mut s.io).poll_read(cx, buf);
            }
            // the padding, then a frame's header
            let mut more = [0; 256];
            let wanted = if s.pad > 0 { s.pad } else { 3 - s.head.len() };
            let mut more = ReadBuf::new(&mut more[..wanted]);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut more))?;
            match more.filled() {
                // the end, between two frames
                [] if s.pad == 0 && s.head.is_empty() => return Poll::Ready(Ok(())),
                [] => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                skipped if s.pad > 0 => s.pad -= skipped.len(),
                head => s.head.extend_from_slice(head),
            }
            if let [high, low, pad] = s.head[..] {
                (s.left, s.pad, s.read) = (u16::from_be_bytes([high, low]).into(), pad.into(), s.read + 1);
                s.head.clear();
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Padded<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(pool::drain(&mut s.io, &mut s.out, cx))?;
        if s.sent == PADDED || data.is_empty() {
            return Pin::new(&mut s.io).poll_write(cx, data);
        }
        s.sent += 1;
        let data = &data[..data.len().min(0xffff)];
        let pad = Range { from: 0, to: 255 }.rand() as u8;
        let [high, low] = (data.len() as u16).to_be_bytes();
        s.out.put(&[high, low, pad]);
        s.out.put(data);
        s.out.put(&vec![0; pad.into()]);
        let _ = pool::drain(&mut s.io, &mut s.out, cx)?;
        Poll::Ready(Ok(data.len()))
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

const _: fn() = || {
    fn is<T: Io>() {}
    is::<Padded<tokio::io::DuplexStream>>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn eight_frames_are_padded_each_way() {
        for piece in [1, 3, 100, 70_000] {
            let (near, far) = tokio::io::duplex(1 << 10);
            let (mut near, mut far) = (Padded::new(near, None), Padded::new(far, None));
            let data: Vec<u8> = (0..2_000_000u32).map(|i| (i * 7 >> 3) as u8).take(piece * 20).collect();
            let sent = data.clone();
            let writer = tokio::spawn(async move {
                for part in sent.chunks(piece) {
                    near.write_all(part).await.unwrap();
                }
                near.shutdown().await.unwrap();
                near
            });
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.unwrap();
            assert!(got == data && far.read == PADDED, "{piece}");
            writer.await.unwrap();
        }
        assert!((30..=61).contains(&padding().len()));
    }
}
