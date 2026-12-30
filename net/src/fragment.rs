//! The TLS tricks' fragments on a TCP stream, as the core makes them: the ClientHello in tiny TLS records
//! (Xray's finalmask fragment, packets "tlshello") or cut once inside its server name (hiddify-sing-box
//! hiddify/finalmask/h_sni_cut.go), and the TCP segments' fragment (Xray's fragment with packets
//! "from-to": the first writes in pieces, each its own segment). The hello's layer is above the
//! segments' one, so its pieces are the writes the segments' fragment counts (config/outbound.go).

use serde_json::Value;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A range of whole numbers ("10-100", or "5"), as Xray's Int32Range.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Range(u32, u32);

impl Range {
    fn parse(text: &str, default: &str, what: &str) -> Result<Range, String> {
        let text = if text.trim().is_empty() { default } else { text.trim() };
        let number = |t: &str| t.trim().parse::<u32>().map_err(|_| format!("the TLS tricks' {what}: {text}"));
        let (a, b) = match text.split_once('-') {
            Some((a, b)) => (number(a)?, number(b)?),
            None => (number(text)?, number(text)?),
        };
        Ok(Range(a.min(b), a.max(b)))
    }

    fn pick(self) -> u32 {
        if self.1 <= self.0 {
            return self.0;
        }
        let mut b = [0u8; 4];
        let _ = getrandom::fill(&mut b);
        self.0 + u32::from_le_bytes(b) % (self.1 - self.0 + 1)
    }

    fn sleep(self) -> Duration {
        if self.1 == 0 { Duration::ZERO } else { Duration::from_millis(self.pick().into()) }
    }
}

/// The ClientHello's methods as they are stored, in the page's order.
pub const METHODS: [&str; 3] = ["", "sni", "disorder"];

/// The ClientHello's fragment.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Hello {
    #[default]
    Off,
    /// tiny records of `length` bytes, `delay` ms apart, at most `max_split` (0: no limit); with no
    /// delay, all in one write
    Records { length: Range, delay: Range, max_split: Range },
    /// two writes, cut inside the server name, `delay` ms apart
    SniCut { delay: Range },
    /// the same two at once, of which the first dies at the first router: the kernel sends it again once the server has the
    /// second, so a filter sees them in the wrong order (byedpi's disorder)
    Disorder,
}

/// The TCP segments' fragment: writes `packets` (from 1) in pieces of `length`, `delay` ms apart, at most
/// `max_split` (0: no limit).
#[derive(Clone, Debug, PartialEq)]
pub struct Segments {
    packets: Range,
    length: Range,
    delay: Range,
    max_split: Range,
}

/// The settings' TCP tricks for a connection.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tricks {
    pub hello: Hello,
    pub segments: Option<Segments>,
    /// what goes before all of it, where `begin` makes the connection's (crate::spoof)
    pub spoof: Option<std::sync::Arc<crate::spoof::Spoof>>,
}

impl Tricks {
    /// The settings' TLS tricks (their "tls-tricks", hiddify-core config TLSTricks) with the core's
    /// defaults; `hello_always`: the fetch routes' fragment way, the hello's fragment whether or not
    /// the setting has it on (FetchFragmentDialerOptions). Err: one the core would refuse too.
    pub fn from_settings(s: &Value, hello_always: bool) -> Result<Tricks, String> {
        let t = s.get("tls-tricks").unwrap_or(&Value::Null);
        let text = |k: &str| t.get(k).and_then(Value::as_str).unwrap_or("");
        let on = |k: &str| t.get(k).and_then(Value::as_bool).unwrap_or(false);
        let max_split = |k: &str| if text(k).trim().is_empty() { Ok(Range(0, 0)) } else { Range::parse(text(k), "0", "max split") };
        let hello = if !on("enable-fragment") && !hello_always {
            Hello::Off
        } else {
            // dialer/h_tlsfragment.go withTLSFragment's defaults
            let delay = Range::parse(text("fragment-sleep"), "0", "fragment sleep")?;
            match text("fragment-method").to_ascii_lowercase().as_str() {
                "" | "tlshello" => Hello::Records {
                    length: Range::parse(text("fragment-size"), "1-10", "fragment size")?,
                    delay,
                    max_split: max_split("fragment-max-split")?,
                },
                "sni" => Hello::SniCut { delay },
                "disorder" => Hello::Disorder,
                other => return Err(format!("the TLS fragment's method {other}")),
            }
        };
        let segments = match on("enable-segment-fragment") {
            false => None,
            // config/outbound.go applyTCPTricks's defaults
            true => Some(Segments {
                packets: Range::parse(text("segment-packets"), "1-3", "segment packets")?,
                length: Range::parse(text("segment-size"), "10-100", "segment size")?,
                delay: Range::parse(text("segment-sleep"), "0", "segment sleep")?,
                max_split: max_split("segment-max-split")?,
            }),
        };
        Ok(Tricks { hello, segments, spoof: crate::spoof::Spoof::from_settings(s)? })
    }

    /// The same for one who looks for a server among many.
    pub(crate) fn uncounted(self) -> Tricks {
        Tricks { spoof: self.spoof.map(|s| s.uncounted()), ..self }
    }

    pub fn is_off(&self) -> bool {
        self.hello == Hello::Off && self.segments.is_none()
    }

    /// `tcp` with these fragments on its writes, and no spoof.
    pub fn wrap<S: AsyncRead + AsyncWrite + AsRawFd + Unpin>(&self, tcp: S) -> Masked<S> {
        Layer::new(Layer::new(tcp, Kind::Segments(self.segments.clone())), Kind::Hello(self.hello.clone()))
    }
}

pub type Masked<S> = Layer<Layer<S>>;

#[derive(Debug)]
enum Kind {
    Hello(Hello),
    Segments(Option<Segments>),
}

#[derive(Debug)]
struct Piece {
    data: Vec<u8>,
    written: usize,
    sleep_after: Duration,
    /// it is to die on its way
    dies: bool,
}

/// One trick's layer: a write it cuts goes out piece by piece (copies), the caller told it all went
/// once the last piece did.
#[derive(Debug)]
pub struct Layer<S> {
    /// while a piece goes that is to die; before `inner`, whose socket it puts right as it ends
    low: Option<crate::spoof::Low>,
    inner: S,
    kind: Kind,
    /// the writes so far, as Xray counts them
    count: u64,
    /// a write passed on whole that the inner stream left pending: its retry is not counted again
    retry: bool,
    /// the cut write's pieces left, and its length
    flight: Option<(VecDeque<Piece>, usize)>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Layer<S> {
    fn new(inner: S, kind: Kind) -> Self {
        Layer { low: None, inner, kind, count: 0, retry: false, flight: None, sleep: None }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The pieces of the `count`th write, None: it goes whole.
    fn plan(&self, p: &[u8]) -> Option<VecDeque<Piece>> {
        let piece = |data: Vec<u8>, sleep_after: Duration| Piece { data, written: 0, sleep_after, dies: false };
        match &self.kind {
            Kind::Hello(Hello::Off) | Kind::Segments(None) => None,
            Kind::Hello(hello) => {
                // the TLS stack's first write is the ClientHello's record
                if self.count != 1 || p.len() <= 5 || p[0] != 22 {
                    return None;
                }
                let record_len = 5 + usize::from(u16::from_be_bytes([p[3], p[4]]));
                if p.len() < record_len {
                    return None;
                }
                let mut pieces = VecDeque::new();
                match hello {
                    Hello::SniCut { .. } | Hello::Disorder => {
                        let cut = sni_cut(&p[..record_len]);
                        if cut == 0 || cut >= record_len {
                            return None;
                        }
                        let delay = if let Hello::SniCut { delay } = hello { delay.sleep() } else { Duration::ZERO };
                        pieces.push_back(Piece { dies: *hello == Hello::Disorder, ..piece(p[..cut].to_vec(), delay) });
                        pieces.push_back(piece(p[cut..record_len].to_vec(), Duration::ZERO));
                    }
                    Hello::Records { length, delay, max_split } => {
                        let data = &p[5..record_len];
                        let merge = delay.1 == 0;
                        let max_split = max_split.pick();
                        let (mut merged, mut from, mut split) = (Vec::new(), 0, 0u32);
                        while from < data.len() {
                            let mut to = from + length.pick().max(1) as usize;
                            if to > data.len() || (max_split > 0 && split + 1 >= max_split) {
                                to = data.len();
                            }
                            let n = to - from;
                            let record = [&p[..3], &[(n >> 8) as u8, n as u8], &data[from..to]].concat();
                            if merge {
                                merged.extend(record);
                            } else {
                                pieces.push_back(piece(record, delay.sleep()));
                            }
                            from = to;
                            split += 1;
                        }
                        if merge {
                            pieces.push_back(piece(merged, Duration::ZERO));
                        }
                    }
                    Hello::Off => unreachable!(),
                }
                if p.len() > record_len {
                    pieces.push_back(piece(p[record_len..].to_vec(), Duration::ZERO));
                }
                Some(pieces)
            }
            Kind::Segments(Some(s)) => {
                if self.count < u64::from(s.packets.0) || self.count > u64::from(s.packets.1) {
                    return None;
                }
                let max_split = s.max_split.pick();
                let (mut pieces, mut from, mut split) = (VecDeque::new(), 0, 0u32);
                while from < p.len() {
                    let mut to = from + s.length.pick().max(1) as usize;
                    if to > p.len() || (max_split > 0 && split + 1 >= max_split) {
                        to = p.len();
                    }
                    pieces.push_back(piece(p[from..to].to_vec(), s.delay.sleep()));
                    from = to;
                    split += 1;
                }
                Some(pieces)
            }
        }
    }
}

impl<S: AsRawFd> AsRawFd for Layer<S> {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

impl<S: AsyncWrite + AsRawFd + Unpin> Layer<S> {
    /// Writes the pieces left, each whole, sleeping after those that have a sleep.
    fn poll_flight(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            let Some((pieces, _)) = self.flight.as_mut() else { return Poll::Ready(Ok(())) };
            let Some(piece) = pieces.front_mut() else { return Poll::Ready(Ok(())) };
            if piece.dies && self.low.is_none() {
                self.low = crate::spoof::Low::new(self.inner.as_raw_fd());
            }
            while piece.written < piece.data.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &piece.data[piece.written..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                piece.written += n;
            }
            let mut sleep = piece.sleep_after;
            if self.low.as_ref().is_some_and(crate::spoof::Low::waits) {
                sleep = Duration::from_millis(1);
            } else {
                self.low = None;
                pieces.pop_front();
            }
            if !sleep.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(sleep)));
            }
        }
    }
}

impl<S: AsyncWrite + AsRawFd + Unpin> AsyncWrite for Layer<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.flight.is_none() {
            if !this.retry {
                this.count += 1;
            }
            match this.plan(buf) {
                None => {
                    let written = Pin::new(&mut this.inner).poll_write(cx, buf);
                    this.retry = written.is_pending();
                    return written;
                }
                Some(pieces) => {
                    this.retry = false;
                    this.flight = Some((pieces, buf.len()));
                }
            }
        }
        // the cut write's retry: its pieces are copies, whatever the caller sends again
        ready!(this.poll_flight(cx))?;
        let (_, len) = this.flight.take().unwrap();
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flight(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flight(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Layer<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// What a proxy's server that goes by the name in a hello, instead of the address it is told, reads of one (Xray's sniffing, which all
/// of Argo's servers do): its first record. The name is after these bytes.
pub const BEFORE_NAME: usize = 100;

/// The bytes a hello begins with, in two records; None: they begin none, or one that is in pieces already.
pub fn in_two(bytes: &[u8]) -> Option<Vec<u8>> {
    let (&[22, 3, version, a, b], rest) = bytes.split_first_chunk::<5>()? else { return None };
    let left = usize::from(u16::from_be_bytes([a, b])).checked_sub(BEFORE_NAME).filter(|n| *n > 0)? as u16;
    let (before, after) = rest.split_at_checked(BEFORE_NAME)?;
    let head = |n: u16| [&[22, 3, version][..], &n.to_be_bytes()].concat();
    Some([&head(BEFORE_NAME as u16), before, &head(left), after].concat())
}

/// Where the SNI cut splits a ClientHello record: halfway into the name's second-level label (the
/// "example" of www.example.com), 0 when the record has no server name (h_sni_cut.go sniCut).
fn sni_cut(record: &[u8]) -> usize {
    if record.len() < 5 + 4 + 2 + 32 + 1 || record[0] != 22 || record[5] != 1 {
        return 0;
    }
    let u16_at = |i: usize| usize::from(u16::from_be_bytes([record[i], record[i + 1]]));
    let mut i = 5 + 4 + 2 + 32;
    // session id, cipher suites, compression
    for length_bytes in [1, 2, 1] {
        if i + length_bytes > record.len() {
            return 0;
        }
        i += length_bytes + if length_bytes == 1 { usize::from(record[i]) } else { u16_at(i) };
        if i > record.len() {
            return 0;
        }
    }
    if i + 2 > record.len() {
        return 0;
    }
    let end = (i + 2 + u16_at(i)).min(record.len());
    i += 2;
    while i + 4 <= end {
        if u16_at(i) != 0 {
            i += 4 + u16_at(i + 2);
            continue;
        }
        if i + 9 > end {
            return 0;
        }
        let (start, stop) = (i + 9, i + 9 + u16_at(i + 7));
        if stop > end || stop <= start {
            return 0;
        }
        let name = &record[start..stop];
        let (mut from, mut to) = (0, name.len());
        if let Some(last) = name.iter().rposition(|b| *b == b'.') {
            from = name[..last].iter().rposition(|b| *b == b'.').map_or(0, |d| d + 1);
            to = last;
        }
        return start + from + ((to - from) / 2).max(1);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hello_in_two_records() {
        let hello = |n: u16| [&[22, 3, 1][..], &n.to_be_bytes(), &(0..n).map(|i| i as u8).collect::<Vec<_>>()].concat();
        let whole = hello(500);
        let two = in_two(&whole).unwrap();
        assert_eq!((&two[..5], &two[105..110], two.len()), (&[22, 3, 1, 0, 100][..], &[22, 3, 1, 1, 144][..], whole.len() + 5));
        assert_eq!([&two[5..105], &two[110..]].concat(), whole[5..]);
        // the rest of it may come later, and more after it
        assert_eq!(in_two(&whole[..300]).unwrap(), two[..305]);
        assert_eq!(in_two(&[&whole[..], b"more"].concat()).unwrap(), [&two[..], b"more"].concat());
        for none in [&hello(100)[..], &whole[..104], b"GET / HTTP/1.1\r\n", b"", &two] {
            assert_eq!(in_two(none), None);
        }
    }
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    /// Each write that reaches it, and when.
    #[derive(Default)]
    struct Recorder(Vec<(Vec<u8>, std::time::Instant)>);

    impl AsyncWrite for Recorder {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.get_mut().0.push((buf.to_vec(), std::time::Instant::now()));
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// No socket: nothing of it can die on its way.
    impl AsRawFd for Recorder {
        fn as_raw_fd(&self) -> RawFd {
            -1
        }
    }

    impl AsyncRead for Recorder {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A ClientHello record with the server name www.example.com (uTLS's Chrome 155, its first record).
    fn hello() -> Vec<u8> {
        let hex = include_str!("hellos/chrome_155.hex").trim();
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn tricks(t: Value) -> Tricks {
        Tricks::from_settings(&json!({ "tls-tricks": t }), false).unwrap()
    }

    async fn writes(tricks: &Tricks, sent: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut masked = tricks.wrap(Recorder::default());
        for p in sent {
            masked.write_all(p).await.unwrap();
        }
        masked.get_ref().get_ref().0.iter().map(|w| w.0.clone()).collect()
    }

    /// The records' payloads joined: the hello's handshake message.
    fn payloads(stream: &[u8]) -> (Vec<u8>, Vec<usize>) {
        let (mut out, mut sizes, mut i) = (Vec::new(), Vec::new(), 0);
        while i < stream.len() {
            assert_eq!(&stream[i..i + 3], &[22, 3, 1]);
            let n = usize::from(u16::from_be_bytes([stream[i + 3], stream[i + 4]]));
            out.extend(&stream[i + 5..i + 5 + n]);
            sizes.push(n);
            i += 5 + n;
        }
        (out, sizes)
    }

    #[tokio::test]
    async fn tiny_records_carry_the_hello() {
        let h = hello();
        // no sleep: the records in one write, then the rest as it was
        let t = tricks(json!({"enable-fragment": true, "fragment-size": "10-20", "fragment-sleep": "0"}));
        let w = writes(&t, &[&h, b"next"]).await;
        assert_eq!(w.len(), 2);
        let (payload, sizes) = payloads(&w[0]);
        assert_eq!(payload, h[5..]);
        assert!(sizes[..sizes.len() - 1].iter().all(|n| (10..=20).contains(n)), "{sizes:?}");
        assert_eq!(w[1], b"next");
        // a sleep: each record its own write, at most 3
        let t = tricks(json!({"enable-fragment": true, "fragment-size": "5", "fragment-sleep": "1-2", "fragment-max-split": "3"}));
        let w = writes(&t, &[&h]).await;
        assert_eq!(w.len(), 3);
        assert_eq!(payloads(&w.concat()).0, h[5..]);
        assert_eq!(payloads(&w[0]).1, [5]);
    }

    #[tokio::test]
    async fn the_sni_cut_halves_the_names_label() {
        let h = hello();
        let t = tricks(json!({"enable-fragment": true, "fragment-method": "sni", "fragment-sleep": "0"}));
        let w = writes(&t, &[&h]).await;
        assert_eq!(w.len(), 2);
        assert_eq!(w.concat(), h);
        // the same two, in their order, where the first cannot be made to die; and what is written with a hello goes once
        let t = tricks(json!({"enable-fragment": true, "fragment-method": "disorder", "fragment-sleep": "9"}));
        assert_eq!(writes(&t, &[&h]).await, w);
        assert_eq!(writes(&t, &[&[&h[..], b"more"].concat()]).await, [&w[0][..], &w[1], b"more"]);
        assert!(w[0].ends_with(b"www.exa"), "cut in \"example\": {:?}", String::from_utf8_lossy(&w[0][w[0].len() - 8..]));
    }

    #[tokio::test]
    async fn segments_cut_the_writes_counted() {
        let t = tricks(json!({"enable-segment-fragment": true, "segment-packets": "2-3", "segment-size": "4", "segment-sleep": "0"}));
        let w = writes(&t, &[b"first write", b"second", b"third!", b"fourth"]).await;
        let w: Vec<&[u8]> = w.iter().map(Vec::as_slice).collect();
        assert_eq!(w, [&b"first write"[..], b"seco", b"nd", b"thir", b"d!", b"fourth"]);
        // under the hello's fragment, its records are the writes counted
        let t = tricks(json!({"enable-fragment": true, "fragment-size": "100", "fragment-sleep": "1",
            "enable-segment-fragment": true, "segment-packets": "1-1", "segment-size": "7", "segment-max-split": "2"}));
        let h = hello();
        let w = writes(&t, &[&h]).await;
        assert_eq!(w[0].len(), 7, "the first record's first piece");
        assert_eq!(w[1].len(), 105 - 7, "the rest of it, max split 2");
        assert_eq!(w.concat().len(), h.len() + 5 * (w.len() - 1 - 1));
    }

    #[tokio::test]
    async fn a_sleep_spaces_the_pieces() {
        let t = tricks(json!({"enable-segment-fragment": true, "segment-packets": "1", "segment-size": "1", "segment-sleep": "30"}));
        let mut masked = t.wrap(Recorder::default());
        masked.write_all(b"abc").await.unwrap();
        let w = &masked.get_ref().get_ref().0;
        assert_eq!(w.len(), 3);
        assert!(w[2].1 - w[0].1 >= Duration::from_millis(60));
    }

    #[test]
    fn the_settings_as_the_core_reads_them() {
        assert!(tricks(json!({})).is_off());
        assert_eq!(tricks(json!({"enable-fragment": true})).hello, Hello::Records { length: Range(1, 10), delay: Range(0, 0), max_split: Range(0, 0) });
        let fetch = Tricks::from_settings(&json!({}), true).unwrap();
        assert!(matches!(fetch.hello, Hello::Records { .. }), "the fetch route's fragment: the hello's always");
        assert!(Tricks::from_settings(&json!({"tls-tricks": {"enable-fragment": true, "fragment-method": "range"}}), false).is_err());
        assert!(Tricks::from_settings(&json!({"tls-tricks": {"enable-segment-fragment": true, "segment-size": "x"}}), false).is_err());
        assert_eq!(Range::parse("100-10", "", "").unwrap(), Range(10, 100));
    }
}
