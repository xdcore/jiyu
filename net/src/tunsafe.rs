//! TunSafe's framing of WireGuard on a stream, as Proton runs it (ProtonVPN/wireguard-go
//! conn/bind_std_tcp.go): 2 bits of type, 14 of length; type 0 is a whole packet, type 2 a data
//! packet without its 16-byte header, which the side reading it rebuilds.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

pub type Reader = Box<dyn AsyncRead + std::marker::Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + std::marker::Send + Unpin>;

/// Between the reads of a stream that is full of data, at most: the kernel acknowledges once for each, not for every other packet.
const PACE: Duration = Duration::from_millis(10);
/// On a fast line, where waiting costs speed, a read for so many bytes is few enough.
const ENOUGH: f64 = 65536.0;
/// Full is this much within `WHILE`. Not in one look: a slow line gives a packet at a time.
const FULL: usize = 4 << 10;
const WHILE: Duration = Duration::from_millis(40);
/// A stream is full for this long first: its server finds the line's speed by then, and would take our wait for the line's end.
const SETTLED: Duration = Duration::from_secs(1);
/// After this long with less, the next download is another, whose speed is to be found again.
const QUIET: Duration = Duration::from_millis(250);

/// A stream read, when `on`, as `PACE` says while it is full, and at once else, so that a game or a chat waits for nothing.
#[derive(Debug)]
struct Paced<S> {
    io: S,
    on: bool,
    gate: Pin<Box<Sleep>>,
    shut: bool,
    /// what came since then
    got: usize,
    since: Instant,
    /// full from when till when
    full: (Instant, Instant),
}

impl<S> Paced<S> {
    fn new(io: S, on: bool) -> Self {
        let now = Instant::now();
        Paced { io, on, gate: Box::pin(tokio::time::sleep(Duration::ZERO)), shut: false, got: 0, since: now, full: (now, now) }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Paced<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.shut {
                ready!(this.gate.as_mut().poll(cx));
                this.shut = false;
            }
            let before = buf.filled().len();
            if let Poll::Ready(read) = Pin::new(&mut this.io).poll_read(cx, buf) {
                this.got += buf.filled().len() - before;
                return Poll::Ready(read);
            }
            // all taken: the next look is later, if there was enough
            if !this.on {
                return Poll::Pending;
            }
            let (now, got) = (Instant::now(), this.got);
            let time = now - this.since;
            if got < FULL && time <= WHILE {
                return Poll::Pending;
            }
            (this.got, this.since) = (0, now);
            if got < FULL {
                return Poll::Pending;
            }
            if now - this.full.1 > QUIET {
                this.full.0 = now;
            }
            this.full.1 = now;
            let wait = time.mul_f64(ENOUGH / got as f64).min(PACE);
            // the timer's own step is 1 ms
            if now - this.full.0 < SETTLED || wait < Duration::from_millis(1) {
                return Poll::Pending;
            }
            this.gate.as_mut().reset(now + wait);
            this.shut = true;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Paced<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The socket's side of it: little waits in the kernel, where nothing can go before it any more; and with `fewer_acks` room of one
/// size, as the kernel acknowledges early while it is still finding one.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tune(tcp: &tokio::net::TcpStream, fewer_acks: bool) {
    use std::os::fd::AsRawFd;
    let set = |fd: i32, level, name, value: libc::c_int| unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), 4) == 0 }; // SAFETY: with an int
    let fd = tcp.as_raw_fd();
    set(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, 16 << 10);
    if !fewer_acks {
        return;
    }
    // a line's speed is at most this for each round trip: 400 Mbit/s at 80 ms
    const ROOM: libc::c_int = 4 << 20;
    // the system's limit may be far below, and a size once set stays: tried on another socket first
    let allowed = || {
        let (Ok(other), mut size, mut four) = (std::net::UdpSocket::bind("127.0.0.1:0"), 0, 4) else { return false };
        set(other.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, ROOM);
        // SAFETY: an int of ours, with its size
        unsafe { libc::getsockopt(other.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&raw mut size).cast(), &mut four) };
        size >= ROOM
    };
    if set(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, ROOM) || allowed() && set(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, ROOM) {
        // older kernels keep the window they began with
        set(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, ROOM);
    }
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn tune(_: &tokio::net::TcpStream, _: bool) {}

/// A connected TCP stream's halves for the frames: bare, or in a browser's TLS to a server name (Stealth;
/// its handshake within 5 s, as Proton's client), with the TLS tricks' fragments on its writes. Proton's
/// servers lose a handshake sent right after the connect, so it waits 100 ms first (bind_std_tcp.go).
/// `fewer_acks`: a download's acknowledgements leave a slow line's upload free (`Paced`).
pub async fn open(tcp: tokio::net::TcpStream, tls: Option<(&str, &crate::tls::Hello)>, tricks: &crate::fragment::Tricks, fewer_acks: bool) -> std::io::Result<(Reader, Writer)> {
    tune(&tcp, fewer_acks);
    let (read, write): (Reader, Writer) = match tls {
        Some((name, hello)) => {
            let tls = tokio::time::timeout(Duration::from_secs(5), crate::tls::connect_unverified(Paced::new(tricks.wrap(tcp), fewer_acks), name, hello))
                .await
                .map_err(|_| std::io::Error::other("TLS handshake timed out"))??;
            let (read, write) = tokio::io::split(tls);
            (Box::new(read), Box::new(write))
        }
        None if !tricks.is_off() || fewer_acks => {
            let (read, write) = tokio::io::split(Paced::new(tricks.wrap(tcp), fewer_acks));
            (Box::new(read), Box::new(write))
        }
        None => {
            let (read, write) = tcp.into_split();
            (Box::new(read), Box::new(write))
        }
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // two reads a frame (its header, then its bytes): from a buffer, not a syscall each
    Ok((Box::new(tokio::io::BufReader::with_capacity(1 << 16, read)), write))
}

/// An acknowledgement and nothing else: its flow and its number. None for one that says more, by data, a flag, or a SACK's blocks.
fn bare(packet: &[u8]) -> Option<Ack> {
    let flow = crate::packet::parse(packet)?.flow;
    let tcp = packet.get(if packet[0] >> 4 == 4 { usize::from(packet[0] & 15) * 4 } else { 40 }..)?;
    // no options, or the time alone
    let says_no_more = flow.protocol == crate::packet::TCP && tcp.get(13) == Some(&0x10) && usize::from(tcp[12] >> 4) * 4 == tcp.len()
        && tcp.len() <= 32 && matches!(tcp.get(20..), Some([] | [1, 1, 8, 10, ..]));
    says_no_more.then(|| (flow, u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]])))
}
type Ack = (crate::packet::Flow, u32);

/// Whether a packet goes before an upload's, which waits meanwhile.
// shortcut: by size alone, a new connection's TLS hello (500 to 1800 bytes) waits as the upload does; look into it if sites open slowly beside one
fn goes_first(packet: &[u8]) -> bool {
    packet.len() <= 256
}

/// The apps' packets that wait to go on a stream: here and in an order of ours, as nothing overtakes what is written.
#[derive(Default)]
pub struct Waiting {
    /// acknowledgements, questions, requests: before all of `bulk`
    small: VecDeque<(Vec<u8>, Option<Ack>)>,
    /// with when each came
    bulk: VecDeque<(Vec<u8>, Instant)>,
    /// the bytes of `bulk`
    size: usize,
    /// till when acknowledgements that came alone wait for a newer one
    pub held: Option<Instant>,
}

/// Of what waits, sent at a time: what comes meanwhile and is small goes right after.
pub const SOME: usize = 4 << 10;

impl Waiting {
    /// Once the first of `bulk` has waited this long the line is full, and what comes is dropped, as on any other, so that its
    /// connection goes slower. By time, not by size, as 32 KB are much for one line and nothing for another.
    const LATE: Duration = Duration::from_millis(200);
    /// and never more than this
    const MOST: usize = 4 << 20;
    const HOLD: Duration = Duration::from_millis(2);

    /// `packet` has `header` bytes before its IP header. `fewer_acks`: a bare acknowledgement takes the place of an older one of its
    /// connection, which it says too.
    pub fn put(&mut self, packet: Vec<u8>, header: usize, fewer_acks: bool) {
        let now = Instant::now();
        let ack = if fewer_acks { bare(&packet[header..]) } else { None };
        if !goes_first(&packet[header..]) {
            if self.size + packet.len() <= Self::MOST && self.bulk.front().is_none_or(|first| now - first.1 < Self::LATE) {
                self.size += packet.len();
                self.bulk.push_back((packet, now));
            }
            return;
        }
        match ack {
            None => self.held = None,
            Some((flow, number)) => {
                if let Some(older) = self.small.iter_mut().find(|p| p.1.is_some_and(|(f, n)| f == flow && number.wrapping_sub(n) as i32 > 0)) {
                    *older = (packet, ack);
                    return;
                }
                if self.small.is_empty() {
                    self.held = Some(now + Self::HOLD);
                }
            }
        }
        if self.small.len() < crate::stack::PACKET_QUEUE {
            self.small.push_back((packet, ack));
        }
    }

    /// The next to go; none while there is none, or only what is `held`.
    pub fn next(&mut self) -> Option<Vec<u8>> {
        if self.held.is_none_or(|till| till <= Instant::now()) {
            self.held = None;
            if let Some((packet, _)) = self.small.pop_front() {
                return Some(packet);
            }
        }
        let (packet, _) = self.bulk.pop_front()?;
        self.size -= packet.len();
        Some(packet)
    }
}

/// The sender's side, as Proton's client (wgToTunSafe): a data packet whose header the server can
/// tell (the last data packet's, the counter one higher; the server counts every frame) goes as type 2,
/// without its 16 bytes; any other packet whole, as type 0. A new stream starts it again.
#[derive(Default)]
pub struct Send {
    prefix: Option<[u8; 8]>,
    next: u64,
}

impl Send {
    pub fn frame(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + packet.len());
        self.frame_into(packet, &mut out);
        out
    }

    /// `packet`'s frame, after what is in `out`.
    pub fn frame_into(&mut self, packet: &[u8], out: &mut Vec<u8>) {
        let data = packet.len() >= 16 && packet[..4] == [4, 0, 0, 0];
        let counter = if data { u64::from_le_bytes(packet[8..16].try_into().unwrap()) } else { 0 };
        if data && self.prefix.as_ref() == Some(packet[..8].try_into().unwrap()) && counter == self.next {
            let body = &packet[16..];
            out.extend([0x80 | (body.len() >> 8) as u8, body.len() as u8]);
            out.extend_from_slice(body);
        } else {
            if data {
                self.prefix = Some(packet[..8].try_into().unwrap());
                self.next = counter;
            }
            out.extend((packet.len() as u16).to_be_bytes());
            out.extend_from_slice(packet);
        }
        self.next = self.next.wrapping_add(1);
    }
}

/// The reader's side: the last whole data packet's header and the count of frames since.
#[derive(Default)]
pub struct Receive {
    prefix: [u8; 8],
    count: u64,
}

impl Receive {
    /// The next packet on the stream, its header rebuilt; an error at its end or an unknown type.
    pub async fn packet<R: AsyncRead + Unpin>(&mut self, read: &mut R) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 2];
        read.read_exact(&mut header).await?;
        let (kind, size) = (header[0] >> 6, usize::from(header[0] & 0x3f) << 8 | usize::from(header[1]));
        let mut packet = match kind {
            0 => vec![0u8; size],
            2 => vec![0u8; 16 + size],
            _ => return Err(std::io::Error::other(format!("TunSafe: a frame of type {kind}"))),
        };
        read.read_exact(if kind == 2 { &mut packet[16..] } else { &mut packet[..] }).await?;
        if kind == 0 {
            if size >= 16 && packet[..4] == [4, 0, 0, 0] {
                self.prefix.copy_from_slice(&packet[..8]);
                self.count = u64::from_le_bytes(packet[8..16].try_into().unwrap());
            }
        } else {
            packet[..8].copy_from_slice(&self.prefix);
            packet[8..16].copy_from_slice(&self.count.to_le_bytes());
        }
        self.count += 1;
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP packet from a port of an app's: its number acknowledged, flags, options and data.
    fn tcp(port: u16, ack: u32, flags: u8, options: &[u8], data: usize) -> Vec<u8> {
        let mut p = crate::packet::udp("10.2.0.2".parse().unwrap(), port, "1.1.1.1".parse().unwrap(), 443, &vec![0; 12 + options.len() + data]).unwrap();
        p[9] = crate::packet::TCP;
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        (p[32], p[33]) = (((20 + options.len()) as u8 / 4) << 4, flags);
        p[40..40 + options.len()].copy_from_slice(options);
        p
    }

    /// Only an acknowledgement that a newer one says too gives up its place, and the last always goes.
    #[tokio::test]
    async fn a_newer_acknowledgement_takes_an_older_ones_place() {
        const TIME: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        const SACK: [u8; 12] = [1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let gone = async |packets: &[Vec<u8>]| {
            let mut w = Waiting::default();
            for p in packets { w.put(p.clone(), 0, true) }
            if let Some(till) = w.held { tokio::time::sleep_until(till).await }
            std::iter::from_fn(|| w.next()).collect::<Vec<_>>()
        };
        let ack = |port, n| tcp(port, n, 0x10, &TIME, 0);
        assert_eq!(gone(&(1..=9).map(|n| ack(1, n * 1000)).collect::<Vec<_>>()).await, [ack(1, 9000)]);
        assert_eq!(gone(&[ack(1, u32::MAX - 5), ack(1, 7)]).await, [ack(1, 7)], "past the numbers' end");
        // another connection's, the same number again (a packet was lost), an older one, a SACK's blocks, data, a FIN, a byte with no options
        for kept in [
            [ack(1, 5), ack(2, 9)], [ack(1, 5), ack(1, 5)], [ack(1, 5), ack(1, 4)], [tcp(1, 5, 0x10, &SACK, 0), ack(1, 9)], [ack(1, 5), tcp(1, 9, 0x10, &SACK, 0)],
            [tcp(1, 5, 0x18, &TIME, 9), ack(1, 9)], [tcp(1, 5, 0x11, &TIME, 0), ack(1, 9)], [tcp(1, 5, 0x10, &[], 1), ack(1, 9)],
        ] {
            assert_eq!(gone(&kept).await, kept);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_waits_is_as_much_as_the_line_sends_in_a_moment() {
        let (mut w, big) = (Waiting::default(), |n| tcp(1, n, 0x10, &[], 1300));
        for n in 0..1000 { w.put(big(n), 0, false) }
        w.put(tcp(2, 7, 0x18, &[], 60), 0, false);
        assert_eq!(w.next().unwrap(), tcp(2, 7, 0x18, &[], 60), "small ones first");
        assert_eq!(w.next().unwrap(), big(0), "then in their order");
        tokio::time::advance(Waiting::LATE).await;
        w.put(big(1000), 0, false);
        assert_eq!(std::iter::from_fn(|| w.next()).count(), 999, "the line is full: the new one is dropped, none of the old");
        w.put(big(1001), 0, false);
        assert_eq!((w.next().unwrap(), w.size), (big(1001), 0));
    }

    /// Reads of a full stream are apart, those of a quiet one at once, and no byte is lost.
    #[tokio::test(start_paused = true)]
    async fn a_full_stream_is_read_once_in_a_while() {
        use tokio::io::AsyncWriteExt;
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let mut near = Paced::new(near, true);
        let (began, mut buf) = (Instant::now(), vec![0; 1 << 20]);
        far.write_all(&[1; 100]).await.unwrap();
        assert_eq!(near.read(&mut buf).await.unwrap(), 100);
        assert_eq!(began.elapsed(), Duration::ZERO, "a little: at once");
        // a page a while before is not this download's
        far.write_all(&[1; 20_000]).await.unwrap();
        assert_eq!(near.read(&mut buf).await.unwrap(), 20_000);
        assert!(tokio::time::timeout(Duration::from_millis(900), near.read(&mut buf)).await.is_err());
        let began = Instant::now();
        let writer = tokio::spawn(async move {
            for _ in 0..3000 {
                far.write_all(&[2; 1400]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let (mut got, mut early, mut late) = (0, 0, 0);
        while let n @ 1.. = near.read(&mut buf).await.unwrap() {
            got += n;
            *if began.elapsed() < SETTLED { &mut early } else { &mut late } += 1;
        }
        writer.await.unwrap();
        assert_eq!(got, 3000 * 1400);
        assert!(early > 900, "{early} reads of the first 1000 packets: its server still finds the line's speed");
        assert!(late < 300, "{late} reads of 2000 packets");
    }

    fn data(index: u8, counter: u64) -> Vec<u8> {
        let mut p = vec![4, 0, 0, 0, index, 0, 0, 0];
        p.extend(counter.to_le_bytes());
        p.extend([0xaa; 5]);
        p
    }

    #[test]
    fn send_leaves_out_the_header_the_server_can_tell() {
        let mut f = Send::default();
        let init = [1u8; 148];
        assert_eq!(f.frame(&init)[..2], [0, 148]); // a handshake: whole
        assert_eq!(f.frame(&data(7, 0))[..2], [0, 21]); // the first data packet: whole
        assert_eq!(f.frame(&data(7, 1)), [0x80, 5, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa]);
        assert_eq!(f.frame(&data(7, 3))[0], 0); // a counter skipped: whole again
        assert_eq!(f.frame(&data(7, 4))[0], 0x80);
        f.frame(&init); // the server counts this frame too
        assert_eq!(f.frame(&data(7, 5))[0], 0); // so 5 is not the one it expects
        assert_eq!(f.frame(&data(9, 6))[0], 0); // a new session's index: whole
        assert_eq!(f.frame(&data(9, 7))[0], 0x80);
    }

    #[tokio::test]
    async fn receive_rebuilds_what_send_left_out() {
        let (mut f, mut r) = (Send::default(), Receive::default());
        let packets = [vec![1u8; 148], data(7, 0), data(7, 1), data(7, 2), vec![2u8; 92], data(7, 4), data(7, 9)];
        let stream: Vec<u8> = packets.iter().flat_map(|p| f.frame(p)).collect();
        let mut read = &stream[..];
        for p in &packets {
            assert_eq!(&r.packet(&mut read).await.unwrap(), p);
        }
        assert!(r.packet(&mut read).await.is_err(), "the stream's end");
    }
}
