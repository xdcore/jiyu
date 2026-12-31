//! TunSafe's framing of WireGuard on a stream, as Proton runs it (ProtonVPN/wireguard-go
//! conn/bind_std_tcp.go): 2 bits of type, 14 of length; type 0 is a whole packet, type 2 a data
//! packet without its 16-byte header, which the side reading it rebuilds.

use crate::acks::bare;
use crate::roam::Roaming;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;

pub type Reader = Box<dyn AsyncRead + std::marker::Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + std::marker::Send + Unpin>;

/// The socket's side of it: little waits in the kernel, where nothing can go before it any more; and with the switch Fewer
/// ACKs room of one size, as the kernel acknowledges early while it is still finding one: for this one connection, not for each of a browser's.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tune(tcp: &Roaming) {
    use std::os::fd::AsRawFd;
    let set = |fd: i32, level, name, value: libc::c_int| unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), 4) == 0 }; // SAFETY: with an int
    let fd = tcp.as_raw_fd();
    set(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, 16 << 10);
    if !crate::congestion::fewer_acks() {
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
// Windows keeps no more unsent than the line takes by itself (its ideal send backlog), and a size of ours would be of what is on its way too
#[cfg(windows)]
fn tune(_: &Roaming) {}

/// A connected TCP stream's halves for the frames: bare, or in a browser's TLS to a server name (Stealth;
/// its handshake within 5 s, as Proton's client, past the spoof), with the TLS tricks' fragments on its writes. Proton's
/// servers lose a handshake sent right after the connect, so it waits 100 ms first (bind_std_tcp.go).
pub async fn open(tcp: Roaming, tls: Option<(&str, &'static crate::tls::Hello)>, tricks: &crate::fragment::Tricks) -> std::io::Result<(Reader, Writer)> {
    tune(&tcp);
    let (read, write): (Reader, Writer) = match tls {
        Some((name, hello)) => {
            let shake = async { crate::tls::connect_unverified(tricks.begin(tcp, hello).await?, name, hello).await };
            let tls = tokio::time::timeout(Duration::from_secs(5), shake)
                .await
                .map_err(|_| std::io::Error::other("TLS handshake timed out"))??;
            let (read, write) = tokio::io::split(tls);
            (Box::new(read), Box::new(write))
        }
        None => {
            let (read, write) = tokio::io::split(tricks.wrap(tcp));
            (Box::new(read), Box::new(write))
        }
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // two reads a frame (its header, then its bytes): from a buffer, not a syscall each
    Ok((Box::new(tokio::io::BufReader::with_capacity(1 << 16, read)), write))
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

    /// Till the next may go; None: there is none.
    pub fn pause(&self) -> Option<Duration> {
        if !self.bulk.is_empty() {
            return Some(Duration::ZERO);
        }
        (!self.small.is_empty()).then(|| self.held.map_or(Duration::ZERO, |till| till.saturating_duration_since(Instant::now())))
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
    pads: bool,
}

/// What an `empty` frame has: with a handshake's message beside it, in one TLS record, as long as a browser's first request or its answer
const EMPTY: crate::noise::Range = crate::noise::Range { from: 100, to: 800 };

impl Send {
    /// For our own server and its clients (Jiyu Stealth): TLS hides what a message says but not how long it is, and a handshake's and a
    /// keepalive have one length each. So after each goes a frame that is no message, which both sides, older ones too, leave out.
    pub fn padded() -> Send {
        Send { pads: true, ..Send::default() }
    }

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
        // a keepalive is its header and its tag
        if self.pads && (!data || packet.len() == 32) {
            let size = EMPTY.rand() as usize;
            out.extend((size as u16).to_be_bytes());
            // zeros: of no type of WireGuard's, and TLS enciphers them
            out.resize(out.len() + size, 0);
            // the other side counts it too
            self.next = self.next.wrapping_add(1);
        }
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

/// Whether a whole frame is at the start of `there`.
pub(crate) fn whole(there: &[u8]) -> bool {
    there.first_chunk::<2>().is_some_and(|h| there.len() >= 2 + (usize::from(h[0] & 0x3f) << 8 | usize::from(h[1])))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A TCP packet from a port of an app's: its number acknowledged, flags, options and data.
    pub fn tcp(port: u16, ack: u32, flags: u8, options: &[u8], data: usize) -> Vec<u8> {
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

    /// Every message comes as it was, and what is between them WireGuard takes for none.
    #[tokio::test]
    async fn handshakes_and_keepalives_have_no_length_of_their_own() {
        let (mut f, mut r) = (Send::padded(), Receive::default());
        let keepalive = |counter| [&data(7, counter)[..16], &[0xbb; 16]].concat();
        let packets = [vec![1u8; 148], data(7, 0), data(7, 1), keepalive(2), data(7, 3), data(7, 4), vec![2u8; 92], data(9, 0), data(9, 1)];
        let frames: Vec<Vec<u8>> = packets.iter().map(|p| f.frame(p)).collect();
        assert_eq!([1, 2, 4, 5, 7, 8].map(|n| frames[n].len()), [23, 7, 23, 7, 23, 7], "data is as short as it was");
        let stream = frames.concat();
        let (mut read, mut came, mut empty) = (&stream[..], vec![], 0);
        while let Ok(p) = r.packet(&mut read).await {
            if boringtun::noise::Tunn::parse_incoming_packet(&p).is_err() && p[0] == 0 { empty += 1 } else { came.push(p) }
        }
        assert_eq!((came, empty), (packets.to_vec(), 3));
        let lengths: std::collections::HashSet<usize> = (0..50).map(|_| Send::padded().frame(&[1; 148]).len()).collect();
        assert!(lengths.len() > 20 && lengths.iter().all(|n| (252..=952).contains(n)), "{lengths:?}");
    }
}
