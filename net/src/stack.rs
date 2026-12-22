//! A user-space TCP/IP stack (smoltcp) on packets: on a tunnel that carries IP packets (WARP's WireGuard
//! or MASQUE), for a process with no TUN of its own, TCP connections and DNS lookups through the tunnel
//! (Jiyu's fetches over WARP); and inbound, on a TUN, every TCP connection its apps open, to any address,
//! taken here where Jiyu TUN (`tun.rs`, the kernel's TCP) has no listener.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dns, tcp};
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

/// Bound packet buffering when a tunnel or its consumer falls behind: a connection's whole window may come at once.
pub const PACKET_QUEUE: usize = 4096;

/// Each TCP connection's buffers, each way: a connection's speed is at most this in a round trip. Memory is taken
/// only for what waits in them.
const BUFFER: usize = 4 << 20;
/// Each inbound connection's, many at once from a TUN's apps
const INBOUND_BUFFER: usize = 64 << 10;
/// How long a taken connection may take to be established
const HANDSHAKE: Duration = Duration::from_secs(10);

/// The packets between the stack and its tunnel.
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

/// A socket's two buffers, from the system itself: memory is taken as they fill, not when they are made (an allocator
/// that reuses a block clears all of it), and goes back whole with them.
struct Buffers {
    at: *mut libc::c_void,
    size: usize,
}

// SAFETY: the memory is its own, and reached only through the socket under the stack's lock
unsafe impl Send for Buffers {}

impl Buffers {
    /// A TCP socket on buffers of `each` bytes, which must go before them.
    fn socket(each: usize) -> io::Result<(tcp::Socket<'static>, Buffers)> {
        // SAFETY: new private memory of this size, cut into two slices that nothing else has; they live in the socket,
        // which Inner removes or drops before the Buffers
        unsafe {
            let at = libc::mmap(std::ptr::null_mut(), 2 * each, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0);
            if at == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let half = |i: usize| tcp::SocketBuffer::new(std::slice::from_raw_parts_mut(at.cast::<u8>().add(i * each), each));
            Ok((tcp::Socket::new(half(0), half(1)), Buffers { at, size: 2 * each }))
        }
    }
}

impl Drop for Buffers {
    fn drop(&mut self) {
        // SAFETY: what mmap gave, once
        unsafe { libc::munmap(self.at, self.size) };
    }
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let r = f(&mut packet);
        self.0.push(packet);
        r
    }
}

impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

struct Inner {
    iface: Interface,
    sockets: SocketSet<'static>,
    /// after them: dropped last
    buffers: HashMap<SocketHandle, Buffers>,
    queue: Queue,
    dns: Option<SocketHandle>,
    /// inbound: the connections taken, by source and destination (a SYN sent again is not a new one)
    taken: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    /// sockets whose stream is gone, removed once closed
    released: Vec<SocketHandle>,
    // Overlapping bulk writers share one uplink, so leave less spare data per stream.
    last_writer: Option<(SocketHandle, Instant)>,
    shared_until: Option<Instant>,
}

impl Inner {
    fn add(&mut self, socket: tcp::Socket<'static>, buffers: Buffers) -> SocketHandle {
        let handle = self.sockets.add(socket);
        self.buffers.insert(handle, buffers);
        handle
    }

    fn sweep(&mut self) {
        let Inner { sockets, buffers, released, taken, .. } = self;
        released.retain(|&h| {
            if sockets.get::<tcp::Socket>(h).state() != tcp::State::Closed {
                return true;
            }
            sockets.remove(h);
            buffers.remove(&h);
            taken.retain(|_, t| *t != h);
            false
        });
    }
}

/// A connection taken inbound: the stream, its source and the destination its app asked for.
pub type Accepted = (TcpStream, SocketAddr, SocketAddr);

struct Shared {
    inner: Mutex<Inner>,
    /// wakes the driver: a socket has something to send
    poke: Notify,
    /// false once the stack is dropped: its connections fail instead of waiting forever
    alive: AtomicBool,
    port: AtomicU16,
}

impl Shared {
    fn check(&self) -> io::Result<()> {
        if self.alive.load(Ordering::SeqCst) { Ok(()) } else { Err(io::Error::new(io::ErrorKind::BrokenPipe, "the tunnel is closed")) }
    }
}

/// The stack: dropped, its tunnel's driver stops and its connections end.
pub struct Stack {
    shared: Arc<Shared>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.shared.alive.store(false, Ordering::SeqCst);
        self.driver.abort();
    }
}

fn now() -> smoltcp::time::Instant {
    smoltcp::time::Instant::now()
}

impl Stack {
    /// A stack with the tunnel's `addresses`, its packets at most `mtu` bytes, asking `dns` for names:
    /// what it sends goes to `out`, what the tunnel gives comes from `incoming`.
    pub fn new(addresses: &[(IpAddr, u8)], mtu: u16, dns: IpAddr, out: mpsc::Sender<Vec<u8>>, incoming: mpsc::Receiver<Vec<u8>>) -> Stack {
        Stack::start(addresses, mtu, Some(dns), out, incoming, None)
    }

    /// A stack that takes every TCP connection its packets open, to any address: each one, once
    /// established, comes out of the receiver returned.
    pub fn inbound(mtu: u16, out: mpsc::Sender<Vec<u8>>, incoming: mpsc::Receiver<Vec<u8>>) -> (Stack, mpsc::UnboundedReceiver<Accepted>) {
        let (accepted, taken) = mpsc::unbounded_channel();
        // an address of its own only for smoltcp: replies go from the address each app asked for
        (Stack::start(&[(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 2)), 32)], mtu, None, out, incoming, Some(accepted)), taken)
    }

    fn start(
        addresses: &[(IpAddr, u8)],
        mtu: u16,
        dns: Option<IpAddr>,
        out: mpsc::Sender<Vec<u8>>,
        mut incoming: mpsc::Receiver<Vec<u8>>,
        accepted: Option<mpsc::UnboundedSender<Accepted>>,
    ) -> Stack {
        let mut queue = Queue { rx: VecDeque::new(), tx: Vec::new(), mtu: usize::from(mtu) };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut queue, now());
        iface.update_ip_addrs(|list| {
            for &(ip, prefix) in addresses {
                let _ = list.push(IpCidr::new(IpAddress::from(ip), prefix));
            }
        });
        iface.set_any_ip(accepted.is_some());
        // a point-to-point tunnel: every address is the other end's, the gateway's address is never used
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(169, 254, 0, 1));
        let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let mut sockets = SocketSet::new(Vec::new());
        let dns = dns.map(|dns| sockets.add(dns::Socket::new(&[IpAddress::from(dns)], Vec::new())));
        let mut first = [0u8; 2];
        let _ = getrandom::fill(&mut first);
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner { iface, sockets, buffers: HashMap::new(), queue, dns, taken: HashMap::new(), released: Vec::new(), last_writer: None, shared_until: None }),
            poke: Notify::new(),
            alive: AtomicBool::new(true),
            port: AtomicU16::new(49152 + u16::from_le_bytes(first) % 16000),
        });
        let driven = shared.clone();
        let driver = tokio::spawn(async move {
            loop {
                let wait = {
                    let mut g = driven.inner.lock().unwrap();
                    let Inner { iface, sockets, queue, .. } = &mut *g;
                    iface.poll(now(), queue, sockets);
                    for packet in queue.tx.drain(..) {
                        // Never wait under the socket lock. TCP recovers a full queue as packet loss.
                        if let Err(mpsc::error::TrySendError::Closed(_)) = out.try_send(packet) {
                            driven.alive.store(false, Ordering::SeqCst);
                            return;
                        }
                    }
                    g.sweep();
                    let Inner { iface, sockets, .. } = &mut *g;
                    iface.poll_delay(now(), sockets).map_or(Duration::from_secs(1), |d| Duration::from_micros(d.total_micros()))
                };
                tokio::select! {
                    packet = incoming.recv() => {
                        let Some(packet) = packet else {
                            driven.alive.store(false, Ordering::SeqCst);
                            return;
                        };
                        let mut g = driven.inner.lock().unwrap();
                        for packet in std::iter::once(packet).chain(std::iter::from_fn(|| incoming.try_recv().ok())).take(PACKET_QUEUE) {
                            if let Some(accepted) = &accepted {
                                take(&driven, &mut g, &packet, accepted);
                                if let Some(ip) = crate::packet::parse(&packet)
                                    && ip.flow.protocol == crate::packet::TCP
                                    && let IpAddr::V6(dst) = ip.flow.dst
                                    && !dst.is_multicast() && !dst.is_unspecified()
                                {
                                    // smoltcp's AnyIP only accepts IPv4. Give it this packet's
                                    // addressed IPv6 temporarily. TCP sockets retain their own endpoints.
                                    let Inner { iface, sockets, queue, .. } = &mut *g;
                                    iface.update_ip_addrs(|addrs| {
                                        let _ = addrs.push(IpCidr::new(dst.into(), 128));
                                    });
                                    queue.rx.push_front(packet);
                                    iface.poll_ingress_single(now(), queue, sockets);
                                    iface.update_ip_addrs(|addrs| addrs.truncate(1));
                                    continue;
                                }
                            }
                            g.queue.rx.push_back(packet);
                        }
                    }
                    _ = driven.poke.notified() => {}
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });
        Stack { shared, driver }
    }

    /// The name's first IPv4 address, asked of the stack's DNS server through the tunnel.
    pub async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(ip);
        }
        let shared = &self.shared;
        let query = {
            let mut g = shared.inner.lock().unwrap();
            let Inner { iface, sockets, dns, .. } = &mut *g;
            let dns = dns.ok_or_else(|| other("this stack asks no DNS"))?;
            sockets.get_mut::<dns::Socket>(dns).start_query(iface.context(), host, DnsQueryType::A).map_err(|e| other(format!("{host}: {e:?}")))?
        };
        shared.poke.notify_one();
        std::future::poll_fn(|cx| {
            shared.check()?;
            let mut g = shared.inner.lock().unwrap();
            let Some(dns) = g.dns else { return Poll::Ready(Err(other("this stack asks no DNS"))) };
            let socket = g.sockets.get_mut::<dns::Socket>(dns);
            match socket.get_query_result(query) {
                Ok(addresses) => Poll::Ready(addresses.first().map(|a| IpAddr::from(*a)).ok_or_else(|| other(format!("{host}: no address")))),
                Err(dns::GetQueryResultError::Pending) => {
                    socket.register_query_waker(query, cx.waker());
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(other(format!("{host}: {e:?}")))),
            }
        })
        .await
    }

    /// A TCP connection to `to` through the tunnel, once it is established.
    pub async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let shared = self.shared.clone();
        let (handle, mtu) = {
            let mut g = shared.inner.lock().unwrap();
            let (mut socket, buffers) = Buffers::socket(BUFFER)?;
            let port = shared.port.fetch_add(1, Ordering::SeqCst).max(49152);
            socket.connect(g.iface.context(), to, port).map_err(|e| other(format!("{to}: {e:?}")))?;
            (g.add(socket, buffers), g.queue.mtu)
        };
        let start = Instant::now();
        shared.poke.notify_one();
        let mut stream = TcpStream { shared, handle, upload: None };
        std::future::poll_fn(|cx| stream.established(cx)).await.map_err(|e| io::Error::new(e.kind(), format!("{to}: {e}")))?;
        let headers = if to.is_ipv4() { 40 } else { 60 };
        stream.upload = Some(Upload::new(start.elapsed(), mtu.saturating_sub(headers).max(1)));
        Ok(stream)
    }

    /// The first connection to `port` on the stack's addresses, listened for from now.
    pub fn listen(&self, port: u16) -> io::Result<impl Future<Output = io::Result<TcpStream>> + use<>> {
        let shared = self.shared.clone();
        let handle = {
            let mut g = shared.inner.lock().unwrap();
            let (mut socket, buffers) = Buffers::socket(BUFFER)?;
            socket.listen(port).map_err(|e| other(format!("port {port}: {e:?}")))?;
            g.add(socket, buffers)
        };
        Ok(async move {
            let stream = TcpStream { shared, handle, upload: None };
            std::future::poll_fn(|cx| stream.established(cx)).await?;
            Ok(stream)
        })
    }
}

/// An inbound SYN to a connection not taken yet: a socket listening on its destination, which smoltcp
/// hands the SYN to next; its stream goes out once established.
fn take(shared: &Arc<Shared>, g: &mut Inner, packet: &[u8], accepted: &mpsc::UnboundedSender<Accepted>) {
    let Some(p) = crate::packet::parse(packet) else { return };
    if p.flow.protocol != crate::packet::TCP || !p.syn {
        return;
    }
    let (src, dst) = (SocketAddr::new(p.flow.src, p.flow.src_port), SocketAddr::new(p.flow.dst, p.flow.dst_port));
    if g.taken.contains_key(&(src, dst)) {
        return;
    }
    let Ok((mut socket, buffers)) = Buffers::socket(INBOUND_BUFFER) else { return };
    if socket.listen(smoltcp::wire::IpListenEndpoint { addr: Some(IpAddress::from(dst.ip())), port: dst.port() }).is_err() {
        return;
    }
    let handle = g.add(socket, buffers);
    g.taken.insert((src, dst), handle);
    let (stream, accepted) = (TcpStream { shared: shared.clone(), handle, upload: None }, accepted.clone());
    tokio::spawn(async move {
        if let Ok(Ok(())) = tokio::time::timeout(HANDSHAKE, std::future::poll_fn(|cx| stream.established(cx))).await {
            let _ = accepted.send((stream, src, dst));
        }
    });
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

// Limit the application's backlog to roughly one RTT of delivered bytes plus ACK headroom.
// Reno still controls how much of this backlog is actually in flight.
struct Upload {
    rtt: Duration,
    segment: usize,
    limit: usize,
    queued: usize,
    since: Option<Instant>,
    delivered: usize,
}

impl Upload {
    fn new(rtt: Duration, segment: usize) -> Self {
        Self {
            rtt: rtt.max(Duration::from_millis(1)), segment,
            limit: 2 * segment, queued: 0, since: None, delivered: 0,
        }
    }

    fn allowance(&mut self, queued: usize, now: Instant, shared: bool) -> usize {
        let acked = self.queued.saturating_sub(queued);
        self.queued = queued;
        if acked > 0 {
            let elapsed = now.duration_since(*self.since.get_or_insert(now));
            // Ignore the first ACK and gaps between separate bursts.
            if elapsed.is_zero() || elapsed > self.rtt * 4 {
                self.since = Some(now);
                self.delivered = 0;
            } else {
                self.delivered += acked;
                if elapsed >= self.rtt {
                    let bdp = (self.delivered as u128 * self.rtt.as_micros() / elapsed.as_micros()) as usize;
                    // Allow 20 ms of additional data, capped at half a round trip, with room for a delayed ACK.
                    let headroom = (bdp as u128 * 20_000 / self.rtt.as_micros()) as usize;
                    let extra = if shared { self.segment } else { 2 * self.segment };
                    let target = bdp + headroom.min(bdp / 2).max(extra);
                    self.limit = target.next_multiple_of(self.segment).max(2 * self.segment).min(BUFFER);
                    self.since = Some(now);
                    self.delivered = 0;
                }
            }
        }
        self.limit.saturating_sub(queued)
    }
}

/// A TCP connection through the stack.
pub struct TcpStream {
    upload: Option<Upload>,
    shared: Arc<Shared>,
    handle: SocketHandle,
}

impl std::fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stack::TcpStream")
    }
}

impl TcpStream {
    /// Ready once the connection is established; an error once it cannot be.
    fn established(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.check()?;
        let mut g = self.shared.inner.lock().unwrap();
        let socket = g.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.state() {
            tcp::State::Established => Poll::Ready(Ok(())),
            tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => {
                // the state's change wakes the receiver
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            _ => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut g = self.shared.inner.lock().unwrap();
        let socket = g.sockets.get_mut::<tcp::Socket>(self.handle);
        // one never established is reset; one that was ends as TCP ends, then goes from the set
        match socket.state() {
            tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => socket.abort(),
            _ => socket.close(),
        }
        g.released.push(self.handle);
        drop(g);
        self.shared.poke.notify_one();
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.shared.check()?;
        let mut g = self.shared.inner.lock().unwrap();
        let socket = g.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.can_recv() {
            let n = socket.recv_slice(buf.initialize_unfilled()).map_err(other)?;
            buf.advance(n);
            drop(g);
            // the window opened: the driver tells the other end
            self.shared.poke.notify_one();
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            return Poll::Ready(Ok(()));
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.shared.check()?;
        let mut g = this.shared.inner.lock().unwrap();
        let Inner { sockets, last_writer, shared_until, .. } = &mut *g;
        let socket = sockets.get_mut::<tcp::Socket>(this.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        let available = this.upload.as_mut().map_or(data.len(), |upload| {
            let now = Instant::now();
            if data.len() >= upload.segment {
                if last_writer.is_some_and(|(handle, time)| handle != this.handle && now.duration_since(time) <= upload.rtt) {
                    *shared_until = Some(now + 2 * upload.rtt);
                }
                *last_writer = Some((this.handle, now));
            }
            upload.allowance(socket.send_queue(), now, shared_until.is_some_and(|end| end > now))
        });
        if socket.can_send() && available != 0 {
            let n = socket.send_slice(&data[..available.min(data.len())]).map_err(other)?;
            if let Some(upload) = &mut this.upload { upload.queued += n; }
            drop(g);
            this.shared.poke.notify_one();
            return Poll::Ready(Ok(n));
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.shared.check())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.inner.lock().unwrap().sockets.get_mut::<tcp::Socket>(self.handle).close();
        self.shared.poke.notify_one();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn upload_backlog_tracks_delivery_and_ignores_idle_time() {
        let rtt = Duration::from_millis(160);
        let start = Instant::now();
        let mut upload = Upload::new(rtt, 1200);
        upload.queued = 7200;
        assert_eq!(upload.allowance(7200, start, false), 0);
        assert_eq!(upload.allowance(6000, start, false), 0);
        assert_eq!(upload.allowance(0, start + rtt, false), 8400);
        upload.queued = 8400;
        assert_eq!(upload.allowance(0, start + rtt * 10, false), 8400);
        upload.queued = 8400;
        assert_eq!(upload.allowance(7200, start + rtt * 11, false), 0);
        assert_eq!(upload.allowance(0, start + rtt * 12, true), 8400);
        upload.queued = 7200;
        assert_eq!(upload.allowance(0, start + rtt * 13, false), 9600);
    }

    /// Two stacks wired to each other: a connection from one to a listener on the other, both ways.
    #[tokio::test]
    async fn a_connection_between_two_stacks() {
        let (a_out, b_in) = mpsc::channel(PACKET_QUEUE);
        let (b_out, a_in) = mpsc::channel(PACKET_QUEUE);
        let a_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let b_ip: IpAddr = "10.0.0.2".parse().unwrap();
        let a = Stack::new(&[(a_ip, 32)], 1280, b_ip, a_out, a_in);
        let b = Stack::new(&[(b_ip, 32)], 1280, a_ip, b_out, b_in);
        let listener = b.listen(80).unwrap();
        let mut client = tokio::time::timeout(Duration::from_secs(5), a.connect(SocketAddr::new(b_ip, 80))).await.unwrap().unwrap();
        assert!(matches!(client.shared.inner.lock().unwrap().sockets.get::<tcp::Socket>(client.handle)
            .congestion_control(), tcp::CongestionControl::Reno));
        let big: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let sent = big.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&sent).await.unwrap();
            let mut back = [0u8; 2];
            client.read_exact(&mut back).await.unwrap();
            back
        });
        let mut got = Vec::new();
        let mut served = tokio::time::timeout(Duration::from_secs(5), listener).await.unwrap().unwrap();
        while got.len() < big.len() {
            let mut buf = vec![0u8; 65536];
            let n = tokio::time::timeout(Duration::from_secs(5), served.read(&mut buf)).await.unwrap().unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        assert!(got == big, "every byte, in order");
        served.write_all(b"ok").await.unwrap();
        assert_eq!(&tokio::time::timeout(Duration::from_secs(5), writer).await.unwrap().unwrap(), b"ok");
        drop(b);
        assert!(served.write_all(b"x").await.is_err(), "a stack gone: its connections fail, they do not wait");
    }

    /// An app's stack (as a TUN's apps) to an inbound one: connections to any address are taken, with
    /// the destination asked for; a closed one leaves the set.
    #[tokio::test]
    async fn inbound_takes_any_address() {
        let (a_out, b_in) = mpsc::channel(PACKET_QUEUE);
        let (b_out, a_in) = mpsc::channel(PACKET_QUEUE);
        let app_ip: IpAddr = "172.19.0.1".parse().unwrap();
        let app_v6: IpAddr = "fd00::42".parse().unwrap();
        let app = Stack::new(&[(app_ip, 30), (app_v6, 128)], 1500, app_ip, a_out, a_in);
        let (inbound, mut taken) = Stack::inbound(1500, b_out, b_in);
        for to in ["93.184.216.34:443", "[2001:db8::80]:80", "1.2.3.4:80", "[2001:db8:1::80]:80"] {
            let to: SocketAddr = to.parse().unwrap();
            let mut client = tokio::time::timeout(Duration::from_secs(5), app.connect(to)).await.unwrap().unwrap();
            let (mut served, src, dst) = tokio::time::timeout(Duration::from_secs(5), taken.recv()).await.unwrap().unwrap();
            assert_eq!((src.ip(), dst), (if to.is_ipv6() { app_v6 } else { app_ip }, to));
            client.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 5];
            served.read_exact(&mut got).await.unwrap();
            served.write_all(&got.map(|b| b.to_ascii_uppercase())).await.unwrap();
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"HELLO");
            client.shutdown().await.unwrap();
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), served.read(&mut got)).await.unwrap().unwrap(), 0);
            served.shutdown().await.unwrap();
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), client.read(&mut got)).await.unwrap().unwrap(), 0, "the end reaches the app");
        }
        // A fully closed stream may remain in TIME-WAIT until smoltcp's timer expires.
        let inner = inbound.shared.inner.lock().unwrap();
        for &handle in inner.taken.values() {
            assert_ne!(inner.sockets.get::<tcp::Socket>(handle).state(), tcp::State::Established);
        }
    }
}
