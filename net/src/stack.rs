//! A user-space TCP/IP stack on packets. TCP itself is smoltcp's (`vendor/smoltcp`, "Jiyu:"); here is what is around it. Two ways:
//! on a TUN (`run`), every TCP connection its apps open, to any address, taken here: all of Android's; and on a tunnel that carries
//! IP packets (WARP's WireGuard or MASQUE), TCP connections and DNS lookups through it.
//!
//! A packet finds its connection by both ends' addresses, and only connections with something to do are looked at (`ready`,
//! `timers`): quiet ones cost nothing, however many. A connection has memory only while bytes wait in it.

use crate::packet;
#[cfg(unix)]
use crate::tun::{Udp, UdpFlow};
use slab::Slab;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{PollAt, dns, tcp};
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

/// How large a packet of an app's may be, where its connection ends here and not at the far end: a TLS record fits in one. The
/// larger, the fewer reads, writes and wakes; beyond this there is little to win.
pub const MTU: u16 = (16 << 10) + 40;

/// Bound packet buffering when a tunnel or its consumer falls behind: a connection's whole window may come at once.
pub const PACKET_QUEUE: usize = 4096;

/// Each TCP connection's buffers in a tunnel: its speed is at most this in a round trip, and what it sends waits here for as long as
/// something before it is missing.
const BUFFER: usize = 4 << 20;
const SEND_BUFFER: usize = 8 << 20;
/// Each app's connection's: the other end is this device's kernel
const INBOUND_BUFFER: usize = 128 << 10;
/// How long an app's connection may take to be established, and how long one waits for the other end's last word once we are done
const HANDSHAKE: Duration = Duration::from_secs(10);
const LAST_WORD: Duration = Duration::from_secs(60);
/// How many packets are taken, and sent, before others have a turn; and how many of one connection's
pub const BATCH: usize = 64;
const TURN: usize = 8;
/// In a tunnel, how many packets of a connection have an acknowledgement of their own
const ANSWERED: u8 = 4;

/// The memory of the connections' buffers, from the system itself, which takes it as it is filled (an allocator that reuses a block
/// clears all of it). A few blocks are kept for the next ones, which find them in the processor's cache.
mod memory {
    use smoltcp::socket::tcp::Memory;
    use std::sync::Mutex;

    pub const MEMORY: Memory<'static> = Memory { lend, back };
    static FREE: Mutex<Vec<&'static mut [u8]>> = Mutex::new(Vec::new());
    /// How many are kept, and how much of each may have been filled
    const KEPT: usize = 8;
    const FILLED: usize = 256 << 10;

    fn lend(size: usize) -> &'static mut [u8] {
        let mut free = FREE.lock().unwrap();
        if let Some(at) = free.iter().rposition(|b| b.len() == size) {
            return free.swap_remove(at);
        }
        drop(free);
        // shortcut: Windows counts all of a block against its page file at once; MEM_RESERVE, and a commit of what is written, if hundreds of
        // uploads beside each other run out of it
        // SAFETY: new private memory of this size, which nobody else has
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
            let at = VirtualAlloc(std::ptr::null(), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            assert!(!at.is_null(), "no memory: {}", std::io::Error::last_os_error());
            std::slice::from_raw_parts_mut(at.cast(), size)
        }
        // SAFETY: as above
        #[cfg(unix)]
        unsafe {
            let at = libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0);
            assert!(at != libc::MAP_FAILED, "no memory: {}", std::io::Error::last_os_error());
            std::slice::from_raw_parts_mut(at.cast(), size)
        }
    }

    fn back(block: &'static mut [u8]) {
        let (at, size) = (block.as_mut_ptr(), block.len());
        // SAFETY: the block is `lend`'s, whole, and nobody else's
        unsafe {
            if size > FILLED {
                #[cfg(unix)]
                libc::madvise(at.add(FILLED).cast(), size - FILLED, libc::MADV_DONTNEED);
                #[cfg(windows)]
                windows_sys::Win32::System::Memory::DiscardVirtualMemory(at.add(FILLED).cast(), size - FILLED);
            }
            let mut free = FREE.lock().unwrap();
            if free.iter().filter(|b| b.len() == size).count() < KEPT {
                free.push(block);
            } else {
                #[cfg(unix)]
                libc::munmap(at.cast(), size);
                #[cfg(windows)]
                windows_sys::Win32::System::Memory::VirtualFree(at.cast(), 0, windows_sys::Win32::System::Memory::MEM_RELEASE);
            }
        }
    }
}

/// What is not TCP: the DNS socket's packets.
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
    /// whether what comes was made on this very device, by its kernel: its checksums are right
    ours: bool,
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
        if self.ours {
            (c.checksum.ipv4, c.checksum.tcp) = (Checksum::Tx, Checksum::Tx);
        }
        c
    }
}

/// Whom a connection is between: the other end, and ours.
type Ends = (SocketAddr, SocketAddr);

struct Conn {
    socket: tcp::Socket<'static>,
    /// none while it listens
    ends: Option<Ends>,
    /// it is in `ready`
    queued: bool,
    /// when it is looked at next, as `timers` has it
    due: Option<smoltcp::time::Instant>,
    /// an app's that nobody was told of yet: till when it may take
    new: Option<smoltcp::time::Instant>,
    /// its stream is gone; so is this once TCP is done with it
    gone: bool,
    /// packets that came since it had a turn to answer
    came: u8,
}

/// What `Inner::egress` waits for.
enum Next {
    /// a turn of others', or room for packets, and it goes on
    Turn,
    At(smoltcp::time::Instant),
    Nothing,
}

struct Inner {
    iface: Interface,
    conns: Slab<Conn>,
    known: HashMap<Ends, usize>,
    /// those with something to do, and when others have
    ready: VecDeque<usize>,
    timers: BinaryHeap<Reverse<(smoltcp::time::Instant, usize)>>,
    /// a TUN's: every connection is taken
    inbound: bool,
    /// those that wait for one, by their port
    listening: HashMap<u16, usize>,
    accepted: Vec<usize>,
    port: u16,
    queue: Queue,
    others: SocketSet<'static>,
    dns: Option<SocketHandle>,
    /// how long the last connection's first answer took
    far: Option<Duration>,
}

/// smoltcp's clock, which never goes back, as the time of day may; it is not near its zero.
fn now() -> smoltcp::time::Instant {
    static BEGAN: OnceLock<Instant> = OnceLock::new();
    smoltcp::time::Instant::from_micros((1i64 << 32) + BEGAN.get_or_init(Instant::now).elapsed().as_micros() as i64)
}

impl Inner {
    fn socket(&self) -> tcp::Socket<'static> {
        let (size, send) = if self.inbound { (INBOUND_BUFFER, INBOUND_BUFFER) } else { (BUFFER, SEND_BUFFER) };
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::lent(size, memory::MEMORY), tcp::SocketBuffer::lent(send, memory::MEMORY));
        // what is written goes, as with TCP_NODELAY
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(tcp::CongestionControl::None);
        if self.inbound {
            // there is no network in between, and one acknowledgement for all that came at once
            socket.set_path(tcp::Path::Near);
            socket.set_ack_delay(None);
            socket.set_send_low(send / 2);
        } else {
            socket.set_path(if crate::congestion::bbr() { tcp::Path::Far } else { tcp::Path::Careful });
            // a lost first packet costs a second, unless the last ones say how far the network is
            if let Some(far) = self.far {
                socket.set_first_timeout((3 * far).clamp(Duration::from_millis(300), Duration::from_secs(1)).into());
            }
        }
        socket
    }

    fn add(&mut self, socket: tcp::Socket<'static>, ends: Option<Ends>, new: Option<smoltcp::time::Instant>) -> usize {
        let id = self.conns.insert(Conn { socket, ends, queued: false, due: None, new, gone: false, came: 0 });
        if let Some(ends) = ends {
            self.known.insert(ends, id);
        }
        id
    }

    fn remove(&mut self, id: usize) {
        let conn = self.conns.remove(id);
        if let Some(ends) = conn.ends && self.known.get(&ends) == Some(&id) {
            self.known.remove(&ends);
        }
    }

    /// It has something to do. True: nobody else had.
    fn look(&mut self, id: usize) -> bool {
        let first = self.ready.is_empty();
        if !std::mem::replace(&mut self.conns[id].queued, true) {
            self.ready.push_back(id);
        }
        first
    }

    /// A packet that came. What answers it at once goes to `send`, in two parts.
    fn ingress(&mut self, now: smoltcp::time::Instant, packet: &[u8], send: &mut dyn FnMut(&[u8], &[u8])) {
        let Some(p) = packet::parse(packet) else { return };
        if p.flow.protocol != packet::TCP {
            if self.dns.is_some() {
                self.queue.rx.push_back(packet.to_vec());
            }
            return;
        }
        let ends = (SocketAddr::new(p.flow.src, p.flow.src_port), SocketAddr::new(p.flow.dst, p.flow.dst_port));
        // a new connection between the ends of one that is over is not that one
        let over = |s: &Self, id: usize| p.syn && matches!(s.conns[id].socket.state(), tcp::State::Closed | tcp::State::TimeWait);
        let id = match self.known.get(&ends).copied().filter(|&id| !over(self, id)) {
            // for somebody else
            None if !self.inbound && !self.iface.has_ip_addr(ends.1.ip()) => return,
            None if p.syn => self.answering(ends, now),
            id => id,
        };
        self.iface.tcp_ingress(now, packet, id.map(|id| &mut self.conns[id].socket), send);
        let Some(id) = id else { return };
        let conn = &mut self.conns[id];
        match conn.socket.state() {
            // reset before it was one
            tcp::State::Listen if conn.new.is_some() => return self.remove(id),
            tcp::State::SynReceived | tcp::State::Listen => {}
            _ if conn.new.take().is_some() => self.accepted.push(id),
            // nobody is there to take more
            tcp::State::FinWait1 | tcp::State::FinWait2 | tcp::State::Closing if conn.gone && conn.socket.can_recv() => conn.socket.abort(),
            _ => {}
        }
        // many at once are answered as they come, as a sender goes by the answers
        conn.came += 1;
        if !self.inbound && conn.came >= ANSWERED {
            conn.came = 0;
            self.iface.tcp_egress(now, &mut conn.socket, send);
        }
        self.look(id);
    }

    /// Who takes a connection that begins.
    fn answering(&mut self, ends: Ends, now: smoltcp::time::Instant) -> Option<usize> {
        if self.inbound {
            let mut socket = self.socket();
            socket.listen(IpListenEndpoint { addr: Some(ends.1.ip().into()), port: ends.1.port() }).ok()?;
            return Some(self.add(socket, Some(ends), Some(now + HANDSHAKE.into())));
        }
        let id = self.listening.remove(&ends.1.port())?;
        self.conns[id].ends = Some(ends);
        self.known.insert(ends, id);
        Some(id)
    }

    /// Sends what there is to send, `room` packets at most.
    fn egress(&mut self, now: smoltcp::time::Instant, mut room: usize, send: &mut dyn FnMut(&[u8], &[u8])) -> Next {
        while let Some(&Reverse((at, id))) = self.timers.peek() && at <= now {
            self.timers.pop();
            if let Some(conn) = self.conns.get_mut(id).filter(|c| c.due == Some(at)) {
                conn.due = None;
                self.look(id);
            }
        }
        while let Some(id) = self.ready.pop_front() {
            let conn = &mut self.conns[id];
            (conn.queued, conn.came) = (false, 0);
            let (mut turn, mut silent) = (TURN, 0);
            let next = loop {
                if room == 0 || turn == 0 {
                    self.look(id);
                    if room == 0 {
                        return Next::Turn;
                    }
                    break None;
                }
                let mut sent = false;
                match self.iface.tcp_egress(now, &mut conn.socket, &mut |head, body| {
                    sent = true;
                    send(head, body)
                }) {
                    PollAt::Now if sent => (room, turn) = (room - 1, turn - 1),
                    // a timer that ran out, and what it changed
                    PollAt::Now if silent < 3 => silent += 1,
                    PollAt::Now => break Some(now + smoltcp::time::Duration::from_millis(10)),
                    PollAt::Time(at) => break Some(at),
                    PollAt::Ingress => break None,
                }
            };
            self.settle(id, next, now);
        }
        match self.timers.peek() {
            Some(&Reverse((at, _))) => Next::At(at),
            None => Next::Nothing,
        }
    }

    /// Until when a connection may be left alone; or it goes.
    fn settle(&mut self, id: usize, mut next: Option<smoltcp::time::Instant>, now: smoltcp::time::Instant) {
        let conn = &mut self.conns[id];
        let done = match conn.socket.state() {
            tcp::State::Closed => conn.socket.remote_endpoint().is_none(),
            // a device's own kernel has heard our last word
            tcp::State::TimeWait => self.inbound && !conn.queued,
            _ => false,
        };
        if done && conn.gone || conn.new.is_some_and(|till| till <= now) {
            return self.remove(id);
        }
        next = next.into_iter().chain(conn.new).min();
        // one that is too early is looked at, and has the right one then
        if let Some(at) = next && conn.due.is_none_or(|due| at < due) {
            conn.due = Some(at);
            self.timers.push(Reverse((at, id)));
        }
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
}

impl Shared {
    fn new(addresses: &[(IpAddr, u8)], mtu: u16, dns: Option<IpAddr>, inbound: bool) -> Arc<Shared> {
        let mut queue = Queue { rx: VecDeque::new(), tx: Vec::new(), mtu: usize::from(mtu), ours: inbound };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut queue, now());
        iface.update_ip_addrs(|list| {
            for &(ip, prefix) in addresses {
                let _ = list.push(IpCidr::new(IpAddress::from(ip), prefix));
            }
        });
        // replies go from the address each app asked for
        iface.set_any_ip(inbound);
        // a point-to-point tunnel: every address is the other end's, the gateway's address is never used
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(169, 254, 0, 1));
        let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let mut others = SocketSet::new(Vec::new());
        let dns = dns.map(|dns| others.add(dns::Socket::new(&[IpAddress::from(dns)], Vec::new())));
        let mut first = [0u8; 2];
        let _ = getrandom::fill(&mut first);
        Arc::new(Shared {
            inner: Mutex::new(Inner {
                iface, conns: Slab::new(), known: HashMap::new(), ready: VecDeque::new(), timers: BinaryHeap::new(), inbound, listening: HashMap::new(),
                accepted: Vec::new(), port: 49152 + u16::from_le_bytes(first) % 16000, queue, others, dns, far: None,
            }),
            poke: Notify::new(),
            alive: AtomicBool::new(true),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    fn check(&self) -> io::Result<()> {
        if self.alive.load(Ordering::SeqCst) { Ok(()) } else { Err(io::Error::new(io::ErrorKind::BrokenPipe, "the tunnel is closed")) }
    }

    /// The connections that apps have opened since.
    fn accepted(self: &Arc<Shared>, mut take: impl FnMut(Accepted)) {
        let new: Vec<_> = {
            let mut g = self.lock();
            let ids = std::mem::take(&mut g.accepted);
            ids.into_iter().filter_map(|id| Some((id, g.conns[id].ends?))).collect()
        };
        for (id, (src, dst)) in new {
            take((TcpStream { shared: self.clone(), id }, src, dst));
        }
    }
}

/// Once it is gone, so are the connections: whoever waits on one is told.
struct End(Arc<Shared>);
impl Drop for End {
    fn drop(&mut self) {
        self.0.alive.store(false, Ordering::SeqCst);
        self.0.lock().conns.iter_mut().for_each(|(_, conn)| conn.socket.abort());
    }
}

/// The stack: dropped, its tunnel's driver stops and its connections end.
pub struct Stack {
    end: End,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Carries a tunnel's packets, till either side of it is closed.
async fn carry(shared: Arc<Shared>, out: mpsc::Sender<Vec<u8>>, mut incoming: mpsc::Receiver<Vec<u8>>, accepted: Option<mpsc::UnboundedSender<Accepted>>) {
    let _end = End(shared.clone());
    let mut came = None;
    loop {
        let next = {
            let (mut g, now) = (shared.lock(), now());
            // one that finds no room is lost, as on any network
            let mut send = |head: &[u8], body: &[u8]| drop(out.try_send([head, body].concat()));
            for packet in came.take().into_iter().chain(std::iter::from_fn(|| incoming.try_recv().ok())).take(BATCH) {
                g.ingress(now, &packet, &mut send);
            }
            let next = g.egress(now, out.capacity().min(BATCH), &mut send);
            if g.dns.is_none() {
                next
            } else {
                let Inner { iface, others, queue, .. } = &mut *g;
                iface.poll(now, queue, others);
                queue.tx.drain(..).for_each(|packet| drop(out.try_send(packet)));
                match (next, iface.poll_at(now, others)) {
                    (Next::At(a), Some(b)) => Next::At(a.min(b)),
                    (Next::Nothing, Some(b)) => Next::At(b),
                    (next, _) => next,
                }
            }
        };
        if let Some(accepted) = &accepted {
            shared.accepted(|a| drop(accepted.send(a)));
        }
        if !incoming.is_empty() && out.capacity() > 0 {
            tokio::task::yield_now().await;
            continue;
        }
        tokio::select! {
            packet = incoming.recv() => match packet {
                Some(packet) => came = Some(packet),
                None => return,
            },
            () = shared.poke.notified() => {}
            () = wait(&next), if !matches!(next, Next::Turn) => {}
            room = out.reserve(), if matches!(next, Next::Turn) => if room.is_err() { return },
            () = out.closed() => return,
        }
    }
}

async fn wait(next: &Next) {
    match next {
        Next::Turn => tokio::task::yield_now().await,
        Next::At(at) => tokio::time::sleep(Duration::from_micros((*at - now().min(*at)).total_micros())).await,
        Next::Nothing => std::future::pending().await,
    }
}

/// What went through a TUN, in bytes: its apps' and what they got.
#[derive(Default)]
pub struct Counters {
    pub up: std::sync::atomic::AtomicU64,
    pub down: std::sync::atomic::AtomicU64,
}

/// A TUN as Android gives it: a descriptor, nonblocking, with one packet in each read and write.
#[cfg(unix)]
pub struct Tun {
    io: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    pub counters: Arc<Counters>,
}

#[cfg(unix)]
impl Tun {
    pub fn new(fd: std::os::fd::OwnedFd) -> io::Result<Tun> {
        // SAFETY: the descriptor stays open in the AsyncFd
        Ok(Tun { io: unsafe { tokio::io::unix::AsyncFd::register(fd) }?, counters: Arc::default() })
    }

    fn done(n: isize) -> io::Result<usize> {
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    /// The next packet, if there is one: else `WouldBlock`.
    pub fn next(&self, packet: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        // SAFETY: a buffer of this length
        let n = self.io.try_io(tokio::io::Interest::READABLE, |fd| Tun::done(unsafe { libc::read(fd.as_raw_fd(), packet.as_mut_ptr().cast(), packet.len()) }))?;
        self.counters.up.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    pub async fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.next(packet) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => drop(self.io.readable().await?),
                read => return read,
            }
        }
    }

    /// Writes a packet, which is in two parts.
    pub fn write(&self, head: &[u8], body: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let parts = [head, body].map(|part| libc::iovec { iov_base: part.as_ptr().cast_mut().cast(), iov_len: part.len() });
        // SAFETY: two buffers, which are only read
        Tun::done(unsafe { libc::writev(self.io.get_ref().as_raw_fd(), parts.as_ptr(), 2) })?;
        self.counters.down.fetch_add((head.len() + body.len()) as u64, Ordering::Relaxed);
        Ok(())
    }
}

/// Takes all that a TUN's apps send: `tcp` has each connection with its source and the destination it asked for, `udp` each flow of
/// datagrams, `ping` each ping (`crate::ping`) and where its answer goes. It ends with the TUN, or is dropped, and its connections with it.
#[cfg(unix)]
pub async fn run(tun: &Tun, mtu: u16, mut tcp: impl FnMut(TcpStream, SocketAddr, SocketAddr), mut udp: impl FnMut(UdpFlow), mut ping: impl FnMut(Vec<u8>, mpsc::Sender<Vec<u8>>)) -> io::Result<()> {
    let shared = Shared::new(&[], mtu, None, true);
    let _end = End(shared.clone());
    let (to_tun, mut replies) = mpsc::channel(PACKET_QUEUE);
    let (datagrams, mut flows) = Udp::new(to_tun.clone());
    let mut packet = vec![0; usize::from(mtu)];
    // a packet it does not take is lost, as on any network
    let mut send = |head: &[u8], body: &[u8]| drop(tun.write(head, body));
    loop {
        let mut next = Next::Nothing;
        {
            let (mut g, now) = (shared.lock(), now());
            for n in 0..=BATCH {
                match tun.next(&mut packet) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(size) if datagrams.take(&packet[..size]) => {}
                    Ok(size) if packet::ping(&packet[..size]).is_some() => ping(packet[..size].to_vec(), to_tun.clone()),
                    Ok(size) => g.ingress(now, &packet[..size], &mut send),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
                if n == BATCH {
                    next = Next::Turn;
                }
            }
            match g.egress(now, BATCH, &mut send) {
                Next::Turn => next = Next::Turn,
                later if !matches!(next, Next::Turn) => next = later,
                _ => {}
            }
        }
        shared.accepted(|(stream, src, dst)| tcp(stream, src, dst));
        while let Ok(flow) = flows.try_recv() {
            udp(flow);
        }
        while let Ok(reply) = replies.try_recv() {
            send(&reply, &[]);
        }
        if matches!(next, Next::Turn) {
            tokio::task::yield_now().await;
            continue;
        }
        tokio::select! {
            there = tun.io.readable() => drop(there?),
            () = shared.poke.notified() => {}
            () = wait(&next) => {}
            Some(reply) = replies.recv() => send(&reply, &[]),
        }
    }
}

impl Stack {
    /// A stack with the tunnel's `addresses`, its packets at most `mtu` bytes, asking `dns` for names:
    /// what it sends goes to `out`, what the tunnel gives comes from `incoming`.
    pub fn new(addresses: &[(IpAddr, u8)], mtu: u16, dns: IpAddr, out: mpsc::Sender<Vec<u8>>, incoming: mpsc::Receiver<Vec<u8>>) -> Stack {
        let shared = Shared::new(addresses, mtu, Some(dns), false);
        Stack { driver: tokio::spawn(carry(shared.clone(), out, incoming, None)), end: End(shared) }
    }

    /// A stack that takes every TCP connection its packets open, to any address: each one, once
    /// established, comes out of the receiver returned.
    pub fn inbound(mtu: u16, out: mpsc::Sender<Vec<u8>>, incoming: mpsc::Receiver<Vec<u8>>) -> (Stack, mpsc::UnboundedReceiver<Accepted>) {
        let (accepted, taken) = mpsc::unbounded_channel();
        let shared = Shared::new(&[], mtu, None, true);
        (Stack { driver: tokio::spawn(carry(shared.clone(), out, incoming, Some(accepted))), end: End(shared) }, taken)
    }

    /// The name's first IPv4 address, asked of the stack's DNS server through the tunnel.
    pub async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(ip);
        }
        if let Some(ips) = crate::dns::hosted(host) {
            return ips.into_iter().min_by_key(IpAddr::is_ipv6).ok_or_else(|| other(format!("{host}: no address")));
        }
        let shared = &self.end.0;
        let query = {
            let mut g = shared.lock();
            let Inner { iface, others, dns, .. } = &mut *g;
            let dns = dns.ok_or_else(|| other("this stack asks no DNS"))?;
            others.get_mut::<dns::Socket>(dns).start_query(iface.context(), host, DnsQueryType::A).map_err(|e| other(format!("{host}: {e:?}")))?
        };
        shared.poke.notify_one();
        std::future::poll_fn(|cx| {
            shared.check()?;
            let mut g = shared.lock();
            let Some(dns) = g.dns else { return Poll::Ready(Err(other("this stack asks no DNS"))) };
            let socket = g.others.get_mut::<dns::Socket>(dns);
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
        let shared = self.end.0.clone();
        let id = {
            let mut g = shared.lock();
            let from = g.iface.ip_addrs().iter().map(|a| IpAddr::from(a.address())).find(|a| a.is_ipv4() == to.is_ipv4());
            let from = from.ok_or_else(|| other(format!("{to}: the tunnel has no such address")))?;
            // a port of its own: the last connection there may still be ending
            let port = (0..16384).find_map(|_| {
                g.port = g.port.checked_add(1).unwrap_or(49152);
                (!g.known.contains_key(&(to, SocketAddr::new(from, g.port)))).then_some(g.port)
            });
            let ends = (to, SocketAddr::new(from, port.ok_or_else(|| other(format!("{to}: no port is free")))?));
            let mut socket = g.socket();
            socket.connect(g.iface.context(), to, ends.1).map_err(|e| other(format!("{to}: {e:?}")))?;
            let id = g.add(socket, Some(ends), None);
            g.look(id);
            id
        };
        let began = Instant::now();
        shared.poke.notify_one();
        let stream = TcpStream { shared, id };
        std::future::poll_fn(|cx| stream.established(cx)).await.map_err(|e| io::Error::new(e.kind(), format!("{to}: {e}")))?;
        stream.shared.lock().far = Some(began.elapsed());
        Ok(stream)
    }

    /// The first connection to `port` on the stack's addresses, listened for from now.
    pub fn listen(&self, port: u16) -> io::Result<impl Future<Output = io::Result<TcpStream>> + use<>> {
        let shared = self.end.0.clone();
        let id = {
            let mut g = shared.lock();
            let mut socket = g.socket();
            socket.listen(port).map_err(|e| other(format!("port {port}: {e:?}")))?;
            let id = g.add(socket, None, None);
            g.listening.insert(port, id);
            id
        };
        Ok(async move {
            let stream = TcpStream { shared, id };
            std::future::poll_fn(|cx| stream.established(cx)).await?;
            Ok(stream)
        })
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// A TCP connection through the stack.
pub struct TcpStream {
    shared: Arc<Shared>,
    id: usize,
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
        let mut g = self.shared.lock();
        let socket = &mut g.conns[self.id].socket;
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

    /// Has the driver look at it, if TCP has something to say.
    fn tell(&self, mut g: MutexGuard<'_, Inner>) {
        let Inner { iface, conns, .. } = &mut *g;
        let first = iface.tcp_due(now(), &conns[self.id].socket) && g.look(self.id);
        drop(g);
        if first {
            self.shared.poke.notify_one();
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut g = self.shared.lock();
        let conn = &mut g.conns[self.id];
        conn.gone = true;
        // one never established is reset, and one whose bytes nobody will read; another ends as TCP ends, and then it goes
        match conn.socket.state() {
            tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => conn.socket.abort(),
            _ if conn.socket.can_recv() => conn.socket.abort(),
            _ => conn.socket.close(),
        }
        conn.socket.set_timeout(Some(LAST_WORD.into()));
        if let (None, port) = (conn.ends, conn.socket.listen_endpoint().port) {
            g.listening.remove(&port);
        }
        g.look(self.id);
        drop(g);
        self.shared.poke.notify_one();
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.shared.check()?;
        let mut g = self.shared.lock();
        let socket = &mut g.conns[self.id].socket;
        if socket.can_recv() {
            let n = socket.recv_slice(buf.initialize_unfilled()).map_err(other)?;
            buf.advance(n);
            // the window may have opened
            self.tell(g);
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            // its end, or it broke off
            return Poll::Ready(match socket.recv(|_| (0, ())) {
                Err(tcp::RecvError::InvalidState) => Err(io::ErrorKind::ConnectionReset.into()),
                _ => Ok(()),
            });
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.shared.check()?;
        let mut g = this.shared.lock();
        let socket = &mut g.conns[this.id].socket;
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        let room = socket.send_room().min(data.len());
        if room > 0 {
            socket.filling(now());
            let n = socket.send_slice(&data[..room]).map_err(other)?;
            this.tell(g);
            return Poll::Ready(Ok(n));
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.shared.check())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.shared.lock();
        g.conns[self.id].socket.close();
        self.tell(g);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        // one to an address that is not its own is no business of the listener's
        let another = a.connect("10.0.0.3:80".parse().unwrap());
        assert!(tokio::time::timeout(Duration::from_millis(50), another).await.is_err(), "it is not answered");
        let mut client = tokio::time::timeout(Duration::from_secs(5), a.connect(SocketAddr::new(b_ip, 80))).await.unwrap().unwrap();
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

    /// A line that loses one packet in thirty, each way, lets others overtake and is 30 ms there and back: what is sent arrives whole,
    /// and as fast as the line is, not as a sender that takes each loss for a full one; which it is with the switch BBR off.
    #[tokio::test]
    async fn a_line_that_loses_packets() {
        #[cfg(windows)]
        let _ticks = crate::windows::Ticks::fine();
        let _turned = crate::congestion::TURNED.lock().await;
        let fast = over_a_line_that_loses(3_000_000).await;
        assert!(fast < Duration::from_secs(8), "{fast:?}");
        // the other tests that run beside this one are only slower for it
        crate::congestion::set(&serde_json::json!({"bbr": false}));
        let careful = over_a_line_that_loses(1_000_000).await;
        crate::congestion::set(&serde_json::json!({}));
        println!("3 MB with BBR in {fast:?}, 1 MB without in {careful:?}");
        assert!(careful > fast * 2 / 3, "a third as much took {careful:?}, all of it {fast:?} with BBR");
    }

    async fn over_a_line_that_loses(bytes: u32) -> Duration {
        let line = |mut from: mpsc::Receiver<Vec<u8>>, to: mpsc::Sender<Vec<u8>>, mut seed: u64| tokio::spawn(async move {
            while let Some(packet) = from.recv().await {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                if (seed >> 33) % 30 == 0 { continue }
                let (to, late) = (to.clone(), if (seed >> 40) % 20 == 0 { 5 } else { 0 });
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15 + late)).await;
                    let _ = to.send(packet).await;
                });
            }
        });
        let ((a_out, a_went), (b_out, b_went)) = (mpsc::channel(PACKET_QUEUE), mpsc::channel(PACKET_QUEUE));
        let ((to_a, a_in), (to_b, b_in)) = (mpsc::channel(PACKET_QUEUE), mpsc::channel(PACKET_QUEUE));
        line(a_went, to_b, 3);
        line(b_went, to_a, 5);
        let (a_ip, b_ip): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let (a, b) = (Stack::new(&[(a_ip, 32)], 1280, b_ip, a_out, a_in), Stack::new(&[(b_ip, 32)], 1280, a_ip, b_out, b_in));
        let door = b.listen(80).unwrap();
        let began = Instant::now();
        let mut client = a.connect(SocketAddr::new(b_ip, 80)).await.unwrap();
        let mut server = door.await.unwrap();
        let all: Vec<u8> = (0..bytes).map(|i| (i ^ i >> 9) as u8).collect();
        let mut came = Vec::new();
        let send = async { client.write_all(&all).await.unwrap(); client.shutdown().await.unwrap() };
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(send, server.read_to_end(&mut came)).1.unwrap() }).await.expect("stuck");
        assert!(came == all, "every byte, in order");
        began.elapsed()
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
        // what is over is gone
        tokio::time::timeout(Duration::from_secs(5), async { while !inbound.end.0.lock().conns.is_empty() { tokio::time::sleep(Duration::from_millis(5)).await } }).await.unwrap();
        assert!(inbound.end.0.lock().known.is_empty());
    }

    /// A TCP packet as another end may send it, right or not.
    fn segment((src, dst): Ends, seq: u32, ack: Option<u32>, flags: u8, window: u16, ranges: [Option<(u32, u32)>; 3], data: &[u8]) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpProtocol, IpRepr, Ipv4Packet, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};
        let tcp = TcpRepr {
            src_port: src.port(), dst_port: dst.port(), control: TcpControl::None, seq_number: TcpSeqNumber(seq as i32), ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
            window_len: window, window_scale: (flags & 2 != 0).then_some(7), max_seg_size: (flags & 2 != 0).then_some(1400), sack_permitted: flags & 2 != 0,
            sack_ranges: ranges, timestamp: None, payload: data,
        };
        let (from, to) = (IpAddress::from(src.ip()), IpAddress::from(dst.ip()));
        let ip = IpRepr::new(from, to, IpProtocol::Tcp, tcp.buffer_len(), 64);
        let mut packet = vec![0; ip.buffer_len()];
        ip.emit(&mut packet[..], &ChecksumCapabilities::default());
        let at = ip.header_len();
        let mut p = TcpPacket::new_unchecked(&mut packet[at..]);
        tcp.emit(&mut p, &from, &to, &ChecksumCapabilities::ignored());
        for (bit, set) in [(1, TcpPacket::set_fin as fn(&mut TcpPacket<_>, bool)), (2, TcpPacket::set_syn), (4, TcpPacket::set_rst), (8, TcpPacket::set_psh)] {
            set(&mut p, flags & bit != 0);
        }
        p.fill_checksum(&from, &to);
        Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
        packet
    }

    /// Whatever comes, nothing breaks: neither here nor for the next connection.
    #[tokio::test]
    async fn no_packet_breaks_it() {
        let number = |name: &str, default: u64| std::env::var(name).map_or(default, |v| v.parse().unwrap());
        let mut seed = number("SEED", 7);
        let mut dice = move |most: u32| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u32 % most.max(1)
        };
        let ours: SocketAddr = "10.2.0.2:80".parse().unwrap();
        for round in 0..number("ROUNDS", 60) as u32 {
            let inbound = round % 2 == 0;
            let shared = Shared::new(&[(ours.ip(), 32)], if round % 4 < 2 { 1280 } else { MTU }, None, inbound);
            let theirs = SocketAddr::new("93.184.216.34".parse().unwrap(), 1000 + round as u16 % 60000);
            // the times are its own: no test waits for them
            let mut at = now();
            let went = std::cell::RefCell::new(Vec::<Vec<u8>>::new());
            let mut send = |head: &[u8], body: &[u8]| went.borrow_mut().push([head, body].concat());
            // what it says, as the other end hears it: its next byte, and the last it wants
            let hear = |went: &std::cell::RefCell<Vec<Vec<u8>>>| {
                let mut said = None;
                for p in went.borrow_mut().drain(..) {
                    let word = |i: usize| u32::from_be_bytes(p[i..i + 4].try_into().unwrap());
                    let size = p.len() - 20 - usize::from(p[32] >> 4) * 4 + usize::from(p[33] & 1) + usize::from(p[33] >> 1 & 1);
                    said = Some((word(24).wrapping_add(size as u32), word(28)));
                }
                said
            };
            let (mut stream, ends);
            let mut next = dice(u32::MAX);
            if inbound {
                ends = (theirs, ours);
                let mut g = shared.lock();
                g.ingress(at, &segment(ends, next, None, 2, 65535, [None; 3], &[]), &mut send);
                g.egress(at, 64, &mut send);
                next = next.wrapping_add(1);
                let (una, _) = hear(&went).expect("a SYN's answer");
                g.ingress(at, &segment(ends, next, Some(una), 0, 65535, [None; 3], &[]), &mut send);
                let id = g.accepted.pop().expect("a connection");
                drop(g);
                stream = TcpStream { shared: shared.clone(), id };
            } else {
                let mut g = shared.lock();
                let mut socket = g.socket();
                socket.connect(g.iface.context(), theirs, ours).unwrap();
                ends = (theirs, ours);
                let id = g.add(socket, Some(ends), None);
                g.look(id);
                g.egress(at, 64, &mut send);
                let (una, _) = hear(&went).expect("a SYN");
                g.ingress(at, &segment(ends, next, Some(una), 2, 65535, [None; 3], &[]), &mut send);
                next = next.wrapping_add(1);
                drop(g);
                stream = TcpStream { shared: shared.clone(), id };
            }
            let (mut una, mut wants) = (0u32, next);
            let mut nowhere = Context::from_waker(std::task::Waker::noop());
            let mut buf = vec![0; 70_000];
            for _ in 0..500 {
                at += smoltcp::time::Duration::from_micros([10u64, 1000, 50_000, 3_000_000][dice(4) as usize] * u64::from(dice(10)));
                match dice(8) {
                    0 => drop(Pin::new(&mut stream).poll_write(&mut nowhere, &buf[..dice(70_000) as usize])),
                    1 => drop(Pin::new(&mut stream).poll_read(&mut nowhere, &mut ReadBuf::new(&mut buf[..dice(70_000) as usize + 1]))),
                    2 if dice(60) == 0 => drop(Pin::new(&mut stream).poll_shutdown(&mut nowhere)),
                    _ => {
                        let near = |at: u32, by: u32, d: &mut dyn FnMut(u32) -> u32| at.wrapping_add(d(by)).wrapping_sub(d(by / 3 + 1));
                        let seq = match dice(4) { 0 => near(wants, 100_000, &mut dice), 1 => dice(u32::MAX), _ => wants };
                        let ack = match dice(5) { 0 => near(una, 200_000, &mut dice), 1 if dice(9) == 0 => dice(u32::MAX), _ => una };
                        let flags = match dice(40) { 0 => 1, 1 => 2, 2 if dice(9) == 0 => 4, 3 => dice(16) as u8, _ => 8 };
                        let mut range = || (dice(3) == 0).then(|| { let a = una.wrapping_add(dice(150_000)); (a, a.wrapping_add(dice(60_000)).wrapping_sub(dice(20_000))) });
                        let ranges = [range(), range(), range()];
                        let window = [0, 1, 300, 65535][dice(4) as usize];
                        let size = [0, 0, 1, 1240, 9000][dice(5) as usize].min(1240 * (1 + 7 * usize::from(round % 4 >= 2)));
                        let packet = segment(ends, seq, (dice(50) != 0).then_some(ack), flags, window, ranges, &buf[..size]);
                        shared.lock().ingress(at, &packet, &mut send);
                    }
                }
                // a stray SYN begins another, which is given up at once
                shared.accepted(drop);
                shared.lock().egress(at, 64, &mut send);
                if let Some(said) = hear(&went) {
                    (una, wants) = said;
                }
            }
            drop(stream);
            // an hour later all of it is gone
            for _ in 0..60 {
                at += smoltcp::time::Duration::from_secs(60);
                shared.lock().egress(at, 64, &mut send);
            }
            let g = shared.lock();
            assert!(g.conns.is_empty() && g.known.is_empty() && g.ready.is_empty(), "round {round}: {:?}", g.conns.iter().map(|(_, c)| (c.socket.state(), c.gone)).collect::<Vec<_>>());
        }
    }
}
