//! Jiyu TUN: what a TUN's apps open, taken by this process. TCP is the kernel's: each connection's
//! packets are rewritten to a listener of ours and written into the TUN it is on, and the listener's
//! replies are rewritten back (as sing-tun's system stack), so the kernel does all of TCP. That TUN is
//! another, in a network namespace of its own, where the host has a firewall: it would drop them. UDP is ours: each flow's datagrams, whole, to whoever takes the flow, its replies written as
//! packets. Where no listener can be had, the smoltcp stack (`stack.rs`) takes the TCP instead.

use crate::packet::{self, TCP, UDP};
use crate::roam::Roaming;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// A connection taken: the kernel's stream, its source and the destination its app asked for.
pub type Accepted = (Roaming, SocketAddr, SocketAddr);

/// How long a connection's rewrite is kept with no packet
const TCP_IDLE: Duration = Duration::from_secs(10 * 60);
/// The ports the listener sees connections from, one for each
const FIRST_PORT: u16 = 10000;
/// Datagrams waiting for a UDP flow's taker; past them, dropped as a full network would
const UDP_QUEUE: usize = 256;

/// Which way a packet goes: which TUN gave it says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// an app's, to the listener
    Out,
    /// the listener's reply, as from the address the app asked for
    Back,
}

struct Entry {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seen: Instant,
    /// a FIN or RST went by
    ended: bool,
    /// the thread that carries it, of those its taker has
    lane: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Table {
    by_flow: HashMap<(SocketAddrV4, SocketAddrV4), u16>,
    by_port: HashMap<u16, Entry>,
    next: u16,
    swept: Option<Instant>,
}

impl Table {
    /// The port a connection is seen from by the listener: its own, or a new one.
    fn port(&mut self, src: SocketAddrV4, dst: SocketAddrV4, syn: bool) -> Option<u16> {
        let now = Instant::now();
        if let Some(&port) = self.by_flow.get(&(src, dst)) {
            let e = self.by_port.get_mut(&port)?;
            // a new connection on the 4-tuple of one that ended: a port of its own, clear of the old one's TIME_WAIT
            if !(syn && e.ended) {
                e.seen = now;
                return Some(port);
            }
            self.by_port.remove(&port);
            self.by_flow.remove(&(src, dst));
        }
        if self.swept.is_none_or(|t| now - t > Duration::from_secs(30)) {
            self.swept = Some(now);
            let by_flow = &mut self.by_flow;
            self.by_port.retain(|_, e| {
                let keep = now - e.seen < TCP_IDLE;
                if !keep {
                    by_flow.remove(&(e.src, e.dst));
                }
                keep
            });
        }
        // a packet of a connection not known gets a port too: the kernel answers it with a reset
        for _ in FIRST_PORT..=u16::MAX {
            let port = self.next.max(FIRST_PORT);
            self.next = port.checked_add(1).unwrap_or(FIRST_PORT);
            if !self.by_port.contains_key(&port) {
                self.by_port.insert(port, Entry { src, dst, seen: now, ended: false, lane: Arc::default() });
                self.by_flow.insert((src, dst), port);
                return Some(port);
            }
        }
        None
    }
}

/// The kernel's TCP for a TUN's apps: dropped, its listener closes.
pub struct Tcp {
    address: Ipv4Addr,
    fake: Ipv4Addr,
    port: u16,
    table: Arc<Mutex<Table>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Tcp {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl Tcp {
    /// On a `listener` at a TUN's IPv4 address, whose subnet holds the next address too (a /30 or wider):
    /// the kernel sees each connection from that one. Its connections come out of the receiver.
    // shortcut: IPv4 only (the engine's TUN has no IPv6 where it takes TCP); add a v6 listener when one does
    pub fn new(listener: std::net::TcpListener) -> io::Result<(Tcp, mpsc::UnboundedReceiver<Accepted>)> {
        let SocketAddr::V4(at) = listener.local_addr()? else { return Err(io::Error::other("Jiyu TUN's listener is not on IPv4")) };
        let (address, port) = (*at.ip(), at.port());
        let fake = Ipv4Addr::from_bits(address.to_bits().wrapping_add(1));
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let table = Arc::new(Mutex::new(Table::default()));
        let (taken, accepted) = mpsc::unbounded_channel();
        let known = table.clone();
        let accept = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(a) => a,
                    Err(_) => {
                        // out of descriptors, say: a moment, not a spin
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let SocketAddr::V4(peer) = peer else { continue };
                let found = (*peer.ip() == fake).then(|| known.lock().unwrap().by_port.get(&peer.port()).map(|e| (e.src, e.dst))).flatten();
                let Some((src, dst)) = found else { continue };
                let _ = stream.set_nodelay(true);
                if taken.send((Roaming::new(stream), src.into(), dst.into())).is_err() {
                    return;
                }
            }
        });
        Ok((Tcp { address, fake, port, table, accept }, accepted))
    }

    /// Rewrites a packet, when it is IPv4 TCP: an app's to the listener, the listener's back to its app.
    /// `partial`: its TCP checksum is only the pseudo header's sum, the rest left to the kernel (a TUN's
    /// checksum offload). Some: the connection's lane. None: not one to rewrite (another protocol, IPv6, a
    /// fragment, a reply of none).
    pub fn rewrite(&self, packet: &mut [u8], partial: bool, way: Way) -> Option<usize> {
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != TCP {
            return None;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        // more fragments or an offset: ports in the first only, so none rewritten
        if ihl < 20 || packet.len() < ihl + 20 || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
            return None;
        }
        let at = |i: usize| SocketAddrV4::new(Ipv4Addr::new(packet[i], packet[i + 1], packet[i + 2], packet[i + 3]), 0);
        let port = |i: usize| u16::from_be_bytes([packet[ihl + i], packet[ihl + i + 1]]);
        let (mut src, mut dst) = (at(12), at(16));
        src.set_port(port(0));
        dst.set_port(port(2));
        let flags = packet[ihl + 13];
        let (syn, end) = (flags & 0x12 == 0x02, flags & 0x05 != 0);
        let (from, to, lane) = {
            let mut t = self.table.lock().unwrap();
            match way {
                Way::Back => {
                    if *src.ip() != self.address || src.port() != self.port || *dst.ip() != self.fake {
                        return None;
                    }
                    let e = t.by_port.get_mut(&dst.port())?;
                    e.seen = Instant::now();
                    e.ended |= end;
                    (e.dst, e.src, e.lane.load(Ordering::Relaxed))
                }
                Way::Out => {
                    let port = t.port(src, dst, syn)?;
                    let e = t.by_port.get_mut(&port)?;
                    e.ended |= end;
                    (SocketAddrV4::new(self.fake, port), SocketAddrV4::new(self.address, self.port), e.lane.load(Ordering::Relaxed))
                }
            }
        };
        let mut old = [0u8; 12];
        old[..8].copy_from_slice(&packet[12..20]);
        old[8..].copy_from_slice(&packet[ihl..ihl + 4]);
        let mut new = [0u8; 12];
        new[..4].copy_from_slice(&from.ip().octets());
        new[4..8].copy_from_slice(&to.ip().octets());
        new[8..10].copy_from_slice(&from.port().to_be_bytes());
        new[10..].copy_from_slice(&to.port().to_be_bytes());
        let ip_check = packet::adjust(u16::from_be_bytes([packet[10], packet[11]]), &old[..8], &new[..8]);
        packet[10..12].copy_from_slice(&ip_check.to_be_bytes());
        let c = ihl + 16;
        let tcp_check = u16::from_be_bytes([packet[c], packet[c + 1]]);
        // the sum itself, not its complement, and of the addresses alone
        let tcp_check = if partial { !packet::adjust(!tcp_check, &old[..8], &new[..8]) } else { packet::adjust(tcp_check, &old, &new) };
        packet[c..c + 2].copy_from_slice(&tcp_check.to_be_bytes());
        packet[12..20].copy_from_slice(&new[..8]);
        packet[ihl..ihl + 4].copy_from_slice(&new[8..]);
        Some(lane)
    }

    /// Where the lane of the connection from `src` to `dst` is told, for `rewrite` to give.
    pub fn lane(&self, src: SocketAddr, dst: SocketAddr) -> Arc<AtomicUsize> {
        let t = self.table.lock().unwrap();
        let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (src, dst) else { return Arc::default() };
        t.by_flow.get(&(src, dst)).and_then(|port| t.by_port.get(port)).map(|e| e.lane.clone()).unwrap_or_default()
    }
}

/// A UDP flow taken: its datagrams as they come; replies go back as from the address its app asked for.
pub struct UdpFlow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub datagrams: Datagrams,
    reply_from: SocketAddr,
    to_tun: mpsc::Sender<Vec<u8>>,
}

/// A flow's receive queue, with a look at the first packet for routing.
pub struct Datagrams {
    inner: mpsc::Receiver<Vec<u8>>,
    first: Option<Vec<u8>>,
}

impl Datagrams {
    pub async fn peek(&mut self) -> Option<&[u8]> {
        if self.first.is_none() {
            self.first = self.inner.recv().await;
        }
        self.first.as_deref()
    }

    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        match self.first.take() {
            Some(first) => Some(first),
            None => self.inner.recv().await,
        }
    }

    /// One that is there already.
    pub fn next(&mut self) -> Option<Vec<u8>> {
        self.first.take().or_else(|| self.inner.try_recv().ok())
    }
}

impl UdpFlow {
    /// A flow with no TUN: where its datagrams are put, and the packets that come back.
    #[cfg(test)]
    pub(crate) fn pair(src: SocketAddr, dst: SocketAddr) -> (UdpFlow, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let ((send, inner), (to_tun, back)) = (mpsc::channel(64), mpsc::channel(64));
        (UdpFlow { src, dst, datagrams: Datagrams { inner, first: None }, reply_from: dst, to_tun }, send, back)
    }

    /// The flow's way back to its app.
    pub fn reply(&self) -> Reply {
        Reply { src: self.src, dst: self.reply_from, to_tun: self.to_tun.clone() }
    }

    /// Refuse the first datagram with an ICMP port unreachable where supported.
    pub fn reject(&self, data: &[u8]) {
        if let Some(packet) = packet::udp(self.src.ip(), self.src.port(), self.dst.ip(), self.dst.port(), data)
            .and_then(|packet| packet::port_unreachable(&packet))
        {
            let _ = self.to_tun.try_send(packet);
        }
    }

    /// A reply to the flow's app: false once the TUN is gone.
    pub fn send(&self, data: &[u8]) -> bool {
        self.reply().send(data)
    }
}

/// Sends a flow's replies, apart from what takes its datagrams.
pub struct Reply {
    src: SocketAddr,
    dst: SocketAddr,
    to_tun: mpsc::Sender<Vec<u8>>,
}

impl Reply {
    /// False once the TUN is gone.
    pub fn send(&self, data: &[u8]) -> bool {
        packet::udp(self.dst.ip(), self.dst.port(), self.src.ip(), self.src.port(), data).is_some_and(|p| {
            !matches!(self.to_tun.try_send(p), Err(mpsc::error::TrySendError::Closed(_)))
        })
    }
}

/// UDP for a TUN's apps, flow by flow (source and destination): a flow's taker dropping its receiver
/// ends it, and its next datagram starts it again.
pub struct Udp {
    flows: Mutex<HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>>,
    new: mpsc::UnboundedSender<UdpFlow>,
    to_tun: mpsc::Sender<Vec<u8>>,
}

impl Udp {
    /// Replies go to `to_tun` as packets; each new flow comes out of the receiver.
    pub fn new(to_tun: mpsc::Sender<Vec<u8>>) -> (Udp, mpsc::UnboundedReceiver<UdpFlow>) {
        let (new, flows) = mpsc::unbounded_channel();
        (Udp { flows: Mutex::default(), new, to_tun }, flows)
    }

    /// A packet the TUN gave: true when it was UDP, now its flow's.
    pub fn take(&self, packet: &[u8]) -> bool {
        // a fragmented datagram is not cut short: shortcut, no reassembly; add it if fragments show up
        if packet.first().is_some_and(|b| b >> 4 == 4) && packet.len() >= 20 && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
            return packet[9] == UDP;
        }
        let Some(p) = packet::parse(packet) else { return false };
        if p.flow.protocol != UDP {
            return false;
        }
        let (src, dst) = (SocketAddr::new(p.flow.src, p.flow.src_port), SocketAddr::new(p.flow.dst, p.flow.dst_port));
        let mut flows = self.flows.lock().unwrap();
        if let Some(flow) = flows.get(&(src, dst)) {
            match flow.try_send(p.payload.to_vec()) {
                Err(mpsc::error::TrySendError::Closed(_)) => {}
                _ => return true,
            }
        }
        if flows.len() % 256 == 255 {
            flows.retain(|_, flow| !flow.is_closed());
        }
        let (flow, datagrams) = mpsc::channel(UDP_QUEUE);
        let _ = flow.try_send(p.payload.to_vec());
        if self.new.send(UdpFlow { src, dst, reply_from: dst, datagrams: Datagrams { inner: datagrams, first: None }, to_tun: self.to_tun.clone() }).is_ok() {
            flows.insert((src, dst), flow);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// An IPv4 TCP packet with its checksums right.
    fn tcp(src: SocketAddrV4, dst: SocketAddrV4, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, TCP, 0, 0];
        p[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
        p.extend(src.ip().octets());
        p.extend(dst.ip().octets());
        p.extend(src.port().to_be_bytes());
        p.extend(dst.port().to_be_bytes());
        p.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(data);
        let ip = !valid_sum(&p[..20], &[]);
        p[10..12].copy_from_slice(&ip.to_be_bytes());
        let tcp = !valid_sum(&p[20..], &pseudo(&p));
        p[36..38].copy_from_slice(&tcp.to_be_bytes());
        p
    }

    fn pseudo(p: &[u8]) -> Vec<u8> {
        let mut v = p[12..20].to_vec();
        v.extend([0, TCP]);
        v.extend(((p.len() - 20) as u16).to_be_bytes());
        v
    }

    /// The one's complement sum of what a checksum covers: all ones when it is right.
    fn valid_sum(data: &[u8], pseudo: &[u8]) -> u16 {
        let mut sum = 0u32;
        for c in pseudo.chunks(2).chain(data.chunks(2)) {
            sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn checks(p: &[u8]) {
        assert_eq!(valid_sum(&p[..20], &[]), 0xffff, "the IP checksum");
        assert_eq!(valid_sum(&p[20..], &pseudo(p)), 0xffff, "the TCP checksum");
    }

    fn ends(p: &[u8]) -> (SocketAddr, SocketAddr) {
        let f = packet::parse(p).unwrap().flow;
        (SocketAddr::new(f.src, f.src_port), SocketAddr::new(f.dst, f.dst_port))
    }

    #[tokio::test]
    async fn a_connection_goes_to_the_listener_and_back() {
        let (nat, _) = Tcp::new(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()).unwrap();
        let app: SocketAddrV4 = "127.0.0.1:40000".parse().unwrap();
        let server: SocketAddrV4 = "1.2.3.4:443".parse().unwrap();
        let mut syn = tcp(app, server, 0x02, b"");
        nat.rewrite(&mut syn, false, Way::Out).unwrap();
        checks(&syn);
        let listener = SocketAddr::from((Ipv4Addr::LOCALHOST, nat.port));
        assert_eq!(ends(&syn), ("127.0.0.2:10000".parse().unwrap(), listener));
        // the listener's reply, with data
        let mut reply = tcp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, nat.port), "127.0.0.2:10000".parse().unwrap(), 0x12, b"hi there");
        nat.rewrite(&mut reply, false, Way::Back).unwrap();
        checks(&reply);
        assert_eq!(ends(&reply), (server.into(), app.into()));
        // the same connection keeps its port; another gets the next
        let mut ack = tcp(app, server, 0x10, b"odd");
        nat.lane(app.into(), server.into()).store(2, Ordering::Relaxed);
        assert_eq!(nat.rewrite(&mut ack, false, Way::Out), Some(2), "its lane");
        checks(&ack);
        assert_eq!(ends(&ack).0.port(), 10000);
        let mut other = tcp("127.0.0.1:40001".parse().unwrap(), server, 0x02, b"");
        nat.rewrite(&mut other, false, Way::Out);
        assert_eq!(ends(&other).0.port(), 10001);
        // its checksum left to the kernel: the pseudo header's sum follows the addresses
        let mut partial = tcp(app, server, 0x10, b"data");
        let sum = valid_sum(&[], &pseudo(&partial));
        partial[36..38].copy_from_slice(&sum.to_be_bytes());
        nat.rewrite(&mut partial, true, Way::Out);
        assert_eq!(u16::from_be_bytes([partial[36], partial[37]]), valid_sum(&[], &pseudo(&partial)));
        // ended, the same 4-tuple's new SYN gets a new port
        let mut fin = tcp(app, server, 0x11, b"");
        nat.rewrite(&mut fin, false, Way::Out);
        let mut again = tcp(app, server, 0x02, b"");
        nat.rewrite(&mut again, false, Way::Out);
        assert_eq!(ends(&again).0.port(), 10002);
        // a reply to a port nobody has, and UDP: not rewritten
        let mut stray = tcp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, nat.port), "127.0.0.2:20000".parse().unwrap(), 0x10, b"");
        assert_eq!(nat.rewrite(&mut stray, false, Way::Back), None);
        // an app's own connection from the listener's port number is the app's
        let mut same = tcp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, nat.port), server, 0x02, b"");
        nat.rewrite(&mut same, false, Way::Out).unwrap();
        assert_eq!(ends(&same), ("127.0.0.2:10003".parse().unwrap(), listener));
        let mut udp = packet::udp("127.0.0.1".parse().unwrap(), 5000, "1.1.1.1".parse().unwrap(), 53, b"q").unwrap();
        assert_eq!(nat.rewrite(&mut udp, false, Way::Out), None);
    }

    #[tokio::test]
    async fn the_kernel_hands_the_connection_over() {
        // the listener's side of a real connection: the kernel sees it from the fake address
        let (nat, mut accepted) = Tcp::new(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()).unwrap();
        let app: SocketAddrV4 = "127.0.0.1:40000".parse().unwrap();
        let mut syn = tcp(app, "9.9.9.9:80".parse().unwrap(), 0x02, b"");
        nat.rewrite(&mut syn, false, Way::Out);
        // a real socket bound where the rewrite says the app is: 127.0.0.2:10000
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:10000".parse().unwrap()).unwrap();
        let _client = socket.connect((Ipv4Addr::LOCALHOST, nat.port).into()).await.unwrap();
        let (_, src, dst) = tokio::time::timeout(Duration::from_secs(5), accepted.recv()).await.unwrap().unwrap();
        assert_eq!((src, dst), (app.into(), "9.9.9.9:80".parse().unwrap()));
    }

    #[tokio::test]
    async fn udp_flows() {
        let (to_tun, mut from) = mpsc::channel(1);
        let (udp, mut flows) = Udp::new(to_tun);
        let (app, server): (IpAddr, IpAddr) = ("172.19.0.1".parse().unwrap(), "8.8.4.4".parse().unwrap());
        assert!(udp.take(&packet::udp(app, 5000, server, 443, b"one").unwrap()));
        assert!(udp.take(&packet::udp(app, 5000, server, 443, b"two").unwrap()));
        let mut flow = flows.try_recv().unwrap();
        assert_eq!((flow.src, flow.dst), (SocketAddr::new(app, 5000), SocketAddr::new(server, 443)));
        assert_eq!((flow.datagrams.recv().await.unwrap(), flow.datagrams.recv().await.unwrap()), (b"one".to_vec(), b"two".to_vec()));
        assert!(flows.try_recv().is_err(), "the same flow");
        assert!(flow.send(b"back"));
        assert!(flow.send(b"overflow"), "a full queue must not close the flow");
        let reply = from.recv().await.unwrap();
        let p = packet::parse(&reply).unwrap();
        assert_eq!((p.flow.src, p.flow.src_port, p.flow.dst, p.flow.dst_port, p.payload), (server, 443, app, 5000, &b"back"[..]));
        // its taker gone, the next datagram starts it again
        drop(flow);
        assert!(udp.take(&packet::udp(app, 5000, server, 443, b"three").unwrap()));
        assert_eq!(flows.try_recv().unwrap().datagrams.recv().await.unwrap(), b"three");
        // TCP is not UDP's
        assert!(!udp.take(&tcp("172.19.0.1:1".parse().unwrap(), "1.1.1.1:2".parse().unwrap(), 0x02, b"")));
    }
}

/// Send a flow through an already connected UDP socket.
pub async fn forward_udp(mut flow: UdpFlow, socket: tokio::net::UdpSocket) {
    let mut buffer = vec![0; 65536];
    loop {
        let exchange = async {
            tokio::select! {
                packet = flow.datagrams.recv() => {
                    let Some(packet) = packet else { return false };
                    socket.send(&packet).await.is_ok()
                }
                result = socket.recv(&mut buffer) => result.is_ok_and(|n| flow.send(&buffer[..n])),
            }
        };
        if !tokio::time::timeout(Duration::from_secs(60), exchange).await.unwrap_or(false) {
            return;
        }
    }
}