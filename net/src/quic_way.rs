//! The QUIC connections Hysteria, TUIC and Naive share between their streams: the packets hidden (Salamander, Gecko,
//! XPlus), the ports hopped over, the TLS a browser's (crate::quic), the UDP flows told apart by their session's number.

use crate::framing::{Flow, Piece, Pieces};
use crate::noise::{Range, random_bytes};
use crate::v2ray::Outbound;
use blake2::digest::consts::U32;
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Hysteria's: what a stream and a connection may have on their way
const STREAM: u32 = 8 << 20;
const CONNECTION: u32 = 20 << 20;
const IDLE: Duration = Duration::from_secs(30);
const HANDSHAKE: Duration = Duration::from_secs(15);

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// What hides the packets.
#[derive(Clone, Default)]
pub(crate) enum Obfs {
    #[default]
    None,
    /// Hysteria 1's: SHA-256 of the password and 16 bytes of salt, over the packet
    Xplus(Vec<u8>),
    /// Hysteria 2's: BLAKE2b of the password and 8
    Salamander(Vec<u8>),
    /// the handshake's packets in pieces of a size in the range, under Salamander
    Gecko(Vec<u8>, Range),
    /// Psiphon's: ChaCha20 over the padding's length, the padding and the packet, its nonce before them
    Psiphon([u8; 32]),
}

/// The longest packet Psiphon pads: what goes before the way's MTU is known.
const PADDED: usize = 1280;

/// ChaCha20 over `data`, whose first 12 bytes are the nonce.
fn chacha(key: &[u8; 32], data: &mut [u8]) {
    let (nonce, data) = data.split_at_mut(12);
    // SAFETY: in place, over as many bytes as there are, with a key and a nonce of their lengths
    unsafe { btls_sys::CRYPTO_chacha_20(data.as_mut_ptr(), data.as_ptr(), data.len(), key.as_ptr(), nonce.as_ptr(), 0) };
}

fn mask(data: &mut [u8], key: &[u8]) {
    data.iter_mut().zip(key.iter().cycle()).for_each(|(b, k)| *b ^= k);
}

fn blake2b(parts: &[&[u8]]) -> [u8; 32] {
    use blake2::digest::Digest;
    let mut hash = blake2::Blake2b::<U32>::new();
    parts.iter().for_each(|p| hash.update(p));
    hash.finalize().into()
}

impl Obfs {
    fn salt(&self) -> usize {
        match self {
            Obfs::None => 0,
            Obfs::Xplus(_) => 16,
            Obfs::Salamander(_) | Obfs::Gecko(..) => 8,
            Obfs::Psiphon(_) => 12,
        }
    }

    fn key(&self, salt: &[u8]) -> [u8; 32] {
        match self {
            Obfs::None | Obfs::Psiphon(_) => [0; 32],
            Obfs::Xplus(password) => ring::digest::digest(&ring::digest::SHA256, &[password, salt].concat()).as_ref().try_into().expect("32 bytes"),
            Obfs::Salamander(password) | Obfs::Gecko(password, _) => blake2b(&[password, salt]),
        }
    }

    /// A packet as it goes, or the packets.
    fn hide(&self, packet: &[u8], message: u8) -> Vec<Vec<u8>> {
        if let Obfs::Psiphon(key) = self {
            let most = PADDED.saturating_sub(13 + packet.len()).min(255);
            let mut out = Vec::with_capacity(13 + most + packet.len());
            out.extend(random_bytes(13));
            out[12] = (usize::from(out[12]) % (most + 1)) as u8;
            out.extend(random_bytes(out[12].into()));
            out.extend_from_slice(packet);
            chacha(key, &mut out);
            return vec![out];
        }
        let one = |parts: &[&[u8]]| {
            let mut out = random_bytes(self.salt());
            let key = self.key(&out);
            parts.iter().for_each(|p| out.extend_from_slice(p));
            mask(&mut out[self.salt()..], &key);
            out
        };
        let Obfs::Gecko(_, size) = self else { return vec![one(&[packet])] };
        if packet.first().is_none_or(|b| b & 0x80 == 0) {
            return vec![one(&[packet])];
        }
        let count = Range { from: 2, to: 8 }.rand() as usize;
        let each = packet.len() / count;
        (0..count).map(|i| {
            let piece = &packet[i * each..if i + 1 < count { (i + 1) * each } else { packet.len() }];
            let base = (8 + 5 + piece.len()) as u32;
            let least = size.from.max(base);
            let pad = if least > size.to { 0 } else { Range { from: least, to: size.to }.rand() - base };
            let header = [0x80, message, (i as u8) << 4 | count as u8, (pad >> 8) as u8, pad as u8];
            one(&[&header, &random_bytes(pad as usize), piece])
        }).collect()
    }

    /// The packet in `data`, in its place; None for what is none, or a piece that waits for the others.
    fn show(&self, data: &mut Vec<u8>, pieces: &mut Pieces) -> Option<()> {
        let salt = self.salt();
        if salt == 0 {
            return Some(());
        }
        if data.len() <= salt {
            return None;
        }
        if let Obfs::Psiphon(key) = self {
            chacha(key, data);
            let start = salt + 1 + usize::from(data[salt]);
            // one with QUIC's fixed bit not set is there to mislead
            return data.get(start).is_some_and(|b| b & 0x40 != 0).then(|| drop(data.drain(..start)));
        }
        let key = self.key(&data[..salt]);
        data.drain(..salt);
        mask(data, &key);
        if matches!(self, Obfs::Gecko(..)) && data[0] & 0x80 != 0 {
            let &[_, message, at, high, low, ..] = &data[..] else { return None };
            let pad = 5 + usize::from(u16::from_be_bytes([high, low]));
            let piece = Piece { packet: message.into(), index: at >> 4, total: at & 0x0f, data: data.get(pad..)?.to_vec() };
            *data = pieces.add(piece)?;
        }
        Some(())
    }
}

/// How a server's QUIC is reached.
#[derive(Clone, Default)]
pub(crate) struct Way {
    /// in TLS's wire format
    pub alpn: Vec<u8>,
    /// the server's name goes in the hello
    pub named: bool,
    pub obfs: Obfs,
    /// the key Psiphon's server knows its clients by, in the hello's random
    pub passthrough: Option<String>,
    /// the longest packet of QUIC's own that goes, when not what the way takes
    pub longest: Option<u16>,
    /// the ports hopped over, and the seconds between two hops
    pub ports: Vec<Range>,
    pub hop: Range,
}

/// The first port of each range is as good as any.
fn port(ports: &[Range]) -> u16 {
    let all: u32 = ports.iter().map(|r| r.to - r.from + 1).sum();
    let mut at = Range { from: 0, to: all.saturating_sub(1) }.rand();
    for range in ports {
        let size = range.to - range.from + 1;
        if at < size {
            return (range.from + at) as u16;
        }
        at -= size;
    }
    0
}

impl Way {
    /// A connection to the first of the server's addresses that takes one.
    pub async fn connect(&self, outbound: &Outbound, congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>) -> io::Result<quinn::Connection> {
        let tls = outbound.tls.as_ref().ok_or_else(|| other("QUIC without TLS"))?;
        let mut failed = other("the server has no address");
        for &address in &outbound.addresses {
            let mut ssl = crate::tls::quic_ssl_as(tls, &self.alpn, self.named)?;
            if let Some(key) = &self.passthrough {
                crate::tls::set_random(&mut ssl, &crate::psiphon::passthrough(key, true));
            }
            let mut config = quinn::ClientConfig::new(crate::quic::Client::new(ssl));
            let mut transport = quinn::TransportConfig::default();
            transport.keep_alive_interval(Some(Duration::from_secs(10))).max_idle_timeout(Some(IDLE.try_into().expect("30 s")));
            transport.stream_receive_window(STREAM.into()).receive_window(CONNECTION.into()).send_window(CONNECTION.into());
            transport.max_concurrent_uni_streams(4096u32.into());
            transport.congestion_controller_factory(congestion.clone());
            if let Some(longest) = self.longest {
                let mut discovery = quinn::MtuDiscoveryConfig::default();
                discovery.upper_bound(longest);
                transport.mtu_discovery_config(Some(discovery));
            }
            config.transport_config(Arc::new(transport));
            let made = async {
                let socket = self.socket(outbound, address).await?;
                let endpoint = quinn::Endpoint::new_with_abstract_socket(Default::default(), None, socket, Arc::new(quinn::TokioRuntime))?;
                // quinn wants a name; the hello's is the SSL's own
                endpoint.connect_with(config, address, "proxy").map_err(other)?.await.map_err(other)
            };
            match tokio::time::timeout(HANDSHAKE, made).await {
                Ok(Ok(made)) => return Ok(made),
                Ok(Err(e)) => failed = other(format!("QUIC: {e}")),
                Err(_) => failed = io::Error::new(io::ErrorKind::TimedOut, "the server did not answer"),
            }
        }
        Err(failed)
    }

    async fn socket(&self, outbound: &Outbound, address: SocketAddr) -> io::Result<Arc<Socket>> {
        let now = self.open(outbound, address).await?;
        let socket = Arc::new(Socket { peer: address, obfs: self.obfs.clone(), state: Mutex::new(State { now, before: None, pieces: Pieces::default(), shown: VecDeque::new(), waker: None, message: 0 }) });
        if !self.ports.is_empty() {
            let (weak, way, outbound) = (Arc::downgrade(&socket), self.clone(), outbound.clone());
            tokio::spawn(async move {
                loop {
                    crate::warp_link::rest(Duration::from_secs(way.hop.rand().into())).await;
                    if weak.strong_count() == 0 {
                        return;
                    }
                    let Ok(next) = way.open(&outbound, address).await else { continue };
                    let Some(socket) = weak.upgrade() else { return };
                    let mut state = socket.state.lock().unwrap();
                    state.before = Some(std::mem::replace(&mut state.now, next));
                    // what waits for packets has the new socket to wait on
                    if let Some(waker) = state.waker.take() {
                        waker.wake();
                    }
                }
            });
        }
        Ok(socket)
    }

    /// A socket to one of the server's ports, the noise sent on it first.
    async fn open(&self, outbound: &Outbound, mut address: SocketAddr) -> io::Result<Arc<Port>> {
        if !self.ports.is_empty() {
            address.set_port(port(&self.ports));
        }
        let (socket, to) = outbound.datagrams(address)?;
        let batch = UdpSocketState::new((&socket).into())?;
        crate::warp_link::roomy(&socket);
        for (packet, wait) in outbound.udp_noise.iter().flat_map(|n| n.build()) {
            let _ = socket.send_to(&packet, to).await;
            if wait > 0 {
                tokio::time::sleep(Duration::from_millis(wait.into())).await;
            }
        }
        Ok(Arc::new(Port { socket, batch, to }))
    }
}

/// A socket to one port of the server's, its packets several a system call (UDP GSO and GRO).
struct Port {
    socket: UdpSocket,
    batch: UdpSocketState,
    to: SocketAddr,
}

struct State {
    now: Arc<Port>,
    /// the one hopped from: packets are still on their way to it
    before: Option<Arc<Port>>,
    pieces: Pieces,
    /// packets no longer hidden, not taken yet
    shown: VecDeque<Vec<u8>>,
    waker: Option<Waker>,
    message: u8,
}

/// The socket quinn has: always to one address, wherever the packets go.
struct Socket {
    peer: SocketAddr,
    obfs: Obfs,
    state: Mutex<State>,
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a proxy's QUIC socket")
    }
}

#[derive(Debug)]
struct Poller(Arc<Socket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let port = self.0.state.lock().unwrap().now.clone();
        port.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        let port = state.now.clone();
        // a packet too long for the way, a network that is changing: lost ones, which quinn sends again
        let send = |contents: &[u8], segment_size: Option<usize>| {
            let transmit = Transmit { destination: port.to, ecn: None, contents, segment_size, src_ip: None };
            port.socket.try_io(Interest::WRITABLE, || port.batch.send((&port.socket).into(), &transmit))
        };
        if let Obfs::None = self.obfs {
            return send(transmit.contents, transmit.segment_size);
        }
        let mut hidden = vec![];
        for packet in transmit.contents.chunks(transmit.segment_size.unwrap_or(usize::MAX)) {
            state.message = state.message.wrapping_add(1);
            hidden.extend(self.obfs.hide(packet, state.message));
        }
        let Some((last, others)) = hidden.split_last() else { return Ok(()) };
        let size = others.first().map_or(0, Vec::len);
        if size >= last.len() && others.iter().all(|p| p.len() == size) {
            return send(&hidden.concat(), Some(size));
        }
        hidden.iter().try_for_each(|p| send(p, None))
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        let mut errors = 0;
        for port in [Some(state.now.clone()), state.before.clone()].into_iter().flatten() {
            while state.shown.is_empty() {
                match port.socket.poll_recv_ready(cx) {
                    Poll::Pending => break,
                    Poll::Ready(ready) => ready?,
                }
                match port.socket.try_io(Interest::READABLE, || port.batch.recv((&port.socket).into(), bufs, meta)) {
                    Ok(count) if matches!(self.obfs, Obfs::None) => {
                        for meta in &mut meta[..count] {
                            (meta.addr, meta.ecn, meta.dst_ip) = (self.peer, None, None);
                        }
                        return Poll::Ready(Ok(count));
                    }
                    Ok(count) => {
                        for (buf, meta) in bufs.iter().zip(&*meta).take(count) {
                            for packet in buf[..meta.len].chunks(meta.stride.max(1)) {
                                let mut packet = packet.to_vec();
                                if self.obfs.show(&mut packet, &mut state.pieces).is_some() {
                                    state.shown.push_back(packet);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    // the port was closed, for a while
                    Err(_) if errors < 64 => errors += 1,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
        let mut count = 0;
        while count < bufs.len().min(meta.len()) && let Some(packet) = state.shown.pop_front() {
            if packet.len() > bufs[count].len() {
                continue;
            }
            bufs[count][..packet.len()].copy_from_slice(&packet);
            meta[count] = RecvMeta { addr: self.peer, len: packet.len(), stride: packet.len(), ecn: None, dst_ip: None };
            count += 1;
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.state.lock().unwrap().now.socket.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.lock().unwrap().now.batch.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.lock().unwrap().now.batch.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.lock().unwrap().now.batch.gro_segments()
    }
}

/// A connection, its streams' and flows'.
pub(crate) struct Session {
    pub conn: quinn::Connection,
    flows: Mutex<HashMap<u32, mpsc::Sender<Piece>>>,
    next: AtomicU32,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl Session {
    /// `read`: whose session a datagram is of, and what of it.
    pub fn new(conn: quinn::Connection, read: fn(&[u8]) -> Option<(u32, Piece)>) -> Arc<Session> {
        let session = Arc::new(Session { conn: conn.clone(), flows: Mutex::default(), next: AtomicU32::new(0) });
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            while let Ok(datagram) = tokio::select! { d = conn.read_datagram() => d, _ = woke(IDLE - Duration::from_secs(5)) => Err(quinn::ConnectionError::TimedOut) } {
                let Some(session) = weak.upgrade() else { return };
                if let Some((id, piece)) = read(&datagram) {
                    session.take(id, piece);
                }
            }
            // the server dropped it long ago, or it is over: the flows end with it
            conn.close(0u32.into(), b"");
            if let Some(session) = weak.upgrade() {
                session.flows.lock().unwrap().clear();
            }
        });
        session
    }

    /// A piece of a datagram for the flow `id`; one whose taker is behind is lost.
    pub fn take(&self, id: u32, piece: Piece) {
        if let Some(flow) = self.flows.lock().unwrap().get(&id) {
            let _ = flow.try_send(piece);
        }
    }

    /// A stream of the connection's, which goes on for as long as it does.
    pub async fn stream(self: &Arc<Self>) -> io::Result<Stream> {
        let (send, receive) = self.conn.open_bi().await.map_err(other)?;
        Ok(Stream { send, receive, _session: self.clone() })
    }

    /// A flow with the number `id`, or the next one: `write` makes a message of a piece (its packet's number, its place,
    /// how many there are).
    pub fn flow(self: &Arc<Self>, id: Option<u32>, write: impl Fn(u32, u16, u8, u8, &[u8]) -> Vec<u8> + Send + 'static) -> QuicFlow {
        let id = id.unwrap_or_else(|| self.next.fetch_add(1, Ordering::Relaxed));
        let (flow, pieces) = mpsc::channel(256);
        self.flows.lock().unwrap().insert(id, flow);
        QuicFlow { session: self.clone(), id, packet: 0, pieces, whole: Pieces::default(), write: Box::new(write), on_streams: false, over: None }
    }
}

/// Once the device wakes from a sleep longer than `most`.
pub(crate) async fn woke(most: Duration) {
    let mut seen = crate::warp_link::boottime();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = crate::warp_link::boottime();
        if now.saturating_sub(std::mem::replace(&mut seen, now)) > most {
            return;
        }
    }
}

/// The connection there is, or a new one when it is over.
#[derive(Default)]
pub(crate) struct Shared(tokio::sync::Mutex<Option<Arc<Session>>>);

impl Shared {
    pub async fn get(&self, make: impl Future<Output = io::Result<Arc<Session>>>) -> io::Result<Arc<Session>> {
        let mut kept = self.0.lock().await;
        if let Some(session) = kept.as_ref().filter(|s| s.conn.close_reason().is_none()) {
            return Ok(session.clone());
        }
        let made = make.await?;
        *kept = Some(made.clone());
        Ok(made)
    }
}

pub(crate) struct Stream {
    send: quinn::SendStream,
    receive: quinn::RecvStream,
    _session: Arc<Session>,
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().receive), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().send), cx)
    }
}

/// A UDP flow in the connection's datagrams, or each of its datagrams on a stream of its own.
pub(crate) struct QuicFlow {
    session: Arc<Session>,
    id: u32,
    packet: u16,
    pieces: mpsc::Receiver<Piece>,
    whole: Pieces,
    write: Box<dyn Fn(u32, u16, u8, u8, &[u8]) -> Vec<u8> + Send>,
    pub on_streams: bool,
    /// at the flow's end, with its number
    pub over: Option<Box<dyn FnOnce(&Weak<Session>, u32) + Send>>,
}

impl Drop for QuicFlow {
    fn drop(&mut self) {
        self.session.flows.lock().unwrap().remove(&self.id);
        if let Some(over) = self.over.take() {
            over(&Arc::downgrade(&self.session), self.id);
        }
    }
}

impl Flow for QuicFlow {
    fn poll_send(&mut self, _: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<()>> {
        self.packet = self.packet.wrapping_add(1);
        let message = |index, total, data: &[u8]| bytes::Bytes::from((self.write)(self.id, self.packet, index, total, data));
        if self.on_streams {
            let (conn, message) = (self.session.conn.clone(), message(0, 1, datagram));
            tokio::spawn(async move {
                if let Ok(mut stream) = conn.open_uni().await {
                    let _ = stream.write_all(&message).await;
                    let _ = stream.finish();
                }
            });
            return Poll::Ready(Ok(()));
        }
        let most = self.session.conn.max_datagram_size().ok_or_else(|| other("the server takes no UDP"))?;
        let room = most.saturating_sub(message(0, 1, &[]).len()).max(1);
        let total = datagram.len().div_ceil(room).max(1);
        // one of more pieces than there are numbers is lost
        for (i, data) in datagram.chunks(room).enumerate().take_while(|_| total <= 255) {
            match self.session.conn.send_datagram(message(i as u8, total as u8, data)) {
                Err(quinn::SendDatagramError::ConnectionLost(e)) => return Poll::Ready(Err(other(e))),
                _ => {}
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            let Some(piece) = ready!(self.pieces.poll_recv(cx)) else { return Poll::Ready(Ok(None)) };
            if let Some(datagram) = self.whole.add(piece) {
                return Poll::Ready(Ok(Some(datagram)));
            }
        }
    }
}

/// Bytes a protocol's parser takes from the front of a message.
pub(crate) struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (front, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(front)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn varint(&mut self) -> Option<u64> {
        let (v, n) = crate::h3::read_varint(self.0)?;
        self.take(n)?;
        Some(v)
    }
    pub fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.varint()?;
        self.take(usize::try_from(n).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_hidden_and_shown() {
        let long: Vec<u8> = (0..1200u32).map(|i| i as u8 | 0xc0).collect();
        for (obfs, count) in [(Obfs::Xplus(b"p".into()), 1..=1), (Obfs::Psiphon([7; 32]), 1..=1), (Obfs::Salamander(b"p".into()), 1..=1), (Obfs::Gecko(b"p".into(), Range { from: 512, to: 1200 }), 2..=8)] {
            for packet in [&long[..], &[0x40, 1, 2, 3]] {
                let hidden = obfs.hide(packet, 7);
                assert!(count.contains(&hidden.len()) || packet.len() == 4 && hidden.len() == 1);
                let mut pieces = Pieces::default();
                let shown: Vec<_> = hidden.into_iter().rev().filter_map(|mut p| obfs.show(&mut p, &mut pieces).map(|_| p)).collect();
                assert_eq!(shown, [packet]);
            }
            assert!(obfs.show(&mut vec![1; 3], &mut Pieces::default()).is_none(), "noise");
        }
    }

    /// sing-quic's own bytes: BLAKE2b-256("p" "saltsalt")
    #[test]
    fn salamanders_key() {
        let key = Obfs::Salamander(b"p".into()).key(b"saltsalt");
        assert_eq!(key, blake2b(&[b"psaltsalt"]));
        // python3: hashlib.blake2b(b"abc", digest_size=32)
        assert_eq!(blake2b(&[b"abc"])[..4], [0xbd, 0xdd, 0x81, 0x3c]);
    }

    #[test]
    fn ports_of_every_range() {
        let ports = [Range { from: 10, to: 11 }, Range { from: 20, to: 20 }];
        let seen: std::collections::HashSet<u16> = (0..200).map(|_| port(&ports)).collect();
        assert_eq!(seen, [10, 11, 20].into());
    }
}
