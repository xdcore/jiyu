//! Slipstream: a QUIC connection whose packets are the names of DNS questions, and its server's the TXT records of their
//! answers; a stream for each of the app's. QUIC is quinn's state machine, changed for packets this small
//! (vendor/quinn-proto, "Jiyu:"), the resolvers crate::dnstt::ways'. To the server all packets come from one place, so
//! any resolver may carry any of them. It answers at once, with nothing if it has nothing: it is asked again and again.

use crate::dnstt::ways::Ways;
use crate::dnstt::{Config, STUCK};
use crate::noise::random_bytes;
use bytes::BytesMut;
use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, ConnectionId, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, RandomConnectionIdGenerator, ReadError, RttEstimator, StreamEvent, StreamId, TransportConfig, VarInt};
use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Semaphore, mpsc};

/// What every client and server of it says in the handshake
const ALPN: &[u8] = b"\x0fpicoquic_sample";
const NAME: &str = "test.example.com";
/// The least an Initial of a client may be, to its server
pub(crate) const LEAST: usize = 129;
const HANDSHAKE: Duration = Duration::from_secs(30);
const QUESTIONS: f32 = 512.0;
/// The least share of answers that is to have data in it
const FULL: f32 = 0.4;
/// Bytes of a stream sent and not acknowledged, and what of the server's its app may leave unread
const AHEAD: usize = 1 << 17;
const UNREAD: usize = 2 << 20;
/// The server started over: it answers, for so long, with nothing that is ours
const FORGOTTEN: Duration = Duration::from_secs(4);

/// No window of QUIC's own: a question goes when a resolver has room for it (crate::dnstt::ways).
#[derive(Clone)]
struct Open;
impl ControllerFactory for Open {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(Open)
    }
}
impl Controller for Open {
    fn on_ack(&mut self, _: Instant, _: Instant, _: u64, _: bool, _: &RttEstimator) {}
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        1 << 40
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Open)
    }
    fn initial_window(&self) -> u64 {
        1 << 40
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct Link {
    /// what comes, to its writer; None once there is no more
    incoming: Option<mpsc::UnboundedSender<bytes::Bytes>>,
    unread: Arc<AtomicUsize>,
    /// what QUIC has no room for yet, and the app's leave to send more
    left: VecDeque<u8>,
    window: Arc<Semaphore>,
    /// the app is gone
    ends: bool,
}

struct Tunnel {
    config: Arc<Config>,
    ways: Ways,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
    links: HashMap<StreamId, Link>,
    connected: bool,
    lost: Option<String>,
    /// the last packet sent
    last: Vec<u8>,
    /// questions to keep out for what comes, and the share of the last answers that had data
    want: f32,
    full: f32,
    asked: Instant,
    active: Instant,
    /// when the server last said something that is ours, and when it answered at all since
    heard: Instant,
    strange: Option<Instant>,
}

/// Where all of QUIC's packets come from and go to, as it sees it.
fn server() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))
}

/// A TLS 1.3 handshake of few bytes: each question carries a hundred. The server's certificate is nobody's, and no
/// link says what it is: what is inside (SSH, HTTPS) has to be safe by itself.
fn tls() -> Result<btls::ssl::Ssl, btls::error::ErrorStack> {
    use btls::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    let mut b = SslConnector::bare_builder(SslMethod::tls())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_curves_list("X25519:P-256")?;
    b.set_alpn_protos(ALPN)?;
    b.set_verify(SslVerifyMode::NONE);
    let mut one = b.build().configure()?;
    one.set_verify_hostname(false);
    one.into_ssl(NAME)
}

impl Tunnel {
    fn new(config: Arc<Config>, ways: Ways) -> Result<Tunnel, String> {
        let mut transport = TransportConfig::default();
        transport
            .small_packets(config.mtu as u16)
            .congestion_controller_factory(Arc::new(Open))
            .max_idle_timeout(None)
            // resolvers are of unlike speeds: one that is late is not lost
            .packet_threshold(10_000)
            .time_threshold(2.0)
            .initial_rtt(Duration::from_millis(300))
            .send_window(4 << 20)
            .stream_receive_window(VarInt::from_u32(4 << 20))
            .receive_window(VarInt::from_u32(16 << 20))
            .datagram_receive_buffer_size(None)
            .enable_segmentation_offload(false);
        let mut client = ClientConfig::new(crate::quic::Client::new(tls().map_err(|e| e.to_string())?));
        client.transport_config(Arc::new(transport)).initial_dst_cid_provider(Arc::new(|| ConnectionId::new(&random_bytes(8))));
        let mut ours = EndpointConfig::default();
        // no ID of ours before what comes: there is one connection here
        ours.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        let mut endpoint = Endpoint::new(Arc::new(ours), None, false, None);
        let now = Instant::now();
        let (handle, quic) = endpoint.connect(now, client, server(), NAME).map_err(|e| e.to_string())?;
        Ok(Tunnel { config, ways, endpoint, handle, quic, links: HashMap::new(), connected: false, lost: None, last: Vec::new(), want: 1.0, full: 1.0, asked: now, active: now, heard: now, strange: None })
    }

    /// The app's bytes for the server; none: it is gone.
    fn push(&mut self, id: StreamId, data: Vec<u8>) {
        let Some(link) = self.links.get_mut(&id) else { return };
        link.ends |= data.is_empty();
        link.left.extend(data);
        self.active = Instant::now();
        self.write(id);
    }

    fn write(&mut self, id: StreamId) {
        let Some(link) = self.links.get_mut(&id) else { return };
        while !link.left.is_empty() {
            match self.quic.send_stream(id).write(link.left.as_slices().0) {
                Ok(n) => {
                    link.left.drain(..n);
                    link.window.add_permits(n);
                }
                Err(quinn_proto::WriteError::Blocked) => return,
                // the server reads no more: nor is the app to write
                Err(_) => {
                    link.left.clear();
                    link.window.close();
                }
            }
        }
        if link.ends {
            let _ = self.quic.send_stream(id).finish();
            let _ = self.quic.recv_stream(id).stop(VarInt::from_u32(0));
            self.links.remove(&id);
        }
    }

    fn read(&mut self, id: StreamId) {
        let Some(link) = self.links.get_mut(&id) else { return };
        let Some(incoming) = &link.incoming else { return };
        let mut stream = self.quic.recv_stream(id);
        let Ok(mut chunks) = stream.read(true) else { return };
        let mut over = false;
        // an app that does not read has the server wait: QUIC gives it no more to send
        while link.unread.load(Ordering::Relaxed) < UNREAD {
            match chunks.next(1 << 16) {
                Ok(Some(chunk)) => {
                    link.unread.fetch_add(chunk.bytes.len(), Ordering::Relaxed);
                    let _ = incoming.send(chunk.bytes);
                }
                Err(ReadError::Blocked) => break,
                Ok(None) | Err(ReadError::Reset(_)) => {
                    over = true;
                    break;
                }
            }
        }
        let _ = chunks.finalize();
        if over {
            link.incoming = None;
        }
    }

    fn open(&mut self, id: StreamId, pipe: DuplexStream, data: &mpsc::Sender<(StreamId, Vec<u8>)>, read: &mpsc::UnboundedSender<StreamId>) {
        let (mut from, mut to) = tokio::io::split(pipe);
        let (incoming, mut came) = mpsc::unbounded_channel::<bytes::Bytes>();
        let (window, unread) = (Arc::new(Semaphore::new(AHEAD)), Arc::new(AtomicUsize::new(0)));
        self.links.insert(id, Link { incoming: Some(incoming), unread: unread.clone(), left: VecDeque::new(), window: window.clone(), ends: false });
        self.active = Instant::now();
        let data = data.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                let n = from.read(&mut buf).await.unwrap_or(0);
                if let Ok(leave) = window.acquire_many(n as u32).await {
                    leave.forget();
                } else if n > 0 {
                    // the server takes no more; the app's end is still to be told
                    continue;
                }
                if data.send((id, buf[..n].to_vec())).await.is_err() || n == 0 {
                    return;
                }
            }
        });
        let read = read.clone();
        tokio::spawn(async move {
            while let Some(bytes) = came.recv().await {
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
                let before = unread.fetch_sub(bytes.len(), Ordering::Relaxed);
                if before >= UNREAD {
                    let _ = read.send(id);
                }
            }
            let _ = to.shutdown().await;
        });
    }

    /// What an answer brings.
    fn take(&mut self, way: usize, message: &[u8]) {
        if !self.ways.known(way, message) {
            return;
        }
        let Some(mut packets) = self.config.wire.answer(message) else { return };
        self.ways.answered(message);
        let now = Instant::now();
        let heard = |s: &quinn_proto::ConnectionStats| (s.frame_rx.acks + s.frame_rx.crypto + s.frame_rx.stream + s.frame_rx.ping, s.frame_rx.crypto + s.frame_rx.stream);
        let before = heard(&self.quic.stats());
        if let Some(packet) = packets.pop() {
            let mut said = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = self.endpoint.handle(now, server(), None, None, BytesMut::from(&packet[..]), &mut said) {
                self.quic.handle_event(event);
            }
        }
        self.events();
        let after = heard(&self.quic.stats());
        if after.0 > before.0 {
            (self.heard, self.strange) = (now, None);
        } else {
            self.strange.get_or_insert(now);
        }
        let some = after.1 > before.1;
        // an empty one now and then is the price of never keeping the server waiting
        self.full += (if some { 1.0 } else { 0.0 } - self.full) / 16.0;
        let step = if self.full >= FULL || some && self.want < 32.0 { 1.0 } else { -1.0 };
        let most = if self.connected && self.links.is_empty() { 1.0 } else { QUESTIONS };
        self.want = (self.want + step).clamp(if some { 1.0 } else { 0.0 }, most);
        if some {
            self.active = now;
        }
    }

    /// What QUIC has to say after something was done to it.
    fn events(&mut self) {
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Connected => self.connected = true,
                Event::ConnectionLost { reason } => self.lost = Some(reason.to_string()),
                Event::Stream(StreamEvent::Readable { id }) => self.read(id),
                Event::Stream(StreamEvent::Writable { id } | StreamEvent::Stopped { id, .. }) => self.write(id),
                _ => {}
            }
        }
    }

    /// The questions that are to go now.
    fn send(&mut self) {
        let now = Instant::now();
        let mut packet = Vec::with_capacity(256);
        while self.ways.room() {
            packet.clear();
            if self.quic.poll_transmit(now, 1, &mut packet).is_none() {
                // the server's side of the handshake takes some answers
                let want = if self.connected { self.want } else { 4.0 };
                if (self.ways.out() as f32) >= want && now - self.asked < self.rest() {
                    break;
                }
                // it is acknowledged: each answer has something, and a server that forgot us shows
                self.quic.ping();
                if self.quic.poll_transmit(now, 1, &mut packet).is_none() {
                    break;
                }
            }
            self.ways.ask(|id| self.config.wire.question(id, &[], &packet, false));
            self.asked = now;
            self.last.clone_from(&packet);
        }
        // a silent resolver is asked with what the server has already: only whether it answers counts
        self.ways.probe(|id| self.config.wire.question(id, &[], &self.last, false));
        self.events();
    }

    /// How long after a question the next is asked, with nothing to say: the server has no other way to say anything.
    fn rest(&self) -> Duration {
        Duration::from_millis(match self.active.elapsed().as_secs() {
            _ if !self.connected => 1000,
            _ if self.links.is_empty() => 5000,
            0..6 => 100,
            6..20 => 500,
            _ => 3000,
        })
    }

    fn wait(&mut self) -> Duration {
        let now = Instant::now();
        let next = (self.asked + self.rest()).min(self.quic.poll_timeout().unwrap_or(now + STUCK));
        next.saturating_duration_since(now).clamp(Duration::from_millis(if self.ways.room() { 1 } else { 10 }), Duration::from_millis(500))
    }
}

/// The tunnel, to its end; `over` then says why.
pub(crate) async fn run(config: Arc<Config>, ways: Ways, mut opens: mpsc::Receiver<DuplexStream>, mut answers: mpsc::Receiver<(usize, Vec<u8>)>, over: Arc<OnceLock<String>>) {
    let start = Instant::now();
    let mut t = match Tunnel::new(config, ways) {
        Ok(t) => t,
        Err(e) => return drop(over.set(format!("Slipstream: {e}"))),
    };
    let (data, mut up) = mpsc::channel::<(StreamId, Vec<u8>)>(8);
    let (read, mut wants) = mpsc::unbounded_channel::<StreamId>();
    let mut wanted = true;
    // the next stream, when the server lets one more be: it knows nothing of it before its first bytes
    let mut free = None;
    let why = loop {
        t.send();
        if free.is_none() && t.connected {
            free = t.quic.streams().open(Dir::Bi);
        }
        tokio::select! {
            Some((way, message)) = answers.recv() => {
                t.take(way, &message);
                // all that is there, before the next questions
                while let Ok((way, message)) = answers.try_recv() {
                    t.take(way, &message);
                }
            }
            pipe = opens.recv(), if free.is_some() && wanted => match pipe {
                Some(pipe) => t.open(free.take().expect("one"), pipe, &data, &read),
                None => wanted = false,
            },
            Some((id, bytes)) = up.recv() => t.push(id, bytes),
            Some(id) = wants.recv() => t.read(id),
            _ = tokio::time::sleep(t.wait()) => {}
        }
        let now = Instant::now();
        if t.quic.poll_timeout().is_some_and(|at| at <= now) {
            t.quic.handle_timeout(now);
        }
        t.events();
        t.ways.check();
        #[cfg(test)]
        if std::env::var("TRACE").is_ok() && start.elapsed().as_millis() % 500 < 3 {
            eprintln!("slipstream {:.1}s want {:.0} full {:.2} out {} links {} rtt {:?} {}", start.elapsed().as_secs_f32(), t.want, t.full, t.ways.out(), t.links.len(), t.quic.rtt(), t.ways.state());
        }
        if let Some(why) = t.lost.take() {
            break format!("Slipstream: {why}");
        }
        if !t.connected && start.elapsed() > HANDSHAKE {
            break if t.strange.is_some() { "Slipstream: the server answers, but does not take us" } else { "Slipstream: no answer from the server through these resolvers" }.into();
        }
        if t.connected && t.strange.is_some_and(|since| since.elapsed() > FORGOTTEN) {
            break "Slipstream: the server started over".into();
        }
        if t.connected && t.heard.elapsed() > STUCK {
            break "Slipstream: the server stopped answering".into();
        }
        if !wanted && t.links.is_empty() {
            // told, so that it does not keep our place
            t.quic.close(now, VarInt::from_u32(0), Default::default());
            t.send();
            break String::new();
        }
    };
    // before the pipes close: their ends say why
    let _ = over.set(why);
}
