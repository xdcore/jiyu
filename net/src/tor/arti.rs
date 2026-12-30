//! The Tor Project's own circuits, guards and directory (Arti's parts, put together as its client does), whose connections are
//! all Jiyu's, by a bridge's way (`super::bridges`): to Arti every way in is a bridge, Tor's own relays too, as only so is it told
//! which of them answer here. One it picks itself may be blocked, and it would wait 40 s for it.

use super::bridges::Line;
use crate::front::Net;
use crate::v2ray::{Batched, Stream};
use async_trait::async_trait;
use futures_util::{AsyncWriteExt, StreamExt, stream::FuturesUnordered};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};
use tor_chanmgr::factory::{AbstractPtError, AbstractPtMgr, BootstrapReporter, ChannelFactory};
use tor_chanmgr::{ChanMgr, ChanMgrConfig};
use tor_circmgr::{CircMgr, CircMgrConfig, CircuitTiming, PathConfig, PreemptiveCircuitConfig, isolation::StreamIsolation};
use tor_dircommon::{config::NetworkConfig, fallback::FallbackList};
use tor_dirmgr::{DirMgr, DirMgrConfig, DirMgrStore, DirProvider, bridgedesc};
use tor_memquota::ArcMemoryQuotaTrackerExt;
use tor_geoip::HasCountryCode;
use tor_guardmgr::{GuardMgr, GuardMgrConfig, GuardUsage, VanguardConfig, bridge::{BridgeConfig, BridgeDescProvider}};
use tor_linkspec::{ChannelMethod, HasChanMethod, HasRelayIds, OwnedChanTarget, PtTransportName, RelayId};
use tor_netdir::{NetDirProvider, Timeliness, UpcastArcNetDirProvider, WeightRole, params::NetParameters};
use tor_persist::{FsStateMgr, StateMgr};
use tor_proto::memquota::{ChannelAccount, SpecificAccount, ToplevelAccount};
use tor_cell::relaycell::msg::EndReason;
use tor_proto::{channel::Channel, client::stream::{DataStream, StreamParameters}, peer::PeerAddr};
use tor_rtcompat::tls::{TlsAcceptorSettings, TlsConnector};
use tor_rtcompat::unimpl::{FakeListener, FakeStream};
use tor_rtcompat::{Blocking, CertifiedConn, CoarseTimeProvider, CompoundRuntime, JoinSet, JoinSetProvider, NetStreamProvider, RealCoarseTimeProvider, SleepProvider, StreamOps, TcpConnectOptions, TcpListenOptions, TlsProvider, UdpProvider, UnixConnectOptions, UnixListenOptions};

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
/// An error with all that is behind it.
pub(super) fn whole(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut at = e.source();
    while let Some(e) = at {
        let more = e.to_string();
        if !text.contains(&more) {
            text = format!("{text}: {more}");
        }
        at = e.source();
    }
    text
}

/// Tokio's time.
#[derive(Clone)]
pub(super) struct Clock(RealCoarseTimeProvider);

impl SleepProvider for Clock {
    type SleepFuture = Pin<Box<tokio::time::Sleep>>;
    fn sleep(&self, duration: Duration) -> Self::SleepFuture {
        Box::pin(tokio::time::sleep(duration))
    }
}

impl CoarseTimeProvider for Clock {
    fn now_coarse(&self) -> tor_rtcompat::CoarseInstant {
        self.0.now_coarse()
    }
}

/// Tokio's tasks and threads. The tasks are there till `end`: one that is in the middle of a download would only find out half a
/// minute later that nobody waits for it, and hold the folder till then.
#[derive(Clone)]
pub(super) struct Tasks(tokio::runtime::Handle, Arc<Mutex<Option<tokio::task::JoinSet<()>>>>);

impl Tasks {
    fn new() -> Tasks {
        Tasks(tokio::runtime::Handle::current(), Arc::new(Mutex::new(Some(Default::default()))))
    }
    fn end(&self) {
        self.1.lock().unwrap().take();
    }
}
impl futures_util::task::Spawn for Tasks {
    fn spawn_obj(&self, task: futures_util::task::FutureObj<'static, ()>) -> Result<(), futures_util::task::SpawnError> {
        let mut all = self.1.lock().unwrap();
        let all = all.as_mut().ok_or_else(futures_util::task::SpawnError::shutdown)?;
        while all.try_join_next().is_some() {}
        all.spawn_on(task, &self.0);
        Ok(())
    }
}
impl Blocking for Tasks {
    type ThreadHandle<T: Send + 'static> = Pin<Box<dyn Future<Output = T> + Send>>;
    fn spawn_blocking<F: FnOnce() -> T + Send + 'static, T: Send + 'static>(&self, work: F) -> Self::ThreadHandle<T> {
        let thread = self.0.spawn_blocking(work);
        Box::pin(async { thread.await.expect("a thread of Tor's") })
    }
    fn reenter_block_on<F: Future>(&self, future: F) -> F::Output where F::Output: Send + 'static {
        self.0.block_on(future)
    }
}
pub(super) struct Set<T>(tokio::task::JoinSet<T>);
#[async_trait]
impl<T: Send + 'static> JoinSet<T> for Set<T> where Set<T>: Sync {
    fn spawn<F: Future<Output = T> + Send + 'static>(&mut self, task: F) -> Result<(), futures_util::task::SpawnError> {
        self.0.spawn(task);
        Ok(())
    }
    async fn join_next(&mut self) -> Option<Result<T, Box<dyn std::any::Any + Send>>> {
        Some(self.0.join_next().await?.map_err(|e| e.into_panic()))
    }
}
impl JoinSetProvider for Tasks {
    type JoinSet<T: Send + Sync + 'static> = Set<T>;
    fn new_join_set<T: Send + Sync + 'static>(&self) -> Set<T> {
        Set(tokio::task::JoinSet::new())
    }
}

/// After so long with nothing, though something went, a stream is dead: both ends pad an idle one every 10 s
const SILENCE: Duration = Duration::from_secs(30);
const PADDED: Duration = Duration::from_secs(12);

/// How the streams to relays and bridges are doing, all together.
pub(super) struct Pulse {
    began: tokio::time::Instant,
    /// how many there are, and when something came last, in ms since `began`
    open: AtomicUsize,
    last: AtomicU64,
    /// changes once they are all to end
    over: tokio::sync::watch::Sender<()>,
    /// told when a bridge, or a circuit, was not to be had, or does not answer
    trouble: tokio::sync::Notify,
}

impl Pulse {
    fn new() -> Arc<Pulse> {
        Arc::new(Pulse { began: tokio::time::Instant::now(), open: AtomicUsize::new(0), last: AtomicU64::new(0), over: Default::default(), trouble: Default::default() })
    }

    /// Ends every stream there is.
    pub fn end(&self) {
        self.over.send_replace(());
    }

    /// Once something was not to be had, and no stream says anything either, then or in the minute after: where only what goes is
    /// lost, a little may still come.
    pub async fn lost(&self) {
        loop {
            self.trouble.notified().await;
            let mut until = tokio::time::Instant::now() + 2 * SILENCE;
            while tokio::time::Instant::now() < until {
                let quiet = self.began.elapsed().saturating_sub(Duration::from_millis(self.last.load(Relaxed)));
                if self.open.load(Relaxed) == 0 || quiet >= PADDED {
                    return;
                }
                tokio::select! {
                    () = self.trouble.notified() => until = tokio::time::Instant::now() + 2 * SILENCE,
                    () = tokio::time::sleep(PADDED - quiet) => {}
                }
            }
        }
    }
}

/// A stream to a relay or a bridge, which ends by itself once it is dead.
struct Alive {
    io: Stream,
    pulse: Arc<Pulse>,
    over: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// whether something went that nothing came after, and until when it may
    waits: bool,
    until: Pin<Box<tokio::time::Sleep>>,
}

impl Alive {
    fn new(io: Stream, pulse: &Arc<Pulse>) -> Alive {
        pulse.open.fetch_add(1, Relaxed);
        let mut over = pulse.over.subscribe();
        Alive { io, pulse: pulse.clone(), over: Box::pin(async move { drop(over.changed().await) }), waits: false, until: Box::pin(tokio::time::sleep(SILENCE)) }
    }
}
impl Drop for Alive {
    fn drop(&mut self) {
        self.pulse.open.fetch_sub(1, Relaxed);
    }
}
impl AsyncRead for Alive {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "another network")));
        }
        let came = Pin::new(&mut this.io).poll_read(cx, buf);
        if came.is_ready() {
            this.waits = false;
            this.pulse.last.store(this.pulse.began.elapsed().as_millis() as u64, Relaxed);
        } else if this.waits && this.until.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "nothing comes any more")));
        }
        came
    }
}
impl AsyncWrite for Alive {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let went = Pin::new(&mut self.io).poll_write(cx, data);
        if matches!(went, Poll::Ready(Ok(1..))) && !self.waits {
            self.waits = true;
            self.until.as_mut().reset(tokio::time::Instant::now() + SILENCE);
        }
        went
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Arti dials nobody by itself, and nothing listens here.
#[derive(Clone)]
pub(super) struct Nowhere;
#[cfg(unix)]
type Local = std::os::unix::net::SocketAddr;
#[cfg(windows)]
type Local = tor_general_addr::unix::SocketAddr;

macro_rules! nowhere {
    ($address:ty, $connect:ty, $listen:ty) => {
        #[async_trait]
        impl NetStreamProvider<$address> for Nowhere {
            type Stream = FakeStream;
            type Listener = FakeListener<$address>;
            type ConnectOptions = $connect;
            type ListenOptions = $listen;
            async fn connect(&self, _: &$address, _: &$connect) -> io::Result<FakeStream> {
                Err(io::ErrorKind::Unsupported.into())
            }
            async fn listen(&self, _: &$address, _: &$listen) -> io::Result<FakeListener<$address>> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    };
}
nowhere!(SocketAddr, TcpConnectOptions, TcpListenOptions);
nowhere!(Local, UnixConnectOptions, UnixListenOptions);
#[async_trait]
impl UdpProvider for Nowhere {
    type UdpSocket = Nowhere;
    async fn bind(&self, _: &SocketAddr) -> io::Result<Nowhere> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[async_trait]
impl tor_rtcompat::UdpSocket for Nowhere {
    async fn recv(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn send(&self, _: &[u8], _: &SocketAddr) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Tor's TLS, its hello the user's; whose the certificate is Tor's own handshake says.
pub(super) struct Sealed {
    io: Compat<crate::tls::TlsStream<Whole>>,
    cert: Vec<u8>,
}

/// `Stream` with a Debug, which TLS asks for.
pub(super) struct Whole(pub Stream);
impl std::fmt::Debug for Whole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a stream")
    }
}
impl AsyncRead for Whole {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Whole {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Tor's TLS on `io`.
pub(super) async fn seal(io: Stream, name: &str, hello: &crate::tls::Hello) -> io::Result<Sealed> {
    let tls = crate::tls::connect_alpn(Whole(io), name, hello, true, None, None).await?;
    let cert = tls.ssl().peer_certificate().ok_or_else(|| other("no certificate"))?.to_der().map_err(other)?;
    Ok(Sealed { io: tls.compat(), cert })
}

impl futures_util::AsyncRead for Sealed {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl futures_util::AsyncWrite for Sealed {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}
impl StreamOps for Sealed {}
impl CertifiedConn for Sealed {
    fn export_keying_material(&self, _: usize, _: &[u8], _: Option<&[u8]>) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn peer_certificate(&self) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(Some(Cow::Borrowed(&self.cert)))
    }
    fn own_certificate(&self) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(None)
    }
}

#[async_trait]
impl TlsConnector<FakeStream> for Nowhere {
    type Conn = Sealed;
    async fn negotiate_unvalidated(&self, _: FakeStream, _: &str) -> io::Result<Sealed> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl TlsProvider<FakeStream> for Nowhere {
    type Connector = Nowhere;
    type TlsStream = Sealed;
    type Acceptor = Nowhere;
    type TlsServerStream = Sealed;
    fn tls_connector(&self) -> Nowhere {
        Nowhere
    }
    fn tls_acceptor(&self, _: TlsAcceptorSettings) -> io::Result<Nowhere> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn supports_keying_material_export(&self) -> bool {
        false
    }
}

type Runtime = CompoundRuntime<Tasks, Clock, Clock, Nowhere, Nowhere, Nowhere, Nowhere>;

/// The ways in, for Arti and for the search of one.
pub(super) struct Ways {
    net: Net,
    runtime: Runtime,
    tasks: Tasks,
    /// channels to bridges that the search has made, for Arti to take
    pub ready: Mutex<HashMap<String, Arc<Channel>>>,
    pub pulse: Arc<Pulse>,
    log: crate::chain::Log,
}

/// `Ways` as a factory of channels.
struct Carrier(Arc<Ways>);

#[async_trait]
impl AbstractPtMgr for Carrier {
    async fn factory_for_transport(&self, _: &PtTransportName) -> Result<Option<Arc<dyn ChannelFactory + Send + Sync>>, Arc<dyn AbstractPtError>> {
        Ok(Some(Arc::new(Carrier(self.0.clone()))))
    }
}

#[async_trait]
impl ChannelFactory for Carrier {
    async fn connect_via_transport(&self, target: &OwnedChanTarget, _: BootstrapReporter, memquota: ChannelAccount) -> tor_chanmgr::Result<Arc<Channel>> {
        let ways = &self.0;
        let ChannelMethod::Pluggable(way) = target.chan_method() else { unreachable!("every bridge has a way") };
        let failed = |e: io::Error| tor_chanmgr::Error::Io { action: "a bridge", peer: safelog::MaybeSensitive::sensitive(PeerAddr::from(way.clone())), source: Arc::new(e) };
        let line = Line::of(&way);
        if let Some(there) = ways.ready.lock().unwrap().remove(&line.key()).filter(|c| !c.is_closing() && c.check_match(target).is_ok()) {
            return Ok(there);
        }
        tokio::time::timeout(line.way.within(), ways.link(&line, target, memquota)).await.unwrap_or_else(|e| Err(e.into())).map_err(|e| {
            (ways.log)(3, format!("Tor: {}: {e}", line.name()));
            ways.pulse.trouble.notify_one();
            failed(e)
        })
    }
}

impl Ways {
    pub fn new(net: Net, log: crate::chain::Log) -> Arc<Ways> {
        let clock = Clock(RealCoarseTimeProvider::new());
        let tasks = Tasks::new();
        let runtime = CompoundRuntime::new(tasks.clone(), clock.clone(), clock, Nowhere, Nowhere, Nowhere, Nowhere);
        Arc::new(Ways { net, runtime, tasks, ready: Mutex::default(), pulse: Pulse::new(), log })
    }

    /// The tunnel is over: its streams, and what Arti still does.
    pub fn end(&self) {
        self.pulse.end();
        self.tasks.end();
    }

    /// Tor's own handshake with the bridge, or the relay, of this line, which must have the keys of `target`.
    async fn link(&self, line: &Line, target: &OwnedChanTarget, memquota: ChannelAccount) -> io::Result<Arc<Channel>> {
        let io = Batched::new(Alive::new(line.open(&self.net).await?, &self.pulse));
        // a name of nobody's, as Tor's own client says
        let name = format!("www.{}.com", (0..crate::sealed::between(6, 20)).map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[crate::sealed::between(0, 32) as usize])).collect::<String>());
        let tls = seal(Box::new(io), &name, self.net.hello).await.map_err(|e| io::Error::new(e.kind(), format!("Tor's TLS: {e}")))?;
        let (cert, peer) = (tls.cert.clone(), PeerAddr::from(line.arti()?));
        let failed = |e: tor_proto::Error| other(format!("Tor's handshake: {}", whole(&e)));
        let mut builder = tor_proto::ClientChannelBuilder::new();
        builder.set_declared_method(target.chan_method());
        let unverified = builder.launch(tls, self.runtime.clone(), memquota).connect(SystemTime::now).await.map_err(failed)?;
        let verified = unverified.verify(target, &cert, Some(SystemTime::now())).map_err(failed)?;
        let (channel, reactor) = verified.finish(safelog::MaybeSensitive::sensitive(peer)).await.map_err(failed)?;
        tokio::spawn(async move { drop(reactor.run().await) });
        Ok(channel)
    }

    /// A channel to the bridge or relay of this line; a line without its fingerprint learns it.
    pub async fn reach(&self, mut line: Line) -> io::Result<(Line, Arc<Channel>)> {
        let mut target = OwnedChanTarget::builder();
        for id in &line.ids {
            match id.parse().map_err(other)? {
                RelayId::Rsa(id) => target.rsa_identity(id),
                RelayId::Ed25519(id) => target.ed_identity(id),
                _ => return Err(other("a key of no known kind")),
            };
        }
        let target = target.method(ChannelMethod::Pluggable(line.arti()?)).build().map_err(other)?;
        let made = self.link(&line, &target, ChannelAccount::new_noop());
        let channel = tokio::time::timeout(line.way.within(), made).await.unwrap_or_else(|e| Err(e.into()))?;
        if line.ids.is_empty() && let Some(id) = channel.target().rsa_identity() {
            line.ids.push(id.to_string().trim_start_matches('$').to_uppercase());
        }
        Ok((line, channel))
    }
}

/// What Arti reads its settings from.
#[derive(Default)]
struct Settings {
    network: NetworkConfig,
    bridges: Vec<BridgeConfig>,
    paths: PathConfig,
    vanguards: VanguardConfig,
    timing: CircuitTiming,
    ahead: PreemptiveCircuitConfig,
}
macro_rules! part {
    ($($field:ident: $kind:ty),*) => { $(impl AsRef<$kind> for Settings { fn as_ref(&self) -> &$kind { &self.$field } })* };
}
part!(paths: PathConfig, vanguards: VanguardConfig, timing: CircuitTiming, ahead: PreemptiveCircuitConfig);
impl AsRef<[BridgeConfig]> for Settings {
    fn as_ref(&self) -> &[BridgeConfig] {
        &self.bridges
    }
}
impl AsRef<FallbackList> for Settings {
    fn as_ref(&self) -> &FallbackList {
        self.network.fallback_caches()
    }
}
impl GuardMgrConfig for Settings {
    fn bridges_enabled(&self) -> bool {
        true
    }
}
impl CircMgrConfig for Settings {}

/// A connection through the network, asked for once its first bytes are there: those of a TLS hello go with the request, a way to the
/// exit and back sooner. It is read some cells at a time: Arti's own way to Tokio clears all of a large buffer for each of them.
pub(super) struct Connection {
    state: State,
    /// who reads, to be told once it is asked for
    reader: Option<Waker>,
    /// its end, which it says once, behind what came before it
    end: Option<io::Result<()>>,
}
type Made = Pin<Box<dyn Future<Output = io::Result<DataStream>> + Send>>;
enum State {
    New(Option<Box<dyn FnOnce(Vec<u8>) -> Made + Send>>),
    Asked(Made),
    Open(DataStream),
}
const CELL: usize = 498;
/// What of the first bytes waits for the answer, to be sent again if there is none
const FIRST: usize = 16 << 10;

impl Connection {
    /// `ask` makes it, with its first bytes.
    pub fn new(ask: impl FnOnce(Vec<u8>) -> Made + Send + 'static) -> Connection {
        Connection { state: State::New(Some(Box::new(ask))), reader: None, end: None }
    }

    fn ask(&mut self, first: &[u8]) {
        if let State::New(ask) = &mut self.state {
            self.state = State::Asked(ask.take().expect("it is asked for once")(first.to_vec()));
            self.reader.take().map(Waker::wake);
        }
    }

    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut DataStream>> {
        if let State::Asked(made) = &mut self.state {
            self.state = State::Open(ready!(made.as_mut().poll(cx))?);
        }
        match &mut self.state {
            State::Open(io) => Poll::Ready(Ok(io)),
            _ => {
                self.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        while this.end.is_none() && buf.remaining() > 0 {
            let io = match this.poll_open(cx) {
                Poll::Ready(Ok(io)) => io,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let room = buf.remaining().min(CELL);
            match futures_util::AsyncRead::poll_read(Pin::new(io), cx, buf.initialize_unfilled_to(room)) {
                Poll::Ready(Ok(0)) => this.end = Some(Ok(())),
                Poll::Ready(Ok(n)) => buf.advance(n),
                Poll::Ready(Err(e)) => this.end = Some(Err(e)),
                Poll::Pending => break,
            }
        }
        match &mut this.end {
            _ if buf.filled().len() > before || buf.remaining() == 0 => Poll::Ready(Ok(())),
            Some(end) => Poll::Ready(std::mem::replace(end, Ok(()))),
            None => Poll::Pending,
        }
    }
}
impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if matches!(this.state, State::New(_)) {
            let n = data.len().min(FIRST);
            this.ask(&data[..n]);
            return Poll::Ready(Ok(n));
        }
        futures_util::AsyncWrite::poll_write(Pin::new(ready!(this.poll_open(cx))?), cx, data)
    }
    /// Of one that has nothing to say yet, the request.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.ask(&[]);
        match &mut this.state {
            State::Open(io) => futures_util::AsyncWrite::poll_flush(Pin::new(io), cx),
            // its first bytes go by themselves
            _ => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::AsyncWrite::poll_close(Pin::new(ready!(self.get_mut().poll_open(cx))?), cx)
    }
}

/// What the exit said of a connection's end.
fn said(e: &(dyn std::error::Error + 'static)) -> Option<EndReason> {
    if let Some(tor_proto::Error::EndReceived(why)) = e.downcast_ref() {
        return Some(*why);
    }
    said(e.source()?)
}

/// A client of Tor's network.
pub(super) struct Client {
    circuits: Arc<CircMgr<Runtime>>,
    directory: Arc<DirMgr<Runtime>>,
    guards: GuardMgr<Runtime>,
    state: FsStateMgr,
    settings: Mutex<Settings>,
    ways: Arc<Ways>,
    /// how many ms an exit takes to answer, on the average
    answers: AtomicU64,
    /// the country the exits are to be in
    exit: Option<tor_geoip::CountryCode>,
    /// what bridges tell of themselves; the guards hold no more than a pointer to it
    _told: Arc<dyn BridgeDescProvider>,
    _tasks: Vec<tor_rtcompat::scheduler::TaskHandle>,
}

impl Client {
    /// Its folder is `folder`, and `bridges` are its ways in. `exit`: the country its exits are to be in.
    pub fn new(ways: Arc<Ways>, folder: &Path, bridges: &[Line], exit: Option<tor_geoip::CountryCode>) -> Result<Arc<Client>, String> {
        fn why(e: impl std::error::Error) -> String {
            whole(&e)
        }
        let runtime = ways.runtime.clone();
        // the folder is this app's or the service's own, whoever may write above it
        let trust = fs_mistrust::Mistrust::new_dangerously_trust_everyone();
        // guards are one client's alone: a test beside a connection, or the one before that is not all gone yet, has its own
        let state = (1..9).find_map(|n| {
            let state = FsStateMgr::from_path_and_mistrust(folder.join(format!("state-{n}")), &trust).ok()?;
            state.try_lock().ok()?.held().then_some(state)
        }).ok_or("its folder cannot be written, or has too many clients")?;
        let settings = Settings { bridges: configs(bridges)?, network: super::network(), ..Default::default() };
        let channels = ChanMgr::new(runtime.clone(), ChanMgrConfig::new(Default::default()), Default::default(), &NetParameters::default(), ToplevelAccount::new_noop()).map_err(why)?;
        channels.set_pt_mgr(Arc::new(Carrier(ways.clone())));
        let channels = Arc::new(channels);
        forget(&state)?;
        let guards = GuardMgr::new(runtime.clone(), state.clone(), &settings).map_err(why)?;
        let circuits = Arc::new(CircMgr::new(&settings, state.clone(), &runtime, channels.clone(), &guards).map_err(why)?);
        let config = DirMgrConfig { cache_dir: folder.join("cache"), cache_trust: trust, network: settings.network.clone(), schedule: Default::default(), tolerance: Default::default(), override_net_params: Default::default(), extensions: Default::default() };
        let store = DirMgrStore::new(&config, runtime.clone(), false).map_err(why)?;
        let directory = DirMgr::create_unbootstrapped(config, runtime.clone(), store.clone(), circuits.clone()).map_err(why)?;
        let mut tasks = circuits.launch_background_tasks(&runtime, &directory, state.clone()).map_err(why)?;
        tasks.extend(directory.download_task_handle());
        tasks.extend(channels.launch_background_tasks(&runtime, directory.clone().upcast_arc()).map_err(why)?);
        let descriptors: Arc<dyn BridgeDescProvider> = Arc::new(bridgedesc::BridgeDescMgr::new(&Default::default(), runtime, store, circuits.clone(), bridgedesc::Dormancy::Active).map_err(why)?);
        guards.install_bridge_desc_provider(&descriptors).map_err(why)?;
        Ok(Arc::new(Client { circuits, directory, guards, state, settings: Mutex::new(settings), ways, answers: AtomicU64::new(750), exit, _told: descriptors, _tasks: tasks }))
    }

    /// Goes by these bridges from now on, whatever was before.
    pub fn use_bridges(&self, bridges: &[Line]) -> Result<(), String> {
        let mut settings = self.settings.lock().unwrap();
        settings.bridges = configs(bridges)?;
        // circuits of before stay as long as they do
        let _ = self.guards.reconfigure(&*settings).map_err(|e| whole(&e))?;
        forget(&self.state)?;
        self.guards.reload_persistent_state().map_err(|e| whole(&e))
    }

    /// Once the directory is enough for circuits.
    pub async fn ready(&self) -> Result<(), String> {
        self.directory.bootstrap().await.map_err(|e| whole(&e))
    }

    /// Once circuits can go by a bridge, which has to tell of itself first: one asked for before that waits a second.
    pub async fn usable(&self) {
        while self.guards.select_guard(GuardUsage::default()).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Whether there are exits in the country that is asked for, and a circuit to one where that takes no longer than a moment: those
    /// Arti makes ahead lead anywhere.
    pub async fn leaves(&self) -> Result<(), String> {
        let Some(country) = self.exit else { return Ok(()) };
        let directory = self.directory.netdir(Timeliness::Timely).map_err(|e| whole(&e))?;
        // no path goes by one without the flag
        let good = |r: &tor_netdir::Relay<'_>| r.low_level_details().is_flagged_fast() && r.low_level_details().supports_exit_port_ipv4(443);
        if !directory.relays().any(|r| r.country_code() == Some(country) && good(&r)) {
            return Err(format!("no exit is in {country} now"));
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), self.circuits.get_or_launch_exit((&*directory).into(), &[tor_circmgr::TargetPort::ipv4(443)], StreamIsolation::no_isolation(), self.exit)).await;
        Ok(())
    }

    /// Some of Tor's relays that may stand at the front of every path, as Tor would pick them.
    pub fn guards(&self, n: usize) -> Vec<Line> {
        let Ok(directory) = self.directory.netdir(Timeliness::Timely) else { return vec![] };
        directory.pick_n_relays(&mut rand::rng(), n, WeightRole::Guard, |r| {
            let about = r.low_level_details();
            about.is_suitable_as_guard() && about.is_dir_cache() && about.is_flagged_fast() && about.is_flagged_stable()
        }).iter().filter_map(super::bridges::relay).collect()
    }

    /// Has the system have back what reading a directory took, which is more than it is, each time there is a new one.
    pub fn tidy(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut news = self.directory.events();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                crate::pool::give_back(1 << 20);
                if news.next().await.is_none() {
                    return;
                }
            }
        }
    }

    /// How much of the directory is there, and what of it is on its way.
    pub fn progress(&self) -> impl futures_util::Stream<Item = (f32, String)> + use<> {
        self.directory.bootstrap_events().map(|s| (s.frac_at(std::time::SystemTime::now()), s.to_string()))
    }

    /// A connection to `host`, by the exit's own DNS, and what goes first on it. Another circuit is asked too once one takes long.
    pub async fn connect(&self, host: &str, port: u16, first: &[u8]) -> io::Result<DataStream> {
        const TRIES: usize = 3;
        const SOON: Duration = Duration::from_millis(400);
        let (slow, mut asked, mut left) = (tokio::sync::Notify::new(), FuturesUnordered::new(), TRIES);
        let mut again = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
        let mut due = true;
        let failed = loop {
            tokio::select! {
                () = async { tokio::select! { () = slow.notified() => {}, () = &mut again, if due => {} } }, if left > 0 => {
                    (left, due) = (left - 1, false);
                    asked.push(self.ask(host, port, first, &slow));
                }
                Some(made) = asked.next() => match made {
                    Ok(io) => return Ok(io),
                    // the site's own word
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Err(e),
                    Err(_) if left > 0 => {
                        again.as_mut().reset(tokio::time::Instant::now() + SOON);
                        due = true;
                    }
                    Err(e) if asked.is_empty() => break e,
                    Err(_) => {}
                },
            }
        };
        self.ways.pulse.trouble.notify_one();
        Err(failed)
    }

    async fn ask(&self, host: &str, port: u16, first: &[u8], slow: &tokio::sync::Notify) -> io::Result<DataStream> {
        const ANSWER: Duration = Duration::from_secs(20);
        let to = if host.parse::<std::net::Ipv6Addr>().is_ok() { tor_circmgr::TargetPort::ipv6(port) } else { tor_circmgr::TargetPort::ipv4(port) };
        let directory = self.directory.netdir(Timeliness::Timely).map_err(|e| other(whole(&e)))?;
        let circuit = self.circuits.get_or_launch_exit((&*directory).into(), &[to], StreamIsolation::no_isolation(), self.exit).await.map_err(|e| other(whole(&e)))?;
        let began = std::time::Instant::now();
        // a TLS hello or a DNS question may come to the site twice, when two circuits are asked; of anything else nobody knows
        let twice = first.starts_with(&[22, 3]) || port == 53 && !first.is_empty();
        let mut params = StreamParameters::new();
        params.optimistic(twice);
        let mut made = std::pin::pin!(async {
            let mut io = circuit.begin_stream(host, port, Some(params)).await.map_err(|e| (said(&e), other(whole(&e))))?;
            if twice {
                io.write_all(first).await.map_err(|e| (None, e))?;
                io.flush().await.map_err(|e| (None, e))?;
                io.wait_for_connection().await.map_err(|e| (said(&e), other(whole(&e))))?;
            }
            Ok(io)
        });
        let patience = Duration::from_millis((4 * self.answers.load(Relaxed)).clamp(3000, 12000));
        let answered = match tokio::time::timeout(patience, &mut made).await {
            Ok(answered) => answered,
            Err(_) => {
                self.circuits.retire_circ(&circuit.unique_id());
                slow.notify_one();
                // it may be the way in that is dead, not the circuit
                self.ways.pulse.trouble.notify_one();
                tokio::time::timeout(ANSWER, made).await.unwrap_or_else(|e| Err((None, e.into())))
            }
        };
        match answered {
            Ok(mut io) => {
                let took = began.elapsed().as_millis() as u64;
                self.answers.store((3 * self.answers.load(Relaxed) + took) / 4, Relaxed);
                if !twice && !first.is_empty() {
                    io.write_all(first).await?;
                    io.flush().await?;
                }
                Ok(io)
            }
            Err((Some(why), _)) if !super::of_the_exit(&why) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("the exit: {why}"))),
            Err((_, e)) => {
                self.circuits.retire_circ(&circuit.unique_id());
                Err(e)
            }
        }
    }
}

/// No guards of before: which ways answer is found out each time, and a bridge that comes again, by another way or after others, is to
/// Arti neither the one it knows nor a new one. It would never go by it.
fn forget(state: &FsStateMgr) -> Result<(), String> {
    state.store("guards", &serde_json::json!({"default": {"guards": [], "confirmed": []}})).map_err(|e| whole(&e))
}

fn configs(bridges: &[Line]) -> Result<Vec<BridgeConfig>, String> {
    // Tor's own TLS needs a name too, or Arti would dial it by itself
    let text = |b: &Line| if b.way == super::bridges::Way::Plain { format!("plain {b}") } else { b.to_string() };
    bridges.iter().map(|b| text(b).parse().map_err(|e| format!("{}: {}", b.name(), whole(&e)))).collect()
}
