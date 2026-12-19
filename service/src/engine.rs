//! The engine module: the Go core's `core-service`, the VPN service's API in a process of its own,
//! started at a connect and ended at the disconnect. It listens on a unix socket in a folder only
//! root can open, with a secret of its own run. Its Start, Stop and the rest are the service's,
//! forwarded; the engine's own API (status, logs, connections, tests) is proxied for the allowed calls.

use crate::proto::adminbgservice::hiddify_admin_bg_client::HiddifyAdminBgClient;
use crate::proto::adminbgservice::hiddify_admin_bg_server::{HiddifyAdminBg, HiddifyAdminBgServer};
use crate::proto::adminbgservice::{AdminBgResponse, AdminBgStartRequest};
use crate::proto::hcommon::Empty;
use crate::{SECRET_HEADER, SERVICE, State, cli, data_dir, run_dir, same_secret};
use std::convert::Infallible;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{Mutex, oneshot};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::server::NamedService;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Request, Response, Status};

/// A start, a restart or a reload still running after this has no caller left (the app gives a
/// connect a minute): the module is stuck, not slow, and is killed.
const STUCK: Duration = Duration::from_secs(60);

/// The engine's own calls Jiyu may make through the service (the core's adminbg.AllowCoreMethod):
/// observability, proxy selection and tests. Lifecycle, paths and the system proxy are not among them.
const ALLOWED: &[&str] = &[
    "/hcore.Core/CoreInfoListener",
    "/hcore.Core/OutboundsInfo",
    "/hcore.Core/MainOutboundsInfo",
    "/hcore.Core/GetSystemInfo",
    "/hcore.Core/GetSystemInfoStream",
    "/hcore.Core/LogListener",
    "/hcore.Core/SelectOutbound",
    "/hcore.Core/UrlTest",
    "/hcore.Core/UrlTestActive",
    // the module checks it is inline only, without a path or files (AllowCoreRequest)
    "/hcore.Core/ExportDiagnostics",
    "/hcore.Core/ConnectionsInfo",
    "/hcore.Core/TestPsiphonServer",
];

/// The module's process and its API.
struct Module {
    pid: u32,
    owner: i32,
    // its end tells the module to stop its engine and exit
    stdin: std::sync::Mutex<Option<ChildStdin>>,
    channel: Channel,
    secret: MetadataValue<Ascii>,
    // fired, the module is killed at once
    kill: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    // answers once the process has exited
    exited: tokio::sync::watch::Receiver<bool>,
}

impl Module {
    fn admin(&self) -> HiddifyAdminBgClient<InterceptedService<Channel, ModuleSecret>> {
        HiddifyAdminBgClient::with_interceptor(self.channel.clone(), ModuleSecret(self.secret.clone()))
    }

    async fn wait_exit(&self, within: Duration) -> bool {
        let mut exited = self.exited.clone();
        tokio::time::timeout(within, exited.wait_for(|e| *e)).await.is_ok()
    }
}

#[derive(Clone)]
struct ModuleSecret(MetadataValue<Ascii>);

impl Interceptor for ModuleSecret {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        req.metadata_mut().insert(SECRET_HEADER, self.0.clone());
        Ok(req)
    }
}

/// The running engine, if any: the Go module, or the Rust engine (crate::wg) for what it runs;
/// lifecycle orders starts, stops and reloads, one at a time.
#[derive(Default)]
pub struct Engine {
    lifecycle: Mutex<()>,
    module: std::sync::Mutex<Option<Arc<Module>>>,
    rust: std::sync::Mutex<Option<Arc<crate::wg::tunnel::Running>>>,
}

impl Engine {
    pub fn running(&self) -> bool {
        self.current().is_some() || self.rust().is_some()
    }

    /// The Rust engine, unless it ended on its own.
    pub fn rust(&self) -> Option<Arc<crate::wg::tunnel::Running>> {
        let mut rust = self.rust.lock().unwrap();
        if rust.as_ref().is_some_and(|r| *r.ended.borrow()) {
            rust.take();
        }
        rust.clone()
    }

    async fn stop_rust(&self) {
        let rust = self.rust.lock().unwrap().take();
        if let Some(rust) = rust {
            rust.stop().await;
        }
    }

    /// Starts the Rust engine for a start the plan takes: Ok(true) when it runs, Ok(false) for the
    /// Go module to run it. What ran before is stopped first, either way. WARP, MHR, Argo, Trojan and
    /// VLESS are Rust's alone: when they cannot start, the app hears why (Err), and no Go engine runs them.
    async fn start_rust_locked(&self, start: &AdminBgStartRequest) -> Result<bool, Status> {
        self.stop_rust().await;
        let mut plan = match crate::wg::plan::plan(start) {
            Ok(plan) => plan,
            // what Argo's settings lack, or a DNS server's address, is the user's to set, whichever engine
            Err(why) if why.starts_with("Argo: ") || why.starts_with("DNS: ") => return Err(Status::unavailable(why)),
            Err(why) => {
                if let Some(own) = crate::wg::plan::own(start) {
                    return Err(Status::unavailable(format!("{own}: not on Jiyu's engine yet: {why}")));
                }
                eprintln!("{SERVICE}: the Go engine runs this connect: {why}");
                return Ok(false);
            }
        };
        self.unload_locked().await;
        // whose failure is the app's error, with no Go engine after it
        let alone = match &plan.proxy {
            Some(crate::wg::plan::Proxy::Argo(_)) => "Argo",
            Some(crate::wg::plan::Proxy::Fixed(p)) if !matches!(p.client, jiyu_net::relay::Client::Vmess(_)) => p.client.name(),
            _ if plan.warp.is_some() => "WARP",
            _ if plan.mhr.is_some() => "MHR",
            _ => "",
        };
        let fallback = |e: String| {
            if !alone.is_empty() {
                eprintln!("{SERVICE}: {alone} did not start: {e}");
                return Err(Status::unavailable(if e.starts_with(alone) || e.starts_with("MASQUE") { e } else { format!("{alone}: {e}") }));
            }
            eprintln!("{SERVICE}: the Rust engine did not start ({e}): the Go engine runs this connect");
            Ok(false)
        };
        // WARP's device and peer, with no other tunnel up: the API and the scan reach the network itself
        if let Err(e) = crate::wg::warp::prepare(&mut plan).await {
            return fallback(e);
        }
        // TCP terminate: what is open now, closed once the tunnel is up
        let open = if plan.terminate_tcp {
            crate::wg::terminate::list(crate::wg::terminate::to_internet).unwrap_or_else(|e| {
                eprintln!("{SERVICE}: terminate TCP: listing the connections: {e}");
                Vec::new()
            })
        } else {
            Vec::new()
        };
        match crate::wg::tunnel::Running::start(plan).await {
            Ok(running) => {
                if !open.is_empty() {
                    let (closed, last) = crate::wg::terminate::destroy(&open);
                    let why = last.map_or(String::new(), |e| format!(" ({e})"));
                    let text = format!("terminate TCP: closed {closed} of the {} connections open before the VPN{why}", open.len());
                    eprintln!("{SERVICE}: {text}");
                    let _ = running.log.send(crate::wg::tunnel::Line { level: 2, text });
                }
                let running = Arc::new(running);
                *self.rust.lock().unwrap() = Some(running.clone());
                watch_owner(running, start.owner_pid);
                Ok(true)
            }
            Err(e) => fallback(e),
        }
    }

    /// The module, unless it exited on its own (its app gone, a crash).
    fn current(&self) -> Option<Arc<Module>> {
        let mut module = self.module.lock().unwrap();
        if module.as_ref().is_some_and(|m| *m.exited.borrow()) {
            module.take();
        }
        module.clone()
    }

    /// Ends the module: its engine stops (the TUN, its routes), then the process. lifecycle is held.
    async fn unload_locked(&self) {
        let Some(module) = self.current() else { return };
        let _ = tokio::time::timeout(Duration::from_secs(20), module.admin().stop(Empty {})).await;
        module.stdin.lock().unwrap().take();
        if !module.wait_exit(Duration::from_secs(10)).await {
            eprintln!("{SERVICE}: the engine module did not exit; killing it");
            kill(&module).await;
        }
        self.module.lock().unwrap().take();
    }

    pub async fn unload(&self) {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_rust().await;
        self.unload_locked().await;
    }

    /// The module for owner's engine: the one running, or a new one.
    async fn load_locked(&self, owner: i32) -> Result<Arc<Module>, Status> {
        if let Some(module) = self.current() {
            if module.owner == owner {
                return Ok(module);
            }
            // another app's: the module stops with its owner, so it is not this one's
            self.unload_locked().await;
        }
        let module = spawn(owner).await.map_err(|e| Status::internal(format!("start the engine: {e}")))?;
        *self.module.lock().unwrap() = Some(module.clone());
        Ok(module)
    }
}

/// The Rust engine stops once the app that started it is gone (two checks in a row), as the Go module
/// does with its --owner-pid.
fn watch_owner(running: Arc<crate::wg::tunnel::Running>, owner: i32) {
    if owner <= 0 {
        return;
    }
    tokio::spawn(async move {
        let mut gone = 0;
        while !*running.ended.borrow() {
            tokio::time::sleep(Duration::from_secs(2)).await;
            gone = if crate::killswitch::alive(owner) { 0 } else { gone + 1 };
            if gone >= 2 {
                eprintln!("{SERVICE}: the app is gone: the Rust engine stops");
                running.stop().await;
                return;
            }
        }
    });
}

async fn kill(module: &Module) {
    if let Some(kill) = module.kill.lock().unwrap().take() {
        let _ = kill.send(());
    }
    module.wait_exit(Duration::from_secs(5)).await;
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut raw = vec![0u8; bytes];
    getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// The folder of the module's socket: root's, 0700, so only root reaches it.
fn socket_path() -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = run_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir.join("engine.sock"))
}

/// Starts `JiyuCli core-service` on the socket and waits until it serves.
async fn spawn(owner: i32) -> Result<Arc<Module>, String> {
    let cli = cli();
    let socket = socket_path()?;
    let _ = std::fs::remove_file(&socket);
    let secret = random_hex(32)?;
    let mut child = Command::new(&cli)
        .arg("core-service")
        .arg("--listen")
        .arg(format!("unix:{}", socket.display()))
        .args(["--owner-pid", &owner.to_string(), "--no-kill-switch"])
        // JiyuCli finds its library as ./lib/jiyu-core.so; the engine's folders are the service's
        .current_dir(cli.parent().unwrap_or(Path::new("/")))
        .env("HIDDIFY_ADMIN_BG_DATA", data_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{}: {e}", cli.display()))?;
    let pid = child.id().unwrap_or(0);
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    // the first line is the secret; the pipe then stays open while the module runs
    stdin.write_all(format!("{secret}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?).lines();

    let (exited_tx, exited) = tokio::sync::watch::channel(false);
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let status = tokio::select! {
            status = child.wait() => status,
            _ = kill_rx => {
                let _ = child.start_kill();
                child.wait().await
            }
        };
        eprintln!("{SERVICE}: the engine module (pid {pid}) exited: {status:?}");
        let _ = exited_tx.send(true);
        // a module that crashed or was killed left its TUN's routing; one that stopped, nothing
        cleanup_leftovers().await;
    });

    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        while let Ok(Some(line)) = stdout.next_line().await {
            if line.starts_with("HIDDIFY_SERVICE_READY") {
                return Ok(());
            }
            if let Some(err) = line.strip_prefix("HIDDIFY_CORE_ERROR ") {
                return Err(err.to_string());
            }
        }
        Err("it exited before it was ready".to_string())
    })
    .await
    .unwrap_or_else(|_| Err("it did not start in 30 s".into()));
    if let Err(e) = ready {
        let _ = kill_tx.send(());
        return Err(e);
    }
    tokio::spawn(async move { while let Ok(Some(_)) = stdout.next_line().await {} });
    let path = socket.clone();
    let channel = Endpoint::from_static("http://engine")
        .connect_with_connector(tower::service_fn(move |_: http::Uri| {
            let path = path.clone();
            async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tokio::net::UnixStream::connect(path).await?)) }
        }))
        .await;
    let channel = match channel {
        Ok(channel) => channel,
        Err(e) => {
            let _ = kill_tx.send(());
            return Err(format!("its socket: {e}"));
        }
    };
    Ok(Arc::new(Module {
        pid,
        owner,
        stdin: std::sync::Mutex::new(Some(stdin)),
        channel,
        secret: secret.parse().map_err(|_| "a bad secret".to_string())?,
        kill: std::sync::Mutex::new(Some(kill_tx)),
        exited,
    }))
}

/// Undoes what an engine that died left in the host (its TUN's routing): `JiyuCli core-service
/// --cleanup`, a module of its own, only when the engine left a mark.
pub async fn cleanup_leftovers() {
    let data = data_dir().join("core").join("work").join("data");
    if !["tun.on", "system-proxy.on"].iter().any(|name| data.join(name).exists()) {
        return;
    }
    let cli = cli();
    let status = Command::new(&cli)
        .args(["core-service", "--cleanup"])
        .current_dir(cli.parent().unwrap_or(Path::new("/")))
        .env("HIDDIFY_ADMIN_BG_DATA", data_dir())
        .stdin(Stdio::null())
        .status();
    match tokio::time::timeout(Duration::from_secs(30), status).await {
        Ok(Ok(status)) if status.success() => eprintln!("{SERVICE}: undid what a stopped engine left"),
        other => eprintln!("{SERVICE}: undoing what a stopped engine left: {other:?}"),
    }
}

/// The service's API: the lifecycle here, the engine's start and stop forwarded to its module.
struct Admin(Arc<State>);

impl Admin {
    /// Forwards a start, a restart or a reload, killing a module that does not answer by STUCK.
    async fn forward<F, Fut>(&self, module: &Arc<Module>, what: &str, call: F) -> Result<Response<AdminBgResponse>, Status>
    where
        F: FnOnce(HiddifyAdminBgClient<InterceptedService<Channel, ModuleSecret>>) -> Fut,
        Fut: Future<Output = Result<Response<AdminBgResponse>, Status>>,
    {
        match tokio::time::timeout(STUCK, call(module.admin())).await {
            Ok(result) => result,
            Err(_) => {
                eprintln!("{SERVICE}: {what} did not end in {STUCK:?}: killing the engine module (pid {})", module.pid);
                kill(module).await;
                self.0.engine.module.lock().unwrap().take();
                Err(Status::deadline_exceeded(format!("the engine's {what} did not end in {} s", STUCK.as_secs())))
            }
        }
    }
}

fn ok(message: &str) -> Response<AdminBgResponse> {
    Response::new(AdminBgResponse { message: message.into(), ..Default::default() })
}

#[tonic::async_trait]
impl HiddifyAdminBg for Admin {
    async fn start(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        let start = request.into_inner();
        // Jiyu always sends its config; the Go service's bridge mode (no config) is not offered
        if start.config_content.is_empty() {
            return Err(Status::invalid_argument("missing tunnel configuration"));
        }
        // before the engine: its start lets nothing out either
        self.0.kill_switch.apply(&start).map_err(Status::failed_precondition)?;
        if self.0.engine.start_rust_locked(&start).await? {
            return Ok(ok("OK"));
        }
        let module = self.0.engine.load_locked(start.owner_pid).await?;
        let result = self.forward(&module, "start", |mut c| async move { c.start(start).await }).await;
        if result.is_err() {
            // a failed start leaves nothing running, and no module either
            self.0.engine.unload_locked().await;
        }
        result
    }

    async fn reload(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        let start = request.into_inner();
        // also without an engine: the app reloads to lift the block of a kill switch turned off
        self.0.kill_switch.apply(&start).map_err(Status::failed_precondition)?;
        // the Rust engine applies a change by starting again: in a moment, with nothing of the Go one to keep
        if self.0.engine.rust().is_some() && !start.config_content.is_empty() {
            if self.0.engine.start_rust_locked(&start).await? {
                return Ok(ok("OK"));
            }
            let module = self.0.engine.load_locked(start.owner_pid).await?;
            return self.forward(&module, "start", |mut c| async move { c.start(start).await }).await;
        }
        let module = self.0.engine.current().filter(|_| !start.config_content.is_empty());
        let Some(module) = module else {
            return Err(Status::failed_precondition("no running engine to reload"));
        };
        self.forward(&module, "reload", |mut c| async move { c.reload(start).await }).await
    }

    async fn restart(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        let start = request.into_inner();
        if start.config_content.is_empty() {
            return Err(Status::invalid_argument("missing tunnel configuration"));
        }
        self.0.kill_switch.apply(&start).map_err(Status::failed_precondition)?;
        if self.0.engine.start_rust_locked(&start).await? {
            return Ok(ok("OK"));
        }
        let module = self.0.engine.load_locked(start.owner_pid).await?;
        let result = self.forward(&module, "restart", |mut c| async move { c.restart(start).await }).await;
        if result.is_err() {
            self.0.engine.unload_locked().await;
        }
        result
    }

    async fn stop(&self, _: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        if !self.0.engine.running() {
            return Ok(ok("Not Started"));
        }
        self.0.engine.stop_rust().await;
        self.0.engine.unload_locked().await;
        Ok(ok("OK"))
    }

    /// At once, without waiting for a start, a stop or a reload under way: the app's liveness probe.
    async fn status(&self, _: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        if self.0.engine.rust().is_some() {
            return Ok(ok("started"));
        }
        let Some(module) = self.0.engine.current() else { return Ok(ok("stopped")) };
        match tokio::time::timeout(Duration::from_secs(5), module.admin().status(Empty {})).await {
            Ok(Ok(response)) => Ok(response),
            // a module still starting, or gone: its engine does not run
            _ => Ok(ok("stopped")),
        }
    }

    async fn exit(&self, _: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        self.0.engine.unload().await;
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            std::process::exit(0);
        });
        Ok(ok("OK"))
    }
}

/// Every call wants the service's secret.
#[derive(Clone)]
struct Auth(Arc<State>);

impl Interceptor for Auth {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        authorized(request.metadata().get_all(SECRET_HEADER).iter().map(|v| v.as_bytes()).collect(), &self.0.secret)?;
        Ok(request)
    }
}

fn authorized(values: Vec<&[u8]>, secret: &str) -> Result<(), Status> {
    match values.as_slice() {
        [given] if same_secret(given, secret.as_bytes()) => Ok(()),
        _ => Err(Status::unauthenticated("invalid tunnel credentials")),
    }
}

/// The engine's API, the allowed calls only, passed to the module as they came.
#[derive(Clone)]
struct CoreProxy(Arc<State>);

impl NamedService for CoreProxy {
    const NAME: &'static str = "hcore.Core";
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

impl tower::Service<http::Request<tonic::body::Body>> for CoreProxy {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let state = self.0.clone();
        Box::pin(async move {
            let secret = request.headers().get_all(SECRET_HEADER).iter().map(|v| v.as_bytes()).collect();
            if let Err(status) = authorized(secret, &state.secret) {
                return Ok(status.into_http());
            }
            if !ALLOWED.contains(&request.uri().path()) {
                return Ok(Status::permission_denied("method not allowed on the tunnel control service").into_http());
            }
            let _busy = match state.activity.begin() {
                Ok(busy) => busy,
                Err(status) => return Ok(status.into_http()),
            };
            // the Rust engine answers Jiyu's calls itself
            if let Some(rust) = state.engine.rust() {
                let mut api = crate::proto::hcore::core_server::CoreServer::new(crate::wg::api::Api(rust));
                return Ok(api.call(request).await.unwrap_or_else(|e| match e {}));
            }
            let Some(module) = state.engine.current() else {
                return Ok(Status::unavailable("no engine runs").into_http());
            };
            let (mut parts, body) = request.into_parts();
            parts.headers.insert(SECRET_HEADER, http::HeaderValue::from_bytes(module.secret.as_bytes()).unwrap());
            let mut channel = module.channel.clone();
            use tower::ServiceExt;
            match channel.ready().await {
                Ok(channel) => match channel.call(http::Request::from_parts(parts, body)).await {
                    Ok(response) => Ok(response),
                    Err(e) => Ok(Status::unavailable(format!("the engine: {e}")).into_http()),
                },
                Err(e) => Ok(Status::unavailable(format!("the engine: {e}")).into_http()),
            }
        })
    }
}

pub fn server(state: Arc<State>, _stop: tokio::sync::watch::Sender<bool>) -> tonic::transport::server::Router {
    let admin = HiddifyAdminBgServer::with_interceptor(Admin(state.clone()), Auth(state.clone()));
    Server::builder().add_service(admin).add_service(CoreProxy(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_secret_once() {
        let secret = "s".repeat(40);
        assert!(authorized(vec![secret.as_bytes()], &secret).is_ok());
        assert!(authorized(vec![], &secret).is_err());
        assert!(authorized(vec![b"x"], &secret).is_err());
        assert!(authorized(vec![secret.as_bytes(), secret.as_bytes()], &secret).is_err());
    }

    #[test]
    fn lifecycle_calls_are_not_proxied() {
        for path in ["/hcore.Core/Start", "/hcore.Core/ChangeHiddifySettings", "/hcore.Core/SetSystemProxyEnabled", "/hcore.Core/Parse", "/hcore.Core/FetchUrl"] {
            assert!(!ALLOWED.contains(&path), "{path}");
        }
        assert!(ALLOWED.contains(&"/hcore.Core/ConnectionsInfo"));
    }
}
