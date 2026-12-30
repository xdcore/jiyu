//! The Rust VPN service owns the tunnel lifecycle and answers its control calls.

use crate::proto::adminbgservice::hiddify_admin_bg_server::{HiddifyAdminBg, HiddifyAdminBgServer};
use crate::proto::adminbgservice::{AdminBgResponse, AdminBgStartRequest};
use crate::proto::hcommon::Empty;
use crate::{SECRET_HEADER, SERVICE, State, same_secret};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Mutex;
use tonic::server::NamedService;
use tonic::service::Interceptor;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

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

#[derive(Default)]
pub struct Engine {
    lifecycle: Mutex<()>,
    rust: std::sync::Mutex<Option<Arc<crate::wg::tunnel::Running>>>,
}

impl Engine {
    pub fn running(&self) -> bool {
        self.rust().is_some()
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

    async fn start_locked(&self, start: &AdminBgStartRequest) -> Result<(), Status> {
        let mut plan = crate::wg::plan::plan(start).map_err(Status::unavailable)?;
        self.stop_rust().await;
        crate::wg::warp::prepare(&mut plan).await.map_err(Status::unavailable)?;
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
                Ok(())
            }
            Err(e) => Err(Status::unavailable(e)),
        }
    }

    pub async fn unload(&self) {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_rust().await;
    }
}

/// The engine stops once the app has been gone for two checks.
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

struct Admin(Arc<State>);

fn ok(message: &str) -> Response<AdminBgResponse> {
    Response::new(AdminBgResponse { message: message.into(), ..Default::default() })
}

#[tonic::async_trait]
impl HiddifyAdminBg for Admin {
    async fn start(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        let start = request.into_inner();
        if start.config_content.is_empty() {
            return Err(Status::invalid_argument("missing tunnel configuration"));
        }
        self.0.kill_switch.apply(&start).map_err(Status::failed_precondition)?;
        self.0.engine.start_locked(&start).await?;
        Ok(ok("OK"))
    }

    async fn reload(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        let start = request.into_inner();
        self.0.kill_switch.apply(&start).map_err(Status::failed_precondition)?;
        if !self.0.engine.running() || start.config_content.is_empty() {
            return Err(Status::failed_precondition("no running engine to reload"));
        }
        self.0.engine.start_locked(&start).await?;
        Ok(ok("OK"))
    }

    async fn restart(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        self.start(request).await
    }

    async fn stop(&self, _: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let _lifecycle = self.0.engine.lifecycle.lock().await;
        if !self.0.engine.running() {
            return Ok(ok("Not Started"));
        }
        self.0.engine.stop_rust().await;
        Ok(ok("OK"))
    }

    async fn test(&self, request: Request<AdminBgStartRequest>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        let request = request.into_inner();
        let delay = crate::wg::proxy::delay(&request.settings_json, &request.config_content, &request.config_name).await.map_err(Status::unavailable)?;
        Ok(ok(&delay.as_millis().max(1).to_string()))
    }

    /// At once, without waiting for a start, a stop or a reload under way: the app's liveness probe.
    async fn status(&self, _: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _busy = self.0.activity.begin()?;
        if let Some(running) = self.0.engine.rust() {
            return Ok(Response::new(AdminBgResponse {
                message: "started".into(),
                system_proxy: running.system_proxy.map_or_else(String::new, |address| address.to_string()),
                system_proxy_socks: running.system_proxy.is_some(),
                ..Default::default()
            }));
        }
        Ok(Response::new(AdminBgResponse { message: "stopped".into(), says: jiyu_net::auto::says(), ..Default::default() }))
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

/// The engine's API accepts only the control service's allowed methods.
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
            Ok(Status::unavailable("no engine runs").into_http())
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
