//! The Go core (hiddify-core) as the current app runs it on Linux: `JiyuCli core` in a process of
//! its own for profiles and settings, and Jiyu's own VPN service for the tunnel itself, all over
//! the core's gRPC API (hcore_service.proto). Mirrors hiddify-app-main's
//! core_interface_desktop.dart and core_interface_desktop_tun.dart.

#[allow(dead_code)]
pub mod hcommon {
    tonic::include_proto!("hcommon");
}
#[allow(dead_code)]
pub mod hcore {
    tonic::include_proto!("hcore");
}
#[allow(dead_code)]
pub mod adminbgservice {
    tonic::include_proto!("adminbgservice");
}

use crate::store::Settings;
use adminbgservice::AdminBgStartRequest;
use adminbgservice::hiddify_admin_bg_client::HiddifyAdminBgClient;
use hcore::core_client::CoreClient;
use hcore::{ChangeHiddifySettingsRequest, EnsureAdminBgServiceProgress as Progress, EnsureAdminBgServiceRequest, FetchUrlRequest, ParseRequest, SetSystemProxyEnabledRequest};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

// beside the current app's 17078, so both can run
const PORT: u16 = 17178;
// Jiyu's own VPN service (hcore/adminbgservice), beside the current app's: its core is built with
// SERVICE_TITLE=Jiyu SERVICE_PORT=18030 (packaging/build-deb.sh), which names these
const SERVICE_PORT: u16 = 18030;
const SERVICE_SECRET: &str = "/var/lib/jiyu-admin-bgservice/control.secret";

/// The VPN service wants its secret with every call.
#[derive(Clone)]
pub struct Secret(MetadataValue<Ascii>);

impl Interceptor for Secret {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut().insert("x-hiddify-secret", self.0.clone());
        Ok(req)
    }
}

/// The core running the tunnel, in the VPN service: status and traffic come from it.
pub type ServiceClient = CoreClient<InterceptedService<Channel, Secret>>;

pub struct Core {
    // its stdin stays open while Jiyu runs: the core stops when it closes, even if Jiyu crashes
    _process: Child,
    fg: CoreClient<Channel>,
    cli: PathBuf,
    // this core pointed the user's system proxy at the service's engine, and puts it back on disconnect
    system_proxy: AtomicBool,
}

/// The VPN service's API and its secret.
async fn service() -> Result<(Channel, Secret), String> {
    let secret = std::fs::read_to_string(SERVICE_SECRET).map_err(|e| format!("VPN service secret: {e}"))?;
    let secret = secret.trim();
    if secret.len() < 32 {
        return Err("The VPN service secret is missing. Reinstall the VPN service.".into());
    }
    let channel = Channel::from_shared(format!("http://127.0.0.1:{SERVICE_PORT}"))
        .unwrap()
        .connect()
        .await
        .map_err(|e| format!("Could not reach the VPN service: {e}"))?;
    Ok((channel, Secret(secret.parse().map_err(|_| "bad VPN service secret".to_string())?)))
}

fn cli_path() -> PathBuf {
    // the core Jiyu's package installs; JIYU_CORE for another build of it (with the same SERVICE_TITLE)
    std::env::var_os("JIYU_CORE").map(PathBuf::from).unwrap_or_else(|| "/opt/jiyu/JiyuCli".into())
}

impl Core {
    /// Starts `JiyuCli core` and waits until its gRPC server answers.
    pub async fn start() -> Result<Self, String> {
        let cli = cli_path();
        if !cli.exists() {
            return Err(format!("Jiyu's core is not installed ({}): install Jiyu's .deb.", cli.display()));
        }
        let base = crate::store::data_dir();
        let (work, temp) = (base.join("working"), base.join("tmp"));
        for d in [&base, &work, &temp] {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let mut process = Command::new(&cli)
            .arg("core")
            .arg("--base-dir").arg(&base)
            .arg("--working-dir").arg(&work)
            .arg("--temp-dir").arg(&temp)
            .args(["--listen", &format!("127.0.0.1:{PORT}")])
            // shortcut: plain gRPC on localhost (GRPC_NORMAL_INSECURE); move to mTLS (mode 1) as the current app does
            .args(["--mode", "3"])
            .args(["--owner-pid", &std::process::id().to_string()])
            // JiyuCli finds its library as ./lib/jiyu-core.so
            .current_dir(cli.parent().unwrap_or(std::path::Path::new("/")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("Could not start the core: {e}"))?;

        let mut stdout = BufReader::new(process.stdout.take().unwrap()).lines();
        let stderr = process.stderr.take().unwrap();
        // both pipes are read to the end: a full pipe would block the core
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("core: {line}");
            }
        });
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Ok(Some(line)) = stdout.next_line().await {
                if line.starts_with("HIDDIFY_CORE_READY") {
                    return Ok(());
                }
                if let Some(err) = line.strip_prefix("HIDDIFY_CORE_ERROR ") {
                    return Err(err.to_string());
                }
            }
            Err("the core exited before it was ready".to_string())
        })
        .await
        .map_err(|_| "The core did not start in 60 s.".to_string())?;
        ready?;
        tokio::spawn(async move { while let Ok(Some(_)) = stdout.next_line().await {} });

        let channel = Channel::from_shared(format!("http://127.0.0.1:{PORT}"))
            .unwrap()
            .connect()
            .await
            .map_err(|e| format!("Could not reach the core: {e}"))?;
        Ok(Self { _process: process, fg: CoreClient::new(channel), cli, system_proxy: AtomicBool::new(false) })
    }

    /// Gives this core the settings, without the TUN, which the VPN service owns: it builds profiles
    /// and downloads through the fetch routes with them.
    /// The core's own API, for calls of a module of their own (crate::proton).
    pub fn client(&self) -> CoreClient<Channel> {
        self.fg.clone()
    }

    pub async fn apply(&self, settings: &Settings) -> Result<(), String> {
        let request = ChangeHiddifySettingsRequest { hiddify_settings_json: settings.core_json(false) };
        self.fg.clone().change_hiddify_settings(request).await.map(|_| ()).map_err(|e| e.message().to_string())
    }

    /// Checks a profile with the core's parser: Ok if it can run it.
    pub async fn parse(&self, content: &str) -> Result<String, String> {
        let res = self
            .fg
            .clone()
            .parse(ParseRequest { content: content.into(), ..Default::default() })
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        if res.response_code != hcommon::ResponseCode::Ok as i32 {
            return Err(res.message);
        }
        Ok(res.content)
    }

    /// Downloads a URL in the core, directly and with Chrome's TLS handshake: the body and the
    /// headers, names in lower case.
    /// route is a fetch route: "" straight, fragment, warp or mhr (the settings' options).
    pub async fn fetch(&self, url: &str, user_agent: &str, route: &str) -> Result<(String, HashMap<String, String>), String> {
        let (body, headers) = self.fetch_bytes(url, user_agent, route, 30_000).await?;
        Ok((String::from_utf8_lossy(&body).into_owned(), headers))
    }

    /// fetch, the body as it came, within timeout_ms.
    pub async fn fetch_bytes(&self, url: &str, user_agent: &str, route: &str, timeout_ms: i32) -> Result<(Vec<u8>, HashMap<String, String>), String> {
        let request = FetchUrlRequest { url: url.into(), user_agent: user_agent.into(), timeout_ms, route: route.into() };
        let res = self
            .fg
            .clone()
            .fetch_url(request)
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        if res.error != hcore::FetchUrlError::None as i32 {
            return Err(if res.error_detail.is_empty() { "the download failed".into() } else { res.error_detail });
        }
        if !(200..300).contains(&res.status_code) {
            return Err(format!("the server answered HTTP {}", res.status_code));
        }
        let headers = res.headers.into_iter().map(|h| (h.name.to_lowercase(), h.value)).collect();
        Ok((res.body, headers))
    }

    /// Argo's public servers of the region in its signed list config, by name; with test, only those,
    /// each with its delay in ms through a tunnel of its own (-1 when it did not work). The test runs
    /// with the settings this core was given last. Also the error the core reports.
    pub async fn argo_servers(&self, config: &str, region: &str, test: Vec<String>) -> Result<(Vec<(String, i32)>, String), String> {
        let request = hcore::ArgoServersRequest { config: config.into(), region: region.into(), test };
        let res = self.fg.clone().argo_servers(request).await.map_err(|e| e.message().to_string())?.into_inner();
        Ok((res.results.into_iter().map(|r| (r.id, r.latency_ms)).collect(), res.error))
    }

    /// One server of Psiphon's lists, by IP: its delay in ms through a Psiphon pinned to it, built in
    /// the core from the settings it was given last (-1 when it did not work), and why it failed.
    pub async fn test_psiphon_server(&self, ip: &str) -> (i32, String) {
        match self.fg.clone().test_psiphon_server(hcore::UrlTestRequest { tag: ip.into(), ..Default::default() }).await {
            Ok(res) => {
                let info = res.into_inner();
                if info.error.is_empty() && info.url_test_delay > 0 { (info.url_test_delay, String::new()) } else { (-1, info.error) }
            }
            Err(e) => (-1, e.message().to_string()),
        }
    }

    /// Connects a profile through the installed VPN service, as the current app does on Linux in
    /// every mode: the proxy modes run its engine without the TUN. waiting is told when the service
    /// has to be installed first, and the system asks for the administrator password.
    pub async fn connect(&self, name: &str, content: &str, settings: &Settings, waiting: impl Fn()) -> Result<ServiceClient, String> {
        let mut fg = self.fg.clone();
        self.apply(settings).await?;
        let config = self.parse(content).await?;

        let mut events = fg
            .ensure_admin_bg_service(EnsureAdminBgServiceRequest {
                config_content: config,
                config_name: name.into(),
                settings_json: settings.core_json(true),
                // the downloaded rule-sets: the service cannot read Jiyu's files
                resources: crate::rules::resources(&settings.rule_sets()),
                owner_pid: std::process::id() as i32,
                cli_path: self.cli.to_string_lossy().into(),
                owner_user: std::env::var("USER").unwrap_or_default(),
                proxy_only: !settings.inbound.vpn(),
                ..Default::default()
            })
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        let mut last = None;
        while let Some(event) = events.message().await.map_err(|e| e.message().to_string())? {
            match Progress::try_from(event.progress) {
                Ok(Progress::EnsureAdminBgWaitingForElevation) => waiting(),
                Ok(Progress::EnsureAdminBgFailedPermissionDenied) => return Err("Permission denied.".into()),
                Ok(Progress::EnsureAdminBgFailedOther) => {
                    return Err(if event.message.is_empty() { "Could not start the VPN service.".into() } else { event.message });
                }
                p => last = p.ok(),
            }
        }
        if last != Some(Progress::EnsureAdminBgServiceConnected) {
            return Err("The VPN service did not become ready.".into());
        }

        let (channel, secret) = service().await?;
        let handed = self.hand_system_proxy(channel.clone(), secret.clone()).await;
        // the system proxy mode is pointless without it; beside the TUN it is only a convenience
        if let Err(e) = handed {
            if settings.inbound.mode == "system-proxy" {
                return Err(format!("Could not set the system proxy: {e}"));
            }
            eprintln!("system proxy: {e}");
        }
        Ok(CoreClient::with_interceptor(channel, secret))
    }

    /// The service runs as root and cannot reach the user's desktop session: it says where its
    /// engine wants the system proxy (the system proxy mode, or a profile's own proxy inbound), and
    /// this core, which runs as the user, points it there (current app's _applyServiceSystemProxy).
    async fn hand_system_proxy(&self, channel: Channel, secret: Secret) -> Result<(), String> {
        let status = HiddifyAdminBgClient::with_interceptor(channel, secret)
            .status(hcommon::Empty {})
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        if status.system_proxy.is_empty() {
            return Ok(());
        }
        let request = SetSystemProxyEnabledRequest { is_enabled: true, address: status.system_proxy, support_socks: status.system_proxy_socks };
        let res = self.fg.clone().set_system_proxy_enabled(request).await.map_err(|e| e.message().to_string())?.into_inner();
        if res.code != hcommon::ResponseCode::Ok as i32 {
            return Err(res.message);
        }
        self.system_proxy.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Lifts a kill switch turned off, at once: the service applies the kill switch of a reload
    /// first, then refuses the reload itself while no engine runs or without a config (current app's
    /// applyKillSwitch). Turned on, it holds from the next connect.
    pub async fn apply_kill_switch(&self, settings: &Settings) {
        // no service: no block either
        let Ok((channel, secret)) = service().await else { return };
        let request = AdminBgStartRequest { settings_json: settings.core_json(true), owner_pid: std::process::id() as i32, ..Default::default() };
        let mut client = HiddifyAdminBgClient::with_interceptor(channel, secret);
        let _ = tokio::time::timeout(Duration::from_secs(5), client.reload(request)).await;
    }

    /// Ends the tunnel in the VPN service, then anything this core still runs.
    pub async fn disconnect(&self) {
        if self.system_proxy.swap(false, Ordering::SeqCst) {
            let mut fg = self.fg.clone();
            let off = fg.set_system_proxy_enabled(SetSystemProxyEnabledRequest { is_enabled: false, ..Default::default() });
            if let Err(e) = tokio::time::timeout(Duration::from_secs(5), off).await {
                eprintln!("system proxy: {e}");
            }
        }
        let cli = Command::new(&self.cli)
            .args(["admin_bgservice", "disconnect"])
            .current_dir(self.cli.parent().unwrap_or(std::path::Path::new("/")))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Err(e) = tokio::time::timeout(Duration::from_secs(15), cli).await {
            eprintln!("disconnect: {e}");
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.fg.clone().stop(hcommon::Empty {})).await;
    }
}
