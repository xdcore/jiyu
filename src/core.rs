//! The Go core (hiddify-core) as the current app runs it on Linux: `HiddifyCli core` in a process of
//! its own for profiles and settings, and the installed VPN service for the tunnel itself, all over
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

use crate::store::Settings;
use hcore::core_client::CoreClient;
use hcore::{ChangeHiddifySettingsRequest, EnsureAdminBgServiceProgress as Progress, EnsureAdminBgServiceRequest, FetchUrlRequest, ParseRequest};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

// beside the current app's 17078, so both can run
const PORT: u16 = 17178;
// the VPN service (hcore/adminbgservice), shared with the current app
const SERVICE_PORT: u16 = 18020;
const SERVICE_SECRET: &str = "/var/lib/hiddify-admin-bgservice/control.secret";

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
}

fn cli_path() -> PathBuf {
    // shortcut: the installed Hiddify's launcher on Linux; Jiyu ships its own core once it has an installer
    std::env::var_os("JIYU_CORE").map(PathBuf::from).unwrap_or_else(|| "/opt/hiddify/HiddifyCli".into())
}

impl Core {
    /// Starts `HiddifyCli core` and waits until its gRPC server answers.
    pub async fn start() -> Result<Self, String> {
        let cli = cli_path();
        if !cli.exists() {
            return Err(format!("Core not found at {} (set JIYU_CORE).", cli.display()));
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
            // HiddifyCli finds its library as ./lib/hiddify-core.so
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
        Ok(Self { _process: process, fg: CoreClient::new(channel), cli })
    }

    /// Gives this core the settings, without the TUN, which the VPN service owns: it builds profiles
    /// and downloads through the fetch routes with them.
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
        let request = FetchUrlRequest { url: url.into(), user_agent: user_agent.into(), timeout_ms: 30_000, route: route.into() };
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
        Ok((String::from_utf8_lossy(&res.body).into_owned(), headers))
    }

    /// Connects a profile as a VPN through the installed VPN service, as the current app does.
    pub async fn connect(&self, name: &str, content: &str, settings: &Settings) -> Result<ServiceClient, String> {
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
                ..Default::default()
            })
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        let mut last = None;
        while let Some(event) = events.message().await.map_err(|e| e.message().to_string())? {
            match Progress::try_from(event.progress) {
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
        let secret = Secret(secret.parse().map_err(|_| "bad VPN service secret".to_string())?);
        Ok(CoreClient::with_interceptor(channel, secret))
    }

    /// Ends the tunnel in the VPN service, then anything this core still runs.
    pub async fn disconnect(&self) {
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
