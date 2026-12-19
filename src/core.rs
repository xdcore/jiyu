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
use hcore::{ChangeHiddifySettingsRequest, ParseRequest, SetSystemProxyEnabledRequest};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

// beside the current app's 17078, so both can run
const PORT: u16 = 17178;
// Jiyu's own VPN service (jiyu/service, the Rust JiyuAdminBG), beside the current app's
const SERVICE_PORT: u16 = 18030;
const SERVICE_SECRET: &str = "/var/lib/jiyu-admin-bgservice/control.secret";
/// The user's core is a module: it runs while something needs it, and stops this long after.
const IDLE_AFTER: Duration = if cfg!(test) { Duration::from_secs(3) } else { Duration::from_secs(90) };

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

/// `JiyuCli core`, the user's Go core, as a module: profiles, fetches, Proton, the tests. Started at
/// the first call that needs it, it stops once idle, so no Go runs as the user while nothing needs it.
pub struct Core(Arc<Inner>);

struct Inner {
    cli: PathBuf,
    module: tokio::sync::Mutex<Option<Module>>,
    // calls under way, and when the last one ended
    busy: AtomicUsize,
    last: Mutex<Instant>,
    // the settings it was given last, given again to each new module
    settings: Mutex<Option<String>>,
    // what runs with each new module: the Logs page follows its log
    on_start: Mutex<Option<Box<dyn Fn(CoreClient<Channel>) + Send + Sync>>>,
    // this core pointed the user's system proxy at the service's engine, and puts it back on
    // disconnect: it stays up meanwhile, as its own stop would put it back too
    system_proxy: AtomicBool,
}

struct Module {
    process: Child,
    client: CoreClient<Channel>,
}

/// A call under way: the module does not stop while one is.
pub struct Busy(Arc<Inner>);

impl Drop for Busy {
    fn drop(&mut self) {
        *self.0.last.lock().unwrap() = Instant::now();
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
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

/// The core's own JSON: an object with its outbounds or endpoints.
fn is_core_json(content: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| v.as_object().map(|o| o.contains_key("outbounds") || o.contains_key("endpoints")))
        .unwrap_or(false)
}

/// Root's and nobody else's to change: pkexec runs it as root.
fn root_owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let only_root = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    only_root(path) && path.parent().is_some_and(only_root)
}

/// Installs the VPN service, asking for the administrator's password: the package does it, and
/// this is for a service that is gone (removed by hand, a system without systemd at install).
async fn install_service(cli: &Path) -> Result<(), String> {
    let installer = cli.with_file_name("jiyu-service");
    if !root_owned(&installer) {
        return Err(format!("The VPN service is not installed, and {} is not root's to run: install Jiyu's .deb.", installer.display()));
    }
    // SAFETY: getuid cannot fail
    let uid = unsafe { libc::getuid() }.to_string();
    let output = Command::new("pkexec").arg(&installer).args(["install", &uid]).output().await.map_err(|e| format!("pkexec: {e}"))?;
    match output.status.code() {
        Some(0) => Ok(()),
        // pkexec: the dialog was dismissed, or the password refused
        Some(126 | 127) => Err("Permission denied.".into()),
        _ => Err(format!("Could not install the VPN service: {}", String::from_utf8_lossy(&output.stderr).trim())),
    }
}

/// Starts `JiyuCli core` and waits until its gRPC server answers.
async fn start_module(cli: &Path) -> Result<Module, String> {
    let base = crate::store::data_dir();
    let (work, temp) = (base.join("working"), base.join("tmp"));
    for d in [&base, &work, &temp] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let mut process = Command::new(cli)
        .arg("core")
        .arg("--base-dir").arg(&base)
        .arg("--working-dir").arg(&work)
        .arg("--temp-dir").arg(&temp)
        .args(["--listen", &format!("127.0.0.1:{PORT}")])
        // shortcut: plain gRPC on localhost (GRPC_NORMAL_INSECURE); move to mTLS (mode 1) as the current app does
        .args(["--mode", "3"])
        .args(["--owner-pid", &std::process::id().to_string()])
        // JiyuCli finds its library as ./lib/jiyu-core.so
        .current_dir(cli.parent().unwrap_or(Path::new("/")))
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
    Ok(Module { process, client: CoreClient::new(channel) })
}

/// Ends a module: its stdin's end stops it (the core restores what it changed), then the process.
async fn stop_module(mut module: Module) {
    drop(module.process.stdin.take());
    if tokio::time::timeout(Duration::from_secs(8), module.process.wait()).await.is_err() {
        let _ = module.process.kill().await;
    }
}

impl Core {
    /// The core, not started yet: its module starts at the first call that needs it.
    pub async fn start() -> Result<Self, String> {
        let cli = cli_path();
        if !cli.exists() {
            return Err(format!("Jiyu's core is not installed ({}): install Jiyu's .deb.", cli.display()));
        }
        let inner = Arc::new(Inner {
            cli,
            module: tokio::sync::Mutex::new(None),
            busy: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
            settings: Mutex::new(None),
            on_start: Mutex::new(None),
            system_proxy: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&inner);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(IDLE_AFTER / 6);
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                let mut module = inner.module.lock().await;
                let idle = inner.busy.load(Ordering::SeqCst) == 0
                    && inner.last.lock().unwrap().elapsed() >= IDLE_AFTER
                    && !inner.system_proxy.load(Ordering::SeqCst);
                if idle && let Some(running) = module.take() {
                    stop_module(running).await;
                }
            }
        });
        Ok(Self(inner))
    }

    /// Runs f with each module that starts from now on (and the one running).
    pub async fn on_start(&self, f: impl Fn(CoreClient<Channel>) + Send + Sync + 'static) {
        if let Some(module) = self.0.module.lock().await.as_ref() {
            f(module.client.clone());
        }
        *self.0.on_start.lock().unwrap() = Some(Box::new(f));
    }

    /// The core's API, its module started if it is not running; it keeps running while Busy lives.
    pub async fn client(&self) -> Result<(CoreClient<Channel>, Busy), String> {
        self.0.busy.fetch_add(1, Ordering::SeqCst);
        let busy = Busy(self.0.clone());
        let mut module = self.0.module.lock().await;
        if let Some(running) = module.as_mut()
            && running.process.try_wait().ok().flatten().is_none()
        {
            return Ok((running.client.clone(), busy));
        }
        let started = start_module(&self.0.cli).await?;
        let mut client = started.client.clone();
        let settings = self.0.settings.lock().unwrap().clone();
        if let Some(json) = settings {
            client.change_hiddify_settings(ChangeHiddifySettingsRequest { hiddify_settings_json: json }).await.map_err(|e| e.message().to_string())?;
        }
        if let Some(f) = self.0.on_start.lock().unwrap().as_ref() {
            f(client.clone());
        }
        *module = Some(started);
        Ok((client, busy))
    }

    /// Gives this core the settings, without the TUN, which the VPN service owns: it builds profiles
    /// and downloads through the fetch routes with them. Kept for the next module while none runs:
    /// a changed setting starts no core.
    pub async fn apply(&self, settings: &Settings) -> Result<(), String> {
        let json = settings.core_json(false);
        *self.0.settings.lock().unwrap() = Some(json.clone());
        // busy before the lock: the idle stop either ran already, or waits for this call
        self.0.busy.fetch_add(1, Ordering::SeqCst);
        let _busy = Busy(self.0.clone());
        let Some(mut client) = self.0.module.lock().await.as_ref().map(|m| m.client.clone()) else { return Ok(()) };
        client.change_hiddify_settings(ChangeHiddifySettingsRequest { hiddify_settings_json: json }).await.map(|_| ()).map_err(|e| e.message().to_string())
    }

    /// Reads a profile: its Trojans here, the rest, when there is any, with the core's parser, which checks
    /// that it can run it.
    pub async fn parse(&self, content: &str) -> Result<String, String> {
        match crate::own::take(content) {
            Some(taken) => {
                let parsed = match &taken.rest {
                    Some(rest) => Some(self.parse_others(rest).await?),
                    None => None,
                };
                taken.back(parsed.as_deref())
            }
            None => self.parse_others(content).await,
        }
    }

    async fn parse_others(&self, content: &str) -> Result<String, String> {
        let (mut client, _busy) = self.client().await?;
        let res = client
            .parse(ParseRequest { content: content.into(), ..Default::default() })
            .await
            .map_err(|e| e.message().to_string())?
            .into_inner();
        if res.response_code != hcommon::ResponseCode::Ok as i32 {
            return Err(res.message);
        }
        Ok(res.content)
    }

    /// A config as the engine reads it: one already in the core's JSON (a profile's config as it was
    /// parsed when added, a built-in's placeholder) as it is, so a connect starts no core; anything
    /// else (links, a subscription's text) parsed by the core. The engine checks the config at start.
    pub async fn parsed(&self, content: &str) -> Result<String, String> {
        if is_core_json(content) {
            return Ok(content.to_string());
        }
        self.parse(content).await
    }

    /// One server of Psiphon's lists, by IP: its delay in ms through a Psiphon pinned to it, built in
    /// the core from the settings it was given last (-1 when it did not work), and why it failed.
    pub async fn test_psiphon_server(&self, ip: &str) -> (i32, String) {
        let (mut client, _busy) = match self.client().await {
            Ok(c) => c,
            Err(e) => return (-1, e),
        };
        match client.test_psiphon_server(hcore::UrlTestRequest { tag: ip.into(), ..Default::default() }).await {
            Ok(res) => {
                let info = res.into_inner();
                if info.error.is_empty() && info.url_test_delay > 0 { (info.url_test_delay, String::new()) } else { (-1, info.error) }
            }
            Err(e) => (-1, e.message().to_string()),
        }
    }

    /// Connects a profile through the installed VPN service, as the current app does on Linux in
    /// every mode: the proxy modes run its engine without the TUN. The service is Jiyu's Rust one,
    /// reached directly; waiting is told when it has to be installed first, and the system asks for
    /// the administrator password.
    pub async fn connect(&self, name: &str, content: &str, settings: &Settings, waiting: impl Fn()) -> Result<ServiceClient, String> {
        self.apply(settings).await?;
        // MHR's CA, which the engine ends the apps' TLS with: made here, the engine only reads it
        if !settings.mhr.deployment_ids.is_empty() {
            crate::store::mhr_ca()?;
        }
        let config = self.parsed(content).await?;
        let request = AdminBgStartRequest {
            config_content: config,
            config_name: name.into(),
            settings_json: settings.core_json(true),
            // the downloaded rule-sets: the service cannot read Jiyu's files
            resources: crate::rules::resources(&settings.rule_sets()),
            owner_pid: std::process::id() as i32,
            proxy_only: !settings.inbound.vpn(),
            ..Default::default()
        };
        let (channel, secret) = match service().await {
            Ok(service) => service,
            Err(_) => {
                waiting();
                install_service(&self.0.cli).await?;
                // systemd listens at once; the first connection starts the service
                let mut last = String::new();
                let mut reached = None;
                for _ in 0..25 {
                    match service().await {
                        Ok(service) => {
                            reached = Some(service);
                            break;
                        }
                        Err(e) => last = e,
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                reached.ok_or(last)?
            }
        };
        let mut admin = HiddifyAdminBgClient::with_interceptor(channel.clone(), secret.clone());
        // only what runs is stopped first: a stop of nothing is not free
        let before = admin.status(hcommon::Empty {}).await.map(|r| r.into_inner().message).unwrap_or_default();
        if before == "started" {
            let _ = tokio::time::timeout(Duration::from_secs(15), admin.stop(hcommon::Empty {})).await;
        }
        // the service kills a start still running after a minute
        let started = tokio::time::timeout(Duration::from_secs(70), admin.start(request))
            .await
            .map_err(|_| "The VPN service did not answer in 70 s.".to_string())?
            // the user reads it: the reason, without gRPC's words around it
            .map_err(|e| e.message().trim_start_matches("start background core: ").to_string())?
            .into_inner();
        if started.message != "OK" {
            return Err(if started.message.is_empty() { "Could not start the VPN service.".into() } else { started.message });
        }
        let now = admin.status(hcommon::Empty {}).await.map_err(|e| e.message().to_string())?.into_inner();
        if now.message != "started" {
            return Err(format!("The VPN service started, but its engine is {}.", now.message));
        }
        let handed = self.hand_system_proxy(&now).await;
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
    async fn hand_system_proxy(&self, status: &adminbgservice::AdminBgResponse) -> Result<(), String> {
        if status.system_proxy.is_empty() {
            return Ok(());
        }
        let request = SetSystemProxyEnabledRequest { is_enabled: true, address: status.system_proxy.clone(), support_socks: status.system_proxy_socks };
        let (mut client, _busy) = self.client().await?;
        let res = client.set_system_proxy_enabled(request).await.map_err(|e| e.message().to_string())?.into_inner();
        if res.code != hcommon::ResponseCode::Ok as i32 {
            return Err(res.message);
        }
        self.0.system_proxy.store(true, Ordering::SeqCst);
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

    /// Ends the tunnel in the VPN service, which unloads its engine, and puts the system proxy back.
    pub async fn disconnect(&self) {
        if self.0.system_proxy.load(Ordering::SeqCst) {
            if let Ok((mut client, _busy)) = self.client().await {
                let off = client.set_system_proxy_enabled(SetSystemProxyEnabledRequest { is_enabled: false, ..Default::default() });
                if let Err(e) = tokio::time::timeout(Duration::from_secs(5), off).await {
                    eprintln!("system proxy: {e}");
                }
            }
            self.0.system_proxy.store(false, Ordering::SeqCst);
        }
        if let Ok((channel, secret)) = service().await {
            let mut admin = HiddifyAdminBgClient::with_interceptor(channel, secret);
            if let Err(e) = tokio::time::timeout(Duration::from_secs(20), admin.stop(hcommon::Empty {})).await {
                eprintln!("disconnect: {e}");
            }
        }
    }

    /// Ends the user's core with the app.
    pub async fn close(&self) {
        if let Some(module) = self.0.module.lock().await.take() {
            stop_module(module).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_json_skips_the_parse() {
        assert!(is_core_json(r#"{"outbounds":[{"type":"socks","tag":"a"}]}"#));
        assert!(is_core_json(r#"{"endpoints":[{"type":"wireguard","tag":"w"}]}"#));
        assert!(is_core_json(&crate::argo::placeholder("WARP")));
        assert!(!is_core_json("vless://x@1.2.3.4:443#a"));
        assert!(!is_core_json(r#"{"proxies":[]}"#), "Clash YAML as JSON is the core's to read");
        assert!(!is_core_json("[1,2]"));
    }

    fn rss_kb(pid: u32) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        status.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0)
    }

    /// Trojans and VLESSes among what the core reads, in every form it comes in: each back in its place, read here, and no
    /// core for a profile of them alone. Run it as module_on_demand.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn ours_beside_the_cores() {
        let core = Core::start().await.expect("JiyuCli");
        core.parse("trojan://p@t.test:443#alone").await.unwrap();
        assert!(core.0.module.lock().await.is_none(), "no core for a Trojan");
        let hy2 = "hy2://p@10.0.0.1:443?sni=example.com";
        let links = format!("{hy2}#a\ntrojan://p@t.test:443?type=ws&path=/w#same\n{hy2}#b -> trojan://p@t2.test:443#same");
        let clash = "proxies:\n  - {name: same, type: trojan, server: t.test, port: 443, password: p}\n  - {name: s, type: ss, server: 10.0.0.2, port: 1, cipher: aes-128-gcm, password: p, dialer-proxy: same}\n  - {name: same, type: trojan, server: t2.test, port: 443, password: p}\n";
        let xray = r#"{"outbounds":[{"protocol":"trojan","tag":"same","settings":{"servers":[{"address":"t.test","port":443,"password":"p"}]},"streamSettings":{"security":"tls"}},{"protocol":"shadowsocks","tag":"s","settings":{"address":"10.0.0.2","port":1,"method":"aes-128-gcm","password":"p"}}]}"#;
        let sing_box = r#"{"outbounds":[{"type":"socks","tag":"s","server":"10.0.0.2","server_port":1,"detour":"same"},{"type":"trojan","tag":"same","server":"t.test","server_port":443,"password":"p"}]}"#;
        // the same with each a VLESS
        let vless = |content: &str| content.replace("trojan://p@", "vless://p@").replace("\"trojan\"", "\"vless\"").replace("type: trojan", "type: vless").replace("port: 443, password: p", "port: 443, uuid: p").replace("\"port\":443,\"password\":\"p\"}]", "\"port\":443,\"id\":\"p\"}]").replace("\"server_port\":443,\"password\"", "\"server_port\":443,\"uuid\"");
        let vless = [(links.as_str(), 2), (clash, 2), (xray, 1), (sing_box, 1)].map(|(content, n)| (vless(content), n));
        let vless = vless.iter().map(|(content, n)| (content.as_str(), *n));
        for (content, trojans) in [(links.as_str(), 2), (clash, 2), (xray, 1), (sing_box, 1)].into_iter().chain(vless) {
            let parsed: serde_json::Value = serde_json::from_str(&core.parse(content).await.unwrap_or_else(|e| panic!("{content}: {e}"))).unwrap();
            let all = parsed["outbounds"].as_array().unwrap();
            println!("{}", serde_json::to_string(all).unwrap());
            let own = |o: &serde_json::Value| o["type"] == "trojan" || o["type"] == "vless";
            let ours: Vec<_> = all.iter().filter(|o| own(o)).collect();
            assert_eq!(ours.len(), trojans, "{content}");
            assert!(ours.iter().all(|o| (o["password"] == "p" || o["uuid"] == "p") && o["server"].as_str().unwrap().ends_with(".test") && o["tag"].as_str().unwrap().starts_with("same")));
            assert!(trojans < 2 || ours[0]["tag"] != ours[1]["tag"], "each its own name");
            assert!(!parsed.to_string().contains("jiyu_own"), "no placeholder left");
            let others = all.iter().filter(|o| !own(o)).count();
            assert!(others > 0, "{content}");
            // what goes through one still does
            for o in all.iter().filter(|o| o.get("detour").is_some()) {
                assert!(all.iter().any(|t| t["tag"] == o["detour"]), "{o}");
            }
        }
        core.close().await;
    }

    /// The core starts at the first call that needs it, and stops once idle. It needs JiyuCli
    /// (JIYU_CORE) and port 17178: run it in a namespace of its own, with a data folder of its own:
    /// XDG_DATA_HOME=$(mktemp -d) JIYU_CORE=$PWD/target/core/JiyuCli unshare -rn sh -c 'ip link set lo up; <test binary> --ignored --nocapture'
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn module_on_demand() {
        let core = Core::start().await.expect("JiyuCli");
        assert!(core.0.module.lock().await.is_none(), "no core before a call");
        core.apply(&Settings::default()).await.unwrap();
        assert!(core.0.module.lock().await.is_none(), "settings start no core");

        let began = Instant::now();
        let parsed = core.parse("hy2://p@10.0.0.1:443?sni=example.com#probe").await;
        println!("first call, core started, ms: {}", began.elapsed().as_millis());
        assert!(parsed.expect("parse").contains("10.0.0.1"));
        let pid = core.0.module.lock().await.as_ref().and_then(|m| m.process.id()).unwrap();
        println!("core rss after a parse kb: {}", rss_kb(pid));
        let began = Instant::now();
        core.parse("hy2://p@10.0.0.2:443?sni=example.com#b").await.unwrap();
        println!("next call, core running, ms: {}", began.elapsed().as_millis());

        tokio::time::sleep(IDLE_AFTER * 2 + Duration::from_secs(1)).await;
        assert!(core.0.module.lock().await.is_none(), "the idle core stopped");
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists(), "its process is gone");
        // and starts again, with the settings it was given
        core.parse("hy2://p@10.0.0.3:443?sni=example.com#c").await.unwrap();
        core.close().await;
    }
}
