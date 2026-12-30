//! Jiyu's own VPN service (service/), which runs every tunnel: installed, started and stopped over its gRPC API
//! (proto/).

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
#[cfg(unix)]
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
#[cfg(unix)]
use tokio::process::Command;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

// beside Hiddify's own
const SERVICE_PORT: u16 = 18030;
#[cfg(unix)]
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

/// The tunnel, as the app starts and stops it.
#[derive(Default)]
pub struct Core {
    // Restore the desktop user's proxy configuration on disconnect.
    system_proxy: Mutex<Option<crate::system_proxy::SystemProxy>>,
}

/// The VPN service's API and its secret.
async fn service() -> Result<(Channel, Secret), String> {
    #[cfg(unix)]
    let secret = std::fs::read_to_string(SERVICE_SECRET);
    #[cfg(windows)]
    let secret = std::fs::read_to_string(crate::windows::service_secret());
    let secret = secret.map_err(|e| format!("VPN service secret: {e}"))?;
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

/// The engine's own JSON: an object with its outbounds or endpoints.
fn is_core_json(content: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| v.as_object().map(|o| o.contains_key("outbounds") || o.contains_key("endpoints")))
        .unwrap_or(false)
}

/// Root's and nobody else's to change: pkexec runs it as root.
#[cfg(unix)]
fn root_owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let only_root = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    only_root(path) && path.parent().is_some_and(only_root)
}

/// Installs the VPN service, asking for the administrator's password: the package does it, and
/// this is for a service that is gone (removed by hand, a system without systemd at install).
#[cfg(unix)]
async fn install_service() -> Result<(), String> {
    let installer = Path::new("/opt/jiyu/jiyu-service");
    if !root_owned(installer) {
        return Err(format!("The VPN service is not installed, and {} is not root's to run: install Jiyu's .deb.", installer.display()));
    }
    // SAFETY: getuid cannot fail
    let uid = unsafe { libc::getuid() }.to_string();
    let output = Command::new("pkexec").arg(installer).args(["install", &uid]).output().await.map_err(|e| format!("pkexec: {e}"))?;
    match output.status.code() {
        Some(0) => Ok(()),
        // pkexec: the dialog was dismissed, or the password refused
        Some(126 | 127) => Err("Permission denied.".into()),
        _ => Err(format!("Could not install the VPN service: {}", String::from_utf8_lossy(&output.stderr).trim())),
    }
}

/// The same on Windows, where the installer does it: for a service that is gone, or was stopped by hand.
#[cfg(windows)]
async fn install_service() -> Result<(), String> {
    let installer = crate::windows::service_program().map_err(|e| e.to_string())?;
    if !installer.exists() {
        return Err(format!("The VPN service is not installed, and {} is not there: install Jiyu again.", installer.display()));
    }
    let asked = tokio::task::spawn_blocking(move || crate::windows::as_administrator(&installer, "install")).await.map_err(|e| e.to_string())?;
    match asked.map_err(|e| format!("Could not install the VPN service: {e}"))? {
        Some(0) => Ok(()),
        None => Err("Permission denied.".into()),
        Some(code) => Err(format!("Could not install the VPN service ({code}): install Jiyu again.")),
    }
}

/// What the profile Auto tries while a connect of the service's is under way; "" for the others.
pub async fn says() -> String {
    let Ok((channel, secret)) = service().await else { return String::new() };
    HiddifyAdminBgClient::with_interceptor(channel, secret).status(hcommon::Empty {}).await.map(|r| r.into_inner().says).unwrap_or_default()
}

/// The delay in ms the service's own test has (its rpc Test), for what this process may not open; `server`: of that
/// Argo server alone.
pub async fn service_delay(settings: &serde_json::Value, config: &str, server: &str) -> Result<u64, String> {
    let (channel, secret) = service().await?;
    let request = AdminBgStartRequest { settings_json: settings.to_string(), config_content: config.into(), config_name: server.into(), ..Default::default() };
    let mut admin = HiddifyAdminBgClient::with_interceptor(channel, secret);
    let answer = tokio::time::timeout(Duration::from_secs(120), admin.test(request)).await.map_err(|_| "The VPN service did not answer in 120 s.".to_string())?;
    answer.map_err(|e| e.message().to_string())?.into_inner().message.parse().map_err(|_| "The VPN service answered no delay.".into())
}

impl Core {
    /// Previously normalized profiles and built-in placeholders can go straight to the engine.
    pub fn parsed(content: &str) -> Result<String, String> {
        if is_core_json(content) {
            return Ok(content.to_string());
        }
        jiyu_net::import::parse(content).map(|config| config.to_string())
    }

    /// Connects a profile through the installed VPN service, as Hiddify does on Linux in
    /// every mode: the proxy modes run its engine without the TUN. The service is Jiyu's Rust one,
    /// reached directly; waiting is told when it has to be installed first, and the system asks for
    /// the administrator password.
    pub async fn connect(&self, name: &str, content: &str, settings: &Settings, waiting: impl Fn()) -> Result<ServiceClient, String> {
        // MHR's CA, which the engine ends the apps' TLS with: made here, the engine only reads it
        if !settings.mhr.deployment_ids.is_empty() {
            crate::store::mhr_ca()?;
        }
        let config = Self::parsed(content)?;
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
                install_service().await?;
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
        // each way in has a limit of its own, and Tor's the first time is the longest
        let within = jiyu_net::tor::FIRST + Duration::from_secs(15);
        let started = tokio::time::timeout(within, admin.start(request))
            .await
            .map_err(|_| format!("The VPN service did not answer in {} s.", within.as_secs()))?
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
        let handed = if settings.inbound.mode == "system-proxy" && now.system_proxy.is_empty() {
            Err("The VPN service did not open a system proxy listener".into())
        } else {
            self.hand_system_proxy(&now).await
        };
        // the system proxy mode is pointless without it; beside the TUN it is only a convenience
        if let Err(e) = handed {
            if settings.inbound.mode == "system-proxy" {
                let _ = admin.stop(hcommon::Empty {}).await;
                return Err(format!("Could not set the system proxy: {e}"));
            }
            eprintln!("system proxy: {e}");
        }
        Ok(CoreClient::with_interceptor(channel, secret))
    }

    /// Apply desktop settings in the user's session.
    async fn hand_system_proxy(&self, status: &adminbgservice::AdminBgResponse) -> Result<(), String> {
        let previous = self.system_proxy.lock().unwrap().take();
        let address = status.system_proxy.clone();
        let socks = status.system_proxy_socks;
        let proxy = tokio::task::spawn_blocking(move || {
            drop(previous);
            if address.is_empty() { return Ok(None) }
            crate::system_proxy::SystemProxy::enable(&address, socks).map(Some)
        }).await.map_err(|e| e.to_string())??;
        *self.system_proxy.lock().unwrap() = proxy;
        Ok(())
    }

    /// Lifts a kill switch turned off, at once: the service applies the kill switch of a reload
    /// first, then refuses the reload itself while no engine runs or without a config (Hiddify's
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
        let proxy = self.system_proxy.lock().unwrap().take();
        let _ = tokio::task::spawn_blocking(move || drop(proxy)).await;
        if let Ok((channel, secret)) = service().await {
            let mut admin = HiddifyAdminBgClient::with_interceptor(channel, secret);
            if let Err(e) = tokio::time::timeout(Duration::from_secs(20), admin.stop(hcommon::Empty {})).await {
                eprintln!("disconnect: {e}");
            }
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
        assert!(!is_core_json(r#"{"proxies":[]}"#), "Clash JSON requires import normalization");
        assert!(!is_core_json("[1,2]"));
    }

    #[test]
    fn mixed_profiles_import_without_the_go_module() {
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
            let parsed: serde_json::Value = jiyu_net::import::parse(content).unwrap_or_else(|e| panic!("{content}: {e}"));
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
    }
}
