//! Drives a running jiyu-service as Jiyu does, and measures it: a connect (the engine module loaded),
//! the engine's API through the service, the calls it refuses, a disconnect (the module ended).
//! For tests in a namespace of their own (see service/tests/netns.sh); prints `name: value` lines.
//! Env: JIYU_SERVICE_LISTEN (127.0.0.1:18030), JIYU_SERVICE_DATA (the secret's folder), SERVICE_PID,
//! KILL_SWITCH=1 to ask for the kill switch.
//! Or one step at a time, for the engine tests (service/tests/wg.sh): `probe start` (SETTINGS and
//! CONFIG as JSON, OWNER_PID), `probe streams` (the API's numbers, connections and log), `probe stop`;
//! `probe delay` is the app's URL test of SETTINGS and CONFIG, with no service.
//! SPOOF: one of jiyu_net::spoof::MODES, which SETTINGS gets, with a web request.

use std::time::{Duration, Instant};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::transport::Channel;

mod proto {
    pub mod hcommon {
        tonic::include_proto!("hcommon");
    }
    pub mod adminbgservice {
        tonic::include_proto!("adminbgservice");
    }
    #[allow(dead_code)]
    pub mod hcore {
        tonic::include_proto!("hcore");
    }
}
use proto::adminbgservice::AdminBgStartRequest;
use proto::adminbgservice::hiddify_admin_bg_client::HiddifyAdminBgClient;
use proto::hcommon::Empty;
use proto::hcore::core_client::CoreClient;

#[derive(Clone)]
struct Secret(MetadataValue<Ascii>);
impl Interceptor for Secret {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut().insert("x-hiddify-secret", self.0.clone());
        Ok(req)
    }
}

/// SETTINGS, with the spoof that SPOOF says.
fn settings() -> String {
    let settings = std::env::var("SETTINGS").unwrap_or_default();
    let Ok(mode) = std::env::var("SPOOF") else { return settings };
    let mut settings: serde_json::Value = serde_json::from_str(&settings).expect("SETTINGS");
    settings["spoof"] = serde_json::json!({"enabled": true, "mode": mode, "http": true});
    settings.to_string()
}

fn rss_kb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

fn children(parent: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // the ppid is the 2nd field after the name's closing parenthesis
        let ppid = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)?.parse::<u32>().ok());
        if ppid == Some(parent) {
            out.push(pid);
        }
    }
    out
}

async fn step(step: &str, admin: &mut HiddifyAdminBgClient<tonic::service::interceptor::InterceptedService<Channel, Secret>>, core: &mut CoreClient<tonic::service::interceptor::InterceptedService<Channel, Secret>>) {
    match step {
        "start" => {
            let env = |k: &str| std::env::var(k).unwrap_or_default();
            let owner = env("OWNER_PID").parse().unwrap_or(std::process::id() as i32);
            let start = AdminBgStartRequest { config_content: env("CONFIG"), config_name: "wg".into(), settings_json: settings(), owner_pid: owner, ..Default::default() };
            let began = Instant::now();
            match admin.start(start).await {
                Ok(r) => println!("start: {} in {} ms", r.into_inner().message, began.elapsed().as_millis()),
                Err(e) => {
                    println!("start failed: {}", e.message());
                    std::process::exit(1);
                }
            }
        }
        // the delay the service's own test has
        "test" => {
            let env = |k: &str| std::env::var(k).unwrap_or_default();
            match admin.test(AdminBgStartRequest { config_content: env("CONFIG"), settings_json: settings(), ..Default::default() }).await {
                Ok(r) => println!("delay ms: {}", r.into_inner().message),
                Err(e) => println!("no delay: {}", e.message()),
            }
        }
        // what Home and the Traffic page show, each second, for SECONDS
        "speeds" => {
            let seconds = std::env::var("SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
            let mut info = core.get_system_info_stream(Empty {}).await.expect("the numbers").into_inner();
            let mut list = core.connections_info(Empty {}).await.expect("the connections").into_inner();
            for _ in 0..seconds {
                let (Ok(Some(all)), Ok(Some(each))) = (info.message().await, list.message().await) else { break };
                let (up, down) = each.items.iter().fold((0, 0), |sum, c| (sum.0 + c.upload_speed, sum.1 + c.download_speed));
                for c in each.items.iter().filter(|c| c.kind == "direct") {
                    println!("direct: {} pid {} {} up {} down {}", c.process, c.pid, c.host, c.upload, c.download);
                }
                println!("speed KB/s up {} down {}, of the connections up {} down {}", all.uplink / 1000, all.downlink / 1000, up / 1000, down / 1000);
            }
        }
        "stop" => {
            let began = Instant::now();
            let stopped = admin.stop(Empty {}).await.expect("stop").into_inner().message;
            println!("stop: {stopped} in {} ms", began.elapsed().as_millis());
        }
        _ => {
            let info = core.get_system_info(Empty {}).await.expect("system info").into_inner();
            println!("total up {} down {}, connections {}, profile {}", info.uplink_total, info.downlink_total, info.connections_out, info.current_profile);
            let list = tokio::time::timeout(Duration::from_secs(3), async { core.connections_info(Empty {}).await.ok()?.into_inner().message().await.ok()? }).await;
            for c in list.ok().flatten().map(|l| l.items).unwrap_or_default() {
                println!("connection: {} pid {} {} {} up {} down {}", c.process, c.pid, c.host, c.kind, c.upload, c.download);
            }
            let mut log = core.log_listener(proto::hcore::LogRequest::default()).await.expect("log").into_inner();
            while let Ok(Ok(Some(line))) = tokio::time::timeout(Duration::from_millis(500), log.message()).await {
                println!("log: {}", line.message);
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("delay") {
        let env = |name: &str| std::env::var(name).unwrap_or_default();
        let settings = serde_json::from_str(&settings()).expect("SETTINGS");
        let data = std::path::PathBuf::from(env("DATA"));
        return match jiyu_net::url_test::delay(&settings, &env("CONFIG"), &data).await {
            Ok(delay) => println!("delay ms: {}", delay.as_millis()),
            Err(e) => {
                println!("no delay: {e}");
                std::process::exit(1);
            }
        };
    }
    let listen = std::env::var("JIYU_SERVICE_LISTEN").unwrap_or_else(|_| "127.0.0.1:18030".into());
    let data = std::env::var("JIYU_SERVICE_DATA").unwrap_or_else(|_| "/var/lib/jiyu-admin-bgservice".into());
    let service_pid: u32 = std::env::var("SERVICE_PID").ok().and_then(|p| p.parse().ok()).unwrap_or(0);
    let secret = std::fs::read_to_string(format!("{data}/control.secret")).expect("the secret");
    let channel = Channel::from_shared(format!("http://{listen}")).unwrap().connect().await.expect("reach the service");
    let good = Secret(secret.trim().parse().unwrap());
    let mut admin = HiddifyAdminBgClient::with_interceptor(channel.clone(), good.clone());
    let mut core = CoreClient::with_interceptor(channel.clone(), good.clone());
    if let Some(name) = std::env::args().nth(1) {
        return step(&name, &mut admin, &mut core).await;
    }

    let status = admin.status(Empty {}).await.expect("status").into_inner().message;
    println!("status before: {status}");
    println!("service rss idle kb: {}", rss_kb(service_pid));
    println!("engine modules idle: {}", children(service_pid).len());

    let bad = Secret("x".repeat(64).parse().unwrap());
    let refused = HiddifyAdminBgClient::with_interceptor(channel.clone(), bad).status(Empty {}).await;
    println!("wrong secret: {:?}", refused.err().map(|e| e.code()));
    let parse = core.parse(proto::hcore::ParseRequest::default()).await;
    println!("parse through the service: {:?}", parse.err().map(|e| e.code()));
    let early = core.get_system_info(Empty {}).await;
    println!("engine call with no engine: {:?}", early.err().map(|e| e.code()));

    let kill_switch = std::env::var("KILL_SWITCH").as_deref() == Ok("1");
    let settings = serde_json::json!({
        "kill-switch": kill_switch,
        "log-level": "warn",
        "log-file": "/dev/null",
        // the namespace has no network: nothing to look up or test
        "remote-dns-address": "udp://10.1.1.1",
        "direct-dns-address": "udp://10.1.1.2",
    });
    let config = serde_json::json!({
        "outbounds": [{"type": "socks", "tag": "probe-socks", "server": "10.9.9.9", "server_port": 1080}]
    });
    let start = AdminBgStartRequest {
        config_content: config.to_string(),
        config_name: "probe".into(),
        settings_json: settings.to_string(),
        owner_pid: std::process::id() as i32,
        ..Default::default()
    };
    let began = Instant::now();
    let started = admin.start(start).await;
    println!("connect ms: {}", began.elapsed().as_millis());
    match started {
        Ok(r) => println!("start: {}", r.into_inner().message),
        Err(e) => {
            println!("start failed: {}", e.message());
            std::process::exit(1);
        }
    }
    println!("status connected: {}", admin.status(Empty {}).await.expect("status").into_inner().message);
    let modules = children(service_pid);
    println!("engine modules connected: {}", modules.len());
    let info = core.get_system_info(Empty {}).await.map(|r| r.into_inner());
    println!("engine call through the service: {}", if info.is_ok() { "ok" } else { "failed" });
    // the Traffic and Logs pages' streams, through the service
    let streamed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = core.connections_info(Empty {}).await?.into_inner();
        stream.message().await
    })
    .await;
    println!("engine stream through the service: {}", if matches!(streamed, Ok(Ok(Some(_)))) { "ok" } else { "failed" });
    tokio::time::sleep(Duration::from_secs(2)).await;
    println!("service rss connected kb: {}", rss_kb(service_pid));
    for pid in &modules {
        println!("engine module rss connected kb: {}", rss_kb(*pid));
    }

    let began = Instant::now();
    let stopped = admin.stop(Empty {}).await.expect("stop").into_inner().message;
    println!("disconnect ms: {} ({stopped})", began.elapsed().as_millis());
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!("engine modules after disconnect: {}", children(service_pid).len());
    println!("status after: {}", admin.status(Empty {}).await.expect("status").into_inner().message);
    println!("service rss after kb: {}", rss_kb(service_pid));
}
