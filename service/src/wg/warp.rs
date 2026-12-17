//! WARP's device and peer before the Rust engine starts (the core's warp endpoint: h_profiles.go,
//! chainWarpEndpointSource, warpPeerEndpoint): the device registered once for the license and kept in
//! warp.json in the service's folder, and the peer from the hop's source: Cloudflare's assigned one
//! (profile), the user's (custom), or a scan's (scan, the last one that answered tried first).

use super::plan::{Peer, Plan};
use jiyu_net::proton::Transport;
use jiyu_net::warp::{Device, Scanner};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

fn store() -> PathBuf {
    crate::data_dir().join("warp.json")
}

fn load() -> Value {
    std::fs::read(store()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| json!({}))
}

/// Saves the devices and the last peer, owner-only: the device's key and token are in it.
fn save(v: &Value) {
    let path = store();
    let tmp = path.with_extension("tmp");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, v.to_string().as_bytes()))
        .and_then(|_| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        eprintln!("{}: WARP: the device was not saved: {e}", crate::SERVICE);
    }
}

/// Where the peer comes from (chainWarpEndpointSource for the unblocker hop, which the profile is).
fn source(w: &Value) -> &'static str {
    let text = |k: &str| w.get(k).and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    let clean_ip = text("clean-ip");
    let source = match text("endpoint").as_str() {
        "" => match clean_ip.as_str() {
            "" | "auto" | "auto4" | "auto6" | "default" | "random" => "scan",
            _ => "custom",
        },
        "profile" => "profile",
        "custom" => "custom",
        _ => "scan",
    };
    if source == "custom" && clean_ip.is_empty() { "scan" } else { source }
}

/// The device for this license: the kept one, or a new one registered and kept.
async fn device(license: &str, saved: &mut Value) -> Result<Device, String> {
    let devices: Vec<Device> = saved.get("devices").and_then(Value::as_array).map(|a| a.iter().filter_map(Device::from_json).collect()).unwrap_or_default();
    if let Some(d) = devices.iter().find(|d| d.license == license) {
        return Ok(d.clone());
    }
    eprintln!("{}: WARP: registering a device", crate::SERVICE);
    let d = jiyu_net::warp::register(license).await?;
    let mut list: Vec<Value> = devices.iter().map(Device::to_json).collect();
    list.push(d.to_json());
    saved["devices"] = json!(list);
    save(saved);
    Ok(d)
}

fn bind(peer: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    super::tunnel::marked_udp(peer)
}

/// The MASQUE device for this license: the kept one, or a new device whose key is enrolled for MASQUE
/// (a device of its own: the enrollment replaces its WireGuard key).
async fn masque_keys(license: &str, saved: &mut Value) -> Result<jiyu_net::masque::Keys, String> {
    let kept = saved.get("masque").and_then(Value::as_array).cloned().unwrap_or_default();
    if let Some(k) = kept.iter().find(|k| k.get("license").and_then(Value::as_str) == Some(license)).and_then(jiyu_net::masque::Keys::from_json) {
        return Ok(k);
    }
    eprintln!("{}: WARP: registering a MASQUE device", crate::SERVICE);
    let device = jiyu_net::warp::register(license).await?;
    let keys = jiyu_net::masque::enroll(&device.id, &device.token).await?;
    let mut entry = keys.to_json();
    entry["license"] = json!(license);
    entry["id"] = json!(device.id);
    entry["token"] = json!(device.token);
    let mut list = kept;
    list.push(entry);
    saved["masque"] = json!(list);
    save(saved);
    Ok(keys)
}

/// Fills a WARP plan's key, addresses and peer. Err: the Go engine runs it (it registers and scans itself).
pub async fn prepare(plan: &mut Plan) -> Result<(), String> {
    let Some(w) = plan.warp.clone() else { return Ok(()) };
    let license = w.get("license-key").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let mut saved = load();
    if let Some(masque) = plan.masque.as_mut() {
        let keys = masque_keys(&license, &mut saved).await?;
        let v4 = keys.v4.parse::<std::net::Ipv4Addr>().ok().map(|a| (std::net::IpAddr::V4(a), 32));
        let v6 = keys.v6.parse::<std::net::Ipv6Addr>().ok().map(|a| (std::net::IpAddr::V6(a), 128));
        plan.addresses = v4.into_iter().chain(v6).collect();
        masque.keys = Some(keys);
        return Ok(());
    }
    let device = device(&license, &mut saved).await?;
    let peer: SocketAddr = match source(&w) {
        "custom" => {
            let host = w.get("clean-ip").and_then(Value::as_str).unwrap_or("").trim();
            let port = w.get("clean-port").and_then(Value::as_u64).filter(|&p| p > 0).map(|p| p as u16).or(device.assigned().map(|a| a.port())).unwrap_or(2408);
            tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await.ok().and_then(|mut a| a.next()).ok_or(format!("WARP: no address for {host}"))?
        }
        "profile" => device.assigned().ok_or("WARP: the device has no peer")?,
        _ => {
            let scanner = Scanner::from_settings(w.get("scanner").unwrap_or(&Value::Null));
            let noise = plan.noise.as_ref();
            let last = saved.get("last").and_then(Value::as_str).and_then(|l| l.parse::<SocketAddr>().ok());
            let mut found = None;
            if let Some(last) = last
                && jiyu_net::warp::probe(last, &device.private_key, &device.peer_key, noise, scanner.timeout, &bind).await.is_ok()
            {
                found = Some(last);
            }
            if found.is_none() {
                eprintln!("{}: WARP: scanning for a peer", crate::SERVICE);
                let v6 = scanner.cidrs.iter().all(|c| c.0.is_ipv6());
                found = jiyu_net::warp::scan(&scanner, &device.private_key, &device.peer_key, noise, v6, &bind).await.map(|r| r.0);
                if let Some(peer) = found {
                    saved["last"] = json!(peer.to_string());
                    save(&saved);
                }
            }
            // none answered: the assigned one, as the core's scanner falls back
            found.or(device.assigned()).ok_or("WARP: no peer answered")?
        }
    };
    eprintln!("{}: WARP: peer {peer}", crate::SERVICE);
    plan.private_key = device.private_key;
    plan.addresses = device.addresses();
    plan.peers = vec![Peer {
        host: peer.ip().to_string(),
        port: peer.port(),
        public_key: device.peer_key,
        transport: Transport::Udp,
        server_name: String::new(),
        hello: None,
        tricks: Default::default(),
    }];
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unblockers_sources() {
        assert_eq!(source(&json!({})), "scan", "the unblocker scans by default");
        assert_eq!(source(&json!({"endpoint": "profile"})), "profile");
        assert_eq!(source(&json!({"endpoint": "custom", "clean-ip": "162.159.192.1"})), "custom");
        assert_eq!(source(&json!({"endpoint": "custom"})), "scan", "custom with no address");
        assert_eq!(source(&json!({"clean-ip": "auto4"})), "scan");
        assert_eq!(source(&json!({"clean-ip": "1.2.3.4"})), "custom");
    }

    #[tokio::test]
    async fn a_kept_device_is_used_again() {
        let dir = std::env::temp_dir().join(format!("jiyu-warp-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("JIYU_SERVICE_DATA", &dir) };
        let answer = json!({"id": "d", "token": "t", "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "license": "L", "v4": "172.16.0.2", "v6": "",
            "peer_key": jiyu_net::warp::PEER_KEY, "host": "engage.cloudflareclient.com:2408", "peer_v4": "162.159.192.1:0", "peer_v6": "", "ports": [2408]});
        save(&json!({"devices": [answer]}));
        let mut saved = load();
        assert_eq!(device("L", &mut saved).await.unwrap().id, "d");
        let mut plan = Plan { warp: Some(json!({"license-key": "L", "endpoint": "profile"})), ..super::super::plan::tests_plan() };
        prepare(&mut plan).await.unwrap();
        assert_eq!((plan.peers[0].host.as_str(), plan.peers[0].port, plan.addresses.len()), ("162.159.192.1", 2408, 1));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(store()).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }
}
