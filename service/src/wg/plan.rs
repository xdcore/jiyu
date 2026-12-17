//! What a connect runs: the Rust engine when the profile is plain WireGuard (a WireGuard config, or
//! Proton over UDP or TCP) in VPN mode with rules on names and addresses only; the Go engine module
//! for everything else. The values are the core's (config/builder.go, proton.go, wireguard_chain.go,
//! wireguard_noise.go), so a profile runs the same tunnel either way.

use super::noise::{self, Noise};
use super::rules::{self, Rule};
use crate::proto::adminbgservice::AdminBgStartRequest;
use base64::Engine as _;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    /// WireGuard over TCP, TunSafe's framing (Proton's WireGuard TCP)
    Tcp,
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub host: String,
    pub port: u16,
    pub public_key: [u8; 32],
    pub transport: Transport,
}

pub struct Plan {
    pub name: String,
    pub private_key: [u8; 32],
    pub addresses: Vec<(IpAddr, u8)>,
    /// the ways to the server, in order: one for a WireGuard config, Proton's to probe
    pub peers: Vec<Peer>,
    pub proton: bool,
    pub preshared: Option<[u8; 32]>,
    pub keepalive: Option<u16>,
    /// WARP's client id in bytes 1 to 3 of every WireGuard message
    pub reserved: Option<[u8; 3]>,
    pub mtu: u16,
    pub noise: Option<Noise>,
    pub remote_dns: SocketAddr,
    pub direct_dns: SocketAddr,
    pub ipv4_only: bool,
    pub rules: Vec<Rule>,
}

/// Cloudflare WARP's server key: a WARP config without a fixed address is the WARP scanner's (Go).
const WARP_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
/// the core's wireGuardDefaultMTU and minWireGuardMTU
const DEFAULT_MTU: u32 = 1408;
const MIN_MTU: u32 = 1000;
/// Proton's tunnel addresses (DefaultWireGuardConfigurationsFactory) and UDP ports (the Windows app's, 443 left out)
const PROTON_ADDRESSES: [(&str, u8); 2] = [("10.2.0.2", 32), ("2a07:b944::2:2", 128)];
const PROTON_UDP_PORTS: [u16; 5] = [88, 1224, 51820, 500, 4500];

fn key(text: &str) -> Result<[u8; 32], String> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or_else(|| "a WireGuard key that is not 32 bytes of base64".to_string())
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_of(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// A DNS server address the engine asks itself: plain UDP to an IP (the core's default, 1.1.1.1).
fn dns_server(text: &str) -> Result<SocketAddr, String> {
    let text = text.trim();
    let host = text.strip_prefix("udp://").unwrap_or(text);
    if host.contains("://") {
        return Err(format!("DNS {text}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    host.parse::<SocketAddr>().map_err(|_| format!("DNS {text}"))
}

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = text.split_once('/').unwrap_or((text, ""));
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { max } else { prefix.parse().ok()? };
    (prefix <= max).then_some((ip, prefix))
}

/// The Rust engine's plan for a start, or why the Go engine runs it.
pub fn plan(start: &AdminBgStartRequest) -> Result<Plan, String> {
    if start.proxy_only {
        return Err("a proxy mode".into());
    }
    let s: Value = serde_json::from_str(&start.settings_json).map_err(|e| format!("settings: {e}"))?;
    if !bool_of(&s, "enable-tun") || bool_of(&s, "router-mode") || bool_of(&s, "set-system-proxy") {
        return Err("not the VPN mode".into());
    }
    if !matches!(str_of(&s, "chain-status"), "" | "off") {
        return Err("a chain hop".into());
    }
    for (setting, what) in [("terminate-tcp", "TCP terminate"), ("local-proxy-in-vpn", "the local proxy in VPN mode"), ("enable-fake-dns", "fake DNS")] {
        if bool_of(&s, setting) {
            return Err(what.into());
        }
    }
    let ipv4_only = match str_of(&s, "ipv6-mode") {
        "ipv4_only" => true,
        "" | "as_is" | "prefer_ipv4" | "prefer_ipv6" => false,
        other => return Err(format!("IPv6 mode {other}")),
    };
    let remote_dns = dns_server(s.get("remote-dns-address").and_then(Value::as_str).unwrap_or("1.1.1.1"))?;
    let direct_dns = dns_server(s.get("direct-dns-address").and_then(Value::as_str).unwrap_or("1.1.1.1"))?;
    let n = s.get("wireguard-noise").cloned().unwrap_or(Value::Null);
    let noise = noise::level(str_of(&n, "level"), str_of(&n, "count"), str_of(&n, "size"), str_of(&n, "delay"))?;
    let max_mtu = s.get("wireguard-mtu").and_then(Value::as_u64).unwrap_or(0) as u32;
    let rules = rules::compile(s.get("route-rule").unwrap_or(&Value::Null), str_of(&s, "region"), &start.resources)?;
    // here direct traffic leaves from the app's own socket, which the kill switch refuses; the Go
    // engine sends it from the service
    if bool_of(&s, "kill-switch") && rules.iter().any(|r| r.action == rules::Action::Direct) {
        return Err("the kill switch with direct rules".into());
    }
    let fit_mtu = |mtu: u32| {
        let mtu = if mtu == 0 { if max_mtu == 0 { DEFAULT_MTU } else { max_mtu.max(MIN_MTU) } } else { mtu };
        (if max_mtu == 0 { mtu } else { mtu.min(max_mtu.max(MIN_MTU)) }) as u16
    };

    let mut plan = match str_of(&s, "builtin-profile") {
        "" => wireguard_config(&start.config_content)?,
        "proton" => proton(&s)?,
        other => return Err(format!("the {other} profile")),
    };
    plan.name = start.config_name.clone();
    plan.mtu = fit_mtu(u32::from(plan.mtu));
    // the noise goes over UDP only; behind a stream it does nothing
    plan.noise = if plan.peers.iter().all(|p| p.transport == Transport::Tcp) { None } else { noise };
    plan.remote_dns = remote_dns;
    plan.direct_dns = direct_dns;
    plan.ipv4_only = ipv4_only;
    plan.rules = rules;
    if plan.peers.iter().any(|p| p.transport == Transport::Tcp) {
        let t = s.get("tls-tricks").cloned().unwrap_or(Value::Null);
        if bool_of(&t, "enable-segment-fragment") || bool_of(&t, "enable-oob") {
            return Err("WireGuard TCP with the TLS tricks' TCP fragments".into());
        }
    }
    Ok(plan)
}

fn empty_plan() -> Plan {
    Plan {
        name: String::new(),
        private_key: [0; 32],
        addresses: vec![],
        peers: vec![],
        proton: false,
        preshared: None,
        keepalive: None,
        reserved: None,
        mtu: 0,
        noise: None,
        remote_dns: SocketAddr::from(([1, 1, 1, 1], 53)),
        direct_dns: SocketAddr::from(([1, 1, 1, 1], 53)),
        ipv4_only: false,
        rules: vec![],
    }
}

/// A profile's config: one WireGuard endpoint, a full tunnel to one peer.
fn wireguard_config(content: &str) -> Result<Plan, String> {
    let c: Value = serde_json::from_str(content).map_err(|_| "a config the Rust engine does not read".to_string())?;
    for o in c.get("outbounds").and_then(Value::as_array).into_iter().flatten() {
        if !matches!(str_of(o, "type"), "direct" | "block" | "dns") {
            return Err(format!("a {} outbound", str_of(o, "type")));
        }
    }
    let endpoints: Vec<&Value> = c.get("endpoints").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    let [e] = endpoints.as_slice() else { return Err("not one WireGuard endpoint".into()) };
    if str_of(e, "type") != "wireguard" {
        return Err(format!("a {} endpoint", str_of(e, "type")));
    }
    let known = ["type", "tag", "address", "private_key", "peers", "mtu", "noise", "system", "name", "listen_port", "workers"];
    if let Some(other) = e.as_object().and_then(|o| o.keys().find(|k| !known.contains(&k.as_str()))) {
        return Err(format!("WireGuard's {other}"));
    }
    let peers: Vec<&Value> = e.get("peers").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    let [p] = peers.as_slice() else { return Err("not one WireGuard peer".into()) };
    let host = str_of(p, "address").trim().to_string();
    let port = p.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    let public = str_of(p, "public_key");
    if matches!(host.to_ascii_lowercase().as_str(), "" | "auto" | "auto4" | "auto6" | "default" | "random") || port == 0 {
        return Err("WireGuard without a fixed server (the WARP scanner's)".into());
    }
    if public.trim() == WARP_KEY && host.parse::<IpAddr>().is_err() {
        return Err("WARP by name (the WARP scanner's)".into());
    }
    let allowed: Vec<&str> = p.get("allowed_ips").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    if !allowed.is_empty() && !allowed.iter().any(|a| a.trim() == "0.0.0.0/0") {
        return Err("WireGuard for some addresses only".into());
    }
    let reserved = match p.get("reserved").and_then(Value::as_array) {
        Some(r) if r.len() == 3 => {
            let b: Vec<u8> = r.iter().filter_map(|v| v.as_u64().map(|x| x as u8)).collect();
            (b.len() == 3 && b != [0, 0, 0]).then(|| [b[0], b[1], b[2]])
        }
        Some(r) if !r.is_empty() => return Err("WireGuard reserved bytes that are not 3".into()),
        _ => None,
    };
    let mut addresses = Vec::new();
    let list: Vec<String> = match e.get("address") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => vec![],
    };
    for a in &list {
        addresses.push(cidr(a).ok_or(format!("WireGuard address {a}"))?);
    }
    if addresses.is_empty() {
        return Err("WireGuard without an address".into());
    }
    let psk = str_of(p, "pre_shared_key");
    Ok(Plan {
        private_key: key(str_of(e, "private_key"))?,
        addresses,
        peers: vec![Peer { host, port, public_key: key(public)?, transport: Transport::Udp }],
        preshared: if psk.is_empty() { None } else { Some(key(psk)?) },
        keepalive: p.get("persistent_keepalive_interval").and_then(Value::as_u64).filter(|&k| k > 0).map(|k| k as u16),
        reserved,
        mtu: e.get("mtu").and_then(Value::as_u64).unwrap_or(0) as u16,
        ..empty_plan()
    })
}

/// Proton's profile (config/proton.go protonEndpoint): its servers' ways over UDP and TCP, in the
/// order its pick tries them. Stealth (TLS) is uTLS's, the Go engine's.
fn proton(s: &Value) -> Result<Plan, String> {
    let p = s.get("proton").cloned().unwrap_or(Value::Null);
    let private = str_of(&p, "private-key");
    let servers: Vec<&Value> = p.get("servers").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    if private.is_empty() || servers.is_empty() {
        return Err("Proton: sign in and pick a server in Settings > Proton".into());
    }
    let protocol = str_of(&p, "protocol");
    let protocols: Vec<(&str, Transport)> = match protocol {
        "" | "auto" => vec![("wireguard-udp", Transport::Udp), ("wireguard-tcp", Transport::Tcp)],
        "wireguard-udp" => vec![("wireguard-udp", Transport::Udp)],
        "wireguard-tcp" => vec![("wireguard-tcp", Transport::Tcp)],
        other => return Err(format!("Proton over {other}")),
    };
    let ports = |key: &str| -> Vec<u16> { p.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_u64().map(|x| x as u16)).collect()).unwrap_or_default() };
    let picked = |key: &str| p.get(key).and_then(Value::as_u64).unwrap_or(0) as u16;
    let mut peers = Vec::new();
    for server in &servers {
        let public = key(str_of(server, "public-key"))?;
        for (name, transport) in &protocols {
            let ip = match transport {
                Transport::Udp => str_of(server, "udp-ip"),
                Transport::Tcp => {
                    let tcp = str_of(server, "tcp-ip");
                    if tcp.is_empty() { str_of(server, "udp-ip") } else { tcp }
                }
            };
            if ip.is_empty() {
                continue;
            }
            let (chosen, mut list) = match transport {
                Transport::Udp => (picked("udp-port"), [ports("udp-ports"), PROTON_UDP_PORTS.to_vec()].concat()),
                Transport::Tcp => (picked("tcp-port"), [ports("tcp-ports"), vec![443]].concat()),
            };
            let usable = |port: u16| port != 0 && port != 53 && !(*transport == Transport::Udp && port == 443);
            if usable(chosen) && protocol == *name {
                list = vec![chosen];
            }
            let mut once: Vec<u16> = Vec::new();
            for port in list {
                if usable(port) && !once.contains(&port) {
                    once.push(port);
                }
            }
            for port in once {
                peers.push(Peer { host: ip.to_string(), port, public_key: public, transport: *transport });
            }
        }
    }
    if peers.is_empty() {
        return Err("Proton: the server has no entry for this protocol".into());
    }
    Ok(Plan {
        private_key: key(private)?,
        addresses: PROTON_ADDRESSES.iter().map(|(a, p)| (a.parse().unwrap(), *p)).collect(),
        peers,
        proton: true,
        keepalive: Some(25),
        ..empty_plan()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = WARP_KEY;

    fn start(settings: Value, config: Value) -> AdminBgStartRequest {
        AdminBgStartRequest { settings_json: settings.to_string(), config_content: config.to_string(), config_name: "p".into(), ..Default::default() }
    }

    fn vpn() -> Value {
        json!({"enable-tun": true, "chain-status": "off", "ipv6-mode": "ipv4_only", "wireguard-noise": {"level": "dht"}, "wireguard-mtu": 0})
    }

    fn wg(peer: Value) -> Value {
        json!({"endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.8.0.2/32", "fd00::2/128"], "private_key": KEY, "peers": [peer]}]})
    }

    #[test]
    fn a_wireguard_config_runs_on_rust() {
        let p = plan(&start(vpn(), wg(json!({"address": "203.0.113.5", "port": 51820, "public_key": KEY, "allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": [1, 2, 3]})))).unwrap();
        assert_eq!(p.peers.len(), 1);
        assert_eq!(p.reserved, Some([1, 2, 3]));
        assert_eq!(p.mtu, 1408);
        assert!(p.noise.is_some() && p.ipv4_only);
        assert_eq!(p.remote_dns, "1.1.1.1:53".parse().unwrap());
    }

    #[test]
    fn the_rest_goes_to_go() {
        let peer = json!({"address": "203.0.113.5", "port": 51820, "public_key": KEY});
        let mut chained = vpn();
        chained["chain-status"] = json!("extra_security");
        assert!(plan(&start(chained, wg(peer.clone()))).is_err());
        let mut doh = vpn();
        doh["remote-dns-address"] = json!("https://1.1.1.1/dns-query");
        assert!(plan(&start(doh, wg(peer.clone()))).is_err());
        let mut warp = vpn();
        warp["builtin-profile"] = json!("wireguard");
        assert!(plan(&start(warp, wg(peer.clone()))).is_err());
        assert!(plan(&start(vpn(), json!({"outbounds": [{"type": "vless", "tag": "v"}]}))).is_err());
        assert!(plan(&start(vpn(), wg(json!({"address": "auto", "port": 0, "public_key": KEY}))))
            .is_err_and(|e| e.contains("WARP")));
        let mut guarded = vpn();
        guarded["kill-switch"] = json!(true);
        assert!(plan(&start(guarded.clone(), wg(peer.clone()))).is_ok(), "the kill switch alone stays on Rust");
        guarded["route-rule"] = json!({"rules": [{"enabled": true, "outbound": "direct", "domain_suffix": [".ir"]}]});
        assert!(plan(&start(guarded, wg(peer.clone()))).is_err_and(|e| e.contains("kill switch")));
        let mut proxy = start(vpn(), wg(peer.clone()));
        proxy.proxy_only = true;
        assert!(plan(&proxy).is_err());
    }

    #[test]
    fn proton_over_udp_and_tcp() {
        let mut s = vpn();
        s["builtin-profile"] = json!("proton");
        s["wireguard-mtu"] = json!(1280);
        s["proton"] = json!({"private-key": KEY, "protocol": "auto", "servers": [{"public-key": KEY, "udp-ip": "198.51.100.1"}], "udp-ports": [51820]});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert!(p.proton && p.mtu == 1280);
        // UDP's ports once each (51820 given and Proton's), then TCP on 443
        let udp: Vec<u16> = p.peers.iter().filter(|x| x.transport == Transport::Udp).map(|x| x.port).collect();
        assert_eq!(udp, vec![51820, 88, 1224, 500, 4500]);
        assert_eq!(p.peers.last().unwrap().transport, Transport::Tcp);
        s["proton"]["protocol"] = json!("wireguard-tls");
        assert!(plan(&start(s.clone(), json!({}))).is_err(), "Stealth is uTLS's");
        s["proton"]["protocol"] = json!("wireguard-tcp");
        s["tls-tricks"] = json!({"enable-segment-fragment": true});
        assert!(plan(&start(s, json!({}))).is_err());
    }
}
