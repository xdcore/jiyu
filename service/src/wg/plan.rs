//! What a connect runs: the Rust engine when the profile is plain WireGuard (a WireGuard config, or
//! Proton over UDP, TCP or Stealth with a browser's TLS) in VPN mode with rules on names and addresses only; the Go engine module
//! for everything else. The values are the core's (config/builder.go, proton.go, wireguard_chain.go,
//! wireguard_noise.go), so a profile runs the same tunnel either way.

use jiyu_net::noise::{self, Noise};
use super::rules::{self, Rule};
use crate::proto::adminbgservice::AdminBgStartRequest;
use base64::Engine as _;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};

pub use jiyu_net::proton::{Peer, Transport};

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
    pub rules: Vec<Rule>,
    /// WARP's options (the unblocker hop's "warp"): its device and peer are found before the start (warp.rs)
    pub warp: Option<Value>,
    /// WARP over MASQUE instead of WireGuard: IP packets over CONNECT-IP, HTTP/2 or HTTP/3
    pub masque: Option<Masque>,
    /// the TLS tricks' fragments on WARP's API and MASQUE's TLS, as the core's applyMASQUETLS
    pub tricks: jiyu_net::fragment::Tricks,
    /// MHR instead of a tunnel: the apps' TCP taken by the engine's stack, their requests relayed
    pub mhr: Option<Mhr>,
    /// the TCP connections to the internet open before the start are closed once it is up
    pub terminate_tcp: bool,
}

/// MASQUE's options and TLS; its key is warp.rs's, at the start.
#[derive(Clone, Debug)]
pub struct Masque {
    pub keys: Option<jiyu_net::masque::Keys>,
    pub options: jiyu_net::masque::Options,
    pub hello: &'static jiyu_net::tls::Hello,
}

/// MHR's relay and the CA that ends the apps' TLS (files the app made in its folder).
#[derive(Clone, Debug)]
pub struct Mhr {
    pub options: jiyu_net::mhr::Options,
    pub certificate: std::path::PathBuf,
    pub key: std::path::PathBuf,
}

/// The TUN's address with MHR: the apps' side of the engine's stack (sing-box's default inet4 address)
const MHR_ADDRESS: (&str, u8) = ("172.19.0.1", 30);

/// Cloudflare WARP's server key: a WARP config without a fixed address is the WARP scanner's (Go).
const WARP_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
/// the core's wireGuardDefaultMTU and minWireGuardMTU
const DEFAULT_MTU: u32 = 1408;
const MIN_MTU: u32 = 1000;
/// Proton's tunnel addresses (DefaultWireGuardConfigurationsFactory)
const PROTON_ADDRESSES: [(&str, u8); 2] = [("10.2.0.2", 32), ("2a07:b944::2:2", 128)];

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
    // MHR answers names with fake addresses itself
    let by_name = str_of(&s, "builtin-profile") == "mhr";
    for (setting, what) in [("local-proxy-in-vpn", "the local proxy in VPN mode"), ("enable-fake-dns", "fake DNS")] {
        if bool_of(&s, setting) && !(by_name && setting == "enable-fake-dns") {
            return Err(what.into());
        }
    }
    let remote_dns = dns_server(s.get("remote-dns-address").and_then(Value::as_str).unwrap_or("1.1.1.1"))?;
    let direct_dns = dns_server(s.get("direct-dns-address").and_then(Value::as_str).unwrap_or("1.1.1.1"))?;
    let n = s.get("wireguard-noise").cloned().unwrap_or(Value::Null);
    let noise = noise::level(str_of(&n, "level"), str_of(&n, "count"), str_of(&n, "size"), str_of(&n, "delay"))?;
    let max_mtu = s.get("wireguard-mtu").and_then(Value::as_u64).unwrap_or(0) as u32;
    let rules = rules::compile(s.get("route-rule").unwrap_or(&Value::Null), str_of(&s, "region"), &start.resources)?;
    let fit_mtu = |mtu: u32| {
        let mtu = if mtu == 0 { if max_mtu == 0 { DEFAULT_MTU } else { max_mtu.max(MIN_MTU) } } else { mtu };
        (if max_mtu == 0 { mtu } else { mtu.min(max_mtu.max(MIN_MTU)) }) as u16
    };

    let mut plan = match str_of(&s, "builtin-profile") {
        "" => wireguard_config(&start.config_content)?,
        "proton" => proton(&s)?,
        "warp" => warp(&s)?,
        "warp_masque" => warp_masque(&s)?,
        "mhr" => mhr(&s)?,
        other => return Err(format!("the {other} profile")),
    };
    plan.name = start.config_name.clone();
    plan.mtu = fit_mtu(u32::from(plan.mtu));
    // the noise goes over UDP only (WireGuard's, or MASQUE's QUIC); behind a stream it does nothing
    let quic = plan.masque.as_ref().is_some_and(|m| m.options.mode != jiyu_net::masque::Mode::H2);
    plan.noise = if plan.peers.iter().all(|p| p.transport != Transport::Udp) && !quic { None } else { noise };
    plan.remote_dns = remote_dns;
    plan.direct_dns = direct_dns;
    plan.rules = rules;
    plan.terminate_tcp = bool_of(&s, "terminate-tcp");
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
        rules: vec![],
        warp: None,
        masque: None,
        tricks: Default::default(),
        terminate_tcp: false,
        mhr: None,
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
        peers: vec![Peer { host, port, public_key: key(public)?, transport: Transport::Udp, server_name: String::new(), hello: None, tricks: Default::default() }],
        preshared: if psk.is_empty() { None } else { Some(key(psk)?) },
        keepalive: p.get("persistent_keepalive_interval").and_then(Value::as_u64).filter(|&k| k > 0).map(|k| k as u16),
        reserved,
        mtu: e.get("mtu").and_then(Value::as_u64).unwrap_or(0) as u16,
        ..empty_plan()
    })
}

/// WARP's profile over WireGuard (config/chain.go addBuiltinProfile: the unblocker hop's options, no
/// detour): its device, key and peer are crate::wg::warp's, at the start. MTU: the setting's, else
/// WARP's 1280 (the core's minWarpMTU).
fn warp(s: &Value) -> Result<Plan, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let mtu = w.get("mtu").and_then(Value::as_u64).filter(|&m| m > 0).unwrap_or(1280) as u16;
    // a peer to be found: UDP, so the noise is kept
    let peer = Peer { host: String::new(), port: 0, public_key: [0; 32], transport: Transport::Udp, server_name: String::new(), hello: None, tricks: Default::default() };
    let tricks = jiyu_net::fragment::Tricks::from_settings(s, false)?;
    Ok(Plan { peers: vec![peer], keepalive: Some(jiyu_net::warp::KEEPALIVE), mtu, warp: Some(w), tricks, ..empty_plan() })
}

/// WARP's profile over MASQUE (the core's warp endpoint in MASQUE mode): HTTP/2, HTTP/3 or both at once,
/// ECH when asked for. TLS is the settings' fingerprint's, with the TLS tricks' fragments on HTTP/2's.
fn warp_masque(s: &Value) -> Result<Plan, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let options = jiyu_net::masque::Options::from_settings(w.get("masque").unwrap_or(&Value::Null))?;
    let masque = Masque { keys: None, options, hello: jiyu_net::tls::hello(str_of(s, "tls-fingerprint")) };
    let mtu = w.get("mtu").and_then(Value::as_u64).filter(|&m| m > 0).unwrap_or(1280) as u16;
    // the edges are the device's, dialed by the tunnel: no WireGuard peer
    let edge = jiyu_net::masque::h2_edge();
    let peer = Peer { host: edge.ip().to_string(), port: edge.port(), public_key: [0; 32], transport: Transport::Tcp, server_name: String::new(), hello: None, tricks: Default::default() };
    let tricks = jiyu_net::fragment::Tricks::from_settings(s, false)?;
    Ok(Plan { peers: vec![peer], mtu, warp: Some(w), masque: Some(masque), tricks, ..empty_plan() })
}

/// The MHR profile (config/mhr.go, its VPN mode as forMHR): no tunnel; the TUN's TCP is the engine's
/// stack's, each connection's requests relayed by name, the names answered with fake addresses, UDP
/// refused (QUIC falls back to TCP).
fn mhr(s: &Value) -> Result<Plan, String> {
    let options = jiyu_net::mhr::Options::from_settings(s)?;
    let path = |k: &str| s.get("mhr").and_then(|m| m.get(k)).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let (certificate, key) = (path("certificate-path"), path("key-path"));
    if certificate.is_empty() || key.is_empty() {
        return Err("MHR: no CA yet; open Settings > MHR".into());
    }
    // no server: the peer is a placeholder no packet goes to
    let peer = Peer { host: "127.0.0.1".into(), port: 0, public_key: [0; 32], transport: Transport::Tcp, server_name: String::new(), hello: None, tricks: Default::default() };
    let address = (MHR_ADDRESS.0.parse::<IpAddr>().map_err(|e| e.to_string())?, MHR_ADDRESS.1);
    Ok(Plan { peers: vec![peer], addresses: vec![address], mtu: 1500, mhr: Some(Mhr { options, certificate: certificate.into(), key: key.into() }), ..empty_plan() })
}

/// Proton's profile (config/proton.go protonEndpoint): its ways, in the order its pick tries them.
fn proton(s: &Value) -> Result<Plan, String> {
    let private = str_of(s.get("proton").unwrap_or(&Value::Null), "private-key");
    let peers: Vec<Peer> = jiyu_net::proton::ways(s)?.into_iter().map(|w| w.1).collect();
    if private.is_empty() {
        return Err("Proton: sign in and pick a server in Settings > Proton".into());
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
        assert!(p.noise.is_some());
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
        guarded["terminate-tcp"] = json!(true);
        let p = plan(&start(guarded, wg(peer.clone()))).unwrap();
        assert!(p.terminate_tcp, "the kill switch with direct rules and TCP terminate: Rust's too");
        let mut proxy = start(vpn(), wg(peer.clone()));
        proxy.proxy_only = true;
        assert!(plan(&proxy).is_err());
    }

    #[test]
    fn warp_over_wireguard_and_masque() {
        let mut s = vpn();
        s["builtin-profile"] = json!("warp");
        s["unblocker"] = json!({"warp": {"endpoint": "scan"}});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert!(p.warp.is_some() && p.masque.is_none() && p.noise.is_some(), "WireGuard: its peer found at the start, with the noise");
        assert_eq!((p.mtu, p.keepalive), (1280, Some(25)));
        s["builtin-profile"] = json!("warp_masque");
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert_eq!(p.masque.unwrap().options.mode, jiyu_net::masque::Mode::Auto, "no block: auto");
        assert!(p.noise.is_some(), "auto runs QUIC too: the noise before it");
        s["unblocker"]["warp"]["masque"] = json!({"vhttp": "h3", "server-name": "a.example", "ech-enabled": true});
        s["tls-tricks"] = json!({"enable-fragment": true, "fragment-method": "sni"});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        let m = p.masque.unwrap();
        assert_eq!((m.options.mode, m.options.server_name.as_str(), &m.options.ech, m.hello.name), (jiyu_net::masque::Mode::H3, "a.example", &jiyu_net::masque::Ech::Lookup("a.example".into()), "hellofirefox_148"));
        assert!(matches!(p.tricks.hello, jiyu_net::fragment::Hello::SniCut { .. }), "the TLS tricks on MASQUE's TLS");
        s["unblocker"]["warp"]["masque"] = json!({"vhttp": "h2"});
        assert!(plan(&start(s.clone(), json!({}))).unwrap().noise.is_none(), "HTTP/2 only, over TCP: no noise");
        s["unblocker"]["warp"]["masque"] = json!({"vhttp": "h4"});
        assert!(plan(&start(s, json!({}))).is_err());
    }

    #[test]
    fn mhr_takes_the_tuns_tcp() {
        let mut s = vpn();
        s["builtin-profile"] = json!("mhr");
        assert!(plan(&start(s.clone(), json!({}))).err().unwrap().contains("deployment ID"));
        s["mhr"] = json!({"deployment-ids": ["AKfy"], "auth-key": "k"});
        assert!(plan(&start(s.clone(), json!({}))).err().unwrap().contains("CA"));
        s["mhr"]["certificate-path"] = json!("/home/u/.local/share/jiyu/mhr/ca.crt");
        s["mhr"]["key-path"] = json!("/home/u/.local/share/jiyu/mhr/ca.key");
        s["enable-fake-dns"] = json!(true);
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        let m = p.mhr.unwrap();
        assert_eq!((m.options.ids, m.key.to_str().unwrap()), (vec!["AKfy".to_string()], "/home/u/.local/share/jiyu/mhr/ca.key"));
        assert_eq!((p.addresses, p.mtu, p.noise.is_none(), p.warp.is_none()), (vec![("172.19.0.1".parse().unwrap(), 30)], 1500, true, true));
        s["builtin-profile"] = json!("warp");
        assert!(plan(&start(s, json!({}))).is_err(), "fake DNS stays Go's for the others");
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
        let last: Vec<Transport> = p.peers.iter().rev().take(2).map(|x| x.transport).collect();
        assert_eq!(last, [Transport::Tls, Transport::Tcp]);
        assert_eq!(p.peers.last().unwrap().hello.unwrap().name, "hellofirefox_148", "Auto's Stealth is Firefox's on Linux");
        s["proton"]["protocol"] = json!("wireguard-tls");
        s["tls-fingerprint"] = json!("safari");
        assert_eq!(plan(&start(s.clone(), json!({}))).unwrap().peers[0].hello.unwrap().name, "hellofirefox_148", "a fingerprint the core no longer has: Auto");
        s["tls-fingerprint"] = json!("chrome");
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert_eq!((p.peers.len(), p.peers[0].transport, p.peers[0].port), (1, Transport::Tls, 443));
        assert_eq!(p.peers[0].hello.unwrap().name, "hellochrome_155");
        assert_eq!(p.peers[0].server_name, jiyu_net::proton::server_name("198.51.100.1:443"));
        assert!(p.noise.is_none());
        s["proton"]["server-name"] = json!("example.com");
        assert_eq!(plan(&start(s.clone(), json!({}))).unwrap().peers[0].server_name, "example.com");
        s["proton"]["protocol"] = json!("auto");
        assert_eq!(plan(&start(s.clone(), json!({}))).unwrap().peers.last().unwrap().transport, Transport::Tls);
        // the TLS tricks' fragments ride on the TCP and TLS ways, not on UDP's
        s["tls-tricks"] = json!({"enable-fragment": true, "fragment-method": "sni", "enable-segment-fragment": true});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        let tls = p.peers.last().unwrap();
        assert_eq!(tls.transport, Transport::Tls);
        assert!(matches!(tls.tricks.hello, jiyu_net::fragment::Hello::SniCut { .. }) && tls.tricks.segments.is_some());
        assert!(p.peers.iter().filter(|x| x.transport == Transport::Udp).all(|x| x.tricks.is_off()));
        s["proton"]["protocol"] = json!("wireguard-tcp");
        assert!(plan(&start(s.clone(), json!({}))).unwrap().peers.iter().all(|x| x.tricks.segments.is_some()));
        s["tls-tricks"] = json!({"enable-fragment": true, "fragment-method": "range"});
        assert!(plan(&start(s, json!({}))).is_err(), "a fragment the core refuses too");
    }

}
