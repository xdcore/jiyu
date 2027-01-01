//! Select the carrier for a tunnel or listener.

use jiyu_net::dns::Server;
use jiyu_net::stealth::{Stealth, Veil, Way};
use jiyu_net::warp_link;
#[cfg(test)]
use jiyu_net::masque::Ech;
pub use jiyu_net::proxy::Fixed;
use jiyu_net::noise::{self, Noise};
use super::rules::{self, Rule};
use crate::proto::adminbgservice::AdminBgStartRequest;
use base64::Engine as _;
use serde_json::Value;
use std::net::IpAddr;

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
    /// Jiyu Stealth over UDP
    pub veil: Option<std::sync::Arc<jiyu_net::stealth::Veil>>,
    /// Jiyu Stealth over TCP: its frames hide how long a handshake is
    pub padded: bool,
    pub mtu: u16,
    /// nobody chose the MTU: the longest that goes through is looked for, `mtu` till then
    pub auto_mtu: bool,
    pub noise: Option<Noise>,
    pub remote_dns: Server,
    pub direct_dns: Server,
    /// the TLS of one over HTTPS: the browser's hello, and the tricks where it goes past the tunnel
    pub dns_tls: (&'static jiyu_net::tls::Hello, jiyu_net::fragment::Tricks),
    pub rules: Vec<Rule>,
    pub flow_rules: Option<jiyu_net::flow_rules::Matcher>,
    pub direct_fragment: jiyu_net::fragment::Tricks,
    /// WARP's options (the unblocker hop's "warp"): its device and peer are found before the start (warp.rs)
    pub warp: Option<Value>,
    /// WARP over MASQUE instead of WireGuard: IP packets over CONNECT-IP, HTTP/2 or HTTP/3
    pub masque: Option<Masque>,
    /// the TLS tricks' fragments on WARP's API and MASQUE's TLS, as the core's applyMASQUETLS
    pub tricks: jiyu_net::fragment::Tricks,
    /// MHR for web requests alone, instead of a tunnel: the apps' TCP taken by the engine's stack, their requests relayed
    pub mhr: Option<Mhr>,
    /// a layer-4 proxy instead of a tunnel: the apps' TCP and UDP taken by Jiyu TUN, each carried
    pub proxy: Option<Proxy>,
    /// the TCP connections to the internet open before the start are closed once it is up
    pub terminate_tcp: bool,
    pub tun: bool,
    pub router: bool,
    pub fake_dns: bool,
    pub listeners: Vec<jiyu_net::inbound::Listener>,
    pub system_proxy: Option<std::net::SocketAddr>,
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

/// What carries the apps' connections one by one (proxy.rs).
#[derive(Clone, Debug)]
pub enum Proxy {
    /// Settings > Argo: its server and user are the sign-in's
    Argo(jiyu_net::argo::Options),
    Fixed(Fixed),
    Chain(jiyu_net::chain::Plan),
    Fragment(jiyu_net::fragment::Tricks),
}

/// The TUN's address with MHR or a proxy: the apps' side of the engine's stack (sing-box's default inet4 address)
const MHR_ADDRESS: (&str, u8) = ("172.19.0.1", 30);

/// The TUN's MTU when its connections end in the engine (sing-box's default): its packets never reach the
/// network, and fewer of them cost less
const LOCAL_MTU: u16 = 9000;

/// Cloudflare WARP's server key: a WARP config without a fixed address is the WARP scanner's.
const WARP_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const DEFAULT_MTU: u16 = 1408;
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

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = text.split_once('/').unwrap_or((text, ""));
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { max } else { prefix.parse().ok()? };
    (prefix <= max).then_some((ip, prefix))
}

/// Compile the connection settings and routing policy before opening sockets.
pub fn plan(start: &AdminBgStartRequest) -> Result<Plan, String> {
    let s: Value = serde_json::from_str(&start.settings_json).map_err(|e| format!("settings: {e}"))?;
    jiyu_net::dns::set(&s);
    jiyu_net::congestion::set(&s);
    jiyu_net::tls::set(&s);
    let tun = bool_of(&s, "enable-tun") && !start.proxy_only;
    let router = tun && bool_of(&s, "router-mode");
    let system = bool_of(&s, "set-system-proxy");
    let fake_dns = tun && bool_of(&s, "enable-fake-dns");
    let listeners = jiyu_net::inbound::Listener::from_settings(&s, tun, system)?;
    if !tun && listeners.is_empty() {
        return Err("Enable a local or LAN proxy port".into());
    }
    for key in ["enable-tproxy-port", "enable-redirect-port", "enable-direct-port"] {
        if bool_of(&s, key) { return Err(format!("Unsupported inbound: {key}")); }
    }
    let chain = if jiyu_net::chain::active(&s) {
        Some(jiyu_net::chain::Plan::new(&s, &start.config_content)?)
    } else { None };
    let by_name = jiyu_net::mhr::web_alone(&s);
    let remote_dns = Server::from_settings(&s, "remote-dns-address")?;
    let direct_dns = Server::from_settings(&s, "direct-dns-address")?;
    let n = s.get("wireguard-noise").cloned().unwrap_or(Value::Null);
    let noise = noise::level(str_of(&n, "level"), str_of(&n, "count"), str_of(&n, "size"), str_of(&n, "delay"))?;
    let local_mtu = warp_link::mtu(&s, &Value::Null, LOCAL_MTU)?;
    let mut route = s["route-rule"].clone();
    // The built-in Iran rule still matches .ir before the optional lists are downloaded.
    {
        for rule in route.get_mut("rules").and_then(Value::as_array_mut).into_iter().flatten() {
            if rule["name"] == "builtin:bypassIran" {
                if let Some(sets) = rule["rule_set"].as_array_mut() {
                    sets.retain(|url| url.as_str().is_some_and(|url| start.resources.contains_key(&format!("rule-set-{}", rules::rule_set_file(url)))));
                }
            }
        }
    }
    // Windows has no routes for the rules' addresses (its `net`): any rule is the engine's to judge
    let any = route["rules"].as_array().into_iter().flatten().any(|rule| rule["enabled"] == true);
    let advanced = jiyu_net::flow_rules::Matcher::requires_flow(&route) || cfg!(windows) && any;
    let mut route_settings = s.clone();
    route_settings["route-rule"] = route.clone();
    let (rules, flow_rules) = if advanced {
        (Vec::new(), Some(jiyu_net::flow_rules::Matcher::new(&route_settings, &start.resources, false)?))
    } else {
        (rules::compile(&route, str_of(&s, "region"), &start.resources)?, None)
    };
    let mut plan = if let Some(chain) = chain {
        let mut plan = if by_name { mhr(&s)? } else { connections(None)? };
        plan.proxy = Some(Proxy::Chain(chain));
        plan
    } else { match str_of(&s, "builtin-profile") {
        "" => {
            jiyu_net::chain::supported(&start.config_content, &s)?;
            let single = || connections(Some(Proxy::Chain(jiyu_net::chain::Plan::single(&s, &start.config_content))));
            match &jiyu_net::config::hops(&start.config_content)?[..] {
                [one] if str_of(one, "type") == "wireguard" => wireguard_config(one, &s).or_else(|_| single())?,
                // a mux's connections stay on the thread that has theirs
                [one] if matches!(str_of(one, "type"), "vmess" | "trojan" | "vless") && !jiyu_net::proxy::needs_udp(one) && one["multiplex"]["enabled"] != true => {
                    connections(Some(Proxy::Fixed(jiyu_net::proxy::outbound(one, &s)?)))?
                }
                _ => single()?,
            }
        }
        "mhr" if by_name => mhr(&s)?,
        "psiphon" | "tor" | "auto" | "mhr" => connections(Some(Proxy::Chain(jiyu_net::chain::Plan::single(&s, &start.config_content))))?,
        "fragment" => connections(Some(Proxy::Fragment(jiyu_net::fragment::Tricks::from_settings(&s, true)?)))?,
        "argo" => connections(Some(Proxy::Argo(jiyu_net::argo::Options::from_settings(&s)?)))?,
        "proton" => proton(&s)?,
        "warp" => warp(&s)?,
        "warp_masque" => warp_masque(&s)?,
        other => return Err(format!("the {other} profile")),
    }};
    if (!tun || router || fake_dns || advanced) && plan.proxy.is_none() && plan.mhr.is_none() {
        plan = connections(Some(Proxy::Chain(jiyu_net::chain::Plan::single(&s, &start.config_content))))?;
    }
    if (router || fake_dns || advanced) && plan.mhr.is_none() {
        plan.addresses.push(("fdfe:dcba:9876::1".parse().expect("static IPv6 address"), 126));
    }
    plan.tun = tun;
    plan.router = router;
    plan.fake_dns = fake_dns;
    plan.system_proxy = system.then(|| listeners[0].address);
    plan.listeners = listeners;
    plan.name = start.config_name.clone();
    if plan.mhr.is_some() || plan.proxy.is_some() {
        plan.mtu = local_mtu;
    }
    // the noise goes over UDP only (WireGuard's, or MASQUE's QUIC); behind a stream it does nothing
    let quic = plan.masque.as_ref().is_some_and(|m| m.options.mode != jiyu_net::masque::Mode::H2);
    // and before a call's beginning, which Jiyu Stealth's is, no call has anything
    let none = plan.veil.is_some() || plan.peers.iter().all(|p| p.transport != Transport::Udp) && !quic;
    plan.noise = if none { None } else { noise };
    plan.remote_dns = remote_dns;
    plan.direct_dns = direct_dns;
    plan.dns_tls = (jiyu_net::tls::hello(str_of(&s, "tls-fingerprint")), jiyu_net::fragment::Tricks::from_settings(&s, false)?);
    plan.rules = rules;
    plan.flow_rules = flow_rules;
    plan.direct_fragment = jiyu_net::fragment::Tricks::from_settings(&s, true)?;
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
        veil: None,
        padded: false,
        mtu: 0,
        auto_mtu: false,
        noise: None,
        remote_dns: Server::parse("").expect("the default"),
        direct_dns: Server::parse("").expect("the default"),
        dns_tls: (jiyu_net::tls::hello(""), Default::default()),
        rules: vec![],
        flow_rules: None,
        direct_fragment: Default::default(),
        warp: None,
        masque: None,
        tricks: Default::default(),
        terminate_tcp: false,
        tun: true,
        router: false,
        fake_dns: false,
        listeners: vec![],
        system_proxy: None,
        mhr: None,
        proxy: None,
    }
}

/// The plan of what takes the apps' connections instead of their packets: no tunnel, so no server.
fn connections(proxy: Option<Proxy>) -> Result<Plan, String> {
    // the peer is a placeholder no packet goes to
    let peer = Peer { host: "127.0.0.1".into(), port: 0, public_key: [0; 32], transport: Transport::Tcp, server_name: String::new(), hello: None, tricks: Default::default() };
    let address = (MHR_ADDRESS.0.parse::<IpAddr>().map_err(|e| e.to_string())?, MHR_ADDRESS.1);
    Ok(Plan { peers: vec![peer], addresses: vec![address], mtu: LOCAL_MTU, proxy, ..empty_plan() })
}

/// A profile's WireGuard endpoint, a full tunnel to one fixed peer: on the engine's own fast way. Err: the shared chain's.
fn wireguard_config(e: &Value, settings: &Value) -> Result<Plan, String> {
    let known = ["type", "tag", "address", "private_key", "peers", "mtu", "noise", "system", "name", "listen_port", "workers", "stealth"];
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
    let public_key = key(public)?;
    let mut peer = Peer { host, port, public_key, transport: Transport::Udp, server_name: String::new(), hello: None, tricks: Default::default() };
    let mut veil = None;
    match Stealth::parse(&e["stealth"])? {
        None => {}
        Some(Stealth { way: Way::Udp, .. }) => veil = Some(std::sync::Arc::new(Veil::new(&public_key))),
        // Proton's Stealth, to our own server
        Some(Stealth { way: Way::Tcp, host }) => {
            peer.transport = Transport::Tls;
            peer.server_name = if host.is_empty() { jiyu_net::proton::server_name(&format!("{}:{port}", peer.host)).into() } else { host };
            peer.hello = Some(jiyu_net::tls::hello(str_of(settings, "tls-fingerprint")));
            peer.tricks = jiyu_net::fragment::Tricks::from_settings(settings, false)?;
        }
        Some(Stealth { way: Way::Worker, .. }) => return Err("a Worker's WebSocket".into()),
    }
    Ok(Plan {
        private_key: key(str_of(e, "private_key"))?,
        addresses,
        padded: peer.transport == Transport::Tls,
        peers: vec![peer],
        preshared: if psk.is_empty() { None } else { Some(key(psk)?) },
        // the veil has its own, at no regular time
        keepalive: p.get("persistent_keepalive_interval").and_then(Value::as_u64).filter(|&k| k > 0 && veil.is_none()).map(|k| k as u16),
        veil,
        reserved,
        // Imported links use zero for Auto. Raw endpoints without the field keep the core default.
        mtu: warp_link::mtu(settings, e, if e["mtu"] == 0 { 1280 } else { DEFAULT_MTU })?,
        auto_mtu: warp_link::auto_mtu(settings, e),
        ..empty_plan()
    })
}

/// WARP's profile over WireGuard (config/chain.go addBuiltinProfile: the unblocker hop's options, no
/// detour): its device, key and peer are crate::wg::warp's, at the start. MTU: the setting's, else
/// WARP's 1280 (the core's minWarpMTU).
fn warp(s: &Value) -> Result<Plan, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let mtu = warp_link::warp_mtu(s)?;
    // a peer to be found: UDP, so the noise is kept
    let peer = Peer { host: String::new(), port: 0, public_key: [0; 32], transport: Transport::Udp, server_name: String::new(), hello: None, tricks: Default::default() };
    let tricks = jiyu_net::fragment::Tricks::from_settings(s, false)?;
    Ok(Plan { peers: vec![peer], keepalive: Some(jiyu_net::warp::KEEPALIVE), mtu, auto_mtu: warp_link::auto_mtu(s, &w), warp: Some(w), tricks, ..empty_plan() })
}

/// WARP's profile over MASQUE (the core's warp endpoint in MASQUE mode): HTTP/2, HTTP/3 or both at once,
/// ECH when asked for. TLS is the settings' fingerprint's, with the TLS tricks' fragments on HTTP/2's.
fn warp_masque(s: &Value) -> Result<Plan, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let options = jiyu_net::masque::Options::from_settings(w.get("masque").unwrap_or(&Value::Null))?;
    let masque = Masque { keys: None, options, hello: jiyu_net::tls::hello(str_of(s, "tls-fingerprint")) };
    let mtu = warp_link::warp_mtu(s)?;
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
    Ok(Plan { mhr: Some(Mhr { options, certificate: certificate.into(), key: key.into() }), ..connections(None)? })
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
        mtu: warp_link::mtu(s, &Value::Null, DEFAULT_MTU)?,
        auto_mtu: warp_link::auto_mtu(s, &Value::Null),
        keepalive: Some(25),
        ..empty_plan()
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use jiyu_net::dns::Kind;
    use serde_json::json;

    const AUTO: &str = if cfg!(windows) { "hellochrome_155" } else { "hellofirefox_148" };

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
        assert!(p.auto_mtu, "till the longest is found");
        assert!(p.noise.is_some());
        assert_eq!(p.remote_dns, Server::parse("1.1.1.1").unwrap());
    }

    #[test]
    fn argo_never_needs_go() {
        let mut s = vpn();
        s["builtin-profile"] = json!("argo");
        for protocol in ["A", "B"] {
            s["argo"] = json!({"network": "public", "protocol": protocol});
            let p = plan(&start(s.clone(), json!({}))).unwrap();
            assert!(matches!(&p.proxy, Some(Proxy::Argo(o)) if o.grpc == (protocol == "B")), "{protocol}");
            assert_eq!((p.addresses, p.noise.is_none()), (vec![("172.19.0.1".parse().unwrap(), 30)], true));
        }
        s["argo"] = json!({"network": "falcon", "domain": "my.test"});
        assert!(plan(&start(s.clone(), json!({}))).is_ok());
        s["argo"] = json!({"network": "bridge", "bridge": "nonsense"});
        assert!(plan(&start(s, json!({}))).err().unwrap().starts_with("Argo: "));
    }

    #[test]
    fn a_vmess_config_runs_on_rust() {
        use jiyu_net::v2ray::Transport as Over;
        // as ray2sing writes a vmess:// link
        let base = json!({"type": "vmess", "tag": "v", "server": "vm.test", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "security": "auto",
            "authenticated_length": true, "packet_encoding": "xudp", "tls": {"enabled": true, "server_name": "front.test", "alpn": ["h2", "http/1.1"], "utls": {"enabled": true, "fingerprint": "chrome"}},
            "transport": {"type": "ws", "path": "/w?x=1", "headers": {"Host": ["cdn.test"]}, "max_early_data": 2048}});
        let with = |f: &dyn Fn(&mut Value)| {
            let mut o = base.clone();
            f(&mut o);
            plan(&start(vpn(), json!({"outbounds": [o, {"type": "direct", "tag": "direct"}]})))
        };
        let vmess = |p: Result<Plan, String>| match p.unwrap().proxy {
            Some(Proxy::Fixed(v)) => v,
            other => panic!("{other:?}"),
        };
        let v = vmess(with(&|_| {}));
        assert_eq!((v.server.as_str(), v.port, v.tls.unwrap().server_name.as_str()), ("vm.test", 443, "front.test"));
        assert_eq!(v.transport, Over::WebSocket { path: "/w?x=1".into(), host: "cdn.test".into(), headers: vec![("Host".into(), "cdn.test".into())], early: Some(jiyu_net::v2ray::Early { most: 2048, header: String::new() }) }, "sing-box's early data");
        assert_eq!(vmess(with(&|o| o["transport"] = json!({"type": "grpc", "service_name": "s"}))).transport, Over::Grpc { service: "s".into() });
        let plain = vmess(with(&|o| (o["transport"], o["tls"]) = (json!(null), json!({"enabled": false, "ech": {"enabled": true}}))));
        assert!(plain.tls.is_none() && plain.transport == Over::Tcp);
        for (why, change) in [
            ("VMess over quic", &(|o: &mut Value| o["transport"] = json!({"type": "quic"})) as &dyn Fn(&mut Value)),
            ("REALITY: ", &|o| o["tls"]["reality"] = json!({"enabled": true, "public_key": "k"})),
            ("It goes through x", &|o| o["detour"] = json!("x")),
            ("vmess: the security", &|o| o["security"] = json!("rc4")),
        ] {
            let told = with(change).err().unwrap();
            assert!(told.starts_with(why), "{told}");
        }
        assert!(matches!(with(&|o| o["detour"] = json!("direct")).unwrap().proxy, Some(Proxy::Fixed(_))), "straight");
        assert!(plan(&start(vpn(), json!({"outbounds": [base, base]}))).is_err());
    }

    #[test]
    fn openvpn_uses_the_shared_ip_carrier() {
        let config = json!({"endpoints": [{"type": "openvpn-client", "server": "vpn.test"}]});
        let p = plan(&start(vpn(), config)).unwrap();
        assert!(matches!(p.proxy, Some(Proxy::Chain(p)) if p.is_single()));
        let server = json!({"endpoints": [{"type": "openvpn-server"}]});
        assert!(plan(&start(vpn(), server)).is_err());
    }

    #[test]
    fn a_trojan_config_runs_on_rust_alone() {
        use jiyu_net::v2ray::Transport as Over;
        let base = json!({"type": "trojan", "tag": "t", "server": "t.test", "server_port": 443, "password": "p", "tcp_fast_open": true,
            "tls": {"enabled": true, "server_name": "front.test", "insecure": true}, "tls_fragment": {"enabled": true, "size": "5-9", "sleep": "2"}});
        let config = |f: &dyn Fn(&mut Value)| {
            let mut o = base.clone();
            f(&mut o);
            json!({"outbounds": [o]})
        };
        let fixed = |config: Value| match plan(&start(vpn(), config)).unwrap().proxy {
            Some(Proxy::Fixed(p)) => p,
            other => panic!("{other:?}"),
        };
        let t = fixed(config(&|_| {}));
        assert_eq!((t.client.name(), &t.transport, &t.ech), ("Trojan", &Over::Tcp, &Ech::Off));
        assert!(matches!(t.tls.unwrap().tricks.hello, jiyu_net::fragment::Hello::Records { .. }), "the link's own fragment");
        let t = fixed(config(&|o| (o["transport"], o["tls"]["ech"]) = (json!({"type": "httpupgrade", "path": "/u", "host": "cdn.test"}), json!({"enabled": true}))));
        assert_eq!(t.transport, Over::HttpUpgrade { path: "/u".into(), host: "cdn.test".into(), headers: vec![] });
        assert_eq!(t.ech, Ech::Lookup("front.test".into()));
        assert_eq!(fixed(config(&|o| o["tls"]["ech"] = json!({"enabled": true, "query_server_name": "q.test"}))).ech, Ech::Lookup("q.test".into()));
        assert!(fixed(config(&|o| (o["transport"], o["tls"]) = (json!({"type": "grpc", "service_name": "s"}), json!(null)))).tls.is_none(), "gRPC with no TLS");
        // what is not here yet is no engine's: told by name
        let why = |s: Value, c: Value| {
            plan(&start(s, c)).err().unwrap()
        };
        assert_eq!(why(vpn(), config(&|o| o["tls"]["disable_sni"] = json!(true))), "Trojan's TLS with disable_sni");
        assert_eq!(why(vpn(), config(&|o| o["tls"]["certificate_sha256"] = json!(["ab"]))), "Trojan's pinned certificate, which is not a SHA-256");
        assert!(matches!(plan(&start(vpn(), config(&|o| o["multiplex"] = json!({"enabled": true})))).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single()), "a mux's connections stay together");
        assert_eq!(fixed(config(&|o| o["tls"]["certificate_sha256"] = json!(["AB".repeat(32)]))).tls.unwrap().pins, [[0xab; 32]]);
        let mut chained = vpn();
        chained["chain-status"] = json!("extra_security");
        assert_eq!(why(chained, config(&|_| {})), "Select a chain hop");
    }

    #[test]
    fn a_vless_config_runs_on_rust_alone() {
        use jiyu_net::v2ray::Transport as Over;
        use jiyu_net::xhttp::{Mode, Version};
        let key = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        let encryption = format!("mlkem768x25519plus.native.0rtt.{key}");
        let base = json!({"type": "vless", "tag": "v", "server": "v.test", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet_encoding": "xudp"});
        let with = |more: Value| {
            let mut o = base.clone();
            o.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            plan(&start(vpn(), json!({"outbounds": [o]})))
        };
        let fixed = |more: Value| match with(more).unwrap().proxy {
            Some(Proxy::Fixed(p)) => p,
            other => panic!("{other:?}"),
        };
        let reality = json!({"enabled": true, "server_name": "s.test", "reality": {"enabled": true, "public_key": key, "short_id": "ab"}});
        let v = fixed(json!({"flow": "xtls-rprx-vision", "tls": reality}));
        assert_eq!((v.client.name(), v.tls.unwrap().reality.is_some(), v.transport), ("VLESS", true, Over::Tcp));
        // the download goes to a server of its own, in TLS of its own
        let v = fixed(json!({"encryption": encryption, "transport": {"type": "xhttp", "mode": "stream-up", "path": "/x", "host": "h.test",
            "download": {"server": "d.test", "server_port": 8443, "tls": {"enabled": true, "server_name": "d.test", "alpn": ["h3"]}, "transport": {"type": "xhttp", "path": "/x"}}}}));
        let d = v.download.unwrap();
        let http = |t: &Over| match t {
            Over::Xhttp(c) => (c.mode, c.version),
            other => panic!("{other:?}"),
        };
        assert_eq!((http(&v.transport), http(&d.transport).1, d.server.as_str(), d.port), ((Mode::StreamUp, Version::H1), Version::H3, "d.test", 8443));
        let header = json!({"type": "http", "version": 1, "host": ["a.test", "b.test"], "path": "/a,/b"});
        assert_eq!(fixed(json!({"transport": header, "tls": {"enabled": true}})).transport, Over::Http { hosts: vec!["a.test".into(), "b.test".into()], paths: vec!["/a".into(), "/b".into()], headers: vec![] });
        assert_eq!(http(&fixed(json!({"transport": {"type": "http", "path": "/p"}, "tls": {"enabled": true}})).transport), (Mode::StreamOne, Version::H2), "v2ray's HTTP/2");
        assert!(matches!(with(json!({"multiplex": {"enabled": true, "protocol": "smux"}})).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single()));
        // Tor, as a config and as the built-in one
        assert!(matches!(plan(&start(vpn(), json!({"outbounds": [{"type": "tor", "bridge": "obfs4"}]}))).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single()));
        let mut tor = vpn();
        tor["builtin-profile"] = "tor".into();
        assert!(matches!(plan(&start(tor, json!({"outbounds": []}))).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single() && p.first == "tor"));
        for (why, more) in [
            ("VLESS's Vision is for TLS or REALITY on TCP, or for its own encryption", json!({"flow": "xtls-rprx-vision"})),
            ("VLESS: the flow xtls-rprx-direct", json!({"flow": "xtls-rprx-direct"})),
            ("vless with finalmask, which Jiyu does not support", json!({"finalmask": {"udp": [1]}})),
            ("It goes through x, which is not in the profile", json!({"detour": "x"})),
        ] {
            assert_eq!(with(more).err().unwrap(), why);
        }
    }

    #[test]
    fn chain_and_fragment_are_rust_plans() {
        let mut s = vpn();
        s["builtin-profile"] = json!("fragment");
        s["route-rule"] = json!({"rules":[{"enabled":true,"name":"builtin:bypassIran","domain_suffix":[".ir"],"outbound":"direct","rule_set":["https://example.test/iran.srs"]}]});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert!(matches!(p.proxy, Some(Proxy::Fragment(_))));
        assert_eq!(p.rules.len(), usize::from(cfg!(unix)), "on Windows a rule of the flows'");
        s["builtin-profile"] = json!("argo");
        s["chain-status"] = json!("unblocker");
        s["unblocker"] = json!({"mode":"fragment"});
        assert!(matches!(plan(&start(s.clone(),json!({}))).unwrap().proxy,Some(Proxy::Chain(_))));
        s["chain-status"] = json!("extra_security");
        s["extra-security"] = json!({"mode":"profile","profile":{"config":json!({"outbounds":[{"type":"trojan","server":"localhost","server_port":1234,"password":"a"}]}).to_string()}});
        assert!(matches!(plan(&start(s.clone(),json!({}))).unwrap().proxy,Some(Proxy::Chain(_))));
        s["extra-security"]["mode"] = json!("unknown");
        assert!(plan(&start(s,json!({}))).is_err());
    }

    #[test]
    fn the_apps_errors_and_what_the_engine_takes() {
        let peer = json!({"address": "203.0.113.5", "port": 51820, "public_key": KEY});
        let mut chained = vpn();
        chained["chain-status"] = json!("extra_security");
        assert!(plan(&start(chained, wg(peer.clone()))).is_err());
        let mut bad = vpn();
        bad["remote-dns-address"] = json!("ftp://1.1.1.1");
        assert!(plan(&start(bad, wg(peer.clone()))).is_err_and(|e| e.starts_with("DNS: ")), "the app's error, no engine's");
        for (address, kind) in [("tcp://1.1.1.1", Kind::Tcp), ("https://1.1.1.1/dns-query", Kind::Https("/dns-query".into())), ("udp://1.1.1.1", Kind::Udp), ("tls://1.1.1.1", Kind::Tls), ("quic://1.1.1.1", Kind::Quic), ("h3://1.1.1.1", Kind::Http3("/dns-query".into())), ("local", Kind::Local)] {
            let mut s = vpn();
            s["remote-dns-address"] = json!(address);
            assert_eq!(plan(&start(s, wg(peer.clone()))).unwrap().remote_dns.kind, kind, "{address}: Rust's");
        }
        let mut warp = vpn();
        warp["builtin-profile"] = json!("wireguard");
        assert!(plan(&start(warp, wg(peer.clone()))).is_err());
        let alone = |p: Result<Plan, String>| matches!(p.unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single());
        assert!(alone(plan(&start(vpn(), wg(json!({"address": "auto", "port": 0, "public_key": KEY}))))), "WARP's scan");
        assert!(plan(&start(vpn(), wg(json!({"address": "auto", "port": 0, "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="})))).is_err());
        let mut several = wg(peer.clone());
        several["endpoints"][0]["peers"] = json!([peer, {"address": "vpn.test", "port": 1, "public_key": KEY, "allowed_ips": ["10.0.0.0/8"]}]);
        assert!(alone(plan(&start(vpn(), several))));
        let mut amnezia = wg(peer.clone());
        amnezia["endpoints"][0]["awg"] = json!({"jc": 4, "jmin": 40, "jmax": 70, "h1": "5-9"});
        assert!(alone(plan(&start(vpn(), amnezia.clone()))));
        amnezia["endpoints"][0]["awg"]["h1"] = json!("x");
        assert!(plan(&start(vpn(), amnezia)).err().unwrap().starts_with("AmneziaWG"));
        // Jiyu Stealth: both straight ways on the fast one, a Worker's is the chain's
        let stealth = |way: &str| {
            let mut config = wg(peer.clone());
            config["endpoints"][0]["stealth"] = json!({"way": way});
            plan(&start(vpn(), config))
        };
        let udp = stealth("udp").unwrap();
        assert_eq!((udp.veil.is_some(), udp.peers[0].transport, udp.noise.is_none(), udp.keepalive, udp.padded), (true, Transport::Udp, true, None, false));
        let tcp = stealth("tcp").unwrap();
        assert_eq!((tcp.veil.is_some(), tcp.peers[0].transport, tcp.peers[0].hello.is_some(), tcp.peers[0].server_name.is_empty()), (false, Transport::Tls, true, false));
        assert!(tcp.padded);
        assert!(alone(stealth("worker")));
        assert!(stealth("icmp").is_err());
        let warp = json!({"endpoints": [{"type": "warp", "tag": "in", "mode": "wg", "detour": "out"}, {"type": "warp", "tag": "out", "masque": {"enabled": true, "vhttp": "h2"}}]});
        assert!(alone(plan(&start(vpn(), warp))), "WARP in WARP");
        let mut guarded = vpn();
        guarded["kill-switch"] = json!(true);
        assert!(plan(&start(guarded.clone(), wg(peer.clone()))).is_ok(), "the kill switch alone stays on Rust");
        guarded["route-rule"] = json!({"rules": [{"enabled": true, "outbound": "direct", "domain_suffix": [".ir"]}]});
        guarded["terminate-tcp"] = json!(true);
        let p = plan(&start(guarded, wg(peer.clone()))).unwrap();
        assert!(p.terminate_tcp, "the kill switch with direct rules and TCP terminate: Rust's too");
        let mut proxy = start(vpn(), wg(peer.clone()));
        proxy.proxy_only = true;
        assert!(!plan(&proxy).unwrap().tun);
    }

    #[test]
    fn socks_and_http_are_rusts_and_the_removed_are_no_ones() {
        let proxy = |kind: &str, more: Value| {
            let mut o = json!({"type": kind, "tag": "p", "server": "p.test", "server_port": 1080, "username": "u", "password": "p"});
            o.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            plan(&start(vpn(), json!({"outbounds": [o, {"type": "direct", "tag": "d"}]})))
        };
        for (kind, more) in [("socks", json!({"version": "4a"})), ("http", json!({"tls": {"enabled": true}, "headers": {"X-A": ["b"]}}))] {
            assert!(matches!(proxy(kind, more).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single()), "{kind}");
        }
        for (why, p) in [
            ("SOCKS with udp_over_tcp", proxy("socks", json!({"udp_over_tcp": {"enabled": true}}))),
            ("HTTP proxy over HTTP/2 or HTTP/3", proxy("http", json!({"version": 2}))),
            ("snell is no longer supported", proxy("snell", json!({}))),
            ("vmess with finalmask, which Jiyu does not support", proxy("vmess", json!({"finalmask": {"tcp": [1]}}))),
        ] {
            assert_eq!(p.err().unwrap(), why);
        }
        let chained = json!({"outbounds": [{"type": "http", "tag": "h", "server": "b", "server_port": 1, "detour": "s"}, {"type": "socks", "tag": "s", "server": "a", "server_port": 1}]});
        assert!(matches!(plan(&start(vpn(), chained)).unwrap().proxy, Some(Proxy::Chain(p)) if p.is_single()), "one through another");
    }

    #[test]
    fn port_rules_take_connections_one_by_one() {
        let mut settings = vpn();
        settings["route-rule"] = json!({"rules": [{
            "enabled": true, "network": "tcp", "port_range": ["443"], "outbound": "block",
        }]});
        let p = plan(&start(settings.clone(), wg(json!({
            "address": "203.0.113.5", "port": 51820, "public_key": KEY,
            "allowed_ips": ["0.0.0.0/0", "::/0"],
        })))).unwrap();
        assert!(p.flow_rules.is_some() && matches!(p.proxy, Some(Proxy::Chain(_))));
    }

    #[test]
    fn proxy_system_proxy_and_router_use_rust_inbounds() {
        let config = json!({"outbounds":[{"type":"trojan","server":"127.0.0.1","server_port":444,"password":"test"}]});
        let proxy = json!({"set-system-proxy":true, "mixed-port":8123});
        let p = plan(&start(proxy, config.clone())).unwrap();
        assert!(!p.tun);
        assert_eq!(p.system_proxy.unwrap().port(), 8123);
        assert_eq!(p.listeners.len(), 1);
        let mut router = vpn();
        router["router-mode"] = json!(true);
        router["local-proxy-in-vpn"] = json!(true);
        router["enable-fake-dns"] = json!(true);
        let p = plan(&start(router, config)).unwrap();
        assert!(p.tun && p.router && p.fake_dns);
        assert!(p.system_proxy.is_none());
        assert_eq!(p.listeners.len(), 1);
    }

    #[test]
    fn global_mtu_applies_to_ip_and_local_tunnels() {
        let mut s = vpn();
        s["wireguard-mtu"] = json!(1420);
        let mut config = wg(json!({"address":"203.0.113.5","port":51820,"public_key":KEY}));
        assert_eq!(plan(&start(s.clone(), config.clone())).unwrap().mtu, 1420);
        assert!(!plan(&start(s.clone(), config.clone())).unwrap().auto_mtu, "one chosen is not looked for");
        config["endpoints"][0]["mtu"] = json!(0);
        assert_eq!(plan(&start(s.clone(), config.clone())).unwrap().mtu, 1420);
        config["endpoints"][0]["mtu"] = json!(1360);
        assert_eq!(plan(&start(s.clone(), config)).unwrap().mtu, 1360);
        for profile in ["warp", "warp_masque", "fragment", "argo"] {
            s["builtin-profile"] = json!(profile);
            s["argo"] = json!({"network":"public","protocol":"A"});
            assert_eq!(plan(&start(s.clone(), json!({}))).unwrap().mtu, 1420, "{profile}");
        }
        s["chain-status"] = json!("unblocker");
        s["unblocker"] = json!({"mode":"warp","warp":{"mtu":1380}});
        let p = plan(&start(s, json!({}))).unwrap();
        assert_eq!(p.mtu, 1420);
        let Some(Proxy::Chain(chain)) = p.proxy else { panic!("expected chain") };
        assert_eq!(warp_link::warp_mtu(&chain.settings).unwrap(), 1380);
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
        assert_eq!((m.options.mode, m.options.server_name.as_str(), &m.options.ech, m.hello.name), (jiyu_net::masque::Mode::H3, "a.example", &jiyu_net::masque::Ech::Lookup("a.example".into()), AUTO));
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
        assert_eq!((p.addresses, p.mtu, p.noise.is_none(), p.warp.is_none()), (vec![("172.19.0.1".parse().unwrap(), 30)], 9000, true, true));
        // with a server of the user's behind the script it is a proxy like any other, and has names like any
        s["mhr"] = json!({"deployment-ids": ["AKfy"], "auth-key": "k", "server": "http://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:8000/p"});
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert!(p.mhr.is_none() && matches!(p.proxy, Some(Proxy::Chain(_))) && p.fake_dns);
        s["builtin-profile"] = json!("warp");
        assert!(plan(&start(s, json!({}))).unwrap().fake_dns);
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
        assert_eq!(p.peers.last().unwrap().hello.unwrap().name, AUTO, "Auto's Stealth is this system's browser's");
        s["proton"]["protocol"] = json!("wireguard-tls");
        s["tls-fingerprint"] = json!("safari");
        assert_eq!(plan(&start(s.clone(), json!({}))).unwrap().peers[0].hello.unwrap().name, AUTO, "a fingerprint the core no longer has: Auto");
        s["tls-fingerprint"] = json!("chrome");
        let p = plan(&start(s.clone(), json!({}))).unwrap();
        assert_eq!((p.peers.len(), p.peers[0].transport, p.peers[0].port), (1, Transport::Tls, 443));
        assert_eq!(p.peers[0].hello.unwrap().name, "hellochrome_155");
        assert_eq!(p.peers[0].server_name, jiyu_net::proton::server_name("198.51.100.1:443"));
        assert!(p.noise.is_none() && !p.padded);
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
