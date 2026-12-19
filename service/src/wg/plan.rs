//! What a connect runs: the Rust engine when the profile is plain WireGuard (a WireGuard config, or
//! Proton over UDP, TCP or Stealth with a browser's TLS), WARP, MHR, one VMess, Trojan or VLESS outbound or
//! Argo, in VPN mode with rules on names and addresses only; the Go engine module for everything else
//! (but Trojan and VLESS, which it does not know: what is not here yet is the app's error). The values are the core's (config/builder.go, proton.go, wireguard_chain.go,
//! wireguard_noise.go), so a profile runs the same tunnel either way.

use jiyu_net::dns::Server;
use jiyu_net::masque::Ech;
use jiyu_net::relay::Client;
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
    pub mtu: u16,
    pub noise: Option<Noise>,
    pub remote_dns: Server,
    pub direct_dns: Server,
    /// the TLS of one over HTTPS: the browser's hello, and the tricks where it goes past the tunnel
    pub dns_tls: (&'static jiyu_net::tls::Hello, jiyu_net::fragment::Tricks),
    pub rules: Vec<Rule>,
    /// WARP's options (the unblocker hop's "warp"): its device and peer are found before the start (warp.rs)
    pub warp: Option<Value>,
    /// WARP over MASQUE instead of WireGuard: IP packets over CONNECT-IP, HTTP/2 or HTTP/3
    pub masque: Option<Masque>,
    /// the TLS tricks' fragments on WARP's API and MASQUE's TLS, as the core's applyMASQUETLS
    pub tricks: jiyu_net::fragment::Tricks,
    /// MHR instead of a tunnel: the apps' TCP taken by the engine's stack, their requests relayed
    pub mhr: Option<Mhr>,
    /// a layer-4 proxy instead of a tunnel: the apps' TCP and UDP taken by Jiyu TUN, each carried
    pub proxy: Option<Proxy>,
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

/// What carries the apps' connections one by one (proxy.rs).
#[derive(Clone, Debug)]
pub enum Proxy {
    /// Settings > Argo: its server and user are the sign-in's
    Argo(jiyu_net::argo::Options),
    Fixed(Fixed),
}

/// A VMess, Trojan or VLESS config's server, user and way.
#[derive(Clone)]
pub struct Fixed {
    pub server: String,
    pub port: u16,
    pub client: jiyu_net::relay::Client,
    pub tls: Option<jiyu_net::v2ray::Tls>,
    /// its ECH config, put in `tls` at the start
    pub ech: jiyu_net::masque::Ech,
    pub transport: jiyu_net::v2ray::Transport,
    /// the way XHTTP's download goes, when another
    pub download: Option<Box<Fixed>>,
}

// the server and the user are the config's secrets: never printed
impl std::fmt::Debug for Fixed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(tls: {})", self.client.name(), self.tls.is_some())
    }
}

/// The TUN's address with MHR or a proxy: the apps' side of the engine's stack (sing-box's default inet4 address)
const MHR_ADDRESS: (&str, u8) = ("172.19.0.1", 30);

/// The TUN's MTU when its connections end in the engine (sing-box's default): its packets never reach the
/// network, and fewer of them cost less
const LOCAL_MTU: u16 = 9000;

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

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = text.split_once('/').unwrap_or((text, ""));
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { max } else { prefix.parse().ok()? };
    (prefix <= max).then_some((ip, prefix))
}

/// Trojan or VLESS, when a connect is through one, its config's or a chain hop's: never the Go engine's.
pub fn own(start: &AdminBgStartRequest) -> Option<&'static str> {
    let has = |config: &str| {
        let config: Value = serde_json::from_str(config).unwrap_or_default();
        let all = config.get("outbounds").and_then(Value::as_array)?;
        all.iter().find_map(|o| match str_of(o, "type") {
            "trojan" => Some("Trojan"),
            "vless" => Some("VLESS"),
            _ => None,
        })
    };
    let s: Value = serde_json::from_str(&start.settings_json).unwrap_or_default();
    let hops = if matches!(str_of(&s, "chain-status"), "" | "off") { &[][..] } else { &["unblocker", "extra-security"] };
    let main = if str_of(&s, "builtin-profile").is_empty() { has(&start.config_content) } else { None };
    main.or_else(|| hops.iter().find_map(|hop| has(s.get(*hop).and_then(|h| h.get("profile")).map_or("", |p| str_of(p, "config")))))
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
    let remote_dns = Server::from_settings(&s, "remote-dns-address")?;
    let direct_dns = Server::from_settings(&s, "direct-dns-address")?;
    let n = s.get("wireguard-noise").cloned().unwrap_or(Value::Null);
    let noise = noise::level(str_of(&n, "level"), str_of(&n, "count"), str_of(&n, "size"), str_of(&n, "delay"))?;
    let max_mtu = s.get("wireguard-mtu").and_then(Value::as_u64).unwrap_or(0) as u32;
    let rules = rules::compile(s.get("route-rule").unwrap_or(&Value::Null), str_of(&s, "region"), &start.resources)?;
    let fit_mtu = |mtu: u32| {
        let mtu = if mtu == 0 { if max_mtu == 0 { DEFAULT_MTU } else { max_mtu.max(MIN_MTU) } } else { mtu };
        (if max_mtu == 0 { mtu } else { mtu.min(max_mtu.max(MIN_MTU)) }) as u16
    };

    let mut plan = match str_of(&s, "builtin-profile") {
        "" => match proxy_config(&start.config_content, &s)? {
            Some(p) => connections(Some(Proxy::Fixed(p)))?,
            None => wireguard_config(&start.config_content)?,
        },
        "argo" => connections(Some(Proxy::Argo(jiyu_net::argo::Options::from_settings(&s)?)))?,
        "proton" => proton(&s)?,
        "warp" => warp(&s)?,
        "warp_masque" => warp_masque(&s)?,
        "mhr" => mhr(&s)?,
        other => return Err(format!("the {other} profile")),
    };
    plan.name = start.config_name.clone();
    // WireGuard's MTU is for packets that go out: a TUN whose connections end here has its own
    if plan.mhr.is_none() && plan.proxy.is_none() {
        plan.mtu = fit_mtu(u32::from(plan.mtu));
    }
    // the noise goes over UDP only (WireGuard's, or MASQUE's QUIC); behind a stream it does nothing
    let quic = plan.masque.as_ref().is_some_and(|m| m.options.mode != jiyu_net::masque::Mode::H2);
    plan.noise = if plan.peers.iter().all(|p| p.transport != Transport::Udp) && !quic { None } else { noise };
    plan.remote_dns = remote_dns;
    plan.direct_dns = direct_dns;
    plan.dns_tls = (jiyu_net::tls::hello(str_of(&s, "tls-fingerprint")), jiyu_net::fragment::Tricks::from_settings(&s, false)?);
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
        remote_dns: Server::parse("").expect("the default"),
        direct_dns: Server::parse("").expect("the default"),
        dns_tls: (jiyu_net::tls::hello(""), Default::default()),
        rules: vec![],
        warp: None,
        masque: None,
        tricks: Default::default(),
        terminate_tcp: false,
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

/// An option not known here that is set (not empty, false or 0) is the Go engine's, or the app's error.
fn only(v: &Value, what: &str, known: &[&str]) -> Result<(), String> {
    let unset = |v: &Value| matches!(v, Value::Null | Value::Bool(false)) || v == 0 || v == "" || v.as_array().is_some_and(Vec::is_empty) || v.as_object().is_some_and(|o| o.is_empty() || o.get("enabled") == Some(&Value::Bool(false)));
    match v.as_object().into_iter().flatten().find(|(k, v)| !known.contains(&k.as_str()) && !unset(v)) {
        Some((k, _)) => Err(format!("{what} with {k}")),
        None => Ok(()),
    }
}

/// A profile's config that is one VMess, Trojan or VLESS outbound (None: another kind, wireguard_config's to
/// read), of what the Rust client does: Err, the Go engine's.
// shortcut: packet_encoding xudp goes as plain UDP but with Vision, a flow to one address; add it if apps need
// full cone. multiplex is the client's choice, which the servers of it take without: not used
fn proxy_config(content: &str, settings: &Value) -> Result<Option<Fixed>, String> {
    let Ok(c) = serde_json::from_str::<Value>(content) else { return Ok(None) };
    let list = |k: &str| c.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let outbounds: Vec<Value> = list("outbounds").into_iter().filter(|o| !matches!(str_of(o, "type"), "direct" | "block" | "dns")).collect();
    let [o] = outbounds.as_slice() else { return Ok(None) };
    let (kind, own) = match str_of(o, "type") {
        "vmess" => ("VMess", &["uuid", "security", "authenticated_length", "packet_encoding"][..]),
        "trojan" => ("Trojan", &["password", "network", "multiplex"][..]),
        "vless" => ("VLESS", &["uuid", "flow", "encryption", "network", "packet_encoding", "multiplex"][..]),
        _ => return Ok(None),
    };
    if !list("endpoints").is_empty() {
        return Ok(None);
    }
    only(o, kind, &[&["type", "tag", "server", "server_port", "tls", "transport", "tls_fragment", "tcp_fast_open"], own].concat())?;
    if str_of(o, "packet_encoding") == "packetaddr" {
        return Err(format!("{kind}'s packetaddr"));
    }
    let client = match kind {
        "VMess" => Client::Vmess(jiyu_net::vmess::Client::new(str_of(o, "uuid"), str_of(o, "security"), bool_of(o, "authenticated_length"))?),
        "Trojan" => Client::Trojan(jiyu_net::trojan::Client::new(str_of(o, "password"))),
        _ => Client::Vless(jiyu_net::vless::Client::new(str_of(o, "uuid"), str_of(o, "flow"), str_of(o, "encryption"))?),
    };
    let way = way(o, kind, client, settings)?;
    if let Client::Vless(c) = &way.client
        && c.vision()
        && !c.encrypted()
        && (way.tls.is_none() || way.transport != jiyu_net::v2ray::Transport::Tcp)
    {
        return Err("VLESS's Vision is for TLS or REALITY on TCP, or for its own encryption".into());
    }
    Ok(Some(way))
}

/// The way to an outbound's server: its address, TLS and transport.
fn way(o: &Value, kind: &str, client: Client, settings: &Value) -> Result<Fixed, String> {
    use jiyu_net::v2ray::{Early, Transport as Over};
    use jiyu_net::xhttp;
    let server = str_of(o, "server").trim().trim_matches(['[', ']']).to_string();
    let port = o.get("server_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    if server.is_empty() || port == 0 {
        return Err(format!("{kind} without a server"));
    }
    let null = Value::Null;
    let (t, w) = (o.get("tls").unwrap_or(&null), o.get("transport").unwrap_or(&null));
    let texts = |v: &Value| -> Vec<String> { v.as_str().map(|s| vec![s.to_string()]).unwrap_or_else(|| v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect()) };
    let tls = if bool_of(t, "enabled") {
        only(t, &format!("{kind}'s TLS"), &["enabled", "server_name", "insecure", "alpn", "utls", "ech", "reality", "certificate_sha256"])?;
        let name = str_of(t, "server_name");
        let mut tricks = jiyu_net::fragment::Tricks::from_settings(settings, false)?;
        // the config's own fragment, where the settings have none
        let f = o.get("tls_fragment").unwrap_or(&null);
        if bool_of(f, "enabled") && tricks.is_off() {
            let own = serde_json::json!({"fragment-size": f["size"], "fragment-sleep": f["sleep"], "fragment-method": f["method"], "fragment-max-split": f["max_split"]});
            tricks = jiyu_net::fragment::Tricks::from_settings(&serde_json::json!({"tls-tricks": own}), true)?;
        }
        let r = t.get("reality").unwrap_or(&null);
        let reality = if bool_of(r, "enabled") {
            only(r, "REALITY", &["enabled", "public_key", "short_id", "mldsa65_verify", "key_share"])?;
            Some(jiyu_net::reality::Reality::new(str_of(r, "public_key"), str_of(r, "short_id"), str_of(r, "mldsa65_verify"))?)
        } else {
            None
        };
        let pin = |text: String| -> Result<[u8; 32], String> {
            let hex = |t: &str| -> Option<Vec<u8>> { (t.len() == 64).then(|| (0..32).map(|i| u8::from_str_radix(t.get(2 * i..2 * i + 2)?, 16).ok()).collect()).flatten() };
            let bytes = hex(&text.replace(':', "")).or_else(|| base64::engine::general_purpose::STANDARD.decode(&text).ok());
            bytes.and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{kind}'s pinned certificate, which is not a SHA-256"))
        };
        Some(jiyu_net::v2ray::Tls {
            server_name: if name.is_empty() { server.clone() } else { name.into() },
            insecure: bool_of(t, "insecure"),
            hello: jiyu_net::tls::hello(str_of(settings, "tls-fingerprint")),
            tricks,
            ech: None,
            reality,
            pins: texts(t.get("certificate_sha256").unwrap_or(&null)).into_iter().map(pin).collect::<Result<_, _>>()?,
        })
    } else {
        None
    };
    let e = t.get("ech").unwrap_or(&null);
    let ech = if tls.is_none() || !bool_of(e, "enabled") {
        Ech::Off
    } else {
        only(e, "ECH", &["enabled", "config", "query_server_name"])?;
        let config = match e.get("config") {
            Some(Value::Array(lines)) => lines.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n"),
            other => other.and_then(Value::as_str).unwrap_or("").into(),
        };
        match (config.trim(), str_of(e, "query_server_name")) {
            ("", "") => Ech::Lookup(tls.as_ref().map(|t| t.server_name.clone()).unwrap_or_default()),
            ("", name) => Ech::Lookup(name.into()),
            (config, _) => Ech::Config(jiyu_net::ech::parse(config).ok_or("an ECH config that does not parse")?),
        }
    };
    let text = |v: &Value| texts(v).into_iter().next().unwrap_or_default();
    let headers = |w: &Value| -> Vec<(String, String)> { w.get("headers").and_then(Value::as_object).into_iter().flatten().map(|(k, v)| (k.clone(), text(v))).collect() };
    let host_in = |headers: &[(String, String)]| headers.iter().find(|h| h.0.eq_ignore_ascii_case("host") && !h.1.is_empty()).map(|h| h.1.clone());
    let address = if server.contains(':') { format!("[{server}]:{port}") } else { format!("{server}:{port}") };
    // a request's Host when the config has none: TLS's name, or the address
    let name = tls.as_ref().map_or(server.clone(), |t| t.server_name.clone());
    let mut download = None;
    let transport = match str_of(w, "type") {
        "" => Over::Tcp,
        // Xray's HTTP header, which is HTTP/1.1 in TLS too; else v2ray's HTTP/2
        "http" if tls.is_none() || w.get("version") == Some(&Value::from(1)) => {
            only(w, "HTTP", &["type", "version", "method", "host", "path", "headers"])?;
            let headers: Vec<_> = headers(w).into_iter().filter(|h| h.0.eq_ignore_ascii_case("user-agent")).collect();
            Over::Http { hosts: texts(&w["host"]), paths: texts(&w["path"]).iter().flat_map(|p| p.split(',')).map(String::from).collect(), headers }
        }
        "http" => {
            only(w, "HTTP", &["type", "version", "method", "host", "path", "headers", "idle_timeout", "ping_timeout"])?;
            let host = texts(&w["host"]).into_iter().find(|h| !h.is_empty()).unwrap_or(name);
            Over::Xhttp(xhttp::Config::v2ray_http(w, &host)?.into())
        }
        "ws" => {
            only(w, "WebSocket", &["type", "path", "headers", "max_early_data", "early_data_header_name"])?;
            let headers = headers(w);
            let most = w.get("max_early_data").and_then(Value::as_u64).unwrap_or(0) as usize;
            let early = (most > 0).then(|| Early { most, header: str_of(w, "early_data_header_name").into() });
            Over::WebSocket { path: str_of(w, "path").into(), host: host_in(&headers).unwrap_or(address), headers, early }
        }
        "httpupgrade" => {
            only(w, "HTTPUpgrade", &["type", "path", "host", "headers"])?;
            let headers = headers(w);
            let name = tls.as_ref().map_or(address, |t| t.server_name.clone());
            let host = Some(str_of(w, "host").to_string()).filter(|h| !h.is_empty()).or_else(|| host_in(&headers)).unwrap_or(name);
            Over::HttpUpgrade { path: str_of(w, "path").into(), host, headers }
        }
        "grpc" => {
            only(w, "gRPC", &["type", "service_name", "idle_timeout", "ping_timeout", "permit_without_stream"])?;
            Over::Grpc { service: str_of(w, "service_name").into() }
        }
        "xhttp" => {
            let d = w.get("download").filter(|d| d.is_object());
            if let Some(d) = d {
                // sing-box's has its transport's options beside the server's
                let mut d = d.clone();
                if d.get("transport").is_none() {
                    d["transport"] = d.clone();
                    d["transport"]["type"] = "xhttp".into();
                }
                download = Some(Box::new(way(&d, kind, client.clone(), settings)?));
            }
            let alpn = tls.is_some().then(|| texts(t.get("alpn").unwrap_or(&null)));
            let reality = tls.as_ref().is_some_and(|t| t.reality.is_some());
            let config = xhttp::Config::parse(w, &name, alpn.as_deref(), reality)?;
            if config.version == xhttp::Version::H3 && tls.as_ref().is_some_and(|t| !t.pins.is_empty()) {
                return Err(format!("{kind} over HTTP/3 with a pinned certificate"));
            }
            Over::Xhttp(config.into())
        }
        other => return Err(format!("{kind} over {other}")),
    };
    Ok(Fixed { server, port, client, tls, ech, transport, download })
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
        keepalive: Some(25),
        ..empty_plan()
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use jiyu_net::dns::Kind;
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
        // what the Rust client lacks is the Go engine's
        for (why, change) in [
            ("a transport", &(|o: &mut Value| o["transport"] = json!({"type": "quic"})) as &dyn Fn(&mut Value)),
            ("a bad REALITY key", &|o| o["tls"]["reality"] = json!({"enabled": true, "public_key": "k"})),
            ("alterId", &|o| o["alter_id"] = json!(4)),
            ("mux", &|o| o["multiplex"] = json!({"enabled": true})),
            ("a detour", &|o| o["detour"] = json!("x")),
            ("the legacy cipher", &|o| o["security"] = json!("aes-128-cfb")),
        ] {
            assert!(with(change).is_err(), "{why}");
        }
        assert!(plan(&start(vpn(), json!({"outbounds": [base, base]}))).is_err(), "two to choose of");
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
            let s = start(s, c);
            assert_eq!(own(&s), Some("Trojan"));
            plan(&s).err().unwrap()
        };
        assert_eq!(why(vpn(), config(&|o| o["tls"]["disable_sni"] = json!(true))), "Trojan's TLS with disable_sni");
        assert_eq!(why(vpn(), config(&|o| o["tls"]["certificate_sha256"] = json!(["ab"]))), "Trojan's pinned certificate, which is not a SHA-256");
        assert!(fixed(config(&|o| o["multiplex"] = json!({"enabled": true}))).tls.is_some(), "the server takes it without");
        assert_eq!(fixed(config(&|o| o["tls"]["certificate_sha256"] = json!(["AB".repeat(32)]))).tls.unwrap().pins, [[0xab; 32]]);
        let mut chained = vpn();
        chained["chain-status"] = json!("extra_security");
        assert_eq!(why(chained.clone(), config(&|_| {})), "a chain hop");
        chained["extra-security"] = json!({"profile": {"config": config(&|_| {}).to_string()}});
        assert_eq!(own(&start(chained, json!({"outbounds": [{"type": "shadowsocks"}]}))), Some("Trojan"), "a hop's");
        let mut argo = vpn();
        argo["builtin-profile"] = json!("argo");
        assert_eq!(own(&start(argo, config(&|_| {}))), None, "a built-in's own");
        assert_eq!(own(&start(vpn(), json!({"outbounds": [{"type": "vmess"}]}))), None);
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
            let s = start(vpn(), json!({"outbounds": [o]}));
            assert_eq!(own(&s), Some("VLESS"));
            plan(&s)
        };
        let fixed = |more: Value| match with(more).unwrap().proxy {
            Some(Proxy::Fixed(p)) => p,
            other => panic!("{other:?}"),
        };
        let reality = json!({"enabled": true, "server_name": "s.test", "reality": {"enabled": true, "public_key": key, "short_id": "ab"}});
        let v = fixed(json!({"flow": "xtls-rprx-vision", "tls": reality, "multiplex": {"enabled": true}}));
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
        for (why, more) in [
            ("VLESS's Vision is for TLS or REALITY on TCP, or for its own encryption", json!({"flow": "xtls-rprx-vision"})),
            ("VLESS: the flow xtls-rprx-direct", json!({"flow": "xtls-rprx-direct"})),
            ("VLESS over kcp", json!({"transport": {"type": "kcp"}})),
            ("VLESS with finalmask", json!({"finalmask": {"udp": [1]}})),
            ("VLESS with detour", json!({"detour": "x"})),
        ] {
            assert_eq!(with(more).err().unwrap(), why);
        }
    }

    #[test]
    fn the_rest_goes_to_go() {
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
        assert!(plan(&start(vpn(), json!({"outbounds": [{"type": "shadowsocks", "tag": "v"}]}))).is_err());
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
        assert_eq!((p.addresses, p.mtu, p.noise.is_none(), p.warp.is_none()), (vec![("172.19.0.1".parse().unwrap(), 30)], 9000, true, true));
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
