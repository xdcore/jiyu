//! A single outbound for the Linux and Android VPN engines.

use crate::anytls;
use crate::hysteria;
use crate::masque::Ech;
use crate::naive;
use crate::noise::Range;
use crate::quic_way::{Obfs, Way};
use crate::relay::{Client, Protocol};
use crate::shadowtls::ShadowTls;
use crate::sip003::Plugin;
use crate::{shadowsocks, ssh, tuic};
use base64::Engine as _;
use serde_json::Value;
use std::sync::Arc;

/// A VMess, Trojan, VLESS, SOCKS or HTTP config's server, user and way.
#[derive(Clone)]
pub struct Fixed {
    pub server: String,
    pub port: u16,
    pub client: crate::relay::Client,
    pub tls: Option<crate::v2ray::Tls>,
    /// its ECH config, put in `tls` at the start
    pub ech: crate::masque::Ech,
    pub transport: crate::v2ray::Transport,
    /// the way XHTTP's download goes, when another
    pub download: Option<Box<Fixed>>,
}

impl Fixed {
    /// Its TLS, with the ECH that it is to have: a key is asked of `servers`, in turn.
    pub async fn secured(&self, servers: &[Arc<crate::dns::Client>]) -> Result<Option<crate::v2ray::Tls>, String> {
        let Some(mut tls) = self.tls.clone() else { return Ok(None) };
        tls.ech = match &self.ech {
            Ech::Off => None,
            Ech::Config(list) => Some(crate::ech::Key::new(list.clone())),
            Ech::Lookup(name) => Some(crate::ech::key(servers, name).await?),
        };
        Ok(Some(tls))
    }
}

// the server and the user are the config's secrets: never printed
impl std::fmt::Debug for Fixed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(tls: {})", self.client.name(), self.tls.is_some())
    }
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_of(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// An option not known here that is set (not empty, false or 0) is an error.
fn only(v: &Value, what: &str, known: &[&str]) -> Result<(), String> {
    let unset = |v: &Value| matches!(v, Value::Null | Value::Bool(false)) || v == 0 || v == "" || v.as_array().is_some_and(Vec::is_empty) || v.as_object().is_some_and(|o| o.is_empty() || o.get("enabled") == Some(&Value::Bool(false)));
    match v.as_object().into_iter().flatten().find(|(k, v)| !known.contains(&k.as_str()) && !unset(v)) {
        Some((k, _)) => Err(format!("{what} with {k}")),
        None => Ok(()),
    }
}

/// Protocols Jiyu had on the Go core and has no more.
pub fn removed(kind: &str) -> bool {
    matches!(kind, "dnstt" | "masterdns" | "soar" | "openconnect" | "snell" | "mieru" | "gooserelay" | "sudoku" | "bond" | "call" | "trusttunnel" | "xdrive" | "xray")
}

/// Whether an entry of a profile reaches its server over UDP alone.
pub fn needs_udp(o: &Value) -> bool {
    let stream = matches!(o["stealth"]["way"].as_str(), Some("tcp" | "worker"));
    matches!(str_of(o, "type"), "hysteria" | "hysteria2" | "tuic" | "masterdnsvpn" | "soardns") || o["type"] == "wireguard" && !stream || o["quic"] == true || matches!(o["transport"]["type"].as_str(), Some("kcp" | "dnstt"))
}

/// Why a saved config cannot run at all: a protocol removed since, or Xray's finalmask.
pub fn refused(content: &str) -> Option<String> {
    let c: Value = serde_json::from_str(content).ok()?;
    ["outbounds", "endpoints"].iter().filter_map(|k| c[k].as_array()).flatten().find_map(|o| {
        let kind = str_of(o, "type");
        if removed(kind) {
            return Some(format!("{kind} is no longer supported"));
        }
        o.get("finalmask").is_some_and(|m| !m.is_null()).then(|| format!("{kind} with finalmask, which Jiyu does not support"))
    })
}

/// A profile's proxy; Err: one that is not run, and why.
// shortcut: packet_encoding xudp goes as plain UDP but with Vision, a flow to one address; add it if apps need
// full cone
pub fn outbound(o: &Value, settings: &Value) -> Result<Fixed, String> {
    if let Some(made) = protocol(o, settings) {
        return made;
    }
    let (kind, own) = match str_of(o, "type") {
        "vmess" => ("VMess", &["uuid", "security", "alter_id", "authenticated_length", "global_padding", "packet_encoding", "multiplex"][..]),
        "trojan" => ("Trojan", &["password", "network", "multiplex"][..]),
        "socks" => ("SOCKS", &["version", "username", "password", "network"][..]),
        "http" => ("HTTP", &["version", "username", "password", "path", "headers"][..]),
        "vless" => ("VLESS", &["uuid", "flow", "encryption", "network", "packet_encoding", "multiplex"][..]),
        "" => return Err("a config with no type".into()),
        other => return Err(format!("Not supported here: {other}")),
    };
    only(o, kind, &[&["type", "tag", "server", "server_port", "tls", "transport", "tls_fragment", "tcp_fast_open", "detour"], own].concat())?;
    if str_of(o, "packet_encoding") == "packetaddr" {
        return Err(format!("{kind}'s packetaddr"));
    }
    if matches!(kind, "SOCKS" | "HTTP") && o.get("transport").is_some_and(|t| !t.is_null() && t["type"] != "dnstt") {
        return Err(format!("{kind} with a transport"));
    }
    let client = match kind {
        "SOCKS" => {
            let mut client = crate::socks::Client::new(str_of(o, "version"), str_of(o, "username"), str_of(o, "password"))?;
            client.tcp = str_of(o, "network") == "tcp";
            Client::Socks(client)
        }
        "HTTP" => {
            if o["version"].as_u64().is_some_and(|v| v > 1) {
                return Err("HTTP proxy over HTTP/2 or HTTP/3".into());
            }
            let text = |v: &Value| v.as_str().or_else(|| v[0].as_str()).unwrap_or("").to_string();
            let headers: Vec<_> = o["headers"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), text(v))).collect();
            Client::Http(crate::http_proxy::Client::new(str_of(o, "username"), str_of(o, "password"), str_of(o, "path"), &headers)?)
        }
        "VMess" => {
            let client = crate::vmess::Client::new(str_of(o, "uuid"), str_of(o, "security"), bool_of(o, "authenticated_length"))?;
            Client::Vmess(if o["alter_id"].as_u64().unwrap_or(0) > 0 { client.with_alter_id(str_of(o, "uuid")) } else { client })
        }
        "Trojan" => Client::Trojan(crate::trojan::Client::new(str_of(o, "password"))),
        _ => Client::Vless(crate::vless::Client::new(str_of(o, "uuid"), str_of(o, "flow"), str_of(o, "encryption"))?),
    };
    let mut way = way(o, kind, client, settings)?;
    if let Client::Vless(c) = &way.client
        && c.vision()
        && !c.encrypted()
        && (way.tls.is_none() || way.transport != crate::v2ray::Transport::Tcp)
    {
        return Err("VLESS's Vision is for TLS or REALITY on TCP, or for its own encryption".into());
    }
    way.client = crate::mux::Client::new(way.client, &o["multiplex"])?;
    Ok(way)
}

/// A length of time as Go writes it ("1m30s", "500ms"), or in seconds.
fn seconds(v: &Value) -> Result<Option<f64>, String> {
    let text = match v {
        Value::Null => return Ok(None),
        Value::Number(n) => return Ok(n.as_f64()),
        v => v.as_str().unwrap_or("").trim(),
    };
    let (mut all, mut rest) = (0.0, text);
    while !rest.is_empty() {
        let at = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
        let amount: f64 = rest[..at].parse().map_err(|_| format!("a time of {text}"))?;
        let unit = rest[at..].find(|c: char| c.is_ascii_digit()).map_or(&rest[at..], |n| &rest[at..at + n]);
        all += amount * match unit {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            _ => return Err(format!("a time of {text}")),
        };
        rest = &rest[at + unit.len()..];
    }
    Ok((!text.is_empty()).then_some(all))
}

/// Bytes a second: megabits in `mbps`, or as Go writes them in `v` ("100 Mbps", "10 MBps").
fn bandwidth(v: &Value, mbps: &Value) -> Result<u64, String> {
    let text = v.as_str().unwrap_or("").trim();
    if text.is_empty() {
        return Ok(v.as_u64().filter(|n| *n > 0).unwrap_or(mbps.as_u64().unwrap_or(0) * 125_000));
    }
    let at = text.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(text.len());
    let amount: f64 = text[..at].parse().map_err(|_| format!("a bandwidth of {text}"))?;
    let unit = text[at..].trim().trim_end_matches("ps").trim_end_matches("/s");
    let (scale, bits) = match (unit.trim_end_matches(['b', 'B']), unit.ends_with('B')) {
        ("", bytes) => (1.0, !bytes && !unit.is_empty()),
        ("K" | "k", bytes) => (1e3, !bytes),
        ("M" | "m", bytes) => (1e6, !bytes),
        ("G" | "g", bytes) => (1e9, !bytes),
        ("T" | "t", bytes) => (1e12, !bytes),
        _ => return Err(format!("a bandwidth of {text}")),
    };
    Ok((amount * scale / if bits { 8.0 } else { 1.0 }) as u64)
}

/// Ports as "443", "2000:3000" or "2000-3000".
fn port_ranges(v: &Value) -> Result<Vec<Range>, String> {
    let list = match v {
        Value::String(s) => s.split(',').map(String::from).collect(),
        v => v.as_array().into_iter().flatten().map(|p| p.as_str().map_or(p.to_string(), String::from)).collect::<Vec<_>>(),
    };
    list.iter().map(|text| {
        let (from, to) = text.trim().split_once([':', '-']).unwrap_or((text.trim(), text.trim()));
        let port = |t: &str, none: u32| if t.is_empty() { Some(none) } else { t.trim().parse::<u16>().ok().map(u32::from) };
        port(from, 1).zip(port(to, 65535)).filter(|(from, to)| (1..=*to).contains(from)).map(|(from, to)| Range { from, to }).ok_or_else(|| format!("the ports {text}"))
    }).collect()
}

/// QUIC's settings, which quinn finds itself.
const QUIC: [&str; 7] = ["idle_timeout", "keep_alive_period", "stream_receive_window", "connection_receive_window", "max_concurrent_streams", "initial_packet_size", "disable_path_mtu_discovery"];

/// A proxy whose protocol makes its streams itself (crate::relay::Protocol); None: another kind.
fn protocol(o: &Value, settings: &Value) -> Option<Result<Fixed, String>> {
    let (kind, own): (_, &[&str]) = match str_of(o, "type") {
        "hysteria2" => ("Hysteria 2", &["server_ports", "hop_interval", "hop_interval_max", "up_mbps", "down_mbps", "obfs", "password", "bbr_profile", "brutal_debug", "disable_chrome_parrot"]),
        "hysteria" => ("Hysteria", &["server_ports", "hop_interval", "up", "down", "up_mbps", "down_mbps", "obfs", "auth", "auth_str", "recv_window_conn", "recv_window", "disable_mtu_discovery"]),
        "tuic" => ("TUIC", &["uuid", "password", "congestion_control", "udp_relay_mode", "udp_over_stream", "zero_rtt_handshake", "heartbeat"]),
        "naive" => ("Naive", &["username", "password", "insecure_concurrency", "extra_headers", "udp_over_tcp", "quic", "quic_congestion_control", "stream_receive_window", "quic_session_receive_window"]),
        "shadowsocks" => ("Shadowsocks", &["method", "password", "plugin", "plugin_opts", "udp_over_tcp", "multiplex"]),
        "shadowtls" => ("ShadowTLS", &["version", "password"]),
        "anytls" => ("AnyTLS", &["password", "idle_session_check_interval", "idle_session_timeout", "min_idle_session", "client_metadata"]),
        // private_key_path is no key of a config: whoever runs it, root too, would read the file
        // not what sing-box had as masterdns (crate::proxy::removed)
        "masterdnsvpn" => ("MasterDNS", &["domain", "more_domains", "key", "method", "resolvers", "copies", "engine", "record", "spare_domains"]),
        // nor as soar
        "soardns" => ("Soar", &["domain", "key", "resolvers", "copies", "tcp", "jiyu_a", "secret"]),
        "ssh" => ("SSH", &["user", "password", "private_key", "private_key_passphrase", "host_key", "host_key_algorithms", "client_version", "cipher", "mac", "kex_algorithm", "udp_over_tcp", "payload"]),
        _ => return None,
    };
    let quic = matches!(kind, "Hysteria 2" | "Hysteria" | "TUIC") || o["quic"] == true;
    Some((|| {
        let mut known = [&["type", "tag", "server", "server_port", "tls", "network", "detour", "tcp_fast_open"], own].concat();
        if quic {
            known.extend(QUIC);
        }
        if kind == "SSH" && matches!(o["transport"]["type"].as_str(), Some("dnstt" | "ws")) {
            known.push("transport");
        }
        only(o, kind, &known)?;
        let mut o = o.clone();
        let named = !bool_of(&o["tls"], "disable_sni");
        let alpn = wire(&o["tls"]["alpn"]);
        if quic {
            if !bool_of(&o["tls"], "enabled") {
                return Err(format!("{kind} without TLS"));
            }
            if bool_of(&o["tls"]["reality"], "enabled") {
                return Err(format!("{kind} with REALITY"));
            }
            o["tls"].as_object_mut().expect("enabled").remove("disable_sni");
        }
        let ports = port_ranges(&o["server_ports"])?;
        if let Some(first) = ports.first() && o["server_port"].as_u64().unwrap_or(0) == 0 {
            o["server_port"] = first.from.into();
        }
        let hop = match (seconds(&o["hop_interval"])?, seconds(&o["hop_interval_max"])?) {
            (None, None) => Range { from: 30, to: 30 },
            (from, to) => {
                let from = from.or(to).unwrap_or(30.0) as u32;
                Range { from, to: to.map_or(from, |t| t as u32) }
            }
        };
        if hop.from < 5 || hop.to < hop.from {
            return Err(format!("{kind}: ports hopped over in less than 5 seconds"));
        }
        let quic_way = |alpn: Vec<u8>, obfs: Obfs| Way { alpn, named, obfs, ports: ports.clone(), hop, ..Default::default() };
        let password = |v: &Value| v.as_str().unwrap_or("").as_bytes().to_vec();
        let client: Arc<dyn Protocol> = match kind {
            "Hysteria 2" => {
                let obfs = match str_of(&o["obfs"], "type") {
                    "" => Obfs::None,
                    _ if str_of(&o["obfs"], "password").is_empty() => return Err("Hysteria 2: an obfuscation with no password".into()),
                    "salamander" => Obfs::Salamander(password(&o["obfs"]["password"])),
                    "gecko" => {
                        let size = |k: &str, none| o["obfs"][k].as_u64().filter(|n| *n > 0).map_or(none, |n| n as u32);
                        let size = Range { from: size("min_packet_size", 512), to: size("max_packet_size", 1200) };
                        if size.from > size.to || size.to > 2048 {
                            return Err("Hysteria 2: gecko's sizes".into());
                        }
                        Obfs::Gecko(password(&o["obfs"]["password"]), size)
                    }
                    other => return Err(format!("Hysteria 2 with the obfuscation {other}")),
                };
                let way = quic_way(if alpn.is_empty() { b"\x02h3".to_vec() } else { alpn }, obfs);
                Arc::new(hysteria::Client::new(true, str_of(&o, "password"), way, bandwidth(&Value::Null, &o["up_mbps"])?, bandwidth(&Value::Null, &o["down_mbps"])?))
            }
            "Naive" => {
                use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
                if !bool_of(&o["tls"], "enabled") {
                    return Err("Naive without TLS".into());
                }
                let mut headers = vec![];
                if !str_of(&o, "username").is_empty() {
                    let user = format!("{}:{}", str_of(&o, "username"), str_of(&o, "password"));
                    headers.push(("proxy-authorization".to_string(), format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(user))));
                }
                for (name, value) in o["extra_headers"].as_object().into_iter().flatten() {
                    let value = value.as_str().or_else(|| value[0].as_str()).unwrap_or("").to_string();
                    http::Request::builder().header(name, &value).body(()).map_err(|_| format!("Naive's header {name}"))?;
                    headers.push((name.to_ascii_lowercase(), value));
                }
                let congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> = match str_of(&o, "quic_congestion_control") {
                    "" | "bbr" | "bbr2" => Arc::new(BbrConfig::default()),
                    "cubic" => Arc::new(CubicConfig::default()),
                    "reno" => Arc::new(NewRenoConfig::default()),
                    other => return Err(format!("Naive's quic_congestion_control {other}")),
                };
                let way = quic.then(|| (quic_way(b"\x02h3".to_vec(), Obfs::None), congestion));
                Arc::new(naive::Client { headers, udp: over_tcp(&o)?, quic: way, http2: Default::default(), session: Default::default() })
            }
            "Shadowsocks" => {
                let method = shadowsocks::Method::new(str_of(&o, "method"), str_of(&o, "password"))?;
                let (plugin, over_tcp) = (plugin(&mut o, settings)?, over_tcp(&o)?);
                Arc::new(shadowsocks::Client { method, plugin, over_tcp })
            }
            "ShadowTLS" => {
                if !bool_of(&o["tls"], "enabled") {
                    return Err("ShadowTLS without the TLS of a site".into());
                }
                Arc::new(shadow_tls(o["version"].as_u64().unwrap_or(1), str_of(&o, "password"), None)?)
            }
            "AnyTLS" => {
                if !bool_of(&o["tls"], "enabled") {
                    return Err("AnyTLS without TLS".into());
                }
                let timeout = seconds(&o["idle_session_timeout"])?.filter(|s| *s > 5.0).unwrap_or(30.0);
                let least = o["min_idle_session"].as_u64().unwrap_or(0) as usize;
                let metadata = str_of(&o, "client_metadata").replace('\n', "");
                Arc::new(anytls::Client::new(str_of(&o, "password"), &metadata, std::time::Duration::from_secs_f64(timeout), least))
            }
            "SSH" => {
                if o["server_port"].as_u64().unwrap_or(0) == 0 {
                    o["server_port"] = 22.into();
                }
                let list = |k: &str| texts(&o[k]);
                let key = Some(list("private_key").join("\n")).filter(|k| !k.trim().is_empty());
                let version = match str_of(&o, "client_version") {
                    "" if Range { from: 0, to: 1 }.rand() == 0 => format!("SSH-2.0-OpenSSH_7.{}", Range { from: 0, to: 9 }.rand()),
                    "" => format!("SSH-2.0-OpenSSH_8.{}", Range { from: 0, to: 8 }.rand()),
                    v if v.starts_with("SSH-2.0-") => v.replace(['\r', '\n'], ""),
                    v => format!("SSH-2.0-{}", v.replace(['\r', '\n'], "")),
                };
                Arc::new(ssh::Client::new(ssh::Options {
                    user: Some(str_of(&o, "user")).filter(|u| !u.is_empty()).unwrap_or("root").into(),
                    password: Some(str_of(&o, "password").to_string()).filter(|p| !p.is_empty()),
                    key: key.map(|k| crate::ssh_keys::UserKey::parse(&k, str_of(&o, "private_key_passphrase"))).transpose().map_err(|e| e.to_string())?,
                    host_keys: list("host_key").iter().map(|k| crate::ssh_keys::public(k)).collect::<Result<_, _>>()?,
                    version,
                    payload: str_of(&o, "payload").into(),
                    host_key_algorithms: list("host_key_algorithms"),
                    ciphers: list("cipher"),
                    macs: list("mac"),
                    kex: list("kex_algorithm"),
                    udp: over_tcp(&o)?,
                    hidden: None,
                })?)
            }
            "MasterDNS" => Arc::new(crate::masterdns::Client::parse(&o)?),
            "Soar" => Arc::new(crate::soar::Client::parse(&o)?),
            // zero_rtt_handshake: one round trip more, and no replay
            "TUIC" => {
                use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
                let udp = match (str_of(&o, "udp_relay_mode"), bool_of(&o, "udp_over_stream")) {
                    ("", true) => tuic::Udp::OverStream,
                    ("" | "native", false) => tuic::Udp::Native,
                    ("quic", false) => tuic::Udp::Quic,
                    (mode, _) => return Err(format!("TUIC's udp_relay_mode {mode}")),
                };
                Arc::new(tuic::Client {
                    uuid: crate::vmess::parse_uuid(str_of(&o, "uuid")).ok_or("TUIC: a user ID that is not a UUID")?,
                    password: str_of(&o, "password").into(),
                    way: quic_way(if alpn.is_empty() { b"\x02h3".to_vec() } else { alpn }, Obfs::None),
                    udp,
                    heartbeat: std::time::Duration::from_secs_f64(seconds(&o["heartbeat"])?.filter(|s| *s >= 1.0).unwrap_or(10.0)),
                    congestion: match str_of(&o, "congestion_control") {
                        "" | "cubic" => Arc::new(CubicConfig::default()),
                        "new_reno" => Arc::new(NewRenoConfig::default()),
                        "bbr" => Arc::new(BbrConfig::default()),
                        other => return Err(format!("TUIC's congestion_control {other}")),
                    },
                    session: Default::default(),
                })
            }
            _ => {
                let obfs = if str_of(&o, "obfs").is_empty() { Obfs::None } else { Obfs::Xplus(password(&o["obfs"])) };
                let auth = match str_of(&o, "auth_str") {
                    "" => base64::engine::general_purpose::STANDARD.decode(str_of(&o, "auth")).ok().and_then(|a| String::from_utf8(a).ok()).ok_or("Hysteria's auth")?,
                    text => text.into(),
                };
                let (up, down) = (bandwidth(&o["up"], &o["up_mbps"])?, bandwidth(&o["down"], &o["down_mbps"])?);
                if up < 16384 || down < 16384 {
                    return Err("Hysteria without its upload and download speeds".into());
                }
                Arc::new(hysteria::Client::new(false, &auth, quic_way(if alpn.is_empty() { b"\x08hysteria".to_vec() } else { alpn }, obfs), up, down))
            }
        };
        let mut way = way(&o, kind, Client::Other(client), settings)?;
        way.client = crate::mux::Client::new(way.client, &o["multiplex"])?;
        Ok(way)
    })())
}

fn shadow_tls(version: u64, password: &str, tls: Option<crate::v2ray::Tls>) -> Result<ShadowTls, String> {
    let version = u8::try_from(version).ok().filter(|v| (1..=3).contains(v)).ok_or(format!("ShadowTLS version {version}"))?;
    Ok(ShadowTls { version, password: password.into(), tls })
}

/// Shadowsocks' plugin of a config; v2ray-plugin's WebSocket and TLS become the outbound's own.
fn plugin(o: &mut Value, settings: &Value) -> Result<Plugin, String> {
    let options = crate::sip003::options(str_of(o, "plugin_opts"));
    let get = |names: &[&str]| options.iter().find(|(k, _)| names.contains(&k.as_str())).map_or("", |(_, v)| v.as_str());
    match str_of(o, "plugin") {
        "" | "none" => Ok(Plugin::None),
        "obfs-local" | "simple-obfs" | "obfs" => {
            let host = Some(get(&["obfs-host", "host"])).filter(|h| !h.is_empty()).unwrap_or(str_of(o, "server")).to_string();
            match get(&["obfs", "mode"]) {
                "" | "http" => Ok(Plugin::ObfsHttp(host)),
                "tls" => Ok(Plugin::ObfsTls(host)),
                other => Err(format!("Shadowsocks: simple-obfs of {other}")),
            }
        }
        "v2ray-plugin" => {
            if !matches!(get(&["mode"]), "" | "websocket") {
                return Err(format!("Shadowsocks: v2ray-plugin's {}", get(&["mode"])));
            }
            let host = Some(get(&["host"])).filter(|h| !h.is_empty()).unwrap_or("cloudfront.com").to_string();
            let path = Some(get(&["path"])).filter(|h| !h.is_empty()).unwrap_or("/").to_string();
            let mux = !matches!(get(&["mux"]), "0" | "false");
            if !matches!(get(&["tls"]), "" | "false") {
                o["tls"] = serde_json::json!({"enabled": true, "server_name": host, "insecure": matches!(get(&["skip-cert-verify", "insecure"]), "true" | "1")});
            }
            o["transport"] = serde_json::json!({"type": "ws", "path": path, "headers": {"Host": host}});
            Ok(Plugin::V2ray { mux })
        }
        "shadow-tls" => {
            let name = get(&["host", "sni"]).to_string();
            if name.is_empty() {
                return Err("Shadowsocks: shadow-tls without a host".into());
            }
            let tls = crate::v2ray::Tls { server_name: name, insecure: matches!(get(&["skip-cert-verify"]), "true"), hello: crate::tls::hello(str_of(settings, "tls-fingerprint")), tricks: Default::default(), ech: None, reality: None, pins: vec![] };
            let version = if get(&["version", "v"]).is_empty() { 2 } else { get(&["version", "v"]).parse().map_err(|_| "Shadowsocks: shadow-tls' version")? };
            Ok(Plugin::ShadowTls(shadow_tls(version, get(&["password", "passwd"]), Some(tls))?))
        }
        other => Err(format!("Shadowsocks with the plugin {other}")),
    }
}

/// Whether an outbound has sing-box's UDP over TCP on; its first version is not here.
fn over_tcp(o: &Value) -> Result<bool, String> {
    let u = &o["udp_over_tcp"];
    if u["version"] == 1 {
        return Err("UDP over TCP of version 1".into());
    }
    Ok(*u == true || bool_of(u, "enabled"))
}

/// A string, or several.
fn texts(v: &Value) -> Vec<String> {
    v.as_str().map(|s| vec![s.to_string()]).unwrap_or_else(|| v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect())
}

/// Names of protocols in TLS's wire format.
fn wire(v: &Value) -> Vec<u8> {
    let list: Vec<&str> = v.as_str().map(|s| vec![s]).unwrap_or_else(|| v.as_array().into_iter().flatten().filter_map(Value::as_str).collect());
    list.into_iter().filter(|p| (1..256).contains(&p.len())).flat_map(|p| [&[p.len() as u8][..], p.as_bytes()].concat()).collect()
}

/// The way to an outbound's server: its address, TLS and transport.
fn way(o: &Value, kind: &str, client: Client, settings: &Value) -> Result<Fixed, String> {
    use crate::v2ray::{Early, Transport as Over};
    use crate::xhttp;
    let server = str_of(o, "server").trim().trim_matches(['[', ']']).to_string();
    let port = o.get("server_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    if server.is_empty() || port == 0 {
        return Err(format!("{kind} without a server"));
    }
    let null = Value::Null;
    let (t, w) = (o.get("tls").unwrap_or(&null), o.get("transport").unwrap_or(&null));
    let tls = if bool_of(t, "enabled") {
        only(t, &format!("{kind}'s TLS"), &["enabled", "server_name", "insecure", "alpn", "utls", "ech", "reality", "certificate_sha256"])?;
        let name = str_of(t, "server_name");
        let mut tricks = crate::fragment::Tricks::from_settings(settings, false)?;
        // the config's own fragment, where the settings have none
        let f = o.get("tls_fragment").unwrap_or(&null);
        if bool_of(f, "enabled") && tricks.is_off() {
            let own = serde_json::json!({"fragment-size": f["size"], "fragment-sleep": f["sleep"], "fragment-method": f["method"], "fragment-max-split": f["max_split"]});
            tricks = crate::fragment::Tricks { spoof: tricks.spoof, ..crate::fragment::Tricks::from_settings(&serde_json::json!({"tls-tricks": own}), true)? };
        }
        let r = t.get("reality").unwrap_or(&null);
        let reality = if bool_of(r, "enabled") {
            only(r, "REALITY", &["enabled", "public_key", "short_id", "mldsa65_verify", "key_share"])?;
            Some(crate::reality::Reality::new(str_of(r, "public_key"), str_of(r, "short_id"), str_of(r, "mldsa65_verify"))?)
        } else {
            None
        };
        let pin = |text: String| -> Result<[u8; 32], String> {
            let hex = |t: &str| -> Option<Vec<u8>> { (t.len() == 64).then(|| (0..32).map(|i| u8::from_str_radix(t.get(2 * i..2 * i + 2)?, 16).ok()).collect()).flatten() };
            let bytes = hex(&text.replace(':', "")).or_else(|| base64::engine::general_purpose::STANDARD.decode(&text).ok());
            bytes.and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{kind}'s pinned certificate, which is not a SHA-256"))
        };
        Some(crate::v2ray::Tls {
            server_name: if name.is_empty() { server.clone() } else { name.into() },
            insecure: bool_of(t, "insecure"),
            hello: crate::tls::hello(str_of(settings, "tls-fingerprint")),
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
            (config, _) => Ech::Config(crate::ech::parse(config).ok_or("an ECH config that does not parse")?),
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
        "kcp" => {
            only(w, "mKCP", &["type", "masks", "mtu", "tti", "uplink_capacity", "downlink_capacity", "cwnd_multiplier", "max_sending_window"])?;
            Over::Kcp(crate::kcp::Config::parse(w)?.into())
        }
        "dnstt" => Over::Dnstt(crate::dnstt::Config::parse(w, settings)?.into()),
        other => return Err(format!("{kind} over {other}")),
    };
    Ok(Fixed { server, port, client, tls, ech, transport, download })
}
