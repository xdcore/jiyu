//! A profile's configs, one by one as v2rayNG has them: the proxies of the parse of the profile (its
//! outbounds and endpoints), each shown, picked and edited on its own, and connected alone with only
//! what it goes through (its detours). The page a config is edited on is Android's too (form.rs).

use serde_json::{Value, json};

const LISTS: [&str; 2] = ["outbounds", "endpoints"];

/// Where a config is in the parse: which list, and its place there.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Entry {
    pub list: &'static str,
    pub index: usize,
}

/// The configs of a parse, in its order.
pub fn entries(parsed: &Value) -> Vec<Entry> {
    LISTS
        .iter()
        .flat_map(|&list| {
            let items = parsed[list].as_array().map(Vec::as_slice).unwrap_or_default();
            items
                .iter()
                .enumerate()
                .filter(|(_, o)| jiyu_net::config::is_proxy(o))
                .map(move |(index, _)| Entry { list, index })
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn get(parsed: &Value, e: Entry) -> &Value {
    &parsed[e.list][e.index]
}

/// What a config's URL test is kept by: all of it.
pub fn key(parsed: &Value, e: Entry) -> String {
    get(parsed, e).to_string()
}

/// A config's name: its tag without the parser's " § n".
pub fn name(config: &Value) -> String {
    let tag = config["tag"].as_str().unwrap_or("");
    tag.rsplit_once(" § ").map_or(tag, |(name, _)| name).trim().to_string()
}

/// A config's protocol, XHTTP mode if present, and address.
pub fn summary(config: &Value) -> String {
    let mut kind = config["type"].as_str().unwrap_or("?").to_string();
    if kind == "wireguard" && config["awg"].is_object() {
        kind = "amneziawg".into();
    }
    if config["stealth"].is_object() {
        kind = match config["stealth"]["way"].as_str() {
            Some("tcp") => "jiyu tcp",
            Some("worker") => "jiyu tcp (Worker)",
            _ => "jiyu udp",
        }.into();
    }
    let transport = &config["transport"];
    if transport["type"] == "xhttp" {
        kind.push_str(" · XHTTP");
        if let Some(mode) = transport["mode"].as_str().filter(|s| !s.is_empty()) {
            kind.push(' ');
            kind.push_str(mode);
        }
    }
    if kind == "tor" {
        let bridge = jiyu_net::tor::CHOICES.iter().find(|c| config["bridge"] == c.0).map_or("Auto", |c| c.1);
        return format!("{kind} · {}", if bridge == "My own" { "its own bridges" } else { bridge });
    }
    let (at, port) = if config["peers"].is_array() { (&config["peers"][0], "port") } else { (config, "server_port") };
    let server = at[if port == "port" { "address" } else { "server" }].as_str().filter(|s| !s.is_empty());
    match (server, at[port].as_u64()) {
        (Some(server), Some(port)) => format!("{kind} · {server}:{port}"),
        (Some(server), None) => format!("{kind} · {server}"),
        _ => kind,
    }
}

/// The config at e alone, with the configs it goes through: connected, only it runs.
pub fn single(parsed: &Value, e: Entry) -> Value {
    jiyu_net::config::single(parsed, e.list, get(parsed, e))
}

/// The config at e as others are given it, and what is said of that: the link of `content` it was read from, one made of it as it is now, or
/// its JSON where no link says it.
pub fn shared(content: &str, parsed: &Value, e: Entry) -> (String, String) {
    let own = name(get(parsed, e));
    // a list numbers names that are the same, which a link alone has no need of
    let bare = |config: &Value| {
        let mut config = config.clone();
        config["tag"] = name(&config).into();
        config
    };
    let (wanted, decoded) = (bare(get(parsed, e)), jiyu_net::import::unbase64(content));
    let mut links = decoded.as_deref().unwrap_or(content).lines().map(str::trim).filter(|line| line.contains("://"));
    let link = links.find(|line| jiyu_net::import::parse(line).is_ok_and(|one| entries(&one).iter().any(|&e| bare(get(&one, e)) == wanted)));
    if let Some(link) = link {
        return (link.into(), format!("Copied the link of {own}."));
    }
    match jiyu_net::import::share_link(get(parsed, e), &own) {
        Some((link, lost)) if lost.is_empty() => (link, format!("Copied the link of {own}.")),
        Some((link, lost)) => (link, format!("Copied the link of {own}, but links have no word for: {}.", lost.join(", "))),
        None => (single(parsed, e).to_string(), format!("Copied {own} as sing-box JSON: no link can say it.")),
    }
}

/// Puts `config` in the place of e's; those that go through it are told if its name is another.
pub fn replace(parsed: &mut Value, e: Entry, mut config: Value) {
    let old = parsed[e.list][e.index].take();
    let taken = |tag: &Value| LISTS.iter().any(|l| parsed[l].as_array().into_iter().flatten().any(|o| o["tag"] == *tag));
    if config["tag"] != old["tag"] && taken(&config["tag"]) {
        let name = name(&config);
        config["tag"] = (0..).map(|i| json!(format!("{name} § {i}"))).find(|tag| !taken(tag)).expect("one is free");
    }
    for list in LISTS {
        for other in parsed[list].as_array_mut().into_iter().flatten().filter(|o| o["detour"].is_string() && o["detour"] == old["tag"]) {
            other["detour"] = config["tag"].clone();
        }
    }
    parsed[e.list][e.index] = config;
}

/// What a field of a config's page takes.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Text,
    /// longer than a line
    Long,
    Number,
    Bool,
    /// strings, one a line
    List,
    /// numbers, apart by commas
    Numbers,
    /// one of these, each with the name it is shown by
    Choice(&'static [(&'static str, &'static str)]),
}
use Kind::*;

/// A field of a config's page: where it is in the config (dots between keys, numbers for places in a list), what it is
/// called there, and its value as text.
#[derive(Clone, PartialEq, Debug)]
pub struct Field {
    pub path: String,
    pub label: String,
    pub text: String,
    pub kind: Kind,
}

/// A part of the page, its fields in rows.
#[derive(Clone, PartialEq, Debug)]
pub struct Section {
    pub title: String,
    pub rows: Vec<Vec<Field>>,
}

type Row = &'static [(&'static str, &'static str, Kind)];

/// ALPN's three, after what goes where none is picked.
const fn alpns(first: &'static str) -> [(&'static str, &'static str); 4] {
    [("", first), ("h3", "h3"), ("h2", "h2"), ("http/1.1", "http/1.1")]
}

/// ALPN, for what has a choice of HTTP's version; the others say the one they go by.
fn alpn(config: &Value) -> Row {
    match (config["type"].as_str().unwrap_or(""), config["transport"]["type"].as_str().unwrap_or("")) {
        ("hysteria", _) => const { &[("tls.alpn", "ALPN", Choice(&alpns("Default (hysteria)")))] },
        ("hysteria2" | "tuic", _) => const { &[("tls.alpn", "ALPN", Choice(&alpns("Default (h3)")))] },
        (_, "xhttp") => const { &[("tls.alpn", "ALPN", Choice(&alpns("Default (h2)")))] },
        ("naive", _) if config["quic"] == true => &[("tls.alpn", "ALPN", Choice(&[("", "h3, as Naive over QUIC is")]))],
        (_, "ws") => &[("tls.alpn", "ALPN", Choice(&[("", "http/1.1, as WebSocket is")]))],
        (_, "httpupgrade") => &[("tls.alpn", "ALPN", Choice(&[("", "http/1.1, as HTTPUpgrade is")]))],
        (_, "grpc") => &[("tls.alpn", "ALPN", Choice(&[("", "h2, as gRPC is")]))],
        ("http", _) => &[("tls.alpn", "ALPN", Choice(&[("", "http/1.1, as an HTTP proxy is")]))],
        _ => &[("tls.alpn", "ALPN", Choice(&[("", "h2 and http/1.1, the browser's")]))],
    }
}

const METHODS: Kind = Choice(&[
    ("aes-128-gcm", "aes-128-gcm"), ("aes-192-gcm", "aes-192-gcm"), ("aes-256-gcm", "aes-256-gcm"),
    ("chacha20-ietf-poly1305", "chacha20-ietf-poly1305"), ("xchacha20-ietf-poly1305", "xchacha20-ietf-poly1305"),
    ("2022-blake3-aes-128-gcm", "2022-blake3-aes-128-gcm"), ("2022-blake3-aes-256-gcm", "2022-blake3-aes-256-gcm"),
    ("2022-blake3-chacha20-poly1305", "2022-blake3-chacha20-poly1305"), ("none", "none"),
]);
const HOPPING: Row = &[("server_ports", "Port ranges to hop over", List), ("hop_interval", "Every (such as 30s)", Text)];
const SPEEDS: Row = &[("up_mbps", "Upload, Mbps", Number), ("down_mbps", "Download, Mbps", Number)];
const LOGIN: Row = &[("username", "Username", Text), ("password", "Password", Text)];
const PASSWORD: Row = &[("password", "Password", Text)];
const ID: Row = &[("uuid", "ID", Text)];

/// Each protocol's own fields, as the engine reads them (jiyu_net::proxy, warp_link and awg).
fn own(kind: &str) -> Vec<(&'static str, &'static [Row])> {
    match kind {
        "vless" => vec![("VLESS", &[ID, &[("flow", "Flow", Choice(&[("", "None"), ("xtls-rprx-vision", "xtls-rprx-vision")]))], &[("encryption", "Encryption", Long)]])],
        "vmess" => vec![("VMESS", &[ID, &[
            ("security", "Security", Choice(&[("auto", "auto"), ("aes-128-gcm", "aes-128-gcm"), ("chacha20-poly1305", "chacha20-poly1305"), ("none", "none"), ("zero", "zero")])),
            ("alter_id", "Alter ID", Number),
        ]])],
        "trojan" => vec![("TROJAN", &[PASSWORD])],
        "shadowsocks" => vec![("SHADOWSOCKS", &[&[("method", "Method", METHODS)], PASSWORD,
            &[("plugin", "Plugin", Choice(&[("", "None"), ("obfs-local", "obfs-local"), ("v2ray-plugin", "v2ray-plugin"), ("shadow-tls", "shadow-tls")]))],
            &[("plugin_opts", "Plugin options", Long)]])],
        "socks" => vec![("SOCKS", &[&[("version", "Version", Choice(&[("5", "SOCKS5"), ("4a", "SOCKS4a"), ("4", "SOCKS4")]))], LOGIN])],
        "http" => vec![("HTTP", &[LOGIN])],
        "hysteria2" => vec![("HYSTERIA 2", &[PASSWORD, &[("obfs.type", "Obfuscation", Choice(&[("", "None"), ("salamander", "salamander"), ("gecko", "gecko")])), ("obfs.password", "Its password", Text)], SPEEDS, HOPPING])],
        "hysteria" => vec![("HYSTERIA", &[&[("auth_str", "Password", Text)], &[("obfs", "Obfuscation password", Text)], SPEEDS, HOPPING])],
        "tuic" => vec![("TUIC", &[ID, PASSWORD, &[
            ("congestion_control", "Congestion control", Choice(&[("", "cubic"), ("new_reno", "new_reno"), ("bbr", "bbr")])),
            ("udp_relay_mode", "UDP relay", Choice(&[("", "native"), ("quic", "quic")])),
        ]])],
        "naive" => vec![("NAIVE", &[LOGIN, &[("quic", "Over QUIC (HTTP/3)", Bool)]])],
        "shadowtls" => vec![("SHADOWTLS", &[&[("version", "Version", Number), ("password", "Password", Text)]])],
        "anytls" => vec![("ANYTLS", &[PASSWORD])],
        "ssh" => vec![("SSH", &[&[("user", "User", Text), ("password", "Password", Text)], &[("private_key", "Private key", Long)], &[("private_key_passphrase", "Its passphrase", Text)], &[("host_key", "Host keys", List)]])],
        "wireguard" => vec![
            ("INTERFACE", &[&[("private_key", "Private key", Long)], &[("address", "Addresses", List)], &[("mtu", "MTU", Number)], &[("awg", "Kind", Choice(&[("", "WireGuard"), ("awg", "AmneziaWG"), ("stealth", "Jiyu")]))]]),
            ("PEER", &[&[("peers.0.address", "Address", Text), ("peers.0.port", "Port", Number)], &[("peers.0.public_key", "Public key", Long)], &[("peers.0.pre_shared_key", "Preshared key", Long)],
                &[("peers.0.allowed_ips", "Allowed IPs", List)], &[("peers.0.persistent_keepalive_interval", "Keepalive, s", Number), ("peers.0.reserved", "Reserved", Numbers)]]),
            ("JIYU", &[&[("stealth.way", "Protocol", Choice(&[("udp", "Jiyu UDP"), ("tcp", "Jiyu TCP"), ("worker", "Jiyu TCP by a Worker")]))], &[("stealth.host", "Host (the Worker's name, or an SNI)", Text)]]),
            ("AMNEZIAWG", &[&[("awg.jc", "Jc", Number), ("awg.jmin", "Jmin", Number), ("awg.jmax", "Jmax", Number)],
                &[("awg.s1", "S1", Number), ("awg.s2", "S2", Number), ("awg.s3", "S3", Number), ("awg.s4", "S4", Number)],
                &[("awg.h1", "H1", Text), ("awg.h2", "H2", Text)], &[("awg.h3", "H3", Text), ("awg.h4", "H4", Text)],
                &[("awg.i1", "I1", Long)], &[("awg.i2", "I2", Long)], &[("awg.i3", "I3", Long)], &[("awg.i4", "I4", Long)], &[("awg.i5", "I5", Long)]]),
        ],
        "openvpn-client" => vec![("OPENVPN", &[&[("network", "Network", Choice(&[("", "UDP"), ("udp", "UDP"), ("tcp", "TCP")]))], LOGIN])],
        "psiphon" => vec![("PSIPHON", &[&[("egress_region", "Region", Text)]])],
        "tor" => vec![("TOR", &[&[("bridge", "Bridge", Choice(&jiyu_net::tor::CHOICES)), ("exit", "Exit country", Choice(&jiyu_net::tor::EXITS))], &[("lines", "\"My own\": its bridges, one on a line", Long)]])],
        _ => vec![],
    }
}

const SERVER: Row = &[("server", "Address", Text), ("server_port", "Port", Number)];
const NETWORK: Row = &[("transport.type", "Network", Choice(&[("", "TCP"), ("ws", "WebSocket"), ("httpupgrade", "HTTPUpgrade"), ("grpc", "gRPC"), ("xhttp", "XHTTP"), ("http", "HTTP"), ("kcp", "mKCP")]))];
const HOST: Row = &[("transport.host", "Host", Text)];
const PATH: Row = &[("transport.path", "Path", Text)];

fn transport(kind: &str) -> &'static [Row] {
    match kind {
        "ws" => &[&[("transport.headers.Host", "Host", Text)], PATH, &[("transport.max_early_data", "Early data", Number), ("transport.early_data_header_name", "In the header", Text)]],
        "httpupgrade" | "http" => &[HOST, PATH],
        "xhttp" => &[&[("transport.mode", "Mode", Choice(&[("", "auto"), ("packet-up", "packet-up"), ("stream-up", "stream-up"), ("stream-one", "stream-one")]))], HOST, PATH],
        "grpc" => &[&[("transport.service_name", "Service name", Text)]],
        _ => &[],
    }
}

const MUX: Row = &[("multiplex.protocol", "Many connections on one", Choice(&[("", "Off"), ("mux.cool", "Xray Mux"), ("h2mux", "sing-box h2mux"), ("smux", "sing-box smux"), ("yamux", "sing-box yamux")]))];

fn mux(kind: &str) -> &'static [Row] {
    match kind {
        "" => &[],
        "mux.cool" => &[&[("multiplex.concurrency", "Streams to a connection", Number), ("multiplex.xudp_concurrency", "UDP's, apart", Number)],
            &[("multiplex.xudp_proxy_udp443", "QUIC", Choice(&[("", "refused"), ("allow", "through it"), ("skip", "past it")]))]],
        _ => &[&[("multiplex.max_streams", "Streams to a connection", Number), ("multiplex.max_connections", "Connections", Number)], &[("multiplex.padding", "Padding", Bool)]],
    }
}

/// The Mux a config has on; empty: none.
fn muxed(config: &Value) -> &str {
    let m = &config["multiplex"];
    if m["enabled"] == true { m["protocol"].as_str().filter(|p| !p.is_empty()).unwrap_or("h2mux") } else { "" }
}

/// The page's sections that say what a config is, whether it sets it or not; the paths it knows but does not show now are
/// in the last, which is of no section.
fn known(config: &Value) -> (Vec<(&'static str, Vec<Row>)>, Vec<&'static str>) {
    let kind = config["type"].as_str().unwrap_or("");
    let on = |path: &str| at(config, path) == &Value::Bool(true);
    let mut sections = vec![("CONFIG", vec![&[("tag", "Name", Text)][..]])];
    if config["server"].is_string() || !matches!(kind, "wireguard" | "warp" | "masque" | "psiphon" | "tor") && config["servers"].is_null() {
        sections[0].1.push(SERVER);
    }
    sections.extend(own(kind).into_iter().filter(|(title, _)| match *title {
        "AMNEZIAWG" => config["awg"].is_object(),
        "JIYU" => config["stealth"].is_object(),
        _ => true,
    }).map(|(title, rows)| (title, rows.to_vec())));
    let (streams, quic) = (matches!(kind, "vless" | "vmess" | "trojan"), matches!(kind, "hysteria" | "hysteria2" | "tuic") || config["quic"] == true);
    let always = quic || matches!(kind, "naive" | "anytls" | "shadowtls");
    if streams {
        sections.push(("TRANSPORT", [&[NETWORK], transport(config["transport"]["type"].as_str().unwrap_or(""))].concat()));
    }
    if streams || always || matches!(kind, "http" | "socks") {
        let mut tls: Vec<Row> = vec![];
        if !always {
            tls.push(&[("tls.enabled", "TLS", Bool)]);
        }
        if always || on("tls.enabled") {
            tls.extend([&[("tls.server_name", "SNI", Text)][..], alpn(config), &[("tls.insecure", "Allow any certificate", Bool)]]);
            if !quic {
                tls.push(&[("tls.reality.enabled", "REALITY", Bool)]);
                if on("tls.reality.enabled") {
                    tls.extend([&[("tls.reality.public_key", "Public key", Text)][..], &[("tls.reality.short_id", "Short ID", Text)]]);
                }
            }
            tls.push(&[("tls.ech.enabled", "ECH", Bool)]);
            if on("tls.ech.enabled") {
                tls.push(&[("tls.ech.config", "ECH config (empty: looked up)", Long)]);
            }
        }
        sections.push(("TLS", tls));
    }
    let mut hidden = vec!["type", "tag", "detour"];
    if streams || kind == "shadowsocks" {
        sections.push(("MUX", [&[MUX], mux(muxed(config))].concat()));
        hidden.push(if muxed(config).is_empty() { "multiplex" } else { "multiplex.enabled" });
    }
    if !always && !on("tls.enabled") {
        hidden.extend(["tls.server_name", "tls.alpn", "tls.insecure", "tls.reality", "tls.ech", "tls.utls", "tls.enabled"]);
    }
    // this app's own browser's TLS is every config's
    hidden.push("tls.utls");
    hidden.extend([("tls.reality.enabled", "tls.reality"), ("tls.ech.enabled", "tls.ech")].iter().filter(|(switch, _)| !on(switch)).map(|(_, all)| *all));
    (sections, hidden)
}

/// The page of a config: what its protocol has, then what else it sets.
pub fn sections(config: &Value) -> Vec<Section> {
    let (known, hidden) = known(config);
    let shown: Vec<&str> = known.iter().flat_map(|(_, rows)| rows.iter().flat_map(|row| row.iter().map(|f| f.0))).collect();
    let mut sections: Vec<Section> = known.iter().map(|(title, rows)| Section {
        title: title.to_string(),
        rows: rows.iter().map(|row| row.iter().map(|&(path, label, kind)| {
            let value = at(config, path);
            // one text or several, where the engine takes both
            let kind = if value.is_array() && matches!(kind, Text | Long) { List } else { kind };
            let text = match path {
                "tag" => name(config),
                "awg" => if value.is_object() { "awg".into() } else if config["stealth"].is_object() { "stealth".into() } else { String::new() },
                "multiplex.protocol" => muxed(config).into(),
                // one that has no choice does not go by what the config says
                "tls.alpn" if matches!(kind, Choice([_])) => String::new(),
                "tls.alpn" => text(value).replace('\n', ","),
                "multiplex.xudp_proxy_udp443" if value == "reject" => String::new(),
                _ => text(value),
            };
            Field { path: path.into(), label: label.into(), text, kind }
        }).collect()).collect(),
    }).collect();
    let mut rest = vec![];
    for (key, value) in config.as_object().into_iter().flatten().filter(|(key, _)| !key.starts_with('$')) {
        flatten(key, value, &mut rest);
    }
    let within = |path: &str, of: &str| path == of || path.strip_prefix(of).is_some_and(|rest| rest.starts_with('.'));
    rest.retain(|f| !shown.contains(&f.path.as_str()) && !shown.iter().any(|s| matches!(at(config, s), Value::Array(_)) && within(&f.path, s)) && !hidden.iter().any(|h| within(&f.path, h)));
    if !rest.is_empty() {
        sections.push(Section { title: "OTHER".into(), rows: rest.into_iter().map(|f| vec![f]).collect() });
    }
    sections
}

fn at<'a>(config: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(config, |at, key| if let (Some(list), Ok(i)) = (at.as_array(), key.parse::<usize>()) { list.get(i).unwrap_or(&Value::Null) } else { &at[key] })
}

fn text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(text).collect();
            items.join(if value[0].is_number() { ", " } else { "\n" })
        }
        other => other.to_string(),
    }
}

/// Every value there as a field.
fn flatten(path: &str, value: &Value, out: &mut Vec<Field>) {
    let kind = match value {
        Value::Object(map) => return map.iter().for_each(|(k, v)| flatten(&format!("{path}.{k}"), v, out)),
        Value::Array(items) if items.iter().all(Value::is_string) => List,
        Value::Array(items) if items.iter().all(Value::is_number) => Numbers,
        Value::Array(items) => return items.iter().enumerate().for_each(|(i, v)| flatten(&format!("{path}.{i}"), v, out)),
        Value::Bool(_) => Bool,
        Value::Number(_) => Number,
        Value::String(_) => Long,
        Value::Null => return,
    };
    out.push(Field { path: path.into(), label: path.into(), text: text(value), kind });
}

/// Sets a field of a config from the page's text. An empty one is taken out: its protocol's own value is used then.
pub fn set(config: &mut Value, field: &Field, text: &str) -> Result<(), String> {
    let line = text.replace(['\r', '\n'], "").trim().to_string();
    let number = |t: &str| t.trim().parse::<serde_json::Number>().map(Value::Number).map_err(|_| format!("{} must be a number", field.label));
    let value = match field.kind {
        Bool => Some(json!(text == "true")),
        Number => (!line.is_empty()).then(|| number(&line)).transpose()?,
        List => Some(text.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>()).filter(|l| !l.is_empty()).map(|l| json!(l)),
        Numbers => Some(line.split([',', ' ']).filter(|n| !n.is_empty()).map(number).collect::<Result<Vec<_>, _>>()?).filter(|l| !l.is_empty()).map(Value::Array),
        Long => Some(text.trim()).filter(|t| !t.is_empty()).map(|t| json!(t)),
        Text | Choice(_) => Some(line).filter(|t| !t.is_empty()).map(|t| json!(t)),
    };
    match (&field.path[..], value) {
        ("tag", value) => {
            let tag = config["tag"].as_str().unwrap_or("");
            let place = tag.rfind(" § ").map_or("", |i| &tag[i..]);
            config["tag"] = json!(format!("{}{place}", value.as_ref().and_then(Value::as_str).unwrap_or("Config")));
        }
        // the one's options are not the other's
        ("awg", Some(value)) if value == "stealth" => {
            take(config, "awg");
            if !config["stealth"].is_object() {
                put(config, "stealth.way", json!("udp"));
            }
        }
        ("awg", value) if config["stealth"].is_object() => {
            take(config, "stealth");
            return if value.is_some() { set(config, field, text) } else { Ok(()) };
        }
        // AmneziaWG's own client's, till the config says others
        ("awg", Some(_)) if !config["awg"].is_object() => put(config, "awg", json!({"jc": 4, "jmin": 40, "jmax": 70})),
        ("awg", Some(_)) => {}
        // the one's options are not the other's
        ("multiplex.protocol", None) => take(config, "multiplex"),
        ("multiplex.protocol", Some(value)) => {
            if value == "mux.cool" || muxed(config) == "mux.cool" {
                take(config, "multiplex");
            }
            put(config, "multiplex.enabled", json!(true));
            put(config, "multiplex.protocol", value);
        }
        // another's options are none of its own: the engine refuses them
        ("transport.type", value) => {
            let was = config["transport"].take();
            let host = Some(&was["host"]).filter(|h| !h.is_null()).unwrap_or(&was["headers"]["Host"]);
            take(config, "transport");
            let Some(kind) = value else { return Ok(()) };
            put(config, "transport.type", kind.clone());
            let kind = kind.as_str().unwrap_or("");
            for (path, value) in [(if kind == "ws" { "transport.headers.Host" } else { "transport.host" }, host), ("transport.path", &was["path"])] {
                if !value.is_null() && transport(kind).iter().any(|row| row[0].0 == path) {
                    put(config, path, value.clone());
                }
            }
        }
        ("tls.alpn", Some(value)) => put(config, "tls.alpn", value.as_str().unwrap_or("").split(',').collect()),
        (path, Some(value)) => put(config, path, value),
        (path, None) => take(config, path),
    }
    Ok(())
}

fn put(config: &mut Value, path: &str, value: Value) {
    let mut at = config;
    for key in path.split('.') {
        at = match key.parse::<usize>() {
            Ok(i) if at.is_array() => &mut at[i],
            _ => {
                if !at.is_object() {
                    *at = json!({});
                }
                &mut at[key]
            }
        };
    }
    *at = value;
}

/// Takes a value out, and what held nothing but it.
fn take(config: &mut Value, path: &str) {
    let (parent, key) = path.rsplit_once('.').unwrap_or(("", path));
    let pointer = if parent.is_empty() { String::new() } else { format!("/{}", parent.replace('.', "/")) };
    let Some(Value::Object(map)) = config.pointer_mut(&pointer) else { return };
    map.remove(key);
    if map.is_empty() && !parent.is_empty() {
        take(config, parent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_the_link_it_was_read_from() {
        use base64::Engine;
        let links = ["trojan://one@a.test:443?type=ws&path=/w#same", "ss://YWVzLTEyOC1nY206cA@10.0.0.2:1#same", "hy2://p@10.0.0.1:443?sni=example.com#b"];
        let list = links.join("\n");
        for content in [list.clone(), base64::engine::general_purpose::STANDARD.encode(&list)] {
            let parsed = jiyu_net::import::parse(&content).unwrap();
            let copies: Vec<_> = entries(&parsed).into_iter().map(|e| shared(&content, &parsed, e).0).collect();
            assert!(copies.len() == 3 && links.iter().all(|link| copies.iter().any(|c| c == link)), "{copies:?}");
        }
        // edited since: a link of what it is now, and what that leaves out is said
        let mut parsed = jiyu_net::import::parse(links[0]).unwrap();
        parsed["outbounds"][0]["password"] = json!("two");
        let copy = |parsed: &Value| shared(links[0], parsed, entries(parsed)[0]);
        assert_eq!(copy(&parsed), ("trojan://two@a.test:443?security=tls&type=ws&path=%2Fw#same".into(), "Copied the link of same.".into()));
        parsed["outbounds"][0]["multiplex"] = json!({"enabled": true});
        assert!(copy(&parsed).0.starts_with("trojan://two@") && copy(&parsed).1.ends_with("no word for: multiplex."), "{:?}", copy(&parsed));
        parsed["outbounds"][0]["type"] = json!("shadowtls");
        assert!(copy(&parsed).0.starts_with('{') && copy(&parsed).1.contains("JSON"));
    }

    fn parse() -> Value {
        json!({
            "outbounds": [
                {"type": "vless", "tag": "A § 0", "server": "192.0.2.1", "server_port": 443,
                 "tls": {"enabled": true, "alpn": ["h2", "http/1.1"]}, "finalmask": {"tcp": [{"type": "fragment"}]}},
                {"type": "direct", "tag": "direct"},
            ],
            "endpoints": [
                {"type": "warp", "tag": "m4 § 2", "mtu": 1280},
                {"type": "warp", "tag": "warp_in_warp § 3", "detour": "m4 § 2"},
            ]
        })
    }

    #[test]
    fn summary_includes_xhttp_and_its_mode() {
        let mut c = parse()["outbounds"][0].clone();
        c["transport"] = json!({"type": "xhttp"});
        assert_eq!(summary(&c), "vless · XHTTP · 192.0.2.1:443");
        c["transport"]["mode"] = json!("stream-up");
        assert_eq!(summary(&c), "vless · XHTTP stream-up · 192.0.2.1:443");
        c["transport"] = json!({"type": "ws"});
        assert_eq!(summary(&c), "vless · 192.0.2.1:443");
    }

    #[test]
    fn configs_and_their_detours() {
        let p = parse();
        let e = entries(&p);
        assert_eq!(e.len(), 3, "direct is not a config");
        assert_eq!(name(get(&p, e[0])), "A");
        assert_eq!(summary(get(&p, e[0])), "vless · 192.0.2.1:443");
        let one = single(&p, e[2]);
        let tags: Vec<&str> = one["endpoints"].as_array().unwrap().iter().map(|o| o["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, ["warp_in_warp § 3", "m4 § 2"]);
        assert_eq!(single(&p, e[0])["outbounds"].as_array().unwrap().len(), 1);
    }

    fn field(config: &Value, path: &str) -> Field {
        let all: Vec<Field> = sections(config).into_iter().flat_map(|s| s.rows).flatten().collect();
        all.iter().find(|f| f.path == path).unwrap_or_else(|| panic!("no {path} in {:?}", all.iter().map(|f| &f.path).collect::<Vec<_>>())).clone()
    }

    fn put_in(config: &mut Value, path: &str, text: &str) {
        let f = field(config, path);
        set(config, &f, text).unwrap();
    }

    #[test]
    fn a_page_reads_and_writes_a_config() {
        let mut c = get(&parse(), entries(&parse())[0]).clone();
        assert_eq!((field(&c, "tag").text.as_str(), field(&c, "tls.alpn").text.as_str()), ("A", ""), "TCP goes by the browser's");
        assert_eq!(field(&c, "finalmask.tcp.0.type").text, "fragment", "what it does not know is there too");
        put_in(&mut c, "tag", "B");
        put_in(&mut c, "server_port", " 8443\n");
        // XHTTP has a choice, and shows two that a link gave it; WebSocket has none
        let mut x = c.clone();
        put_in(&mut x, "transport.type", "xhttp");
        assert_eq!(field(&x, "tls.alpn").text, "h2,http/1.1");
        for (pick, kept) in [("h3", json!(["h3"])), ("h2,http/1.1", json!(["h2", "http/1.1"])), ("", Value::Null)] {
            put_in(&mut x, "tls.alpn", pick);
            assert_eq!((&x["tls"]["alpn"], field(&x, "tls.alpn").text.as_str()), (&kept, pick));
        }
        assert!(matches!(field(&x, "tls.alpn").kind, Choice([("", "Default (h2)"), ("h3", _), ("h2", _), ("http/1.1", _)])));
        put_in(&mut x, "transport.type", "ws");
        assert!(matches!(field(&x, "tls.alpn").kind, Choice([("", "http/1.1, as WebSocket is")])));
        put_in(&mut c, "tls.server_name", "a.test");
        put_in(&mut c, "finalmask.tcp.0.type", "noise");
        assert!(set(&mut c, &field(&parse()["outbounds"][0], "server_port"), "x").unwrap_err().contains("Port must be a number"));
        assert_eq!((&c["tag"], &c["server_port"], &c["finalmask"]["tcp"][0]["type"]), (&json!("B § 0"), &json!(8443), &json!("noise")));
        assert_eq!(c["tls"], json!({"enabled": true, "alpn": ["h2", "http/1.1"], "server_name": "a.test"}), "what it does not go by stays as it is");
        // an emptied one is not there, nor what held it alone
        put_in(&mut c, "tls.server_name", " ");
        assert!(c["tls"].get("server_name").is_none());
        put_in(&mut c, "transport.type", "ws");
        put_in(&mut c, "transport.headers.Host", "h.test");
        put_in(&mut c, "transport.path", "/p");
        assert_eq!(c["transport"], json!({"type": "ws", "headers": {"Host": "h.test"}, "path": "/p"}));
        // the host and the path stay, where the next network has them
        put_in(&mut c, "transport.type", "xhttp");
        assert_eq!(c["transport"], json!({"type": "xhttp", "host": "h.test", "path": "/p"}));
        put_in(&mut c, "transport.type", "grpc");
        assert_eq!(c["transport"], json!({"type": "grpc"}));
        put_in(&mut c, "transport.type", "");
        assert!(c.get("transport").is_none());
        // REALITY's fields come with its switch, and an emptied block goes
        assert!(!sections(&c).iter().any(|s| s.rows.iter().flatten().any(|f| f.path == "tls.reality.public_key")));
        put_in(&mut c, "tls.reality.enabled", "true");
        put_in(&mut c, "tls.reality.public_key", "k");
        assert_eq!(c["tls"]["reality"], json!({"enabled": true, "public_key": "k"}));
        let mut wg = json!({"type": "wireguard", "tag": "w", "peers": [{"address": "192.0.2.1", "port": 1, "reserved": [1, 2, 3]}], "awg": {"i1": "<r 9>"}});
        assert_eq!((summary(&wg).as_str(), field(&wg, "peers.0.reserved").text.as_str()), ("amneziawg · 192.0.2.1:1", "1, 2, 3"));
        put_in(&mut wg, "peers.0.reserved", "4,5 6");
        put_in(&mut wg, "awg.i1", "");
        assert_eq!((&wg["peers"][0]["reserved"], wg.get("awg")), (&json!([4, 5, 6]), None));
        assert!(!sections(&wg).iter().any(|s| s.title == "AMNEZIAWG"));
        put_in(&mut wg, "awg", "awg");
        assert_eq!((field(&wg, "awg.jc").text.as_str(), field(&wg, "awg").text.as_str()), ("4", "awg"));
        put_in(&mut wg, "awg", "stealth");
        assert_eq!((summary(&wg).as_str(), field(&wg, "awg").text.as_str(), wg.get("awg")), ("jiyu udp · 192.0.2.1:1", "stealth", None));
        put_in(&mut wg, "stealth.way", "tcp");
        assert_eq!(summary(&wg), "jiyu tcp · 192.0.2.1:1");
        put_in(&mut wg, "awg", "awg");
        assert_eq!((wg["awg"]["jc"].as_u64(), wg.get("stealth")), (Some(4), None));
        put_in(&mut wg, "awg", "");
        assert!(wg.get("awg").is_none());
        // a Mux's options go with it
        put_in(&mut c, "multiplex.protocol", "mux.cool");
        put_in(&mut c, "multiplex.concurrency", "4");
        put_in(&mut c, "multiplex.protocol", "smux");
        put_in(&mut c, "multiplex.max_streams", "9");
        put_in(&mut c, "multiplex.protocol", "yamux");
        assert_eq!(c["multiplex"], json!({"enabled": true, "protocol": "yamux", "max_streams": 9}));
        c["multiplex"] = json!({"enabled": true});
        assert_eq!(field(&c, "multiplex.protocol").text, "h2mux");
        put_in(&mut c, "multiplex.protocol", "");
        assert!(c.get("multiplex").is_none());
    }

    #[test]
    fn a_config_renamed_is_still_gone_through() {
        let mut p = parse();
        let (first, second) = (entries(&p)[1], entries(&p)[2]);
        let mut c = get(&p, first).clone();
        put_in(&mut c, "tag", "other");
        replace(&mut p, first, c);
        assert_eq!((&p["endpoints"][0]["tag"], &p["endpoints"][1]["detour"]), (&json!("other § 2"), &json!("other § 2")));
        // a name another has already
        let mut c = get(&p, second).clone();
        c["tag"] = "other § 2".into();
        replace(&mut p, second, c);
        assert_eq!(p["endpoints"][1]["tag"], "other § 0");
    }

    #[test]
    fn tor_by_each_bridge() {
        for (bridge, called) in jiyu_net::tor::CHOICES {
            let mut c = json!({"type": "tor", "tag": "t", "lines": "192.0.2.1:9001 0123456789ABCDEF0123456789ABCDEF01234567"});
            put_in(&mut c, "bridge", bridge);
            jiyu_net::chain::supported(&json!({"outbounds": [c]}).to_string(), &Value::Null).unwrap();
            assert_eq!(sections(&c).iter().map(|s| s.title.as_str()).collect::<Vec<_>>(), ["CONFIG", "TOR"]);
            assert!(summary(&c).ends_with(if bridge == "custom" { "its own bridges" } else { called }));
        }
    }

    /// No field is offered that the engine does not know: each one set, of every protocol, is taken.
    #[test]
    fn every_field_is_one_the_engine_takes() {
        let key = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=";
        let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let tls = json!({"enabled": true});
        let of = |kind: &str, more: Value| {
            let mut c = json!({"type": kind, "tag": "t", "server": "h.test", "server_port": 443});
            c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            c
        };
        let configs = [
            of("vless", json!({"uuid": id})), of("vmess", json!({"uuid": id})), of("trojan", json!({"password": "p"})),
            of("shadowsocks", json!({"method": "aes-128-gcm", "password": "p"})), of("socks", json!({})), of("http", json!({})),
            of("hysteria2", json!({"tls": tls})), of("hysteria", json!({"tls": tls, "auth_str": "a", "up_mbps": 9, "down_mbps": 9})),
            of("tuic", json!({"tls": tls, "uuid": id})), of("naive", json!({"tls": tls})), of("shadowtls", json!({"tls": tls, "version": 3, "password": "p"})),
            of("anytls", json!({"tls": tls})), of("ssh", json!({})),
            json!({"type": "wireguard", "tag": "t", "address": ["10.0.0.2/32"], "private_key": key, "peers": [{"address": "192.0.2.1", "port": 9, "public_key": key, "allowed_ips": ["0.0.0.0/0"]}]}),
        ];
        let supported = |c: &Value| jiyu_net::chain::supported(&json!({"outbounds": [c]}).to_string(), &Value::Null);
        let mut tried = 0;
        for config in configs {
            supported(&config).unwrap_or_else(|e| panic!("{config}: {e}"));
            let mut variants = vec![config.clone()];
            // each network, with TLS and what is in it
            if matches!(config["type"].as_str(), Some("vless" | "vmess" | "trojan")) {
                for kind in ["ws", "httpupgrade", "grpc", "xhttp", "http", "kcp"] {
                    let mut c = config.clone();
                    put_in(&mut c, "transport.type", kind);
                    variants.push(c);
                }
                for kind in ["tls.enabled", "tls.reality.enabled", "tls.ech.enabled"] {
                    let mut c = config.clone();
                    put_in(&mut c, "tls.enabled", "true");
                    put_in(&mut c, kind, "true");
                    if kind == "tls.reality.enabled" {
                        put_in(&mut c, "tls.reality.public_key", "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0");
                    }
                    variants.push(c);
                }
            }
            if config["type"] == "wireguard" {
                let mut c = config.clone();
                for kind in ["awg", "stealth"] {
                    put_in(&mut c, "awg", kind);
                    variants.push(c.clone());
                }
            }
            if matches!(config["type"].as_str(), Some("vless" | "vmess" | "trojan" | "shadowsocks")) {
                for kind in ["mux.cool", "h2mux", "yamux"] {
                    let mut c = config.clone();
                    put_in(&mut c, "multiplex.protocol", kind);
                    assert_eq!((field(&c, "multiplex.protocol").text.as_str(), &c["multiplex"]["enabled"]), (kind, &json!(true)));
                    variants.push(c);
                }
            }
            for c in variants {
                supported(&c).unwrap_or_else(|e| panic!("{c}: {e}"));
                for f in sections(&c).into_iter().flat_map(|s| s.rows).flatten() {
                    let values: Vec<String> = match (&f.path[..], f.kind) {
                        (_, Choice(all)) => all.iter().map(|v| v.0.to_string()).collect(),
                        ("uuid", _) => vec![id.into()],
                        ("tls.reality.public_key", _) => vec!["jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into()],
                        ("tls.reality.short_id", _) => vec!["01ab".into()],
                        ("tls.ech.config" | "encryption", _) => continue,
                        ("server" | "peers.0.address", _) => vec!["192.0.2.9".into()],
                        ("address" | "peers.0.allowed_ips", _) => vec!["10.0.0.3/32\n10.0.0.4/32".into()],
                        ("version", _) => vec!["2".into()],
                        ("server_ports", _) => vec!["2000-3000".into()],
                        ("hop_interval", _) => vec!["20s".into()],
                        (p, _) if p.ends_with("_key") && c["type"] == "wireguard" => vec![key.into()],
                        ("private_key" | "host_key", _) => continue,
                        ("awg.i1" | "awg.i2" | "awg.i3" | "awg.i4" | "awg.i5", _) => vec!["<b 0x01><r 4>".into()],
                        (_, Bool) => vec!["true".into(), "false".into()],
                        (_, Numbers) => vec!["1, 2, 3".into()],
                        (_, Number) => vec!["9".into()],
                        _ => vec!["7".into()],
                    };
                    for value in values {
                        let mut c = c.clone();
                        set(&mut c, &f, &value).unwrap();
                        tried += 1;
                        match supported(&c) {
                            Ok(()) => {}
                            // what the protocol asks beside it is the user's to fill in; that it is not known is ours
                            Err(e) => assert!(!e.contains(" with ") || e.contains("no password") || e.contains("REALITY"), "{} = {value}: {e}", f.path),
                        }
                    }
                }
            }
        }
        assert!(tried > 200, "{tried}");
    }
}
