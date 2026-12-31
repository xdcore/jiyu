use super::{link::{Link, enabled, list, server_addr, set, unescape}, normalized, unbase64, v2ray::text};
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;

const ALL_IPS: [&str; 2] = ["0.0.0.0/0", "::/0"];

fn prefixes(value: &str) -> Vec<String> {
    list(value).into_iter().map(|s| {
        s.parse::<IpAddr>().map_or_else(|_| s.into(), |ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
    }).collect()
}

fn key(raw: &str) -> String {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let raw = raw.trim_end_matches('=').replace(' ', "+");
    [STANDARD_NO_PAD, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(&raw).ok())
        .filter(|bytes| bytes.len() == 32).map_or(raw.clone(), |bytes| STANDARD.encode(bytes))
}

fn peer(address: &str, port: u16, public: &str, psk: &str, allowed: &str, keepalive: &str, reserved: &str) -> Result<Value, String> {
    let allowed = if allowed.is_empty() { ALL_IPS.iter().map(|s| (*s).into()).collect() } else { prefixes(allowed) };
    let mut result = json!({"address": address, "port": port, "public_key": key(public), "allowed_ips": allowed});
    set(&mut result, "pre_shared_key", &if psk.is_empty() { String::new() } else { key(psk) });
    if let Ok(seconds) = keepalive.parse::<u16>() { result["persistent_keepalive_interval"] = json!(seconds); }
    if !reserved.is_empty() {
        let bytes = list(reserved).into_iter().map(str::parse::<u8>).collect::<Result<Vec<_>, _>>().map_err(|_| "Invalid WireGuard reserved bytes.")?;
        result["reserved"] = json!(bytes);
    }
    Ok(result)
}

fn awg_fields(keys: impl Iterator<Item = (String, String)>) -> serde_json::Map<String, Value> {
    let mut awg = serde_json::Map::new();
    for (field, value) in keys {
        let name = normalized(&field);
        if matches!(name.as_str(), "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4") {
            if let Ok(n) = value.parse::<u32>() { awg.insert(name, json!(n)); }
            continue;
        }
        let field = match name.as_str() {
            "h1" | "h2" | "h3" | "h4" | "i1" | "i2" | "i3" | "i4" | "i5" => name.as_str(),
            "headerprotectionkey" => "header_protection_key",
            "contentpaddingaddition" => "content_padding_addition",
            "rekeyaftertime" => "rekey_after_time",
            "rekeytimeout" => "rekey_timeout",
            "rejectaftertime" => "reject_after_time",
            "keepalivetimeout" => "keepalive_timeout",
            "maxhandshakeattempts" => "max_handshake_attempts",
            "randomtrailers" | "disablecookies" => {
                let key = if name == "randomtrailers" { "random_trailers" } else { "disable_cookies" };
                awg.insert(key.into(), json!(enabled(&value)));
                continue;
            }
            _ => continue,
        };
        awg.insert(field.into(), json!(value));
    }
    awg
}

pub(super) fn link(link: &Link) -> Result<Value, String> {
    let mut params = link.params.clone();
    if let Some(obfs) = params.get("obfsparam") {
        let extra: serde_json::Map<String, Value> = serde_json::from_str(obfs).map_err(|_| "Invalid AmneziaWG obfsParam.")?;
        for (k, v) in extra { params.entry(normalized(&k)).or_insert_with(|| text(&v)); }
    }
    let get = |keys: &[&str]| keys.iter().find_map(|k| params.get(*k).map(String::as_str).filter(|s| !s.is_empty())).unwrap_or("");
    let private = get(&["privatekey", "pk"]);
    let private = if private.is_empty() { &link.userinfo } else { private };
    let public = get(&["peerpublickey", "publickey", "pub", "peerpub", "peerpk"]);
    if private.is_empty() || public.is_empty() { return Err("WireGuard needs private and peer public keys.".into()); }
    let mut out = json!({"type": "wireguard", "tag": link.tag(&link.scheme),
        "private_key": key(private), "address": prefixes(get(&["ip", "address", "localaddress"])),
        "mtu": get(&["mtu"]).parse::<u32>().unwrap_or_default(),
        "peers": [peer(&link.host, link.port, public, get(&["presharedkey", "psk"]), get(&["allowedips"]),
                       get(&["keepalive", "persistentkeepaliveinterval", "persistentkeepalive"]), get(&["reserved"]))?]});
    let awg = awg_fields(params.iter().map(|(k, v)| (k.clone(), v.clone())));
    if !awg.is_empty() { out["awg"] = json!(awg); }
    // our own server's
    if link.scheme == "jiyu" {
        out["stealth"] = json!({"way": Some(get(&["way"])).filter(|way| !way.is_empty()).unwrap_or("udp")});
        set(&mut out["stealth"], "host", get(&["host", "sni"]));
    }
    Ok(out)
}

pub(super) fn conf(input: &str) -> Result<Value, String> {
    let mut settings = HashMap::new();
    let mut peers = Vec::<HashMap<String, String>>::new();
    let mut in_peer = false;
    let mut name = "wireguard";
    for line in input.lines().map(str::trim) {
        if let Some(name_line) = line.strip_prefix("# Name")
            && let Some((_, value)) = name_line.split_once(['=', ':'])
        {
            name = value.trim();
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.eq_ignore_ascii_case("[Interface]") {
            in_peer = false;
        } else if line.eq_ignore_ascii_case("[Peer]") {
            peers.push(HashMap::new());
            in_peer = true;
        } else if let Some((field, value)) = line.split_once('=') {
            let map = if in_peer { peers.last_mut().unwrap() } else { &mut settings };
            let field = normalized(field);
            let value = value.trim();
            if matches!(field.as_str(), "address" | "allowedips") {
                map.entry(field).and_modify(|previous: &mut String| { previous.push(','); previous.push_str(value); }).or_insert_with(|| value.into());
            } else {
                map.insert(field, value.into());
            }
        }
    }
    let get = |k| settings.get(k).map_or("", String::as_str);
    if get("privatekey").is_empty() || peers.is_empty() { return Err("WireGuard needs a private key and at least one peer.".into()); }
    let peers = peers.iter().map(|p| {
        let get = |k| p.get(k).map_or("", String::as_str);
        let (host, port, _) = server_addr(get("endpoint"), 51820)?;
        if get("publickey").is_empty() { return Err("WireGuard peer is missing its public key.".into()); }
        peer(&host, port, get("publickey"), get("presharedkey"), get("allowedips"), get("persistentkeepalive"), get("reserved"))
    }).collect::<Result<Vec<_>, String>>()?;
    let mut result = json!({"type": "wireguard", "tag": name, "private_key": key(get("privatekey")),
        "address": prefixes(get("address")), "peers": peers, "mtu": get("mtu").parse::<u32>().unwrap_or_default()});
    if let Ok(port) = get("listenport").parse::<u16>() { result["listen_port"] = json!(port); }
    let awg = awg_fields(settings.into_iter());
    if !awg.is_empty() { result["awg"] = json!(awg); }
    Ok(result)
}

pub(super) fn normalize(mut out: Value) -> Result<Value, String> {
    if !matches!(out["type"].as_str(), Some("wireguard" | "warp" | "amneziawg")) {
        return Ok(out);
    }
    let Some(map) = out.as_object_mut() else { return Ok(out); };
    if map.contains_key("local_address") || map.contains_key("peer_public_key") {
        if let Some(address) = map.remove("local_address") {
            map.insert("address".into(), if address.is_string() { json!([address]) } else { address });
        }
        let mut default = serde_json::Map::new();
        for (src, dst) in [("server", "server"), ("server_port", "server_port"), ("peer_public_key", "public_key"), ("pre_shared_key", "pre_shared_key"), ("reserved", "reserved")] {
            if let Some(value) = map.remove(src) { default.insert(dst.into(), value); }
        }
        let mut peers = match map.remove("peers") {
            Some(Value::Array(peers)) if !peers.is_empty() => peers,
            _ => vec![Value::Object(default)],
        };
        for peer in &mut peers {
            let p = peer.as_object_mut().ok_or("WireGuard peers must be objects.")?;
            for (s, d) in [("server", "address"), ("server_port", "port")] {
                if let Some(v) = p.remove(s) { p.insert(d.into(), v); }
            }
            p.entry("allowed_ips").or_insert_with(|| json!(ALL_IPS));
        }
        map.insert("peers".into(), json!(peers));
        for (src, dst) in [("system_interface", "system"), ("interface_name", "name")] {
            if let Some(v) = map.remove(src) { map.insert(dst.into(), v); }
        }
        for key in ["network", "gso"] { map.remove(key); }
    }
    let awg = awg_fields(map.iter().map(|(k, v)| (k.clone(), text(v))));
    if !awg.is_empty() {
        let mut options = map.remove("awg").and_then(|v| v.as_object().cloned()).unwrap_or_default();
        for (k, v) in awg {
            map.remove(&k);
            options.entry(k).or_insert(v);
        }
        map.insert("awg".into(), json!(options));
    }
    if map.get("type").is_some_and(|kind| kind == "amneziawg") { map.insert("type".into(), json!("wireguard")); }
    Ok(out)
}

pub(super) fn clash(name: &str, proxy: &Value) -> Result<Value, String> {
    let peers = proxy["peers"].as_array().filter(|v| !v.is_empty()).map(Vec::as_slice).unwrap_or(std::slice::from_ref(proxy));
    let peers = peers.iter().map(|p| {
        let allowed = text(&p["allowed-ips"]);
        peer(&text(&p["server"]), super::structured::port(&p["port"])?,
            &text(&p["public-key"]), &text(&p["pre-shared-key"]), &allowed,
            &text(&p["persistent-keepalive"]), &text(&p["reserved"]))
    }).collect::<Result<Vec<_>, _>>()?;
    let address = [text(&proxy["ip"]), text(&proxy["ipv6"])].join(",");
    let mut out = json!({"type": "wireguard", "tag": name, "address": prefixes(&address),
        "private_key": key(&text(&proxy["private-key"])), "peers": peers});
    if let Ok(n) = text(&proxy["mtu"]).parse::<u32>() { out["mtu"] = json!(n); }
    if let Some(options) = proxy["amnezia-wg-option"].as_object() {
        let awg = awg_fields(options.iter().map(|(k, v)| (k.clone(), text(v))));
        if !awg.is_empty() { out["awg"] = json!(awg); }
    }
    Ok(out)
}

pub(super) fn xray(name: &str, settings: &Value) -> Result<Value, String> {
    let peers = settings["peers"].as_array().ok_or("Xray WireGuard needs peers.")?;
    let peers = peers.iter().map(|p| {
        let (host, port, _) = server_addr(&text(&p["endpoint"]), 51820)?;
        peer(&host, port, &text(&p["publicKey"]), &text(&p["preSharedKey"]), &text(&p["allowedIPs"]), &text(&p["keepAlive"]), &text(&settings["reserved"]))
    }).collect::<Result<Vec<_>, String>>()?;
    let mut out = json!({"type": "wireguard", "tag": name, "address": prefixes(&text(&settings["address"])),
        "private_key": key(&text(&settings["secretKey"])), "peers": peers});
    if let Ok(n) = text(&settings["mtu"]).parse::<u32>() { out["mtu"] = json!(n); }
    Ok(out)
}

/// Whether it is as long as a key: 32 bytes, or more around them.
fn is_key(text: &str) -> bool {
    let text = text.replace(' ', "+").replace('-', "+").replace('_', "/");
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim_end_matches('=')).is_ok_and(|key| key.len() >= 32)
}

pub(super) fn warp(link: &Link) -> Result<Value, String> {
    let get = |keys: &[&str]| link.get(keys);
    let masque = link.scheme == "masque" || matches!(get(&["mode"]), "masque" | "auto");
    let mut profile = json!({});
    set(&mut profile, "license", get(&["license"]));
    set(&mut profile, "id", get(&["id", "deviceid"]));
    set(&mut profile, "private_key", get(&["privatekey", "pk"]));
    set(&mut profile, "auth_token", get(&["authtoken", "token"]));
    let mut out = json!({"type": "warp", "tag": link.tag(&link.scheme), "profile": profile,
        "mode": match get(&["mode"]) { _ if link.scheme == "masque" => "masque", "" => "auto", mode => mode },
        "mtu": get(&["mtu"]).parse::<u32>().unwrap_or_default()});
    let scan = get(&["scanner", "scan"]);
    if !scan.is_empty() { out["scanner"] = json!({"enabled": enabled(scan)}); }
    if !masque {
        if !matches!(link.host.as_str(), "" | "auto" | "auto4" | "auto6" | "default" | "random") {
            out["server"] = json!(link.host);
            out["server_port"] = json!(link.port);
        }
        let awg = awg_fields(link.params.iter().map(|(k, v)| (k.clone(), v.clone())));
        if !awg.is_empty() { out["awg"] = json!(awg); }
        return Ok(out);
    }
    let mut options = json!({"enabled": true});
    let sni = get(&["sni", "masquesni", "servername"]);
    set(&mut options, "server_name", sni);
    set(&mut options, "vhttp", if enabled(get(&["h2"])) { "h2" } else { get(&["transport", "vhttp"]) });
    let mut tls = json!({});
    if enabled(get(&["insecure", "allowinsecure"])) { tls["insecure"] = json!(true); }
    let ech = get(&["ech", "echconfiglist"]);
    if !ech.is_empty() { tls["ech"] = json!({"enabled": true, "config": [ech.replace(' ', "+")]}); }
    let pins = list(get(&["pin", "pinnedpeerpublickeysha256", "certificatepublickeysha256"]));
    if !pins.is_empty() { tls["certificate_public_key_sha256"] = json!(pins); }
    options["tls"] = tls;
    let mut device = json!({});
    let device_key = get(&["key", "privatekey"]);
    // before the @ there is its key, or a name for a device of ours
    let device_key = if device_key.is_empty() && is_key(&link.userinfo) { &link.userinfo } else { device_key };
    set(&mut device, "private_key", &device_key.replace(' ', "+"));
    set(&mut device, "endpoint_public_key", get(&["peer", "endpointpublickey", "publickey"]));
    for (field, aliases) in [
        ("ipv4", &["addr", "ipv4"][..]), ("ipv6", &["addr6", "ipv6addr"]),
        ("endpoint_v4", &["endpoint"]), ("endpoint_v6", &["endpoint6"]),
        ("endpoint_h2_v4", &["cfdef", "endpointh2"]),
    ] {
        set(&mut device, field, get(aliases));
    }
    for address in list(get(&["ip", "address"])) {
        let bare = address.split('/').next().unwrap_or(address);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            device[if ip.is_ipv4() { "ipv4" } else { "ipv6" }] = json!(bare);
        }
    }
    if device["endpoint_v4"].is_null() && device["endpoint_v6"].is_null() && link.host.contains(['.', ':']) {
        let (field, addr) = if link.host.contains(':') { ("endpoint_v6", format!("[{}]:{}", link.host, link.port)) } else { ("endpoint_v4", format!("{}:{}", link.host, link.port)) };
        device[field] = json!(addr);
    }
    if device["ipv4"].is_null() && device["ipv6"].is_null() { device["ipv4"] = json!("172.16.0.2"); }
    // with no key of its own it is WARP's, whatever name the hello has
    let is_warp = device_key.is_empty() || sni.is_empty() || sni.ends_with(".cloudflareclient.com") || sni == "www.cloudflare.com";
    if link.scheme == "masque" && !is_warp {
        options.as_object_mut().unwrap().remove("enabled");
        options["type"] = json!("masque");
        options["tag"] = json!(link.tag("masque"));
        options["device"] = device;
        return Ok(options);
    }
    if !device_key.is_empty() { options["device"] = device; }
    out["masque"] = options;
    Ok(out)
}

pub(super) fn is_openvpn(input: &str) -> bool {
    input.lines().any(|line| line.trim_start().starts_with("remote "))
        && input.lines().any(|line| ["client", "dev tun", "<ca>", "<secret>", "auth-user-pass"].iter().any(|prefix| line.trim_start().starts_with(prefix)))
}

pub(super) fn openvpn_link(raw: &str) -> Result<Value, String> {
    let (payload, name) = raw.split_once('#').unwrap_or((raw, ""));
    let (payload, query) = payload.split_once('?').unwrap_or((payload, ""));
    let profile = unbase64(&unescape(payload)).ok_or("Invalid OpenVPN link payload.")?;
    let query: HashMap<_, _> = query.split('&').filter_map(|s| s.split_once('=')).map(|(k, v)| (k, unescape(&v.replace('+', " ")))).collect();
    let get = |a, b| query.get(a).or_else(|| query.get(b)).map_or("", String::as_str);
    openvpn(&profile, &unescape(name), get("user", "username"), get("pass", "password"))
}

pub(super) fn openvpn(input: &str, name: &str, username: &str, password: &str) -> Result<Value, String> {
    let mut out = json!({"type": "openvpn-client", "mode": "tls"});
    let mut tls = json!({});
    let mut remotes = Vec::new();
    let mut blocks = HashMap::<String, Vec<String>>::new();
    let (mut block, mut protocol, mut port, mut direction) = (String::new(), "", 1194u16, "");
    let (mut auth, mut cipher) = (false, "");
    for mut line in input.lines().map(str::trim) {
        if block.is_empty() && line.starts_with('<')
            && let Some((name, body)) = line[1..].split_once('>')
        {
            if !matches!(name, "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "secret" | "auth-user-pass") {
                return Err("Unsupported inline OpenVPN block.".into());
            }
            block = name.into();
            line = body.trim();
        }
        if !block.is_empty() {
            let close = format!("</{block}>");
            let (body, closed) = line.split_once(&close).map_or((line, false), |(body, _)| (body.trim(), true));
            if !body.is_empty() { blocks.entry(block.clone()).or_default().push(body.into()); }
            if closed { block.clear(); }
            continue;
        }
        if line.starts_with(['#', ';']) { continue; }
        let mut parts = line.split_whitespace();
        let directive = parts.next().unwrap_or("").trim_start_matches("--");
        let value = parts.next().unwrap_or("").trim_matches(['"', '\'']);
        let network = |v: &str| match v {
            "tcp-client" => "tcp".to_string(), "tcp4-client" => "tcp4".into(), "tcp6-client" => "tcp6".into(), other => other.into(),
        };
        match directive {
            "remote" if !value.is_empty() => remotes.push((value, parts.next().and_then(|p| p.parse::<u16>().ok()), network(parts.next().unwrap_or("")))),
            "port" | "rport" => port = value.parse().map_err(|_| "Invalid OpenVPN port.")?,
            "proto" => protocol = value,
            "remote-random" => out["remote_random"] = json!(true),
            "dev" | "dev-type" if value.starts_with("tap") => return Err("OpenVPN TAP is not supported.".into()),
            "auth-user-pass" => auth = true,
            "cipher" => cipher = value,
            "key-direction" => direction = value,
            "tls-auth" | "secret" => { if let Some(v @ ("0" | "1")) = parts.next() { direction = v; } },
            "data-ciphers" | "ncp-ciphers" => out["data_ciphers"] = json!(value.split(':').collect::<Vec<_>>()),
            "remote-cert-tls" => set(&mut tls, "remote_certificate_tls", value),
            "verify-x509-name" => {
                set(&mut tls, "server_name", value);
                set(&mut tls, "server_name_type", parts.next().unwrap_or(""));
            }
            "ns-cert-type" => set(&mut tls, "ns_certificate_type", value),
            "tls-version-min" => set(&mut tls, "version_min", value),
            "tls-version-max" => set(&mut tls, "version_max", value),
            "tls-cert-profile" => set(&mut tls, "certificate_profile", value),
            "auth" | "topology" | "comp-lzo" | "compress" | "allow-compression" | "auth-retry" | "data-ciphers-fallback" => {
                let key = match directive { "comp-lzo" => "compression_lzo".into(), "compress" => "compression".into(), _ => directive.replace('-', "_") };
                set(&mut out, &key, value);
            }
            "fragment" | "tun-mtu" | "mssfix" | "explicit-exit-notify" => {
                let key = match directive { "mssfix" => "mss_fix".into(), "tun-mtu" => "mtu".into(), _ => directive.replace('-', "_") };
                if directive == "mssfix" && value == "0" { out["mss_fix_disabled"] = json!(true); }
                else if let Ok(n) = value.parse::<u32>() { out[key] = json!(n); }
                else if directive == "explicit-exit-notify" { out[key] = json!(1); }
            }
            "route-nopull" => out["route_no_pull"] = json!(true),
            "block-ipv6" => out["block_ipv6"] = json!(true),
            "redirect-gateway" => {
                out["redirect_gateway"] = json!(true);
                out["redirect_gateway_flags"] = json!(std::iter::once(value).filter(|s| !s.is_empty()).chain(parts).collect::<Vec<_>>());
            }
            "ping" | "keepalive" | "ping-restart" | "reneg-sec" | "hand-window" => {
                let key = match directive { "ping" | "keepalive" => "ping_interval", "ping-restart" => "ping_restart", "reneg-sec" => "renegotiate_interval", _ => "handshake_window" };
                if directive == "reneg-sec" && value == "0" { out["renegotiate_disabled"] = json!(true); }
                else if value.parse::<u64>().is_ok() { out[key] = json!(format!("{value}s")); }
                if directive == "keepalive" && let Some(second) = parts.next().filter(|p| p.parse::<u64>().is_ok()) {
                    out["ping_restart"] = json!(format!("{second}s"));
                }
            }
            _ => (),
        }
    }
    let Some((first, _, _)) = remotes.first() else { return Err("OpenVPN profile has no remote server.".into()); };
    out["tag"] = json!(if name.is_empty() { first } else { name });
    if let [(host, remote_port, net)] = remotes.as_slice() {
        out["server"] = json!(host);
        out["server_port"] = json!(remote_port.unwrap_or(port));
        out["network"] = json!(if net.is_empty() { protocol } else { net });
    } else {
        out["servers"] = json!(remotes.iter().map(|(host, p, net)| json!({"server": host, "server_port": p.unwrap_or(port), "network": if net.is_empty() { protocol } else { net }})).collect::<Vec<_>>());
    }
    if let Some(users) = blocks.get("auth-user-pass") {
        set(&mut out, "username", users.first().map_or("", String::as_str));
        set(&mut out, "password", users.get(1).map_or("", String::as_str));
    } else if auth {
        set(&mut out, "username", username);
        set(&mut out, "password", password);
    }
    let direction = match direction { "0" => "server", "1" => "client", _ => "" };
    if let Some(secret) = blocks.get("secret") {
        out["mode"] = json!("static_key");
        out["static_key"] = json!(secret);
        set(&mut out, "key_direction", direction);
        set(&mut out, "cipher", cipher);
    } else {
        tls["certificate"] = json!(blocks.get("ca").ok_or("OpenVPN requires an inline CA certificate.")?);
        for (field, block) in [("client_certificate", "cert"), ("client_key", "key")] {
            if let Some(lines) = blocks.get(block) { tls[field] = json!(lines); }
        }
        for block in ["tls-crypt-v2", "tls-crypt", "tls-auth"] {
            if let Some(lines) = blocks.get(block) {
                tls["control_wrap"] = json!({"type": block.replace('-', "_"), "key": lines});
                if block == "tls-auth" { set(&mut tls["control_wrap"], "direction", direction); }
                break;
            }
        }
        out["tls"] = tls;
        if !cipher.is_empty() && out["data_ciphers_fallback"].is_null() {
            out["data_ciphers_fallback"] = json!(cipher);
            if out["data_ciphers"].is_null() { out["data_ciphers"] = json!([cipher]); }
        }
    }
    Ok(out)
}
