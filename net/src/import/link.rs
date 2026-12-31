use super::{Profile, normalized, tunnel_links, unbase64, v2ray, wireguard};
use serde_json::{Value, json};
use std::collections::HashMap;

pub(super) fn unescape(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

pub(super) fn list(s: &str) -> Vec<&str> {
    s.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
}

pub(super) fn enabled(s: &str) -> bool {
    matches!(s.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1")
}

pub(super) struct Link {
    pub scheme: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ports: Vec<String>,
    pub userinfo: String,
    pub user: String,
    pub password: String,
    pub params: HashMap<String, String>,
}

impl Link {
    pub fn read(raw: &str, default_port: u16) -> Result<Self, String> {
        let (scheme, tail) = raw.split_once("://").ok_or("Expected a share link.")?;
        let scheme = scheme.to_ascii_lowercase();
        let (tail, name) = tail.split_once('#').unwrap_or((tail, ""));
        let (authority, query) = tail.split_once('?').unwrap_or((tail, ""));
        let (raw_userinfo, server) = authority.trim_end_matches('/').rsplit_once('@').unwrap_or(("", authority.trim_end_matches('/')));
        let (host, port, ports) = server_addr(server, default_port)?;
        let mut params = HashMap::<String, String>::new();
        for field in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = field.split_once('=').unwrap_or((field, ""));
            let key = normalized(&unescape(key));
            let value = unescape(&value.replace('+', " "));
            params.entry(key).and_modify(|previous| { previous.push(','); previous.push_str(&value); }).or_insert(value);
        }
        let userinfo = unescape(raw_userinfo);
        let (user, password) = match raw_userinfo.split_once(':') {
            Some((user, password)) => (unescape(user), unescape(password)),
            None => unbase64(&userinfo).and_then(|decoded| {
                let (user, pass) = decoded.split_once(':')?;
                Some((user.into(), pass.into()))
            }).unwrap_or_else(|| (userinfo.clone(), String::new())),
        };
        Ok(Self { scheme, name: unescape(name), host, port, ports, userinfo, user, password, params })
    }

    pub fn get(&self, keys: &[&str]) -> &str {
        keys.iter().find_map(|key| self.params.get(*key).map(String::as_str).filter(|v| !v.is_empty())).unwrap_or("")
    }

    pub fn tag<'a>(&'a self, kind: &'a str) -> &'a str {
        if self.name.is_empty() { kind } else { &self.name }
    }

    fn server(&self, kind: &str) -> Value {
        json!({"type": kind, "tag": self.tag(kind), "server": self.host, "server_port": self.port})
    }

    fn tls(&self) -> Value {
        let name = self.get(&["sni", "servername", "peer", "hostname"]);
        let mut tls = json!({"enabled": true});
        set(&mut tls, "server_name", name);
        if enabled(self.get(&["insecure", "allowinsecure", "skipcertverify"])) {
            tls["insecure"] = json!(true);
        }
        if enabled(self.get(&["disablesni", "nosni"])) {
            tls["disable_sni"] = json!(true);
        }
        let alpn = list(self.get(&["alpn"]));
        if !alpn.is_empty() { tls["alpn"] = json!(alpn); }
        let ech = self.get(&["ech"]);
        if !matches!(ech, "" | "0" | "false") {
            tls["ech"] = json!({"enabled": true});
        }
        let fp = self.get(&["fp"]);
        if !fp.is_empty() { tls["utls"] = json!({"enabled": true, "fingerprint": fp}); }
        tls
    }
}

pub(super) fn server_addr(server: &str, default: u16) -> Result<(String, u16, Vec<String>), String> {
    let (host, ports) = if let Some(ip) = server.strip_prefix('[') {
        let (host, tail) = ip.split_once(']').ok_or("Invalid IPv6 address.")?;
        (host, tail.strip_prefix(':').unwrap_or(tail))
    } else if server.matches(':').count() == 1 {
        server.rsplit_once(':').unwrap()
    } else {
        (server, "")
    };
    if host.contains(['/', ' ', '\t']) {
        return Err("Invalid server address.".into());
    }
    if ports.is_empty() {
        return Ok((host.into(), default, Vec::new()));
    }
    let mut ranges = Vec::new();
    let mut first = None;
    for range in ports.split(',') {
        let (from, to) = range.split_once('-').unwrap_or((range, range));
        let from: u16 = from.parse().map_err(|_| "Invalid server port.")?;
        let to: u16 = to.parse().map_err(|_| "Invalid server port.")?;
        if from == 0 || from > to { return Err("Invalid server port range.".into()); }
        first.get_or_insert(from);
        ranges.push(format!("{from}:{to}"));
    }
    if !ports.contains([',', '-']) { ranges.clear(); }
    Ok((host.into(), first.unwrap_or(default), ranges))
}

pub(super) fn set(value: &mut Value, key: &str, field: &str) {
    if !field.is_empty() {
        value[key] = json!(field);
    }
}

pub(super) fn parse(text: &str) -> Result<Profile, String> {
    let mut profile = Profile::default();
    let mut failure = None;
    let mut counter = 0;
    for line in text.lines() {
        let decoded = (!line.contains("://")).then(|| unbase64(line)).flatten();
        for line in decoded.as_deref().unwrap_or(line).lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', '/']) { continue; }
            // Hiddify's older way to write a chain, the last through those before it
            let turned = line.contains("detour=").then(|| line.replace("&amp;", "&").split("&&detour=").collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" -> "));
            let line = turned.as_deref().unwrap_or(line);
            let mut chain = Vec::new();
            for part in line.rsplit(" -> ") {
                match expand(part.trim()) {
                    Ok(values) if !values.is_empty() => {
                        let hint = ipv6_hint(part);
                        chain.extend(values.into_iter().map(|v| (v, hint)));
                    }
                    Ok(_) if !line.contains(" -> ") => (),
                    Ok(_) => { chain.clear(); break; }
                    Err(e) => {
                        failure.get_or_insert(e);
                        chain.clear();
                        break;
                    }
                }
            }
            let mut detour = None;
            for (mut value, ipv6) in chain {
                let tag = format!("{} § {counter}", value["tag"].as_str().unwrap_or_default());
                value["tag"] = json!(tag);
                if let Some(carries) = ipv6 { profile.ipv6.insert(tag.clone(), carries); }
                if let Some(previous) = detour.replace(tag) {
                    value["detour"] = json!(previous);
                }
                profile.push(value)?;
                counter += 1;
            }
        }
    }
    if counter == 0 {
        return Err(failure.unwrap_or_else(|| "No supported share links found.".into()));
    }
    Ok(profile)
}

fn ipv6_hint(link: &str) -> Option<bool> {
    let query = link.split('#').next()?.split_once('?')?.1;
    let hint = query.split('&').find_map(|field| field.strip_prefix("ipv6="))?;
    match hint.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn expand(raw: &str) -> Result<Vec<Value>, String> {
    let (scheme, _) = raw.split_once("://").ok_or("Expected a share link.")?;
    let scheme = scheme.to_ascii_lowercase();
    match scheme.as_str() {
        "aether" => tunnel_links::aether(raw),
        "slipnet" => {
            let mut read = crate::tunnel_links::read(raw, "")?.0.swap_remove(0);
            match read["outbounds"].take() {
                Value::Array(all) => Ok(all),
                _ if read["protocol"] == "tor" => Ok(vec![crate::tunnel_links::tor(&read)]),
                _ => Err(super::TUNNEL.into()),
            }
        }
        _ => one(raw).map(|value| value.into_iter().collect()),
    }
}

fn one(raw: &str) -> Result<Option<Value>, String> {
    let (scheme, payload) = raw.split_once("://").ok_or("Expected a share link.")?;
    let scheme = scheme.to_ascii_lowercase();
    let raw = raw.replace("&amp;", "&");
    if matches!(scheme.as_str(), "vmess" | "svmess" | "xvmess") {
        if let Some(value) = v2ray::vmess_base64(payload.split('#').next().unwrap_or(payload)) {
            return Ok(Some(value));
        }
    }
    if scheme == "ovpn" { return wireguard::openvpn_link(payload).map(Some); }
    if matches!(scheme.as_str(), "wireguard" | "wg" | "awg")
        && let Some(decoded) = unbase64(payload.split('#').next().unwrap_or(payload))
    {
        if decoded.contains("[Interface]") {
            return wireguard::conf(&decoded).map(Some);
        }
        let suffix = payload.split_once('#').map_or(String::new(), |(_, tag)| format!("#{tag}"));
        return standard(Link::read(&format!("{scheme}://{decoded}{suffix}"), 443)?).map(Some);
    }
    if scheme == "ss" && !payload.split(['#', '?']).next().unwrap_or("").contains('@') {
        let end = raw.find(['#', '?']).unwrap_or(raw.len());
        if let Some(decoded) = unbase64(&unescape(&raw[5..end])).filter(|s| s.contains('@')) {
            return standard(Link::read(&format!("ss://{decoded}{}", &raw[end..]), 443)?).map(Some);
        }
    }
    let default = match scheme.as_str() {
        "http" | "phttp" => 80,
        "ssh" => 22,
        "jiyu" => 3478,
        "socks" | "socks5" | "socks4" | "socks4a" => 1080,
        _ => 443,
    };
    let link = Link::read(&raw, default)?;
    if link.get(&["sni"]) == "fake_ip_for_sub_link" { return Ok(None); }
    standard(link).map(Some)
}

fn standard(link: Link) -> Result<Value, String> {
    let kind = match link.scheme.as_str() {
        "svless" | "xvless" => "vless",
        "strojan" | "xtrojan" => "trojan",
        "svmess" | "xvmess" => "vmess",
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        "phttp" | "phttps" | "https" => "http",
        "socks5" | "socks4a" | "socks4" => "socks",
        "naive+https" | "naive+quic" => "naive",
        "xdirect" => "direct",
        other => other,
    };
    let mut out = link.server(kind);
    let get = |keys: &[&str]| link.get(keys);
    match kind {
        "vmess" | "vless" | "trojan" => return Ok(v2ray::from_link(kind, &link)),
        "wireguard" | "wg" | "awg" | "jiyu" => return wireguard::link(&link),
        "warp" | "masque" => return wireguard::warp(&link),
        "direct" => out = json!({"type": kind, "tag": link.tag(kind)}),
        "http" | "socks" | "ssh" | "naive" => {
            set(&mut out, if kind == "ssh" { "user" } else { "username" }, &link.user);
            set(&mut out, "password", &link.password);
            if kind == "socks" {
                let version = get(&["v", "ver", "version"]);
                out["version"] = json!(if version.is_empty() { link.scheme.strip_prefix("socks").filter(|s| !s.is_empty()).unwrap_or("5") } else { version });
            }
            if kind == "http" { set(&mut out, "path", get(&["path"])); }
            if kind == "naive" || matches!(link.scheme.as_str(), "https" | "phttps")
                || kind == "http" && ["tls", "sni", "insecure"].iter().any(|k| link.params.contains_key(*k))
            {
                out["tls"] = link.tls();
            }
            if kind == "naive" && link.scheme == "naive+quic" { out["quic"] = json!(true); }
            if kind == "ssh" {
                for (field, keys) in [("private_key", &["pk", "privatekey"]), ("host_key", &["hk", "hostkey"])] {
                    if !get(keys).is_empty() { out[field] = json!(list(get(keys))); }
                }
            }
        }
        "shadowsocks" => {
            let (method, password) = if link.password.is_empty() { ("none", link.user.as_str()) } else { (link.user.as_str(), link.password.as_str()) };
            out["method"] = json!(method);
            out["password"] = json!(password);
            let plugin = get(&["plugin"]);
            let (name, options) = plugin.split_once(';').unwrap_or((plugin, get(&["pluginopts"])));
            set(&mut out, "plugin", name);
            set(&mut out, "plugin_opts", options);
            if enabled(get(&["uot"])) { out["udp_over_tcp"] = json!(true); }
        }
        "hysteria" | "hysteria2" | "tuic" | "anytls" => {
            out["tls"] = link.tls();
            if !link.ports.is_empty() { out["server_ports"] = json!(link.ports); }
            let obfs = get(&["obfs"]);
            match kind {
                "hysteria" => {
                    set(&mut out, "auth_str", get(&["auth"]));
                    set(&mut out, "obfs", get(&["obfsparam"]));
                    for (dst, src) in [("up_mbps", "upmbps"), ("down_mbps", "downmbps")] {
                        out[dst] = json!(get(&[src]).parse::<u32>().unwrap_or(100));
                    }
                }
                "hysteria2" => {
                    out["password"] = json!(link.userinfo);
                    if !matches!(obfs, "" | "none" | "plain") {
                        out["obfs"] = json!({"type": obfs, "password": get(&["obfspassword"])});
                    }
                }
                "tuic" => {
                    out["uuid"] = json!(link.user);
                    out["password"] = json!(link.password);
                    set(&mut out, "congestion_control", get(&["congestioncontrol"]));
                    set(&mut out, "udp_relay_mode", get(&["udprelaymode"]));
                    if out["tls"].get("alpn").is_none() { out["tls"]["alpn"] = json!(["h3", "spdy/3.1"]); }
                    if get(&["sni"]).is_empty() { out["tls"]["disable_sni"] = json!(true); }
                    out["heartbeat"] = json!("10s");
                }
                "anytls" => out["password"] = json!(link.userinfo),
                _ => unreachable!(),
            }
        }
        "psiphon" => {
            out = json!({"type": kind, "tag": link.tag(kind)});
            for (dst, keys) in [
                ("egress_region", &["region", "egressregion"][..]),
                ("remote_server_list_url", &["remoteserverlisturl"]),
                ("remote_server_list_download_filename", &["remoteserverlistdownloadfilename"]),
                ("remote_server_list_signature_public_key", &["remoteserverlistsignaturepublickey"]),
            ] {
                set(&mut out, dst, get(keys));
            }
        }
        _ => return Err("Unsupported share link scheme.".into()),
    }
    if enabled(get(&["tfo", "tcpfastopen"])) {
        out["tcp_fast_open"] = json!(true);
    }
    if !get(&["fm"]).is_empty() {
        let mask = serde_json::from_str(get(&["fm"])).map_err(|_| "Invalid link finalmask JSON.")?;
        apply_mask(&mut out, mask)?;
    }
    Ok(out)
}

pub(super) fn apply_mask(out: &mut Value, mut mask: Value) -> Result<(), String> {
    if !mask.is_object() {
        return Err("The finalmask must be an object.".into());
    }
    if out["type"] == "hysteria2" {
        // Xray's links carry Hysteria 2's own obfs as a mask
        if let Some(items) = mask["udp"].as_array_mut()
            && let Some(at) = items.iter().position(|m| m["type"] == "salamander")
        {
            out["obfs"] = json!({"type": "salamander", "password": items.remove(at)["settings"]["password"]});
        }
        let quic = &mask["quicParams"];
        let congestion = quic["congestion"].as_str().unwrap_or("").to_ascii_lowercase();
        if matches!(congestion.as_str(), "" | "brutal" | "force-brutal") {
            if let Some(up) = bandwidth(&quic["brutalUp"])? { out["up_mbps"] = json!(up); }
        }
        if let Some(down) = bandwidth(&quic["brutalDown"])? { out["down_mbps"] = json!(down); }
        if let Some(profile) = quic["bbrProfile"].as_str() { set(out, "bbr_profile", profile); }
        for (src, dst) in [("maxIdleTimeout", "idle_timeout"), ("keepAlivePeriod", "keep_alive_period")] {
            if let Some(seconds) = quic[src].as_u64().filter(|n| *n > 0) { out[dst] = json!(format!("{seconds}s")); }
        }
        for (src, dst) in [("disablePathMTUDiscovery", "disable_path_mtu_discovery"), ("disableChromeParrot", "disable_chrome_parrot")] {
            if quic[src] == true { out[dst] = json!(true); }
        }
    }
    if mask["tcp"].as_array().is_some_and(|v| !v.is_empty()) || mask["udp"].as_array().is_some_and(|v| !v.is_empty()) {
        out["finalmask"] = mask;
    }
    Ok(())
}

fn bandwidth(value: &Value) -> Result<Option<u64>, String> {
    let rate = super::v2ray::text(value).trim().to_ascii_lowercase();
    if rate.is_empty() { return Ok(None); }
    let i = rate.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rate.len());
    let amount = rate[..i].parse::<f64>().map_err(|_| "Invalid QUIC bandwidth.")?;
    let scale = match rate[i..].trim() {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1u64 << 10,
        "m" | "mb" | "mbps" => 1u64 << 20,
        "g" | "gb" | "gbps" => 1u64 << 30,
        "t" | "tb" | "tbps" => 1u64 << 40,
        _ => return Err("Invalid QUIC bandwidth unit.".into()),
    };
    Ok((amount > 0.0).then(|| (amount * scale as f64 / 1e6).round().max(1.0) as u64))
}
