use super::{Profile, link, v2ray, wireguard};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use v2ray::text;

pub(super) fn document(input: &str) -> Result<Option<Value>, String> {
    if let Ok(value) = serde_json::from_str(input) {
        return Ok(Some(value));
    }
    let looks_structured = input.starts_with(['{', '['])
        || input.lines().any(|line| {
            let Some((key, _)) = line.trim_start().split_once(':') else { return false };
            matches!(key, "proxies" | "proxy-groups" | "outbounds" | "endpoints" | "type" | "protocol" | "- type" | "- protocol")
        });
    if !looks_structured || input.lines().find(|line| !line.trim().is_empty() && !line.trim().starts_with('#')).is_some_and(|s| s.contains("://") && !s.contains(": ")) {
        return Ok(None);
    }
    let plain = remove_comments(input);
    // one, or some lists after another
    if let Ok(mut all) = serde_json::Deserializer::from_str(&plain).into_iter().collect::<Result<Vec<Value>, _>>() && !all.is_empty() {
        return Ok(Some(if all.len() == 1 { all.remove(0) } else { all.into_iter().flat_map(|v| if let Value::Array(v) = v { v } else { vec![v] }).collect() }));
    }
    if input.len() > 4 << 20 {
        return Err("The YAML profile exceeds 4 MiB.".into());
    }
    let mut value: serde_yaml_ng::Value = serde_yaml_ng::from_str(input).map_err(|e| {
        // Do not surface the values in deserialization diagnostics. Profiles contain credentials.
        e.location().map_or_else(|| "Invalid YAML configuration.".into(), |loc| {
            format!("Invalid YAML configuration at line {}, column {}.", loc.line(), loc.column())
        })
    })?;
    value.apply_merge().map_err(|_| "Invalid YAML merge.")?;
    serde_json::to_value(value).map(Some).map_err(|_| "Expected string keys in the YAML configuration.".into())
}

fn remove_comments(input: &str) -> String {
    let (mut quote, mut escaped) = (false, false);
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if quote {
            if !escaped && c == '"' { quote = false; }
            escaped = !escaped && c == '\\';
        } else if c == '"' {
            quote = true;
        } else if c == '/' {
            match chars.peek() {
                Some('/') => {
                    for next in chars.by_ref() { if next == '\n' { break; } }
                    out.push('\n');
                    continue;
                }
                Some('*') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '*' && chars.peek() == Some(&'/') { chars.next(); break; }
                    }
                    out.push(' ');
                    continue;
                }
                _ => (),
            }
        }
        out.push(c);
    }
    out
}

/// A config, or a list of them: of proxies, of links, or of whole configs, as panels answer v2rayNG with one of Xray's for each server.
/// What cannot be read is left out; Err: nothing could.
pub(super) fn parse(value: Value) -> Result<Profile, String> {
    let Value::Array(values) = value else { return parse_object(value) };
    let (mut read, mut error) = (Vec::new(), None);
    for value in values {
        let whole = value["outbounds"].is_array() || value["endpoints"].is_array() || value["proxies"].is_array();
        match if let Value::String(links) = &value { link::parse(links) } else { parse_object(value) } {
            Ok(profile) => read.push((whole, profile)),
            Err(e) => { error.get_or_insert(e); }
        }
    }
    // beside the servers' own configs there is often one of them all ("Automatic"), where they have no names
    let same = |o: &Value| { let mut o = o.clone(); o["tag"] = Value::Null; o.to_string() };
    let unnamed = |o: &Value| o["tag"].as_str().and_then(|t| t.strip_prefix("proxy")).is_some_and(|n| n.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()));
    let named: HashSet<_> = read.iter().flat_map(|(_, p)| &p.outbounds).filter(|o| !unnamed(o)).map(same).collect();
    let (mut result, mut taken) = (Profile::default(), HashSet::new());
    for (whole, mut profile) in read {
        if whole {
            let through: HashSet<_> = profile.outbounds.iter().map(|o| text(&o["detour"])).collect();
            profile.outbounds.retain(|o| if matches!(o["type"].as_str(), Some("direct" | "block")) { through.contains(&text(&o["tag"])) } else { !unnamed(o) || !named.contains(&same(o)) });
            // a tag is its own config's, and so is what goes through it
            avoid_existing_tags(&mut taken, &mut profile);
        }
        result.extend(profile)?;
    }
    if result.is_empty() && let Some(e) = error { return Err(e) }
    Ok(result)
}

fn parse_object(value: Value) -> Result<Profile, String> {
    let (mut result, mut error) = (Profile::default(), None);
    if let Some(proxies) = value.get("proxies") {
        for proxy in proxies.as_array().ok_or("Clash proxies must be a list.")? {
            if proxy["type"].as_str().is_some_and(crate::proxy::removed) { continue; }
            match clash(proxy) {
                Ok(out) => result.push(out)?,
                Err(e) => { error.get_or_insert(e); }
            }
        }
        if result.is_empty() && let Some(e) = error { return Err(e) }
        if let Some(groups) = value.get("proxy-groups") {
            for group in groups.as_array().ok_or("Clash proxy groups must be a list.")? {
                let Some(members) = group["proxies"].as_array() else { continue };
                let usable: Vec<_> = members.iter().filter(|v| v.as_str().is_some_and(|s| !matches!(s, "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"))).collect();
                if usable.is_empty() { continue; }
                let kind = match group["type"].as_str() {
                    Some("url-test" | "fallback" | "load-balance") => "urltest",
                    _ => "selector",
                };
                let mut out = json!({"type": kind, "tag": group["name"], "outbounds": usable});
                if kind == "urltest" {
                    link::set(&mut out, "url", &text(&group["url"]));
                    if let Some(seconds) = number(&group["interval"]) {
                        out["interval"] = json!(format!("{seconds}s"));
                    }
                }
                result.push(out)?;
            }
        }
        if result.outbounds.iter().any(|o| o["outbounds"].as_array().is_some_and(|a| a.iter().any(|v| v == "DIRECT")))
            && !result.outbounds.iter().any(|o| o["tag"] == "DIRECT")
        {
            result.push(json!({"type": "direct", "tag": "DIRECT"}))?;
        }
    } else if value.get("outbounds").is_some() || value.get("endpoints").is_some() {
        for (key, endpoint) in [("endpoints", true), ("outbounds", false)] {
            if value[key].is_null() { continue; }
            let items = value[key].as_array().ok_or_else(|| format!("{key} must be a list."))?;
            for item in items {
                if item.get("protocol").is_some() {
                    match xray(item, value["remarks"].as_str()) {
                        Ok(out) => out.map_or(Ok(()), |out| result.push(out))?,
                        Err(e) => { error.get_or_insert(e); }
                    }
                } else {
                    let item = wireguard::normalize(item.clone())?;
                    if endpoint {
                        if item["type"].as_str().is_some_and(crate::proxy::removed) { continue; }
                        if !item["type"].is_string() { return Err("An endpoint is missing its type.".into()); }
                        if result.endpoints.len() == super::MAX_ENTRIES { return Err("The profile contains too many endpoints.".into()); }
                        result.endpoints.push(item);
                    } else {
                        result.push(item)?;
                    }
                }
            }
        }
        if result.is_empty() && let Some(e) = error { return Err(e) }
        if let Some(name) = value["remarks"].as_str().map(str::trim).filter(|n| !n.is_empty()) { name_server(&mut result, name); }
    } else if value.get("protocol").is_some() {
        if let Some(item) = xray(&value, None)? { result.push(item)?; }
    } else {
        result.push(wireguard::normalize(value)?)?;
    }
    Ok(result)
}

/// The name of a config of Xray's is its server's, when it has one alone; what that one goes through keeps its own.
fn name_server(config: &mut Profile, name: &str) {
    let through: HashSet<_> = config.outbounds.iter().map(|o| text(&o["detour"])).collect();
    let mut servers = config.outbounds.iter_mut().chain(&mut config.endpoints).filter(|o| crate::config::is_proxy(o) && !through.contains(&text(&o["tag"])));
    if let (Some(server), None) = (servers.next(), servers.next()) {
        server["tag"] = json!(name);
    }
}

fn xray(item: &Value, remarks: Option<&str>) -> Result<Option<Value>, String> {
    let kind = item["protocol"].as_str().ok_or("An Xray outbound is missing its protocol.")?;
    let name = item["tag"].as_str().filter(|s| !s.is_empty()).or(remarks).unwrap_or(kind);
    let settings = &item["settings"];
    let server = settings["servers"].get(0).or_else(|| settings["vnext"].get(0)).unwrap_or(settings);
    let user = server["users"].get(0).unwrap_or(server);
    let endpoint = |kind| -> Result<Value, String> {
        Ok(json!({"type": kind, "tag": name, "server": server["address"], "server_port": port(&server["port"])?}))
    };
    let mut out = match kind {
        "vmess" | "vless" | "trojan" => v2ray::from_xray(kind, item, name).ok_or("Invalid Xray proxy settings.")?,
        "shadowsocks" => {
            let mut out = endpoint(kind)?;
            out["method"] = server["method"].clone();
            out["password"] = server["password"].clone();
            out
        }
        "socks" | "http" => {
            let mut out = endpoint(kind)?;
            link::set(&mut out, "username", &text(&user["user"]));
            link::set(&mut out, "password", &text(&user["pass"]));
            if let Some(tls) = v2ray::tls(&v2ray::of_stream(&item["streamSettings"])) { out["tls"] = tls; }
            out
        }
        "hysteria" | "hysteria2" => {
            let mode = item["streamSettings"]["hysteriaSettings"]["version"].as_u64();
            let kind = if kind == "hysteria2" || mode == Some(2) { "hysteria2" } else { "hysteria" };
            let mut out = endpoint(kind)?;
            let settings = &item["streamSettings"]["hysteriaSettings"];
            let auth = settings["auth"].as_str().or(server["password"].as_str()).or(server["auth"].as_str()).unwrap_or("");
            link::set(&mut out, if kind == "hysteria2" { "password" } else { "auth_str" }, auth);
            out["tls"] = v2ray::tls(&v2ray::of_stream(&item["streamSettings"])).unwrap_or_else(|| json!({"enabled": true}));
            if let Some(mask) = item["streamSettings"].get("finalmask") {
                link::apply_mask(&mut out, mask.clone())?;
            }
            out
        }
        "freedom" => json!({"type": "direct", "tag": name}),
        "blackhole" => json!({"type": "block", "tag": name}),
        "wireguard" => wireguard::xray(name, settings)?,
        "dns" | "loopback" => return Ok(None),
        _ => return Err(format!("Unsupported Xray outbound protocol {kind}.")),
    };
    let detour = item["proxySettings"]["tag"].as_str().or(item["streamSettings"]["sockopt"]["dialerProxy"].as_str());
    if let Some(detour) = detour { out["detour"] = json!(detour); }
    let mux = &item["mux"];
    if mux["enabled"] == true && matches!(kind, "vmess" | "vless" | "trojan" | "shadowsocks") {
        out["multiplex"] = json!({"enabled": true, "protocol": "mux.cool"});
        for (dst, src) in [("concurrency", "concurrency"), ("xudp_concurrency", "xudpConcurrency"), ("xudp_proxy_udp443", "xudpProxyUDP443")] {
            if !mux[src].is_null() { out["multiplex"][dst] = mux[src].clone(); }
        }
    }
    Ok(Some(out))
}

fn clash(p: &Value) -> Result<Value, String> {
    let kind = p["type"].as_str().ok_or("A Clash proxy is missing its type.")?;
    let tag = p["name"].as_str().filter(|s| !s.is_empty()).unwrap_or(kind);
    let mapped = match kind {
        "socks5" => "socks",
        "ss" => "shadowsocks",
        "reject" => "block",
        "hy2" => "hysteria2",
        "https" => "http",
        k => k,
    };
    let mut out = match mapped {
        "vless" | "trojan" | "vmess" => v2ray::from_clash(mapped, p).ok_or("Invalid Clash proxy port.")?,
        "wireguard" => wireguard::clash(tag, p)?,
        "direct" | "block" => json!({"type": mapped, "tag": tag}),
        "shadowsocks" | "socks" | "http" | "hysteria" | "hysteria2" | "tuic" | "anytls" | "ssh" => {
            let ports = text(&p["ports"]);
            let first = if p["port"].is_null() { json!(ports.split([',', '-']).next()) } else { p["port"].clone() };
            let mut o = json!({"type": mapped, "tag": tag, "server": p["server"], "server_port": port(&first)?});
            for (dst, src) in [
                (if mapped == "ssh" { "user" } else { "username" }, "username"), ("password", "password"), ("uuid", "uuid"),
                ("method", "cipher"), ("auth_str", "auth-str"), ("congestion_control", "congestion-controller"),
                ("udp_relay_mode", "udp-relay-mode"), ("private_key", "private-key"), ("private_key_passphrase", "private-key-passphrase"),
            ] {
                link::set(&mut o, dst, &text(&p[src]));
            }
            if matches!(kind, "trojan" | "hysteria" | "hysteria2" | "hy2" | "tuic" | "anytls" | "https") || p["tls"] == true {
                o["tls"] = json!({"enabled": true});
                link::set(&mut o["tls"], "server_name", &text(&p["sni"]));
                if p["skip-cert-verify"] == true { o["tls"]["insecure"] = json!(true); }
                if p["alpn"].is_array() { o["tls"]["alpn"] = p["alpn"].clone(); }
                if p["disable-sni"] == true { o["tls"]["disable_sni"] = json!(true); }
            }
            if mapped == "shadowsocks" {
                link::set(&mut o, "plugin", &text(&p["plugin"]));
                if let Some(options) = p["plugin-opts"].as_object() {
                    let options: Vec<_> = options.iter().map(|(key, val)| {
                        if val == true { key.clone() } else { format!("{key}={}", text(val)) }
                    }).collect();
                    o["plugin_opts"] = json!(options.join(";"));
                }
                if p["udp-over-tcp"] == true { o["udp_over_tcp"] = json!(true); }
            }
            if mapped == "hysteria2" && !matches!(p["obfs"].as_str(), None | Some("" | "none" | "plain")) {
                o["obfs"] = json!({"type": p["obfs"], "password": text(&p["obfs-password"])});
            }
            if mapped == "hysteria" { link::set(&mut o, "obfs", &text(&p["obfs"])); }
            if matches!(mapped, "hysteria" | "hysteria2") {
                link::set(&mut o, "server_ports", &ports);
                if let Some(seconds) = number(&p["hop-interval"]) { o["hop_interval"] = json!(format!("{seconds}s")); }
            }
            for (dst, src) in [("host_key", "host-key"), ("host_key_algorithms", "host-key-algorithms")] {
                if p[src].is_array() { o[dst] = p[src].clone(); }
            }
            for (dst, src) in [("up_mbps", "up"), ("down_mbps", "down")] {
                if let Some(n) = number(&p[src]) { o[dst] = json!(n); }
            }
            o
        }
        _ => return Err(format!("Unsupported Clash proxy type {kind}.")),
    };
    out["tag"] = json!(tag);
    link::set(&mut out, "detour", &text(&p["dialer-proxy"]));
    let mux = &p["smux"];
    if mux["enabled"] == true && matches!(mapped, "vless" | "trojan" | "vmess" | "shadowsocks") {
        out["multiplex"] = json!({"enabled": true});
        for (dst, src) in [("protocol", "protocol"), ("max_connections", "max-connections"), ("min_streams", "min-streams"), ("max_streams", "max-streams"), ("padding", "padding")] {
            if !mux[src].is_null() { out["multiplex"][dst] = mux[src].clone(); }
        }
        let brutal = &mux["brutal-opts"];
        if brutal["enabled"] == true {
            out["multiplex"]["brutal"] = json!({"enabled": true, "up_mbps": number(&brutal["up"]), "down_mbps": number(&brutal["down"])});
        }
    }
    Ok(out)
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.split_whitespace().next()?.parse().ok())
}

pub(super) fn port(value: &Value) -> Result<u16, String> {
    number(value).and_then(|n| u16::try_from(n).ok()).filter(|n| *n != 0).ok_or_else(|| "Invalid server port.".into())
}

pub(super) fn number_duplicates<'a>(items: impl Iterator<Item = &'a mut Value>) {
    let items: Vec<_> = items.collect();
    let names: Vec<_> = items.iter().map(|v| text(&v["tag"])).collect();
    let mut taken: HashSet<_> = names.iter().cloned().collect();
    let mut renamed = HashMap::<&str, Vec<String>>::new();
    let mut ordinals = Vec::new();
    for (item, name) in items.iter().zip(&names) {
        let series = renamed.entry(name).or_default();
        let ordinal = series.len();
        ordinals.push(ordinal);
        let tag = if name.is_empty() {
            free_tag(item["type"].as_str().unwrap_or("proxy"), 1, &mut taken)
        } else if ordinal > 0 {
            free_tag(name, ordinal + 1, &mut taken)
        } else {
            name.clone()
        };
        series.push(tag);
    }
    for ((item, name), ordinal) in items.into_iter().zip(&names).zip(ordinals) {
        item["tag"] = json!(renamed[name.as_str()][ordinal]);
        if let Some(reference) = item["detour"].as_str()
            && let Some(matches) = renamed.get(reference).filter(|m| m.len() > 1)
        {
            let i = if reference == name { if ordinal > 0 { ordinal - 1 } else { 1 } } else { 0 };
            item["detour"] = json!(matches[i]);
        }
        if let Some(members) = item.get_mut("outbounds").and_then(Value::as_array_mut) {
            let mut mentions = HashMap::<String, usize>::new();
            for member in members.iter().filter_map(Value::as_str) {
                *mentions.entry(member.into()).or_default() += 1;
            }
            let mut seen = HashMap::<String, usize>::new();
            for member in members {
                let Some(reference) = member.as_str() else { continue };
                let Some(matches) = renamed.get(reference).filter(|m| m.len() > 1) else { continue };
                let n = if mentions[reference] == 1 { ordinal } else {
                    let n = seen.entry(reference.into()).or_default();
                    *n += 1;
                    *n - 1
                };
                *member = json!(matches[n.min(matches.len() - 1)]);
            }
        }
    }
}

/// Gives `next` tags of its own, beside those `taken`, which then has them too.
pub(super) fn avoid_existing_tags(taken: &mut HashSet<String>, next: &mut Profile) {
    number_duplicates(next.endpoints.iter_mut().chain(&mut next.outbounds));
    let names: Vec<_> = next.endpoints.iter().chain(&next.outbounds).map(|v| text(&v["tag"])).collect();
    let conflicts: Vec<_> = names.into_iter().filter(|name| !taken.insert(name.clone())).collect();
    let renamed: HashMap<_, _> = conflicts.into_iter().map(|name| {
        let tag = free_tag(&name, 2, taken);
        (name, tag)
    }).collect();
    next.ipv6 = next.ipv6.drain().map(|(tag, carries)| {
        (renamed.get(&tag).cloned().unwrap_or(tag), carries)
    }).collect();
    let replace = |value: &mut Value| {
        if let Some(tag) = value.as_str().and_then(|tag| renamed.get(tag)) {
            *value = json!(tag);
        }
    };
    for item in next.endpoints.iter_mut().chain(&mut next.outbounds) {
        for field in ["tag", "detour"] {
            if let Some(value) = item.get_mut(field) { replace(value); }
        }
        for reference in item.get_mut("outbounds").and_then(Value::as_array_mut).into_iter().flatten() {
            replace(reference);
        }
    }
}

fn free_tag(name: &str, from: usize, taken: &mut HashSet<String>) -> String {
    (from..).map(|i| format!("{} § {i}", name.trim())).find(|candidate| taken.insert(candidate.clone())).unwrap()
}
