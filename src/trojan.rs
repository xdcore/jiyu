//! Trojan's configs, read here: the Go core does not know them. Of what the user adds (share links, base64 or
//! not, a sing-box or Xray JSON, Clash's YAML) each Trojan is taken out and a placeholder, a SOCKS proxy with a
//! name of ours, put in its place; the core reads the rest, with its order, names and chains, and the Trojans
//! then take their places back.

use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

/// The placeholder's user: not base64, which the core would decode, and of what it takes in a decoded one
const MARK: &str = "jiyu_trojan_";

type Params = HashMap<String, String>;

/// Content with its Trojans taken out.
#[derive(Debug, PartialEq)]
pub struct Taken {
    /// what the core is to read; None: they were all there was
    pub rest: Option<String>,
    trojans: Vec<Value>,
}

/// Takes the Trojans out of `content`; None: there is none.
pub fn take(content: &str) -> Option<Taken> {
    let taken = match serde_json::from_str::<Value>(content) {
        Ok(json) => from_json(json),
        Err(_) => from_yaml(content).or_else(|| from_links(content)),
    }?;
    (!taken.trojans.is_empty()).then_some(taken)
}

impl Taken {
    /// The core's parse of the rest, the Trojans back in their places.
    pub fn back(self, parsed: Option<&str>) -> Result<String, String> {
        let Some(parsed) = parsed else { return Ok(json!({"outbounds": self.trojans}).to_string()) };
        let mut parsed: Value = serde_json::from_str(parsed).map_err(|e| e.to_string())?;
        for place in parsed.get_mut("outbounds").and_then(Value::as_array_mut).into_iter().flatten() {
            let Some(i) = place["username"].as_str().and_then(|u| u.strip_prefix(MARK)?.parse::<usize>().ok()) else { continue };
            let Some(mut trojan) = self.trojans.get(i).cloned() else { continue };
            for key in ["tag", "detour"] {
                match place.get(key) {
                    Some(v) => trojan[key] = v.clone(),
                    None => _ = trojan.as_object_mut().and_then(|t| t.remove(key)),
                }
            }
            *place = trojan;
        }
        Ok(parsed.to_string())
    }
}

/// sing-box's JSON, Xray's, or Clash's as JSON.
fn from_json(mut json: Value) -> Option<Taken> {
    let mut trojans = Vec::new();
    if let Some(proxies) = json.get_mut("proxies").and_then(Value::as_array_mut) {
        for p in proxies.iter_mut().filter(|p| text(&p["type"]) == "trojan") {
            *p = clash_place(p, trojans.len());
            trojans.push(p["jiyu"].take());
            p.as_object_mut()?.remove("jiyu");
        }
        return Some(Taken { rest: Some(json.to_string()), trojans });
    }
    // one outbound, a list of them, a config, or a list of configs
    let lists: Vec<&mut Value> = match &mut json {
        Value::Array(all) => all.iter_mut().flat_map(of_config).collect(),
        one => of_config(one),
    };
    for o in lists {
        let user = format!("{MARK}{}", trojans.len());
        if o["type"] == "trojan" {
            let mut place = json!({"type": "socks", "server": "127.0.0.1", "server_port": 1, "username": user});
            for key in ["tag", "detour"] {
                if let Some(v) = o.get(key) {
                    place[key] = v.clone();
                }
            }
            trojans.push(std::mem::replace(o, place));
        } else if o["protocol"] == "trojan" {
            let name = Some(text(&o["tag"])).filter(|t| !t.is_empty()).unwrap_or_else(|| "trojan".into());
            trojans.push(from_xray(o, &name)?);
            *o = json!({"protocol": "socks", "tag": name, "settings": {"address": "127.0.0.1", "port": 1, "user": user, "pass": "x"}});
        }
    }
    Some(Taken { rest: Some(json.to_string()), trojans })
}

/// The outbounds of a config, or the outbound itself.
fn of_config(v: &mut Value) -> Vec<&mut Value> {
    if v.get("outbounds").is_some_and(Value::is_array) {
        return v["outbounds"].as_array_mut().into_iter().flatten().collect();
    }
    vec![v]
}

/// A value as text: YAML's and JSON's numbers and booleans alike.
fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Array(all) => all.iter().map(text).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

/// A header's value, whatever its name's case.
fn header(headers: &Value, name: &str) -> String {
    headers.as_object().into_iter().flatten().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| text(v)).unwrap_or_default()
}

/// Xray's outbound (its settings flat, or in "servers"), as its share link would say it.
fn from_xray(o: &Value, name: &str) -> Option<Value> {
    let settings = o["settings"]["servers"].get(0).unwrap_or(&o["settings"]);
    let stream = &o["streamSettings"];
    let network = Some(text(&stream["network"])).filter(|n| !n.is_empty()).unwrap_or_else(|| "tcp".into());
    let security = Some(text(&stream["security"])).filter(|s| !s.is_empty()).unwrap_or_else(|| "none".into());
    let (tls, reality) = (&stream["tlsSettings"], &stream["realitySettings"]);
    let over = &stream[match network.as_str() {
        "ws" | "websocket" => "wsSettings",
        "httpupgrade" => "httpupgradeSettings",
        "grpc" => "grpcSettings",
        "raw" if stream.get("rawSettings").is_some() => "rawSettings",
        _ => "tcpSettings",
    }];
    let host = Some(text(&over["host"])).filter(|h| !h.is_empty()).unwrap_or_else(|| header(&over["headers"], "host"));
    let hidden = if security == "reality" { reality } else { tls };
    let key = Some(text(&reality["password"])).filter(|k| !k.is_empty()).unwrap_or_else(|| text(&reality["publicKey"]));
    let params = params([
        ("type", if network == "websocket" { "ws".into() } else { network }),
        ("security", security),
        ("path", text(&over["path"])),
        ("servicename", text(&over["serviceName"])),
        ("host", host),
        ("headertype", text(&over["header"]["type"])),
        ("sni", text(&hidden["serverName"])),
        ("fp", text(&hidden["fingerprint"])),
        ("insecure", text(&tls["allowInsecure"])),
        ("ech", text(&tls["echConfigList"])),
        ("pcs", text(&tls["pinnedPeerCertSha256"])),
        ("pbk", key),
        ("sid", text(&reality["shortId"])),
    ]);
    Some(outbound(name, &text(&settings["address"]), text(&settings["port"]).parse().ok()?, &text(&settings["password"]), &params))
}

fn params<const N: usize>(all: [(&str, String); N]) -> Params {
    all.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v)).collect()
}

/// Clash's proxy as its placeholder, its Trojan under "jiyu".
fn clash_place(p: &Value, i: usize) -> Value {
    let ws = &p["ws-opts"];
    let path = text(&ws["path"]);
    let service = text(&p["grpc-opts"]["grpc-service-name"]);
    let upgrade = text(&ws["v2ray-http-upgrade"]) == "true";
    let host = [&ws["headers"], &p["ws-headers"]].map(|h| header(h, "host")).into_iter().find(|h| !h.is_empty()).unwrap_or_default();
    let early = text(&ws["max-early-data"]);
    let key = text(&p["reality-opts"]["public-key"]);
    let network = text(&p["network"]);
    let network = match network.as_str() {
        _ if upgrade => "httpupgrade",
        "ws" => "ws",
        _ if !service.is_empty() => "grpc",
        "" if !path.is_empty() => "ws",
        "" => "tcp",
        other => other,
    };
    let params = params([
        ("path", if early.is_empty() || early == "0" { path } else { format!("{path}{}ed={early}", if path.contains('?') { '&' } else { '?' }) }),
        ("type", network.into()),
        ("security", if key.is_empty() { "tls" } else { "reality" }.into()),
        ("servicename", service),
        ("host", host),
        ("sni", text(if p["servername"].is_null() { &p["sni"] } else { &p["servername"] })),
        ("fp", text(&p["client-fingerprint"])),
        ("insecure", text(&p["skip-cert-verify"])),
        ("nosni", if text(&p["disable-sni"]) == "true" { "1".into() } else { String::new() }),
        ("muxtype", if text(&p["smux"]["enabled"]) == "true" { "h2mux".into() } else { String::new() }),
        ("pbk", key),
        ("sid", text(&p["reality-opts"]["short-id"])),
    ]);
    let name = text(&p["name"]);
    // what Clash sends when no name is given is the server's, not the WebSocket's host
    let server = text(&p["server"]);
    let mut trojan = outbound(&name, &server, text(&p["port"]).parse().unwrap_or(0), &text(&p["password"]), &params);
    if !params.contains_key("sni") {
        trojan["tls"]["server_name"] = json!(server);
    }
    let mut place = json!({"name": name, "type": "socks5", "server": "127.0.0.1", "port": 1, "username": format!("{MARK}{i}"), "jiyu": trojan});
    if !p["dialer-proxy"].is_null() {
        place["dialer-proxy"] = p["dialer-proxy"].clone();
    }
    place
}

/// Clash's YAML: the proxies that are Trojans, each of its list's items read by itself; the rest stays as
/// it is.
fn from_yaml(content: &str) -> Option<Taken> {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.iter().position(|l| l.split('#').next().unwrap_or("").trim_end() == "proxies:")? + 1;
    let indent = |l: &str| l.len() - l.trim_start().len();
    let blank = |l: &str| l.trim().is_empty() || l.trim_start().starts_with('#');
    let dash = indent(lines[start..].iter().find(|l| !blank(l))?);
    let end = lines[start..].iter().position(|l| !blank(l) && (indent(l) < dash || indent(l) == dash && !l[dash..].starts_with('-'))).map_or(lines.len(), |n| start + n);
    let items: Vec<usize> = (start..end).filter(|&i| !blank(lines[i]) && indent(lines[i]) == dash).collect();
    let (mut rest, mut trojans) = (lines[..start].iter().map(|l| l.to_string()).collect::<Vec<_>>(), Vec::new());
    for (n, &at) in items.iter().enumerate() {
        let until = items.get(n + 1).copied().unwrap_or(end);
        // the item as a map of its own: its dash, a space
        let mut item: Vec<(usize, String)> = lines[at..until].iter().filter(|l| !blank(l)).map(|l| (indent(l), l.trim().to_string())).collect();
        let first = item[0].1[1..].to_string();
        item[0] = (dash + 1 + indent(&first), first.trim().to_string());
        match yaml(&item, &mut 0).filter(|p| text(&p["type"]) == "trojan") {
            Some(p) => {
                let mut place = clash_place(&p, trojans.len());
                trojans.push(place["jiyu"].take());
                place.as_object_mut()?.remove("jiyu");
                // JSON is YAML too
                rest.push(format!("{}- {place}", " ".repeat(dash)));
            }
            None => rest.extend(lines[at..until].iter().map(|l| l.to_string())),
        }
    }
    rest.extend(lines[end..].iter().map(|l| l.to_string()));
    Some(Taken { rest: Some(rest.join("\n")), trojans })
}

/// The YAML that proxies are written in: maps and lists by their indent or in brackets, every plain value as
/// text. From `lines[at]` (indent, text) on, as deep as it is.
// shortcut: no anchors, no block text (| and >); Clash's own `<<: *x` in a proxy is not followed
fn yaml(lines: &[(usize, String)], at: &mut usize) -> Option<Value> {
    let (depth, first) = lines.get(*at)?;
    if first.starts_with(['{', '[']) {
        return flow(&joined(first, lines, at));
    }
    if first == "-" || first.starts_with("- ") {
        let mut all = Vec::new();
        while let Some((_, line)) = lines.get(*at).filter(|(d, l)| d == depth && (l == "-" || l.starts_with("- "))) {
            *at += 1;
            all.push(scalar(line[1..].trim()));
        }
        return Some(Value::Array(all));
    }
    let mut map = Map::new();
    while let Some((_, line)) = lines.get(*at).filter(|(d, _)| d == depth) {
        let (key, value) = pair(line)?;
        *at += 1;
        let value = match value.trim() {
            "" => match lines.get(*at) {
                // a list may stand under its key as deep as the key
                Some((d, l)) if d > depth || d == depth && l.starts_with('-') => yaml(lines, at)?,
                _ => Value::Null,
            },
            v if v.starts_with(['{', '[']) => {
                *at -= 1;
                flow(&joined(v, lines, at))?
            }
            v => scalar(v),
        };
        map.insert(key, value);
    }
    Some(Value::Object(map))
}

/// `first`, the rest of `lines[at]`, with the lines after it until its brackets close.
fn joined(first: &str, lines: &[(usize, String)], at: &mut usize) -> String {
    let mut all = first.to_string();
    *at += 1;
    while open(&all) > 0
        && let Some((_, line)) = lines.get(*at)
    {
        all = format!("{all} {line}");
        *at += 1;
    }
    all
}

/// The places in `s` outside quotes, each with its character.
fn bare(s: &str) -> impl Iterator<Item = (usize, char)> {
    let (mut quote, mut escaped, mut before) = (None, false, ' ');
    s.char_indices().filter(move |&(_, c)| {
        let last = std::mem::replace(&mut before, c);
        match quote {
            Some(_) if std::mem::take(&mut escaped) => false,
            Some('"') if c == '\\' => {
                escaped = true;
                false
            }
            Some(q) => {
                if c == q {
                    quote = None;
                }
                false
            }
            // a quote begins a value, and is a letter inside one
            None if (c == '"' || c == '\'') && matches!(last, ' ' | ':' | ',' | '{' | '[') => {
                quote = Some(c);
                false
            }
            None => true,
        }
    })
}

fn open(s: &str) -> i32 {
    bare(s).map(|(_, c)| i32::from(matches!(c, '{' | '[')) - i32::from(matches!(c, '}' | ']'))).sum()
}

/// "key: value" in two.
fn pair(line: &str) -> Option<(String, &str)> {
    let colon = bare(line).find(|&(i, c)| c == ':' && line[i + 1..].chars().next().is_none_or(|c| c == ' '))?.0;
    Some((text(&scalar(line[..colon].trim())), line[colon + 1..].trim()))
}

fn scalar(s: &str) -> Value {
    if s.starts_with('"') {
        // a double-quoted one is JSON's, but for a few escapes
        let end = s.char_indices().skip(1).scan(false, |escaped, (i, c)| Some((i, c == '"' && !*escaped, *escaped = c == '\\' && !*escaped))).find(|x| x.1).map_or(s.len(), |x| x.0 + 1);
        return serde_json::from_str(&s[..end]).unwrap_or_else(|_| json!(s.trim_matches('"')));
    }
    if let Some(inner) = s.strip_prefix('\'') {
        let inner = inner.replace("''", "\0");
        return json!(inner.split('\'').next().unwrap_or("").replace('\0', "'"));
    }
    // a comment ends a plain one
    let end = s.find(" #").unwrap_or(s.len());
    match s[..end].trim() {
        "" | "~" | "null" => Value::Null,
        plain => json!(plain),
    }
}

/// {a: b, c: [d, e]}
fn flow(s: &str) -> Option<Value> {
    let s = s.trim();
    let close = match s.chars().next()? {
        '{' => '}',
        '[' => ']',
        _ => return Some(scalar(s)),
    };
    let mut depth = 0;
    let (mut parts, mut from, mut end) = (Vec::new(), 1, None);
    for (i, c) in bare(s) {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && c == close {
            parts.push(&s[from..i]);
            end = Some(i);
            break;
        }
        if depth == 1 && c == ',' {
            parts.push(&s[from..i]);
            from = i + 1;
        }
    }
    end?;
    let parts = parts.into_iter().map(str::trim).filter(|p| !p.is_empty());
    if close == ']' {
        return parts.map(flow).collect::<Option<Vec<_>>>().map(Value::Array);
    }
    // JSON's "a":"b" has no space after the colon
    let map = parts.map(|p| {
        let (key, value) = pair(p).or_else(|| p.starts_with('"').then(|| bare(p).find(|x| x.1 == ':')).flatten().map(|(i, _)| (text(&scalar(p[..i].trim())), p[i + 1..].trim())))?;
        Some((key, if value.is_empty() { Value::Null } else { flow(value)? }))
    });
    map.collect::<Option<Map<_, _>>>().map(Value::Object)
}

fn unbase64(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('=');
    let engines = [base64::engine::general_purpose::STANDARD_NO_PAD, base64::engine::general_purpose::URL_SAFE_NO_PAD];
    engines.iter().find_map(|e| String::from_utf8(e.decode(s).ok()?).ok())
}

const SCHEMES: [&str; 3] = ["trojan://", "strojan://", "xtrojan://"];

fn is_link(s: &str) -> bool {
    SCHEMES.iter().any(|scheme| s.get(..scheme.len()).is_some_and(|start| start.eq_ignore_ascii_case(scheme)))
}

/// Share links, one a line, the whole text or a line of it maybe in base64; "a -> b" is a chain.
fn from_links(content: &str) -> Option<Taken> {
    let whole = unbase64(&content.split_whitespace().collect::<String>()).filter(|t| t.contains("://")).unwrap_or_else(|| content.into());
    let (mut rest, mut trojans, mut others) = (Vec::new(), Vec::new(), false);
    for line in whole.lines() {
        let decoded = if line.contains("://") { None } else { unbase64(line).filter(|t| t.contains("://") || t.starts_with('#')) };
        for line in decoded.as_deref().unwrap_or(line).lines() {
            let line = line.trim();
            let parts: Vec<String> = line
                .split(" -> ")
                .filter_map(|part| {
                    let Some(trojan) = is_link(part).then(|| from_link(part)) else { return Some(part.to_string()) };
                    // a panel's entry that only shows the usage, or a link that does not read: left out
                    let trojan = trojan?;
                    let name = trojan["tag"].as_str().unwrap_or("");
                    let place = format!("socks://{MARK}{}:x@127.0.0.1:1#{}", trojans.len(), percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC));
                    trojans.push(trojan);
                    Some(place)
                })
                .collect();
            others |= parts.len() > 1 || parts.first().is_some_and(|p| !p.is_empty() && !p.starts_with(['#', '/']) && !p.contains(MARK));
            rest.push(parts.join(" -> "));
        }
    }
    if others {
        return Some(Taken { rest: Some(rest.join("\n")), trojans });
    }
    for (i, t) in trojans.iter_mut().enumerate() {
        t["tag"] = json!(format!("{} § {i}", t["tag"].as_str().unwrap_or("")));
    }
    Some(Taken { rest: None, trojans })
}

fn unescape(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// trojan://password@server:port?params#name
fn from_link(link: &str) -> Option<Value> {
    let link = link.replace("&amp;", "&");
    let (link, name) = link.split_once('#').unwrap_or((&link, ""));
    let (link, query) = link.split_once('?').unwrap_or((link, ""));
    let (password, server) = link.split_once("://")?.1.rsplit_once('@')?;
    let server = server.trim_end_matches('/');
    let (host, port) = match server.rsplit_once(':').filter(|(_, port)| !port.contains(']')) {
        // a list of ports: the first
        Some((host, port)) => (host, port.split([',', '-']).next()?.parse().ok()?),
        None => (server, 443),
    };
    let mut params = Params::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = unescape(key).trim().to_lowercase().replace(['_', '-'], "");
        params.entry(key).or_insert_with(|| unescape(&value.replace('+', " ")));
    }
    if params.get("sni").is_some_and(|s| s == "fake_ip_for_sub_link") || host.is_empty() {
        return None;
    }
    // TLS unless the link says otherwise, as Xray and v2rayN
    if !params.contains_key("security") && params.get("tls").is_none_or(String::is_empty) {
        params.insert("security".into(), "tls".into());
    }
    let name = Some(unescape(name)).filter(|n| !n.is_empty()).unwrap_or_else(|| "trojan".into());
    Some(outbound(&name, host.trim_matches(['[', ']']), port, &unescape(password), &params))
}

/// The outbound, in sing-box's fields, of a link's parameters (ray2sing's, which read them before).
fn outbound(name: &str, server: &str, port: u16, password: &str, params: &Params) -> Value {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let mut out = json!({"type": "trojan", "tag": name, "server": server, "server_port": port, "password": password});
    if let Some(tls) = tls(params) {
        out["tls"] = tls;
    }
    if let Some(transport) = transport(params) {
        out["transport"] = transport;
    }
    let mut pieces = get("fragment").split(',').map(str::trim).skip_while(|p| *p == "tlshello");
    if let (Some(size), Some(sleep)) = (pieces.next().filter(|s| !s.is_empty()), pieces.next()) {
        out["tls_fragment"] = json!({"enabled": true, "size": size, "sleep": sleep});
    } else if !get("fgsize").is_empty() {
        out["tls_fragment"] = json!({"enabled": true, "size": get("fgsize"), "sleep": get("fgsleep")});
    }
    if !get("muxtype").is_empty() {
        out["multiplex"] = json!({"enabled": true, "protocol": get("muxtype")});
    }
    if !get("fm").is_empty() {
        out["finalmask"] = serde_json::from_str(get("fm")).unwrap_or_else(|_| json!(get("fm")));
    }
    out
}

fn tls(params: &Params) -> Option<Value> {
    let get = |k: &str| params.get(k).map_or("", |v| v.trim());
    let reality = get("security") == "reality" || get("tls") == "reality";
    if !reality && get("security") != "tls" && get("tls") != "tls" {
        return None;
    }
    let mut tls = json!({"enabled": true});
    // the first host of a transport's, when no name is given: the address may be a CDN's
    let host = get("host").split(',').next().unwrap_or("").trim();
    let host = host.rsplit_once(':').filter(|(h, p)| !h.contains(':') && p.parse::<u16>().is_ok()).map_or(host, |(h, _)| h);
    let name = if get("sni").is_empty() { host } else { get("sni") };
    if !name.is_empty() {
        tls["server_name"] = json!(name);
    }
    if [get("insecure"), get("allowinsecure")].iter().any(|v| matches!(*v, "1" | "true")) {
        tls["insecure"] = json!(true);
    }
    if !get("nosni").is_empty() {
        tls["disable_sni"] = json!(true);
    }
    if !get("fp").is_empty() {
        tls["utls"] = json!({"enabled": true, "fingerprint": get("fp")});
    }
    if reality {
        tls["reality"] = json!({"enabled": true, "public_key": get("pbk"), "short_id": get("sid")});
    }
    let pins: Vec<String> = get("pcs").split([',', '~']).map(|p| p.trim().replace(':', "")).filter(|p| !p.is_empty()).collect();
    if !pins.is_empty() {
        tls["certificate_sha256"] = json!(pins);
    }
    if params.contains_key("ech") {
        // Xray's echConfigList: the config, or "name+dns://server" to ask for it; a short value only turns it on
        let ech = get("ech");
        tls["ech"] = json!({"enabled": true});
        if let Some((name, _)) = ech.split_once("://") {
            if let Some((name, _)) = name.rsplit_once(['+', ' ']) {
                tls["ech"]["query_server_name"] = json!(name.trim());
            }
        } else if ech.len() > 5 {
            tls["ech"]["config"] = json!([ech.replace(' ', "+")]);
        }
    }
    Some(tls)
}

fn transport(params: &Params) -> Option<Value> {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let network = [get("net"), get("type")].into_iter().find(|n| !n.is_empty()).unwrap_or("tcp");
    let slashed = |path: &str| if path.is_empty() || path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let mut out = match network {
        // Xray's HTTP/1.1 header on raw TCP
        "tcp" | "raw" if get("headertype") == "http" => json!({"type": "http"}),
        "tcp" | "raw" => return None,
        "ws" => {
            // Xray writes the most early data in the path
            let path = slashed(get("path"));
            let (path, query) = path.split_once('?').unwrap_or((&path, ""));
            let early = query.split('&').find_map(|q| q.strip_prefix("ed=")?.parse::<u32>().ok());
            let query: Vec<&str> = query.split('&').filter(|q| !q.is_empty() && (early.is_none() || !q.starts_with("ed="))).collect();
            let mut ws = json!({"type": "ws", "path": if query.is_empty() { path.to_string() } else { format!("{path}?{}", query.join("&")) }});
            if let Some(early) = early {
                ws["max_early_data"] = json!(early);
                ws["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            if !get("host").is_empty() {
                ws["headers"] = json!({"Host": get("host")});
            }
            return Some(ws);
        }
        "grpc" => return Some(json!({"type": "grpc", "service_name": if get("path").is_empty() { get("servicename") } else { get("path") }})),
        other => json!({"type": other}),
    };
    for key in ["host", "path"] {
        if !get(key).is_empty() {
            out[key] = json!(if key == "path" { slashed(get(key)) } else { get(key).into() });
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(link: &str) -> Value {
        let taken = take(link).unwrap();
        assert_eq!((taken.rest.as_ref(), taken.trojans.len()), (None, 1), "no core for it");
        let parsed: Value = serde_json::from_str(&taken.back(None).unwrap()).unwrap();
        parsed["outbounds"][0].clone()
    }

    #[test]
    fn links() {
        // ray2sing's own test of it
        let o = one("trojan://your_password@aws.f1cflineb.com:443?host=aws.f1cflineb.com&path=%2Ff1rocket&security=tls&sni=aws.f1cflineb.com&type=ws#رایگان | TROJAN 🚩");
        assert_eq!(o, json!({"type": "trojan", "tag": "رایگان | TROJAN 🚩 § 0", "server": "aws.f1cflineb.com", "server_port": 443, "password": "your_password",
            "tls": {"enabled": true, "server_name": "aws.f1cflineb.com"}, "transport": {"type": "ws", "path": "/f1rocket", "headers": {"Host": "aws.f1cflineb.com"}}}));
        // a bare one is in TLS; its password may have anything in it, its server be IPv6
        let o = one("trojan://p%40ss:w@rd@[2001:db8::1]:8443");
        assert_eq!((&o["password"], &o["server"], &o["server_port"], &o["tls"], &o["tag"]), (&json!("p@ss:w@rd"), &json!("2001:db8::1"), &json!(8443), &json!({"enabled": true}), &json!("trojan § 0")));
        assert!(one("trojan://p@h.test:80?security=none").get("tls").is_none());
        // a CDN's address: the name is the host's; Xray's early data; an escaped link
        let o = one("trojan://p@104.16.1.1?type=ws&amp;host=cdn.test:443&amp;path=/a?x=1%26ed=2560&amp;allow_insecure=1&amp;fp=firefox#n");
        assert_eq!((&o["tls"]["server_name"], &o["tls"]["insecure"], &o["tls"]["utls"]["fingerprint"], &o["server_port"]), (&json!("cdn.test"), &json!(true), &json!("firefox"), &json!(443)));
        assert_eq!(o["transport"], json!({"type": "ws", "path": "/a?x=1", "max_early_data": 2560, "early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": "cdn.test:443"}}));
        assert_eq!(one("trojan://p@h?type=grpc&serviceName=svc")["transport"], json!({"type": "grpc", "service_name": "svc"}));
        assert_eq!(one("trojan://p@h?type=httpupgrade&path=u&host=c.test")["transport"], json!({"type": "httpupgrade", "host": "c.test", "path": "/u"}));
        let o = one("trojan://p@h?security=reality&pbk=K&sid=1b&sni=z.test&muxtype=h2mux&fragment=tlshello,10-20,5&ech=cover.test%2Budp://1.1.1.1");
        assert_eq!((&o["tls"]["reality"]["public_key"], &o["multiplex"]["protocol"], &o["tls_fragment"]["size"], &o["tls"]["ech"]["query_server_name"]), (&json!("K"), &json!("h2mux"), &json!("10-20"), &json!("cover.test")));
        assert_eq!(take("vless://u@h:1#a"), None);
        assert_eq!(take("trojan://p@h?sni=fake_ip_for_sub_link#used 3 GB"), None);
    }

    #[test]
    fn a_mixed_subscription_keeps_its_order() {
        let text = "#profile-title: x\nvless://u@h:1#a\ntrojan://p1@t1:443#same\nss://x#b -> trojan://p2@t2:443#same\n";
        for content in [text.to_string(), base64::engine::general_purpose::STANDARD.encode(text), text.lines().map(|l| base64::engine::general_purpose::STANDARD.encode(l) + "\n").collect()] {
            let taken = take(&content).unwrap();
            assert_eq!(taken.rest.as_deref(), Some("#profile-title: x\nvless://u@h:1#a\nsocks://jiyu_trojan_0:x@127.0.0.1:1#same\nss://x#b -> socks://jiyu_trojan_1:x@127.0.0.1:1#same"));
            // the core's parse of it
            let parsed = json!({"outbounds": [{"type": "vless", "tag": "a § 0"}, {"type": "socks", "tag": "same § 1", "username": "jiyu_trojan_0"},
                {"type": "socks", "tag": "same § 2", "username": "jiyu_trojan_1"}, {"type": "shadowsocks", "tag": "b § 3", "detour": "same § 2"}, {"type": "socks", "tag": "theirs", "username": "me"}]});
            let back: Value = serde_json::from_str(&taken.back(Some(&parsed.to_string())).unwrap()).unwrap();
            let all = back["outbounds"].as_array().unwrap();
            let seen: Vec<_> = all.iter().map(|o| (o["type"].as_str().unwrap(), o["tag"].as_str().unwrap(), o["server"].as_str().unwrap_or(""))).collect();
            assert_eq!(seen, [("vless", "a § 0", ""), ("trojan", "same § 1", "t1"), ("trojan", "same § 2", "t2"), ("shadowsocks", "b § 3", ""), ("socks", "theirs", "")]);
            assert_eq!(all[3]["detour"], "same § 2");
        }
    }

    #[test]
    fn sing_box_and_xray_json() {
        let trojan = json!({"type": "trojan", "tag": "t", "detour": "d", "server": "h", "server_port": 1, "password": "p"});
        let taken = take(&json!({"outbounds": [trojan, {"type": "direct", "tag": "d"}]}).to_string()).unwrap();
        let rest: Value = serde_json::from_str(taken.rest.as_ref().unwrap()).unwrap();
        assert_eq!(rest["outbounds"][0], json!({"type": "socks", "tag": "t", "detour": "d", "server": "127.0.0.1", "server_port": 1, "username": "jiyu_trojan_0"}));
        let rest = taken.rest.clone().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&taken.back(Some(&rest)).unwrap()).unwrap()["outbounds"][0], trojan);

        let stream = json!({"network": "ws", "security": "tls", "wsSettings": {"path": "/w", "headers": {"Host": "c.test"}}, "tlsSettings": {"serverName": "s.test", "allowInsecure": true}});
        let xray = json!([{"remarks": "r", "outbounds": [{"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "h", "port": 8443, "password": "p"}]}, "streamSettings": stream}, {"protocol": "freedom"}]}]);
        let taken = take(&xray.to_string()).unwrap();
        assert!(taken.rest.as_ref().unwrap().contains(r#""user":"jiyu_trojan_0""#) && !taken.rest.as_ref().unwrap().contains("trojan\""));
        assert_eq!(taken.trojans[0], json!({"type": "trojan", "tag": "proxy", "server": "h", "server_port": 8443, "password": "p",
            "tls": {"enabled": true, "server_name": "s.test", "insecure": true}, "transport": {"type": "ws", "path": "/w", "headers": {"Host": "c.test"}}}));
        let flat = json!({"outbounds": [{"protocol": "trojan", "settings": {"address": "h", "port": 1, "password": "p"}}]});
        let taken = take(&flat.to_string()).unwrap();
        assert!(taken.trojans[0].get("tls").is_none() && taken.trojans[0]["tag"] == "trojan", "Xray's is in TLS only when it says so");
    }

    #[test]
    fn clash_yaml() {
        let yaml = r#"port: 7890
proxies:   # the servers
  - {name: "a, b: {c}", type: trojan, server: h1, port: 443, password: 'it''s #1', udp: true, sni: s.test, skip-cert-verify: true, alpn: [h2, "http/1.1"]}
  - name: v
    type: vless
    server: trojan.test
  # a comment
  - name: "\U0001F1E9 de" # its flag
    type: trojan
    server: h2
    port: "8443"
    password: p#w
    network: ws
    ws-opts:
      path: /w
      max-early-data: 2048
      headers:
        Host: c.test
    alpn:
    - h2
    dialer-proxy: v
  - name: g
    type: trojan
    server: h3
    port: 1
    password: p
    grpc-opts: {grpc-service-name: svc,
      x: y}
proxy-groups:
  - {name: all, type: select, proxies: [v, g]}
"#;
        let taken = take(yaml).unwrap();
        let rest = taken.rest.as_ref().unwrap();
        assert_eq!(rest.matches("socks5").count(), 3);
        assert!(!rest.contains("type: trojan") && rest.contains("  - name: v\n    type: vless\n    server: trojan.test\n") && rest.ends_with("proxies: [v, g]}"), "{rest}");
        assert!(rest.contains(r#""dialer-proxy":"v""#));
        assert_eq!(taken.trojans[0], json!({"type": "trojan", "tag": "a, b: {c}", "server": "h1", "server_port": 443, "password": "it's #1", "tls": {"enabled": true, "server_name": "s.test", "insecure": true}}));
        let o = &taken.trojans[1];
        assert_eq!((&o["password"], &o["server_port"], &o["tls"]["server_name"]), (&json!("p#w"), &json!(8443), &json!("h2")));
        assert_eq!(o["transport"], json!({"type": "ws", "path": "/w", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": "c.test"}}));
        assert_eq!(taken.trojans[2]["transport"], json!({"type": "grpc", "service_name": "svc"}));
        // the same list as JSON, and one with none
        let taken = take(r#"{"proxies":[{"name":"j","type":"trojan","server":"h","port":443,"password":"p"}]}"#).unwrap();
        assert_eq!((taken.trojans[0]["server_port"].as_u64(), taken.rest.unwrap().contains("jiyu_trojan_0")), (Some(443), true));
        assert_eq!(take("proxies:\n  - {name: v, type: vless}\n"), None);
        assert_eq!(take("proxies: []"), None);
    }
}
