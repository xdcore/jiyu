//! Trojan's and VLESS's configs, read here: the Go core does not know them. Of what the user adds (share links,
//! base64 or not, a sing-box or Xray JSON, Clash's YAML) each of them is taken out and a placeholder, a SOCKS
//! proxy with a name of ours, put in its place; the core reads the rest, with its order, names and chains, and
//! they then take their places back.

use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

/// The placeholder's user: not base64, which the core would decode, and of what it takes in a decoded one
const MARK: &str = "jiyu_own_";

/// Whose configs are read here.
const OURS: [&str; 2] = ["trojan", "vless"];

fn ours(kind: &Value) -> Option<&'static str> {
    OURS.into_iter().find(|k| kind == k)
}

type Params = HashMap<String, String>;

/// Content with ours taken out.
#[derive(Debug, PartialEq)]
pub struct Taken {
    /// what the core is to read; None: they were all there was
    pub rest: Option<String>,
    own: Vec<Value>,
}

/// Takes ours out of `content`; None: there is none.
pub fn take(content: &str) -> Option<Taken> {
    let taken = match serde_json::from_str::<Value>(content) {
        Ok(json) => from_json(json),
        Err(_) => from_yaml(content).or_else(|| from_links(content)),
    }?;
    (!taken.own.is_empty()).then_some(taken)
}

impl Taken {
    /// The core's parse of the rest, ours back in their places.
    pub fn back(self, parsed: Option<&str>) -> Result<String, String> {
        let Some(parsed) = parsed else { return Ok(json!({"outbounds": self.own}).to_string()) };
        let mut parsed: Value = serde_json::from_str(parsed).map_err(|e| e.to_string())?;
        for place in parsed.get_mut("outbounds").and_then(Value::as_array_mut).into_iter().flatten() {
            let Some(i) = place["username"].as_str().and_then(|u| u.strip_prefix(MARK)?.parse::<usize>().ok()) else { continue };
            let Some(mut own) = self.own.get(i).cloned() else { continue };
            for key in ["tag", "detour"] {
                match place.get(key) {
                    Some(v) => own[key] = v.clone(),
                    None => _ = own.as_object_mut().and_then(|t| t.remove(key)),
                }
            }
            *place = own;
        }
        Ok(parsed.to_string())
    }
}

/// sing-box's JSON, Xray's, or Clash's as JSON.
fn from_json(mut json: Value) -> Option<Taken> {
    let mut own = Vec::new();
    if let Some(proxies) = json.get_mut("proxies").and_then(Value::as_array_mut) {
        for p in proxies.iter_mut() {
            let Some(kind) = ours(&p["type"]) else { continue };
            let (place, outbound) = clash_place(kind, p, own.len());
            *p = place;
            own.push(outbound);
        }
        return Some(Taken { rest: Some(json.to_string()), own });
    }
    // one outbound, a list of them, a config, or a list of configs
    let lists: Vec<&mut Value> = match &mut json {
        Value::Array(all) => all.iter_mut().flat_map(of_config).collect(),
        one => of_config(one),
    };
    for o in lists {
        let user = format!("{MARK}{}", own.len());
        if ours(&o["type"]).is_some() {
            let mut place = json!({"type": "socks", "server": "127.0.0.1", "server_port": 1, "username": user});
            for key in ["tag", "detour"] {
                if let Some(v) = o.get(key) {
                    place[key] = v.clone();
                }
            }
            own.push(std::mem::replace(o, place));
        } else if let Some(kind) = ours(&o["protocol"]) {
            let name = Some(text(&o["tag"])).filter(|t| !t.is_empty()).unwrap_or_else(|| kind.into());
            own.push(from_xray(kind, o, &name)?);
            *o = json!({"protocol": "socks", "tag": name, "settings": {"address": "127.0.0.1", "port": 1, "user": user, "pass": "x"}});
        }
    }
    Some(Taken { rest: Some(json.to_string()), own })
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

/// Xray's outbound (its settings flat, or in "servers" or "vnext"), as its share link would say it.
fn from_xray(kind: &str, o: &Value, name: &str) -> Option<Value> {
    let s = &o["settings"];
    let server = s["servers"].get(0).or_else(|| s["vnext"].get(0)).unwrap_or(s);
    let user = server["users"].get(0).unwrap_or(server);
    let mut params = of_stream(&o["streamSettings"]);
    for key in ["flow", "encryption"] {
        let value = text(&user[key]);
        if kind == "vless" && !value.is_empty() {
            params.insert(key.into(), value);
        }
    }
    let secret = text(&user[if kind == "vless" { "id" } else { "password" }]);
    Some(outbound(kind, name, &text(&server["address"]), text(&server["port"]).parse().ok()?, &secret, &params))
}

/// Xray's streamSettings as a share link's parameters.
fn of_stream(stream: &Value) -> Params {
    let network = Some(text(&stream["network"])).filter(|n| !n.is_empty()).unwrap_or_else(|| "tcp".into());
    let security = Some(text(&stream["security"])).filter(|s| !s.is_empty()).unwrap_or_else(|| "none".into());
    let (tls, reality) = (&stream["tlsSettings"], &stream["realitySettings"]);
    let network = match network.as_str() {
        "websocket" => "ws",
        "splithttp" => "xhttp",
        "raw" => "tcp",
        other => other,
    };
    let over = match network {
        "tcp" => ["rawSettings", "tcpSettings"],
        "xhttp" => ["xhttpSettings", "splithttpSettings"],
        "ws" => ["wsSettings", "wsSettings"],
        "httpupgrade" => ["httpupgradeSettings", "httpupgradeSettings"],
        _ => ["grpcSettings", "grpcSettings"],
    };
    let over = over.iter().find_map(|k| stream.get(*k)).unwrap_or(&Value::Null);
    // raw TCP's HTTP header has its own
    let asked = &over["header"]["request"];
    let first = |all: [String; 3]| all.into_iter().find(|v| !v.is_empty()).unwrap_or_default();
    let host = first([text(&over["host"]), header(&over["headers"], "host"), header(&asked["headers"], "host")]);
    let hidden = if security == "reality" { reality } else { tls };
    params([
        ("type", network.into()),
        ("path", first([text(&over["path"]), text(&asked["path"]), String::new()])),
        ("servicename", text(&over["serviceName"])),
        ("host", host),
        ("headertype", text(&over["header"]["type"])),
        ("sni", text(&hidden["serverName"])),
        ("fp", text(&hidden["fingerprint"])),
        ("alpn", text(&tls["alpn"])),
        ("insecure", text(&tls["allowInsecure"])),
        ("ech", text(&tls["echConfigList"])),
        ("pcs", text(&tls["pinnedPeerCertSha256"])),
        ("pbk", first([text(&reality["password"]), text(&reality["publicKey"]), String::new()])),
        ("sid", text(&reality["shortId"])),
        ("pqv", text(&reality["mldsa65Verify"])),
        ("mode", text(&over["mode"])),
        ("extra", if network == "xhttp" { over.to_string() } else { String::new() }),
        ("fm", if stream["finalmask"].is_object() { stream["finalmask"].to_string() } else { String::new() }),
        ("security", security),
    ])
}

fn params<const N: usize>(all: [(&str, String); N]) -> Params {
    all.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v)).collect()
}

/// Clash's proxy as its placeholder, and what it is.
fn clash_place(kind: &str, p: &Value, i: usize) -> (Value, Value) {
    let (ws, http, x) = (&p["ws-opts"], &p["http-opts"], &p["xhttp-opts"]);
    let first = |all: &[String]| all.iter().find(|v| !v.is_empty()).cloned().unwrap_or_default();
    let path = first(&[text(&ws["path"]), text(&x["path"]), text(&http["path"]), text(&p["h2-opts"]["path"])]);
    let service = text(&p["grpc-opts"]["grpc-service-name"]);
    let upgrade = text(&ws["v2ray-http-upgrade"]) == "true";
    let host = first(&[header(&ws["headers"], "host"), header(&p["ws-headers"], "host"), text(&x["host"]), header(&http["headers"], "host"), text(&p["h2-opts"]["host"])]);
    let early = text(&ws["max-early-data"]);
    let key = text(&p["reality-opts"]["public-key"]);
    let network = text(&p["network"]);
    let network = match network.as_str() {
        _ if upgrade => "httpupgrade",
        "ws" => "ws",
        _ if !service.is_empty() => "grpc",
        "" if !ws["path"].is_null() => "ws",
        "" | "http" => "tcp",
        "h2" => "http",
        other => other,
    };
    // Trojan is in TLS whether it says so or not
    let security = match (key.is_empty(), kind == "trojan" || text(&p["tls"]) == "true") {
        (false, _) => "reality",
        (true, true) => "tls",
        (true, false) => "none",
    };
    let name = ["servername", "sni"].iter().map(|k| text(&p[*k])).find(|n| !n.is_empty()).unwrap_or_default();
    let params = params([
        ("path", if early.is_empty() || early == "0" { path } else { format!("{path}{}ed={early}", if path.contains('?') { '&' } else { '?' }) }),
        ("eh", text(&ws["early-data-header-name"])),
        ("type", network.into()),
        ("headertype", if text(&p["network"]) == "http" { "http".into() } else { String::new() }),
        ("security", security.into()),
        ("servicename", service),
        ("host", host),
        ("sni", name),
        ("fp", text(&p["client-fingerprint"])),
        ("alpn", text(&p["alpn"])),
        ("insecure", text(&p["skip-cert-verify"])),
        ("nosni", if text(&p["disable-sni"]) == "true" { "1".into() } else { String::new() }),
        ("muxtype", if text(&p["smux"]["enabled"]) == "true" { "h2mux".into() } else { String::new() }),
        ("pbk", key),
        ("sid", text(&p["reality-opts"]["short-id"])),
        ("flow", text(&p["flow"])),
        ("encryption", text(&p["encryption"])),
        ("mode", text(&x["mode"])),
        ("extra", if x.is_object() { plain_names(x).to_string() } else { String::new() }),
    ]);
    let name = text(&p["name"]);
    let server = text(&p["server"]);
    let secret = text(&p[if kind == "vless" { "uuid" } else { "password" }]);
    let mut own = outbound(kind, &name, &server, text(&p["port"]).parse().unwrap_or(0), &secret, &params);
    // what Clash sends when no name is given is the server's, not the WebSocket's host
    if !params.contains_key("sni") && security != "none" {
        own["tls"]["server_name"] = json!(server);
    }
    let mut place = json!({"name": name, "type": "socks5", "server": "127.0.0.1", "port": 1, "username": format!("{MARK}{i}")});
    if !p["dialer-proxy"].is_null() {
        place["dialer-proxy"] = p["dialer-proxy"].clone();
    }
    (place, own)
}

/// Clash's names (x-padding-bytes) without their dashes, but a header's own.
fn plain_names(v: &Value) -> Value {
    let Some(map) = v.as_object() else { return v.clone() };
    let plain = |(k, v): (&String, &Value)| if k == "headers" { (k.clone(), v.clone()) } else { (k.replace('-', ""), plain_names(v)) };
    Value::Object(map.iter().map(plain).map(|(k, v)| (k.replace("reusesettings", "xmux"), v)).collect())
}

/// Clash's YAML: each of its list's items read by itself, ours taken out; the rest stays as it is.
fn from_yaml(content: &str) -> Option<Taken> {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.iter().position(|l| l.split('#').next().unwrap_or("").trim_end() == "proxies:")? + 1;
    let indent = |l: &str| l.len() - l.trim_start().len();
    let blank = |l: &str| l.trim().is_empty() || l.trim_start().starts_with('#');
    let dash = indent(lines[start..].iter().find(|l| !blank(l))?);
    let end = lines[start..].iter().position(|l| !blank(l) && (indent(l) < dash || indent(l) == dash && !l[dash..].starts_with('-'))).map_or(lines.len(), |n| start + n);
    let items: Vec<usize> = (start..end).filter(|&i| !blank(lines[i]) && indent(lines[i]) == dash).collect();
    let (mut rest, mut own) = (lines[..start].iter().map(|l| l.to_string()).collect::<Vec<_>>(), Vec::new());
    for (n, &at) in items.iter().enumerate() {
        let until = items.get(n + 1).copied().unwrap_or(end);
        // the item as a map of its own: its dash, a space
        let mut item: Vec<(usize, String)> = lines[at..until].iter().filter(|l| !blank(l)).map(|l| (indent(l), l.trim().to_string())).collect();
        let first = item[0].1[1..].to_string();
        item[0] = (dash + 1 + indent(&first), first.trim().to_string());
        match yaml(&item, &mut 0).and_then(|p| Some((ours(&p["type"])?, p))) {
            Some((kind, p)) => {
                let (place, outbound) = clash_place(kind, &p, own.len());
                own.push(outbound);
                // JSON is YAML too
                rest.push(format!("{}- {place}", " ".repeat(dash)));
            }
            None => rest.extend(lines[at..until].iter().map(|l| l.to_string())),
        }
    }
    rest.extend(lines[end..].iter().map(|l| l.to_string()));
    Some(Taken { rest: Some(rest.join("\n")), own })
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

/// Whose link it is: the core's parser had each scheme also for its own (s) and Xray's engine (x).
fn link_of(s: &str) -> Option<&'static str> {
    let scheme = s.split_once("://")?.0.to_ascii_lowercase();
    ours(&json!(scheme.strip_prefix(['s', 'x']).unwrap_or(&scheme)))
}

/// Share links, one a line, the whole text or a line of it maybe in base64; "a -> b" is a chain.
fn from_links(content: &str) -> Option<Taken> {
    let whole = unbase64(&content.split_whitespace().collect::<String>()).filter(|t| t.contains("://")).unwrap_or_else(|| content.into());
    let (mut rest, mut own, mut others) = (Vec::new(), Vec::new(), false);
    for line in whole.lines() {
        let decoded = if line.contains("://") { None } else { unbase64(line).filter(|t| t.contains("://") || t.starts_with('#')) };
        for line in decoded.as_deref().unwrap_or(line).lines() {
            let line = line.trim();
            let parts: Vec<String> = line
                .split(" -> ")
                .filter_map(|part| {
                    let Some(kind) = link_of(part) else { return Some(part.to_string()) };
                    // a panel's entry that only shows the usage, or a link that does not read: left out
                    let outbound = from_link(kind, part)?;
                    let name = outbound["tag"].as_str().unwrap_or("");
                    let place = format!("socks://{MARK}{}:x@127.0.0.1:1#{}", own.len(), percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC));
                    own.push(outbound);
                    Some(place)
                })
                .collect();
            others |= parts.len() > 1 || parts.first().is_some_and(|p| !p.is_empty() && !p.starts_with(['#', '/']) && !p.contains(MARK));
            rest.push(parts.join(" -> "));
        }
    }
    if others {
        return Some(Taken { rest: Some(rest.join("\n")), own });
    }
    for (i, t) in own.iter_mut().enumerate() {
        t["tag"] = json!(format!("{} § {i}", t["tag"].as_str().unwrap_or("")));
    }
    Some(Taken { rest: None, own })
}

fn unescape(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// trojan://password@server:port?params#name, vless://id@...
fn from_link(kind: &str, link: &str) -> Option<Value> {
    let link = link.replace("&amp;", "&");
    let (link, name) = link.split_once('#').unwrap_or((&link, ""));
    let (link, query) = link.split_once('?').unwrap_or((link, ""));
    let (secret, server) = link.split_once("://")?.1.rsplit_once('@')?;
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
    // Trojan is in TLS unless the link says otherwise, as Xray and v2rayN
    if kind == "trojan" && !params.contains_key("security") && params.get("tls").is_none_or(String::is_empty) {
        params.insert("security".into(), "tls".into());
    }
    let name = Some(unescape(name)).filter(|n| !n.is_empty()).unwrap_or_else(|| kind.into());
    Some(outbound(kind, &name, host.trim_matches(['[', ']']), port, &unescape(secret), &params))
}

/// The outbound, in sing-box's fields, of a link's parameters (ray2sing's, which read them before).
fn outbound(kind: &str, name: &str, server: &str, port: u16, secret: &str, params: &Params) -> Value {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let mut out = json!({"type": kind, "tag": name, "server": server, "server_port": port});
    if kind == "vless" {
        out["uuid"] = json!(secret);
        for key in ["flow", "encryption"] {
            if !matches!(get(key), "" | "none") {
                out[key] = json!(get(key));
            }
        }
    } else {
        out["password"] = json!(secret);
    }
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
        let mask = serde_json::from_str(get("fm")).unwrap_or_else(|_| json!(get("fm")));
        match fragment_of(&mask).filter(|_| out.get("tls_fragment").is_none()) {
            Some(fragment) => out["tls_fragment"] = fragment,
            None => out["finalmask"] = mask,
        }
    }
    out
}

/// Xray's finalmask that is the ClientHello's fragment, and nothing else: the links' usual one.
fn fragment_of(mask: &Value) -> Option<Value> {
    let ([one], true) = (mask["tcp"].as_array()?.as_slice(), mask.as_object()?.len() == 1) else { return None };
    let s = &one["settings"];
    (one["type"] == "fragment" && s["packets"] == "tlshello").then(|| json!({"enabled": true, "size": text(&s["length"]), "sleep": text(&s["delay"])}))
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
        if !get("pqv").is_empty() {
            tls["reality"]["mldsa65_verify"] = json!(get("pqv"));
        }
    }
    // it says which HTTP XHTTP speaks; the other transports have their own
    let alpn: Vec<&str> = get("alpn").split(',').map(str::trim).filter(|a| !a.is_empty()).collect();
    if matches!(network(params), "xhttp" | "splithttp") && !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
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

fn network(params: &Params) -> &str {
    ["net", "type"].iter().filter_map(|k| params.get(*k)).map(String::as_str).find(|n| !n.is_empty()).unwrap_or("tcp")
}

fn transport(params: &Params) -> Option<Value> {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let slashed = |path: &str| if path.is_empty() || path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let mut out = match network(params) {
        // Xray's HTTP/1.1 header on raw TCP, in TLS too; "http" without a version is HTTP/2 there
        "tcp" | "raw" if get("headertype") == "http" => json!({"type": "http", "version": 1}),
        "h2" | "http" => json!({"type": "http"}),
        "xhttp" | "splithttp" => return Some(xhttp(params)),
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
                ws["early_data_header_name"] = json!(if get("eh").is_empty() { "Sec-WebSocket-Protocol" } else { get("eh") });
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
            out[key] = match (key, network(params)) {
                ("path", _) => json!(slashed(get(key))),
                // any of them
                (_, "tcp" | "raw" | "http" | "h2") => json!(get(key).split(',').map(str::trim).collect::<Vec<_>>()),
                _ => json!(get(key)),
            };
        }
    }
    Some(out)
}

/// XHTTP's, with what Xray's "extra" says, in its own names.
fn xhttp(params: &Params) -> Value {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let mut all = serde_json::from_str::<Map<String, Value>>(get("extra")).unwrap_or_default();
    // an Xray JSON's "extra" is all there is, but for these three
    if let Some(Value::Object(extra)) = all.remove("extra") {
        all.retain(|k, _| ["host", "path", "mode"].contains(&k.as_str()));
        all.extend(extra.into_iter().filter(|(k, _)| !["host", "path", "mode"].contains(&k.as_str())));
    }
    for key in ["host", "path", "mode"] {
        if !get(key).is_empty() {
            all.insert(key.into(), json!(get(key)));
        }
    }
    let download = ["downloadSettings", "downloadsettings", "download_settings"].iter().find_map(|k| all.remove(*k)).filter(Value::is_object);
    if let Some(d) = download {
        let mut params = of_stream(&d);
        // the same path, when it says none
        params.entry("path".into()).or_insert_with(|| get("path").into());
        params.insert("type".into(), "xhttp".into());
        let mut way = json!({"server": text(&d["address"]), "server_port": text(&d["port"]).parse::<u16>().unwrap_or(443), "transport": xhttp(&params)});
        if let Some(tls) = tls(&params) {
            way["tls"] = tls;
        }
        all.insert("download".into(), way);
    }
    all.insert("type".into(), json!("xhttp"));
    Value::Object(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(link: &str) -> Value {
        let taken = take(link).unwrap();
        assert_eq!((taken.rest.as_ref(), taken.own.len()), (None, 1), "no core for it");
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
        assert_eq!(take("vmess://u@h:1#a"), None);
        assert_eq!(take("trojan://p@h?sni=fake_ip_for_sub_link#used 3 GB"), None);
    }

    /// A file of share links ($LINKS) as the engine's config, into $CONFIG: for the service's `live` test.
    #[test]
    #[ignore]
    fn links_for_the_engine() {
        let (links, config) = (std::env::var("LINKS").unwrap(), std::env::var("CONFIG").unwrap());
        let taken = take(&std::fs::read_to_string(links).unwrap()).unwrap();
        assert_eq!(taken.rest, None, "all ours");
        std::fs::write(config, taken.back(None).unwrap()).unwrap();
    }

    #[test]
    fn vless_links() {
        let o = one("vless://b831381d-6324-4d53-ad4f-8cda48b30811@h.test:5000?encryption=none&security=reality&type=tcp&headerType=none&sni=s.test&fp=edge&pbk=K-_&sid=0a&spx=%2F&flow=xtls-rprx-vision&pqv=Q#x");
        assert_eq!(o, json!({"type": "vless", "tag": "x § 0", "server": "h.test", "server_port": 5000, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision",
            "tls": {"enabled": true, "server_name": "s.test", "utls": {"enabled": true, "fingerprint": "edge"}, "reality": {"enabled": true, "public_key": "K-_", "short_id": "0a", "mldsa65_verify": "Q"}}}));
        // the encryption, with no TLS; XHTTP's extra
        let o = one("vless://u@1.2.3.4:443?encryption=mlkem768x25519plus.native.0rtt.AA&type=xhttp&security=none&host=h&path=%2Fp&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D");
        assert_eq!((&o["encryption"], &o["tls"], &o["tag"]), (&json!("mlkem768x25519plus.native.0rtt.AA"), &Value::Null, &json!("vless § 0")));
        assert_eq!(o["transport"], json!({"type": "xhttp", "mode": "stream-up", "host": "h", "path": "/p", "xPaddingBytes": "100-1000"}));
        let extra = r#"{"downloadSettings":{"address":"d.test","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"e.test","alpn":["h3"]},"xhttpSettings":{"path":"/p","xmux":{"maxConcurrency":1}}}}"#;
        let o = one(&format!("vless://u@h:443?type=xhttp&security=tls&alpn=h2,http/1.1&path=/p&extra={}", percent_encoding::utf8_percent_encode(extra, percent_encoding::NON_ALPHANUMERIC)));
        assert_eq!(o["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(o["transport"]["download"], json!({"server": "d.test", "server_port": 8443, "tls": {"enabled": true, "server_name": "e.test", "alpn": ["h3"]}, "transport": {"type": "xhttp", "path": "/p", "xmux": {"maxConcurrency": 1}}}));
        assert!(o["transport"].get("downloadSettings").is_none());
        // raw TCP with a web server's header; early data as Xray says it and under another name
        let o = one("vless://u@h:80?type=tcp&headerType=http&host=a.test,b.test&path=/&security=none");
        assert_eq!(o["transport"], json!({"type": "http", "version": 1, "host": ["a.test", "b.test"], "path": "/"}));
        let o = one("vless://u@h:443?type=ws&path=/w?ed%3D2048&security=tls&eh=X-E&alpn=h2");
        assert_eq!((&o["transport"]["max_early_data"], &o["transport"]["early_data_header_name"], &o["transport"]["path"], &o["tls"].get("alpn")), (&json!(2048), &json!("X-E"), &json!("/w"), &None));
        // Xray's finalmask when it is the TLS tricks' own fragment, and when it is not
        let o = one(r#"vless://u@h:443?security=tls&fm={"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"5"}}]}"#);
        assert_eq!((&o["tls_fragment"], o.get("finalmask")), (&json!({"enabled": true, "size": "10-20", "sleep": "5"}), None));
        assert!(one(r#"vless://u@h:443?security=tls&fm={"udp":[{"type":"noise"}]}"#).get("finalmask").is_some());
        assert!(one("xvless://u@h:443").get("tls").is_none(), "VLESS says when it is in TLS");
    }

    #[test]
    fn vless_in_xrays_json_and_clashs() {
        let xray = json!({"outbounds": [{"protocol": "vless", "tag": "p", "settings": {"vnext": [{"address": "h", "port": 443, "users": [{"id": "u", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"serverName": "s", "publicKey": "K", "shortId": "0a"}}}]});
        let o = &take(&xray.to_string()).unwrap().own[0];
        assert_eq!((&o["uuid"], &o["flow"], &o["tls"]["reality"]["public_key"], o.get("encryption"), o.get("transport")), (&json!("u"), &json!("xtls-rprx-vision"), &json!("K"), None, None));
        let xhttp = json!({"outbounds": [{"protocol": "vless", "settings": {"address": "h", "port": 1, "id": "u", "encryption": "mlkem768x25519plus.native.1rtt.AA"},
            "streamSettings": {"network": "splithttp", "splithttpSettings": {"path": "/x", "host": "c", "mode": "packet-up", "noSSEHeader": true, "extra": {"xmux": {"maxConnections": 2}}}}}]});
        let o = &take(&xhttp.to_string()).unwrap().own[0];
        assert_eq!((&o["encryption"], &o["transport"]), (&json!("mlkem768x25519plus.native.1rtt.AA"), &json!({"type": "xhttp", "host": "c", "path": "/x", "mode": "packet-up", "xmux": {"maxConnections": 2}})));
        let header = json!({"outbounds": [{"protocol": "vless", "settings": {"address": "h", "port": 80, "id": "u"}, "streamSettings": {"tcpSettings": {"header": {"type": "http", "request": {"path": ["/a"], "headers": {"Host": ["x.test", "y.test"]}}}}}}]});
        assert_eq!(take(&header.to_string()).unwrap().own[0]["transport"], json!({"type": "http", "version": 1, "host": ["x.test", "y.test"], "path": "/a"}));
        let yaml = "proxies:\n  - {name: a, type: vless, server: h, port: 443, uuid: u, tls: true, servername: s, flow: xtls-rprx-vision, reality-opts: {public-key: K, short-id: 0a}}\n  - {name: b, type: vless, server: h2, port: 80, uuid: u, network: ws, ws-opts: {path: /w, max-early-data: 2048, early-data-header-name: X-E}}\n  - name: c\n    type: vless\n    server: h3\n    port: 443\n    uuid: u\n    tls: true\n    encryption: mlkem768x25519plus.native.0rtt.AA\n    network: xhttp\n    alpn: [h2]\n    xhttp-opts:\n      path: /x\n      mode: stream-one\n      x-padding-bytes: 100-200\n      headers:\n        X-A: b\n";
        let own = take(yaml).unwrap().own;
        assert_eq!((&own[0]["tls"]["server_name"], &own[0]["tls"]["reality"]["short_id"]), (&json!("s"), &json!("0a")));
        assert_eq!((own[1].get("tls"), &own[1]["transport"]["early_data_header_name"]), (None, &json!("X-E")));
        assert_eq!((&own[2]["tls"], &own[2]["transport"]), (&json!({"enabled": true, "server_name": "h3", "alpn": ["h2"]}), &json!({"type": "xhttp", "path": "/x", "mode": "stream-one", "xpaddingbytes": "100-200", "headers": {"X-A": "b"}})));
    }

    #[test]
    fn a_mixed_subscription_keeps_its_order() {
        let text = "#profile-title: x\nhy2://u@h:1#a\ntrojan://p1@t1:443#same\nss://x#b -> trojan://p2@t2:443#same\n";
        for content in [text.to_string(), base64::engine::general_purpose::STANDARD.encode(text), text.lines().map(|l| base64::engine::general_purpose::STANDARD.encode(l) + "\n").collect()] {
            let taken = take(&content).unwrap();
            assert_eq!(taken.rest.as_deref(), Some("#profile-title: x\nhy2://u@h:1#a\nsocks://jiyu_own_0:x@127.0.0.1:1#same\nss://x#b -> socks://jiyu_own_1:x@127.0.0.1:1#same"));
            // the core's parse of it
            let parsed = json!({"outbounds": [{"type": "hysteria2", "tag": "a § 0"}, {"type": "socks", "tag": "same § 1", "username": "jiyu_own_0"},
                {"type": "socks", "tag": "same § 2", "username": "jiyu_own_1"}, {"type": "shadowsocks", "tag": "b § 3", "detour": "same § 2"}, {"type": "socks", "tag": "theirs", "username": "me"}]});
            let back: Value = serde_json::from_str(&taken.back(Some(&parsed.to_string())).unwrap()).unwrap();
            let all = back["outbounds"].as_array().unwrap();
            let seen: Vec<_> = all.iter().map(|o| (o["type"].as_str().unwrap(), o["tag"].as_str().unwrap(), o["server"].as_str().unwrap_or(""))).collect();
            assert_eq!(seen, [("hysteria2", "a § 0", ""), ("trojan", "same § 1", "t1"), ("trojan", "same § 2", "t2"), ("shadowsocks", "b § 3", ""), ("socks", "theirs", "")]);
            assert_eq!(all[3]["detour"], "same § 2");
        }
    }

    #[test]
    fn sing_box_and_xray_json() {
        let trojan = json!({"type": "trojan", "tag": "t", "detour": "d", "server": "h", "server_port": 1, "password": "p"});
        let taken = take(&json!({"outbounds": [trojan, {"type": "direct", "tag": "d"}]}).to_string()).unwrap();
        let rest: Value = serde_json::from_str(taken.rest.as_ref().unwrap()).unwrap();
        assert_eq!(rest["outbounds"][0], json!({"type": "socks", "tag": "t", "detour": "d", "server": "127.0.0.1", "server_port": 1, "username": "jiyu_own_0"}));
        let rest = taken.rest.clone().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&taken.back(Some(&rest)).unwrap()).unwrap()["outbounds"][0], trojan);

        let stream = json!({"network": "ws", "security": "tls", "wsSettings": {"path": "/w", "headers": {"Host": "c.test"}}, "tlsSettings": {"serverName": "s.test", "allowInsecure": true}});
        let xray = json!([{"remarks": "r", "outbounds": [{"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "h", "port": 8443, "password": "p"}]}, "streamSettings": stream}, {"protocol": "freedom"}]}]);
        let taken = take(&xray.to_string()).unwrap();
        assert!(taken.rest.as_ref().unwrap().contains(r#""user":"jiyu_own_0""#) && !taken.rest.as_ref().unwrap().contains("trojan\""));
        assert_eq!(taken.own[0], json!({"type": "trojan", "tag": "proxy", "server": "h", "server_port": 8443, "password": "p",
            "tls": {"enabled": true, "server_name": "s.test", "insecure": true}, "transport": {"type": "ws", "path": "/w", "headers": {"Host": "c.test"}}}));
        let flat = json!({"outbounds": [{"protocol": "trojan", "settings": {"address": "h", "port": 1, "password": "p"}}]});
        let taken = take(&flat.to_string()).unwrap();
        assert!(taken.own[0].get("tls").is_none() && taken.own[0]["tag"] == "trojan", "Xray's is in TLS only when it says so");
    }

    #[test]
    fn clash_yaml() {
        let yaml = r#"port: 7890
proxies:   # the servers
  - {name: "a, b: {c}", type: trojan, server: h1, port: 443, password: 'it''s #1', udp: true, sni: s.test, skip-cert-verify: true, alpn: [h2, "http/1.1"]}
  - name: v
    type: ss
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
        assert!(!rest.contains("type: trojan") && rest.contains("  - name: v\n    type: ss\n    server: trojan.test\n") && rest.ends_with("proxies: [v, g]}"), "{rest}");
        assert!(rest.contains(r#""dialer-proxy":"v""#));
        assert_eq!(taken.own[0], json!({"type": "trojan", "tag": "a, b: {c}", "server": "h1", "server_port": 443, "password": "it's #1", "tls": {"enabled": true, "server_name": "s.test", "insecure": true}}));
        let o = &taken.own[1];
        assert_eq!((&o["password"], &o["server_port"], &o["tls"]["server_name"]), (&json!("p#w"), &json!(8443), &json!("h2")));
        assert_eq!(o["transport"], json!({"type": "ws", "path": "/w", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": "c.test"}}));
        assert_eq!(taken.own[2]["transport"], json!({"type": "grpc", "service_name": "svc"}));
        // the same list as JSON, and one with none
        let taken = take(r#"{"proxies":[{"name":"j","type":"trojan","server":"h","port":443,"password":"p"}]}"#).unwrap();
        assert_eq!((taken.own[0]["server_port"].as_u64(), taken.rest.unwrap().contains("jiyu_own_0")), (Some(443), true));
        assert_eq!(take("proxies:\n  - {name: v, type: ss}\n"), None);
        assert_eq!(take("proxies: []"), None);
    }
}
