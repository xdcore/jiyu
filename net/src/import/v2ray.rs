use super::link::Link;
use super::unbase64;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub(super) type Params = HashMap<String, String>;

pub(super) fn from_link(kind: &str, link: &Link) -> Value {
    let mut params = link.params.clone();
    if kind == "trojan" && !params.contains_key("security") && params.get("tls").is_none_or(String::is_empty) {
        params.insert("security".into(), "tls".into());
    }
    let mut result = outbound(kind, link.tag(kind), &link.host, link.port, &link.userinfo, &params);
    if kind == "vmess" {
        vmess_fields(&mut result, link.get(&["scy", "cipher", "encryption"]), link.get(&["aid"]), link.get(&["packetencoding"]));
    }
    result
}

pub(super) fn vmess_base64(payload: &str) -> Option<Value> {
    let decoded: Value = serde_json::from_str(&unbase64(payload)?).ok()?;
    let fields = decoded.as_object()?;
    let mut params: Params = fields.iter().map(|(key, value)| (super::normalized(key), text(value))).collect();
    if let Some(network) = params.remove("net") {
        if let Some(header) = params.insert("type".into(), network) {
            params.insert("headertype".into(), header);
        }
    }
    if params.get("type").is_some_and(|network| network == "grpc") {
        if let Some(path) = params.remove("path") {
            params.entry("servicename".into()).or_insert(path);
        }
    }
    // XHTTP has no header, and its mode there
    if params.get("type").is_some_and(|network| matches!(network.as_str(), "xhttp" | "splithttp"))
        && let Some(mode) = params.remove("headertype").filter(|m| matches!(m.as_str(), "auto" | "packet-up" | "stream-up" | "stream-one"))
    {
        params.entry("mode".into()).or_insert(mode);
    }
    let name = decoded["ps"].as_str().filter(|s| !s.is_empty()).unwrap_or("vmess");
    let mut result = outbound("vmess", name, decoded["add"].as_str()?, text(&decoded["port"]).parse().unwrap_or(443), decoded["id"].as_str()?, &params);
    vmess_fields(&mut result, &text(&decoded["scy"]), &text(&decoded["aid"]), &text(&decoded["packetEncoding"]));
    Some(result)
}

fn vmess_fields(out: &mut Value, cipher: &str, aid: &str, encoding: &str) {
    out["security"] = json!(if cipher.is_empty() { "auto" } else { cipher });
    out["alter_id"] = json!(aid.parse::<u32>().unwrap_or_default());
    out["packet_encoding"] = json!(if encoding.is_empty() { "xudp" } else { encoding });
    out["authenticated_length"] = json!(true);
}

/// A value as text: YAML's and JSON's numbers and booleans alike.
pub(super) fn text(v: &Value) -> String {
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
pub(super) fn from_xray(kind: &str, o: &Value, name: &str) -> Option<Value> {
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
    let secret = text(&user[if kind == "trojan" { "password" } else { "id" }]);
    let mut result = outbound(kind, name, &text(&server["address"]), text(&server["port"]).parse().ok()?, &secret, &params);
    if kind == "vmess" {
        vmess_fields(&mut result, &text(&user["security"]), &text(&user["alterId"]), "");
    }
    Some(result)
}

/// Xray's streamSettings as a share link's parameters.
pub(super) fn of_stream(stream: &Value) -> Params {
    let network = Some(text(&stream["network"])).filter(|n| !n.is_empty()).unwrap_or_else(|| "tcp".into());
    let security = Some(text(&stream["security"])).filter(|s| !s.is_empty()).unwrap_or_else(|| "none".into());
    let (tls, reality) = (&stream["tlsSettings"], &stream["realitySettings"]);
    let network = match network.as_str() {
        "websocket" => "ws",
        "splithttp" => "xhttp",
        "raw" => "tcp",
        "mkcp" => "kcp",
        other => other,
    };
    let over = match network {
        "tcp" => ["rawSettings", "tcpSettings"],
        "xhttp" => ["xhttpSettings", "splithttpSettings"],
        "ws" => ["wsSettings", "wsSettings"],
        "httpupgrade" => ["httpupgradeSettings", "httpupgradeSettings"],
        "kcp" => ["kcpSettings", "mkcpSettings"],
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
        ("ciphersuites", text(&tls["cipherSuites"])),
        ("insecure", text(&tls["allowInsecure"])),
        ("ech", text(&tls["echConfigList"])),
        ("pcs", text(&tls["pinnedPeerCertSha256"])),
        ("pbk", first([text(&reality["password"]), text(&reality["publicKey"]), String::new()])),
        ("sid", text(&reality["shortId"])),
        ("pqv", text(&reality["mldsa65Verify"])),
        ("seed", text(&over["seed"])),
        ("mode", text(&over["mode"])),
        ("extra", if matches!(network, "xhttp" | "kcp") { over.to_string() } else { String::new() }),
        ("fm", if stream["finalmask"].is_object() { stream["finalmask"].to_string() } else { String::new() }),
        ("security", security),
    ])
}

fn params<const N: usize>(all: [(&str, String); N]) -> Params {
    all.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v)).collect()
}

/// A Clash VMess, VLESS or Trojan proxy.
pub(super) fn from_clash(kind: &str, p: &Value) -> Option<Value> {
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
        ("pbk", key),
        ("sid", text(&p["reality-opts"]["short-id"])),
        ("flow", text(&p["flow"])),
        ("encryption", text(&p["encryption"])),
        ("mode", text(&x["mode"])),
        ("extra", if x.is_object() { plain_names(x).to_string() } else { String::new() }),
    ]);
    let name = text(&p["name"]);
    let server = text(&p["server"]);
    let secret = text(&p[if kind == "trojan" { "password" } else { "uuid" }]);
    let mut own = outbound(kind, &name, &server, text(&p["port"]).parse().ok()?, &secret, &params);
    // what Clash sends when no name is given is the server's, not the WebSocket's host
    if !params.contains_key("sni") && security != "none" {
        own["tls"]["server_name"] = json!(server);
    }
    if kind == "vmess" {
        vmess_fields(&mut own, &text(&p["cipher"]), &text(&p["alterId"]), &text(&p["packet-encoding"]));
    }
    Some(own)
}

/// Clash's names (x-padding-bytes) without their dashes, but a header's own.
fn plain_names(v: &Value) -> Value {
    let Some(map) = v.as_object() else { return v.clone() };
    let plain = |(k, v): (&String, &Value)| if k == "headers" { (k.clone(), v.clone()) } else { (k.replace('-', ""), plain_names(v)) };
    Value::Object(map.iter().map(plain).map(|(k, v)| (k.replace("reusesettings", "xmux"), v)).collect())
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
    } else if kind == "vmess" {
        out["uuid"] = json!(secret);
    } else {
        out["password"] = json!(secret);
    }
    if let Some(mut tls) = tls(params) {
        if kind == "vmess" {
            let suites = get("ciphersuites").split([':', ',']).map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>();
            if !suites.is_empty() { tls["cipher_suites"] = json!(suites); }
        }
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
    if out["tls_fragment"].is_null() && super::link::enabled(get("tfo")) {
        out["tcp_fast_open"] = json!(true);
    }
    if !get("fm").is_empty() && out["transport"]["masks"].is_null() {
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

pub(super) fn tls(params: &Params) -> Option<Value> {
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
        "kcp" | "mkcp" => return Some(kcp(params)),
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

/// mKCP's: what hides its packets is Xray's finalmask since 26, a header and a seed before; with none of them it is the
/// checksum of old, which has no name. A finalmask of anything else is left as it is.
fn kcp(params: &Params) -> Value {
    let get = |k: &str| params.get(k).map_or("", String::as_str);
    let mut out = json!({"type": "kcp"});
    let own: Value = serde_json::from_str(get("extra")).unwrap_or_default();
    for (key, name) in [("mtu", "mtu"), ("tti", "tti"), ("uplinkCapacity", "uplink_capacity"), ("downlinkCapacity", "downlink_capacity"), ("cwndMultiplier", "cwnd_multiplier"), ("maxSendingWindow", "max_sending_window")] {
        if let Ok(n) = text(&own[key]).parse::<u32>().or_else(|_| get(&key.to_ascii_lowercase()).parse()) {
            out[name] = json!(n);
        }
    }
    if let Ok(mask) = serde_json::from_str::<Value>(get("fm")) {
        let masks = mask["udp"].as_array().into_iter().flatten();
        let masks: Option<Vec<Value>> = masks.map(|m| (m["type"] == "mkcp-legacy").then(|| json!({"header": m["settings"]["header"], "value": m["settings"]["value"]}))).collect();
        if let Some(masks) = masks.filter(|_| mask["tcp"].as_array().is_none_or(Vec::is_empty)) {
            out["masks"] = json!(masks);
        }
        return out;
    }
    // v2rayN's links have the seed as their path
    let seed = if get("seed").is_empty() { get("path") } else { get("seed") };
    let hidden = json!({"header": "", "value": seed});
    out["masks"] = match get("headertype") {
        "" | "none" => json!([hidden]),
        // as Xray lists them: the outermost last
        header => json!([hidden, {"header": header, "value": if header == "dns" { get("host") } else { "" }}]),
    };
    out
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
    use super::super::parse;

    fn one(link: &str) -> Value {
        super::super::parse(link).unwrap()["outbounds"][0].clone()
    }

    #[test]
    fn mkcp_and_what_hides_it() {
        let of = |more: &str| one(&format!("vless://b831381d-6324-4d53-ad4f-8cda48b30811@h.test:443?type=kcp{more}"));
        assert_eq!(of("")["transport"], json!({"type": "kcp", "masks": [{"header": "", "value": ""}]}));
        assert_eq!(of("&headerType=wechat-video&seed=s%20s&mtu=1200")["transport"], json!({"type": "kcp", "mtu": 1200, "masks": [{"header": "", "value": "s s"}, {"header": "wechat-video", "value": ""}]}));
        let new = of(r#"&fm={"udp":[{"type":"mkcp-legacy","settings":{"header":"srtp"}},{"type":"mkcp-legacy","settings":{"value":"s"}}]}"#);
        assert_eq!((&new["transport"]["masks"], new.get("finalmask")), (&json!([{"header": "srtp", "value": null}, {"header": null, "value": "s"}]), None));
        assert!(of(r#"&fm={"udp":[{"type":"noise"}]}"#).get("finalmask").is_some(), "not mKCP's own");
        assert_eq!(of(r#"&fm={"udp":[]}"#)["transport"]["masks"], json!([]));
        let xray = json!({"protocol": "vmess", "settings": {"vnext": [{"address": "h.test", "port": 1, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 64}]}]},
            "streamSettings": {"network": "mkcp", "kcpSettings": {"seed": "s", "header": {"type": "utp"}, "uplinkCapacity": 50}}});
        let o = one(&xray.to_string());
        assert_eq!((&o["alter_id"], &o["transport"]), (&json!(64), &json!({"type": "kcp", "uplink_capacity": 50, "masks": [{"header": "", "value": "s"}, {"header": "utp", "value": ""}]})));
        for o in [of(""), of("&headerType=dtls"), new, o] {
            crate::proxy::outbound(&o, &Value::Null).unwrap();
        }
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
        let o = one("trojan://p@h?security=reality&pbk=K&sid=1b&sni=z.test&fragment=tlshello,10-20,5&ech=cover.test%2Budp://1.1.1.1");
        assert_eq!((&o["tls"]["reality"]["public_key"], &o["tls_fragment"]["size"], &o["tls"]["ech"]["query_server_name"]), (&json!("K"), &json!("10-20"), &json!("cover.test")));
        assert_eq!(one("vmess://u@h:1#a")["type"], "vmess");
        assert!(super::super::parse("trojan://p@h?sni=fake_ip_for_sub_link#used 3 GB").is_err());
    }

    /// A file of share links ($LINKS) as the engine's config, into $CONFIG: for the service's `live` test.
    #[test]
    #[ignore]
    fn links_for_the_engine() {
        let (links, config) = (std::env::var("LINKS").unwrap(), std::env::var("CONFIG").unwrap());
        let parsed = super::super::parse(&std::fs::read_to_string(links).unwrap()).unwrap();
        std::fs::write(config, parsed.to_string()).unwrap();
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
        let o = &parse(&xray.to_string()).unwrap()["outbounds"][0];
        assert_eq!((&o["uuid"], &o["flow"], &o["tls"]["reality"]["public_key"], o.get("encryption"), o.get("transport")), (&json!("u"), &json!("xtls-rprx-vision"), &json!("K"), None, None));
        let xhttp = json!({"outbounds": [{"protocol": "vless", "settings": {"address": "h", "port": 1, "id": "u", "encryption": "mlkem768x25519plus.native.1rtt.AA"},
            "streamSettings": {"network": "splithttp", "splithttpSettings": {"path": "/x", "host": "c", "mode": "packet-up", "noSSEHeader": true, "extra": {"xmux": {"maxConnections": 2}}}}}]});
        let o = &parse(&xhttp.to_string()).unwrap()["outbounds"][0];
        assert_eq!((&o["encryption"], &o["transport"]), (&json!("mlkem768x25519plus.native.1rtt.AA"), &json!({"type": "xhttp", "host": "c", "path": "/x", "mode": "packet-up", "xmux": {"maxConnections": 2}})));
        let header = json!({"outbounds": [{"protocol": "vless", "settings": {"address": "h", "port": 80, "id": "u"}, "streamSettings": {"tcpSettings": {"header": {"type": "http", "request": {"path": ["/a"], "headers": {"Host": ["x.test", "y.test"]}}}}}}]});
        assert_eq!(parse(&header.to_string()).unwrap()["outbounds"][0]["transport"], json!({"type": "http", "version": 1, "host": ["x.test", "y.test"], "path": "/a"}));
        let yaml = "proxies:\n  - {name: a, type: vless, server: h, port: 443, uuid: u, tls: true, servername: s, flow: xtls-rprx-vision, reality-opts: {public-key: K, short-id: 0a}}\n  - {name: b, type: vless, server: h2, port: 80, uuid: u, network: ws, ws-opts: {path: /w, max-early-data: 2048, early-data-header-name: X-E}}\n  - name: c\n    type: vless\n    server: h3\n    port: 443\n    uuid: u\n    tls: true\n    encryption: mlkem768x25519plus.native.0rtt.AA\n    network: xhttp\n    alpn: [h2]\n    xhttp-opts:\n      path: /x\n      mode: stream-one\n      x-padding-bytes: 100-200\n      headers:\n        X-A: b\n";
        let parsed = parse(yaml).unwrap();
        let own = &parsed["outbounds"];
        assert_eq!((&own[0]["tls"]["server_name"], &own[0]["tls"]["reality"]["short_id"]), (&json!("s"), &json!("0a")));
        assert_eq!((own[1].get("tls"), &own[1]["transport"]["early_data_header_name"]), (None, &json!("X-E")));
        assert_eq!((&own[2]["tls"], &own[2]["transport"]), (&json!({"enabled": true, "server_name": "h3", "alpn": ["h2"]}), &json!({"type": "xhttp", "path": "/x", "mode": "stream-one", "xpaddingbytes": "100-200", "headers": {"X-A": "b"}})));
    }

    #[test]
    fn sing_box_and_xray_json() {
        let parse = super::super::parse;
        let trojan = json!({"type": "trojan", "tag": "t", "detour": "d", "server": "h", "server_port": 1, "password": "p"});
        assert_eq!(parse(&json!({"outbounds": [trojan, {"type": "direct", "tag": "d"}]}).to_string()).unwrap()["outbounds"][0], trojan);
        let stream = json!({"network": "ws", "security": "tls", "wsSettings": {"path": "/w", "headers": {"Host": "c.test"}}, "tlsSettings": {"serverName": "s.test", "allowInsecure": true}});
        let xray = json!([{"remarks": "r", "outbounds": [{"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "h", "port": 8443, "password": "p"}]}, "streamSettings": stream}, {"protocol": "freedom"}]}]);
        let result = parse(&xray.to_string()).unwrap();
        assert_eq!(result["outbounds"][0]["tls"]["server_name"], "s.test");
        assert_eq!(result["outbounds"][0]["transport"]["headers"]["Host"], "c.test");
        let flat = json!({"outbounds": [{"protocol": "trojan", "settings": {"address": "h", "port": 1, "password": "p"}}]});
        let flat = parse(&flat.to_string()).unwrap();
        assert!(flat["outbounds"][0].get("tls").is_none());
        // v2rayN writes a Mux that is off
        let mux = |m: Value| parse(&json!({"outbounds": [{"protocol": "trojan", "settings": {"address": "h", "port": 1, "password": "p"}, "mux": m}]}).to_string()).unwrap()["outbounds"][0]["multiplex"].clone();
        assert_eq!(mux(json!({"enabled": false, "concurrency": -1})), Value::Null);
        assert_eq!(mux(json!({"enabled": true, "concurrency": -1, "xudpConcurrency": 16, "xudpProxyUDP443": "skip"})), json!({"enabled": true, "protocol": "mux.cool", "concurrency": -1, "xudp_concurrency": 16, "xudp_proxy_udp443": "skip"}));
        let clash = parse("proxies:\n  - {name: a, type: trojan, server: h, port: 1, password: p, smux: {enabled: true, protocol: smux, max-streams: 4, padding: true, brutal-opts: {enabled: true, up: 50 Mbps, down: 100}}}\n").unwrap();
        assert_eq!(clash["outbounds"][0]["multiplex"], json!({"enabled": true, "protocol": "smux", "max_streams": 4, "padding": true, "brutal": {"enabled": true, "up_mbps": 50, "down_mbps": 100}}));
        assert!(crate::proxy::outbound(&clash["outbounds"][0], &Value::Null).is_ok());
    }

    #[test]
    fn clash_yaml() {
        let yaml = r#"defaults: &defaults
  server: h.test
  port: 443
proxies:
  - <<: *defaults
    name: "a, b: {c}"
    type: trojan
    password: 'it''s #1'
    skip-cert-verify: true
    sni: s.test
  - {<<: *defaults, name: b, type: vless, uuid: u, network: ws, ws-opts: {path: /p, max-early-data: 2048}}
"#;
        let parsed = super::super::parse(yaml).unwrap();
        assert_eq!(parsed["outbounds"][0]["password"], "it's #1");
        assert_eq!(parsed["outbounds"][0]["server"], "h.test");
        assert_eq!(parsed["outbounds"][0]["tls"]["insecure"], true);
        assert_eq!(parsed["outbounds"][1]["transport"]["max_early_data"], 2048);
    }
}
