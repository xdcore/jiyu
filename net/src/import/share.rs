//! A config as the share link that other clients read (v2rayN's and Xray's for V2Ray's protocols, each one's own for the rest): what `link`
//! and `v2ray` read, the other way round.

use super::v2ray::text;
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use serde_json::{Map, Value, json};

fn escape(s: &str) -> String {
    // as encodeURIComponent, which every client undoes
    const PLAIN: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
    percent_encoding::utf8_percent_encode(s, PLAIN).to_string()
}

/// A link's parameters, those with nothing to say left out.
#[derive(Default)]
struct Query(Vec<(&'static str, String)>);

impl Query {
    fn put(&mut self, key: &'static str, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() { self.0.push((key, value)); }
    }

    fn flag(&mut self, key: &'static str, on: &Value) {
        if *on == true { self.put(key, "1"); }
    }
}

/// The link of `config` (sing-box's fields, as `parse` gives them) under `name`, and which of its options no link has a word for, so that it
/// is without them. None: no link says such a config at all.
pub fn link(config: &Value, name: &str) -> Option<(String, Vec<String>)> {
    // through another config: two, which one link cannot say
    if config["detour"].is_string() { return None; }
    let link = write(config, name)?;
    let read = super::parse(&link).ok()?;
    let read = ["outbounds", "endpoints"].iter().find_map(|list| read[*list].get(0))?;
    // another server or protocol, a mistake of ours: never handed on
    if ["type", "server", "server_port"].iter().any(|k| config[*k] != read[*k]) { return None; }
    let mut lost = Vec::new();
    differ(config, read, "", &mut lost);
    lost.retain(|at| at != "tag");
    Some((link, lost))
}

/// Where `config` says what `read` does not, by the names of its fields.
fn differ(config: &Value, read: &Value, at: &str, lost: &mut Vec<String>) {
    for (key, value) in config.as_object().into_iter().flatten() {
        let (other, at) = (&read[key], if at.is_empty() { key.clone() } else { format!("{at}.{key}") });
        let nothing = match value {
            Value::Null | Value::Bool(false) => true,
            Value::Object(of) => of.is_empty() || of.get("enabled").is_some_and(|on| on == false),
            _ => matches!(text(value).as_str(), "" | "0"),
        };
        if value == other || nothing && other.is_null() { continue; }
        if value.is_object() && other.is_object() { differ(value, other, &at, lost) } else { lost.push(at) }
    }
}

fn write(c: &Value, name: &str) -> Option<String> {
    let of = |key: &str| text(&c[key]);
    let kind = c["type"].as_str()?;
    let mut q = Query::default();
    let (scheme, user) = match kind {
        "vmess" => return vmess(c, name),
        "vless" | "trojan" => {
            v2ray(c, &mut q)?;
            if kind == "vless" {
                q.put("encryption", if of("encryption").is_empty() { "none".into() } else { of("encryption") });
                q.put("flow", of("flow"));
            }
            (kind, escape(&of(if kind == "vless" { "uuid" } else { "password" })))
        }
        "shadowsocks" => {
            let (method, password) = (of("method"), of("password"));
            q.put("plugin", if of("plugin_opts").is_empty() { of("plugin") } else { format!("{};{}", of("plugin"), of("plugin_opts")) });
            q.flag("uot", &c["udp_over_tcp"]);
            // SIP002: the 2022 methods' keys are never in base64 once more
            let user = if method.starts_with("2022-") { format!("{}:{}", escape(&method), escape(&password)) } else { URL_SAFE_NO_PAD.encode(format!("{method}:{password}")) };
            ("ss", user)
        }
        "hysteria" => {
            tls(c, &mut q, "insecure")?;
            q.put("auth", of("auth_str"));
            q.put("obfsParam", of("obfs"));
            q.put("upmbps", of("up_mbps"));
            q.put("downmbps", of("down_mbps"));
            (kind, String::new())
        }
        "hysteria2" => {
            tls(c, &mut q, "insecure")?;
            q.put("obfs", text(&c["obfs"]["type"]));
            q.put("obfs-password", text(&c["obfs"]["password"]));
            (kind, escape(&of("password")))
        }
        "tuic" => {
            tls(c, &mut q, "allow_insecure")?;
            q.put("congestion_control", of("congestion_control"));
            q.put("udp_relay_mode", of("udp_relay_mode"));
            (kind, format!("{}:{}", escape(&of("uuid")), escape(&of("password"))))
        }
        "anytls" => {
            tls(c, &mut q, "insecure")?;
            (kind, escape(&of("password")))
        }
        "socks" | "http" | "naive" | "ssh" => {
            let secure = c["tls"]["enabled"] == true;
            if secure { tls(c, &mut q, "insecure")?; }
            q.put("path", of("path"));
            q.put("pk", of("private_key"));
            q.put("hk", of("host_key"));
            let user = [of("username"), of("user")].concat();
            let user = if user.is_empty() && of("password").is_empty() { String::new() } else { format!("{}:{}", escape(&user), escape(&of("password"))) };
            (match kind {
                "socks" => match of("version").as_str() { "4" => "socks4", "4a" => "socks4a", _ => "socks5" },
                "http" if secure => "https",
                "naive" if c["quic"] == true => "naive+quic",
                "naive" => "naive+https",
                other => other,
            }, user)
        }
        "wireguard" => return wireguard(c, name),
        _ => return None,
    };
    q.flag("tfo", &c["tcp_fast_open"]);
    Some(put_together(scheme, &user, &of("server"), &ports(c), q, name))
}

/// The server's port, or Hysteria's several.
fn ports(c: &Value) -> String {
    let several: Vec<String> = c["server_ports"].as_array().into_iter().flatten().map(|range| {
        let range = text(range);
        let (from, to) = range.split_once(':').unwrap_or((&range, &range));
        if from == to { from.into() } else { format!("{from}-{to}") }
    }).collect();
    if several.is_empty() { text(&c["server_port"]) } else { several.join(",") }
}

fn put_together(scheme: &str, user: &str, server: &str, port: &str, q: Query, name: &str) -> String {
    let server = if server.contains(':') { format!("[{server}]") } else { server.into() };
    let q: Vec<String> = q.0.iter().map(|(k, v)| format!("{k}={}", escape(v))).collect();
    format!("{scheme}://{user}{}{server}:{port}{}{}#{}", if user.is_empty() { "" } else { "@" }, if q.is_empty() { "" } else { "?" }, q.join("&"), escape(name))
}

/// What TLS has in every protocol's link; None where one cannot say it.
fn tls(c: &Value, q: &mut Query, insecure: &'static str) -> Option<()> {
    let tls = &c["tls"];
    q.put("sni", text(&tls["server_name"]));
    q.flag(insecure, &tls["insecure"]);
    q.flag("disable_sni", &tls["disable_sni"]);
    q.put("alpn", text(&tls["alpn"]));
    q.put("fp", text(&tls["utls"]["fingerprint"]));
    if tls["ech"]["enabled"] == true { q.put("ech", "1"); }
    Some(())
}

/// Xray's own parameters: the security, the transport and what hides the ClientHello.
fn v2ray(c: &Value, q: &mut Query) -> Option<()> {
    let (tls, way) = (&c["tls"], &c["transport"]);
    let network = way["type"].as_str().unwrap_or("tcp");
    let host = match network {
        "ws" => way["headers"].as_object().into_iter().flatten().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| text(v)).unwrap_or_default(),
        _ => text(&way["host"]),
    };
    if tls["enabled"] == true {
        let reality = tls["reality"]["enabled"] == true;
        q.put("security", if reality { "reality" } else { "tls" });
        // with no name a reader takes the transport's host for it, where this one had the server's
        let name = text(&tls["server_name"]);
        q.put("sni", if name.is_empty() && !host.is_empty() { text(&c["server"]) } else { name });
        q.put("fp", text(&tls["utls"]["fingerprint"]));
        q.put("alpn", text(&tls["alpn"]));
        q.flag("allowInsecure", &tls["insecure"]);
        q.flag("nosni", &tls["disable_sni"]);
        q.put("pcs", text(&tls["certificate_sha256"]));
        q.put("cipherSuites", text(&tls["cipher_suites"]));
        if reality {
            q.put("pbk", text(&tls["reality"]["public_key"]));
            q.put("sid", text(&tls["reality"]["short_id"]));
            q.put("pqv", text(&tls["reality"]["mldsa65_verify"]));
        }
        if tls["ech"]["enabled"] == true {
            let (config, asked) = (text(&tls["ech"]["config"]), text(&tls["ech"]["query_server_name"]));
            q.put("ech", if !config.is_empty() { config } else if !asked.is_empty() { format!("{asked}+udp://1.1.1.1") } else { "1".into() });
        }
    } else {
        q.put("security", "none");
    }
    let path = text(&way["path"]);
    match network {
        "tcp" => q.put("type", "tcp"),
        "http" => {
            // on raw TCP, or HTTP/2
            q.put("type", if way["version"] == 1 { "tcp" } else { "http" });
            if way["version"] == 1 { q.put("headerType", "http"); }
            q.put("path", path);
        }
        "ws" => {
            q.put("type", "ws");
            let early = way["max_early_data"].as_u64().filter(|n| *n > 0);
            q.put("path", early.map_or(path.clone(), |n| format!("{path}{}ed={n}", if path.contains('?') { '&' } else { '?' })));
            let header = text(&way["early_data_header_name"]);
            if early.is_some() && header != "Sec-WebSocket-Protocol" { q.put("eh", header); }
        }
        "httpupgrade" => {
            q.put("type", network);
            q.put("path", path);
        }
        "grpc" => {
            q.put("type", network);
            q.put("mode", "gun");
            q.put("serviceName", text(&way["service_name"]));
        }
        "xhttp" => {
            // a way back of its own, whose parts have other names there
            if way.get("download").is_some() { return None; }
            q.put("type", network);
            q.put("path", path);
            q.put("mode", text(&way["mode"]));
            let extra: Map<String, Value> = way.as_object()?.iter().filter(|(k, _)| !["type", "host", "path", "mode"].contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
            if !extra.is_empty() { q.put("extra", Value::Object(extra).to_string()); }
        }
        "kcp" => {
            q.put("type", network);
            for (key, name) in [("mtu", "mtu"), ("tti", "tti"), ("uplinkCapacity", "uplink_capacity"), ("downlinkCapacity", "downlink_capacity"), ("cwndMultiplier", "cwnd_multiplier"), ("maxSendingWindow", "max_sending_window")] {
                q.put(key, text(&way[name]));
            }
            let masks = way["masks"].as_array().map(Vec::as_slice).unwrap_or_default();
            match masks {
                // a seed and a header, as every client knows them
                [seed] if text(&seed["header"]).is_empty() => q.put("seed", text(&seed["value"])),
                [seed, header] if text(&seed["header"]).is_empty() && !text(&header["header"]).is_empty() && text(&header["value"]).is_empty() => {
                    q.put("seed", text(&seed["value"]));
                    q.put("headerType", text(&header["header"]));
                }
                masks => {
                    let udp: Vec<Value> = masks.iter().map(|m| json!({"type": "mkcp-legacy", "settings": {"header": m["header"], "value": m["value"]}})).collect();
                    q.put("fm", json!({"udp": udp}).to_string());
                }
            }
        }
        _ => return None,
    }
    q.put("host", host);
    let fragment = &c["tls_fragment"];
    if fragment["enabled"] == true && network != "kcp" {
        q.put("fm", json!({"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": fragment["size"], "delay": fragment["sleep"]}}]}).to_string());
    } else if c["finalmask"].is_object() {
        q.put("fm", c["finalmask"].to_string());
    }
    Some(())
}

/// v2rayN's, which all have taken over: its JSON in base64.
fn vmess(c: &Value, name: &str) -> Option<String> {
    let mut q = Query::default();
    v2ray(c, &mut q)?;
    let mut of: Map<String, Value> = Map::new();
    for (key, value) in q.0 {
        // its own names for these three
        let key = match key { "type" => "net", "security" => "tls", "headerType" => "type", "serviceName" => "path", other => other };
        of.insert(key.into(), json!(if key == "tls" && value == "none" { String::new() } else { value }));
    }
    // "type" is there a header's or gRPC's mode
    if of["net"] == "grpc" || of["net"] == "xhttp" {
        if let Some(mode) = of.remove("mode") { of.insert("type".into(), mode); }
    }
    for (key, value) in [("v", json!("2")), ("ps", json!(name)), ("add", c["server"].clone()), ("port", json!(text(&c["server_port"]))), ("id", c["uuid"].clone()),
        ("aid", json!(c["alter_id"].as_u64().unwrap_or(0).to_string())), ("scy", json!(Some(text(&c["security"])).filter(|s| !s.is_empty()).unwrap_or_else(|| "auto".into())))] {
        of.insert(key.into(), value);
    }
    for key in ["type", "host", "path", "sni", "alpn", "fp"] { of.entry(key).or_insert_with(|| json!("")); }
    let packets = text(&c["packet_encoding"]);
    if !matches!(packets.as_str(), "" | "xudp") { of.insert("packetEncoding".into(), json!(packets)); }
    if c["tcp_fast_open"] == true { of.insert("tfo".into(), json!("1")); }
    Some(format!("vmess://{}", STANDARD.encode(Value::Object(of).to_string())))
}

/// v2rayNG's and Hiddify's; AmneziaWG's own options as Hiddify names them; our own server's.
fn wireguard(c: &Value, name: &str) -> Option<String> {
    let [peer] = c["peers"].as_array()?.as_slice() else { return None };
    let mut q = Query::default();
    q.put("publickey", text(&peer["public_key"]));
    q.put("presharedkey", text(&peer["pre_shared_key"]));
    q.put("address", text(&c["address"]));
    q.put("reserved", text(&peer["reserved"]));
    if peer["allowed_ips"] != json!(["0.0.0.0/0", "::/0"]) { q.put("allowedips", text(&peer["allowed_ips"])); }
    q.put("keepalive", text(&peer["persistent_keepalive_interval"]));
    if c["mtu"].as_u64().is_some_and(|mtu| mtu > 0) { q.put("mtu", text(&c["mtu"])); }
    let mut scheme = "wireguard";
    if let Some(awg) = c["awg"].as_object() {
        scheme = "awg";
        for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "header_protection_key", "content_padding_addition",
            "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts", "random_trailers", "disable_cookies"] {
            q.put(key, awg.get(key).map(text).unwrap_or_default());
        }
    }
    if c["stealth"].is_object() {
        scheme = "jiyu";
        q.put("way", text(&c["stealth"]["way"]));
        q.put("host", text(&c["stealth"]["host"]));
    }
    Some(put_together(scheme, &escape(&text(&c["private_key"])), &text(&peer["address"]), &text(&peer["port"]), q, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::parse;

    fn one(link: &str) -> Value {
        let all = parse(link).unwrap_or_else(|e| panic!("{link}: {e}"));
        ["outbounds", "endpoints"].iter().find_map(|list| all[*list].get(0)).unwrap().clone()
    }

    /// Each config, written and read again, is the same to its last option.
    #[test]
    fn a_link_says_all_of_its_config() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let vmess = |more: Value| {
            let mut all = json!({"v": "2", "ps": "یک", "add": "h.test", "port": "443", "id": id, "aid": "0", "scy": "auto"});
            all.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            format!("vmess://{}", STANDARD.encode(all.to_string()))
        };
        let extra = escape(r#"{"xPaddingBytes":"100-1000","xmux":{"maxConcurrency":1}}"#);
        let fragment = escape(r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"5"}}]}"#);
        let links = [
            format!("vless://{id}@h.test:5000?encryption=none&security=reality&type=tcp&sni=s.test&fp=edge&pbk=K-_&sid=0a&flow=xtls-rprx-vision&pqv=Q#x"),
            format!("vless://{id}@[2001:db8::1]:443?security=tls&type=ws&host=c.test&path=/a?x=1%26ed=2560&fp=chrome&allowInsecure=1#a b & c"),
            format!("vless://{id}@h.test:443?security=tls&type=ws&path=/w?ed%3D2048&eh=X-E&fm={fragment}"),
            format!("vless://{id}@h.test:443?security=tls&type=xhttp&host=h&path=/p&mode=stream-up&alpn=h2,http/1.1&extra={extra}"),
            format!("vless://{id}@h.test:80?encryption=mlkem768x25519plus.native.0rtt.AA&type=tcp&headerType=http&host=a.test,b.test&path=/"),
            format!("vless://{id}@h.test:443?type=kcp&headerType=wechat-video&seed=s%20s&mtu=1200"),
            format!("vless://{id}@h.test:443?type=kcp"),
            format!("vless://{id}@h.test:443?security=tls&type=httpupgrade&path=u&host=c.test&ech=cover.test%2Budp://1.1.1.1&pcs=aa,bb"),
            "trojan://p%40ss:w@rd@h.test:8443?type=grpc&serviceName=a/b&sni=s.test&tfo=1#رایگان | TROJAN 🚩".into(),
            "trojan://p@h.test:80?security=none".into(),
            vmess(json!({"net": "ws", "host": "c.test", "path": "/w?ed=2048", "tls": "tls", "sni": "s.test", "fp": "firefox"})),
            vmess(json!({"net": "grpc", "path": "svc", "type": "gun", "tls": "tls", "sni": "s.test"})),
            vmess(json!({"net": "xhttp", "path": "/x", "type": "packet-up", "tls": "tls", "sni": "s.test", "alpn": "h2"})),
            vmess(json!({"net": "tcp", "type": "http", "host": "a.test", "path": "/", "scy": "chacha20-poly1305", "aid": "4"})),
            "ss://YWVzLTEyOC1nY206cA@10.0.0.2:1#s".into(),
            "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@h.test:1?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Da.test&uot=1#s".into(),
            "hy2://p%3Aq@10.0.0.1:443,5000-6000?sni=example.com&insecure=1&obfs=salamander&obfs-password=o%20o#b".into(),
            "hysteria://h.test:443?auth=a&upmbps=20&downmbps=50&obfsParam=x&peer=s.test&alpn=h3".into(),
            format!("tuic://{id}:p%3A@h.test:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=s.test&allow_insecure=1"),
            "anytls://p@h.test:443?sni=s.test&fp=chrome".into(),
            "socks5://u:p%20p@h.test:1080#s".into(),
            "socks4://h.test:1080".into(),
            "http://u:p@h.test:8080".into(),
            "phttps://u:p@h.test:8443?sni=s.test".into(),
            "naive+quic://u:p@h.test:443?sni=s.test".into(),
            "ssh://u:p@h.test:22".into(),
            format!("wireguard://{0}@h.test:51820?publickey={0}&address=10.0.0.2/32,fd00::2/128&presharedkey={0}&reserved=1,2,3&mtu=1280&keepalive=25#w", escape(key)),
            format!("awg://{0}@h.test:1?publickey={0}&address=10.0.0.2/32&jc=4&jmin=40&jmax=70&s1=15&h1=5-9&i1=%3Cb%200x00%3E&allowedips=10.0.0.0/8", escape(key)),
            format!("jiyu://{0}@192.0.2.1:3478?publickey={0}&address=10.74.30.2/32&way=tcp&host=a.test#phone", escape(key)),
        ];
        for text in links {
            let config = one(&text);
            let name = config["tag"].as_str().unwrap().rsplit_once(" § ").unwrap().0.to_string();
            let (link, lost) = link(&config, &name).unwrap_or_else(|| panic!("no link: {config}"));
            assert_eq!(one(&link), config, "{text}\n{link}");
            assert!(lost.is_empty(), "{lost:?}: {link}");
            let scheme = |link: &str| link.split("://").next().unwrap().replace("phttps", "https").replace("hy2", "hysteria2");
            assert_eq!(scheme(&link), scheme(&text));
        }
    }

    #[test]
    fn what_a_link_has_no_word_for_is_said() {
        let mut config = one("trojan://p@h.test:443?sni=s.test#a");
        assert_eq!(link(&config, "a").unwrap(), ("trojan://p@h.test:443?security=tls&sni=s.test&type=tcp#a".into(), vec![]));
        config["multiplex"] = json!({"enabled": true, "protocol": "smux"});
        config["tls"]["insecure"] = json!(false);
        config["transport"] = json!({"type": "ws", "path": "/", "headers": {"X-A": "b"}});
        assert_eq!(link(&config, "a").unwrap().1, ["multiplex", "transport.headers"]);
        config["multiplex"] = json!({"enabled": false});
        config["transport"] = Value::Null;
        assert_eq!(link(&config, "a").unwrap().1, [""; 0], "what is off is not missed");
        for none in [json!({"type": "tor", "tag": "t"}), json!({"type": "trojan", "tag": "t", "server": "h", "server_port": 1, "password": "p", "detour": "d"}),
            json!({"type": "wireguard", "tag": "w", "peers": [{}, {}]})] {
            assert_eq!(link(&none, "t"), None);
        }
    }
}
