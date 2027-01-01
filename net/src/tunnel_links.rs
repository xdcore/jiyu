//! The links and files DNS tunnels are shared in, each read into one flat config: SlipNet's `slipnet://` (versions 1 to
//! 30), `slipnet-enc://` and `slipnet-bundle-enc://`, WhiteDNS's `stormdns://`, `masterdns://`, `cottendns://` and
//! `soar://`, and MasterDnsVPN's `client_config.toml`. What a config leaves out is at the protocol's default.

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use ring::{aead, pbkdf2};
use serde_json::{Map, Value, json};

/// A tunnel's `protocol`, and its name.
pub const PROTOCOLS: [(&str, &str); 7] = [
    ("dnstt", "DNSTT"),
    ("noizdns", "NoizDNS"),
    ("vaydns", "VayDNS"),
    ("masterdns", "MasterDNS"),
    ("slipstream", "Slipstream"),
    ("soar", "Soar"),
    ("tor", "Tor"),
];
/// The key of `slipnet-enc://` links this build was given: `slip-enc-key` in `.env`, by the packaging scripts.
const KEY: Option<&str> = option_env!("SLIPNET_KEY");

const SCHEMES: [&str; 7] = ["slipnet://", "slipnet-enc://", "slipnet-bundle-enc://", "stormdns://", "masterdns://", "cottendns://", "soar://"];
/// SlipNet's PBKDF2 rounds for a bundle's password
const ROUNDS: std::num::NonZeroU32 = std::num::NonZeroU32::new(600_000).unwrap();
/// The fewest fields a link of each version has (SlipNet's own counts), from version 1
const FEWEST: [usize; 18] = [11, 14, 17, 18, 20, 20, 21, 22, 23, 23, 26, 27, 28, 31, 33, 33, 36, 38];

/// Every tunnel in `text`, and why any other link there was not read. SlipNet's Tor is one of them, with the keys of a `tor`
/// config; its SSH, Naive, SOCKS5 and VLESS are not: each is `outbounds`, the first one reached first. `secret`: a bundle's password, or a key (64 hex
/// digits) of `slipnet-enc://` to try before this build's own.
pub fn read(text: &str, secret: &str) -> Result<(Vec<Value>, Vec<String>), String> {
    let (mut tunnels, mut notes) = (Vec::new(), Vec::new());
    let mut take = |r: Result<Value, String>| match r.and_then(|t| check(&t).map(|()| t)) {
        Ok(t) => tunnels.push(t),
        Err(e) => notes.push(e),
    };
    for word in text.split_whitespace() {
        // a link may stand after other words of a post: "config:slipnet://"
        let lower = word.to_ascii_lowercase();
        let Some((at, scheme)) = SCHEMES.iter().filter_map(|s| Some((lower.find(s)?, *s))).min() else { continue };
        // no letter of base64: a name some append
        let payload = word[at + scheme.len()..].split(['#', '?']).next().unwrap();
        let bytes = base64(payload).ok_or("The link is cut or damaged: copy it again, whole");
        match scheme {
            "slipnet://" => take(bytes.map_err(String::from).and_then(|b| slipnet(&String::from_utf8_lossy(&b)))),
            "slipnet-enc://" => {
                take(bytes.map_err(String::from).and_then(|b| {
                    let sealed = b.strip_prefix(&[1]).ok_or("An unknown kind of slipnet-enc link")?;
                    let text = [Some(secret), KEY].into_iter().flatten().filter_map(hex).find_map(|key| open(&key, sealed));
                    slipnet(&text.ok_or("Wrong key: this slipnet-enc link is under another key of SlipNet's, or damaged. Enter its key (64 hex digits), or ask the sender for a slipnet:// link")?)
                }));
            }
            "slipnet-bundle-enc://" => {
                if secret.is_empty() {
                    return Err("This bundle is locked: enter its password".into());
                }
                let bytes = bytes?;
                let (salt, sealed) = bytes.strip_prefix(&[1]).and_then(|b| b.split_at_checked(16)).ok_or("An unknown kind of bundle")?;
                let mut key = [0; 32];
                pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ROUNDS, salt, secret.as_bytes(), &mut key);
                let inner = open(&key, sealed).ok_or("Wrong password, or the bundle is damaged")?;
                for link in inner.split_whitespace().filter_map(|l| l.strip_prefix("slipnet://")) {
                    take(base64(link).ok_or("A damaged link in the bundle".into()).and_then(|b| slipnet(&String::from_utf8_lossy(&b))));
                }
            }
            _ => take(bytes.map_err(String::from).and_then(|b| whitedns(scheme.trim_end_matches("://"), &b))),
        }
    }
    if let Some(t) = toml(text) {
        take(t);
    }
    if tunnels.is_empty() {
        return Err(if notes.is_empty() { "No DNS tunnel link here".into() } else { notes.join("\n") });
    }
    Ok((tunnels, notes))
}

/// Whether there is such a link in `text`.
pub fn any(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    SCHEMES.iter().any(|s| text.contains(s))
}

/// The `tor` config of a tunnel that is one.
pub fn tor(t: &Value) -> Value {
    let name = t["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("Tor");
    let mut tor = json!({"type": "tor", "tag": name});
    ["bridge", "lines", "exit"].iter().filter(|k| !t[**k].is_null()).for_each(|k| tor[*k] = t[*k].clone());
    tor
}

/// Whether a tunnel's config is whole; what it lacks.
pub fn check(t: &Value) -> Result<(), String> {
    // no DNS tunnel: a config of the usual kind, `outbounds`
    if let Some(all) = t["outbounds"].as_array() {
        for o in all {
            let s = |k: &str| o[k].as_str().unwrap_or("").trim();
            let name = match s("type") { "naive" => "NaiveProxy", "socks" => "SOCKS5", "http" => "the HTTP proxy", "vless" => "VLESS", _ => "SSH" };
            let lacks = match s("type") {
                _ if s("server").is_empty() => "server",
                "vless" if s("uuid").is_empty() => "user ID",
                "naive" if s("username").is_empty() || s("password").is_empty() => "user and password",
                "ssh" if s("user").is_empty() || s("password").is_empty() && s("private_key").is_empty() => "user, and a password or a private key",
                _ => continue,
            };
            return Err(format!("{name} lacks its {lacks}"));
        }
        return Ok(());
    }
    let s = |k: &str| t[k].as_str().unwrap_or("").trim();
    if s("protocol") == "tor" {
        return crate::tor::check(&tor(t));
    }
    let kind = PROTOCOLS.iter().find(|p| p.0 == s("protocol")).ok_or("Pick the tunnel's protocol")?.1;
    let domain = s("domain").trim_end_matches('.');
    if domain.is_empty() {
        return Err(format!("{kind} needs the tunnel's domain"));
    }
    if domain.len() > 200 || domain.split('.').any(|l| l.is_empty() || l.len() > 63) || domain.contains(char::is_whitespace) {
        return Err(format!("{kind}: not a domain: {domain}"));
    }
    let key = s("key");
    match s("protocol") {
        "dnstt" | "noizdns" | "vaydns" if hex(key).is_none() => return Err(format!("{kind} needs the server's public key, 64 hex digits")),
        "soar" if crate::soar::key(key).is_none() => return Err("Soar needs the server's public key, base64 or 64 hex digits".into()),
        "masterdns" if key.is_empty() && t["method"].as_u64() != Some(0) => return Err("MasterDNS needs the encryption key".into()),
        "masterdns" if t["method"].as_u64().is_some_and(|m| m > 5) => return Err("MasterDNS: the encryption method is 0 to 5".into()),
        _ => {}
    }
    if s("dns") == "doh" && !s("doh_url").starts_with("https://") {
        return Err(format!("{kind} over DoH needs its address, https://"));
    }
    if s("through") == "ssh" && (s("username").is_empty() || s("password").is_empty() && s("ssh_key").is_empty()) {
        return Err(format!("{kind} + SSH needs the SSH user, and a password or a private key"));
    }
    Ok(())
}

/// Base64 of any kind: both alphabets, padded or not, and what is no letter of them left out (as Android's).
pub(crate) fn base64(text: &str) -> Option<Vec<u8>> {
    const ANY: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::RequireNone).with_decode_allow_trailing_bits(true),
    );
    let letters: String = text
        .chars()
        .take_while(|&c| c != '=')
        .filter_map(|c| match c {
            '-' => Some('+'),
            '_' => Some('/'),
            c => (c.is_ascii_alphanumeric() || c == '+' || c == '/').then_some(c),
        })
        .collect();
    ANY.decode(letters).ok()
}

/// 64 hex digits.
pub(crate) fn hex(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// AES-256-GCM: the nonce, the text and its tag.
fn open(key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    let (nonce, text) = sealed.split_at_checked(12)?;
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).ok()?);
    let mut text = text.to_vec();
    let open = key.open_in_place(aead::Nonce::try_assume_unique_for_key(nonce).ok()?, aead::Aad::empty(), &mut text).ok()?;
    Some(String::from_utf8_lossy(open).into_owned())
}

/// A tunnel, with only what is not at its default.
struct Tunnel(Map<String, Value>);
impl Tunnel {
    fn set(&mut self, key: &str, value: impl Into<Value>, default: impl Into<Value>) {
        let value = value.into();
        if value != default.into() {
            self.0.insert(key.into(), value);
        }
    }
}

/// SlipNet's profile, `|` between its fields. Each version put its new ones at the end, so a field is read from the
/// version it came with on: before, what stands there meant nothing.
fn slipnet(text: &str) -> Result<Value, String> {
    let fields: Vec<&str> = text.split('|').collect();
    let version: usize = fields[0].parse().ok().filter(|v: &usize| *v > 0 && v.to_string() == fields[0]).ok_or("Not a SlipNet config")?;
    let fewest = FEWEST[version.min(FEWEST.len()) - 1];
    if fields.len() < fewest {
        return Err(format!("The link is cut: {} of version {version}'s {fewest} fields", fields.len()));
    }
    let f = |i: usize, since: usize| if version >= since { fields.get(i).copied().unwrap_or("") } else { "" };
    let on = |i, since| f(i, since) == "1";
    let number = |i, since, default: i64| f(i, since).parse::<i32>().map_or(default, i64::from);
    let sealed = |i, since| base64(&f(i, since).replace(['-', '_'], "")).map_or(String::new(), |b| String::from_utf8_lossy(&b).into_owned());

    let port = |i, since, default: i64| Some(number(i, since, default)).filter(|p| (1..=65535).contains(p)).unwrap_or(default);
    let (kind, ssh) = match fields[1].strip_suffix("_ssh") {
        Some(kind) => (kind, true),
        None => (fields[1], false),
    };
    let protocol = match kind {
        "dnstt" | "vaydns" | "soar" => kind,
        "sayedns" => "noizdns",
        "ss" if !ssh => "slipstream",
        "slipstream" if ssh => "slipstream",
        _ if version == 1 => return Err(format!("Not a SlipNet tunnel: {}", fields[1])),
        "ssh" | "naive" | "socks5" | "vless" => {
            let (name, server) = (fields[2].trim(), fields[3].trim());
            if server.is_empty() {
                return Err(format!("SlipNet's {} lacks its server", fields[1]));
            }
            let or = |text: &str, other: &str| if text.trim().is_empty() { other.to_string() } else { text.trim().to_string() };
            // SlipNet checks no certificate, and no link says so: checked, many of its servers would be refused
            let tls = |name: String| json!({"enabled": true, "server_name": name, "insecure": true});
            let login = |user: &str, password: &str| if user.trim().is_empty() { json!({}) } else { json!({"username": user, "password": password}) };
            let mut all = Vec::new();
            let mut add = |kind: &str, server: String, port: i64, more: Value| {
                let mut o = json!({"type": kind, "tag": if name.is_empty() { "SlipNet" } else { name }, "server": server, "server_port": port});
                o.as_object_mut().expect("one").extend(more.as_object().expect("one").clone());
                all.push(o);
            };
            if kind == "naive" {
                let password = base64(f(30, 14)).map_or(String::new(), |b| String::from_utf8_lossy(&b).into_owned());
                let mut more = login(f(29, 14), &password);
                more["tls"] = json!({"enabled": true, "server_name": server});
                add("naive", server.into(), port(28, 14, 443), more);
            }
            match kind {
                "socks5" => add("socks", server.into(), port(40, 18, 1080), login(f(12, 2), f(13, 2))),
                "vless" => {
                    // the name in the hello had another place before version 28
                    let sni = if version >= 28 && fields.len() > 78 { fields[78] } else { f(71, 25) };
                    let mut more = json!({"uuid": f(62, 25).trim()});
                    if or(f(63, 25), "tls") != "none" {
                        more["tls"] = tls(or(sni, server));
                    }
                    if or(f(64, 25), "ws") != "tcp" {
                        more["transport"] = json!({"type": "ws", "path": or(f(65, 25), "/"), "headers": {"Host": server}});
                    }
                    add("vless", or(f(66, 25), server), port(67, 25, 443), more);
                }
                _ if ssh || kind == "ssh" => {
                    // behind Naive the server is Naive's own, unless it has another
                    let host = Some(f(19, 5).trim()).filter(|h| ssh && !h.is_empty() && *h != "127.0.0.1").unwrap_or(server);
                    let at = port(17, 4, 22);
                    let mut more = json!({"user": f(15, 3)});
                    if f(23, 11) == "key" {
                        (more["private_key"], more["private_key_passphrase"]) = (sealed(24, 11).into(), sealed(25, 11).into());
                    } else {
                        more["password"] = f(16, 3).into();
                    }
                    if !ssh && on(55, 21) {
                        more["transport"] = json!({"type": "ws", "path": or(f(56, 21), "/"), "headers": {"Host": or(f(58, 21), &if matches!(at, 80 | 443) { host.into() } else { format!("{host}:{at}") })}});
                        if fields.len() < 58 || on(57, 21) {
                            more["tls"] = tls(or(f(51, 21), host));
                        }
                    } else if !ssh {
                        if on(50, 21) {
                            more["tls"] = tls(or(f(51, 21), host));
                        }
                        if !f(52, 21).trim().is_empty() {
                            let headers = if f(54, 21).trim().is_empty() { json!({}) } else { json!({"headers": {"Host": f(54, 21).trim()}}) };
                            add("http", f(52, 21).trim().into(), port(53, 21, 8080), headers);
                        } else if let Some(text) = Some(sealed(59, 22)).filter(|t| !t.trim().is_empty()) {
                            if on(50, 21) {
                                return Err("SSH with a payload before its TLS is not supported".into());
                            }
                            more["payload"] = text.replace("[host]", host).replace("[port]", &at.to_string()).replace("[crlf]", "\r\n").replace("[cr]", "\r").replace("[lf]", "\n").into();
                        }
                    }
                    add("ssh", host.into(), at, more);
                }
                _ => {}
            }
            // the first is reached first
            return Ok(json!({"outbounds": all}));
        }
        "doh" => return Err("This SlipNet config is only a DNS server: write it in Settings > DNS".into()),
        "snowflake" => {
            let said = base64(f(26, 12)).map_or(String::new(), |b| String::from_utf8_lossy(&b).into_owned());
            let mut tunnel = match (said.trim(), SLIPNET_TOR.iter().find(|w| w.1 == said.trim())) {
                (_, Some((bridge, _))) => json!({"bridge": bridge}),
                ("SNOWFLAKE_AMP", _) => json!({"bridge": "custom", "lines": crate::tor::bridges::by_amp().to_string()}),
                // a kind of bridge nobody knows is no reason to leave the others
                (lines, _) => {
                    let known: Vec<&str> = lines.lines().map(str::trim).filter(|l| l.parse::<crate::tor::bridges::Line>().is_ok()).collect();
                    json!({"bridge": "custom", "lines": if known.is_empty() { lines.into() } else { known.join("\n") }})
                }
            };
            (tunnel["protocol"], tunnel["name"]) = ("tor".into(), fields[2].trim().into());
            return Ok(tunnel);
        }
        _ => return Err(format!("Not a SlipNet tunnel: {}", fields[1])),
    };
    let mut t = Tunnel(Map::new());
    t.set("protocol", protocol, "");
    t.set("name", fields[2].trim(), "");
    t.set("domain", fields[3].trim(), "");
    // the sender hid the resolvers: they stand elsewhere, for versions that know to
    let resolvers = if on(36, 17) && !f(37, 17).trim().is_empty() { f(37, 17) } else { fields[4] };
    t.set("resolvers", slipnet_resolvers(resolvers), "");
    t.set("key", f(11, 2).trim(), "");
    let (user, password) = if ssh { (15, 16) } else { (12, 13) };
    let since = if ssh { 3 } else { 2 };
    // a proxy's blank login is none; an SSH password may be a space
    let login = |i| if ssh || !f(i, since).trim().is_empty() { f(i, since) } else { "" };
    t.set("username", login(user), "");
    t.set("password", login(password), "");
    if ssh {
        t.set("through", "ssh", "");
        // only its kind of login counts, and SlipNet keeps the other's fields
        if f(23, 11) == "key" {
            t.0.remove("password");
            t.set("ssh_key", sealed(24, 11), "");
            t.set("ssh_passphrase", sealed(25, 11), "");
        }
        // Soar's server opens each connection itself; the others' ends are at the SSH server
        if protocol == "soar" {
            t.set("ssh_host", Some(f(19, 5).trim()).filter(|h| !h.is_empty()).unwrap_or("127.0.0.1"), "127.0.0.1");
            t.set("ssh_port", port(17, 4, 22), 22);
        }
    }
    let dns = f(22, 9);
    if matches!(dns, "tcp" | "dot" | "doh") {
        t.set("dns", dns, "");
    }
    t.set("doh_url", f(21, 8), "");
    // only shown: the sender's lock, device and end stop nothing here (the owner's choice)
    t.set("expires", f(33, 16).parse::<i64>().unwrap_or(0).max(0), 0);
    // how many resolvers get each question: 0, all of them
    let copies = match (version, f(60, 23)) {
        (..23, _) => 3,
        (_, "roundrobin") => f(61, 24).parse::<i32>().map_or(3, |n| n.clamp(1, 5)),
        _ => 0,
    };
    t.set("copies", copies, Value::Null);
    match protocol {
        "slipstream" => {
            t.set("authoritative", on(5, 1), false);
            t.set("keepalive", number(6, 1, 5000), 5000);
            t.set("congestion", if fields[7] == "dcubic" { "dcubic" } else { "bbr" }, "bbr");
            t.set("gso", on(10, 1), false);
        }
        "dnstt" | "noizdns" => {
            t.set("aggressive", on(27, 13), false);
            t.set("payload", number(39, 18, 0), 0);
            if protocol == "noizdns" {
                t.set("stealth", on(38, 18), false);
            }
        }
        "vaydns" => {
            t.set("payload", number(39, 18, 0), 0);
            t.set("compat", on(41, 19), false);
            let record = f(42, 19).trim();
            t.set("record", if record.is_empty() { "txt" } else { record }, "txt");
            t.set("name_length", number(43, 19, 101), 101);
            t.set("rate", f(44, 19).parse::<f64>().unwrap_or(0.0), 0.0);
            t.set("idle", number(45, 20, 0), 0);
            t.set("keepalive", number(46, 20, 0), 0);
            t.set("timeout", number(47, 20, 0), 0);
            t.set("labels", number(48, 20, 0), 0);
            t.set("client_id", number(49, 20, 0), 0);
        }
        _ => {
            t.set("discovery", on(79, 29), false);
            let country = f(80, 29).trim().to_uppercase();
            t.set("country", if country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()) { country } else { String::new() }, "");
            let one_of = |i, since, known: &[&'static str]| known.iter().find(|k| f(i, since).trim().eq_ignore_ascii_case(k)).copied();
            t.set("tcp", one_of(81, 29, &["on", "only", "off"]).unwrap_or("auto"), "auto");
            let list = one_of(82, 30, &["app", "custom"]).unwrap_or("soar");
            t.set("list", list, "soar");
            if list == "custom" {
                t.set("candidates", f(83, 30).split([',', ' ', '\t', '\r', '\n']).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "), "");
            }
        }
    }
    Ok(Value::Object(t.0))
}

/// How SlipNet calls the ways of Tor that need no line, by our names of them
const SLIPNET_TOR: [(&str, &str); 3] = [("snowflake", ""), ("none", "DIRECT"), ("auto", "SMART")];

/// `host:port:authoritative`, a comma between them, to ours: the port left out where it is DNS's.
fn slipnet_resolvers(text: &str) -> String {
    let one = |r: &str| {
        let mut parts = r.split(':');
        let (host, port) = (parts.next()?.trim(), parts.next()?);
        let port = port.parse().unwrap_or(53);
        (!host.is_empty() && (1..=65535).contains(&port)).then(|| if port == 53 { host.to_string() } else { format!("{host}:{port}") })
    };
    text.split(',').filter_map(one).collect::<Vec<_>>().join(", ")
}

/// WhiteDNS's profile. Its older apps wrote `stormdns://` for every engine, and the payload says which.
fn whitedns(scheme: &str, json: &[u8]) -> Result<Value, String> {
    let root: Value = serde_json::from_slice(json).map_err(|_| "Not a WhiteDNS profile: the link is cut or damaged")?;
    if root["schema"] != "whitedns.profile" || root["version"].as_u64().is_some_and(|v| v != 1) {
        return Err("An unknown kind of WhiteDNS profile".into());
    }
    let (profile, server) = (&root["profile"], &root["profile"]["server"]);
    let said = root["import_type"].as_str().filter(|_| scheme == "stormdns").unwrap_or(scheme).to_ascii_lowercase();
    let mut t = Tunnel(Map::new());
    let soar = said == "soar";
    t.set("protocol", if soar { "soar" } else { "masterdns" }, "");
    t.set("name", profile["name"].as_str().unwrap_or("").trim(), "");
    let mut domains: Vec<&str> = [&server["domain"]].into_iter().chain(server["domains"].as_array().into_iter().flatten()).filter_map(Value::as_str).collect();
    domains.iter_mut().for_each(|d| *d = d.trim().trim_end_matches('.'));
    domains.retain(|d| !d.is_empty());
    t.set("domain", domains.first().copied().unwrap_or(""), "");
    // MasterDNS may have several domains of one server
    let mut more: Vec<&str> = Vec::new();
    domains.iter().skip(1).filter(|d| **d != domains[0]).for_each(|d| if !more.contains(d) { more.push(d) });
    t.set("more_domains", more.join(", "), "");
    let either = |a: &str, b: &str| if server[a].is_null() { server[b].clone() } else { server[a].clone() };
    let key = if soar { either("public_key", "encryption_key") } else { either("encryption_key", "encryptionKey") };
    t.set("key", key.as_str().unwrap_or("").trim(), "");
    if soar {
        t.set("settings", profile["soarSettings"].clone(), Value::Null);
        // our own word: its server answers in numbered A records too
        t.set("jiyu_a", server["jiyu_a"].as_str().unwrap_or("").trim(), "");
    } else {
        let method = either("encryption_method", "encryptionMethod");
        t.set("method", method.as_u64().or_else(|| method.as_str()?.trim().parse().ok()).unwrap_or(1), 1);
        // the same server's other protocol
        let settings = profile.get("cottenSettings").unwrap_or(profile);
        let max = said == "cottendns" && settings["tunnelMode"].as_str().is_some_and(|m| m.trim().eq_ignore_ascii_case("cottenmax"));
        t.set("engine", if max { "cottenmax".into() } else { said }, "masterdns");
    }
    t.set("resolvers", profile["resolvers"].as_array().map_or(String::new(), |r| r.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")), "");
    Ok(Value::Object(t.0))
}

/// MasterDnsVPN's client_config.toml, its three lines that say which server; or the same as JSON, or that in base64, as
/// its client takes it too.
fn toml(text: &str) -> Option<Result<Value, String>> {
    let json: Value = serde_json::from_str(text).ok().or_else(|| serde_json::from_slice(&base64(text)?).ok()).unwrap_or_default();
    // the value is JSON's own, but for '…': a comment, or the next lines, come after it
    let value = |key: &str| {
        if let Some(value) = json.get(key) {
            return Some(value.clone());
        }
        let at = text.lines().find_map(|l| Some(l.trim().strip_prefix(key)?.trim_start().strip_prefix('=')?.trim_start()))?;
        if let Some(quoted) = at.strip_prefix('\'') {
            return Some(json!(quoted.split('\'').next()?));
        }
        let rest = &text[text.as_bytes().subslice_range(at.as_bytes())?.start..];
        serde_json::Deserializer::from_str(rest).into_iter::<Value>().next()?.ok()
    };
    let domains = value("DOMAINS")?;
    let mut domains = domains.as_array()?.iter().filter_map(Value::as_str).map(str::trim).filter(|d| !d.is_empty());
    let mut t = Tunnel(Map::new());
    t.set("protocol", "masterdns", "");
    let first = domains.next().unwrap_or("");
    t.set("name", first, "");
    t.set("domain", first, "");
    t.set("more_domains", domains.collect::<Vec<_>>().join(", "), "");
    t.set("key", value("ENCRYPTION_KEY").as_ref().and_then(Value::as_str).unwrap_or("").trim(), "");
    t.set("method", value("DATA_ENCRYPTION_METHOD").and_then(|m| m.as_u64()).unwrap_or(1), 1);
    Some(Ok(Value::Object(t.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Links SlipNet's own exporter made, with what its own importer read in them (its Kotlin run on a desktop; more of
    /// them, `SLIPNET=` a file of such lines).
    const LINKS: &str = include_str!("slipnet_links.jsonl");
    /// The key those `slipnet-enc://` links are under, no real one.
    fn key() -> String {
        (0..32u32).map(|i| format!("{:02x}", (i * 7 + 1) as u8)).collect()
    }

    /// What SlipNet read of a server that is no DNS tunnel, as ours; None: a DNS server.
    fn no_tunnel(p: &Value) -> Option<Value> {
        let s = |k: &str| p[k].as_str().unwrap_or("").trim();
        let or = |k: &str, other: &str| if s(k).is_empty() { other.to_string() } else { s(k).to_string() };
        // it keeps a port of 0, which is none
        let port = |k: &str, default: u64| p[k].as_u64().filter(|n| (1..=65535).contains(n)).unwrap_or(default);
        let server = s("domain");
        let tls = |name: String, insecure: bool| if insecure { json!({"enabled": true, "server_name": name, "insecure": true}) } else { json!({"enabled": true, "server_name": name}) };
        let naive = json!({"type": "naive", "server": server, "server_port": port("naivePort", 443), "username": p["naiveUsername"], "password": p["naivePassword"], "tls": tls(server.into(), false)});
        let by_key = s("sshAuthType") == "key";
        let mut ssh = json!({"type": "ssh", "server": server, "server_port": port("sshPort", 22), "user": p["sshUsername"], "password": p["sshPassword"]});
        if by_key {
            ssh.as_object_mut().unwrap().remove("password");
            (ssh["private_key"], ssh["private_key_passphrase"]) = (p["sshPrivateKey"].clone(), p["sshKeyPassphrase"].clone());
        }
        let mut all = match s("tunnelType") {
            "socks5" => {
                let mut o = json!({"type": "socks", "server": server, "server_port": port("socks5ServerPort", 1080)});
                if !s("socksUsername").is_empty() {
                    (o["username"], o["password"]) = (p["socksUsername"].clone(), p["socksPassword"].as_str().unwrap_or("").into());
                }
                vec![o]
            }
            "naive" => vec![naive],
            "naive_ssh" => {
                if s("sshHost") != "127.0.0.1" {
                    ssh["server"] = or("sshHost", server).into();
                }
                vec![naive, ssh]
            }
            "vless" => {
                let mut o = json!({"type": "vless", "server": or("cdnIp", server), "server_port": port("cdnPort", 443), "uuid": s("vlessUuid")});
                if s("vlessSecurity") != "none" { o["tls"] = tls(or("vlessSni", server), true); }
                if s("vlessTransport") != "tcp" { o["transport"] = json!({"type": "ws", "path": s("vlessWsPath"), "headers": {"Host": server}}); }
                vec![o]
            }
            "ssh" => {
                let host = match port("sshPort", 22) { 80 | 443 => server.to_string(), n => format!("{server}:{n}") };
                let mut before = vec![];
                if p["sshWsEnabled"] == true {
                    ssh["transport"] = json!({"type": "ws", "path": s("sshWsPath"), "headers": {"Host": or("sshWsCustomHost", &host)}});
                    if p["sshWsUseTls"] == true { ssh["tls"] = tls(or("sshTlsSni", server), true); }
                } else {
                    if p["sshTlsEnabled"] == true { ssh["tls"] = tls(or("sshTlsSni", server), true); }
                    if !s("sshHttpProxyHost").is_empty() {
                        before.push(json!({"type": "http", "server": s("sshHttpProxyHost"), "server_port": port("sshHttpProxyPort", 8080)}));
                        if !s("sshHttpProxyCustomHost").is_empty() { before[0]["headers"] = json!({"Host": s("sshHttpProxyCustomHost")}); }
                    } else if !s("sshPayload").is_empty() {
                        ssh["payload"] = p["sshPayload"].as_str().unwrap().replace("[host]", server).replace("[crlf]", "\r\n").into();
                    }
                }
                [before, vec![ssh]].concat()
            }
            "snowflake" => {
                let known = |l: &&str| ["obfs4 ", "webtunnel ", "meek_lite ", "snowflake ", "192.0.2."].iter().any(|k| l.to_lowercase().trim_start_matches("bridge ").starts_with(k));
                let mut tunnel = match p["torBridgeLines"].as_str().unwrap().trim() {
                    "" => json!({"bridge": "snowflake"}),
                    "DIRECT" => json!({"bridge": "none"}),
                    "SMART" => json!({"bridge": "auto"}),
                    "SNOWFLAKE_AMP" => json!({"bridge": "custom", "lines": crate::tor::bridges::by_amp().to_string()}),
                    lines => json!({"bridge": "custom", "lines": lines.lines().map(str::trim).filter(known).collect::<Vec<_>>().join("\n")}),
                };
                (tunnel["protocol"], tunnel["name"]) = ("tor".into(), s("name").into());
                return Some(tunnel);
            }
            _ => return None,
        };
        all.iter_mut().for_each(|o| o["tag"] = or("name", "SlipNet").into());
        Some(json!({"outbounds": all}))
    }

    /// What SlipNet read, as ours; None: no server of its kind here.
    fn theirs(p: &Value) -> Option<Value> {
        let s = |k: &str| p[k].as_str().unwrap_or("");
        let on = |k: &str| p[k] == true;
        let ssh = s("tunnelType").ends_with("_ssh");
        let protocol = match s("tunnelType").trim_end_matches("_ssh") {
            "sayedns" => "noizdns",
            k @ ("dnstt" | "vaydns" | "slipstream" | "soar") => k,
            _ => return no_tunnel(p),
        };
        let resolvers = p["resolvers"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).map(|r| r.strip_suffix(":53").unwrap_or(r));
        let by_key = ssh && s("sshAuthType") == "key";
        let mut t = json!({
            "protocol": protocol, "name": s("name").trim(), "domain": s("domain").trim(), "key": s("dnsttPublicKey").trim(),
            "resolvers": resolvers.collect::<Vec<_>>().join(", "), "through": if ssh { "ssh" } else { "" },
            "username": s(if ssh { "sshUsername" } else { "socksUsername" }), "doh_url": s("dohUrl"),
            "password": if by_key { "" } else { s(if ssh { "sshPassword" } else { "socksPassword" }) },
            "ssh_key": if by_key { s("sshPrivateKey") } else { "" }, "ssh_passphrase": if by_key { s("sshKeyPassphrase") } else { "" },
            "dns": s("dnsTransport").trim_end_matches("udp"), "expires": p["expirationDate"].as_i64().unwrap().max(0),
        });
        let own = match protocol {
            "slipstream" => json!({"authoritative": on("authoritativeMode"), "keepalive": p["keepAliveInterval"], "congestion": s("congestionControl"), "gso": on("gsoEnabled")}),
            "dnstt" => json!({"aggressive": on("dnsttAuthoritative"), "payload": p["dnsPayloadSize"]}),
            "noizdns" => json!({"aggressive": on("dnsttAuthoritative"), "payload": p["dnsPayloadSize"], "stealth": on("noizdnsStealth")}),
            "vaydns" => json!({"payload": p["dnsPayloadSize"], "compat": on("vaydnsDnsttCompat"), "record": s("vaydnsRecordType"), "name_length": p["vaydnsMaxQnameLen"],
                "rate": p["vaydnsRps"], "idle": p["vaydnsIdleTimeout"], "keepalive": p["vaydnsKeepalive"], "timeout": p["vaydnsUdpTimeout"],
                "labels": p["vaydnsMaxNumLabels"], "client_id": p["vaydnsClientIdSize"]}),
            _ => json!({"discovery": on("soarDiscovery"), "country": s("soarCountry"), "tcp": s("soarTcpMode"), "list": s("soarDiscoveryList"),
                "candidates": s("soarDiscoveryCustom").replace(',', ", ")}),
        };
        t.as_object_mut().unwrap().extend(own.as_object().unwrap().clone());
        // ours leaves out what is at its default
        if ssh && protocol == "soar" {
            t["ssh_host"] = Some(s("sshHost").trim()).filter(|h| !h.is_empty()).unwrap_or("127.0.0.1").into();
            t["ssh_port"] = p["sshPort"].as_u64().filter(|n| (1..=65535).contains(n)).unwrap_or(22).into();
        }
        let defaults = json!({"ssh_host": "127.0.0.1", "ssh_port": 22, "keepalive": if protocol == "slipstream" { 5000 } else { 0 }, "congestion": "bbr", "record": "txt", "name_length": 101, "tcp": "auto", "list": "soar"});
        t.as_object_mut().unwrap().retain(|k, v| match defaults.get(k) {
            Some(default) => v != default,
            None => ![json!(""), json!(false), json!(0), json!(0.0)].contains(v),
        });
        t["copies"] = if s("resolverMode") == "roundrobin" { p["rrSpreadCount"].clone() } else { json!(0) };
        Some(t)
    }

    /// Whether one of those links is read alike: Err, how not.
    fn compare(line: &str) -> Result<&'static str, String> {
        let case: Value = serde_json::from_str(line).unwrap();
        let ours = read(case["link"].as_str().unwrap(), &case["password"].as_str().map_or_else(key, String::from));
        let Some(profiles) = case["profiles"].as_array() else {
            // it wants a name, a resolver (we have a bank) and a port of its own; the rest we refuse as well
            let why = case["error"].as_str().unwrap();
            let ok = ["At least one resolver", "name is required", "Invalid port", "need a resolver", "is not an IP address", "to the custom list"];
            return if ours.is_err() || ok.iter().any(|o| why.contains(o)) { Ok("refused") } else { Err(format!("it refuses: {why}\n{ours:?}\n{line}")) };
        };
        let mut read = ours.clone().unwrap_or_default().0.into_iter();
        for profile in profiles {
            let expected = theirs(profile);
            // it takes what cannot connect: no key, no login
            let Some(expected) = expected.filter(|e| check(e).is_ok()) else { continue };
            // a payload and then TLS: refused, and says so
            let last = expected["outbounds"].as_array().and_then(|a| a.last()).unwrap_or(&Value::Null);
            if last["payload"].is_string() && last["tls"].is_object() {
                continue;
            }
            let ours = read.next();
            if ours.as_ref() != Some(&expected) {
                return Err(format!("ours {ours:?}\nits  {expected}\n{line}"));
            }
        }
        match read.next() {
            Some(more) => Err(format!("only ours reads {more}\n{line}")),
            None => Ok(if ours.is_ok() { "alike" } else { "no tunnel that could connect" }),
        }
    }

    #[test]
    fn as_slipnet_reads_them() {
        let more = std::env::var("SLIPNET").map(|f| std::fs::read_to_string(f).unwrap()).unwrap_or_default();
        let lines: Vec<&str> = LINKS.lines().chain(more.lines()).collect();
        let results: Vec<_> = std::thread::scope(|s| {
            let parts: Vec<_> = lines.chunks(lines.len().div_ceil(16)).map(|c| s.spawn(|| c.iter().map(|l| compare(l)).collect::<Vec<_>>())).collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        let wrong: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
        let mut counts = std::collections::BTreeMap::new();
        results.iter().flatten().for_each(|r| *counts.entry(*r).or_insert(0) += 1);
        println!("{counts:?}");
        assert!(wrong.is_empty(), "{} not alike:\n{}", wrong.len(), wrong.iter().take(4).map(|w| w.as_str()).collect::<Vec<_>>().join("\n\n"));
        assert!(counts["alike"] >= 40);
    }

    #[test]
    fn whitedns_and_masterdns() {
        let encode = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        let profile = |server: Value| json!({"schema": "whitedns.profile", "version": 1, "profile": {"name": "یک 🔥", "server": server}});
        let server = json!({"domain": "v.example.com.", "encryption_key": "Channel--->@x", "encryption_method": 5});
        let expected = json!({"protocol": "masterdns", "name": "یک 🔥", "domain": "v.example.com", "key": "Channel--->@x", "method": 5});
        let with = |v: &Value, k: &str, to: Value| { let mut v = v.clone(); v[k] = to; v };
        let one = |text: &str| read(text, "").map(|r| r.0[0].clone());

        assert_eq!(one(&format!("masterdns://{}", encode(&profile(server.clone())))), Ok(expected.clone()));
        // in a post, with a name after it
        assert_eq!(one(&format!("کانفیگ:stormdns://{}#name @x", encode(&profile(server.clone())))), Ok(with(&expected, "engine", json!("stormdns"))));
        assert_eq!(one(&format!("COTTENDNS://{}", encode(&profile(server.clone())))), Ok(with(&expected, "engine", json!("cottendns"))));
        let mut max = profile(server.clone());
        max["profile"]["cottenSettings"] = json!({"tunnelMode": "cottenmax", "cottenMaxOptions": {"standbyDomains": ""}});
        assert_eq!(one(&format!("cottendns://{}", encode(&max))), Ok(with(&expected, "engine", json!("cottenmax"))));
        // the desktop app's: every domain, and stormdns:// with the engine inside
        let desktop = with(&profile(with(&server, "domains", json!(["v.example.com", "w.example.com"]))), "import_type", json!("masterdns"));
        assert_eq!(one(&format!("stormdns://{}", encode(&desktop))), Ok(with(&expected, "more_domains", json!("w.example.com"))));
        let camel = profile(json!({"domain": "v.example.com", "encryption_key": null, "encryptionKey": "k", "encryptionMethod": 0}));
        assert_eq!(one(&format!("masterdns://{}", encode(&camel))), Ok(with(&with(&expected, "key", json!("k")), "method", json!(0))));

        let key = "ab".repeat(32);
        let mut soar = profile(json!({"domain": "t.example.com", "public_key": key}));
        soar["profile"]["resolvers"] = json!(["1.1.1.1", "8.8.8.8:5353"]);
        let expected = json!({"protocol": "soar", "name": "یک 🔥", "domain": "t.example.com", "key": key, "resolvers": "1.1.1.1, 8.8.8.8:5353"});
        assert_eq!(one(&format!("soar://{}", encode(&soar))), Ok(expected.clone()));
        assert_eq!(one(&format!("stormdns://{}", encode(&with(&soar, "import_type", json!("soar"))))), Ok(expected.clone()));
        soar["profile"]["server"]["jiyu_a"] = json!("fallback");
        assert_eq!(one(&format!("soar://{}", encode(&soar))), Ok(with(&expected, "jiyu_a", json!("fallback"))));

        // MasterDnsVPN's file, as it writes it
        let toml = "# Must match the server\nDOMAINS = [\"v.example.com\", \"w.example.com\"]\n\nDATA_ENCRYPTION_METHOD = 2 # 0 to 5\r\nENCRYPTION_KEY = \"a#b\\\"c\"\nPROTOCOL_TYPE = \"SOCKS5\"\n";
        let expected = json!({"protocol": "masterdns", "name": "v.example.com", "domain": "v.example.com", "more_domains": "w.example.com", "key": "a#b\"c", "method": 2});
        assert_eq!(one(toml), Ok(expected.clone()));
        let as_json = json!({"DOMAINS": ["v.example.com", "w.example.com"], "DATA_ENCRYPTION_METHOD": 2, "ENCRYPTION_KEY": "a#b\"c", "LISTEN_PORT": 1});
        assert_eq!(one(&as_json.to_string()), Ok(expected.clone()));
        assert_eq!(one(&encode(&as_json)), Ok(expected.clone()));
        assert_eq!(one(&toml.replace("\"a#b\\\"c\"", "'a#b\"c'").replace(", \"w", ",\n  \"w")), Ok(expected));

        // what is no link, is cut, or is locked says so
        assert!(read("hello vless://x@y:1", "").unwrap_err().contains("No DNS tunnel link"));
        assert!(read(&format!("masterdns://{}", &encode(&desktop)[..60]), "").unwrap_err().contains("cut"));
        for key in ["", "the lock's password", &"ab".repeat(32)] {
            assert!(read("slipnet-enc://AQID", key).unwrap_err().contains("Wrong key"));
        }
        assert!(read("slipnet-bundle-enc://AQID", "").unwrap_err().contains("password"));
        // pasted where configs are: it says where to
        assert!(crate::import::parse(&format!("masterdns://{}", encode(&desktop))).unwrap_err().contains("Settings > DNSTT"));
        // one bad link leaves the good ones
        let (tunnels, notes) = read(&format!("slipnet://AAAA\n{toml}"), "").unwrap();
        assert_eq!((tunnels.len(), notes.len()), (1, 1));
    }

    /// `LINK=` a real slipnet-enc link, read with this build's own key (`SLIPNET_KEY=` as it compiles).
    #[test]
    #[ignore]
    fn a_link_under_the_builds_key() {
        let link = std::env::var("LINK").unwrap();
        match read(&link, "") {
            Ok((tunnels, notes)) => println!("{} read, {notes:?}", tunnels.len()),
            Err(e) => println!("{e}"),
        }
        // a wrong one entered is no obstacle
        assert_eq!(read(&link, &"ab".repeat(32)), read(&link, ""));
    }
}
