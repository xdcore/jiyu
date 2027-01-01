//! DNSTT's Protocol tab, on both apps: every tunnel's config, read from a link or written by hand, and the config a
//! connect runs. They are in a file of their own, `dns_tunnels.json`: `picked`, `tunnels`, the one that connects by protocol,
//! `others`, a list of more by protocol, `key`.

use jiyu_net::dnstt::config;
use jiyu_net::resolvers::Bank;
use jiyu_net::tunnel_links::{PROTOCOLS, read};
use serde_json::{Value, json};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, TunnelField, TunnelRow};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, TunnelField, TunnelRow};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Text,
    /// lines that wrap: a key, a list
    Long,
    Secret,
    Number,
    Switch,
    /// the values, and what they are called; the first is the default
    Pick(&'static [(&'static str, &'static str)]),
}

struct Field {
    key: &'static str,
    label: &'static str,
    kind: Kind,
    hint: &'static str,
    /// the protocols it is for, and the field and its value it shows with
    of: &'static [&'static str],
    with: Option<(&'static str, &'static str)>,
}

const KCP: &[&str] = &["dnstt", "noizdns", "vaydns"];
const ALL: &[&str] = &["dnstt", "noizdns", "vaydns", "masterdns", "slipstream", "soar"];
const TOR: &[&str] = &["tor"];
/// those whose streams all end at one proxy of the server's
const PROXY: &[&str] = &["dnstt", "noizdns", "vaydns", "slipstream"];
const SOAR: &[&str] = &["soar"];
const VAY: &[&str] = &["vaydns"];
const MASTER: &[&str] = &["masterdns"];
const fn field(key: &'static str, label: &'static str, kind: Kind, hint: &'static str, of: &'static [&'static str]) -> Field {
    Field { key, label, kind, hint, of, with: None }
}
const fn only(f: Field, key: &'static str, value: &'static str) -> Field {
    Field { with: Some((key, value)), ..f }
}

const FIELDS: [Field; 40] = [
    field("name", "Name", Kind::Text, "Any name", ALL),
    field("name", "Name", Kind::Text, "Any name", TOR),
    field("bridge", "Bridge", Kind::Pick(&jiyu_net::tor::CHOICES), "", TOR),
    only(field("lines", "Bridges, one on a line", Kind::Long, "obfs4 192.0.2.1:443 0123… cert=… iat-mode=0", TOR), "bridge", "custom"),
    field("exit", "Exit country", Kind::Pick(&jiyu_net::tor::EXITS), "", TOR),
    field("domain", "Domain", Kind::Text, "t.example.com", ALL),
    field("engine", "Server", Kind::Pick(&[("masterdns", "MasterDNS or StormDNS"), ("cottendns", "CottenDNS: answers encrypted"), ("cottenmax", "CottenDNS, its CottenMax")]), "", MASTER),
    field("more_domains", "More domains of the server", Kind::Text, "None", MASTER),
    only(field("spare_domains", "Spare domains, for when the others fail", Kind::Text, "None, or what the server tells of", MASTER), "engine", "cottendns"),
    only(field("record", "Record", Kind::Pick(&[("txt", "TXT"), ("cname", "CNAME"), ("a", "A"), ("aaaa", "AAAA"), ("null", "NULL"), ("https", "HTTPS")]), "", MASTER), "engine", "cottendns"),
    field("key", "Server's public key", Kind::Long, "64 hex digits", KCP),
    field("key", "Server's public key", Kind::Long, "Base64, or 64 hex digits", SOAR),
    field("key", "Encryption key", Kind::Secret, "The server's", MASTER),
    field("method", "Encryption", Kind::Pick(&[("1", "XOR"), ("0", "None"), ("2", "ChaCha20"), ("3", "AES-128-GCM"), ("4", "AES-192-GCM"), ("5", "AES-256-GCM")]), "", MASTER),
    field("balance", "Load balance", Kind::Pick(&[("8", "8 resolvers"), ("12", "12 resolvers"), ("16", "16 resolvers"), ("1", "1 resolver")]), "", ALL),
    field("copies", "Each question goes to", Kind::Pick(&[("1", "1 resolver: the fastest"), ("2", "2 resolvers"), ("3", "3 resolvers"), ("4", "4 resolvers"), ("5", "5 resolvers"), ("0", "All of them: the surest")]), "", ALL),
    field("resolvers", "Resolvers of its own, before the bank's", Kind::Long, "None: the bank's best", ALL),
    field("dns", "Resolvers are asked over", Kind::Pick(&[("udp", "UDP"), ("tcp", "TCP"), ("dot", "TLS"), ("doh", "HTTPS")]), "", PROXY),
    only(field("doh_url", "DNS over HTTPS server", Kind::Text, "https://dns.google/dns-query", PROXY), "dns", "doh"),
    field("through", "At the server", Kind::Pick(&[("socks", "SOCKS5 proxy"), ("ssh", "SSH")]), "", PROXY),
    field("username", "User", Kind::Text, "None", PROXY),
    field("password", "Password", Kind::Secret, "None", PROXY),
    field("tcp", "Resolvers are asked over", Kind::Pick(&[("auto", "UDP"), ("only", "TCP")]), "", SOAR),
    field("jiyu_a", "A records, of Jiyu's server alone", Kind::Pick(&[("", "Never"), ("fallback", "When TXT and AAAA fail"), ("only", "From the first question")]), "", SOAR),
    field("through", "At the server", Kind::Pick(&[("", "Its own way out"), ("ssh", "SSH")]), "", SOAR),
    only(field("ssh_host", "SSH server, as Soar's server reaches it", Kind::Text, "127.0.0.1", SOAR), "through", "ssh"),
    only(field("ssh_port", "SSH port", Kind::Number, "22", SOAR), "through", "ssh"),
    only(field("username", "User", Kind::Text, "None", SOAR), "through", "ssh"),
    only(field("password", "Password", Kind::Secret, "None", SOAR), "through", "ssh"),
    only(field("ssh_key", "SSH private key, in place of a password", Kind::Long, "-----BEGIN OPENSSH PRIVATE KEY-----", ALL), "through", "ssh"),
    only(field("ssh_passphrase", "The key's passphrase", Kind::Secret, "None", ALL), "through", "ssh"),
    field("stealth", "Stealth: names of uneven parts, slower", Kind::Switch, "", &["noizdns"]),
    field("payload", "Most bytes a question carries", Kind::Number, "All there is room for", KCP),
    field("record", "Record", Kind::Pick(&[("txt", "TXT"), ("cname", "CNAME"), ("a", "A"), ("a-numbered", "A, numbered: Jiyu's server alone"), ("aaaa", "AAAA"), ("mx", "MX"), ("ns", "NS"), ("srv", "SRV"), ("null", "NULL"), ("caa", "CAA")]), "", VAY),
    field("compat", "DNSTT's format", Kind::Switch, "", VAY),
    field("name_length", "Longest name", Kind::Number, "101", VAY),
    field("labels", "Most parts of a name", Kind::Number, "Any", VAY),
    field("client_id", "Bytes of the client's ID", Kind::Number, "2", VAY),
    field("rate", "Most questions a second", Kind::Number, "Any", VAY),
    field("keepalive", "Keepalive, seconds", Kind::Number, "2", VAY),
];

/// The field that says which of a protocol's configs the others are of.
const CONFIG: &str = "config";

fn file(folder: &Path) -> PathBuf {
    folder.join("dns_tunnels.json")
}

fn load(folder: &Path) -> Value {
    let saved = std::fs::read(file(folder)).ok().and_then(|b| serde_json::from_slice(&b).ok()).filter(Value::is_object);
    saved.unwrap_or_else(|| json!({"picked": "dnstt", "tunnels": {}}))
}

fn save(folder: &Path, state: &Value) -> Result<(), String> {
    let part = file(folder).with_extension("part");
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        std::fs::create_dir_all(folder)?;
        // passwords are in it
        jiyu_net::own_file().create(true).truncate(true).open(&part)?.write_all(state.to_string().as_bytes())?;
        std::fs::rename(&part, file(folder))
    };
    write().map_err(|e| format!("The tunnel's config was not saved: {e}"))
}

/// What a connect with DNSTT runs: the picked tunnel's name, and its config as one of the user's own.
pub fn picked(folder: &Path) -> Result<(String, String), String> {
    of(folder, load(folder)["picked"].as_str().unwrap_or("dnstt"))
}

/// The same of the tunnel of `protocol`.
pub fn of(folder: &Path, protocol: &str) -> Result<(String, String), String> {
    let tunnel = &load(folder)["tunnels"][protocol];
    if !tunnel.is_object() {
        return Err(format!("{} has no config yet: Settings > DNSTT > Protocol", name(protocol)));
    }
    let content = config(tunnel, &Bank::load(folder).sorted())?;
    Ok((format!("{} · {}", name(protocol), title(tunnel)), content))
}

/// Makes `settings` ready for a download over the fetch route `mode`: with the picked tunnel's config, where that is DNSTT's.
pub fn for_route(settings: &mut Value, mode: &str, folder: &Path) -> Result<(), String> {
    if mode == "dnstt" {
        settings[jiyu_net::fetch::TUNNEL] = picked(folder)?.1.into();
    }
    Ok(())
}

fn name(protocol: &str) -> &'static str {
    PROTOCOLS.iter().find(|p| p.0 == protocol).map_or("DNSTT", |p| p.1)
}

fn title(tunnel: &Value) -> &str {
    let bridge = jiyu_net::tor::CHOICES.iter().find(|c| tunnel["bridge"] == c.0).map(|c| c.1);
    ["name", "domain"].iter().filter_map(|k| tunnel[k].as_str()).find(|s| !s.is_empty()).or(bridge).unwrap_or("no name")
}

/// A value as its field shows it.
fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

fn fields(protocol: &str, tunnel: &Value) -> Vec<TunnelField> {
    let shown = |f: &&Field| f.of.contains(&protocol) && f.with.is_none_or(|(k, v)| text(&tunnel[k]) == v);
    let one = |f: &Field| {
        let value = text(&tunnel[f.key]);
        let (kind, choices, picked) = match f.kind {
            Kind::Text => ("text", &[][..], 0),
            Kind::Long => ("long", &[][..], 0),
            Kind::Secret => ("secret", &[][..], 0),
            Kind::Number => ("number", &[][..], 0),
            Kind::Switch => ("switch", &[][..], 0),
            Kind::Pick(all) => ("pick", all, all.iter().position(|c| c.0 == value).unwrap_or(0)),
        };
        TunnelField {
            key: f.key.into(), label: f.label.into(), kind: kind.into(), text: value.into(), hint: f.hint.into(), picked: picked as i32,
            choices: ModelRc::new(VecModel::from(choices.iter().map(|c| c.1.into()).collect::<Vec<SharedString>>())),
        }
    };
    FIELDS.iter().filter(shown).map(one).collect()
}

/// Sets a field from what was typed or picked; whether other fields come or go with it.
fn set(protocol: &str, tunnel: &mut Value, key: &str, typed: &str) -> bool {
    let Some(f) = FIELDS.iter().find(|f| f.key == key && f.of.contains(&protocol)) else { return false };
    let typed = if key == "ssh_key" { typed } else { typed.trim() };
    let number = |s: &str| s.parse::<u64>().map(Value::from).or_else(|_| s.parse::<f64>().map(Value::from)).unwrap_or(Value::Null);
    let value = match f.kind {
        Kind::Switch => json!(typed == "true"),
        Kind::Number => number(typed),
        Kind::Pick(all) => {
            let value = typed.parse::<usize>().ok().and_then(|i| all.get(i)).map_or("", |c| c.0);
            if value.bytes().all(|b| b.is_ascii_digit()) { number(value) } else { value.into() }
        }
        _ => typed.into(),
    };
    if !tunnel.is_object() {
        *tunnel = json!({"protocol": protocol});
    }
    let t = tunnel.as_object_mut().expect("one");
    if value.is_null() || value == "" { t.remove(key); } else { t.insert(key.into(), value); }
    FIELDS.iter().any(|f| f.with.is_some_and(|w| w.0 == key))
}

/// A protocol's configs, the one that connects first.
fn all(state: &Value, protocol: &str) -> Vec<Value> {
    let others = state["others"][protocol].as_array().into_iter().flatten();
    [&state["tunnels"][protocol]].into_iter().filter(|t| t.is_object()).chain(others).cloned().collect()
}

/// The same put back; one with nothing in it is kept only as the first, where it is being written.
fn keep(state: &mut Value, protocol: &str, mut all: Vec<Value>) {
    let others = all.split_off(all.len().min(1)).into_iter().filter(|t| t.as_object().is_some_and(|t| t.len() > 1)).collect::<Vec<_>>();
    match all.pop() {
        Some(first) => state["tunnels"][protocol] = first,
        None => drop(state["tunnels"].as_object_mut().map(|t| t.remove(protocol))),
    }
    state["others"][protocol] = others.into();
}

/// Has the config at this place in the list connect; one past the last: a new one.
fn pick(state: &mut Value, protocol: &str, at: usize) {
    let mut all = all(state, protocol);
    if at < all.len() { all.swap(0, at) } else { all.insert(0, json!({"protocol": protocol})) }
    keep(state, protocol, all);
}

pub fn bind(ui: &AppWindow, folder: &Path) {
    let state = Rc::new(RefCell::new(load(folder)));
    rows(ui, &state.borrow());
    let folder = folder.to_path_buf();
    ui.on_tunnel_open({
        let (weak, state, folder) = (ui.as_weak(), state.clone(), folder.clone());
        move |protocol| {
            let (ui, mut state) = (weak.unwrap(), state.borrow_mut());
            state["picked"] = protocol.as_str().into();
            show(&ui, &state, save(&folder, &state));
        }
    });
    ui.on_tunnel_edited({
        let (weak, state, folder) = (ui.as_weak(), state.clone(), folder.clone());
        move |key, typed| {
            let (ui, mut state) = (weak.unwrap(), state.borrow_mut());
            let protocol = state["picked"].as_str().unwrap_or("dnstt").to_string();
            if key == CONFIG {
                pick(&mut state, &protocol, typed.parse().unwrap_or(0));
                return show(&ui, &state, save(&folder, &state));
            }
            let others = set(&protocol, &mut state["tunnels"][&protocol], &key, &typed);
            let saved = save(&folder, &state);
            // the fields made again only when it must be: what is typed in is one of them
            if others { show(&ui, &state, saved) } else { rows(&ui, &state); note(&ui, saved.err()) }
        }
    });
    ui.on_tunnel_clear({
        let (weak, state, folder) = (ui.as_weak(), state.clone(), folder.clone());
        move || {
            let (ui, mut state) = (weak.unwrap(), state.borrow_mut());
            let protocol = state["picked"].as_str().unwrap_or("dnstt").to_string();
            let left = all(&state, &protocol).into_iter().skip(1).collect();
            keep(&mut state, &protocol, left);
            show(&ui, &state, save(&folder, &state));
        }
    });
    let weak = ui.as_weak();
    ui.on_tunnel_read(move || {
        let (ui, mut state) = (weak.unwrap(), state.borrow_mut());
        match take(&mut state, &ui.get_tunnel_links(), ui.get_tunnel_secret().trim()) {
            Ok(Taken { protocol, configs, said }) => {
                if !configs.is_empty() {
                    if cfg!(target_os = "android") && ui.get_state() != "off" {
                        return note(&ui, Some("Disconnect first: there are configs of another kind here, for Home's list".into()));
                    }
                    ui.set_editing(-1);
                    ui.set_dialog_route(0);
                    ui.invoke_add_profile("SlipNet".into(), json!({"outbounds": configs}).to_string().into());
                }
                if let Some(protocol) = &protocol {
                    state["picked"] = protocol.as_str().into();
                }
                show(&ui, &state, save(&folder, &state));
                ui.set_tunnel_links("".into());
                ui.set_tunnel_secret("".into());
                if let Some(protocol) = protocol {
                    ui.set_tunnel_page(protocol.into());
                }
                if ui.get_tunnel_note().is_empty() {
                    ui.set_tunnel_note(said.into());
                }
            }
            Err(e) => note(&ui, Some(e)),
        }
    });
}

/// What some links brought: the first DNS tunnel's protocol, the configs that are none, and what to say.
struct Taken {
    protocol: Option<String>,
    configs: Vec<Value>,
    said: String,
}

/// Puts the tunnels of `links` in their protocols' places.
fn take(state: &mut Value, links: &str, secret: &str) -> Result<Taken, String> {
    let known = state["key"].as_str().unwrap_or("").to_string();
    // SlipNet's key is asked for once
    let secret = if secret.is_empty() { &known } else { secret };
    let (tunnels, mut notes) = read(links, secret)?;
    if secret.len() == 64 && links.to_ascii_lowercase().contains("slipnet-enc://") {
        state["key"] = secret.into();
    }
    let mut seen: Vec<String> = Vec::new();
    let (mut more, mut configs, mut others) = (0, Vec::new(), 0);
    for mut tunnel in tunnels {
        if let Some(Value::Array(all)) = tunnel.get_mut("outbounds").map(Value::take) {
            // a name for each, by which it is reached through the one before it
            let mut before = Value::Null;
            others += 1;
            for mut o in all {
                o["tag"] = format!("{} § {}", text(&o["tag"]), configs.len()).into();
                if !before.is_null() {
                    o["detour"] = before;
                }
                before = o["tag"].clone();
                configs.push(o);
            }
            continue;
        }
        let protocol = tunnel["protocol"].as_str().unwrap_or("").to_string();
        // how many resolvers is the user's own choice, no link has it
        let balance = &state["tunnels"][&protocol]["balance"];
        if !balance.is_null() {
            tunnel["balance"] = balance.clone();
        }
        // the one that is there stays among the others, but for the same one of before
        let mut all = all(state, &protocol);
        all.retain(|t| ["domain", "record", "engine", "through"].iter().any(|k| t[*k] != tunnel[*k]));
        let first = !seen.contains(&protocol);
        all.insert(if first { 0 } else { all.len() }, tunnel);
        keep(state, &protocol, all);
        if first { seen.push(protocol) } else { more += 1 }
    }
    let names: Vec<_> = seen.iter().map(|p| name(p)).collect();
    if more > 0 {
        notes.insert(0, format!("{more} more of the same protocols: pick one under Config, on their page"));
    }
    if others > 0 {
        notes.insert(0, format!("No DNS tunnel, so now in Home's configs, under Mine: {others}"));
    }
    if !names.is_empty() {
        notes.insert(0, format!("Read: {}", names.join(", ")));
    }
    Ok(Taken { protocol: seen.into_iter().next(), configs, said: notes.join("\n") })
}

fn note(ui: &AppWindow, failed: Option<String>) {
    ui.set_tunnel_failed(failed.is_some());
    ui.set_tunnel_note(failed.unwrap_or_default().into());
}

fn rows(ui: &AppWindow, state: &Value) {
    let picked = state["picked"].as_str().unwrap_or("dnstt");
    let rows: Vec<_> = PROTOCOLS.iter().map(|&(key, name)| {
        let tunnel = &state["tunnels"][key];
        let detail = if tunnel.is_object() { title(tunnel) } else { "No config yet" };
        TunnelRow { key: key.into(), name: name.into(), detail: detail.into(), picked: key == picked }
    }).collect();
    match ui.get_tunnel_rows().as_any().downcast_ref::<VecModel<TunnelRow>>().filter(|m| m.row_count() == rows.len()) {
        Some(model) => rows.into_iter().enumerate().for_each(|(i, r)| model.set_row_data(i, r)),
        None => ui.set_tunnel_rows(ModelRc::new(VecModel::from(rows))),
    }
}

fn show(ui: &AppWindow, state: &Value, saved: Result<(), String>) {
    rows(ui, state);
    let protocol = state["picked"].as_str().unwrap_or("dnstt");
    let tunnel = &state["tunnels"][protocol];
    let configs = all(state, protocol);
    let mut all_fields = fields(protocol, tunnel);
    if !configs.is_empty() {
        let names = configs.iter().map(|t| title(t).into()).chain(["New config".into()]).collect::<Vec<SharedString>>();
        all_fields.insert(0, TunnelField { key: CONFIG.into(), label: "Config".into(), kind: "pick".into(), choices: ModelRc::new(VecModel::from(names)), ..Default::default() });
    }
    ui.set_tunnel_fields(ModelRc::new(VecModel::from(all_fields)));
    ui.set_tunnel_name(name(protocol).into());
    ui.set_tunnel_ends(tunnel["expires"].as_u64().map_or(String::new(), |ms| ends(ms, std::time::SystemTime::now())).into());
    note(ui, saved.err());
}

/// The sender's end of a config, only said: it still connects after.
fn ends(at: u64, now: std::time::SystemTime) -> String {
    let past = now.duration_since(std::time::UNIX_EPOCH).is_ok_and(|n| n.as_millis() as u64 > at);
    format!("{} {}, by its sender", if past { "Ended" } else { "Ends" }, crate::rules::date(at as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiyu_net::dnstt::BALANCE;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn a_link_lands_on_its_protocol() {
        let toml = "DOMAINS = [\"v.example.com\"]\nENCRYPTION_KEY = \"k\"\n";
        let mut state = json!({"picked": "dnstt", "tunnels": {"masterdns": {"balance": 16, "name": "old"}}});
        let taken = take(&mut state, toml, "").unwrap();
        assert_eq!((taken.protocol.as_deref(), taken.said.as_str(), taken.configs.len()), (Some("masterdns"), "Read: MasterDNS", 0));
        assert_eq!(state["tunnels"]["masterdns"], json!({"protocol": "masterdns", "name": "v.example.com", "domain": "v.example.com", "key": "k", "balance": 16}));
        assert!(take(&mut state, "nothing", "").is_err());
        // SSH through an HTTP proxy, of version 21: a config of the usual kind, the second reached through the first
        let link = "slipnet://MjF8c3NofHh8cy5leGFtcGxlfHwwfDUwMDB8YmJyfDEwODB8MTI3LjAuMC4xfDB8fHx8MXx1fHB8MjJ8MHwxMjcuMC4wLjF8MHx8dWRwfHBhc3N3b3JkfHx8fDB8NDQzfHx8fDB8fDB8MHx8fHx8fHx8fHx8fHx8fHx8cC5leGFtcGxlfDMxMjh8fDB8L3wxfA==";
        let taken = take(&mut state, link, "").unwrap();
        assert_eq!((taken.protocol, taken.configs.len()), (None, 2));
        assert_eq!((&taken.configs[0]["server"], &taken.configs[1]["server"], &taken.configs[1]["detour"]), (&json!("p.example"), &json!("s.example"), &taken.configs[0]["tag"]));
        let config = jiyu_net::import::parse(&json!({"outbounds": taken.configs}).to_string()).unwrap();
        assert!(config["outbounds"][1]["detour"] == config["outbounds"][0]["tag"], "{config}");
    }

    #[test]
    fn a_protocol_keeps_several() {
        let toml = |domain: &str, key: &str| format!("DOMAINS = [\"{domain}\"]\nENCRYPTION_KEY = \"{key}\"\n");
        // as an older version left it
        let mut state = json!({"picked": "masterdns", "tunnels": {"masterdns": {"protocol": "masterdns", "domain": "a.example.com", "balance": 12}}});
        take(&mut state, &toml("b.example.com", "k"), "").unwrap();
        let names = |state: &Value| all(state, "masterdns").iter().map(|t| title(t).to_string()).collect::<Vec<_>>();
        assert_eq!((names(&state), &state["tunnels"]["masterdns"]["balance"]), (vec!["b.example.com".into(), "a.example.com".into()], &json!(12)));
        // the same again, with another key: in its own place
        take(&mut state, &toml("b.example.com", "new"), "").unwrap();
        assert_eq!((names(&state).len(), &state["tunnels"]["masterdns"]["key"]), (2, &json!("new")));
        pick(&mut state, "masterdns", 1);
        assert_eq!(names(&state), ["a.example.com", "b.example.com"]);
        // a new one, left with nothing in it
        pick(&mut state, "masterdns", 2);
        assert_eq!(names(&state), ["no name", "a.example.com", "b.example.com"]);
        pick(&mut state, "masterdns", 2);
        assert_eq!(names(&state), ["b.example.com", "a.example.com"]);
        let left = all(&state, "masterdns").into_iter().skip(1).collect();
        keep(&mut state, "masterdns", left);
        assert_eq!(names(&state), ["a.example.com"]);
        keep(&mut state, "masterdns", vec![]);
        assert!(names(&state).is_empty() && state["tunnels"]["masterdns"].is_null());
    }

    #[test]
    fn slipnets_tor_runs_on_ours() {
        use base64::Engine as _;
        let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
        let link = |said: &str| format!("slipnet://{}", b64(&["12|snowflake|My Tor|||0|5000|bbr|1080|127.0.0.1|0||||0|||22|0|127.0.0.1|0||udp|password||", &b64(said)].join("|")));
        let line = "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AbC/+ iat-mode=0";
        let mut state = json!({"picked": "dnstt", "tunnels": {}});
        for (said, expected) in [(line, json!({"bridge": "custom", "lines": line})), ("SMART", json!({"bridge": "auto"})), ("", json!({"bridge": "snowflake"}))] {
            let taken = take(&mut state, &link(said), "").unwrap();
            assert_eq!((taken.protocol.as_deref(), taken.said.as_str(), taken.configs.len()), (Some("tor"), "Read: Tor", 0));
            // no resolver is asked for
            let mut runs: Value = serde_json::from_str(&config(&state["tunnels"]["tor"], &[]).unwrap()).unwrap();
            jiyu_net::chain::supported(&runs.to_string(), &Value::Null).unwrap();
            let mut tor = runs["outbounds"][0].take();
            assert_eq!((tor["type"].take(), tor["tag"].take()), ("tor".into(), "My Tor".into()));
            tor.as_object_mut().unwrap().retain(|_, v| !v.is_null());
            assert_eq!(tor, expected);
        }
        let tunnel = &mut state["tunnels"]["tor"];
        let shown = |t: &Value| fields("tor", t).iter().map(|f| f.key.to_string()).collect::<Vec<_>>();
        assert_eq!(shown(tunnel), ["name", "bridge", "exit"]);
        let place = |all: &[(&str, &str)], key: &str| all.iter().position(|c| c.0 == key).unwrap().to_string();
        assert!(set("tor", tunnel, "bridge", &place(&jiyu_net::tor::CHOICES, "custom")));
        set("tor", tunnel, "exit", &place(&jiyu_net::tor::EXITS, "de"));
        assert_eq!((shown(tunnel).len(), &tunnel["exit"]), (4, &json!("de")));
        assert!(config(tunnel, &[]).is_err(), "bridges of one's own, and none are there");
    }

    #[test]
    fn fields_go_with_what_is_picked() {
        let mut t = Value::Null;
        assert!(!set("dnstt", &mut t, "domain", " t.example.com "));
        let has = |t: &Value, key: &str| fields("dnstt", t).iter().any(|f| f.key == key);
        assert!(!has(&t, "ssh_key"));
        assert!(set("dnstt", &mut t, "through", "1"));
        assert!(has(&t, "ssh_key") && !has(&t, "record"));
        set("dnstt", &mut t, "balance", "2");
        set("dnstt", &mut t, "payload", "x");
        set("dnstt", &mut t, "copies", "5");
        assert_eq!(t, json!({"protocol": "dnstt", "domain": "t.example.com", "through": "ssh", "balance": 16, "copies": 0}));
        // what only Jiyu's own server knows is there by its word alone
        let mut soar = json!({"protocol": "soar", "domain": "t.example.com", "key": "ab".repeat(32), "resolvers": "192.0.2.1"});
        let word = |t: &Value| serde_json::from_str::<Value>(&config(t, &[]).unwrap()).unwrap()["outbounds"][0]["jiyu_a"].clone();
        assert_eq!(word(&soar), "");
        set("soar", &mut soar, "jiyu_a", "1");
        assert_eq!((word(&soar), &soar["jiyu_a"]), (json!("fallback"), &json!("fallback")));
        set("soar", &mut soar, "jiyu_a", "0");
        assert!(soar["jiyu_a"].is_null());
        // CottenDNS's two protocols, and what only its own has
        let mut cotten = json!({"protocol": "masterdns", "domain": "t.example.com", "key": "k", "resolvers": "192.0.2.1"});
        let runs = |t: &Value| serde_json::from_str::<Value>(&config(t, &[]).unwrap()).unwrap()["outbounds"][0].clone();
        let shows = |t: &Value| fields("masterdns", t).iter().any(|f| f.key == "record");
        assert!(!shows(&cotten) && runs(&cotten)["engine"].is_null());
        assert!(set("masterdns", &mut cotten, "engine", "1") && shows(&cotten));
        set("masterdns", &mut cotten, "record", "1");
        assert_eq!((&runs(&cotten)["engine"], &runs(&cotten)["record"]), (&json!("cottendns"), &json!("cname")));
        set("masterdns", &mut cotten, "engine", "2");
        assert_eq!((&runs(&cotten)["type"], &runs(&cotten)["secret"]), (&json!("soardns"), &json!("k")));
        // every choice the engine offers is one of the page's
        let Kind::Pick(all) = FIELDS.iter().find(|f| f.key == "balance").unwrap().kind else { panic!() };
        assert!(BALANCE.iter().all(|n| all.iter().any(|c| c.0 == n.to_string())));
        assert_eq!(FIELDS.iter().filter(|f| f.key == "key" && f.of.contains(&"dnstt")).count(), 1);
    }

    #[test]
    fn an_end_is_only_said() {
        assert!(ends(4_102_444_800_000, UNIX_EPOCH).starts_with("Ends "));
        assert!(ends(1_709_164_800_000, UNIX_EPOCH + Duration::from_secs(1_800_000_000)).starts_with("Ended "));
    }
}
