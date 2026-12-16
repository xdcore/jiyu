//! A profile's configs, one by one as v2rayNG has them: the proxies of the core's parse of the
//! profile (its outbounds and endpoints), each shown, picked and edited on its own, and connected
//! alone with only what it goes through (its detours).

use serde_json::{Map, Value, json};

const LISTS: [&str; 2] = ["outbounds", "endpoints"];
// not configs: the groups and the special outbounds a parse may hold
const NOT_PROXIES: [&str; 6] = ["selector", "urltest", "balancer", "direct", "block", "dns"];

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
                .filter(|(_, o)| !NOT_PROXIES.contains(&o["type"].as_str().unwrap_or("")))
                .map(move |(index, _)| Entry { list, index })
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn get(parsed: &Value, e: Entry) -> &Value {
    &parsed[e.list][e.index]
}

/// A config's name: its tag without the parser's " § n".
pub fn name(config: &Value) -> String {
    let tag = config["tag"].as_str().unwrap_or("");
    tag.rsplit_once(" § ").map_or(tag, |(name, _)| name).trim().to_string()
}

/// type · server:port, as the list shows a config under its name.
pub fn summary(config: &Value) -> String {
    let kind = config["type"].as_str().unwrap_or("?");
    match (config["server"].as_str().filter(|s| !s.is_empty()), config["server_port"].as_u64()) {
        (Some(server), Some(port)) => format!("{kind} · {server}:{port}"),
        (Some(server), None) => format!("{kind} · {server}"),
        _ => kind.to_string(),
    }
}

/// The config at e alone, with the configs it goes through (detour, each in turn), as a profile the
/// core runs: connected, only it runs.
pub fn single(parsed: &Value, e: Entry) -> Value {
    let mut out = json!({ "outbounds": [], "endpoints": [] });
    let mut next = Some(get(parsed, e).clone());
    let mut seen: Vec<String> = vec![];
    while let Some(config) = next.take() {
        let tag = config["tag"].as_str().unwrap_or("").to_string();
        if seen.contains(&tag) {
            break; // a loop of detours: the core says what is wrong with it
        }
        seen.push(tag);
        let detour = config["detour"].as_str().map(String::from);
        let list = LISTS.iter().find(|&&l| parsed[l].as_array().is_some_and(|a| a.iter().any(|o| o["tag"] == config["tag"])));
        out[list.copied().unwrap_or("outbounds")].as_array_mut().unwrap().push(config);
        next = detour.and_then(|d| LISTS.iter().find_map(|&l| parsed[l].as_array()?.iter().find(|o| o["tag"] == d.as_str()).cloned()));
    }
    out
}

/// A field of a config's page: where it is in the config (dots between keys, numbers for places in
/// a list), its value as text, and its kind: string, number, bool, or list (of strings, one a line).
#[derive(Clone, PartialEq, Debug)]
pub struct Field {
    pub path: String,
    pub text: String,
    pub kind: &'static str,
}

/// Every value of a config as a field, in its order; its type and tag are its page's title.
pub fn fields(config: &Value) -> Vec<Field> {
    let mut out = vec![];
    if let Value::Object(map) = config {
        for (key, value) in map {
            if key != "type" && key != "tag" {
                flatten(key, value, &mut out);
            }
        }
    }
    out
}

fn flatten(path: &str, value: &Value, out: &mut Vec<Field>) {
    let field = |text: String, kind| Field { path: path.to_string(), text, kind };
    match value {
        Value::Object(map) => map.iter().for_each(|(k, v)| flatten(&format!("{path}.{k}"), v, out)),
        Value::Array(items) if items.iter().all(|i| i.is_string()) => {
            out.push(field(items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n"), "list"))
        }
        Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| flatten(&format!("{path}.{i}"), v, out)),
        Value::Bool(b) => out.push(field(b.to_string(), "bool")),
        Value::Number(n) => out.push(field(n.to_string(), "number")),
        Value::String(s) => out.push(field(s.clone(), "string")),
        Value::Null => {}
    }
}

/// Sets a field of a config from the page's text; a number that does not read as one is refused.
pub fn set(config: &mut Value, field: &Field, text: &str) -> Result<(), String> {
    let value = match field.kind {
        "bool" => json!(text == "true"),
        "number" => {
            let n: serde_json::Number = text.trim().parse().map_err(|_| format!("{} must be a number", field.path))?;
            Value::Number(n)
        }
        "list" => json!(text.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>()),
        _ => json!(text),
    };
    let mut at = config;
    for key in field.path.split('.') {
        at = match key.parse::<usize>() {
            Ok(i) if at.is_array() => &mut at[i],
            _ => {
                if !at.is_object() {
                    *at = Value::Object(Map::new());
                }
                at.as_object_mut().unwrap().entry(key).or_insert(Value::Null)
            }
        };
    }
    *at = value;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn fields_round_trip() {
        let mut c = get(&parse(), entries(&parse())[0]).clone();
        let f = fields(&c);
        let by = |p: &str| f.iter().find(|x| x.path == p).unwrap().clone();
        assert_eq!(by("tls.alpn").text, "h2\nhttp/1.1");
        assert_eq!(by("finalmask.tcp.0.type").text, "fragment");
        set(&mut c, &by("server_port"), "8443").unwrap();
        set(&mut c, &by("tls.enabled"), "false").unwrap();
        set(&mut c, &by("tls.alpn"), "h3\n").unwrap();
        set(&mut c, &by("finalmask.tcp.0.type"), "noise").unwrap();
        assert!(set(&mut c, &by("server_port"), "x").is_err());
        assert_eq!(c["server_port"], 8443);
        assert_eq!(c["tls"], json!({"enabled": false, "alpn": ["h3"]}));
        assert_eq!(c["finalmask"]["tcp"][0]["type"], "noise");
    }
}
