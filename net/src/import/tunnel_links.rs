use super::{link::{Link, server_addr, set}, wireguard};
use serde_json::{Value, json};

fn default<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() { fallback } else { value }
}

pub(super) fn aether(raw: &str) -> Result<Vec<Value>, String> {
    let link = Link::read(raw, 0)?;
    let get = |keys: &[&str]| link.get(keys);
    let name = link.tag("Aether");
    let mut outer = Vec::new();
    let mut inner = Vec::new();
    if !get(&["tor"]).is_empty() { return Err("Aether's Tor is not supported.".into()); }
    let mut proxy = json!({"type": "psiphon", "tag": name});
    set(&mut proxy, "egress_region", &get(&["region"]).to_ascii_uppercase());
    match get(&["psiphon"]) {
        "" => (),
        "only" => return Ok(vec![proxy]),
        "reverse" => outer.push(proxy),
        "chain" => inner.push(proxy),
        _ => return Err("Unsupported Aether carrier mode.".into()),
    }
    let through_tcp = !outer.is_empty();
    let original = if link.port == 0 { String::new() } else if link.host.contains(':') {
        format!("[{}]:{}", link.host, link.port)
    } else { format!("{}:{}", link.host, link.port) };
    let hops = match get(&["protocol"]) {
        "" | "wg" | "wireguard" | "warp" => vec![(false, original.as_str())],
        "masque" => vec![(true, original.as_str())],
        "gool" | "gool-classic" | "wiw" | "warp-in-warp" => vec![(false, get(&["outer"])), (false, get(&["inner"]))],
        "wg-over-masque" => vec![(true, get(&["outer"])), (false, get(&["inner"]))],
        "mim" | "masque-in-masque" => vec![(true, get(&["outer"])), (true, get(&["inner"]))],
        _ => return Err("Unsupported Aether protocol.".into()),
    };
    for (index, (masque, endpoint)) in hops.into_iter().enumerate() {
        if index == 0 && through_tcp && !masque { return Err("Aether requires MASQUE over a TCP carrier.".into()); }
        let mut w = Link::read("warp://", 443)?;
        w.name = name.into();
        let (server, port, _) = server_addr(endpoint, 443)?;
        w.host = server;
        w.port = port;
        w.params.insert("mode".into(), if masque { "masque" } else { "wg" }.into());
        w.params.insert("scan".into(), (index == 0 && !through_tcp && endpoint.is_empty()).to_string());
        if masque {
            w.params.insert("sni".into(), default(get(&["sni"]), "www.cloudflare.com").into());
            w.params.insert("vhttp".into(), if through_tcp { "h2" } else { default(get(&["transport"]), "h3") }.into());
        }
        let mut value = wireguard::warp(&w)?;
        value["unique_identifier"] = json!(format!("aether-{index}-{}", &link.host));
        outer.push(value);
    }
    outer.extend(inner);
    Ok(outer)
}
