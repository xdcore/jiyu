use jiyu_net::{chain, config, fetch};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

/// Where an entry that goes through others keeps the config it is of.
const CONFIG: &str = "$config";

/// A profile's entry as a config of its own.
pub fn single(entry: &Value) -> String {
    match &entry[CONFIG] {
        Value::Null => json!({"outbounds": [entry]}).to_string(),
        config => config.to_string(),
    }
}

/// An entry as others are given it, and what is said of that.
pub fn shared(entry: &Value) -> Option<(String, String)> {
    let parsed: Value = serde_json::from_str(&single(entry)).ok()?;
    let own = crate::configs::entries(&parsed).into_iter().find(|&e| crate::configs::get(&parsed, e)["tag"] == entry["tag"])?;
    Some(crate::configs::shared("", &parsed, own))
}

/// `new` in the place of `old`, in the config it is of too; Err: why it cannot run.
pub fn edited(mut new: Value, old: &Value) -> Result<Value, String> {
    if let Some(mut config) = new.as_object_mut().and_then(|entry| entry.remove(CONFIG)) {
        for list in ["outbounds", "endpoints"] {
            for entry in config[list].as_array_mut().into_iter().flatten().filter(|e| e["tag"] == old["tag"]) {
                *entry = new.clone();
            }
        }
        new[CONFIG] = config;
    }
    chain::supported(&single(&new), &Value::Null)?;
    Ok(new)
}

/// The entries the engine runs, the same as on Linux.
pub fn parse(body: &str) -> Result<Vec<Value>, String> {
    let parsed = jiyu_net::import::parse(body)?;
    let mut why = None;
    let mut list = Vec::new();
    for name in ["outbounds", "endpoints"] {
        for entry in parsed[name].as_array().into_iter().flatten().filter(|e| config::is_proxy(e)) {
            let alone = config::single(&parsed, name, entry);
            match chain::supported(&alone.to_string(), &Value::Null) {
                Ok(()) => {
                    let mut entry = entry.clone();
                    if entry["detour"].is_string() {
                        entry[CONFIG] = alone;
                    }
                    list.push(entry);
                }
                Err(e) => {
                    why.get_or_insert(e);
                }
            }
        }
    }
    if list.is_empty() {
        return Err(why.unwrap_or_else(|| "This profile has no proxy.".into()));
    }
    Ok(list)
}

/// Whether it is a subscription's link, to be downloaded.
pub fn is_link(input: &str) -> bool {
    let input = input.trim();
    !input.contains('\n') && (input.starts_with("https://") || input.starts_with("http://"))
}

/// `agent`: who a subscription is asked for as, as a profile keeps it; `mode`: the fetch route it is downloaded by, with these settings, ready for it, and the app's folder.
pub async fn import(input: String, agent: &str, mode: &str, settings: Value, data: &Path) -> Result<(String, Vec<Value>), String> {
    let input = input.trim();
    if is_link(input) {
        let headers = [("user-agent", fetch::agent(agent).to_owned()), ("accept", "*/*".into())];
        let name = fetch::ROUTES.iter().rev().find(|r| mode.starts_with(r.0)).map_or("Direct", |r| r.1);
        let route = fetch::Route::open(&settings, mode, &data.join("warp.json")).await.map_err(|e| format!("{name}: {e}"))?;
        let (status, _, body) = route.get(input, &headers, Duration::from_secs(30)).await
            .map_err(|_| if name == "Direct" { "Subscription download failed.".into() } else { format!("Subscription download through {name} failed.") })?;
        if !(200..300).contains(&status) {
            return Err(format!("Subscription returned HTTP {status}."));
        }
        Ok((input.to_string(), parse(&String::from_utf8_lossy(&body))?))
    } else {
        Ok((String::new(), parse(input)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn an_entry_is_shared_as_a_link_or_whole() {
        let entry = &parse("trojan://p@a.test:443?sni=s.test#one").unwrap()[0];
        assert_eq!(shared(entry).unwrap().0, "trojan://p@a.test:443?security=tls&sni=s.test&type=tcp#one");
        // one through another: both, as the engine runs them
        let chained = parse("trojan://p@a.test:443#in -> trojan://q@b.test:443#out").unwrap();
        let entry = chained.iter().find(|e| e["detour"].is_string()).unwrap();
        let (text, said) = shared(entry).unwrap();
        assert!(text.contains("a.test") && text.contains("b.test") && said.contains("JSON"), "{said} {text}");
    }

    #[test]
    fn panel_links_reach_the_engine() {
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1; 1184]);
        let link = format!("vless://b831381d-6324-4d53-ad4f-8cda48b30811@h.test:443?encryption=mlkem768x25519plus.native.0rtt.{key}&security=none&type=xhttp&headerType=none&path=%2Fpath&host=c.test&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#A");
        let body = base64::engine::general_purpose::STANDARD.encode(format!("{link}\ntrojan://t@h.test:443#B"));
        let list = parse(&body).unwrap();
        assert_eq!(list.len(), 2);
        chain::supported(&single(&list[0]), &Value::Null).unwrap();
        assert_eq!(list[0]["transport"]["type"], "xhttp");
        assert_eq!(list[0]["transport"]["xPaddingBytes"], "100-1000");
        let chained = parse(&format!("{link} -> trojan://t@h.test")).unwrap();
        assert_eq!(chained.iter().map(|e| config::hops(&single(e)).unwrap().len()).collect::<Vec<_>>(), [1, 2], "one alone, one through it");
    }

    #[test]
    fn a_config_edited_is_what_connects() {
        let list = parse("trojan://t@h.test:443?security=tls#A -> trojan://t@h2.test:443?security=tls#B").unwrap();
        // the one that goes through the other
        let old = list.iter().find(|e| !e[CONFIG].is_null()).unwrap();
        let mut new = old.clone();
        (new["server"], new["tag"]) = ("new.test".into(), "C § 1".into());
        let new = edited(new, old).unwrap();
        let hops = config::hops(&single(&new)).unwrap();
        assert_eq!((hops.len(), hops[0]["server"].as_str(), hops[0]["tag"].as_str()), (2, Some("new.test"), Some("C § 1")));
        let mut wrong = list[0].clone();
        wrong.as_object_mut().unwrap().remove("server");
        assert!(edited(wrong, &list[0]).unwrap_err().contains("server"));
    }

    #[test]
    fn everything_the_engine_runs_is_listed() {
        let key = "YNXtAzepDqRv9H52osJVDQnznT5AL11eGFTK9ZPVtWU=";
        let wg = json!({"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"], "private_key": key,
            "peers": [{"address": "192.0.2.1", "port": 51820, "public_key": key, "allowed_ips": ["0.0.0.0/0"]}]});
        let proxy = |kind: &str| json!({"type": kind, "tag": kind, "server": "h.test", "server_port": 1080});
        let body = json!({"outbounds": [proxy("socks"), proxy("http"), proxy("mystery"), {"type": "direct", "tag": "d"}], "endpoints": [wg]});
        let list = parse(&body.to_string()).unwrap();
        assert_eq!(list.iter().map(|e| e["type"].as_str().unwrap()).collect::<Vec<_>>(), ["socks", "http", "wireguard"]);
        let only = json!({"outbounds": [proxy("mystery")]});
        assert!(parse(&only.to_string()).unwrap_err().contains("mystery"), "said by name");
    }

    /// LINKS contains a panel response or a subscription URL. Print only counts.
    #[tokio::test]
    #[ignore]
    async fn panel_response() {
        let input = std::fs::read_to_string(std::env::var("LINKS").unwrap()).unwrap();
        let (_, list) = import(input, "", "", Value::Null, Path::new("")).await.unwrap();
        let mut xhttp = 0;
        for o in &list {
            if o["transport"]["type"] == "xhttp" {
                xhttp += 1;
            }
        }
        println!("Accepted {} proxies, including {xhttp} XHTTP", list.len());
    }
}
