use jiyu_net::{chain, config, fetch};
use serde_json::{Value, json};
use std::time::Duration;

/// Where an entry that goes through others keeps the config it is of.
const CONFIG: &str = "$config";

/// A profile's entry as a config of its own.
pub fn single(entry: &Value) -> String {
    match &entry[CONFIG] {
        Value::Null => json!({"outbounds": [entry]}).to_string(),
        config => config.to_string(),
    }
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

pub async fn import(input: String) -> Result<(String, Vec<Value>), String> {
    let input = input.trim();
    if !input.contains('\n') && (input.starts_with("https://") || input.starts_with("http://")) {
        let headers = [("user-agent", fetch::SUBSCRIPTION_AGENT.to_owned()), ("accept", "*/*".into())];
        let (status, _, body) = fetch::Route::Direct(Default::default())
            .get(input, &headers, Duration::from_secs(30)).await
            .map_err(|_| "Subscription download failed.")?;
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
    fn panel_links_reach_the_engine() {
        assert!(fetch::SUBSCRIPTION_AGENT.starts_with("Jiyu/"));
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
        let (_, list) = import(input).await.unwrap();
        let mut xhttp = 0;
        for o in &list {
            if o["transport"]["type"] == "xhttp" {
                xhttp += 1;
            }
        }
        println!("Accepted {} proxies, including {xhttp} XHTTP", list.len());
    }
}
