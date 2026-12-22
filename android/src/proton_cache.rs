use serde_json::Value;
use std::{fs, io, path::Path};

const FILE: &str = "proton-servers.json";

pub(crate) fn load(data: &Path, account: &Value) -> Value {
    if account["session"].is_null() || account["server_cache"] != true {
        return Value::Null;
    }
    fs::read(data.join(FILE)).ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(|v| v["servers"].as_array().is_some_and(|s| !s.is_empty()))
        .unwrap_or_default()
}

pub(crate) fn save(data: &Path, reply: &Value) -> io::Result<()> {
    let tmp = data.join("proton-servers.tmp");
    let mut cache = std::collections::BTreeMap::new();
    for key in ["servers", "plan_name", "loads_known", "max_tier",
                "wireguard_udp_ports", "wireguard_tcp_ports", "wireguard_tls_ports"] {
        cache.insert(key, &reply[key]);
    }
    fs::write(&tmp, serde_json::to_vec(&cache)?)?;
    fs::rename(tmp, data.join(FILE))
}

pub(crate) fn clear(data: &Path) {
    let _ = fs::remove_file(data.join(FILE));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn restores_only_the_signed_in_accounts_list_without_tokens() {
        let dir = std::env::temp_dir().join(format!("proton-cache-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let account = json!({"session":{}, "server_cache":true});
        let reply = json!({"servers":[{"id":"one"}], "session":{"access_token":"secret"},
            "wireguard_udp_ports":[1], "wireguard_tcp_ports":[2], "wireguard_tls_ports":[3]});
        save(&dir, &reply).unwrap();
        let saved = load(&dir, &account);
        assert_eq!(saved["servers"], reply["servers"]);
        for kind in ["udp", "tcp", "tls"] {
            let key = format!("wireguard_{kind}_ports");
            assert_eq!(saved[&key], reply[&key]);
        }
        assert!(!saved.to_string().contains("secret"));
        assert!(load(&dir, &json!({"session":{}})).is_null());
        fs::write(dir.join(FILE), b"{").unwrap();
        assert!(load(&dir, &account).is_null());
        clear(&dir);
        fs::remove_dir(dir).unwrap();
    }
}
