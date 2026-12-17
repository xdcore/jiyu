//! Downloads in Rust over the settings' fetch routes, as the core's FetchUrl made them (a subscription,
//! Psiphon's list): straight or with the TLS tricks' fragments in Chrome's TLS, through WARP (a tunnel of
//! the app's own, jiyu_net::warp_link), or relayed by MHR. No core runs for them.

use crate::store::Settings;
use jiyu_net::fetch::{Way, get};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

/// The body and headers (names in lower case) of `url` over `mode` (Settings::fetch_mode's: "" straight,
/// fragment, warp, warp_masque, mhr), within `timeout` and a tunnel's start; Err unless 2xx.
pub async fn download(settings: &Settings, url: &str, user_agent: &str, mode: &str, timeout: Duration) -> Result<(Vec<u8>, HashMap<String, String>), String> {
    let core: Value = serde_json::from_str(&settings.core_json(false)).map_err(|e| e.to_string())?;
    let chrome = jiyu_net::tls::hello("chrome");
    let mut headers = vec![("accept", "*/*".to_string()), ("accept-language", "en-US,en;q=0.9".to_string())];
    if !user_agent.is_empty() {
        headers.push(("user-agent", user_agent.to_string()));
    }
    let (status, names, body) = match mode {
        "" | "direct" => get(&Way::Direct { hello: chrome, tricks: &Default::default() }, url, &headers, timeout).await?,
        "fragment" => {
            let tricks = jiyu_net::fragment::Tricks::from_settings(&core, true)?;
            get(&Way::Direct { hello: chrome, tricks: &tricks }, url, &headers, timeout).await?
        }
        "warp" | "warp_masque" => {
            let mut store = jiyu_net::warp_link::Store::open(crate::store::data_dir().join("warp.json"));
            let stack = tokio::time::timeout(Duration::from_secs(60), jiyu_net::warp_link::open(&core, mode == "warp_masque", &mut store))
                .await
                .map_err(|_| "WARP: no tunnel in 60 s".to_string())??;
            get(&Way::Over { stack: &stack, hello: chrome }, url, &headers, timeout).await?
        }
        "mhr" => {
            let relay = jiyu_net::mhr::Relay::new(jiyu_net::mhr::Options::from_settings(&core)?, jiyu_net::mhr::plain_dial());
            // the front's scan comes first
            get(&Way::Mhr(&relay), url, &headers, timeout + Duration::from_secs(30)).await?
        }
        other => return Err(format!("the fetch route {other}")),
    };
    if !(200..300).contains(&status) {
        return Err(format!("the server answered HTTP {status}"));
    }
    let mut headers = HashMap::new();
    for (name, value) in names {
        headers.entry(name.to_lowercase()).or_insert(value);
    }
    Ok((body, headers))
}
