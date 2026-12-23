//! Downloads in Rust over the settings' fetch routes, as the core's FetchUrl made them (a subscription,
//! Psiphon's list): straight or with the TLS tricks' fragments in Chrome's TLS, through WARP (a tunnel of
//! the app's own, jiyu_net::warp_link), Tor or the DNS tunnel picked, or relayed by MHR. No core runs for them.

use crate::store::Settings;
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

/// The core's settings, ready for a download over `mode` (Settings::fetch_mode's of a jiyu_net::fetch::ROUTES key).
pub fn core(settings: &Settings, mode: &str) -> Result<Value, String> {
    let mut core = serde_json::from_str(&settings.core_json(false)).map_err(|e| e.to_string())?;
    crate::tunnels::for_route(&mut core, mode, &crate::store::data_dir())?;
    Ok(core)
}

/// The body and headers (names in lower case) of `url` over `mode`, within `timeout` and a tunnel's start; Err unless 2xx.
pub async fn download(settings: &Settings, url: &str, user_agent: &str, mode: &str, timeout: Duration) -> Result<(Vec<u8>, HashMap<String, String>), String> {
    let core = core(settings, mode)?;
    let mut headers = vec![("accept", "*/*".to_string()), ("accept-language", "en-US,en;q=0.9".to_string())];
    if !user_agent.is_empty() {
        headers.push(("user-agent", user_agent.to_string()));
    }
    let route = jiyu_net::fetch::Route::open(&core, mode, &crate::store::data_dir().join("warp.json")).await?;
    let (status, names, body) = route.get(url, &headers, timeout).await?;
    if !(200..300).contains(&status) {
        return Err(format!("the server answered HTTP {status}"));
    }
    let mut headers = HashMap::new();
    for (name, value) in names {
        headers.entry(name.to_lowercase()).or_insert(value);
    }
    Ok((body, headers))
}
