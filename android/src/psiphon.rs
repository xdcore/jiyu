//! Psiphon's server list as the app got it, beside the one built in: a tunnel starts from both (jiyu_net::psiphon).

use base64::Engine;
use jiyu_net::psiphon::{LIST_URL, Server, built_in, read_servers};
use serde_json::Value;
use std::{path::{Path, PathBuf}, time::Duration};

fn file(data: &Path) -> PathBuf {
    data.join("psiphon_server_list")
}

/// Puts the list in `settings`, for what they connect or test with.
pub(crate) fn with_list(settings: &mut Value, data: &Path) {
    if let Ok(list) = std::fs::read(file(data)) {
        settings["unblocker"]["psiphon"]["server-list"] = base64::engine::general_purpose::STANDARD.encode(list).into();
    }
}

pub(crate) async fn servers(settings: &Value, data: &Path, refresh: bool) -> Result<Vec<Server>, String> {
    let file = file(data);
    if !refresh {
        return std::fs::read(file).map_or_else(|_| Ok(built_in()), |list| read_servers(&list));
    }
    let route = settings["unblocker"]["psiphon"]["fetch"]["mode"].as_str().unwrap_or_default();
    let mut core = settings.clone();
    crate::tunnels::for_route(&mut core, route, data)?;
    let route = jiyu_net::fetch::Route::open(&core, route, &data.join("warp.json")).await?;
    let (status, _, bytes) = route.get(LIST_URL, &[], Duration::from_secs(30)).await?;
    if status != 200 {
        return Err(format!("Psiphon: server list returned HTTP {status}."));
    }
    let servers = read_servers(&bytes).map_err(|e| format!("Psiphon: {e}."))?;
    let temporary = file.with_extension("tmp");
    std::fs::write(&temporary, bytes).and_then(|_| std::fs::rename(temporary, file))
        .map_err(|_| "Psiphon: could not save the server list.")?;
    Ok(servers)
}
