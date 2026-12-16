//! What Jiyu keeps between runs: its settings and profiles, as JSON in its config folder.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub dark: bool,
    pub start_on_login: bool,
    pub url_test: String,
    pub remote_dns: String,
    pub direct_dns: String,
    pub fake_dns: bool,
    /// The core's UDP noise level (`wireguard-noise`): off, light, …, custom.
    pub noise_level: String,
    pub noise_count: String,
    pub noise_size: String,
    pub noise_delay: String,
    /// What the profile starts on until a proxy is picked: lowest (ping) or last (connection).
    pub default_proxy: String,
    /// ipv4_only, prefer_ipv4 or prefer_ipv6
    pub ipv6_mode: String,
    /// The routing rules in their order, the built-in ones among them.
    pub rules: Vec<crate::rules::Rule>,
    /// MHR, the way through the user's Google Apps Script (hiddify-core config/mhr.go MHROptions).
    pub mhr: Mhr,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Mhr {
    pub deployment_ids: Vec<String>,
    /// Code.gs's AUTH_KEY, written into the Code.gs and worker.js the user saves
    pub auth_key: String,
    pub worker_url: String,
    /// The Google front; empty, the core's scanner finds one
    pub front: String,
    pub server_names: Vec<String>,
}

impl Default for Settings {
    // the current app's defaults; custom noise starts from the balanced preset
    fn default() -> Self {
        Self {
            dark: true,
            start_on_login: false,
            url_test: "https://1.1.1.1".into(),
            remote_dns: "1.1.1.1".into(),
            direct_dns: "1.1.1.1".into(),
            fake_dns: false,
            noise_level: "off".into(),
            noise_count: "4".into(),
            noise_size: "48-190".into(),
            noise_delay: "4".into(),
            default_proxy: "lowest".into(),
            ipv6_mode: "ipv4_only".into(),
            rules: crate::rules::default_rules(),
            mhr: Mhr::default(),
        }
    }
}

impl Settings {
    /// The core's settings (hiddify-core v2/config/hiddify_option.go); what is left out keeps the
    /// core's default.
    pub fn core_json(&self, tun: bool) -> String {
        let mut noise = json!({ "level": self.noise_level });
        if self.noise_level == "custom" {
            noise["count"] = json!(self.noise_count);
            noise["size"] = json!(self.noise_size);
            noise["delay"] = json!(self.noise_delay);
        }
        let mut v = json!({
            "enable-tun": tun,
            "enable-fake-dns": self.fake_dns,
            "wireguard-noise": noise,
            "default-proxy": self.default_proxy,
            "ipv6-mode": self.ipv6_mode,
            "route-rule": crate::rules::route_rule(&self.rules),
            "rule-set-files": crate::rules::rule_set_files(&self.rule_sets()),
            // the core makes MHR's certificate itself and adds where it is
            "mhr": {
                "deployment-ids": self.mhr.deployment_ids,
                "auth-key": self.mhr.auth_key,
                "worker-url": self.mhr.worker_url,
                "front-address": self.mhr.front,
                "server-names": self.mhr.server_names,
            },
        });
        // an emptied field keeps the core's default instead of an empty address
        for (key, value) in [
            ("connection-test-url", &self.url_test),
            ("remote-dns-address", &self.remote_dns),
            ("direct-dns-address", &self.direct_dns),
        ] {
            if !value.is_empty() {
                v[key] = json!(value);
            }
        }
        v.to_string()
    }

    /// The rule-sets the enabled rules use.
    pub fn rule_sets(&self) -> Vec<String> {
        crate::rules::rule_sets(&self.rules)
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    /// What the user gave, or what their subscription answered.
    pub content: String,
    /// The subscription it was downloaded from, or "" for one given as it is.
    pub url: String,
    /// The subscription's download: its user agent ("" the app's) and fetch route ("" straight).
    pub user_agent: String,
    pub route: String,
    /// What the subscription says is used and left.
    pub usage: Option<Usage>,
    /// The core's parse of content: the configs the list shows and its pages edit, null for a
    /// profile saved before it had them (parsed again then).
    pub parsed: serde_json::Value,
    /// The config connected, by its place among the configs (configs::entries).
    pub picked: usize,
}

/// A subscription's subscription-userinfo: bytes, and when it ends (Unix seconds, 0 never).
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Debug)]
pub struct Usage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Profiles {
    pub items: Vec<Profile>,
    pub selected: usize,
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("jiyu")
}

pub fn data_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("jiyu")
}

fn load<T: for<'a> Deserialize<'a> + Default>(name: &str) -> T {
    std::fs::read(config_dir().join(name))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save<T: Serialize>(name: &str, value: &T) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir())?;
    // written aside and renamed, so a crash mid-write never leaves half a file
    let path = config_dir().join(name);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(tmp, path)
}

pub fn load_settings() -> Settings {
    let mut s: Settings = load("settings.json");
    s.rules = crate::rules::with_builtins(std::mem::take(&mut s.rules));
    s
}
pub fn save_settings(s: &Settings) -> std::io::Result<()> {
    save("settings.json", s)
}
pub fn load_profiles() -> Profiles {
    load("profiles.json")
}
pub fn save_profiles(p: &Profiles) -> std::io::Result<()> {
    save("profiles.json", p)
}

/// Start when the user logs in: a desktop autostart entry (freedesktop, every Linux desktop).
// shortcut: Linux only, Windows needs its Run registry key when Jiyu builds there
pub fn set_start_on_login(on: bool) -> std::io::Result<()> {
    let dir = dirs::config_dir().unwrap_or_default().join("autostart");
    let file = dir.join("jiyu.desktop");
    if !on {
        return match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    std::fs::create_dir_all(&dir)?;
    let exe = std::env::current_exe()?;
    std::fs::write(
        file,
        format!("[Desktop Entry]\nType=Application\nName=Jiyu\nExec=\"{}\"\nX-GNOME-Autostart-enabled=true\n", exe.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_values_only_for_custom() {
        let mut s = Settings::default();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!(v["wireguard-noise"], json!({ "level": "off" }));
        s.noise_level = "custom".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(false)).unwrap();
        assert_eq!(v["wireguard-noise"]["size"], "48-190");
        assert_eq!(v["enable-tun"], false);
    }
}
