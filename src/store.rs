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
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub name: String,
    /// As the user gave it: a WireGuard config file or a wg:// link. The core parses it at connect.
    pub content: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Profiles {
    pub items: Vec<Profile>,
    pub selected: usize,
}

/// Only WireGuard for now: a wg-quick file or a wg:// / wireguard:// link.
pub fn is_wireguard(content: &str) -> bool {
    let c = content.trim();
    c.contains("[Interface]") || c.starts_with("wg://") || c.starts_with("wireguard://")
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
    load("settings.json")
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
    fn wireguard_only() {
        assert!(is_wireguard("[Interface]\nPrivateKey = x\n[Peer]\n"));
        assert!(is_wireguard("  wg://1.2.3.4:222/?pk=a"));
        assert!(!is_wireguard("vless://uuid@host:443"));
    }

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
