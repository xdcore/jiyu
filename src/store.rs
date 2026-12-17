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
    pub inbound: Inbound,
    /// The fragment page: the current app's TLS tricks, without its padding and mixed SNI case.
    pub tls_tricks: TlsTricks,
    /// The uTLS fingerprint every TLS handshake imitates (crate::utls); "" Auto, the core's pick.
    pub tls_fingerprint: String,
    /// The core's region: ir, or other for elsewhere; Argo's public servers are the region's.
    pub region: String,
    pub argo: Argo,
    /// What a connect adds for its profile, never saved: the built-in profile it is ("argo"), and for
    /// Argo the server list the app got and the servers its test found working, the fastest first.
    #[serde(skip)]
    pub builtin_profile: String,
    #[serde(skip)]
    pub argo_list: String,
    #[serde(skip)]
    pub argo_preferred: Vec<String>,
}

/// The Argo profile's settings (hiddify-core config/argo.go ArgoOptions): ArgoVPN's network, its
/// protocol, and how its server list is reached while no VPN runs.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Argo {
    /// public, bridge or falcon
    pub network: String,
    /// "A" VMess over WebSocket, "B" over gRPC
    pub protocol: String,
    /// the bridge text, for the bridge network
    pub bridge: String,
    /// the user's own domain, for falcon
    pub domain: String,
    /// the public server picked; "" Auto, the first that answers
    pub server: String,
    /// a fetch route (crate::profile::ROUTES): "" direct
    pub fetch_route: String,
}

impl Default for Argo {
    fn default() -> Self {
        Self {
            network: "public".into(),
            protocol: "A".into(),
            bridge: String::new(),
            domain: String::new(),
            server: String::new(),
            fetch_route: String::new(),
        }
    }
}

/// The ClientHello's and the TCP segments' fragment and the OOB byte (hiddify-core config
/// hiddify_option.go TLSTricks); ranges "a" or "a-b" as crate::tricks checks them.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct TlsTricks {
    pub hello: bool,
    /// "" tiny TLS records, "sni" one cut inside the server name
    pub method: String,
    pub size: String,
    pub sleep: String,
    /// at most this many pieces, "" no limit
    pub max_split: String,
    pub segments: bool,
    pub segment_packets: String,
    pub segment_size: String,
    pub segment_sleep: String,
    pub segment_max_split: String,
    pub oob: bool,
    /// "0, 65, 0x41": one byte with each of the first pieces
    pub oob_bytes: String,
}

impl Default for TlsTricks {
    // the current app's defaults (config_option_repository.dart TlsTricksPrefs)
    fn default() -> Self {
        Self {
            hello: false,
            method: String::new(),
            size: "10-30".into(),
            sleep: "2-8".into(),
            max_split: String::new(),
            segments: false,
            segment_packets: "1-3".into(),
            segment_size: "10-100".into(),
            segment_sleep: "10-20".into(),
            segment_max_split: String::new(),
            oob: false,
            oob_bytes: "0".into(),
        }
    }
}

/// How apps reach the tunnel: the mode, the TUN and the local ports (hiddify-core config
/// hiddify_option.go InboundOptions, MuxOptions); the current app's Settings > Inbound.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Inbound {
    /// proxy, system-proxy, vpn or router (Linux: the whole network this device routes)
    pub mode: String,
    pub strict_route: bool,
    pub terminate_tcp: bool,
    pub kill_switch: bool,
    /// The TUN's stack: sing15, mixed, system or gvisor.
    pub tun_stack: String,
    /// The most a WireGuard tunnel's MTU is; 0 automatic.
    pub wireguard_mtu: u32,
    pub mixed_port: u16,
    pub mixed_on: bool,
    pub local_proxy_in_vpn: bool,
    pub local_proxy_auth: bool,
    /// The password (user "hiddify") of the sharing port, and of the local port with local_proxy_auth;
    /// empty, at the user's own risk, the ports ask for none.
    pub secret: String,
    pub lan_sharing: bool,
    pub lan_port: u16,
    pub tproxy_port: u16,
    pub tproxy_on: bool,
    pub redirect_port: u16,
    pub redirect_on: bool,
    pub direct_port: u16,
    pub direct_on: bool,
    pub mux: bool,
    /// h2mux, smux or yamux
    pub mux_protocol: String,
    pub mux_streams: u32,
    pub mux_padding: bool,
}

impl Default for Inbound {
    // the current app's defaults; every install gets a secret (its PreferencesVersion4Migration), and
    // one removed stays removed: only a missing field makes a new one
    fn default() -> Self {
        Self {
            mode: "vpn".into(),
            strict_route: true,
            terminate_tcp: false,
            kill_switch: false,
            tun_stack: "sing15".into(),
            wireguard_mtu: 0,
            mixed_port: 12334,
            mixed_on: true,
            local_proxy_in_vpn: false,
            local_proxy_auth: false,
            secret: new_secret(),
            lan_sharing: false,
            lan_port: 12338,
            tproxy_port: 12335,
            tproxy_on: false,
            redirect_port: 12336,
            redirect_on: false,
            direct_port: 12337,
            direct_on: false,
            mux: false,
            mux_protocol: "h2mux".into(),
            mux_streams: 8,
            mux_padding: false,
        }
    }
}

impl Inbound {
    /// The modes with the TUN, which the VPN service runs.
    pub fn vpn(&self) -> bool {
        self.mode == "vpn" || self.mode == "router"
    }
}

/// A new proxy secret as the current app makes it (proxy_secret.dart): 8 characters without the
/// ones read alike (0/O, 1/l/I), a dash after the fourth.
pub fn new_secret() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::new();
    while out.len() < 9 {
        let mut b = [0u8; 16];
        // shortcut: no secret if the system has no randomness, which a running desktop always has
        if getrandom::fill(&mut b).is_err() {
            return String::new();
        }
        // bytes past the last whole round of the alphabet are dropped, so every character is as likely
        for &x in b.iter().filter(|&&x| (x as usize) < 256 / ALPHABET.len() * ALPHABET.len()) {
            if out.len() == 4 {
                out.push('-');
            }
            if out.len() < 9 {
                out.push(ALPHABET[x as usize % ALPHABET.len()] as char);
            }
        }
    }
    out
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
            inbound: Inbound::default(),
            tls_tricks: TlsTricks::default(),
            tls_fingerprint: String::new(),
            // Jiyu's rules start with Iran's, so its users are Iran's
            region: "ir".into(),
            argo: Argo::default(),
            builtin_profile: String::new(),
            argo_list: String::new(),
            argo_preferred: Vec::new(),
        }
    }
}

impl Settings {
    /// The core's settings (hiddify-core v2/config/hiddify_option.go); what is left out keeps the
    /// core's default. service: for the VPN service's engine, which runs the connection; Jiyu's own
    /// core only builds profiles and downloads, and must never take the TUN or the system proxy.
    pub fn core_json(&self, service: bool) -> String {
        let (i, t) = (&self.inbound, &self.tls_tricks);
        let mut noise = json!({ "level": self.noise_level });
        if self.noise_level == "custom" {
            noise["count"] = json!(self.noise_count);
            noise["size"] = json!(self.noise_size);
            noise["delay"] = json!(self.noise_delay);
        }
        let mut v = json!({
            "enable-tun": service && i.vpn(),
            "router-mode": service && i.mode == "router",
            "set-system-proxy": service && i.mode == "system-proxy",
            "strict-route": i.strict_route,
            "terminate-tcp": i.terminate_tcp,
            "kill-switch": i.kill_switch,
            "tun-implementation": i.tun_stack,
            "wireguard-mtu": i.wireguard_mtu,
            "mixed-port": i.mixed_port,
            "enable-mixed-port": i.mixed_on,
            "local-proxy-in-vpn": i.local_proxy_in_vpn,
            "local-proxy-auth": i.local_proxy_auth,
            "lan-sharing-password": i.secret,
            "allow-connection-from-lan": i.lan_sharing,
            "lan-sharing-port": i.lan_port,
            "tproxy-port": i.tproxy_port,
            "enable-tproxy-port": i.tproxy_on,
            "redirect-port": i.redirect_port,
            "enable-redirect-port": i.redirect_on,
            "direct-port": i.direct_port,
            "enable-direct-port": i.direct_on,
            // padding and mixed SNI case are left out: the core's default, off
            "tls-tricks": {
                "enable-fragment": t.hello,
                "fragment-method": t.method,
                "fragment-size": t.size,
                "fragment-sleep": t.sleep,
                "fragment-max-split": t.max_split,
                "enable-segment-fragment": t.segments,
                "segment-packets": t.segment_packets,
                "segment-size": t.segment_size,
                "segment-sleep": t.segment_sleep,
                "segment-max-split": t.segment_max_split,
                "enable-oob": t.oob,
                "oob-bytes": t.oob_bytes,
            },
            "tls-fingerprint": self.tls_fingerprint,
            "region": self.region,
            "argo": {
                "network": self.argo.network,
                "protocol": self.argo.protocol,
                "bridge": self.argo.bridge.trim(),
                "domain": self.argo.domain.trim(),
                "server": self.argo.server,
                "fetch": { "mode": self.argo.fetch_route },
                "config": self.argo_list,
                "preferred": self.argo_preferred,
            },
            "mux": {
                "enable": i.mux,
                "protocol": i.mux_protocol,
                "max-streams": i.mux_streams,
                "padding": i.mux_padding,
            },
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
        // the profile the core builds from the settings, its saved config a placeholder
        if !self.builtin_profile.is_empty() {
            v["builtin-profile"] = json!(self.builtin_profile);
        }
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
    /// The built-in profile that connects instead of items[selected] ("argo", crate::argo); "" none.
    pub builtin: String,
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

    #[test]
    fn modes_reach_only_the_service() {
        let mut s = Settings::default();
        s.inbound.mode = "router".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!((v["enable-tun"].clone(), v["router-mode"].clone()), (json!(true), json!(true)));
        let v: serde_json::Value = serde_json::from_str(&s.core_json(false)).unwrap();
        assert_eq!((v["enable-tun"].clone(), v["router-mode"].clone()), (json!(false), json!(false)));
        s.inbound.mode = "system-proxy".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!((v["enable-tun"].clone(), v["set-system-proxy"].clone()), (json!(false), json!(true)));
        assert_eq!(v["mux"]["max-streams"], 8);
    }

    #[test]
    fn tricks_and_fingerprint_reach_the_core() {
        let mut s = Settings::default();
        s.tls_tricks.hello = true;
        s.tls_fingerprint = "hellofirefox_120".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!(v["tls-tricks"]["enable-fragment"], true);
        assert_eq!(v["tls-tricks"]["fragment-size"], "10-30");
        assert_eq!(v["tls-tricks"]["segment-max-split"], "");
        assert!(v["tls-tricks"].get("enable-padding").is_none() && v["tls-tricks"].get("mixed-sni-case").is_none());
        assert_eq!(v["tls-fingerprint"], "hellofirefox_120");
        // an older settings file has neither: the defaults, Auto
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!((s.tls_tricks, s.tls_fingerprint.as_str()), (TlsTricks::default(), ""));
    }

    #[test]
    fn argo_reaches_the_core() {
        let mut s = Settings::default();
        s.argo.bridge = "  -----BEGIN ARGO VPN BRIDGE BLOCK-----\n ".into();
        s.argo.fetch_route = "fragment".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert!(v.get("builtin-profile").is_none());
        assert_eq!(v["argo"]["network"], "public");
        assert_eq!(v["argo"]["protocol"], "A");
        assert_eq!(v["argo"]["bridge"], "-----BEGIN ARGO VPN BRIDGE BLOCK-----");
        assert_eq!(v["argo"]["fetch"]["mode"], "fragment");
        assert_eq!(v["region"], "ir");
        s.builtin_profile = "argo".into();
        s.argo_preferred = vec!["ir-2".into()];
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!(v["builtin-profile"], "argo");
        assert_eq!(v["argo"]["preferred"], json!(["ir-2"]));
        // what a connect adds is never saved
        let saved = serde_json::to_value(&s).unwrap();
        assert!(saved.get("builtin_profile").is_none() && saved.get("argo_list").is_none());
        assert_eq!(saved["argo"]["network"], "public");
    }

    #[test]
    fn secret_like_the_current_app() {
        let a = new_secret();
        assert_eq!(a.len(), 9);
        assert_eq!(&a[4..5], "-");
        assert!(a.chars().all(|c| c == '-' || (c.is_ascii_alphanumeric() && !"0O1lI".contains(c))));
        assert_ne!(a, new_secret());
        // a secret the user removed stays removed
        let s: Settings = serde_json::from_str(r#"{"inbound":{"secret":""}}"#).unwrap();
        assert_eq!(s.inbound.secret, "");
        assert_eq!(s.inbound.mixed_port, 12334);
    }
}
