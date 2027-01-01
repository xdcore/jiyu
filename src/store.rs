//! What Jiyu keeps between runs: its settings and profiles, as JSON in its config folder.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    /// how it looks (crate::look); "" before there was more than `dark`, which only says then
    pub theme: String,
    pub dark: bool,
    pub colour: String,
    pub start_on_login: bool,
    /// connects what was picked last as Jiyu starts
    pub connect_on_start: bool,
    /// the rule-sets' files are got anew each day (crate::rules::keep_new)
    pub rule_update: bool,
    pub url_test: String,
    pub remote_dns: String,
    pub direct_dns: String,
    pub fake_dns: bool,
    /// a proxy's server gets to read no site's name, so that it does not ask its own DNS for it
    pub remote_dns_only: bool,
    /// names and the addresses the user gave them, before any DNS server (crate::hosts)
    pub hosts: crate::hosts::Hosts,
    /// The core's UDP noise level (`wireguard-noise`): off, light, …, custom.
    pub noise_level: String,
    pub noise_count: String,
    pub noise_size: String,
    pub noise_delay: String,
    /// What the profile starts on until a proxy is picked: lowest (ping) or last (connection).
    pub default_proxy: String,
    /// The routing rules in their order, the built-in ones among them.
    pub rules: Vec<crate::rules::Rule>,
    /// MHR, the way through the user's Google Apps Script (hiddify-core config/mhr.go MHROptions).
    pub mhr: Mhr,
    pub inbound: Inbound,
    /// The fragment page: Hiddify's TLS tricks, without its padding and mixed SNI case.
    pub tls_tricks: TlsTricks,
    pub spoof: Spoof,
    /// The uTLS fingerprint every TLS handshake imitates (crate::utls); "" Auto, the core's pick.
    pub tls_fingerprint: String,
    /// What web requests say they are, but a subscription's (`Profile::user_agent`); "": the fingerprint's browser
    pub user_agent: String,
    /// The core's region: ir, or other for elsewhere; Argo's public servers are the region's.
    pub region: String,
    pub argo: Argo,
    pub dnstt: Dnstt,
    /// The one WARP and the one Psiphon: their built-in profiles' and the fetch routes'.
    pub warp: Warp,
    pub psiphon: Psiphon,
    pub tor: Tor,
    /// Proton's profile settings; the account itself is crate::proton's, apart from the settings.
    pub proton: Proton,
    /// The chain's hop around the profile that connects.
    pub chain: Chain,
    /// The cores' log level (crate::logs::LEVELS); their lines reach the Logs page, a file only
    /// while log_to_disk.
    pub log_level: String,
    pub log_to_disk: bool,
    /// DEFAULTS as it was when they were given; 0 in a file from before
    #[serde(default)]
    pub defaults: u32,
    /// What a connect adds for its profile, never saved: the built-in profile it is (the core's mode:
    /// "argo", "warp", "warp_masque", "psiphon"), for Argo the server list the app got and the servers
    /// its test found working, the fastest first, and Psiphon's server list the app got (base64).
    #[serde(skip)]
    pub builtin_profile: String,
    /// the user's own configs that Auto tries beside its own ways: a name and a config each
    #[serde(skip)]
    pub auto_configs: Vec<serde_json::Value>,
    #[serde(skip)]
    pub argo_list: String,
    #[serde(skip)]
    pub argo_preferred: Vec<String>,
    #[serde(skip)]
    pub psiphon_list: String,
    /// the bridges of Tor's service that the app has got
    #[serde(skip)]
    pub tor_bridges: String,
    /// The Proton profile's options (crate::proton::connection_options), when it connects.
    #[serde(skip)]
    pub proton_options: Option<serde_json::Value>,
    /// The config a Config hop runs, as the core parsed it (the config picked last under Mine).
    #[serde(skip)]
    pub chain_profile: String,
}

/// The chain (hiddify-core config/chain.go): off, or one hop around the profile that connects. Extra
/// security goes after it, so the internet sees the hop's IP; the unblocker before it, to reach its
/// server past filtering. A hop is a built-in profile's way, or "profile": the config picked last.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Chain {
    /// a CHAIN_STATUSES key
    pub status: String,
    /// each hop's mode, a chain_modes key
    pub extra_security: String,
    pub unblocker: String,
    /// the inner hop's ClientHello in two pieces, for a proxy that would go by the name in it
    pub cut: bool,
}

impl Default for Chain {
    fn default() -> Self {
        Chain { status: "off".into(), extra_security: "warp".into(), unblocker: "psiphon".into(), cut: true }
    }
}

pub use jiyu_net::chain::{CHAIN_STATUSES, chain_modes};

/// The Proton profile's settings, as Hiddify's Settings > Proton keeps them (ProtonPrefs: those
/// backed up); the core reads them in config/proton.go ProtonOptions.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Proton {
    /// "auto" (Smart: UDP, then TCP, then Stealth), "wireguard-udp", "wireguard-tcp" or "wireguard-tls"
    pub protocol: String,
    /// each protocol's port; 0 Auto, every port probed and the first that answers taken
    pub udp_port: u16,
    pub tcp_port: u16,
    pub tls_port: u16,
    /// Stealth's SNI; "" Proton's name for each server
    pub server_name: String,
    /// how Proton's API is reached, a profile::ROUTES key
    pub fetch_route: String,
}

impl Default for Proton {
    fn default() -> Self {
        Proton { protocol: "auto".into(), udp_port: 0, tcp_port: 0, tls_port: 0, server_name: String::new(), fetch_route: String::new() }
    }
}

/// WARP (hiddify-core config/chain.go ChainWarpOptions), as Hiddify's Settings > WARP.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Warp {
    /// the core's mode: "warp" over WireGuard, "warp_masque" over MASQUE
    pub tunnel: String,
    pub license_key: String,
    /// where the peer comes from: profile (Cloudflare's), scan or custom
    pub endpoint: String,
    /// the custom peer
    pub clean_ip: String,
    pub clean_port: u16,
    /// 0 the mode's default
    pub mtu: u32,
    pub scanner: WarpScanner,
    pub masque: Masque,
}

impl Default for Warp {
    fn default() -> Self {
        Self {
            tunnel: "warp".into(),
            license_key: String::new(),
            endpoint: "scan".into(),
            clean_ip: String::new(),
            clean_port: 0,
            mtu: 0,
            scanner: WarpScanner::default(),
            masque: Masque::default(),
        }
    }
}

/// WARP's endpoint scan (ChainWarpScannerOptions); 0 and "" keep the scanner's own.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(default)]
pub struct WarpScanner {
    /// ms
    pub max_rtt: u32,
    /// ms
    pub timeout: u32,
    pub count: u32,
    pub concurrency: u32,
    /// "2408, 500": ports, comma-separated
    pub ports: String,
    /// CIDRs, comma-separated
    pub cidrs: String,
}

/// The MASQUE tunnel (ChainWarpMasqueOptions); seconds for the times.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Masque {
    /// auto, h3 or h2
    pub vhttp: String,
    pub server_name: String,
    pub ech: bool,
    pub ech_config: String,
    pub ech_query_server_name: String,
    pub use_ipv6: bool,
    pub keepalive: u32,
    pub packet_size: u16,
    pub reconnect_delay: u32,
    pub tls_insecure: bool,
}

impl Default for Masque {
    fn default() -> Self {
        Self {
            vhttp: "auto".into(),
            server_name: String::new(),
            ech: false,
            ech_config: String::new(),
            ech_query_server_name: String::new(),
            use_ipv6: false,
            keepalive: 0,
            packet_size: 0,
            reconnect_delay: 0,
            tls_insecure: false,
        }
    }
}

/// Psiphon (ChainPsiphonOptions), as Hiddify's Settings > Psiphon.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Psiphon {
    /// "AUTO" or a country code (crate::psiphon::REGIONS)
    pub region: String,
    /// the one protocol it runs (crate::psiphon::PROTOCOLS); "" every one it can
    pub protocol: String,
    /// the port of the servers it tries, where the protocol has several (jiyu_net::psiphon::ports); 0 any
    pub port: u16,
    /// the IP of the one server it connects to; "" Psiphon picks
    pub server: String,
    /// how its server list is got while not connected: a fetch route, "" direct
    pub fetch_route: String,
    /// the one CDN it goes through (jiyu_net::psiphon::CDNS); "" any, or none
    pub cdn: String,
    /// the addresses and ranges it finds the CDN's edges in, and the names their TLS has; "" those it knows
    pub edges: String,
    pub server_names: String,
}

impl Default for Psiphon {
    fn default() -> Self {
        Self {
            region: "AUTO".into(),
            protocol: String::new(),
            port: 0,
            server: String::new(),
            fetch_route: String::new(),
            cdn: String::new(),
            edges: String::new(),
            server_names: String::new(),
        }
    }
}

/// Tor: which kind of bridge it goes by (jiyu_net::tor::CHOICES; "" Auto), and the user's own, a line each.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(default)]
pub struct Tor {
    pub bridge: String,
    pub lines: String,
    /// the country of its exits (jiyu_net::tor::EXITS); "" any
    pub exit: String,
}

/// "a, b\nc": its items, trimmed, the empty ones left out.
pub fn split_list(s: &str) -> Vec<String> {
    s.split([',', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// DNSTT's resolver scan, as its page has it; an empty one is the default there. The bank is a file of its own.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(default)]
pub struct Dnstt {
    /// 0 Iran's addresses at random, 1 a file's, 2 those typed, 3 Iran's known resolvers
    pub mode: i32,
    pub count: String,
    pub most: String,
    pub domain: String,
    /// the records looked for, by name
    pub records: String,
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
    /// where every server is reached, behind Cloudflare; "" its own address
    #[serde(alias = "falcon_ip")]
    pub ip: String,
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
            ip: jiyu_net::argo::IP.into(),
            server: String::new(),
            fetch_route: String::new(),
        }
    }
}

/// The ClientHello's and the TCP segments' fragment (hiddify-core config
/// hiddify_option.go TLSTricks); ranges "a" or "a-b" as crate::tricks checks them.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct TlsTricks {
    pub hello: bool,
    /// one of jiyu_net::fragment::METHODS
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
    /// the name of Argo's server encrypted (jiyu_net::ech), and with what of its WITH
    pub ech: bool,
    pub ech_with: String,
}

impl Default for TlsTricks {
    // Hiddify's defaults (config_option_repository.dart TlsTricksPrefs)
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
            ech: false,
            ech_with: String::new(),
        }
    }
}

/// The Spoof page (jiyu_net::spoof): what a filter is shown before every TLS over TCP to a server.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Spoof {
    pub on: bool,
    /// one of jiyu_net::spoof::MODES
    pub mode: String,
    /// a name the network lets through
    pub domain: String,
    /// the packet has a web request, not a ClientHello
    pub http: bool,
    /// the ttl mode's; "" the hops less `less`, 1 or 2
    pub ttl: String,
    pub less: u8,
}

impl Default for Spoof {
    fn default() -> Self {
        Self { on: true, mode: "seq".into(), domain: jiyu_net::spoof::DOMAIN.into(), http: true, ttl: String::new(), less: 2 }
    }
}

/// How apps reach the tunnel: the mode, the TUN and the local ports (hiddify-core config
/// hiddify_option.go InboundOptions); Hiddify's Settings > Inbound.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Inbound {
    /// proxy, system-proxy, vpn or router (Linux: the whole network this device routes)
    pub mode: String,
    pub strict_route: bool,
    pub terminate_tcp: bool,
    pub kill_switch: bool,
    /// Global TUN and tunnel MTU. A smaller profile MTU wins. Zero keeps automatic defaults.
    pub wireguard_mtu: u32,
    pub mixed_port: u16,
    pub mixed_on: bool,
    pub local_proxy_in_vpn: bool,
    /// TCP that a loss does not slow (jiyu_net::congestion)
    pub bbr: bool,
    /// a download by TCP leaves a slow line's upload free (jiyu_net::roam)
    pub fewer_acks: bool,
    pub smooth_upload: bool,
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
}

impl Default for Inbound {
    // Hiddify's defaults; every install gets a secret (its PreferencesVersion4Migration), and
    // one removed stays removed: only a missing field makes a new one
    fn default() -> Self {
        Self {
            mode: "vpn".into(),
            strict_route: true,
            terminate_tcp: false,
            kill_switch: false,
            wireguard_mtu: 0,
            mixed_port: 12334,
            mixed_on: true,
            local_proxy_in_vpn: false,
            bbr: true,
            fewer_acks: true,
            smooth_upload: true,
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
        }
    }
}

impl Inbound {
    /// The modes with the TUN, which the VPN service runs.
    pub fn vpn(&self) -> bool {
        self.mode == "vpn" || self.mode == "router"
    }

    /// What the local proxy port asks for: the system proxy's asks for nothing.
    pub fn password(&self) -> Option<&str> {
        (self.local_proxy_auth && self.mode != "system-proxy").then_some(self.secret.as_str())
    }

    /// How this process gets into the connection these made.
    pub fn dial(&self) -> Result<jiyu_net::inbound::Dial, String> {
        if self.vpn() { Ok(jiyu_net::fetch::sockets()) } else { jiyu_net::fetch::local_proxy(self.mixed_port, self.password()) }
    }
}

/// A new proxy secret as Hiddify makes it (proxy_secret.dart): 8 characters without the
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

/// MHR's CA in Jiyu's folder (the paths core_json sends), made when missing.
pub fn mhr_ca() -> Result<(), String> {
    let dir = data_dir().join("mhr");
    jiyu_net::mhr::Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).map(|_| ())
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
    /// The user's own server behind the script, as jiyu-mhr prints it; empty: web requests alone
    pub server: String,
    pub server_names: Vec<String>,
}

impl Default for Settings {
    // Hiddify's defaults; custom noise starts from the balanced preset
    fn default() -> Self {
        Self {
            theme: String::new(),
            dark: true,
            colour: String::new(),
            start_on_login: false,
            connect_on_start: false,
            rule_update: true,
            url_test: "https://1.1.1.1".into(),
            remote_dns: "1.1.1.1".into(),
            direct_dns: "1.1.1.1".into(),
            fake_dns: false,
            remote_dns_only: true,
            hosts: Vec::new(),
            noise_level: "stun".into(),
            noise_count: "4".into(),
            noise_size: "48-190".into(),
            noise_delay: "4".into(),
            default_proxy: "lowest".into(),
            rules: crate::rules::default_rules(),
            mhr: Mhr::default(),
            inbound: Inbound::default(),
            tls_tricks: TlsTricks::default(),
            spoof: Spoof::default(),
            tls_fingerprint: String::new(),
            user_agent: String::new(),
            // Jiyu's rules start with Iran's, so its users are Iran's
            region: "ir".into(),
            argo: Argo::default(),
            dnstt: Dnstt::default(),
            warp: Warp::default(),
            psiphon: Psiphon::default(),
            tor: Tor::default(),
            builtin_profile: String::new(),
            auto_configs: Vec::new(),
            argo_list: String::new(),
            argo_preferred: Vec::new(),
            psiphon_list: String::new(),
            tor_bridges: String::new(),
            proton: Proton::default(),
            proton_options: None,
            chain: Chain::default(),
            chain_profile: String::new(),
            log_level: "warn".into(),
            log_to_disk: false,
            defaults: DEFAULTS,
        }
    }
}

/// The last of what every install was given once, whatever it had: 1, Argo's address and the spoof (1.1.0).
const DEFAULTS: u32 = 1;

impl Settings {
    /// Takes what a new install has and this one was not given yet; whether there was any.
    pub fn renew(&mut self) -> bool {
        if self.defaults >= DEFAULTS {
            return false;
        }
        let new = Spoof::default();
        self.argo.ip = Argo::default().ip;
        (self.spoof.on, self.spoof.domain, self.spoof.http) = (new.on, new.domain, new.http);
        self.defaults = DEFAULTS;
        true
    }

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
            "wireguard-mtu": i.wireguard_mtu,
            "mixed-port": i.mixed_port,
            "enable-mixed-port": i.mixed_on,
            "local-proxy-in-vpn": i.local_proxy_in_vpn,
            "bbr": i.bbr,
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
                "enable-ech": t.ech,
                "ech-with": t.ech_with,
            },
            "spoof": {
                "enabled": self.spoof.on,
                "mode": self.spoof.mode,
                "domain": self.spoof.domain.trim(),
                "http": self.spoof.http,
                "ttl": self.spoof.ttl,
                "less": self.spoof.less,
            },
            "tls-fingerprint": self.tls_fingerprint,
            "region": self.region,
            "argo": {
                "network": self.argo.network,
                "protocol": self.argo.protocol,
                "bridge": self.argo.bridge.trim(),
                "domain": self.argo.domain.trim(),
                "ip": self.argo.ip.trim(),
                "server": self.argo.server,
                "fetch": { "mode": self.fetch_mode(&self.argo.fetch_route) },
                "config": self.argo_list,
                "preferred": self.argo_preferred,
            },
            // the core builds the built-in profiles from the unblocker's; the same for both hops, as Hiddify
            "extra-security": self.hop_json(false),
            "unblocker": self.hop_json(true),
            "enable-fake-dns": self.fake_dns,
            "wireguard-noise": noise,
            "default-proxy": self.default_proxy,
            // no setting: the tunnel finds out (IPv6 only when it has an address of it)
            "ipv6-mode": "prefer_ipv4",
            "route-rule": crate::rules::route_rule(&self.rules),
            "rule-set-files": crate::rules::rule_set_files(&self.rule_sets()),
            "mhr": {
                "deployment-ids": self.mhr.deployment_ids,
                "auth-key": self.mhr.auth_key,
                "worker-url": self.mhr.worker_url,
                "front-address": self.mhr.front,
                "server": self.mhr.server,
                "server-names": self.mhr.server_names,
            },
        });
        // MHR's CA, one per install in Jiyu's own folder, once MHR is set up (mhr_ca makes it): the engine
        // ends the apps' TLS with it; the app's own fetches relay requests and need none
        if !self.mhr.deployment_ids.is_empty() {
            let dir = data_dir().join("mhr");
            v["mhr"]["certificate-path"] = json!(dir.join("ca.crt"));
            v["mhr"]["key-path"] = json!(dir.join("ca.key"));
        }
        // apart: one more key overflows json!'s recursion
        v["hosts"] = json!(self.hosts);
        v["user-agent"] = json!(self.user_agent);
        (v["fewer-acks"], v["smooth-upload"]) = (json!(i.fewer_acks), json!(i.smooth_upload));
        v["proton-fetch"] = json!({ "mode": self.fetch_mode(&self.proton.fetch_route) });
        v["proton"] = json!(self.proton_options);
        // the service may have to get Argo's list itself
        if self.argo.fetch_route == "dnstt" {
            let _ = crate::tunnels::for_route(&mut v, "dnstt", &data_dir());
        }
        // both hops' modes, as Hiddify sends them; the status says which one runs
        v["chain-status"] = json!(self.chain.status);
        v["chain-cut"] = json!(self.chain.cut);
        v["remote-dns-only"] = json!(self.remote_dns_only);
        // the cores' lines reach Jiyu over LogListener, which writes them only while asked (crate::logs)
        v["log-level"] = json!(self.log_level);
        v["log-file"] = json!("/dev/null");
        v["extra-security"]["mode"] = json!(self.fetch_mode(&self.chain.extra_security));
        v["unblocker"]["mode"] = json!(self.fetch_mode(&self.chain.unblocker));
        let hop = match self.chain.status.as_str() {
            "extra_security" => "extra-security",
            _ => "unblocker",
        };
        if !self.chain_profile.is_empty() {
            v[hop]["profile"] = json!({ "config": self.chain_profile });
        }
        if !self.auto_configs.is_empty() {
            v["auto"] = json!({ "configs": self.auto_configs });
        }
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

    /// WARP, Psiphon and Tor as a chain hop's (ChainHopOptions), without a mode: the chain is off. The
    /// core hands the unblocker's Psiphon server list to every Psiphon: with_list for that one only.
    fn hop_json(&self, with_list: bool) -> serde_json::Value {
        let (w, p) = (&self.warp, &self.psiphon);
        let mut warp = json!({
            "license-key": w.license_key.trim(),
            "endpoint": w.endpoint,
            "mtu": w.mtu,
        });
        if w.endpoint == "custom" {
            warp["clean-ip"] = json!(w.clean_ip.trim());
            warp["clean-port"] = json!(w.clean_port);
        }
        // as Hiddify: a block left at its defaults is not sent, the core's own (MASQUE's
        // HTTP version is "" then, which only nil reads as auto)
        if w.scanner != WarpScanner::default() {
            let s = &w.scanner;
            let ports: Vec<u16> = split_list(&s.ports).iter().filter_map(|p| p.parse().ok()).filter(|&p| p > 0).collect();
            warp["scanner"] = json!({
                "max-rtt": s.max_rtt,
                "timeout": s.timeout,
                "count": s.count,
                "concurrency": s.concurrency,
                "ports": ports,
                "cidrs": split_list(&s.cidrs),
            });
        }
        if w.masque != Masque::default() {
            let m = &w.masque;
            warp["masque"] = json!({
                "vhttp": m.vhttp,
                "server-name": m.server_name.trim(),
                "use-ipv6": m.use_ipv6,
                "udp-keepalive": m.keepalive,
                "udp-initial-packet-size": m.packet_size,
                "reconnect-delay": m.reconnect_delay,
                "tls-insecure": m.tls_insecure,
                "ech-enabled": m.ech,
                "ech-config": m.ech_config.trim(),
                "ech-query-server-name": m.ech_query_server_name.trim(),
            });
        }
        let mut psiphon = json!({
            "region": p.region,
            "protocol": p.protocol,
            "port": p.port,
            "server": p.server,
            "cdn": p.cdn,
            "edges": p.edges,
            "server-names": p.server_names,
            "fetch": { "mode": self.fetch_mode(&p.fetch_route) },
        });
        if with_list && !self.psiphon_list.is_empty() {
            psiphon["server-list"] = json!(self.psiphon_list);
        }
        let tor = json!({ "bridge": self.tor.bridge, "lines": self.tor.lines, "exit": self.tor.exit, "fetched": self.tor_bridges });
        json!({ "warp": warp, "psiphon": psiphon, "tor": tor })
    }

    /// A fetch route as the core reads it: WARP is the WARP of the settings, over MASQUE too.
    /// The mode of the hop that runs ("warp", "profile"... a chain_modes key), none when the chain is off.
    pub fn chain_hop(&self) -> Option<&str> {
        match self.chain.status.as_str() {
            "extra_security" => Some(&self.chain.extra_security),
            "unblocker" => Some(&self.chain.unblocker),
            _ => None,
        }
    }

    /// The core's key of a fetch route or a hop's mode: WARP's is its tunnel's.
    pub fn fetch_mode(&self, route: &str) -> String {
        if route == "warp" { self.warp.tunnel.clone() } else { route.to_string() }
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
    /// The subscription's download: its user agent (one of `fetch::AGENTS` by its name, "" the app's, or the user's own) and fetch route ("" straight).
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
    // a new install connects by itself, with nothing to pick
    if !config_dir().join("profiles.json").exists() {
        return Profiles { builtin: "auto".into(), ..Default::default() };
    }
    load("profiles.json")
}
pub fn save_profiles(p: &Profiles) -> std::io::Result<()> {
    save("profiles.json", p)
}

/// Start when the user logs in: by the user's own list of such programs.
#[cfg(windows)]
pub fn set_start_on_login(on: bool) -> std::io::Result<()> {
    use crate::windows::{RUN, Value};
    if on { RUN.set("Jiyu", &Value::Text(format!("\"{}\"", std::env::current_exe()?.display()))) } else { RUN.remove("Jiyu") }
}

/// Start when the user logs in: a desktop autostart entry (freedesktop, every Linux desktop).
#[cfg(unix)]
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
        assert_eq!(v["wireguard-noise"], json!({ "level": "stun" }), "a new install's");
        assert_eq!((&v["bbr"], &v["fewer-acks"], &v["smooth-upload"], &v["hosts"]), (&json!(true), &json!(true), &json!(true), &json!([])));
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
    }

    #[test]
    fn tricks_and_fingerprint_reach_the_core() {
        let mut s = Settings::default();
        s.tls_tricks.hello = true;
        s.tls_fingerprint = "hellofirefox_120".into();
        s.user_agent = "me/1".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert_eq!(v["tls-tricks"]["enable-fragment"], true);
        assert_eq!(v["tls-tricks"]["fragment-size"], "10-30");
        assert_eq!(v["tls-tricks"]["segment-max-split"], "");
        assert!(v["tls-tricks"].get("enable-padding").is_none() && v["tls-tricks"].get("mixed-sni-case").is_none());
        assert_eq!((&v["tls-fingerprint"], &v["user-agent"]), (&json!("hellofirefox_120"), &json!("me/1")));
        // an older settings file has neither: the defaults, Auto
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!((s.tls_tricks, s.tls_fingerprint.as_str()), (TlsTricks::default(), ""));
    }

    #[test]
    fn every_install_gets_the_new_defaults_once() {
        let new = Settings::default();
        assert_eq!((new.argo.ip.as_str(), new.spoof.on, new.spoof.http, new.spoof.domain.as_str()), ("104.18.32.47", true, true, "chatgpt.com"));
        assert!(!new.clone().renew());
        // as 1.0.3 left it, with what its user had set
        let mut old: Settings = serde_json::from_str(r#"{"argo": {"ip": "", "spoof": true, "network": "falcon"}, "spoof": {"on": false, "mode": "ttl", "domain": "", "http": false, "ip": "1.1.1.1", "ttl": "9"}}"#).unwrap();
        assert!(old.renew());
        assert_eq!((&old.argo.ip, &old.argo.network), (&new.argo.ip, &"falcon".to_string()));
        assert_eq!(old.spoof, Spoof { mode: "ttl".into(), ttl: "9".into(), ..new.spoof });
        // what is changed after stays
        old.spoof.on = false;
        let mut again: Settings = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert!(!again.renew() && !again.spoof.on);
    }

    #[test]
    fn argo_reaches_the_core() {
        let mut s = Settings::default();
        s.argo.ip = " 192.0.2.1 ".into();
        s.spoof = Spoof { domain: " a.ir ".into(), ..Default::default() };
        s.argo.bridge = "  -----BEGIN ARGO VPN BRIDGE BLOCK-----\n ".into();
        s.argo.fetch_route = "fragment".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        assert!(v.get("builtin-profile").is_none());
        assert_eq!(v["argo"]["network"], "public");
        assert_eq!(v["argo"]["protocol"], "A");
        assert_eq!(v["argo"]["ip"], "192.0.2.1");
        assert_eq!(v["spoof"], json!({"enabled": true, "mode": "seq", "domain": "a.ir", "http": true, "ttl": "", "less": 2}));
        assert_eq!(serde_json::from_str::<Argo>(r#"{"falcon_ip": "192.0.2.1"}"#).unwrap().ip, "192.0.2.1");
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
    fn the_chain_reaches_the_core() {
        let mut s = Settings::default();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(false)).unwrap();
        assert_eq!((v["chain-status"].as_str(), v["extra-security"]["mode"].as_str(), v["unblocker"]["mode"].as_str()), (Some("off"), Some("warp"), Some("psiphon")));
        assert_eq!(s.chain_hop(), None);
        // both on, for who comes from a version without them too
        let old: Settings = serde_json::from_str(r#"{"chain": {"status": "unblocker"}}"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&old.core_json(false)).unwrap();
        assert_eq!((&v["chain-cut"], &v["remote-dns-only"]), (&json!(true), &json!(true)));
        s.chain.status = "extra_security".into();
        s.warp.tunnel = "warp_masque".into();
        s.chain_profile = "{\"outbounds\":[]}".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(false)).unwrap();
        assert_eq!(v["extra-security"]["mode"], "warp_masque");
        assert_eq!(v["extra-security"]["profile"]["config"], "{\"outbounds\":[]}");
        assert!(v["unblocker"]["profile"].is_null());
        assert_eq!(s.chain_hop(), Some("warp"));
        assert!(chain_modes("extra_security").iter().all(|m| m.0 != "fragment"));
    }

    #[test]
    fn mhr_names_its_ca_once_set_up() {
        let mut s = Settings::default();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(false)).unwrap();
        assert!(v["mhr"]["certificate-path"].is_null());
        s.mhr.deployment_ids = vec!["AKfy".into()];
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        let ends = |key: &str, with: &str| std::path::Path::new(v["mhr"][key].as_str().unwrap()).ends_with(with);
        assert!(ends("certificate-path", "jiyu/mhr/ca.crt") && ends("key-path", "jiyu/mhr/ca.key"));
    }

    #[test]
    fn warp_and_psiphon_reach_the_core() {
        let mut s = Settings::default();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        let hop = &v["unblocker"];
        assert_eq!(hop["warp"], json!({ "license-key": "", "endpoint": "scan", "mtu": 0 }));
        assert_eq!(hop["psiphon"]["region"], "AUTO");
        assert!(hop["psiphon"]["edges"] == "" && hop["psiphon"].get("server-list").is_none());
        // the same WARP and Psiphon for both hops, as Hiddify; each its own mode
        assert_eq!((&v["extra-security"]["warp"], &v["extra-security"]["psiphon"]), (&hop["warp"], &hop["psiphon"]));
        assert_eq!(hop["mode"], "psiphon");

        s.warp.endpoint = "custom".into();
        s.warp.clean_ip = " 162.159.192.1 ".into();
        s.warp.clean_port = 2408;
        s.warp.scanner.ports = "2408, x, 500".into();
        s.warp.masque.server_name = "a.example".into();
        s.warp.tunnel = "warp_masque".into();
        s.psiphon.fetch_route = "warp".into();
        s.psiphon.edges = "2.16.16.0/24\n23.32.238.4-9".into();
        s.psiphon.server_names = "a.example, b.example".into();
        s.psiphon_list = "QUJD".into();
        s.argo.fetch_route = "warp".into();
        let v: serde_json::Value = serde_json::from_str(&s.core_json(true)).unwrap();
        let warp = &v["unblocker"]["warp"];
        assert_eq!((warp["clean-ip"].as_str(), warp["clean-port"].as_u64()), (Some("162.159.192.1"), Some(2408)));
        assert_eq!(warp["scanner"]["ports"], json!([2408, 500]));
        // a changed MASQUE block goes whole, its HTTP version auto
        assert_eq!((warp["masque"]["vhttp"].as_str(), warp["masque"]["server-name"].as_str()), (Some("auto"), Some("a.example")));
        let psiphon = &v["unblocker"]["psiphon"];
        // the WARP route is WARP over its tunnel
        assert_eq!(psiphon["fetch"]["mode"], "warp_masque");
        assert_eq!(v["argo"]["fetch"]["mode"], "warp_masque");
        assert_eq!((psiphon["edges"].as_str(), psiphon["server-names"].as_str()), (Some("2.16.16.0/24\n23.32.238.4-9"), Some("a.example, b.example")));
        assert_eq!(psiphon["server-list"], "QUJD");
        assert!(v["extra-security"]["psiphon"].get("server-list").is_none());
        // the list a connect adds is never saved
        assert!(serde_json::to_value(&s).unwrap().get("psiphon_list").is_none());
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
