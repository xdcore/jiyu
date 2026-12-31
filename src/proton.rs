//! Proton VPN account, server selection, certificates and tests for the desktop UI.

use crate::proton_api;
use crate::core::hcore::{
    ProtonLoginResponse, ProtonLoginState, ProtonPhysicalServer, ProtonServer,
    ProtonServersResponse, ProtonSession, ProtonTestResult,
};
use crate::store::{self, Settings};
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Settings > Proton's Auto location: Proton's best servers, as its Windows app's Fastest picks them.
pub const AUTO: &str = "auto";
pub const PROTOCOLS: [(&str, &str); 4] = [("auto", "Auto"), ("wireguard-udp", "UDP"), ("wireguard-tcp", "TCP"), ("wireguard-tls", "Stealth")];

/// The Windows app's ports (DefaultSettings), offered with the account's.
pub fn default_ports(protocol: &str) -> &'static [u16] {
    match protocol {
        "wireguard-udp" => &[88, 1224, 51820, 500, 4500],
        "wireguard-tcp" | "wireguard-tls" => &[443],
        _ => &[],
    }
}

/// The account: Proton's session, the server picked, the device's key and certificate, the plan's ports.
// shortcut: kept in the clear in an owner-only file, as Hiddify keeps it on Linux; the Secret Service would seal it
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Account {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub username: String,
    /// the picked server's id, AUTO, or "" none
    pub server: String,
    /// how to reach the picked server (the core's ProtonServerOptions): what the connect takes when the list lacks it
    pub server_peer: Option<Value>,
    /// the picked server's physical server the user picked, "" its default (peer)
    pub physical: String,
    /// the key Proton certifies (base64 Ed25519 seed) and its WireGuard key
    pub key: String,
    pub wireguard_key: String,
    /// unix seconds: renewed from certificate_refresh on, refused after certificate_expiration
    pub certificate_refresh: i64,
    pub certificate_expiration: i64,
    /// each protocol's ports, the account's (vpn/v2/clientconfig)
    pub udp_ports: Vec<u16>,
    pub tcp_ports: Vec<u16>,
    pub tls_ports: Vec<u16>,
}

impl Account {
    pub fn signed_in(&self) -> bool {
        !self.access_token.is_empty()
    }

    fn session(&self) -> ProtonSession {
        ProtonSession { uid: self.uid.clone(), access_token: self.access_token.clone(), refresh_token: self.refresh_token.clone(), ..Default::default() }
    }

    /// Keeps a session an answer gave; a refreshed one replaces the one sent.
    fn take_session(&mut self, session: Option<&ProtonSession>) {
        if let Some(s) = session.filter(|s| !s.access_token.is_empty()) {
            (self.uid, self.access_token, self.refresh_token) = (s.uid.clone(), s.access_token.clone(), s.refresh_token.clone());
        }
    }

    /// The protocol's ports: the account's, then the Windows app's.
    pub fn ports(&self, protocol: &str) -> Vec<u16> {
        let own = match protocol {
            "wireguard-tcp" => &self.tcp_ports,
            "wireguard-tls" => &self.tls_ports,
            _ => &self.udp_ports,
        };
        let mut ports = own.clone();
        ports.extend(default_ports(protocol).iter().filter(|p| !own.contains(p)));
        ports
    }
}

fn account_file() -> PathBuf {
    store::data_dir().join("proton.json")
}

/// The last list fetched, without the session.
fn cache_file() -> PathBuf {
    store::data_dir().join("proton-servers.pb")
}

pub fn load_account() -> Account {
    std::fs::read(account_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_account(account: &Account) -> Result<(), String> {
    use std::io::Write;
    let path = account_file();
    std::fs::create_dir_all(store::data_dir()).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = jiyu_net::own_file().create_new(true).open(&tmp).map_err(|e| format!("Proton account: {e}"))?;
    file.write_all(&serde_json::to_vec_pretty(account).unwrap()).map_err(|e| format!("Proton account: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("Proton account: {e}"))
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// physical's address for protocol: Proton's relay for it when the list has one, else its entry IP, as
/// Proton's own apps take it (ConnectingDomain.getEntryIp).
pub fn address<'a>(physical: &'a ProtonPhysicalServer, protocol: &str) -> &'a str {
    let or_entry = |ip: &'a String| if ip.is_empty() { physical.entry_ip.as_str() } else { ip.as_str() };
    match protocol {
        "wireguard-tcp" => or_entry(&physical.wireguard_tcp_ip),
        "wireguard-tls" => or_entry(&physical.wireguard_tls_ip),
        _ => &physical.entry_ip,
    }
}

/// server's physical servers that have an address for protocol, one of each way to connect: Proton lists
/// a machine many times over, the same address and key apart by a label only.
pub fn physicals<'a>(server: &'a ProtonServer, protocol: &str) -> Vec<&'a ProtonPhysicalServer> {
    let mut seen = HashSet::new();
    server
        .physical_servers
        .iter()
        .filter(|p| {
            let address = if protocol == AUTO {
                format!("{} {} {}", p.entry_ip, p.wireguard_tcp_ip, p.wireguard_tls_ip) // Auto may take any of them
            } else {
                address(p, protocol).to_string()
            };
            !address.trim().is_empty() && seen.insert(format!("{address} {}", p.x25519_public_key))
        })
        .collect()
}

/// The physical server of server connected to: picked's when it has protocol, else the first that has it.
pub fn peer<'a>(server: &'a ProtonServer, protocol: &str, picked: &str) -> Option<&'a ProtonPhysicalServer> {
    let usable = physicals(server, protocol);
    usable.iter().find(|p| !picked.is_empty() && p.id == picked).or(usable.first()).copied()
}

/// server as the core's ProtonServerOptions, through physical.
fn server_options(server: &ProtonServer, physical: &ProtonPhysicalServer) -> Value {
    let mut v = json!({ "id": server.id, "public-key": physical.x25519_public_key, "udp-ip": physical.entry_ip });
    if !physical.wireguard_tcp_ip.is_empty() {
        v["tcp-ip"] = json!(physical.wireguard_tcp_ip);
    }
    if !physical.wireguard_tls_ip.is_empty() {
        v["tls-ip"] = json!(physical.wireguard_tls_ip);
    }
    v
}

/// The protocol Settings > Proton shows: one this version does not know shows as Auto.
pub fn shown_protocol(protocol: &str) -> &str {
    if PROTOCOLS.iter().any(|p| p.0 == protocol) { protocol } else { AUTO }
}

/// A line of Settings > Proton's server list: a country, a server of it, or one of the server's physical servers.
#[derive(Debug, PartialEq)]
pub struct Row {
    /// "country", "server" or "physical"
    pub kind: &'static str,
    /// the country code, the server's id, the physical server's id
    pub id: String,
    /// the server a physical server is of
    pub server: String,
    pub title: String,
    pub detail: String,
    /// how busy a server is, 0 to 100; -1 not known, or not a server's row
    pub load: i32,
    /// the last test's: "" none, "testing", "ok" or "failed"
    pub state: &'static str,
    /// the protocols that answered
    pub result: String,
    pub picked: bool,
    pub expandable: bool,
    pub expanded: bool,
}

#[derive(Default)]
pub struct State {
    pub account: Account,
    /// a call to Proton is running
    pub busy: bool,
    pub error: String,
    /// asks for the authenticator app's code
    pub need_two_factor: bool,
    /// the CAPTCHA's window is open
    pub captcha: bool,
    pub plan: String,
    pub servers: Vec<ProtonServer>,
    /// the servers' load, score and status are known (Proton's status file)
    pub loads_known: bool,
    /// set when servers is the list kept from an earlier fetch, the last one having failed
    pub saved_at: Option<SystemTime>,
    pub tests: HashMap<String, ProtonTestResult>,
    pub testing: HashSet<String>,
    pub test_running: bool,
    test_revision: usize,
    /// countries and servers opened or closed against their default (a country opens when it has the pick)
    pub toggled: HashSet<String>,
    // the login under way: the password stays in memory for it only
    username: String,
    password: String,
    pending: Option<ProtonSession>,
}

pub type Shared = Arc<Mutex<State>>;

impl State {
    pub fn new() -> Self {
        State { account: load_account(), ..Default::default() }
    }

    /// What the page shows of a call under way: the page is redrawn when it changes.
    pub fn snapshot(&self) -> (bool, bool, bool, String, bool, usize, String, usize) {
        (self.busy, self.captcha, self.need_two_factor, self.error.clone(), self.test_running, self.servers.len(), self.account.server.clone(), self.test_revision)
    }

    fn save(&mut self) {
        if let Err(e) = save_account(&self.account) {
            self.error = e;
        }
    }

    /// The physical server connected through for server: the one the user picked when server is the pick.
    fn peer_of<'a>(&self, server: &'a ProtonServer, protocol: &str) -> Option<&'a ProtonPhysicalServer> {
        let picked = if server.id == self.account.server { self.account.physical.as_str() } else { "" };
        peer(server, protocol, picked)
    }

    /// The list the last good fetch kept, when there is none yet.
    fn read_cache(&mut self) {
        if !self.servers.is_empty() {
            return;
        }
        let path = cache_file();
        let Some(list) = std::fs::read(&path).ok().and_then(|b| ProtonServersResponse::decode(&*b).ok()) else { return };
        self.plan = list.plan_name;
        self.servers = list.servers;
        self.loads_known = list.loads_known;
        self.saved_at = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    }

    /// Picks server_id, through its physical server physical_id, or with "" its first that has the protocol.
    pub fn select(&mut self, server_id: &str, physical_id: &str, protocol: &str) {
        let Some(server) = self.servers.iter().find(|s| s.id == server_id) else { return };
        let picked = server.physical_servers.iter().find(|p| !physical_id.is_empty() && p.id == physical_id);
        let Some(physical) = picked.or_else(|| peer(server, protocol, "")).or(server.physical_servers.first()) else { return };
        self.account.server_peer = Some(server_options(server, physical));
        self.account.physical = picked.map_or(String::new(), |p| p.id.clone());
        self.account.server = server_id.to_string();
        self.save();
    }

    pub fn select_auto(&mut self) {
        self.account.server_peer = None;
        self.account.server = AUTO.into();
        self.save();
    }

    /// The servers Auto tries, in order, as the Windows app's Fastest: standard servers (no Secure Core,
    /// no Tor) not under maintenance, by Proton's score. The core probes them at once and takes the first
    /// that answers; one the last test found silent goes last, and five are tried where the Windows app
    /// tries three, at no cost in time.
    fn auto_servers(&self, protocol: &str) -> Vec<Value> {
        let silent = |s: &ProtonServer| self.tests.get(&s.id).is_some_and(|r| r.latency_ms < 0);
        let mut usable: Vec<&ProtonServer> = self
            .servers
            .iter()
            .filter(|s| !s.physical_servers.is_empty() && s.features & 3 == 0 && (!self.loads_known || s.status != 0))
            .filter(|s| self.peer_of(s, protocol).is_some())
            .collect();
        usable.sort_by(|a, b| {
            silent(a).cmp(&silent(b)).then_with(|| if self.loads_known { a.score.total_cmp(&b.score) } else { Ordering::Equal })
        });
        usable.iter().take(5).map(|s| server_options(s, self.peer_of(s, protocol).unwrap())).collect()
    }

    /// The profile's options the core reads (config.ProtonOptions), for servers.
    fn profile_options(&self, settings: &Settings, servers: Vec<Value>) -> Value {
        let (p, a) = (&settings.proton, &self.account);
        json!({
            "protocol": p.protocol,
            "servers": servers,
            "udp-ports": a.udp_ports,
            "tcp-ports": a.tcp_ports,
            "tls-ports": a.tls_ports,
            "udp-port": p.udp_port,
            "tcp-port": p.tcp_port,
            "tls-port": p.tls_port,
            "server-name": p.server_name,
            "private-key": a.wireguard_key,
        })
    }

    /// Forgets the account and what belongs to it: a session's certificate ends with the session.
    fn sign_out_here(&mut self) {
        let _ = std::fs::remove_file(account_file());
        let _ = std::fs::remove_file(cache_file());
        *self = State::default();
    }

    fn forget_login(&mut self) {
        self.password.clear();
        self.pending = None;
    }

    /// Settings > Proton's list for protocol (shown_protocol's), filtered as Hiddify filters it.
    pub fn rows(&self, protocol: &str, query: &str, hide_failed: bool) -> Vec<Row> {
        let query = query.trim().to_lowercase();
        let selected = self.account.server.as_str();
        let mut by_country: std::collections::BTreeMap<&str, Vec<&ProtonServer>> = Default::default();
        for server in &self.servers {
            let picked = server.id == selected;
            // the test opens real tunnels: a server it could not tunnel through is down from here
            if hide_failed && !picked && !self.testing.contains(&server.id) && self.tests.get(&server.id).is_some_and(|r| r.latency_ms < 0) {
                continue;
            }
            // a location with no entry for the picked protocol cannot connect with it
            if protocol != AUTO && !picked && physicals(server, protocol).is_empty() {
                continue;
            }
            let hit = [&server.name, &server.city, &server.exit_country].iter().any(|t| t.to_lowercase().contains(&query));
            if query.is_empty() || hit {
                by_country.entry(server.exit_country.as_str()).or_default().push(server);
            }
        }
        let mut rows = Vec::new();
        for (country, mut servers) in by_country {
            let open = servers.iter().any(|s| s.id == selected) != self.toggled.contains(&format!("country:{country}"));
            rows.push(Row {
                kind: "country",
                id: country.into(),
                server: String::new(),
                title: format!("{country}  ({})", servers.len()),
                detail: String::new(),
                load: -1,
                state: "",
                result: String::new(),
                picked: false,
                expandable: true,
                expanded: open,
            });
            if !open {
                continue;
            }
            servers.sort_by(|a, b| a.name.cmp(&b.name));
            for server in servers {
                rows.extend(self.server_rows(server, protocol));
            }
        }
        rows
    }

    fn server_rows(&self, server: &ProtonServer, protocol: &str) -> Vec<Row> {
        let all = physicals(server, protocol);
        let bits = server.features;
        let tags: Vec<&str> = [(1, "Secure Core"), (2, "Tor"), (4, "P2P"), (8, "Streaming")].iter().filter(|t| bits & t.0 != 0).map(|t| t.1).collect();
        let mut detail: Vec<String> = Vec::new();
        if !server.city.is_empty() {
            detail.push(server.city.clone());
        }
        detail.push(format!("{} servers", all.len()));
        if !tags.is_empty() {
            detail.push(tags.join(" · "));
        }
        let result = self.tests.get(&server.id);
        let state = match result {
            _ if self.test_running && self.testing.contains(&server.id) => "testing",
            Some(r) if r.latency_ms < 0 => "failed",
            Some(_) => "ok",
            None => "",
        };
        let picked = server.id == self.account.server;
        let open = all.len() > 1 && self.toggled.contains(&format!("server:{}", server.id));
        let mut rows = vec![Row {
            kind: "server",
            id: server.id.clone(),
            server: server.id.clone(),
            title: server.name.clone(),
            detail: detail.join(" · "),
            load: if self.loads_known && server.status != 0 { server.load } else { -1 },
            state,
            result: if state == "ok" { result.unwrap().protocols.join(" ") } else { String::new() },
            picked,
            expandable: all.len() > 1,
            expanded: open,
        }];
        if open {
            let connected = if picked { peer(server, protocol, &self.account.physical).map(|p| p.id.as_str()) } else { None };
            rows.extend(all.iter().map(|p| Row {
                kind: "physical",
                id: p.id.clone(),
                server: server.id.clone(),
                title: if p.domain.is_empty() { p.entry_ip.clone() } else { p.domain.clone() },
                detail: if p.label.is_empty() { address(p, protocol).into() } else { format!("{} · {}", address(p, protocol), p.label) },
                load: -1,
                state: "",
                result: String::new(),
                picked: connected == Some(p.id.as_str()),
                expandable: false,
                expanded: false,
            }));
        }
        rows
    }
}

/// Starts a login; its password stays in memory until the login is done.
pub fn begin_login(shared: &Shared, username: &str, password: &str) {
    let mut st = shared.lock().unwrap();
    st.username = username.trim().to_string();
    st.password = password.to_string();
    st.pending = None;
}

/// Logs in (begin_login first), through as many CAPTCHAs as Proton asks for.
pub async fn login(shared: &Shared, settings: &Settings) {
    let mut captcha = login_once(shared, settings, "").await;
    while let Some(url) = captcha {
        captcha = match crate::captcha::solve(&url).await {
            Ok(Some(token)) => login_once(shared, settings, &token).await,
            other => {
                let mut st = shared.lock().unwrap();
                st.forget_login();
                (st.busy, st.captcha) = (false, false);
                st.error = other.err().unwrap_or_else(|| "CAPTCHA cancelled".into());
                None
            }
        };
    }
}

/// One login call; the CAPTCHA page's URL when Proton asks for one first.
async fn login_once(shared: &Shared, settings: &Settings, captcha_token: &str) -> Option<String> {
    let (username, password, session) = {
        let mut st = shared.lock().unwrap();
        (st.busy, st.captcha, st.need_two_factor) = (true, false, false);
        st.error.clear();
        (st.username.clone(), st.password.clone(), st.pending.clone())
    };
    let response = match proton_api::way(settings) {
        Ok(way) => Ok(proton_api::login(&username, &password, session.as_ref(), captcha_token, way).await),
        Err(error) => Err(error),
    };
    answer(shared, settings, response).await
}

/// Sends the authenticator app's code after a login that asked for it.
pub async fn two_factor(shared: &Shared, settings: &Settings, code: &str) {
    let session = {
        let mut st = shared.lock().unwrap();
        (st.busy, st.need_two_factor) = (true, true);
        st.error.clear();
        st.pending.clone()
    };
    let response = match proton_api::way(settings) {
        Ok(way) => Ok(proton_api::two_factor(session.as_ref(), code.trim(), way).await),
        Err(error) => Err(error),
    };
    answer(shared, settings, response).await;
}

async fn answer(shared: &Shared, settings: &Settings, response: Result<ProtonLoginResponse, String>) -> Option<String> {
    {
        let mut st = shared.lock().unwrap();
        st.busy = false;
        let response = match response {
            Ok(r) => r,
            Err(e) => {
                st.error = e;
                return None;
            }
        };
        st.pending = response.session.clone();
        match ProtonLoginState::try_from(response.state) {
            Ok(ProtonLoginState::ProtonLoginDone) => {
                st.account.take_session(response.session.as_ref());
                st.account.username = st.username.clone();
                st.need_two_factor = false;
                st.forget_login();
                st.save();
                if !st.error.is_empty() {
                    st.account = Account::default(); // not kept: not signed in
                    return None;
                }
            }
            Ok(ProtonLoginState::ProtonLoginCaptcha) => {
                (st.busy, st.captcha) = (true, true);
                return Some(response.captcha_url);
            }
            Ok(ProtonLoginState::ProtonLoginTwoFactor) => {
                st.need_two_factor = true;
                return None;
            }
            _ => {
                // a wrong 2FA code leaves the login waiting for another one
                let waiting = st.need_two_factor && response.error_code != 401;
                if !waiting {
                    st.forget_login();
                }
                st.need_two_factor = waiting;
                st.error = response.error;
                return None;
            }
        }
    }
    load_servers(shared, settings).await;
    None
}

/// Fetches the plan's servers, as the Windows app does at every start. Proton's API is filtered on some
/// networks: until a fetch works, the list the last good one kept is shown (saved_at).
pub async fn load_servers(shared: &Shared, settings: &Settings) {
    let session = {
        let mut st = shared.lock().unwrap();
        if !st.account.signed_in() || st.busy {
            return;
        }
        st.read_cache();
        st.busy = true;
        st.error.clear();
        st.account.session()
    };
    let response = match proton_api::way(settings) {
        Ok(way) => Ok(proton_api::servers(Some(&session), way).await),
        Err(error) => Err(error),
    };
    {
        let mut st = shared.lock().unwrap();
        st.busy = false;
        let mut response = match response {
            Ok(r) => r,
            Err(e) => {
                st.error = e;
                return;
            }
        };
        if response.error_code == 401 {
            st.sign_out_here();
            st.error = response.error;
            return;
        }
        // a refreshed session replaces the one sent, even when the list failed after it
        st.account.take_session(response.session.as_ref());
        if !response.error.is_empty() {
            st.save();
            st.error = response.error;
            return;
        }
        let ports = |p: &[i32]| p.iter().filter_map(|&p| u16::try_from(p).ok()).collect::<Vec<u16>>();
        st.account.udp_ports = ports(&response.wireguard_udp_ports);
        st.account.tcp_ports = ports(&response.wireguard_tcp_ports);
        st.account.tls_ports = ports(&response.wireguard_tls_ports);
        (st.plan, st.servers, st.loads_known, st.saved_at) = (response.plan_name.clone(), response.servers.clone(), response.loads_known, None);
        // the picked server's addresses and key as the list has them now
        let (picked, physical) = (st.account.server.clone(), st.account.physical.clone());
        st.select(&picked, &physical, &settings.proton.protocol);
        st.save();
        response.session = None; // no tokens in it
        let _ = std::fs::write(cache_file(), response.encode_to_vec());
    }
    renew_certificate(shared, settings).await; // as the Windows app does once signed in, and when due
}

/// Has Proton certify the device's key when there is no certificate or it is due for renewal
/// (ConnectionCertificateManager.IsToRequest).
// shortcut: renewed when Settings > Proton opens, at a test and at connect only; a tunnel kept up past the expiration drops
async fn renew_certificate(shared: &Shared, settings: &Settings) {
    let (session, key) = {
        let st = shared.lock().unwrap();
        let due = st.account.certificate_refresh <= now();
        if !st.account.signed_in() || (!due && !st.account.wireguard_key.is_empty()) {
            return;
        }
        (st.account.session(), st.account.key.clone())
    };
    let response = match proton_api::way(settings) {
        Ok(way) => Ok(proton_api::certificate(Some(&session), &key, way).await),
        Err(error) => Err(error),
    };
    let mut st = shared.lock().unwrap();
    let response = match response {
        Ok(r) => r,
        Err(e) => {
            st.error = e;
            return;
        }
    };
    if response.error_code == 401 {
        st.sign_out_here();
        st.error = response.error;
        return;
    }
    st.account.take_session(response.session.as_ref());
    if response.error.is_empty() {
        st.account.key = response.key;
        st.account.wireguard_key = response.wireguard_private_key;
        st.account.certificate_refresh = response.refresh_time;
        st.account.certificate_expiration = response.expiration_time;
    }
    st.save();
    if !response.error.is_empty() {
        st.error = response.error;
    }
}

/// The Proton profile's options for the core (HiddifyOptions.proton), its certificate renewed first when
/// due; the message for the user when it cannot connect.
pub async fn connection_options(shared: &Shared, settings: &Settings) -> Result<Value, String> {
    {
        let st = shared.lock().unwrap();
        if !st.account.signed_in() {
            return Err("Proton: sign in first, in Settings > Proton".into());
        }
        if st.account.server.is_empty() {
            return Err("Proton: pick a server in Settings > Proton".into());
        }
    }
    renew_certificate(shared, settings).await;
    let mut st = shared.lock().unwrap();
    if st.account.certificate_expiration <= now() {
        // signed out by now: the session is over, which the error says
        let hint = if st.account.signed_in() { ". This network may filter Proton's API: try another Fetch route in Settings > Proton" } else { "" };
        return Err(format!("Proton: the connection certificate could not be renewed: {}{hint}", st.error.trim_end_matches('.')));
    }
    st.read_cache();
    let protocol = settings.proton.protocol.as_str();
    let servers = if st.account.server == AUTO {
        let servers = st.auto_servers(protocol);
        if servers.is_empty() {
            return Err("Proton: no server list yet: open Settings > Proton to fetch it".into());
        }
        servers
    } else {
        // from the list when it has the server: the protocol may have changed since it was picked
        let picked = st.servers.iter().find(|s| s.id == st.account.server);
        let peer = picked.and_then(|s| st.peer_of(s, protocol).map(|p| server_options(s, p))).or_else(|| st.account.server_peer.clone());
        match peer {
            Some(peer) if peer.as_object().is_some_and(|o| !o.is_empty()) => vec![peer],
            _ => return Err(format!("Proton: {}", jiyu_net::proton::GONE)),
        }
    };
    Ok(st.profile_options(settings, servers))
}

/// Measure the selected Proton servers independently of the VPN chain.
pub async fn test(shared: &Shared, settings: &Settings, only: Option<Vec<String>>) {
    let protocol = settings.proton.protocol.as_str();
    let servers = {
        let mut st = shared.lock().unwrap();
        if st.test_running {
            return;
        }
        // each through the physical server the connect takes; one without the protocol is not tested
        let list: Vec<(String, Value)> = st
            .servers
            .iter()
            .filter(|s| only.as_ref().is_none_or(|o| o.contains(&s.id)))
            .filter_map(|s| st.peer_of(s, protocol).map(|p| (s.id.clone(), server_options(s, p))))
            .collect();
        if list.is_empty() {
            return;
        }
        st.testing = list.iter().map(|s| s.0.clone()).collect();
        st.test_running = true;
        st.error.clear(); // the last test's error is not this one's
        list.into_iter().map(|s| s.1).collect::<Vec<Value>>()
    };
    renew_certificate(shared, settings).await;
    let options = shared.lock().unwrap().profile_options(settings, servers);
    let mut rust_settings: Value = serde_json::from_str(&settings.core_json(false)).unwrap_or_default();
    rust_settings["proton"] = options;
    rust_settings["chain-status"] = "off".into();
    let options = &rust_settings["proton"];
    let report = |index: usize, t: &jiyu_net::proton::Tested| {
        let id = options["servers"][index]["id"].as_str().unwrap_or("").to_string();
        let mut st = shared.lock().unwrap();
        st.testing.remove(&id);
        st.tests.insert(id.clone(), ProtonTestResult {
            id,
            latency_ms: t.latency_ms.map_or(-1, |ms| ms as i32),
            protocols: t.protocols.iter().map(|p| p.to_string()).collect(),
        });
        st.test_revision += 1;
    };
    let response = jiyu_net::proton::test_progress(&rust_settings, report).await;
    let mut st = shared.lock().unwrap();
    st.test_running = false;
    st.testing.clear();
    match response {
        Ok((_, error)) => {
            if only.is_none() {
                let ids: HashSet<_> = options["servers"].as_array().into_iter().flatten().filter_map(|s| s["id"].as_str()).collect();
                st.tests.retain(|id, _| ids.contains(id.as_str()));
            }
            if !error.is_empty() {
                st.error = format!("Proton test: no server worked: {error}");
            }
        }
        Err(e) => st.error = e,
    }
}

/// Signs out at Proton, then here whatever Proton answered (a session that no longer opens included).
pub async fn logout(shared: &Shared, settings: &Settings) {
    let session = {
        let mut st = shared.lock().unwrap();
        st.busy = true;
        st.account.signed_in().then(|| st.account.session())
    };
    if let (Some(session), Ok(way)) = (session, proton_api::way(settings)) {
        let _ = proton_api::logout(Some(&session), way).await;
    }
    shared.lock().unwrap().sign_out_here();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn physical(id: &str, entry: &str, tls: &str, key: &str) -> ProtonPhysicalServer {
        ProtonPhysicalServer { id: id.into(), entry_ip: entry.into(), wireguard_tls_ip: tls.into(), x25519_public_key: key.into(), ..Default::default() }
    }

    fn server(id: &str, country: &str, features: u64, score: f32, physicals: Vec<ProtonPhysicalServer>) -> ProtonServer {
        ProtonServer { id: id.into(), name: format!("{country}#{id}"), exit_country: country.into(), features, score, status: 1, physical_servers: physicals, ..Default::default() }
    }

    #[test]
    fn a_machine_listed_twice_is_one_way_to_connect() {
        let s = server("1", "DE", 0, 1.0, vec![physical("a", "1.1.1.1", "", "k"), physical("b", "1.1.1.1", "", "k"), physical("c", "2.2.2.2", "9.9.9.9", "k")]);
        assert_eq!(physicals(&s, "wireguard-udp").len(), 2);
        assert_eq!(address(physicals(&s, "wireguard-tls")[1], "wireguard-tls"), "9.9.9.9");
        // a relay-less server goes through its entry IP for TLS too
        assert_eq!(address(physicals(&s, "wireguard-tls")[0], "wireguard-tls"), "1.1.1.1");
        assert_eq!(peer(&s, "wireguard-udp", "c").unwrap().id, "c");
        assert_eq!(peer(&s, "wireguard-udp", "zz").unwrap().id, "a");
    }

    #[test]
    fn auto_takes_standard_servers_by_score_silent_last() {
        let mut st = State::default();
        st.loads_known = true;
        st.servers = vec![
            server("1", "DE", 0, 3.0, vec![physical("a", "1.1.1.1", "", "k")]),
            server("2", "DE", 1, 0.5, vec![physical("b", "2.2.2.2", "", "k")]), // Secure Core
            server("3", "NL", 0, 2.0, vec![physical("c", "3.3.3.3", "", "k")]),
            server("4", "NL", 0, 1.0, vec![physical("d", "4.4.4.4", "", "k")]),
        ];
        st.tests.insert("4".into(), ProtonTestResult { id: "4".into(), latency_ms: -1, ..Default::default() });
        let ids: Vec<String> = st.auto_servers("auto").iter().map(|s| s["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids, ["3", "1", "4"]);
    }

    #[test]
    fn the_profile_carries_the_settings_and_key() {
        let mut st = State::default();
        st.account.wireguard_key = "wg".into();
        st.account.udp_ports = vec![51820];
        let mut s = Settings::default();
        s.proton.protocol = "wireguard-tls".into();
        s.proton.tls_port = 443;
        let server = server("1", "DE", 0, 1.0, vec![physical("a", "1.1.1.1", "5.5.5.5", "pk")]);
        let v = st.profile_options(&s, vec![server_options(&server, &server.physical_servers[0])]);
        assert_eq!(v["protocol"], "wireguard-tls");
        assert_eq!(v["tls-port"], 443);
        assert_eq!(v["private-key"], "wg");
        assert_eq!(v["udp-ports"], json!([51820]));
        assert_eq!(v["servers"][0], json!({ "id": "1", "public-key": "pk", "udp-ip": "1.1.1.1", "tls-ip": "5.5.5.5" }));
    }

    #[test]
    fn rows_open_the_picked_country_and_filter() {
        let mut st = State::default();
        st.servers = vec![
            server("1", "DE", 4, 1.0, vec![physical("a", "1.1.1.1", "", "k"), physical("b", "2.2.2.2", "", "k")]),
            server("2", "NL", 0, 1.0, vec![physical("c", "3.3.3.3", "", "k")]),
        ];
        st.account.server = "1".into();
        let rows = st.rows("auto", "", false);
        let kinds: Vec<(&str, &str)> = rows.iter().map(|r| (r.kind, r.id.as_str())).collect();
        assert_eq!(kinds, [("country", "DE"), ("server", "1"), ("country", "NL")]);
        assert_eq!(rows[1].detail, "2 servers · P2P");
        assert!(rows[1].picked && rows[1].expandable && !rows[1].expanded);
        assert!(rows.iter().all(|r| r.load == -1), "not known yet");
        (st.loads_known, st.servers[0].status, st.servers[0].load) = (true, 1, 46);
        assert_eq!(st.rows("auto", "", false).iter().map(|r| r.load).collect::<Vec<_>>(), [-1, 46, -1]);
        st.toggled.insert("server:1".into());
        st.toggled.insert("country:NL".into());
        let rows = st.rows("auto", "", false);
        assert_eq!(rows.len(), 6);
        assert!(rows[2].picked && rows[2].kind == "physical"); // its default physical server
        assert_eq!(st.rows("auto", "nl", false).len(), 2);
        st.tests.insert("2".into(), ProtonTestResult { id: "2".into(), latency_ms: -1, ..Default::default() });
        assert!(st.rows("auto", "", true).iter().all(|r| r.id != "2"));
    }

    #[test]
    fn ports_add_the_windows_apps() {
        let a = Account { udp_ports: vec![51820, 443], ..Default::default() };
        assert_eq!(a.ports("wireguard-udp"), [51820, 443, 88, 1224, 500, 4500]);
        assert_eq!(a.ports("wireguard-tls"), [443]);
    }
}
