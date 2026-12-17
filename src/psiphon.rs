//! Psiphon's lists and its server list (the current app's psiphon_server_list.dart and
//! psiphon_servers_page.dart): got by the app, as Psiphon's own download of it is blocked on many
//! networks; the core checks its signature and adds it to the list built into it. Its servers are
//! tested and one can be pinned (Settings > Psiphon).

use crate::argo;
use crate::core::Core;
use crate::store::{self, Settings};
use base64::Engine;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// The regions Psiphon can exit in (the current app's PsiphonRegion), AUTO first.
pub const REGIONS: [(&str, &str); 32] = [
    ("AUTO", "Auto"),
    ("AT", "Austria"),
    ("AU", "Australia"),
    ("BE", "Belgium"),
    ("BG", "Bulgaria"),
    ("CA", "Canada"),
    ("CH", "Switzerland"),
    ("CZ", "Czech Republic"),
    ("DE", "Germany"),
    ("DK", "Denmark"),
    ("EE", "Estonia"),
    ("ES", "Spain"),
    ("FI", "Finland"),
    ("FR", "France"),
    ("GB", "United Kingdom"),
    ("HR", "Croatia"),
    ("HU", "Hungary"),
    ("IE", "Ireland"),
    ("IN", "India"),
    ("IT", "Italy"),
    ("JP", "Japan"),
    ("LV", "Latvia"),
    ("NL", "Netherlands"),
    ("NO", "Norway"),
    ("PL", "Poland"),
    ("PT", "Portugal"),
    ("RO", "Romania"),
    ("RS", "Serbia"),
    ("SE", "Sweden"),
    ("SG", "Singapore"),
    ("SK", "Slovakia"),
    ("US", "United States"),
];

/// The tunnel protocols Psiphon can be held to (the current app's psiphonProtocols).
pub const PROTOCOLS: [&str; 15] = [
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "QUIC-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
    "CONJURE-OSSH",
];

/// The CDNs domain fronting goes through, by the core's set names (hiddify-sing-box
/// protocol/psiphon/h_cdn_edges.go), with the names shown.
pub const CDNS: [(&str, &str); 10] = [
    ("psiphon-akamai", "Akamai"),
    ("legacy-android-overrides", "Akamai (legacy)"),
    ("curated-fronting", "Akamai (curated)"),
    ("fastly", "Fastly"),
    ("cloudflare", "Cloudflare"),
    ("cloudfront", "Amazon CloudFront"),
    ("psiphon-bunny", "Bunny CDN"),
    ("google", "Google"),
    ("github", "GitHub"),
    ("vercel", "Vercel"),
];

/// Where Psiphon publishes its list (hiddify-core config.PsiphonServerListURL).
pub const LIST_URL: &str = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

pub fn list_file() -> PathBuf {
    store::data_dir().join("psiphon_server_list")
}

/// settings with the list the app got, for the core that connects or tests: it goes with every
/// Psiphon it runs.
pub fn with_list(mut settings: Settings) -> Settings {
    if let Ok(bytes) = std::fs::read(list_file()) {
        settings.psiphon_list = base64::engine::general_purpose::STANDARD.encode(bytes);
    }
    settings
}

pub fn country(code: &str) -> String {
    REGIONS.iter().skip(1).find(|r| r.0 == code).map_or(code, |r| r.1).to_string()
}

/// One server of the list.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub ip: String,
    /// its country code
    pub region: String,
    /// the PROTOCOLS it runs
    pub protocols: Vec<String>,
    /// those it runs over TCP to its own address, with their ports
    pub tcp_ports: Vec<(String, u16)>,
}

impl Server {
    /// Whether Psiphon can reach it with protocol ("" any).
    pub fn runs(&self, protocol: &str) -> bool {
        protocol.is_empty() || self.protocols.iter().any(|p| p == protocol)
    }

    /// The port a TCP test dials: protocol's when it runs it over TCP, else its first.
    pub fn tcp_port(&self, protocol: &str) -> Option<u16> {
        self.tcp_ports.iter().find(|p| p.0 == protocol).or(self.tcp_ports.first()).map(|p| p.1)
    }
}

/// The servers of a Psiphon server list: zlib-compressed signed JSON whose data has a server entry
/// per line, in hex (four fields, then its JSON). A line it cannot read is left out; an error when
/// it is not a list at all (a captive portal's page, a cut download).
pub fn read_servers(bytes: &[u8]) -> Result<Vec<Server>, String> {
    let not_a_list = || "not a Psiphon server list".to_string();
    let mut text = String::new();
    flate2::read::ZlibDecoder::new(bytes).read_to_string(&mut text).map_err(|_| not_a_list())?;
    let package: serde_json::Value = serde_json::from_str(&text).map_err(|_| not_a_list())?;
    let (Some(data), Some(_)) = (package["data"].as_str(), package["signature"].as_str()) else {
        return Err(not_a_list());
    };
    Ok(data.lines().filter_map(read_entry).collect())
}

fn read_entry(line: &str) -> Option<Server> {
    let hex = line.trim();
    if hex.is_empty() || hex.len() % 2 == 1 || !hex.is_ascii() {
        return None;
    }
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<_, _>>().ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let entry: serde_json::Value = serde_json::from_str(&text[text.find('{')?..]).ok()?;
    let capabilities: Vec<&str> = entry["capabilities"].as_array().map(|a| a.iter().filter_map(|c| c.as_str()).collect()).unwrap_or_default();
    let port = |key: &str| entry[key].as_u64().filter(|&p| p > 0 && p <= 65535).map(|p| p as u16);
    let meek = port("meekServerPort");
    // the ports Psiphon dials for each (GetDialPortNumber); TLS-OSSH shares the meek port without its own
    let ports = [
        ("OSSH", port("sshObfuscatedPort")),
        ("TLS-OSSH", port("tlsOSSHPort").or(meek)),
        ("SSH", port("sshPort")),
        ("SHADOWSOCKS-OSSH", port("sshShadowsocksPort")),
        ("UNFRONTED-MEEK-HTTPS-OSSH", meek),
        ("UNFRONTED-MEEK-SESSION-TICKET-OSSH", meek),
        ("UNFRONTED-MEEK-OSSH", meek),
    ];
    let protocols: Vec<String> = PROTOCOLS.iter().filter(|p| server_runs(&capabilities, p)).map(|p| p.to_string()).collect();
    Some(Server {
        ip: entry["ipAddress"].as_str()?.to_string(),
        region: entry["region"].as_str().unwrap_or_default().to_string(),
        tcp_ports: ports.iter().filter_map(|(p, port)| Some((p.to_string(), (*port)?))).filter(|p| protocols.contains(&p.0)).collect(),
        protocols,
    })
}

/// Whether a server of these capabilities runs protocol, as Psiphon decides it (serverEntry.go
/// hasCapability): the name without -OSSH (and -CDN, the fork's CDN forms of the fronted ones),
/// PASSTHROUGH suffixes and QUICv1 read as plain, TLS-OSSH also on the meek HTTPS ports with
/// PASSTHROUGH-v2.
pub fn server_runs(capabilities: &[&str], protocol: &str) -> bool {
    let base = protocol.replacen("-CDN", "", 1);
    let required = base.strip_suffix("-OSSH").unwrap_or(&base);
    capabilities.iter().any(|&original| {
        let mut capability = original.replace("-PASSTHROUGH-v2", "").replace("-PASSTHROUGH", "");
        if capability == "QUICv1" {
            capability = "QUIC".into();
        }
        capability == required
            || required == "TLS" && matches!(original, "UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2" | "UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH-v2")
    })
}

/// Gets the list again over the settings' fetch route into the list file: how many servers it has.
pub async fn get_list(core: &Core, settings: &Settings) -> Result<usize, String> {
    // the fetch routes are those of the settings the core was given last
    core.apply(settings).await?;
    let route = settings.fetch_mode(&settings.psiphon.fetch_route);
    // a WARP or profile tunnel needs up to 40 s to come up first
    let timeout = if route.is_empty() || route == "fragment" { 60_000 } else { 100_000 };
    let (body, _) = core.fetch_bytes(LIST_URL, "", &route, timeout).await?;
    let count = read_servers(&body)?.len();
    std::fs::create_dir_all(store::data_dir()).map_err(|e| e.to_string())?;
    // written aside and renamed: a cut list would fail its signature at every start of Psiphon
    let tmp = list_file().with_extension("tmp");
    std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, list_file())).map_err(|e| e.to_string())?;
    Ok(count)
}

/// The list file's servers and when it was got; none when there is no file.
pub fn read_list() -> Result<Option<(Vec<Server>, SystemTime)>, String> {
    let path = list_file();
    let Ok(bytes) = std::fs::read(&path) else { return Ok(None) };
    let got_at = std::fs::metadata(&path).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
    Ok(Some((read_servers(&bytes)?, got_at)))
}

/// The servers on the page: argo::State's list and tests by IP, with each one's details and why its
/// test failed.
#[derive(Default)]
pub struct State {
    pub list: argo::State,
    pub servers: HashMap<String, Server>,
    pub errors: HashMap<String, String>,
}

impl State {
    pub fn set_servers(&mut self, servers: Vec<Server>, got_at: SystemTime) {
        self.list.servers = servers.iter().map(|s| s.ip.clone()).collect();
        self.list.got_at = Some(got_at);
        self.servers = servers.into_iter().map(|s| (s.ip.clone(), s)).collect();
    }

    /// The IPs the page lists: the region's (all with AUTO) and the pinned one, by country, those that
    /// worked first, the fastest first, then the untested, then the failed. While a test runs, in the
    /// order it began with: rows do not jump under the pointer.
    pub fn rows(&self, region: &str, hide_failed: bool, pinned: &str) -> Vec<String> {
        let order = self.list.frozen.clone().unwrap_or_else(|| self.order());
        let shown: Vec<String> = order
            .into_iter()
            .filter(|ip| region == "AUTO" || ip == pinned || self.servers.get(ip).is_some_and(|s| s.region == region))
            .collect();
        argo::filtered(&shown, &self.list.tests, "", hide_failed, pinned)
    }

    fn order(&self) -> Vec<String> {
        let rank = |ip: &String| match self.list.tests.get(ip) {
            Some(&ms) if ms >= 0 => (0, ms),
            None => (1, 0),
            Some(_) => (2, 0),
        };
        let country = |ip: &String| self.servers.get(ip).map(|s| country(&s.region)).unwrap_or_default();
        let mut v = self.list.servers.clone();
        v.sort_by(|a, b| country(a).cmp(&country(b)).then(rank(a).cmp(&rank(b))).then(a.cmp(b)));
        v
    }

    /// Starts a test of these IPs: its number.
    pub fn start_test(&mut self, ips: Vec<String>) -> u64 {
        let (run, _) = self.list.start_test(Some(ips.clone()));
        for ip in &ips {
            self.list.tests.remove(ip);
            self.errors.remove(ip);
        }
        self.list.frozen = Some(self.order());
        run
    }

    pub fn result(&mut self, run: u64, ip: &str, ms: i32, error: String) {
        if run != self.list.run {
            return;
        }
        if error.is_empty() {
            self.errors.remove(ip);
        } else {
            self.errors.insert(ip.to_string(), error);
        }
        self.list.result(run, ip, &[(ip.to_string(), ms)], "");
    }

    pub fn clear(&mut self) {
        self.list.stop();
        self.list.tests.clear();
        self.errors.clear();
    }
}

/// The time a TCP connection to ip:port takes, in ms; -1 when none comes up in 3 s.
async fn tcp_delay(ip: &str, port: u16) -> i32 {
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => (start.elapsed().as_millis() as i32).max(1),
        _ => -1,
    }
}

/// Runs a test of the servers as the current app does: a TCP connection to each first, which only
/// orders them (a middlebox can answer it), the fastest first; then a real Psiphon tunnel to each in
/// the core, whose result counts. A server whose own port for the protocol refused twice is not
/// tunneled: Psiphon would dial that port alone. tunnel is the core's test of one IP
/// (Core::test_psiphon_server); done is told after each result.
pub async fn test<F>(
    state: Arc<Mutex<State>>,
    run: u64,
    servers: Vec<Server>,
    protocol: String,
    tunnel: impl Fn(String) -> F + Clone + Send + 'static,
    done: impl Fn() + Clone + Send + 'static,
) where
    F: std::future::Future<Output = (i32, String)> + Send,
{
    const PROBES: usize = 32;
    // each tunnel is a Psiphon of its own in the core
    const TUNNELS: usize = 8;
    let still = move |state: &Arc<Mutex<State>>| state.lock().unwrap().list.run == run;

    let probing: VecDeque<(String, u16)> = servers.iter().filter_map(|s| Some((s.ip.clone(), s.tcp_port(&protocol)?))).collect();
    let probing = Arc::new(Mutex::new(probing));
    let probed = Arc::new(Mutex::new(HashMap::<String, i32>::new()));
    let workers: Vec<_> = (0..PROBES)
        .map(|_| {
            let (probing, probed, state) = (probing.clone(), probed.clone(), state.clone());
            tokio::spawn(async move {
                while still(&state) {
                    let Some((ip, port)) = probing.lock().unwrap().pop_front() else { return };
                    let mut ms = tcp_delay(&ip, port).await;
                    if ms < 0 {
                        // a lost SYN is not a dead server
                        ms = tcp_delay(&ip, port).await;
                    }
                    probed.lock().unwrap().insert(ip, ms);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.await;
    }
    if !still(&state) {
        return;
    }

    let probed = probed.lock().unwrap().clone();
    // answered fastest first, then those with no TCP port of their own (fronted, QUIC), then the silent
    let order = |s: &Server| match probed.get(&s.ip) {
        None => 1 << 30,
        Some(-1) => i32::MAX,
        Some(&ms) => ms,
    };
    let mut ordered = servers;
    ordered.sort_by_key(order);
    let queue = Arc::new(Mutex::new(VecDeque::from(ordered)));
    let workers: Vec<_> = (0..TUNNELS)
        .map(|_| {
            let (queue, state, probed, protocol, tunnel, done) = (queue.clone(), state.clone(), probed.clone(), protocol.clone(), tunnel.clone(), done.clone());
            tokio::spawn(async move {
                while still(&state) {
                    let Some(server) = queue.lock().unwrap().pop_front() else { return };
                    let own_port = server.tcp_ports.iter().find(|p| p.0 == protocol);
                    let (ms, error) = match own_port {
                        Some((_, port)) if probed.get(&server.ip) == Some(&-1) => (-1, format!("no TCP connection to its {protocol} port {port}")),
                        _ => tunnel(server.ip.clone()).await,
                    };
                    state.lock().unwrap().result(run, &server.ip, ms, error);
                    done();
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    fn list(data: &str) -> Vec<u8> {
        let package = serde_json::json!({ "data": data, "signature": "x" }).to_string();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(package.as_bytes()).unwrap();
        z.finish().unwrap()
    }

    #[test]
    fn reads_a_list() {
        let a = hex(r#"1.2.3.4 0 x y {"ipAddress":"1.2.3.4","region":"DE","capabilities":["OSSH","QUICv1","UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2"],"sshObfuscatedPort":443,"meekServerPort":8443}"#);
        let b = hex(r#"5.6.7.8 0 x y {"ipAddress":"5.6.7.8","region":"US","capabilities":["SSH"],"sshPort":22}"#);
        let servers = read_servers(&list(&format!("{a}\nnot hex\n{b}\n"))).unwrap();
        assert_eq!(servers.len(), 2);
        let s = &servers[0];
        assert_eq!((s.ip.as_str(), s.region.as_str()), ("1.2.3.4", "DE"));
        assert_eq!(s.protocols, ["OSSH", "TLS-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "QUIC-OSSH"]);
        // TLS-OSSH on the meek port; QUIC has no TCP port
        assert_eq!(s.tcp_ports, [("OSSH".to_string(), 443), ("TLS-OSSH".to_string(), 8443), ("UNFRONTED-MEEK-HTTPS-OSSH".to_string(), 8443)]);
        assert!(s.runs("") && s.runs("QUIC-OSSH") && !s.runs("SSH"));
        assert_eq!((s.tcp_port("TLS-OSSH"), s.tcp_port("QUIC-OSSH")), (Some(8443), Some(443)));
        assert_eq!(servers[1].tcp_port(""), Some(22));
        assert!(read_servers(b"<html>").is_err());
    }

    #[test]
    fn fronted_cdn_forms_read_as_fronted() {
        assert!(server_runs(&["FRONTED-MEEK"], "FRONTED-MEEK-CDN-OSSH"));
        assert!(server_runs(&["UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH"], "UNFRONTED-MEEK-SESSION-TICKET-OSSH"));
        assert!(!server_runs(&["OSSH"], "SSH"));
    }

    #[test]
    fn rows_by_country_then_speed() {
        let server = |ip: &str, region: &str| Server { ip: ip.into(), region: region.into(), protocols: vec![], tcp_ports: vec![] };
        let mut st = State::default();
        st.set_servers(vec![server("1", "US"), server("2", "DE"), server("3", "DE"), server("4", "DE")], SystemTime::UNIX_EPOCH);
        st.list.tests = [("2".to_string(), -1), ("3".to_string(), 300), ("4".to_string(), 100)].into();
        assert_eq!(st.rows("AUTO", false, ""), ["4", "3", "2", "1"]);
        // the region's, the pinned one too; hide failed keeps the pinned
        assert_eq!(st.rows("DE", true, "1"), ["4", "3", "1"]);
        assert_eq!(st.rows("DE", true, "2"), ["4", "3", "2"]);
    }

    #[test]
    fn a_stopped_test_drops_late_results() {
        let mut st = State::default();
        let run = st.start_test(vec!["1".into()]);
        st.clear();
        st.result(run, "1", 120, String::new());
        assert!(st.list.tests.is_empty());
    }
}
