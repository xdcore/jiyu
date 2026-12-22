//! Psiphon's lists and its server list (the current app's psiphon_server_list.dart and
//! psiphon_servers_page.dart): got by the app, as Psiphon's own download of it is blocked on many
//! networks; the core checks its signature and adds it to the list built into it. Its servers are
//! tested and one can be pinned (Settings > Psiphon).

use crate::argo;
use crate::store::{self, Settings};
use base64::Engine;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub use jiyu_net::psiphon_options::{CDNS, LIST_URL, PROTOCOLS, REGIONS, Server, country, read_servers};
#[cfg(test)]
use jiyu_net::psiphon_options::server_runs;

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

/// Gets the list again over the settings' fetch route into the list file: how many servers it has.
pub async fn get_list(settings: &Settings) -> Result<usize, String> {
    let route = settings.fetch_mode(&settings.psiphon.fetch_route);
    let (body, _) = crate::fetch::download(settings, LIST_URL, "", &route, std::time::Duration::from_secs(60)).await?;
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

/// One server's delay in ms through a Psiphon pinned to it, in the folder of its slot, whose files no other uses
/// meanwhile; -1 when it did not work, and why.
pub async fn delay(settings: &serde_json::Value, ip: &str, slot: usize) -> (i32, String) {
    let data = store::data_dir().join("working").join(format!("psiphon-test-{slot}"));
    if let Err(e) = std::fs::create_dir_all(&data) {
        return (-1, format!("{}: {e}", data.display()));
    }
    let module = jiyu_net::go::Module { program: crate::core::psiphon_path(), data, past: None };
    match jiyu_net::url_test::psiphon_server(settings, ip, &module).await {
        Ok(delay) => ((delay.as_millis() as i32).max(1), String::new()),
        Err(e) => (-1, e),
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
/// orders them (a middlebox can answer it), the fastest first; then a real Psiphon tunnel to each,
/// whose result counts. A server whose own port for the protocol refused twice is not
/// tunneled: Psiphon would dial that port alone. tunnel is the test of one IP, in the slot of its
/// worker (delay); done is told after each result.
pub async fn test<F>(
    state: Arc<Mutex<State>>,
    run: u64,
    servers: Vec<Server>,
    protocol: String,
    tunnel: impl Fn(String, usize) -> F + Clone + Send + 'static,
    done: impl Fn() + Clone + Send + 'static,
) where
    F: std::future::Future<Output = (i32, String)> + Send,
{
    const PROBES: usize = 32;
    // each tunnel is a Psiphon of its own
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
        .map(|slot| {
            let (queue, state, probed, protocol, tunnel, done) = (queue.clone(), state.clone(), probed.clone(), protocol.clone(), tunnel.clone(), done.clone());
            tokio::spawn(async move {
                while still(&state) {
                    let Some(server) = queue.lock().unwrap().pop_front() else { return };
                    let own_port = server.tcp_ports.iter().find(|p| p.0 == protocol);
                    let (ms, error) = match own_port {
                        Some((_, port)) if probed.get(&server.ip) == Some(&-1) => (-1, format!("no TCP connection to its {protocol} port {port}")),
                        _ => tunnel(server.ip.clone(), slot).await,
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

    /// Real tunnels, one to each of eight servers: XDG_DATA_HOME=$(mktemp -d) JIYU_PSIPHON=target/jiyu-psiphon
    /// LIST=<a server_list_compressed> cargo test -p jiyu a_tunnel_to_each -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "the internet"]
    async fn a_tunnel_to_each() {
        let list = std::fs::read(std::env::var("LIST").unwrap()).unwrap();
        let settings = Settings { psiphon_list: base64::engine::general_purpose::STANDARD.encode(&list), ..Default::default() };
        let settings: serde_json::Value = serde_json::from_str(&settings.core_json(false)).unwrap();
        let servers = read_servers(&list).unwrap();
        let step = servers.len() / 8;
        let tests = servers.iter().step_by(step).take(8).enumerate().map(|(slot, s)| delay(&settings, &s.ip, slot));
        let results = futures_util::future::join_all(tests).await;
        results.iter().for_each(|(ms, why)| println!("{ms} ms {}", why.split(':').next_back().unwrap()));
        assert!(results.iter().any(|r| r.0 > 0));
        assert_eq!(delay(&settings, "192.0.2.1", 0).await.0, -1, "of no list");
    }
}
