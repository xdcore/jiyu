//! The built-in profiles, WARP, Psiphon and Argo: locked profiles the core builds from the settings
//! (Hiddify's BuiltinProfile), and Argo's public servers, got and tested here (jiyu_net::argo).

use crate::store::{self, Settings};
use jiyu_net::argo::Remote;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::SystemTime;

/// The built-in profiles: the core's key (config BuiltinProfile) and the name the list shows.
/// The built-in profiles, as Hiddify lists them (BuiltinProfile): the core builds each from its
/// settings page's (Fragment's from the TLS tricks).
pub const BUILTINS: [(&str, &str); 9] =
    [("auto", "Auto"), ("warp", "WARP"), ("psiphon", "Psiphon"), ("tor", "Tor"), ("proton", "Proton"), ("mhr", "MHR"), ("fragment", "Fragment"), ("dnstt", "DNSTT"), ("argo", "Argo")];

/// A built-in profile's config: one proxy that goes nowhere, so it reads as a single config, and should
/// the core ever run it in place of what the settings build, nothing leaves unprotected.
pub fn placeholder(name: &str) -> String {
    serde_json::json!({ "outbounds": [{ "type": "socks", "tag": name, "server": "127.0.0.1", "server_port": 9 }] }).to_string()
}

/// What a connect of the built-in profile key runs: its name, its placeholder, and the settings with
/// what the core builds it from.
pub fn connection(key: &str, mut settings: Settings, tests: &Tests) -> Option<(String, String, Settings)> {
    let (key, name) = BUILTINS.iter().find(|b| b.0 == key)?;
    // WARP's mode is its tunnel's: over WireGuard or MASQUE
    settings.builtin_profile = if *key == "warp" { settings.warp.tunnel.clone() } else { key.to_string() };
    if matches!(*key, "argo" | "auto") {
        settings = with_list(settings, tests);
    }
    if *key == "auto" {
        // each way it tries is one alone
        settings.chain.status = "off".into();
    }
    Some((name.to_string(), placeholder(name), settings))
}

/// settings with what an Argo profile or hop connects with: the list the app got goes to the core that
/// connects (the VPN service keeps its own; none, it gets one itself), and the servers its test found working.
pub fn with_list(mut settings: Settings, tests: &Tests) -> Settings {
    settings.argo_list = std::fs::read_to_string(list_file()).unwrap_or_default();
    settings.argo_preferred = preferred(tests);
    settings
}

/// Argo's server list, as Argo signed it.
pub fn list_file() -> PathBuf {
    store::data_dir().join("argo_server_list")
}

/// A test's results: each server's delay in ms, -1 for one that did not work.
pub type Tests = HashMap<String, i32>;

/// The servers that worked, the fastest first: Auto tries them before the others.
pub fn preferred(tests: &Tests) -> Vec<String> {
    let mut worked: Vec<(&String, &i32)> = tests.iter().filter(|t| *t.1 >= 0).collect();
    worked.sort_by(|a, b| a.1.cmp(b.1).then(a.0.cmp(b.0)));
    worked.into_iter().map(|t| t.0.clone()).collect()
}

/// The servers as the page lists them: those that worked, then those not tested, then the failed,
/// each by name.
pub fn sorted(servers: &[String], tests: &Tests) -> Vec<String> {
    let rank = |s: &String| match tests.get(s) {
        Some(&ms) if ms >= 0 => 0,
        None => 1,
        Some(_) => 2,
    };
    let mut v = servers.to_vec();
    v.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.cmp(b)));
    v
}

/// Those of the list the search finds; with hide_failed, without the failed, but never without the
/// picked one.
pub fn filtered(list: &[String], tests: &Tests, query: &str, hide_failed: bool, picked: &str) -> Vec<String> {
    let q = query.trim().to_lowercase();
    list.iter()
        .filter(|s| !hide_failed || tests.get(*s).is_none_or(|&ms| ms >= 0) || *s == picked)
        .filter(|s| s.to_lowercase().contains(&q))
        .cloned()
        .collect()
}

/// Argo's public servers on the page: the list, what is being done, and the last test.
#[derive(Default)]
pub struct State {
    pub servers: Vec<String>,
    pub got_at: Option<SystemTime>,
    pub loading: bool,
    pub error: String,
    pub tests: Tests,
    pub testing: HashSet<String>,
    /// how many the test under way has, for its progress
    pub total: usize,
    /// the order the list had when the test began: rows do not jump under the pointer as results come
    pub frozen: Option<Vec<String>>,
    /// numbers the tests: one stopped, or a newer one, ends
    pub run: u64,
}

impl State {
    pub fn busy(&self) -> bool {
        self.loading || !self.testing.is_empty()
    }

    /// The rows the page shows, in their order.
    pub fn rows(&self, query: &str, hide_failed: bool, picked: &str) -> Vec<String> {
        let order = self.frozen.clone().unwrap_or_else(|| sorted(&self.servers, &self.tests));
        filtered(&order, &self.tests, query, hide_failed, picked)
    }

    /// Starts a test of only those, or of all anew: returns its number and the servers to test.
    pub fn start_test(&mut self, only: Option<Vec<String>>) -> (u64, Vec<String>) {
        if only.is_none() {
            self.tests.clear();
        }
        let servers = only.unwrap_or_else(|| self.servers.clone());
        self.frozen = Some(sorted(&self.servers, &self.tests));
        self.total = servers.len();
        self.testing = servers.iter().cloned().collect();
        self.error.clear();
        self.run += 1;
        (self.run, servers)
    }

    /// One server's result, if its test is still the one under way.
    pub fn result(&mut self, run: u64, server: &str, results: &[(String, i32)], error: &str) {
        if run != self.run {
            return;
        }
        for (id, ms) in results {
            self.tests.insert(id.clone(), *ms);
        }
        self.testing.remove(server);
        if !error.is_empty() {
            self.error = error.to_string();
        }
        if self.testing.is_empty() {
            self.done();
        }
    }

    /// Ends the test; the results it has stay. The last error shows only when none worked.
    pub fn stop(&mut self) {
        self.run += 1;
        self.done();
    }

    fn done(&mut self) {
        self.testing.clear();
        self.frozen = None;
        if self.tests.values().any(|&ms| ms >= 0) {
            self.error.clear();
        }
    }
}

/// When the list was got, as the page says it.
pub fn got_text(got: SystemTime, now: SystemTime) -> String {
    let secs = now.duration_since(got).map_or(0, |d| d.as_secs());
    let n = |n: u64, unit: &str| format!("Got {n} {unit}{} ago", if n == 1 { "" } else { "s" });
    match secs {
        s if s < 60 => "Got just now".into(),
        s if s < 3600 => n(s / 60, "minute"),
        s if s < 86_400 => n(s / 3600, "hour"),
        s => n(s / 86_400, "day"),
    }
}

/// The public servers of the list file for the region; none when there is no file.
pub fn read_list(region: &str) -> Result<Option<(Vec<String>, SystemTime)>, String> {
    let path = list_file();
    let Ok(text) = std::fs::read_to_string(&path) else { return Ok(None) };
    let got_at = std::fs::metadata(&path).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
    let servers = Remote::parse(&text)?.servers(region);
    Ok(Some((servers.into_iter().map(|s| s.server).collect(), got_at)))
}

/// Gets the list from Argo again, from any of its mirrors over the settings' fetch route, into the list
/// file: never an older one than there is.
pub async fn get_list(settings: &Settings) -> Result<(), String> {
    let route = settings.fetch_mode(&settings.argo.fetch_route);
    let core = crate::fetch::core(settings, &route)?;
    let kept = std::fs::read_to_string(list_file()).ok().and_then(|t| Remote::parse(&t).ok()).map_or(0, |r| r.serial);
    jiyu_net::argo::fetch(&core, &route, &store::data_dir().join("warp.json"), kept, &list_file()).await.map(|_| ())
}

fn core_settings(settings: &Settings) -> Result<serde_json::Value, String> {
    serde_json::from_str(&settings.core_json(false)).map_err(|e| e.to_string())
}

/// A test of the list's servers, each signed in to as a connect does it, then asked through a tunnel of
/// its own.
pub struct Tester {
    options: jiyu_net::argo::Options,
    reach: jiyu_net::argo::Reach,
    remote: Remote,
    url: String,
    /// for the service's test, where the spoof is root's to send
    core: serde_json::Value,
}

impl Tester {
    pub fn new(settings: &Settings) -> Result<Tester, String> {
        let mut settings = settings.clone();
        // the public servers are tested whichever network connects
        settings.argo.network = "public".into();
        settings.argo_list = std::fs::read_to_string(list_file()).map_err(|e| format!("Argo's server list: {e}"))?;
        let core = core_settings(&settings)?;
        Ok(Tester { options: jiyu_net::argo::Options::from_settings(&core)?, reach: jiyu_net::argo::Reach::past_tunnel(&core)?, remote: Remote::parse(&settings.argo_list)?, url: settings.url_test, core })
    }

    /// The server's delay in ms, -1 when it did not work, and why.
    pub async fn test(&self, server: &str) -> (i32, String) {
        let delay = if self.options.wants_root() {
            crate::core::service_delay(&self.core, "", server).await
        } else {
            jiyu_net::argo::delay(&self.options, &self.reach, &self.remote, server, &self.url).await.map(|d| d.as_millis() as u64)
        };
        match delay {
            Ok(ms) => (i32::try_from(ms).unwrap_or(i32::MAX).max(1), String::new()),
            Err(e) => (-1, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tests(v: &[(&str, i32)]) -> Tests {
        v.iter().map(|(s, ms)| (s.to_string(), *ms)).collect()
    }
    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn got_when() {
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let after = |s: u64| t + std::time::Duration::from_secs(s);
        assert_eq!(got_text(t, after(5)), "Got just now");
        assert_eq!(got_text(t, after(60)), "Got 1 minute ago");
        assert_eq!(got_text(t, after(7200)), "Got 2 hours ago");
        assert_eq!(got_text(t, after(86_400 * 3)), "Got 3 days ago");
        // a clock set back: not in the future
        assert_eq!(got_text(after(100), t), "Got just now");
    }

    #[test]
    fn preferred_fastest_first() {
        assert_eq!(preferred(&tests(&[("a", 300), ("b", -1), ("c", 120), ("d", 300)])), names(&["c", "a", "d"]));
        assert!(preferred(&Tests::new()).is_empty());
    }

    #[test]
    fn worked_then_untested_then_failed() {
        let t = tests(&[("d", -1), ("c", 50), ("a", 900)]);
        assert_eq!(sorted(&names(&["a", "b", "c", "d", "e"]), &t), names(&["a", "c", "b", "e", "d"]));
    }

    #[test]
    fn search_and_hide_failed_keep_the_picked() {
        let t = tests(&[("ir-1", -1), ("ir-2", 40), ("de-1", -1)]);
        let all = names(&["ir-1", "ir-2", "de-1", "ir-3"]);
        assert_eq!(filtered(&all, &t, " IR ", false, ""), names(&["ir-1", "ir-2", "ir-3"]));
        assert_eq!(filtered(&all, &t, "", true, ""), names(&["ir-2", "ir-3"]));
        assert_eq!(filtered(&all, &t, "", true, "de-1"), names(&["ir-2", "de-1", "ir-3"]));
    }

    #[test]
    fn a_test_keeps_its_order_and_ends() {
        let mut s = State { servers: names(&["b", "a", "c"]), ..Default::default() };
        let (run, servers) = s.start_test(None);
        assert_eq!(servers.len(), 3);
        assert!(s.busy());
        s.result(run, "c", &[("c".into(), 30)], "");
        // c worked, yet the rows stay where they were while the test runs
        assert_eq!(s.rows("", false, ""), names(&["a", "b", "c"]));
        // a result of a stopped test is dropped
        s.result(run - 1, "a", &[("a".into(), 10)], "");
        assert!(!s.tests.contains_key("a"));
        s.result(run, "a", &[("a".into(), -1)], "no answer");
        s.result(run, "b", &[("b".into(), -1)], "");
        assert!(!s.busy());
        assert_eq!(s.rows("", false, ""), names(&["c", "a", "b"]));
        // c worked: no error shows
        assert_eq!(s.error, "");
        // a test of one keeps the others' results
        let (run, only) = s.start_test(Some(names(&["a"])));
        assert_eq!((only, s.tests.len()), (names(&["a"]), 3));
        s.stop();
        s.result(run, "a", &[("a".into(), 5)], "");
        assert_eq!(s.tests["a"], -1);
        assert!(!s.busy());
    }

    #[test]
    fn the_error_shows_when_none_worked() {
        let mut s = State { servers: names(&["a"]), ..Default::default() };
        let (run, _) = s.start_test(None);
        s.result(run, "a", &[("a".into(), -1)], "Argo: refused");
        assert_eq!(s.error, "Argo: refused");
    }

    #[test]
    fn argo_connects_as_the_core_builds_it() {
        let (name, content, s) = connection("argo", Settings::default(), &tests(&[("x", 10)])).unwrap();
        assert_eq!(name, "Argo");
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!((v["outbounds"][0]["tag"].as_str(), v["outbounds"][0]["server_port"].as_u64()), (Some("Argo"), Some(9)));
        assert_eq!((s.builtin_profile.as_str(), s.argo_preferred.clone()), ("argo", names(&["x"])));
        assert!(connection("nope", Settings::default(), &Tests::new()).is_none());
    }

    #[test]
    fn warp_connects_over_its_tunnel() {
        let mut settings = Settings::default();
        let (name, _, s) = connection("warp", settings.clone(), &Tests::new()).unwrap();
        assert_eq!((name.as_str(), s.builtin_profile.as_str()), ("WARP", "warp"));
        settings.warp.tunnel = "warp_masque".into();
        assert_eq!(connection("warp", settings, &Tests::new()).unwrap().2.builtin_profile, "warp_masque");
        assert_eq!(connection("psiphon", Settings::default(), &Tests::new()).unwrap().2.builtin_profile, "psiphon");
    }
}
