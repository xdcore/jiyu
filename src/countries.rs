//! Psiphon's servers on the page of both apps: under their countries as Proton's, those alone that run the protocol set.

use jiyu_net::psiphon::{Server, called, country};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

#[cfg(target_os = "android")]
use crate::activity::ServerRow;
#[cfg(not(target_os = "android"))]
use crate::ServerRow;

/// What the last test of a server says: its time in ms, or why it failed.
#[derive(Clone)]
pub enum Test {
    None,
    Running,
    Ok(u64),
    Failed(String),
}

/// What the page is set to.
pub struct Shown<'a> {
    /// a country's code, or AUTO
    pub region: &'a str,
    /// "" any
    pub protocol: &'a str,
    /// the server picked, which is always there
    pub pinned: &'a str,
    pub hide_failed: bool,
}

impl Shown<'_> {
    pub fn takes(&self, server: &Server) -> bool {
        (self.region == "AUTO" || server.region == self.region) && server.runs(self.protocol)
    }

    /// The page's lines, and how many servers are under them. A country is open that has the pick, or is the only one, but for
    /// those in `toggled`.
    pub fn rows<'a>(&self, servers: impl IntoIterator<Item = &'a Server>, toggled: &HashSet<String>, test: impl Fn(&str) -> Test) -> (Vec<ServerRow>, usize) {
        let mut countries = BTreeMap::<(String, &str), Vec<(&Server, Test)>>::new();
        for server in servers {
            let (test, pinned) = (test(&server.ip), server.ip == self.pinned);
            if pinned || self.takes(server) && !(self.hide_failed && matches!(test, Test::Failed(_))) {
                countries.entry((country(&server.region), &server.region)).or_default().push((server, test));
            }
        }
        let shown = countries.values().map(Vec::len).sum();
        // by speed, but not while a test runs: rows would jump under the pointer
        let running = countries.values().flatten().any(|(_, test)| matches!(test, Test::Running));
        let rank = |test: &Test| match test {
            _ if running => (0, 0),
            Test::Ok(ms) => (0, *ms),
            Test::None | Test::Running => (1, 0),
            Test::Failed(_) => (2, 0),
        };
        let (one, mut rows) = (countries.len() == 1, Vec::new());
        for ((name, code), mut group) in countries {
            let open = (one || group.iter().any(|(s, _)| s.ip == self.pinned)) ^ toggled.contains(code);
            rows.push(ServerRow { kind: "country".into(), id: code.into(), title: format!("{name}  ({})", group.len()).into(), load: -1, expandable: true, expanded: open, ..Default::default() });
            if !open {
                continue;
            }
            group.sort_by_cached_key(|(s, test)| (rank(test), s.ip.parse::<IpAddr>().ok()));
            rows.extend(group.into_iter().map(|(s, test)| {
                let (state, result, error) = match test {
                    Test::None => ("", String::new(), String::new()),
                    Test::Running => ("testing", String::new(), String::new()),
                    Test::Ok(ms) => ("ok", format!("{ms} ms"), String::new()),
                    Test::Failed(why) => ("failed", String::new(), why),
                };
                let protocols = called(&s.protocols.join(" · "));
                let detail = if s.runs(self.protocol) { format!("{name} · {protocols}") } else { format!("{name} · no {} · {protocols}", called(self.protocol)) };
                ServerRow {
                    kind: "server".into(),
                    id: s.ip.as_str().into(),
                    title: s.ip.as_str().into(),
                    detail: detail.into(),
                    load: -1,
                    state: state.into(),
                    result: result.into(),
                    error: error.into(),
                    picked: s.ip == self.pinned,
                    ..Default::default()
                }
            }));
        }
        (rows, shown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_country_and_protocol() {
        let server = |ip: &str, region: &str, protocols: &[&str]| {
            let mut s = Server::default();
            (s.ip, s.region, s.protocols) = (ip.into(), region.into(), protocols.iter().map(|p| p.to_string()).collect());
            s
        };
        let servers = [server("9.0.0.1", "US", &["OSSH"]), server("10.0.0.1", "DE", &["OSSH", "SSH"]), server("9.0.0.2", "DE", &["OSSH"]), server("9.0.0.3", "DE", &["SSH"]), server("9.0.0.4", "AT", &["SSH"])];
        let test = |ip: &str| match ip {
            "10.0.0.1" => Test::Ok(90),
            "9.0.0.3" => Test::Failed("refused".into()),
            _ => Test::None,
        };
        let list = |shown: Shown, toggled: &[&str], running: bool| {
            let (rows, count) = shown.rows(&servers, &toggled.iter().map(|t| t.to_string()).collect(), |ip| if running && ip == "9.0.0.2" { Test::Running } else { test(ip) });
            (rows.iter().map(|r| r.title.to_string()).collect::<Vec<_>>().join(" | "), count)
        };
        let shown = |region, protocol, pinned, hide_failed| Shown { region, protocol, pinned, hide_failed };
        // closed at first, all of them; the fastest first in one that is opened, or by address while a test runs
        assert_eq!(list(shown("AUTO", "", "", false), &[], false), ("Austria  (1) | Germany  (3) | United States  (1)".into(), 5));
        assert_eq!(list(shown("AUTO", "", "", false), &["DE"], false).0, "Austria  (1) | Germany  (3) | 10.0.0.1 | 9.0.0.2 | 9.0.0.3 | United States  (1)");
        assert_eq!(list(shown("AUTO", "", "", false), &["DE"], true).0, "Austria  (1) | Germany  (3) | 9.0.0.2 | 9.0.0.3 | 10.0.0.1 | United States  (1)");
        // the protocol's alone, and the pinned one, whose country is open
        assert_eq!(list(shown("AUTO", "OSSH", "9.0.0.4", false), &[], false), ("Austria  (1) | 9.0.0.4 | Germany  (2) | United States  (1)".into(), 4));
        // one country is open by itself
        assert_eq!(list(shown("DE", "SSH", "", true), &[], false), ("Germany  (1) | 10.0.0.1".into(), 1));
        assert_eq!(list(shown("DE", "SSH", "", true), &["DE"], false).0, "Germany  (1)");
        let (rows, _) = shown("AUTO", "OSSH", "9.0.0.3", false).rows(&servers, &HashSet::new(), test);
        let pinned = rows.iter().find(|r| r.picked).unwrap();
        assert_eq!((pinned.detail.as_str(), pinned.state.as_str(), pinned.error.as_str()), ("Germany · no OSSH · SSH", "failed", "refused"));
    }
}
