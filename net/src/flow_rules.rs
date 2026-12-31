//! Ordered connection rules shared by the Linux and Android engines.
use crate::{dns_message, rules};
use serde_json::Value;
use std::{collections::HashMap, net::SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Proxy,
    Direct,
    DirectFragment,
    Block,
    NeedData,
}

#[derive(Default)]
pub struct Owner<'a> {
    pub packages: &'a str,
    pub process: Option<&'a std::path::Path>,
}

#[derive(Clone, Debug)]
pub struct Matcher {
    rules: Vec<Filter>,
    pub needs_owner: bool,
    pub needs_process: bool,
    sniff: bool,
}
#[derive(Clone, Debug)]
struct Filter {
    destination: Option<rules::Rule>,
    action: Action,
    network: String,
    packages: Vec<String>,
    process_names: Vec<String>,
    process_paths: Vec<String>,
    protocols: Vec<String>,
    ports: Vec<(u16, u16)>,
    sources: Vec<(u16, u16)>,
    ips: rules::Ranges,
}
fn ports(items: Vec<String>) -> Result<Vec<(u16, u16)>, String> {
    items
        .into_iter()
        .map(|p| {
            let (a, b) = p.split_once(':').unwrap_or((&p, &p));
            let bad = || format!("Invalid port range {p}");
            let a = if a.is_empty() { 0 } else { a.parse().map_err(|_| bad())? };
            let b = if b.is_empty() { 65535 } else { b.parse().map_err(|_| bad())? };
            (a <= b).then_some((a, b)).ok_or_else(bad)
        })
        .collect()
}
impl Matcher {
    pub fn proxy_only(&self) -> bool {
        self.rules.iter().all(|rule| rule.action == Action::Proxy)
    }

    pub fn requires_flow(route: &Value) -> bool {
        route["rules"].as_array().into_iter().flatten().any(|r| {
            r["enabled"] == true && (
                r["outbound"] == "direct_with_fragment"
                    || !matches!(r["network"].as_str(), None | Some("" | "all"))
                    || ["process_name", "process_path", "package_name", "protocol", "port_range",
                        "source_port_range", "source_ip_cidr"]
                        .iter().any(|k| r[k].as_array().is_some_and(|v| !v.is_empty()))
            )
        })
    }

    pub async fn read_prefix(
        &self, stream: &mut (impl tokio::io::AsyncRead + Unpin),
        mut classify: impl FnMut(&[u8], bool) -> Action,
    ) -> (Vec<u8>, Action) {
        use tokio::io::AsyncReadExt;
        use tokio::time::{Instant, timeout_at};
        let deadline = Instant::now() + std::time::Duration::from_millis(300);
        let mut prefix = Vec::new();
        let mut action = classify(&prefix, false);
        while action == Action::NeedData {
            let mut chunk = [0; 4096];
            let done = match timeout_at(deadline, stream.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => {
                    prefix.extend_from_slice(&chunk[..n]);
                    prefix.len() >= 16 * 1024
                }
                _ => true,
            };
            action = classify(&prefix, done);
        }
        (prefix, action)
    }

    pub fn new(s: &Value, resources: &HashMap<String, Vec<u8>>, android: bool) -> Result<Self, String> {
        let mut filters = Vec::new();
        let region = s["region"].as_str().unwrap_or_default();
        let mut list: Vec<_> = s["route-rule"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| v["enabled"] == true)
            .collect();
        list.sort_by_key(|r| r["list_order"].as_u64().unwrap_or_default());
        for r in list {
            let values = |k: &str| -> Vec<String> {
                r[k]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            };
            if (android && (!values("process_path").is_empty() || !values("process_name").is_empty()))
                || (!android && !values("package_name").is_empty())
            {
                continue;
            }
            let mut base = r.clone();
            for key in [
                "network",
                "package_name",
                "process_name",
                "process_path",
                "protocol",
                "port_range",
                "source_port_range",
                "source_ip_cidr",
            ] {
                base.as_object_mut().unwrap().remove(key);
            }
            let urls = values("rule_set");
            if r["outbound"] == "direct_with_fragment" {
                base["outbound"] = "direct".into();
            }
            let destination = rules::compile(
                    &serde_json::json!({ "rules" : [base] }),
                    region,
                    resources,
                )?
                .pop();
            if destination.is_none()
                && (!urls.is_empty()
                    || [
                        "domain",
                        "domain_suffix",
                        "domain_keyword",
                        "domain_regex",
                        "ip_cidr",
                    ]
                        .iter()
                        .any(|k| !values(k).is_empty()))
            {
                continue;
            }
            let mut ips = rules::Ranges::default();
            for v in values("source_ip_cidr") {
                let (ip, n) = rules::parse_cidr(&v)
                    .ok_or_else(|| format!("Invalid source CIDR {v}"))?;
                ips.push_cidr(ip, n);
            }
            ips.merge();
            let filter = Filter {
                destination,
                ips,
                action: match r["outbound"].as_str() {
                    Some("direct") => Action::Direct,
                    Some("direct_with_fragment") => Action::DirectFragment,
                    Some("block") => Action::Block,
                    _ => Action::Proxy,
                },
                network: r["network"].as_str().unwrap_or("all").into(),
                packages: values("package_name"),
                process_names: values("process_name"),
                process_paths: values("process_path"),
                protocols: values("protocol"),
                ports: ports(values("port_range"))?,
                sources: ports(values("source_port_range"))?,
            };
            if filter.destination.is_none() && filter.ips.is_empty()
                && filter.ports.is_empty() && filter.sources.is_empty()
                && filter.packages.is_empty() && filter.protocols.is_empty()
                && filter.process_names.is_empty() && filter.process_paths.is_empty()
                && matches!(filter.network.as_str(), "all" | "")
            {
                continue;
            }
            filters.push(filter);
        }
        let needs_owner = filters.iter().any(|r| !r.packages.is_empty());
        let sniff = filters
            .iter()
            .any(|r| {
                !r.protocols.is_empty()
                    || r.destination.as_ref().is_some_and(|d| !d.names.is_empty())
            });
        Ok(Self {
            needs_owner,
            needs_process: filters.iter().any(|r| !r.process_names.is_empty() || !r.process_paths.is_empty()),
            rules: filters,
            sniff,
        })
    }
    pub fn action(
        &self,
        tcp: bool,
        src: SocketAddr,
        dst: SocketAddr,
        name: &str,
        owner: Owner<'_>,
        data: &[u8],
        query: bool,
        done: bool,
    ) -> Action {
        self.of(if tcp { "tcp" } else { "udp" }, src, dst, name, owner, data, query, done)
    }
    /// What is said of a packet that is neither TCP's nor UDP's, a ping: a rule for one of these alone says nothing of it, nor
    /// one for some app, as nobody knows whose it is.
    pub fn ping(&self, src: SocketAddr, dst: SocketAddr, name: &str) -> Action {
        self.of("icmp", src, dst, name, Owner::default(), &[], false, true)
    }
    #[allow(clippy::too_many_arguments)]
    fn of(
        &self,
        network: &str,
        src: SocketAddr,
        dst: SocketAddr,
        name: &str,
        owner: Owner<'_>,
        data: &[u8],
        query: bool,
        done: bool,
    ) -> Action {
        let tcp = network == "tcp";
        if tcp && self.sniff && !query && !done
            && (data.len() < 5
                || (data[0] == 22
                    && data.len() < 5 + u16::from_be_bytes([data[3], data[4]]) as usize)
                || (data[0].is_ascii_uppercase() && !data.starts_with(b"SSH-")
                    && !data.windows(4).any(|s| s == b"\r\n\r\n")))
        {
            return Action::NeedData;
        }
        let (protocol, host) = if query { ("dns", None) } else { sniff(tcp, data) };
        let normalized = rules::normal(host.unwrap_or(name));
        let name = normalized.as_str();
        let port = |list: &[(u16, u16)], p: u16| {
            list.is_empty() || list.iter().any(|&(a, b)| (a..=b).contains(&p))
        };
        for rule in &self.rules {
            if query
                && (rule.destination.as_ref().is_some_and(|d| d.names.is_empty())
                    || (rule.destination.is_none() && rule.packages.is_empty()
                        && rule.process_names.is_empty() && rule.process_paths.is_empty())
                    || !matches!(rule.network.as_str(), "" | "all") || !rule.ips.is_empty()
                    || !rule.ports.is_empty() || !rule.sources.is_empty()
                    || !rule.protocols.is_empty())
            {
                continue;
            }
            if !query && !matches!(rule.network.as_str(), "" | "all")
                && rule.network != network
            {
                continue;
            }
            if !rule.packages.is_empty()
                && !owner.packages.lines().any(|p| rule.packages.iter().any(|v| v == p))
            {
                continue;
            }
            if !(rule.process_names.is_empty() && rule.process_paths.is_empty())
                && !owner.process.is_some_and(|path| {
                    (rule.process_paths.is_empty()
                        || rule.process_paths.iter().any(|p| path == std::path::Path::new(p)))
                        && (rule.process_names.is_empty()
                            || path.file_name().is_some_and(|name| rule.process_names.iter().any(|p| name == p.as_str())))
                })
            {
                continue;
            }
            if !rule.protocols.is_empty()
                && !rule.protocols.iter().any(|p| p == protocol)
            {
                continue;
            }
            if !port(&rule.ports, dst.port()) || !port(&rule.sources, src.port())
                || (!rule.ips.is_empty() && !rule.ips.contains(src.ip()))
            {
                continue;
            }
            if let Some(d) = &rule.destination
                && !d
                    .matches(
                        (!name.is_empty()).then_some(name),
                        (!query).then_some(dst.ip()),
                    )
            {
                continue;
            }
            return rule.action;
        }
        Action::Proxy
    }
}
pub fn sniff(tcp: bool, b: &[u8]) -> (&'static str, Option<&str>) {
    if tcp {
        if b.starts_with(&[22, 3]) {
            return ("tls", sni(b));
        }
        if b.starts_with(b"SSH-") {
            return ("ssh", None);
        }
        if b.starts_with(b"\x13BitTorrent protocol") {
            return ("bittorrent", None);
        }
        if let Some(end) = b.windows(4).position(|v| v == b"\r\n\r\n")
            && let Ok(headers) = std::str::from_utf8(&b[..end])
            && headers.lines().next().is_some_and(|line| line.contains(" HTTP/"))
        {
            return (
                "http",
                headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("host")
                            .then(|| value.trim().split(':').next().unwrap_or(""))
                    }),
            );
        }
        if b.len() >= 14 && dns_message::question(&b[2..]).is_some() {
            return ("dns", None);
        }
    } else {
        if b.len() >= 7 && b[0] & 0xc0 == 0xc0 && b[1..5] != [0; 4] {
            return ("quic", None);
        }
        if b.len() >= 20 && b[4..8] == [0x21, 0x12, 0xa4, 0x42] {
            return ("stun", None);
        }
        if dns_message::question(b).is_some() {
            return ("dns", None);
        }
        if b.len() >= 20 && b[0] & 15 == 1 && b[0] >> 4 <= 4 {
            return ("bittorrent", None);
        }
    }
    ("", None)
}
fn sni(b: &[u8]) -> Option<&str> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (a, rest) = b.split_at_checked(n)?;
        *b = rest;
        Some(a)
    }
    fn field<'a>(b: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
        let n = if wide {
            u16::from_be_bytes(take(b, 2)?.try_into().ok()?) as usize
        } else {
            take(b, 1)?[0] as usize
        };
        take(b, n)
    }
    if *b.get(5)? != 1 {
        return None;
    }
    let mut b = b.get(43..)?;
    field(&mut b, false)?;
    field(&mut b, true)?;
    field(&mut b, false)?;
    let mut ext = field(&mut b, true)?;
    while !ext.is_empty() {
        let id = take(&mut ext, 2)?;
        let mut v = field(&mut ext, true)?;
        if id == [0, 0] {
            let mut names = field(&mut v, true)?;
            if take(&mut names, 1)? == [0] {
                return std::str::from_utf8(field(&mut names, true)?).ok();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A rule that sends UDP past the tunnel, or an app, does not take the pings with it.
    #[test]
    fn a_ping_goes_by_the_rules_for_everything_alone() {
        let rule = |more: Value| {
            let mut rule = json!({"enabled": true, "outbound": "direct"});
            rule.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            rule
        };
        let settings = json!({"route-rule": {"rules": [
            rule(json!({"network": "udp"})), rule(json!({"network": "tcp"})), rule(json!({"package_name": ["app.test"]})),
            rule(json!({"port_range": ["1:65535"]})), rule(json!({"protocol": ["quic"]})),
            {"enabled": true, "outbound": "block", "ip_cidr": ["203.0.113.0/24"]}, rule(json!({"ip_cidr": ["192.0.2.0/24"]})), rule(json!({"domain_suffix": [".ir"]})),
        ]}});
        let matcher = Matcher::new(&settings, &Default::default(), true).unwrap();
        let ping = |to: &str, name: &str| matcher.ping("10.0.0.1:0".parse().unwrap(), SocketAddr::new(to.parse().unwrap(), 0), name);
        assert_eq!([ping("8.8.8.8", ""), ping("203.0.113.9", ""), ping("192.0.2.9", ""), ping("8.8.8.8", "a.ir")], [Action::Proxy, Action::Block, Action::Direct, Action::Direct]);
        let addr = "8.8.8.8:9".parse().unwrap();
        assert_eq!(matcher.action(false, addr, addr, "", Owner::default(), &[], false, true), Action::Direct, "UDP goes by its own");
    }

    /// An app's SSH, on any port, known by its first line with no wait for more; Psiphon's, obfuscated, is not taken for it.
    #[test]
    fn ssh_is_known_by_its_first_line() {
        let settings = json!({"route-rule": {"rules": [{"enabled": true, "outbound": "direct", "protocol": ["ssh"]}]}});
        let matcher = Matcher::new(&settings, &HashMap::new(), false).unwrap();
        let action = |tcp, port, data: &[u8], done| {
            matcher.action(tcp, "10.0.0.1:3000".parse().unwrap(), ([192, 0, 2, 1], port).into(), "", Owner::default(), data, false, done)
        };
        assert_eq!([action(true, 22, b"SSH-2.0-OpenSSH_9.6\r\n", false), action(true, 2222, b"SSH-2.0-x", false)], [Action::Direct; 2]);
        assert_eq!([action(true, 22, b"", false), action(true, 80, b"SEARCH / HTTP/1.1\r\n", false)], [Action::NeedData; 2]);
        assert_eq!([action(true, 22, &[0x9c, 0x41, 7, 0xe2, 0x10, 3], false), action(true, 22, b"", true), action(false, 22, b"SSH-2.0-x", true)], [Action::Proxy; 3]);
    }

    #[test]
    fn process_and_source_rules_match_in_order() {
        let settings = json!({"route-rule":{"rules":[
            {"enabled": true, "list_order": 3, "outbound": "direct", "port_range": ["443"]},
            {"enabled": true, "list_order": 1, "outbound": "block", "process_name": ["test"], "process_path": ["/usr/bin/test"],
             "network": "tcp", "source_port_range": ["1024:65535"], "source_ip_cidr": ["192.0.2.0/24"]},
            {"enabled": true, "list_order": 2, "outbound": "direct_with_fragment", "process_name": ["other"]}
        ]}});
        let matcher = Matcher::new(&settings, &HashMap::new(), false).unwrap();
        let source = "192.0.2.2:3000".parse().unwrap();
        let target = "203.0.113.2:443".parse().unwrap();
        let action = |tcp, src, path| matcher.action(tcp, src, target, "",
            Owner { process: Some(std::path::Path::new(path)), ..Default::default() }, &[], false, true);
        assert!(matcher.needs_process);
        assert_eq!(action(true, source, "/usr/bin/test"), Action::Block);
        assert_eq!(action(false, source, "/usr/bin/test"), Action::Direct);
        assert_eq!(action(true, source, "/opt/test"), Action::Direct);
        assert_eq!(action(true, "198.51.100.2:3000".parse().unwrap(), "/usr/bin/test"), Action::Direct);
        assert_eq!(action(true, source, "/usr/bin/other"), Action::DirectFragment);
    }
}
