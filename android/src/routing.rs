//! The VPN advertises one DNS listener. The shared Rust matcher chooses where
//! queries and flows go. DNS answers also supply a name for flows without SNI.
use jiyu_net::{dns, dns_message};
use serde_json::Value;
use std::{
    collections::HashMap, future::Future, net::{IpAddr, SocketAddr},
    path::Path, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    time::{Duration, Instant},
};
pub(crate) const LISTENER: &str = "172.19.0.53";
pub(crate) const DEFAULT: &str = "1.1.1.1";
pub(crate) use jiyu_net::flow_rules::Action;
use jiyu_net::{flow_rules::{Matcher, Owner as RuleOwner}, rules};
pub(crate) type Owner = Box<
    dyn Fn(bool, SocketAddr, SocketAddr) -> String + Send + Sync,
>;
struct Resolved {
    name: Option<String>,
    until: Instant,
}
pub(crate) struct Routing {
    pub(crate) matcher: Matcher,
    pub(crate) fragment: Arc<jiyu_net::fragment::Tricks>,
    resolved: Mutex<HashMap<IpAddr, Resolved>>,
    pub direct_dns: Arc<dns::Client>,
    pub remote_dns: Arc<dns::Client>,
    pub routed: Mutex<Option<(usize, Arc<dns::Client>)>>,
    pub owner: Option<Owner>,
    pub dual_stack: AtomicBool,
    fake: Option<jiyu_net::fake_dns::FakeDns>,
}
pub(crate) fn dns_addresses(settings: &Value) -> Result<[Arc<dns::Client>; 2], String> {
    let clients = dns::Client::both(settings, &dns::Ways::plain())?;
    for client in &clients {
        let server = client.server();
        if server.port == 0 || server.host == LISTENER
            || server
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| {
                    ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
                        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                })
        {
            return Err("Enter a usable DNS server address and port.".into());
        }
    }
    Ok(clients)
}
impl Routing {
    pub(crate) fn new(settings: &Value, _data: &Path) -> Result<Self, String> {
        let [direct_dns, remote_dns] = dns_addresses(settings)?;
        Ok(Self {
            matcher: matcher(settings, &_data.join("rule-sets"))?,
            fragment: Arc::new(jiyu_net::fragment::Tricks::from_settings(settings, true)?),
            resolved: Mutex::default(),
            direct_dns,
            remote_dns,
            routed: Mutex::default(),
            owner: None,
            dual_stack: AtomicBool::new(false),
            fake: (settings["enable-fake-dns"] == true && settings["builtin-profile"] != "mhr").then(Default::default),
        })
    }
    #[cfg(target_os = "android")]
    pub(crate) fn needs_owner(&self) -> bool {
        self.matcher.needs_owner
    }
    // TCP-based DNS shares the tunnel stack's ephemeral ports with app connections.
    pub(crate) fn passthrough_tcp(&self) -> bool {
        self.fake.is_none() && self.matcher.proxy_only()
            && matches!(self.remote_dns.server().kind, dns::Kind::Udp | dns::Kind::Local)
    }

    pub(crate) fn packages(
        &self,
        tcp: bool,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> String {
        self.owner.as_ref().map_or_else(String::new, |lookup| lookup(tcp, src, dst))
    }
    pub(crate) fn destination(&self, to: SocketAddr) -> SocketAddr {
        self.fake.as_ref().map_or(to, |dns| dns.destination(to))
    }

    pub(crate) fn explicit(&self, tcp: bool, destination: SocketAddr, name: &str) -> Action {
        self.match_rule(tcp, ([127, 0, 0, 1], 0).into(), destination, name, "", &[], false, true)
    }

    /// The name an address was looked up as, while it is known; else none.
    fn name_of(&self, to: SocketAddr) -> String {
        let resolved = self.resolved.lock().unwrap();
        resolved.get(&to.ip()).filter(|entry| entry.until > Instant::now()).and_then(|entry| entry.name.clone()).unwrap_or_default()
    }

    /// What the rules say of a ping, or of what else is neither TCP nor UDP.
    pub(crate) fn ping(&self, src: SocketAddr, dst: SocketAddr) -> Action {
        self.matcher.ping(src, self.destination(dst), &self.name_of(dst))
    }

    pub(crate) fn flow(
        &self,
        tcp: bool,
        src: SocketAddr,
        dst: SocketAddr,
        packages: &str,
        payload: &[u8],
        final_match: bool,
    ) -> Action {
        self.match_rule(
            tcp,
            src,
            self.destination(dst),
            &self.name_of(dst),
            packages,
            payload,
            false,
            final_match,
        )
    }
    fn match_rule(
        &self,
        tcp: bool,
        src: SocketAddr,
        dst: SocketAddr,
        name: &str,
        packages: &str,
        payload: &[u8],
        query: bool,
        final_match: bool,
    ) -> Action {
        self.matcher.action(tcp, src, dst, name, RuleOwner { packages, process: None }, payload, query, final_match)
    }
    pub(crate) async fn ask<F>(
        &self,
        query: &[u8],
        tcp: bool,
        src: SocketAddr,
        dst: SocketAddr,
        packages: &str,
        remote: F,
    ) -> Option<Vec<u8>>
    where
        F: Future<Output = Option<Vec<u8>>>,
    {
        let question = dns_message::question(query)?;
        let response = match self
            .match_rule(tcp, src, dst, &question.name, packages, &[], true, true)
        {
            Action::Block => return dns_message::refused(query),
            _ if question.qtype == dns_message::TYPE_AAAA
                && !self.dual_stack.load(Ordering::Relaxed) => dns_message::empty(query)?,
            Action::Direct | Action::DirectFragment => self.direct_dns.ask(query).await.ok()?,
            _ => {
                let answer = remote.await?;
                if let Some(fake) = self.fake.as_ref()
                    && dns_message::addresses(&answer).iter().all(|(ip, _)| {
                        self.match_rule(tcp, src, SocketAddr::new(*ip, dst.port()), &question.name, packages, &[], true, true) == Action::Proxy
                    })
                {
                    fake.answer(query, &question.name, question.qtype, answer)
                } else { answer }
            }
        };
        let answers = dns_message::addresses(&response);
        if !answers.is_empty() {
            let now = Instant::now();
            let mut known = self.resolved.lock().unwrap();
            if known.len() >= 8192 {
                known.retain(|_, entry| entry.until > now);
            }
            for (ip, ttl) in answers {
                if known.len() >= 8192 && !known.contains_key(&ip) {
                    continue;
                }
                let until = now + Duration::from_secs(u64::from(ttl.min(86400)));
                let entry = known
                    .entry(ip)
                    .or_insert_with(|| Resolved {
                        name: Some(question.name.clone()),
                        until,
                    });
                if entry.until <= now {
                    entry.name = Some(question.name.clone());
                    entry.until = until;
                } else {
                    if entry.name.as_deref() != Some(&question.name) {
                        entry.name = None;
                    }
                    entry.until = entry.until.max(until);
                }
            }
        }
        Some(response)
    }
}
fn matcher(settings: &Value, dir: &Path) -> Result<Matcher, String> {
    let mut settings = settings.clone();
    let region = settings["region"].as_str().unwrap_or_default().to_owned();
    let mut resources = HashMap::new();
    if let Some(list) = settings["route-rule"]["rules"].as_array_mut() {
        for rule in list.iter_mut().filter(|r| r["enabled"] == true) {
            let Some(urls) = rule["rule_set"].as_array_mut() else { continue };
            let mut available = Vec::new();
            for url in urls.iter().filter_map(Value::as_str) {
                if url.contains("{region}") && matches!(region.as_str(), "" | "other") {
                    continue;
                }
                let resolved = url.replace("{region}", &region);
                let file = rules::rule_set_file(&resolved);
                let key = format!("rule-set-{file}");
                if let std::collections::hash_map::Entry::Vacant(slot) = resources.entry(key) {
                    match std::fs::read(dir.join(file)) {
                        Ok(data) => { slot.insert(data); }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.to_string()),
                    }
                }
                available.push(Value::String(resolved));
            }
            if !urls.is_empty() && available.is_empty()
                && ["domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"]
                    .iter().all(|k| rule[k].as_array().is_none_or(Vec::is_empty))
            {
                rule["enabled"] = false.into();
            }
            rule["rule_set"] = Value::Array(available);
        }
    }
    Matcher::new(&settings, &resources, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn tcp_passthrough_preserves_dns_and_policy() {
        let allowed = |s| Routing::new(&s, Path::new(".")).unwrap().passthrough_tcp();
        assert!(allowed(json!({"remote-dns-address":"9.9.9.9"})));
        assert!(!allowed(json!({"remote-dns-address":"tls://9.9.9.9"})));
        assert!(!allowed(json!({"enable-fake-dns":true, "remote-dns-address":"9.9.9.9"})));
        assert!(!allowed(json!({"remote-dns-address":"9.9.9.9", "route-rule":{"rules":[
            {"enabled":true,"outbound":"block","domain":["ads.example"]}
        ]}})));
    }

    #[test]
    fn rules_keep_order_for_dns_flows_and_packages() {
        let s = json!(
            { "route-rule" : { "rules" : [{ "list_order" : 2, "enabled" : true,
            "outbound" : "direct", "domain_suffix" : [".example"] }, { "list_order" : 1,
            "enabled" : true, "outbound" : "block", "domain" : ["ads.example"] }, {
            "list_order" : 0, "enabled" : true, "outbound" : "proxy", "domain" :
            ["proxy.example"] }, { "list_order" : 3, "enabled" : true, "outbound" :
            "block", "network" : "tcp", "port_range" : ["1100:1200"] }, { "list_order" :
            4, "enabled" : true, "outbound" : "direct", "network" : "udp", "package_name"
            : ["app.test"] }] } }
        );
        let rules = matcher(&s, Path::new(".")).unwrap();
        let addr = "192.0.2.1:1150".parse().unwrap();
        for (domain, expected) in [
            ("proxy.example", Action::Proxy),
            ("ads.example", Action::Block),
            ("www.example", Action::Direct),
        ] {
            for dns in [false, true] {
                assert_eq!(
                    rules.action(true, addr, addr, domain, RuleOwner { packages: "", process: None }, &[], dns, true), expected
                );
            }
        }
        assert_eq!(
            rules.action(true, addr, addr, "", RuleOwner { packages: "", process: None }, &[], false, true), Action::Block
        );
        assert_eq!(
            rules.action(true, addr, addr, "", RuleOwner { packages: "", process: None }, &[], true, true), Action::Proxy
        );
        assert_eq!(
            rules.action(false, addr, addr, "", RuleOwner { packages: "app.other\napp.test", process: None }, &[], false, true),
            Action::Direct
        );
        assert!(rules.needs_owner);
    }
    #[test]
    fn downloaded_rules_match_payload_and_destination() {
        let dir = std::env::temp_dir()
            .join(format!("jiyu-routing-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let url = "https://example.org/blocked.json";
        std::fs::write(
                dir.join(rules::rule_set_file(url)),
                br#"{"version":1,"rules":[{"domain":["blocked.example"]},{"ip_cidr":["203.0.113.0/24"]}]}"#,
            )
            .unwrap();
        let s = json!(
            { "route-rule" : { "rules" : [{ "enabled" : true, "outbound" : "block",
            "rule_set" : [url] }] } }
        );
        let matcher = matcher(&s, &dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        let addr = "192.0.2.1:80".parse().unwrap();
        assert_eq!(
            matcher.action(true, addr, addr, "", RuleOwner { packages: "", process: None }, &[], false, false), Action::NeedData
        );
        assert_eq!(
            matcher.action(true, addr, addr, "", RuleOwner::default(),
            b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n", false, false),
            Action::Block
        );
        assert_eq!(
            matcher.action(false, addr, "203.0.113.7:443".parse().unwrap(), "", RuleOwner { packages: "", process: None }, &[],
            false, true), Action::Block
        );
    }
}
