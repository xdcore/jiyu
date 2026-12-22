//! The app's route rules, as the Rust engine runs them: in their order, the first that matches a
//! connection decides (proxy, direct or block), the tunnel when none does. A rule matches by the name
//! the connection looked up (domain, suffix, keyword, regex) or its address (CIDRs), as sing-box's
//! default rule ORs those; rule-sets join the rule (geosite-ir, geoip-ir). Only rules on names and
//! addresses use this matcher directly. Flow conditions are handled in flow_rules.
//! Rule-sets are sing-box's binary format (common/srs, its succinct domain set) or its JSON source.

use flate2::read::ZlibDecoder;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Proxy,
    Direct,
    Block,
}

/// Addresses as ranges, IPv4 mapped into IPv6, sorted and merged.
#[derive(Clone, Debug, Default)]
pub struct Ranges(Vec<(u128, u128)>);

pub fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

impl Ranges {
    pub fn push_cidr(&mut self, ip: IpAddr, prefix: u8) {
        let (base, bits) = match ip {
            IpAddr::V4(_) => (to_u128(ip), 32 - prefix.min(32) as u32),
            IpAddr::V6(_) => (to_u128(ip), 128 - prefix.min(128) as u32),
        };
        let mask = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
        self.0.push((base & !mask, base | mask));
    }

    pub fn merge(&mut self) {
        self.0.sort();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(self.0.len());
        for (a, b) in self.0.drain(..) {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        self.0 = merged;
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let x = to_u128(ip);
        let i = self.0.partition_point(|r| r.0 <= x);
        i > 0 && self.0[i - 1].1 >= x
    }

    /// The ranges as CIDRs, for routes: (address, prefix length), IPv4 ones as IPv4.
    pub fn cidrs(&self) -> Vec<(IpAddr, u8)> {
        const MAPPED: u128 = 0xffff_0000_0000;
        let mut out = Vec::new();
        for &(mut a, b) in &self.0 {
            loop {
                // the largest aligned block from a that ends at or before b
                let mut size = if a == 0 { 128 } else { a.trailing_zeros().min(128) };
                while size > 0 && (size >= 128 || a.checked_add((1u128 << size) - 1).is_none_or(|end| end > b)) {
                    size -= 1;
                }
                let v4 = a >> 32 == MAPPED >> 32 && size <= 32;
                if v4 {
                    out.push((IpAddr::V4(std::net::Ipv4Addr::from(a as u32)), 32 - size as u8));
                } else {
                    out.push((IpAddr::V6(std::net::Ipv6Addr::from(a)), 128 - size as u8));
                }
                let end = a + if size >= 128 { u128::MAX } else { (1u128 << size) - 1 };
                if end >= b {
                    break;
                }
                a = end + 1;
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Names a rule matches.
#[derive(Clone, Debug, Default)]
pub struct Names {
    exact: HashSet<String>,
    // example.com: itself and its subdomains; .ir (stored "ir"): only names under it
    root: HashSet<String>,
    under: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<regex::Regex>,
}

impl Names {
    fn add_suffix(&mut self, suffix: &str) {
        let suffix = suffix.trim().to_ascii_lowercase();
        match suffix.strip_prefix('.') {
            Some(rest) if !rest.is_empty() => {
                self.under.insert(rest.to_string());
            }
            Some(_) => {}
            None if !suffix.is_empty() => {
                self.root.insert(suffix);
            }
            None => {}
        }
    }

    fn add_regex(&mut self, pattern: &str) -> Result<(), String> {
        self.regexes.push(regex::Regex::new(pattern).map_err(|e| format!("domain_regex {pattern:?}: {e}"))?);
        Ok(())
    }

    pub fn matches(&self, name: &str) -> bool {
        if self.exact.contains(name) || self.root.contains(name) {
            return true;
        }
        for (i, _) in name.match_indices('.') {
            let tail = &name[i + 1..];
            if self.root.contains(tail) || self.under.contains(tail) {
                return true;
            }
        }
        self.keywords.iter().any(|k| name.contains(k.as_str())) || self.regexes.iter().any(|r| r.is_match(name))
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.root.is_empty() && self.under.is_empty() && self.keywords.is_empty() && self.regexes.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    pub names: Names,
    pub addresses: Ranges,
}

impl Rule {
    pub fn matches(&self, name: Option<&str>, ip: Option<IpAddr>) -> bool {
        name.is_some_and(|n| self.names.matches(n)) || ip.is_some_and(|ip| self.addresses.contains(ip))
    }
}

/// The action for a connection: the first rule that matches its name or address, else the tunnel.
pub fn decide(rules: &[Rule], name: Option<&str>, ip: Option<IpAddr>) -> Action {
    rules.iter().find(|r| r.matches(name, ip)).map(|r| r.action).unwrap_or(Action::Proxy)
}

/// The lookup name as rules see it: lower case, without the root's dot.
pub fn normal(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub fn parse_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let text = text.trim();
    match text.split_once('/') {
        Some((ip, prefix)) => {
            let ip: IpAddr = ip.parse().ok()?;
            let prefix: u8 = prefix.parse().ok()?;
            (prefix <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, prefix))
        }
        None => {
            let ip: IpAddr = text.parse().ok()?;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}

/// The local copy's name of a rule-set URL (the core's LocalRuleSetName): its SHA-256's first 16 hex
/// digits and its extension.
pub fn rule_set_file(url: &str) -> String {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(url.as_bytes());
    let path = url.split(['?', '#']).next().unwrap_or("");
    let ext = if path.rsplit('/').next().unwrap_or("").ends_with(".json") { ".json" } else { ".srs" };
    format!("{}{ext}", sum[..8].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The app's rules (route-rule's), in order, with the rule-sets from resources (rule-set-<file>).
/// The flow matcher compiles each rule's destination with this function.
pub fn compile(route_rule: &Value, region: &str, resources: &HashMap<String, Vec<u8>>) -> Result<Vec<Rule>, String> {
    let mut rules: Vec<&Value> = route_rule.get("rules").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    rules.retain(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false));
    rules.sort_by_key(|r| r.get("list_order").and_then(Value::as_u64).unwrap_or(0));
    let strings = |r: &Value, key: &str| -> Vec<String> {
        r.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    let mut out = Vec::new();
    for r in rules {
        let name = r.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        for key in ["package_name", "process_name", "process_path", "port_range", "source_port_range", "source_ip_cidr", "protocol"] {
            if !strings(r, key).is_empty() {
                return Err(format!("rule {name:?}: {key}"));
            }
        }
        if !matches!(r.get("network").and_then(Value::as_str).unwrap_or("all"), "all" | "") {
            return Err(format!("rule {name:?}: network"));
        }
        let action = match r.get("outbound").and_then(Value::as_str).unwrap_or("proxy") {
            "proxy" | "" => Action::Proxy,
            "direct" => Action::Direct,
            "block" => Action::Block,
            other => return Err(format!("rule {name:?}: outbound {other}")),
        };
        let mut names = Names::default();
        let mut addresses = Ranges::default();
        names.exact.extend(strings(r, "domain").iter().map(|d| normal(d)));
        for s in strings(r, "domain_suffix") {
            names.add_suffix(&s);
        }
        names.keywords.extend(strings(r, "domain_keyword").iter().map(|k| k.to_ascii_lowercase()));
        for pattern in strings(r, "domain_regex") {
            names.add_regex(&pattern)?;
        }
        for cidr in strings(r, "ip_cidr") {
            // an entry that is neither a CIDR nor an address is dropped, as the core does
            if let Some((ip, prefix)) = parse_cidr(&cidr) {
                addresses.push_cidr(ip, prefix);
            }
        }
        let sets = strings(r, "rule_set");
        let mut used_sets = 0;
        for url in &sets {
            let url = url.trim();
            let url = if url.contains("{region}") {
                if region.is_empty() || region == "other" {
                    continue;
                }
                url.replace("{region}", region)
            } else {
                url.to_string()
            };
            let file = rule_set_file(&url);
            let data = resources.get(&format!("rule-set-{file}")).ok_or(format!("rule {name:?}: the rule-set {url} is not downloaded"))?;
            read_rule_set(data, file.ends_with(".json"), &mut names, &mut addresses).map_err(|e| format!("rule {name:?}: {url}: {e}"))?;
            used_sets += 1;
        }
        // a rule whose only condition was a dropped rule-set would match everything: dropped, as the core does
        if !sets.is_empty() && used_sets == 0 && names.is_empty() && addresses.is_empty() {
            continue;
        }
        if names.is_empty() && addresses.is_empty() {
            continue;
        }
        addresses.merge();
        out.push(Rule { name, action, names, addresses });
    }
    Ok(out)
}

/// Reads a rule-set into names and addresses: every rule of it ORed, as a rule-set merges into its rule.
pub fn read_rule_set(data: &[u8], json: bool, names: &mut Names, addresses: &mut Ranges) -> Result<(), String> {
    if json {
        let v: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
        for rule in v.get("rules").and_then(Value::as_array).into_iter().flatten() {
            let list = |key: &str| -> Vec<String> {
                match rule.get(key) {
                    Some(Value::String(s)) => vec![s.clone()],
                    Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                    _ => vec![],
                }
            };
            for key in rule.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default() {
                if !matches!(key.as_str(), "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "ip_cidr") {
                    return Err(format!("its rules use {key}"));
                }
            }
            names.exact.extend(list("domain").iter().map(|d| normal(d)));
            for s in list("domain_suffix") {
                names.add_suffix(&s);
            }
            names.keywords.extend(list("domain_keyword").iter().map(|k| k.to_ascii_lowercase()));
            for p in list("domain_regex") {
                names.add_regex(&p)?;
            }
            for c in list("ip_cidr") {
                if let Some((ip, prefix)) = parse_cidr(&c) {
                    addresses.push_cidr(ip, prefix);
                }
            }
        }
        return Ok(());
    }
    if data.len() < 4 || &data[..3] != b"SRS" {
        return Err("not a sing-box rule-set".into());
    }
    if data[3] > 4 {
        return Err(format!("rule-set version {}", data[3]));
    }
    let mut raw = Vec::new();
    ZlibDecoder::new(&data[4..]).take(256 << 20).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let mut r = Reader { data: &raw, at: 0 };
    let count = r.uvarint()?;
    for _ in 0..count {
        match r.byte()? {
            0 => read_default_rule(&mut r, names, addresses)?,
            1 => return Err("a logical rule".into()),
            t => return Err(format!("rule type {t}")),
        }
    }
    Ok(())
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.at).ok_or("cut short")?;
        self.at += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.data.len()).ok_or("cut short")?;
        let out = &self.data[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn uvarint(&mut self) -> Result<u64, String> {
        let (mut x, mut shift) = (0u64, 0);
        loop {
            let b = self.byte()?;
            if shift >= 64 {
                return Err("a varint overflows".into());
            }
            x |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Ok(x);
            }
            shift += 7;
        }
    }

    fn len(&mut self) -> Result<usize, String> {
        let n = self.uvarint()?;
        if n > 1 << 24 {
            return Err("a list too long".into());
        }
        Ok(n as usize)
    }

    fn strings(&mut self) -> Result<Vec<String>, String> {
        let n = self.len()?;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let len = self.len()?;
            out.push(String::from_utf8_lossy(self.bytes(len)?).into_owned());
        }
        Ok(out)
    }

    fn u64s(&mut self) -> Result<Vec<u64>, String> {
        let n = self.len()?;
        let raw = self.bytes(n.checked_mul(8).ok_or("too long")?)?;
        Ok(raw.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect())
    }
}

const ITEM_DOMAIN: u8 = 2;
const ITEM_KEYWORD: u8 = 3;
const ITEM_REGEX: u8 = 4;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_FINAL: u8 = 0xff;

fn read_default_rule(r: &mut Reader, names: &mut Names, addresses: &mut Ranges) -> Result<(), String> {
    loop {
        match r.byte()? {
            ITEM_DOMAIN => read_domain_set(r, names)?,
            ITEM_KEYWORD => names.keywords.extend(r.strings()?.iter().map(|k| k.to_ascii_lowercase())),
            ITEM_REGEX => {
                for p in r.strings()? {
                    names.add_regex(&p)?;
                }
            }
            ITEM_IP_CIDR => read_ip_set(r, addresses)?,
            ITEM_FINAL => {
                if r.byte()? != 0 {
                    return Err("an inverted rule".into());
                }
                return Ok(());
            }
            item => return Err(format!("its rules use item {item}")),
        }
    }
}

fn read_ip_set(r: &mut Reader, addresses: &mut Ranges) -> Result<(), String> {
    if r.byte()? != 1 {
        return Err("IP set version".into());
    }
    let count = u64::from_be_bytes(r.bytes(8)?.try_into().unwrap());
    let addr = |r: &mut Reader| -> Result<u128, String> {
        match r.uvarint()? {
            4 => Ok(u128::from(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(r.bytes(4)?).unwrap()).to_ipv6_mapped())),
            16 => Ok(u128::from_be_bytes(r.bytes(16)?.try_into().unwrap())),
            n => Err(format!("an address of {n} bytes")),
        }
    };
    for _ in 0..count {
        let (from, to) = (addr(r)?, addr(r)?);
        if to < from {
            return Err("a range backwards".into());
        }
        addresses.0.push((from, to));
    }
    Ok(())
}

/// sing's succinct domain set (common/domain/set.go): the reversed names in a LOUDS trie; read
/// back into names as Matcher.Dump does.
fn read_domain_set(r: &mut Reader, names: &mut Names) -> Result<(), String> {
    r.byte()?; // the set's version
    let leaves = r.u64s()?;
    let bitmap = r.u64s()?;
    let n = r.len()?;
    let labels = r.bytes(n)?.to_vec();
    let bit = |bm: &[u64], i: usize| bm.get(i >> 6).is_some_and(|w| w >> (i & 63) & 1 == 1);
    // rank: the ones before word i; select: the position of each one
    let mut ranks = Vec::with_capacity(bitmap.len() + 1);
    let mut ones = 0usize;
    for w in &bitmap {
        ranks.push(ones);
        ones += w.count_ones() as usize;
    }
    let zeros_before = |i: usize| -> usize {
        let word = i >> 6;
        let ones_before = ranks.get(word).copied().unwrap_or(ones) + bitmap.get(word).map_or(0, |w| (w & ((1u64 << (i & 63)) - 1)).count_ones() as usize);
        i - ones_before
    };
    let one_positions: Vec<usize> = (0..bitmap.len() * 64).filter(|&i| bit(&bitmap, i)).collect();
    if one_positions.len() != labels.len() + 1 {
        return Err("a malformed domain set".into());
    }
    // keys(): a depth-first walk
    let mut keys: Vec<Vec<u8>> = Vec::new();
    if bit(&leaves, 0) {
        keys.push(vec![]);
    }
    let mut current: Vec<u8> = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    let mut steps = 0usize;
    while let Some(&(node, bm)) = stack.last() {
        steps += 1;
        if steps > 64 * labels.len() + 64 {
            return Err("a malformed domain set".into());
        }
        if bit(&bitmap, bm) || bm >= bitmap.len() * 64 {
            stack.pop();
            if let Some(top) = stack.last_mut() {
                current.pop();
                top.1 += 1;
            }
            continue;
        }
        current.push(*labels.get(bm - node).ok_or("a malformed domain set")?);
        let next = zeros_before(bm + 1);
        let next_bm = one_positions.get(next.checked_sub(1).ok_or("a malformed domain set")?).ok_or("a malformed domain set")? + 1;
        if bit(&leaves, next) {
            keys.push(current.clone());
        }
        stack.push((next, next_bm));
    }
    // Dump: \r marks a suffix with its dot (.ir), \n a root suffix (example.com and below)
    let mut exact = HashSet::new();
    let mut dotted = Vec::new();
    for key in keys {
        let name: String = String::from_utf8_lossy(&key).chars().rev().collect();
        match name.as_bytes().first() {
            Some(b'\r') => dotted.push(name[1..].to_string()),
            Some(b'\n') => {
                names.root.insert(name[1..].to_string());
            }
            Some(_) => {
                exact.insert(name);
            }
            None => {}
        }
    }
    for suffix in dotted {
        // ".x" with "x" itself listed is x and everything below it
        if let Some(root) = suffix.strip_prefix('.')
            && exact.remove(root)
        {
            names.root.insert(root.to_string());
            continue;
        }
        names.add_suffix(&suffix);
    }
    names.exact.extend(exact);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn suffixes_as_sing_box() {
        let mut n = Names::default();
        n.add_suffix(".ir");
        n.add_suffix("example.com");
        assert!(n.matches("digikala.ir") && n.matches("a.b.ir") && !n.matches("ir"));
        assert!(n.matches("example.com") && n.matches("www.example.com") && !n.matches("notexample.com"));
    }

    #[test]
    fn ranges_and_cidrs() {
        let mut r = Ranges::default();
        r.push_cidr("10.0.0.0".parse().unwrap(), 8);
        r.push_cidr("10.1.0.0".parse().unwrap(), 16);
        r.push_cidr("fc00::".parse().unwrap(), 7);
        r.merge();
        assert!(r.contains("10.200.1.1".parse().unwrap()) && !r.contains("11.0.0.1".parse().unwrap()));
        assert!(r.contains("fd00::1".parse().unwrap()));
        let cidrs = r.cidrs();
        assert!(cidrs.contains(&("10.0.0.0".parse().unwrap(), 8)), "{cidrs:?}");
        assert!(cidrs.contains(&("fc00::".parse().unwrap(), 7)), "{cidrs:?}");
        // a range that is not one block
        let mut odd = Ranges(vec![(to_u128("1.0.0.1".parse().unwrap()), to_u128("1.0.0.4".parse().unwrap()))]);
        odd.merge();
        let c = odd.cidrs();
        assert_eq!(c, vec![("1.0.0.1".parse().unwrap(), 32), ("1.0.0.2".parse().unwrap(), 31), ("1.0.0.4".parse().unwrap(), 32)]);
    }

    #[test]
    fn first_rule_wins() {
        let route = json!({"rules": [
            {"list_order": 1, "enabled": true, "name": "lan", "outbound": "direct", "network": "all", "ip_cidr": ["192.168.0.0/16"]},
            {"list_order": 0, "enabled": true, "name": "ads", "outbound": "block", "network": "all", "domain_keyword": ["ads"]},
            {"list_order": 2, "enabled": false, "name": "off", "outbound": "block", "network": "all", "domain": ["x.com"]},
        ]});
        let rules = compile(&route, "ir", &HashMap::new()).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(decide(&rules, Some("myads.com"), "192.168.1.1".parse().ok()), Action::Block);
        assert_eq!(decide(&rules, Some("x.com"), "192.168.1.1".parse().ok()), Action::Direct);
        assert_eq!(decide(&rules, Some("x.com"), "8.8.8.8".parse().ok()), Action::Proxy);
        let quic = json!({"rules": [{"enabled": true, "name": "q", "outbound": "block", "network": "udp", "protocol": ["quic"]}]});
        assert!(compile(&quic, "ir", &HashMap::new()).is_err(), "a protocol rule is flow_rules'");
        let missing = json!({"rules": [{"enabled": true, "name": "m", "outbound": "direct", "rule_set": ["https://example.com/x.srs"]}]});
        assert!(compile(&missing, "ir", &HashMap::new()).is_err());
    }

    #[test]
    fn local_names_as_the_core() {
        // hiddify-core LocalRuleSetName: sha256 of the URL, 16 hex digits, the extension
        let name = rule_set_file("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs");
        assert_eq!(name.len(), 20);
        assert!(name.ends_with(".srs"));
        assert!(rule_set_file("https://a/b.json?x=1").ends_with(".json"));
    }

    /// The owner's own copies of geosite-ir and geoip-ir, read as the core reads them.
    #[test]
    fn reads_the_iran_rule_sets() {
        let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/share/jiyu/working/rule-sets");
        let geosite = rule_set_file("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs");
        let geoip = rule_set_file("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs");
        let (Ok(site), Ok(ip)) = (std::fs::read(dir.join(&geosite)), std::fs::read(dir.join(&geoip))) else { return };
        let (mut names, mut addresses) = (Names::default(), Ranges::default());
        read_rule_set(&site, false, &mut names, &mut addresses).unwrap();
        read_rule_set(&ip, false, &mut names, &mut addresses).unwrap();
        addresses.merge();
        assert!(names.matches("digikala.com") || names.matches("www.digikala.com"), "geosite-ir has digikala");
        assert!(!names.matches("google.com"));
        // 5.200.64.0/18 is TCI's
        assert!(addresses.contains("5.200.70.1".parse().unwrap()));
        assert!(!addresses.contains("8.8.8.8".parse().unwrap()));
        println!("geosite-ir: {} exact, {} suffixes; geoip-ir: {} CIDRs", names.exact.len(), names.root.len() + names.under.len(), addresses.cidrs().len());
    }
}
