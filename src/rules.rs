//! Routing: the built-in rules (LAN and Iran go direct) and the app's own copies of their rule-sets,
//! as Hiddify does them (lib/features/route_rules: rules_notifier.dart
//! BuiltinRule, data/rule_set_files.dart). The core uses a downloaded copy instead of fetching the
//! rule-set itself (hiddify-core v2/config/route_rules.go localRuleSetCopy).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
#[cfg(not(target_os = "android"))]
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHOCOLATE4U: &str = "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set";

/// The list fields of a rule: its key in the core's RouteRule JSON (v2/config/route_rule.proto), its
/// label and an example, in the order the rule page shows them.
pub const FIELDS: [(&str, &str, &str); 12] = [
    ("rule_set", "Rule-set URLs", "https://example.com/geosite-x.srs"),
    ("package_name", "Package names (Android only)", "org.telegram.messenger"),
    ("process_name", "Process names", "chrome or firefox"),
    ("process_path", "Process paths", "/usr/lib/chromium/chromium"),
    ("port_range", "Destination ports", "80 or 1000:2000"),
    ("source_port_range", "Source ports", "80 or 1000:2000"),
    ("ip_cidr", "Destination IP CIDR", "8.8.8.8, 10.0.0.0/24 or fd00::/8"),
    ("source_ip_cidr", "Source IP CIDR", "10.0.0.0/24"),
    ("domain", "Domain", "google.com or dl.google.com"),
    ("domain_suffix", "Domain suffix", ".com or .ir"),
    ("domain_keyword", "Domain keyword", "google"),
    ("domain_regex", "Domain regex", "^ads\\."),
];
pub const OUTBOUNDS: [(&str, &str); 3] = [("proxy", "Proxy"), ("direct", "Direct"), ("block", "Block")];
pub const NETWORKS: [(&str, &str); 3] = [("all", "All"), ("tcp", "TCP"), ("udp", "UDP")];
pub const PROTOCOLS: [(&str, &str); 7] =
    [("tls", "TLS"), ("http", "HTTP"), ("quic", "QUIC"), ("stun", "STUN"), ("dns", "DNS"), ("ssh", "SSH"), ("bittorrent", "BitTorrent")];

/// A routing rule: what it matches, and where what matches goes.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub struct Rule {
    pub name: String,
    /// The built-in rule this is (see BUILTINS), or "" for one of the user's own.
    pub builtin: String,
    pub enabled: bool,
    /// proxy, direct or block
    pub outbound: String,
    /// all, tcp or udp
    pub network: String,
    pub protocol: Vec<String>,
    /// The list fields, by their key in FIELDS.
    pub lists: BTreeMap<String, Vec<String>>,
}

/// The rules the app ships with, in the order a new list starts with (Hiddify's
/// BuiltinRule): always in the list, only switched and moved; their content comes from here, so an
/// update can change it. A copy is the way to tailor one.
pub const BUILTINS: [&str; 3] = ["bypassLan", "blockQuic", "bypassIran"];

pub fn builtin(key: &str) -> Option<Rule> {
    let lists = |pairs: &[(&str, Vec<String>)]| pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let rule = match key {
        "bypassLan" => Rule {
            name: "Bypass LAN".into(),
            enabled: true,
            outbound: "direct".into(),
            // the ranges sing-box treats as private (ip_is_private)
            lists: lists(&[("ip_cidr", strings(&[
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
                "0.0.0.0/32", "fc00::/7", "fe80::/10", "::1/128", "ff00::/8", "::/128",
            ]))]),
            ..Default::default()
        },
        // QUIC (HTTP/3) is refused, so browsers and apps fall back to TCP, which the proxies carry better
        "blockQuic" => Rule {
            name: "QUIC block".into(),
            enabled: false,
            outbound: "block".into(),
            network: "udp".into(),
            protocol: vec!["quic".into()],
            ..Default::default()
        },
        // .ir by name too, so Iranian sites go direct before the rule-sets are there, and if they never are
        "bypassIran" => Rule {
            name: "Sites in Iran".into(),
            enabled: true,
            outbound: "direct".into(),
            lists: lists(&[
                ("rule_set", vec![format!("{CHOCOLATE4U}/geosite-ir.srs"), format!("{CHOCOLATE4U}/geoip-ir.srs")]),
                ("domain_suffix", strings(&[".ir"])),
            ]),
            ..Default::default()
        },
        _ => return None,
    };
    Some(Rule { builtin: key.into(), network: if rule.network.is_empty() { "all".into() } else { rule.network.clone() }, ..rule })
}

/// The saved list with every built-in rule once, its content from the app, the user's switch and
/// place kept; the ones missing go first, as in a new list.
pub fn with_builtins(saved: Vec<Rule>) -> Vec<Rule> {
    let mut missing: Vec<&str> = BUILTINS.to_vec();
    let mut rules = vec![];
    for rule in saved {
        if rule.builtin.is_empty() {
            rules.push(rule);
        } else if let Some(i) = missing.iter().position(|&k| k == rule.builtin) {
            missing.remove(i);
            rules.push(Rule { enabled: rule.enabled, ..builtin(&rule.builtin).unwrap() });
        }
    }
    missing.iter().filter_map(|k| builtin(k)).chain(rules).collect()
}

pub fn default_rules() -> Vec<Rule> {
    with_builtins(vec![])
}

/// The core's "route-rule": the proto3 JSON of its RouteRule, the enabled rules in their order.
pub fn route_rule(rules: &[Rule]) -> Value {
    let rules: Vec<Value> = rules
        .iter()
        .filter(|r| r.enabled)
        .enumerate()
        .map(|(i, r)| {
            let mut v = json!({
                "list_order": i,
                "enabled": true,
                "name": if r.builtin.is_empty() { r.name.clone() } else { format!("builtin:{}", r.builtin) },
                "outbound": r.outbound,
                "network": r.network,
                "protocol": r.protocol,
            });
            for (key, items) in &r.lists {
                if !items.is_empty() {
                    v[key] = json!(items);
                }
            }
            v
        })
        .collect();
    json!({ "rules": rules })
}

/// The rule-sets the enabled rules use, each once.
#[cfg(not(target_os = "android"))]
pub fn rule_sets(rules: &[Rule]) -> Vec<String> {
    let mut urls: Vec<String> = vec![];
    for rule in rules.iter().filter(|r| r.enabled) {
        for url in rule.lists.get("rule_set").into_iter().flatten() {
            if !urls.contains(url) {
                urls.push(url.clone());
            }
        }
    }
    urls
}

/// The name of the app's copy of the rule-set at url: the first 16 hex digits of the URL's SHA-256,
/// with its extension (route_rules.go LocalRuleSetName).
pub fn file_name(url: &str) -> String {
    let hash = Sha256::digest(url.as_bytes());
    let hex: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
    let path = url.split(['?', '#']).next().unwrap_or(url);
    format!("{hex}{}", if path.ends_with(".json") { ".json" } else { ".srs" })
}

/// Where the copies live: rule-sets/ in the core's working folder, where the core finds them.
#[cfg(not(target_os = "android"))]
pub fn folder() -> PathBuf {
    crate::store::data_dir().join("working").join("rule-sets")
}

#[cfg(not(target_os = "android"))]
pub fn file(url: &str) -> PathBuf {
    folder().join(file_name(url))
}

/// The rule-set's own name for the list: geosite-ir.
pub fn short_name(url: &str) -> String {
    let name = url.split(['?', '#']).next().unwrap_or(url).rsplit('/').next().unwrap_or(url);
    name.trim_end_matches(".srs").to_string()
}

/// When the copy of url was downloaded, in ms since 1970, if there is one.
pub fn file_date(path: &std::path::Path) -> Option<i64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(modified.duration_since(UNIX_EPOCH).ok()?.as_millis() as i64)
}

#[cfg(not(target_os = "android"))]
pub fn downloaded_at(url: &str) -> Option<i64> { file_date(&file(url)) }

/// The core's "rule-set-files": the copies there are, by URL, with when each was downloaded.
#[cfg(not(target_os = "android"))]
pub fn rule_set_files(urls: &[String]) -> HashMap<String, i64> {
    urls.iter().filter_map(|u| Some((u.clone(), downloaded_at(u)?))).collect()
}

/// The copies for the VPN service, which cannot read Jiyu's files: it keeps them among its resources,
/// where the core looks for them too.
#[cfg(not(target_os = "android"))]
pub fn resources(urls: &[String]) -> HashMap<String, Vec<u8>> {
    urls.iter()
        .filter_map(|u| Some((format!("rule-set-{}", file_name(u)), std::fs::read(file(u)).ok()?)))
        .collect()
}

/// Checks bytes are a whole rule-set, not a captive portal's page or a cut download: a binary one is
/// "SRS", its version and zlib data, whose Adler-32 at its end must be that of all it unpacks to; a
/// source one is JSON with its rules.
pub fn check(url: &str, bytes: &[u8]) -> Result<(), String> {
    let whole = if file_name(url).ends_with(".json") {
        serde_json::from_slice::<Value>(bytes).is_ok_and(|v| v["rules"].is_array())
    } else if bytes.len() > 10 && &bytes[..3] == b"SRS" {
        let mut data = vec![];
        let unpacked = flate2::read::ZlibDecoder::new(&bytes[4..]).take((128 << 20) + 1).read_to_end(&mut data).is_ok();
        let n = bytes.len();
        unpacked && data.len() <= 128 << 20 && adler32(&data) == u32::from_be_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]])
    } else {
        false
    };
    if whole { Ok(()) } else { Err("not a whole rule-set".into()) }
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Downloads the rule-set at url into its file in `folder`; progress gets the part done, None while the size is
/// unknown.
pub async fn download(url: &str, folder: &Path, mut progress: impl FnMut(Option<f32>) + Send) -> Result<(), String> {
    progress(None);
    let way = jiyu_net::fetch::Way::Direct { hello: jiyu_net::tls::hello(""), tricks: &Default::default() };
    let answer = jiyu_net::fetch::get_progress(&way, url, &[], Duration::from_secs(120), Some(&mut progress)).await?;
    save(url, folder, answer)
}

/// The copy there stays until a whole new one replaces it.
fn save(url: &str, folder: &Path, (status, _, bytes): jiyu_net::fetch::Answer) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    check(url, &bytes)?;
    let target = folder.join(file_name(url));
    let part = target.with_extension("part");
    let saved = std::fs::create_dir_all(folder).and_then(|_| std::fs::write(&part, &bytes)).and_then(|_| std::fs::rename(&part, &target));
    let _ = std::fs::remove_file(&part);
    saved.map_err(|e| e.to_string())
}

/// Never ends: each day a new copy in `folder` of the rule-sets `urls` says, through the connection that runs, whenever one does.
/// `data` is the app's own folder.
pub async fn keep_new(data: PathBuf, folder: PathBuf, urls: impl Fn() -> Vec<String>) {
    const AGAIN: Duration = Duration::from_secs(3600);
    let mut failed: BTreeMap<String, Instant> = BTreeMap::new();
    loop {
        for url in urls() {
            if is_new(file_date(&folder.join(file_name(&url)))) || failed.get(&url).is_some_and(|at| at.elapsed() < AGAIN) {
                continue;
            }
            // no VPN: it waits for one
            let Ok(route) = jiyu_net::fetch::Route::open(&Value::Null, "proxy", &data.join("warp.json")).await else { break };
            let got = route.get(&url, &[], Duration::from_secs(60)).await.and_then(|answer| save(&url, &folder, answer));
            if let Err(e) = got {
                eprintln!("the rule-set {}: {e}", short_name(&url));
                failed.insert(url, Instant::now());
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Whether a copy of that date is of the last day; one of the future is of a clock that was wrong.
fn is_new(date: Option<i64>) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
    date.is_some_and(|at| (0..86_400_000).contains(&(now - at)))
}

/// A date as the list shows it: 2026-12-16 (UTC).
pub fn date(ms: i64) -> String {
    // days since 1970 to a civil date (Howard Hinnant's algorithm)
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_the_core() {
        // LocalRuleSetName("https://example.com/geoip-ir.srs") in hiddify-core
        assert_eq!(file_name("https://example.com/geoip-ir.srs?x=1"), "d51f4b44cbe58d18.srs");
        assert_eq!(short_name(&builtin("bypassIran").unwrap().lists["rule_set"][0]), "geosite-ir");
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_781_568_000_000), "2026-06-16");
    }

    #[test]
    fn whole_rule_sets_only() {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
        z.write_all(b"rules").unwrap();
        let mut srs = b"SRS\x03".to_vec();
        srs.extend(z.finish().unwrap());
        assert!(check("a.srs", &srs).is_ok());
        assert!(check("a.srs", &srs[..srs.len() - 3]).is_err());
        assert!(check("a.srs", b"<html>blocked</html>").is_err());
        assert!(check("a.json", br#"{"version":1,"rules":[]}"#).is_ok());
    }

    #[test]
    fn rules_in_order() {
        let rules = default_rules();
        let keys: Vec<&str> = rules.iter().map(|r| r.builtin.as_str()).collect();
        assert_eq!(keys, BUILTINS);
        // QUIC block is off, so the core gets LAN, then Iran
        let r = route_rule(&rules);
        assert_eq!(r["rules"].as_array().unwrap().len(), 2);
        assert_eq!(r["rules"][1]["list_order"], 1);
        assert_eq!(r["rules"][1]["domain_suffix"][0], ".ir");
        assert_eq!(rule_sets(&rules).len(), 2);
    }

    #[test]
    fn a_copy_is_new_for_a_day() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let hours = |h: i64| is_new(Some(now - h * 3_600_000));
        assert!(!is_new(None) && hours(0) && hours(23) && !hours(25) && !hours(-1));
    }

    /// Through the connection there is, once there is one; what is no rule-set leaves the copy as it was.
    #[tokio::test]
    async fn copies_come_through_the_connection_that_runs() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let data = std::env::temp_dir().join(format!("jiyu-rules-{}", std::process::id()));
        let folder = data.join("rule-sets");
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        z.write_all(b"rules").unwrap();
        let good = [b"SRS\x01".to_vec(), z.finish().unwrap()].concat();
        let body = good.clone();
        let dial: jiyu_net::inbound::Dial = std::sync::Arc::new(move |host, _| {
            let body = if host == "good.test" { body.clone() } else { b"<html>".to_vec() };
            Box::pin(async move {
                let (near, mut far) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let _ = far.read(&mut [0; 4096]).await;
                    let _ = far.write_all(&[format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes(), &body].concat()).await;
                });
                Ok(Box::new(near) as _)
            })
        });
        let urls = ["http://good.test/a.srs", "http://bad.test/b.srs"].map(String::from);
        let kept = tokio::spawn(keep_new(data.clone(), folder.clone(), { let urls = urls.to_vec(); move || urls.clone() }));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!folder.exists(), "with no connection it waits");
        kept.abort();
        jiyu_net::fetch::set_live(Some(dial));
        let kept = tokio::spawn(keep_new(data.clone(), folder.clone(), { let urls = urls.to_vec(); move || urls.clone() }));
        tokio::time::sleep(Duration::from_secs(1)).await;
        kept.abort();
        jiyu_net::fetch::set_live(None);
        assert_eq!(std::fs::read(folder.join(file_name(&urls[0]))).unwrap(), good);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1, "what is none is not kept");
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn builtins_keep_switch_and_place_only() {
        let own = Rule { name: "ads".into(), enabled: true, outbound: "block".into(), ..Default::default() };
        let mut stale = builtin("bypassIran").unwrap();
        stale.enabled = false;
        stale.lists.clear();
        let rules = with_builtins(vec![own.clone(), stale]);
        // the missing built-ins first, then the saved order; the Iran rule's content back from the app
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Bypass LAN", "QUIC block", "ads", "Sites in Iran"]);
        assert!(!rules[3].enabled && rules[3].lists["rule_set"].len() == 2);
    }
}
