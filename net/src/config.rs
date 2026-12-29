//! One config of a profile: a proxy or an endpoint, and what it goes through (its detour, and that one's).

use serde_json::{Value, json};

const LISTS: [&str; 2] = ["outbounds", "endpoints"];
/// The groups and the special outbounds a profile may hold: no configs
const NOT_PROXIES: [&str; 7] = ["selector", "urltest", "balancer", "direct", "block", "dns", ""];

pub fn is_proxy(entry: &Value) -> bool {
    !NOT_PROXIES.contains(&text(entry, "type"))
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn entries(profile: &Value) -> impl Iterator<Item = (&'static str, &Value)> {
    LISTS.into_iter().flat_map(|list| profile[list].as_array().into_iter().flatten().map(move |entry| (list, entry)))
}

/// `entry` of `profile` alone, with what it goes through: what a connect runs.
pub fn single(profile: &Value, list: &'static str, entry: &Value) -> Value {
    let mut out = json!({"outbounds": [], "endpoints": []});
    let (mut next, mut seen) = (Some((list, entry)), Vec::new());
    while let Some((list, entry)) = next {
        // a loop of them: hops says so
        if seen.contains(&text(entry, "tag")) {
            break;
        }
        seen.push(text(entry, "tag"));
        out[list].as_array_mut().expect("made above").push(entry.clone());
        next = Some(text(entry, "detour")).filter(|d| !d.is_empty()).and_then(|d| entries(profile).find(|(_, o)| text(o, "tag") == d));
    }
    out
}

/// The config's own hops: the one that carries the connections first, each through the next.
pub fn hops(content: &str) -> Result<Vec<Value>, String> {
    let config: Value = serde_json::from_str(content).map_err(|_| "Invalid config")?;
    let all: Vec<&Value> = entries(&config).map(|e| e.1).filter(|e| is_proxy(e)).collect();
    let mut last = all.iter().filter(|e| text(e, "tag").is_empty() || !all.iter().any(|o| text(o, "detour") == text(e, "tag")));
    let (Some(first), None) = (last.next(), last.next()) else { return Err("Select one proxy or endpoint".into()) };
    let mut hops = vec![(*first).clone()];
    loop {
        let through = text(hops.last().expect("one at least"), "detour").to_string();
        if through.is_empty() || entries(&config).any(|(_, e)| text(e, "tag") == through && text(e, "type") == "direct" && text(e, "detour").is_empty()) {
            return Ok(hops);
        }
        let next = all.iter().find(|e| text(e, "tag") == through).ok_or_else(|| format!("It goes through {through}, which is not in the profile"))?;
        if hops.len() > all.len() {
            return Err("It goes through itself".into());
        }
        hops.push((*next).clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_and_what_it_goes_through() {
        let profile = json!({"outbounds": [{"type": "direct", "tag": "d"}, {"type": "ss", "tag": "a", "detour": "b"}, {"type": "x", "tag": "e", "detour": "d"}, {"type": "x", "tag": "f", "detour": "gone"},
            {"type": "direct", "tag": "on", "detour": "b"}, {"type": "x", "tag": "g", "detour": "on"}],
            "endpoints": [{"type": "warp", "tag": "b", "detour": "c"}, {"type": "warp", "tag": "c"}]});
        let of = |list: &'static str, i: usize| single(&profile, list, &profile[list][i]);
        let tags = |config: Value| hops(&config.to_string()).map(|h| h.iter().map(|e| text(e, "tag").to_string()).collect::<Vec<_>>());
        assert_eq!(tags(of("outbounds", 1)).unwrap(), ["a", "b", "c"]);
        assert_eq!(of("outbounds", 1)["endpoints"].as_array().unwrap().len(), 2);
        assert_eq!(tags(of("endpoints", 1)).unwrap(), ["c"]);
        assert_eq!(tags(of("outbounds", 2)).unwrap(), ["e"], "through the direct outbound: straight");
        assert!(tags(of("outbounds", 3)).unwrap_err().contains("gone"), "never without its detour");
        assert!(tags(of("outbounds", 5)).is_err(), "a direct outbound that goes on through another is no way straight");
        assert!(tags(profile.clone()).is_err(), "two of them");
        let turns = json!({"outbounds": [{"type": "x", "tag": "a", "detour": "b"}, {"type": "x", "tag": "b", "detour": "c"}, {"type": "x", "tag": "c", "detour": "b"}]});
        assert!(tags(turns).unwrap_err().contains("itself"));
        assert!(tags(json!({"outbounds": []})).is_err());
    }
}
