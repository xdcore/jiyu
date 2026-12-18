//! What the user adds as a profile, as the current app reads it (hiddify-app-main
//! lib/utils/link_parsers.dart, lib/features/profile/data/profile_parser.dart): a subscription link,
//! downloaded, or anything else the core's parser reads (share links, base64, sing-box, Clash,
//! WireGuard, OpenVPN).

use crate::core::Core;
use crate::store::Profile;
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

// subscription servers pick the format they answer in by it: the current app's, so they answer Jiyu
// as they answer it; a profile may set its own
pub const USER_AGENT: &str = "HiddifyNext/6.0.13 (linux) like ClashMeta v2ray sing-box";

/// The ways a subscription is downloaded (the core's fetch routes): its value, its label.
pub const ROUTES: [(&str, &str); 4] = [("", "Direct"), ("fragment", "Fragment"), ("warp", "WARP"), ("mhr", "MHR")];

/// The subscription a line links to, with the name the link gives: an http(s) URL, or a deep link
/// of the current app's schemes (hiddify://install-config?url=…, v2ray://…?url=…).
pub fn subscription(input: &str) -> Option<(String, String)> {
    let input = input.trim();
    if input.lines().count() != 1 {
        return None;
    }
    let link = Url::parse(input).ok()?;
    let query = |key: &str| link.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.into_owned());
    match link.scheme() {
        "http" | "https" if link.host_str().is_some() => Some((input.to_string(), query("name").unwrap_or_default())),
        "hiddify" => match query("url") {
            Some(url) => Some((url, query("name").filter(|n| !n.is_empty()).unwrap_or_else(|| fragment(&link)))),
            // hiddify://<url>#name
            None => {
                let rest = input.strip_prefix("hiddify://")?;
                let url = rest.split('#').next()?.to_string();
                url.starts_with("http").then(|| (url, fragment(&link)))
            }
        },
        "v2ray" | "v2rayn" | "v2rayng" | "clash" | "clashmeta" | "sing-box" => {
            Some((query("url")?, query("name").unwrap_or_default()))
        }
        _ => None,
    }
}

fn fragment(link: &Url) -> String {
    link.fragment().map(|f| percent_decode_str(f).decode_utf8_lossy().into_owned()).unwrap_or_default()
}

/// Downloads a subscription: with Chrome's TLS handshake first, which some networks let through when
/// they drop others, the profile's route's way (crate::fetch, as the core's FetchUrl); straight, then
/// with reqwest's TLS too. Returns the body and the headers, names in lower case.
pub async fn download(settings: &crate::store::Settings, url: &str, user_agent: &str, route: &str) -> Result<(String, HashMap<String, String>), String> {
    let user_agent = if user_agent.trim().is_empty() { USER_AGENT } else { user_agent.trim() };
    let core_error = match crate::fetch::download(settings, url, user_agent, route, Duration::from_secs(30)).await {
        Ok((body, headers)) => return Ok((String::from_utf8_lossy(&body).into_owned(), headers)),
        Err(e) => e,
    };
    // a route was asked for: going around it would not be the way the user chose
    if !route.is_empty() {
        return Err(format!("Could not download it through {}: {core_error}", route.to_uppercase()));
    }
    let client = reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let res = client.get(url).send().await.and_then(|r| r.error_for_status());
    let res = res.map_err(|e| format!("Could not download it: {core_error}; {e}"))?;
    let headers = res
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_lowercase(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect();
    let body = res.text().await.map_err(|e| e.to_string())?;
    Ok((body, headers))
}

/// The headers a subscription writes at the top of its body ("#profile-title: …" or "//…"), names in
/// lower case: the current app reads them as the HTTP headers.
pub fn body_headers(body: &str) -> HashMap<String, String> {
    body.lines()
        .map(str::trim)
        .take_while(|l| l.is_empty() || l.starts_with('#') || l.starts_with("//"))
        .filter_map(|l| {
            let (key, value) = l.trim_start_matches('#').trim_start_matches("//").split_once(':')?;
            let key = key.trim().to_lowercase();
            (!key.is_empty() && !key.contains(' ')).then(|| (key, value.trim().to_string()))
        })
        .collect()
}

/// The subscription-userinfo header: upload=…; download=…; total=…; expire=… (bytes, Unix seconds).
pub fn usage(headers: &HashMap<String, String>) -> Option<crate::store::Usage> {
    let info = headers.get("subscription-userinfo")?;
    let mut u = crate::store::Usage::default();
    for part in info.split(';') {
        let Some((key, value)) = part.split_once('=') else { continue };
        let value = value.trim().parse::<f64>().unwrap_or(0.0).max(0.0) as u64;
        match key.trim() {
            "upload" => u.upload = value,
            "download" => u.download = value,
            "total" => u.total = value,
            "expire" => u.expire = value,
            _ => {}
        }
    }
    Some(u)
}

/// A profile's name when the user gives none, as the current app picks it: the profile-title
/// header, the content-disposition file name, the link's fragment, the file name of its path.
pub fn remote_name(url: &str, link_name: &str, headers: &HashMap<String, String>) -> String {
    let title = headers.get("profile-title").map(|t| match t.strip_prefix("base64:") {
        Some(b64) => base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default(),
        None => t.clone(),
    });
    let file = headers.get("content-disposition").map(|h| file_name(h));
    let parsed = Url::parse(url).ok();
    let from_fragment = parsed.as_ref().map(fragment);
    let from_path = parsed.and_then(|u| {
        let last = u.path_segments()?.filter(|s| !s.is_empty()).last()?.to_string();
        let stem = ["json", "yaml", "yml", "txt"]
            .iter()
            .find_map(|ext| last.strip_suffix(&format!(".{ext}")))
            .unwrap_or(&last)
            .to_string();
        Some(percent_decode_str(&stem).decode_utf8_lossy().into_owned())
    });
    [Some(link_name.to_string()), title, file, from_fragment, from_path]
        .into_iter()
        .flatten()
        .map(|n| n.trim().to_string())
        .find(|n| !n.is_empty())
        .unwrap_or_else(|| "Remote Profile".into())
}

/// The file name of a content-disposition header: filename*=UTF-8''…, else filename="…".
fn file_name(header: &str) -> String {
    for part in header.split(';').map(str::trim) {
        if let Some(v) = part.strip_prefix("filename*=") {
            let v = v.rsplit('\'').next().unwrap_or(v);
            return percent_decode_str(v).decode_utf8_lossy().into_owned();
        }
    }
    header
        .split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("filename="))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_default()
}

/// A local profile's name when the user gives none: its first link's name, else its kind.
pub fn local_name(content: &str) -> String {
    if content.contains("[Interface]") {
        return "WireGuard".into();
    }
    if content.contains("<ca>") && content.lines().any(|l| l.trim_start().starts_with("remote ")) {
        return "OpenVPN".into();
    }
    for line in content.lines().map(str::trim) {
        let Some((scheme, _)) = line.split_once("://") else { continue };
        if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-') {
            continue;
        }
        if let Some(name) = line.split_once('#').map(|(_, f)| percent_decode_str(f).decode_utf8_lossy().into_owned()) {
            let name = name.split(" -> ").next().unwrap_or("").trim().to_string();
            if !name.is_empty() && scheme != "vmess" {
                return name;
            }
        }
        let base = scheme.split('+').next().unwrap_or(scheme);
        return match base {
            "ss" | "ssconf" => "Shadowsocks".into(),
            "vmess" => "VMess".into(),
            "vless" => "VLESS".into(),
            "hy2" | "hysteria2" => "Hysteria2".into(),
            "hy" | "hysteria" => "Hysteria".into(),
            "wg" => "WireGuard".into(),
            "awg" => "AmneziaWG".into(),
            "ovpn" => "OpenVPN".into(),
            "tuic" | "ssh" | "warp" => base.to_uppercase(),
            other => other[..1].to_uppercase() + &other[1..],
        };
    }
    "Profile".into()
}

/// Reads what the user added: a subscription is downloaded, with the profile's user agent and route;
/// whatever it is, the core must be able to run it, and its parse is kept as the profile's configs.
/// `name` is the user's, or empty; `known`, the profile updated: its parse is kept for the same content,
/// so an update that changed nothing starts no core.
pub async fn resolve(core: &Core, settings: &crate::store::Settings, name: &str, input: &str, user_agent: &str, route: &str, known: Option<&Profile>) -> Result<Profile, String> {
    let name = name.trim();
    if input.trim().is_empty() {
        return Err("Paste a subscription link, share links or a config.".into());
    }
    let parse = |content: String| async move {
        if let Some(parsed) = known.and_then(|k| same_parse(k, &content)) {
            return Ok((content, parsed));
        }
        let parsed = core.parse(&content).await?;
        serde_json::from_str::<serde_json::Value>(&parsed).map(|p| (content, p)).map_err(|e| e.to_string())
    };
    let mut profile = Profile { user_agent: user_agent.trim().into(), route: route.into(), ..Default::default() };
    if let Some((url, link_name)) = subscription(input) {
        let (body, mut headers) = download(settings, &url, user_agent, route).await?;
        // the HTTP headers before the body's own
        for (k, v) in body_headers(&body) {
            headers.entry(k).or_insert(v);
        }
        let (content, parsed) = parse(body).await.map_err(|e| format!("The subscription is not a profile the core can run: {e}"))?;
        profile.name = if name.is_empty() { remote_name(&url, &link_name, &headers) } else { name.to_string() };
        profile.usage = usage(&headers);
        (profile.content, profile.parsed, profile.url) = (content, parsed, url);
        return Ok(profile);
    }
    let (content, parsed) = parse(input.trim().to_string()).await.map_err(|e| format!("Not a profile the core can run: {e}"))?;
    profile.name = if name.is_empty() { local_name(&content) } else { name.to_string() };
    (profile.content, profile.parsed) = (content, parsed);
    Ok(profile)
}

/// The profile's parse, when it was made of this very content.
fn same_parse(known: &Profile, content: &str) -> Option<serde_json::Value> {
    (known.content == content && !known.parsed.is_null()).then(|| known.parsed.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_content_keeps_its_parse() {
        let known = Profile { content: "vless://a#x".into(), parsed: serde_json::json!({"outbounds": []}), ..Default::default() };
        assert_eq!(same_parse(&known, "vless://a#x"), Some(serde_json::json!({"outbounds": []})));
        assert_eq!(same_parse(&known, "vless://b#x"), None);
        assert_eq!(same_parse(&Profile { parsed: serde_json::Value::Null, ..known }, "vless://a#x"), None);
    }

    #[test]
    fn subscription_links() {
        let s = |i: &str| subscription(i).map(|(u, n)| format!("{u} {n}"));
        assert_eq!(s("https://sub.example.com/x/y#me"), Some("https://sub.example.com/x/y#me ".into()));
        assert_eq!(s("hiddify://install-config?url=https%3A%2F%2Fa.example%2Fs#Home"), Some("https://a.example/s Home".into()));
        assert_eq!(s("v2rayng://install-config?url=https://a.example/s&name=N"), Some("https://a.example/s N".into()));
        assert_eq!(s("vless://uuid@host:443#a"), None);
        assert_eq!(s("https://a.example/1\nhttps://a.example/2"), None);
    }

    #[test]
    fn headers_in_the_body() {
        let h = body_headers("#profile-title: Mahsa\n//subscription-userinfo: upload=1; download=2e9; total=10737418240; expire=1781568000\nvless://x#a\n#not: a header");
        assert_eq!(h["profile-title"], "Mahsa");
        assert!(!h.contains_key("not"));
        let u = usage(&h).unwrap();
        assert_eq!((u.upload, u.download, u.total, u.expire), (1, 2_000_000_000, 10_737_418_240, 1_781_568_000));
    }

    #[test]
    fn names_like_the_current_app() {
        let mut h = HashMap::new();
        h.insert("profile-title".into(), "base64:2K/Yp9mG2LTar9in2Yc=".into());
        assert_eq!(remote_name("https://a.example/sub.json#frag", "", &h), "دانشگاه");
        h.clear();
        h.insert("content-disposition".into(), "attachment; filename*=UTF-8''My%20VPN".into());
        assert_eq!(remote_name("https://a.example/sub", "", &h), "My VPN");
        assert_eq!(remote_name("https://a.example/sub.yaml", "", &HashMap::new()), "sub");
        assert_eq!(remote_name("https://a.example/", "", &HashMap::new()), "Remote Profile");
        assert_eq!(local_name("vless://u@h:1#My%20Server\nss://x"), "My Server");
        assert_eq!(local_name("vmess://eyJ9"), "VMess");
        assert_eq!(local_name("[Interface]\nPrivateKey=x"), "WireGuard");
    }
}
