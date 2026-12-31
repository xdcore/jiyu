//! Converts user profiles to the outbounds and endpoints shared by both connection engines.

mod link;
mod share;
mod structured;
mod tunnel_links;
mod v2ray;
mod wireguard;

pub use share::link as share_link;

use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashMap;

const MAX_PROFILE: usize = 16 << 20;
const MAX_ENTRIES: usize = 16_384;

#[derive(Default)]
struct Profile {
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    ipv6: HashMap<String, bool>,
}

impl Profile {
    fn push(&mut self, value: Value) -> Result<(), String> {
        if self.outbounds.len() + self.endpoints.len() == MAX_ENTRIES {
            return Err("The profile contains too many entries.".into());
        }
        let list = match value["type"].as_str() {
            Some(kind) if kind == "dns" || crate::proxy::removed(kind) => return Ok(()),
            Some("wireguard" | "amneziawg" | "warp" | "openvpn-client" | "openvpn-server") => &mut self.endpoints,
            Some(kind) if !kind.is_empty() => &mut self.outbounds,
            _ => return Err("An outbound is missing its type.".into()),
        };
        list.push(value);
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.outbounds.is_empty() && self.endpoints.is_empty()
    }

    fn extend(&mut self, profile: Self) -> Result<(), String> {
        if self.outbounds.len() + self.endpoints.len() + profile.outbounds.len() + profile.endpoints.len() > MAX_ENTRIES {
            return Err("The profile contains too many entries.".into());
        }
        self.outbounds.extend(profile.outbounds);
        self.endpoints.extend(profile.endpoints);
        self.ipv6.extend(profile.ipv6);
        Ok(())
    }
}

const TUNNEL: &str = "This is a DNS tunnel's link: read it in Settings > DNSTT > Protocol.";

pub fn parse(input: &str) -> Result<Value, String> {
    parse_sources(std::iter::once(input))
}

/// Each source is parsed independently, so a subscription can contain a mix of formats.
pub fn parse_sources<'a>(inputs: impl IntoIterator<Item = &'a str>) -> Result<Value, String> {
    let (mut result, mut taken) = (Profile::default(), std::collections::HashSet::new());
    let mut error = None;
    for input in inputs {
        match read(input) {
            Ok(mut profile) => {
                structured::avoid_existing_tags(&mut taken, &mut profile);
                result.extend(profile)?;
            }
            Err(e) => {
                // a plain slipnet:// was read, and says itself what it is
                let e = if crate::tunnel_links::any(input) && !input.contains("slipnet://") { TUNNEL.into() } else { e };
                error.get_or_insert(e);
            }
        }
    }
    if result.is_empty() {
        return Err(error.unwrap_or_else(|| "No supported proxy or endpoint found.".into()));
    }
    structured::number_duplicates(result.endpoints.iter_mut().chain(&mut result.outbounds));
    let mut json = json!({"outbounds": result.outbounds});
    if !result.endpoints.is_empty() {
        json["endpoints"] = json!(result.endpoints);
    }
    if !result.ipv6.is_empty() {
        json["experimental"]["monitoring"]["ipv6_declared"] = json!(result.ipv6);
    }
    Ok(json)
}

/// Converts the document fetched from an Outline dynamic access key.
pub fn outline(config: &Value, name: &str) -> Result<Value, String> {
    let server = config["server"].as_str().filter(|s| !s.is_empty()).ok_or("Outline config is missing its server.")?;
    let method = config["method"].as_str().filter(|s| !s.is_empty()).ok_or("Outline config is missing its cipher.")?;
    let password = config["password"].as_str().ok_or("Outline config is missing its password.")?;
    let port = structured::port(&config["server_port"])?;
    let tag = config["name"].as_str().filter(|s| !s.is_empty()).unwrap_or(name);
    Ok(json!({"type": "shadowsocks", "tag": if tag.is_empty() { "shadowsocks" } else { tag },
        "server": server, "server_port": port, "method": method, "password": password}))
}

fn read(input: &str) -> Result<Profile, String> {
    if input.len() > MAX_PROFILE {
        return Err("The profile exceeds 16 MiB.".into());
    }
    let input = input.trim().trim_start_matches('\u{feff}').trim();
    if let Some(decoded) = unbase64(input).filter(|s| is_profile_text(s)) {
        return read_text(decoded.trim());
    }
    read_text(input)
}

fn is_profile_text(input: &str) -> bool {
    let input = input.trim_start();
    input.contains("://") || input.starts_with(['{', '[']) || input.starts_with("proxies:")
        || wireguard::is_openvpn(input)
}

fn read_text(input: &str) -> Result<Profile, String> {
    if input.starts_with("[Interface]") || input.lines().any(|line| line.trim().eq_ignore_ascii_case("[Interface]")) {
        let config = wireguard::conf(input)?;
        return single(config);
    }
    if wireguard::is_openvpn(input) {
        return single(wireguard::openvpn(input, "", "", "")?);
    }
    if let Some(tor) = bridges(input) {
        return single(tor);
    }
    // a panel's page, for a browser or for a client it does not know
    if input.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("<html") || s.eq_ignore_ascii_case("<!doc")) {
        return Err("The link gave a web page, not a subscription: try another user agent.".into());
    }
    if let Some(value) = structured::document(input)? {
        return structured::parse(value);
    }
    link::parse(input)
}

/// Lines of Tor's bridges, as its bot or its site gives them: Tor by these.
fn bridges(input: &str) -> Option<Value> {
    let lines: Vec<&str> = input.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let bridge = |l: &&str| l.parse::<crate::tor::bridges::Line>().is_ok_and(|b| !b.ids.is_empty() || !b.args.is_empty());
    (!lines.is_empty() && lines.iter().all(bridge)).then(|| json!({"type": "tor", "tag": "Tor", "bridge": "custom", "lines": lines.join("\n")}))
}

fn single(mut endpoint: Value) -> Result<Profile, String> {
    endpoint["tag"] = json!(format!("{} § 0", endpoint["tag"].as_str().unwrap_or("")));
    let mut profile = Profile::default();
    profile.push(endpoint)?;
    Ok(profile)
}

fn normalized(key: &str) -> String {
    key.trim().to_ascii_lowercase().replace(['_', '-'], "")
}

/// A list of links that a subscription gives in base64.
pub fn unbase64(input: &str) -> Option<String> {
    let input = input.trim();
    if input.bytes().any(|b| !(b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b"+/_-=".contains(&b))) {
        return None;
    }
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = compact.trim_end_matches('=');
    [base64::engine::general_purpose::STANDARD_NO_PAD, base64::engine::general_purpose::URL_SAFE_NO_PAD]
        .iter().find_map(|engine| String::from_utf8(engine.decode(bytes).ok()?).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmess_base64_in_mixed_panel_response() {
        let vmess = json!({"ps":"vm", "add":"vm.test", "port":"443", "id":"a", "net":"ws", "host":"cdn.test",
            "path":"/ws?ed=1024", "type":"none", "tls":"tls", "sni":"edge.test", "scy":"auto"});
        let encode = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let subscription = format!("vmess://{}\nhy2://u:p@hy.test:443,2000-3000?obfs=salamander&obfs-password=test#hy\nss://{}@ss.test:443#ss",
            encode(&vmess.to_string()), encode("aes-128-gcm:synthetic"));
        for source in [subscription.clone(), encode(&subscription)] {
            let actual = parse(&source).unwrap();
            let out = actual["outbounds"].as_array().unwrap();
            assert_eq!(out.len(), 3);
            assert_eq!(out[0]["type"], "vmess");
            assert_eq!(out[0]["alter_id"], 0);
            assert_eq!(out[0]["tls"]["server_name"], "edge.test");
            assert_eq!(out[0]["transport"]["max_early_data"], 1024);
            assert_eq!(out[1]["server_ports"], json!(["443:443", "2000:3000"]));
            assert_eq!(out[1]["obfs"]["password"], "test");
            assert_eq!(out[2]["password"], "synthetic");
        }
    }

    #[test]
    fn chain_numbering_and_duplicate_refs() {
        let links = "trojan://p@front.test#same -> socks://back.test:1080#same";
        let result = parse_sources([links, links]).unwrap();
        let outbounds = result["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 4);
        assert_eq!(outbounds[1]["detour"], outbounds[0]["tag"]);
        assert_eq!(outbounds[3]["detour"], outbounds[2]["tag"]);
        assert_ne!(outbounds[0]["tag"], outbounds[2]["tag"]);
        assert!(parse("trojan://p@front.test -> unknown://back.test").is_err());
    }

    /// What Marzban, 3x-ui and others answer v2rayNG with: Xray's configs, a list of them.
    #[test]
    fn a_list_of_whole_configs() {
        let vless = |host: &str, tag: &str, through: &str| json!({"protocol": "vless", "tag": tag, "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "sockopt": {"dialerProxy": through}}});
        let (free, block) = (json!({"protocol": "freedom", "tag": "direct"}), json!({"protocol": "blackhole", "tag": "block"}));
        let list = json!([
            {"remarks": "Automatic", "outbounds": [vless("a.test", "proxy", ""), vless("b.test", "proxy-2", ""), vless("only.test", "proxy-3", ""), free, block]},
            {"remarks": "🇩🇪 A", "outbounds": [vless("a.test", "proxy", ""), free, block]},
            {"remarks": "B", "outbounds": [vless("b.test", "proxy", ""), free, block]},
            {"remarks": "C", "outbounds": [vless("c.test", "proxy", "hop"), vless("hop1.test", "hop", ""), free]},
            {"remarks": "D", "outbounds": [vless("d.test", "proxy", "hop"), vless("hop2.test", "hop", "")]},
            {"remarks": "E", "outbounds": [vless("e.test", "proxy", "fragment"), {"protocol": "freedom", "tag": "fragment"}]},
            {"remarks": "new", "outbounds": [{"protocol": "of tomorrow", "tag": "proxy"}]},
            "trojan://p@link.test:443#F",
        ]);
        let of = |text: &str| parse(text).unwrap();
        let read = of(&list.to_string());
        let run = |tag: &str| {
            let entry = read["outbounds"].as_array().unwrap().iter().find(|o| o["tag"].as_str().unwrap().starts_with(tag)).unwrap_or_else(|| panic!("{tag}"));
            let hops = crate::config::hops(&crate::config::single(&read, "outbounds", entry).to_string()).unwrap();
            hops.iter().map(|h| h["server"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        assert_eq!((run("🇩🇪 A"), run("B"), run("E"), run("F")), (vec!["a.test".into()], vec!["b.test".into()], vec!["e.test".into()], vec!["link.test".into()]));
        assert_eq!((run("C"), run("D")), (vec!["c.test".into(), "hop1.test".into()], vec!["d.test".into(), "hop2.test".to_string()]), "each through its own hop");
        let proxies = read["outbounds"].as_array().unwrap().iter().filter(|o| crate::config::is_proxy(o)).count();
        assert_eq!((run("proxy-3"), proxies), (vec!["only.test".into()], 9), "of the one of them all, only what has no config of its own");
        // two lists on a page, and in base64
        let two = format!("{}\n{}", json!([list[1]]), json!([list[2]]));
        for text in [two.clone(), base64::engine::general_purpose::STANDARD.encode(two)] {
            assert_eq!(of(&text)["outbounds"].as_array().unwrap().iter().map(|o| o["tag"].as_str().unwrap()).collect::<Vec<_>>(), ["🇩🇪 A", "B"]);
        }
        assert!(parse(&json!([list[6]]).to_string()).unwrap_err().contains("of tomorrow"));
        assert!(parse("<!DOCTYPE html><html><body>Sign in</body></html>").unwrap_err().contains("web page"));
    }

    #[test]
    fn a_proxy_that_is_not_known_leaves_the_others() {
        let clash = "proxies:\n  - {name: a, type: mystery, server: h.test, port: 1}\n  - {name: b, type: trojan, server: h.test, port: 1, password: p}\n";
        assert_eq!(parse(clash).unwrap()["outbounds"].as_array().unwrap().iter().map(|o| &o["tag"]).collect::<Vec<_>>(), ["b"]);
    }

    #[test]
    fn sing_box_jsonc_migrates_legacy_wireguard() {
        let source = r#"{
            // The profile is served by an older sing-box panel.
            "outbounds": [{"type":"wireguard","tag":"old","local_address":["10.0.0.2/32"],
                "private_key":"synthetic-private","server":"wg.test","server_port":51820,
                "peer_public_key":"synthetic-public","jc":2,"h1":"3-4","detour":"via"},
                {"type":"direct","tag":"via"}]
        }"#;
        let profile = parse(source).unwrap();
        let endpoint = &profile["endpoints"][0];
        assert_eq!(endpoint["peers"][0]["address"], "wg.test");
        assert_eq!(endpoint["peers"][0]["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(endpoint["awg"], json!({"jc":2,"h1":"3-4"}));
        assert_eq!(endpoint["detour"], "via");
        assert_eq!(profile["outbounds"][0]["tag"], "via");
    }

    #[test]
    fn vpn_files_convert_to_engine_objects() {
        let wg = parse("[Interface]\nPrivateKey = synthetic\nAddress = 10.1.1.1\n[Peer]\nPublicKey = synthetic\nEndpoint = [2001:db8::1]:51820").unwrap();
        assert_eq!(wg["endpoints"][0]["mtu"], 0);
        let link = "wg://synthetic@vpn.test:51820?publickey=peer&ip=10.0.0.1";
        assert_eq!(parse(link).unwrap()["endpoints"][0]["mtu"], 0);
        assert_eq!(parse(&format!("{link}&mtu=1280")).unwrap()["endpoints"][0]["mtu"], 1280);
        assert_eq!(parse("warp://auto").unwrap()["endpoints"][0]["mtu"], 0);
        assert_eq!(wg["endpoints"][0]["address"], json!(["10.1.1.1/32"]));
        assert_eq!(wg["endpoints"][0]["peers"][0]["address"], "2001:db8::1");

        let ovpn = "client\ndev tun\nremote vpn.test 1194\nauth-user-pass\n<ca>synthetic cert</ca>";
        let link = format!("ovpn://{}?user=alice&pass=synth#Test", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ovpn));
        let ovpn = parse(&link).unwrap();
        let entry = &ovpn["endpoints"][0];
        assert_eq!(entry["type"], "openvpn-client");
        assert_eq!(entry["server"], "vpn.test");
        assert_eq!(entry["username"], "alice");
        assert_eq!(entry["tls"]["certificate"][0], "synthetic cert");

    }

    #[test]
    fn warps_links() {
        let of = |link: &str| parse(link).unwrap()["endpoints"].clone();
        // Hiddify's own way to write the second through the first
        let two = of("warp://p1@auto#Local&&detour=warp://p2@auto#Main");
        assert_eq!((two[0]["tag"].as_str(), two[1]["tag"].as_str(), two[1]["detour"].as_str()), (Some("Local § 0"), Some("Main § 1"), Some("Local § 0")));
        assert_eq!(two, of("warp://p2@auto#Main -> warp://p1@auto#Local"));
        assert_eq!((of("warp://auto")[0]["mode"].as_str(), of("warp://auto?mode=wg")[0]["mode"].as_str()), (Some("auto"), Some("wg")));
        // a device's name is no key, and a name in the hello asks for none
        assert!(of("warp://p1@162.159.192.1:2408?mode=masque")[0]["masque"].get("device").is_none());
        assert_eq!(of("masque://engage.cloudflareclient.com:2408?sni=front.test")[0]["masque"]["server_name"], "front.test");
        let key = "MHcCAQEEIOLw0fDz9PX2-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4P";
        assert_eq!(parse(&format!("masque://{key}@162.159.198.1:443?sni=own.test")).unwrap()["outbounds"][0]["type"], "masque");
    }

    #[test]
    fn removed_protocols_are_left_out() {
        for link in ["dnst://a.test/dnstt/socks?pubkey=k", "dnstt://a.test?pubkey=k", "masterdns://a.test?key=k", "soar://a.test?pk=k", "snell://k@a.test:1", "mierus://u:p@a.test?port=1&protocol=TCP"] {
            assert!(parse(link).is_err(), "{link}");
        }
        let mixed = r#"{"endpoints":[{"type":"openconnect","tag":"oc"}],"outbounds":[{"type":"snell","tag":"t"},{"type":"dnstt","tag":"d"},{"type":"socks","tag":"s","server":"a.test","server_port":1}]}"#;
        let parsed = parse(mixed).unwrap();
        assert_eq!((parsed["outbounds"].as_array().unwrap().len(), parsed.get("endpoints")), (1, None));
        // Xray's way to write Hysteria 2's obfs, which is no mask of its own here
        let hy2 = parse(r#"hy2://p@h.test:443?fm={"udp":[{"type":"salamander","settings":{"password":"o"}}]}"#).unwrap();
        assert_eq!((&hy2["outbounds"][0]["obfs"], hy2["outbounds"][0].get("finalmask")), (&json!({"type": "salamander", "password": "o"}), None));
    }

    #[test]
    fn bridges_of_tors_as_they_are_given() {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        let (one, two) = (format!("obfs4 192.0.2.1:443 {fp} cert=AbC/+ iat-mode=0"), format!("192.0.2.2:9001 {fp}"));
        let read = |text: &str| parse(text).map(|p| p["outbounds"].clone());
        let made = read(&format!("\n  {one}\r\n\n{two}\n")).unwrap();
        assert_eq!((&made[0]["type"], &made[0]["bridge"], &made[0]["lines"], made.as_array().unwrap().len()), (&json!("tor"), &json!("custom"), &json!(format!("{one}\n{two}")), 1));
        crate::chain::supported(&json!({"outbounds": made}).to_string(), &json!({})).unwrap();
        assert_eq!(read(&format!("Bridge {one}")).unwrap()[0]["lines"], format!("Bridge {one}"));
        // an address alone is none, nor is text around one
        for text in ["192.0.2.2:9001", &format!("Here are your bridges:\n{one}")] {
            assert!(read(text).is_err(), "{text}");
        }
        // sing-box's Tor, whose program is not ours
        assert_eq!(read(r#"{"outbounds":[{"type":"tor","tag":"t"}]}"#).unwrap()[0]["type"], "tor");
    }

    /// Every kind of link and Clash proxy makes what the engine runs.
    #[test]
    fn what_is_read_is_run() {
        let pin = "A".repeat(43);
        let links = [
            "ss://YWVzLTI1Ni1nY206cA@h.test:1?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Da.test&uot=1#a".to_string(),
            "ss://YWVzLTEyOC1nY206cA@h.test:1?plugin=v2ray-plugin%3Btls%3Bhost%3Da.test".into(),
            "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@h.test:1".into(),
            "hysteria://h.test:1?auth=a&peer=a.test&insecure=1&upmbps=10&downmbps=50&obfs=xplus&obfsParam=o&alpn=hysteria".into(),
            "hy2://p@h.test:1000-2000?sni=a.test&obfs=salamander&obfs-password=o&insecure=1".into(),
            "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:p@h.test:1?congestion_control=bbr&udp_relay_mode=quic&alpn=h3".into(),
            "anytls://p@h.test:1?sni=a.test&insecure=1&fp=chrome".into(),
            "naive+https://u:p@h.test:1".into(), "naive+quic://u:p@h.test:1".into(),
            "ssh://root:p@h.test".into(), "ssh://u:p@h.test:22?hk=ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            "socks4a://u@h.test:1".into(), "socks5://u:p@h.test:1".into(), "https://u:p@h.test:1?sni=a.test".into(), "http://h.test:1".into(),
            "vmess://b831381d-6324-4d53-ad4f-8cda48b30811@h.test:1?type=kcp&headerType=srtp&seed=s&aid=64".into(),
            format!("awg://{pin}%3D@h.test:1?publickey={pin}%3D&address=10.0.0.2/32&jc=4&jmin=40&jmax=70&s1=15&s2=90&h1=5&h2=6&h3=7&h4=8"),
            format!("jiyu://{pin}%3D@h.test?publickey={pin}%3D&address=10.0.0.2/32"),
            format!("jiyu://{pin}%3D@192.0.2.1:443?publickey={pin}%3D&address=10.0.0.2/32&way=worker&host=a.workers.dev&keepalive=25#n"),
        ];
        let clash = r#"proxies:
  - {name: a, type: ss, server: h.test, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: a.test, password: q, version: 3}}
  - {name: b, type: ss, server: h.test, port: 1, cipher: aes-128-gcm, password: p, plugin: obfs, plugin-opts: {mode: http, host: a.test}, udp-over-tcp: true}
  - {name: c, type: hysteria, server: h.test, ports: 1000-2000, auth-str: a, up: 30 Mbps, down: 100 Mbps, obfs: o, sni: a.test, hop-interval: 10}
  - {name: d, type: hysteria2, server: h.test, port: 1, ports: "1000-2000,3000", password: p, obfs: salamander, obfs-password: o, up: 30, down: 100}
  - {name: e, type: tuic, server: h.test, port: 1, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, password: p, disable-sni: true, congestion-controller: cubic, udp-relay-mode: native}
  - {name: f, type: anytls, server: h.test, port: 1, password: p, sni: a.test, skip-cert-verify: true, idle-session-timeout: 30}
  - {name: g, type: ssh, server: h.test, port: 22, username: u, password: p, host-key: [ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]}
  - {name: h, type: snell, server: h.test, port: 1, psk: p}
  - {name: i, type: socks5, server: h.test, port: 1, username: u, password: p, tls: true}
"#;
        let mut read: Vec<Value> = links.iter().flat_map(|link| parse(link).map(|p| [p["outbounds"].clone(), p["endpoints"].clone()]).unwrap_or_else(|e| panic!("{link}: {e}"))).collect();
        read.push(parse(clash).unwrap()["outbounds"].clone());
        let all: Vec<_> = read.iter().filter_map(Value::as_array).flatten().collect();
        assert_eq!(all.len(), links.len() + 8);
        for one in all {
            let list = if one["type"] == "wireguard" { "endpoints" } else { "outbounds" };
            crate::chain::supported(&json!({list: [one]}).to_string(), &Value::Null).unwrap_or_else(|e| panic!("{one}: {e}"));
        }
    }
}
