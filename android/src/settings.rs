use crate::activity::AppWindow;
use jiyu_net::fetch::ROUTES;
use jiyu_net::ech::WITH;
use jiyu_net::fragment::METHODS;
use jiyu_net::psiphon::{PROTOCOLS, REGIONS, called};
use serde_json::{Value, json};
use slint::{ModelRc, SharedString, VecModel};
use std::path::Path;

const NETWORKS: &[&str] = &["public", "bridge", "falcon"];
const ARGO_REGIONS: &[&str] = &["ir", "other"];
const PROTON_FETCH: &[&str] = &["auto", "direct", "proxy", "fragment", "warp", "tor", "dnstt", "mhr"];
const ENDPOINTS: &[&str] = &["profile", "scan", "custom"];
const HTTP: &[&str] = &["auto", "h3", "h2"];
const TEST_URLS: &[&str] = &[
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "https://redirector.googlevideo.com/generate_204",
    "http://cp.cloudflare.com",
    "http://kernel.org",
    "http://detectportal.firefox.com",
    "http://captive.apple.com/hotspot-detect.html",
    "https://1.1.1.1",
    "http://1.1.1.1",
    "Custom",
];

pub(crate) fn test_url(settings: &Value) -> Result<&str, String> {
    let url = settings["connection-test-url"].as_str().unwrap_or("https://1.1.1.1").trim();
    jiyu_net::https::web_target(url)?;
    Ok(url)
}

pub(crate) fn labels<'a>(items: impl IntoIterator<Item = &'a str>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(items.into_iter().map(SharedString::from).collect::<Vec<_>>()))
}

pub(crate) fn load(data: &Path) -> Value {
    std::fs::read(data.join("builtins.json")).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// `builtin::renew`, and keeps it.
pub(crate) fn renew(data: &Path, value: &mut Value) -> bool {
    if !crate::builtin::renew(value) {
        return false;
    }
    let _ = std::fs::write(data.join("builtins.tmp"), value.to_string()).and_then(|()| std::fs::rename(data.join("builtins.tmp"), data.join("builtins.json")));
    true
}

pub(crate) fn save(data: &Path, ui: &AppWindow) -> std::io::Result<()> {
    let tmp = data.join("builtins.tmp");
    let mut value = snapshot(ui);
    let saved = load(data);
    let mtu = ui.get_inbound_mtu();
    if !mtu.trim().is_empty() && !(1000..=1500).contains(&num(mtu)) {
        value["wireguard-mtu"] = saved["wireguard-mtu"].clone();
    }
    for field in ["extra-security", "unblocker"] {
        if value[field]["mode"].is_null() {
            value[field]["mode"] = saved[field]["mode"].clone();
        }
    }
    if let Some(legacy) = saved.get("android-direct-rules") {
        value["android-direct-rules"] = legacy.clone();
    }
    std::fs::write(&tmp, value.to_string())?;
    std::fs::rename(tmp, data.join("builtins.json"))
}

fn text(value: &Value) -> SharedString { value.as_str().unwrap_or_default().into() }
fn number(value: &Value) -> SharedString {
    value.as_u64().filter(|&v| v > 0).map_or_else(SharedString::default, |v| v.to_string().into())
}
fn flag(value: &Value) -> bool { value.as_bool().unwrap_or_default() }
fn num(value: SharedString) -> u32 { value.trim().parse().unwrap_or_default() }
fn list(value: &str) -> Vec<&str> {
    value.split([',', '\n']).map(str::trim).filter(|s| !s.is_empty()).collect()
}
fn joined(value: &Value, sep: &str) -> SharedString {
    value.as_array().into_iter().flatten().filter_map(|v| {
        v.as_str().map(str::to_owned).or_else(|| v.as_u64().map(|n| n.to_string()))
    }).collect::<Vec<_>>().join(sep).into()
}
fn position(items: &[&str], saved: &Value, fallback: i32) -> i32 {
    items.iter().position(|&v| Some(v) == saved.as_str()).map_or(fallback, |i| i as i32)
}
fn selected<'a>(items: &[&'a str], index: i32) -> &'a str {
    items.get(index as usize).copied().unwrap_or(items[0])
}

/// A fetch route as its box has it, and back.
pub(crate) fn route_key(index: i32) -> &'static str {
    ROUTES.get(index as usize).map_or("", |r| r.0)
}
pub(crate) fn route_index(key: &str) -> i32 {
    ROUTES.iter().position(|r| r.0 == key).unwrap_or(0) as i32
}
/// Why nothing can be fetched over this route now.
pub(crate) fn fetch_refused(ui: &AppWindow, route: &str) -> Option<&'static str> {
    match ui.get_state().as_str() {
        "off" => None,
        // a tunnel of its own may be of the same account, or key, as the connection's
        "on" if matches!(route, "warp" | "tor" | "dnstt") => Some("Disconnect first, or pick the route Proxy."),
        "on" => None,
        _ => Some("Wait for the connection."),
    }
}
/// The route's mode: WARP's is its tunnel's.
pub(crate) fn fetch_mode(settings: &Value, route: &str) -> String {
    if route == "warp" { settings["warp-mode"].as_str().unwrap_or(route) } else { route }.into()
}

use jiyu_net::chain::{CHAIN_STATUSES, chain_modes};

pub(crate) fn show_chain(ui: &AppWindow, saved: &Value) {
    ui.set_chain_status_labels(labels(CHAIN_STATUSES.iter().map(|x| x.1)));
    let status = ui.get_chain_status() as usize;
    let key = CHAIN_STATUSES.get(status).unwrap_or(&CHAIN_STATUSES[0]).0;
    let modes = chain_modes(key);
    let mode = if saved["chain-status"] != key {
        let field = if status == 1 { "extra-security" } else { "unblocker" };
        modes.iter().position(|m| saved[field]["mode"] == m.0).unwrap_or(0)
    } else { ui.get_chain_mode().max(0) as usize };
    ui.set_chain_mode_labels(labels(modes.iter().map(|x| x.1)));
    ui.set_chain_mode(mode as i32);
    let (id, name) = modes.get(mode).copied().unwrap_or(("", ""));
    ui.set_chain_edit_section(match id {
        "warp" => 10, "psiphon" => 11, "tor" => 15, "proton" => 12, "argo" => 9, "mhr" => 5, "fragment" => 7, _ => -1,
    });
    let name = if id == "profile" { "The last config selected under Mine" } else { name };
    ui.set_chain_note(match status {
        1 => format!("{name} runs after the selected profile and provides the exit IP."),
        2 => format!("{name} runs first to reach the selected profile."),
        _ => String::new(),
    }.into());
}

const INBOUND_MODES: &[&str] = &["proxy", "vpn"];

pub(crate) fn show(ui: &AppWindow, value: &Value) {
    crate::look::show(ui, value["theme"].as_str().unwrap_or_default(), value["colour"].as_str().unwrap_or_default());
    ui.set_inbound_mtu(number(&value["wireguard-mtu"]));
    ui.set_inbound_modes(labels(["Proxy only", "VPN"]));
    ui.set_inbound_mode_index(position(INBOUND_MODES, &value["inbound-mode"], 1));
    ui.set_inbound_mixed_port(value["mixed-port"].as_u64().unwrap_or(12334).to_string().into());
    ui.set_inbound_mixed_on(value["enable-mixed-port"].as_bool().unwrap_or(true));
    ui.set_inbound_local_in_vpn(flag(&value["local-proxy-in-vpn"]));
    ui.set_inbound_bbr(value["bbr"] != false);
    ui.set_inbound_fewer_acks(value["fewer-acks"] != false);
    ui.set_inbound_smooth_upload(value["smooth-upload"] != false);
    ui.set_inbound_bbr_kernel(jiyu_net::congestion::kernel_has_bbr());
    let pair = |row: &Value| Some((row[0].as_str()?.to_string(), row[1].as_str()?.to_string()));
    crate::hosts::show(ui, value["hosts"].as_array().into_iter().flatten().filter_map(pair).collect());
    ui.set_inbound_local_auth(flag(&value["local-proxy-auth"]));
    ui.set_inbound_secret(value["lan-sharing-password"].as_str().map_or_else(new_proxy_secret, str::to_owned).into());
    ui.set_inbound_lan(flag(&value["allow-connection-from-lan"]));
    ui.set_inbound_lan_port(value["lan-sharing-port"].as_u64().unwrap_or(12338).to_string().into());
    ui.set_fake_dns(flag(&value["enable-fake-dns"]));
    ui.set_remote_only(value["remote-dns-only"] != false);
    ui.set_connect_on_start(flag(&value["connect-on-start"]));
    ui.set_rule_update(value["rule-update"] != false);
    ui.set_chain_cut(value["chain-cut"] != false);
    ui.set_chain_status(CHAIN_STATUSES.iter().position(|p| value["chain-status"] == p.0).unwrap_or(0) as i32);
    let modes = chain_modes(value["chain-status"].as_str().unwrap_or("off"));
    let field = if ui.get_chain_status() == 1 { "extra-security" } else { "unblocker" };
    ui.set_chain_mode(modes.iter().position(|m| value[field]["mode"] == m.0).unwrap_or(0) as i32);
    show_chain(ui, value);
    ui.set_url_presets(labels(TEST_URLS.iter().copied()));
    let url = value["connection-test-url"].as_str().unwrap_or("https://1.1.1.1");
    let custom = TEST_URLS.len() - 1;
    ui.set_url_test_index(TEST_URLS[..custom].iter().position(|&test| test == url).unwrap_or(custom) as i32);
    ui.set_url_test(url.into());
    if let Some(dns) = value["remote-dns-address"].as_str() { ui.set_android_dns(dns.into()); }
    ui.set_android_domestic_dns(value["direct-dns-address"].as_str().unwrap_or(crate::routing::DEFAULT).into());
    let noise = &value["wireguard-noise"];
    let levels = &jiyu_net::noise::LEVELS;
    ui.set_noise_levels(labels(levels.iter().copied()));
    // of a new install: stun
    ui.set_noise_index(position(levels, &noise["level"], levels.iter().position(|l| *l == "stun").unwrap_or(0) as i32));
    ui.set_noise_count(noise["count"].as_str().unwrap_or("4").into());
    ui.set_noise_size(noise["size"].as_str().unwrap_or("48-190").into());
    ui.set_noise_delay(noise["delay"].as_str().unwrap_or("4").into());
    ui.set_proton_protocol(value["proton-ui"]["protocol"].as_i64().unwrap_or_default().clamp(0, 3) as i32);
    ui.set_proton_port(value["proton-ui"]["port-index"].as_i64().unwrap_or_default().clamp(0, 64) as i32);
    ui.set_proton_server_name(text(&value["proton-ui"]["sni"]));
    ui.set_proton_route(position(PROTON_FETCH, &value["proton-fetch"]["mode"], 0));
    ui.set_android_argo_route_labels(labels(ROUTES.map(|r| r.1)));
    ui.set_route_labels(labels(ROUTES.map(|r| r.1)));
    ui.set_android_proton_route_labels(labels(std::iter::once("Auto").chain(ROUTES.map(|r| r.1))));
    ui.set_region_labels(labels(["Iran", "Elsewhere"]));
    ui.set_tricks_presets(labels(["Strong", "Max", "Light 2-4"]));
    ui.set_psiphon_region_labels(labels(REGIONS.iter().map(|&(_, name)| name)));
    let protocols: Vec<_> = std::iter::once("Auto").chain(PROTOCOLS).map(called).collect();
    ui.set_psiphon_protocol_labels(labels(protocols.iter().map(String::as_str)));
    let warp = &value["unblocker"]["warp"];
    let scan = &warp["scanner"];
    let masque = &warp["masque"];
    ui.set_warp_tunnel(i32::from(value["warp-mode"] == "warp_masque"));
    ui.set_warp_endpoint(position(ENDPOINTS, &warp["endpoint"], 1));
    ui.set_masque_http(position(HTTP, &masque["vhttp"], 0));
    ui.set_warp_scan_ports(joined(&scan["ports"], ", "));
    ui.set_warp_scan_cidrs(joined(&scan["cidrs"], ", "));
    ui.set_warp_license(text(&warp["license-key"]));
    ui.set_warp_ip(text(&warp["clean-ip"]));
    ui.set_warp_port(number(&warp["clean-port"]));
    ui.set_warp_mtu(number(&warp["mtu"]));
    ui.set_warp_scan_rtt(number(&scan["max-rtt"]));
    ui.set_warp_scan_timeout(number(&scan["timeout"]));
    ui.set_warp_scan_count(number(&scan["count"]));
    ui.set_warp_scan_concurrency(number(&scan["concurrency"]));
    ui.set_masque_sni(text(&masque["server-name"]));
    ui.set_masque_ech_config(text(&masque["ech-config"]));
    ui.set_masque_ech_query(text(&masque["ech-query-server-name"]));
    ui.set_masque_keepalive(number(&masque["udp-keepalive"]));
    ui.set_masque_packet_size(number(&masque["udp-initial-packet-size"]));
    ui.set_masque_reconnect(number(&masque["reconnect-delay"]));
    ui.set_masque_ech(flag(&masque["ech-enabled"]));
    ui.set_masque_ipv6(flag(&masque["use-ipv6"]));
    ui.set_masque_insecure(flag(&masque["tls-insecure"]));
    let argo = &value["argo"];
    ui.set_argo_network(position(NETWORKS, &argo["network"], 0));
    ui.set_argo_protocol(i32::from(argo["protocol"] == "B"));
    ui.set_argo_bridge(text(&argo["bridge"]));
    ui.set_argo_domain(text(&argo["domain"]));
    ui.set_argo_ip(text(if argo["ip"].is_null() { &argo["falcon-ip"] } else { &argo["ip"] }));
    ui.set_argo_picked(text(&argo["server"]));
    ui.set_argo_route(route_index(argo["route"].as_str().unwrap_or_default()));
    ui.set_argo_region(position(ARGO_REGIONS, &value["region"], 0));

    let dnstt = &value["dnstt"];
    ui.set_dnstt_mode(dnstt["mode"].as_i64().unwrap_or_default().clamp(0, 3) as i32);
    ui.set_dnstt_count(text(&dnstt["count"]));
    ui.set_dnstt_most(text(&dnstt["most"]));
    ui.set_dnstt_domain(text(&dnstt["domain"]));
    crate::resolvers::tick(ui, dnstt["records"].as_str().unwrap_or_default());

    let spoof = &value["spoof"];
    ui.set_spoof_on(flag(&spoof["enabled"]));
    ui.set_spoof_mode(1);
    ui.set_spoof_domain(text(&spoof["domain"]));
    ui.set_spoof_content(i32::from(flag(&spoof["http"])));
    ui.set_spoof_ttl(text(&spoof["ttl"]));
    ui.set_spoof_less(i32::from(spoof["less"] != 1));

    let mhr = &value["mhr"];
    ui.set_mhr_ids(joined(&mhr["deployment-ids"], "\n"));
    ui.set_mhr_key(text(&mhr["auth-key"]));
    ui.set_mhr_worker(text(&mhr["worker-url"]));
    ui.set_mhr_front(text(&mhr["front-address"]));
    ui.set_mhr_server(text(&mhr["server"]));
    ui.set_mhr_names(joined(&mhr["server-names"], "\n"));
    crate::utls::show_page(ui, value["tls-fingerprint"].as_str().unwrap_or_default(), value["user-agent"].as_str().unwrap_or_default());
    let tricks = &value["tls-tricks"];
    ui.set_trick_hello(flag(&tricks["enable-fragment"]));
    ui.set_trick_ech(flag(&tricks["enable-ech"]));
    ui.set_trick_ech_labels(labels(WITH.iter().map(|w| w.1)));
    ui.set_trick_ech_with(WITH.iter().position(|w| tricks["ech-with"] == w.0).unwrap_or(0) as i32);
    ui.set_trick_segments(flag(&tricks["enable-segment-fragment"]));
    ui.set_trick_method_index(position(&METHODS, &tricks["fragment-method"], 0));
    ui.set_trick_size(tricks["fragment-size"].as_str().unwrap_or("1-10").into());
    ui.set_trick_sleep(tricks["fragment-sleep"].as_str().unwrap_or("0").into());
    ui.set_trick_max_split(tricks["fragment-max-split"].as_str().unwrap_or("").into());
    ui.set_trick_segment_packets(tricks["segment-packets"].as_str().unwrap_or("1-3").into());
    ui.set_trick_segment_size(tricks["segment-size"].as_str().unwrap_or("10-100").into());
    ui.set_trick_segment_sleep(tricks["segment-sleep"].as_str().unwrap_or("0").into());
    ui.set_trick_segment_max_split(tricks["segment-max-split"].as_str().unwrap_or("").into());
    let (p, was) = (&value["unblocker"]["psiphon"], &value["psiphon"]);
    // as 9.9.37 kept it, and those before
    let was = was.is_object().then(|| json!({
        "region": was["egress_region"], "protocol": was["limit_tunnel_protocols"][0], "server": was["target_server"], "route": was["route"],
        "edges": joined(&was["scanner"]["cidrs"], "\n").as_str(), "server-names": joined(&was["scanner"]["server_names"], ", ").as_str(),
    }));
    let p = was.as_ref().unwrap_or(p);
    ui.set_psiphon_region(REGIONS.iter().position(|r| Some(r.0) == p["region"].as_str()).unwrap_or_default() as i32);
    ui.set_psiphon_protocol(PROTOCOLS.iter().position(|&x| Some(x) == p["protocol"].as_str()).map_or(0, |i| i as i32 + 1));
    crate::edges::show_choices(ui, p["protocol"].as_str().unwrap_or_default(), p["port"].as_u64().unwrap_or_default() as u16);
    ui.set_psiphon_route(route_index(p["route"].as_str().unwrap_or_default()));
    ui.set_psiphon_pinned(text(&p["server"]));
    crate::edges::show_cdn(ui, p["cdn"].as_str().unwrap_or_default());
    ui.set_psiphon_edges(text(&p["edges"]));
    ui.set_psiphon_names(text(&p["server-names"]));
}

pub(crate) fn snapshot(ui: &AppWindow) -> Value {
    let masque = ui.get_warp_tunnel() == 1;
    let warp_mode = if masque { "warp_masque" } else { "warp" };
    let route = route_key(ui.get_argo_route());
    let route_mode = if route == "warp" { warp_mode } else { route };
    let psiphon_route = route_key(ui.get_psiphon_route());
    let psiphon_mode = if psiphon_route == "warp" { warp_mode } else { psiphon_route };
    let psiphon_protocol = (ui.get_psiphon_protocol() > 0).then(||
        PROTOCOLS.get((ui.get_psiphon_protocol() - 1) as usize).copied()
    ).flatten();
    let psiphon = json!({
        "region": REGIONS.get(ui.get_psiphon_region() as usize).map_or("AUTO", |r| r.0),
        "protocol": psiphon_protocol.unwrap_or_default(),
        "port": crate::edges::port(ui, psiphon_protocol.unwrap_or_default()),
        "server": ui.get_psiphon_pinned().as_str(),
        "cdn": crate::edges::cdn(ui),
        "edges": ui.get_psiphon_edges().trim(),
        "server-names": ui.get_psiphon_names().trim(),
        "route": psiphon_route,
        "fetch": { "mode": psiphon_mode },
    });
    let warp = json!({
        "endpoint": selected(ENDPOINTS, ui.get_warp_endpoint()),
        "license-key": ui.get_warp_license().trim(),
        "clean-ip": ui.get_warp_ip().trim(),
        "clean-port": num(ui.get_warp_port()),
        "mtu": num(ui.get_warp_mtu()),
        "scanner": {
            "ports": list(&ui.get_warp_scan_ports()).into_iter().filter_map(|s| s.parse::<u16>().ok()).filter(|&p| p > 0).collect::<Vec<_>>(),
            "cidrs": list(&ui.get_warp_scan_cidrs()),
            "max-rtt": num(ui.get_warp_scan_rtt()),
            "timeout": num(ui.get_warp_scan_timeout()),
            "count": num(ui.get_warp_scan_count()),
            "concurrency": num(ui.get_warp_scan_concurrency()),
        },
        "masque": {
            "vhttp": selected(HTTP, ui.get_masque_http()),
            "server-name": ui.get_masque_sni().trim(),
            "ech-config": ui.get_masque_ech_config().trim(),
            "ech-query-server-name": ui.get_masque_ech_query().trim(),
            "udp-keepalive": num(ui.get_masque_keepalive()),
            "udp-initial-packet-size": num(ui.get_masque_packet_size()),
            "reconnect-delay": num(ui.get_masque_reconnect()),
            "ech-enabled": ui.get_masque_ech(),
            "use-ipv6": ui.get_masque_ipv6(),
            "tls-insecure": ui.get_masque_insecure(),
        },
    });
    let status = CHAIN_STATUSES.get(ui.get_chain_status() as usize).unwrap_or(&CHAIN_STATUSES[0]).0;
    let mode = chain_modes(status).get(ui.get_chain_mode() as usize).map(|p| p.0);
    let mut settings = json!({
        "wireguard-mtu": num(ui.get_inbound_mtu()),
        "inbound-mode": selected(INBOUND_MODES, ui.get_inbound_mode_index()),
        "mixed-port": num(ui.get_inbound_mixed_port()),
        "enable-mixed-port": ui.get_inbound_mixed_on(),
        "local-proxy-in-vpn": ui.get_inbound_local_in_vpn(),
        "bbr": ui.get_inbound_bbr(),
        "hosts": crate::hosts::read(ui),
        "local-proxy-auth": ui.get_inbound_local_auth(),
        "lan-sharing-password": ui.get_inbound_secret().as_str(),
        "allow-connection-from-lan": ui.get_inbound_lan(),
        "lan-sharing-port": num(ui.get_inbound_lan_port()),
        "enable-fake-dns": ui.get_fake_dns(),
        "chain-status": status,
        "extra-security": {"mode": mode.filter(|_| status == "extra_security")},
        "tls-fingerprint": ui.get_utls_value().as_str(),
        "connection-test-url": if (0..TEST_URLS.len() as i32 - 1).contains(&ui.get_url_test_index()) {
            TEST_URLS[ui.get_url_test_index() as usize].to_owned()
        } else { ui.get_url_test().trim().to_owned() },
        "remote-dns-address": ui.get_android_dns().trim(),
        "direct-dns-address": ui.get_android_domestic_dns().trim(),
        "wireguard-noise": {
            "level": selected(&jiyu_net::noise::LEVELS, ui.get_noise_index()),
            "count": ui.get_noise_count().trim(),
            "size": ui.get_noise_size().trim(),
            "delay": ui.get_noise_delay().trim(),
        },
        "proton-ui": {
            "protocol": ui.get_proton_protocol(),
            "port-index": ui.get_proton_port(),
            "sni": ui.get_proton_server_name().trim(),
        },
        "proton-fetch": { "mode": selected(PROTON_FETCH, ui.get_proton_route()) },
        "warp-mode": warp_mode,
        "unblocker": { "warp": warp, "psiphon": psiphon, "tor": crate::tor::read(ui), "mode":mode.filter(|_| status == "unblocker") },
        "region": selected(ARGO_REGIONS, ui.get_argo_region()),
        "argo": {
            "network": selected(NETWORKS, ui.get_argo_network()),
            "protocol": if ui.get_argo_protocol() == 1 { "B" } else { "A" },
            "bridge": ui.get_argo_bridge().trim(),
            "domain": ui.get_argo_domain().trim(),
            "ip": ui.get_argo_ip().trim(),
            "server": ui.get_argo_picked().as_str(),
            "route": route,
            "fetch": { "mode": route_mode },
        },
        "dnstt": {
            "mode": ui.get_dnstt_mode(),
            "count": ui.get_dnstt_count().trim(),
            "most": ui.get_dnstt_most().trim(),
            "domain": ui.get_dnstt_domain().trim(),
            "records": crate::resolvers::ticked(ui),
        },
        // the other modes send packets of their own, which takes root
        "spoof": {
            "enabled": ui.get_spoof_on(),
            "mode": "ttl",
            "domain": ui.get_spoof_domain().trim(),
            "http": ui.get_spoof_content() == 1,
            "ttl": ui.get_spoof_ttl().trim(),
            "less": ui.get_spoof_less() + 1,
        },
        "mhr": {
            "deployment-ids": list(&ui.get_mhr_ids()),
            "auth-key": ui.get_mhr_key().trim(),
            "worker-url": ui.get_mhr_worker().trim(),
            "front-address": ui.get_mhr_front().trim(),
            "server": ui.get_mhr_server().trim(),
            "server-names": list(&ui.get_mhr_names()),
        },
        "tls-tricks": {
            "enable-fragment": ui.get_trick_hello(),
            "enable-ech": ui.get_trick_ech(),
            "ech-with": WITH.get(ui.get_trick_ech_with() as usize).map_or("", |w| w.0),
            "fragment-method": selected(&METHODS, ui.get_trick_method_index()),
            "enable-segment-fragment": ui.get_trick_segments(),
            "fragment-size": ui.get_trick_size().trim(),
            "fragment-sleep": ui.get_trick_sleep().trim(),
            "fragment-max-split": ui.get_trick_max_split().trim(),
            "segment-packets": ui.get_trick_segment_packets().trim(),
            "segment-size": ui.get_trick_segment_size().trim(),
            "segment-sleep": ui.get_trick_segment_sleep().trim(),
            "segment-max-split": ui.get_trick_segment_max_split().trim(),
        },
    });
    // apart: one more key overflows json!'s recursion
    let (theme, colour) = crate::look::read(ui);
    (settings["theme"], settings["colour"]) = (theme.into(), colour.into());
    settings["user-agent"] = crate::utls::agent(ui).into();
    settings["fewer-acks"] = ui.get_inbound_fewer_acks().into();
    settings["smooth-upload"] = ui.get_inbound_smooth_upload().into();
    settings["remote-dns-only"] = ui.get_remote_only().into();
    settings["connect-on-start"] = ui.get_connect_on_start().into();
    settings["rule-update"] = ui.get_rule_update().into();
    settings["chain-cut"] = ui.get_chain_cut().into();
    settings["defaults"] = crate::builtin::DEFAULTS.into();
    settings
}

pub(crate) fn valid_range(value: &str, kind: &str) -> bool {
    let value = value.trim();
    if value.is_empty() { return kind == "split"; }
    let (a, b) = value.split_once('-').unwrap_or((value, value));
    let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) else { return false };
    a <= b && (a > 0 || !matches!(kind, "split" | "packets"))
}

pub(crate) fn preset(ui: &AppWindow, index: i32) {
    let (size, segments) = match index {
        0 => ("1-3", Some(["1-1", "1-5", "10-20", "8"])),
        1 => ("1-2", Some(["1-1", "1-3", "20-40", "16"])),
        _ => ("2-4", None),
    };
    ui.set_trick_hello(true);
    ui.set_trick_method_index(0);
    ui.set_trick_size(size.into());
    ui.set_trick_sleep("0".into());
    ui.set_trick_max_split("".into());
    ui.set_trick_segments(segments.is_some());
    if let Some([packets, size, sleep, split]) = segments {
        ui.set_trick_segment_packets(packets.into());
        ui.set_trick_segment_size(size.into());
        ui.set_trick_segment_sleep(sleep.into());
        ui.set_trick_segment_max_split(split.into());
    }
}

pub(crate) fn new_proxy_secret() -> String {
    let mut random = [0; 8];
    if getrandom::fill(&mut random).is_err() { return String::new(); }
    const CHARS: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    random.into_iter().map(|n| char::from(CHARS[usize::from(n) % CHARS.len()])).collect()
}
