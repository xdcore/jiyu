//! OpenVPN 3 runs in process. Jiyu owns the sockets, DNS, and cleartext IP packets.

use crate::{chain::Hop, dns, noise::Noise, stack::PACKET_QUEUE, warp_link::Packets};
use openvpn_connect::{
    Config, Credentials, EventHandler, ExternalTransport, ExternalTransportConfig,
    ExternalTransportEndpoint, ExternalTransportIo, ExternalTun, ExternalTunConfig,
    ExternalTunInfo, ExternalTunIo, ExternalTunStartConfig, tokio::Client,
};
use serde_json::Value;
use std::{
    fmt::Write,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    sync::{mpsc, watch},
    task::JoinHandle,
};

/// Why a profile's OpenVPN endpoint cannot be opened, if it cannot.
pub fn check(entry: &Value) -> Result<(), String> {
    if entry["type"] == "openvpn-client" { Ok(()) } else { Err("OpenVPN 3 supports client profiles only.".into()) }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn option(profile: &mut String, name: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("Invalid OpenVPN {name}."));
    }
    writeln!(profile, "{name} \"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")).unwrap();
    Ok(())
}

fn inline(profile: &mut String, name: &str, value: &Value) -> Result<bool, String> {
    let body = match value {
        Value::Null => return Ok(false),
        Value::String(s) => s.clone(),
        Value::Array(lines) => lines.iter().map(|line| line.as_str().ok_or("Invalid OpenVPN inline block."))
            .collect::<Result<Vec<_>, _>>()?.join("\n"),
        _ => return Err("Invalid OpenVPN inline block.".into()),
    };
    if body.is_empty() || body.contains(['\0', '<', '>']) {
        return Err(format!("Invalid OpenVPN inline {name}."));
    }
    writeln!(profile, "<{name}>\n{body}\n</{name}>").unwrap();
    Ok(true)
}

// Reject unsupported settings explicitly so imported JSON cannot weaken verification or load files.
fn supported(value: &Value, keys: &[&str]) -> Result<(), String> {
    if let Some(object) = value.as_object() {
        for (key, value) in object {
            if !keys.contains(&key.as_str()) && !value.is_null() && value != false
                && value.as_i64() != Some(0) && value.as_str() != Some("")
                && !value.as_array().is_some_and(Vec::is_empty)
            {
                return Err(format!("Unsupported OpenVPN option: {key}."));
            }
        }
    }
    Ok(())
}

fn profile(vpn: &Value) -> Result<(Config, Option<Credentials>), String> {
    if !matches!(text(vpn, "mode"), "" | "tls") {
        return Err("OpenVPN 3 requires a TLS client profile.".into());
    }
    supported(vpn, &[
        "type", "tag", "mode", "server", "server_port", "network", "servers", "remote_random",
        "username", "password", "tls", "cipher", "data_ciphers", "data_ciphers_fallback", "auth",
        "auth_retry", "topology", "mtu", "mss_fix", "mss_fix_disabled", "block_ipv6",
        "ping_interval", "ping_restart", "renegotiate_interval", "renegotiate_disabled", "handshake_window",
        "explicit_exit_notify", "route_no_pull", "redirect_gateway", "redirect_gateway_flags",
        "compression", "compression_lzo", "allow_compression",
    ])?;
    let tls = &vpn["tls"];
    supported(tls, &[
        "certificate", "client_certificate", "client_key", "control_wrap", "remote_certificate_tls",
        "server_name", "server_name_type", "version_min", "version_max", "certificate_profile",
        "ns_certificate_type", "peer_fingerprint", "remote_certificate_ku", "remote_certificate_eku",
        "cipher", "groups",
    ])?;

    let mut output = String::from("client\ndev tun\n");
    if vpn["remote_random"] == true {
        output.push_str("remote-random\n");
    }
    let remotes = vpn["servers"].as_array().map(Vec::as_slice).filter(|s| !s.is_empty())
        .unwrap_or(std::slice::from_ref(vpn));
    for remote in remotes {
        let host = text(remote, "server");
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:_".contains(&b)) {
            return Err("Invalid OpenVPN remote hostname.".into());
        }
        let port = if remote["server_port"].is_null() { 1194 } else {
            remote["server_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0)
                .ok_or("Invalid OpenVPN remote port.")?
        };
        let network = match text(remote, "network") {
            "" | "udp" => "udp",
            n @ ("udp4" | "udp6") => n,
            "tcp" | "tcp-client" => "tcp-client",
            "tcp4" | "tcp4-client" => "tcp4-client",
            "tcp6" | "tcp6-client" => "tcp6-client",
            _ => return Err("OpenVPN remote must use TCP or UDP.".into()),
        };
        writeln!(output, "remote {host} {port} {network}").unwrap();
    }

    let mut fingerprints = Vec::new();
    match &tls["peer_fingerprint"] {
        Value::Null => (),
        Value::String(s) => fingerprints.push(s.as_str()),
        Value::Array(values) => for value in values {
            fingerprints.push(value.as_str().ok_or("Invalid OpenVPN peer fingerprint.")?);
        },
        _ => return Err("Invalid OpenVPN peer fingerprint.".into()),
    }
    let ca = inline(&mut output, "ca", &tls["certificate"])?;
    if !ca && fingerprints.is_empty() {
        return Err("OpenVPN requires an inline CA or a peer fingerprint.".into());
    }
    for fingerprint in fingerprints {
        option(&mut output, "peer-fingerprint", fingerprint)?;
    }
    let cert = inline(&mut output, "cert", &tls["client_certificate"])?;
    let key = inline(&mut output, "key", &tls["client_key"])?;
    if cert != key {
        return Err("OpenVPN client certificate and key must be provided together.".into());
    }
    let wrap = &tls["control_wrap"];
    supported(wrap, &["type", "key", "direction"])?;
    match text(wrap, "type") {
        "" if wrap.is_null() => (),
        kind @ ("tls_auth" | "tls_crypt" | "tls_crypt_v2") => {
            if !inline(&mut output, &kind.replace('_', "-"), &wrap["key"])? {
                return Err("OpenVPN control channel key is missing.".into());
            }
            match text(wrap, "direction") {
                "" => (),
                "server" | "0" if kind == "tls_auth" => output.push_str("key-direction 0\n"),
                "client" | "1" if kind == "tls_auth" => output.push_str("key-direction 1\n"),
                _ => return Err("Invalid OpenVPN key direction.".into()),
            }
        }
        _ => return Err("Unsupported OpenVPN control channel key.".into()),
    }
    match text(tls, "remote_certificate_tls") {
        "" | "server" => output.push_str("remote-cert-tls server\n"),
        _ => return Err("OpenVPN client profiles must verify a server certificate.".into()),
    }
    if let Some(name) = tls["server_name"].as_str() {
        let kind = text(tls, "server_name_type");
        let kind = if kind.is_empty() { "subject" } else { kind };
        if !matches!(kind, "subject" | "name" | "name-prefix") {
            return Err("Invalid OpenVPN certificate name type.".into());
        }
        option(&mut output, "verify-x509-name", name)?;
        output.pop();
        writeln!(output, " {kind}").unwrap();
    }
    for (key, directive) in [
        ("version_min", "tls-version-min"), ("version_max", "tls-version-max"),
        ("certificate_profile", "tls-cert-profile"), ("ns_certificate_type", "ns-cert-type"),
        ("remote_certificate_eku", "remote-cert-eku"), ("cipher", "tls-cipher"), ("groups", "tls-groups"),
    ] {
        if let Some(s) = tls[key].as_str().filter(|s| !s.is_empty()) {
            option(&mut output, directive, s)?;
        }
    }
    if let Some(usages) = tls["remote_certificate_ku"].as_array() {
        if !usages.is_empty() {
            output.push_str("remote-cert-ku");
            for usage in usages {
                let value = usage.as_str().filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or("Invalid OpenVPN certificate key usage.")?;
                write!(output, " {value}").unwrap();
            }
            output.push('\n');
        }
    }
    for (key, directive) in [
        ("cipher", "cipher"), ("data_ciphers_fallback", "data-ciphers-fallback"),
        ("auth", "auth"), ("auth_retry", "auth-retry"), ("topology", "topology"),
        ("compression", "compress"), ("compression_lzo", "comp-lzo"), ("allow_compression", "allow-compression"),
    ] {
        if let Some(s) = vpn[key].as_str().filter(|s| !s.is_empty()) {
            option(&mut output, directive, s)?;
        }
    }
    if let Some(ciphers) = vpn["data_ciphers"].as_array().filter(|v| !v.is_empty()) {
        let ciphers = ciphers.iter().map(|v| v.as_str().ok_or("Invalid OpenVPN data cipher."))
            .collect::<Result<Vec<_>, _>>()?.join(":");
        option(&mut output, "data-ciphers", &ciphers)?;
    }
    for (key, directive) in [("mtu", "tun-mtu"), ("mss_fix", "mssfix"), ("explicit_exit_notify", "explicit-exit-notify")] {
        if let Some(n) = vpn[key].as_u64().filter(|&n| n != 0) {
            writeln!(output, "{directive} {n}").unwrap();
        }
    }
    for (key, directive) in [
        ("ping_interval", "ping"), ("ping_restart", "ping-restart"),
        ("renegotiate_interval", "reneg-sec"), ("handshake_window", "hand-window"),
    ] {
        if let Some(s) = vpn[key].as_str().filter(|s| !s.is_empty()) {
            let seconds = s.strip_suffix('s').unwrap_or(s).parse::<u32>()
                .map_err(|_| format!("OpenVPN {directive} requires whole seconds."))?;
            writeln!(output, "{directive} {seconds}").unwrap();
        }
    }
    for (key, directive) in [("mss_fix_disabled", "mssfix 0"), ("renegotiate_disabled", "reneg-sec 0"), ("block_ipv6", "block-ipv6")] {
        if vpn[key] == true {
            writeln!(output, "{directive}").unwrap();
        }
    }

    let (user, pass) = (text(vpn, "username"), text(vpn, "password"));
    let credentials = if !user.is_empty() || !pass.is_empty() {
        output.push_str("auth-user-pass\n");
        Some(Credentials::new(user, pass))
    } else { None };
    let mut config = Config::new(output);
    config.dco = false;
    config.connection_timeout_seconds = 40;
    config.disable_client_cert = !cert;
    Ok((config, credentials))
}

#[derive(Clone)]
struct Interface {
    addresses: Vec<(IpAddr, u8)>,
    mtu: u16,
    io: ExternalTunIo,
}

fn addresses(options: &str) -> Result<Vec<(IpAddr, u8)>, &'static str> {
    let subnet = options.lines().any(|s| s.split_whitespace().eq(["topology", "subnet"]));
    let mut addresses = Vec::new();
    for line in options.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("ifconfig") => {
                let ip = fields.next().and_then(|s| s.parse::<Ipv4Addr>().ok()).ok_or("Invalid OpenVPN IPv4 address.")?;
                let prefix = if subnet {
                    let mask = fields.next().and_then(|s| s.parse::<Ipv4Addr>().ok()).ok_or("Invalid OpenVPN netmask.")?;
                    u32::from(mask).leading_ones() as u8
                } else { 32 };
                addresses.push((ip.into(), prefix));
            }
            Some("ifconfig-ipv6") => {
                let (ip, prefix) = fields.next().and_then(|s| s.split_once('/')).ok_or("Invalid OpenVPN IPv6 prefix.")?;
                let ip = ip.parse::<std::net::Ipv6Addr>().map_err(|_| "Invalid OpenVPN IPv6 address.")?;
                let prefix = prefix.parse::<u8>().ok().filter(|p| *p <= 128).ok_or("Invalid OpenVPN IPv6 prefix.")?;
                addresses.push((ip.into(), prefix));
            }
            _ => (),
        }
    }
    if addresses.is_empty() { return Err("OpenVPN server assigned no tunnel addresses.") }
    Ok(addresses)
}

struct Tun {
    interface: watch::Sender<Option<Interface>>,
    down: mpsc::Sender<Vec<u8>>,
    mtu: Mutex<u16>,
}

impl ExternalTun for Tun {
    fn configure(&self, config: &ExternalTunConfig) -> bool {
        *self.mtu.lock().unwrap() = u16::try_from(config.mtu).ok().filter(|&mtu| mtu >= 576).unwrap_or(1500);
        config.layer == 3
    }

    fn start(&self, config: &ExternalTunStartConfig, io: ExternalTunIo) {
        let addresses = match addresses(&config.options) {
            Ok(addresses) => addresses,
            Err(error) => { let _ = io.error(error); return }
        };
        let mut mtu = *self.mtu.lock().unwrap();
        if let Some(pushed) = config.options.lines().find_map(|s| s.strip_prefix("tun-mtu "))
            .and_then(|s| s.parse::<u16>().ok()).filter(|&size| size >= 576)
        {
            mtu = mtu.min(pushed);
        }
        self.interface.send_replace(Some(Interface { addresses, mtu, io: io.clone() }));
        let _ = io.pre_tun_config().and_then(|()| io.pre_route_config()).and_then(|()| io.connected());
    }

    fn stop(&self) {
        self.interface.send_replace(None);
    }

    fn send(&self, packet: &[u8]) -> bool {
        self.down.try_send(packet.to_vec()).is_ok()
    }

    fn info(&self) -> ExternalTunInfo {
        let active = self.interface.borrow();
        let Some(active) = active.as_ref() else { return ExternalTunInfo::default() };
        let address = |ipv6| active.addresses.iter().find(|(ip, _)| ip.is_ipv6() == ipv6)
            .map(|(ip, _)| ip.to_string()).unwrap_or_default();
        ExternalTunInfo { name: "jiyu-openvpn".into(), vpn_ipv4: address(false), vpn_ipv6: address(true),
            mtu: i32::from(active.mtu), ..Default::default() }
    }
}

#[derive(Default)]
struct TransportState {
    config: Option<ExternalTransportConfig>,
    endpoint: ExternalTransportEndpoint,
    sender: Option<mpsc::Sender<Vec<u8>>>,
    task: Option<JoinHandle<()>>,
}

struct Transport {
    runtime: Handle,
    hop: Hop,
    dns: [Arc<dns::Client>; 2],
    noise: Option<Noise>,
    state: Arc<Mutex<TransportState>>,
}

impl ExternalTransport for Transport {
    fn configure(&self, config: &ExternalTransportConfig) -> bool {
        let protocol = config.protocol.to_ascii_lowercase();
        if !(protocol.starts_with("tcp") || protocol.starts_with("udp")) {
            return false;
        }
        self.state.lock().unwrap().config = Some(config.clone());
        true
    }

    fn start(&self, io: ExternalTransportIo) {
        self.stop();
        let mut state = self.state.lock().unwrap();
        let Some(config) = state.config.clone() else { return };
        let (sender, receiver) = mpsc::channel(PACKET_QUEUE);
        state.sender = Some(sender);
        let (hop, dns, shared) = (self.hop.clone(), self.dns.clone(), self.state.clone());
        let noise = self.noise.clone();
        state.task = Some(self.runtime.spawn(async move {
            if let Err(error) = transport(config, &io, hop, dns, shared, receiver, noise).await {
                let _ = io.error(&error.to_string());
            }
        }));
    }

    fn stop(&self) {
        let mut state = self.state.lock().unwrap();
        if let Some(task) = state.task.take() {
            task.abort();
        }
        state.sender = None;
    }

    fn send(&self, packet: &[u8]) -> bool {
        self.state.lock().unwrap().sender.as_ref().is_some_and(|tx| tx.try_send(packet.to_vec()).is_ok())
    }

    fn has_send_queue(&self) -> bool { true }

    fn send_queue_empty(&self) -> bool { self.send_queue_size() == 0 }

    fn send_queue_size(&self) -> usize {
        self.state.lock().unwrap().sender.as_ref().map_or(0, |tx| tx.max_capacity() - tx.capacity())
    }

    fn endpoint(&self) -> ExternalTransportEndpoint { self.state.lock().unwrap().endpoint.clone() }
}

impl Drop for Transport {
    fn drop(&mut self) { self.stop() }
}

async fn transport(
    config: ExternalTransportConfig, api: &ExternalTransportIo, hop: Hop, dns: [Arc<dns::Client>; 2],
    state: Arc<Mutex<TransportState>>, mut outgoing: mpsc::Receiver<Vec<u8>>, noise: Option<Noise>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    api.pre_resolve()?;
    let protocol = config.protocol.to_ascii_lowercase();
    let ip = remote_ip(&config.host, &protocol, &dns).await?;
    let to = SocketAddr::new(ip, config.port.parse()?);
    state.lock().unwrap().endpoint = ExternalTransportEndpoint {
        host: config.host, port: config.port, protocol: config.protocol, ip_address: ip.to_string(),
    };

    if protocol.starts_with("tcp") {
        let mut stream = (hop.dial())(to).await?;
        stream.set_nodelay(true)?;
        let (mut reader, mut writer) = stream.split();
        api.connecting()?;
        let upload = async {
            while let Some(packet) = outgoing.recv().await {
                let length = u16::try_from(packet.len()).map_err(io::Error::other)?;
                writer.write_u16(length).await?;
                writer.write_all(&packet).await?;
                api.needs_send()?;
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        };
        let download = async {
            let mut buffer = vec![0; u16::MAX as usize];
            loop {
                let length = reader.read_u16().await? as usize;
                reader.read_exact(&mut buffer[..length]).await?;
                api.receive(&buffer[..length])?;
            }
        };
        tokio::select! { result = upload => result, result = download => result }
    } else {
        let (socket, peer) = hop.socket(to)?;
        crate::warp_link::roomy(&socket);
        socket.connect(peer).await?;
        if let Some(noise) = noise {
            for (packet, delay) in noise.build() {
                let _ = socket.send(&packet).await;
                tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
            }
        }
        api.connecting()?;
        let mut buffer = vec![0; 65536];
        loop {
            tokio::select! {
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    socket.send(&packet).await?;
                    api.needs_send()?;
                }
                n = socket.recv(&mut buffer) => api.receive(&buffer[..n?])?,
            }
        }
    }
}

async fn remote_ip(host: &str, protocol: &str, servers: &[Arc<dns::Client>]) -> Result<IpAddr, String> {
    let (only_v4, only_v6) = (protocol.contains('4'), protocol.contains('6'));
    if let Ok(ip) = host.parse::<IpAddr>() {
        if (only_v4 && ip.is_ipv6()) || (only_v6 && ip.is_ipv4()) {
            return Err("OpenVPN remote address does not match its transport family.".into());
        }
        return Ok(ip);
    }
    if !only_v6 && let Ok(found) = dns::lookup(servers, host).await {
        return Ok(found[0]);
    }
    if !only_v4 {
        for server in servers {
            if let Ok(found) = server.addresses_v6(host).await {
                return Ok(found[0]);
            }
        }
    }
    Err("No address for this OpenVPN remote.".into())
}

struct Handler {
    tun: Tun,
    transport: Transport,
}

impl EventHandler for Handler {
    fn external_tun(&self) -> Option<&dyn ExternalTun> { Some(&self.tun) }
    fn external_transport(&self) -> Option<&dyn ExternalTransport> { Some(&self.transport) }
    #[cfg(test)]
    fn log(&self, text: &str) { eprint!("{text}"); }
}

pub(crate) async fn open(vpn: &Value, hop: Hop, dns: [Arc<dns::Client>; 2], noise: Option<Noise>) -> Result<(Packets, u16), String> {
    let (config, credentials) = profile(vpn)?;
    let (interface, mut interfaces) = watch::channel(None);
    let (down, receive) = mpsc::channel(PACKET_QUEUE);
    let client = Client::new(Handler {
        tun: Tun { interface, down: down.clone(), mtu: Mutex::new(1500) },
        transport: Transport { runtime: Handle::current(), hop, dns, noise, state: Default::default() },
    }).map_err(|e| format!("OpenVPN: {e}"))?;
    let evaluated = client.evaluate(config).await.map_err(|e| format!("OpenVPN: {e}"))?;
    if let Some(credentials) = credentials {
        client.provide_credentials(credentials).await.map_err(|e| format!("OpenVPN: {e}"))?;
    } else if !evaluated.autologin {
        return Err("OpenVPN profile requires a username and password.".into());
    }

    let mut events = client.subscribe_events();
    let mut session = client.connect().await.map_err(|e| format!("OpenVPN: {e}"))?;
    let initial = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                event = events.recv() => if let Ok(event) = event {
                    if event.name == "CONNECTED" && let Some(active) = interfaces.borrow().clone() {
                        return Ok(active);
                    }
                    if event.fatal || event.name == "AUTH_FAILED" {
                        return Err(format!("OpenVPN: {}", event.name));
                    }
                },
                status = &mut session => return Err(match status {
                    Ok(s) => format!("OpenVPN stopped during connection: {}", s.status),
                    Err(e) => format!("OpenVPN: {e}"),
                }),
            }
        }
    }).await.map_err(|_| "OpenVPN connection timed out.")??;

    let (send, mut outbound) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
    let addresses = initial.addresses;
    let mtu = initial.mtu;
    let expected = addresses.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut session => break,
                _ = down.closed() => break,
                changed = interfaces.changed() => {
                    if changed.is_err() || interfaces.borrow().as_ref().is_some_and(|i| i.addresses != expected || i.mtu != mtu) {
                        break;
                    }
                }
                packet = outbound.recv() => {
                    let Some(packet) = packet else { break };
                    let io = interfaces.borrow().as_ref().map(|i| i.io.clone());
                    if let Some(io) = io { let _ = io.receive(&packet); }
                }
            }
        }
    });
    Ok((Packets { addresses, send, receive, mtu: None }, mtu))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn client_profile_uses_inline_credentials_and_checks_certificate_name() {
        let vpn = json!({
            "type": "openvpn-client", "server": "vpn.test", "server_port": 443, "network": "tcp",
            "username": "test", "password": "synthetic",
            "tls": { "certificate": ["test-ca"], "server_name": "VPN Server", "server_name_type": "name" }
        });
        let (config, credentials) = profile(&vpn).unwrap();
        assert!(config.content.contains("remote vpn.test 443 tcp-client\n"));
        assert!(config.content.contains("verify-x509-name \"VPN Server\" name\n"));
        assert!(!config.content.contains("synthetic"));
        assert_eq!(credentials.unwrap().password, "synthetic");
        let mut vpn = vpn;
        vpn["tls"]["certificate"] = json!("example\n</ca>\nup /some/script");
        assert!(profile(&vpn).is_err());
        vpn["tls"] = json!({"certificate_path": "/some/ca"});
        assert!(profile(&vpn).is_err());
    }

    #[test]
    fn parses_addresses_pushed_by_server() {
        let addrs = addresses("topology subnet\nifconfig 10.8.0.2 255.255.255.0\nifconfig-ipv6 fd01::2/64 fd01::1\n").unwrap();
        assert_eq!(addrs, vec![("10.8.0.2".parse().unwrap(), 24), ("fd01::2".parse().unwrap(), 64)]);
        assert!(addresses("tun-mtu 1500").is_err());
    }

    #[tokio::test]
    #[ignore = "requires a local OpenVPN server with a TCP and UDP echo peer inside its tunnel"]
    async fn openvpn_interop() {
        let path = std::env::var("JIYU_OPENVPN_PROFILE").unwrap();
        let content = std::fs::read_to_string(path).unwrap();
        let config = crate::import::parse(&content).unwrap().to_string();
        let settings = json!({"remote-dns-address": "local", "direct-dns-address": "local"});
        let plan = crate::chain::Plan::single(&settings, &config);
        let chain = crate::chain::Chain::open(&plan, dns::Ways::plain(), std::path::Path::new("/tmp"), crate::chain::quiet()).await.unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let to = "10.8.0.1:8080".parse().unwrap();
            let mut tcp = (chain.exit.dial())(to).await.unwrap();
            tcp.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            tcp.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");

            let (udp, peer) = chain.exit.socket(to).unwrap();
            udp.connect(peer).await.unwrap();
            udp.send(b"ping").await.unwrap();
            assert_eq!(udp.recv(&mut response).await.unwrap(), 4);
            assert_eq!(&response, b"pong");
        }).await.unwrap();
    }
}
