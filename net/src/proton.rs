//! Proton VPN's ways to its servers (over UDP, TCP, or TCP in Chrome's TLS: Stealth), as the core
//! builds them (config/proton.go), and the test of a server list: a WireGuard handshake on each way
//! and a DNS question to Proton's resolver through it.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    /// WireGuard over TCP, TunSafe's framing (Proton's WireGuard TCP)
    Tcp,
    /// the same over Chrome's TLS (Proton's Stealth)
    Tls,
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub host: String,
    pub port: u16,
    pub public_key: [u8; 32],
    pub transport: Transport,
    /// TLS's server name
    pub server_name: String,
}

/// Proton's UDP ports (the Windows app's, 443 left out)
const UDP_PORTS: [u16; 5] = [88, 1224, 51820, 500, 4500];

pub fn key(text: &str) -> Result<[u8; 32], String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or_else(|| "a WireGuard key that is not 32 bytes of base64".to_string())
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_of(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// The ways to the servers of the settings' Proton profile (config/proton.go ProtonEndpoints), each with
/// its server's index: server by server, each protocol in order, each port. Stealth runs in Rust with
/// the Chrome fingerprint and no ClientHello fragment; with another fingerprint or the fragment it is
/// uTLS's, the Go engine's, and Auto leaves it out.
pub fn ways(s: &Value) -> Result<Vec<(usize, Peer)>, String> {
    let p = s.get("proton").cloned().unwrap_or(Value::Null);
    let servers: Vec<&Value> = p.get("servers").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    if servers.is_empty() {
        return Err("Proton: sign in and pick a server in Settings > Proton".into());
    }
    let protocol = str_of(&p, "protocol");
    // Auto (the core's systemFingerprint) is Firefox on Linux
    let fingerprint = str_of(s, "tls-fingerprint");
    let fragment = bool_of(s.get("tls-tricks").unwrap_or(&Value::Null), "enable-fragment");
    let stealth = fingerprint == "chrome" && !fragment;
    let protocols: Vec<(&str, Transport)> = match protocol {
        "" | "auto" if stealth => vec![("wireguard-udp", Transport::Udp), ("wireguard-tcp", Transport::Tcp), ("wireguard-tls", Transport::Tls)],
        "" | "auto" => vec![("wireguard-udp", Transport::Udp), ("wireguard-tcp", Transport::Tcp)],
        "wireguard-udp" => vec![("wireguard-udp", Transport::Udp)],
        "wireguard-tcp" => vec![("wireguard-tcp", Transport::Tcp)],
        "wireguard-tls" if fragment => return Err("Stealth with the ClientHello fragment".into()),
        "wireguard-tls" if stealth => vec![("wireguard-tls", Transport::Tls)],
        "wireguard-tls" => return Err(format!("Stealth with the {} fingerprint", if fingerprint.is_empty() { "Auto (Firefox)" } else { fingerprint })),
        other => return Err(format!("Proton over {other}")),
    };
    let ports = |key: &str| -> Vec<u16> { p.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_u64().map(|x| x as u16)).collect()).unwrap_or_default() };
    let picked = |key: &str| p.get(key).and_then(Value::as_u64).unwrap_or(0) as u16;
    let mut peers = Vec::new();
    for (index, server) in servers.iter().enumerate() {
        let public = key(str_of(server, "public-key"))?;
        for (name, transport) in &protocols {
            let ip = match transport {
                Transport::Udp => str_of(server, "udp-ip"),
                Transport::Tcp | Transport::Tls => {
                    let own = str_of(server, if *transport == Transport::Tcp { "tcp-ip" } else { "tls-ip" });
                    if own.is_empty() { str_of(server, "udp-ip") } else { own }
                }
            };
            if ip.is_empty() {
                continue;
            }
            let (chosen, mut list) = match transport {
                Transport::Udp => (picked("udp-port"), [ports("udp-ports"), UDP_PORTS.to_vec()].concat()),
                Transport::Tcp => (picked("tcp-port"), [ports("tcp-ports"), vec![443]].concat()),
                Transport::Tls => (picked("tls-port"), [ports("tls-ports"), vec![443]].concat()),
            };
            let usable = |port: u16| port != 0 && port != 53 && !(*transport == Transport::Udp && port == 443);
            if usable(chosen) && protocol == *name {
                list = vec![chosen];
            }
            let mut once: Vec<u16> = Vec::new();
            for port in list {
                if usable(port) && !once.contains(&port) {
                    once.push(port);
                }
            }
            for port in once {
                let server_name = match (transport, str_of(&p, "server-name")) {
                    // Go's net.JoinHostPort of the list's own text
                    (Transport::Tls, "") => server_name(&if ip.contains(':') { format!("[{ip}]:{port}") } else { format!("{ip}:{port}") }).to_string(),
                    (Transport::Tls, name) => name.to_string(),
                    _ => String::new(),
                };
                peers.push((index, Peer { host: ip.to_string(), port, public_key: public, transport: *transport, server_name }));
            }
        }
    }
    if peers.is_empty() {
        return Err("Proton: the server has no entry for this protocol".into());
    }
    Ok(peers)
}

/// A server's test: its fastest way's time (None: none worked) and its protocols that worked, in order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tested {
    pub latency_ms: Option<u32>,
    pub protocols: Vec<&'static str>,
}

/// How long a way has to answer: the connect, the handshake (sent again each second) and the question.
const WAY_TIME: Duration = Duration::from_secs(4);
/// ways tested at once
const AT_ONCE: usize = 256;
/// Proton's resolver in the tunnel, and its address there (DefaultWireGuardConfigurationsFactory)
const RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
const TUNNEL_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);

/// Tests the servers of the settings' Proton profile (its "proton" options), every way at once: a
/// WireGuard handshake on it with the settings' noise, then a DNS question to Proton's resolver
/// through the tunnel; a server's time is its fastest answer. Probes alone misled the core's test (a
/// middlebox answers TCP connects, a network passes Proton's ping and drops WireGuard): this one asks
/// through the tunnel. Err: the settings take a test this one does not run (a chain, the TLS tricks'
/// TCP fragments, Stealth with another fingerprint), the core's; else each server's result and, when
/// none worked, the first way's failure.
pub async fn test(s: &Value) -> Result<(Vec<Tested>, String), String> {
    test_within(s, WAY_TIME).await
}

async fn test_within(s: &Value, deadline: Duration) -> Result<(Vec<Tested>, String), String> {
    if !matches!(str_of(s, "chain-status"), "" | "off") {
        return Err("a chain hop".into());
    }
    let ways = ways(s)?;
    let tricks = s.get("tls-tricks").unwrap_or(&Value::Null);
    if ways.iter().any(|w| w.1.transport != Transport::Udp) && (bool_of(tricks, "enable-segment-fragment") || bool_of(tricks, "enable-oob")) {
        return Err("the TLS tricks' TCP fragments".into());
    }
    let p = s.get("proton").unwrap_or(&Value::Null);
    let private = key(str_of(p, "private-key"))?;
    let n = s.get("wireguard-noise").unwrap_or(&Value::Null);
    let noise = Arc::new(crate::noise::level(str_of(n, "level"), str_of(n, "count"), str_of(n, "size"), str_of(n, "delay"))?);
    let servers = p.get("servers").and_then(Value::as_array).map_or(0, Vec::len);

    // a group: one server's ways over one protocol; its first answer ends the others
    let mut groups: Vec<Vec<Peer>> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    for (server, peer) in ways {
        match groups.last_mut() {
            Some(g) if owner.last() == Some(&server) && g[0].transport == peer.transport => g.push(peer),
            _ => {
                owner.push(server);
                groups.push(vec![peer]);
            }
        }
    }
    let slots = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
    let mut set = tokio::task::JoinSet::new();
    for (i, group) in groups.into_iter().enumerate() {
        let (slots, noise) = (slots.clone(), noise.clone());
        set.spawn(async move {
            let mut ways = tokio::task::JoinSet::new();
            for peer in group {
                let (slots, noise) = (slots.clone(), noise.clone());
                ways.spawn(async move {
                    let _slot = slots.acquire_owned().await;
                    let r = tokio::time::timeout(deadline, way(&peer, &private, noise.as_ref().as_ref()))
                        .await
                        .unwrap_or_else(|_| Err("no answer to WireGuard's handshake".into()));
                    (peer, r)
                });
            }
            let mut failure = None;
            while let Some(Ok((peer, r))) = ways.join_next().await {
                match r {
                    Ok(time) => return (i, peer.transport, Ok(time)),
                    Err(e) => {
                        let protocol = match peer.transport {
                            Transport::Udp => "UDP",
                            Transport::Tcp => "TCP",
                            Transport::Tls => "TLS",
                        };
                        failure.get_or_insert(format!("{protocol} {}: {e}", SocketAddr::new(peer.host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), peer.port)));
                    }
                }
            }
            (i, Transport::Udp, Err(failure.unwrap_or_default()))
        });
    }
    let mut tested = vec![Tested::default(); servers];
    let mut first_failure = String::new();
    while let Some(Ok((i, transport, r))) = set.join_next().await {
        match r {
            Ok(time) => {
                let t = &mut tested[owner[i]];
                let ms = time.as_millis().max(1) as u32;
                t.latency_ms = Some(t.latency_ms.map_or(ms, |l| l.min(ms)));
                t.protocols.push(match transport {
                    Transport::Udp => "UDP",
                    Transport::Tcp => "TCP",
                    Transport::Tls => "TLS",
                });
            }
            Err(e) if first_failure.is_empty() => first_failure = e,
            Err(_) => {}
        }
    }
    for t in &mut tested {
        t.protocols.sort_by_key(|p| ["UDP", "TCP", "TLS"].iter().position(|x| x == p));
    }
    let none = tested.iter().all(|t| t.latency_ms.is_none());
    Ok((tested, if none { first_failure } else { String::new() }))
}

/// Ends a task when dropped: the way's reader.
struct Reading(tokio::task::JoinHandle<()>);

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One way: the time from a DNS question through the tunnel to its answer.
async fn way(peer: &Peer, private: &[u8; 32], noise: Option<&crate::noise::Noise>) -> Result<Duration, String> {
    let address = tokio::net::lookup_host((peer.host.as_str(), peer.port))
        .await
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| format!("no address for {}", peer.host))?;
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    let mut tunn = Tunn::new(StaticSecret::from(*private), PublicKey::from(peer.public_key), None, None, u32::from_le_bytes(index) >> 8, None)
        .map_err(|e| format!("WireGuard: {e}"))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (udp, mut stream, _reading) = if peer.transport == Transport::Udp {
        let bind: SocketAddr = if address.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
        let socket = Arc::new(tokio::net::UdpSocket::bind(bind).await.map_err(|e| e.to_string())?);
        socket.connect(address).await.map_err(|e| e.to_string())?;
        let read = socket.clone();
        let reading = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = read.recv(&mut buf).await {
                if tx.send(buf[..n].to_vec()).is_err() {
                    return;
                }
            }
        });
        (Some(socket), None, Reading(reading))
    } else {
        let tcp = tokio::net::TcpStream::connect(address).await.map_err(|e| format!("not reached: {e}"))?;
        let tls_name = (peer.transport == Transport::Tls).then_some(peer.server_name.as_str());
        let (mut read, write) = crate::tunsafe::open(tcp, tls_name).await.map_err(|e| e.to_string())?;
        let reading = tokio::spawn(async move {
            let mut frames = crate::tunsafe::Receive::default();
            while let Ok(packet) = frames.packet(&mut read).await {
                if tx.send(packet).is_err() {
                    return;
                }
            }
        });
        (None, Some((write, crate::tunsafe::Send::default())), Reading(reading))
    };
    let mut send = async |packet: &[u8]| -> Result<(), String> {
        match (&udp, &mut stream) {
            (Some(socket), _) => socket.send(packet).await.map(|_| ()),
            (_, Some((write, frames))) => write.write_all(&frames.frame(packet)).await,
            _ => unreachable!(),
        }
        .map_err(|e| e.to_string())
    };

    let mut id = [0u8; 2];
    let _ = getrandom::fill(&mut id);
    // the root's name servers: in any resolver's cache
    let question = [&id[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]].concat();
    let query = crate::packet::udp(TUNNEL_ADDRESS.into(), 40000 + u16::from(id[0]), RESOLVER.into(), 53, &question).ok_or("a DNS packet")?;
    let mut out = vec![0u8; 65536];
    let mut asked: Option<Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if asked.is_none() {
                    if let (Some(noise), true) = (noise, udp.is_some()) {
                        for (packet, delay) in noise.build() {
                            let _ = send(&packet).await;
                            tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
                        }
                    }
                    if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, true) {
                        let b = b.to_vec();
                        send(&b).await?;
                    }
                } else if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&query, &mut out) {
                    let b = b.to_vec();
                    send(&b).await?;
                }
            }
            packet = rx.recv() => {
                let Some(packet) = packet else { return Err("the server closed the connection".into()) };
                let mut r = tunn.decapsulate(None, &packet, &mut out);
                loop {
                    match r {
                        TunnResult::WriteToNetwork(b) => {
                            let b = b.to_vec();
                            send(&b).await?;
                            r = tunn.decapsulate(None, &[], &mut out);
                        }
                        TunnResult::WriteToTunnelV4(p, _) => {
                            if let (Some(at), Some(p)) = (asked, crate::packet::parse(p))
                                && p.flow.src == IpAddr::V4(RESOLVER)
                                && p.flow.src_port == 53
                                && p.payload.get(..2) == Some(&id[..])
                            {
                                return Ok(at.elapsed());
                            }
                            break;
                        }
                        _ => break,
                    }
                }
                if asked.is_none() && tunn.stats().0.is_some() {
                    asked = Some(Instant::now());
                    if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&query, &mut out) {
                        let b = b.to_vec();
                        send(&b).await?;
                    }
                    tick.reset();
                }
            }
        }
    }
}

/// Proton's TLS server name of an "ip:port": one of common sites' names by a consistent hash, so a
/// server keeps its name while the list changes little (the core's protonServerName).
pub fn server_name(address: &str) -> &'static str {
    let crc = |text: &str| {
        let mut c = flate2::Crc::new();
        c.update(text.as_bytes());
        c.sum()
    };
    let mut ring: Vec<(u32, &'static str)> = PROTON_SERVER_NAMES.iter().map(|&name| (crc(name), name)).collect();
    ring.sort();
    let hash = crc(address);
    let i = ring.partition_point(|&(h, _)| h < hash);
    // below the first or above the last: the ring's ends
    let (a, b) = if i > 0 && i < ring.len() { (ring[i - 1], ring[i]) } else { (ring[0], ring[ring.len() - 1]) };
    let distance = |x: u32, y: u32| {
        let (large, small) = (i64::from(x.max(y)), i64::from(x.min(y)));
        (large - small).min(small - large + i64::from(u32::MAX))
    };
    if distance(hash, a.0) < distance(hash, b.0) { a.1 } else { b.1 }
}

/// ProtonVPN/wireguard-go's (server_name_utils.go)
const PROTON_SERVER_NAMES: &[&str] = &[
    "accounts.google.com", "activity.windows.com", "analytics.apis.mcafee.com", "android.apis.google.com",
    "android.googleapis.com", "api.account.samsung.com", "api.accounts.firefox.com", "api.accuweather.com",
    "api.amazon.com", "api.browser.yandex.net", "api.ipify.org", "api.onedrive.com", "api.reasonsecurity.com",
    "api.samsungcloud.com", "api.sec.intl.miui.com", "api.vk.com", "api.weather.com",
    "app-site-association.cdn-apple.com", "apps.mzstatic.com", "assets.msn.com", "backup.googleapis.com",
    "brave-core-ext.s3.brave.com", "caldav.calendar.yahoo.com", "cc-api-data.adobe.io", "cdn.ampproject.org",
    "cdn.cookielaw.org", "client.wns.windows.com", "cloudflare.com", "cloudflare-dns.com", "cloudflare-ech.com",
    "config.extension.grammarly.com", "connectivitycheck.android.com", "connectivitycheck.gstatic.com",
    "courier.push.apple.com", "crl.globalsign.com", "dc1-file.ksn.kaspersky-labs.com", "dl.google.com",
    "dns.google", "dns.quad9.net", "doh.cleanbrowsing.org", "doh.dns.apple.com", "doh.opendns.com", "doh.pub",
    "ds.kaspersky.com", "ecs.office.com", "edge.microsoft.com", "events.gfe.nvidia.com", "excess.duolingo.com",
    "firefox.settings.services.mozilla.com", "fonts.googleapis.com", "fonts.gstatic.com",
    "gateway-asset.icloud-content.com", "gateway.icloud.com", "gdmf.apple.com", "github.com",
    "go.microsoft.com", "go-updater.brave.com", "graph.microsoft.com", "gs-loc.apple.com",
    "gtglobal.intl.miui.com", "hcaptcha.com", "imap.gmail.com", "imap-mail.outlook.com",
    "imap.mail.yahoo.com", "in.appcenter.ms", "ipmcdn.avast.com", "itunes.apple.com", "loc.map.baidu.com",
    "login.live.com", "login.microsoftonline.com", "m.media-amazon.com", "mobile.events.data.microsoft.com",
    "mozilla.cloudflare-dns.com", "mtalk.google.com", "nimbus.bitdefender.net", "ocsp2.apple.com",
    "outlook.office365.com", "play-fe.googleapis.com", "play.googleapis.com", "play.samsungcloud.com",
    "raw.githubusercontent.com", "s3.amazonaws.com", "safebrowsing.googleapis.com", "s.alicdn.com",
    "self.events.data.microsoft.com", "settings-win.data.microsoft.com", "setup.icloud.com",
    "sirius.mwbsys.com", "spoc.norton.com", "ssl.gstatic.com", "translate.goo", "unpkg.com",
    "update.googleapis.com", "weatherapi.intl.xiaomi.com", "weatherkit.apple.com",
    "westus-0.in.applicationinsights.azure.com", "www.googleapis.com", "www.gstatic.com",
    "www.msftconnecttest.com", "www.msftncsi.com", "www.ntppool.org", "www.pool.ntp.org", "www.recaptcha.net",
];

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// What a Proton server answers to a packet from the client: WireGuard's handshake and a resolver
    /// at 10.2.0.1 that answers every question.
    fn answer(tunn: &mut Tunn, packet: &[u8]) -> Vec<Vec<u8>> {
        let (mut out, mut sent) = (vec![0u8; 65536], Vec::new());
        let mut r = tunn.decapsulate(None, packet, &mut out);
        let mut question = None;
        loop {
            match r {
                TunnResult::WriteToNetwork(b) => {
                    sent.push(b.to_vec());
                    r = tunn.decapsulate(None, &[], &mut out);
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    question = crate::packet::parse(p).map(|p| (p.flow, p.payload.to_vec()));
                    break;
                }
                _ => break,
            }
        }
        if let Some((flow, mut dns)) = question {
            dns[2] |= 0x80;
            let reply = crate::packet::udp(flow.dst, flow.dst_port, flow.src, flow.src_port, &dns).unwrap();
            if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&reply, &mut out) {
                sent.push(b.to_vec());
            }
        }
        sent
    }

    fn responder(server: [u8; 32], client: [u8; 32]) -> Tunn {
        Tunn::new(StaticSecret::from(server), PublicKey::from(&StaticSecret::from(client)), None, None, 7, None).unwrap()
    }

    /// A Proton server on 127.0.0.1: WireGuard over UDP, and TunSafe over TCP; its two ports.
    async fn server(server_key: [u8; 32], client_key: [u8; 32]) -> (u16, u16) {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ports = (udp.local_addr().unwrap().port(), tcp.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut tunn = responder(server_key, client_key);
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                for p in answer(&mut tunn, &buf[..n]) {
                    let _ = udp.send_to(&p, from).await;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((conn, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = conn.into_split();
                    let (mut tunn, mut frames, mut back) = (responder(server_key, client_key), crate::tunsafe::Receive::default(), crate::tunsafe::Send::default());
                    while let Ok(packet) = frames.packet(&mut read).await {
                        for p in answer(&mut tunn, &packet) {
                            let _ = write.write_all(&back.frame(&p)).await;
                        }
                    }
                });
            }
        });
        ports
    }

    fn b64(key: [u8; 32]) -> String {
        base64::engine::general_purpose::STANDARD.encode(key)
    }

    #[tokio::test]
    async fn the_test_asks_through_each_servers_tunnel() {
        let (server_key, client_key) = ([1u8; 32], [2u8; 32]);
        let server_public = PublicKey::from(&StaticSecret::from(server_key)).to_bytes();
        let (udp, tcp) = server(server_key, client_key).await;
        let settings = |servers: Value| {
            json!({"wireguard-noise": {"level": "dht"}, "proton": {
                "private-key": b64(client_key), "protocol": "auto", "udp-ports": [udp], "tcp-ports": [tcp], "servers": servers}})
        };
        // "b": nobody on 127.0.0.2; "c": the server, but another key: its handshake goes unanswered
        let servers = json!([
            {"id": "a", "public-key": b64(server_public), "udp-ip": "127.0.0.1"},
            {"id": "b", "public-key": b64(server_public), "udp-ip": "127.0.0.2"},
            {"id": "c", "public-key": b64([9u8; 32]), "udp-ip": "127.0.0.1"},
        ]);
        let began = Instant::now();
        let (tested, error) = test_within(&settings(servers), Duration::from_millis(1500)).await.unwrap();
        assert!(began.elapsed() < Duration::from_secs(4), "every way at once: {:?}", began.elapsed());
        assert!(tested[0].latency_ms.is_some_and(|ms| ms < 1000), "{tested:?}");
        assert_eq!(tested[0].protocols, ["UDP", "TCP"]);
        assert_eq!(tested[1..], [Tested::default(), Tested::default()]);
        assert!(error.is_empty());

        let (_, error) = test_within(&settings(json!([{"id": "c", "public-key": b64([9u8; 32]), "udp-ip": "127.0.0.1"}])), Duration::from_millis(500)).await.unwrap();
        assert!(error.contains("127.0.0.1"), "why none worked: {error}");
        let mut chained = settings(json!([]));
        chained["chain-status"] = json!("extra_security");
        assert!(test(&chained).await.is_err(), "a chain's test is the core's");
    }

    #[test]
    fn proton_server_names_are_the_cores() {
        // the core's protonServerName for the same addresses
        for (address, name) in [
            ("194.180.34.11:443", "www.googleapis.com"),
            ("1.2.3.4:443", "api.browser.yandex.net"),
            ("10.0.0.1:8443", "gtglobal.intl.miui.com"),
            ("[2a07:b944::2:2]:443", "s.alicdn.com"),
            ("185.159.157.1:443", "api.amazon.com"),
        ] {
            assert_eq!(server_name(address), name, "{address}");
        }
    }
}
