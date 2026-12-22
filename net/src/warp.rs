//! Cloudflare WARP over WireGuard, as the core's warp endpoint runs it (hiddify-sing-box protocol/warp,
//! common/cloudflare, hiddify/warpscan): a device registered once at Cloudflare's API with its own key
//! (and the user's license), kept, and its WireGuard peer: the one Cloudflare assigned, the user's, or one
//! a scan of WARP's ranges finds answering a handshake.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

const API: &str = "https://api.cloudflareclient.com/v0i1909051800/";
/// one try of the API: three of them stay inside the app's 70 s wait for a connect
const API_TIME: Duration = Duration::from_secs(15);
/// WARP's WireGuard key, for a profile that has none
pub const PEER_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
/// what the core keeps a WARP tunnel's handshake fresh with (h_ready.go warpKeepalive)
pub const KEEPALIVE: u16 = 25;

/// The ports WARP's WireGuard endpoints answer on, and their ranges (warpscan WireGuardPorts, WireGuardCIDRs).
pub const PORTS: &[u16] = &[
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
    1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
    8319, 8742, 8854, 8886,
];
pub const CIDRS: &[&str] = &[
    "162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24", "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
    "2606:4700:d0::/64", "2606:4700:d1::/64", "162.159.192.0/21", "188.114.96.0/20", "8.6.112.0/24", "8.34.70.0/24", "8.34.146.0/24",
    "8.35.211.0/24", "8.39.125.0/24", "8.39.204.0/24", "8.39.214.0/24", "8.47.69.0/24", "2606:4700:100::/48", "2606:4700:d0::/48",
];

fn b64(v: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(v)
}

pub fn key(text: &str) -> Result<[u8; 32], String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(text.trim()).ok().and_then(|k| <[u8; 32]>::try_from(k).ok()).ok_or_else(|| "WARP: a bad key".to_string())
}

fn text<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter().fold(v, |v, k| v.get(*k).unwrap_or(&Value::Null)).as_str().unwrap_or("")
}

/// A WARP device: Cloudflare's answer to its registration (CloudflareProfile), with its private key.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub id: String,
    pub token: String,
    pub private_key: [u8; 32],
    pub license: String,
    pub v4: String,
    pub v6: String,
    pub peer_key: [u8; 32],
    /// the peer Cloudflare assigned: its host ("engage.cloudflareclient.com:2408"), addresses and ports
    pub host: String,
    pub peer_v4: String,
    pub peer_v6: String,
    pub ports: Vec<u16>,
}

impl Device {
    /// The device as kept on disk.
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id, "token": self.token, "private_key": b64(&self.private_key), "license": self.license,
            "v4": self.v4, "v6": self.v6, "peer_key": b64(&self.peer_key), "host": self.host,
            "peer_v4": self.peer_v4, "peer_v6": self.peer_v6, "ports": self.ports,
        })
    }

    pub fn from_json(v: &Value) -> Option<Device> {
        Some(Device {
            id: text(v, &["id"]).into(),
            token: text(v, &["token"]).into(),
            private_key: key(text(v, &["private_key"])).ok()?,
            license: text(v, &["license"]).into(),
            v4: text(v, &["v4"]).into(),
            v6: text(v, &["v6"]).into(),
            peer_key: key(text(v, &["peer_key"])).ok()?,
            host: text(v, &["host"]).into(),
            peer_v4: text(v, &["peer_v4"]).into(),
            peer_v6: text(v, &["peer_v6"]).into(),
            ports: v.get("ports").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.as_u64().map(|p| p as u16)).collect()).unwrap_or_default(),
        })
        .filter(|d| !d.v4.is_empty() || !d.v6.is_empty())
    }

    /// Cloudflare's answer to a registration ("result" of reg): Err without a tunnel address or peer.
    fn from_answer(result: &Value, private_key: [u8; 32], license: &str) -> Result<Device, String> {
        let peer = result.get("config").and_then(|c| c.get("peers")).and_then(|p| p.get(0)).unwrap_or(&Value::Null);
        let device = Device {
            id: text(result, &["id"]).into(),
            token: text(result, &["token"]).into(),
            private_key,
            license: license.into(),
            v4: text(result, &["config", "interface", "addresses", "v4"]).into(),
            v6: text(result, &["config", "interface", "addresses", "v6"]).into(),
            peer_key: key(text(peer, &["public_key"])).unwrap_or(key(PEER_KEY)?),
            host: text(peer, &["endpoint", "host"]).into(),
            peer_v4: text(peer, &["endpoint", "v4"]).into(),
            peer_v6: text(peer, &["endpoint", "v6"]).into(),
            ports: peer.pointer("/endpoint/ports").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.as_u64().map(|p| p as u16)).collect()).unwrap_or_default(),
        };
        if device.id.is_empty() || device.token.is_empty() || (device.v4.is_empty() && device.v6.is_empty()) {
            return Err("WARP: Cloudflare's answer has no device".into());
        }
        Ok(device)
    }

    /// The tunnel's addresses (warpInterfaceAddresses).
    pub fn addresses(&self) -> Vec<(IpAddr, u8)> {
        let v4 = self.v4.parse::<Ipv4Addr>().ok().map(|a| (IpAddr::V4(a), 32));
        let v6 = self.v6.parse::<Ipv6Addr>().ok().map(|a| (IpAddr::V6(a), 128));
        v4.into_iter().chain(v6).collect()
    }

    /// The peer Cloudflare assigned (warpPeerEndpoint): its IPv4 address (IPv6 without one) and one of its ports.
    pub fn assigned(&self) -> Option<SocketAddr> {
        let host_port = self.host.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
        let port = match self.ports.as_slice() {
            [] => host_port?,
            ports => ports[random(ports.len())],
        };
        let ip = [&self.peer_v4, &self.peer_v6].into_iter().find_map(|e| {
            e.parse::<SocketAddr>().map(|a| a.ip()).ok().or_else(|| e.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        })?;
        Some(SocketAddr::new(ip, port))
    }
}

fn random(n: usize) -> usize {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    (u64::from_le_bytes(b) % n.max(1) as u64) as usize
}

/// Registers a new device with a new key (CreateProfileLicense), and the user's license when given.
/// Cloudflare's API in Chrome's TLS with the settings' TLS tricks, three tries: a network that resets
/// some connections to it lets one through.
pub(crate) async fn api(method: &str, url: &str, headers: &[(&str, String)], body: Vec<u8>, tricks: &crate::fragment::Tricks) -> Result<(u16, Vec<u8>), String> {
    let mut why = String::new();
    for _ in 0..3 {
        match crate::https::request(method, url, headers, Some(body.clone()), API_TIME, crate::tls::hello("chrome"), tricks).await {
            Ok(answer) => return Ok(answer),
            Err(e) => why = e,
        }
    }
    Err(why)
}

/// The device `id` registered elsewhere, with its private key.
pub async fn device(id: &str, token: &str, private: [u8; 32], license: &str, tricks: &crate::fragment::Tricks) -> Result<Device, String> {
    let headers = [("authorization", format!("Bearer {token}"))];
    let (status, answer) = api("GET", &format!("{API}reg/{id}"), &headers, vec![], tricks).await?;
    if status != 200 {
        return Err(format!("WARP: Cloudflare refused the link's device ({status})"));
    }
    let mut answer: Value = serde_json::from_slice(&answer).map_err(|e| format!("WARP: {e}"))?;
    if answer["result"].is_object() {
        answer = answer["result"].take();
    }
    answer["token"] = json!(token);
    Device::from_answer(&answer, private, license)
}

/// A new device, of a key of its own when `private` is none.
pub async fn register(license: &str, private: Option<[u8; 32]>, tricks: &crate::fragment::Tricks) -> Result<Device, String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let private = private.unwrap_or(random);
    let public = PublicKey::from(&StaticSecret::from(private));
    let tos = time_rfc3339();
    let body = json!({"install_id": "", "tos": tos, "key": b64(public.as_bytes()), "fcm_token": "", "type": "ios", "locale": "en_US"});
    let headers = [("content-type", "application/json; charset=UTF-8".to_string())];
    let (status, answer) = api("POST", &format!("{API}reg"), &headers, body.to_string().into_bytes(), tricks).await?;
    if status != 200 {
        return Err(format!("WARP: Cloudflare refused the registration ({status})"));
    }
    let answer: Value = serde_json::from_slice(&answer).map_err(|e| format!("WARP: {e}"))?;
    let device = Device::from_answer(answer.get("result").unwrap_or(&answer), private, "")?;
    if license.trim().is_empty() {
        return Ok(device);
    }
    let headers = [headers[0].clone(), ("authorization", format!("Bearer {}", device.token))];
    let body = json!({ "license": license.trim() }).to_string().into_bytes();
    let (status, _) = api("POST", &format!("{API}reg/{}/account", device.id), &headers, body, tricks).await?;
    if status != 200 {
        return Err(format!("WARP: Cloudflare refused the license ({status})"));
    }
    Ok(Device { license: license.trim().into(), ..device })
}

/// Now as Go's "2006-01-02T15:04:05.000Z" layout (local time written with a Z, as the core sends it).
fn time_rfc3339() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rest) = (secs / 86400, secs % 86400);
    // civil from days (Howard Hinnant's algorithm)
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z", rest / 3600, rest / 60 % 60, rest % 60)
}

/// The endpoint scan's settings (ChainWarpScannerOptions), the scanner's defaults for what is unset.
#[derive(Clone, Debug, PartialEq)]
pub struct Scanner {
    pub max_rtt: Duration,
    pub timeout: Duration,
    pub count: usize,
    pub concurrency: usize,
    pub ports: Vec<u16>,
    pub cidrs: Vec<(IpAddr, u8)>,
}

impl Scanner {
    pub fn from_settings(v: &Value) -> Scanner {
        let n = |k: &str| v.get(k).and_then(Value::as_u64).filter(|&n| n > 0);
        let ports: Vec<u16> = v.get("ports").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.as_u64().map(|p| p as u16)).filter(|&p| p > 0).collect()).unwrap_or_default();
        let cidrs: Vec<(IpAddr, u8)> = v.get("cidrs").and_then(Value::as_array).map(|a| a.iter().filter_map(|c| c.as_str().and_then(cidr)).collect()).unwrap_or_default();
        Scanner {
            max_rtt: Duration::from_millis(n("max-rtt").unwrap_or(1000)),
            timeout: Duration::from_millis(n("timeout").unwrap_or(2000)),
            count: n("count").unwrap_or(64) as usize,
            concurrency: n("concurrency").unwrap_or(8) as usize,
            ports: if ports.is_empty() { PORTS.to_vec() } else { ports },
            cidrs: if cidrs.is_empty() { CIDRS.iter().filter_map(|c| cidr(c)).collect() } else { cidrs },
        }
    }

    /// `count` addresses to probe: a range at random (the narrow ones first in the list keep most of the
    /// tries), an address in it, a port; IPv6 ones only when `v6`.
    fn candidates(&self, v6: bool) -> Vec<SocketAddr> {
        let ranges: Vec<&(IpAddr, u8)> = self.cidrs.iter().filter(|(ip, _)| v6 || ip.is_ipv4()).collect();
        if ranges.is_empty() {
            return vec![];
        }
        (0..self.count)
            .map(|_| {
                let (base, bits) = *ranges[random(ranges.len())];
                SocketAddr::new(in_range(base, bits), self.ports[random(self.ports.len())])
            })
            .collect()
    }
}

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = text.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}

/// A random address of base/bits.
fn in_range(base: IpAddr, bits: u8) -> IpAddr {
    let mut r = [0u8; 16];
    let _ = getrandom::fill(&mut r);
    match base {
        IpAddr::V4(a) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) };
            IpAddr::V4(Ipv4Addr::from((u32::from(a) & mask) | (u32::from_le_bytes([r[0], r[1], r[2], r[3]]) & !mask)))
        }
        IpAddr::V6(a) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits)) };
            IpAddr::V6(Ipv6Addr::from((u128::from(a) & mask) | (u128::from_le_bytes(r) & !mask)))
        }
    }
}

/// How long a WireGuard handshake with `peer` takes over UDP (after the noise), within `timeout`
/// (warpscan WireGuardProbe). `bind` makes the socket (the service marks its own past its tunnel).
pub async fn probe(
    peer: SocketAddr,
    private: &[u8; 32],
    peer_key: &[u8; 32],
    noise: Option<&crate::noise::Noise>,
    timeout: Duration,
    bind: &(dyn Fn(SocketAddr) -> std::io::Result<tokio::net::UdpSocket> + Sync),
) -> Result<Duration, String> {
    let socket = bind(peer).map_err(|e| e.to_string())?;
    socket.connect(peer).await.map_err(|e| e.to_string())?;
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    let mut tunn = Tunn::new(StaticSecret::from(*private), PublicKey::from(*peer_key), None, None, u32::from_le_bytes(index) >> 8, None).map_err(|e| e.to_string())?;
    let attempt = async {
        if let Some(noise) = noise {
            for (packet, delay) in noise.build() {
                let _ = socket.send(&packet).await;
                tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
            }
        }
        let mut out = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(initiation) = tunn.format_handshake_initiation(&mut out, true) else { return Err("WireGuard".to_string()) };
        let initiation = initiation.to_vec();
        let sent = Instant::now();
        socket.send(&initiation).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 2048];
        loop {
            let n = socket.recv(&mut buf).await.map_err(|e| e.to_string())?;
            // a handshake response that is the server's to this initiation
            if n == 92 && buf[0] == 2 && !matches!(tunn.decapsulate(None, &buf[..n], &mut out), TunnResult::Err(_)) {
                return Ok(sent.elapsed());
            }
        }
    };
    tokio::time::timeout(timeout, attempt).await.map_err(|_| "no answer".to_string())?
}

/// The first of the scanner's addresses that answers a handshake within its slowest time, probed
/// `concurrency` at once.
pub async fn scan(
    scanner: &Scanner,
    private: &[u8; 32],
    peer_key: &[u8; 32],
    noise: Option<&crate::noise::Noise>,
    v6: bool,
    bind: &(dyn Fn(SocketAddr) -> std::io::Result<tokio::net::UdpSocket> + Sync),
) -> Option<(SocketAddr, Duration)> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let mut candidates = scanner.candidates(v6).into_iter();
    let mut running = FuturesUnordered::new();
    let start = |peer: SocketAddr| async move { (peer, probe(peer, private, peer_key, noise, scanner.timeout, bind).await) };
    for peer in candidates.by_ref().take(scanner.concurrency.max(1)) {
        running.push(start(peer));
    }
    while let Some((peer, result)) = running.next().await {
        if let Ok(rtt) = result
            && rtt <= scanner.max_rtt
        {
            return Some((peer, rtt));
        }
        if let Some(next) = candidates.next() {
            running.push(start(next));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflares_answer_is_a_device() {
        let answer = json!({"id": "d1", "token": "t1", "config": {"interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::1"}},
            "peers": [{"public_key": PEER_KEY, "endpoint": {"v4": "162.159.192.7:0", "v6": "[2606:4700:d0::a29f:c007]:0", "host": "engage.cloudflareclient.com:2408", "ports": [2408]}}]}});
        let d = Device::from_answer(&answer, [7; 32], "").unwrap();
        assert_eq!(d.addresses(), vec![("172.16.0.2".parse().unwrap(), 32), ("2606:4700:110::1".parse().unwrap(), 128)]);
        assert_eq!(d.assigned(), Some("162.159.192.7:2408".parse().unwrap()));
        assert_eq!(Device::from_json(&d.to_json()), Some(d.clone()));
        let no_ports = Device { ports: vec![], peer_v4: String::new(), ..d };
        assert_eq!(no_ports.assigned(), Some("[2606:4700:d0::a29f:c007]:2408".parse().unwrap()), "the host's port, IPv6 without IPv4");
        assert!(Device::from_answer(&json!({"id": "x"}), [7; 32], "").is_err());
    }

    #[test]
    fn the_scan_draws_from_warps_ranges() {
        let s = Scanner::from_settings(&json!({"ports": [2408], "cidrs": ["162.159.192.0/24", "2606:4700:d0::/64"], "count": 50}));
        let c = s.candidates(false);
        assert_eq!(c.len(), 50);
        assert!(c.iter().all(|a| a.port() == 2408 && matches!(a.ip(), IpAddr::V4(v) if v.octets()[..3] == [162, 159, 192])));
        assert!(s.candidates(true).iter().any(|a| a.is_ipv6()) || s.candidates(true).iter().any(|a| a.is_ipv6()));
        let d = Scanner::from_settings(&Value::Null);
        assert_eq!((d.count, d.concurrency, d.ports.len(), d.cidrs.len()), (64, 8, PORTS.len(), CIDRS.len()));
        assert_eq!(in_range("10.1.2.3".parse().unwrap(), 32), "10.1.2.3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn tos_is_gos_layout() {
        let t = time_rfc3339();
        assert_eq!((t.len(), &t[4..5], &t[10..11], &t[19..]), (24, "-", "T", ".000Z"), "{t}");
    }

    /// A WireGuard server on localhost: the probe times its handshake, and a dead port is no answer.
    #[tokio::test]
    async fn the_probe_times_a_handshake() {
        let (client, server) = ([1u8; 32], [2u8; 32]);
        let server_public = PublicKey::from(&StaticSecret::from(server)).to_bytes();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut tunn = Tunn::new(StaticSecret::from(server), PublicKey::from(&StaticSecret::from(client)), None, None, 9, None).unwrap();
            let (mut buf, mut out) = (vec![0u8; 2048], vec![0u8; 2048]);
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                if let TunnResult::WriteToNetwork(b) = tunn.decapsulate(None, &buf[..n], &mut out) {
                    socket.send_to(b, from).await.unwrap();
                }
            }
        });
        let bind = |_: SocketAddr| std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| {
            s.set_nonblocking(true)?;
            tokio::net::UdpSocket::from_std(s)
        });
        let rtt = probe(address, &client, &server_public, None, Duration::from_secs(2), &bind).await.unwrap();
        assert!(rtt < Duration::from_secs(1));
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(probe(dead, &client, &server_public, None, Duration::from_millis(300), &bind).await.is_err());
        let scanner = Scanner { cidrs: vec![(address.ip(), 32)], ports: vec![address.port()], count: 3, ..Scanner::from_settings(&Value::Null) };
        assert_eq!(scan(&scanner, &client, &server_public, None, false, &bind).await.map(|r| r.0), Some(address));
    }
}
