//! WARP for one process (the core's warp endpoint: h_profiles.go, chainWarpEndpointSource,
//! warpPeerEndpoint): its devices registered once per license and kept in a file of its own, the peer
//! the hop's source gives (Cloudflare's assigned one, the user's, or a scan's, the last one that
//! answered tried first), and for an app with no TUN a tunnel to it, WireGuard over UDP or MASQUE over
//! HTTP/2 or HTTP/3, with the user-space stack on it. The VPN service's engine takes its device and peer here.

use crate::fragment::Tricks;
use crate::masque::Keys;
use crate::noise::Noise;
use crate::stack::Stack;
use crate::warp::{Device, Scanner};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// A UDP socket's maker: the service marks its own past its tunnel.
pub type Bind = dyn Fn(SocketAddr) -> std::io::Result<tokio::net::UdpSocket> + Sync;

/// The devices and the last peer that answered, in a file only its owner reads: the keys and tokens are in it.
pub struct Store {
    path: PathBuf,
    saved: Value,
}

impl Store {
    pub fn open(path: PathBuf) -> Store {
        let saved = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| json!({}));
        Store { path, saved }
    }

    fn save(&self) {
        let tmp = self.path.with_extension("tmp");
        let mut file = std::fs::OpenOptions::new();
        file.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
        let written = file.open(&tmp).and_then(|mut f| std::io::Write::write_all(&mut f, self.saved.to_string().as_bytes())).and_then(|_| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            eprintln!("WARP: {}: the device was not saved: {e}", self.path.display());
        }
    }

    /// The device for this license: the kept one, or a new one registered and kept.
    pub async fn device(&mut self, license: &str, tricks: &Tricks) -> Result<Device, String> {
        let devices: Vec<Device> = self.saved.get("devices").and_then(Value::as_array).map(|a| a.iter().filter_map(Device::from_json).collect()).unwrap_or_default();
        if let Some(d) = devices.iter().find(|d| d.license == license) {
            return Ok(d.clone());
        }
        eprintln!("WARP: registering a device");
        let d = crate::warp::register(license, tricks).await?;
        let mut list: Vec<Value> = devices.iter().map(Device::to_json).collect();
        list.push(d.to_json());
        self.saved["devices"] = json!(list);
        self.save();
        Ok(d)
    }

    /// The MASQUE device for this license: the kept one, or a new device whose key is enrolled for
    /// MASQUE (a device of its own: the enrollment replaces its WireGuard key).
    pub async fn masque_keys(&mut self, license: &str, tricks: &Tricks) -> Result<Keys, String> {
        let kept = self.saved.get("masque").and_then(Value::as_array).cloned().unwrap_or_default();
        if let Some(k) = kept.iter().find(|k| k.get("license").and_then(Value::as_str) == Some(license)).and_then(Keys::from_json) {
            return Ok(k);
        }
        eprintln!("WARP: registering a MASQUE device");
        let device = crate::warp::register(license, tricks).await?;
        let keys = crate::masque::enroll(&device.id, &device.token, tricks).await?;
        let mut entry = keys.to_json();
        entry["license"] = json!(license);
        entry["id"] = json!(device.id);
        entry["token"] = json!(device.token);
        let mut list = kept;
        list.push(entry);
        self.saved["masque"] = json!(list);
        self.save();
        Ok(keys)
    }
}

/// Where the peer comes from (chainWarpEndpointSource for the unblocker hop).
pub fn source(w: &Value) -> &'static str {
    let text = |k: &str| w.get(k).and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    let clean_ip = text("clean-ip");
    let source = match text("endpoint").as_str() {
        "" => match clean_ip.as_str() {
            "" | "auto" | "auto4" | "auto6" | "default" | "random" => "scan",
            _ => "custom",
        },
        "profile" => "profile",
        "custom" => "custom",
        _ => "scan",
    };
    if source == "custom" && clean_ip.is_empty() { "scan" } else { source }
}

/// The peer of the hop's options `w` for this device.
pub async fn peer(w: &Value, device: &Device, noise: Option<&Noise>, store: &mut Store, bind: &Bind) -> Result<SocketAddr, String> {
    let peer = match source(w) {
        "custom" => {
            let host = w.get("clean-ip").and_then(Value::as_str).unwrap_or("").trim();
            let port = w.get("clean-port").and_then(Value::as_u64).filter(|&p| p > 0).map(|p| p as u16).or(device.assigned().map(|a| a.port())).unwrap_or(2408);
            tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await.ok().and_then(|mut a| a.next()).ok_or(format!("WARP: no address for {host}"))?
        }
        "profile" => device.assigned().ok_or("WARP: the device has no peer")?,
        _ => {
            let scanner = Scanner::from_settings(w.get("scanner").unwrap_or(&Value::Null));
            let last = store.saved.get("last").and_then(Value::as_str).and_then(|l| l.parse::<SocketAddr>().ok());
            let mut found = None;
            if let Some(last) = last
                && crate::warp::probe(last, &device.private_key, &device.peer_key, noise, scanner.timeout, bind).await.is_ok()
            {
                found = Some(last);
            }
            if found.is_none() {
                eprintln!("WARP: scanning for a peer");
                let v6 = scanner.cidrs.iter().all(|c| c.0.is_ipv6());
                found = crate::warp::scan(&scanner, &device.private_key, &device.peer_key, noise, v6, bind).await.map(|r| r.0);
                if let Some(peer) = found {
                    store.saved["last"] = json!(peer.to_string());
                    store.save();
                }
            }
            // none answered: the assigned one, as the core's scanner falls back
            found.or(device.assigned()).ok_or("WARP: no peer answered")?
        }
    };
    eprintln!("WARP: peer {peer}");
    Ok(peer)
}

fn plain_udp(peer: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// WARP's MTU (the core's minWarpMTU) and the DNS asked through it
const MTU: u16 = 1280;
const DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

/// A tunnel to WARP with a stack on it, for the settings `s` (the core's: its unblocker hop's "warp",
/// its noise, fingerprint and TLS tricks): over MASQUE or WireGuard. Its device is `store`'s.
pub async fn open(s: &Value, masque: bool, store: &mut Store) -> Result<Stack, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let license = w.get("license-key").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let tricks = Tricks::from_settings(s, false)?;
    let n = s.get("wireguard-noise").unwrap_or(&Value::Null);
    let t = |k: &str| n.get(k).and_then(Value::as_str).unwrap_or("");
    let noise = crate::noise::level(t("level"), t("count"), t("size"), t("delay"))?;
    if masque {
        let keys = store.masque_keys(&license, &tricks).await?;
        return open_masque(s, &w, &keys, &tricks, noise.as_ref()).await;
    }
    let device = store.device(&license, &tricks).await?;
    let to = peer(&w, &device, noise.as_ref(), store, &plain_udp).await?;
    open_wireguard(&device, to, noise.as_ref()).await
}

/// WireGuard to `to` over UDP, the noise before each handshake; the stack once the handshake is done.
async fn open_wireguard(device: &Device, to: SocketAddr, noise: Option<&Noise>) -> Result<Stack, String> {
    let socket = plain_udp(to).map_err(|e| format!("WARP: {e}"))?;
    socket.connect(to).await.map_err(|e| format!("WARP: {to}: {e}"))?;
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    let mut tunn = Tunn::new(StaticSecret::from(device.private_key), PublicKey::from(device.peer_key), None, Some(crate::warp::KEEPALIVE), u32::from_le_bytes(index) >> 8, None)
        .map_err(|e| format!("WARP: {e}"))?;
    let (mut out, mut buf) = (vec![0u8; 65536 + 64], vec![0u8; 65536]);
    // the handshake, sent again each second, within 6 s
    let shake = async {
        loop {
            if let Some(noise) = noise {
                for (packet, delay) in noise.build() {
                    let _ = socket.send(&packet).await;
                    tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
                }
            }
            if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, true) {
                socket.send(b).await.map_err(|e| e.to_string())?;
            }
            let answer = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut buf)).await;
            let Ok(n) = answer else { continue };
            let n = n.map_err(|e| e.to_string())?;
            if let TunnResult::WriteToNetwork(b) = tunn.decapsulate(None, &buf[..n], &mut out) {
                socket.send(b).await.map_err(|e| e.to_string())?;
            }
            if tunn.stats().0.is_some() {
                return Ok::<(), String>(());
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(6), shake).await.map_err(|_| format!("WARP: {to}: no answer to WireGuard's handshake"))?.map_err(|e| format!("WARP: {to}: {e}"))?;
    let (to_tunnel, mut from_stack) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (to_stack, from_tunnel) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                packet = from_stack.recv() => {
                    // the stack is gone: so is the tunnel
                    let Some(packet) = packet else { return };
                    if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&packet, &mut out) {
                        let _ = socket.send(b).await;
                    }
                }
                n = socket.recv(&mut buf) => {
                    let Ok(n) = n else { return };
                    let mut r = tunn.decapsulate(None, &buf[..n], &mut out);
                    loop {
                        match r {
                            TunnResult::WriteToNetwork(b) => {
                                let _ = socket.send(b).await;
                                r = tunn.decapsulate(None, &[], &mut out);
                            }
                            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                                let _ = to_stack.send(p.to_vec());
                                break;
                            }
                            _ => break,
                        }
                    }
                }
                _ = tick.tick() => {
                    if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut out) {
                        let _ = socket.send(b).await;
                    }
                }
            }
        }
    });
    Ok(Stack::new(&device.addresses(), MTU, DNS, to_tunnel, from_tunnel))
}

/// MASQUE to Cloudflare's HTTP/2 edge; the stack once the edge took the CONNECT.
async fn open_masque(s: &Value, w: &Value, keys: &Keys, tricks: &Tricks, noise: Option<&Noise>) -> Result<Stack, String> {
    use crate::masque::Ech;
    let options = crate::masque::Options::from_settings(w.get("masque").unwrap_or(&Value::Null))?;
    let hello = crate::tls::hello(s.get("tls-fingerprint").and_then(Value::as_str).unwrap_or(""));
    let ech = match &options.ech {
        Ech::Off => None,
        Ech::Config(c) => Some(c.clone()),
        Ech::Lookup(name) => {
            let dns = crate::ech::dns_server(s.get("direct-dns-address").and_then(Value::as_str).unwrap_or("1.1.1.1"))?;
            Some(crate::ech::lookup(name, plain_udp(dns).map_err(|e| format!("ECH: {e}"))?, dns).await?)
        }
    };
    let (mut send, mut receive) =
        crate::masque::open(&options, keys, hello, tricks, ech, noise, tokio::net::TcpStream::connect, |edge| plain_udp(edge).and_then(|u| u.into_std())).await?;
    let (to_tunnel, mut from_stack) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (to_stack, from_tunnel) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                packet = from_stack.recv() => {
                    let Some(packet) = packet else { return };
                    if send.send(&packet).await.is_err() {
                        return;
                    }
                }
                packets = receive.receive() => {
                    let Some(packets) = packets else { return };
                    for p in packets {
                        let _ = to_stack.send(p);
                    }
                }
            }
        }
    });
    let v4 = keys.v4.parse::<Ipv4Addr>().ok().map(|a| (IpAddr::V4(a), 32));
    let v6 = keys.v6.parse::<Ipv6Addr>().ok().map(|a| (IpAddr::V6(a), 128));
    Ok(Stack::new(&v4.into_iter().chain(v6).collect::<Vec<_>>(), MTU, DNS, to_tunnel, from_tunnel))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unblockers_sources() {
        assert_eq!(source(&json!({})), "scan", "the unblocker scans by default");
        assert_eq!(source(&json!({"endpoint": "profile"})), "profile");
        assert_eq!(source(&json!({"endpoint": "custom", "clean-ip": "162.159.192.1"})), "custom");
        assert_eq!(source(&json!({"endpoint": "custom"})), "scan", "custom with no address");
        assert_eq!(source(&json!({"clean-ip": "auto4"})), "scan");
        assert_eq!(source(&json!({"clean-ip": "1.2.3.4"})), "custom");
    }

    #[tokio::test]
    async fn a_kept_device_is_used_again() {
        let dir = std::env::temp_dir().join(format!("jiyu-warp-link-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("warp.json");
        let answer = json!({"id": "d", "token": "t", "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "license": "L", "v4": "172.16.0.2", "v6": "",
            "peer_key": crate::warp::PEER_KEY, "host": "engage.cloudflareclient.com:2408", "peer_v4": "162.159.192.1:0", "peer_v6": "", "ports": [2408]});
        let store = Store { path: path.clone(), saved: json!({"devices": [answer]}) };
        store.save();
        let mut store = Store::open(path.clone());
        let device = store.device("L", &Tricks::default()).await.unwrap();
        assert_eq!(device.id, "d");
        let to = peer(&json!({"endpoint": "profile"}), &device, None, &mut store, &plain_udp).await.unwrap();
        assert_eq!(to, "162.159.192.1:2408".parse().unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A WireGuard server on 127.0.0.1 with a stack of its own behind it: a request and its answer go
    /// through the tunnel open_wireguard opens.
    #[tokio::test]
    async fn a_connection_through_wireguard() {
        let (server_key, client_key) = ([5u8; 32], [6u8; 32]);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        // the far side: boringtun, and a stack with a listener on 10.9.0.1:80 that echoes
        let (far_out, mut far_from_stack) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (to_far_stack, far_in) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let far = Stack::new(&[("10.9.0.1".parse().unwrap(), 32)], MTU, DNS, far_out, far_in);
        let listener = far.listen(80).unwrap();
        tokio::spawn(async move {
            let mut tunn = Tunn::new(StaticSecret::from(server_key), PublicKey::from(&StaticSecret::from(client_key)), None, None, 9, None).unwrap();
            let (mut buf, mut out) = (vec![0u8; 65536], vec![0u8; 65536 + 64]);
            let mut client = None;
            loop {
                tokio::select! {
                    r = udp.recv_from(&mut buf) => {
                        let (n, from) = r.unwrap();
                        client = Some(from);
                        let mut r = tunn.decapsulate(None, &buf[..n], &mut out);
                        loop {
                            match r {
                                TunnResult::WriteToNetwork(b) => {
                                    udp.send_to(b, from).await.unwrap();
                                    r = tunn.decapsulate(None, &[], &mut out);
                                }
                                TunnResult::WriteToTunnelV4(p, _) => {
                                    to_far_stack.send(p.to_vec()).unwrap();
                                    break;
                                }
                                _ => break,
                            }
                        }
                    }
                    p = far_from_stack.recv() => {
                        let p = p.unwrap();
                        if let (TunnResult::WriteToNetwork(b), Some(to)) = (tunn.encapsulate(&p, &mut out), client) {
                            udp.send_to(b, to).await.unwrap();
                        }
                    }
                }
            }
        });
        let device = Device {
            id: "d".into(),
            token: "t".into(),
            private_key: client_key,
            license: String::new(),
            v4: "10.9.0.2".into(),
            v6: String::new(),
            peer_key: PublicKey::from(&StaticSecret::from(server_key)).to_bytes(),
            host: String::new(),
            peer_v4: String::new(),
            peer_v6: String::new(),
            ports: vec![],
        };
        let stack = open_wireguard(&device, address, None).await.unwrap();
        let mut c = stack.connect("10.9.0.1:80".parse().unwrap()).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut served = tokio::time::timeout(Duration::from_secs(5), listener).await.unwrap().unwrap();
        c.write_all(b"GET").await.unwrap();
        let mut got = [0u8; 3];
        served.read_exact(&mut got).await.unwrap();
        served.write_all(b"200").await.unwrap();
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"200");
    }
}
