//! WARP for one process (the core's warp endpoint: h_profiles.go, chainWarpEndpointSource,
//! warpPeerEndpoint): its devices registered once per license and kept in a file of its own, the peer
//! the hop's source gives (Cloudflare's assigned one, the user's, or a scan's, the last one that
//! answered tried first), and for an app with no TUN a tunnel to it, WireGuard over UDP or MASQUE over
//! HTTP/2 or HTTP/3, with the user-space stack on it. The VPN service's engine takes its device and peer here.

use crate::awg::Awg;
use crate::fragment::Tricks;
use crate::chain::Hop;
use crate::acks::Up;
use crate::masque::Keys;
use crate::noise::Noise;
use crate::stack::Stack;
use crate::shape::Shape;
use tokio::time::Instant;
use crate::stealth::{self, Stealth, Veil};
use crate::warp::{Device, Scanner};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::{Receiver, Sender};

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
        let d = crate::warp::register(license, None, tricks).await?;
        let mut list: Vec<Value> = devices.iter().map(Device::to_json).collect();
        list.push(d.to_json());
        self.saved["devices"] = json!(list);
        self.save();
        Ok(d)
    }

    /// The device a link names, by its ID and token or its key alone: asked of Cloudflare once, then kept.
    async fn linked(&mut self, profile: &Value, tricks: &Tricks) -> Result<Device, String> {
        let text = |k: &str| profile[k].as_str().unwrap_or("").trim();
        let (id, token, license) = (text("id"), text("auth_token"), text("license"));
        if text("private_key").is_empty() {
            return self.device(license, tricks).await;
        }
        let private = crate::proton::key(text("private_key"))?;
        let mut linked = self.saved["linked"].as_array().cloned().unwrap_or_default();
        if let Some(d) = linked.iter().filter_map(Device::from_json).find(|d| d.private_key == private) {
            return Ok(d);
        }
        let d = if id.is_empty() || token.is_empty() {
            crate::warp::register(license, Some(private), tricks).await?
        } else {
            crate::warp::device(id, token, private, license, tricks).await?
        };
        linked.push(d.to_json());
        self.saved["linked"] = json!(linked);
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
        let device = crate::warp::register(license, None, tricks).await?;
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
            crate::dns::system(host.trim_matches(['[', ']']), port).await.ok().and_then(|a| a.into_iter().next()).ok_or(format!("WARP: no address for {host}"))?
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

/// A manual global MTU replaces automatic defaults and caps explicit profile values.
pub fn mtu(settings: &Value, profile: &Value, default: u16) -> Result<u16, String> {
    let global = match &settings["wireguard-mtu"] {
        Value::Null => 0,
        v => v.as_u64().filter(|&n| n == 0 || (1000..=1500).contains(&n))
            .ok_or("Global MTU must be 1000 to 1500 or Auto.")? as u16,
    };
    let specific = match &profile["mtu"] {
        Value::Null => 0,
        v => v.as_u64().filter(|&n| n == 0 || (1000..=9000).contains(&n))
            .ok_or("Invalid tunnel MTU.")? as u16,
    };
    Ok(match (global, specific) {
        (0, 0) => default,
        (0, n) | (n, 0) => n,
        (a, b) => a.min(b),
    })
}

/// Whether nobody chose one: it is measured (crate::packet::echoes).
pub fn auto_mtu(settings: &Value, profile: &Value) -> bool {
    mtu(settings, profile, 0) == Ok(0)
}

pub fn warp_mtu(settings: &Value) -> Result<u16, String> {
    mtu(settings, &settings["unblocker"]["warp"], LEAST)
}

/// An MTU every way takes, till a longer one is measured, and the least IPv6 works with.
pub const LEAST: u16 = 1280;

const DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

/// A connected WARP link. Its packets are unframed IP datagrams.
pub struct Packets {
    pub addresses: Vec<(IpAddr, u8)>,
    pub send: Sender<Vec<u8>>,
    pub receive: Receiver<Vec<u8>>,
    /// the longest packet found to get through; none where it was not looked for or no site answered
    pub mtu: Option<u16>,
}

/// The ends of a tunnel's packets that stay while one link takes over from another: what is to go, and what came.
type Ends = (Up, Sender<Vec<u8>>);

/// A link that is up. `carry` takes the packets until it is over, and gives their ends back.
pub(crate) struct Link {
    addresses: Vec<(IpAddr, u8)>,
    mtu: Option<u16>,
    carry: Box<dyn FnOnce(Ends) -> Pin<Box<dyn Future<Output = Ends> + Send>> + Send>,
}

impl Link {
    /// Its packets, which end with it.
    fn packets(self) -> Packets {
        let (packets, ends) = Packets::new(self.addresses, self.mtu);
        tokio::spawn(async move { drop((self.carry)(ends).await) });
        packets
    }
}

/// The link `open` makes, made again whenever it is over (the network changed, the server forgot it, a phone slept):
/// what runs on its packets goes on.
pub(crate) async fn kept<F>(open: impl Fn() -> F + Send + 'static) -> Result<Packets, String>
where
    F: Future<Output = Result<Link, String>> + Send + 'static,
{
    let link = open().await?;
    let (packets, ends) = Packets::new(link.addresses.clone(), link.mtu);
    let addresses = link.addresses.clone();
    tokio::spawn(keep(open, Some(link), addresses, ends, None));
    Ok(packets)
}

/// Keeps a link on `ends` until nothing sends on them any more, and tells how the first try went.
async fn keep<F>(open: impl Fn() -> F + Send + 'static, mut link: Option<Link>, addresses: Vec<(IpAddr, u8)>, mut ends: Ends, mut tell: Option<Sender<Result<(), String>>>)
where
    F: Future<Output = Result<Link, String>> + Send + 'static,
{
    let mut wait = if link.is_some() { 1 } else { 0 };
    loop {
        if let Some(link) = link.take() {
            ends = (link.carry)(ends).await;
            wait = 1;
        }
        if ends.0.packets.is_closed() {
            return;
        }
        rest(Duration::from_secs(wait)).await;
        wait = (wait * 2).clamp(1, 30);
        let opened = tokio::time::timeout(Duration::from_secs(75), open()).await.unwrap_or_else(|_| Err("no tunnel in 75 s".into()));
        if let Some(tell) = tell.take() {
            let _ = tell.send(opened.as_ref().map(|_| ()).map_err(Clone::clone)).await;
        }
        // other addresses would be of no use to the connections there are
        link = opened.ok().filter(|link| link.addresses == addresses);
    }
}

/// How long a WireGuard session lives, on both sides.
const SESSION: Duration = Duration::from_secs(180);

/// The time since boot, a suspend's too: Instant, and with it tokio's and WireGuard's timers, stands still in one.
pub fn boottime() -> Duration {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let now = {
        let mut at = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: a clock every Linux since 2.6.39 has, into a timespec of ours.
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut at) };
        Duration::new(at.tv_sec as u64, at.tv_nsec as u32)
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let now = crate::windows::boottime();
    #[cfg(test)]
    let now = now + tests::ASLEEP.get();
    now
}

/// Waits `time`, a suspend counted: a phone that wakes has waited enough.
pub async fn rest(time: Duration) {
    let since = boottime();
    while let Some(left) = time.checked_sub(boottime().saturating_sub(since)).filter(|left| !left.is_zero()) {
        tokio::time::sleep(left.min(Duration::from_secs(1))).await;
    }
}

impl Packets {
    fn new(addresses: Vec<(IpAddr, u8)>, mtu: Option<u16>) -> (Self, Ends) {
        let (send, up) = tokio::sync::mpsc::channel(crate::stack::PACKET_QUEUE);
        let (down, receive) = tokio::sync::mpsc::channel(crate::stack::PACKET_QUEUE);
        (Packets { addresses, send, receive, mtu }, (Up { packets: up, acks: Default::default() }, down))
    }

    fn stack(self, mtu: u16) -> Stack {
        Stack::new(&self.addresses, mtu, DNS, self.send, self.receive)
    }
}

/// A tunnel to WARP with a stack on it, for the settings `s` (the core's: its unblocker hop's "warp",
/// its noise, fingerprint and TLS tricks): over MASQUE or WireGuard. Its device is `store`'s.
pub async fn open(s: &Value, masque: bool, store: &mut Store) -> Result<Stack, String> {
    let link = open_packets(s, masque, store).await?;
    let mtu = mtu(s, &s["unblocker"]["warp"], link.mtu.unwrap_or(LEAST))?;
    Ok(link.stack(mtu))
}

/// Opens the same link for a caller that already has an IP interface.
pub async fn open_packets(s: &Value, masque: bool, store: &mut Store) -> Result<Packets, String> {
    Ok(via(s,masque,store,&Hop::plain(),false).await?.packets())
}

pub(crate) async fn via(s: &Value, masque: bool, store: &mut Store, hop: &Hop, nested: bool) -> Result<Link, String> {
    let w = s.get("unblocker").and_then(|u| u.get("warp")).cloned().unwrap_or(Value::Null);
    let license = w.get("license-key").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let (tricks, noise) = (Tricks::from_settings(s, false)?, crate::noise::from_settings(s)?);
    if masque {
        let keys = store.masque_keys(&license, &tricks).await?;
        return open_masque(s, &w, &keys, &tricks, noise.as_ref(), hop, nested).await;
    }
    let device = store.device(&license, &tricks).await?;
    let measure = !nested && auto_mtu(s, &w);
    warp_wireguard(w, &device, None, measure, noise.as_ref(), store, hop, nested).await
}

#[allow(clippy::too_many_arguments)]
async fn warp_wireguard(mut w: Value, device: &Device, awg: Option<Arc<Awg>>, measure: bool, noise: Option<&Noise>, store: &mut Store, hop: &Hop, nested: bool) -> Result<Link, String> {
    if nested && source(&w) == "scan" {
        w["endpoint"] = "profile".into();
    }
    // shortcut: the scan is plain WireGuard's, which WARP's servers answer; AmneziaWG's junk could go before each probe
    let to = peer(&w, device, noise, store, &plain_udp).await?;
    let keys = Keypair { private: device.private_key, public: device.peer_key, awg, measure, ..Default::default() };
    shaken(hop, to, &keys, device.addresses(), noise).await
}

/// Room in a tunnel's socket for a burst of a fast line, as wireguard-go: with the system's own size a connection's
/// packets are dropped. The memory is taken only for what waits. More than the system's limit is root's to have.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn roomy(socket: &impl std::os::fd::AsRawFd) {
    let size: libc::c_int = 7 << 20;
    // SAFETY: setsockopt with an int
    let set = |name| unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, name, (&raw const size).cast(), 4) == 0 };
    for (forced, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        let _ = set(forced) || set(plain);
    }
}

#[cfg(windows)]
pub fn roomy(socket: &impl crate::fd::AsRawFd) {
    use windows_sys::Win32::Networking::WinSock::{SO_RCVBUF, SO_SNDBUF, SOL_SOCKET};
    for name in [SO_RCVBUF, SO_SNDBUF] {
        let _ = crate::windows::set(socket.as_raw_fd(), SOL_SOCKET, name, 7 << 20);
    }
}

/// A UDP way to `to` through `hop`; `plain`: for WireGuard's own messages.
async fn udp(hop: &Hop, to: SocketAddr, plain: bool) -> Result<Wire, String> {
    if hop.tcp_only() {
        return Err("The hop before it carries TCP only".into());
    }
    if plain && let Some((write, receive, task)) = hop.frames(to) {
        return Ok(Wire::Stream(StreamWire { receive, write: Box::new(write), frame: Default::default(), task }));
    }
    let (socket, peer) = hop.socket(to).map_err(|e| e.to_string())?;
    roomy(&socket);
    socket.connect(peer).await.map_err(|e| e.to_string())?;
    Ok(Wire::Udp(socket))
}

/// What a link's `warp` or `masque` endpoint says of the way, as the settings of the built-in profile say it.
fn link_options(e: &Value) -> Value {
    let (m, tls) = (if e["type"] == "masque" { e } else { &e["masque"] }, if e["type"] == "masque" { &e["tls"] } else { &e["masque"]["tls"] });
    let mut w = json!({"masque": {"vhttp": m["vhttp"], "server-name": m["server_name"], "use-ipv6": m["use_ipv6"], "tls-insecure": tls["insecure"], "ech-enabled": tls["ech"]["enabled"]}});
    let ech: Vec<&str> = tls["ech"]["config"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    w["masque"]["ech-config"] = json!(ech.join("\n"));
    match e["server"].as_str().filter(|s| !s.is_empty()) {
        Some(server) => (w["clean-ip"], w["clean-port"]) = (server.into(), e["server_port"].clone()),
        None if e["scanner"]["enabled"] == false => w["endpoint"] = "profile".into(),
        None => {}
    }
    w
}

/// A link's own MASQUE device (option.MASQUEDeviceOptions): its key, addresses and edges.
fn link_keys(e: &Value) -> Result<Option<Keys>, String> {
    use btls::{ec::EcKey, pkey::PKey};
    let m = if e["type"] == "masque" { e } else { &e["masque"] };
    let d = &m["device"];
    let text = |k: &str| d[k].as_str().unwrap_or("").trim().to_string();
    if text("private_key").is_empty() {
        return Ok(None);
    }
    let der = |t: &str| {
        use base64::Engine;
        let text = t.lines().filter(|l| !l.starts_with("---")).collect::<String>().replace('-', "+").replace('_', "/");
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim().trim_end_matches('=')).ok()
    };
    let private = der(&text("private_key")).ok_or("MASQUE: a device key that is not base64")?;
    let private = match EcKey::private_key_from_der(&private) {
        Ok(_) => private,
        Err(_) => PKey::private_key_from_der(&private).and_then(|k| k.ec_key()).and_then(|k| k.private_key_to_der()).map_err(|_| "MASQUE: a device key it cannot read")?,
    };
    let pins = &m["tls"]["certificate_public_key_sha256"];
    let hashes: Vec<u8> = pins.as_array().into_iter().flatten().filter_map(Value::as_str).filter(|p| p.len() == 64)
        .flat_map(|p| (0..32).filter_map(|i| u8::from_str_radix(p.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Vec<_>>()).collect();
    let edge_key = if !hashes.is_empty() { Some(hashes) } else { der(&text("endpoint_public_key")).filter(|k| !k.is_empty()) };
    let edge_key = edge_key.or_else(|| crate::masque::unb64(crate::masque::EDGE_KEY)).ok_or("MASQUE: no edge key")?;
    Ok(Some(Keys { private, edge_key, v4: text("ipv4"), v6: text("ipv6"), edge_v4: text("endpoint_v4"), edge_v6: text("endpoint_v6"), edge_h2: text("endpoint_h2_v4") }))
}

/// Whether a link's endpoint is MASQUE's, WireGuard's, or the first of them that opens.
fn link_mode(e: &Value) -> Result<Option<bool>, String> {
    match e["mode"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
        _ if e["type"] == "masque" => Ok(Some(true)),
        "masque" => Ok(Some(true)),
        "" => Ok(Some(e["masque"].as_object().is_some_and(|m| !m.is_empty()))),
        "wg" | "wireguard" | "warp" | "awg" | "amneziawg" => Ok(Some(false)),
        "auto" => Ok(None),
        other => Err(format!("WARP: the mode {other}")),
    }
}

/// A profile's `warp` or `masque` endpoint: a link's WARP, with its own device when it has one.
async fn link(e: &Value, s: &Value, store: &mut Store, hop: &Hop, nested: bool) -> Result<Link, String> {
    let (tricks, noise) = (Tricks::from_settings(s, false)?, crate::noise::from_settings(s)?);
    let (w, awg) = (link_options(e), Awg::parse(&e["awg"])?);
    let mut why = String::new();
    let mode = link_mode(e)?;
    if mode != Some(true) {
        let opened = async {
            let device = store.linked(&e["profile"], &tricks).await?;
            warp_wireguard(w.clone(), &device, awg, !nested && auto_mtu(s, e), noise.as_ref(), store, hop, nested).await
        };
        match opened.await {
            Err(e) if mode.is_none() => why = format!("{e}; "),
            opened => return opened,
        }
    }
    let opened = match link_keys(e)? {
        Some(keys) => {
            let mut keys = keys;
            for edge in [&mut keys.edge_v4, &mut keys.edge_v6, &mut keys.edge_h2] {
                // a server by its name
                if !edge.is_empty() && edge.parse::<SocketAddr>().is_err() && edge.parse::<IpAddr>().is_err() {
                    let (name, port) = edge.rsplit_once(':').and_then(|(name, port)| Some((name, port.parse().ok()?))).unwrap_or((edge.as_str(), 443));
                    let to = crate::dns::system(name, port).await.ok().and_then(|a| a.into_iter().next()).ok_or(format!("No address for {name}"))?;
                    *edge = to.to_string();
                }
            }
            open_masque(s, &w, &keys, &tricks, noise.as_ref(), hop, nested).await
        }
        None => Err(String::new()),
    };
    match opened {
        // Cloudflare knows the link's device no more, or it has none: one of ours
        Err(e2) if e["type"] != "masque" && (e2.is_empty() || e2.contains("the edge answered 4")) => {
            let license = e["profile"]["license"].as_str().unwrap_or("").trim();
            let keys = store.masque_keys(license, &tricks).await?;
            open_masque(s, &w, &keys, &tricks, noise.as_ref(), hop, nested).await
        }
        opened => opened,
    }.map_err(|e| format!("{why}{e}"))
}

/// WireGuard to `to` over UDP, the noise before each handshake; the stack once the handshake is done.
#[cfg(test)]
async fn open_wireguard(device: &Device, to: SocketAddr, noise: Option<&Noise>) -> Result<Packets, String> {
    let socket = plain_udp(to).map_err(|e| format!("WARP: {e}"))?;
    socket.connect(to).await.map_err(|e| format!("WARP: {to}: {e}"))?;
    let keys = Keypair { private: device.private_key, public: device.peer_key, ..Default::default() };
    wireguard(Wire::Udp(socket), &keys, device.addresses(), noise, QUICK)
        .await.map(Link::packets).map_err(|e| format!("WARP: {to}: {e}"))
}

/// Proton's UDP, TCP and Stealth all carry the same WireGuard packets.
pub async fn open_proton(settings: &Value) -> Result<Packets, String> {
    Ok(proton_via(settings,&Hop::plain()).await?.packets())
}

pub(crate) async fn proton_via(settings:&Value,hop:&Hop)->Result<Link,String>{
    use crate::proton::{self, Transport};
    let options = &settings["proton"];
    let noise = crate::noise::from_settings(settings)?;
    let private = proton::key(options["private-key"].as_str().unwrap_or_default())
        .map_err(|_| "Proton: sign in to obtain a VPN certificate.")?;
    let mut error = String::new();
    for (_, peer) in proton::ways(settings)? {
        if hop.tcp_only() && peer.transport == Transport::Udp {
            error = "The hop before it carries TCP only: choose TCP or Stealth".into();
            continue;
        }
        let attempt = async {
            let address = crate::dns::system(&peer.host, peer.port).await
                .map_err(|e| e.to_string())?.into_iter().next().ok_or("No Proton server address.")?;
            let link = if peer.transport == Transport::Udp {
                udp(hop, address, true).await?
            } else {
                let tls = peer.hello.map(|hello| (peer.server_name.as_str(), hello));
                let open = || async { crate::tunsafe::open((hop.dial())(address).await?, tls, &peer.tricks).await };
                Wire::framed(crate::spoof::again(open).await.map_err(|e| e.to_string())?, Default::default())
            };
            let addresses = vec![("10.2.0.2".parse().unwrap(), 32), ("2a07:b944::2:2".parse().unwrap(), 128)];
            let noise = if peer.transport == Transport::Udp { noise.as_ref() } else { None };
            // a stream takes any length: what goes in one packet is the server's side to say, whatever hop is before
            let measure = (hop.here().is_some() || peer.transport != Transport::Udp) && auto_mtu(settings, &Value::Null);
            let keys = Keypair { private, public: peer.public_key, measure, ..Default::default() };
            wireguard(link, &keys, addresses, noise, patience(hop)).await
        };
        match tokio::time::timeout(patience(hop).within + Duration::from_secs(1), attempt).await {
            Ok(Ok(link)) => return Ok(link),
            Ok(Err(e)) => error = format!("{} ({})", proton::SILENT, e.trim_end_matches('.')),
            Err(_) => error = proton::SILENT.into(),
        }
    }
    Err(format!("Proton: {error}"))
}

/// A server of a WireGuard config, and the addresses behind it.
struct Peer {
    keys: Keypair,
    server: String,
    port: u16,
    allowed: Vec<(IpAddr, u8)>,
}

/// A profile's WireGuard endpoint.
struct WireGuard {
    addresses: Vec<(IpAddr, u8)>,
    peers: Vec<Peer>,
    /// Jiyu's own server
    stealth: Option<Stealth>,
}

/// The WARP scanner's names for a server to be found
fn any_server(server: &str) -> bool {
    matches!(server.to_ascii_lowercase().as_str(), "" | "auto" | "auto4" | "auto6" | "default" | "random")
}

fn prefix(v: &Value) -> Option<(IpAddr, u8)> {
    let text = v.as_str()?.trim();
    let (ip, bits) = text.split_once('/').unwrap_or((text, ""));
    let ip: IpAddr = ip.parse().ok()?;
    let most = if ip.is_ipv4() { 32 } else { 128 };
    let bits = if bits.is_empty() { most } else { bits.parse().ok()? };
    (bits <= most).then_some((ip, bits))
}

impl WireGuard {
    fn read(e: &Value) -> Result<WireGuard, String> {
        let list = |v: &Value| match v {
            Value::Array(a) => a.clone(),
            Value::Null => vec![],
            one => vec![one.clone()],
        };
        let known = ["type", "tag", "address", "private_key", "peers", "mtu", "noise", "system", "name", "listen_port", "workers", "awg", "stealth", "detour", "udp_timeout", "mtu_discovery"];
        if let Some(other) = e.as_object().and_then(|o| o.keys().find(|k| !known.contains(&k.as_str()))) {
            return Err(format!("Not supported here: WireGuard's {other}"));
        }
        let private = crate::proton::key(e["private_key"].as_str().unwrap_or(""))?;
        let (awg, stealth) = (Awg::parse(&e["awg"])?, Stealth::parse(&e["stealth"])?);
        if awg.is_some() && stealth.is_some() {
            return Err("Jiyu Stealth with AmneziaWG's options".into());
        }
        let addresses = list(&e["address"]).iter().map(prefix).collect::<Option<Vec<_>>>().ok_or("Invalid WireGuard address")?;
        if addresses.is_empty() {
            return Err("WireGuard requires an address".into());
        }
        let mut peers = vec![];
        for p in list(&e["peers"]) {
            let text = |k: &str| p[k].as_str().unwrap_or("").trim().to_string();
            let public = crate::proton::key(&text("public_key"))?;
            let port = p["port"].as_u64().and_then(|v| u16::try_from(v).ok()).unwrap_or(0);
            let server = text("address");
            // one with no address calls us, which it cannot here; WARP's is looked for
            if (any_server(&server) || port == 0) && text("public_key") != crate::warp::PEER_KEY {
                continue;
            }
            let psk = Some(text("pre_shared_key")).filter(|k| !k.is_empty()).or_else(|| Some(text("preshared_key")).filter(|k| !k.is_empty()));
            let psk = psk.map(|k| crate::proton::key(&k)).transpose()?;
            let reserved = match &list(&p["reserved"])[..] {
                [] => None,
                bytes => Some(bytes.iter().filter_map(|v| u8::try_from(v.as_u64()?).ok()).collect::<Vec<_>>().try_into().map_err(|_| "Invalid WireGuard reserved bytes")?),
            };
            if reserved.is_some() && awg.as_ref().is_some_and(|a| !a.takes_reserved()) {
                return Err("AmneziaWG with WireGuard reserved bytes, which its padding or headers leave no room for".into());
            }
            let mut allowed = list(&p["allowed_ips"]).iter().map(prefix).collect::<Option<Vec<_>>>().ok_or("Invalid WireGuard allowed addresses")?;
            if allowed.is_empty() {
                allowed = vec![(Ipv4Addr::UNSPECIFIED.into(), 0), (Ipv6Addr::UNSPECIFIED.into(), 0)];
            }
            let veil = stealth.as_ref().filter(|s| s.way == stealth::Way::Udp).map(|_| Arc::new(Veil::new(&public)));
            peers.push(Peer { keys: Keypair { private, public, psk, reserved, awg: awg.clone(), veil, ..Default::default() }, server, port, allowed });
        }
        if peers.is_empty() {
            return Err("WireGuard without a server's address".into());
        }
        Ok(WireGuard { addresses, peers, stealth })
    }

    /// Whose address it is: the narrowest prefix's, as WireGuard's routing.
    fn peer_of(&self, ip: IpAddr) -> Option<usize> {
        let within = |(base, bits): &(IpAddr, u8)| match (base, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => u32::from(*a).checked_shr(32 - u32::from(*bits)) == u32::from(b).checked_shr(32 - u32::from(*bits)),
            (IpAddr::V6(a), IpAddr::V6(b)) => u128::from(*a).checked_shr(128 - u32::from(*bits)) == u128::from(b).checked_shr(128 - u32::from(*bits)),
            _ => false,
        };
        let every = self.peers.iter().enumerate().flat_map(|(i, p)| p.allowed.iter().map(move |a| (i, a)));
        every.filter(|(_, a)| within(a)).max_by_key(|(i, a)| (a.1, std::cmp::Reverse(*i))).map(|(i, _)| i)
    }

    async fn open(&self, peer: usize, place: &Place) -> Result<Link, String> {
        let Peer { keys, server, port, .. } = &self.peers[peer];
        let noise = crate::noise::from_settings(&place.settings)?;
        // Jiyu Stealth begins as a call does, before which nothing goes
        let noise = if keys.awg.is_some() || keys.veil.is_some() { None } else { noise.as_ref() };
        let to = if any_server(server) || *port == 0 {
            // WARP's config with no server of its own
            let mut device = Device { private_key: keys.private, peer_key: keys.public, ..Default::default() };
            device.host = "engage.cloudflareclient.com:2408".into();
            device.peer_v4 = "162.159.192.1".into();
            let w = if place.nested { json!({"endpoint": "profile"}) } else { Value::Null };
            self::peer(&w, &device, noise, &mut Store::open(place.store.clone()), &plain_udp).await?
        } else {
            let ips = match server.trim_matches(['[', ']']).parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => crate::dns::lookup(&place.servers, server).await?,
            };
            SocketAddr::new(*ips.first().ok_or("No WireGuard address")?, *port)
        };
        if let Some(stealth) = self.stealth.as_ref().filter(|s| s.way != stealth::Way::Udp) {
            return wireguard(stream(stealth, server, to, &keys.public, place).await?, keys, self.addresses.clone(), None, patience(&place.hop)).await;
        }
        let before = keys.bare.load(Ordering::Relaxed);
        let link = shaken(&place.hop, to, keys, self.addresses.clone(), noise).await;
        if link.is_ok() && !before && keys.bare.load(Ordering::Relaxed) {
            (place.log)(2, "AmneziaWG: the server answers without I1 to I5: this network drops what they look like".into());
        }
        link
    }
}

/// Jiyu Stealth over TCP to `to`, `server`'s address: the frames in a browser's TLS, which nothing verifies but WireGuard's own keys, or in
/// a Worker's WebSocket.
async fn stream(stealth: &Stealth, server: &str, to: SocketAddr, public: &[u8; 32], place: &Place) -> Result<Wire, String> {
    use crate::v2ray::{Outbound, Tls, Transport};
    let hello = crate::tls::hello(place.settings["tls-fingerprint"].as_str().unwrap_or(""));
    let tricks = Tricks::from_settings(&place.settings, false)?;
    let host = Some(stealth.host.as_str()).filter(|h| !h.is_empty());
    let ends = if stealth.way == stealth::Way::Worker {
        let host = host.unwrap_or(server).to_string();
        let tls = Tls { server_name: host.clone(), insecure: false, hello, tricks, ech: None, reality: None, pins: vec![] };
        let transport = Transport::WebSocket { path: stealth::path(public), host, headers: vec![], early: None };
        let socket = Outbound::new(vec![to], Some(tls), transport, crate::roam::little_waits(place.hop.dial())).open().await.map_err(|e| e.to_string())?;
        let (read, write) = tokio::io::split(socket);
        (Box::new(tokio::io::BufReader::with_capacity(1 << 16, read)) as crate::tunsafe::Reader, Box::new(write) as crate::tunsafe::Writer)
    } else {
        let name = host.unwrap_or_else(|| crate::proton::server_name(&to.to_string()));
        let open = || async { crate::tunsafe::open((place.hop.dial())(to).await?, Some((name, hello)), &tricks).await };
        crate::spoof::again(open).await.map_err(|e| e.to_string())?
    };
    Ok(Wire::framed(ends, crate::tunsafe::Send::padded()))
}

/// Where a config's endpoint is opened: through what, with which settings, and what looks its server up.
#[derive(Clone)]
pub(crate) struct Place {
    pub hop: Hop,
    pub settings: Arc<Value>,
    pub servers: [Arc<crate::dns::Client>; 2],
    /// WARP's devices
    pub store: PathBuf,
    /// not the first hop
    pub nested: bool,
    pub log: crate::chain::Log,
}

/// Whether a profile's endpoint is one of these, which `endpoint` opens.
pub(crate) fn check(e: &Value) -> Result<(), String> {
    if e["type"] == "wireguard" {
        return WireGuard::read(e).map(|_| ());
    }
    link_mode(e)?;
    Awg::parse(&e["awg"])?;
    crate::masque::Options::from_settings(&link_options(e)["masque"])?;
    if link_keys(e)?.is_none() && e["type"] == "masque" {
        return Err("MASQUE without a device key".into());
    }
    Ok(())
}

/// The packets of a profile's WireGuard, AmneziaWG, WARP or MASQUE endpoint, its links made again whenever they are over.
pub(crate) async fn endpoint(e: &Value, place: Place) -> Result<Packets, String> {
    if e["type"] != "wireguard" {
        let e = Arc::new(e.clone());
        return kept(move || {
            let (e, place) = (e.clone(), place.clone());
            async move { link(&e, &place.settings, &mut Store::open(place.store.clone()), &place.hop, place.nested).await }
        }).await;
    }
    let mut config = WireGuard::read(e)?;
    if let [one] = &mut config.peers[..] {
        one.keys.measure = !place.nested && auto_mtu(&place.settings, e);
    }
    let config = Arc::new(config);
    let open = |peer: usize| {
        let (config, place) = (config.clone(), place.clone());
        move || {
            let (config, place) = (config.clone(), place.clone());
            async move { config.open(peer, &place).await }
        }
    };
    if let [Peer { allowed, .. }] = &config.peers[..] && allowed.iter().any(|a| a.1 == 0 && a.0.is_ipv4()) {
        return kept(open(0)).await;
    }
    let (packets, (mut up, down)) = Packets::new(config.addresses.clone(), None);
    let (tell, mut told) = tokio::sync::mpsc::channel(config.peers.len());
    let mut ways = vec![];
    for i in 0..config.peers.len() {
        let (mut link, ends) = Packets::new(vec![], None);
        tokio::spawn(keep(open(i), None, config.addresses.clone(), ends, Some(tell.clone())));
        ways.push(link.send);
        let (config, down) = (config.clone(), down.clone());
        tokio::spawn(async move {
            while let Some(packet) = link.receive.recv().await {
                if crate::packet::ends(&packet).and_then(|(from, _)| config.peer_of(from)) == Some(i) {
                    let _ = down.try_send(packet);
                }
            }
        });
    }
    drop(tell);
    let routes = config.clone();
    tokio::spawn(async move {
        while let Some(packet) = up.packets.recv().await {
            if let Some(i) = crate::packet::ends(&packet).and_then(|(_, to)| routes.peer_of(to)) {
                let _ = ways[i].try_send(packet);
            }
        }
    });
    // up with the first of them; the others go on trying
    let mut why = String::new();
    for _ in 0..config.peers.len() {
        match told.recv().await {
            Some(Ok(())) => return Ok(packets),
            Some(Err(e)) => why = e,
            None => break,
        }
    }
    Err(why)
}

enum Wire {
    Udp(tokio::net::UdpSocket),
    Stream(StreamWire),
}

struct StreamWire {
    receive: tokio::sync::mpsc::Receiver<Vec<u8>>,
    write: crate::tunsafe::Writer,
    frame: crate::tunsafe::Send,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StreamWire {
    fn drop(&mut self) { self.task.abort(); }
}

impl Wire {
    /// TunSafe's frames on a stream.
    fn framed((mut read, write): (crate::tunsafe::Reader, crate::tunsafe::Writer), frame: crate::tunsafe::Send) -> Wire {
        let (send, receive) = tokio::sync::mpsc::channel(32);
        let task = tokio::spawn(async move {
            let mut framer = crate::tunsafe::Receive::default();
            while let Ok(frame) = framer.packet(&mut read).await {
                if send.send(frame).await.is_err() { break }
            }
        });
        Wire::Stream(StreamWire { receive, write, frame, task })
    }

    async fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        match self {
            Self::Udp(socket) => socket.send(packet).await.map(|_| ()),
            Self::Stream(link) => {
                link.write.write_all(&link.frame.frame(packet)).await?;
                link.write.flush().await
            }
        }
    }

    async fn recv(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.recv(buffer).await,
            Self::Stream(link) => {
                let packet = link.receive.recv().await.ok_or(std::io::ErrorKind::UnexpectedEof)?;
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            }
        }
    }
}

/// The initiations with no answer after which a link is over: every 5 s, then a new socket, so a new flow to a filter.
pub const TRIES: u32 = 3;
/// Of Jiyu's own server
pub const SILENT: &str = "the Jiyu server does not answer. This network may filter it, or it is of another version than this app: update both";
/// How long the first handshake is tried for, an initiation a second
pub const SHAKE: Duration = Duration::from_secs(6);

/// How often the first handshake goes, and for how long it is tried. Of the initiations sent only the last two's answers are taken, so
/// where an answer takes seconds (`slow`) the next is not to go before it; and there nothing is sent only to be heard, as it costs.
#[derive(Clone, Copy)]
struct Patience {
    again: Duration,
    within: Duration,
    slow: bool,
}
const QUICK: Patience = Patience { again: Duration::from_secs(1), within: SHAKE, slow: false };
fn patience(hop: &Hop) -> Patience {
    if hop.slow() { Patience { again: Duration::from_secs(5), within: Duration::from_secs(30), slow: true } } else { QUICK }
}

/// A tunnel's keys, and what its messages are on the wire.
#[derive(Default)]
struct Keypair {
    private: [u8; 32],
    public: [u8; 32],
    psk: Option<[u8; 32]>,
    reserved: Option<[u8; 3]>,
    awg: Option<Arc<Awg>>,
    /// Jiyu Stealth's over UDP
    veil: Option<Arc<Veil>>,
    /// AmneziaWG's special packets are left out, as they were when the server answered last
    bare: AtomicBool,
    /// the longest packet is looked for
    measure: bool,
}

/// WireGuard's messages on a wire, or AmneziaWG's, or Jiyu Stealth's.
struct Messages {
    wire: Wire,
    noise: Option<Noise>,
    reserved: Option<[u8; 3]>,
    awg: Option<crate::awg::Session>,
    veil: Option<Arc<Veil>>,
    dressed: Vec<u8>,
    /// the initiations sent since the last answer
    unanswered: u32,
    /// nothing goes only to be heard (`Patience`)
    slow: bool,
}

impl Messages {
    /// The noise goes before every initiation, whatever made it: the first, a new key's, one after a phone's sleep.
    async fn send(&mut self, message: &mut [u8]) -> std::io::Result<()> {
        if message.first() == Some(&1) {
            self.unanswered += 1;
            let junk = self.awg.as_ref().map(|a| a.junk().into_iter().map(|p| (p, 0)).collect());
            for (packet, delay) in junk.or_else(|| self.noise.as_ref().map(Noise::build)).unwrap_or_default() {
                // a lost fake packet is no loss
                let _ = self.wire.send(&packet).await;
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
                }
            }
        }
        if self.awg.is_none() && self.veil.is_none() {
            reserve(self.reserved, message);
            return self.wire.send(message).await;
        }
        let mut dressed = std::mem::take(&mut self.dressed);
        self.dress(message, &mut dressed);
        let sent = self.wire.send(&dressed).await;
        self.dressed = dressed;
        sent
    }

    /// `message` as it goes on the wire, in `out`.
    fn dress(&mut self, message: &[u8], out: &mut Vec<u8>) {
        if let Some(veil) = &self.veil {
            return veil.seal(message, out);
        }
        match &mut self.awg {
            Some(awg) => awg.seal(message, out),
            None => {
                out.clear();
                out.extend_from_slice(message);
            }
        }
        reserve(self.reserved, out);
    }

    /// The next message, at the start of `buf`.
    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.wire.recv(buf).await?;
            if self.reserved.is_some() && n >= 4 {
                buf[1..4].fill(0);
            }
            if let Some(veil) = &self.veil {
                if veil.open(&buf[..n], &mut self.dressed) {
                    buf[..self.dressed.len()].copy_from_slice(&self.dressed);
                    return Ok(self.dressed.len());
                }
                continue;
            }
            let Some(awg) = &mut self.awg else { return Ok(n) };
            if let Some(at) = awg.open(&mut buf[..n]) {
                let size = at.len();
                buf.copy_within(at, 0);
                return Ok(size);
            }
        }
    }
}

fn reserve(reserved: Option<[u8; 3]>, message: &mut [u8]) {
    if let Some(r) = reserved && message.len() >= 4 {
        message[1..4].copy_from_slice(&r);
    }
}

pub(crate) const BATCH: usize = 16;

#[cfg_attr(windows, allow(unused_mut))]
pub(crate) async fn send_batch(socket: &tokio::net::UdpSocket, mut packets: &[impl std::ops::Deref<Target = [u8]>]) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    while packets.len() > 1 {
        use std::os::fd::AsRawFd;
        socket.writable().await?;
        let result = socket.try_io(tokio::io::Interest::WRITABLE, || {
            let mut iov = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; BATCH];
            // SAFETY: zeroed headers have no address or ancillary data on a connected socket.
            let mut messages: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
            for (i, packet) in packets.iter().enumerate() {
                iov[i].iov_base = packet.as_ptr().cast_mut().cast();
                iov[i].iov_len = packet.len();
                messages[i].msg_hdr.msg_iov = &mut iov[i];
                messages[i].msg_hdr.msg_iovlen = 1;
            }
            // SAFETY: the headers, iovecs and packet bytes live through this synchronous call.
            let sent = unsafe { libc::sendmmsg(socket.as_raw_fd(), messages.as_mut_ptr(), packets.len() as _, 0) };
            if sent < 0 { Err(std::io::Error::last_os_error()) } else { Ok(sent as usize) }
        });
        match result {
            Ok(0) => break,
            Ok(sent) => packets = &packets[sent..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    for packet in packets {
        socket.send(packet).await?;
    }
    Ok(())
}

/// WireGuard to `to`; AmneziaWG as its config says, and where that brings no answer without its special packets, in turns, each
/// on a flow of its own: what they look like may be the very thing a filter drops, and the server knows nothing of them.
async fn shaken(hop: &Hop, to: SocketAddr, keys: &Keypair, addresses: Vec<(IpAddr, u8)>, noise: Option<&Noise>) -> Result<Link, String> {
    if !keys.awg.as_ref().is_some_and(|a| a.pretends()) {
        return wireguard(udp(hop, to, keys.awg.is_none() && keys.veil.is_none()).await?, keys, addresses, noise, patience(hop)).await;
    }
    let mut why = String::new();
    let patience = patience(hop);
    for times in [1, 1, 2, 2] {
        match wireguard(udp(hop, to, false).await?, keys, addresses.clone(), noise, Patience { within: patience.again * times, ..patience }).await {
            Ok(link) => return Ok(link),
            Err(e) => why = e,
        }
        keys.bare.fetch_xor(true, Ordering::Relaxed);
    }
    Err(why)
}

async fn wireguard(wire: Wire, keys: &Keypair, addresses: Vec<(IpAddr, u8)>, noise: Option<&Noise>, Patience { again, within, slow }: Patience) -> Result<Link, String> {
    if let (Some(veil), Wire::Udp(socket)) = (&keys.veil, &wire) {
        veil.join(socket, slow).await.map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { SILENT.into() } else { e.to_string() })?;
    }
    let mut index = [0u8; 4];
    let _ = getrandom::fill(&mut index);
    let own = StaticSecret::from(keys.private);
    let awg = keys.awg.as_ref().map(|a| crate::awg::Session::new(a.clone(), &keys.public, PublicKey::from(&own).as_bytes(), keys.bare.load(Ordering::Relaxed)));
    let rekey = keys.awg.as_ref().and_then(|a| a.rekey());
    // the veil has its own, at no regular time
    let keepalive = (keys.veil.is_none() && !slow).then_some(crate::warp::KEEPALIVE);
    let mut tunn = Tunn::new(own, PublicKey::from(keys.public), keys.psk, keepalive, u32::from_le_bytes(index) >> 8, None);
    let mut messages = Messages { wire, noise: noise.cloned(), reserved: keys.reserved, awg, veil: keys.veil.clone(), dressed: Vec::new(), unanswered: 0, slow };
    let (mut out, mut buf) = (vec![0u8; 65536 + 64], vec![0u8; 65536]);
    // the handshake, sent again after each `again`
    let shake = async {
        loop {
            if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, true) {
                messages.send(b).await.map_err(|e| e.to_string())?;
            }
            let answer = tokio::time::timeout(again, messages.recv(&mut buf)).await;
            let Ok(n) = answer else { continue };
            let n = n.map_err(|e| e.to_string())?;
            if let TunnResult::WriteToNetwork(b) = tunn.decapsulate(None, &buf[..n], &mut out) {
                messages.send(b).await.map_err(|e| e.to_string())?;
            }
            if tunn.stats().0.is_some() {
                return Ok::<(), String>(());
            }
        }
    };
    tokio::time::timeout(within, shake).await.map_err(|_| "No answer to WireGuard's handshake.")??;
    messages.unanswered = 0;
    let src = addresses.iter().find_map(|a| match a.0 { IpAddr::V4(v4) => Some(v4), _ => None });
    let mtu = match src { Some(src) if keys.measure => measured(&mut tunn, &mut messages, src).await, _ => None };
    // another hop's datagrams are handed over on this host: how fast they go is that one's to say
    let straight = matches!(&messages.wire, Wire::Udp(socket) if socket.peer_addr().is_ok_and(|to| !to.ip().is_loopback()));
    let shape = src.filter(|_| straight && crate::congestion::smooth_upload()).map(|src| (Shape::default(), src));
    let carry = move |(mut up, down): Ends| -> Pin<Box<dyn Future<Output = Ends> + Send>> {
        Box::pin(async move {
            carry(tunn, messages, rekey, shape, &mut up, &down).await;
            (up, down)
        })
    };
    Ok(Link { addresses, mtu, carry: Box::new(carry) })
}

/// The longest packet that goes through the new tunnel and comes back.
async fn measured(tunn: &mut Tunn, messages: &mut Messages, src: Ipv4Addr) -> Option<u16> {
    let (mut out, mut buf) = (vec![0u8; 65536 + 64], vec![0u8; 65536]);
    for echo in crate::packet::echoes(src) {
        // each time, as a router's word on the last one would be this one's error
        if let Wire::Udp(socket) = &messages.wire { crate::packet::in_one_piece(socket, true) }
        if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&echo, &mut out) {
            // one longer than this device's own network takes is one lost
            let _ = messages.send(b).await;
        }
    }
    let mut found = crate::packet::Longest::new();
    while let Ok(n) = tokio::time::timeout_at(found.until, messages.recv(&mut buf)).await {
        let n = match n {
            Ok(n) => n,
            // a router's word on a long one
            Err(e) if e.raw_os_error() == Some(crate::packet::TOO_LONG) => continue,
            Err(_) => break,
        };
        if let TunnResult::WriteToTunnelV4(p, _) = tunn.decapsulate(None, &buf[..n], &mut out)
            && let Some(size) = crate::packet::echoed(p) && !found.came(size) { break }
    }
    if let Wire::Udp(socket) = &messages.wire { crate::packet::in_one_piece(socket, false) }
    found.most
}

/// `carry` on a stream (Proton's TCP and Stealth, any through a proxy): it reads on while a write waits for the line.
async fn carry_stream(mut tunn: Tunn, mut unanswered: u32, reserved: Option<[u8; 3]>, link: &mut StreamWire, up: &mut Up, down: &Sender<Vec<u8>>) {
    use crate::tunsafe::{SOME, Waiting};
    use tokio::io::AsyncWriteExt;
    let mut out = vec![0u8; 65536 + 64];
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let (mut plain, mut waiting) = (Vec::with_capacity(64), Waiting::default());
    // encrypted, in the stream's order, and how much of it is written
    let (mut frames, mut written) = (Vec::<u8>::with_capacity(2 * SOME), 0);
    // a Worker's WebSocket keeps small writes till then: once nothing more waits
    let mut flushed = true;
    let mut shaken = boottime();
    loop {
        if written == frames.len() {
            frames.clear();
            written = 0;
            while frames.len() < SOME && let Some(packet) = waiting.next() {
                if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&packet, &mut out) {
                    // with no session it is an initiation
                    unanswered += u32::from(b.first() == Some(&1));
                    reserve(reserved, b);
                    link.frame.frame_into(b, &mut frames);
                }
            }
        }
        let (held, write, due) = (waiting.held, &mut link.write, written < frames.len());
        tokio::select! {
            count = up.recv_many(&mut plain, 64) => {
                if count == 0 { return }
                for packet in plain.drain(..) {
                    waiting.put(packet, 0, crate::congestion::fewer_acks());
                }
            }
            n = async { if due { write.write(&frames[written..]).await } else { write.flush().await.map(|()| 0) } }, if due || !flushed => match n {
                Ok(n) if n > 0 => (written, flushed) = (written + n, false),
                Ok(_) if !due => flushed = true,
                _ => return,
            },
            () = async { tokio::time::sleep_until(held.unwrap()).await }, if held.is_some() && frames.is_empty() => {}
            packet = link.receive.recv() => {
                let Some(mut packet) = packet else { return };
                if reserved.is_some() && packet.len() >= 4 {
                    packet[1..4].fill(0);
                }
                let mut r = tunn.decapsulate(None, &packet, &mut out);
                if matches!(packet.first(), Some(1 | 2)) && matches!(r, TunnResult::WriteToNetwork(_)) {
                    unanswered = 0;
                    shaken = boottime();
                }
                loop {
                    match r {
                        TunnResult::WriteToNetwork(b) => {
                            reserve(reserved, b);
                            link.frame.frame_into(b, &mut frames);
                            r = tunn.decapsulate(None, &[], &mut out);
                        }
                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                            let _ = down.try_send(p.to_vec());
                            break;
                        }
                        _ => break,
                    }
                }
            }
            _ = tick.tick() => {
                if slept(&tunn, shaken) { return }
                if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut out) {
                    if b.first() == Some(&1) {
                        if unanswered >= TRIES { return }
                        unanswered += 1;
                    }
                    reserve(reserved, b);
                    link.frame.frame_into(b, &mut frames);
                }
            }
        }
    }
}

/// Whether the session's life passed in a sleep, which its own timers did not see: the server has dropped it.
pub fn slept(tunn: &Tunn, shaken: Duration) -> bool {
    boottime().saturating_sub(shaken) >= SESSION && tunn.stats().0.is_some_and(|age| age < SESSION)
}

/// The packets both ways, until the link is over: its socket failed, the server no longer answers, or the device slept
/// through the session's life.
async fn carry(mut tunn: Tunn, mut messages: Messages, rekey: Option<Duration>, shape: Option<(Shape, Ipv4Addr)>, up: &mut Up, down: &Sender<Vec<u8>>) {
    if let Wire::Stream(link) = &mut messages.wire {
        return carry_stream(tunn, messages.unanswered, messages.reserved, link, up, down).await;
    }
    let (mut out, mut buf) = (vec![0u8; 65536 + 64], vec![0u8; 65536]);
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut plain = Vec::with_capacity(BATCH);
    let mut encrypted: [Vec<u8>; BATCH] = std::array::from_fn(|_| Vec::new());
    let mut shaken = boottime();
    // what waits its turn while the line is a slow one
    let (shape, mut waiting) = (shape.as_ref(), crate::tunsafe::Waiting::default());
    loop {
        let pause = waiting.pause().map(|held| held.max(shape.and_then(|(shape, _)| shape.wait(Instant::now(), true)).unwrap_or_default()));
        tokio::select! {
            count = up.recv_many(&mut plain, BATCH) => {
                if count == 0 { return }
                if shape.is_some_and(|(shape, _)| shape.on()) {
                    plain.drain(..).for_each(|packet| waiting.put(packet, 0, crate::congestion::fewer_acks()));
                }
            }
            () = tokio::time::sleep(pause.unwrap_or_default()), if pause.is_some() => {
                let mut size = 0;
                while size < crate::tunsafe::SOME && plain.len() < BATCH && let Some(packet) = waiting.next() {
                    size += packet.len();
                    plain.push(packet);
                }
            }
            n = messages.recv(&mut buf) => {
                let Ok(n) = n else { return };
                let mut r = tunn.decapsulate(None, &buf[..n], &mut out);
                if n > 0 && matches!(buf[0], 1 | 2) && matches!(r, TunnResult::WriteToNetwork(_)) {
                    messages.unanswered = 0;
                    shaken = boottime();
                }
                loop {
                    match r {
                        TunnResult::WriteToNetwork(b) => {
                            if messages.send(b).await.is_err() { return }
                            r = tunn.decapsulate(None, &[], &mut out);
                        }
                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                            match shape.zip(crate::packet::answered(p)) {
                                Some(((shape, _), number)) => shape.came(number, Instant::now()),
                                None => drop(down.try_send(p.to_vec())),
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
            _ = tick.tick() => {
                if slept(&tunn, shaken) { return }
                let due = rekey.is_some_and(|after| tunn.stats().0.is_some_and(|age| age >= after));
                if due && let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, false)
                    && messages.send(b).await.is_err() { return }
                if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut out) {
                    if b.first() == Some(&1) && messages.unanswered >= TRIES { return }
                    if messages.send(b).await.is_err() { return }
                }
                if let Some(veil) = messages.veil.clone() {
                    for message in veil.due().into_iter().flatten() {
                        if messages.wire.send(&message).await.is_err() { return }
                    }
                    if !messages.slow && veil.rests() && let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&[], &mut out)
                        && messages.send(b).await.is_err() { return }
                }
                if let Some((shape, src)) = shape && tunn.stats().0.is_some() && let Some(ask) = shape.tick(Instant::now())
                    && let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&crate::packet::echo(*src, ask), &mut out)
                {
                    shape.sent(crate::shape::cost(b.len()));
                    if messages.send(b).await.is_err() { return }
                }
            }
        }
        let (count, mut used, mut cost) = (plain.len(), 0, 0);
        for mut packet in plain.drain(..) {
            if let Some(awg) = &mut messages.awg {
                awg.pad(&mut packet);
            }
            if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&packet, &mut out) {
                cost += crate::shape::cost(b.len());
                // with no session it is an initiation, which goes by itself
                if count > 1 && b.first() != Some(&1) && matches!(messages.wire, Wire::Udp(_)) {
                    messages.dress(b, &mut encrypted[used]);
                    used += 1;
                } else if messages.send(b).await.is_err() { return }
            }
        }
        if let Some((shape, _)) = shape.filter(|_| cost > 0) {
            shape.sent(cost);
        }
        if used > 0 && let Wire::Udp(udp) = &messages.wire
            && send_batch(udp, &encrypted[..used]).await.is_err() { return }
    }
}

/// MASQUE to Cloudflare's HTTP/2 edge; the stack once the edge took the CONNECT.
async fn open_masque(s: &Value, w: &Value, keys: &Keys, tricks: &Tricks, noise: Option<&Noise>, hop:&Hop,nested:bool) -> Result<Link, String> {
    use crate::masque::Ech;
    let mut options = crate::masque::Options::from_settings(w.get("masque").unwrap_or(&Value::Null))?;
    let hello = crate::tls::hello(s.get("tls-fingerprint").and_then(Value::as_str).unwrap_or(""));
    let ech = match &options.ech {
        Ech::Off => None,
        Ech::Config(c) => Some(c.clone()),
        Ech::Lookup(name) => {
            let [direct, _] = crate::dns::Client::both(s, &crate::dns::Ways::plain()).map_err(|e| format!("ECH: {e}"))?;
            Some(crate::ech::key(&[direct], name).await?.list())
        }
    };
    if nested && hop.tcp_only() {
        if options.mode==crate::masque::Mode::H3 {return Err("Use HTTP/2 or Auto for MASQUE over Psiphon.".into())}
        options.mode=crate::masque::Mode::H2;
    }
    let dial=hop.dial();
    let (mut send, mut receive) =
        crate::masque::open(&options, keys, hello, tricks, ech, noise, |to| dial(to), |edge| {
            let (socket, peer) = hop.socket(edge)?;
            let socket = socket.into_std()?;
            if peer != edge { socket.connect(peer)?; }
            Ok(socket)
        }).await?;
    let v4 = keys.v4.parse::<Ipv4Addr>().ok().map(|a| (IpAddr::V4(a), 32));
    let v6 = keys.v6.parse::<Ipv6Addr>().ok().map(|a| (IpAddr::V6(a), 128));
    let carry = move |(mut up, down): Ends| -> Pin<Box<dyn Future<Output = Ends> + Send>> {
        Box::pin(async move {
            let (mut tick, mut seen) = (tokio::time::interval(Duration::from_secs(1)), boottime());
            let mut plain = Vec::with_capacity(BATCH);
            'link: loop {
                tokio::select! {
                    count = up.recv_many(&mut plain, BATCH) => {
                        if count == 0 { break }
                        for packet in plain.drain(..) {
                            if send.send(&packet).await.is_err() { break 'link }
                        }
                    }
                    packets = receive.receive() => {
                        let Some(packets) = packets else { break };
                        for p in packets {
                            let _ = down.try_send(p);
                        }
                    }
                    // after a long sleep the edge is gone, and nothing would say so for minutes
                    _ = tick.tick() => {
                        let now = boottime();
                        if now.saturating_sub(std::mem::replace(&mut seen, now)) >= SESSION { break }
                    }
                }
            }
            (up, down)
        })
    };
    // not measured: Cloudflare's edge takes WARP's own 1280 by MASQUE and no more
    Ok(Link { addresses: v4.into_iter().chain(v6).collect(), mtu: None, carry: Box::new(carry) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::rc::Rc;

    thread_local! {
        /// how long the test's device has slept: what boottime counts and Instant does not
        pub(super) static ASLEEP: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    }

    /// A tunnel whose server forgets it after the first answer, and may no longer hear from its port, behind a filter that
    /// lets no flow through once an initiation came with no noise before it. The ports it was heard from until the
    /// same packets' ends worked again.
    async fn forgotten(slept: Duration, port_lost: bool) -> Vec<u16> {
        let (server_key, client_key) = ([5u8; 32], [6u8; 32]);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let (forget, ports) = (Rc::new(Cell::new(false)), Rc::new(std::cell::RefCell::new(Vec::new())));
        let server = {
            let (forget, ports) = (forget.clone(), ports.clone());
            async move {
                let (mut buf, mut out) = (vec![0u8; 65536], vec![0u8; 65536]);
                let (mut session, mut noisy, mut closed) = (None::<Tunn>, HashSet::new(), HashSet::new());
                loop {
                    let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                    if forget.take() {
                        session = None;
                        if port_lost { closed.insert(from); }
                    }
                    let message = &buf[..n];
                    if n < 4 || !(1..=4).contains(&message[0]) || message[1..4] != [0; 3] {
                        noisy.insert(from);
                        continue;
                    }
                    if message[0] == 1 {
                        if !noisy.remove(&from) { closed.insert(from); }
                        if closed.contains(&from) { continue }
                        ports.borrow_mut().push(from.port());
                        session = Some(Tunn::new(StaticSecret::from(server_key), PublicKey::from(&StaticSecret::from(client_key)), None, None, 9, None));
                    }
                    let Some(tunn) = session.as_mut().filter(|_| !closed.contains(&from)) else { continue };
                    let back = match tunn.decapsulate(None, message, &mut out) {
                        TunnResult::WriteToNetwork(b) => b.to_vec(),
                        TunnResult::WriteToTunnelV4(p, _) => {
                            let p = p.to_vec();
                            let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&p, &mut out) else { continue };
                            b.to_vec()
                        }
                        _ => continue,
                    };
                    udp.send_to(&back, from).await.unwrap();
                }
            }
        };
        let client = async {
            let mut packets = kept(move || async move {
                let socket = plain_udp(address).map_err(|e| e.to_string())?;
                socket.connect(address).await.map_err(|e| e.to_string())?;
                let noise = crate::noise::level("balanced", "", "", "")?;
                let public = PublicKey::from(&StaticSecret::from(server_key)).to_bytes();
                let keys = Keypair { private: client_key, public, ..Default::default() };
                wireguard(Wire::Udp(socket), &keys, vec![("10.9.0.2".parse().unwrap(), 32)], noise.as_ref(), QUICK).await
            }).await.unwrap();
            let packet = crate::packet::udp("10.9.0.2".parse().unwrap(), 4000, "10.9.0.1".parse().unwrap(), 53, b"ask").unwrap();
            packets.send.send(packet.clone()).await.unwrap();
            assert_eq!(packets.receive.recv().await.unwrap(), packet);
            forget.set(true);
            ASLEEP.set(slept);
            loop {
                packets.send.send(packet.clone()).await.unwrap();
                if let Ok(answer) = tokio::time::timeout(Duration::from_millis(500), packets.receive.recv()).await {
                    assert_eq!(answer.unwrap(), packet);
                    return;
                }
            }
        };
        tokio::select! { _ = server => {}, _ = client => {} }
        ports.take()
    }

    #[tokio::test]
    async fn a_phone_that_slept_is_connected_again_with_noise_on_a_new_port() {
        let ports = tokio::time::timeout(Duration::from_secs(5), forgotten(Duration::from_secs(200), false)).await.unwrap();
        assert!(ports.len() == 2 && ports[0] != ports[1], "{ports:?}");
    }

    #[tokio::test]
    #[ignore = "WireGuard's own timers: 15 s, and 35 s"]
    async fn a_forgotten_session_is_shaken_again_with_noise() {
        let ports = tokio::time::timeout(Duration::from_secs(25), forgotten(Duration::ZERO, false)).await.unwrap();
        assert!(ports.len() == 2 && ports[0] == ports[1], "awake: the same socket: {ports:?}");
        let ports = tokio::time::timeout(Duration::from_secs(45), forgotten(Duration::ZERO, true)).await.unwrap();
        assert!(ports.len() == 2 && ports[0] != ports[1], "its port lost: a new one: {ports:?}");
    }

    #[tokio::test]
    async fn batched_udp_preserves_datagram_boundaries() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.connect(receiver.local_addr().unwrap()).await.unwrap();
        let packets: Vec<_> = (1..=BATCH).map(|i| vec![i as u8; i * 10]).collect();
        send_batch(&sender, &packets).await.unwrap();
        for packet in packets {
            let mut buf = [0; 512];
            let n = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf)).await.unwrap().unwrap();
            assert_eq!(&buf[..n], packet);
        }
    }

    #[test]
    fn global_mtu_respects_smaller_profiles_and_auto_defaults() {
        let mut s = json!({"unblocker":{"warp":{"mtu":0}}});
        assert_eq!(warp_mtu(&s).unwrap(), 1280);
        assert_eq!(mtu(&s, &Value::Null, 1500).unwrap(), 1500);
        s["wireguard-mtu"] = json!(1420);
        for default in [1280, 1408, 1500, 9000] {
            assert_eq!(mtu(&s, &Value::Null, default).unwrap(), 1420);
        }
        for (local, expected) in [(0, 1420), (1380, 1380), (1450, 1420)] {
            s["unblocker"]["warp"]["mtu"] = json!(local);
            assert_eq!(warp_mtu(&s).unwrap(), expected);
        }
        s["wireguard-mtu"] = json!(0);
        assert_eq!(warp_mtu(&s).unwrap(), 1450);
        for invalid in [999, 1501, 65536] {
            s["wireguard-mtu"] = json!(invalid);
            assert!(warp_mtu(&s).is_err());
        }
    }

    #[test]
    fn the_unblockers_sources() {
        assert_eq!(source(&json!({})), "scan", "the unblocker scans by default");
        assert_eq!(source(&json!({"endpoint": "profile"})), "profile");
        assert_eq!(source(&json!({"endpoint": "custom", "clean-ip": "162.159.192.1"})), "custom");
        assert_eq!(source(&json!({"endpoint": "custom"})), "scan", "custom with no address");
        assert_eq!(source(&json!({"clean-ip": "auto4"})), "scan");
        assert_eq!(source(&json!({"clean-ip": "1.2.3.4"})), "custom");
    }

    #[test]
    fn a_links_warp_and_masque() {
        let of = |link: &str| {
            let parsed = crate::import::parse(link).unwrap();
            let entry = parsed["endpoints"].get(0).or(parsed["outbounds"].get(0)).unwrap().clone();
            check(&entry).unwrap_or_else(|e| panic!("{link}: {e}"));
            entry
        };
        let e = of("warp://162.159.192.9:2408?mode=wg&license=L#w");
        assert_eq!((link_mode(&e).unwrap(), source(&link_options(&e))), (Some(false), "custom"));
        assert_eq!(link_options(&e)["clean-port"], 2408);
        let e = of("warp://auto?mode=auto&scan=0#w");
        assert_eq!((link_mode(&e).unwrap(), source(&link_options(&e))), (None, "profile"));
        assert_eq!(source(&link_options(&of("warp://auto#w"))), "scan");
        // SEC1, its key's hash pinned, the edges of its own
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let key = btls::ec::EcKey::generate(&btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap()).unwrap();
        let sec1 = key.private_key_to_der().unwrap();
        let pkcs8 = btls::pkey::PKey::from_ec_key(key).unwrap().private_key_to_der_pkcs8().unwrap();
        for der in [&sec1, &pkcs8] {
            let e = of(&format!("masque://{}@h.test:4443?sni=vpn.test&addr=172.16.0.9&pin={}&h2=1#m", b64(der), "AB".repeat(32)));
            let keys = link_keys(&e).unwrap().unwrap();
            assert_eq!((keys.private == sec1, keys.v4.as_str(), keys.edge_v4.as_str(), &keys.edge_key), (true, "172.16.0.9", "h.test:4443", &vec![0xab; 32]));
            let options = crate::masque::Options::from_settings(&link_options(&e)["masque"]).unwrap();
            assert_eq!((link_mode(&e).unwrap(), options.mode, options.server_name.as_str()), (Some(true), crate::masque::Mode::H2, "vpn.test"));
        }
        let e = of("masque://?vhttp=h3#m");
        assert!(link_keys(&e).unwrap().is_none() && link_mode(&e).unwrap() == Some(true), "a device of ours");
        assert!(check(&json!({"type": "warp", "mode": "tor"})).is_err());
        assert!(check(&json!({"type": "masque"})).is_err());
    }

    #[test]
    fn a_packet_goes_to_the_narrowest_peer() {
        let key = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=";
        let peer = |allowed: Value| json!({"address": "h.test", "port": 1, "public_key": key, "allowed_ips": allowed});
        let read = |peers: Value| WireGuard::read(&json!({"type": "wireguard", "address": "10.0.0.2/32", "private_key": key, "peers": peers}));
        let w = read(json!([peer(json!(["0.0.0.0/0", "::/0"])), {"public_key": key}, peer(json!(["10.0.0.0/8", "10.1.0.0/16", "fd00::/8"])), peer(json!(["10.2.0.0/16", "10.3.3.3"]))])).unwrap();
        assert_eq!(w.peers.len(), 3, "one with no address calls us");
        for (ip, i) in [("1.1.1.1", 0), ("2606::1", 0), ("10.9.0.1", 1), ("10.1.0.1", 1), ("fd01::1", 1), ("10.2.0.1", 2), ("10.3.3.3", 2), ("10.3.3.4", 1)] {
            assert_eq!(w.peer_of(ip.parse().unwrap()), Some(i), "{ip}");
        }
        let w = read(json!([peer(json!("10.0.0.0/8"))])).unwrap();
        assert_eq!(w.peer_of("1.1.1.1".parse().unwrap()), None);
        assert!(read(json!([{"public_key": key}])).is_err());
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
        let (far_out, mut far_from_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(crate::stack::PACKET_QUEUE);
        let (to_far_stack, far_in) = tokio::sync::mpsc::channel::<Vec<u8>>(crate::stack::PACKET_QUEUE);
        let far = Stack::new(&[("10.9.0.1".parse().unwrap(), 32)], 1280, DNS, far_out, far_in);
        let listener = far.listen(80).unwrap();
        tokio::spawn(async move {
            let mut tunn = Tunn::new(StaticSecret::from(server_key), PublicKey::from(&StaticSecret::from(client_key)), None, None, 9, None);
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
                                    to_far_stack.send(p.to_vec()).await.unwrap();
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
        let stack = open_wireguard(&device, address, None).await.unwrap().stack(1280);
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

    /// AmneziaWG behind a filter that closes a flow which begins as its config says.
    #[tokio::test]
    async fn special_packets_that_close_a_flow_are_left_out() {
        let (server_key, client_key) = ([5u8; 32], [6u8; 32]);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = udp.local_addr().unwrap();
        // what came on each flow
        let flows = Arc::new(std::sync::Mutex::new(Vec::<(SocketAddr, Vec<Vec<u8>>)>::new()));
        let seen = flows.clone();
        tokio::spawn(async move {
            let (mut buf, mut out, mut session) = (vec![0u8; 2048], vec![0u8; 2048], None::<Tunn>);
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let closed = {
                    let mut flows = seen.lock().unwrap();
                    if flows.last().is_none_or(|f| f.0 != from) { flows.push((from, vec![])); }
                    let flow = &mut flows.last_mut().unwrap().1;
                    flow.push(buf[..n].to_vec());
                    flow[0].starts_with(&[0xc9, 1])
                };
                if closed || n != 148 { continue }
                let tunn = session.insert(Tunn::new(StaticSecret::from(server_key), PublicKey::from(&StaticSecret::from(client_key)), None, None, 9, None));
                if let TunnResult::WriteToNetwork(b) = tunn.decapsulate(None, &buf[..n], &mut out) {
                    udp.send_to(b, from).await.unwrap();
                }
            }
        });
        let awg = Awg::parse(&json!({"jc": 2, "jmin": 30, "jmax": 40, "i1": "<b 0xc901><r 50>", "i2": "<b 0x7b><r 9>"})).unwrap();
        let keys = Keypair { private: client_key, public: PublicKey::from(&StaticSecret::from(server_key)).to_bytes(), awg, ..Default::default() };
        // the app's noise is not for AmneziaWG
        let noise = crate::noise::level("high", "", "", "").unwrap();
        let link = shaken(&Hop::plain(), to, &keys, vec![("10.9.0.2".parse().unwrap(), 32)], noise.as_ref()).await;
        assert!(link.is_ok() && keys.bare.load(Ordering::Relaxed));
        let flows = flows.lock().unwrap();
        let sizes: Vec<Vec<usize>> = flows.iter().map(|f| f.1.iter().map(Vec::len).collect()).collect();
        assert_eq!(sizes.len(), 2, "{sizes:?}");
        let is_junk = |n: &usize| (30..=40).contains(n);
        assert!(sizes[0][..2] == [52, 10] && sizes[0][2..4].iter().all(is_junk) && sizes[0][4] == 148, "{sizes:?}");
        assert!(sizes[1][..2].iter().all(is_junk) && sizes[1][2] == 148, "{sizes:?}");
    }
}
