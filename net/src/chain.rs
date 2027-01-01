pub const CHAIN_STATUSES: [(&str, &str); 3] = [
    ("off", "Off"),
    ("extra_security", "Extra security"),
    ("unblocker", "Unblocker"),
];
/// The modes a hop offers, as Hiddify's ChainMode.extraSecurityModes and unblockerModes:
/// the TLS tricks' fragment only gets past filtering, it hides nothing.
pub fn chain_modes(status: &str) -> &'static [(&'static str, &'static str)] {
    const EXTRA: [(&str, &str); 7] = [
        ("warp", "WARP"),
        ("psiphon", "Psiphon"),
        ("tor", "Tor"),
        ("proton", "Proton"),
        ("argo", "Argo"),
        ("mhr", "MHR"),
        ("profile", "Config"),
    ];
    const UNBLOCKER: [(&str, &str); 8] = [
        ("psiphon", "Psiphon"),
        ("tor", "Tor"),
        ("warp", "WARP"),
        ("proton", "Proton"),
        ("argo", "Argo"),
        ("mhr", "MHR"),
        ("fragment", "Fragment"),
        ("profile", "Config"),
    ];
    match status {
        "extra_security" => &EXTRA,
        "unblocker" => &UNBLOCKER,
        _ => &[],
    }
}
use crate::{
    argo, dns, fragment::Tricks, mhr::{Dial, pieces}, openvpn, packet,
    proxy::{self, Fixed}, psiphon,
    relay::{self, Target},
    stack::Stack, tor, tun::UdpFlow, v2ray::{Outbound, Transport}, warp_link::{self, Packets},
};
use serde_json::Value;
use std::{
    collections::HashMap, io, net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path, sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{mpsc, oneshot},
};
pub fn active(s: &Value) -> bool {
    !matches!(s["chain-status"].as_str(), None | Some("" | "off"))
}
#[derive(Clone)]
pub struct Plan {
    pub settings: Value,
    pub config: String,
    pub first: String,
    pub last: String,
}
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Chain({} -> {})", self.first, self.last)
    }
}
/// What an entry of a profile is opened as.
enum Kind {
    OpenVpn,
    Ip,
    Psiphon,
    Tor,
    Proxy,
}
/// The hops that carry TCP alone, by their keys and configs' types.
fn tcp_only(hop: &str) -> Option<&'static str> {
    [("psiphon", "Psiphon"), ("tor", "Tor")].into_iter().find(|(key, _)| *key == hop).map(|(_, name)| name)
}
fn kind(entry: &Value) -> Kind {
    match entry["type"].as_str().unwrap_or("") {
        "openvpn-client" | "openvpn-server" => Kind::OpenVpn,
        "wireguard" | "warp" | "masque" => Kind::Ip,
        "psiphon" => Kind::Psiphon,
        "tor" => Kind::Tor,
        _ => Kind::Proxy,
    }
}
/// Whether a config of the user's runs, on every system alike; why not.
pub fn supported(config: &str, s: &Value) -> Result<(), String> {
    if let Some(why) = proxy::refused(config) {
        return Err(why);
    }
    let hops = crate::config::hops(config)?;
    for (i, entry) in hops.iter().enumerate() {
        match kind(entry) {
            Kind::OpenVpn => openvpn::check(entry)?,
            Kind::Ip => warp_link::check(entry)?,
            Kind::Psiphon => {}
            Kind::Tor => tor::check(entry)?,
            Kind::Proxy => drop(proxy::outbound(entry, s)?),
        }
        if let Some(name) = hops.get(i + 1).and_then(|next| tcp_only(next["type"].as_str()?)) && proxy::needs_udp(entry) {
            return Err(format!("{name} cannot carry this: it needs UDP"));
        }
    }
    if hops.iter().filter(|hop| hop["type"] == "tor").count() > 1 {
        return Err(TOR_TWICE.into());
    }
    Ok(())
}
const NO_SERVER: &str = "MHR carries web requests alone without a server of yours: add it in Settings > MHR";
const TOR_TWICE: &str = "Tor does not go through Tor";
impl Plan {
    /// An IP carrier for modes that forward connections through the userspace stack.
    pub fn single(s: &Value, content: &str) -> Self {
        let profile = s["builtin-profile"].as_str().filter(|s| !s.is_empty()).unwrap_or("profile");
        Self { first: profile.into(), last: String::new(), config: content.into(), settings: s.clone() }
    }

    pub fn is_single(&self) -> bool { self.last.is_empty() }

    /// How long it may take to open: WARP scans and Argo signs in, and Tor gets its directory the first time.
    pub fn within(&self) -> Duration {
        let tor = self.first == "tor" || self.last == "tor" || crate::config::hops(&self.config).is_ok_and(|hops| hops.iter().any(|hop| hop["type"] == "tor"));
        if tor { tor::FIRST + Duration::from_secs(5) } else if self.first == "auto" { crate::auto::WITHIN + Duration::from_secs(5) } else { Duration::from_secs(60) }
    }

    pub fn new(s: &Value, content: &str) -> Result<Self, String> {
        let main = s["builtin-profile"]
            .as_str()
            .filter(|x| !x.is_empty())
            .unwrap_or("profile");
        let (key, extra) = match s["chain-status"].as_str() {
            Some("unblocker") => ("unblocker", false),
            Some("extra_security") => ("extra-security", true),
            _ => return Err("Unknown chain direction".into()),
        };
        let hop = s[key]["mode"].as_str().ok_or("Select a chain hop")?;
        if !chain_modes(s["chain-status"].as_str().unwrap())
            .iter()
            .any(|(k, _)| *k == hop || (*k == "warp" && hop == "warp_masque"))
        {
            return Err("Unsupported chain hop".into());
        }
        if main == hop && main != "warp" && main != "warp_masque" {
            return Err("Choose a different chain hop and profile".into());
        }
        let config = if hop == "profile" {
            s[key]["profile"]["config"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("Pick a Config under Mine")?
        } else {
            content
        };
        let (first, last) = if extra { (main, hop) } else { (hop, main) };
        if main == "profile" || hop == "profile" {
            supported(config, s)?;
        }
        if [first, last].contains(&"tor") && [first, last].contains(&"profile") && crate::config::hops(config)?.iter().any(|hop| hop["type"] == "tor") {
            return Err(TOR_TWICE.into());
        }
        let tcp_only = tcp_only(first);
        if tcp_only.is_some() && last == "profile" && crate::config::hops(config)?.last().is_some_and(proxy::needs_udp) {
            return Err("This config requires UDP. Select another first hop.".into());
        }
        // as the profile behind an Unblocker it may be without one
        if (first == "mhr" || hop == "mhr") && pieces::Own::from_settings(s)?.is_none() {
            return Err(NO_SERVER.into());
        }
        if let Some(name) = tcp_only && last == "warp" {
            return Err(format!("{name} requires WARP over MASQUE (HTTP/2). WireGuard needs UDP."));
        }
        if let Some(name) = tcp_only && last == "proton" && s["proton"]["protocol"] == "wireguard-udp" {
            return Err(format!("Select Proton TCP or Stealth over {name}."));
        }
        let mut settings = s.clone();
        if hop.starts_with("warp") && s[key]["warp"].is_object() {
            settings["unblocker"]["warp"] = s[key]["warp"].clone();
        }
        Ok(Self {
            first: first.into(),
            last: last.into(),
            config: config.into(),
            settings,
        })
    }
}
/// One IP link serves TCP in the stack and dispatches UDP by local port and exact peer.
struct IpLink {
    stack: Stack,
    flows: mpsc::Sender<(SocketAddr, UdpSocket)>,
    queries: mpsc::Sender<(SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>)>,
    /// an ICMP message, and who waits for its answer
    pings: mpsc::Sender<(Ipv4Addr, Vec<u8>, oneshot::Sender<Vec<u8>>)>,
}
impl IpLink {
    /// The leg of the link `open` makes over `hop`, and makes again whenever it is over; `own`: what may have an MTU of its own.
    /// shortcut: the MTU measured for the first link stays; one for each when chains are kept from one network to another
    async fn kept<F>(own: &Value, hop: &Hop, s: &Value, open: impl Fn(Hop, Arc<Value>) -> F + Send + 'static) -> Result<Leg, String>
    where
        F: Future<Output = Result<warp_link::Link, String>> + Send + 'static,
    {
        let (hop, settings) = (hop.clone(), Arc::new(s.clone()));
        let link = warp_link::kept(move || open(hop.clone(), settings.clone())).await?;
        let mtu = warp_link::mtu(s, own, link.mtu.unwrap_or(warp_link::LEAST))?;
        Ok(Leg::Ip(Self::new(link, mtu)))
    }

    fn new(mut link: Packets, mtu: u16) -> Self {
        let (incoming, rx) = mpsc::channel(crate::stack::PACKET_QUEUE);
        let stack = Stack::new(
            &link.addresses,
            mtu,
            "1.1.1.1".parse().unwrap(),
            link.send.clone(),
            rx,
        );
        let (queries, mut requests) = mpsc::channel::<(SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>)>(64);
        let (flows, mut open) = mpsc::channel::<(SocketAddr, UdpSocket)>(64);
        let (pings, mut asked) = mpsc::channel::<(Ipv4Addr, Vec<u8>, oneshot::Sender<Vec<u8>>)>(64);
        tokio::spawn(async move {
            let mut active = HashMap::<u16, (SocketAddr, IpAddr, mpsc::Sender<Vec<u8>>)>::new();
            let mut port = 32768u16;
            // the pings under way, by a number of the link's own, as two apps may have the same
            let (mut pinged, mut number) = (HashMap::<[u8; 2], (Ipv4Addr, oneshot::Sender<Vec<u8>>)>::new(), 0u16);
            loop {
                let (to, socket, question) = tokio::select! {
                    Some((to, q, reply)) = requests.recv() => (to, None, Some((q, reply))),
                    flow = open.recv() => {
                        let Some((to, socket)) = flow else { break };
                        (to, Some(socket), None)
                    }
                    Some((to, mut ping, reply)) = asked.recv() => {
                        pinged.retain(|_, (_, reply)| !reply.is_closed());
                        let own = link.addresses.iter().find_map(|(ip, _)| if let IpAddr::V4(ip) = ip { Some(*ip) } else { None });
                        // what is too long for the link is lost
                        let Some(own) = own.filter(|_| 20 + ping.len() <= usize::from(mtu)) else { continue };
                        number = number.wrapping_add(1);
                        ping[4..6].copy_from_slice(&number.to_be_bytes());
                        pinged.insert(number.to_be_bytes(), (to, reply));
                        if link.send.send(packet::icmp(own, to, &ping)).await.is_err() { break }
                        continue;
                    }
                    packet = link.receive.recv() => {
                        let Some(packet) = packet else { break };
                        if let Some((from, _, answer)) = packet::message(&packet).filter(|(_, _, m)| m[0] == 0)
                            && pinged.get(&answer[4..6]).is_some_and(|(to, _)| *to == from)
                            && let Some((_, reply)) = pinged.remove(&answer[4..6]) {
                            let _ = reply.send(answer.to_vec());
                            continue;
                        }
                        let Some(ip) = packet::parse(&packet) else { continue };
                        if ip.flow.protocol == packet::UDP {
                            if let Some((to, src, tx)) = active.get(&ip.flow.dst_port)
                                && *to == SocketAddr::new(ip.flow.src, ip.flow.src_port)
                                && *src == ip.flow.dst {
                                let _ = tx.try_send(ip.payload.to_vec());
                            }
                        } else if incoming.send(packet).await.is_err() { break }
                        continue;
                    }
                };
                active.retain(|_, (_, _, tx)| !tx.is_closed());
                if active.len() >= 16384 { continue }
                let Some(&(src, _)) = link.addresses.iter().find(|(ip, _)| ip.is_ipv4() == to.is_ipv4()) else { continue };
                loop {
                    port = if port == 49151 { 32768 } else { port + 1 };
                    if !active.contains_key(&port) { break }
                }
                let local = port;
                if let Some((q, reply)) = question {
                    if let Some(p) = packet::udp(src, local, to.ip(), to.port(), &q) {
                        active.insert(local,(to, src, reply));
                        if link.send.send(p).await.is_err() { break }
                    }
                } else if let Some(socket) = socket {
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                    active.insert(local, (to, src, tx));
                    let send = link.send.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0; 65535];
                        loop {
                            tokio::select! {
                                n = socket.recv(&mut buf) => {
                                    let Ok(n) = n else { break };
                                    if let Some(p) = packet::udp(src, local, to.ip(), to.port(), &buf[..n])
                                        && send.send(p).await.is_err() { break }
                                }
                                r = rx.recv() => {
                                    let Some(r) = r else { break };
                                    if socket.send(&r).await.is_err() { break }
                                }
                                _ = tokio::time::sleep(Duration::from_secs(180)) => break,
                            }
                        }
                    });
                }
            }
        });
        Self { stack, flows, queries, pings }
    }
}

/// Who is told what happens in it, with the level it has (0 trace to 4 error).
pub type Log = Arc<dyn Fn(i32, String) + Send + Sync>;
/// Nobody.
pub fn quiet() -> Log {
    Arc::new(|_, _| {})
}
enum Leg {
    Direct(dns::Ways),
    Fragment(Hop, Tricks),
    Fixed(relay::Client, Outbound),
    Argo(Arc<argo::Session>),
    Ip(IpLink),
}
#[derive(Clone)]
pub struct Hop(Arc<Leg>);
/// What waits between two hops at most: more only queues, before what comes after it
const BETWEEN: usize = 32 << 10;
fn other(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}
impl Hop {
    pub(crate) fn plain() -> Self {
        Self::direct(dns::Ways::plain())
    }
    /// No hop at all: sockets of `ways`.
    pub fn direct(ways: dns::Ways) -> Self {
        Self(Arc::new(Leg::Direct(ways)))
    }
    /// The sockets of this device, when it is none.
    pub(crate) fn here(&self) -> Option<&dns::Udp> {
        match &*self.0 {
            Leg::Direct(ways) => Some(&ways.udp),
            Leg::Fragment(parent, _) => parent.here(),
            _ => None,
        }
    }
    /// Once this device goes to `to` from another address than now, so a connection of before is of a network that is gone; never,
    /// where this is no way of its own.
    pub(crate) async fn moved(&self, to: IpAddr) {
        let Some(udp) = self.here() else { return std::future::pending().await };
        let to = SocketAddr::new(to, 443);
        let from = || async {
            let socket = udp(to).ok()?;
            socket.connect(to).await.ok()?;
            Some(socket.local_addr().ok()?.ip())
        };
        let mut first = from().await;
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            // with no network there is no address: the next one tells
            if let Some(now) = from().await && *first.get_or_insert(now) != now {
                return;
            }
        }
    }
    /// The proxy it is, when it is one.
    pub(crate) fn parts(&self) -> Option<(&relay::Client, &Outbound)> {
        match self.0.as_ref() {
            Leg::Fixed(c, o) => Some((c, o)),
            Leg::Argo(s) => Some(s.tunnel()),
            _ => None,
        }
    }
    pub fn tcp_only(&self) -> bool {
        match &*self.0 {
            Leg::Fixed(client, _) => client.tcp_only(),
            Leg::Fragment(parent, _) => parent.tcp_only(),
            _ => false,
        }
    }
    /// Whether a UDP flow to `port` goes through it.
    pub fn takes_udp(&self, port: u16) -> bool {
        match &*self.0 {
            Leg::Fragment(parent, _) => parent.takes_udp(port),
            _ => self.parts().is_none_or(|(client, _)| client.takes(port)),
        }
    }
    /// Whether an answer through it takes seconds, as by MHR.
    pub(crate) fn slow(&self) -> bool {
        match &*self.0 {
            Leg::Fragment(parent, _) => parent.slow(),
            _ => self.parts().is_some_and(|(_, way)| way.slow),
        }
    }
    /// Whether a ping goes on through it.
    pub fn pings(&self) -> bool {
        match &*self.0 {
            Leg::Fragment(parent, _) => parent.pings(),
            leg => matches!(leg, Leg::Ip(_)),
        }
    }
    /// The answer to a ping, both ICMP messages; the answer's number is not the question's.
    pub(crate) async fn ping(&self, to: Ipv4Addr, message: &[u8]) -> Option<Vec<u8>> {
        let mut leg = &*self.0;
        while let Leg::Fragment(parent, _) = leg {
            leg = &parent.0;
        }
        let Leg::Ip(ip) = leg else { return None };
        let (reply, answer) = oneshot::channel();
        ip.pings.send((to, message.to_vec(), reply)).await.ok()?;
        answer.await.ok()
    }
    pub async fn tcp<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        to: SocketAddr,
    ) -> io::Result<()> {
        if let Some((c, o)) = self.parts() {
            return relay::relay(c, o, &Target::Ip(to), stream).await;
        }
        match &*self.0 {
            Leg::Ip(ip) => {
                let mut out = ip.stack.connect(to).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut out).await?;
            }
            Leg::Fragment(w, f) => {
                let mut out = f.begin((w.dial())(to).await?, crate::tls::hello("")).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut out).await?;
            }
            Leg::Direct(w) => {
                let mut out = (w.tcp)(to).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut out).await?;
            }
            _ => unreachable!(),
        }
        Ok(())
    }
    pub fn dial(&self) -> Dial {
        if let Leg::Direct(w) = &*self.0 {
            return w.tcp.clone();
        }
        let hop = self.clone();
        Arc::new(move |to| {
            let hop = hop.clone();
            Box::pin(async move {
                let (client, near) = tokio::io::duplex(BETWEEN);
                tokio::spawn(async move {
                    // a hop's own connection: what its hello is like is for `inside` to say
                    let _ = match hop.parts() {
                        Some((c, o)) => relay::carry(c, o, &Target::Ip(to), near, false).await,
                        None => hop.tcp(near, to).await,
                    };
                });
                Ok(crate::roam::Roaming::near(client))
            })
        })
    }
    /// A connected loopback pair lets WireGuard and Quinn use their existing socket APIs.
    pub fn socket(&self, to: SocketAddr) -> io::Result<(UdpSocket, SocketAddr)> {
        if let Leg::Direct(w) = &*self.0 {
            return Ok(((w.udp)(to)?, to));
        }
        if let Leg::Fragment(parent, _) = &*self.0 {
            return parent.socket(to);
        }
        if self.tcp_only() {
            return Err(other("this hop carries TCP only"));
        }
        let a = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let b = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let peer = b.local_addr()?;
        b.connect(a.local_addr()?)?;
        a.set_nonblocking(true)?;
        b.set_nonblocking(true)?;
        let b = UdpSocket::from_std(b)?;
        let hop = self.clone();
        tokio::spawn(async move {
            let _ = hop.forward(to, b).await;
        });
        Ok((UdpSocket::from_std(a)?, peer))
    }
    /// Datagrams to `to` as frames of TunSafe's on a stream, and those that come: a tunnel's through a proxy, whose stream says how
    /// fast it takes them. A pair of sockets does not, and drops what it has no room for. None: this is no proxy.
    pub(crate) fn frames(&self, to: SocketAddr) -> Option<(tokio::io::DuplexStream, mpsc::Receiver<Vec<u8>>, tokio::task::JoinHandle<()>)> {
        self.parts()?;
        let ((near, far), (down, came), hop) = (tokio::io::duplex(BETWEEN), mpsc::channel(256), self.clone());
        let task = tokio::spawn(async move {
            let (client, way) = hop.parts().expect("asked above");
            let Ok((mut send, mut receive)) = client.open(way, &Target::Ip(to), true).await else { return };
            let up = async {
                let (mut read, mut frames) = (tokio::io::BufReader::with_capacity(BETWEEN, far), crate::tunsafe::Receive::default());
                loop {
                    send.put(&frames.packet(&mut read).await?);
                    while send.has_room() && crate::tunsafe::whole(read.buffer()) {
                        send.put(&frames.packet(&mut read).await?);
                    }
                    send.request().await?;
                }
            };
            let down = async {
                loop {
                    let packets = receive.receive_all().await?;
                    if packets.is_empty() {
                        return Ok(());
                    }
                    for packet in packets {
                        down.send(packet.to_vec()).await.map_err(other)?;
                    }
                }
            };
            let _: io::Result<()> = tokio::select! { r = up => r, r = down => r };
        });
        Some((near, came, task))
    }
    async fn forward(&self, to: SocketAddr, socket: UdpSocket) -> io::Result<()> {
        if let Leg::Ip(ip) = &*self.0 {
            return ip.flows.send((to, socket)).await.map_err(other);
        }
        let (c, o) = self.parts().ok_or_else(|| other("No datagram transport"))?;
        let (mut send, mut receive) = c.open(o, &Target::Ip(to), true).await?;
        let mut buf = vec![0; 65535];
        let last = Mutex::new(std::time::Instant::now());
        let up = async {
            loop {
                let mut n = socket.recv(&mut buf).await?;
                *last.lock().unwrap() = std::time::Instant::now();
                // a tunnel's packets come in bursts: all that are there go in one write
                loop {
                    send.put(&buf[..n]);
                    match socket.try_recv(&mut buf) {
                        Ok(next) if send.has_room() => n = next,
                        Ok(next) => {
                            send.put(&buf[..next]);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                send.request().await?;
            }
        };
        let down = async {
            loop {
                let packets = receive.receive_all().await?;
                if packets.is_empty() {
                    return Ok(());
                }
                *last.lock().unwrap() = std::time::Instant::now();
                for packets in packets.chunks(warp_link::BATCH) {
                    warp_link::send_batch(&socket, packets).await?;
                }
            }
        };
        // a tunnel that is made again each time it was silent would not be
        let most = Duration::from_secs(if self.slow() { 3600 } else { 120 });
        let idle = async {
            loop {
                tokio::time::sleep(most).await;
                if last.lock().unwrap().elapsed() >= most {
                    return Ok(());
                }
            }
        };
        tokio::select! {
            r = up => r, r = down => r, r = idle => r
        }
    }
    pub async fn udp(&self, mut flow: UdpFlow) -> io::Result<()> {
        if let Some((c, o)) = self.parts() {
            return relay::relay_udp(c, o, flow, Duration::from_secs(120)).await;
        }
        let (socket, peer) = self.socket(flow.dst)?;
        socket.connect(peer).await?;
        let mut buf = vec![0; 65535];
        loop {
            tokio::select! {
                d = flow.datagrams.recv() => {
                    let Some(d) = d else { break };
                    socket.send(&d).await?;
                }
                n = socket.recv(&mut buf) => {
                    if !flow.send(&buf[..n?]) { break }
                }
                _ = tokio::time::sleep(Duration::from_secs(120)) => break,
            }
        }
        Ok(())
    }
    /// What comes on `socket` to `to` and back, until either ends.
    pub async fn carry(&self, to: SocketAddr, socket: UdpSocket) {
        let Ok((upstream, peer)) = self.socket(to) else { return };
        if upstream.connect(peer).await.is_err() { return }
        let (mut up, mut down) = (vec![0; 65535], vec![0; 65535]);
        loop {
            tokio::select! {
                n = socket.recv(&mut up) => {
                    let Ok(n) = n else { return };
                    if upstream.send(&up[..n]).await.is_err() { return }
                }
                n = upstream.recv(&mut down) => {
                    let Ok(n) = n else { return };
                    if socket.send(&down[..n]).await.is_err() { return }
                }
            }
        }
    }
    /// The answer to a DNS message; one that goes as datagrams goes again while nothing comes of it, as dns::Client's.
    pub async fn dns(&self, to: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
        if self.tcp_only() || self.parts().is_some() && !self.takes_udp(to.port()) {
            return self.dns_once(to, query).await;
        }
        // boxed: three of them within every connect are more than the engine's stack has
        let ask = || Box::pin(self.dns_once(to, query));
        let later = |after| async move {
            tokio::time::sleep(after).await;
            ask().await
        };
        // what ends first counts, a refusal too
        tokio::select! { r = ask() => r, r = later(dns::AGAIN) => r, r = later(2 * dns::AGAIN) => r }
    }

    async fn dns_once(&self, to: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
        if let Leg::Ip(ip) = &*self.0 {
            let (reply, mut rx) = mpsc::channel(1);
            ip.queries.send((to, query.to_vec(), reply)).await.ok()?;
            let answer = rx.recv().await?;
            return (answer.len() >= 12 && answer.get(..2) == query.get(..2))
                .then_some(answer);
        }
        // a server with no UDP, as SOCKS ones often: its DNS goes over TCP then
        let udp = match self.parts() {
            Some((c, o)) if self.takes_udp(to.port()) => c.open(o, &Target::Ip(to), true).await.ok(),
            _ => None,
        };
        let mut buf = vec![0; 65535];
        let n = if self.tcp_only() || udp.is_none() && self.parts().is_some() {
            let mut tcp = (self.dial())(to).await.ok()?;
            tcp.write_u16(query.len().try_into().ok()?).await.ok()?;
            tcp.write_all(query).await.ok()?;
            let n = tcp.read_u16().await.ok()? as usize;
            tcp.read_exact(&mut buf[..n]).await.ok()?;
            n
        } else if self.parts().is_some() {
            let (mut send, mut receive) = udp?;
            send.send(query).await.ok()?;
            let answer = receive.receive().await.ok()?;
            buf = answer.to_vec();
            buf.len()
        } else {
            let (socket, peer) = self.socket(to).ok()?;
            socket.connect(peer).await.ok()?;
            socket.send(query).await.ok()?;
            socket.recv(&mut buf).await.ok()?
        };
        (n >= 12 && buf.get(..2) == query.get(..2)).then(|| buf[..n].to_vec())
    }
}
/// How long a name's address may take through a hop
const LOOKUP: Duration = Duration::from_secs(20);
impl Hop {
    /// A name and a port as it takes them: a proxy looks the name up itself; for the others, and one that is not to, the user's
    /// remote DNS through them.
    pub async fn target(&self, settings: &Value, host: &str, port: u16) -> Result<Target, String> {
        Ok(match (host.parse::<IpAddr>(), self.parts()) {
            (Ok(ip), _) => Target::Ip(SocketAddr::new(ip, port)),
            (_, Some((client, _))) if dns::hosted(host).is_none() && !(client.reads_names() && dns::remote_only()) => Target::Name(host.into(), port),
            _ => Target::Ip(SocketAddr::new(self.resolve(settings, host).await?, port)),
        })
    }

    /// A name's address, by the user's remote DNS through it.
    pub async fn resolve(&self, settings: &Value, name: &str) -> Result<IpAddr, String> {
        if let Some(ip) = dns::hosted(name).and_then(|ips| ips.into_iter().min_by_key(IpAddr::is_ipv6)) {
            return Ok(ip);
        }
        let [_, remote] = dns::Client::both(settings, &dns::Ways::plain())?;
        let question = crate::ech::query(name, 1, 0);
        let asked = async {
            if matches!(remote.server().kind, dns::Kind::Udp | dns::Kind::Local) {
                let at = remote.at().await?;
                match self.dns(at, &question).await {
                    Some(answer) => Ok(answer),
                    // the way's own reason, as a password that is refused
                    None => {
                        let why = match self.parts() {
                            Some((client, way)) => client.open(way, &Target::Ip(at), false).await.err(),
                            None => None,
                        };
                        Err(why.map_or("no answer".into(), |e| e.to_string()))
                    }
                }
            } else {
                remote.through(Arc::new(self.clone())).ask(&question).await
            }
        };
        let answer = tokio::time::timeout(LOOKUP, asked).await.unwrap_or_else(|_| Err("no answer".into())).map_err(|e| format!("Remote DNS through it: {e}"))?;
        crate::dns_message::addresses(&answer).first().map(|a| a.0).ok_or_else(|| format!("Remote DNS has no address for {name}"))
    }

    /// What `request` gets on a connection through it; the way's own reason, where the request only sees its connection closed.
    pub async fn ask<T, F>(&self, target: &Target, request: impl FnOnce(tokio::io::DuplexStream) -> F) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>>,
    {
        let (ours, theirs) = tokio::io::duplex(64 << 10);
        let carried = async {
            match (self.parts(), target) {
                (Some((client, way)), target) => relay::relay(client, way, target, theirs).await,
                (None, Target::Ip(to)) => self.tcp(theirs, *to).await,
                (None, Target::Name(..)) => Err(other("no name goes through it")),
            }
        };
        let answered = request(ours);
        tokio::pin!(carried, answered);
        tokio::select! {
            biased;
            Err(e) = &mut carried => Err(e.to_string()),
            answer = &mut answered => answer,
        }
    }
}
impl dns::Tunnel for Hop {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
        let (client, relay) = tokio::io::duplex(64 * 1024);
        let hop = self.clone();
        tokio::spawn(async move { hop.tcp(relay, to).await });
        client
    }

    fn datagrams(&self, to: SocketAddr, socket: UdpSocket) -> tokio::task::JoinHandle<()> {
        let hop = self.clone();
        tokio::spawn(async move { hop.carry(to, socket).await })
    }
}
pub struct Chain {
    pub exit: Hop,
    first: Hop,
    /// Auto's: the way it goes by now, which another may take the place of (crate::auto)
    by: Mutex<Option<Arc<Chain>>>,
    /// a connection was carried since this was last looked at
    pub(crate) used: std::sync::atomic::AtomicBool,
    /// goes with it: who waits for that knows that the connection is over
    _over: Option<oneshot::Sender<()>>,
}
impl Chain {
    /// Auto's connection, by the way it found, and what ends with it.
    pub(crate) fn by(way: Arc<Chain>) -> (Arc<Self>, oneshot::Receiver<()>) {
        let (tell, over) = oneshot::channel();
        (Arc::new(Self { exit: way.exit.clone(), first: way.first.clone(), by: Mutex::new(Some(way)), used: Default::default(), _over: Some(tell) }), over)
    }
    pub(crate) fn goes_by(&self, way: Arc<Chain>) {
        *self.by.lock().unwrap() = Some(way);
    }
    /// What carries a new connection: itself, but for Auto's.
    pub fn now(self: &Arc<Self>) -> Arc<Self> {
        self.used.store(true, std::sync::atomic::Ordering::Relaxed);
        self.by.lock().unwrap().clone().unwrap_or_else(|| self.clone())
    }
    /// The profile, by which the apps go to the sites themselves: the spoof is for the way to a server.
    pub fn fragment(ways: dns::Ways, tricks: Tricks) -> Arc<Self> {
        let first = Hop(Arc::new(Leg::Direct(ways)));
        let exit = Hop(Arc::new(Leg::Fragment(first.clone(), Tricks { spoof: None, ..tricks })));
        Arc::new(Self { first, exit, by: Mutex::default(), used: Default::default(), _over: None })
    }
    pub async fn open(
        plan: &Plan,
        mut ways: dns::Ways,
        data: &Path,
        log: Log,
    ) -> Result<Arc<Self>, String> {
        if plan.first == "auto" {
            return crate::auto::open(plan, ways, data, log).await;
        }
        let [direct, remote] = dns::Client::both(&plan.settings, &ways)?;
        let servers = [remote, direct];
        crate::masterdns::folder(data);
        // a test without the app's folder keeps nothing
        let folder = (!data.as_os_str().is_empty()).then(|| data.join("psiphon"));
        if !plan.is_single() {
            ways.tcp = crate::roam::little_waits(ways.tcp);
        }
        let raw = Hop(Arc::new(Leg::Direct(ways)));
        let mut first = raw.clone();
        let mut last = raw;
        for (i, key) in [&plan.first, &plan.last].into_iter().filter(|key| !key.is_empty()).enumerate() {
            let nested = i == 1;
            let mut s = plan.settings.clone();
            if nested && plan.first != "fragment" {
                s["wireguard-noise"] = Value::Null;
            }
            if nested && plan.first == "fragment" {
                // the hop cuts what comes; ECH, and what is no cut with it, stays
                let with = s["tls-tricks"]["ech-with"].as_str().filter(|w| *w != "fragment");
                s["tls-tricks"] = serde_json::json!({ "enable-ech": s["tls-tricks"]["enable-ech"], "ech-with": with });
                // so does its spoof
                s["spoof"] = Value::Null;
            } else if nested {
                inside(&mut s, &first);
            }
            let layer = match key.as_str() {
                "fragment" => {
                    let tricks = Tricks::from_settings(&s, true)?;
                    // alone it is the profile (`Chain::fragment`)
                    Leg::Fragment(first.clone(), if plan.last.is_empty() { Tricks { spoof: None, ..tricks } } else { tricks })
                }
                "profile" => {
                    let entries = crate::config::hops(&plan.config)?;
                    let mut leg = None;
                    // one WARP through another is a device of its own: its server knows each by its key
                    let mut warps = nested && plan.first.starts_with("warp");
                    for entry in entries.iter().rev() {
                        let inner = nested || leg.is_some();
                        if let Some(leg) = leg.take() {
                            first = Hop(Arc::new(leg));
                            s["wireguard-noise"] = Value::Null;
                            inside(&mut s, &first);
                        }
                        leg = Some(match kind(entry) {
                            Kind::OpenVpn => {
                                let noise = if inner { None } else { crate::noise::from_settings(&s)? };
                                let (link, mtu) = openvpn::open(entry, first.clone(), servers.clone(), noise).await?;
                                // the user's, but never more than the server takes
                                let mtu = mtu.min(warp_link::mtu(&s, &Value::Null, mtu)?);
                                Leg::Ip(IpLink::new(link, mtu))
                            }
                            Kind::Ip => {
                                let store = data.join(if warps { "warp-inner.json" } else { "warp.json" });
                                warps |= entry["type"] != "wireguard";
                                let place = warp_link::Place { hop: first.clone(), settings: Arc::new(s.clone()), servers: servers.clone(), store, nested: inner, log: log.clone() };
                                let link = warp_link::endpoint(entry, place).await?;
                                let mtu = warp_link::mtu(&s, entry, link.mtu.unwrap_or(warp_link::LEAST))?;
                                Leg::Ip(IpLink::new(link, mtu))
                            }
                            Kind::Psiphon => {
                                let place = psiphon::Place { hop: first.clone(), servers: servers.clone(), data: folder.clone(), nested: inner, log: log.clone() };
                                psiphon(&s, entry["egress_region"].as_str(), place).await?
                            }
                            Kind::Tor => onion(entry, &s, first.clone(), &servers, data, &log).await?,
                            Kind::Proxy => {
                                let fixed = proxy::outbound(entry, &s)?;
                                let mut way = outbound(&fixed, &first, &servers, &s).await?;
                                if let Some(v) = &fixed.download {
                                    way.download = Some(Box::new(outbound(v, &first, &servers, &s).await?));
                                }
                                Leg::Fixed(fixed.client, way)
                            }
                        });
                    }
                    leg.ok_or("Select one proxy or endpoint")?
                }
                "argo" => {
                    let reach = argo::Reach { dial: first.dial(), servers: servers.clone() };
                    let files = argo::Files {
                        list: data.join("argo_server_list"),
                        warp: data.join("warp.json"),
                    };
                    let options = argo::Options::from_settings(&s)?;
                    let session = argo::connect(&options, &reach, &files).await?;
                    let weak = Arc::downgrade(&session);
                    tokio::spawn(async move {
                        let mut wait = 60;
                        loop {
                            tokio::time::sleep(Duration::from_secs(wait)).await;
                            let Some(session) = weak.upgrade() else { break };
                            wait = if session
                                .say("keepalive", Duration::from_secs(30))
                                .await
                                .is_ok()
                            {
                                900
                            } else {
                                60
                            };
                        }
                    });
                    Leg::Argo(session)
                }
                "warp" | "warp_masque" => {
                    let file = if nested && plan.first.starts_with("warp") {
                        "warp-inner.json"
                    } else {
                        "warp.json"
                    };
                    let (path, masque) = (data.join(file), key == "warp_masque");
                    let inner = nested && plan.first != "fragment";
                    IpLink::kept(&s["unblocker"]["warp"], &first, &s, move |hop, s| {
                        let mut store = warp_link::Store::open(path.clone());
                        async move { warp_link::via(&s, masque, &mut store, &hop, inner).await }
                    }).await?
                }
                "proton" => {
                    IpLink::kept(&Value::Null, &first, &s, |hop, s| async move {
                        warp_link::proton_via(&s, &hop).await
                    }).await?
                }
                "psiphon" => {
                    let inner = nested && plan.first != "fragment";
                    psiphon(&s, None, psiphon::Place { hop: first.clone(), servers: servers.clone(), data: folder.clone(), nested: inner, log: log.clone() }).await?
                }
                "tor" => onion(&s["unblocker"]["tor"], &s, first.clone(), &servers, data, &log).await?,
                "mhr" => match pieces::Own::from_settings(&s)? {
                    Some(own) => {
                        let (client, way) = own.open(&s, first.dial()).await?;
                        Leg::Fixed(client, way)
                    }
                    // the engine relays the requests itself, by this hop
                    None if nested => continue,
                    None => return Err(NO_SERVER.into()),
                },
                _ => return Err(format!("Unsupported chain profile: {key}")),
            };
            last = Hop(Arc::new(layer));
            if !nested {
                first = last.clone();
            }
        }
        Ok(
            Arc::new(Self {
                first,
                exit: last,
                by: Mutex::default(),
                used: Default::default(),
                _over: None,
            }),
        )
    }
    pub async fn goodbye(&self) {
        let by = self.by.lock().unwrap().clone();
        let (exit, first) = by.as_ref().map_or((&self.exit, &self.first), |by| (&by.exit, &by.first));
        for h in [exit, first] {
            if let Leg::Argo(session) = &*h.0 {
                let _ = session.say("disconnect", Duration::from_secs(3)).await;
            }
            if Arc::ptr_eq(&first.0, &exit.0) {
                break;
            }
        }
    }
}
/// The TLS tricks of what goes through `hop`, where no filter sees it: no spoof, and no fragment but for a proxy. Its server may go by the name in a
/// hello instead of the address it is told (Xray's sniffing, which all of Argo's do), so to another site where the name is made up.
/// It reads one record: the name is in the second, unless Settings > Chain has that off.
fn inside(s: &mut Value, hop: &Hop) {
    s["spoof"] = Value::Null;
    let t = &s["tls-tricks"];
    s["tls-tricks"] = serde_json::json!({
        "enable-ech": t["enable-ech"], "ech-with": t["ech-with"],
        "enable-fragment": hop.parts().is_some_and(|(client, _)| client.reads_names()) && s["chain-cut"] != false, "fragment-size": crate::fragment::BEFORE_NAME.to_string(), "fragment-max-split": "2",
    });
}
async fn outbound(
    p: &Fixed,
    first: &Hop,
    servers: &[Arc<dns::Client>; 2],
    s: &Value,
) -> Result<Outbound, String> {
    let ips = match p.server.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => dns::lookup(servers, &p.server).await?,
    };
    let tls = p.secured(servers).await?;
    let mut way = Outbound::new(
        ips.into_iter().map(|ip| SocketAddr::new(ip, p.port)).collect(),
        tls,
        p.transport.clone(),
        first.dial(),
    );
    way.chain = Some(first.clone());
    way.slow = first.slow();
    way.udp_noise = crate::noise::from_settings(s)?.map(Arc::new);
    Ok(way)
}
/// Tor's leg, which dials by itself too. `own`: a config of the type, or the settings of the built-in one.
async fn onion(own: &Value, s: &Value, hop: Hop, servers: &[Arc<dns::Client>; 2], data: &Path, log: &Log) -> Result<Leg, String> {
    if data.as_os_str().is_empty() {
        return Err("Tor needs a folder for its directory".into());
    }
    let nowhere = Outbound::new(vec![], None, Transport::Tcp, hop.dial());
    let place = tor::Place { hop, servers: servers.clone(), data: data.join(tor::FOLDER), log: log.clone() };
    let tunnel = tor::Tunnel::open(own, s, place).await.map_err(|e| format!("Tor: {e}"))?;
    Ok(Leg::Fixed(relay::Client::Other(Arc::new(tunnel)), nowhere))
}
/// Psiphon's leg: it dials by itself.
async fn psiphon(s: &Value, region: Option<&str>, place: psiphon::Place) -> Result<Leg, String> {
    let nowhere = Outbound::new(vec![], None, Transport::Tcp, place.hop.dial());
    let tunnel = psiphon::Tunnel::open(s, region, place).await.map_err(|e| format!("Psiphon: {e}"))?;
    Ok(Leg::Fixed(relay::Client::Other(Arc::new(tunnel)), nowhere))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;
    use base64::Engine;
    use boringtun::{
        noise::{Tunn, TunnResult},
        x25519::{StaticSecret, PublicKey},
    };
    #[tokio::test]
    async fn a_ping_goes_through_a_link_and_is_refused_by_a_proxy() {
        let (send, mut up) = mpsc::channel(8);
        let (down, receive) = mpsc::channel(8);
        let link = Packets { addresses: vec![("10.2.0.2".parse().unwrap(), 32)], send, receive, mtu: None };
        let hop = Hop(Arc::new(Leg::Fragment(Hop(Arc::new(Leg::Ip(IpLink::new(link, 1280)))), Tricks::default())));
        let (app, site): (Ipv4Addr, Ipv4Addr) = ("172.19.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap());
        let sent = |last: u8| packet::icmp(app, site, &[8, 0, 0, 0, 77, 7, 0, last, b'x']);
        let own = || Err(other("not past the link"));
        let (one, two) = (sent(1), sent(2));
        let server = async {
            let asked = [up.recv().await.unwrap(), up.recv().await.unwrap()];
            // two with one number are two in the link; the later is answered first, a stranger's answer is nobody's
            for question in asked.iter().rev() {
                let (src, dst, message) = packet::ping(question).unwrap();
                assert_eq!((src, dst), ("10.2.0.2".parse().unwrap(), site));
                let mut answer = message.to_vec();
                answer[0] = 0;
                down.send(packet::icmp("9.9.9.9".parse().unwrap(), src, &answer)).await.unwrap();
                down.send(packet::icmp(site, src, &answer)).await.unwrap();
            }
        };
        let (first, second, ()) = tokio::join!(crate::ping::through(&one, site, &hop, own), crate::ping::through(&two, site, &hop, own), server);
        for (answer, last) in [(first, 1), (second, 2)] {
            assert_eq!(answer.unwrap(), packet::icmp(site, app, &[0, 0, 0, 0, 77, 7, 0, last, b'x']));
        }
        let proxy = proxy::outbound(&serde_json::json!({"type": "socks", "server": "127.0.0.1", "server_port": 9}), &Value::Null).unwrap();
        let way = Outbound::new(vec![], None, Transport::Tcp, crate::mhr::plain_dial());
        let hop = Hop(Arc::new(Leg::Fixed(proxy.client, way)));
        let refused = crate::ping::through(&one, site, &hop, own).await.unwrap();
        assert_eq!(packet::message(&refused).unwrap().2[..2], [3, 13]);
        // this very device's answers, by the kernel's socket; a build machine may let nobody ping
        if crate::ping::socket(true).is_ok() {
            let here = Ipv4Addr::LOCALHOST;
            let answer = crate::ping::through(&one, here, &Hop::plain(), || crate::ping::socket(true)).await.unwrap();
            assert_eq!(answer, packet::icmp(site, app, &[0, 0, 0, 0, 77, 7, 0, 1, b'x']));
        }
    }

    #[test]
    fn direction_and_validation() {
        for (status, field) in [
            ("unblocker", "unblocker"),
            ("extra_security", "extra-security"),
        ] {
            for &(mode, _) in chain_modes(status) {
                let mut s = json!(
                    { "chain-status" : status, "builtin-profile" : "warp_masque",
                    "mhr" : { "server" : "http://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:8000/p" } }
                );
                let selected = json!(
                    { "outbounds" : [{ "type" : "trojan", "server" : "127.0.0.1",
                    "server_port" : 444, "password" : "test" }] }
                )
                    .to_string();
                s[field] = json!({ "mode" : mode, "profile" : { "config" : selected } });
                let p = Plan::new(&s, "unused").unwrap();
                let expected = if status == "unblocker" {
                    (mode, "warp_masque")
                } else {
                    ("warp_masque", mode)
                };
                assert_eq!((p.first.as_str(), p.last.as_str()), expected);
                if mode == "profile" {
                    assert_eq!(p.config, selected)
                }
            }
        }
        // without a server of the user's MHR is no hop, and as the profile only behind another
        let mhr = |status: &str, field: &str, main: &str, hop: &str| Plan::new(&json!({ "chain-status": status, "builtin-profile": main, field: { "mode": hop } }), "");
        for (status, field) in [("unblocker", "unblocker"), ("extra_security", "extra-security")] {
            assert_eq!(mhr(status, field, "warp_masque", "mhr").unwrap_err(), NO_SERVER);
        }
        assert_eq!(mhr("extra_security", "extra-security", "mhr", "psiphon").unwrap_err(), NO_SERVER);
        assert_eq!(mhr("unblocker", "unblocker", "mhr", "psiphon").unwrap().last, "mhr");
        for mode in ["fragment", "unknown", "profile"] {
            let s = json!(
                { "chain-status" : "extra_security", "extra-security" : { "mode" : mode }
                }
            );
            assert!(Plan::new(& s, "").is_err());
        }
    }
    /// The test peer only accepts WireGuard datagrams inside a Trojan UDP stream.
    /// No UDP listener exists at the advertised endpoint.
    #[tokio::test]
    async fn proton_over_trojan_both_directions() {
        for (status, field, main, hop) in [
            ("extra_security", "extra-security", "", "proton"),
            ("unblocker", "unblocker", "proton", "profile"),
        ] {
            tokio::time::timeout(
                    Duration::from_secs(8),
                    async {
                        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let config = json!(
                            { "outbounds" : [{ "type" : "trojan", "server" : "127.0.0.1",
                            "server_port" : tcp.local_addr().unwrap().port(), "password"
                            : "test" }] }
                        )
                            .to_string();
                        let client = [5; 32];
                        let server = [6; 32];
                        let key = |k: [u8; 32]| {
                            base64::engine::general_purpose::STANDARD.encode(k)
                        };
                        let mut s = json!(
                            { "chain-status" : status, "builtin-profile" : main, "proton"
                            : { "private-key" : key(client), "protocol" :
                            "wireguard-udp", "udp-port" : 4000, "servers" : [{
                            "public-key" : key(PublicKey::from(&
                            StaticSecret::from(server)).to_bytes()), "udp-ip" :
                            "192.0.2.1" }] } }
                        );
                        s[field] = json!(
                            { "mode" : hop, "profile" : { "config" : config } }
                        );
                        let plan = Plan::new(&s, &config).unwrap();
                        let (send, mut outgoing) = mpsc::channel::<Vec<u8>>(crate::stack::PACKET_QUEUE);
                        let (incoming, rx) = mpsc::channel(crate::stack::PACKET_QUEUE);
                        let far = Stack::new(
                            &[("10.2.0.1".parse().unwrap(), 32)],
                            1280,
                            "10.2.0.1".parse().unwrap(),
                            send,
                            rx,
                        );
                        let listen = far.listen(80).unwrap();
                        let peer = tokio::spawn(async move {
                            let (mut socket, _) = tcp.accept().await.unwrap();
                            let mut header = [0; 68];
                            socket.read_exact(&mut header).await.unwrap();
                            assert_eq!(header[58], 3);
                            let mut tunnel = Tunn::new(
                                    StaticSecret::from(server),
                                    PublicKey::from(&StaticSecret::from(client)),
                                    None,
                                    None,
                                    5,
                                    None,
                                );
                            let mut out = vec![0; 65536];
                            let (mut read, mut write) = socket.into_split();
                            let (raw, mut input) = mpsc::channel(16);
                            tokio::spawn(async move {
                                loop {
                                    let mut h = [0; 11];
                                    if read.read_exact(&mut h).await.is_err() {
                                        break;
                                    }
                                    assert_eq!(& h[..7],& [1, 192, 0, 2, 1, 15, 160]);
                                    let mut d = vec![
                                        0; u16::from_be_bytes([h[7], h[8]]) as usize
                                    ];
                                    read.read_exact(&mut d).await.unwrap();
                                    if raw.send(d).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            loop {
                                let datagram = tokio::select! {
                                    Some(d) = input.recv() => match tunnel.decapsulate(None,&
                                    d,& mut out) { TunnResult::WriteToNetwork(b) => b.to_vec(),
                                    TunnResult::WriteToTunnelV4(p, _) => { let ip =
                                    packet::parse(p).unwrap(); if ip.flow.protocol ==
                                    packet::UDP { let response = packet::udp(ip.flow.dst, ip
                                    .flow.dst_port, ip.flow.src, ip.flow.src_port, ip.payload)
                                    .unwrap(); match tunnel.encapsulate(& response,& mut out) {
                                    TunnResult::WriteToNetwork(b) => b.to_vec(), _ => continue }
                                    } else { incoming.send(p.to_vec()).await.unwrap(); continue } } _
                                    => continue }, Some(p) = outgoing.recv() => match tunnel
                                    .encapsulate(& p,& mut out) { TunnResult::WriteToNetwork(b)
                                    => b.to_vec(), _ => continue }, else => break,
                                };
                                write.write_all(&[1, 192, 0, 2, 1, 15, 160]).await.unwrap();
                                write.write_u16(datagram.len() as u16).await.unwrap();
                                write.write_all(b"\r\n").await.unwrap();
                                write.write_all(&datagram).await.unwrap();
                            }
                        });
                        let c = Chain::open(
                                &plan,
                                dns::Ways::plain(),
                                Path::new(""),
                                quiet(),
                            )
                            .await
                            .unwrap();
                        let q = crate::ech::query("a.test", 1, 123);
                        assert_eq!(
                            c.exit.dns("10.2.0.1:53".parse().unwrap(),& q). await
                            .unwrap(), q
                        );
                        let (mut app, pipe) = tokio::io::duplex(128);
                        let relay = tokio::spawn(async move {
                            c.exit.tcp(pipe, "10.2.0.1:80".parse().unwrap()).await
                        });
                        let mut remote = listen.await.unwrap();
                        app.write_all(b"get").await.unwrap();
                        let mut bytes = [0; 3];
                        remote.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(& bytes, b"get");
                        remote.write_all(b"yes").await.unwrap();
                        app.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(& bytes, b"yes");
                        relay.abort();
                        peer.abort();
                    },
                )
                .await
                .unwrap()
        }
    }
}
