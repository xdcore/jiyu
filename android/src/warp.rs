use crate::{engine::{self, Carrier}, routing::{Action, Routing}, traffic::Tun};
use jiyu_net::{packet, stack::{BATCH, Stack}, tun::Udp, warp_link::{self, Packets, Store}};
use serde_json::Value;
use std::{collections::{HashMap, HashSet}, net::{IpAddr, SocketAddr}, path::Path, sync::Arc, time::{Duration, Instant}};
use tokio::sync::mpsc;

type DnsQuery = (SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>);
pub(crate) type DnsSender = mpsc::Sender<DnsQuery>;

pub(crate) struct Warp {
    settings: Value,
    store: Store,
    masque: bool,
    link: Packets,
    pub(crate) mtu: u16,
}

// Only the new tunnel carries the probes. Never test a VPN exit with a host socket.
async fn select_addresses(link: &mut Packets, mtu: u16, allow_v6: bool, budget: Duration) {
    if !link.addresses.iter().any(|(ip, _)| ip.is_ipv6()) { return }
    if allow_v6 && mtu >= 1280 {
        let probe = async {
            let (input, packets) = mpsc::channel(16);
            let cloudflare: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
            let google: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
            let stack = Stack::new(&link.addresses, mtu, cloudflare.ip(), link.send.clone(), packets);
            let pump = async {
                while let Some(packet) = link.receive.recv().await {
                    if input.send(packet).await.is_err() { break }
                }
            };
            tokio::select! {
                Ok(_) = stack.connect(cloudflare) => true,
                Ok(_) = stack.connect(google) => true,
                _ = pump => false,
            }
        };
        if matches!(tokio::time::timeout(budget, probe).await, Ok(true)) { return }
    }
    link.addresses.retain(|(ip, _)| ip.is_ipv4());
}

impl Warp {
    pub(crate) async fn open(settings: Value, data: &Path, masque: bool, network_v6: bool) -> Result<Self, String> {
        let mut store = Store::open(data.join("warp.json"));
        let mut link = open(&settings, masque, &mut store).await?;
        if !link.addresses.iter().any(|(addr, _)| addr.is_ipv4()) {
            return Err("The VPN provider did not assign an IPv4 address.".into());
        }
        let mtu = mtu(&settings, &link, warp_link::LEAST)?;
        select_addresses(&mut link, mtu, network_v6, Duration::from_millis(2500)).await;
        Ok(Self { settings, store, masque, link, mtu })
    }

    pub(crate) fn cidrs(&self) -> String {
        self.addresses().iter().map(|(ip, prefix)| format!("{ip}/{prefix}")).collect::<Vec<_>>().join(",")
    }

    fn addresses(&self) -> &[(IpAddr, u8)] {
        &self.link.addresses
    }

    pub(crate) async fn run(&mut self, tun: &Tun, routing: Option<Arc<Routing>>, ready: impl FnOnce()) -> Result<(), String> {
        let client = self.addresses().iter().find(|(addr, _)| addr.is_ipv4()).ok_or("VPN: no IPv4 address.")?.0;
        if let Some(routing) = &routing {
            routing.dual_stack.store(self.addresses().iter().any(|(addr, _)| addr.is_ipv6()), std::sync::atomic::Ordering::Relaxed);
        }
        let passthrough = routing.as_ref().is_some_and(|r| r.passthrough_tcp());
        let (to_tun, mut local_packets) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (incoming, from_tun) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (_stack, mut tcp) = Stack::inbound(self.mtu, to_tun.clone(), from_tun);
        let (udp, mut flows) = Udp::new(to_tun.clone());
        let (tunnel_out, mut tunnel_packets) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (tunnel_in, tunnel_input) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let tunnel_stack = Arc::new(Stack::new(self.addresses(), self.mtu, client, tunnel_out, tunnel_input));
        let (ask, mut queries) = mpsc::channel::<DnsQuery>(64);
        let mut awaiting = HashMap::<u16, (SocketAddr, IpAddr, mpsc::Sender<Vec<u8>>)>::new();
        let mut routes = HashMap::<packet::Flow, (Action, Instant)>::new();
        let mut dns_port = 32768u16;
        let mut packet = vec![0; usize::from(self.mtu)];
        // so many that wait are taken together: a turn of all this for each packet costs as much as the packet
        let (mut down, mut local, mut up) = (Vec::new(), Vec::new(), Vec::new());
        let mut live = engine::Live::new();
        // the connections of our own stack, where the apps' TCP passes it by
        let mut own = HashSet::<(SocketAddr, u16)>::new();
        ready();
        loop {
            let ended = tokio::select! {
                asked = live.asked() => {
                    engine::answer_live(asked, Carrier::Tunnel(tunnel_stack.clone(), ask.clone()), &routing);
                    false
                }
                read = tun.read(&mut packet) => {
                    let mut read = read;
                    let mut left = BATCH;
                    loop {
                        let n = match read {
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break false,
                            read => read.map_err(|_| "WARP: VPN read failed.")?,
                        };
                        let ended = 'one: {
                            if n == 0 { return Err("WARP: VPN interface closed.".into()) }
                            let data = &packet[..n];
                            let Some(routing) = &routing else {
                                if self.link.send.send(data.to_vec()).await.is_err() && self.reconnect().await? { return Ok(()) }
                                break 'one false;
                            };
                            let Some(ip) = packet::parse(data) else { break 'one false };
                            let (src, dst) = (SocketAddr::new(ip.flow.src, ip.flow.src_port), SocketAddr::new(ip.flow.dst, ip.flow.dst_port));
                            if ip.flow.protocol == packet::TCP {
                                if passthrough && dst.port() != 53 {
                                    if self.link.send.send(data.to_vec()).await.is_err() && self.reconnect().await? { return Ok(()) }
                                    break 'one false;
                                }
                                incoming.send(data.to_vec()).await.map_err(|_| "VPN stack stopped.")?;
                                break 'one false;
                            }
                            if ip.flow.protocol == packet::UDP && dst.port() == 53 {
                                udp.take(data);
                                break 'one false;
                            }
                            let now = Instant::now();
                            let action = match routes.get_mut(&ip.flow) {
                                Some((action, at)) if now.duration_since(*at) < Duration::from_secs(60) && !ip.syn => {
                                    *at = now;
                                    *action
                                }
                                _ => {
                                    let action = if ip.flow.protocol == packet::UDP {
                                        routing.flow(false, src, dst, &routing.packages(false, src, dst), ip.payload, true)
                                    } else {
                                        routing.ping(src, dst)
                                    };
                                    if routes.len() >= 8192 {
                                        routes.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(60));
                                    }
                                    if routes.len() < 8192 {
                                        routes.insert(ip.flow, (action, now));
                                    }
                                    action
                                }
                            };
                            match action {
                                Action::Proxy => self.link.send.send(data.to_vec()).await.is_err(),
                                Action::Direct if ip.flow.protocol == packet::UDP => {
                                    udp.take(data);
                                    false
                                }
                                Action::Direct if packet::ping(data).is_some() => {
                                    engine::ping(Carrier::Direct, None, data.to_vec(), to_tun.clone());
                                    false
                                }
                                Action::Block => {
                                    if let Some(reject) = packet::port_unreachable(data) {
                                        let _ = tun.write(&reject, &[]);
                                    }
                                    false
                                }
                                _ => false,
                            }
                        };
                        left -= 1;
                        if ended || left == 0 { break ended }
                        read = tun.next(&mut packet);
                    }
                }
                came = self.link.receive.recv_many(&mut down, BATCH) => {
                    for packet in down.drain(..) {
                        let dns = packet::parse(&packet).filter(|ip| ip.flow.protocol == packet::UDP)
                            .and_then(|ip| {
                                let (to, local, reply) = awaiting.get(&ip.flow.dst_port)?;
                                (ip.flow.dst == *local && SocketAddr::new(ip.flow.src, ip.flow.src_port) == *to)
                                    .then_some((reply, ip.payload))
                            });
                        if let Some((reply, payload)) = dns {
                            let _ = reply.try_send(payload.to_vec());
                        } else if (!passthrough && routing.is_some() || !own.is_empty()) && packet::parse(&packet)
                            .is_some_and(|ip| ip.flow.protocol == packet::TCP
                                && (!passthrough || own.contains(&(SocketAddr::new(ip.flow.src, ip.flow.src_port), ip.flow.dst_port))))
                        {
                            tunnel_in.send(packet).await.map_err(|_| "VPN upstream stack stopped.")?;
                        } else {
                            // one the kernel does not take is that one's loss
                            let _ = tun.write(&packet, &[]);
                        }
                    }
                    came == 0
                }
                count = local_packets.recv_many(&mut local, BATCH) => {
                    for packet in local.drain(..) {
                        let _ = tun.write(&packet, &[]);
                    }
                    if count == 0 { return Err("VPN stack stopped.".into()) }
                    false
                }
                count = tunnel_packets.recv_many(&mut up, BATCH) => {
                    if count == 0 { return Err("VPN upstream stack stopped.".into()) }
                    let mut ended = false;
                    for packet in up.drain(..) {
                        if passthrough && let Some(ip) = packet::parse(&packet) {
                            own.insert((SocketAddr::new(ip.flow.dst, ip.flow.dst_port), ip.flow.src_port));
                        }
                        ended = ended || self.link.send.send(packet).await.is_err();
                    }
                    ended
                }
                Some((stream, src, dst)) = tcp.recv() => {
                    engine::tcp_flow(Carrier::Tunnel(tunnel_stack.clone(), ask.clone()), routing.clone(), stream, src, dst);
                    false
                }
                Some(flow) = flows.recv() => {
                    if flow.dst.port() == 53 {
                        engine::udp_flow(Carrier::Tunnel(tunnel_stack.clone(), ask.clone()), routing.clone(), flow);
                    } else {
                        engine::udp_flow(Carrier::Direct, None, flow);
                    }
                    false
                }
                Some((to, query, reply)) = queries.recv() => {
                    awaiting.retain(|_, (_, _, reply)| !reply.is_closed());
                    let Some(&(local, _)) = self.addresses().iter().find(|(ip, _)| ip.is_ipv4() == to.is_ipv4()) else { continue };
                    // Keep the source port stable for all datagrams of a QUIC connection.
                    let port = if let Some((&port, _)) = awaiting.iter().find(|(_, (_, _, tx))| tx.same_channel(&reply)) {
                        port
                    } else {
                        if awaiting.len() >= 256 { continue }
                        while awaiting.contains_key(&dns_port) { dns_port = next_dns_port(dns_port); }
                        let port = dns_port;
                        dns_port = next_dns_port(port);
                        awaiting.insert(port, (to, local, reply));
                        port
                    };
                    if let Some(packet) = packet::udp(local, port, to.ip(), to.port(), &query) {
                        self.link.send.send(packet).await.is_err()
                    } else { false }
                }
            };
            if ended {
                awaiting.clear();
                if self.reconnect().await? { return Ok(()) }
            }
        }
    }

    // True only when Android must replace the TUN: a dual-stack one with an IPv4-only one, or one of another MTU.
    async fn reconnect(&mut self) -> Result<bool, String> {
        let fixed = self.masque.then(|| self.settings["unblocker"]["warp"]["masque"]["reconnect-delay"].as_u64())
            .flatten().filter(|&s| s > 0).map(Duration::from_secs);
        let mut wait = fixed.unwrap_or(Duration::from_secs(1));
        loop {
            warp_link::rest(wait).await;
            if let Ok(mut link) = open(&self.settings, self.masque, &mut self.store).await {
                let dual = self.addresses().iter().any(|(ip, _)| ip.is_ipv6());
                let mtu = mtu(&self.settings, &link, self.mtu)?;
                select_addresses(&mut link, mtu, dual, Duration::from_millis(2500)).await;
                let lost_v6 = dual && !link.addresses.iter().any(|(ip, _)| ip.is_ipv6());
                if !link.addresses.iter().eq(self.link.addresses.iter().filter(|(ip, _)| !lost_v6 || ip.is_ipv4())) {
                    return Err("WARP: tunnel addresses changed. Reconnect to use the new addresses.".into());
                }
                self.link = link;
                return Ok(std::mem::replace(&mut self.mtu, mtu) != mtu || lost_v6);
            }
            wait = fixed.unwrap_or((wait * 2).min(Duration::from_secs(30)));
        }
    }
}

fn next_dns_port(port: u16) -> u16 {
    if port == 49151 { 32768 } else { port + 1 }
}

/// The user's MTU, else what was measured for `link`, else `or`.
fn mtu(settings: &Value, link: &Packets, or: u16) -> Result<u16, String> {
    let own = if settings["builtin-profile"] == "proton" { &Value::Null } else { &settings["unblocker"]["warp"] };
    warp_link::mtu(settings, own, link.mtu.unwrap_or(or))
}

async fn open(settings: &Value, masque: bool, store: &mut Store) -> Result<Packets, String> {
    if settings["builtin-profile"] == "proton" {
        return tokio::time::timeout(Duration::from_secs(75), warp_link::open_proton(settings))
            .await.map_err(|_| format!("Proton: {}", jiyu_net::proton::SILENT))?;
    }
    tokio::time::timeout(Duration::from_secs(75), warp_link::open_packets(settings, masque, store))
        .await.map_err(|_| "WARP: no tunnel within 75 seconds.")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use tokio::{net::UnixDatagram, sync::mpsc};

    #[tokio::test]
    async fn ipv4_network_or_small_mtu_never_sends_an_ipv6_probe() {
        for (mtu, network_v6) in [(1420, false), (1200, true)] {
            let (send, mut sent) = mpsc::channel(8);
            let (_down, receive) = mpsc::channel(8);
            let v4 = ("10.2.0.2".parse().unwrap(), 32);
            let mut link = Packets { addresses: vec![v4, ("2001:db8::2".parse().unwrap(), 128)], send, receive, mtu: None };
            select_addresses(&mut link, mtu, network_v6, Duration::from_secs(1)).await;
            assert_eq!(link.addresses, [v4]);
            assert!(sent.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn unanswered_probes_keep_ipv4_and_never_retry_during_ipv4_session() {
        let (send, mut sent) = mpsc::channel(8);
        let (_down, receive) = mpsc::channel(8);
        let v4 = ("10.2.0.2".parse().unwrap(), 32);
        let mut link = Packets { addresses: vec![v4, ("2001:db8::2".parse().unwrap(), 128)], send, receive, mtu: None };
        select_addresses(&mut link, 1420, true, Duration::from_millis(100)).await;
        assert_eq!(link.addresses, [v4]);
        let mut targets = std::collections::HashSet::new();
        while let Ok(p) = sent.try_recv() {
            let ip = packet::parse(&p).unwrap();
            assert!(ip.syn && ip.flow.dst.is_ipv6() && ip.flow.dst_port == 443);
            targets.insert(ip.flow.dst);
        }
        assert_eq!(targets.len(), 2);
        select_addresses(&mut link, 1420, true, Duration::from_secs(1)).await;
        assert!(sent.try_recv().is_err());
    }

    #[tokio::test]
    async fn one_working_ipv6_peer_is_enough() {
        let (send, incoming) = mpsc::channel(8);
        let (out, receive) = mpsc::channel(8);
        let server = "2001:4860:4860::8888".parse().unwrap();
        let far = Stack::new(&[(server, 128)], 1280, server, out, incoming);
        let _listener = far.listen(443).unwrap();
        let mut link = Packets {
            addresses: vec![("10.2.0.2".parse().unwrap(), 32), ("2001:db8::2".parse().unwrap(), 128)],
            send, receive, mtu: None,
        };
        select_addresses(&mut link, 1280, true, Duration::from_secs(1)).await;
        assert_eq!(link.addresses.len(), 2);
    }

    #[tokio::test]
    async fn transfers_whole_ip_packets_between_vpn_interface_and_link() {
        let (app, tun) = UnixDatagram::pair().unwrap();
        let tun = OwnedFd::from(tun.into_std().unwrap());
        let (send, mut uplink) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (downlink, receive) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let mut warp = Warp {
            settings: Value::Null, store: Store::open("unused-warp-test.json".into()), masque: false, mtu: 1280,
            link: Packets { addresses: vec![("172.16.0.2".parse().unwrap(), 32)], send, receive, mtu: None },
        };
        let client = warp.addresses()[0].0;
        let dns = "1.1.1.1".parse().unwrap();
        let query = jiyu_net::packet::udp(client, 1234, dns, 53, b"query").unwrap();
        let answer = jiyu_net::packet::udp(dns, 53, client, 1234, b"answer").unwrap();
        let (ready, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            warp.run(&Tun::new(tun).unwrap(), None, || { let _ = ready.send(()); }).await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            wait.await.unwrap();
            app.send(&query).await.unwrap();
            assert_eq!(uplink.recv().await.unwrap(), query);
            downlink.send(answer.clone()).await.unwrap();
            let mut read = [0; 1280];
            let n = app.recv(&mut read).await.unwrap();
            assert_eq!(&read[..n], answer);
        }).await.unwrap();
        task.abort();
    }

    #[tokio::test]
    async fn remote_dns_uses_the_packet_link_and_replies_from_the_vpn_listener() {
        let (app, tun) = UnixDatagram::pair().unwrap();
        let (send, mut uplink) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (downlink, receive) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let client: IpAddr = "10.2.0.2".parse().unwrap();
        let listener: IpAddr = crate::routing::LISTENER.parse().unwrap();
        let routing = Arc::new(Routing::new(&serde_json::json!({"remote-dns-address":"9.9.9.9"}), Path::new(".")).unwrap());
        let remote = routing.remote_dns.at().await.unwrap();
        let mut warp = Warp {
            settings: Value::Null, store: Store::open("unused-warp-test.json".into()), masque: false, mtu: 1280,
            link: Packets { addresses: vec![(client, 32)], send, receive, mtu: None },
        };
        let tun = OwnedFd::from(tun.into_std().unwrap());
        let task = tokio::spawn(async move {
            warp.run(&Tun::new(tun).unwrap(), Some(routing), || {}).await
        });
        let query = jiyu_net::ech::query("example.org", 1, 12);
        let answer = jiyu_net::dns_message::fake_a(&query, "192.0.2.15".parse().unwrap()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            // An ordinary TCP packet keeps the kernel's sequence numbers in both directions.
            let mut syn = vec![0u8; 40];
            syn[0] = 0x45;
            syn[3] = 40;
            syn[9] = packet::TCP;
            syn[12..20].copy_from_slice(&[10, 2, 0, 2, 192, 0, 2, 15]);
            syn[20..24].copy_from_slice(&[128, 1, 1, 187]);
            syn[32] = 0x50;
            syn[33] = 2;
            app.send(&syn).await.unwrap();
            assert_eq!(uplink.recv().await.unwrap(), syn);
            syn[12..20].rotate_left(4);
            syn[20..24].rotate_left(2);
            syn[33] = 0x12;
            downlink.send(syn.clone()).await.unwrap();
            let mut buf = [0; 1280];
            let n = app.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], syn);
            let aaaa = jiyu_net::ech::query("example.org", 28, 11);
            app.send(&packet::udp(client, 34000, listener, 53, &aaaa).unwrap()).await.unwrap();
            let n = app.recv(&mut buf).await.unwrap();
            assert_eq!(packet::parse(&buf[..n]).unwrap().payload, jiyu_net::dns_message::empty(&aaaa).unwrap());
            assert!(uplink.try_recv().is_err());
            app.send(&packet::udp(client, 34000, listener, 53, &query).unwrap()).await.unwrap();
            let upstream = uplink.recv().await.unwrap();
            let upstream = packet::parse(&upstream).unwrap();
            assert_eq!((upstream.flow.dst, upstream.flow.dst_port), (remote.ip(), remote.port()));
            assert_eq!(upstream.payload, query);
            downlink.send(packet::udp(remote.ip(), remote.port(), client, upstream.flow.src_port, &answer).unwrap()).await.unwrap();
            let mut read = [0; 1280];
            let n = app.recv(&mut read).await.unwrap();
            let reply = packet::parse(&read[..n]).unwrap();
            assert_eq!((reply.flow.src, reply.flow.dst_port), (listener, 34000));
            assert_eq!(reply.payload, answer);
        }).await.unwrap();
        task.abort();
    }

    /// Many packets at once come out whole and in their order, both ways; a ping goes as its rule says.
    #[tokio::test]
    async fn packets_that_wait_are_taken_together_and_in_order() {
        let (app, tun) = UnixDatagram::pair().unwrap();
        let (send, mut uplink) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (downlink, receive) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (client, site): (std::net::Ipv4Addr, std::net::Ipv4Addr) = ("10.2.0.2".parse().unwrap(), "192.0.2.15".parse().unwrap());
        let rules = serde_json::json!({"route-rule": {"rules": [{"enabled": true, "outbound": "direct", "ip_cidr": ["127.0.0.0/8"]}]}});
        let routing = Arc::new(Routing::new(&rules, Path::new(".")).unwrap());
        assert!(!routing.passthrough_tcp());
        let mut warp = Warp {
            settings: Value::Null, store: Store::open("unused-warp-test.json".into()), masque: false, mtu: 1280,
            link: Packets { addresses: vec![(client.into(), 32)], send, receive, mtu: None },
        };
        let tun = Tun::new(OwnedFd::from(tun.into_std().unwrap())).unwrap();
        let task = tokio::spawn(async move { warp.run(&tun, Some(routing), || {}).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0; 1280];
            // more than a turn takes
            let up = async { for n in 0..200u16 { app.send(&packet::udp(client.into(), 5000, site.into(), 443, &n.to_be_bytes()).unwrap()).await.unwrap(); } };
            let taken = async { for n in 0..200u16 { assert_eq!(packet::parse(&uplink.recv().await.unwrap()).unwrap().payload, n.to_be_bytes()) } };
            tokio::join!(up, taken);
            for turn in 0..40u16 {
                for n in 0..5u16 { downlink.send(packet::udp(site.into(), 443, client.into(), 5000, &(turn * 5 + n).to_be_bytes()).unwrap()).await.unwrap() }
                for n in 0..5u16 {
                    let size = app.recv(&mut buf).await.unwrap();
                    assert_eq!(packet::parse(&buf[..size]).unwrap().payload, (turn * 5 + n).to_be_bytes());
                }
            }
            let ping = packet::icmp(client, site, &[8, 0, 0, 0, 1, 2, 0, 1]);
            app.send(&ping).await.unwrap();
            assert_eq!(uplink.recv().await.unwrap(), ping);
            // a build machine may let nobody ping
            if jiyu_net::ping::socket(true).is_ok() {
                let here = std::net::Ipv4Addr::LOCALHOST;
                app.send(&packet::icmp(client, here, &[8, 0, 0, 0, 1, 2, 0, 1])).await.unwrap();
                let size = app.recv(&mut buf).await.unwrap();
                assert_eq!(buf[..size], packet::icmp(here, client, &[0, 0, 0, 0, 1, 2, 0, 1]));
                assert!(uplink.try_recv().is_err());
            }
        }).await.unwrap();
        task.abort();
    }

    /// An app's TCP by the rules' way: ended here, and carried on by the tunnel's own stack; every byte there and back, several at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_through_both_stacks_is_whole() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (app, tun) = UnixDatagram::pair().unwrap();
        let (send, uplink) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (downlink, receive) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let client: IpAddr = "10.2.0.2".parse().unwrap();
        let rules = serde_json::json!({"route-rule": {"rules": [{"enabled": true, "outbound": "direct", "domain_suffix": [".ir"]}]}});
        let routing = Arc::new(Routing::new(&rules, Path::new(".")).unwrap());
        assert!(!routing.passthrough_tcp());
        let mut warp = Warp {
            settings: Value::Null, store: Store::open("unused-warp-test.json".into()), masque: false, mtu: 1280,
            link: Packets { addresses: vec![(client, 32)], send, receive, mtu: None },
        };
        let tun = Tun::new(OwnedFd::from(tun.into_std().unwrap())).unwrap();
        let vpn = tokio::spawn(async move { warp.run(&tun, Some(routing), || {}).await });
        // the server at the tunnel's end, which says all back
        let (_far, mut accepted) = Stack::inbound(1280, downlink, uplink);
        let server = tokio::spawn(async move {
            while let Some((stream, src, _)) = accepted.recv().await {
                assert_eq!(src.ip(), client);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                    let _ = write.shutdown().await;
                });
            }
        });
        // the apps, on a stack in the place of the phone's
        let (out, mut packets) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (inject, incoming) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let apps = Stack::new(&[(client, 32)], 1280, client, out, incoming);
        let pump = tokio::spawn(async move {
            let mut buf = [0; 1280];
            loop {
                tokio::select! {
                    Some(packet) = packets.recv() => { let _ = app.send(&packet).await; }
                    Ok(n) = app.recv(&mut buf) => { let _ = inject.send(buf[..n].to_vec()).await; }
                }
            }
        });
        let one = async |seed: u32| {
            let stream = apps.connect("192.0.2.15:443".parse().unwrap()).await.unwrap();
            let (mut read, mut write) = tokio::io::split(stream);
            let data: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(seed) >> 5) as u8).collect();
            let (mut back, wanted) = (Vec::new(), data.clone());
            let up = async { write.write_all(&data).await.unwrap(); write.shutdown().await.unwrap() };
            tokio::join!(up, async { read.read_to_end(&mut back).await.unwrap(); });
            assert!(back == wanted, "{seed}: {} bytes of {}", back.len(), wanted.len());
        };
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(one(7), one(11), one(13)) }).await.unwrap();
        for task in [pump, server] { task.abort() }
        vpn.abort();
    }
}
