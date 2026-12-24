//! WARP's device and peer before the Rust engine starts (jiyu_net::warp_link): the device kept in
//! warp.json in the service's folder, the peer from the hop's source, probed and scanned from sockets
//! marked past the tunnel.

use super::plan::{Peer, Plan};
use jiyu_net::proton::Transport;
use jiyu_net::warp_link::Store;
use serde_json::Value;
use std::net::SocketAddr;

fn bind(peer: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    super::tunnel::marked_udp(peer)
}

/// Fills a WARP plan's key, addresses and peer. Err: WARP cannot start (the app hears why).
pub async fn prepare(plan: &mut Plan) -> Result<(), String> {
    let Some(w) = plan.warp.clone() else { return Ok(()) };
    let license = w.get("license-key").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let mut store = Store::open(crate::data_dir().join("warp.json"));
    if let Some(masque) = plan.masque.as_mut() {
        let keys = store.masque_keys(&license, &plan.tricks).await?;
        let v4 = keys.v4.parse::<std::net::Ipv4Addr>().ok().map(|a| (std::net::IpAddr::V4(a), 32));
        let v6 = keys.v6.parse::<std::net::Ipv6Addr>().ok().map(|a| (std::net::IpAddr::V6(a), 128));
        plan.addresses = v4.into_iter().chain(v6).collect();
        masque.keys = Some(keys);
        return Ok(());
    }
    let device = store.device(&license, &plan.tricks).await?;
    let peer = jiyu_net::warp_link::peer(&w, &device, plan.noise.as_ref(), &mut store, &bind).await?;
    plan.private_key = device.private_key;
    plan.addresses = device.addresses();
    plan.peers = vec![Peer {
        host: peer.ip().to_string(),
        port: peer.port(),
        public_key: device.peer_key,
        transport: Transport::Udp,
        server_name: String::new(),
        hello: None,
        tricks: Default::default(),
        fewer_acks: false,
    }];
    Ok(())
}
