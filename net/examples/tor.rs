//! Tor alone, as a SOCKS server on loopback. On its stdin {"listen_port",
//! "data": a folder, "tor": what a config of the type says} and the settings' fields; the user is u, the password p.

use jiyu_net::relay::{self, Target};
use jiyu_net::{argo, chain, dns, tor, v2ray};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main(worker_threads = 1)]
async fn main() {
    let began = std::time::Instant::now();
    // ARTI=debug: what is in it speaks too
    if let Ok(level) = std::env::var("ARTI") {
        tracing_subscriber::fmt().with_env_filter(level).with_writer(std::io::stderr).init();
    }
    let ask: Value = serde_json::from_reader(std::io::stdin()).unwrap();
    let data: std::path::PathBuf = ask["data"].as_str().unwrap().into();
    // PAST_TUNNEL=1: past a VPN that runs, as a connect goes
    let past = || dns::Ways { udp: argo::udp_past_tunnel(), tcp: argo::Reach::past_tunnel(&ask).dial };
    let ways = std::env::var_os("PAST_TUNNEL").map_or_else(dns::Ways::plain, |_| past());
    let place = tor::Place { hop: chain::Hop::direct(ways.clone()), servers: dns::Client::both(&ask, &ways).unwrap(), data, log: Arc::new(move |_, says| if std::env::var_os("TRACE").is_some() { eprintln!("{:6.1} {says}", began.elapsed().as_secs_f32()) }) };
    let tunnel = tor::Tunnel::open(&ask["tor"], &ask, place).await.unwrap();
    let client = relay::Client::Other(Arc::new(tunnel));
    let nowhere = v2ray::Outbound::new(vec![], None, v2ray::Transport::Tcp, ways.tcp);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", ask["listen_port"].as_u64().unwrap() as u16)).await.unwrap();
    loop {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let (client, nowhere) = (client.clone(), nowhere.clone());
        tokio::spawn(async move {
            tcp.set_nodelay(true)?;
            let mut methods = vec![0; usize::from({ tcp.read_u8().await?; tcp.read_u8().await? })];
            tcp.read_exact(&mut methods).await?;
            tcp.write_all(&[5, 2]).await?;
            tcp.read_exact(&mut [0; 5]).await?;
            tcp.write_all(&[1, 0]).await?;
            let mut head = [0; 4];
            tcp.read_exact(&mut head).await?;
            let host = if head[3] == 1 {
                let mut ip = [0; 4];
                tcp.read_exact(&mut ip).await?;
                std::net::Ipv4Addr::from(ip).to_string()
            } else {
                let mut name = vec![0; tcp.read_u8().await?.into()];
                tcp.read_exact(&mut name).await?;
                String::from_utf8(name).unwrap()
            };
            let port = tcp.read_u16().await?;
            tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            relay::relay(&client, &nowhere, &Target::Name(host, port), tcp).await
        });
    }
}
