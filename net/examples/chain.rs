//! A chain on the internet, by hand, as a SOCKS and HTTP proxy on loopback: the app's settings in JSON on stdin, with "listen_port",
//! "data" (a folder) and "config" (for a hop that is a profile). PAST_TUNNEL=1: past a VPN that runs.

use jiyu_net::inbound::{DatagramDial, Datagrams, Dial, Listener};
use jiyu_net::{argo, chain, dns};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

#[tokio::main]
async fn main() {
    let settings: Value = serde_json::from_reader(std::io::stdin()).unwrap();
    let ways = std::env::var_os("PAST_TUNNEL").map_or_else(dns::Ways::plain, |_| argo::past_tunnel());
    dns::set(&settings);
    let config = settings["config"].as_str().unwrap_or_default();
    let plan = if chain::active(&settings) { chain::Plan::new(&settings, config) } else { Ok(chain::Plan::single(&settings, config)) };
    let began = Instant::now();
    let log: chain::Log = Arc::new(move |_, says| eprintln!("{:.1} {says}", began.elapsed().as_secs_f32()));
    let opened = async { chain::Chain::open(&plan?, ways, settings["data"].as_str().unwrap().as_ref(), log.clone()).await };
    let chain = match opened.await {
        Ok(chain) => chain,
        Err(e) => return println!("no: {e}"),
    };
    println!("open in {:.1} s", began.elapsed().as_secs_f32());
    // RESOLVE=: a name asked of the remote DNS through it
    if let Ok(name) = std::env::var("RESOLVE") {
        return println!("{name}: {:?}", chain.exit.resolve(&settings, &name).await);
    }
    let listener = Listener { address: ([127, 0, 0, 1], settings["listen_port"].as_u64().unwrap() as u16).into(), password: None };
    let bound = listener.bind().await.unwrap();
    let settings = Arc::new(settings);
    let dial: Dial = {
        let (exit, settings) = (chain.exit.clone(), settings.clone());
        Arc::new(move |host, port| {
            let (exit, settings, log) = (exit.clone(), settings.clone(), log.clone());
            Box::pin(async move {
                let to = exit.target(&settings, &host, port).await.map_err(std::io::Error::other)?;
                let (app, mut ours) = tokio::io::duplex(64 << 10);
                tokio::spawn(async move {
                    let carried = exit.ask(&to, |mut io| async move { tokio::io::copy_bidirectional(&mut ours, &mut io).await.map_err(|e| e.to_string()) });
                    if let Err(e) = carried.await {
                        log(3, format!("{host}: {e}"));
                    }
                });
                Ok(Box::new(app) as _)
            })
        })
    };
    let exit = chain.exit.clone();
    let udp: DatagramDial = Arc::new(move |host, port| {
        let (exit, settings) = (exit.clone(), settings.clone());
        Box::pin(async move {
            let ip = exit.resolve(&settings, &host).await.or(host.parse().map_err(|_| "no address")).map_err(std::io::Error::other)?;
            Datagrams::through(&exit, SocketAddr::new(ip, port)).await
        })
    });
    listener.serve(bound, dial, udp, Arc::default()).await.unwrap();
}
