//! How fast a config carries, on this host: its JSON (one entry of a profile) on stdin, STREAMS= at once for SECONDS= each
//! way, to a source and a sink of this program's own, with the processor time this process took. Another client is
//! measured as the SOCKS server it is: {"type":"socks",…}, and its time is /proc's.

use jiyu_net::{chain, dns};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn cpu() -> f64 {
    let mut t = unsafe { std::mem::zeroed::<libc::timespec>() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
}

/// Sends for ever to who says "d", takes for ever from who says "u". On threads of its own: its time is not the config's.
fn site(taken: Arc<AtomicU64>) -> SocketAddr {
    let (tell, at) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async {
            let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tell.send(door.local_addr().unwrap()).unwrap();
            while let Ok((mut io, _)) = door.accept().await {
                let taken = taken.clone();
                tokio::spawn(async move {
                    let mut buf = vec![7; 1 << 18];
                    if io.read_u8().await.ok() == Some(b'd') {
                        while io.write_all(&buf).await.is_ok() {}
                    }
                    while let Ok(n @ 1..) = io.read(&mut buf).await {
                        taken.fetch_add(n as u64, Relaxed);
                    }
                });
            }
        })
    });
    at.recv().unwrap()
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let entry: Value = serde_json::from_reader(std::io::stdin()).expect("a config's JSON");
    let content = json!({"outbounds": [entry]}).to_string();
    chain::supported(&content, &Value::Null).unwrap();
    let plan = chain::Plan::single(&json!({}), &content);
    let chain = chain::Chain::open(&plan, dns::Ways::plain(), std::path::Path::new(""), chain::quiet()).await.unwrap();
    let (streams, seconds) = (number("STREAMS", 1), number("SECONDS", 3));
    let sunk = Arc::new(AtomicU64::new(0));
    let to = site(sunk.clone());
    let mut said = json!({"streams": streams});
    for (way, word) in [("down", b"d"), ("up", b"u")] {
        let came = Arc::new(AtomicU64::new(0));
        let work = tokio::task::LocalSet::new();
        for _ in 0..streams {
            let (exit, came) = (chain.exit.clone(), came.clone());
            let (mut app, ours) = tokio::io::duplex(1 << 18);
            work.spawn_local(async move { exit.tcp(ours, to).await });
            work.spawn_local(async move {
                let mut buf = vec![7; 1 << 16];
                app.write_all(word).await.unwrap();
                match word {
                    b"d" => while let Ok(n @ 1..) = app.read(&mut buf).await { came.fetch_add(n as u64, Relaxed); },
                    _ => while app.write_all(&buf).await.is_ok() {},
                }
            });
        }
        let count = if way == "down" { &came } else { &sunk };
        // the first moments are the connections'
        work.run_until(tokio::time::sleep(Duration::from_millis(500))).await;
        let (before, used) = (count.load(Relaxed), cpu());
        work.run_until(tokio::time::sleep(Duration::from_secs(seconds))).await;
        let (all, used) = ((count.load(Relaxed) - before) as f64 / 1e6, cpu() - used);
        said[way] = json!({"MB/s": (all / seconds as f64).round(), "ms per 100 MB": (used * 1e5 / all).round()});
    }
    println!("{said}");
}
