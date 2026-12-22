//! Psiphon, all that is in Go: a program of its own (hiddify-sing-box/cmd/jiyu-psiphon), reached as a SOCKS server on
//! loopback with a password of this run.

use crate::chain::External;
use crate::relay::Target;
use crate::socks::Client;
use serde_json::{Value, json};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

/// The longest its first tunnel takes, by its own setting
const TUNNEL: Duration = Duration::from_secs(180);

/// Where the program is.
#[derive(Clone)]
pub struct Module {
    pub program: PathBuf,
    /// the folder it keeps its files in
    pub data: PathBuf,
    /// past a tunnel that runs: its sockets' mark, and ways of ours
    pub past: Option<(u32, crate::dns::Ways)>,
}

/// Connections through it. It listens before its tunnel is there and refuses each one until then: these wait for it.
fn dial(client: Client, running: Arc<Running>) -> crate::mhr::Dial {
    let (up, began) = (Arc::new(AtomicBool::new(false)), Instant::now());
    Arc::new(move |to| {
        let (client, running, up) = (client.clone(), running.clone(), up.clone());
        Box::pin(async move {
            loop {
                let mut tcp = TcpStream::connect(running.at).await?;
                match client.connect(&mut tcp, &Target::Ip(to)).await {
                    Ok(_) => {
                        up.store(true, Ordering::Relaxed);
                        return Ok(tcp);
                    }
                    Err(e) if up.load(Ordering::Relaxed) || began.elapsed() > TUNNEL => return Err(e),
                    Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
                }
            }
        })
    })
}

/// 24 random bytes in hex.
fn password() -> Result<String, String> {
    let mut random = [0; 24];
    getrandom::fill(&mut random).map_err(|_| "randomness unavailable")?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

/// One that runs, ended when dropped.
pub struct Running {
    at: SocketAddr,
    password: String,
    /// there until it is dropped
    child: Option<Child>,
    /// what it asks for names
    _names: Option<crate::dns::Forwarder>,
}

impl Drop for Running {
    /// Waited for on a thread of its own: tokio reaps a dropped child only where a runtime goes on working, and the
    /// engine's ends with it.
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else { return };
        let _ = child.start_kill();
        std::thread::spawn(move || {
            while let Ok(None) = child.try_wait() {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
    }
}

impl Module {
    /// Starts it with `request`, made of the port and password it is to listen with, on its stdin.
    async fn start(&self, request: impl FnOnce(u16, &str) -> Value) -> io::Result<Running> {
        let at = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let password = password().map_err(io::Error::other)?;
        let child = Command::new(&self.program).current_dir(&self.data).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn();
        let mut child = child.map_err(|e| io::Error::other(format!("{}: {e}", self.program.display())))?;
        let stdin = child.stdin.take();
        let running = Running { at, password, child: Some(child), _names: None };
        stdin.ok_or_else(|| io::Error::other("no stdin"))?.write_all(request(at.port(), &running.password).to_string().as_bytes()).await?;
        Ok(running)
    }

    /// Psiphon, alone or as a chain's leg.
    pub fn psiphon(&self, settings: &Value) -> External {
        let (module, settings) = (self.clone(), Arc::new(settings.clone()));
        Arc::new(move |upstream, region| {
            let (module, settings) = (module.clone(), settings.clone());
            Box::pin(async move { module.open_psiphon(&settings, upstream, region).await.map_err(|e| format!("Psiphon: {e}")) })
        })
    }

    async fn open_psiphon(&self, s: &Value, upstream: Option<String>, region: Option<String>) -> io::Result<crate::mhr::Dial> {
        let p = &s["unblocker"]["psiphon"];
        let text = |key: &str| p[key].as_str().unwrap_or_default();
        let region = region.as_deref().unwrap_or(text("region"));
        let mut out = json!({
            "type": "psiphon", "tag": "psiphon", "config": "hiddify", "data_directory": self.data.join("psiphon"),
            "egress_region": if region == "AUTO" { "" } else { region }, "target_server": text("server"),
            "server_list": text("server-list"), "inproxy_personal_compartment_id": text("conduit-pairing-id"),
            "tls_fingerprint": s["tls-fingerprint"].as_str().unwrap_or_default(), "tls_fragment": crate::psiphon_options::tls_fragment(s),
        });
        let mut route = json!({"final": "psiphon"});
        let mut names = None;
        if let Some((mark, ways)) = &self.past {
            route["default_mark"] = (*mark).into();
            // the system's resolver would ask the tunnel that waits for this one
            let [direct, _] = crate::dns::Client::both(s, ways).map_err(io::Error::other)?;
            let (at, forwarder) = direct.over_udp_alone().await.map_err(io::Error::other)?;
            (out["dns_servers"], names) = (json!([at]), forwarder);
        }
        if !text("protocol").is_empty() {
            out["limit_tunnel_protocols"] = json!([text("protocol")]);
        }
        if let Some(url) = upstream {
            out["upstream_proxy_url"] = url.into();
        } else if let Some(scanner) = p["scanner"].as_object() {
            out["scanner"] = json!({"sets": scanner.get("sets"), "cidrs": scanner.get("cidrs"), "server_names": scanner.get("server-names")});
        }
        let mut running = self.start(|port, password| json!({
            "log": {"disabled": true},
            "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port, "users": [{"username": "jiyu", "password": password}]}],
            "outbounds": [out], "route": route,
        })).await?;
        running._names = names;
        let at = running.at;
        let child = running.child.as_mut().ok_or_else(|| io::Error::other("no module"))?;
        let listening = async {
            while TcpStream::connect(at).await.is_err() {
                if child.try_wait()?.is_some() {
                    return Err(io::Error::other("it ended before it was ready"));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(60), listening).await??;
        let client = Client::new("5", "jiyu", &running.password).map_err(io::Error::other)?;
        Ok(dial(client, Arc::new(running)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A SOCKS server that refuses the first two connections, as one whose tunnel is on its way.
    #[tokio::test]
    async fn connections_wait_for_the_tunnel() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let running = Arc::new(Running { at: server.local_addr().unwrap(), password: String::new(), child: None, _names: None });
        tokio::spawn(async move {
            for reply in [1u8, 1, 0, 5] {
                let (mut tcp, _) = server.accept().await.unwrap();
                tcp.read_exact(&mut [0; 3]).await.unwrap();
                tcp.write_all(&[5, 0]).await.unwrap();
                tcp.read_exact(&mut [0; 10]).await.unwrap();
                tcp.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let _ = tcp.read(&mut [0; 1]).await;
            }
        });
        let dial = dial(Client::new("5", "", "").unwrap(), running);
        let to: SocketAddr = "192.0.2.1:1".parse().unwrap();
        dial(to).await.unwrap();
        // it was there: one refused now is told at once
        assert!(dial(to).await.is_err());
        // and the program is gone
        assert!(dial(to).await.is_err());
    }
}
