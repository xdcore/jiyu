//! A URL test: how long the settings' test address takes through what a connect would run, opened for the
//! test alone, with no TUN and no root; or through the connection there is.

use crate::chain::{Chain, External, Hop, Plan, active};
use crate::relay::{self, Target};
use crate::{dns, dns_message, https, mhr};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

const DEFAULT: &str = "https://1.1.1.1";
/// How long a tunnel may take to open: WARP scans and Argo signs in first
const OPEN: Duration = Duration::from_secs(60);
/// The first request also waits for the proxy's own connection, Psiphon's for its whole tunnel
const FIRST: Duration = Duration::from_secs(20);
const PSIPHON: Duration = Duration::from_secs(90);
const NEXT: Duration = Duration::from_secs(10);
/// For a Psiphon pinned to one server: one that works connects in seconds
#[cfg(target_os = "linux")]
const SERVER: Duration = Duration::from_secs(30);

/// The settings' test address, as what they connect with carries it.
fn address(settings: &Value) -> Result<String, String> {
    let url = settings["connection-test-url"].as_str().map(str::trim).filter(|u| !u.is_empty()).unwrap_or(DEFAULT);
    https::web_target(url)?;
    // Argo's servers close port 80
    Ok(if is_argo(settings) { url.replacen("http://", "https://", 1) } else { url.into() })
}

/// Whether Argo is in what they connect with, the profile or a hop.
pub fn is_argo(settings: &Value) -> bool {
    let hop = match settings["chain-status"].as_str() {
        Some("unblocker") => &settings["unblocker"]["mode"],
        Some("extra_security") => &settings["extra-security"]["mode"],
        _ => &Value::Null,
    };
    settings["builtin-profile"] == "argo" || hop == "argo"
}

/// The address asked of a connection there is: MHR answers https with a certificate of its CA, which only
/// the apps the user gave it to trust.
fn running(settings: &Value) -> Result<String, String> {
    let url = address(settings)?;
    Ok(if settings["builtin-profile"] == "mhr" { url.replacen("https://", "http://", 1) } else { url })
}

/// The delay of the profile the settings name (a built-in one, else `config`), with their chain. `data` is
/// the app's own folder, `psiphon` what runs Psiphon.
pub async fn delay(settings: &Value, config: &str, data: &Path, psiphon: Option<External>) -> Result<Duration, String> {
    let url = address(settings)?;
    let profile = settings["builtin-profile"].as_str().unwrap_or("");
    let plan = match (active(settings), profile) {
        (true, _) => Some(Plan::new(settings, config)?),
        (false, "mhr") => None,
        (false, "") => {
            crate::chain::supported(config, settings)?;
            Some(Plan::single(settings, config))
        }
        (false, _) => Some(Plan::single(settings, config)),
    };
    let Some(plan) = plan else { return relayed(settings, mhr::plain_dial(), &url).await };
    let has = |key: &str| plan.first == key || plan.last == key;
    let first = if has("psiphon") { PSIPHON } else { FIRST };
    let opening = Chain::open(&plan, dns::Ways::plain(), data, psiphon);
    let chain = tokio::time::timeout(OPEN, opening).await.map_err(|_| format!("no tunnel in {} s", OPEN.as_secs()))??;
    let tested = if profile == "mhr" { relayed(settings, chain.exit.dial(), &url).await } else { through(&chain.exit, settings, &url, first).await };
    // nothing waits for Argo's goodbye
    tokio::spawn(async move { chain.goodbye().await });
    tested
}

/// The delay of one of Psiphon's servers, by its address, through a tunnel to it alone.
#[cfg(target_os = "linux")]
pub async fn psiphon_server(settings: &Value, ip: &str, module: &crate::go::Module) -> Result<Duration, String> {
    let mut settings = settings.clone();
    (settings["builtin-profile"], settings["chain-status"]) = ("psiphon".into(), "".into());
    settings["unblocker"]["psiphon"]["server"] = ip.into();
    let url = address(&settings)?;
    let chain = Chain::open(&Plan::single(&settings, ""), dns::Ways::plain(), &module.data, Some(module.psiphon(&settings))).await?;
    let first = through(&chain.exit, &settings, &url, SERVER).await?;
    // one that answered once alone has failed the next time
    let again = through(&chain.exit, &settings, &url, NEXT).await.map_err(|e| format!("unstable: {e}"))?;
    Ok(first.min(again))
}

/// The delay through the engine's own proxy port, which runs.
pub async fn local(settings: &Value, port: u16, password: Option<&str>) -> Result<Duration, String> {
    let user = if password.is_some() { "hiddify" } else { "" };
    let config = json!({"outbounds": [{"type": "socks", "server": "127.0.0.1", "server_port": port, "username": user, "password": password}]});
    delay(&json!({"connection-test-url": running(settings)?}), &config.to_string(), Path::new(""), None).await
}

/// The delay with ordinary sockets, which a VPN that runs takes.
pub async fn direct(settings: &Value) -> Result<Duration, String> {
    through(&Hop::plain(), settings, &running(settings)?, FIRST).await
}

/// The delay on connections `dial` opens to a name and a port.
pub async fn over(settings: &Value, dial: &crate::inbound::Dial) -> Result<Duration, String> {
    let url = running(settings)?;
    let (_, host, port) = https::web_target(&url)?;
    let ask = || async {
        let io = dial(host.clone(), port).await.map_err(|e| e.to_string())?;
        https::get_on(Plain(io), &url, crate::tls::hello("chrome")).await.map(|_| ())
    };
    better(FIRST, ask(), ask()).await
}

/// The better of two requests, as the first also waits for the way to open; one answered is enough.
async fn better(within: Duration, first: impl Future<Output = Result<(), String>>, second: impl Future<Output = Result<(), String>>) -> Result<Duration, String> {
    let began = Instant::now();
    tokio::time::timeout(within, first).await.map_err(|_| format!("no answer in {} s", within.as_secs()))??;
    let (first, began) = (began.elapsed(), Instant::now());
    let second = tokio::time::timeout(NEXT, second).await;
    Ok(if matches!(second, Ok(Ok(()))) { first.min(began.elapsed()) } else { first })
}

async fn relayed(settings: &Value, dial: mhr::Dial, url: &str) -> Result<Duration, String> {
    let relay = mhr::Relay::new(mhr::Options::from_settings(settings)?, dial);
    // the front's scan is no part of a request
    tokio::time::timeout(OPEN, relay.front()).await.map_err(|_| "MHR: no Google front answered")??;
    let ask = || async {
        let request = mhr::Request { method: "GET".into(), url: url.into(), ..Default::default() };
        relay.fetch(request).await.map(|_| ())
    };
    better(FIRST, ask(), ask()).await
}

async fn through(exit: &Hop, settings: &Value, url: &str, first: Duration) -> Result<Duration, String> {
    let (_, host, port) = https::web_target(url)?;
    let target = match (host.parse::<IpAddr>(), exit.parts()) {
        (Ok(ip), _) => Target::Ip(SocketAddr::new(ip, port)),
        // the proxy looks the name up
        (_, Some(_)) => Target::Name(host, port),
        _ => Target::Ip(SocketAddr::new(resolve(exit, settings, &host).await?, port)),
    };
    let ask = || async {
        let (ours, theirs) = tokio::io::duplex(64 << 10);
        let carried = async {
            match (exit.parts(), &target) {
                (Some((client, way)), target) => relay::relay(client, way, target, theirs).await,
                (None, Target::Ip(to)) => exit.tcp(theirs, *to).await,
                (None, Target::Name(..)) => unreachable!("looked up"),
            }
        };
        // the way's own reason, where the request only sees its connection closed
        tokio::select! {
            biased;
            Err(e) = carried => Err(e.to_string()),
            answered = https::get_on(ours, url, crate::tls::hello("chrome")) => answered.map(|_| ()),
        }
    };
    better(first, ask(), ask()).await
}

/// The name's address, of the user's remote DNS through the exit.
async fn resolve(exit: &Hop, settings: &Value, name: &str) -> Result<IpAddr, String> {
    let [_, remote] = dns::Client::both(settings, &dns::Ways::plain())?;
    let question = crate::ech::query(name, 1, 0);
    let asked = async {
        if matches!(remote.server().kind, dns::Kind::Udp | dns::Kind::Local) {
            exit.dns(remote.at().await?, &question).await.ok_or_else(|| "no answer".to_string())
        } else {
            remote.through(std::sync::Arc::new(exit.clone())).ask(&question).await
        }
    };
    let answer = tokio::time::timeout(FIRST, asked).await.unwrap_or_else(|_| Err("no answer".into())).map_err(|e| format!("Remote DNS through it: {e}"))?;
    dns_message::addresses(&answer).first().map(|a| a.0).ok_or_else(|| format!("Remote DNS has no address for {name}"))
}

/// A stream with a name for Debug, which the TLS under a request wants.
struct Plain(Box<dyn crate::inbound::Stream>);

impl std::fmt::Debug for Plain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Plain")
    }
}

impl AsyncRead for Plain {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Plain {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A web server that answers each request with a 204, and an HTTP proxy in front of it.
    async fn site_and_proxy() -> (String, u16) {
        let (site, proxy) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap());
        let (url, port) = (format!("http://{}/generate_204", site.local_addr().unwrap()), proxy.local_addr().unwrap().port());
        async fn head(tcp: &mut tokio::net::TcpStream) -> String {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(tcp.read_u8().await.unwrap());
            }
            String::from_utf8(head).unwrap()
        }
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = site.accept().await {
                assert!(head(&mut tcp).await.starts_with("GET /generate_204 "));
                tcp.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            }
        });
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = proxy.accept().await {
                tokio::spawn(async move {
                    let head = head(&mut tcp).await;
                    let to = head.split(' ').nth(1).unwrap();
                    let mut up = tokio::net::TcpStream::connect(to).await.unwrap();
                    tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut up).await;
                });
            }
        });
        (url, port)
    }

    #[tokio::test]
    async fn through_a_proxy_direct_and_refused() {
        let (url, port) = site_and_proxy().await;
        let settings = json!({"connection-test-url": url});
        let config = |port: u16| json!({"outbounds": [{"type": "http", "server": "127.0.0.1", "server_port": port}]}).to_string();
        let good = delay(&settings, &config(port), Path::new(""), None).await.unwrap();
        assert!(good < Duration::from_secs(5));
        direct(&settings).await.unwrap();
        // nothing listens on port 1: the way's reason, not only that there was no answer
        let why = delay(&settings, &config(1), Path::new(""), None).await.unwrap_err();
        assert!(why.contains("refused"), "{why}");
        // what is not supported is said by name, and a bad address is no test
        let why = delay(&settings, r#"{"outbounds":[{"type":"mystery"}]}"#, Path::new(""), None).await.unwrap_err();
        assert!(why.contains("mystery"), "{why}");
        assert!(delay(&json!({"connection-test-url": "ftp://x"}), &config(port), Path::new(""), None).await.is_err());
    }
}
