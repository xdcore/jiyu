//! A URL test: how long the settings' test address takes through what a connect would run, opened for the
//! test alone, with no TUN and no root; or through the connection there is.

use crate::chain::{Chain, Hop, Plan, active, quiet};
use crate::{dns, https, mhr};
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

const DEFAULT: &str = "https://1.1.1.1";
/// How long MHR's scan for a Google front may take
const SCAN: Duration = Duration::from_secs(60);
/// The first request also waits for the proxy's own connection
const FIRST: Duration = Duration::from_secs(20);
const NEXT: Duration = Duration::from_secs(10);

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

/// The chain that the profile the settings name (a built-in one, else `config`) connects with; None: MHR alone, which is none.
pub fn plan(settings: &Value, config: &str) -> Result<Option<Plan>, String> {
    Ok(match (active(settings), settings["builtin-profile"].as_str().unwrap_or("")) {
        (true, _) => Some(Plan::new(settings, config)?),
        (false, "mhr") => None,
        (false, "") => {
            crate::chain::supported(config, settings)?;
            Some(Plan::single(settings, config))
        }
        (false, _) => Some(Plan::single(settings, config)),
    })
}

/// The delay of the profile the settings name, with their chain. `data` is the app's own folder.
pub async fn delay(settings: &Value, config: &str, data: &Path) -> Result<Duration, String> {
    let url = address(settings)?;
    let profile = settings["builtin-profile"].as_str().unwrap_or("");
    let Some(plan) = plan(settings, config)? else { return relayed(settings, mhr::plain_dial(), &url).await };
    let opening = Chain::open(&plan, dns::Ways::plain(), data, quiet());
    let within = plan.within();
    let chain = tokio::time::timeout(within, opening).await.map_err(|_| format!("no tunnel in {} s", within.as_secs()))??;
    let tested = if profile == "mhr" { relayed(settings, chain.exit.dial(), &url).await } else { through(&chain.exit, settings, &url, FIRST).await };
    // nothing waits for Argo's goodbye
    tokio::spawn(async move { chain.goodbye().await });
    tested
}

/// The delay of one of Psiphon's servers, by its address, through a tunnel to it alone.
pub async fn psiphon_server(settings: &Value, ip: &str) -> Result<Duration, String> {
    let mut settings = settings.clone();
    (settings["builtin-profile"], settings["chain-status"]) = ("psiphon".into(), "".into());
    settings["unblocker"]["psiphon"]["server"] = ip.into();
    let url = address(&settings)?;
    let chain = Chain::open(&Plan::single(&settings, ""), dns::Ways::plain(), Path::new(""), quiet()).await?;
    let first = through(&chain.exit, &settings, &url, FIRST).await?;
    // one that answered once alone has failed the next time
    let again = through(&chain.exit, &settings, &url, NEXT).await.map_err(|e| format!("unstable: {e}"))?;
    Ok(first.min(again))
}

/// The delay through the engine's own proxy port, which runs.
pub async fn local(settings: &Value, port: u16, password: Option<&str>) -> Result<Duration, String> {
    let user = if password.is_some() { "hiddify" } else { "" };
    let config = json!({"outbounds": [{"type": "socks", "server": "127.0.0.1", "server_port": port, "username": user, "password": password}]});
    delay(&json!({"connection-test-url": running(settings)?}), &config.to_string(), Path::new("")).await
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
    tokio::time::timeout(SCAN, relay.front()).await.map_err(|_| "MHR: no Google front answered")??;
    let ask = || async {
        let request = mhr::Request { method: "GET".into(), url: url.into(), ..Default::default() };
        relay.fetch(request).await.map(|_| ())
    };
    better(FIRST, ask(), ask()).await
}

async fn through(exit: &Hop, settings: &Value, url: &str, first: Duration) -> Result<Duration, String> {
    let (_, host, port) = https::web_target(url)?;
    let target = exit.target(settings, &host, port).await?;
    let ask = || exit.ask(&target, |io| https::get_on(io, url, crate::tls::hello("chrome")));
    better(first, async { ask().await.map(drop) }, async { ask().await.map(drop) }).await
}

/// A stream with a name for Debug, which the TLS under a request wants.
pub(crate) struct Plain(pub Box<dyn crate::inbound::Stream>);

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
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A web server that answers each request with a 204, and an HTTP proxy in front of it.
    pub(crate) async fn site_and_proxy() -> (String, u16) {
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
        let good = delay(&settings, &config(port), Path::new("")).await.unwrap();
        assert!(good < Duration::from_secs(5));
        direct(&settings).await.unwrap();
        // nothing listens on port 1: the way's reason, not only that there was no answer
        let why = delay(&settings, &config(1), Path::new("")).await.unwrap_err();
        assert!(why.contains("refused"), "{why}");
        // what is not supported is said by name, and a bad address is no test
        let why = delay(&settings, r#"{"outbounds":[{"type":"mystery"}]}"#, Path::new("")).await.unwrap_err();
        assert!(why.contains("mystery"), "{why}");
        assert!(delay(&json!({"connection-test-url": "ftp://x"}), &config(port), Path::new("")).await.is_err());
    }
}
