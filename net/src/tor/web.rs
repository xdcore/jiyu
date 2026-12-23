//! The ways to a bridge that are a web site's visit: WebTunnel, an upgrade as a WebSocket's on the site's own TLS and then Tor's
//! bytes; and meek, requests to a site behind a CDN, each with what there is to send and answered with what came.

use super::bridges::Line;
use crate::front::{Http, Net, Site};
use crate::mhr::Rewind;
use crate::noise::random_bytes;
use crate::sealed::between;
use crate::v2ray::{Batched, Stream, USER_AGENT};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// `host:port`, or a host and the port of its kind.
fn at(text: &str, port: u16) -> Option<(String, u16)> {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, p)) if !host.ends_with(':') && p.bytes().all(|b| b.is_ascii_digit()) => (host, p.parse().ok()?),
        _ => (text, port),
    };
    let host = host.trim_matches(['[', ']']);
    (!host.is_empty()).then(|| (host.to_string(), port))
}

pub(super) async fn webtunnel(line: &Line, net: &Net) -> io::Result<Stream> {
    let bad = || other("WebTunnel: the bridge's line has no url");
    let url = line.arg("url").ok_or_else(bad)?;
    let (rest, tls) = url.strip_prefix("https://").map(|r| (r, true)).or_else(|| Some((url.strip_prefix("http://")?, false))).ok_or_else(bad)?;
    let (site, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = at(site, if tls { 443 } else { 80 }).ok_or_else(bad)?;
    let (to, port) = line.arg("addr").map_or(Some((host.clone(), port)), |a| at(a, port)).ok_or_else(bad)?;
    let names: Vec<&str> = line.arg("servername").or(line.arg("sni-imitation")).unwrap_or(&host).split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
    let name = names.get(between(0, names.len().max(1) as u32) as usize).copied().unwrap_or(&host).to_string();
    let named = line.arg("cert-domain").unwrap_or(&host);
    let found = match to.parse::<IpAddr>() { Ok(ip) => vec![ip], Err(_) => crate::dns::lookup(&net.servers, &to).await.map_err(other)? };
    let mut failed = other(format!("WebTunnel: no address of {to}"));
    for ip in found.into_iter().filter(|ip| to.parse::<IpAddr>().is_ok() || ip.is_ipv6() || crate::psiphon::public(ip)).take(3) {
        let made = async {
            let tcp = crate::roam::Roaming::new((net.hop.dial())(SocketAddr::new(ip, port)).await?);
            if !tls {
                return Ok(Box::new(tcp) as Stream);
            }
            let tcp = Batched::new(net.tricks.begin(tcp, net.hello).await?);
            let alpn = Some(&b"\x08http/1.1"[..]);
            let Some(pin) = line.arg("cert") else { return Ok(Box::new(crate::tls::connect_named(tcp, &name, named, net.hello, alpn).await?) as Stream) };
            let made = crate::tls::connect_alpn(tcp, &name, net.hello, true, alpn, None).await?;
            // the line says which certificates: V2Ray's hash of a whole chain
            let chain = made.ssl().peer_cert_chain().into_iter().flatten().fold(vec![], |before: Vec<u8>, cert| {
                let one = cert.to_der().map(|der| ring::digest::digest(&ring::digest::SHA256, &der).as_ref().to_vec()).unwrap_or_default();
                if before.is_empty() { one } else { ring::digest::digest(&ring::digest::SHA256, &[before, one].concat()).as_ref().to_vec() }
            });
            use base64::Engine;
            if base64::engine::general_purpose::STANDARD.decode(pin).ok() != Some(chain) {
                return Err(other("the site's certificate is not the line's"));
            }
            Ok(Box::new(made) as Stream)
        };
        let made: io::Result<Stream> = made.await;
        match made {
            Ok(io) => return upgrade(io, &host, path).await,
            Err(e) => failed = other(format!("WebTunnel: {ip}: {e}")),
        }
    }
    Err(failed)
}

async fn upgrade(mut io: Stream, host: &str, path: &str) -> io::Result<Stream> {
    if path.contains(['\r', '\n', ' ']) || host.contains(['\r', '\n', ' ']) {
        return Err(other("WebTunnel: a bad url"));
    }
    io.write_all(format!("GET /{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").as_bytes()).await?;
    io.flush().await?;
    let mut came = Vec::with_capacity(1024);
    let end = loop {
        if let Some(end) = came.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if came.len() > 16 << 10 || io.read_buf(&mut came).await? == 0 {
            return Err(other("WebTunnel: the site closed the connection"));
        }
    };
    let head = String::from_utf8_lossy(&came[..end]).to_string();
    let status = head.lines().next().unwrap_or_default();
    if status.split(' ').nth(1) != Some("101") {
        return Err(other(format!("WebTunnel: the site answered {}: the line may be old", status.trim_start_matches("HTTP/1.1 "))));
    }
    Ok(Box::new(Rewind::new(came.split_off(end), io)))
}

/// What a request and an answer hold at most, in meek's own words
const MOST: usize = 0x10000;
const ANSWER: Duration = Duration::from_secs(25);
/// With nothing to say, a question for what came: after this, and later each time
const SOON: Duration = Duration::from_millis(100);
const LATEST: Duration = Duration::from_secs(5);

/// The sites a line of meek's names, each with its fronts.
fn sites(line: &Line) -> Vec<Site> {
    match line.arg("targets") {
        // url|front+front,url|front
        Some(targets) => targets.split(',').filter_map(|t| { let (url, fronts) = t.split_once('|')?; Site::parse(url, &fronts.replace('+', ",")) }).collect(),
        None => line.arg("url").and_then(|url| Site::parse(url, line.arg("front").or(line.arg("fronts")).unwrap_or_default())).into_iter().collect(),
    }
}

struct Meek {
    sites: Vec<Site>,
    turn: usize,
    net: Net,
    session: String,
    http: Option<Http>,
}

impl Meek {
    async fn ask(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let mut failed = other("no site");
        for _ in 0..3 {
            let site = &self.sites[self.turn % self.sites.len()];
            let asked = async {
                let http = match self.http.take().filter(|h| !h.is_closed()) {
                    Some(http) => http,
                    None => site.connect(&self.net).await?,
                };
                let answer = http.ask("POST", &site.host, &format!("{}/", site.path), &[("x-session-id", &self.session)], body.to_vec(), ANSWER).await?;
                Ok::<_, io::Error>((http, answer))
            };
            match asked.await {
                Ok((http, (200, came))) => {
                    self.http = Some(http);
                    return Ok(came);
                }
                Ok((_, (status, _))) => failed = other(format!("{} answered HTTP {status}", site.host)),
                Err(e) => failed = e,
            }
            self.turn += 1;
        }
        Err(other(format!("meek: {failed}")))
    }
}

pub(super) async fn meek(line: &Line, net: &Net) -> io::Result<Stream> {
    let sites = sites(line);
    if sites.is_empty() {
        return Err(other("meek: the bridge's line has no url"));
    }
    let session = random_bytes(16).iter().map(|b| format!("{b:02x}")).collect();
    let mut meek = Meek { sites, turn: 0, net: net.clone(), session, http: None };
    // whether it is there
    let came = meek.ask(&[]).await?;
    let (near, far) = tokio::io::duplex(2 * MOST);
    tokio::spawn(carry(meek, far, came));
    Ok(Box::new(near))
}

/// One request after another: the server keeps no order of two.
async fn carry(mut meek: Meek, app: DuplexStream, mut came: Vec<u8>) {
    let (mut from, mut to) = tokio::io::split(app);
    let (mut wait, mut body) = (SOON, vec![0; MOST]);
    loop {
        if to.write_all(&came).await.is_err() {
            return;
        }
        // the app's bytes, or none once it is time to ask for what came
        let mut n = match tokio::time::timeout(wait, from.read(&mut body)).await {
            Ok(Ok(0) | Err(_)) => return,
            Ok(Ok(n)) => n,
            Err(_) => 0,
        };
        while n > 0 && n < MOST && let Some(Ok(more @ 1..)) = futures_util::FutureExt::now_or_never(from.read(&mut body[n..])) {
            n += more;
        }
        came = match meek.ask(&body[..n]).await {
            Ok(came) => came,
            Err(_) => return,
        };
        wait = if !came.is_empty() || n > 0 { Duration::ZERO } else if wait.is_zero() { SOON } else { (wait * 3 / 2).min(LATEST) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_web_sites() {
        assert_eq!(at("[2001:db8::1]:8443", 443), Some(("2001:db8::1".into(), 8443)));
        assert_eq!((at("a.test", 443), at("a.test:80", 443), at("", 1)), (Some(("a.test".into(), 443)), Some(("a.test".into(), 80)), None));
        let line = |args: &str| -> Line { format!("meek_lite 192.0.2.20:80 {} {args}", "A".repeat(40)).parse().unwrap() };
        let two = sites(&line("targets=https://a.test/x/|b.test+c.test,https://d.test|e.test"));
        assert_eq!((two.len(), &two[0].fronts[..], &two[0].path[..], &two[1].host[..]), (2, &["b.test".to_string(), "c.test".into()][..], "/x", "d.test"));
        assert_eq!(sites(&line("url=https://a.test front=b.test"))[0].fronts, ["b.test"]);
    }
}
