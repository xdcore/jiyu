//! A web server reached under another's name (domain fronting): a CDN hands on what the Host header names, inside TLS, and a
//! filter goes by the name in the hello before it. So are asked Conduit's brokers and Conjure's registrar, of Tor's ways meek and
//! Snowflake, and the site that gives its bridges.

use crate::chain::Hop;
use crate::fragment::Tricks;
use crate::psiphon::public;
use crate::tls::Hello;
use crate::v2ray::{Batched, Stream};
use crate::dns;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// How long one name may take, and how long after it the next is tried beside it
const ONE: Duration = Duration::from_secs(8);
const NEXT: Duration = Duration::from_millis(1500);

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// How what is outside the tunnel is reached.
#[derive(Clone)]
pub struct Net {
    pub hop: Hop,
    pub servers: [Arc<dns::Client>; 2],
    pub hello: &'static Hello,
    pub tricks: Tricks,
}

type Http2 = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
type Http1 = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// A connection for requests: many at once on HTTP/2, one after another on HTTP/1.1.
#[derive(Clone)]
pub(crate) enum Http {
    H2(Http2),
    H1(Arc<tokio::sync::Mutex<Http1>>),
}

impl Http {
    pub async fn new(io: Stream, h2: bool) -> io::Result<Http> {
        let io = TokioIo::new(io);
        if h2 {
            let (sender, connection) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.map_err(other)?;
            tokio::spawn(connection);
            return Ok(Http::H2(sender));
        }
        let (sender, connection) = hyper::client::conn::http1::handshake(io).await.map_err(other)?;
        tokio::spawn(connection);
        Ok(Http::H1(Arc::new(tokio::sync::Mutex::new(sender))))
    }

    pub fn is_closed(&self) -> bool {
        match self {
            Http::H2(sender) => sender.is_closed(),
            Http::H1(sender) => sender.try_lock().is_ok_and(|s| s.is_closed()),
        }
    }

    /// Asks `host` for `path`: the status, and the answer.
    pub async fn ask(&self, method: &str, host: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>, within: Duration) -> io::Result<(u16, Vec<u8>)> {
        let h2 = matches!(self, Http::H2(_));
        let mut request = http::Request::builder().method(method).uri(if h2 { format!("https://{host}{path}") } else { path.into() }).header("user-agent", crate::v2ray::USER_AGENT);
        if !h2 {
            request = request.header("host", host);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Full::new(Bytes::from(body))).map_err(other)?;
        let asked = async {
            let answer = match self {
                Http::H2(sender) => sender.clone().send_request(request).await,
                Http::H1(sender) => {
                    let mut sender = sender.lock().await;
                    sender.ready().await.map_err(other)?;
                    sender.send_request(request).await
                }
            }.map_err(other)?;
            let status = answer.status().as_u16();
            Ok((status, Limited::new(answer.into_body(), 4 << 20).collect().await.map_err(other)?.to_bytes().to_vec()))
        };
        tokio::time::timeout(within, asked).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer"))?
    }
}

/// A site, and the names a hello for it may have; none: its own.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Site {
    pub host: String,
    /// with no "/" at its end
    pub path: String,
    pub fronts: Vec<String>,
}

impl Site {
    /// Of a bridge's line: `url=`, and `fronts=` with commas.
    pub fn parse(url: &str, fronts: &str) -> Option<Site> {
        let rest = url.trim().strip_prefix("https://")?;
        let (host, path) = rest.split_once('/').map_or((rest, ""), |(host, path)| (host, path));
        let name = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b));
        let path = path.trim_end_matches('/');
        name(host).then(|| Site { host: host.into(), path: if path.is_empty() { String::new() } else { format!("/{path}") }, fronts: fronts.split(',').map(str::trim).filter(|f| name(f)).map(String::from).collect() })
    }

    /// A connection to it, by the first of its names that gets through.
    pub async fn connect(&self, net: &Net) -> io::Result<Http> {
        let mut names = if self.fronts.is_empty() { vec![self.host.clone()] } else { self.fronts.clone() };
        crate::sealed::shuffle(&mut names);
        let (mut running, mut tick, mut names) = (futures_util::stream::FuturesUnordered::new(), tokio::time::interval(NEXT), names.into_iter());
        let (mut left, mut failed) = (true, other("no name for it"));
        while left || !running.is_empty() {
            tokio::select! {
                _ = tick.tick(), if left => match names.next() {
                    Some(name) => running.push(async move {
                        let made = tokio::time::timeout(ONE, self.under(net, &name)).await.unwrap_or_else(|_| Err(other("no answer")));
                        made.map_err(|e| other(format!("{name}: {e}")))
                    }),
                    None => left = false,
                },
                Some(made) = running.next() => match made {
                    Ok(http) => return Ok(http),
                    Err(e) => {
                        failed = e;
                        tick.reset_immediately();
                    }
                },
            }
        }
        Err(failed)
    }

    async fn under(&self, net: &Net, name: &str) -> io::Result<Http> {
        let (name, port) = name.rsplit_once(':').and_then(|(n, p)| Some((n, p.parse().ok()?))).unwrap_or((name, 443));
        let found = match name.parse() { Ok(ip) => vec![ip], Err(_) => dns::lookup(&net.servers, name).await.map_err(other)? };
        let mut failed = other("the DNS server has no address of it");
        // a filter's DNS answers with an address of its own network
        for ip in found.into_iter().filter(|ip| ip.is_ipv6() || public(ip) || name.parse::<std::net::IpAddr>().is_ok()).take(3) {
            let made = async {
                let tcp = crate::roam::Roaming::new((net.hop.dial())(SocketAddr::new(ip, port)).await?);
                let tcp = Batched::new(net.tricks.begin(tcp, net.hello).await?);
                // a front's certificate is its own business: what goes inside has seals of its own
                crate::tls::connect_alpn(tcp, name, net.hello, !self.fronts.is_empty(), None, None).await
            };
            match made.await {
                Ok(tls) => {
                    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
                    return Http::new(Box::new(tls), h2).await;
                }
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    /// One request, on a connection of its own.
    pub async fn ask(&self, net: &Net, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>, within: Duration) -> io::Result<Vec<u8>> {
        let http = self.connect(net).await?;
        match http.ask(method, &self.host, &format!("{}{path}", self.path), headers, body, within).await? {
            (200..300, answer) => Ok(answer),
            (status, _) => Err(other(format!("{} answered HTTP {status}", self.host))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_of_bridge_lines() {
        let site = |host: &str, path: &str, fronts: &[&str]| Some(Site { host: host.into(), path: path.into(), fronts: fronts.iter().map(|f| f.to_string()).collect() });
        assert_eq!(Site::parse("https://1.rsc.cdn77.org/", "a.test, b.test"), site("1.rsc.cdn77.org", "", &["a.test", "b.test"]));
        assert_eq!(Site::parse("https://a.test/moat/x/", ""), site("a.test", "/moat/x", &[]));
        assert_eq!(Site::parse("http://a.test", ""), None);
        assert_eq!(Site::parse("https://a b", ""), None);
    }
}
