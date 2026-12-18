//! An HTTPS request as a browser makes it: its TLS (crate::tls) with the certificate checked, then
//! HTTP/2 or HTTP/1.1, whichever the server took of its ALPN. One connection a request.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::time::Duration;

/// The largest answer read
const MAX_BODY: usize = 64 << 20;

/// Sends `method` to `url` (https only) with `headers` and `body` in `hello`'s TLS, with `tricks`'
/// fragments; the status and the body, or why not, all within `timeout`.
pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
    hello: &crate::tls::Hello,
    tricks: &crate::fragment::Tricks,
) -> Result<(u16, Vec<u8>), String> {
    tokio::time::timeout(timeout, send(method, url, headers, body, hello, tricks)).await.map_err(|_| format!("{url}: no answer in {} s", timeout.as_secs()))?
}

/// The same over the stack's tunnel (WARP's): the name asked of its DNS, TCP through it, the TLS on that
/// (no TLS tricks: the tunnel hides it).
pub async fn request_over(
    stack: &crate::stack::Stack,
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
    hello: &crate::tls::Hello,
) -> Result<(u16, Vec<u8>), String> {
    let over = async {
        let (uri, host, port) = target(url)?;
        let ip = stack.resolve(&host).await.map_err(|e| e.to_string())?;
        let tcp = stack.connect(std::net::SocketAddr::new(ip, port)).await.map_err(|e| format!("{host}: {e}"))?;
        exchange(tcp, &uri, &host, method, headers, body, hello).await.map(|(status, _, body)| (status, body))
    };
    tokio::time::timeout(timeout, over).await.map_err(|_| format!("{url}: no answer in {} s", timeout.as_secs()))?
}

/// TCP to the host's addresses, IPv4 first, each given 5 s: an IPv6 route that leads nowhere (a
/// tunnel with an IPv6 address its server does not carry) only costs its wait.
pub(crate) async fn dial(host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
    let mut addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await.map_err(|e| format!("{host}: {e}"))?.collect();
    addresses.sort_by_key(std::net::SocketAddr::is_ipv6);
    let mut why = format!("{host}: no address");
    for address in addresses {
        match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(e)) => why = format!("{host} ({address}): {e}"),
            Err(_) => why = format!("{host} ({address}): no answer"),
        }
    }
    Err(why)
}

async fn send(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<Vec<u8>>,
    hello: &crate::tls::Hello,
    tricks: &crate::fragment::Tricks,
) -> Result<(u16, Vec<u8>), String> {
    let (uri, host, port) = target(url)?;
    let tcp = dial(&host, port).await?;
    exchange(tricks.wrap(tcp), &uri, &host, method, headers, body, hello).await.map(|(status, _, body)| (status, body))
}

/// An https URL's parts: the URI, its host and port.
pub(crate) fn target(url: &str) -> Result<(http::Uri, String, u16), String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    if uri.scheme_str() != Some("https") {
        return Err(format!("{url}: not https"));
    }
    let host = uri.host().ok_or_else(|| format!("{url}: no host"))?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(443);
    Ok((uri, host, port))
}

/// An answer: its status, headers (names in lower case) and body.
pub type Answer = (u16, Vec<(String, String)>, Vec<u8>);

/// The request on `io`, connected to the host: TLS, then HTTP/2 or HTTP/1.1.
pub(crate) async fn exchange<S>(io: S, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>, hello: &crate::tls::Hello) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    let host = host.to_string();
    let tls = crate::tls::connect(io, &host, hello).await.map_err(|e| format!("{host}: {e}"))?;
    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    send_on(tls, h2, uri, &host, method, headers, body).await
}

/// Plain HTTP/1.1 on `io` (an http URL).
pub(crate) async fn exchange_plain<S>(io: S, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    send_on(io, false, uri, host, method, headers, body).await
}

pub(crate) async fn send_on<S>(io: S, h2: bool, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let host = host.to_string();

    let mut request = http::Request::builder().method(method);
    // HTTP/2 takes the authority from the URI, HTTP/1.1 from Host
    request = if h2 {
        request.uri(uri.clone())
    } else {
        request.uri(uri.path_and_query().map_or("/", |p| p.as_str())).header(http::header::HOST, uri.authority().map_or(host.as_str(), |a| a.as_str()))
    };
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let request = request.body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| e.to_string())?;
    let io = TokioIo::new(io);
    let response = if h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.map_err(|e| format!("{host}: HTTP/2: {e}"))?;
        tokio::spawn(conn);
        sender.send_request(request).await
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.map_err(|e| format!("{host}: HTTP/1.1: {e}"))?;
        tokio::spawn(conn);
        sender.send_request(request).await
    }
    .map_err(|e| format!("{host}: {e}"))?;
    let status = response.status().as_u16();
    let names = response.headers().iter().filter_map(|(n, v)| Some((n.as_str().to_string(), v.to_str().ok()?.to_string()))).collect();
    let body = Limited::new(response.into_body(), MAX_BODY).collect().await.map_err(|e| format!("{host}: {e}"))?.to_bytes();
    Ok((status, names, body.to_vec()))
}

#[cfg(test)]
mod tests {
    /// `cargo test -p jiyu-net -- --ignored`: needs the internet
    #[tokio::test]
    #[ignore]
    async fn a_real_site_over_chromes_tls() {
        let chrome = crate::tls::hello("chrome");
        let (status, _) = super::request("GET", "https://www.google.com/generate_204", &[], None, std::time::Duration::from_secs(15), chrome, &Default::default()).await.unwrap();
        assert_eq!(status, 204);
        let refused = super::request("GET", "https://expired.badssl.com/", &[], None, std::time::Duration::from_secs(15), chrome, &Default::default()).await;
        assert!(refused.is_err(), "an expired certificate refused: {refused:?}");
    }

    /// `cargo test -p jiyu-net -- --ignored`: each browser's TLS completes a handshake with real servers
    #[tokio::test]
    #[ignore]
    async fn each_hello_reaches_real_sites() {
        for hello in &crate::tls::HELLOS {
            for url in ["https://www.google.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace"] {
                let answer = super::request("GET", url, &[], None, std::time::Duration::from_secs(15), hello, &Default::default()).await;
                assert!(matches!(answer, Ok((200 | 204, _))), "{} {url}: {:?}", hello.name, answer.map(|a| a.0));
            }
        }
    }
}
