//! An HTTPS request as a browser makes it: its TLS (crate::tls) with the certificate checked, then
//! HTTP/2 or HTTP/1.1, whichever the server took of its ALPN. One connection a request.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The largest answer read
const MAX_BODY: usize = 64 << 20;

/// Sends `method` to `url` (https only) with `headers` and `body` in `hello`'s TLS, with `tricks`'
/// fragments and spoof; the status and the body, or why not, all within `timeout`.
pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
    hello: &'static crate::tls::Hello,
    tricks: &crate::fragment::Tricks,
) -> Result<(u16, Vec<u8>), String> {
    tokio::time::timeout(timeout, send(method, url, headers, body, hello, tricks)).await.map_err(|_| format!("{url}: no answer in {} s", timeout.as_secs()))?
}

/// How long `url` takes to answer on a stream that is connected to its host: a HEAD on a connection that is up, as Hiddify's and
/// Clash's unified delay, so neither the way's handshakes nor TLS's count. The first request, which is answered within `first` with
/// its TLS, brings all that up; its own time is in `once` then, and is the delay where the site closes after it or a second gets no
/// answer within `next`.
pub async fn delay_on<S>(stream: S, url: &str, hello: &crate::tls::Hello, (first, next): (Duration, Duration), once: &OnceLock<Duration>) -> Result<Duration, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    let (uri, host, _) = web_target(url)?;
    let head = |h2| request_of(h2, &uri, &host, "HEAD", &[], None);
    let began = async {
        let (mut sender, h2) = if uri.scheme_str() == Some("https") {
            let tls = crate::tls::connect(stream, &host, hello).await.map_err(|e| format!("{host}: TLS: {e}"))?;
            let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
            (Sender::on(tls, h2, &host).await?, h2)
        } else {
            (Sender::on(stream, false, &host).await?, false)
        };
        let asked = Instant::now();
        sender.send(head(h2)?).await.map_err(|e| format!("{host}: {e}"))?;
        Ok::<_, String>((sender, h2, asked.elapsed()))
    };
    let (mut sender, h2, took) = tokio::time::timeout(first, began).await.map_err(|_| format!("{host}: no answer in {} s", first.as_secs()))??;
    let (_, asked) = (once.set(took), Instant::now());
    let again = tokio::time::timeout(next, sender.send(head(h2)?)).await;
    Ok(if matches!(again, Ok(Ok(_))) { asked.elapsed() } else { took })
}

/// An HTTP connection that requests are sent on, one after another.
enum Sender {
    One(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Two(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl Sender {
    async fn on<S>(io: S, h2: bool, host: &str) -> Result<Sender, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(io);
        Ok(if h2 {
            let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.map_err(|e| format!("{host}: HTTP/2: {e}"))?;
            tokio::spawn(conn);
            Sender::Two(sender)
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(io).await.map_err(|e| format!("{host}: HTTP/1.1: {e}"))?;
            tokio::spawn(conn);
            Sender::One(sender)
        })
    }

    async fn send(&mut self, request: http::Request<Full<Bytes>>) -> hyper::Result<http::Response<hyper::body::Incoming>> {
        match self {
            Sender::One(s) => {
                s.ready().await?;
                s.send_request(request).await
            }
            Sender::Two(s) => {
                s.ready().await?;
                s.send_request(request).await
            }
        }
    }
}

/// TCP to the host's addresses, IPv4 first, each given 5 s: an IPv6 route that leads nowhere (a
/// tunnel with an IPv6 address its server does not carry) only costs its wait.
pub(crate) async fn dial(host: &str, port: u16) -> Result<crate::roam::Roaming, String> {
    let addresses = crate::dns::system(host, port).await.map_err(|e| format!("{host}: {e}"))?;
    dial_addresses(host, addresses).await
}

pub(crate) async fn dial_addresses(host: &str, mut addresses: Vec<std::net::SocketAddr>) -> Result<crate::roam::Roaming, String> {
    addresses.sort_by_key(std::net::SocketAddr::is_ipv6);
    let mut why = format!("{host}: no address");
    for address in addresses {
        match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                crate::congestion::choose(&tcp);
                return Ok(crate::roam::Roaming::out(tcp));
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
    hello: &'static crate::tls::Hello,
    tricks: &crate::fragment::Tricks,
) -> Result<(u16, Vec<u8>), String> {
    let (uri, host, port) = target(url)?;
    crate::spoof::again(|| async {
        let tcp = tricks.begin(dial(&host, port).await?, hello).await.map_err(|e| format!("{host}: {e}"))?;
        exchange(tcp, &uri, &host, method, headers, body.clone(), hello).await.map(|(status, _, body)| (status, body))
    }).await
}

/// An https URL's parts: the URI, its host and port.
pub(crate) fn target(url: &str) -> Result<(http::Uri, String, u16), String> {
    let target = web_target(url)?;
    if target.0.scheme_str() != Some("https") {
        return Err(format!("{url}: not https"));
    }
    Ok(target)
}

/// An HTTP(S) URL and the destination a URL test will connect to.
pub fn web_target(url: &str) -> Result<(http::Uri, String, u16), String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") => 443,
        _ => return Err(format!("{url}: not HTTP or HTTPS")),
    };
    let host = uri.host().ok_or_else(|| format!("{url}: no host"))?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(default_port);
    Ok((uri, host, port))
}

/// An answer: its status, headers (names in lower case) and body.
pub type Answer = (u16, Vec<(String, String)>, Vec<u8>);

/// The request on `io`, connected to the host: TLS, then HTTP/2 or HTTP/1.1.
pub(crate) async fn exchange<S>(io: S, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>, hello: &crate::tls::Hello) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    exchange_progress(io, uri, host, method, headers, body, hello, None).await
}

pub(crate) type Progress<'a> = Option<&'a mut (dyn FnMut(Option<f32>) + Send)>;

pub(crate) async fn exchange_progress<S>(io: S, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>, hello: &crate::tls::Hello, progress: Progress<'_>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    let host = host.to_string();
    let tls = crate::tls::connect(io, &host, hello).await.map_err(|e| format!("{host}: TLS: {e}"))?;
    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    send_on_progress(tls, h2, uri, &host, method, headers, body, progress).await
}

pub(crate) async fn send_on<S>(io: S, h2: bool, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    send_on_progress(io, h2, uri, host, method, headers, body, None).await
}

fn request_of(h2: bool, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>) -> Result<http::Request<Full<Bytes>>, String> {
    let mut request = http::Request::builder().method(method);
    // HTTP/2 takes the authority from the URI, HTTP/1.1 from Host
    request = if h2 {
        request.uri(uri.clone())
    } else {
        request.uri(uri.path_and_query().map_or("/", |p| p.as_str())).header(http::header::HOST, uri.authority().map_or(host, |a| a.as_str()))
    };
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    request.body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| e.to_string())
}

pub(crate) async fn send_on_progress<S>(io: S, h2: bool, uri: &http::Uri, host: &str, method: &str, headers: &[(&str, String)], body: Option<Vec<u8>>, progress: Progress<'_>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let host = host.to_string();
    let request = request_of(h2, uri, &host, method, headers, body)?;
    let mut sender = Sender::on(io, h2, &host).await?;
    let response = sender.send(request).await.map_err(|e| format!("{host}: {e}"))?;
    let status = response.status().as_u16();
    let names = response.headers().iter().filter_map(|(n, v)| Some((n.as_str().to_string(), v.to_str().ok()?.to_string()))).collect();
    let length = response.headers().get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok()).filter(|&n| n > 0);
    let mut body = Limited::new(response.into_body(), MAX_BODY);
    let bytes = if let Some(progress) = progress.filter(|_| (200..300).contains(&status)) {
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| format!("{host}: {e}"))?;
            if let Ok(data) = frame.into_data() {
                bytes.extend_from_slice(&data);
                progress(length.map(|n| (bytes.len() as f32 / n as f32).min(1.0)));
            }
        }
        bytes
    } else {
        body.collect().await.map_err(|e| format!("{host}: {e}"))?.to_bytes().to_vec()
    };
    Ok((status, names, bytes))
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
