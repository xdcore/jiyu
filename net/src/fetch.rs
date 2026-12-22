//! A GET as the core's FetchUrl makes it, over a fetch route's way: straight or with the TLS tricks'
//! fragments, through WARP's tunnel (its stack), or relayed by MHR. http and https, redirects followed
//! as Go's client follows them (ten at most).

use crate::https::Answer;
use std::time::Duration;

/// Ask panels for share links. Advertising sing-box can drop VLESS over XHTTP before import.
pub const SUBSCRIPTION_AGENT: &str = concat!("Jiyu/", env!("CARGO_PKG_VERSION"));

/// How the request goes.
pub enum Way<'a> {
    /// TCP from here, the TLS tricks' fragments on it (none: straight)
    Direct { hello: &'static crate::tls::Hello, tricks: &'a crate::fragment::Tricks },
    /// through a tunnel's stack, its DNS asked for the name
    Over { stack: &'a crate::stack::Stack, hello: &'static crate::tls::Hello },
    /// as a request MHR's script fetches
    Mhr(&'a crate::mhr::Relay),
}

/// A fetch route of the core's settings, open: "" or direct, fragment, warp, warp_masque, mhr.
pub enum Route {
    Direct(crate::fragment::Tricks),
    Warp(crate::stack::Stack),
    Mhr(std::sync::Arc<crate::mhr::Relay>),
}

impl Route {
    /// `warp` is the file with the process's WARP device.
    pub async fn open(core: &serde_json::Value, mode: &str, warp: &std::path::Path) -> Result<Route, String> {
        Ok(match mode {
            "" | "direct" => Route::Direct(Default::default()),
            "fragment" => Route::Direct(crate::fragment::Tricks::from_settings(core, true)?),
            "warp" | "warp_masque" => {
                let mut store = crate::warp_link::Store::open(warp.to_path_buf());
                let opening = crate::warp_link::open(core, mode == "warp_masque", &mut store);
                Route::Warp(tokio::time::timeout(Duration::from_secs(60), opening).await.map_err(|_| "WARP: no tunnel in 60 s".to_string())??)
            }
            "mhr" => Route::Mhr(crate::mhr::Relay::new(crate::mhr::Options::from_settings(core)?, crate::mhr::plain_dial())),
            other => return Err(format!("the fetch route {other}")),
        })
    }

    /// GETs `url` over the route, in Chrome's TLS (MHR's front scan is added to `timeout`).
    pub async fn get(&self, url: &str, headers: &[(&str, String)], timeout: Duration) -> Result<Answer, String> {
        let hello = crate::tls::hello("chrome");
        match self {
            Route::Direct(tricks) => get(&Way::Direct { hello, tricks }, url, headers, timeout).await,
            Route::Warp(stack) => get(&Way::Over { stack, hello }, url, headers, timeout).await,
            Route::Mhr(relay) => get(&Way::Mhr(relay), url, headers, timeout + Duration::from_secs(30)).await,
        }
    }

    /// Sends one HTTPS request without following redirects. For a direct or fragmented connection,
    /// resolve the API hostname with `dns` when supplied and keep that hostname for TLS verification.
    pub async fn https_request(&self, request: crate::mhr::Request, hello: &crate::tls::Hello, dns: Option<&crate::dns::Client>, timeout: Duration) -> Result<Answer, String> {
        let (uri, host, port) = crate::https::target(&request.url)?;
        let send = async {
            let headers = request.headers.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>();
            let method = &request.method;
            match self {
                Route::Direct(tricks) => {
                    let tcp = match dns {
                        Some(dns) => {
                            let ips = dns.addresses(&host).await.map_err(|e| format!("DNS {host}: {e}"))?;
                            crate::https::dial_addresses(&host, ips.into_iter().map(|ip| std::net::SocketAddr::new(ip, port)).collect()).await?
                        }
                        None => crate::https::dial(&host, port).await?,
                    };
                    crate::https::exchange(tricks.wrap(tcp), &uri, &host, method, &headers, Some(request.body), hello).await
                }
                Route::Warp(stack) => {
                    let ip = stack.resolve(&host).await.map_err(|e| format!("DNS {host}: {e}"))?;
                    let tcp = stack.connect(std::net::SocketAddr::new(ip, port)).await.map_err(|e| format!("{host}: {e}"))?;
                    crate::https::exchange(tcp, &uri, &host, method, &headers, Some(request.body), hello).await
                }
                Route::Mhr(relay) => relayed(relay, request).await,
            }
        };
        tokio::time::timeout(timeout, send).await.map_err(|_| format!("{host}: no answer in {} s", timeout.as_secs()))?
    }
}

/// `url`'s parts: the URI, whether it is https, its host and port.
fn parts(url: &str) -> Result<(http::Uri, bool, String, u16), String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err(format!("{url}: not http or https")),
    };
    let host = uri.host().ok_or_else(|| format!("{url}: no host"))?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    Ok((uri, https, host, port))
}

async fn once(way: &Way<'_>, url: &str, headers: &[(&str, String)], progress: crate::https::Progress<'_>) -> Result<Answer, String> {
    if let Way::Mhr(relay) = way {
        let request = crate::mhr::Request { method: "GET".into(), url: url.into(), headers: headers.iter().map(|(n, v)| (n.to_string(), v.clone())).collect(), ..Default::default() };
        return relayed(relay, request).await;
    }
    let (uri, https, host, port) = parts(url)?;
    match way {
        Way::Direct { hello, tricks } => {
            let tcp = crate::https::dial(&host, port).await?;
            if https {
                crate::https::exchange_progress(tricks.wrap(tcp), &uri, &host, "GET", headers, None, hello, progress).await
            } else {
                crate::https::send_on_progress(tcp, false, &uri, &host, "GET", headers, None, progress).await
            }
        }
        Way::Over { stack, hello } => {
            let ip = stack.resolve(&host).await.map_err(|e| e.to_string())?;
            let tcp = stack.connect(std::net::SocketAddr::new(ip, port)).await.map_err(|e| format!("{host}: {e}"))?;
            if https {
                crate::https::exchange_progress(tcp, &uri, &host, "GET", headers, None, hello, progress).await
            } else {
                crate::https::send_on_progress(tcp, false, &uri, &host, "GET", headers, None, progress).await
            }
        }
        Way::Mhr(_) => unreachable!("answered above"),
    }
}

async fn relayed(relay: &crate::mhr::Relay, request: crate::mhr::Request) -> Result<Answer, String> {
    let a = relay.fetch(request).await?;
    let headers = a.headers.into_iter().map(|(n, v)| (n.to_ascii_lowercase(), v)).collect();
    Ok((if a.status == 0 { 200 } else { a.status }, headers, a.body))
}

/// Where a redirect goes from `base`.
fn join(base: &str, location: &str) -> Result<String, String> {
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let (uri, ..) = parts(base)?;
    let origin = format!("{}://{}", uri.scheme_str().unwrap_or("https"), uri.authority().map_or("", |a| a.as_str()));
    if location.starts_with("//") {
        return Ok(format!("{}:{location}", uri.scheme_str().unwrap_or("https")));
    }
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let dir = uri.path().rsplit_once('/').map_or("", |(d, _)| d);
    Ok(format!("{origin}{dir}/{location}"))
}

/// GETs `url` with `headers`, following redirects, within `timeout`.
pub async fn get(way: &Way<'_>, url: &str, headers: &[(&str, String)], timeout: Duration) -> Result<Answer, String> {
    get_progress(way, url, headers, timeout, None).await
}

pub async fn get_progress(way: &Way<'_>, url: &str, headers: &[(&str, String)], timeout: Duration, mut progress: crate::https::Progress<'_>) -> Result<Answer, String> {
    let run = async {
        let mut url = url.to_string();
        for _ in 0..10 {
            let report = progress.as_mut().map(|report| &mut **report as &mut (dyn FnMut(Option<f32>) + Send));
            let answer = once(way, &url, headers, report).await?;
            let location = answer.1.iter().find(|(n, _)| n == "location").map(|(_, v)| v.clone());
            match (answer.0, location) {
                (301..=303 | 307 | 308, Some(location)) => url = join(&url, &location)?,
                _ => return Ok(answer),
            }
        }
        Err(format!("{url}: too many redirects"))
    };
    tokio::time::timeout(timeout, run).await.map_err(|_| format!("{url}: no answer in {} s", timeout.as_secs()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_resolve() {
        assert_eq!(join("https://a.example/x/y?q", "https://b.example/z").unwrap(), "https://b.example/z");
        assert_eq!(join("https://a.example/x/y?q", "/z").unwrap(), "https://a.example/z");
        assert_eq!(join("http://a.example:8080/x/y", "z").unwrap(), "http://a.example:8080/x/z");
        assert_eq!(join("https://a.example/x", "//c.example/w").unwrap(), "https://c.example/w");
    }

    #[tokio::test]
    async fn fragmented_post_uses_selected_dns_and_checks_the_hostname() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use std::pin::Pin;
        use tokio::net::{TcpListener, UdpSocket};

        let dir = std::env::temp_dir().join(format!("jiyu-fetch-tls-{}", std::process::id()));
        let ca = crate::mhr::Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap();
        crate::tls::trust_for_tests(btls::x509::X509::from_pem(&ca.pem()).unwrap());
        let acceptor = ca.acceptor("api.test", b"\x08http/1.1").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hello = crate::tls::hello("chrome");
        let resolver = crate::dns::Client::new(
            crate::dns::Server::parse(&dns.local_addr().unwrap().to_string()).unwrap(),
            crate::dns::Ways::plain(), hello, Default::default(), None,
        );
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (size, from) = dns.recv_from(&mut query).await.unwrap();
            assert_eq!(crate::dns_message::question(&query[..size]).unwrap().name, "api.test");
            let answer = crate::dns_message::fake_a(&query[..size], std::net::Ipv4Addr::LOCALHOST).unwrap();
            dns.send_to(&answer, from).await.unwrap();
        });
        tokio::spawn(async move {
            use btls::ssl::{NameType, Ssl};
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_btls::SslStream::new(Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
            Pin::new(&mut tls).accept().await.unwrap();
            assert_eq!(tls.ssl().servername(NameType::HOST_NAME), Some("api.test"));
            let service = hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.method(), http::Method::POST);
                assert_eq!(req.uri().path(), "/guest");
                assert_eq!(req.headers()["content-type"], "application/json");
                assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), r#"{"device":true}"#);
                Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(Bytes::from_static(b"accepted"))))
            });
            hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), service).await.unwrap();
        });
        let route = Route::open(&serde_json::json!({}), "fragment", &dir.join("warp.json")).await.unwrap();
        let request = crate::mhr::Request {
            method: "POST".into(), url: format!("https://api.test:{port}/guest"),
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"device":true}"#.to_vec(), ..Default::default()
        };
        let (status, _, body) = route.https_request(request, hello, Some(&resolver), Duration::from_secs(5)).await.unwrap();
        assert_eq!((status, body.as_slice()), (200, b"accepted".as_slice()));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A plain HTTP server that redirects once: the GET follows it and reads the headers.
    #[tokio::test]
    async fn plain_http_with_a_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for answer in ["HTTP/1.1 302 Found\r\nLocation: /there\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK\r\nX-Name: here\r\nContent-Length: 2\r\n\r\nok"] {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = tcp.read(&mut buf).await.unwrap();
                assert!(String::from_utf8_lossy(&buf[..n]).contains("user-agent: test"), "the headers sent");
                tcp.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let tricks = Default::default();
        let way = Way::Direct { hello: crate::tls::hello("chrome"), tricks: &tricks };
        let (status, headers, body) = get(&way, &format!("http://{address}/here"), &[("user-agent", "test".into())], Duration::from_secs(5)).await.unwrap();
        assert_eq!((status, body.as_slice()), (200, b"ok".as_slice()));
        assert!(headers.contains(&("x-name".into(), "here".into())));
    }
}
