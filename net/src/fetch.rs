//! A GET as the core's FetchUrl makes it, over a fetch route's way: straight or with the TLS tricks' fragments, through the connection
//! that runs, through a tunnel opened for it (WARP's stack; Tor and the DNS tunnels as a chain is), or relayed by MHR. http and https,
//! redirects followed as Go's client follows them (ten at most).

use crate::chain::{Chain, Hop, Plan};
pub use crate::https::Answer;
use crate::inbound::Dial;
use crate::relay::Target;
use crate::url_test::Plain;
use btls::x509::X509;
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Ask panels for share links. Advertising sing-box can drop VLESS over XHTTP before import.
pub const SUBSCRIPTION_AGENT: &str = concat!("Jiyu/", env!("CARGO_PKG_VERSION"));

/// The clients a subscription can be asked for as, as panels pick by it what they answer and to whom: the name, which a profile keeps
/// (for the first ""), and the header.
pub const AGENTS: [(&str, &str); 5] = [
    ("Jiyu", SUBSCRIPTION_AGENT),
    ("v2rayNG", "v2rayNG/2.3.15"),
    ("v2rayN", "v2rayN/7.25.6"),
    ("Hiddify", "HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box"),
    ("sing-box", "SFA/1.14.12 (sing-box 1.14.12)"),
];

/// The header for what a profile keeps: one of `AGENTS`, or the user's own text.
pub fn agent(kept: &str) -> &str {
    let kept = kept.trim();
    AGENTS.iter().find(|a| a.0 == kept).map_or(if kept.is_empty() { SUBSCRIPTION_AGENT } else { kept }, |a| a.1)
}

/// The fetch routes, as the settings say them (WARP's also as its tunnel, `warp_masque`), and their names.
pub const ROUTES: [(&str, &str); 7] = [("", "Direct"), ("proxy", "Proxy"), ("fragment", "Fragment"), ("warp", "WARP"), ("tor", "Tor"), ("dnstt", "DNSTT"), ("mhr", "MHR")];
/// Where the settings have the config that the route `dnstt` runs: the app's, of the tunnel picked on its page.
pub const TUNNEL: &str = "dnstt-config";

/// How the connection that runs opens a stream; None: none runs.
static LIVE: Mutex<Option<Dial>> = Mutex::new(None);

/// The app says so of the connection it has, for the route `proxy`.
pub fn set_live(dial: Option<Dial>) {
    *LIVE.lock().unwrap() = dial;
}

pub fn live() -> Result<Dial, String> {
    LIVE.lock().unwrap().clone().ok_or_else(|| "the VPN or proxy is off: connect first, or pick another route".into())
}

/// The CA by which MHR ends the TLS of what goes through it, once the app has made one in its `folder`.
pub(crate) fn own_ca(folder: &Path) -> Option<X509> {
    X509::from_pem(&std::fs::read(folder.join("mhr/ca.crt")).ok()?).ok()
}

/// The streams of this process's own sockets, which a VPN on this system takes.
pub fn sockets() -> Dial {
    Arc::new(|host, port| Box::pin(async move { Ok(Box::new(crate::https::dial(&host, port).await.map_err(std::io::Error::other)?) as _) }))
}

/// The streams of the engine's proxy at `at` of the loopback, whose password that is.
pub fn local_proxy(at: u16, password: Option<&str>) -> Result<Dial, String> {
    let proxy = crate::socks::Client::new("5", if password.is_some() { "hiddify" } else { "" }, password.unwrap_or(""))?;
    Ok(Arc::new(move |host, port| {
        let proxy = proxy.clone();
        Box::pin(async move {
            let mut io = tokio::net::TcpStream::connect(("127.0.0.1", at)).await?;
            let to = host.parse().map_or_else(|_| Target::Name(host, port), |ip: std::net::IpAddr| Target::Ip((ip, port).into()));
            proxy.connect(&mut io, &to).await?;
            Ok(Box::new(io) as _)
        })
    }))
}

/// How the request goes.
pub enum Way<'a> {
    /// TCP from here, the TLS tricks' fragments on it (none: straight)
    Direct { hello: &'static crate::tls::Hello, tricks: &'a crate::fragment::Tricks },
    /// through the connection that runs, as an app's request, the user's rules for it too; `own`: MHR's CA, by which that ends TLS
    Live { dial: &'a Dial, own: Option<&'a X509>, hello: &'static crate::tls::Hello },
    /// through a tunnel's stack, its DNS asked for the name
    Over { stack: &'a crate::stack::Stack, hello: &'static crate::tls::Hello },
    /// out of a chain opened with these settings
    Through { exit: &'a Hop, settings: &'a Value, hello: &'static crate::tls::Hello },
    /// as a request MHR's script fetches
    Mhr(&'a crate::mhr::Relay),
}

/// A fetch route of the core's settings, open.
pub enum Route {
    Direct(crate::fragment::Tricks),
    Live(Dial, Option<X509>),
    Warp(crate::stack::Stack),
    Tunnel(Arc<Chain>, Value),
    Mhr(Arc<crate::mhr::Relay>),
}

/// Boxed, as it comes back here: a chain with Argo in it asks a route for its list.
fn tunnel<'a>(plan: &'a Plan, folder: &'a Path) -> std::pin::Pin<Box<dyn Future<Output = Result<Arc<Chain>, String>> + Send + 'a>> {
    Box::pin(Chain::open(plan, crate::dns::Ways::plain(), folder, crate::chain::quiet()))
}

impl Route {
    /// `warp` is the file with the process's WARP device; Tor keeps its own beside it.
    pub async fn open(core: &Value, mode: &str, warp: &Path) -> Result<Route, String> {
        Ok(match mode {
            "" | "direct" => Route::Direct(Default::default()),
            "proxy" => Route::Live(live()?, own_ca(warp.parent().unwrap_or(Path::new("")))),
            "fragment" => Route::Direct(crate::fragment::Tricks::from_settings(core, true)?),
            "warp" | "warp_masque" => {
                let mut store = crate::warp_link::Store::open(warp.to_path_buf());
                let opening = crate::warp_link::open(core, mode == "warp_masque", &mut store);
                Route::Warp(tokio::time::timeout(Duration::from_secs(60), opening).await.map_err(|_| "WARP: no tunnel in 60 s".to_string())??)
            }
            "tor" | "dnstt" => {
                let (mut settings, config) = (core.clone(), core[TUNNEL].as_str().unwrap_or_default());
                settings["builtin-profile"] = if mode == "tor" { mode } else { "" }.into();
                let (plan, folder) = (Plan::single(&settings, config), warp.parent().unwrap_or(Path::new("")));
                let within = plan.within();
                let chain = tokio::time::timeout(within, tunnel(&plan, folder)).await.map_err(|_| format!("no tunnel in {} s", within.as_secs()))??;
                Route::Tunnel(chain, settings)
            }
            "mhr" => Route::Mhr(crate::mhr::Relay::new(crate::mhr::Options::from_settings(core)?, crate::mhr::plain_dial())),
            other => return Err(format!("the fetch route {other}")),
        })
    }

    /// `timeout`, and what a slow way takes beside: MHR scans for a front first, a DNS tunnel may carry 20 KB a second, and the
    /// connection that runs may be one.
    fn patience(&self, timeout: Duration) -> Duration {
        timeout + Duration::from_secs(match self {
            Route::Direct(_) | Route::Warp(_) => 0,
            Route::Mhr(_) => 40,
            Route::Tunnel(..) | Route::Live(..) => 90,
        })
    }

    /// GETs `url` over the route, in Chrome's TLS.
    pub async fn get(&self, url: &str, headers: &[(&str, String)], timeout: Duration) -> Result<Answer, String> {
        let hello = crate::tls::hello("chrome");
        let way = match self {
            Route::Direct(tricks) => Way::Direct { hello, tricks },
            Route::Live(dial, own) => {
                // gone since: its dial would go past the VPN now
                live()?;
                Way::Live { dial, own: own.as_ref(), hello }
            }
            Route::Warp(stack) => Way::Over { stack, hello },
            Route::Tunnel(chain, settings) => Way::Through { exit: &chain.exit, settings, hello },
            Route::Mhr(relay) => Way::Mhr(relay),
        };
        get(&way, url, headers, self.patience(timeout)).await
    }

    /// Sends one HTTPS request without following redirects. For a direct or fragmented connection,
    /// resolve the API hostname with `dns` when supplied and keep that hostname for TLS verification.
    pub async fn https_request(&self, request: crate::mhr::Request, hello: &crate::tls::Hello, dns: Option<&crate::dns::Client>, timeout: Duration) -> Result<Answer, String> {
        let ((uri, host, port), timeout) = (crate::https::target(&request.url)?, self.patience(timeout));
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
                Route::Live(dial, own) => {
                    let tls = secured(dial, &host, port, own.as_ref(), hello).await?;
                    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
                    crate::https::send_on(tls, h2, &uri, &host, method, &headers, Some(request.body)).await
                }
                Route::Warp(stack) => {
                    let ip = stack.resolve(&host).await.map_err(|e| format!("DNS {host}: {e}"))?;
                    let tcp = stack.connect(std::net::SocketAddr::new(ip, port)).await.map_err(|e| format!("{host}: {e}"))?;
                    crate::https::exchange(tcp, &uri, &host, method, &headers, Some(request.body), hello).await
                }
                Route::Tunnel(chain, settings) => {
                    let target = chain.exit.target(settings, &host, port).await?;
                    chain.exit.ask(&target, |io| crate::https::exchange(io, &uri, &host, method, &headers, Some(request.body), hello)).await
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

pub(crate) async fn once(way: &Way<'_>, url: &str, headers: &[(&str, String)], progress: crate::https::Progress<'_>) -> Result<Answer, String> {
    if let Way::Mhr(relay) = way {
        let request = crate::mhr::Request { method: "GET".into(), url: url.into(), headers: headers.iter().map(|(n, v)| (n.to_string(), v.clone())).collect(), ..Default::default() };
        return relayed(relay, request).await;
    }
    let (uri, https, host, port) = parts(url)?;
    let (Way::Direct { hello, .. } | Way::Live { hello, .. } | Way::Over { hello, .. } | Way::Through { hello, .. }) = way else { unreachable!("answered above") };
    match way {
        Way::Direct { tricks, .. } => {
            let tcp = crate::https::dial(&host, port).await?;
            if https { answer(tricks.wrap(tcp), true, &uri, &host, headers, hello, progress).await } else { answer(tcp, false, &uri, &host, headers, hello, progress).await }
        }
        Way::Live { dial, own, .. } if https => {
            let tls = secured(dial, &host, port, *own, hello).await?;
            let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
            crate::https::send_on_progress(tls, h2, &uri, &host, "GET", headers, None, progress).await
        }
        Way::Live { dial, .. } => {
            let io = Plain(dial(host.clone(), port).await.map_err(|e| format!("{host}: {e}"))?);
            answer(io, false, &uri, &host, headers, hello, progress).await
        }
        Way::Over { stack, .. } => {
            let ip = stack.resolve(&host).await.map_err(|e| e.to_string())?;
            let tcp = stack.connect(std::net::SocketAddr::new(ip, port)).await.map_err(|e| format!("{host}: {e}"))?;
            answer(tcp, https, &uri, &host, headers, hello, progress).await
        }
        Way::Through { exit, settings, .. } => {
            let target = exit.target(settings, &host, port).await?;
            exit.ask(&target, |io| answer(io, https, &uri, &host, headers, hello, progress)).await
        }
        Way::Mhr(_) => unreachable!("answered above"),
    }
}

/// TLS to `host` through the connection that runs.
async fn secured(dial: &Dial, host: &str, port: u16, own: Option<&X509>, hello: &crate::tls::Hello) -> Result<crate::tls::TlsStream<Plain>, String> {
    let io = Plain(dial(host.to_string(), port).await.map_err(|e| format!("{host}: {e}"))?);
    crate::tls::connect_own(io, host, hello, own.cloned()).await.map_err(|e| format!("{host}: TLS: {e}"))
}

pub(crate) async fn answer<S>(io: S, https: bool, uri: &http::Uri, host: &str, headers: &[(&str, String)], hello: &crate::tls::Hello, progress: crate::https::Progress<'_>) -> Result<Answer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static,
{
    if https {
        crate::https::exchange_progress(io, uri, host, "GET", headers, None, hello, progress).await
    } else {
        crate::https::send_on_progress(io, false, uri, host, "GET", headers, None, progress).await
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
    async fn a_tunnel_carries_what_it_is_asked_for() {
        let (url, proxy) = crate::url_test::tests::site_and_proxy().await;
        let config = |port: u16| serde_json::json!({"outbounds": [{"type": "http", "server": "127.0.0.1", "server_port": port}]}).to_string();
        let warp = std::env::temp_dir().join("jiyu-no-device/warp.json");
        let open = |port| { let (core, warp) = (serde_json::json!({TUNNEL: config(port)}), &warp); async move { Route::open(&core, "dnstt", warp).await.unwrap() } };
        assert_eq!(open(proxy).await.get(&url, &[], Duration::from_secs(5)).await.unwrap().0, 204);
        // nothing is there: the way's own reason
        let why = open(1).await.get(&url, &[], Duration::from_secs(5)).await.unwrap_err();
        assert!(why.contains("refused"), "{why}");
        assert!(Route::open(&Value::Null, "dnstt", &warp).await.is_err(), "no tunnel is picked");
    }

    #[tokio::test]
    async fn proxy_goes_through_the_connection_that_runs() {
        let (url, _) = crate::url_test::tests::site_and_proxy().await;
        let ask = || async {
            let route = Route::open(&Value::Null, "proxy", Path::new("")).await?;
            route.get(&url, &[], Duration::from_secs(5)).await.map(|answer| answer.0)
        };
        assert!(ask().await.unwrap_err().contains("is off"));
        set_live(Some(sockets()));
        assert_eq!(ask().await, Ok(204));
        // the engine's own listener, which asks for its password
        let settings = serde_json::json!({"local-proxy-auth": true, "lan-sharing-password": "secret"});
        let engine = crate::inbound::Listener::from_settings(&settings, false, false).unwrap().remove(0);
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = port.local_addr().unwrap().port();
        engine.serve(port, sockets(), Arc::new(|_, _| Box::pin(async { Err(std::io::Error::other("no UDP here")) })), Default::default());
        set_live(Some(local_proxy(at, Some("secret")).unwrap()));
        assert_eq!(ask().await, Ok(204));
        set_live(Some(local_proxy(at, None).unwrap()));
        assert!(ask().await.unwrap_err().contains("wants a username"));
        set_live(None);
        assert!(ask().await.is_err());
    }

    /// While MHR runs, sites have certificates of its CA: taken over the route Proxy where the app's folder has that CA, and there alone.
    #[tokio::test]
    async fn proxy_takes_the_certificates_of_mhr() {
        let dir = std::env::temp_dir().join(format!("jiyu-fetch-mhr-{}", std::process::id()));
        let ca = crate::mhr::Authority::ensure(&dir.join("mhr/ca.crt"), &dir.join("mhr/ca.key")).unwrap();
        let acceptor = ca.acceptor("site.test", b"\x08http/1.1").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                if std::pin::Pin::new(&mut tls).accept().await.is_err() { continue }
                let service = hyper::service::service_fn(|_| async { Ok::<_, std::convert::Infallible>(http::Response::builder().status(204).body(http_body_util::Empty::<bytes::Bytes>::new()).unwrap()) });
                tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), service));
            }
        });
        let dial: Dial = Arc::new(move |_, _| Box::pin(async move { Ok(Box::new(tokio::net::TcpStream::connect(at).await?) as _) }));
        let ask = async |own: Option<X509>| {
            let way = Way::Live { dial: &dial, own: own.as_ref(), hello: crate::tls::hello("chrome") };
            get(&way, "https://site.test/", &[], Duration::from_secs(5)).await.map(|a| a.0)
        };
        assert_eq!(ask(own_ca(&dir)).await, Ok(204));
        assert!(ask(own_ca(&dir.join("elsewhere"))).await.unwrap_err().contains("TLS"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `ROUTE=tor DATA=a folder` on the internet; `CORE=` settings, for the DNS tunnels' with `dnstt-config` in them.
    #[tokio::test]
    #[ignore]
    async fn live() {
        let var = |name: &str, or: &str| std::env::var(name).unwrap_or(or.into());
        let (core, began) = (serde_json::from_str(&var("CORE", "{}")).unwrap(), std::time::Instant::now());
        let route = Route::open(&core, &var("ROUTE", "tor"), &Path::new(&var("DATA", "")).join("warp.json")).await.unwrap();
        println!("open in {:?}", began.elapsed());
        for _ in 0..3 {
            let (status, _, body) = route.get(&var("URL", "https://check.torproject.org/api/ip"), &[], Duration::from_secs(20)).await.unwrap();
            println!("{:?}: HTTP {status}, {} bytes, {:?}", began.elapsed(), body.len(), String::from_utf8_lossy(&body[..body.len().min(80)]));
        }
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

    /// What panels look for in the header (Marzban's patterns, and those made after them).
    #[test]
    fn agents_by_their_names() {
        assert_eq!((agent(""), agent("Jiyu"), agent(" my/1 ")), (SUBSCRIPTION_AGENT, SUBSCRIPTION_AGENT, "my/1"));
        assert_eq!(AGENTS.map(|a| agent(a.0).split('/').next().unwrap()), ["Jiyu", "v2rayNG", "v2rayN", "HiddifyNext", "SFA"]);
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
