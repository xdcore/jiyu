//! The Net tools page: one question to the network, past a VPN that runs or through the connection that runs, and what came back
//! as the page shows it. Nothing of the user's settings is on it (no fragments, no spoof), but the DNS servers and Hosts by which
//! a name is found.

use crate::dns::{self, Client, Kind, Server, Ways};
use crate::inbound::Dial;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

const PATIENCE: Duration = Duration::from_secs(20);
/// How long a connection through the proxy is watched for its end
const WATCHED: Duration = Duration::from_secs(3);
const PINGS: u16 = 4;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tool {
    Dns,
    Tcp,
    Http,
    Ping,
}

/// In the page's order.
pub const TOOLS: [Tool; 4] = [Tool::Dns, Tool::Tcp, Tool::Http, Tool::Ping];

/// Asks. `server`: whom a DNS question goes to. `proxy`: through the connection that runs, not past it; `tun`: that one takes
/// this process's own packets, so a ping too. `data`: the app's folder.
pub async fn run(tool: Tool, target: &str, server: &str, proxy: bool, tun: bool, settings: &Value, data: &Path) -> Result<String, String> {
    let live = if proxy { Some(crate::fetch::live()?) } else { None };
    let target = target.trim();
    if target.is_empty() {
        return Err("Enter a target first.".into());
    }
    let ways = crate::argo::past_tunnel();
    let asked = async {
        match tool {
            Tool::Dns => lookup(target, server, live, ways, settings).await,
            Tool::Tcp => tcp(target, live, ways, settings).await,
            Tool::Http => http(target, live, ways, settings, data).await,
            Tool::Ping if proxy && !tun => Err("A ping is no TCP or UDP, and a proxy carries nothing else: use TCP or HTTP, or Direct.".into()),
            Tool::Ping => ping(target, proxy, ways, settings).await,
        }
    };
    tokio::time::timeout(PATIENCE, asked).await.unwrap_or_else(|_| Err(format!("No answer in {} s.", PATIENCE.as_secs())))
}

/// A host and its port, if it has one: "a.com", "a.com:80", "1.1.1.1", "[::1]:80", "::1".
fn place(target: &str) -> Result<(String, Option<u16>), String> {
    let bad = || format!("{target} is no name or address, nor one with a port");
    let (host, port) = match target.parse::<IpAddr>() {
        Ok(ip) => (ip.to_string(), None),
        Err(_) => match target.rsplit_once(':') {
            Some((host, port)) => (host.trim_matches(['[', ']']).to_string(), Some(port.parse().ok().filter(|&p: &u16| p > 0).ok_or_else(bad)?)),
            None => (target.trim_matches(['[', ']']).to_string(), None),
        },
    };
    let name = !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    if name || host.parse::<IpAddr>().is_ok() { Ok((host, port)) } else { Err(bad()) }
}

/// A host's addresses past the tunnel: Hosts', else the Domestic DNS server's.
async fn addresses(host: &str, ways: &Ways, settings: &Value) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    if let Some(ips) = dns::hosted(host) {
        return Ok(ips);
    }
    let [direct, _] = Client::both(settings, ways)?;
    direct.addresses(host).await.map_err(|e| format!("{host}: {e} ({})", direct.server()))
}

/// The connection that runs, as a DNS client goes through a tunnel: by its streams alone.
struct Live(Dial);

impl dns::Tunnel for Live {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        let dial = self.0.clone();
        tokio::spawn(async move {
            if let Ok(mut io) = dial(to.ip().to_string(), to.port()).await {
                let _ = tokio::io::copy_bidirectional(&mut theirs, &mut io).await;
            }
        });
        ours
    }
    fn datagrams(&self, _: SocketAddr, _: tokio::net::UdpSocket) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async {}) // `lookup` refuses what would need it
    }
}

async fn lookup(name: &str, server: &str, live: Option<Dial>, ways: Ways, settings: &Value) -> Result<String, String> {
    if !crate::spoof::is_domain(name) {
        return Err("Enter a domain, like example.com.".into());
    }
    let mut server = Server::parse(server)?;
    let mut note = "";
    if live.is_some() {
        match server.kind {
            // the connection may carry no UDP, and Linux's VPN answers what goes to port 53 by UDP itself
            Kind::Udp => (server.kind, note) = (Kind::Tcp, ", by TCP as it goes through the proxy"),
            Kind::Quic | Kind::Http3(_) => return Err("DNS over QUIC goes by UDP, which this test does not send through the proxy: use tcp://, tls:// or https://.".into()),
            Kind::Local => return Err("The network's own DNS server is not behind the proxy: use Direct, or an address.".into()),
            _ => {}
        }
    }
    let [direct, _] = Client::both(settings, &ways)?;
    let hello = crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or(""));
    let mut client = Client::new(server, ways, hello, Default::default(), Some(direct));
    if let Some(dial) = live {
        client = client.through(Arc::new(Live(dial)));
    }
    let began = Instant::now();
    // past Hosts: this asks what the server says
    let (v4, v6) = (crate::ech::query(name, 1, 1), crate::ech::query(name, 28, 2));
    let ask = async |query: &[u8]| (client.ask_server(query).await, began.elapsed().as_millis());
    let ((a, took), (aaaa, _)) = tokio::join!(ask(&v4), ask(&v6));
    let a = a?;
    let mut lines = vec![];
    for (kind, answer) in [("A", Ok(a.clone())), ("AAAA", aaaa)] {
        match answer {
            Ok(answer) => match (crate::dns_message::addresses(&answer), answer[3] & 15) {
                (found, 0) if found.is_empty() => lines.push(format!("{kind}: none")),
                (found, 0) => lines.extend(found.iter().map(|(ip, ttl)| format!("{kind}: {ip} (TTL {ttl} s)"))),
                (_, 2) => lines.push(format!("{kind}: SERVFAIL, the server failed")),
                (_, 3) => lines.push(format!("{kind}: NXDOMAIN, no such name")),
                (_, 5) => lines.push(format!("{kind}: REFUSED, the server does not answer this")),
                (_, code) => lines.push(format!("{kind}: error {code}")),
            },
            Err(e) => lines.push(format!("{kind}: {e}")),
        }
    }
    lines.push(format!("{took} ms, {}{note}", client.server()));
    if let Some(ips) = dns::hosted(name) {
        lines.push(format!("Jiyu itself uses {}, from Hosts.", list(&ips)));
    }
    Ok(lines.join("\n"))
}

fn list(ips: &[IpAddr]) -> String {
    ips.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ")
}

async fn tcp(target: &str, live: Option<Dial>, ways: Ways, settings: &Value) -> Result<String, String> {
    let (host, port) = place(target)?;
    let port = port.unwrap_or(443);
    let Some(dial) = live else {
        let tries = addresses(&host, &ways, settings).await?.into_iter().take(4).map(|ip| {
            let (dial, to) = (ways.tcp.clone(), SocketAddr::new(ip, port));
            async move {
                let began = Instant::now();
                match dial(to).await {
                    Ok(_) => (true, format!("{to}: handshake done in {} ms", began.elapsed().as_millis())),
                    Err(e) => (false, format!("{to}: {e}")),
                }
            }
        });
        let tried = futures_util::future::join_all(tries).await;
        let said = tried.iter().map(|t| t.1.as_str()).collect::<Vec<_>>().join("\n");
        return if tried.iter().any(|t| t.0) { Ok(said) } else { Err(said) };
    };
    let began = Instant::now();
    let mut io = dial(host.clone(), port).await.map_err(|e| format!("{host}:{port}: {e}"))?;
    let took = began.elapsed().as_millis();
    // a proxy says yes before it has asked the site, and closes when that one does not answer
    match tokio::time::timeout(WATCHED, io.read(&mut [0; 512])).await {
        Err(_) => Ok(format!("{host}:{port}: open in {took} ms, and still after {} s. A proxy may say so before the site answers: an HTTP test proves it.", WATCHED.as_secs())),
        Ok(Ok(n)) if n > 0 => Ok(format!("{host}:{port}: open in {took} ms, and the site has sent {n} bytes")),
        Ok(_) => Err(format!("{host}:{port}: closed {} ms after it opened: the proxy did not reach it, or the site closes at once.", began.elapsed().as_millis())),
    }
}

async fn http(target: &str, live: Option<Dial>, ways: Ways, settings: &Value, data: &Path) -> Result<String, String> {
    let url = if target.contains("://") { target.to_string() } else { format!("https://{target}") };
    let (uri, host, port) = crate::https::web_target(&url)?;
    let hello = crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or(""));
    let headers = [("user-agent", "Mozilla/5.0".to_string()), ("accept", "*/*".to_string())];
    let (began, mut at) = (Instant::now(), String::new());
    let (status, names, body) = match live {
        Some(dial) => {
            let own = crate::fetch::own_ca(data);
            crate::fetch::once(&crate::fetch::Way::Live { dial: &dial, own: own.as_ref(), hello }, &url, &headers, None).await?
        }
        None => {
            let (mut failed, mut open) = (String::new(), None);
            for ip in addresses(&host, &ways, settings).await?.into_iter().take(3) {
                match (ways.tcp)((ip, port).into()).await {
                    Ok(tcp) => {
                        at = format!(" from {ip}");
                        open = Some(tcp);
                        break;
                    }
                    Err(e) => failed = format!("{host} ({ip}): {e}"),
                }
            }
            crate::fetch::answer(open.ok_or(failed)?, uri.scheme_str() == Some("https"), &uri, &host, &headers, hello, None).await.map_err(|e| format!("{e}{at}"))?
        }
    };
    let mut lines = vec![format!("HTTP {status}{at} in {} ms, {} bytes", began.elapsed().as_millis(), body.len())];
    lines.extend(names.iter().take(20).map(|(name, value)| format!("{name}: {}", value.chars().take(200).collect::<String>())));
    let text = String::from_utf8_lossy(&body[..body.len().min(600)]);
    if !text.contains('\0') && !text.trim().is_empty() {
        lines.extend(["".into(), text.trim().to_string()]);
    }
    Ok(lines.join("\n"))
}

/// The kernel's own socket for pings, which needs no root: it numbers them, and gives back the answers to them alone.
fn echoes(v4: bool, device: Option<String>) -> std::io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let (family, protocol) = if v4 { (libc::AF_INET, libc::IPPROTO_ICMP) } else { (libc::AF_INET6, libc::IPPROTO_ICMPV6) };
    // SAFETY: a new socket, ours alone; what a UDP one does in std does here too
    let socket = unsafe {
        let fd = libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, protocol);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        std::net::UdpSocket::from_raw_fd(fd)
    };
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    if let Some(device) = device {
        let _ = socket.bind_device(Some(device.as_bytes()));
    }
    Ok(socket)
}

async fn ping(target: &str, through: bool, ways: Ways, settings: &Value) -> Result<String, String> {
    let (host, _) = place(target)?;
    let ip = if through { dns::system(&host, 0).await.map_err(|e| format!("{host}: {e}"))?.into_iter().map(|a| a.ip()).min_by_key(IpAddr::is_ipv6) } else { addresses(&host, &ways, settings).await?.into_iter().next() };
    let ip = ip.ok_or_else(|| format!("{host}: no address"))?;
    let socket = echoes(ip.is_ipv4(), if through { None } else { crate::argo::default_interface() }).map_err(|e| format!("This system lets no app ping: {e}"))?;
    socket.connect((ip, 0)).await.map_err(|e| format!("{ip}: {e}"))?;
    let (mut lines, mut times) = (vec![format!("{host} ({ip})")], vec![]);
    for n in 1..=PINGS {
        let began = Instant::now();
        let [high, low] = n.to_be_bytes();
        let question = [&[if ip.is_ipv4() { 8 } else { 128 }, 0, 0, 0, 0, 0, high, low][..], &[b'j'; 48]].concat();
        let answered = async {
            socket.send(&question).await?;
            let mut answer = [0; 256];
            loop {
                let size = socket.recv(&mut answer).await?;
                if size >= 8 && answer[6..8] == [high, low] {
                    return Ok::<_, std::io::Error>(());
                }
            }
        };
        match tokio::time::timeout(Duration::from_secs(2), answered).await {
            Ok(Ok(())) => {
                let took = began.elapsed().as_secs_f64() * 1000.0;
                lines.push(format!("{n}: {took:.1} ms"));
                times.push(took);
                if n < PINGS {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            Ok(Err(e)) => lines.push(format!("{n}: {e}")),
            Err(_) => lines.push(format!("{n}: no answer in 2 s")),
        }
    }
    if times.is_empty() {
        lines.push(if through { "No answer: most protocols carry no ping, WireGuard and WARP do.".into() } else { "No answer: it is not reached, or it answers no pings.".into() });
        return Err(lines.join("\n"));
    }
    lines.push(format!("{} of {PINGS} answered, {:.1} ms on average", times.len(), times.iter().sum::<f64>() / times.len() as f64));
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_a_target_may_be() {
        let of = |t: &str| place(t).map(|(host, port)| (host, port)).ok();
        assert_eq!(of("a.com"), Some(("a.com".into(), None)));
        assert_eq!(of("a.com:80"), Some(("a.com".into(), Some(80))));
        assert_eq!(of("2001:db8::1"), Some(("2001:db8::1".into(), None)));
        assert_eq!(of("[2001:db8::1]:80"), Some(("2001:db8::1".into(), Some(80))));
        for bad in ["", "a b", "a.com:", "a.com:0", "a.com:99999", "https://a.com", "a.com/x"] {
            assert_eq!(of(bad), None, "{bad}");
        }
    }

    /// Every tool, straight and through a connection that runs: a DNS server that lies, a site, and one that is not there.
    #[tokio::test]
    async fn each_tool_says_what_came_back() {
        use tokio::io::AsyncWriteExt;
        let settings = json!({});
        // DNS by UDP, and by TCP for the same question through the proxy
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let over_tcp = tokio::net::TcpListener::bind(at).await.unwrap();
        let answer = |query: &[u8]| match crate::dns_message::question(query).unwrap() {
            q if q.name == "none.tools.test" => { let mut a = crate::dns_message::empty(query).unwrap(); a[3] |= 3; a }
            q if q.qtype == 1 => crate::dns_message::fake_a(query, [10, 10, 34, 35].into()).unwrap(),
            _ => crate::dns_message::empty(query).unwrap(),
        };
        tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((n, from)) = udp.recv_from(&mut query).await {
                udp.send_to(&answer(&query[..n]), from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = over_tcp.accept().await {
                tokio::spawn(async move {
                    while let Ok(size) = tcp.read_u16().await {
                        let mut query = vec![0; size.into()];
                        tcp.read_exact(&mut query).await.unwrap();
                        let answer = answer(&query);
                        tcp.write_all(&[&(answer.len() as u16).to_be_bytes()[..], &answer].concat()).await.unwrap();
                    }
                });
            }
        });
        let live = |dial: Dial| Some(dial);
        // the name is in Hosts too, and the server's own answer is what is shown
        let server = at.to_string();
        let said = lookup("poisoned.tools.test", &server, None, Ways::plain(), &settings).await.unwrap();
        assert!(said.contains("A: 10.10.34.35 (TTL 60 s)") && said.contains("AAAA: none") && said.contains("udp://127.0.0.1"), "{said}");
        assert!(lookup("none.tools.test", &server, None, Ways::plain(), &settings).await.unwrap().contains("NXDOMAIN"));
        let said = lookup("poisoned.tools.test", &server, live(crate::fetch::sockets()), Ways::plain(), &settings).await.unwrap();
        assert!(said.contains("A: 10.10.34.35") && said.contains("by TCP"), "{said}");
        assert!(lookup("a.test", "quic://1.1.1.1", live(crate::fetch::sockets()), Ways::plain(), &settings).await.unwrap_err().contains("QUIC"));
        assert!(lookup("1.1.1.1", &server, None, Ways::plain(), &settings).await.is_err());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site = listener.local_addr().unwrap().to_string();
        let url = format!("http://{site}/");
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if tcp.read(&mut [0; 1024]).await.is_ok_and(|n| n > 0) {
                        let _ = tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nServer: filter\r\nContent-Length: 7\r\n\r\nblocked").await;
                    }
                });
            }
        });
        assert!(tcp(&site, None, Ways::plain(), &settings).await.unwrap().contains("handshake done"));
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string();
        assert!(tcp(&closed, None, Ways::plain(), &settings).await.unwrap_err().contains("refused"));
        assert!(tcp(&site, live(crate::fetch::sockets()), Ways::plain(), &settings).await.unwrap().contains("still after"));
        // a proxy that says yes, then closes
        let liar: Dial = Arc::new(|_, _| Box::pin(async { Ok(Box::new(tokio::io::duplex(1).0) as _) }));
        assert!(tcp(&site, live(liar), Ways::plain(), &settings).await.unwrap_err().contains("did not reach"));

        for dial in [None, live(crate::fetch::sockets())] {
            let said = http(&url, dial.clone(), Ways::plain(), &settings, Path::new("")).await.unwrap();
            assert!(said.starts_with("HTTP 403") && said.contains("server: filter") && said.ends_with("blocked"), "{said}");
            assert!(http(&format!("http://{closed}"), dial, Ways::plain(), &settings, Path::new("")).await.unwrap_err().contains("refused"));
        }
        let said = ping("127.0.0.1", true, Ways::plain(), &settings).await;
        // a build machine may let nobody ping
        assert!(said.as_ref().is_ok_and(|s| s.contains("4 of 4")) || said.as_ref().is_err_and(|e| e.contains("lets no app")), "{said:?}");
        assert!(run(Tool::Tcp, " ", "", false, false, &settings, Path::new("")).await.is_err());
    }
}
