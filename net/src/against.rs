//! Every kind of config a profile has, opened as a connect opens it (crate::chain) against servers that are not ours:
//! sing-box as this project had it (service/tests/servers.sh builds it into target/servers), or $JIYU_SERVERS.
//! service/tests/against.sh runs them, in a network of their own.

use crate::chain::{Chain, Hop, Plan};
use crate::relay::tests::{Server, echo, echo_on, free, identity};
use crate::tun::UdpFlow;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TEN: Duration = Duration::from_secs(10);
/// WireGuard keys, private and public
const A: (&str, &str) = ("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=");
const B: (&str, &str) = ("YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=", "lP7pbqURU0Onq9dQvxiem+rj5beGBQjW9vXZlFcHxis=");

pub(crate) fn servers() -> String {
    std::env::var("JIYU_SERVERS").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/servers").into())
}

/// sing-box with these inbounds and endpoints, all it takes sent where it is for. `ready`: a TCP port that says it is up.
async fn sing_box(inbounds: Vec<Value>, endpoints: Vec<Value>) -> Server {
    let ready = free();
    let inbounds = [vec![json!({"type": "mixed", "tag": "ready", "listen": "127.0.0.1", "listen_port": ready})], inbounds].concat();
    let config = json!({"log": {"level": "info"}, "outbounds": [{"type": "direct"}], "inbounds": inbounds, "endpoints": endpoints});
    let server = Server::start(&(servers() + "/JiyuCli"), &["srun", "-c"], config, ready).await;
    // its endpoints come up after its inbounds
    tokio::time::sleep(Duration::from_millis(300)).await;
    server
}

async fn open(config: &Value, settings: &Value) -> Result<Arc<Chain>, String> {
    let content = json!({"outbounds": config.as_array().cloned().unwrap_or_else(|| vec![config.clone()])}).to_string();
    crate::chain::supported(&content, settings)?;
    let dir = std::env::temp_dir().join(format!("jiyu-against-{}", free()));
    std::fs::create_dir_all(&dir).unwrap();
    tokio::time::timeout(TEN * 2, Chain::open(&Plan::single(settings, &content), crate::dns::Ways::plain(), Path::new(&dir), crate::chain::quiet())).await.map_err(|_| "it does not open".to_string())?
}

/// 3 MB each way at once on two connections side by side.
pub(crate) async fn streams(exit: &Hop, to: SocketAddr, what: &str) {
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
    let carry = || async {
        let (app, ours) = tokio::io::duplex(1 << 16);
        let exit = exit.clone();
        let relayed = tokio::spawn(async move { exit.tcp(ours, to).await });
        let (mut r, mut w) = tokio::io::split(app);
        let mut back = vec![0u8; big.len()];
        let both = async { tokio::join!(async { w.write_all(&big).await?; w.shutdown().await }, r.read_exact(&mut back)) };
        let (w, r) = tokio::time::timeout(TEN * 3, both).await.unwrap_or_else(|_| panic!("{what}: stuck"));
        if w.is_err() || r.is_err() {
            panic!("{what}: {w:?} {r:?}: {:?}", relayed.await);
        }
        assert!(back == big, "{what}: other bytes");
    };
    tokio::join!(carry(), carry());
}

/// A site that speaks first, on a connection the app sends nothing on.
pub(crate) async fn greeting(exit: &Hop, on: std::net::IpAddr, what: &str) {
    let site = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let to = SocketAddr::new(on, site.local_addr().unwrap().port());
    let (mut app, ours) = tokio::io::duplex(1 << 16);
    let exit = exit.clone();
    let carried = tokio::spawn(async move { exit.tcp(ours, to).await });
    let Ok(taken) = tokio::time::timeout(TEN, site.accept()).await else { panic!("{what}: not asked for: {:?}", if carried.is_finished() { Some(carried.await) } else { None }) };
    let (mut taken, _) = taken.unwrap();
    taken.write_all(b"220 hi").await.unwrap();
    let mut hello = [0; 6];
    tokio::time::timeout(TEN, app.read_exact(&mut hello)).await.unwrap_or_else(|_| panic!("{what}: no greeting")).unwrap();
}

/// Datagrams of these sizes there and back, on two flows; one that is lost on the way is sent again.
async fn datagrams(exit: &Hop, to: SocketAddr, sizes: &[usize], what: &str) {
    for local in [4000u16, 4001] {
        let (flow, send, mut receive) = UdpFlow::pair(SocketAddr::from(([10, 0, 0, 9], local)), to);
        let exit = exit.clone();
        let carried = tokio::spawn(async move { exit.udp(flow).await });
        for &size in sizes {
            let data: Vec<u8> = (0..size).map(|i| (i as u16 ^ local) as u8).collect();
            let answered = async {
                loop {
                    let _ = send.send(data.clone()).await;
                    if let Ok(Some(back)) = tokio::time::timeout(Duration::from_secs(2), receive.recv()).await && crate::packet::parse(&back).is_some_and(|p| p.payload == data) {
                        return;
                    }
                }
            };
            if tokio::time::timeout(TEN, answered).await.is_err() {
                panic!("{what}: no datagram of {size}: {:?}", if carried.is_finished() { Some(carried.await) } else { None });
            }
        }
    }
}

/// All of it, through `config` (a profile's entry, or several).
async fn carries(config: Value, on: &str, (tcp, udp): (SocketAddr, SocketAddr), sizes: &[usize], what: &str) {
    carries_with(config, &json!({}), on, (tcp, udp), sizes, what).await
}

async fn carries_with(config: Value, settings: &Value, on: &str, (tcp, udp): (SocketAddr, SocketAddr), sizes: &[usize], what: &str) {
    let chain = open(&config, settings).await.unwrap_or_else(|e| panic!("{what}: {e}"));
    let on: std::net::IpAddr = on.parse().unwrap();
    greeting(&chain.exit, on, what).await;
    streams(&chain.exit, SocketAddr::new(on, tcp.port()), what).await;
    if !sizes.is_empty() {
        datagrams(&chain.exit, SocketAddr::new(on, udp.port()), sizes, what).await;
    }
    println!("{what}: fine");
}

const LOCAL: &str = "127.0.0.1";

fn wireguard(port: u16, server: &str, own: &str, address: &str, awg: Value) -> Value {
    json!({"type": "wireguard", "tag": "w", "address": [address], "private_key": own, "awg": awg,
        "peers": [{"address": LOCAL, "port": port, "public_key": server, "allowed_ips": ["0.0.0.0/0"]}]})
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn amneziawg() {
    let at = echo_on("0.0.0.0:0").await;
    let hp = "0f".repeat(32);
    for (what, awg) in [
        ("AmneziaWG 1", json!({"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 90, "h1": "1234567", "h2": "7654321", "h3": "33333", "h4": "99999999"})),
        ("AmneziaWG 2", json!({"jc": 3, "jmin": 10, "jmax": 50, "s1": 15, "s2": 20, "s3": 9, "s4": 7, "h1": "100-200", "h2": "300-400", "h3": "500-600", "h4": "700-4294967295", "i1": "<b 0x0102><r 20><t>", "i2": "<rc 7>"})),
        ("AmneziaWG 3", json!({"s1": 12, "s2": 13, "s3": 14, "s4": 15, "header_protection_key": hp, "random_trailers": true, "h1": "9", "h2": "10", "h3": "11", "h4": "12-15"})),
        ("AmneziaWG 3, padded", json!({"jc": 2, "jmin": 10, "jmax": 20, "s1": 12, "s2": 12, "s3": 12, "s4": 12, "header_protection_key": hp, "content_padding_addition": "1-40", "rekey_after_time": 2})),
    ] {
        let port = free();
        let mut config = format!("private_key={}\nlisten_port={port}\n", hex(A.0));
        for (k, v) in awg.as_object().unwrap() {
            config += &format!("{k}={}\n", v.as_str().map_or(v.to_string(), String::from));
        }
        config += &format!("public_key={}\nallowed_ip=10.0.0.2/32\n", hex(B.1));
        let mut server = std::process::Command::new(servers() + "/awg").args(["awg0", "10.0.0.1/24"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().expect("target/servers/awg");
        std::io::Write::write_all(&mut server.stdin.take().unwrap(), config.as_bytes()).unwrap();
        let _server = Kill(server);
        // its TUN and address
        tokio::time::sleep(Duration::from_millis(500)).await;
        carries(wireguard(port, A.1, B.0, "10.0.0.2/32", awg), "10.0.0.1", at, &[4, 1200], what).await;
    }
}

fn hex(key: &str) -> String {
    crate::proton::key(key).unwrap().iter().map(|b| format!("{b:02x}")).collect()
}

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two servers, each with its own part of the addresses, and one that is not there.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn wireguard_with_several_peers() {
    let at = echo().await;
    let ports = [free(), free(), free()];
    let server = |i: usize, key: &str, net: &str| json!({"type": "wireguard", "tag": format!("w{i}"), "address": [format!("{net}.1/24")], "listen_port": ports[i], "private_key": key,
        "peers": [{"public_key": "pvuHDBuXAw+F9ieHtZE0xx0PNgJ2zGDhI/uVrOlcxAc=", "allowed_ips": ["10.9.9.9/32"]}]});
    let own = "qMldl5WsfMEQXCvGiCnyHsKLKJcQbTfDnMAjlfIsnl0=";
    let _servers = sing_box(vec![], vec![server(0, A.0, "10.1.0"), server(1, B.0, "10.2.0")]).await;
    let peer = |i: usize, key: &str, allowed: Value| json!({"address": LOCAL, "port": ports[i], "public_key": key, "allowed_ips": allowed});
    let config = json!({"type": "wireguard", "tag": "w", "address": ["10.9.9.9/32"], "private_key": own, "peers": [
        peer(2, "FVu59KvY6bm9g2tFmOu/rFCP2ofXuP0EIKHdsPu7ygA=", json!(["10.3.0.0/16"])), peer(0, A.1, json!(["0.0.0.0/0"])), peer(1, B.1, json!(["10.2.0.0/16"]))]});
    let chain = open(&config, &json!({})).await.unwrap();
    for on in ["10.1.0.1", "10.2.0.1"] {
        let to = |port| SocketAddr::new(on.parse().unwrap(), port);
        greeting(&chain.exit, on.parse().unwrap(), on).await;
        streams(&chain.exit, to(at.0.port()), on).await;
        datagrams(&chain.exit, to(at.1.port()), &[4, 1200], on).await;
    }
}

/// A server's certificate for front.test, and what a client says of it.
fn tls(alpn: &str) -> (Value, Value) {
    let (cert, key) = identity();
    (json!({"enabled": true, "server_name": "front.test", "alpn": [alpn], "certificate": cert, "key": key}),
     json!({"enabled": true, "server_name": "front.test", "alpn": [alpn], "insecure": true}))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn hysteria_2() {
    let at = echo().await;
    let (server, client) = tls("h3");
    let first = 20000 + free() % 20000;
    for (what, on_server, on_client, settings) in [
        ("Hysteria 2", json!({}), json!({}), json!({})),
        ("Hysteria 2, Brutal", json!({"up_mbps": 900, "down_mbps": 800}), json!({"up_mbps": 500, "down_mbps": 500}), json!({"wireguard-noise": {"level": "stun"}})),
        ("Hysteria 2, Salamander", json!({"obfs": {"type": "salamander", "password": "o"}}), json!({"obfs": {"type": "salamander", "password": "o"}}), json!({"tls-fingerprint": "firefox", "wireguard-noise": {"level": "light"}})),
        ("Hysteria 2, Gecko", json!({"obfs": {"type": "gecko", "password": "o"}}), json!({"obfs": {"type": "gecko", "password": "o"}}), json!({})),
    ] {
        let port = free();
        let mut inbound = json!({"type": "hysteria2", "listen": LOCAL, "listen_port": port, "users": [{"password": "pass:word"}], "tls": server});
        inbound.as_object_mut().unwrap().extend(on_server.as_object().unwrap().clone());
        let _server = sing_box(vec![inbound], vec![]).await;
        let mut config = json!({"type": "hysteria2", "server": LOCAL, "server_port": port, "password": "pass:word", "tls": client});
        config.as_object_mut().unwrap().extend(on_client.as_object().unwrap().clone());
        carries_with(config.clone(), &settings, LOCAL, at, &[4, 1200, 4000], what).await;
        config["password"] = json!("other");
        let chain = open(&config, &settings).await.unwrap();
        let (_app, ours) = tokio::io::duplex(64);
        let refused = tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().unwrap_err();
        assert!(refused.to_string().contains("password"), "{refused}");
    }
    // the ports hopped over: a server on each, which does not know the connection that hops to it: one port alone is the server's
    let inbound = json!({"type": "hysteria2", "listen": LOCAL, "listen_port": first, "users": [{"password": "p"}], "tls": server});
    let _server = sing_box(vec![inbound], vec![]).await;
    let config = json!({"type": "hysteria2", "server": LOCAL, "server_ports": [format!("{first}:{first}")], "hop_interval": "5s", "password": "p", "tls": client});
    let chain = open(&config, &json!({})).await.unwrap();
    for round in 0..3 {
        streams(&chain.exit, at.0, &format!("hopped {round} times")).await;
        datagrams(&chain.exit, at.1, &[100], "hopped").await;
        tokio::time::sleep(Duration::from_millis(5200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn hysteria_1() {
    let at = echo().await;
    let (server, client) = tls("hysteria");
    for (what, obfs) in [("Hysteria", json!(null)), ("Hysteria, obfuscated", json!("o"))] {
        let port = free();
        let inbound = json!({"type": "hysteria", "listen": LOCAL, "listen_port": port, "up_mbps": 500, "down_mbps": 500, "obfs": obfs, "users": [{"auth_str": "p"}], "tls": server});
        let _server = sing_box(vec![inbound], vec![]).await;
        let config = json!({"type": "hysteria", "server": LOCAL, "server_port": port, "up": "300 Mbps", "down_mbps": 300, "obfs": obfs, "auth_str": "p", "tls": client});
        carries(config, LOCAL, at, &[4, 1200, 4000], what).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn tuic() {
    let at = echo().await;
    let (server, client) = tls("h3");
    let (port, uuid) = (free(), "b831381d-6324-4d53-ad4f-8cda48b30811");
    let _server = sing_box(vec![json!({"type": "tuic", "listen": LOCAL, "listen_port": port, "users": [{"uuid": uuid, "password": "p"}], "tls": server})], vec![]).await;
    let config = json!({"type": "tuic", "server": LOCAL, "server_port": port, "uuid": uuid, "password": "p", "heartbeat": "3s", "tls": client});
    for (what, more) in [("TUIC", json!({})), ("TUIC, BBR", json!({"congestion_control": "bbr", "udp_relay_mode": "native"})), ("TUIC, UDP on streams", json!({"congestion_control": "new_reno", "udp_relay_mode": "quic"})), ("TUIC, UDP over a stream", json!({"udp_over_stream": true}))] {
        let mut config = config.clone();
        config.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        carries(config, LOCAL, at, &[4, 1200, 8000], what).await;
    }
    let mut wrong = config.clone();
    wrong["password"] = json!("q");
    let chain = open(&wrong, &json!({})).await.unwrap();
    let (_app, ours) = tokio::io::duplex(64);
    assert!(tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn naive() {
    let at = echo().await;
    let (server, client) = tls("h2");
    let port = free();
    let _server = sing_box(vec![json!({"type": "naive", "listen": LOCAL, "listen_port": port, "users": [{"username": "u", "password": "p"}], "tls": server})], vec![]).await;
    let config = json!({"type": "naive", "server": LOCAL, "server_port": port, "username": "u", "password": "p", "tls": client});
    for (what, sizes, more) in [("Naive", &[][..], json!({})), ("Naive, with UDP", &[4, 1200, 8000], json!({"udp_over_tcp": true})), ("Naive over QUIC", &[4, 1200], json!({"quic": true, "udp_over_tcp": {"enabled": true}}))] {
        let mut config = config.clone();
        config.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        carries(config.clone(), LOCAL, at, sizes, what).await;
        config["password"] = json!("q");
        let chain = open(&config, &json!({})).await.unwrap();
        let (_app, ours) = tokio::io::duplex(64);
        let refused = tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().unwrap_err();
        assert!(refused.to_string().contains("407"), "{refused}");
    }
}

/// VMess of a server that still has alterId, in every cipher.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn vmess_with_alter_id() {
    let at = echo().await;
    let (port, uuid) = (free(), "b831381d-6324-4d53-ad4f-8cda48b30811");
    let _server = sing_box(vec![json!({"type": "vmess", "listen": LOCAL, "listen_port": port, "users": [{"uuid": uuid, "alterId": 4}]})], vec![]).await;
    for (security, sealed) in [("auto", false), ("aes-128-gcm", true), ("chacha20-poly1305", false), ("none", false)] {
        let config = json!({"type": "vmess", "server": LOCAL, "server_port": port, "uuid": uuid, "alter_id": 64, "security": security, "authenticated_length": sealed});
        carries(config, LOCAL, at, &[4, 1200, 8000], &format!("VMess with alterId, {security}")).await;
    }
}

/// mKCP against Xray: bare, and hidden in each of its ways; in TLS too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn mkcp() {
    let at = echo().await;
    let (cert, key) = identity();
    let lines = |pem: &str| pem.lines().map(String::from).collect::<Vec<_>>();
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let legacy = |header: &str, value: &str| json!({"type": "mkcp-legacy", "settings": {"header": header, "value": value}});
    for (what, masks, tls) in [
        ("mKCP", vec![], false), ("mKCP, checked", vec![("", "")], false), ("mKCP with a seed", vec![("", "seed")], true),
        ("mKCP as WeChat", vec![("", ""), ("wechat", "")], false), ("mKCP as DTLS", vec![("", "s"), ("dtls", "")], false), ("mKCP as SRTP", vec![("", ""), ("srtp", "")], false),
        ("mKCP as uTP", vec![("", ""), ("utp", "")], false), ("mKCP as WireGuard", vec![("", ""), ("wireguard", "")], false), ("mKCP as DNS", vec![("", ""), ("dns", "a.test")], false),
    ] {
        let (ready, port) = (free(), free());
        let mut stream = json!({"network": "mkcp", "finalmask": {"udp": masks.iter().map(|(h, v)| legacy(h, v)).collect::<Vec<_>>()}});
        if tls {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"certificates": [{"certificate": lines(&cert), "key": lines(&key)}]});
        }
        let config = json!({"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
            {"listen": LOCAL, "port": ready, "protocol": "socks"},
            {"listen": LOCAL, "port": port, "protocol": "vmess", "settings": {"clients": [{"id": uuid}]}, "streamSettings": stream}]});
        let _server = Server::start(&(servers() + "/xray"), &["run", "-c"], config, ready).await;
        let masks: Vec<_> = masks.iter().map(|(h, v)| json!({"header": h, "value": v})).collect();
        let mut config = json!({"type": "vmess", "server": LOCAL, "server_port": port, "uuid": uuid, "security": "auto", "transport": {"type": "kcp", "masks": masks, "uplink_capacity": 50}});
        if tls {
            config["tls"] = json!({"enabled": true, "server_name": "front.test", "insecure": true});
        }
        carries(config, LOCAL, at, &[4, 1200, 8000], what).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn shadowsocks() {
    let at = echo().await;
    let (short, long) = ("8JCsPssfgS8tiRwiMlhARg==", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    for (method, password) in [
        ("none", ""), ("aes-128-gcm", "p"), ("aes-192-gcm", "p"), ("aes-256-gcm", "p"), ("chacha20-ietf-poly1305", "p"), ("xchacha20-ietf-poly1305", "p"),
        ("2022-blake3-aes-128-gcm", short), ("2022-blake3-aes-256-gcm", long), ("2022-blake3-chacha20-poly1305", long),
    ] {
        let port = free();
        let _server = sing_box(vec![json!({"type": "shadowsocks", "listen": LOCAL, "listen_port": port, "method": method, "password": password})], vec![]).await;
        let config = json!({"type": "shadowsocks", "server": LOCAL, "server_port": port, "method": method, "password": password});
        carries(config.clone(), LOCAL, at, &[4, 1200, 8000], method).await;
        let mut config = config;
        config["udp_over_tcp"] = json!(true);
        carries(config, LOCAL, at, &[4, 1200, 8000], &format!("{method}, UDP over TCP")).await;
    }
    // a key for each user, after the server's
    let port = free();
    let _server = sing_box(vec![json!({"type": "shadowsocks", "listen": LOCAL, "listen_port": port, "method": "2022-blake3-aes-128-gcm", "password": short, "users": [{"name": "a", "password": "AAECAwQFBgcICQoLDA0ODw=="}]})], vec![]).await;
    let config = json!({"type": "shadowsocks", "server": LOCAL, "server_port": port, "method": "2022-blake3-aes-128-gcm", "password": format!("{short}:AAECAwQFBgcICQoLDA0ODw==")});
    carries(config, LOCAL, at, &[4, 1200], "a chain of keys").await;
}

/// simple-obfs against the fork's inbound; shadow-tls, as a plugin and as a hop of its own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn shadowsocks_plugins() {
    let at = echo().await;
    for mode in ["http", "tls"] {
        let port = free();
        let _server = sing_box(vec![json!({"type": "shadowsocks", "listen": LOCAL, "listen_port": port, "method": "aes-128-gcm", "password": "p", "obfs_mode": mode, "obfs_host": "h.test"})], vec![]).await;
        let config = json!({"type": "shadowsocks", "server": LOCAL, "server_port": port, "method": "aes-128-gcm", "password": "p", "plugin": "obfs-local", "plugin_opts": format!("obfs={mode};obfs-host=h.test")});
        carries(config, LOCAL, at, &[], &format!("simple-obfs, {mode}")).await;
    }
    // the site whose handshake it is: a web server of ours
    let (server, client) = tls("h2");
    let site = free();
    for version in [1, 2, 3] {
        let (port, inner) = (free(), free());
        let site_in = json!({"type": "naive", "tag": "site", "listen": LOCAL, "listen_port": site, "users": [{"username": "u", "password": "p"}], "tls": server});
        let mut shadow = json!({"type": "shadowtls", "tag": "st", "listen": LOCAL, "listen_port": port, "detour": "ss", "version": version, "handshake": {"server": LOCAL, "server_port": site}});
        match version {
            2 => shadow["password"] = json!("secret"),
            3 => shadow["users"] = json!([{"name": "a", "password": "secret"}]),
            _ => {}
        }
        let ss = json!({"type": "shadowsocks", "tag": "ss", "listen": LOCAL, "listen_port": inner, "method": "aes-128-gcm", "password": "p"});
        let _server = sing_box(vec![site_in, shadow, ss], vec![]).await;
        let config = json!([
            {"type": "shadowsocks", "tag": "ss", "server": LOCAL, "server_port": 1, "method": "aes-128-gcm", "password": "p", "detour": "st"},
            {"type": "shadowtls", "tag": "st", "server": LOCAL, "server_port": port, "version": version, "password": "secret", "tls": client}]);
        carries(config, LOCAL, at, &[], &format!("ShadowTLS {version}, as a hop")).await;
        let config = json!({"type": "shadowsocks", "server": LOCAL, "server_port": port, "method": "aes-128-gcm", "password": "p", "plugin": "shadow-tls", "plugin_opts": format!("host=front.test;password=secret;version={version};skip-cert-verify")});
        carries(config.clone(), LOCAL, at, &[], &format!("ShadowTLS {version}, as a plugin")).await;
        if version == 3 {
            let mut wrong = config;
            wrong["plugin_opts"] = json!("host=front.test;password=other;version=3;skip-cert-verify");
            let chain = open(&wrong, &json!({})).await.unwrap();
            let (_app, ours) = tokio::io::duplex(64);
            let refused = tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().unwrap_err();
            assert!(refused.to_string().contains("password"), "{refused}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn anytls() {
    let at = echo().await;
    let (server, client) = tls("h2");
    for (what, scheme) in [("AnyTLS", json!([])), ("AnyTLS, a scheme of the server's", json!(["stop=3", "0=100-200", "1=20-30,c,2000-3000", "2=70000-80000"]))] {
        let port = free();
        let _server = sing_box(vec![json!({"type": "anytls", "listen": LOCAL, "listen_port": port, "users": [{"password": "p"}], "padding_scheme": scheme, "tls": server})], vec![]).await;
        let config = json!({"type": "anytls", "server": LOCAL, "server_port": port, "password": "p", "tls": client});
        carries(config.clone(), LOCAL, at, &[4, 1200, 8000], what).await;
        // one after another, on the sessions kept
        let chain = open(&config, &json!({})).await.unwrap();
        for i in 0..40 {
            let (mut app, ours) = tokio::io::duplex(1 << 16);
            let exit = chain.exit.clone();
            let relayed = tokio::spawn(async move { exit.tcp(ours, at.0).await });
            let (sent, mut back) = (vec![i; 40_000], vec![0; 40_000]);
            app.write_all(&sent).await.unwrap();
            tokio::time::timeout(TEN, app.read_exact(&mut back)).await.expect("stuck").unwrap();
            assert!(sent == back);
            // gone at once, as a relay whose app went waits for the answer's end
            relayed.abort();
        }
        let mut wrong = config;
        wrong["password"] = json!("q");
        let chain = open(&wrong, &json!({})).await.unwrap();
        let (_app, ours) = tokio::io::duplex(64);
        assert!(tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().is_err());
    }
}

/// sing-box's inbound with every cipher and key, and Go's server that changes its keys every 64 KB.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn ssh() {
    let at = echo().await;
    let dir = std::env::temp_dir().join(format!("jiyu-ssh-against-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = |name: &str, kind: &str| {
        let file = dir.join(name);
        let made = std::process::Command::new("ssh-keygen").args(["-q", "-N", "", "-t", kind, "-f"]).arg(&file).status().expect("ssh-keygen");
        assert!(made.success());
        (std::fs::read_to_string(&file).unwrap(), std::fs::read_to_string(file.with_extension("pub")).unwrap())
    };
    let (host_ed, host_rsa, host_ec) = (key("h1", "ed25519"), key("h2", "rsa"), key("h3", "ecdsa"));
    let users = [key("u1", "ed25519"), key("u2", "rsa"), key("u3", "ecdsa")];
    std::fs::remove_dir_all(&dir).unwrap();
    let port = free();
    let accounts: Vec<Value> = [json!({"user": "u", "password": "p"})].into_iter().chain(users.iter().enumerate().map(|(i, k)| json!({"user": format!("k{i}"), "public_key": k.1.trim()}))).collect();
    let _server = sing_box(vec![json!({"type": "ssh", "listen": LOCAL, "listen_port": port, "users": accounts, "host_key": [host_ed.0, host_rsa.0, host_ec.0]})], vec![]).await;
    let config = json!({"type": "ssh", "server": LOCAL, "server_port": port, "user": "u", "password": "p"});
    let with = |more: Value| {
        let mut config = config.clone();
        config.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        config
    };
    carries(with(json!({"udp_over_tcp": true})), LOCAL, at, &[4, 1200, 8000], "SSH").await;
    for (i, user) in users.iter().enumerate() {
        carries(with(json!({"user": format!("k{i}"), "password": "", "private_key": user.0.lines().collect::<Vec<_>>()})), LOCAL, at, &[], &format!("SSH, key {i}")).await;
    }
    for host in [&host_ed, &host_rsa, &host_ec] {
        carries(with(json!({"host_key": host.1})), LOCAL, at, &[], &format!("SSH, {}", host.1.split(' ').next().unwrap())).await;
    }
    for cipher in ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"] {
        for mac in ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"].into_iter().take(if cipher.ends_with("ctr") { 3 } else { 1 }) {
            carries(with(json!({"cipher": [cipher], "mac": [mac]})), LOCAL, at, &[], &format!("SSH, {cipher} {mac}")).await;
        }
    }
    for kex in ["curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"] {
        carries(with(json!({"kex_algorithm": kex})), LOCAL, at, &[], &format!("SSH, {kex}")).await;
    }
    for (wrong, why) in [(json!({"password": "q"}), "refuses"), (json!({"host_key": users[0].1}), "host_key"), (json!({"host_key": users[1].1}), "host_key")] {
        let chain = open(&with(wrong), &json!({})).await.unwrap();
        let (_app, ours) = tokio::io::duplex(64);
        let refused = tokio::time::timeout(TEN, chain.exit.tcp(ours, at.0)).await.unwrap().unwrap_err();
        assert!(refused.to_string().contains(why), "{refused}");
    }
    let port = free();
    let mut child = std::process::Command::new(servers() + "/ssh").args([format!("{LOCAL}:{port}"), "65536".into()]).spawn().expect("target/servers/ssh");
    while tokio::net::TcpStream::connect((LOCAL, port)).await.is_err() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let config = json!({"type": "ssh", "server": LOCAL, "server_port": port, "user": "u", "password": "p"});
    carries(config.clone(), LOCAL, at, &[], "SSH, new keys every 64 KB").await;
    // one that nothing listens on: refused, and the connection stays for the next
    let chain = open(&config, &json!({})).await.unwrap();
    let (_app, ours) = tokio::io::duplex(64);
    let refused = tokio::time::timeout(TEN, chain.exit.tcp(ours, SocketAddr::new(at.0.ip(), 1))).await.unwrap().unwrap_err();
    assert!(refused.to_string().contains("cannot reach"), "{refused}");
    streams(&chain.exit, at.0, "SSH, after one refused").await;
    let _ = child.kill();
    let _ = child.wait();
}

/// A way to `port` that counts the connections it takes.
async fn counted(port: u16) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let (door, count) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let (at, seen) = (door.local_addr().unwrap().port(), count.clone());
    tokio::spawn(async move {
        while let Ok((mut near, _)) = door.accept().await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut far) = tokio::net::TcpStream::connect((LOCAL, port)).await else { return };
                let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
            });
        }
    });
    (at, count)
}

/// Many of the apps' connections at once, a word each way on every one; those still open are given back.
async fn many(exit: &Hop, to: SocketAddr, count: usize, what: &str) -> Vec<tokio::io::DuplexStream> {
    let one = |i: usize| async move {
        let (mut app, ours) = tokio::io::duplex(1 << 16);
        let exit = exit.clone();
        tokio::spawn(async move { exit.tcp(ours, to).await });
        let word = format!("hello {i:4}");
        app.write_all(word.as_bytes()).await.unwrap();
        let mut back = vec![0; word.len()];
        tokio::time::timeout(TEN, app.read_exact(&mut back)).await.unwrap_or_else(|_| panic!("{what}: connection {i} stuck")).unwrap_or_else(|e| panic!("{what}: connection {i}: {e}"));
        assert_eq!(back, word.as_bytes(), "{what}");
        app
    };
    futures_util::future::join_all((0..count).map(one)).await
}

/// An app that reads nothing for a while: others are carried beside it, and it has every byte once it reads.
async fn beside_a_slow_app(exit: &Hop, to: SocketAddr, what: &str) {
    let all: Vec<u8> = (0..12_000_000u32).map(|i| (i * 13 >> 5) as u8).collect();
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (at, data) = (site.local_addr().unwrap(), all.clone());
    tokio::spawn(async move {
        let (mut io, _) = site.accept().await.unwrap();
        io.write_all(&data).await.unwrap();
        io.shutdown().await.unwrap();
        let _ = io.read(&mut [0]).await;
    });
    let (mut slow, ours) = tokio::io::duplex(1 << 12);
    let carried = exit.clone();
    tokio::spawn(async move { carried.tcp(ours, at).await });
    slow.write_all(b"x").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let began = std::time::Instant::now();
    many(exit, to, 12, what).await;
    assert!(began.elapsed() < Duration::from_secs(2), "{what}: {:?} beside a slow app", began.elapsed());
    let mut came = vec![];
    tokio::time::timeout(TEN * 2, slow.read_to_end(&mut came)).await.unwrap_or_else(|_| panic!("{what}: the slow app's stopped")).unwrap();
    assert!(came == all, "{what}: the slow app has {} of {} bytes", came.len(), all.len());
}

const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// The protocols that have a Mux, each at a port of its own from `port` on.
fn muxed(port: u16) -> [(&'static str, Value); 4] {
    let tls = json!({"enabled": true, "server_name": "front.test", "insecure": true});
    [
        ("VMess", json!({"type": "vmess", "tag": "m", "server": LOCAL, "server_port": port, "uuid": ID})),
        ("Trojan", json!({"type": "trojan", "tag": "m", "server": LOCAL, "server_port": port + 1, "password": "p", "tls": tls})),
        ("Shadowsocks", json!({"type": "shadowsocks", "tag": "m", "server": LOCAL, "server_port": port + 2, "method": "aes-128-gcm", "password": "p"})),
        ("VLESS", json!({"type": "vless", "tag": "m", "server": LOCAL, "server_port": port + 3, "uuid": ID})),
    ]
}

fn free_from(base: u16) -> u16 {
    (base..base + 40).find(|p| (0..5).all(|i| std::net::TcpListener::bind((LOCAL, p + i)).is_ok())).expect("free ports")
}

/// sing-box's multiplex, under the protocols the kept build has a server of; the Mux is the same under the others.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn mux_of_sing_box() {
    use std::sync::atomic::Ordering::SeqCst;
    let at = echo().await;
    let (cert, key) = identity();
    let only = std::env::var("ONLY").unwrap_or_default();
    let port = free_from(21100);
    let [vmess, trojan, shadowsocks, _] = muxed(port);
    let mut in_tls = vmess.clone();
    (in_tls.0, in_tls.1["server_port"], in_tls.1["tls"]) = ("VMess in TLS", trojan.1["server_port"].clone(), trojan.1["tls"].clone());
    let kinds = [vmess, in_tls, shadowsocks];
    let inbounds = kinds.iter().map(|(_, o)| {
        let kind = o["type"].as_str().unwrap();
        let mut i = json!({"type": kind, "tag": kind, "listen": LOCAL, "listen_port": o["server_port"], "multiplex": {"enabled": true, "brutal": {"enabled": true, "up_mbps": 1000, "down_mbps": 1000}}});
        match kind {
            "shadowsocks" => (i["method"], i["password"]) = (o["method"].clone(), o["password"].clone()),
            _ => i["users"] = json!([{"uuid": ID}]),
        }
        if o["tls"].is_object() {
            (i["tag"], i["tls"]) = ("tls".into(), json!({"enabled": true, "certificate": cert, "key": key}));
        }
        i
    }).collect();
    let _server = sing_box(inbounds, vec![]).await;
    for (name, config) in kinds {
        for (kind, more) in [("h2mux", json!({})), ("smux", json!({})), ("yamux", json!({})), ("h2mux", json!({"padding": true})), ("smux", json!({"padding": true})), ("yamux", json!({"padding": true})), ("smux", json!({"brutal": {"enabled": true, "up_mbps": 500, "down_mbps": 500}}))] {
            let what = format!("{name}, {kind} {more}");
            if !what.contains(&only) {
                continue;
            }
            let (door, count) = counted(config["server_port"].as_u64().unwrap() as u16).await;
            let mut config = config.clone();
            config["server_port"] = door.into();
            config["multiplex"] = json!({"enabled": true, "protocol": kind, "max_connections": 2, "min_streams": 4});
            config["multiplex"].as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            carries(config.clone(), LOCAL, at, &[1, 100, 1400, 9000, 15000], &what).await;
            let chain = open(&config, &json!({})).await.unwrap();
            count.store(0, SeqCst);
            let held = many(&chain.exit, at.0, 60, &what).await;
            assert!(count.load(SeqCst) <= 2, "{what}: {} connections for {} streams", count.load(SeqCst), held.len());
            drop(held);
            beside_a_slow_app(&chain.exit, at.0, &what).await;
        }
    }
}

/// Xray's Mux, which every server of its own takes; with Vision it is for UDP alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn mux_of_xray() {
    use std::sync::atomic::Ordering::SeqCst;
    let at = echo().await;
    let (cert, key) = identity();
    let only = std::env::var("ONLY").unwrap_or_default();
    let port = free_from(21200);
    let stream = |tls: bool| if tls { json!({"network": "raw", "security": "tls", "tlsSettings": {"certificates": [{"certificate": cert.lines().collect::<Vec<_>>(), "key": key.lines().collect::<Vec<_>>()}]}}) } else { json!({"network": "raw"}) };
    let inbound = |i: u16, protocol: &str, settings: Value, tls: bool| json!({"listen": LOCAL, "port": port + i, "protocol": protocol, "settings": settings, "streamSettings": stream(tls)});
    let config = json!({"log": {"loglevel": "info"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
        inbound(0, "vmess", json!({"clients": [{"id": ID}]}), false),
        inbound(1, "trojan", json!({"clients": [{"password": "p"}]}), true),
        inbound(2, "shadowsocks", json!({"method": "aes-128-gcm", "password": "p", "network": "tcp,udp"}), false),
        inbound(3, "vless", json!({"clients": [{"id": ID}], "decryption": "none"}), false),
        inbound(4, "vless", json!({"clients": [{"id": ID, "flow": "xtls-rprx-vision"}], "decryption": "none"}), true)]});
    let program = servers() + "/xray";
    let xray = || Server::start(&program, &["run", "-c"], config.clone(), port);
    let mut server = xray().await;
    let mut vision = ("VLESS with Vision", muxed(port)[3].1.clone());
    (vision.1["server_port"], vision.1["flow"], vision.1["tls"]) = ((port + 4).into(), "xtls-rprx-vision".into(), muxed(port)[1].1["tls"].clone());
    for (name, config) in muxed(port).into_iter().chain([vision]) {
        for more in [json!({"concurrency": 8}), json!({"concurrency": 4, "xudp_concurrency": 16}), json!({"concurrency": -1, "xudp_concurrency": 8}), json!({"concurrency": 8, "xudp_concurrency": -1})] {
            let what = format!("{name}, Xray Mux {more}");
            if !what.contains(&only) {
                continue;
            }
            let (door, count) = counted(config["server_port"].as_u64().unwrap() as u16).await;
            let mut config = config.clone();
            // Shadowsocks' own UDP is no connection
            if name != "Shadowsocks" || more["xudp_concurrency"] != -1 {
                config["server_port"] = door.into();
            }
            config["multiplex"] = json!({"enabled": true, "protocol": "mux.cool"});
            config["multiplex"].as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            carries(config.clone(), LOCAL, at, &[1, 100, 1400, 7000], &what).await;
            let each = more["concurrency"].as_i64().unwrap();
            if each > 0 && !name.contains("Vision") && config["server_port"] == door {
                let chain = open(&config, &json!({})).await.unwrap();
                count.store(0, SeqCst);
                let held = many(&chain.exit, at.0, 40, &what).await;
                assert_eq!(count.load(SeqCst), 40usize.div_ceil(each as usize), "{what}: connections for {} streams", held.len());
                drop(held);
                beside_a_slow_app(&chain.exit, at.0, &what).await;
                // the server is gone, and back: what comes next has a connection of its own
                if name == "VLESS" && each == 8 {
                    drop(server);
                    server = xray().await;
                    many(&chain.exit, at.0, 3, "after the server's restart").await;
                }
            }
        }
    }
    // QUIC is refused unless the config says otherwise
    let mut quic = muxed(port)[3].1.clone();
    quic["multiplex"] = json!({"enabled": true, "protocol": "mux.cool"});
    let chain = open(&quic, &json!({})).await.unwrap();
    let (flow, send, _receive) = UdpFlow::pair("10.0.0.9:4000".parse().unwrap(), SocketAddr::from(([127, 0, 0, 1], 443)));
    send.send(vec![1]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), chain.exit.udp(flow)).await.expect("QUIC left to TCP at once").unwrap();
}

/// Behind an Xray that goes by the names it reads, as Argo's servers do: Psiphon under a name that is no site's, WireGuard, and an app's
/// own connection. And one that closes a port says so soon.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn behind_a_proxy_that_reads_names() {
    let at = echo_on("0.0.0.0:0").await;
    let (port, wg) = (free(), free());
    let freedom = json!({"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}});
    let config = json!({"log": {"loglevel": "info"}, "outbounds": [freedom, {"protocol": "blackhole", "tag": "shut"}],
        "routing": {"rules": [{"type": "field", "port": "2001", "outboundTag": "shut"}]},
        "inbounds": [{"listen": LOCAL, "port": port, "protocol": "vless", "settings": {"clients": [{"id": ID}], "decryption": "none"},
            "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]}}]});
    let _xray = Server::start(&(servers() + "/xray"), &["run", "-c"], config, port).await;
    let vless = json!({"type": "vless", "tag": "p", "server": LOCAL, "server_port": port, "uuid": ID});
    let _server = sing_box(vec![], vec![json!({"type": "wireguard", "tag": "w", "address": ["10.5.0.1/24"], "listen_port": wg, "private_key": A.0,
        "peers": [{"public_key": B.1, "allowed_ips": ["10.5.0.2/32"]}]})]).await;
    let mut inner = wireguard(wg, A.1, B.0, "10.5.0.2/32", Value::Null);
    inner["detour"] = "p".into();
    carries(json!([inner, vless]), "10.5.0.1", at, &[4, 1200], "WireGuard through a proxy").await;

    let (_psiphond, dir) = psiphond("10.99.0.13", &["TLS-OSSH:2003", "SSH:2001"]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let folder = dir.join("client");
    std::fs::create_dir_all(folder.join("psiphon")).unwrap();
    std::fs::write(folder.join("psiphon/servers"), entry(&dir)).unwrap();
    let through = async |protocol: &str| {
        let settings = json!({"chain-status": "extra_security", "extra-security": {"mode": "psiphon"}, "unblocker": {"psiphon": {"protocol": protocol, "server": "10.99.0.13"}}});
        let plan = Plan::new(&settings, &json!({"outbounds": [vless]}).to_string()).unwrap();
        Chain::open(&plan, crate::dns::Ways::plain(), &folder, crate::chain::quiet()).await
    };
    let chain = through("TLS-OSSH").await.unwrap();
    streams(&chain.exit, SocketAddr::new([10, 99, 0, 1].into(), at.0.port()), "Psiphon in TLS through a proxy").await;
    let why = tokio::time::timeout(TEN * 2, through("SSH")).await.expect("said soon").err().unwrap();
    assert!(why.contains("the hop before it closes port 2001"), "{why}");

    let chain = open(&vless, &json!({})).await.unwrap();
    let hello = [&[22u8, 3, 1, 1, 0][..], &[1, 0, 0, 252, 3, 3], &[7; 32], &[0, 0, 2, 0x13, 1, 1, 0, 0, 209, 0, 0, 0, 14, 0, 12, 0, 0, 9], b"no.a.test", &[0, 21, 0, 187], &[0; 187]].concat();
    for alone in [true, false] {
        crate::dns::set(&json!({"remote-dns-only": alone}));
        let (mut app, ours) = tokio::io::duplex(1 << 16);
        let (exit, to) = (chain.exit.clone(), SocketAddr::new([127, 0, 0, 1].into(), at.0.port()));
        tokio::spawn(async move { exit.tcp(ours, to).await });
        app.write_all(&hello).await.unwrap();
        let mut back = vec![0; hello.len() + 5];
        let came = tokio::time::timeout(Duration::from_secs(3), app.read_exact(&mut back)).await;
        assert_eq!(matches!(came, Ok(Ok(_))), alone, "the echo has it in two records, or the server looked for its name");
        assert!(!alone || back[..5] == [22, 3, 1, 0, 100] && back[105..110] == [22, 3, 1, 0, 156]);
    }
    crate::dns::set(&json!({}));
}

/// v2ray-plugin's server is V2Ray itself: WebSocket, in TLS or not, to a door that leads to Shadowsocks; Mux's connections
/// ask for its own name.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn v2ray_plugin() {
    let at = echo().await;
    let inner = free();
    let _shadowsocks = sing_box(vec![json!({"type": "shadowsocks", "listen": LOCAL, "listen_port": inner, "method": "aes-128-gcm", "password": "p"})], vec![]).await;
    let (cert, key) = identity();
    for (what, tls, mux) in [("v2ray-plugin", false, false), ("v2ray-plugin, TLS", true, false), ("v2ray-plugin, mux", false, true), ("v2ray-plugin, TLS and mux", true, true)] {
        let port = free();
        let mut stream = json!({"network": "ws", "wsSettings": {"path": "/p"}});
        if tls {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"certificates": [{"certificate": cert.lines().collect::<Vec<_>>(), "key": key.lines().collect::<Vec<_>>()}]});
        }
        let door = if mux { "v1.mux.cool" } else { LOCAL };
        let config = json!({"log": {"loglevel": "warning"},
            "inbounds": [{"listen": LOCAL, "port": port, "protocol": "dokodemo-door", "settings": {"address": door, "port": inner, "network": "tcp"}, "streamSettings": stream}],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": format!("{LOCAL}:{inner}"), "finalRules": [{"action": "allow"}]}}]});
        let _server = Server::start(&(servers() + "/xray"), &["run", "-c"], config, port).await;
        let options = format!("path=/p;host=front.test;mux={}{}", u8::from(mux), if tls { ";tls;skip-cert-verify=true" } else { "" });
        let config = json!({"type": "shadowsocks", "server": LOCAL, "server_port": port, "method": "aes-128-gcm", "password": "p", "plugin": "v2ray-plugin", "plugin_opts": options});
        carries(config, LOCAL, at, &[], what).await;
    }
}

/// SlipNet's links of what is no DNS tunnel, pasted as a config: each connects to the server it names, the ways to an SSH
/// server that a filter does not see as one too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn slipnet_links() {
    use base64::engine::{Engine, general_purpose::STANDARD};
    let at = echo().await;
    let (cert, key) = identity();
    let lines = |t: &str| t.lines().map(String::from).collect::<Vec<_>>();
    let over_ws = json!({"network": "ws", "wsSettings": {"path": "/s", "host": "front.test"}, "security": "tls", "tlsSettings": {"certificates": [{"certificate": lines(&cert), "key": lines(&key)}]}});
    let ports: Vec<u16> = (0..7).map(|_| free()).collect();
    let [ssh, ssh_wss, ssh_tls, proxy, socks, vless, says] = ports[..] else { unreachable!() };
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let config = json!({"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
        {"listen": LOCAL, "port": ssh_wss, "protocol": "dokodemo-door", "settings": {"address": LOCAL, "port": ssh, "network": "tcp"}, "streamSettings": over_ws},
        {"listen": LOCAL, "port": proxy, "protocol": "http", "settings": {}},
        {"listen": LOCAL, "port": socks, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}]}},
        {"listen": LOCAL, "port": vless, "protocol": "vless", "settings": {"clients": [{"id": uuid}], "decryption": "none"}, "streamSettings": over_ws},
    ]});
    let _xray = Server::start(&(servers() + "/xray"), &["run", "-c"], config, vless).await;
    let _ssh = tokio::process::Command::new(servers() + "/ssh").args([format!("{LOCAL}:{ssh}"), "1073741824".into()]).kill_on_drop(true).spawn().expect("target/servers/ssh");
    while tokio::net::TcpStream::connect((LOCAL, ssh)).await.is_err() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // passes on what comes after an HTTP request, which it answers
    let front = TcpListener::bind((LOCAL, says)).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = front.accept().await {
            tokio::spawn(async move {
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    asked.push(s.read_u8().await.unwrap());
                }
                assert_eq!(String::from_utf8(asked).unwrap(), format!("GET / HTTP/1.1\r\nHost: {LOCAL}:{says}\r\n\r\n"));
                s.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").await.unwrap();
                let mut to = tokio::net::TcpStream::connect((LOCAL, ssh)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut to).await;
            });
        }
    });
    // Xray's own door with TLS sends what the server says first without it
    let door = TcpListener::bind((LOCAL, ssh_tls)).await.unwrap();
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).unwrap();
    acceptor.set_certificate(&btls::x509::X509::from_pem(cert.as_bytes()).unwrap()).unwrap();
    acceptor.set_private_key(&btls::pkey::PKey::private_key_from_pem(key.as_bytes()).unwrap()).unwrap();
    let acceptor = acceptor.build();
    tokio::spawn(async move {
        while let Ok((s, _)) = door.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut s = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), s).unwrap();
                std::pin::Pin::new(&mut s).accept().await.unwrap();
                let mut to = tokio::net::TcpStream::connect((LOCAL, ssh)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut to).await;
            });
        }
    });
    // the fields of a link that are not at SlipNet's default, by their places in version 28
    let link = |kind: &str, set: &[(usize, String)]| {
        let mut fields = vec![String::new(); 79];
        (fields[0], fields[1], fields[2], fields[3]) = ("28".into(), kind.into(), "x".into(), LOCAL.into());
        for (i, v) in [(12, "u"), (15, "u"), (16, "p"), (19, "127.0.0.1"), (23, "password")] {
            fields[i] = v.into();
        }
        set.iter().for_each(|(i, v)| fields[*i] = v.clone());
        format!("slipnet://{}", STANDARD.encode(fields.join("|")))
    };
    let (n, t) = (|i: usize, v: u16| (i, v.to_string()), |i: usize, v: &str| (i, v.to_string()));
    let payload = STANDARD.encode("GET / HTTP/1.1[crlf]Host: [host]:[port][crlf][crlf]");
    for (what, kind, set) in [
        ("SSH", "ssh", vec![n(17, ssh)]),
        ("SSH over WebSocket and TLS", "ssh", vec![n(17, ssh_wss), t(51, "front.test"), t(55, "1"), t(56, "/s"), t(57, "1"), t(58, "front.test")]),
        ("SSH over TLS", "ssh", vec![n(17, ssh_tls), t(50, "1"), t(51, "front.test")]),
        ("SSH through an HTTP proxy", "ssh", vec![n(17, ssh), t(52, LOCAL), n(53, proxy), t(54, "front.test")]),
        ("SSH with TLS through an HTTP proxy", "ssh", vec![n(17, ssh_tls), t(50, "1"), t(51, "front.test"), t(52, LOCAL), n(53, proxy)]),
        ("SSH after a payload", "ssh", vec![n(17, says), t(59, &payload)]),
        ("SOCKS5", "socks5", vec![n(40, socks), t(13, "p")]),
        ("VLESS", "vless", vec![t(3, "front.test"), t(62, uuid), t(63, "tls"), t(64, "ws"), t(65, "/s"), t(66, LOCAL), n(67, vless), t(78, "front.test")]),
    ] {
        let link = link(kind, &set);
        let read = crate::import::parse(&link).unwrap_or_else(|e| panic!("{what}: {e}"));
        carries(read["outbounds"].clone(), LOCAL, at, &[], what).await;
    }
}

/// A share link's form of a text.
fn escaped(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// What a user pastes, read as an import reads it, connects: links as panels write them, Clash's YAML and configs' files, the
/// V2Ray protocols against Xray, the others against sing-box, amneziawg-go and Go's SSH.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn pasted() {
    use base64::engine::{Engine, general_purpose::STANDARD};
    let at = echo_on("0.0.0.0:0").await;
    let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let made = std::process::Command::new(servers() + "/xray").arg("x25519").output().expect("target/servers/xray");
    let made = String::from_utf8([made.stdout, made.stderr].concat()).unwrap();
    let reality: Vec<&str> = made.lines().filter_map(|l| l.split_once(": ")).map(|(_, v)| v.trim()).filter(|v| v.len() > 20).collect();
    let (cert, key) = identity();
    let lines = |pem: &str| pem.lines().map(String::from).collect::<Vec<_>>();
    let cert_of = json!({"certificates": [{"certificate": lines(&cert), "key": lines(&key)}]});
    let ports: Vec<u16> = (0..24).map(|_| free()).collect();
    let (short, long) = ("8JCsPssfgS8tiRwiMlhARg==", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    let stream = |network: &str, tls: bool, more: Value| {
        let mut s = json!({"network": network, "security": if tls { "tls" } else { "none" }});
        if tls {
            s["tlsSettings"] = cert_of.clone();
            s["tlsSettings"]["alpn"] = if matches!(network, "ws" | "httpupgrade") { json!(["http/1.1"]) } else { json!(["h2", "http/1.1"]) };
        }
        s.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        s
    };
    let inbound = |i: usize, protocol: &str, settings: Value, stream: Value| json!({"listen": LOCAL, "port": ports[i], "protocol": protocol, "settings": settings, "streamSettings": stream});
    let vless = || json!({"clients": [{"id": id}], "decryption": "none"});
    let vmess = || json!({"clients": [{"id": id}]});
    let trojan = || json!({"clients": [{"password": "pass w/rd"}]});
    let http = json!({"rawSettings": {"header": {"type": "http", "request": {"path": ["/h"]}}}});
    let mask = |header: &str, value: &str| json!({"type": "mkcp-legacy", "settings": {"header": header, "value": value}});
    let config = json!({"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}], "inbounds": [
        inbound(0, "vless", vless(), stream("raw", false, json!({}))),
        inbound(1, "vless", vless(), stream("ws", false, json!({"wsSettings": {"path": "/w"}}))),
        inbound(2, "vless", vless(), stream("ws", true, json!({"wsSettings": {"path": "/w"}}))),
        inbound(3, "vless", vless(), stream("grpc", true, json!({"grpcSettings": {"serviceName": "svc"}}))),
        inbound(4, "vless", vless(), stream("httpupgrade", true, json!({"httpupgradeSettings": {"path": "/u"}}))),
        inbound(5, "vless", vless(), stream("xhttp", true, json!({"xhttpSettings": {"path": "/x", "mode": "auto"}}))),
        inbound(6, "vless", json!({"clients": [{"id": id, "flow": "xtls-rprx-vision"}], "decryption": "none"}), json!({"network": "raw", "security": "reality",
            "realitySettings": {"target": format!("{LOCAL}:{}", ports[12]), "serverNames": ["front.test"], "privateKey": reality[0], "shortIds": ["0123ab"]}})),
        inbound(7, "vless", vless(), stream("raw", false, http.clone())),
        inbound(8, "vless", vless(), json!({"network": "mkcp", "finalmask": {"udp": [mask("", "seed"), mask("wechat", "")]}})),
        inbound(9, "vmess", vmess(), stream("raw", false, json!({}))),
        inbound(10, "vmess", vmess(), stream("ws", true, json!({"wsSettings": {"path": "/w"}}))),
        inbound(11, "vmess", vmess(), stream("raw", false, http)),
        inbound(12, "trojan", trojan(), stream("raw", true, json!({}))),
        inbound(13, "trojan", trojan(), stream("ws", true, json!({"wsSettings": {"path": "/w"}}))),
        inbound(14, "shadowsocks", json!({"method": "aes-256-gcm", "password": "p:w", "network": "tcp,udp"}), json!({})),
        inbound(15, "shadowsocks", json!({"method": "2022-blake3-aes-256-gcm", "password": long, "network": "tcp,udp"}), json!({})),
        inbound(16, "socks", json!({"auth": "password", "accounts": [{"user": "me", "pass": "a pass"}], "udp": true, "ip": LOCAL}), json!({})),
        inbound(17, "http", json!({"accounts": [{"user": "me", "pass": "a pass"}]}), json!({})),
        inbound(18, "vmess", vmess(), stream("grpc", true, json!({"grpcSettings": {"serviceName": "svc"}}))),
        inbound(19, "vmess", vmess(), stream("xhttp", true, json!({"xhttpSettings": {"path": "/x", "mode": "auto"}}))),
    ]});
    let _xray = Server::start(&(servers() + "/xray"), &["run", "-c"], config, ports[0]).await;
    let (h3, _) = tls("h3");
    let (hysteria, _) = tls("hysteria");
    let (h2, _) = tls("h2");
    let more: Vec<u16> = (0..8).map(|_| free()).collect();
    let on = |i: usize, kind: &str, rest: Value| {
        let mut inbound = json!({"type": kind, "listen": LOCAL, "listen_port": more[i]});
        inbound.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        inbound
    };
    let _box = sing_box(vec![
        on(0, "hysteria2", json!({"users": [{"password": "pass"}], "obfs": {"type": "salamander", "password": "ob"}, "tls": h3})),
        on(1, "hysteria", json!({"up_mbps": 500, "down_mbps": 500, "obfs": "ob", "users": [{"auth_str": "secret"}], "tls": hysteria})),
        on(2, "tuic", json!({"users": [{"uuid": id, "password": "pass"}], "tls": h3})),
        on(3, "anytls", json!({"users": [{"password": "pass"}], "tls": h2})),
        on(4, "naive", json!({"users": [{"username": "u", "password": "p"}], "tls": h2})),
        on(5, "shadowsocks", json!({"method": "2022-blake3-aes-128-gcm", "password": short, "users": [{"name": "a", "password": "AAECAwQFBgcICQoLDA0ODw=="}]})),
    ], vec![]).await;
    let vmess_json = |i: usize, more: Value| {
        let mut v = json!({"v": "2", "ps": "a", "add": LOCAL, "port": ports[i].to_string(), "id": id, "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "", "tls": "", "sni": "", "alpn": ""});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        format!("vmess://{}", STANDARD.encode(v.to_string()))
    };
    let link = |i: usize, rest: &str| format!("vless://{id}@{LOCAL}:{}?encryption=none&{rest}#a%20name", ports[i]);
    let secure = "security=tls&sni=front.test&fp=chrome&allowInsecure=1";
    let (all, tcp) = (&[4usize, 1200][..], &[][..]);
    // one of them, many times
    let only = std::env::var("ONLY").unwrap_or_default();
    for (what, text, sizes) in [
        ("VLESS", link(0, "type=tcp&security=none&headerType=none"), all),
        ("VLESS, WebSocket", link(1, "type=ws&security=none&host=front.test&path=%2Fw"), all),
        ("VLESS, WebSocket, TLS, early data", link(2, &format!("type=ws&{secure}&host=front.test&path=%2Fw%3Fed%3D2560&alpn=http%2F1.1")), all),
        ("VLESS, gRPC", link(3, &format!("type=grpc&{secure}&serviceName=svc&mode=gun")), all),
        ("VLESS, HTTPUpgrade", link(4, &format!("type=httpupgrade&{secure}&host=front.test&path=%2Fu")), all),
        ("VLESS, XHTTP", link(5, &format!("type=xhttp&{secure}&host=front.test&path=%2Fx&mode=auto&alpn=h2")), all),
        ("VLESS, splithttp's name", link(5, &format!("type=splithttp&{secure}&host=front.test&path=%2Fx&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D")), all),
        ("VLESS, REALITY, Vision", link(6, &format!("type=tcp&security=reality&flow=xtls-rprx-vision&sni=front.test&fp=chrome&pbk={}&sid=0123ab&spx=%2F", reality[1])), all),
        ("VLESS, an HTTP header", link(7, "type=tcp&security=none&headerType=http&host=a.test%2Cb.test&path=%2Fh"), all),
        ("VLESS, mKCP", link(8, "type=kcp&security=none&headerType=wechat-video&seed=seed"), all),
        ("VMess", vmess_json(9, json!({})), all),
        ("VMess, WebSocket, TLS", vmess_json(10, json!({"net": "ws", "tls": "tls", "host": "front.test", "path": "/w", "sni": "front.test", "allowInsecure": "1"})), all),
        ("VMess, an HTTP header", vmess_json(11, json!({"type": "http", "host": "a.test", "path": "/h"})), all),
        ("VMess, gRPC", vmess_json(18, json!({"net": "grpc", "type": "gun", "path": "svc", "tls": "tls", "sni": "front.test", "allowInsecure": 1, "port": ports[18]})), all),
        ("VMess, XHTTP", vmess_json(19, json!({"net": "xhttp", "type": "stream-up", "path": "/x", "tls": "tls", "sni": "front.test", "alpn": "h2", "allowInsecure": "1"})), all),
        ("VMess, the standard's link", format!("vmess://{id}@{LOCAL}:{}?encryption=auto&type=ws&{secure}&host=front.test&path=%2Fw#v", ports[10]), all),
        ("Trojan", format!("trojan://{}@{LOCAL}:{}?{secure}&type=tcp#t", escaped("pass w/rd"), ports[12]), all),
        ("Trojan, WebSocket", format!("trojan://{}@{LOCAL}:{}?sni=front.test&allowInsecure=1&type=ws&host=front.test&path=%2Fw#t", escaped("pass w/rd"), ports[13]), all),
        ("Shadowsocks", format!("ss://{}@{LOCAL}:{}#s", STANDARD.encode("aes-256-gcm:p:w").trim_end_matches('='), ports[14]), all),
        ("Shadowsocks, all in base64", format!("ss://{}#s", STANDARD.encode(format!("aes-256-gcm:p:w@{LOCAL}:{}", ports[14]))), all),
        ("Shadowsocks 2022", format!("ss://2022-blake3-aes-256-gcm:{}@{LOCAL}:{}#s", escaped(long), ports[15]), all),
        ("Shadowsocks 2022, a user's key", format!("ss://{}@{LOCAL}:{}#s", STANDARD.encode(format!("2022-blake3-aes-128-gcm:{short}:AAECAwQFBgcICQoLDA0ODw==")), more[5]), all),
        ("SOCKS", format!("socks://{}@{LOCAL}:{}#s", STANDARD.encode("me:a pass"), ports[16]), all),
        ("SOCKS5", format!("socks5://me:a%20pass@{LOCAL}:{}", ports[16]), all),
        ("HTTP", format!("http://me:a%20pass@{LOCAL}:{}#h", ports[17]), tcp),
        ("Hysteria 2", format!("hy2://pass@{LOCAL}:{}/?sni=front.test&insecure=1&obfs=salamander&obfs-password=ob#h", more[0]), all),
        ("Hysteria", format!("hysteria://{LOCAL}:{}?protocol=udp&auth=secret&peer=front.test&insecure=1&upmbps=300&downmbps=300&alpn=hysteria&obfs=xplus&obfsParam=ob#h", more[1]), all),
        ("TUIC", format!("tuic://{id}:pass@{LOCAL}:{}?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=front.test&allow_insecure=1#t", more[2]), all),
        ("AnyTLS", format!("anytls://pass@{LOCAL}:{}/?sni=front.test&insecure=1#a", more[3]), all),
        ("Naive", format!("naive+https://u:p@{LOCAL}:{}?sni=front.test&insecure=1#n", more[4]), tcp),
        ("Clash's VLESS", format!("proxies:\n  - {{name: a, type: vless, server: {LOCAL}, port: {}, uuid: {id}, network: ws, tls: true, servername: front.test, skip-cert-verify: true, ws-opts: {{path: /w, headers: {{Host: front.test}}}}}}\n", ports[2]), all),
        ("Clash's Hysteria 2", format!("proxies:\n  - {{name: a, type: hysteria2, server: {LOCAL}, port: {}, password: pass, obfs: salamander, obfs-password: ob, sni: front.test, skip-cert-verify: true}}\n", more[0]), all),
        ("Xray's JSON", json!({"outbounds": [{"protocol": "trojan", "tag": "x", "settings": {"servers": [{"address": LOCAL, "port": ports[12], "password": "pass w/rd"}]}, "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": "front.test", "allowInsecure": true}}}]}).to_string(), all),
    ].into_iter().filter(|(what, ..)| only.is_empty() || *what == only) {
        for _ in 0..if only.is_empty() { 1 } else { 60 } {
            carries(read(&text, what), LOCAL, at, sizes, what).await;
        }
    }
    let port = free();
    let _ssh = Kill(std::process::Command::new(servers() + "/ssh").args([format!("{LOCAL}:{port}"), "1000000000".into()]).spawn().expect("target/servers/ssh"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    carries(read(&format!("ssh://u:p@{LOCAL}:{port}#s"), "SSH"), LOCAL, at, tcp, "SSH").await;
    // the files of WireGuard, and of AmneziaWG with all that its versions 1.5 and 2 hide it by
    for (what, server, client) in [
        ("WireGuard's file", "", ""),
        ("AmneziaWG's file", "jc=4\njmin=40\njmax=70\ns1=15\ns2=20\ns3=9\ns4=7\nh1=100-200\nh2=300-400\nh3=500-600\nh4=700-4294967295\n",
            "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 20\nS3 = 9\nS4 = 7\nH1 = 100-200\nH2 = 300-400\nH3 = 500-600\nH4 = 700-4294967295\nI1 = <b 0xc901><r 1200>\nI2 = <rc 7><t>\n"),
    ] {
        let port = free();
        let config = format!("private_key={}\nlisten_port={port}\n{server}public_key={}\nallowed_ip=10.0.0.2/32\n", hex(A.0), hex(B.1));
        let mut server = std::process::Command::new(servers() + "/awg").args(["awg0", "10.0.0.1/24"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().expect("target/servers/awg");
        std::io::Write::write_all(&mut server.stdin.take().unwrap(), config.as_bytes()).unwrap();
        let _server = Kill(server);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let file = format!("[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n{client}\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {LOCAL}:{port}\nPersistentKeepalive = 25\n", B.0, A.1);
        carries(read(&file, what), "10.0.0.1", at, &[4, 1200], what).await;
    }
}

/// The one entry of what was pasted.
fn read(text: &str, what: &str) -> Value {
    let read = crate::import::parse(text).unwrap_or_else(|e| panic!("{what}: {e}"));
    let mut all: Vec<Value> = ["outbounds", "endpoints"].iter().flat_map(|l| read[l].as_array().cloned().unwrap_or_default()).collect();
    assert_eq!(all.len(), 1, "{what}: {read}");
    all.remove(0)
}

/// Psiphon's own server at `ip` with these protocols, each with its port, and its folder.
async fn psiphond(ip: &str, protocols: &[&str]) -> (Kill, std::path::PathBuf) {
    let (dir, program) = (std::env::temp_dir().join(format!("jiyu-psiphond-{}", free())), servers() + "/psiphond");
    std::fs::create_dir_all(&dir).unwrap();
    // with the ticket it knows its clients by a passthrough, as the real ones do
    let ticket = protocols[0].contains("TICKET").then_some(("PASSTHROUGH", "1"));
    let made = std::process::Command::new(&program).arg("generate").arg(&dir).arg(ip).args(protocols).env("LOG_LEVEL", "error").envs(ticket).status();
    assert!(made.expect("target/servers/psiphond").success());
    let file = dir.join("psiphond.config");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    (config["AllowBogons"], config["RunPacketTunnel"], config["UDPInterceptUdpgwServerAddress"]) = (true.into(), false.into(), "127.0.0.1:7300".into());
    std::fs::write(&file, config.to_string()).unwrap();
    let null = std::process::Stdio::null;
    let server = Kill(std::process::Command::new(&program).arg("run").arg(&dir).stdout(null()).stderr(null()).spawn().unwrap());
    (server, dir)
}

/// The entry a client knows a server of Psiphon's by.
fn entry(server: &Path) -> String {
    std::fs::read_to_string(server.join("entry")).unwrap().trim().into()
}

/// A tunnel by this protocol to the one server there is; most of the range's addresses are no edge.
async fn psiphon_chain(protocol: &str, entry: &str, tactics: Option<Value>, edges: &str) -> Arc<Chain> {
    let dir = std::env::temp_dir().join(format!("jiyu-psiphon-{}", free()));
    std::fs::create_dir_all(dir.join("psiphon")).unwrap();
    std::fs::write(dir.join("psiphon/servers"), entry).unwrap();
    if let Some(parameters) = tactics {
        std::fs::write(dir.join("psiphon/tactics.json"), json!({"Tag": "lab", "Tactics": {"Parameters": parameters}}).to_string()).unwrap();
    }
    let ip = crate::psiphon::server_entries(entry)[0].ip.clone();
    let began = std::time::Instant::now();
    let log: crate::chain::Log = if std::env::var_os("TRACE").is_some() { Arc::new(move |_, m| println!("{:6.2} {m}", began.elapsed().as_secs_f32())) } else { crate::chain::quiet() };
    psiphon_by(json!({"protocol": protocol, "server": ip, "edges": edges}), &dir, log).await.unwrap_or_else(|e| panic!("{protocol}: {e}"))
}

/// The tunnel that these settings of its page find; with SPOOF= a mode, past the spoof.
async fn psiphon_by(page: Value, dir: &Path, log: crate::chain::Log) -> Result<Arc<Chain>, String> {
    let spoof = std::env::var("SPOOF").map_or(Value::Null, |mode| json!({"enabled": true, "mode": mode, "http": true}));
    let settings = json!({"builtin-profile": "psiphon", "unblocker": {"psiphon": page}, "spoof": spoof});
    Chain::open(&Plan::single(&settings, ""), crate::dns::Ways::plain(), dir, log).await
}

/// Conduit: Psiphon's own server and broker, the latter behind the CDN, and volunteers' devices on Psiphon's own code, one of
/// which goes away without a word while it carries us.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn conduit() {
    let (at, on) = (echo_on("0.0.0.0:0").await.0, std::net::IpAddr::from([10, 99, 0, 1]));
    let to = SocketAddr::new(on, at.port());
    let (_server, dir) = psiphond("10.99.0.12", &["FRONTED-MEEK-OSSH:443", "INPROXY-WEBRTC-OSSH:2007", "INPROXY-WEBRTC-SSH:2008"]).await;
    let _cdn = Kill(std::process::Command::new(servers() + "/cdn").args(["https://10.99.0.12:443", "10.99.0.12", "store.steampowered.com", "10.99.0.36", "10.99.0.41"]).spawn().expect("target/servers/cdn"));
    let about = dir.join("conduit.json");
    let device = |log: &str| {
        let log = std::fs::File::create(dir.join(log)).unwrap();
        Kill(std::process::Command::new(servers() + "/conduit").env("CONDUIT", &about).envs([("BROKER", "10.99.0.12:443"), ("DEVICES", "1"), ("CLIENTS", "2")]).stdout(log.try_clone().unwrap()).stderr(log).spawn().expect("target/servers/conduit"))
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    println!("{}", dir.display());
    let tactics: Value = serde_json::from_slice(&std::fs::read(&about).unwrap()).unwrap();
    // every device's hello is another's: a browser's, or one that is like none
    {
        let _devices = [device("a.log"), device("b.log")];
        for i in 0..12 {
            let began = std::time::Instant::now();
            greeting(&psiphon_chain("INPROXY-WEBRTC-OSSH", &entry(&dir), Some(tactics.clone()), "10.99.0.32/28").await.exit, on, "a device").await;
            println!("device {i}: fine after {:?}", began.elapsed());
        }
    }
    for protocol in ["INPROXY-WEBRTC-OSSH", "INPROXY-WEBRTC-SSH"] {
        let first = device("first.log");
        let began = std::time::Instant::now();
        let chain = psiphon_chain(protocol, &entry(&dir), Some(tactics.clone()), "10.99.0.32/28").await;
        println!("{protocol}: open after {:?}", began.elapsed());
        greeting(&chain.exit, on, protocol).await;
        streams(&chain.exit, to, protocol).await;
        many(&chain.exit, to, 40, protocol).await;
        beside_a_slow_app(&chain.exit, to, protocol).await;
        drop(first);
        let _second = device("second.log");
        let began = std::time::Instant::now();
        while tokio::time::timeout(Duration::from_secs(5), said(&chain.exit, to)).await != Ok(true) {
            assert!(began.elapsed() < Duration::from_secs(90), "{protocol}: no other volunteer");
        }
        println!("{protocol}: another volunteer after {:?}", began.elapsed());
        streams(&chain.exit, to, protocol).await;
        println!("{protocol}: fine");
    }
}

/// Conjure: a registrar and a station on the official library, before Psiphon's own server.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn conjure() {
    let (at, on) = (echo_on("0.0.0.0:0").await.0, std::net::IpAddr::from([10, 99, 0, 1]));
    let (_server, dir) = psiphond("10.99.0.17", &["CONJURE-OSSH:2010"]).await;
    // the generator says no port for it
    let (head, json) = { let entry = entry(&dir); let text = String::from_utf8((0..entry.len()).step_by(2).map(|i| u8::from_str_radix(&entry[i..i + 2], 16).unwrap()).collect()).unwrap(); let at = text.find('{').unwrap(); (text[..at].to_string(), text[at..].to_string()) };
    let mut json: Value = serde_json::from_str(&json).unwrap();
    json["sshObfuscatedConjurePort"] = 2010.into();
    let entry: String = (head + &json.to_string()).bytes().map(|b| format!("{b:02x}")).collect();
    let _station = Kill(std::process::Command::new(servers() + "/station").args(["10.99.0.18:443", "10.99.0.19"]).spawn().expect("target/servers/station"));
    // SAFETY: before anything else of this test reads it, and no other test does
    unsafe { std::env::set_var("REGISTRAR", "10.99.0.18") };
    tokio::time::sleep(Duration::from_secs(2)).await;
    for _ in 0..5 {
        let chain = psiphon_chain("CONJURE-OSSH", &entry, None, "").await;
        greeting(&chain.exit, on, "Conjure").await;
        streams(&chain.exit, SocketAddr::new(on, at.port()), "Conjure").await;
    }
    println!("Conjure: fine");
}

/// Whether a connection carries a word there and back.
async fn said(exit: &Hop, to: SocketAddr) -> bool {
    let (mut app, ours) = tokio::io::duplex(1 << 16);
    let exit = exit.clone();
    let _carried = tokio::spawn(async move { exit.tcp(ours, to).await });
    let mut back = [0; 5];
    let answered = app.write_all(b"hello").await.is_ok() && app.read_exact(&mut back).await.is_ok() && back == *b"hello";
    if !answered {
        // refused at once
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    answered
}

/// Every protocol of Psiphon's against its own server: straight to it, and through a CDN before which a filter lets few names
/// pass, whose edges close a connection after some requests, as real ones do.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "target/servers"]
async fn psiphon() {
    let (at, udp) = echo_on("0.0.0.0:0").await;
    let direct = ["SSH:2001", "OSSH:2002", "TLS-OSSH:2003", "SHADOWSOCKS-OSSH:2004", "UNFRONTED-MEEK-OSSH:2005", "QUIC-OSSH:2006"];
    let (_direct, known) = psiphond("10.99.0.11", &direct).await;
    let (_https, https) = psiphond("10.99.0.13", &["UNFRONTED-MEEK-HTTPS-OSSH:443"]).await;
    let (_ticket, ticket) = psiphond("10.99.0.14", &["UNFRONTED-MEEK-SESSION-TICKET-OSSH:443"]).await;
    let (_fronted, fronted) = psiphond("10.99.0.15", &["FRONTED-MEEK-OSSH:443", "FRONTED-MEEK-HTTP-OSSH:80", "FRONTED-MEEK-QUIC-OSSH:8443"]).await;
    let [known, https, ticket, fronted] = [known, https, ticket, fronted].map(|dir| entry(&dir));
    let text = |entry: &str| String::from_utf8((0..entry.len()).step_by(2).map(|i| u8::from_str_radix(&entry[i..i + 2], 16).unwrap()).collect()).unwrap();
    // the server is behind any edge, for QUIC too
    let mut entry = text(&fronted);
    let json = entry.split_off(entry.find('{').unwrap());
    let mut json: Value = serde_json::from_str(&json).unwrap();
    json["capabilities"].as_array_mut().unwrap().push("FRONTED-MEEK-QUIC".into());
    let front = json["meekFrontingHost"].as_str().or(json["meekFrontingHosts"][0].as_str()).unwrap().to_string();
    let fronted: String = (entry + &json.to_string()).bytes().map(|b| format!("{b:02x}")).collect();
    let cdn = std::process::Command::new(servers() + "/cdn").args(["https://10.99.0.15:443", &front, "store.steampowered.com,!www.speedtest.net", "10.99.0.20", "10.99.0.25"]).env("LAST", "40").spawn();
    let _cdn = Kill(cdn.expect("target/servers/cdn"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let straight = direct.map(|p| (p.split(':').next().unwrap(), &known));
    let others = [("UNFRONTED-MEEK-HTTPS-OSSH", &https), ("UNFRONTED-MEEK-SESSION-TICKET-OSSH", &ticket), ("FRONTED-MEEK-CDN-OSSH", &fronted), ("FRONTED-MEEK-CDN-HTTP-OSSH", &fronted), ("FRONTED-MEEK-CDN-QUIC-OSSH", &fronted)];
    for (protocol, entry) in straight.into_iter().chain(others) {
        let chain = psiphon_chain(protocol, entry, None, "10.99.0.16/28").await;
        let on: std::net::IpAddr = "10.99.0.1".parse().unwrap();
        greeting(&chain.exit, on, protocol).await;
        streams(&chain.exit, SocketAddr::new(on, at.port()), protocol).await;
        // a name goes to the server as it is
        assert!(chain.exit.parts().is_some() && chain.exit.tcp_only() && !chain.exit.takes_udp(443) && chain.exit.takes_udp(udp.port()));
        datagrams(&chain.exit, SocketAddr::new(on, udp.port()), &[4, 1200, 8000], protocol).await;
        println!("{protocol}: fine");
    }
    // one CDN alone: a server behind it as before, and none that is behind another or that is reached straight
    let dir = std::env::temp_dir().join(format!("jiyu-psiphon-{}", free()));
    std::fs::create_dir_all(dir.join("psiphon")).unwrap();
    std::fs::write(dir.join("psiphon/servers"), format!("{known}\n{fronted}")).unwrap();
    for (cdn, server, protocol, why) in [
        ("Akamai", "10.99.0.15", "", ""), ("Akamai", "10.99.0.15", "FRONTED-MEEK-CDN-OSSH", ""), ("", "10.99.0.11", "", ""), ("Akamai", "10.99.0.11", "", "no server behind Akamai"),
        ("Fastly", "10.99.0.15", "", "no server behind Fastly"), ("Akamai", "10.99.0.11", "OSSH", "OSSH goes through no CDN"),
    ] {
        let page = json!({"cdn": cdn, "server": server, "protocol": protocol, "edges": "10.99.0.16/28"});
        let made = tokio::time::timeout(TEN * 2, psiphon_by(page, &dir, crate::chain::quiet())).await.unwrap_or_else(|_| panic!("{cdn} {server} {protocol}: not in time"));
        match made {
            Ok(chain) if why.is_empty() => greeting(&chain.exit, "10.99.0.1".parse().unwrap(), cdn).await,
            Err(e) if !why.is_empty() => assert!(e.contains(why), "{e}"),
            made => panic!("{cdn} {server} {protocol}: {:?}, not {why:?}", made.err()),
        }
    }
}
