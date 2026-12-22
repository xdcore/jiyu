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
    tokio::time::timeout(TEN * 2, Chain::open(&Plan::single(settings, &content), crate::dns::Ways::plain(), Path::new(&dir), None)).await.map_err(|_| "it does not open".to_string())?
}

/// 3 MB each way at once on two connections side by side.
async fn streams(exit: &Hop, to: SocketAddr, what: &str) {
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
async fn greeting(exit: &Hop, on: std::net::IpAddr, what: &str) {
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
