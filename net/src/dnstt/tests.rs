//! The tunnels against their own servers (dnstt-server, noizdns-server, vaydns-server in target/servers), through
//! resolvers made here: slow, losing, or silent.

use super::*;
use crate::against::servers;
use crate::chain::{Chain, Plan};
use crate::relay::tests::free;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const PRIVATE: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// Soar's keys, private and public (Ed25519).
const SOAR: (&str, &str) = ("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=");

fn public() -> String {
    let secret = boringtun::x25519::StaticSecret::from(crate::tunnel_links::hex(PRIVATE).unwrap());
    boringtun::x25519::PublicKey::from(&secret).to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

struct Process(std::process::Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How a resolver treats questions.
#[derive(Clone, Copy)]
struct Kind {
    delay: u64,
    /// percent lost, each way
    lost: u32,
    /// the most questions a second; 0: any
    most: u32,
    /// a question with this in a label is lost, as by the filter
    word: &'static str,
}
const FINE: Kind = Kind { delay: 40, lost: 0, most: 0, word: "" };
const DEAD: Kind = Kind { delay: 0, lost: 100, ..FINE };

/// Whether a label of a question has `word`.
fn has(question: &[u8], word: &str) -> bool {
    let labels = wire::name(question, 12).unwrap().0;
    !word.is_empty() && labels.iter().any(|l| l.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word.as_bytes())))
}

/// A resolver that asks `server` itself, with an id and a socket of its own as real ones do; how many it was asked (with
/// a `word`: how many it lost for it).
async fn resolver(server: SocketAddr, kind: Kind) -> (SocketAddr, Arc<AtomicU32>) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (at, count) = (socket.local_addr().unwrap(), Arc::new(AtomicU32::new(0)));
    let counted = count.clone();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        let (mut second, mut asked) = (Instant::now(), 0);
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else { continue };
            let dropped = has(&buf[..n], kind.word);
            counted.fetch_add(u32::from(dropped || kind.word.is_empty()), Ordering::Relaxed);
            if dropped {
                continue;
            }
            if second.elapsed() > Duration::from_secs(1) {
                (second, asked) = (Instant::now(), 0);
            }
            asked += 1;
            let lost = || u32::from(random_bytes(1)[0]) * 100 < kind.lost * 256;
            if lost() || kind.most > 0 && asked > kind.most {
                continue;
            }
            let (mut question, socket, back) = (buf[..n].to_vec(), socket.clone(), !lost());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(kind.delay / 2)).await;
                let id = [question[0], question[1]];
                question[..2].copy_from_slice(&random_bytes(2));
                let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                up.send_to(&question, server).await.unwrap();
                let mut buf = [0; 4096];
                let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(4), up.recv(&mut buf)).await else { return };
                buf[..2].copy_from_slice(&id);
                tokio::time::sleep(Duration::from_millis(kind.delay / 2)).await;
                if back {
                    let _ = socket.send_to(&buf[..n], from).await;
                }
            });
        }
    });
    (at, count)
}

/// A SOCKS5 proxy, for `user` and `password`: what the tunnels' servers send streams to.
async fn socks(user: &'static str, password: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0; 2];
                io.read_exact(&mut head).await?;
                io.read_exact(&mut vec![0; head[1].into()]).await?;
                let login = [&[1, user.len() as u8][..], user.as_bytes(), &[password.len() as u8], password.as_bytes()].concat();
                io.write_all(&[5, 2]).await?;
                let mut said = vec![0; login.len()];
                io.read_exact(&mut said).await?;
                assert_eq!(said, login);
                io.write_all(&[1, 0]).await?;
                let mut to = [0; 10];
                io.read_exact(&mut to).await?;
                assert_eq!(to[..4], [5, 1, 0, 1]);
                let to = SocketAddr::from(([to[4], to[5], to[6], to[7]], u16::from_be_bytes([to[8], to[9]])));
                let mut out = TcpStream::connect(to).await?;
                io.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                tokio::io::copy_bidirectional(&mut io, &mut out).await.map(drop)
            });
        }
    });
    at
}

/// A site: four bytes say how much is to come of it (after as much was sent, for a number with the top bit). MasterDNS's
/// server connects to no private address: for it `SITE=` one that looks public, in a network namespace of its own
/// (`unshare -rn`, the address on a dummy device).
async fn site() -> SocketAddr {
    let listener = TcpListener::bind((std::env::var("SITE").unwrap_or("127.0.0.1".into()), 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            tokio::spawn(async move {
                while let Ok(n) = io.read_u32().await {
                    let mut data = vec![0; (n & 0x7fff_ffff).min(50_000_000) as usize];
                    if n >> 31 == 1 {
                        if io.read_exact(&mut data).await.is_err() { return }
                        let sum = data.iter().fold(0u32, |s, b| s.wrapping_mul(31).wrapping_add((*b).into()));
                        io.write_u32(sum).await.unwrap();
                    } else {
                        data.iter_mut().enumerate().for_each(|(i, b)| *b = (i * 7 >> 3) as u8);
                        if io.write_all(&data).await.is_err() { return }
                    }
                }
            });
        }
    });
    at
}

async fn server(program: &str, args: &[&str], upstream: SocketAddr) -> (Process, SocketAddr) {
    server_on(free(), program, args, upstream).await
}

async fn server_on(port: u16, program: &str, args: &[&str], upstream: SocketAddr) -> (Process, SocketAddr) {
    let (at, up) = (format!("127.0.0.1:{port}"), upstream.to_string());
    let mut command = std::process::Command::new(format!("{}/{program}", servers()));
    if !matches!(program, "slipstream-server" | "soar-server") {
        command.args(["-privkey", PRIVATE]);
    }
    command.args(args);
    match program {
        // it makes the certificate itself, where there is none
        "slipstream-server" => {
            let file = |name: &str| std::env::temp_dir().join(format!("jiyu-slipstream-{port}-{name}")).display().to_string();
            command.args(["--dns-listen-host", "127.0.0.1", "--dns-listen-port", &port.to_string(), "--domain", "t.example.com", "--target-address", &up, "--cert", &file("c.pem"), "--key", &file("k.pem")])
        }
        // it opens each connection itself, here to any place
        "soar-server" => {
            let file = std::env::temp_dir().join(format!("jiyu-soar-{port}"));
            std::fs::write(&file, SOAR.0).unwrap();
            command.args(["-listen", &at, "-zone", "t.example.com", "-key-file", &file.display().to_string(), "-allow-ports", "any", "-allow-private"])
        }
        "dnstt-server" => command.args(["-udp", &at, "t.example.com", &up]),
        "noizdns-server" => command.args(["t.example.com", &at, &up]),
        _ => command.args(["-udp", &at, "-domain", "t.example.com", "-upstream", &up]),
    };
    let log = std::fs::File::create(std::env::temp_dir().join(format!("jiyu-dnstt-{port}.log"))).unwrap();
    let process = Process(command.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    (process, at.parse().unwrap())
}

/// A connection through the tunnel's config, as a connect opens it.
async fn chain(tunnel: &Value) -> Arc<Chain> {
    let (settings, content) = (json!({}), config(tunnel, &[]).unwrap());
    crate::chain::supported(&content, &settings).unwrap();
    let dir = std::env::temp_dir();
    Chain::open(&Plan::single(&settings, &content), dns::Ways::plain(), &dir, crate::chain::quiet()).await.unwrap()
}

async fn connection(chain: &Chain, to: SocketAddr) -> DuplexStream {
    let (app, ours) = tokio::io::duplex(1 << 16);
    let exit = chain.exit.clone();
    tokio::spawn(async move { if let Err(e) = exit.tcp(ours, to).await { eprintln!("a connection: {e}") } });
    app
}

/// Bytes down and up, whole, on a connection; bytes a second each way.
async fn carry(io: &mut DuplexStream, down: usize, up: usize) -> (f64, f64) {
    let start = Instant::now();
    io.write_u32(down as u32).await.unwrap();
    let mut data = vec![0; down];
    io.read_exact(&mut data).await.unwrap();
    assert!(data.iter().enumerate().all(|(i, b)| *b == (i * 7 >> 3) as u8), "other bytes came");
    let (down, start) = (down as f64 / start.elapsed().as_secs_f64(), Instant::now());
    let data = random_bytes(up);
    io.write_u32(up as u32 | 1 << 31).await.unwrap();
    io.write_all(&data).await.unwrap();
    let sum = data.iter().fold(0u32, |s, b| s.wrapping_mul(31).wrapping_add((*b).into()));
    assert_eq!(io.read_u32().await.unwrap(), sum, "other bytes went");
    (down, up as f64 / start.elapsed().as_secs_f64())
}

fn tunnel(protocol: &str, resolvers: &[SocketAddr], more: Value) -> Value {
    let list = resolvers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let mut t = json!({"protocol": protocol, "domain": "t.example.com", "key": if protocol == "soar" { SOAR.1.into() } else { public() }, "resolvers": list, "username": "user", "password": "pass", "copies": 1, "balance": 16});
    t.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    t
}

/// Every protocol and every option of the config that changes what is sent, each against its own server.
#[tokio::test]
#[ignore = "needs the tunnels' servers in target/servers"]
async fn against_their_servers() {
    let (proxy, site) = (socks("user", "pass").await, site().await);
    let cases: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("dnstt", "dnstt-server", vec![], json!({})),
        ("dnstt", "dnstt-server", vec![], json!({"payload": 60, "copies": 0})),
        // the same bytes: NoizDNS's server takes DNSTT's client and the other way round
        ("dnstt", "noizdns-server", vec![], json!({})),
        ("noizdns", "noizdns-server", vec![], json!({"copies": 2})),
        ("noizdns", "noizdns-server", vec![], json!({"stealth": true})),
        ("vaydns", "vaydns-server", vec![], json!({})),
        ("vaydns", "vaydns-server", vec!["-dnstt-compat"], json!({"compat": true})),
        ("vaydns", "vaydns-server", vec!["-clientid-size", "5"], json!({"client_id": 5, "name_length": 253, "labels": 2})),
        ("vaydns", "vaydns-server", vec!["-record-type", "cname"], json!({"record": "cname"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "a"], json!({"record": "a"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "aaaa"], json!({"record": "aaaa", "rate": 300.0})),
        ("vaydns", "vaydns-server", vec!["-record-type", "mx"], json!({"record": "mx"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "ns"], json!({"record": "ns"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "srv"], json!({"record": "srv"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "null"], json!({"record": "null"})),
        ("vaydns", "vaydns-server", vec!["-record-type", "caa"], json!({"record": "caa"})),
        ("slipstream", "slipstream-server", vec![], json!({"key": ""})),
        ("slipstream", "slipstream-server", vec![], json!({"key": "", "copies": 0})),
        ("soar", "soar-server", vec![], json!({"key": SOAR.1})),
        ("soar", "soar-server", vec![], json!({"key": SOAR.1, "copies": 0})),
    ];
    // ONLY= a protocol, for that one alone
    let only = std::env::var("ONLY").ok();
    let cases = cases.into_iter().filter(|c| only.as_ref().is_none_or(|o| o == c.0));
    let runs = cases.map(|(protocol, program, args, more)| async move {
        let (_server, at) = server(program, &args, proxy).await;
        let mut ways = Vec::new();
        for _ in 0..3 {
            ways.push(resolver(at, FINE).await.0);
        }
        let chain = chain(&tunnel(protocol, &ways, more.clone())).await;
        let what = format!("{protocol} on {program} {args:?} {more}");
        let mut io = connection(&chain, site).await;
        match tokio::time::timeout(Duration::from_secs(40), carry(&mut io, 200_000, 30_000)).await {
            Ok((down, up)) => println!("{what}: {:.0} KB/s down, {:.0} up", down / 1e3, up / 1e3),
            Err(_) => panic!("{what}: stuck"),
        }
    });
    futures_util::future::join_all(runs).await;
}

/// The options that change what a question is made of, with their servers.
fn makes() -> Vec<(&'static str, &'static str, Vec<&'static str>, Value)> {
    vec![
        ("dnstt", "dnstt-server", vec![], json!({})),
        ("noizdns", "noizdns-server", vec![], json!({})),
        ("noizdns", "noizdns-server", vec![], json!({"stealth": true})),
        ("vaydns", "vaydns-server", vec![], json!({})),
        ("vaydns", "vaydns-server", vec!["-dnstt-compat"], json!({"compat": true})),
        ("vaydns", "vaydns-server", vec!["-clientid-size", "5"], json!({"client_id": 5, "name_length": 253, "labels": 2})),
    ]
}

#[test]
fn no_question_has_the_filters_word() {
    for (protocol, _, _, more) in makes() {
        let list = [SocketAddr::from(([127, 0, 0, 1], 53))];
        let content: Value = serde_json::from_str(&config(&tunnel(protocol, &list, more.clone()), &[]).unwrap()).unwrap();
        let config = Config::parse(&content["outbounds"][0]["transport"], &json!({})).unwrap();
        // but for the word that is in the client's own id
        let client = vec![0; config.wire.client_id];
        for _ in 0..20_000 {
            let question = config.wire.question(1, &client, &random_bytes(config.mtu), random_bytes(1)[0] & 1 == 1);
            assert!(!has(&question, "v2ra"), "{protocol} {more}");
            let (labels, end) = wire::name(&question, 12).unwrap();
            assert!(end - 12 <= 255 && labels.iter().all(|l| l.len() <= 63), "{protocol} {more}: a name of {}", end - 12);
        }
        // the same packet again, in other letters
        let packet = random_bytes(config.mtu);
        let [one, two] = [false, true].map(|turn| wire::name(&config.wire.question(1, &client, &packet, turn), 12).unwrap().0.concat());
        let same = one.iter().rev().zip(two.iter().rev()).skip(15).filter(|(a, b)| a == b).count();
        assert!(same < one.len() / 4, "{protocol} {more}: {same} of {} letters the same", one.len());
    }
}

/// An upload past a filter that drops each question with a word in it, one we know nothing of: what is lost goes again in
/// other letters. The one we know never goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs the tunnels' servers in target/servers"]
async fn past_a_filter_of_words() {
    let (proxy, site) = (socks("user", "pass").await, site().await);
    let runs = makes().into_iter().flat_map(|m| ["v2r", "v2ra"].map(|word| (m.clone(), word))).map(|((protocol, program, args, more), word)| async move {
        let (_server, at) = server(program, &args, proxy).await;
        let (way, dropped) = resolver(at, Kind { word, ..FINE }).await;
        let chain = chain(&tunnel(protocol, &[way], more.clone())).await;
        let what = format!("{protocol} {more} past {word}");
        let mut io = connection(&chain, site).await;
        let up = tokio::time::timeout(Duration::from_secs(50), carry(&mut io, 1000, 400_000)).await;
        let dropped = dropped.load(Ordering::Relaxed);
        println!("{what}: {:.0} KB/s up, {dropped} dropped", up.as_ref().map_or(0.0, |u| u.1 / 1e3));
        (up.is_ok() && (dropped > 0) == (word == "v2r")).then_some(()).ok_or(what)
    });
    let failed: Vec<_> = futures_util::future::join_all(runs).await.into_iter().filter_map(Result::err).collect();
    assert!(failed.is_empty(), "{failed:?}");
}

/// The original client's bytes a second down through one resolver, no limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs the tunnels' servers and clients in target/servers"]
async fn beside_their_clients() {
    let (proxy, site) = (socks("user", "pass").await, site().await);
    let runs = [("dnstt", "dnstt-server", FINE), ("noizdns", "noizdns-server", FINE), ("vaydns", "vaydns-server", FINE), ("dnstt", "dnstt-server", Kind { lost: 5, ..FINE }), ("vaydns", "vaydns-server", Kind { lost: 5, ..FINE }), ("slipstream", "slipstream-server", FINE), ("slipstream", "slipstream-server", Kind { lost: 5, ..FINE }), ("slipstream", "slipstream-server", Kind { most: 100, ..FINE }), ("soar", "soar-server", FINE), ("soar", "soar-server", Kind { lost: 5, ..FINE }), ("soar", "soar-server", Kind { most: 100, ..FINE })].map(|(protocol, program, kind)| async move {
        let (_server, at) = server(program, &[], proxy).await;
        let (through, _) = resolver(at, kind).await;
        let local = format!("127.0.0.1:{}", free());
        let mut command = std::process::Command::new(format!("{}/{protocol}-client", servers()));
        if protocol != "slipstream" {
            command.args(["-udp", &through.to_string(), "-pubkey", &public()]);
        }
        match protocol {
            "slipstream" => command.args(["--tcp-listen-host", "127.0.0.1", "--tcp-listen-port", local.rsplit(':').next().unwrap(), "--resolver", &through.to_string(), "--domain", "t.example.com"]),
            "vaydns" => command.args(["-domain", "t.example.com", "-listen", &local]),
            _ => command.args(["t.example.com", &local]),
        };
        if protocol == "soar" {
            // a few lines around its library: carries each connection to one place
            let local = format!("127.0.0.1:{}", free());
            let mut command = std::process::Command::new(servers() + "/soar-client");
            command.args([&through.to_string(), "t.example.com", SOAR.1, &local, &site.to_string()]);
            let _client = Process(command.spawn().unwrap());
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (mut app, mut far) = tokio::io::duplex(1 << 16);
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut far, &mut TcpStream::connect(local).await.unwrap()).await });
            let theirs = download(&mut app).await;
            let ours = speed(protocol, at, site, &[kind], 1).await.0;
            println!("soar, {}% lost, most {}: ours {:.0} KB/s, its own client {:.0}", kind.lost * 2, kind.most, ours / 1e3, theirs / 1e3);
            return;
        }
        let _client = Process(command.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap());
        tokio::time::sleep(Duration::from_secs(2)).await;
        let theirs = json!({"outbounds": [{"type": "socks", "tag": "p", "server": "127.0.0.1", "server_port": local.rsplit(':').next().unwrap().parse::<u16>().unwrap(), "username": "user", "password": "pass"}]}).to_string();
        let chain = Chain::open(&Plan::single(&json!({}), &theirs), dns::Ways::plain(), &std::env::temp_dir(), crate::chain::quiet()).await.unwrap();
        let theirs = download(&mut connection(&chain, site).await).await;
        let (ours, _) = speed(protocol, at, site, &[kind], 1).await;
        println!("{protocol}, {}% lost: ours {:.0} KB/s, its own client {:.0}", kind.lost * 2, ours / 1e3, theirs / 1e3);
    });
    match std::env::var("CASE").ok().and_then(|n| n.parse::<usize>().ok()) {
        Some(n) => runs.into_iter().nth(n).unwrap().await,
        None => drop(futures_util::future::join_all(runs).await),
    }
}

/// Bytes a second down, the start apart.
async fn download(io: &mut DuplexStream) -> f64 {
    carry(io, 10, 10).await;
    // at rest, as between two pages
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (short, _) = carry(io, 60_000, 100).await;
    println!("60 KB in {:.2} s", 60_000.0 / short);
    let (start, mut total, mut buf) = (Instant::now(), 0, vec![0; 1 << 16]);
    io.write_u32(50_000_000).await.unwrap();
    while start.elapsed() < Duration::from_secs(8) {
        match tokio::time::timeout(Duration::from_secs(8), io.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => total += n,
            Err(_) => println!("stuck for 8 s"),
            other => panic!("the stream ended: {other:?}"),
        }
    }
    total as f64 / start.elapsed().as_secs_f64()
}

/// Bytes a second down with these resolvers, and what each was asked.
async fn speed(protocol: &str, at: SocketAddr, site: SocketAddr, kinds: &[Kind], copies: usize) -> (f64, Vec<u32>) {
    let mut ways = Vec::new();
    for kind in kinds {
        ways.push(resolver(at, *kind).await);
    }
    let addresses: Vec<_> = ways.iter().map(|w| w.0).collect();
    let chain = chain(&tunnel(protocol, &addresses, json!({"copies": copies}))).await;
    let mut io = connection(&chain, site).await;
    let speed = download(&mut io).await;
    (speed, ways.iter().map(|w| w.1.load(Ordering::Relaxed)).collect())
}

/// The questions go over all the resolvers: those that limit a client give more together, and a silent one costs little.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs the tunnels' servers in target/servers"]
async fn spread() {
    let (proxy, site) = (socks("user", "pass").await, site().await);
    let limited = Kind { delay: 80, most: 100, ..FINE };
    let lossy = Kind { lost: 5, ..limited };
    let dead = |n: usize| [vec![DEAD; 2], vec![limited; n - 2]].concat();
    let cases = [
        ("1", vec![limited; 1], 1), ("8", vec![limited; 8], 1), ("12", vec![limited; 12], 1), ("16", vec![limited; 16], 1),
        ("8, two of them silent", dead(8), 1), ("8, a tenth lost", vec![lossy; 8], 1), ("8, a tenth lost, two copies", vec![lossy; 8], 2), ("8 with no limit", vec![FINE; 8], 1),
    ];
    let run = |(what, kinds, copies): (&'static str, Vec<Kind>, usize)| async move {
        let one = std::env::var("ONLY").unwrap_or("noizdns".into());
        let (_server, at) = server(&format!("{one}-server"), &[], proxy).await;
        let (speed, asked) = speed(&one, at, site, &kinds, copies).await;
        println!("{what}: {:.0} KB/s, asked {asked:?}", speed / 1e3);
        (speed, asked)
    };
    if let Some(n) = std::env::var("CASE").ok().and_then(|n| n.parse::<usize>().ok()) {
        run(cases.into_iter().nth(n).unwrap()).await;
        return;
    }
    let r = futures_util::future::join_all(cases.map(run)).await;
    // past 8 it is the server that sends no more: 64 packets in a round trip
    assert!(r[1].0 > 3.0 * r[0].0 && r[3].0 > 0.9 * r[1].0, "more resolvers are not faster");
    assert!(r[4].0 > 0.5 * r[1].0, "two silent ones cost too much");
    let (least, most) = (r[1].1.iter().min().unwrap(), r[1].1.iter().max().unwrap());
    assert!(most < &(least * 3), "not shared alike");
}

/// A resolver on TCP at `at`, for one on UDP there.
async fn over_tcp(at: SocketAddr) {
    let listener = TcpListener::bind(at).await.unwrap();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let (mut read, write) = io.into_split();
            let write = Arc::new(tokio::sync::Mutex::new(write));
            tokio::spawn(async move {
                while let Ok(n) = read.read_u16().await {
                    let mut question = vec![0; n.into()];
                    read.read_exact(&mut question).await.unwrap();
                    let write = write.clone();
                    tokio::spawn(async move {
                        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        up.send_to(&question, at).await.unwrap();
                        let mut buf = [0; 4096];
                        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(4), up.recv(&mut buf)).await {
                            let _ = write.lock().await.write_all(&[&(n as u16).to_be_bytes()[..], &buf[..n]].concat()).await;
                        }
                    });
                }
            });
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the tunnels' servers in target/servers"]
async fn what_goes_wrong() {
    let (proxy, site) = (socks("user", "pass").await, site().await);
    let tcp = async {
        let (_server, at) = server("dnstt-server", &[], proxy).await;
        let mut ways = Vec::new();
        for _ in 0..2 {
            ways.push(resolver(at, FINE).await.0);
            over_tcp(ways[ways.len() - 1]).await;
        }
        let chain = chain(&tunnel("dnstt", &ways, json!({"dns": "tcp"}))).await;
        let (down, up) = carry(&mut connection(&chain, site).await, 200_000, 20_000).await;
        println!("over TCP: {:.0} KB/s down, {:.0} up", down / 1e3, up / 1e3);
    };
    // what a connection of the tunnel's own says, and after how long
    let fails = |resolvers: Vec<SocketAddr>, more: Value| async move {
        let content: Value = serde_json::from_str(&config(&tunnel(more["protocol"].as_str().unwrap_or("dnstt"), &resolvers, more.clone()), &[]).unwrap()).unwrap();
        let start = Instant::now();
        if more["protocol"] == "soar" {
            let outbound = Outbound::new(resolvers, None, crate::v2ray::Transport::Tcp, dns::Ways::plain().tcp);
            let soar = crate::soar::Client::parse(&content["outbounds"][0]).unwrap();
            let to = crate::relay::Target::Ip(proxy);
            let mut io = crate::relay::Protocol::open(&soar, &outbound, &to, false).await.unwrap().0;
            return (io.read(&mut [0; 9]).await.unwrap_err().to_string(), start.elapsed());
        }
        let tunnel = Arc::new(Config::parse(&content["outbounds"][0]["transport"], &json!({})).unwrap());
        let outbound = Outbound::new(resolvers, None, crate::v2ray::Transport::Dnstt(tunnel), dns::Ways::plain().tcp);
        let mut io = outbound.open().await.unwrap();
        (io.read(&mut [0; 9]).await.unwrap_err().to_string(), start.elapsed())
    };
    let key = async {
        let (_server, at) = server("dnstt-server", &[], proxy).await;
        let (why, after) = fails(vec![resolver(at, FINE).await.0], json!({"key": "ab".repeat(32)})).await;
        assert!(why.contains("is the key its own"), "{why}");
        println!("another key: {after:?}: {why}");
    };
    let soar = async {
        let (_server, at) = server("soar-server", &[], proxy).await;
        let (why, after) = fails(vec![resolver(at, FINE).await.0], json!({"protocol": "soar", "key": "ab".repeat(32)})).await;
        assert!(why.contains("another key"), "{why}");
        println!("Soar, another key: {after:?}: {why}");
        // one that nothing listens on
        let chain = chain(&tunnel("soar", &[resolver(at, FINE).await.0], json!({}))).await;
        let (_app, ours) = tokio::io::duplex(64);
        let start = Instant::now();
        let refused = tokio::time::timeout(Duration::from_secs(9), chain.exit.tcp(ours, SocketAddr::from(([127, 0, 0, 1], free())))).await.expect("not refused");
        println!("Soar, no such place: {:?}: {refused:?}", start.elapsed());
        // DNS over TCP, to a server that has HTTPS alone: it goes there
        carry(&mut connection(&chain, site).await, 1000, 1000).await;
    };
    let silent = |protocol: &'static str| async move {
        let (why, after) = fails(vec![resolver(proxy, DEAD).await.0], json!({"protocol": protocol})).await;
        assert!(why.contains("no answer"), "{why}");
        println!("{protocol}, no server: {after:?}: {why}");
    };
    let again = |protocol: &'static str| async move {
        let program = format!("{protocol}-server");
        let (first, at) = server(&program, &[], proxy).await;
        let chain = chain(&tunnel(protocol, &[resolver(at, FINE).await.0], json!({}))).await;
        carry(&mut connection(&chain, site).await, 1000, 1000).await;
        drop(first);
        let _second = server_on(at.port(), &program, &[], proxy).await;
        let start = Instant::now();
        loop {
            let mut io = connection(&chain, site).await;
            io.write_u32(5).await.unwrap();
            if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(4), io.read_exact(&mut [0; 5])).await {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(30), "no tunnel after the server's restart");
        }
        println!("{protocol}: its server started again: through after {:?}", start.elapsed());
    };
    tokio::join!(tcp, key, soar, silent("dnstt"), silent("slipstream"), silent("soar"), again("dnstt"), again("slipstream"), again("soar"));
}

/// SlipNet's `_ssh` kinds: the server's end is an SSH server, and connections go through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the tunnels' servers in target/servers"]
async fn ssh_at_the_end() {
    let (site, at) = (site().await, SocketAddr::from(([127, 0, 0, 1], free())));
    let _ssh = Process(std::process::Command::new(servers() + "/ssh").args([at.to_string(), "1000000".into()]).spawn().expect("target/servers/ssh"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let runs = [("dnstt", "dnstt-server"), ("noizdns", "noizdns-server"), ("vaydns", "vaydns-server"), ("slipstream", "slipstream-server"), ("soar", "soar-server")].map(|(protocol, program)| async move {
        let (_server, tunneled) = server(program, &[], at).await;
        let ways = [resolver(tunneled, FINE).await.0, resolver(tunneled, FINE).await.0];
        let chain = chain(&tunnel(protocol, &ways, json!({"through": "ssh", "username": "u", "password": "p", "ssh_port": at.port()}))).await;
        let (mut one, mut two) = (connection(&chain, site).await, connection(&chain, site).await);
        let (a, b) = tokio::time::timeout(Duration::from_secs(40), async { tokio::join!(carry(&mut one, 100_000, 10_000), carry(&mut two, 100_000, 10_000)) }).await.expect("stuck");
        println!("{protocol} + SSH: {:.0} and {:.0} KB/s down", a.0 / 1e3, b.0 / 1e3);
    });
    futures_util::future::join_all(runs).await;
}

/// MasterDnsVPN's own server, with a folder of its own for its config and key.
async fn master(method: u64) -> (Process, SocketAddr, String) {
    let port = free();
    let folder = std::env::temp_dir().join(format!("jiyu-master-{port}"));
    std::fs::create_dir_all(&folder).unwrap();
    // as long as the server wants it, for every method
    let key: String = random_bytes(16).iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(folder.join("encrypt_key.txt"), &key).unwrap();
    let config = format!("DOMAIN = [\"m.example.com\", \"n.example.com\"]\nPROTOCOL_TYPE = \"SOCKS5\"\nUDP_HOST = \"127.0.0.1\"\nUDP_PORT = {port}\nDATA_ENCRYPTION_METHOD = {method}\nENCRYPTION_KEY_FILE = \"encrypt_key.txt\"\nLOG_LEVEL = \"INFO\"\n");
    std::fs::write(folder.join("server_config.toml"), config).unwrap();
    let log = std::fs::File::create(folder.join("log")).unwrap();
    let process = Process(std::process::Command::new(servers() + "/masterdns-server").current_dir(&folder).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;
    // the server may make the key its own way: what it says is the key
    let key = std::fs::read_to_string(folder.join("encrypt_key.txt")).unwrap().trim().to_string();
    (process, SocketAddr::from(([127, 0, 0, 1], port)), key)
}

fn masters(ways: &[SocketAddr], key: &str, method: u64, copies: usize) -> Value {
    json!({"protocol": "masterdns", "domain": "m.example.com", "more_domains": "n.example.com", "key": key, "method": method, "copies": copies, "balance": 16,
        "resolvers": ways.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs masterdns-server in target/servers"]
async fn masterdns_against_its_server() {
    let site = site().await;
    let runs = [(0, 1), (1, 1), (1, 2), (2, 1), (3, 1), (4, 1), (5, 0)].map(|(method, copies)| async move {
        let (_server, at, key) = master(method).await;
        let mut ways = Vec::new();
        for _ in 0..3 {
            ways.push(resolver(at, FINE).await.0);
        }
        let chain = chain(&masters(&ways, &key, method, copies)).await;
        let what = format!("method {method}, copies {copies}");
        let work = async {
            let (mut one, mut two) = (connection(&chain, site).await, connection(&chain, site).await);
            tokio::join!(carry(&mut one, 150_000, 20_000), carry(&mut two, 150_000, 20_000))
        };
        match tokio::time::timeout(Duration::from_secs(40), work).await {
            Ok((a, b)) => println!("{what}: {:.0} and {:.0} KB/s down, {:.0} and {:.0} up", a.0 / 1e3, b.0 / 1e3, a.1 / 1e3, b.1 / 1e3),
            Err(_) => panic!("{what}: stuck"),
        }
    });
    futures_util::future::join_all(runs).await;
}

/// Without a cipher the same bytes are always the same letters: those with the filter's word get through all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs masterdns-server in target/servers"]
async fn masterdns_past_the_filters_word() {
    let site = site().await;
    let (_server, at, key) = master(0).await;
    let (way, dropped) = resolver(at, Kind { word: "v2ra", ..FINE }).await;
    let chain = chain(&masters(&[way], &key, 0, 1)).await;
    let mut io = connection(&chain, site).await;
    // seven bytes that are 000v2ra0000, here and there: in one of seven places they are a block of the letters'
    let word = b"000v2ra0000".iter().fold(0u64, |v, l| v * 36 + u64::from((*l as char).to_digit(36).unwrap()));
    let data = (0..700).flat_map(|i| [&word.to_be_bytes()[1..], &random_bytes(150 + i % 7)].concat()).collect::<Vec<_>>();
    io.write_u32(data.len() as u32 | 1 << 31).await.unwrap();
    io.write_all(&data).await.unwrap();
    let sum = tokio::time::timeout(Duration::from_secs(40), io.read_u32()).await;
    println!("{} KB up, {} dropped", data.len() / 1000, dropped.load(Ordering::Relaxed));
    assert_eq!(sum.expect("stuck").unwrap(), data.iter().fold(0u32, |s, b| s.wrapping_mul(31).wrapping_add((*b).into())));
    assert_eq!(dropped.load(Ordering::Relaxed), 0);
}

/// Ours and MasterDnsVPN's own client through the same kind of resolvers, and what each does when all goes wrong.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs masterdns-server and masterdns-client in target/servers"]
async fn masterdns_beside_its_client() {
    let site = site().await;
    let cases = [("0% lost", FINE, 4), ("10% lost", Kind { lost: 5, ..FINE }, 4), ("100 questions a second each", Kind { most: 100, delay: 80, ..FINE }, 8)];
    for (what, kind, count) in cases {
        let mut speeds = Vec::new();
        for ours in [true, false] {
            let (_server, at, key) = master(1).await;
            let mut ways = Vec::new();
            for _ in 0..count {
                ways.push(resolver(at, kind).await.0);
            }
            let (_client, config) = if ours {
                (None, config(&masters(&ways, &key, 1, 1), &[]).unwrap())
            } else {
                let port = free();
                let folder = std::env::temp_dir().join(format!("jiyu-master-client-{port}"));
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::write(folder.join("client_config.toml"), format!("DOMAINS = [\"m.example.com\"]\nDATA_ENCRYPTION_METHOD = 1\nENCRYPTION_KEY = \"{key}\"\nPROTOCOL_TYPE = \"SOCKS5\"\nLISTEN_IP = \"127.0.0.1\"\nLISTEN_PORT = {port}\n")).unwrap();
                std::fs::write(folder.join("client_resolvers.txt"), ways.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")).unwrap();
                let log = std::fs::File::create(folder.join("log")).unwrap();
                let process = Process(std::process::Command::new(servers() + "/masterdns-client").current_dir(&folder).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
                let start = Instant::now();
                while TcpStream::connect(("127.0.0.1", port)).await.is_err() && start.elapsed() < Duration::from_secs(25) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                println!("its client is up after {:?}", start.elapsed());
                (Some(process), json!({"outbounds": [{"type": "socks", "tag": "p", "server": "127.0.0.1", "server_port": port}]}).to_string())
            };
            let chain = Chain::open(&Plan::single(&json!({}), &config), dns::Ways::plain(), &std::env::temp_dir(), crate::chain::quiet()).await.unwrap();
            let start = Instant::now();
            let mut io = connection(&chain, site).await;
            speeds.push(tokio::time::timeout(Duration::from_secs(25), download(&mut io)).await.unwrap_or(0.0));
            let _ = start;
        }
        println!("{what}: ours {:.0} KB/s, its own client {:.0}", speeds[0] / 1e3, speeds[1] / 1e3);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs masterdns-server in target/servers"]
async fn what_goes_wrong_with_masterdns() {
    let site = site().await;
    let (first, at, key) = master(5).await;
    let way = resolver(at, FINE).await.0;
    let live = chain(&masters(&[way], &key, 5, 1)).await;
    carry(&mut connection(&live, site).await, 1000, 1000).await;
    // an app that says its last and listens still, and a site that does so after
    let echo = TcpListener::bind((site.ip(), 0)).await.unwrap();
    let to = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut io, _) = echo.accept().await.unwrap();
        let mut all = Vec::new();
        io.read_to_end(&mut all).await.unwrap();
        io.write_all(&all).await.unwrap();
    });
    let mut io = connection(&live, to).await;
    let said = random_bytes(30_000);
    io.write_all(&said).await.unwrap();
    io.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), io.read_to_end(&mut back)).await.expect("no end").unwrap();
    assert!(back == said, "{} of {} came back", back.len(), said.len());
    println!("said its last, and heard it all back");
    // one that goes nowhere: refused, and why
    let content: Value = serde_json::from_str(&config(&masters(&[way], &key, 5, 1), &[]).unwrap()).unwrap();
    let fails = |content: Value, to: SocketAddr| async move {
        let (settings, start) = (json!({}), Instant::now());
        let chain = Chain::open(&Plan::single(&settings, &content.to_string()), dns::Ways::plain(), &std::env::temp_dir(), crate::chain::quiet()).await.unwrap();
        let (mut app, ours) = tokio::io::duplex(64);
        app.write_all(b"hi").await.unwrap();
        let why = tokio::time::timeout(Duration::from_secs(40), chain.exit.tcp(ours, to)).await.expect("no end").unwrap_err().to_string();
        println!("{why}: after {:?}", start.elapsed());
        why
    };
    assert!(fails(content.clone(), "127.0.0.1:1".parse().unwrap()).await.contains("its rules forbid it"));
    assert!(fails(content.clone(), SocketAddr::new(site.ip(), 1)).await.contains("cannot reach"));
    let mut other = content.clone();
    other["outbounds"][0]["key"] = "another".into();
    assert!(fails(other, site).await.contains("no answer from the server"));
    // its server starts over, and knows nothing of the session
    drop(first);
    let folder = std::env::temp_dir().join(format!("jiyu-master-{}", at.port()));
    let _second = Process(std::process::Command::new(servers() + "/masterdns-server").current_dir(folder).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap());
    let start = Instant::now();
    loop {
        let mut io = connection(&live, site).await;
        io.write_u32(5).await.unwrap();
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(4), io.read_exact(&mut [0; 5])).await {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "no tunnel after the server's restart");
    }
    println!("its server started again: through after {:?}", start.elapsed());
}
