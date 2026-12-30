//! A Tor network of the tests' own, made by service/tests/tor.sh of the Tor Project's own programs, in the folder TOR_LAB.

use tor_dircommon::config::NetworkConfig;
use tor_dircommon::fallback::FallbackDir;
use tor_linkspec::RelayId;

/// Who speaks for that network, and where to begin in it.
pub fn network() -> Option<NetworkConfig> {
    let folder = std::path::PathBuf::from(std::env::var_os("TOR_LAB")?);
    let mut network = NetworkConfig::builder();
    let key = |id: &str| id.parse::<RelayId>().expect("a key");
    let idents = std::fs::read_to_string(folder.join("idents")).ok()?;
    network.authorities().set_v3idents(idents.lines().map(|ident| match key(ident) { RelayId::Rsa(ident) => ident, _ => panic!("{ident}") }).collect());
    let relays = std::fs::read_to_string(folder.join("relays")).ok()?;
    network.set_fallback_caches(relays.lines().map(|relay| {
        let words: Vec<_> = relay.split(' ').collect();
        let (RelayId::Rsa(rsa), RelayId::Ed25519(ed)) = (key(words[1]), key(words[2])) else { panic!("{relay}") };
        let mut fallback = FallbackDir::builder();
        fallback.rsa_identity(rsa).ed_identity(ed).orports().push(words[0].parse().expect("an address"));
        fallback
    }).collect());
    Some(network.build().expect("a network"))
}

#[cfg(test)]
mod tests {
    use crate::against::{greeting, streams};
    use crate::chain::{Chain, Hop, Plan};
    use crate::relay::Target;
    use crate::relay::tests::echo_on;
    use serde_json::{Value, json};
    use std::net::{IpAddr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const US: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(60, 1, 0, 1));
    const SECOND: Duration = Duration::from_secs(1);

    fn folder() -> PathBuf {
        std::env::var_os("TOR_LAB").expect("service/tests/tor.sh runs these").into()
    }
    /// The bridge's line of a kind, which is what it begins with.
    fn line(bridge: u8, kind: &str) -> String {
        let all = std::fs::read_to_string(folder().join(format!("b{bridge}.lines"))).unwrap();
        all.lines().find(|l| l.starts_with(kind)).unwrap_or_else(|| panic!("no {kind}")).into()
    }
    /// A shell's command where the test is; `$S` before one runs it among the servers, whose folder is `$TOR_LAB`.
    fn sh(script: &str) {
        let server = format!("nsenter -t {} -n", std::env::var("TOR_LAB_SERVER").unwrap());
        assert!(std::process::Command::new("sh").arg("-euc").arg(script).env("S", server).status().unwrap().success(), "{script}");
    }
    /// What undoes a change to the network, also when the test fails.
    struct Undo(&'static str);
    impl Drop for Undo {
        fn drop(&mut self) {
            let server = format!("nsenter -t {} -n", std::env::var("TOR_LAB_SERVER").unwrap());
            let _ = std::process::Command::new("sh").arg("-c").arg(self.0).env("S", server).status();
        }
    }
    /// A folder of its own, with nothing in it.
    fn fresh() -> PathBuf {
        let new = folder().join(format!("test-{}", crate::relay::tests::free()));
        std::fs::create_dir_all(new.join("tor")).unwrap();
        new
    }
    fn settings() -> Value {
        json!({"direct-dns-address": "udp://39.1.0.1", "remote-dns-address": "udp://39.1.0.1"})
    }
    /// A chain of Tor alone, and what it has said.
    struct Up(Arc<Chain>, Arc<Mutex<Vec<String>>>);
    impl Up {
        fn said(&self, what: &str) -> Vec<String> {
            self.1.lock().unwrap().iter().filter(|l| l.contains(what)).cloned().collect()
        }
        fn exit(&self) -> &Hop {
            &self.0.exit
        }
    }
    async fn open(mut own: Value, data: &Path) -> Result<Up, String> {
        own["type"] = "tor".into();
        let content = json!({"outbounds": [own]}).to_string();
        crate::chain::supported(&content, &settings())?;
        let (began, said) = (Instant::now(), Arc::new(Mutex::new(vec![])));
        let log = said.clone();
        let chain = Chain::open(&Plan::single(&settings(), &content), crate::dns::Ways::plain(), data, Arc::new(move |_, says| {
            let says = format!("{:5.1} {says}", began.elapsed().as_secs_f32());
            if !says.contains("directory") {
                println!("    {says}");
            }
            log.lock().unwrap().push(says);
        })).await?;
        Ok(Up(chain, said))
    }
    fn own(lines: &[String]) -> Value {
        json!({"bridge": "custom", "lines": lines.join("\n")})
    }

    /// Asks an echo for `n` bytes back, on a connection of its own; how long that took.
    async fn ask(exit: &Hop, to: SocketAddr, n: usize) -> Result<Duration, String> {
        let began = Instant::now();
        let (mut app, ours) = tokio::io::duplex(1 << 16);
        let exit = exit.clone();
        let relayed = tokio::spawn(async move { exit.tcp(ours, to).await });
        let said = crate::noise::random_bytes(n);
        let mut back = vec![0; n];
        let (mut r, mut w) = tokio::io::split(&mut app);
        let both = async { tokio::try_join!(w.write_all(&said), r.read_exact(&mut back)) };
        match both.await {
            Ok(_) if back == said => Ok(began.elapsed()),
            Ok(_) => Err("other bytes".into()),
            Err(e) => Err(format!("{e}: {:?}", relayed.await)),
        }
    }

    /// Everything a connection may meet, by each way in.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn every_way_in() {
        for kind in ["none", "31.", "obfs4", "webtunnel", "meek_lite", "snowflake", "conjure"].into_iter().filter(|k| std::env::var("ONLY").map_or(true, |o| k.contains(&o))) {
            let began = Instant::now();
            let up = open(if kind == "none" { json!({"bridge": "none"}) } else { own(&[line(1, kind)]) }, &fresh()).await.unwrap_or_else(|e| panic!("{kind}: {e}"));
            let took = began.elapsed();
            let echo = echo_on("60.1.0.1:0").await.0;
            streams(up.exit(), echo, kind).await;
            greeting(up.exit(), US, kind).await;
            println!("ok   {kind}: up in {took:.1?}, all of it in {:.1?}", began.elapsed());
        }
    }

    /// What is asked for first, while guards are still being settled on, is answered as soon as what comes later.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn the_first_requests() {
        let echo = echo_on("60.1.0.1:0").await.0;
        for round in 0..std::env::var("ROUNDS").map_or(6, |r| r.parse().unwrap()) {
            let up = open(json!({"bridge": "none"}), &fresh()).await.unwrap();
            let mut took = vec![];
            for _ in 0..12 {
                took.push(tokio::time::timeout(40 * SECOND, ask(up.exit(), echo, 1000)).await.expect("no answer").unwrap());
                tokio::time::sleep(SECOND / 5).await;
            }
            println!("     round {round}: {:?}", took.iter().map(|t| t.as_millis()).collect::<Vec<_>>());
            assert!(took.iter().all(|t| *t < SECOND));
        }
        println!("ok   the first requests");
    }

    /// As Android runs it: all of it on one thread.
    #[tokio::test]
    #[ignore = "service/tests/tor.sh"]
    async fn on_one_thread() {
        let up = open(own(&[line(1, "obfs4"), line(2, "webtunnel")]), &fresh()).await.unwrap();
        streams(up.exit(), echo_on("60.1.0.1:0").await.0, "one thread").await;
        println!("ok   on one thread");
    }

    /// What a filter leaves decides which way is taken, and how fast.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn what_a_filter_leaves() {
        let _undo = Undo("nft delete table inet filter 2>/dev/null");
        let ways = [("the relay", "tcp dport 9001 drop"), ("WebTunnel|obfs4", "ip daddr { 31.1.0.1, 32.1.0.1, 34.1.0.1, 35.1.0.1 } drop"), ("Snowflake|Conjure", "ip daddr { 30.1.0.1, 33.1.0.1, 36.1.0.1 } drop"), ("meek", "")];
        sh("nft add table inet filter; nft add chain inet filter out '{ type filter hook output priority 0; }'");
        for (which, then_blocked) in ways {
            // the service's bridges, as if they had just come
            let data = fresh();
            let all: Vec<String> = [1, 2].iter().flat_map(|b| std::fs::read_to_string(folder().join(format!("b{b}.lines"))).unwrap().lines().filter(|l| !l.starts_with('3')).map(String::from).collect::<Vec<_>>()).collect();
            std::fs::write(data.join("tor/bridges"), all.join("\n")).unwrap();
            let began = Instant::now();
            let up = open(json!({}), &data).await.unwrap_or_else(|e| panic!("{which}: {e}"));
            let by = up.said("Tor: by ").remove(0);
            assert!(which.split('|').any(|w| by.contains(w)), "{which}: {by}");
            assert!(began.elapsed() < 25 * SECOND, "{which}: {:?}", began.elapsed());
            let echo = echo_on("60.1.0.1:0").await.0;
            let asked = ask(up.exit(), echo, 100_000).await.unwrap();
            println!("ok   {which}: up in {:.1?}, 100 KB in {asked:.1?}", began.elapsed());
            if !then_blocked.is_empty() {
                sh(&format!("nft add rule inet filter out '{then_blocked}'"));
            }
        }
    }

    /// Bridges that go away, with a word and without one, and the network that changes: connections of before are lost, the next
    /// ones work soon.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn ways_in_that_go() {
        let echo = echo_on("0.0.0.0:0").await.0.port();
        let up = open(own(&[line(1, "obfs4"), line(2, "obfs4")]), &fresh()).await.unwrap();
        let to = SocketAddr::new(US, echo);
        ask(up.exit(), to, 100_000).await.unwrap();
        // the filter closes one bridge's connections and refuses new ones: at once over the other
        let _undo = Undo("nft delete table inet filter 2>/dev/null; ip addr del 60.1.0.2/24 dev v0 2>/dev/null; ip addr add 60.1.0.1/24 dev v0 2>/dev/null; ip route replace default via 60.1.0.254");
        sh("nft add table inet filter; nft add chain inet filter out '{ type filter hook output priority 0; }'");
        for (what, one, other, most) in [("reject with tcp reset", 31, 32, 5), ("drop", 32, 31, 25)] {
            sh(&format!("nft flush chain inet filter out; nft add rule inet filter out 'ip daddr {one}.1.0.1 meta l4proto tcp {what}'"));
            let began = Instant::now();
            let asked = tokio::time::timeout(90 * SECOND, ask(up.exit(), to, 10_000)).await.unwrap_or_else(|_| panic!("{what}: stuck"));
            println!("     {what} {one}: the first connection after: {asked:?}");
            assert!(began.elapsed() < most * SECOND, "{what}");
            while began.elapsed() < 90 * SECOND && ask(up.exit(), to, 10_000).await.is_err() {
                tokio::time::sleep(SECOND / 2).await;
            }
            ask(up.exit(), to, 1_000_000).await.unwrap_or_else(|e| panic!("{what}: {e}"));
            println!("ok   {what} {one}: over {other} after {:.1?}", began.elapsed());
        }
        // another network
        sh("nft flush chain inet filter out; ip addr del 60.1.0.1/24 dev v0; ip addr add 60.1.0.2/24 dev v0; ip route replace default via 60.1.0.254");
        let began = Instant::now();
        while up.said("another network").is_empty() {
            assert!(began.elapsed() < 10 * SECOND, "not noticed");
            tokio::time::sleep(SECOND / 10).await;
        }
        ask(up.exit(), SocketAddr::new("60.1.0.2".parse().unwrap(), echo), 1_000_000).await.unwrap();
        println!("ok   another network: goes on after {:.1?}", began.elapsed());
        assert!(began.elapsed() < 20 * SECOND);
    }

    /// One bridge by a way, then by another, then by the first again: from one folder, all at once, and as the filter has it.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn one_bridge_by_another_way() {
        let (echo, data) = (echo_on("60.1.0.1:0").await.0, fresh());
        let asked = |exit: Hop| async move { tokio::time::timeout(15 * SECOND, ask(&exit, echo, 10_000)).await.expect("no answer").unwrap() };
        for kind in ["obfs4", "meek_lite", "webtunnel", "obfs4", "31.", "meek_lite"] {
            let up = open(own(&[line(1, kind)]), &data).await.unwrap();
            println!("     {kind}: {:?}", asked(up.exit().clone()).await);
        }
        let up = open(own(&[line(1, "obfs4"), line(1, "webtunnel"), line(1, "meek_lite")]), &fresh()).await.unwrap();
        asked(up.exit().clone()).await;
        let _undo = Undo("nft delete table inet filter 2>/dev/null");
        sh("nft add table inet filter; nft add chain inet filter out '{ type filter hook output priority 0; }'");
        for blocked in ["31.1.0.1", "35.1.0.1", "31.1.0.1, 35.1.0.1", "35.1.0.1, 37.1.0.1", "31.1.0.1"] {
            sh(&format!("nft flush chain inet filter out; nft add rule inet filter out 'ip daddr {{ {blocked} }} meta l4proto tcp reject with tcp reset'"));
            let began = Instant::now();
            asked(up.exit().clone()).await;
            println!("ok   without {blocked}: {:.1?}", began.elapsed());
            assert!(began.elapsed() < 10 * SECOND, "found out late");
        }
    }

    /// A connection that says nothing for longer than a dead one may, and then something.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn a_quiet_connection() {
        let echo = echo_on("60.1.0.1:0").await.0;
        let all = [json!({"bridge": "none"}), own(&[line(1, "obfs4")]), own(&[line(2, "webtunnel")]), own(&[line(1, "meek_lite")]), own(&[line(1, "snowflake")])];
        futures_util::future::join_all(all.into_iter().map(|own| async move {
            let up = open(own.clone(), &fresh()).await.unwrap();
            let (mut app, ours) = tokio::io::duplex(1 << 16);
            let (exit, by) = (up.exit().clone(), own["bridge"].clone());
            tokio::spawn(async move { println!("{by} ended: {:?}", exit.tcp(ours, echo).await) });
            for quiet in [0, 80] {
                tokio::time::sleep(quiet * SECOND).await;
                app.write_all(b"still there?").await.unwrap();
                let mut back = [0; 12];
                tokio::time::timeout(5 * SECOND, app.read_exact(&mut back)).await.expect("no answer").unwrap_or_else(|e| panic!("{own}: {e}"));
            }
            assert!(up.said("gone").is_empty());
        })).await;
        println!("ok   80 s of nothing");
    }

    /// Each of the three exits is in a country of its own: the one asked for is where a site sees us, and that there is none in one is said.
    #[tokio::test]
    #[ignore = "service/tests/tor.sh"]
    async fn the_country_asked_for() {
        let (countries, data, site) = (tor_geoip::GeoipDb::new_embedded(), fresh(), TcpListener::bind((US, 0)).await.unwrap());
        let to = site.local_addr().unwrap();
        for exit in ["55.1.0.1", "56.1.0.1", "57.1.0.1"] {
            let ip: IpAddr = exit.parse().unwrap();
            let country = countries.lookup_country_code(ip).expect(exit).to_string();
            let up = open(json!({"bridge": "none", "exit": country.to_lowercase()}), &data).await.unwrap();
            for _ in 0..5 {
                let ((_app, ours), exit) = (tokio::io::duplex(1 << 16), up.exit().clone());
                tokio::spawn(async move { exit.tcp(ours, to).await });
                let from = tokio::time::timeout(10 * SECOND, site.accept()).await.expect("in time").unwrap().1.ip();
                assert_eq!(from, ip, "{country}");
            }
            println!("{country}: fine");
        }
        let why = open(json!({"bridge": "none", "exit": "aq"}), &data).await.err().unwrap();
        assert!(why.contains("no exit is in AQ"), "{why}");
    }

    /// Lines that are wrong, and servers that are none: each a reason of its own, soon, and none in the way of one that works.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn bad_bridges() {
        // one that takes connections and never says anything, one that says what nobody asked, one that closes
        let (silent, garbage, closing) = (TcpListener::bind("60.1.0.1:0").await.unwrap(), TcpListener::bind("60.1.0.1:0").await.unwrap(), TcpListener::bind("60.1.0.1:0").await.unwrap());
        let at = |l: &TcpListener| l.local_addr().unwrap().to_string();
        let (s, g, c) = (at(&silent), at(&garbage), at(&closing));
        tokio::spawn(async move { let mut held = vec![]; while let Ok((tcp, _)) = silent.accept().await { held.push(tcp); } });
        tokio::spawn(async move { while let Ok((mut tcp, _)) = garbage.accept().await { tokio::spawn(async move { let _ = tcp.write_all(&crate::noise::random_bytes(40_000)).await; }); } });
        tokio::spawn(async move { while let Ok((tcp, _)) = closing.accept().await { drop(tcp); } });
        let good = line(1, "obfs4");
        let moved = |to: &str| good.replace("31.1.0.1:443", to);
        let id = good.split(' ').nth(2).unwrap().to_string();
        let other_id = "0123456789ABCDEF0123456789ABCDEF01234567";
        let ways = super::super::arti::Ways::new(super::super::tests::net_of(&settings()), crate::chain::quiet());
        let bad = [
            ("silent", moved(&s), 21), ("garbage", moved(&g), 21), ("closing", moved(&c), 3), ("a closed port", moved("60.1.0.1:1"), 3), ("nobody's address", moved("60.1.0.77:443"), 6),
            ("silent, as a relay", format!("{s} {id}"), 11), ("garbage, as a relay", format!("{g} {id}"), 3), ("closing, as a relay", format!("{c} {id}"), 3),
            // obfs4's own handshake takes it as another's
            ("another's fingerprint", good.replace(&id, other_id), 40), ("a relay with another's", line(1, "31.").replace(&id, other_id), 3),
            ("a site that is no bridge", line(1, "webtunnel").replace("web1.test", "front.test"), 3), ("a web site by another's fingerprint", line(1, "webtunnel").replace(&id, other_id), 3),
            ("a site of no address", line(1, "webtunnel").replace("web1.test", "none.test"), 8), ("meek to nothing", line(1, "meek_lite").replace("meek.test", "none.test"), 5),
        ];
        futures_util::future::join_all(bad.into_iter().map(|(what, line, most)| {
            let ways = &ways;
            async move {
                let began = Instant::now();
                let e = ways.reach(line.parse().unwrap()).await.err().unwrap_or_else(|| panic!("{what}: taken"));
                println!("     {what}: {e} after {:.1?}", began.elapsed());
                assert!(began.elapsed() < most * SECOND, "{what}");
            }
        })).await;
        // before one that works they are a few steps only
        let began = Instant::now();
        let up = open(own(&[moved(&s), moved(&g), format!("{s} {id}"), good.replace(&id, other_id), moved("60.1.0.77:443"), good.clone()]), &fresh()).await.unwrap();
        println!("ok   the sixth of six in {:.1?}", began.elapsed());
        assert!(began.elapsed() < 6 * SECOND);
        // with none that works the reason is said
        drop(up);
        let nothing = tokio::time::timeout(20 * SECOND, open(own(&[moved(&c)]), &fresh())).await;
        assert!(nothing.is_err(), "it looks on for one");
    }

    /// What exits do not carry, sites that refuse, names that are none: said soon, and by the site itself where it can.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn what_is_not_there() {
        let data = fresh();
        let up = open(json!({"bridge": "none"}), &data).await.unwrap();
        let (client, nowhere) = up.exit().parts().unwrap();
        let one = |what: &'static str, target: Target, most: u32| async move {
            let began = Instant::now();
            // the request goes with the first bytes, or alone when there are none
            let asked = async {
                let (mut send, mut receive) = client.open(nowhere, &target, false).await?;
                send.request().await?;
                // one that is open says nothing here
                tokio::time::timeout(3 * SECOND, receive.receive()).await.map_or(Ok(()), |came| came.map(drop))
            };
            let said = match tokio::time::timeout(60 * SECOND, asked).await.expect(what) { Ok(()) => "opened".to_string(), Err(e) => e.to_string() };
            println!("     {what}: {said} after {:.1?}", began.elapsed());
            assert!(began.elapsed() < most * SECOND, "{what}");
            said
        };
        let site = TcpListener::bind("60.1.0.1:4444").await.unwrap();
        assert_eq!(one("a port of one exit", Target::Ip(site.local_addr().unwrap()), 11).await, "opened");
        assert!(one("a port of none", Target::Ip("60.1.0.1:25".parse().unwrap()), 8).await.contains("exit"));
        // an exit's own word for it is no better than "MISC"
        assert_ne!(one("a site that refuses", Target::Ip("60.1.0.1:2".parse().unwrap()), 4).await, "opened");
        assert!(!one("a name of nobody's", Target::Name("none.test".into(), 80), 10).await.contains("opened"));
        assert_eq!(one("a name", Target::Name("site.test".into(), 8080), 7).await, "opened");
        assert_eq!(one("IPv6 where no exit has any", Target::Ip("[2001:db8::1]:80".parse().unwrap()), 8).await.contains("opened"), false);
        assert!(client.open(nowhere, &Target::Ip("60.1.0.1:53".parse().unwrap()), true).await.is_err(), "UDP");
        // DNS over it is TCP's
        let answer = up.exit().dns("39.1.0.1:53".parse().unwrap(), &crate::ech::query("site.test", 1, 7)).await.expect("no DNS");
        assert_eq!(crate::dns_message::addresses(&answer)[0].0, "38.1.0.1".parse::<IpAddr>().unwrap());
        drop(up);
        // the second time everything is there already
        let began = Instant::now();
        let up = open(json!({"bridge": "none"}), &data).await.unwrap();
        ask(up.exit(), echo_on("60.1.0.1:0").await.0, 1000).await.unwrap();
        println!("ok   again: up and answered in {:.1?}", began.elapsed());
        assert!(began.elapsed() < 5 * SECOND);
    }

    /// A slow way that loses packets, as a phone's.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn far_and_lossy() {
        let _undo = Undo("tc qdisc del dev v0 root; $S tc qdisc del dev v1 root");
        sh("tc qdisc add dev v0 root netem delay 80ms 20ms loss 2% limit 100000; $S tc qdisc add dev v1 root netem delay 80ms 20ms loss 2% limit 100000");
        let echo = echo_on("60.1.0.1:0").await.0;
        let kinds = ["none", "obfs4", "webtunnel", "meek_lite", "snowflake", "conjure"];
        futures_util::future::join_all(kinds.into_iter().map(|kind| async move {
            let began = Instant::now();
            let up = open(if kind == "none" { json!({"bridge": "none"}) } else { own(&[line(1, kind)]) }, &fresh()).await.unwrap_or_else(|e| panic!("{kind}: {e}"));
            let took = began.elapsed();
            let asked = tokio::time::timeout(60 * SECOND, ask(up.exit(), echo, 500_000)).await.unwrap_or_else(|_| panic!("{kind}: stuck")).unwrap_or_else(|e| panic!("{kind}: {e}"));
            println!("ok   {kind}: up in {took:.1?}, 500 KB there and back in {asked:.1?}");
        })).await;
    }

    /// Made and closed many times, in one process: nothing of it stays.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "service/tests/tor.sh"]
    async fn nothing_stays() {
        let status = |what: &str| -> u64 {
            let all = std::fs::read_to_string("/proc/self/status").unwrap();
            all.lines().find(|l| l.starts_with(what)).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        let files = || std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|f| std::fs::read_link(f.ok()?.path()).ok());
        let echo = echo_on("60.1.0.1:0").await.0;
        let mut after = vec![];
        for round in 0..12 {
            let up = open(if round % 2 == 0 { json!({"bridge": "none"}) } else { own(&[line(1, "obfs4"), line(2, "webtunnel")]) }, &fresh()).await.unwrap();
            ask(up.exit(), echo, 1_000_000).await.unwrap();
            drop(up);
            tokio::time::sleep(SECOND * 3 / 2).await;
            after.push((status("VmRSS:") / 1024, files().count()));
        }
        println!("     MB and files after each: {after:?}");
        // a connection whose app is gone waits 5 s for its end
        tokio::time::sleep(SECOND * 6).await;
        assert_eq!(files().find(|f| f.to_string_lossy().contains("/state-")), None, "a folder is still taken");
        assert!(after[11].1 <= after[1].1 + 2, "files stay open");
        assert!(after[11].0 < after[3].0 + 12, "memory grows");
        println!("ok   12 times");
    }
}
