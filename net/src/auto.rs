//! Auto: the best way out of this network, for those who do not try them all by hand. Every way is opened as a connect by it would, soon
//! after one another. One counts once sites that a filter blocks open through it, and then a file is loaded through it with no other
//! one beside it, so that the ways can be compared. The best of those that are there a while after the first is the connection.
//! What was best before goes first the next time, and is taken at once while it is still as good; one that dies is replaced in the
//! same way under the running VPN.

use crate::chain::{Chain, Log, Plan};
use crate::{dns, fetch};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

/// Asked for through a way: blocked in Iran, on two networks, neither at Cloudflare, which WARP's and Argo's servers are next to
const SITES: [&str; 2] = ["https://www.youtube.com/generate_204", "https://api.telegram.org/"];
/// The file of which each way loads a part, and how much
const FILE: &str = "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb";
const PART: usize = 1_000_000;
const SECOND: Duration = Duration::from_secs(1);
const LOAD: Duration = Duration::from_secs(8);
/// Between two ways' starts: all at once are more new connections than a home router takes
const APART: Duration = Duration::from_millis(700);
/// What the ways that were good before have for themselves, and after how long the slow kinds start too
const AHEAD: Duration = Duration::from_secs(3);
const LATE: Duration = Duration::from_secs(15);
/// How long the others may still come after the first that is good
const SETTLE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 8 });
pub(crate) const WITHIN: Duration = Duration::from_secs(110);
/// The user's own configs that take part
pub const CONFIGS: usize = 10;
/// Left so soon, a connection was no good to the user, whatever was measured
const SHORT: u64 = 180;
/// How often the way is looked at, while something goes by it: a phone at rest is left alone
const ROUND: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });
/// The checks in a row that fail before another way is looked for: what mends itself has this long
const DEAD: usize = 4;
const AGAIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

const KEPT: &str = "auto.json";

/// What it does now, for the apps to show: what is tried, then the way that was found.
static SAYS: Mutex<String> = Mutex::new(String::new());

pub fn says() -> String {
    SAYS.lock().unwrap().clone()
}

/// While it lives, `says` is this connection's.
struct Says;
impl Says {
    fn now(&self, text: String) {
        *SAYS.lock().unwrap() = text;
    }
}
impl Drop for Says {
    fn drop(&mut self) {
        SAYS.lock().unwrap().clear();
    }
}

/// One way out: what a connect by it alone would have.
struct Way {
    key: String,
    name: String,
    settings: Value,
    config: String,
    within: Duration,
}

/// A way that is open, and how good it is.
struct Found {
    key: String,
    name: String,
    chain: Arc<Chain>,
    settings: Value,
    /// how many of SITES opened
    opened: usize,
    delay: Duration,
    cost: f32,
}

impl Found {
    fn better(&self, than: &Found) -> bool {
        (self.opened, -self.cost) > (than.opened, -than.cost)
    }
}

/// What is kept of a way that was the best: when it last became the connection, in seconds since 1970, and what it cost then.
#[derive(Clone, Debug, PartialEq)]
struct Before {
    key: String,
    cost: f32,
    at: u64,
}

/// The ways that take part, and after how long: each list one after the other, till one is good. `before`: the keys of what was good, the
/// last first; `last`: the key of one that has to wait.
fn ways(s: &Value, before: &[Before], last: &str) -> Ways {
    let way = |key: &str, name: &str, profile: &str, within: u64, change: &dyn Fn(&mut Value)| {
        let mut settings = s.clone();
        (settings["builtin-profile"], settings["chain-status"]) = (profile.into(), "off".into());
        change(&mut settings);
        Way { key: key.into(), name: name.into(), settings, config: String::new(), within: Duration::from_secs(within) }
    };
    let argo = |protocol: &str, spoof: bool| {
        let key = format!("argo-{protocol}{}", if spoof { "-spoof" } else { "" });
        way(&key, "Argo", "argo", 30, &|s| {
            // any server that answers, not the one the user picked
            (s["argo"]["protocol"], s["argo"]["server"]) = (protocol.into(), "".into());
            if !spoof {
                s["spoof"]["enabled"] = false.into();
                // and not at the address every install begins with, which may be blocked here: DNS has others
                if s["argo"]["ip"] == crate::argo::IP {
                    s["argo"]["ip"] = "".into();
                }
                return;
            }
            if s["spoof"]["enabled"] != true {
                let domain = s["spoof"]["domain"].as_str().filter(|d| crate::spoof::is_domain(d)).unwrap_or_default();
                s["spoof"] = json!({ "enabled": true, "http": true, "domain": domain });
            }
            // one as the user has it, one by the mode that needs nothing of the system or the server
            if protocol == "B" || s["spoof"]["mode"].is_null() {
                s["spoof"]["mode"] = "ttl".into();
            }
        })
    };
    let config = |c: &Value| {
        let (name, config) = (c["name"].as_str()?, c["config"].as_str()?);
        crate::chain::supported(config, s).ok()?;
        let digest = ring::digest::digest(&ring::digest::SHA256, config.as_bytes());
        let key = format!("config-{}", digest.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect::<String>());
        Some(Way { config: config.into(), ..way(&key, name, "", 20, &|_| {}) })
    };
    let own = |late: bool| s["auto"]["configs"].as_array().into_iter().flatten().filter(move |c| (c["late"] == true) == late).filter_map(config).map(|w| vec![w]);
    // one device's links go one after the other
    let mut mine: Vec<Vec<Way>> = vec![];
    for list in own(false).take(CONFIGS) {
        let device = crate::url_test::device(&list[0].config);
        match mine.iter_mut().find(|other| device.is_some() && crate::url_test::device(&other[0].config) == device) {
            Some(other) => other.extend(list),
            None => mine.push(list),
        }
    }
    let built_in = vec![
        // one account, which its servers know at one of the two alone
        vec![way("warp", "WARP", "warp", 20, &|_| {}), way("warp-masque", "WARP", "warp_masque", 25, &|_| {})],
        vec![argo("A", true)],
        vec![way("psiphon", "Psiphon", "psiphon", 60, &|_| {})],
        vec![argo("B", true)],
        vec![argo("A", false)],
        vec![argo("B", false)],
    ];
    // the two kinds take turns
    let mut soon: Vec<_> = built_in.into_iter().enumerate().map(|(i, list)| (2 * i, list)).chain(mine.into_iter().enumerate().map(|(i, list)| (2 * i + 1, list))).collect();
    soon.sort_by_key(|(turn, _)| *turn);
    let mut soon: Vec<Vec<Way>> = soon.into_iter().map(|(_, list)| list).collect();
    let mut late: Vec<Vec<Way>> = vec![vec![way("tor", "Tor", "tor", 95, &|_| {})]];
    late.extend(own(true));
    let rank = |way: &Way| before.iter().position(|b| b.key == way.key).unwrap_or(usize::MAX);
    soon.append(&mut late.extract_if(.., |list| list.iter().any(|w| rank(w) < usize::MAX)).collect());
    late.append(&mut soon.extract_if(.., |list| list.len() == 1 && list[0].key == last).collect());
    for list in &mut soon {
        list.sort_by_key(|w| (w.key == last, rank(w)));
    }
    soon.sort_by_key(|list| rank(&list[0]));
    let known = soon.iter().take_while(|list| rank(&list[0]) < usize::MAX).count();
    let ahead = if known > 0 { AHEAD } else { Duration::ZERO };
    let start = |i: usize| APART * i as u32 + if i < known { Duration::ZERO } else { ahead };
    let soon = soon.into_iter().enumerate().map(|(i, list)| (start(i), list)).collect::<Vec<_>>();
    soon.into_iter().chain(late.into_iter().enumerate().map(|(i, list)| (LATE + APART * i as u32, list))).collect()
}

/// The ways that take part, each list of them one after another, and after how long.
type Ways = Vec<(Duration, Vec<Way>)>;

/// What a race takes: the settings of the connect, its sockets, the app's folder and its log.
struct Race {
    settings: Value,
    sockets: dns::Ways,
    data: PathBuf,
    log: Log,
    says: Says,
    ways: fn(&Value, &[Before], &str) -> Ways,
    sites: [String; 2],
    file: String,
}

impl Race {
    /// The best way there is now. `last`: one that gets its turn after the others.
    async fn find(&self, before: &[Before], last: &str) -> Result<Found, String> {
        // the one file at a time, and the names of what is tried
        let (alone, tried) = (Semaphore::new(1), Mutex::new(Vec::<String>::new()));
        let mut racing: FuturesUnordered<_> = (self.ways)(&self.settings, before, last).into_iter().map(|(after, list)| {
            let (alone, tried) = (&alone, &tried);
            async move {
                tokio::time::sleep(after).await;
                let mut why = String::new();
                for way in list {
                    {
                        let mut tried = tried.lock().unwrap();
                        tried.retain(|name| *name != way.name);
                        tried.push(way.name.clone());
                        self.says.now(format!("Trying {}…", tried.iter().rev().take(3).cloned().collect::<Vec<_>>().join(", ")));
                    }
                    let name = format!("{} ({})", way.name, way.key);
                    match self.open(way, alone).await {
                        Ok(found) => return Ok(found),
                        Err(e) => why = format!("{name}: {e}"),
                    }
                    (self.log)(1, format!("Auto: {why}"));
                }
                Err(why)
            }
        }).collect();
        let (mut best, mut until): (Option<Found>, _) = (None, None);
        loop {
            let settled = async {
                match until {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let found = tokio::select! {
                biased;
                came = racing.next() => match came {
                    Some(Ok(found)) => found,
                    Some(Err(_)) => continue,
                    None => break,
                },
                _ = settled => break,
            };
            (self.log)(2, format!("Auto: {} ({}): {} ms, cost {:.1}, {} of {} sites", found.name, found.key, found.delay.as_millis(), found.cost, found.opened, self.sites.len()));
            // as good as when it was the best of all: nothing to wait for
            let whole = found.opened == self.sites.len();
            let again = whole && before.iter().any(|b| b.key == found.key && found.cost <= b.cost * 1.5 + 1.0);
            let left = match best.take() {
                Some(was) if !found.better(&was) => {
                    best = Some(was);
                    Some(found)
                }
                was => {
                    best = Some(found);
                    was
                }
            };
            if let Some(left) = left {
                tokio::spawn(async move { left.chain.goodbye().await });
            }
            if again {
                break;
            }
            // one that does not open them all has the others come for longer
            let at = tokio::time::Instant::now() + if whole { SETTLE } else { 3 * SETTLE };
            until = Some(until.map_or(at, |was: tokio::time::Instant| was.min(at)));
        }
        best.ok_or_else(|| "Auto: no way out of this network works now. Check that the internet is there, and try again.".into())
    }

    async fn open(&self, way: Way, alone: &Semaphore) -> Result<Found, String> {
        let plan = Plan::single(&way.settings, &way.config);
        let opening = Chain::open(&plan, self.sockets.clone(), &self.data, self.log.clone());
        let chain = tokio::time::timeout(way.within, opening).await.map_err(|_| format!("not open in {} s", way.within.as_secs()))??;
        let judged = self.judge(&chain, &way.settings, alone).await;
        if judged.is_err() {
            let chain = chain.clone();
            tokio::spawn(async move { chain.goodbye().await });
        }
        let (opened, delay, cost) = judged?;
        Ok(Found { key: way.key, name: way.name, chain, settings: way.settings, opened, delay, cost })
    }

    /// How many of the sites open through it, the delay, and what it costs: seconds, the fewer the better.
    async fn judge(&self, chain: &Chain, settings: &Value, alone: &Semaphore) -> Result<(usize, Duration, f32), String> {
        let ask = |i: usize| crate::url_test::through(&chain.exit, settings, &self.sites[i], 10 * SECOND);
        let (one, two) = tokio::join!(ask(0), ask(1));
        let delays: Vec<Duration> = [&one, &two].into_iter().flatten().copied().collect();
        let Some(&delay) = delays.iter().max() else { return Err(one.unwrap_err()) };
        let _alone = alone.acquire().await;
        let (way, began) = (fetch::Way::Through { exit: &chain.exit, settings, hello: crate::tls::hello("chrome") }, Instant::now());
        let part = fetch::get(&way, &self.file, &[("range", format!("bytes=0-{}", PART - 1))], LOAD).await;
        // one that is slower than that is told from the others by its delay
        let load = if part.is_ok_and(|(_, _, body)| body.len() >= PART) { began.elapsed() } else { 2 * LOAD };
        // a page takes several round trips
        Ok((delays.len(), delay, 4.0 * delay.as_secs_f32() + load.as_secs_f32()))
    }

    /// Keeps to the way found, and looks for another once it is dead: until the connection is over.
    async fn keep(self, auto: Weak<Chain>, mut found: Found) {
        let mut failed = 0;
        loop {
            tokio::time::sleep(if failed == 0 { ROUND } else { AGAIN }).await;
            match auto.upgrade() {
                None => return,
                Some(auto) if failed == 0 && !auto.used.swap(false, Ordering::Relaxed) => continue,
                _ => {}
            }
            let answered = crate::url_test::through(&found.chain.exit, &found.settings, &self.sites[failed % 2], 10 * SECOND).await;
            // with no network none answers, and there is none to look for
            if answered.is_ok() || !self.network().await {
                failed = 0;
                continue;
            }
            failed += 1;
            if failed < DEAD {
                continue;
            }
            (self.log)(3, format!("Auto: {} is dead: {}", found.name, answered.unwrap_err()));
            let next = tokio::time::timeout(WITHIN, self.find(&[], &found.key)).await;
            let Some(auto) = auto.upgrade() else { return };
            match next {
                Ok(Ok(next)) => {
                    self.is(&next);
                    let was = std::mem::replace(&mut found, next);
                    auto.goes_by(found.chain.clone());
                    was.chain.goodbye().await;
                    failed = 0;
                }
                _ => self.says.now(format!("{}, which does not answer", found.name)),
            }
        }
    }

    async fn network(&self) -> bool {
        let to = std::net::SocketAddr::from(([1, 1, 1, 1], 443));
        match (self.sockets.udp)(to) {
            Ok(socket) => socket.connect(to).await.is_ok(),
            Err(_) => false,
        }
    }

    /// `found` is the connection now.
    fn is(&self, found: &Found) {
        self.says.now(format!("{} · {} ms", found.name, found.delay.as_millis()));
        let mut kept = before(&self.data);
        kept.retain(|b| b.key != found.key);
        kept.insert(0, Before { key: found.key.clone(), cost: found.cost, at: now() });
        kept.truncate(3);
        if !self.data.as_os_str().is_empty() {
            let kept: Vec<_> = kept.into_iter().map(|b| (b.key, b.cost, b.at)).collect();
            let _ = std::fs::write(self.data.join(KEPT), json!(kept).to_string());
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn before(data: &Path) -> Vec<Before> {
    let kept: Vec<(String, f32, u64)> = std::fs::read(data.join(KEPT)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    kept.into_iter().map(|(key, cost, at)| Before { key, cost, at }).collect()
}

/// The connection of the profile Auto.
pub(crate) fn open(plan: &Plan, sockets: dns::Ways, data: &Path, log: Log) -> Pin<Box<dyn Future<Output = Result<Arc<Chain>, String>> + Send>> {
    begin(Race { settings: plan.settings.clone(), sockets, data: data.into(), log, says: Says, ways, sites: SITES.map(str::to_string), file: FILE.into() })
}

fn begin(race: Race) -> Pin<Box<dyn Future<Output = Result<Arc<Chain>, String>> + Send>> {
    Box::pin(async move {
        race.says.now("Looking for the best way…".into());
        let mut before = before(&race.data);
        // off and on again at once: another one is wanted
        let last = before.first().filter(|b| now().abs_diff(b.at) < SHORT).map_or(String::new(), |b| b.key.clone());
        before.retain(|b| b.key != last);
        let found = tokio::time::timeout(WITHIN, race.find(&before, &last)).await.map_err(|_| "Auto: no way out of this network was found in time. Try again.")??;
        race.is(&found);
        let (auto, over) = Chain::by(found.chain.clone());
        let kept = race.keep(Arc::downgrade(&auto), found);
        // over, nothing of it goes on: neither a race nor what it says
        tokio::spawn(async move { tokio::select! { _ = over => {}, _ = kept => {} } });
        Ok(auto)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn head(tcp: &mut TcpStream) -> Option<String> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.ok()?);
        }
        String::from_utf8(head).ok()
    }

    /// A site that answers a HEAD and gives the part of a file asked for.
    async fn site() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    while let Some(head) = head(&mut tcp).await {
                        let body = if head.starts_with("GET") { vec![7; PART] } else { vec![] };
                        let says = if body.is_empty() { "204 No Content\r\n".into() } else { format!("206 Partial Content\r\nContent-Length: {PART}\r\n") };
                        if tcp.write_all(&[format!("HTTP/1.1 {says}\r\n").as_bytes(), &body].concat()).await.is_err() { return }
                    }
                });
            }
        });
        format!("http://{at}/")
    }

    /// An HTTP proxy that takes `delay` ms for each request and passes `rate` KB a second, but not to `not`; while `lives`.
    async fn proxy(name: &str, delay: u64, rate: usize, not: &str) -> (Value, Arc<AtomicBool>) {
        let (listener, lives) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), Arc::new(AtomicBool::new(true)));
        let port = listener.local_addr().unwrap().port();
        let (alive, not) = (lives.clone(), not.to_string());
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let (alive, not) = (alive.clone(), not.clone());
                tokio::spawn(async move {
                    let to = head(&mut tcp).await?.split(' ').nth(1)?.to_string();
                    if !alive.load(Ordering::Relaxed) || !not.is_empty() && not.contains(&to) { return None }
                    let up = TcpStream::connect(to).await.ok()?;
                    tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.ok()?;
                    let ((mut from, mut back), (mut answers, mut asks)) = (tcp.into_split(), up.into_split());
                    tokio::spawn(async move {
                        let mut buf = vec![0; 4096];
                        while let Ok(n @ 1..) = from.read(&mut buf).await {
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                            asks.write_all(&buf[..n]).await.ok()?;
                        }
                        Some(())
                    });
                    let mut buf = vec![0; 16 << 10];
                    while let Ok(n @ 1..) = answers.read(&mut buf).await {
                        tokio::time::sleep(Duration::from_micros((n * 1000 / rate) as u64)).await;
                        back.write_all(&buf[..n]).await.ok()?;
                    }
                    Some(())
                });
            }
        });
        let config = json!({"outbounds": [{"type": "http", "server": "127.0.0.1", "server_port": port}]}).to_string();
        (json!({ "name": name, "config": config }), lives)
    }

    /// The user's own configs alone: the others would go out to the internet.
    fn own(s: &Value, before: &[Before], last: &str) -> Ways {
        let mut all = ways(s, before, last);
        all.retain(|(_, list)| list[0].key.starts_with("config-"));
        let first = all[0].0;
        all.iter_mut().for_each(|w| w.0 -= first);
        all
    }

    fn race(configs: &[&Value], data: &Path, site: &str, other: &str) -> Race {
        let sites = [site.to_string(), other.to_string()];
        Race { settings: json!({"auto": {"configs": configs}}), sockets: dns::Ways::plain(), data: data.into(), log: crate::chain::quiet(), says: Says, ways: own, sites, file: site.into() }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_best_way_is_found_kept_and_replaced() {
        #[cfg(windows)]
        let _ticks = crate::windows::Ticks::fine();
        let data = std::env::temp_dir().join(format!("jiyu-auto-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let (one, two) = (site().await, site().await);
        let far = proxy("far", 150, 90_000, "").await.0;
        let narrow = proxy("narrow", 20, 500, "").await.0;
        let half = proxy("half", 10, 90_000, &two).await.0;
        let (good, lives) = proxy("good", 40, 90_000, "").await;
        let refused = json!({"name": "refused", "config": json!({"outbounds": [{"type": "http", "server": "127.0.0.1", "server_port": 1}]}).to_string()});
        let all = [&half, &refused, &narrow, &far, &good];
        let at = |auto: &Arc<Chain>| auto.now().exit.parts().unwrap().1.addresses[0].port();
        let port = |c: &Value| serde_json::from_str::<Value>(c["config"].as_str().unwrap()).unwrap()["outbounds"][0]["server_port"].as_u64().unwrap() as u16;

        // neither the first that answers, nor the one with the least delay, nor one that opens a part of the sites
        let auto = begin(race(&all, &data, &one, &two)).await.unwrap();
        assert_eq!(at(&auto), port(&good), "{}", says());
        assert!(says().starts_with("good · "), "{}", says());

        // it dies: another takes its place, in the connection there is
        lives.store(false, Ordering::Relaxed);
        let began = Instant::now();
        while at(&auto) == port(&good) {
            assert!(began.elapsed() < Duration::from_secs(60), "{}", says());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(at(&auto), port(&far), "{}", says());
        lives.store(true, Ordering::Relaxed);
        drop(auto);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(says(), "", "the connection is over");

        // the next time what was good is taken at once, though it is the last of them
        let kept = |at: u64| std::fs::write(data.join(KEPT), json!([[key(&good), 1.0, at]]).to_string()).unwrap();
        kept(now() - 1000);
        let began = Instant::now();
        let auto = begin(race(&all, &data, &one, &two)).await.unwrap();
        assert!(at(&auto) == port(&good) && began.elapsed() < AHEAD, "{:?}: {}", began.elapsed(), says());
        drop(auto);

        // off and on again at once: another
        kept(now() - 5);
        assert_ne!(at(&begin(race(&all, &data, &one, &two)).await.unwrap()), port(&good));

        // nothing works
        let why = begin(race(&[&refused], &data, &one, &two)).await.err().unwrap();
        assert!(why.contains("no way out"), "{why}");
        std::fs::remove_dir_all(data).unwrap();
    }

    /// On the internet, by this device's own network (a VPN that runs takes it): WAYS= the keys that take part ("argo-A,psiphon"),
    /// SETTINGS= more of the settings, as JSON.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "the internet"]
    async fn live() {
        fn some(s: &Value, before: &[Before], last: &str) -> Ways {
            let mut all = ways(s, before, last);
            if let Ok(keys) = std::env::var("WAYS") {
                all.retain(|(_, list)| keys.split(',').any(|key| key == list[0].key));
            }
            all
        }
        let data = std::env::temp_dir().join(format!("jiyu-auto-live-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let start = Instant::now();
        let log: Log = Arc::new(move |level, text| if level > 0 && text.starts_with("Auto") { println!("{:5.1} s  {text}", start.elapsed().as_secs_f32()) });
        for _ in 0..2 {
            let mut settings = json!({"region": "ir", "argo": {"network": "public"}});
            let more: Value = serde_json::from_str(&std::env::var("SETTINGS").unwrap_or("{}".into())).unwrap();
            settings.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            let race = Race { settings, sockets: dns::Ways::plain(), data: data.clone(), log: log.clone(), says: Says, ways: some, sites: SITES.map(str::to_string), file: FILE.into() };
            let made = begin(race).await.map(|_| says());
            println!("{:5.1} s  {made:?}", start.elapsed().as_secs_f32());
            // as if it had been on for long
            let mut kept = before(&data);
            kept.iter_mut().for_each(|b| b.at -= 1000);
            let kept: Vec<_> = kept.into_iter().map(|b| (b.key, b.cost, b.at)).collect();
            std::fs::write(data.join(KEPT), json!(kept).to_string()).unwrap();
        }
        std::fs::remove_dir_all(data).unwrap();
    }

    fn key(config: &Value) -> String {
        ways(&json!({"auto": {"configs": [config]}}), &[], "").into_iter().flat_map(|(_, list)| list).find(|w| w.key.starts_with("config-")).unwrap().key
    }

    #[test]
    fn who_starts_when() {
        let config = |name: &str, late: bool| json!({"name": name, "late": late, "config": json!({"outbounds": [{"type": "socks", "server": name, "server_port": 9}]}).to_string()});
        let s = json!({"auto": {"configs": [config("a.test", false), config("b.test", true), {"name": "none", "config": "{}"}]}});
        let keys = |before: &[&str], last: &str| {
            let before: Vec<_> = before.iter().map(|key| Before { key: key.to_string(), cost: 1.0, at: 0 }).collect();
            let all = ways(&s, &before, last);
            assert!(all.iter().is_sorted_by_key(|w| w.0));
            all.into_iter().map(|(after, list)| (after, list.into_iter().map(|w| if w.config.is_empty() { w.key } else { w.name }).collect::<Vec<_>>().join("+"))).collect::<Vec<_>>()
        };
        let names = |all: &[(Duration, String)]| all.iter().map(|w| w.1.clone()).collect::<Vec<_>>().join(" ");
        let new = keys(&[], "");
        assert_eq!(names(&new), "warp+warp-masque a.test argo-A-spoof psiphon argo-B-spoof argo-A argo-B tor b.test");
        assert!(new[0].0.is_zero() && new[1].0 == APART && new[7].0 == LATE);
        // what was good before, a slow kind too, then a while later the others
        let again = keys(&["tor", "warp-masque"], "");
        assert_eq!(names(&again), "tor warp-masque+warp a.test argo-A-spoof psiphon argo-B-spoof argo-A argo-B b.test");
        assert!(again[1].0 == APART && again[2].0 >= AHEAD);
        // one the user left at once: after the others
        assert_eq!(names(&keys(&[], "psiphon")), "warp+warp-masque a.test argo-A-spoof argo-B-spoof argo-A argo-B tor b.test psiphon");
        assert_eq!(names(&keys(&[], "warp")).split(' ').next(), Some("warp-masque+warp"));
        // two links of one device: never at once
        let key = format!("{}=", "A".repeat(43));
        let link = |way: &str| json!({"name": way, "config": json!({"endpoints": [{"type": "wireguard", "address": ["10.0.0.2/32"], "private_key": key,
            "stealth": {"way": way}, "peers": [{"address": "192.0.2.1", "port": 1, "public_key": key}]}]}).to_string()});
        let own = ways(&json!({"auto": {"configs": [link("udp"), config("a.test", false), link("tcp")]}}), &[], "");
        assert_eq!(own[1].1.iter().map(|w| &w.name[..]).collect::<Vec<_>>(), ["udp", "tcp"]);
        assert_eq!(own[3].1[0].name, "a.test");
        // the spoof of its own asks for the name the user set, where one is
        let of = |key: &str, s: Value| ways(&s, &[], "").into_iter().flat_map(|(_, list)| list).find(|w| w.key == key).unwrap().settings;
        let spoof = |s: Value| of("argo-A-spoof", s)["spoof"].clone();
        assert_eq!(spoof(json!({})), json!({"enabled": true, "mode": "ttl", "http": true, "domain": ""}));
        assert_eq!(spoof(json!({"spoof": {"domain": "a.ir"}}))["domain"], "a.ir");
        let mine = json!({"spoof": {"enabled": true, "mode": "seq", "domain": "b.ir"}, "argo": {"ip": crate::argo::IP}});
        assert_eq!(spoof(mine.clone()), mine["spoof"]);
        let (b, without) = (of("argo-B-spoof", mine.clone()), of("argo-B", mine));
        assert_eq!((&b["spoof"]["mode"], &b["argo"]["ip"]), (&json!("ttl"), &json!(crate::argo::IP)));
        assert_eq!((&without["spoof"]["enabled"], &without["argo"]["ip"]), (&json!(false), &json!("")));
    }
}
