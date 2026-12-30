//! Tor. Its circuits, guards and directory are the Tor Project's own (`arti.rs`); the ways to a bridge are here.

mod arti;
pub mod bridges;
#[cfg(debug_assertions)]
mod lab;
mod obfs4;
mod snowflake;
mod web;

use crate::chain::Hop;
use crate::front::Net;
use crate::pool::Buffer;
use crate::relay::{Opening, Protocol, Target};
use crate::v2ray::Outbound;
use bridges::{Line, Way};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use crate::sealed::shuffle;
use serde_json::Value;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tor_proto::channel::Channel;

/// How a bridge is chosen: what `bridge` says, and its name on the page
pub const CHOICES: [(&str, &str); 8] = [
    ("auto", "Auto"), ("none", "None"), ("webtunnel", "WebTunnel"), ("obfs4", "obfs4"), ("snowflake", "Snowflake"), ("meek_lite", "meek"), ("conjure", "Conjure"), ("custom", "My own"),
];
/// The countries an exit may be asked for in, as `exit` says them, and their names: those with more than a few exits (2026-12-24)
pub const EXITS: [(&str, &str); 31] = [
    ("", "Automatic"), ("at", "Austria"), ("ba", "Bosnia and Herzegovina"), ("bg", "Bulgaria"), ("ca", "Canada"), ("cz", "Czechia"), ("dk", "Denmark"),
    ("fi", "Finland"), ("fr", "France"), ("de", "Germany"), ("hk", "Hong Kong"), ("hu", "Hungary"), ("is", "Iceland"), ("id", "Indonesia"), ("it", "Italy"),
    ("lt", "Lithuania"), ("lu", "Luxembourg"), ("my", "Malaysia"), ("md", "Moldova"), ("nl", "Netherlands"), ("no", "Norway"), ("pl", "Poland"),
    ("ro", "Romania"), ("rs", "Serbia"), ("sg", "Singapore"), ("za", "South Africa"), ("se", "Sweden"), ("ch", "Switzerland"), ("ua", "Ukraine"),
    ("gb", "United Kingdom"), ("us", "United States"),
];
/// How long the first connect may take: a way in is searched for, then the directory (3 MB) comes by it
pub const FIRST: Duration = Duration::from_secs(110);
/// How long a connection waits for a way in, once there was one
const TUNNEL: Duration = Duration::from_secs(90);
/// The search: how long after one bridge the next is tried beside it, and how many at once at most
const NEXT: Duration = Duration::from_millis(400);
const AT_ONCE: usize = 10;
/// How many bridges Arti gets
const MOST: usize = 3;
/// How long the last steps to a way in may take, each
const SETTLE: Duration = Duration::from_secs(10);
/// With none that answers, how long till they are all tried again, and at most
const AGAIN: Duration = Duration::from_secs(3);
const AGAIN_MOST: Duration = Duration::from_secs(30);
/// Bridges older than this are asked for anew at once; younger than that, not at all
const OLD: Duration = Duration::from_secs(24 * 3600);
const YOUNG: Duration = Duration::from_secs(3600);
/// Any address of the internet: no packet goes there
const ANYWHERE: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
/// Its folder, in the app's or the service's, and files of it: the bridges of Tor's service, and what worked, the last first
pub const FOLDER: &str = "tor";
const BRIDGES: &str = "bridges";
const WORKED: &str = "worked";

/// Where it runs.
pub struct Place {
    pub hop: Hop,
    pub servers: [Arc<crate::dns::Client>; 2],
    /// what it keeps: guards, the directory, bridges
    pub data: PathBuf,
    pub log: crate::chain::Log,
}

/// How a bridge is chosen.
#[derive(Clone, Debug, PartialEq)]
enum Choice {
    /// Whatever gets through, Tor's own relays too
    Auto,
    /// Tor's own relays alone
    None,
    Only(Way),
    These(Vec<Line>),
}

impl Choice {
    fn of(own: &Value) -> Result<Choice, String> {
        let bridge = own["bridge"].as_str().unwrap_or_default();
        Ok(match bridge {
            "" | "auto" => Choice::Auto,
            "none" => Choice::None,
            "custom" => {
                let lines = lines(&own["lines"])?;
                if lines.is_empty() {
                    return Err("Tor: add a bridge of your own".into());
                }
                Choice::These(lines)
            }
            _ => Choice::Only(Way::ALL.iter().find(|w| w.1 == bridge).ok_or_else(|| format!("Tor: no such kind of bridge: {bridge}"))?.0),
        })
    }
}

/// The country its exits are to be in; none: any.
fn exit(own: &Value) -> Result<Option<tor_geoip::CountryCode>, String> {
    match own["exit"].as_str().unwrap_or_default() {
        "" => Ok(None),
        code => code.parse().map(Some).map_err(|e| format!("Tor: {e}")),
    }
}

/// The bridges in a text, one a line.
fn lines(text: &Value) -> Result<Vec<Line>, String> {
    text.as_str().unwrap_or_default().lines().filter(|l| !l.trim().is_empty()).map(str::parse).collect()
}

/// Whether a config of the type `tor`, or the settings of it, can run.
pub fn check(own: &Value) -> Result<(), String> {
    if let Some(key) = own.as_object().into_iter().flatten().map(|(key, _)| key).find(|k| !["type", "tag", "bridge", "lines", "exit"].contains(&k.as_str())) {
        return Err(format!("Tor's {key} is not supported"));
    }
    Choice::of(own).and_then(|_| exit(own)).map(drop)
}

/// The bridges of Tor's service that `fetch`, or a client of the folder, has got: their lines, and how many there are of each kind.
pub fn fetched(folder: &Path) -> (String, String) {
    let lines = std::fs::read_to_string(folder.join(FOLDER).join(BRIDGES)).unwrap_or_default();
    let all: Vec<Way> = lines.lines().filter_map(|l| Some(l.parse::<Line>().ok()?.way)).collect();
    let kinds = Way::ALL.iter().map(|w| (w.0, w.2)).chain([(Way::Plain, "with nothing around them")]);
    let count = |(way, name)| { let n = all.iter().filter(|w| **w == way).count(); (n > 0).then(|| format!("{n} {name}")) };
    (lines, kinds.filter_map(count).collect::<Vec<_>>().join(", "))
}

/// Gets the bridges of every kind that Tor's service gives now, into the folder of the app's own.
pub async fn fetch(settings: &Value, folder: &Path) -> Result<(), String> {
    let ways = crate::dns::Ways::plain();
    let net = net(settings, Hop::direct(ways.clone()), crate::dns::Client::both(settings, &ways)?)?;
    let all = tokio::time::timeout(Duration::from_secs(60), bridges::official(&net, settings["region"].as_str().unwrap_or_default())).await.map_err(|_| "Tor's service did not answer")??;
    write(&folder.join(FOLDER), BRIDGES, &all)
}

/// How what is outside its circuits is reached.
fn net(settings: &Value, hop: Hop, servers: [Arc<crate::dns::Client>; 2]) -> Result<Net, String> {
    let hello = crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or_default());
    // it goes past a filter by bridges, many at once, each made for one: no spoof
    Ok(Net { hop, servers, hello, tricks: crate::fragment::Tricks { spoof: None, ..crate::fragment::Tricks::from_settings(settings, false)? } })
}

/// A file of its folder, whole or not at all.
fn write(folder: &Path, file: &str, lines: &[Line]) -> Result<(), String> {
    let (new, text) = (folder.join(format!(".{file}")), lines.iter().map(|l| format!("{l}\n")).collect::<String>());
    std::fs::create_dir_all(folder).and_then(|()| std::fs::write(&new, text)).and_then(|()| std::fs::rename(&new, folder.join(file))).map_err(|e| format!("The bridges are not kept: {e}"))
}

/// The better kinds are the faster ones, a relay of Tor's own before every bridge; those of a kind are used together.
fn rank(line: &Line) -> usize {
    match line.way {
        Way::Plain => 0,
        Way::WebTunnel | Way::Obfs4 => 1,
        Way::Snowflake | Way::Conjure => 2,
        Way::Meek => 3,
    }
}
/// How long after the first of each rank another may take that is better, or as good
const PATIENCE: [Duration; 4] = [Duration::from_millis(400), Duration::from_millis(500), Duration::from_secs(3), Duration::from_secs(5)];

/// Those that answer, the best kind of them: another is tried every `NEXT` till one does, and a better kind than that then gets a
/// little more time. `more`: others, which go first once they are there. None: none answered.
async fn race<T, F: Future<Output = io::Result<(Line, T)>>>(first: Vec<Line>, more: impl Future<Output = Vec<Line>>, reach: impl Fn(Line) -> F, failed: impl Fn(&Line, io::Error)) -> Vec<(Line, T)> {
    let mut seen = first.clone();
    let (mut queue, mut running, mut found) = (VecDeque::from(first), FuturesUnordered::new(), vec![]);
    let mut more = std::pin::pin!(more.fuse());
    let (mut waits, mut tick) = (true, tokio::time::interval(NEXT));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut until = std::pin::pin!(tokio::time::sleep(Duration::MAX));
    while found.len() < MOST && (waits || !queue.is_empty() || !running.is_empty()) {
        tokio::select! {
            Some((line, made)) = running.next() => match made {
                Ok(there) => {
                    let end = Instant::now() + PATIENCE[rank(&line)];
                    if found.is_empty() || end < until.deadline() {
                        until.as_mut().reset(end);
                    }
                    found.push(there);
                }
                Err(e) => failed(&line, e),
            },
            _ = tick.tick(), if !queue.is_empty() && running.len() < AT_ONCE => {
                let line = queue.pop_front().expect("asked above");
                let made = reach(line.clone());
                running.push(async move { (line, made.await) });
            }
            new = &mut more, if waits => {
                waits = false;
                for line in new.into_iter().rev() {
                    if !seen.iter().any(|s| s.is(&line)) {
                        seen.push(line.clone());
                        queue.push_front(line);
                    }
                }
            }
            () = &mut until, if !found.is_empty() => break,
        }
    }
    let best = found.iter().map(|(line, _)| rank(line)).min();
    found.retain(|(line, _)| Some(rank(line)) == best);
    found
}

/// What looks for a way in.
struct Finder {
    net: Net,
    data: PathBuf,
    log: crate::chain::Log,
    choice: Choice,
    /// bridges that the app has got
    given: Vec<Line>,
    country: String,
    ways: Arc<arti::Ways>,
    /// how many did not answer, and the last one's reason
    failed: Mutex<(usize, String)>,
    /// whether the way in is by relays that are for everybody's first steps, and Tor's choice of others is still to come
    first_steps: AtomicBool,
}

impl Finder {
    fn new(own: &Value, settings: &Value, place: Place) -> Result<Finder, String> {
        let net = net(settings, place.hop, place.servers)?;
        let given = lines(&settings["unblocker"]["tor"]["fetched"]).unwrap_or_default();
        let ways = arti::Ways::new(net.clone(), place.log.clone());
        Ok(Finder { choice: Choice::of(own)?, given, country: settings["region"].as_str().unwrap_or_default().into(), ways, failed: Mutex::default(), first_steps: AtomicBool::new(false), net, data: place.data, log: place.log })
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.data.join(name)).unwrap_or_default()
    }

    /// What worked, the last first.
    fn worked(&self) -> Vec<Line> {
        self.file(WORKED).lines().filter_map(|l| l.parse().ok()).collect()
    }

    /// The ways in there are, what worked last first.
    fn known(&self) -> Vec<Line> {
        let mut worked = self.worked();
        let mut fetched: Vec<Line> = self.file(BRIDGES).lines().filter_map(|l| l.parse().ok()).chain(self.given.iter().cloned()).collect();
        shuffle(&mut fetched);
        let of = |way: Way| -> VecDeque<Line> {
            let mut built_in = bridges::built_in(way);
            shuffle(&mut built_in);
            fetched.iter().filter(|l| l.way == way).cloned().chain(built_in).collect()
        };
        let mut relays: VecDeque<Line> = network().fallback_caches().iter().filter_map(bridges::relay).collect();
        shuffle(relays.make_contiguous());
        relays.truncate(30);
        let others: Vec<Line> = match &self.choice {
            Choice::None => {
                worked.retain(|w| w.way == Way::Plain);
                relays.into()
            }
            Choice::These(lines) => {
                worked.retain(|w| lines.iter().any(|l| l.is(w)));
                lines.clone()
            }
            Choice::Only(way) => {
                worked.retain(|w| w.way == *way);
                of(*way).into()
            }
            Choice::Auto => {
                worked.truncate(MOST);
                // two relays, then one of each kind in turn
                let mut all: Vec<Line> = relays.drain(..2.min(relays.len())).collect();
                relays.truncate(4);
                let mut kinds: Vec<_> = Way::ALL.iter().map(|w| of(w.0)).chain([relays, of(Way::Plain)]).collect();
                while kinds.iter().any(|k| !k.is_empty()) {
                    all.extend(kinds.iter_mut().filter_map(VecDeque::pop_front));
                }
                all
            }
        };
        let mut all: Vec<Line> = vec![];
        worked.into_iter().chain(others).for_each(|line| if !all.iter().any(|l| l.is(&line)) { all.push(line) });
        all
    }

    /// Bridges from Tor's own service, where those there are old, or do not answer.
    async fn more(&self) -> Vec<Line> {
        let wants = |l: &Line| match &self.choice {
            Choice::Auto => true,
            Choice::Only(way) => l.way == *way,
            _ => false,
        };
        if !matches!(self.choice, Choice::Auto | Choice::Only(Way::Obfs4 | Way::WebTunnel)) {
            return vec![];
        }
        let age = std::fs::metadata(self.data.join(BRIDGES)).and_then(|m| m.modified()).ok().and_then(|at| at.elapsed().ok()).unwrap_or(OLD);
        if age < YOUNG {
            return vec![];
        }
        // where Tor's relays or a bridge there is answer at once, nobody is asked
        tokio::time::sleep(if age < OLD { Duration::from_secs(10) } else { Duration::from_millis(1500) }).await;
        match bridges::official(&self.net, &self.country).await {
            Ok(all) => {
                // lost, they are asked for again
                let _ = write(&self.data, BRIDGES, &all);
                (self.log)(2, format!("Tor: {} bridges from its own service", all.len()));
                all.into_iter().filter(wants).collect()
            }
            Err(e) => {
                (self.log)(3, format!("Tor: no new bridges: {e}"));
                vec![]
            }
        }
    }

    /// The ways in that answer now, for Arti to go by. It ends once there is one.
    async fn search(&self) -> Vec<Line> {
        let (began, mut again) = (Instant::now(), AGAIN);
        *self.failed.lock().unwrap() = Default::default();
        let count = |line: &Line, e: io::Error| {
            (self.log)(1, format!("Tor: {}: {e}", line.name()));
            let mut failed = self.failed.lock().unwrap();
            *failed = (failed.0 + 1, format!("{}: {e}", line.name()));
        };
        loop {
            let found = tokio::select! {
                found = race(self.known(), self.more(), |line| self.ways.reach(line), count) => found,
                () = self.net.hop.moved(ANYWHERE) => {
                    again = AGAIN;
                    continue;
                }
            };
            if !found.is_empty() {
                let before = self.worked();
                self.first_steps.store(found.iter().all(|(l, _)| l.way == Way::Plain && !before.iter().any(|b| b.is(l))) && !matches!(self.choice, Choice::These(_)), Relaxed);
                let names: Vec<_> = found.iter().map(|(line, _)| line.name()).collect();
                (self.log)(2, format!("Tor: by {} in {:.1} s, {} others tried", names.join(", "), began.elapsed().as_secs_f32(), self.failed.lock().unwrap().0));
                return self.take(found);
            }
            tokio::select! {
                () = tokio::time::sleep(again) => again = (again * 2).min(AGAIN_MOST),
                () = self.net.hop.moved(ANYWHERE) => again = AGAIN,
            }
        }
    }

    /// Keeps them for the next time, and their channels for Arti, to which a bridge has one way.
    fn take(&self, mut found: Vec<(Line, Arc<Channel>)>) -> Vec<Line> {
        let mut seen = vec![];
        found.retain(|(line, _)| {
            let new = !line.ids.iter().any(|id| seen.contains(id));
            seen.extend(line.ids.iter().cloned());
            new
        });
        let lines: Vec<Line> = found.iter().map(|(line, _)| line.clone()).collect();
        let before = self.worked().into_iter().filter(|b| !lines.iter().any(|l| l.is(b)));
        // lost, the next search begins from nothing
        let _ = write(&self.data, WORKED, &lines.iter().cloned().chain(before).take(8).collect::<Vec<_>>());
        *self.ways.ready.lock().unwrap() = found.into_iter().map(|(line, channel)| (line.key(), channel)).collect();
        lines
    }

    /// The last step to a way in, once the directory is there: relays of everybody's first steps give way to those that Tor itself would
    /// put at the front of paths, of which some answer here; and one has to tell of itself.
    async fn settle(&self, client: &arti::Client) {
        if self.first_steps.swap(false, Relaxed) && let Ok(found) = tokio::time::timeout(SETTLE, self.guards(client)).await && !found.is_empty() {
            if let Err(e) = client.use_bridges(&self.take(found)) {
                (self.log)(3, format!("Tor: {e}"));
            }
        }
        let _ = tokio::time::timeout(SETTLE, client.usable()).await;
    }

    async fn guards(&self, client: &arti::Client) -> Vec<(Line, Arc<Channel>)> {
        let mut tries: FuturesUnordered<_> = client.guards(12).into_iter().zip(0..).map(|(line, i)| async move {
            tokio::time::sleep(NEXT * i).await;
            self.ways.reach(line).await
        }).collect();
        let mut found = vec![];
        while found.len() < MOST && let Some(made) = tries.next().await {
            found.extend(made);
        }
        found
    }

    /// Finds another way in whenever there is none any more, or the network is another.
    async fn keep(self: Arc<Self>, client: Arc<arti::Client>, tell: watch::Sender<bool>) {
        loop {
            let why = tokio::select! {
                () = self.net.hop.moved(ANYWHERE) => "another network",
                () = self.ways.pulse.lost() => "the way in is gone",
            };
            tell.send_replace(true);
            (self.log)(3, format!("Tor: {why}"));
            self.ways.pulse.end();
            let found = self.search().await;
            if let Err(e) = client.use_bridges(&found) {
                (self.log)(3, format!("Tor: {e}"));
            }
            self.settle(&client).await;
            tell.send_replace(false);
        }
    }

    fn why(&self) -> String {
        match &*self.failed.lock().unwrap() {
            (0, _) => "no way in answered".into(),
            (tried, last) => format!("no way in, {tried} tried; the last: {last}"),
        }
    }
}

/// Tor's network: who speaks for it, and where to begin. A build for tests may be told another.
fn network() -> tor_dircommon::config::NetworkConfig {
    #[cfg(debug_assertions)]
    if let Some(lab) = lab::network() {
        return lab;
    }
    Default::default()
}

/// Tor as a proxy's protocol: every connection a stream of its circuits.
pub struct Tunnel {
    client: Arc<arti::Client>,
    finder: Arc<Finder>,
    searches: watch::Receiver<bool>,
    _tasks: tokio::task::JoinSet<()>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.finder.ways.end();
        // the system has its memory back once the last connections are over too; whoever ran it may have no runtime any more
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(6));
            crate::pool::give_back(1 << 20);
        });
    }
}

impl Tunnel {
    /// Once circuits can be made. `own`: which bridge, as a config or the settings' `unblocker.tor` say.
    pub async fn open(own: &Value, settings: &Value, place: Place) -> Result<Tunnel, String> {
        let until = Instant::now() + FIRST;
        let finder = Arc::new(Finder::new(own, settings, place)?);
        let first = tokio::time::timeout_at(until, finder.search()).await.map_err(|_| finder.why())?;
        let client = arti::Client::new(finder.ways.clone(), &finder.data, &first, exit(own)?)?;
        let (tell, searches) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(finder.clone().keep(client.clone(), tell));
        tasks.spawn(client.tidy());
        let tunnel = Tunnel { _tasks: tasks, client: client.clone(), finder, searches };
        let (mut ready, mut progress) = (Box::pin(client.ready()), Box::pin(client.progress()));
        let mut says = String::from("it has not begun");
        loop {
            tokio::select! {
                there = &mut ready => {
                    there?;
                    tunnel.finder.settle(&client).await;
                    client.leaves().await?;
                    return Ok(tunnel);
                }
                Some((part, now)) = progress.next() => {
                    says = format!("{:.0} %, {now}", part * 100.0);
                    (tunnel.finder.log)(2, format!("Tor: {says}"));
                }
                () = tokio::time::sleep_until(until) => return Err(format!("its directory took more than {} s: {says}", FIRST.as_secs())),
            }
        }
    }
}

impl Protocol for Tunnel {
    fn name(&self) -> &'static str {
        "Tor"
    }
    fn datagram(&self) -> usize {
        0
    }
    /// An exit closes both ways at once.
    fn half_closes(&self) -> bool {
        false
    }
    fn open<'a>(&'a self, _: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(async move {
            if udp {
                return Err(io::Error::other("Tor carries TCP only"));
            }
            let (host, port) = match target {
                Target::Name(name, port) => (name.clone(), *port),
                Target::Ip(at) => (at.ip().to_string(), at.port()),
            };
            let (client, finder, mut searches) = (self.client.clone(), self.finder.clone(), self.searches.clone());
            let opening: Opening = (Box::new(arti::Connection::new(move |first| Box::pin(async move {
                let until = Instant::now() + TUNNEL;
                loop {
                    if tokio::time::timeout_at(until, searches.wait_for(|on| !on)).await.is_err() {
                        return Err(io::Error::other(finder.why()));
                    }
                    let made = tokio::select! {
                        made = client.connect(&host, port, &first) => made,
                        // its circuits go with the way in
                        _ = searches.wait_for(|on| *on) => continue,
                    };
                    match made {
                        // with no way in any more there is another soon
                        Err(e) if e.kind() != io::ErrorKind::ConnectionRefused => {
                            if tokio::time::timeout(Duration::from_secs(1), searches.wait_for(|on| *on)).await.is_err() {
                                return Err(e);
                            }
                        }
                        made => return made,
                    }
                }
            }))), Buffer::default());
            Ok(opening)
        })
    }
}

/// Whether an exit's word is on itself, so that another may do better.
fn of_the_exit(why: &tor_cell::relaycell::msg::EndReason) -> bool {
    use tor_cell::relaycell::msg::EndReason as E;
    matches!(*why, E::EXITPOLICY | E::HIBERNATING | E::INTERNAL | E::RESOURCELIMIT | E::TORPROTOCOL | E::DESTROY | E::RESOLVEFAILED | E::TIMEOUT | E::NOROUTE | E::MISC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn net() -> Net {
        net_of(&serde_json::json!({}))
    }
    pub(super) fn net_of(settings: &Value) -> Net {
        let ways = if std::env::var_os("PAST_TUNNEL").is_some() { crate::argo::past_tunnel() } else { crate::dns::Ways::plain() };
        Net { hop: Hop::direct(ways.clone()), servers: crate::dns::Client::both(settings, &ways).unwrap(), hello: crate::tls::hello(""), tricks: Default::default() }
    }

    /// What Tor's own service gives now, for `COUNTRY`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "the internet"]
    async fn official() {
        let began = std::time::Instant::now();
        let all = bridges::official(&net(), &std::env::var("COUNTRY").unwrap_or("ir".into())).await.unwrap();
        println!("{} after {:?}", all.len(), began.elapsed());
        all.iter().for_each(|l| println!("  {}", l.name()));
        if let Ok(to) = std::env::var("BRIDGES") {
            std::fs::write(to, all.iter().map(|l| format!("{l}\n")).collect::<String>()).unwrap();
        }
    }

    /// Each bridge of `BRIDGES`, a file: as far as Tor's own handshake.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "the internet"]
    async fn live() {
        let ways = arti::Ways::new(net(), crate::chain::quiet());
        let all = std::fs::read_to_string(std::env::var("BRIDGES").unwrap()).unwrap();
        futures_util::future::join_all(all.lines().map(|line| async {
            let line: Line = line.parse().unwrap();
            let began = Instant::now();
            let made = ways.reach(line.clone()).await.map(|(line, _)| line.ids);
            println!("{}: {:?} after {:?}", line.name(), made, began.elapsed());
        })).await;
    }

    fn line(way: &str, n: u8) -> Line {
        format!("{way} 192.0.2.{n}:1").trim().parse().unwrap()
    }

    /// Which way in the search takes, of those that answer after so many ms, and what it tried.
    async fn taken(first: Vec<Line>, more: (u64, Vec<Line>), answers: impl Fn(&Line) -> Option<u64>) -> (Vec<Line>, Vec<Line>, Duration) {
        let (tried, began) = (RefCell::new(vec![]), Instant::now());
        let more = async {
            tokio::time::sleep(Duration::from_millis(more.0)).await;
            more.1
        };
        let found = race(first, more, |way| {
            tried.borrow_mut().push(way.clone());
            let after = answers(&way);
            async move {
                tokio::time::sleep(Duration::from_millis(after.unwrap_or(1000))).await;
                if after.is_some() { Ok((way, ())) } else { Err(io::ErrorKind::TimedOut.into()) }
            }
        }, |_, _| {}).await;
        (found.into_iter().map(|f| f.0).collect(), tried.into_inner(), began.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn the_better_kind_is_waited_for() {
        let ms = Duration::from_millis;
        // a relay of Tor's own answers: hardly anything else is waited for
        let (found, tried, took) = taken(vec![line("", 9), line("meek", 1), line("obfs4", 2), line("obfs4", 3)], (0, vec![]), |w| Some(if w.way == Way::Plain { 700 } else { 60 })).await;
        assert_eq!((found, tried.len(), took), (vec![line("", 9)], 3, ms(700 + 160)));
        // meek is there first, a WebTunnel seconds later: that one alone
        let (found, _, took) = taken(vec![line("", 9), line("meek", 1), line("webtunnel", 2)], (0, vec![]), |w| match w.way { Way::Plain => None, Way::Meek => Some(100), _ => Some(3000) }).await;
        assert_eq!((found, took), (vec![line("webtunnel", 2)], ms(800 + 3000)));
        // nothing better comes: meek it is, once the others have failed
        let (found, _, took) = taken(vec![line("meek", 1), line("obfs4", 2)], (0, vec![]), |w| (w == &line("meek", 1)).then_some(100)).await;
        assert_eq!((found, took), (vec![line("meek", 1)], ms(400 + 1000)));
        // those of one kind are taken together, up to three
        let (found, _, took) = taken((1..9).map(|n| line("obfs4", n)).collect(), (0, vec![]), |_| Some(900)).await;
        assert_eq!((found.len(), took), (2, ms(900 + 500)));
    }

    #[tokio::test(start_paused = true)]
    async fn new_bridges_go_first() {
        // the service's bridges come while the old ones are tried, one of those among them
        let (found, tried, _) = taken((1..9).map(|n| line("obfs4", n)).collect(), (1000, vec![line("obfs4", 2), line("webtunnel", 20), line("webtunnel", 21)]), |w| (w == &line("webtunnel", 21)).then_some(50)).await;
        assert_eq!(found, [line("webtunnel", 21)]);
        assert_eq!(tried[..5], [line("obfs4", 1), line("obfs4", 2), line("obfs4", 3), line("webtunnel", 20), line("webtunnel", 21)]);
        // with nothing to try it waits for them, and with nothing that answers it ends
        assert_eq!(taken(vec![], (5000, vec![line("obfs4", 1)]), |_| Some(10)).await.0, [line("obfs4", 1)]);
        let (found, tried, took) = taken((1..31).map(|n| line("obfs4", n)).collect(), (0, vec![]), |_| None).await;
        assert!(found.is_empty() && tried.len() == 30 && took < Duration::from_secs(14), "{took:?}");
    }

    #[test]
    fn what_a_config_says() {
        use serde_json::json;
        assert_eq!(Choice::of(&json!({})), Ok(Choice::Auto));
        assert_eq!(Choice::of(&json!({"bridge": "none"})), Ok(Choice::None));
        for (key, _) in &CHOICES[2..7] {
            assert!(matches!(Choice::of(&json!({"bridge": key})), Ok(Choice::Only(_))), "{key}");
        }
        let one = "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0";
        assert!(matches!(Choice::of(&json!({"bridge": "custom", "lines": format!("\n Bridge {one}\r\n\n{one}")})), Ok(Choice::These(l)) if l.len() == 2 && l[0] == l[1]));
        for bad in [json!({"bridge": "custom"}), json!({"bridge": "custom", "lines": "obfs9 1.2.3.4:5"}), json!({"bridge": "tor"}), json!({"type": "tor", "exits": "de"}), json!({"exit": "Germany"})] {
            assert!(check(&bad).is_err(), "{bad}");
        }
        assert!(check(&json!({"type": "tor", "tag": "a", "bridge": "snowflake", "exit": "de"})).is_ok());
        assert!(EXITS.iter().all(|(code, _)| check(&json!({"exit": code})).is_ok()));
    }
}
