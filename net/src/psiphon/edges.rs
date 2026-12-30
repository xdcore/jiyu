//! The edges of the CDNs that Psiphon's fronted servers are behind, and the names a ClientHello to them may have. An edge
//! hands on what its Host header names, which goes inside TLS; a filter goes by the name before it, and by the one asked of
//! DNS. So the edges are those of the names that the servers' entries say, each under a name the filter lets through; and
//! where DNS says none, some of the CDN's ranges. Which get through a network shows only by trying: a connect takes the first
//! that does, and the user's scan looks for many.

use super::entry::Server;
use super::{Finder, Found, ONE, Options, PROTOCOLS, Place, Way, other};
use crate::resolvers::{Targets, random, shuffled};
use crate::sealed::between;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A CDN that some of Psiphon's servers are behind.
pub struct Cdn {
    pub name: &'static str,
    /// what their entries call it
    pub(super) id: &'static str,
    /// the addresses that it publishes as its own
    ranges: &'static str,
    /// where more of its addresses lead to them than elsewhere; "": nowhere
    best: &'static str,
}

/// The one that most are behind first. The ranges are of 2026-12-27.
pub const CDNS: [Cdn; 3] = [
    // techdocs.akamai.com/origin-ip-acl. Where one address in five is an edge that serves them: Akamai has others, which refuse
    // their Host (403), and in all of its ranges it is one in a hundred. From what DNS says of the entries' names to clients in
    // Iran and all over, tested on the same network.
    Cdn { name: "Akamai", id: "BACEC04E64813F2B", ranges: "2.16.0.0/13 23.0.0.0/12 23.32.0.0/11 23.192.0.0/11 95.100.0.0/15 184.24.0.0/13", best: include_str!("edges.txt") },
    // api.fastly.com/public-ip-list
    Cdn {
        name: "Fastly",
        id: "089D05B86ACE8D3B",
        ranges: "23.235.32.0/20 43.249.72.0/22 90.98.0.0/17 90.98.128.0/18 103.244.50.0/24 103.245.222.0/23 103.245.224.0/24 104.156.80.0/20 \
            140.248.64.0/18 140.248.128.0/17 146.75.0.0/17 151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20 \
            167.82.224.0/20 172.111.64.0/18 185.31.16.0/22 199.27.72.0/21 199.232.0.0/16",
        best: "",
    },
    // www.cloudflare.com/ips-v4. It refuses a Host under another site's name; under none, only a few addresses near those that the
    // server's entry has take it (2 of 1,000 there, none of 900 elsewhere).
    Cdn {
        name: "Cloudflare",
        id: "3DAEA135DE39F57F",
        ranges: "103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 \
            162.158.0.0/15 172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17",
        best: "",
    },
];
/// Sites at Akamai that take another's Host under their name, those a filtered network lets through first (the owner's,
/// 2026-12-23: it drops every hello but those of a few well known names). Fastly takes any.
const NAMES: [&str; 18] = [
    "www.speedtest.net", "store.steampowered.com", "www.samsung.com", "itunes.apple.com", "www.playstation.com",
    "download.windowsupdate.com", "www.apple.com", "images.samsung.com", "api.steampowered.com", "www.fifa.com",
    "apps.apple.com", "account.samsung.com", "steamcommunity.com", "help.steampowered.com", "c.speedtest.net", "speedtest.net",
    "a248.e.akamai.net", "www.akamai.com",
];
/// How many names DNS is asked at first, at least, which has two edges or so for each; and after how many addresses of the
/// ranges once more: a prime, so that each server has its turn
const ASKED: usize = 8;
const ASK_AGAIN: usize = 79;

/// Between two new addresses: a home router holds only so many that do not answer (crate::resolvers)
pub(super) const PACE: Duration = Duration::from_millis(25);
const CONNECT: Duration = Duration::from_secs(3);
/// How many edges are talked to at once, by a connect and by a scan, and how many names one is tried with
const AT_ONCE: usize = 8;
const SCANNED: usize = 24;
const TRIES: usize = 3;
/// Before all of a short list are tried again
const AGAIN: Duration = Duration::from_secs(5);

type Addresses = Box<dyn Iterator<Item = IpAddr> + Send>;

/// All of these once, in no order.
fn mixed(targets: Targets) -> Addresses {
    Box::new(shuffled(targets.total, random()).map(move |i| targets.at(i).into()))
}

impl Cdn {
    /// Whose an address is; one that nobody publishes is of the CDN with edges in other networks.
    fn of(ip: IpAddr) -> &'static Cdn {
        CDNS.iter().find(|c| matches!(ip, IpAddr::V4(ip) if Targets::parse(c.ranges).has(ip))).unwrap_or(&CDNS[0])
    }

    /// Where a connect looks for its edges.
    fn usual(&self) -> Targets {
        Targets::parse(if self.best.is_empty() { self.ranges } else { self.best })
    }

    /// All of its own addresses, for a scan: first those that the servers' entries name, then those where more lead to them.
    fn all(&self, servers: &[Arc<Server>]) -> Addresses {
        let own = Targets::parse(self.ranges);
        let named = servers.iter().flat_map(|s| s.list("meekfrontingaddresses")).filter_map(|a| a.parse().ok()).filter(|ip| own.has(*ip));
        let named: Vec<String> = named.map(|ip| ip.to_string()).collect();
        let best = self.best.split_whitespace().filter(|r| own.has(Targets::parse(r).at(0))).map(String::from);
        let best: Vec<String> = best.chain(named.iter().map(|ip| format!("{ip}/20"))).collect();
        Box::new(mixed(Targets::parse(&named.join(" "))).chain(mixed(Targets::parse(&best.join(" ")))).chain(mixed(own)))
    }
}

/// What the settings say of them.
pub(super) struct Choice {
    /// the user's addresses and ranges in place of the CDNs'
    theirs: Option<Arc<Targets>>,
    /// the user's names; none: ours
    pub names: Vec<String>,
}

impl Choice {
    pub fn new(edges: &str, names: &str) -> Result<Choice, String> {
        let theirs = Some(edges.trim()).filter(|e| !e.is_empty()).map(Targets::parse);
        if theirs.as_ref().is_some_and(|t| t.total == 0) {
            return Err(format!("no IPv4 address or range in the CDN's IPs: {}", edges.trim()));
        }
        let names = names.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')).filter(|n| !n.is_empty()).map(String::from);
        Ok(Choice { theirs: theirs.map(Arc::new), names: names.collect() })
    }

    /// For `cdn` alone: with no address of its own, the user's list is for another.
    pub fn only(&mut self, cdn: &Cdn) {
        // some of a long one tell
        let its = |t: &Arc<Targets>| (0..t.total).step_by((t.total / 256).max(1) as usize).any(|i| Cdn::of(t.at(i).into()).name == cdn.name);
        self.theirs = self.theirs.take().filter(its);
    }
}

/// How often each name got through, less how often it did not. One that is on its way counts as a failure until it is back,
/// so that others are tried beside it.
#[derive(Default)]
struct Names(Mutex<HashMap<String, i32>>);

impl Names {
    fn pick(&self, of: &[String]) -> String {
        let mut scores = self.0.lock().unwrap();
        // the first of the best
        let best = of.iter().rev().max_by_key(|n| scores.get(*n).copied().unwrap_or(0)).cloned().unwrap_or_default();
        *scores.entry(best.clone()).or_default() -= 1;
        best
    }

    fn worked(&self, name: &str) {
        *self.0.lock().unwrap().entry(name.into()).or_default() += 9;
    }
}

/// Text that a pattern of an entry's matches.
pub(super) fn drawn(pattern: &regex_syntax::hir::Hir) -> String {
    use regex_syntax::hir::{Class, HirKind};
    let one = |n: usize| between(0, n as u32) as usize;
    match pattern.kind() {
        HirKind::Literal(l) => String::from_utf8_lossy(&l.0).into(),
        HirKind::Class(Class::Unicode(c)) if !c.ranges().is_empty() => {
            let range = c.ranges()[one(c.ranges().len())];
            char::from_u32(between(range.start().into(), u32::from(range.end()) + 1)).unwrap_or_default().into()
        }
        HirKind::Repetition(r) => (0..between(r.min, r.max.unwrap_or(r.min) + 1)).map(|_| drawn(&r.sub)).collect(),
        HirKind::Capture(c) => drawn(&c.sub),
        HirKind::Concat(all) => all.iter().map(drawn).collect(),
        HirKind::Alternation(all) => drawn(&all[one(all.len())]),
        _ => String::new(),
    }
}

/// A name of an edge that the server's entry says it is reached at.
fn own(server: &Server) -> String {
    let (pattern, listed) = (server.text("meekfrontingaddressesregex"), server.list("meekfrontingaddresses"));
    match regex_syntax::parse(pattern) {
        Ok(pattern) if !server.text("meekfrontingaddressesregex").is_empty() => drawn(&pattern),
        _ if !listed.is_empty() => listed[between(0, listed.len() as u32) as usize].into(),
        _ => server.text("meekfrontingdomain").into(),
    }
}

/// Whether an address can be a CDN's: a filter's DNS answers with one of its own.
pub(crate) fn public(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_documentation()))
}

/// What is made of a way.
type Makes<'a, T> = dyn Fn(Way) -> std::pin::Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>> + Send + Sync + 'a;

impl Finder {
    /// The first tunnel through an edge to one of `servers`, by one of `protocols`, which take turns.
    pub(super) async fn fronted(self: &Arc<Self>, servers: &[Arc<Server>], protocols: &[&'static str]) -> Found {
        self.through_edges(servers, protocols, self.kept(servers, protocols), &|way| Box::pin(async move {
            let (mux, says) = self.connect(&way).await?;
            Ok(Found { way, mux, says })
        })).await
    }

    /// What `made` makes first of one of these ways, each with an edge: those that worked, then others as they are found.
    pub(super) async fn through_edges<T>(self: &Arc<Self>, servers: &[Arc<Server>], protocols: &[&'static str], first: Vec<Way>, made: &Makes<'_, T>) -> T {
        let (theirs, names) = (&self.options.choice.theirs, Names::default());
        let mut there: VecDeque<Way> = first.into();
        there.iter().filter_map(|w| w.edge.as_ref()).for_each(|(_, name)| names.worked(name));
        // what runs what, in turn
        let ways: Vec<Way> = servers.iter().flat_map(|s| protocols.iter().filter(|p| s.runs(p)).map(|&protocol| Way { server: s.clone(), protocol, edge: None })).collect();
        // the user's addresses for all, or each CDN's own
        let anew = |cdn: &Cdn| theirs.clone().map_or_else(|| mixed(cdn.usual()), |t| Box::new(shuffled(t.total, random()).map(move |i| t.at(i).into())));
        let mut orders = HashMap::<&str, Addresses>::new();
        // addresses that DNS gave, those a connection is on its way to, and those a tunnel is tried through
        let mut given = VecDeque::new();
        let (mut asking, mut looking, mut talking) = (FuturesUnordered::new(), FuturesUnordered::new(), FuturesUnordered::new());
        let (mut turn, mut rest) = (0usize, tokio::time::Instant::now());
        loop {
            while talking.len() < AT_ONCE && let Some(way) = there.pop_front() {
                talking.push(self.edge(way, &names, made));
            }
            // one pace for all that look for edges
            let paced = async {
                tokio::time::sleep_until(rest).await;
                self.pace.lock().await.tick().await
            };
            tokio::select! {
                _ = paced, if there.is_empty() => {
                    if let Some(way) = given.pop_front() {
                        looking.push(self.edge_at(way));
                        continue;
                    }
                    let way = ways[turn % ways.len()].clone();
                    // the user's own addresses are for those alone that go to no edge in particular
                    let any = way.protocol.contains("-CDN");
                    let cdn = if theirs.is_some() { "" } else { way.server.cdn().name };
                    if !any || theirs.is_none() && (turn < ASKED.max(ways.len()) || turn % ASK_AGAIN == 0) {
                        asking.push(self.named(way));
                        if !any && turn >= ASKED {
                            rest = tokio::time::Instant::now() + PACE * 40;
                        }
                    } else if theirs.is_none() && way.server.nameless() {
                        // hardly any others of its CDN lead to it
                    } else if let Some(ip) = orders.entry(cdn).or_insert_with(|| anew(way.server.cdn())).next() {
                        // one of the user's is for the servers behind the CDN whose it is
                        let of = theirs.as_ref().map(|_| Cdn::of(ip).name);
                        let behind: Vec<&Way> = ways.iter().filter(|w| w.protocol.contains("-CDN") && of.is_none_or(|of| w.server.cdn().name == of)).collect();
                        let way = if of.is_some() { behind.get(turn % behind.len().max(1)).map(|w| (*w).clone()) } else { Some(way) };
                        looking.extend(way.map(|way| self.edge_at(Way { edge: Some((ip, String::new())), ..way })));
                    } else {
                        // all were tried; a filter that slept may let one through the next time
                        orders.remove(cdn);
                        rest = tokio::time::Instant::now() + AGAIN;
                    }
                    turn += 1;
                }
                Some(found) = asking.next() => given.extend(found.into_iter().flatten()),
                // most of a range's addresses are no edge
                Some(found) = looking.next() => there.extend(found),
                Some(made) = talking.next() => if let Ok(found) = made { return found },
            }
        }
    }

    /// `way`, once a connection to its edge says that there is one.
    async fn edge_at(&self, way: Way) -> io::Result<Way> {
        let ip = way.edge.as_ref().ok_or_else(|| other("no edge"))?.0;
        let to = SocketAddr::new(ip, if way.protocol.contains("HTTP") { 80 } else { 443 });
        let tcp = tokio::time::timeout(CONNECT, (self.place.hop.dial())(to)).await??;
        // for the TLS that comes next
        if to.port() == 443 && !way.protocol.contains("QUIC") {
            self.open.lock().unwrap().insert(to, tcp);
        }
        Ok(way)
    }

    /// `way` through each of the edges that the server's own entry names; with that name in the hello where it is to be.
    async fn named(&self, way: Way) -> io::Result<Vec<Way>> {
        let name = own(&way.server);
        let found = match name.parse() {
            Ok(ip) => vec![ip],
            Err(_) => crate::dns::lookup(&self.place.servers, &name).await.map_err(|e| other(e)).inspect_err(|e| self.count(&name, e))?,
        };
        let any = way.protocol.contains("-CDN") || way.server.nameless() || !self.options.choice.names.is_empty();
        let under = if any { String::new() } else { name.clone() };
        let ways: Vec<Way> = found.into_iter().filter(public).map(|ip| Way { edge: Some((ip, under.clone())), ..way.clone() }).collect();
        if ways.is_empty() {
            self.count(&name, &other("the DNS server has no address of it that can be a CDN's"));
        }
        Ok(ways)
    }

    /// The names a hello to this edge may have for the server behind it.
    fn names(&self, server: &Server, ip: IpAddr) -> Vec<String> {
        let theirs = &self.options.choice.names;
        if server.nameless() {
            // the server's own, if the user says that one, or none: a hello to an address has no name
            let own: Vec<String> = theirs.iter().filter(|n| server.hosts().contains(&n.as_str())).cloned().collect();
            return if own.is_empty() { vec![ip.to_string()] } else { own };
        }
        if theirs.is_empty() { NAMES.map(String::from).into() } else { theirs.clone() }
    }

    /// What is made through the edge of `way`, under the name it has or, one after another, those that did best.
    async fn edge<T>(&self, mut way: Way, names: &Names, made: &Makes<'_, T>) -> io::Result<T> {
        let (ip, known) = way.edge.clone().ok_or_else(|| other("no edge"))?;
        let all = self.names(&way.server, ip);
        for _ in 0..if known.is_empty() { TRIES.min(all.len()) } else { 1 } {
            let name = if known.is_empty() { names.pick(&all) } else { known.clone() };
            way.edge = Some((ip, name.clone()));
            match tokio::time::timeout(ONE, made(way.clone())).await.unwrap_or_else(|e| Err(e.into())) {
                Ok(made) => {
                    names.worked(&name);
                    return Ok(made);
                }
                Err(e) => {
                    self.count(&way, &e);
                    // an edge that does not serve them, under whatever name; of the user's own there may be no other
                    if self.options.choice.theirs.is_none() && e.to_string().contains("HTTP 4") {
                        break;
                    }
                }
            }
        }
        Err(other("no name of it gets through"))
    }

    /// Tries all of this CDN's addresses with a tunnel through each that is an edge. Told: each address that was looked at, and
    /// each that a tunnel came up through, with how long that took.
    async fn scan(self: &Arc<Self>, cdn: &Cdn, told: &dyn Fn(IpAddr, Option<Duration>)) -> Result<(), String> {
        // by the user's protocol where it goes through a CDN, or as HTTPS does
        let protocol = PROTOCOLS.into_iter().find(|p| *p == self.options.protocol && p.contains("-CDN")).unwrap_or("FRONTED-MEEK-CDN-OSSH");
        let servers: Vec<_> = self.known_any().into_iter().filter(|s| s.cdn().name == cdn.name && s.runs(protocol)).collect();
        if servers.is_empty() {
            return Err(format!("Psiphon has no server behind {} for this now: get the server list again, or pick another CDN", cdn.name));
        }
        let made = |way: Way| -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
            let finder = self.clone();
            Box::pin(async move { finder.connect(&way).await.map(|_| ()) })
        };
        let (names, mut addresses) = (Names::default(), cdn.all(&servers).zip(servers.iter().cycle()));
        let (mut looking, mut talking, mut more) = (FuturesUnordered::new(), FuturesUnordered::new(), true);
        while more || !looking.is_empty() || !talking.is_empty() {
            let paced = async { self.pace.lock().await.tick().await };
            tokio::select! {
                _ = paced, if more && talking.len() < SCANNED => match addresses.next() {
                    Some((ip, server)) => looking.push(async move { (ip, self.edge_at(Way { server: server.clone(), protocol, edge: Some((ip, String::new())) }).await) }),
                    None => more = false,
                },
                Some((ip, found)) = looking.next() => {
                    told(ip, None);
                    if let Ok(way) = found {
                        let (names, made, began) = (&names, &made, tokio::time::Instant::now());
                        talking.push(async move { self.edge(way, names, made).await.map(|()| (ip, began.elapsed())) });
                    }
                }
                Some(done) = talking.next() => if let Ok((ip, took)) = done { told(ip, Some(took)) },
            }
        }
        Ok(())
    }
}

/// The user's scan for edges of `CDNS[cdn]` that Meek gets through, under the settings' names, on sockets of `ways`; dropped, it ends.
/// Told: each address that was looked at, and each that a tunnel came up through, with how long that took.
pub async fn scan(settings: &Value, cdn: usize, ways: crate::dns::Ways, told: impl Fn(IpAddr, Option<Duration>)) -> Result<(), String> {
    let mut settings = settings.clone();
    (settings["unblocker"]["psiphon"]["edges"], settings["unblocker"]["psiphon"]["cdn"]) = ("".into(), "".into());
    let place = Place { hop: crate::chain::Hop::direct(ways.clone()), servers: crate::dns::Client::both(&settings, &ways)?, data: None, nested: false, log: crate::chain::quiet() };
    let finder = Arc::new(Finder::new(place, Options::from_settings(&settings, None)?));
    finder.scan(CDNS.get(cdn).ok_or("no such CDN")?, &told).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_a_pattern() {
        let text = r"a([1-9]|1[0-9])([0-9]{2})\.(dsc)?(b|d|g|g2|na|r|w7)\.akamai\.net";
        let (pattern, whole) = (regex_syntax::parse(text).unwrap(), regex::Regex::new(&format!("^{text}$")).unwrap());
        let all: std::collections::HashSet<String> = (0..200).map(|_| drawn(&pattern)).collect();
        assert!(all.iter().all(|n| whole.is_match(n)) && all.len() > 150, "{all:?}");
    }

    #[test]
    fn names_that_work_are_taken_again() {
        let (names, all) = (Names::default(), ["a", "b", "c"].map(String::from));
        // each beside the others at first
        assert_eq!([(); 3].map(|()| names.pick(&all)), ["a", "b", "c"]);
        names.worked("b");
        assert_eq!([(); 3].map(|()| names.pick(&all)), ["b", "b", "b"]);
    }

    #[test]
    fn what_the_user_says_of_the_edges() {
        let choice = Choice::new("2.16.0.0/30, 1.2.3.4\n5.6.7.0-5.6.7.9 9.9.9.8-9 # 840 ms", "a.test, b.test").unwrap();
        assert_eq!((choice.theirs.unwrap().total, choice.names.len()), (4 + 1 + 10 + 2, 2));
        assert!(Choice::new(" ", "").unwrap().theirs.is_none());
        assert!(Choice::new("nothing", "").is_err());
        // of one CDN alone: a list with none of its addresses is left out
        for (list, cdn, left) in [("2.16.0.0/30 151.101.0.1", 1, true), ("2.16.0.0/30", 1, false), ("2.16.0.0/30", 0, true), ("104.16.0.0/16", 0, false), ("104.16.0.0/16", 2, true)] {
            let mut choice = Choice::new(list, "").unwrap();
            choice.only(&CDNS[cdn]);
            assert_eq!(choice.theirs.is_some(), left, "{list} for {}", CDNS[cdn].name);
        }
    }

    /// The page's scan on the internet, for 25 s: `LIST=` the app's list, `CDN=1` Fastly, `NAME=` an SNI.
    #[tokio::test]
    #[ignore = "the internet"]
    async fn scan_live() {
        use base64::Engine;
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        let list = base64::engine::general_purpose::STANDARD.encode(std::fs::read(var("LIST")).unwrap());
        let settings = serde_json::json!({"unblocker": {"psiphon": {"server-list": list, "server-names": var("NAME")}}});
        let (looked, cdn) = (std::cell::Cell::new(0), var("CDN").parse().unwrap_or(0));
        let told = |ip: IpAddr, took: Option<Duration>| match took {
            None => looked.set(looked.get() + 1),
            Some(took) => println!("{ip} in {took:?}, {} looked at", looked.get()),
        };
        let ended = tokio::time::timeout(Duration::from_secs(25), scan(&settings, cdn, crate::dns::Ways::plain(), told)).await;
        println!("{}: {} looked at in 25 s, {ended:?}", CDNS[cdn].name, looked.get());
    }

    fn server(id: &str, more: &str) -> Arc<Server> {
        let entry = format!(r#"1.2.3.4 0 x y {{"ipAddress":"1.2.3.4","region":"US","capabilities":["FRONTED-MEEK"],"frontingProviderID":"{id}"{more}}}"#);
        Server::read(&entry.bytes().map(|b| format!("{b:02x}")).collect::<String>()).unwrap().into()
    }

    #[test]
    fn each_cdn_has_its_own_addresses() {
        for (ip, name) in [("2.16.0.1", "Akamai"), ("151.101.130.132", "Fastly"), ("104.17.32.46", "Cloudflare"), ("14.200.100.7", "Akamai")] {
            assert_eq!(Cdn::of(ip.parse().unwrap()).name, name, "{ip}");
        }
        for cdn in &CDNS {
            let (own, one) = (Targets::parse(cdn.ranges), server(cdn.id, r#","meekFrontingAddresses":["104.17.32.46","198.51.100.66","a.test"]"#));
            assert_eq!((one.cdn().name, own.skipped), (cdn.name, 0));
            let first: Vec<IpAddr> = cdn.all(&[one]).take(3000).collect();
            assert!(first.iter().all(|ip| matches!(ip, IpAddr::V4(ip) if own.has(*ip))), "{}: only what it publishes", cdn.name);
            // near the server's own first
            assert!(cdn.name != "Cloudflare" || first.iter().all(|ip| matches!(ip, IpAddr::V4(ip) if Targets::parse("104.17.32.46/20").has(*ip))));
        }
        assert_eq!(CDNS[0].usual().total as usize, CDNS[0].best.split_whitespace().count() * 256);
    }

    #[tokio::test]
    async fn a_name_only_where_the_cdn_takes_one() {
        let ways = crate::dns::Ways::plain();
        let finder = |names: &str| {
            let place = Place { hop: crate::chain::Hop::plain(), servers: crate::dns::Client::both(&Value::Null, &ways).unwrap(), data: None, nested: false, log: crate::chain::quiet() };
            Finder::new(place, Options::from_settings(&serde_json::json!({"unblocker": {"psiphon": {"server-names": names}}}), None).unwrap())
        };
        let ip = "104.17.32.46".parse().unwrap();
        let (any, none) = (server("", ""), server(CDNS[2].id, r#","meekFrontingDisableSNI":true,"meekFrontingHost":"own.test""#));
        assert_eq!(finder("").names(&any, ip), NAMES);
        assert_eq!(finder("a.test").names(&any, ip), ["a.test"]);
        // another site's would be refused, so the hello has none, as one to an address
        assert_eq!(finder("a.test").names(&none, ip), ["104.17.32.46"]);
        assert_eq!(finder("a.test own.test").names(&none, ip), ["own.test"]);
        let hello = |name: &str| crate::tls::client_hello(name, crate::tls::hello("chrome")).unwrap();
        assert!(hello("own.test").windows(8).any(|w| w == b"own.test") && !hello("104.17.32.46").windows(13).any(|w| w == b"104.17.32.46"));
    }
}
