//! The edges of the CDN that Psiphon's fronted servers are behind, and the names a ClientHello to them may have. An edge
//! hands on what its Host header names, which goes inside TLS; a filter goes by the name before it, and by the one asked of
//! DNS. So the edges are those of the names that the servers' entries say, each under a name the filter lets through; and
//! where DNS says none, some of ranges known to have them. Which get through a network shows only by trying.

use super::entry::Server;
use super::{Finder, Found, ONE, Way, other};
use crate::resolvers::{Targets, random, shuffled};
use crate::sealed::between;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// All of Psiphon's servers of the kind are behind Akamai. Sites there that take another's Host under their name, those a
/// filtered network lets through first (the owner's, 2026-12-23: it drops every hello but those of a few well known names).
const NAMES: [&str; 18] = [
    "www.speedtest.net", "store.steampowered.com", "www.samsung.com", "itunes.apple.com", "www.playstation.com",
    "download.windowsupdate.com", "www.apple.com", "images.samsung.com", "api.steampowered.com", "www.fifa.com",
    "apps.apple.com", "account.samsung.com", "steamcommunity.com", "help.steampowered.com", "c.speedtest.net", "speedtest.net",
    "a248.e.akamai.net", "www.akamai.com",
];
/// Where one address in five is an edge that serves them. Akamai has others, which refuse their Host (403): in all of its ranges
/// it is one in a hundred. From what DNS says of the entries' names to clients in Iran and all over, tested on the same network.
const RANGES: &str = include_str!("edges.txt");
/// How many names DNS is asked at first, which has two edges or so for each; and after how many addresses of the ranges once more
const ASKED: usize = 8;
const ASK_AGAIN: usize = 80;

/// Between two new addresses: a home router holds only so many that do not answer (crate::resolvers)
pub(super) const PACE: Duration = Duration::from_millis(25);
const CONNECT: Duration = Duration::from_secs(3);
/// How many edges are talked to at once, and how many names one is tried with
const AT_ONCE: usize = 8;
const TRIES: usize = 3;
/// Before all of a short list are tried again
const AGAIN: Duration = Duration::from_secs(5);

/// What the settings say of them.
pub(super) struct Choice {
    /// the user's addresses and ranges in place of the CDN's
    pub targets: Targets,
    theirs: bool,
    /// the user's names; none: ours
    pub names: Vec<String>,
}

impl Choice {
    pub fn new(edges: &str, names: &str) -> Result<Choice, String> {
        let theirs = !edges.trim().is_empty();
        let targets = Targets::parse(if theirs { edges } else { RANGES });
        if targets.total == 0 {
            return Err(format!("no IPv4 address or range in the CDN's IPs: {}", edges.trim()));
        }
        let names = names.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')).filter(|n| !n.is_empty()).map(String::from);
        Ok(Choice { targets, theirs, names: names.collect() })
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
        let (choice, names) = (&self.options.choice, Names::default());
        let mut there: VecDeque<Way> = first.into();
        there.iter().filter_map(|w| w.edge.as_ref()).for_each(|(_, name)| names.worked(name));
        let mut order = shuffled(choice.targets.total, random());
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
                    let way = Way { server: servers[turn / protocols.len() % servers.len()].clone(), protocol: protocols[turn % protocols.len()], edge: None };
                    // the user's own addresses are for those alone that go to no edge in particular
                    let any = way.protocol.contains("-CDN");
                    if !any || !choice.theirs && (turn < ASKED || turn % ASK_AGAIN == 0) {
                        asking.push(self.named(way));
                        if !any && turn >= ASKED {
                            rest = tokio::time::Instant::now() + PACE * 40;
                        }
                    } else if let Some(i) = order.next() {
                        looking.push(self.edge_at(Way { edge: Some((choice.targets.at(i).into(), String::new())), ..way }));
                    } else {
                        // all were tried; a filter that slept may let one through the next time
                        order = shuffled(choice.targets.total, random());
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
        let found = crate::dns::lookup(&self.place.servers, &name).await.map_err(|e| other(e)).inspect_err(|e| self.count(&name, e))?;
        let under = if way.protocol.contains("-CDN") || !self.options.choice.names.is_empty() { String::new() } else { name.clone() };
        let ways: Vec<Way> = found.into_iter().filter(public).map(|ip| Way { edge: Some((ip, under.clone())), ..way.clone() }).collect();
        if ways.is_empty() {
            self.count(&name, &other("the DNS server has no address of it that can be a CDN's"));
        }
        Ok(ways)
    }

    /// What is made through the edge of `way`, under the name it has or, one after another, those that did best.
    async fn edge<T>(&self, mut way: Way, names: &Names, made: &Makes<'_, T>) -> io::Result<T> {
        let ours: Vec<String>;
        let all = if self.options.choice.names.is_empty() { ours = NAMES.map(String::from).into(); &ours } else { &self.options.choice.names };
        let (ip, known) = way.edge.clone().ok_or_else(|| other("no edge"))?;
        for _ in 0..if known.is_empty() { TRIES.min(all.len()) } else { 1 } {
            let name = if known.is_empty() { names.pick(all) } else { known.clone() };
            way.edge = Some((ip, name.clone()));
            match tokio::time::timeout(ONE, made(way.clone())).await.unwrap_or_else(|e| Err(e.into())) {
                Ok(made) => return Ok(made),
                Err(e) => {
                    self.count(&way, &e);
                    // an edge that does not serve them, under whatever name; of the user's own there may be no other
                    if !self.options.choice.theirs && e.to_string().contains("HTTP 4") {
                        break;
                    }
                }
            }
        }
        Err(other("no name of it gets through"))
    }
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
        let choice = Choice::new("2.16.0.0/30, 1.2.3.4\n5.6.7.0-5.6.7.9 9.9.9.8-9", "a.test, b.test").unwrap();
        assert_eq!((choice.targets.total, choice.names.len()), (4 + 1 + 10 + 2, 2));
        assert_eq!(Choice::new("", "").unwrap().targets.total as usize, RANGES.split_whitespace().count() * 256);
        assert!(Choice::new("nothing", "").is_err());
    }
}
