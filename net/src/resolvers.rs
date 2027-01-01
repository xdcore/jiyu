//! The DNS resolvers a DNS tunnel can go through: the scan that finds them, and the bank that keeps them.
//!
//! One socket asks every address for a name nobody has asked for before, so only a resolver that reaches the
//! internet can answer. What it asks is made from the address alone: nothing is kept of the millions that stay
//! silent. Those that answer are then asked, each on a socket of its own, which records pass through it: some networks
//! drop TXT, so none is thrown away for that alone, and the scan itself asks for A where the user looks for that too.
//!
//! A home router holds a few hundred addresses that do not answer, and past those drops everything, the user's
//! own connections too (the owner's: about 50 new ones a second, 2026-12-22). So the scan goes in batches with
//! control questions among them, to resolvers known to work: once those are lost, it waits until they are not,
//! asks the batch again, and never goes as fast again.

use crate::dns::Udp;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Whose TXT record is asked for: over 512 bytes and under 1232, so it also shows who carries big answers.
pub const DOMAIN: &str = "google.com";
const IRAN: &str = include_str!("iran_ipv4.txt");
const RESOLVERS: &str = include_str!("iran_resolvers.txt");
/// The records a tunnel's answers may be in, as the bank writes them.
pub const RECORDS: [(&str, u16); 4] = [("txt", 16), ("a", 1), ("cname", 5), ("aaaa", 28)];
/// A name that is another's, for CNAME
const ALIAS: &str = "www.github.com";
/// An address no one has (TEST-NET-1): an answer from it is the network's own.
const NOBODY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// How long an answer may take: the resolver asks abroad first.
const WAIT: Duration = Duration::from_secs(3);
/// How many that answered are tested at once: each is a new connection to the router.
const AT_ONCE: usize = 20;
/// The control resolvers, besides those of the bank: a network cut off from the world has only the latter.
const CONTROLS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
const BATCH: Duration = Duration::from_secs(10);
/// Addresses a second: what a scan starts at, what it does not go below by itself, and its most.
const START: f64 = 50.0;
const SLOWEST: f64 = 20.0;
pub const FASTEST: u32 = 5000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Resolver {
    pub ip: Ipv4Addr,
    /// how long it takes for a name it has not seen, as every question of a tunnel is
    pub ms: u32,
    /// whether an answer over 512 bytes gets through it, by TXT
    pub large: bool,
    /// which of `RECORDS` pass
    pub passes: [bool; RECORDS.len()],
}

impl Resolver {
    pub fn records(&self) -> impl Iterator<Item = (&'static str, u16)> {
        RECORDS.into_iter().zip(self.passes).filter(|r| r.1).map(|r| r.0)
    }
}

/// The addresses to scan, no address twice.
pub struct Targets {
    /// each range's first address, and how many addresses the ranges before it have
    ranges: Vec<(u32, u64)>,
    pub total: u64,
    /// words of the text that are no address
    pub skipped: usize,
}

impl Targets {
    pub fn iran() -> Targets {
        Targets::parse(IRAN)
    }

    /// Those of Iran's addresses that others found to be resolvers.
    pub fn resolvers() -> Targets {
        Targets::parse(RESOLVERS)
    }

    /// IPv4 addresses, CIDRs and ranges (1.2.3.0-1.2.3.99, 1.2.3.0-99), however they are separated; what follows a # is a
    /// comment.
    pub fn parse(text: &str) -> Targets {
        let lines = text.trim_start_matches('\u{feff}').lines().map(|l| l.split('#').next().unwrap_or(""));
        let words = lines.flat_map(|l| l.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))).filter(|w| !w.is_empty());
        let (mut spans, mut skipped) = (Vec::new(), 0);
        for word in words {
            match span(word) {
                Some(s) => spans.push(s),
                None => skipped += 1,
            }
        }
        spans.sort_unstable();
        let (mut ranges, mut total, mut end) = (Vec::new(), 0, 0);
        for (first, past) in spans {
            let first = first.max(end);
            if first < past {
                ranges.push((first as u32, total));
                total += past - first;
                end = past;
            }
        }
        Targets { ranges, total, skipped }
    }

    pub(crate) fn has(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let past = self.ranges.partition_point(|r| r.0 <= ip);
        let Some(&(first, before)) = past.checked_sub(1).map(|i| &self.ranges[i]) else { return false };
        u64::from(ip - first) < self.ranges.get(past).map_or(self.total, |r| r.1) - before
    }

    pub(crate) fn at(&self, i: u64) -> Ipv4Addr {
        let (first, before) = self.ranges[self.ranges.partition_point(|r| r.1 <= i) - 1];
        Ipv4Addr::from((u64::from(first) + i - before) as u32)
    }
}

/// An address, a CIDR or two addresses as the first address and the one past the last.
fn span(word: &str) -> Option<(u64, u64)> {
    let word = word.strip_suffix(":53").or(word.strip_suffix(":443")).unwrap_or(word);
    if let Some((from, to)) = word.split_once('-') {
        let from: Ipv4Addr = from.parse().ok()?;
        let to = to.parse().or_else(|_| to.parse::<u8>().map(|last| Ipv4Addr::from(u32::from(from) & !255 | u32::from(last)))).ok()?;
        return (from <= to).then(|| (u64::from(u32::from(from)), u64::from(u32::from(to)) + 1));
    }
    let (ip, prefix) = word.split_once('/').unwrap_or((word, "32"));
    let size = 1u64 << 32u32.checked_sub(prefix.parse().ok()?)?;
    let first = u64::from(u32::from(ip.parse::<Ipv4Addr>().ok()?)) & !(size - 1);
    Some((first, first + size))
}

/// Every number below `total` once, out of order, with nothing kept: a generator that goes through a whole
/// power of two, without those past the end.
pub(crate) fn shuffled(total: u64, seed: u64) -> impl Iterator<Item = u64> + Clone {
    let size = total.next_power_of_two();
    let (step, add) = (seed & !7 | 5, seed >> 32 | 1);
    let mut x = seed;
    (0..size)
        .map(move |_| {
            x = x.wrapping_mul(step).wrapping_add(add) & (size - 1);
            x
        })
        .filter(move |&x| x < total)
}

/// A question with room for an answer of 1232 bytes, a DNS tunnel's usual.
fn query(id: u16, name: &str, record: u16) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    q[..2].copy_from_slice(&id.to_be_bytes());
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend([record, 1].map(u16::to_be_bytes).concat());
    q.extend(OPT);
    q
}

const OPT: [u8; 11] = [0, 0, 41, (1232u16 >> 8) as u8, 1232u16 as u8, 0, 0, 0, 0, 0, 0];

/// Whether it is an answer to that question.
fn answers(query: &[u8], answer: &[u8]) -> bool {
    let end = query.len() - OPT.len();
    answer.len() >= end && answer[..2] == query[..2] && answer[2] & 0x80 != 0 && answer[12..end].eq_ignore_ascii_case(&query[12..end])
}

/// No error, or no such name: the resolver found out. An address of no public place is what a filter says.
fn knows(answer: &[u8]) -> bool {
    matches!(answer[3] & 0x0f, 0 | 3) && crate::ech::a_records(answer).is_some_and(|all| {
        !all.iter().any(|ip| matches!(ip, IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()))
    })
}

pub(crate) fn random() -> u64 {
    RandomState::new().hash_one(0)
}

fn new_name(random: u64, domain: &str) -> String {
    format!("{random:016x}.{domain}")
}

/// The resolver's answers and how long each took, a question asked again as often as `tries`: a filtered network loses packets.
/// All on one socket, as a router counts those. The first question is the slowest, a name it has not seen: once that is
/// answered the others are not waited for as long.
async fn ask(udp: &Udp, to: SocketAddrV4, questions: &[(&str, u16)], tries: u32) -> Vec<Option<(Duration, Vec<u8>)>> {
    let (mut got, mut wait, mut buf) = (vec![None; questions.len()], WAIT, vec![0; 4096]);
    let Ok(socket) = udp(to.into()) else { return got };
    for _ in 0..tries {
        let sent = Instant::now();
        let asked: Vec<_> = questions.iter().map(|(name, record)| query(random() as u16, name, *record)).collect();
        for (query, _) in asked.iter().zip(&got).filter(|q| q.1.is_none()) {
            let _ = socket.send_to(query, SocketAddr::from(to)).await;
        }
        while got.iter().any(Option::is_none) {
            let Ok(Ok((n, from))) = tokio::time::timeout(wait.saturating_sub(sent.elapsed()), socket.recv_from(&mut buf)).await else { break };
            if from == to.into() && let Some(i) = asked.iter().position(|q| answers(q, &buf[..n])) {
                let took = sent.elapsed();
                got[i].get_or_insert((took, buf[..n].to_vec()));
                if i == 0 {
                    wait = WAIT.min(took * 3 + Duration::from_millis(500));
                }
            }
        }
    }
    got
}

/// What a tunnel needs of a resolver: names it has not seen, and one of the `wanted` records that passes.
async fn test(udp: Udp, to: SocketAddrV4, domain: String, wanted: [bool; RECORDS.len()]) -> Option<Resolver> {
    let new = new_name(random(), &domain);
    let records = RECORDS.iter().zip(wanted).filter(|r| r.1).map(|((_, record), _)| (if *record == 5 { ALIAS } else { &domain[..] }, *record));
    let mut got = ask(&udp, to, &[(&new[..], found_by(wanted))].into_iter().chain(records).collect::<Vec<_>>(), 3).await;
    // each in its own place: one that was not asked for has no answer
    RECORDS.iter().enumerate().filter(|(i, _)| !wanted[*i]).for_each(|(i, _)| got.insert(i + 1, None));
    let took = got[0].as_ref().filter(|a| knows(&a.1))?.0;
    // cut short, it has the record but no room for it
    let cut = |a: &[u8]| a[2] & 2 != 0;
    let passes = std::array::from_fn(|i| got[i + 1].as_ref().is_some_and(|(_, a)| a[3] & 0x0f == 0 && (a[6..8] != [0, 0] || cut(a)) && knows(a)));
    let large = got[1].as_ref().is_some_and(|(_, a)| !cut(a) && a.len() > 512);
    passes.contains(&true).then(|| Resolver { ip: *to.ip(), ms: took.as_millis() as u32, large, passes })
}

/// The record a scan's own question is for: A, which the fewest networks drop, where that is one of the wanted.
fn found_by(wanted: [bool; RECORDS.len()]) -> u16 {
    RECORDS.iter().zip(wanted).filter(|r| r.1).map(|r| r.0.1).min_by_key(|r| *r != 1).unwrap_or(1)
}

/// How fast to ask: faster while the network keeps up; once it did not, slower for good.
struct Pace {
    rate: f64,
    most: f64,
}

impl Pace {
    fn new(most: u32) -> Pace {
        let most = f64::from(most.clamp(1, FASTEST));
        Pace { rate: START.min(most), most }
    }

    /// Takes how many of a batch's control questions were answered: whether the batch counts.
    fn kept_up(&mut self, answered: usize, of: usize) -> bool {
        // one in ten is lost on a filtered network without any scan
        if answered * 10 >= of * 7 {
            if of > 0 {
                self.rate = (self.rate * 1.5).min(self.most);
            }
            return true;
        }
        let slowest = self.rate <= SLOWEST;
        if !slowest {
            self.rate = (self.rate * 0.7).max(SLOWEST);
            self.most = self.rate;
        }
        // as slow as it gets, losses are the network's own
        slowest && answered > 0
    }
}

pub enum Event {
    /// how many are asked by now, of `Scan::total`, and how many a second
    Asked(u64, u32),
    Found(Resolver),
}

pub struct Scan {
    pub targets: Targets,
    /// how many of them, picked at random; more than there are is all
    pub count: u64,
    /// how often an address that stays silent is asked
    pub passes: u32,
    /// addresses a second, at most
    pub most: u32,
    pub domain: String,
    /// which of `RECORDS` are looked for: who passes one of them is found
    pub records: [bool; RECORDS.len()],
    /// resolvers that worked before
    pub known: Vec<Ipv4Addr>,
}

impl Scan {
    pub fn total(&self) -> u64 {
        self.count.min(self.targets.total) * u64::from(self.passes)
    }

    /// Scans to the end; dropped, it stops. `udp` makes the sockets.
    pub async fn run(&self, udp: &Udp, tell: impl FnMut(Event)) -> Result<(), String> {
        let controls: Vec<_> = CONTROLS.iter().chain(&self.known).copied().take(10).collect();
        self.run_on(udp, 53, NOBODY, &controls, tell).await
    }

    async fn run_on(&self, udp: &Udp, port: u16, nobody: Ipv4Addr, controls: &[Ipv4Addr], tell: impl FnMut(Event)) -> Result<(), String> {
        if !crate::spoof::is_domain(&self.domain) || self.domain.len() > 200 {
            return Err(format!("Not a domain: {}", self.domain));
        }
        if self.targets.total == 0 {
            return Err("No IPv4 address to scan.".into());
        }
        let to = move |ip| SocketAddrV4::new(ip, port);
        let record = found_by(self.records);
        // whether the resolver answers, for a name of its own
        let works = |ip: Ipv4Addr, tries| {
            let (udp, name) = (udp.clone(), new_name(random(), &self.domain));
            async move { ask(&udp, to(ip), &[(&name, record)], tries).await[0].is_some().then_some(ip) }
        };
        let (fake, working) = tokio::join!(works(nobody, 2), futures_util::future::join_all(controls.iter().map(|&ip| works(ip, 2))));
        if fake.is_some() {
            return Err("This network answers every DNS question itself, whatever address it is for: a scan here finds only fakes.".into());
        }
        let controls = RefCell::new(working.into_iter().flatten().collect::<Vec<_>>());
        let socket = udp(to(nobody).into()).map_err(|e| e.to_string())?;
        let key = RandomState::new();
        let question = |ip: Ipv4Addr| {
            let of_ip = key.hash_one(ip);
            query(of_ip as u16, &new_name(of_ip, &self.domain), record)
        };
        if controls.borrow().is_empty() {
            socket.send_to(&question(nobody), to(nobody)).await.map_err(|e| format!("The network is not there: {e}"))?;
        }
        let (answered, testing, tell) = (RefCell::new(HashSet::new()), Cell::new(0), RefCell::new(tell));

        let hear = async {
            let (mut waiting, mut tests, mut buf) = (VecDeque::new(), tokio::task::JoinSet::new(), [0; 4096]);
            loop {
                while tests.len() < AT_ONCE && let Some(ip) = waiting.pop_front() {
                    tests.spawn(test(udp.clone(), to(ip), self.domain.clone(), self.records));
                }
                testing.set(tests.len());
                tokio::select! {
                    Ok((n, SocketAddr::V4(from))) = socket.recv_from(&mut buf) => {
                        let ip = *from.ip();
                        if from.port() == port && answers(&question(ip), &buf[..n]) && answered.borrow_mut().insert(ip) && knows(&buf[..n]) {
                            waiting.push_back(ip);
                        }
                    }
                    Some(tested) = tests.join_next() => if let Ok(Some(found)) = tested {
                        if controls.borrow().is_empty() {
                            controls.borrow_mut().push(found.ip);
                        }
                        (tell.borrow_mut())(Event::Found(found));
                    },
                    // the socket's error, and nothing under test
                    else => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        };

        let send = async {
            let (mut pace, mut asked, mut lost) = (Pace::new(self.most), 0, 0);
            for _ in 0..self.passes {
                let mut order = shuffled(self.targets.total, key.hash_one("order")).take(usize::try_from(self.count).unwrap_or(usize::MAX));
                let mut more = true;
                while more {
                    let before = (order.clone(), asked);
                    let (start, mut sent, mut checks) = (Instant::now(), 0.0, tokio::task::JoinSet::new());
                    while more && start.elapsed() < BATCH {
                        // three a second, each a new connection as the addresses' are
                        if checks.len() as f64 <= start.elapsed().as_secs_f64() * 3.0 {
                            let control = controls.borrow().get(checks.len() % controls.borrow().len().max(1)).copied();
                            if let Some(ip) = control {
                                checks.spawn(works(ip, 1));
                            }
                        }
                        while sent < start.elapsed().as_secs_f64() * pace.rate {
                            let Some(i) = order.next() else {
                                more = false;
                                break;
                            };
                            (sent, asked) = (sent + 1.0, asked + 1);
                            let ip = self.targets.at(i);
                            // one the system refuses to send is one with no answer; a network that is gone, the controls tell
                            if !answered.borrow().contains(&ip) {
                                let _ = socket.send_to(&question(ip), to(ip)).await;
                            }
                        }
                        (tell.borrow_mut())(Event::Asked(asked, pace.rate as u32));
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let of = checks.len();
                    if pace.kept_up(checks.join_all().await.iter().flatten().count(), of) {
                        lost = 0;
                        continue;
                    }
                    ((order, asked), more) = (before, true);
                    lost += 1;
                    let mut back = false;
                    for _ in 0..60 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let control = controls.borrow()[0];
                        back = works(control, 1).await.is_some();
                        if back {
                            break;
                        }
                    }
                    if !back || lost == 10 {
                        return Err("The network stopped answering.".to_string());
                    }
                }
                tokio::time::sleep(WAIT).await;
            }
            while testing.get() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        };
        tokio::select! {
            end = send => end,
            _ = hear => unreachable!(),
        }
    }
}

/// The resolvers found, kept until the user removes them: a text file, `address ms large|small txt,a` a line.
pub struct Bank {
    file: PathBuf,
    pub found: BTreeMap<Ipv4Addr, Resolver>,
}

impl Bank {
    pub fn load(folder: &Path) -> Bank {
        let file = folder.join("resolver_bank.txt");
        let line = |l: &str| {
            let mut words = l.split_whitespace();
            let (ip, ms, large) = (words.next()?.parse().ok()?, words.next()?.parse().ok()?, words.next()? == "large");
            // one from before 1.6.0 was found by TXT
            let passes = words.next().unwrap_or("txt");
            let r = Resolver { ip, ms, large, passes: RECORDS.map(|r| passes.split(',').any(|p| p == r.0)) };
            Some((r.ip, r))
        };
        let found = std::fs::read_to_string(&file).unwrap_or_default().lines().filter_map(line).collect();
        Bank { file, found }
    }

    /// Takes one that a scan for the `wanted` records found: of the others it is known what was known.
    pub fn add(&mut self, mut r: Resolver, wanted: [bool; RECORDS.len()]) {
        if let Some(old) = self.found.get(&r.ip) {
            (0..wanted.len()).filter(|i| !wanted[*i]).for_each(|i| r.passes[i] = old.passes[i]);
            r.large |= !wanted[0] && old.large;
        }
        self.found.insert(r.ip, r);
    }

    pub fn save(&self) -> Result<(), String> {
        let text: String = self.found.values().map(|r| format!("{} {} {} {}\n", r.ip, r.ms, if r.large { "large" } else { "small" }, r.records().map(|r| r.0).collect::<Vec<_>>().join(","))).collect();
        let part = self.file.with_extension("part");
        let folder = self.file.parent().map_or(Ok(()), std::fs::create_dir_all);
        folder.and_then(|_| std::fs::write(&part, text)).and_then(|_| std::fs::rename(&part, &self.file)).map_err(|e| format!("Could not save the resolver bank: {e}"))
    }

    /// The best for a tunnel first.
    pub fn sorted(&self) -> Vec<Resolver> {
        let mut all: Vec<_> = self.found.values().copied().collect();
        all.sort_by_key(rank);
        all
    }
}

/// Where a resolver goes in the bank, the lowest first: the tunnels take them from the top.
fn rank(r: &Resolver) -> (bool, bool, u32) {
    // what makes a resolver better for a tunnel: TXT, which most of them need, large answers, then speed, until the owner
    // says otherwise
    (!r.passes[0], !r.large, r.ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_however_it_is_written() {
        let t = Targets::parse("\u{feff}1.1.1.1:53, 8.8.8.0/30;8.8.8.2\r\n# 9.9.9.9\nresolver 10.0.0.7/31 # home\n1.1.1.1 ::1 5.5.5.5:5353 1.2.3.4/33");
        let all: Vec<String> = (0..t.total).map(|i| t.at(i).to_string()).collect();
        assert_eq!(all, ["1.1.1.1", "8.8.8.0", "8.8.8.1", "8.8.8.2", "8.8.8.3", "10.0.0.6", "10.0.0.7"]);
        assert_eq!(t.skipped, 4);
        assert_eq!(Targets::parse("0.0.0.0/0").at(u64::from(u32::MAX)), Ipv4Addr::BROADCAST);
    }

    #[test]
    fn irans_ranges_are_all_read() {
        let t = Targets::iran();
        assert_eq!((t.total, t.skipped), (10_800_128, 0));
        let t = Targets::resolvers();
        assert_eq!((t.total, t.skipped), (59_812, 0));
    }

    #[test]
    fn every_address_once_out_of_order() {
        for total in [0, 1, 2, 5, 256, 1000] {
            let mut order: Vec<u64> = shuffled(total, random()).collect();
            assert!(total < 256 || !order.is_sorted());
            order.sort_unstable();
            assert_eq!(order, (0..total).collect::<Vec<_>>());
        }
    }

    #[test]
    fn the_bank_outlives_the_app() {
        let folder = std::env::temp_dir().join(format!("jiyu-bank-{:x}", random()));
        std::fs::create_dir(&folder).unwrap();
        let mut bank = Bank::load(&folder);
        for (ip, ms, large, passes) in [("1.1.1.1", 90, true, [true; 4]), ("2.2.2.2", 10, false, [false, true, false, true]), ("3.3.3.3", 40, true, [true, false, true, false])] {
            let ip = ip.parse().unwrap();
            bank.found.insert(ip, Resolver { ip, ms, large, passes });
        }
        bank.save().unwrap();
        assert_eq!(Bank::load(&folder).found, bank.found);
        assert_eq!(bank.sorted().iter().map(|r| r.ms).collect::<Vec<_>>(), [40, 90, 10]);
        // looked at again for A alone: what it does with TXT is as it was
        let ip = "1.1.1.1".parse().unwrap();
        bank.add(Resolver { ip, ms: 5, large: false, passes: [false, true, false, false] }, [false, true, false, false]);
        assert_eq!(bank.found[&ip], Resolver { ip, ms: 5, large: true, passes: [true; 4] });
        bank.add(Resolver { ip, ms: 5, large: false, passes: [false, true, false, false] }, [true; 4]);
        assert_eq!(bank.found[&ip].passes, [false, true, false, false]);
        // a line of an older version
        std::fs::write(folder.join("resolver_bank.txt"), "1.1.1.1 90 large\n").unwrap();
        assert_eq!(Bank::load(&folder).sorted()[0].records().collect::<Vec<_>>(), [("txt", 16)]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A resolver on a loopback address: `txt` is how long its TXT answer is, 0 for one cut short. It drops questions for
    /// the records `drops`, and its address for every name is `address`.
    fn resolver(ip: &str, port: u16, txt: usize, rcode: u8, mut deaf: u32, drops: &'static [u8], address: Option<[u8; 4]>) {
        let socket = std::net::UdpSocket::bind((ip, port)).unwrap();
        std::thread::spawn(move || {
            let mut buf = [0; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                if deaf > 0 {
                    deaf -= 1;
                    continue;
                }
                let mut a = buf[..n - OPT.len()].to_vec();
                let record = a[a.len() - 3];
                if drops.contains(&record) {
                    continue;
                }
                (a[2], a[3], a[11]) = (0x81, 0x80 | rcode, 0);
                let data = match record {
                    1 => address.unwrap_or([192, 0, 2, 9]).to_vec(),
                    28 => vec![0x20; 16],
                    5 => vec![0],
                    _ => vec![0; txt],
                };
                // the domain itself, a.test, or the other's; else a new name under it
                if rcode == 0 && (a[12] == 1 || record == 5 || address.is_some()) {
                    if data.is_empty() {
                        a[2] |= 2;
                    } else {
                        a[7] = 1;
                        a.extend([&[0xc0, 12, 0, record, 0, 1, 0, 0, 0, 9][..], &(data.len() as u16).to_be_bytes(), &data].concat());
                    }
                } else if rcode == 0 {
                    a[3] |= 3;
                }
                let _ = socket.send_to(&a, from);
            }
        });
    }

    async fn scan(list: &str, port: u16, nobody: &str, records: [bool; 4]) -> Result<Vec<(String, bool, String)>, String> {
        let scan = Scan { targets: Targets::parse(list), count: u64::MAX, passes: 2, most: FASTEST, domain: "a.test".into(), records, known: vec![] };
        let (mut found, mut asked) = (Vec::new(), 0);
        let (udp, controls) = (crate::dns::Ways::plain().udp, ["127.9.0.3".parse().unwrap()]);
        let end = scan.run_on(&udp, port, nobody.parse().unwrap(), &controls, |e| match e {
            Event::Found(r) => found.push((r.ip.to_string(), r.large, r.records().map(|r| r.0).collect::<Vec<_>>().join(","))),
            Event::Asked(n, _) => asked = n,
        });
        end.await?;
        assert_eq!(asked, scan.total());
        found.sort();
        Ok(found)
    }

    #[tokio::test]
    async fn finds_what_a_tunnel_can_use() {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        resolver("127.9.0.3", port, 900, 0, 0, &[], None);
        resolver("127.9.0.20", port, 0, 0, 0, &[28], None);
        // answers only from the second question on, as after a lost packet
        resolver("127.9.0.40", port, 100, 0, 1, &[], None);
        // no TXT comes through it
        resolver("127.9.0.50", port, 900, 0, 0, &[16], None);
        // a filter's answer, whatever the name
        resolver("127.9.0.55", port, 900, 0, 0, &[], Some([10, 10, 34, 34]));
        // refuses
        resolver("127.9.0.60", port, 900, 5, 0, &[], None);
        let expected = [("127.9.0.20", false, "txt,a,cname"), ("127.9.0.3", true, "txt,a,cname,aaaa"), ("127.9.0.40", false, "txt,a,cname,aaaa"), ("127.9.0.50", false, "a,cname,aaaa")];
        let expected = expected.map(|(ip, large, passes)| (ip.to_string(), large, passes.to_string()));
        assert_eq!(scan("127.9.0.0/26", port, "127.9.0.200", [true; 4]).await.unwrap(), expected);
        // for some records alone: the one that drops TXT is none of the first's, and the one that lies is, as it does so of A
        let some = |all: Vec<(String, bool, String)>| all.into_iter().map(|(ip, large, passes)| format!("{} {large} {passes}", ip.rsplit('.').next().unwrap())).collect::<Vec<_>>();
        assert_eq!(some(scan("127.9.0.0/26", port, "127.9.0.200", [true, false, false, false]).await.unwrap()), ["20 false txt", "3 true txt", "40 false txt", "55 true txt"]);
        assert_eq!(some(scan("127.9.0.0/26", port, "127.9.0.200", [false, false, true, true]).await.unwrap()), ["20 false cname", "3 false cname,aaaa", "40 false cname,aaaa", "50 false cname,aaaa", "55 false cname,aaaa"]);
        // a network that answers for an address no one has
        assert!(scan("127.9.0.0/26", port, "127.9.0.3", [true; 4]).await.unwrap_err().contains("fakes"));
        assert!(scan("nothing", port, "127.9.0.200", [true; 4]).await.is_err());
    }

    #[test]
    fn the_pace_finds_what_the_network_takes() {
        // everything is lost past 60 a second
        let (mut pace, mut lost, mut fastest) = (Pace::new(FASTEST), 0, 0f64);
        for _ in 0..50 {
            fastest = fastest.max(pace.rate);
            let answered = if pace.rate > 60.0 { 0 } else { 27 };
            lost += u32::from(!pace.kept_up(answered, 30));
        }
        assert!(lost == 1 && fastest < 80.0 && pace.rate > 40.0, "{lost} lost, {fastest} at most, {} now", pace.rate);
        // a network that takes all
        let mut pace = Pace::new(FASTEST);
        (0..12).for_each(|_| assert!(pace.kept_up(30, 30)));
        assert_eq!(pace.rate, f64::from(FASTEST));
        // one that always loses half still gets on, one that is gone does not
        let mut pace = Pace::new(FASTEST);
        assert!((0..10).any(|_| pace.kept_up(15, 30)) && pace.rate == SLOWEST);
        assert!(!pace.kept_up(0, 30));
        // no control to go by, no faster; the user's own limit holds
        assert!(pace.kept_up(0, 0) && pace.rate == SLOWEST);
        assert_eq!(Pace::new(5).rate, 5.0);
    }

    /// On the internet, at 50 a second: 1000 of Iran's addresses, or those of the file LIST names.
    #[tokio::test]
    #[ignore]
    async fn live() {
        let list = std::env::var("LIST").map(|f| std::fs::read_to_string(f).unwrap());
        let targets = list.map_or_else(|_| Targets::iran(), |l| Targets::parse(&l));
        let scan = Scan { targets, count: 1000, passes: 1, most: 50, domain: DOMAIN.into(), records: [true; 4], known: vec![] };
        let (start, mut found) = (Instant::now(), Vec::new());
        let udp = crate::argo::past_tunnel().udp;
        let end = scan.run(&udp, |e| if let Event::Found(r) = e { found.push(r) }).await;
        found.sort_by_key(rank);
        println!("{end:?}: {} found of {} asked in {:?}, {} carry large answers; by record {:?}; the best {:?}", found.len(), scan.total(), start.elapsed(),
            found.iter().filter(|r| r.large).count(), RECORDS.map(|k| (k.0, found.iter().filter(|r| r.records().any(|r| r == k)).count())), &found[..found.len().min(5)]);
    }
}
