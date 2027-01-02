//! The CDN scanner of the Net tools page: on which addresses, and on which of their ports, sites behind a CDN are reached from this
//! network. Each is a TLS handshake under the site's own name with its certificate checked, as an open port alone may be a filter's.
//! It says nothing of the site's own server: a CDN ends the TLS itself, and may have nothing behind that port.

use crate::dns::Client;
use crate::mhr::Dial;
use futures_util::{StreamExt, future, stream};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{Instant, sleep, sleep_until, timeout};

/// Sites behind each, the most visited first, each of which opened from a free network (2027-01-01): of Tranco's list and the names
/// that web pages ask for, by what DNS said of them.
pub const CDNS: [(&str, &str); 3] =
    [("Cloudflare", include_str!("cdn/cloudflare.txt")), ("Fastly", include_str!("cdn/fastly.txt")), ("Akamai", include_str!("cdn/akamai.txt"))];
/// Those that Cloudflare takes TLS on.
pub const PORTS: [u16; 6] = [443, 2053, 2083, 2087, 2096, 8443];

/// Between two questions or connections at first. A home router remembers each connection for some minutes, and takes no new one once
/// its table is full: the owner's did so after 500 to 2000 of them, for three minutes, while the VPN went on (2027-01-01). So the scan
/// looks whether the line still takes any, waits if not, and is slower from then on.
const PACE: Duration = Duration::from_millis(80);
const SLOWEST: Duration = Duration::from_millis(500);
/// Between two looks at a line that takes no connection, or two questions to one that is silent; and how long a line may be so
const LOOK: Duration = Duration::from_secs(5);
const GONE: Duration = Duration::from_secs(600);
/// What it is given then to forget more than the one connection it took
const REST: Duration = Duration::from_secs(30);
/// How many addresses are asked whether the line takes connections: one alone may be silent itself
const WITNESSES: usize = 3;
/// How often one is asked, where the line was full meanwhile; and how often where it was not and nothing came: one lost packet may be why
const TRIES: usize = 4;
const QUIET: usize = 2;
/// After how many addresses that answer on another port, and on this one never, a CDN is taken not to have it
const ENOUGH: u32 = 30;
/// Handshakes at once: a hello that a filter drops is sent again and again, which no pace of connections holds back
const SHAKING: usize = 24;
const NAMES_AT_ONCE: usize = 48;
const ASK: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_secs(3);
const SHAKE: Duration = Duration::from_secs(4);

/// An address of a site's that is reached.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub name: String,
    pub ip: IpAddr,
    pub ports: Vec<u16>,
    /// until the TLS was there, on the fastest of them
    pub took: Duration,
}

/// What a name came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Reached(Vec<Found>),
    /// a port took the connection, and none the TLS: a filter's work, most likely
    Cut,
    /// nothing took a connection
    Silent,
    /// no DNS server has a public address for it
    NoAddress,
}

/// What a scan tells.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// each name once
    Site(Outcome),
    /// the line takes no new connection: it waits till it does, or till it is told to go on; and that this is over
    Waiting(bool),
}

/// The sites behind one of `CDNS`, each with its place there; None: behind all, by turns.
pub fn names(cdn: Option<usize>) -> Vec<(usize, &'static str)> {
    let mut lists: Vec<_> = CDNS.iter().enumerate().filter(|(i, _)| cdn.is_none_or(|c| c == *i)).map(|(i, c)| c.1.lines().map(move |name| (i, name))).collect();
    let mut all = vec![];
    loop {
        let before = all.len();
        all.extend(lists.iter_mut().filter_map(Iterator::next));
        if all.len() == before {
            return all;
        }
    }
}

/// What the first of `servers` with a public address for `name` says: a filter's own answer is a private one.
pub async fn addresses(servers: [Arc<Client>; 2], name: String) -> Vec<IpAddr> {
    for server in servers {
        if let Ok(Ok(mut ips)) = timeout(ASK, server.addresses(&name)).await {
            ips.retain(crate::psiphon::public);
            if !ips.is_empty() {
                return ips;
            }
        }
    }
    vec![]
}

/// How a port answered.
enum Port {
    Open(u16, Duration),
    Cut,
    Silent,
}

/// What this network's way out takes.
struct Line {
    next: Instant,
    every: Duration,
    /// when it took connections again; what was asked before that is asked once more
    back: Instant,
    /// the user said to go on: it is not judged till an address answers after that
    forced: Option<Instant>,
}

/// What showed that the line takes connections: when the last one that did was begun, and the addresses, the last first. Those whose TLS
/// was there too are the better ones, as a filter that saw a name it drops keeps its address silent for minutes.
struct Proof {
    begun: Instant,
    good: Vec<SocketAddr>,
    others: Vec<SocketAddr>,
}

impl Proof {
    fn keep(list: &mut Vec<SocketAddr>, to: SocketAddr) {
        list.retain(|known| known.ip() != to.ip());
        list.insert(0, to);
        list.truncate(WITNESSES);
    }

    fn witnesses(&self) -> Vec<SocketAddr> {
        let mut all = self.good.clone();
        all.extend(self.others.iter().filter(|other| self.good.iter().all(|good| good.ip() != other.ip())));
        all.truncate(WITNESSES);
        all
    }
}

/// Tries `ports` of every address that `find` has for each of `names`, and tells what each came to; dropped, it ends. `force`: to go on,
/// where it waits for the line.
pub async fn scan<F: Future<Output = Vec<IpAddr>>>(
    names: &[(usize, &str)], ports: &[u16], find: impl Fn(String) -> F, dial: &Dial, hello: &'static crate::tls::Hello, force: &tokio::sync::Notify, told: impl Fn(Event),
) {
    let now = Instant::now();
    let (line, shaking) = (&tokio::sync::Mutex::new(Line { next: now, every: PACE, back: now, forced: None }), &tokio::sync::Semaphore::new(SHAKING));
    // whoever waits for a turn does so here, so that one that looks at the line comes before all of them
    let queue = &tokio::sync::Mutex::new(());
    let proof = &Mutex::new(Proof { begun: now, good: vec![], others: vec![] });
    // how often in a row each was silent: many sites share an address, and two times are enough of it
    let silent: &Mutex<HashMap<SocketAddr, u8>> = &Default::default();
    // of each CDN's port the addresses in a row without it, None once one had it
    let without: &Mutex<HashMap<(usize, u16), Option<u32>>> = &Default::default();

    let connect = async |to: SocketAddr| {
        let began = Instant::now();
        let tcp = timeout(CONNECT, dial(to)).await.ok()?.ok()?;
        // reset at its end, a router forgets it in seconds
        crate::spoof::ends_at_once(&tcp);
        let mut proof = proof.lock().unwrap();
        proof.begun = proof.begun.max(began);
        Proof::keep(&mut proof.others, to);
        Some(tcp)
    };
    // whether the line, and not the one that was asked, is why there was no answer since `began`: then once it takes connections again
    let lost = async |began: Instant| {
        let mut line = line.lock().await;
        if line.back > began {
            return true;
        }
        let (proven, known) = { let proof = proof.lock().unwrap(); (proof.begun, proof.witnesses()) };
        if proven >= began || known.is_empty() || line.forced.is_some_and(|forced| proven < forced) {
            return false;
        }
        let looked = Instant::now();
        for _ in 0..2 {
            if stream::iter(&known).map(|&to| connect(to)).buffer_unordered(WITNESSES).any(|tcp| future::ready(tcp.is_some())).await {
                return false;
            }
        }
        told(Event::Waiting(true));
        let takes_again = async {
            let mut next = known.iter().cycle();
            // one that was on its way may prove it too
            while proof.lock().unwrap().begun < looked {
                if looked.elapsed() > GONE {
                    return false;
                }
                sleep(LOOK).await;
                connect(*next.next().expect("one at least")).await;
            }
            sleep(REST).await;
            true
        };
        let again = tokio::select! {
            () = force.notified() => {
                (line.back, line.forced) = (Instant::now(), Some(Instant::now()));
                true
            }
            again = takes_again => {
                if again {
                    (line.back, line.every) = (Instant::now(), (line.every * 3 / 2).min(SLOWEST));
                }
                again
            }
        };
        told(Event::Waiting(false));
        again
    };
    let turn = async || {
        let _first = queue.lock().await;
        let mut line = line.lock().await;
        sleep_until(line.next).await;
        line.next = Instant::now() + line.every;
    };
    let port = async |cdn: usize, name: &str, to: SocketAddr| {
        let needless = || silent.lock().unwrap().get(&to).is_some_and(|&n| n > 1) || matches!(without.lock().unwrap().get(&(cdn, to.port())), Some(Some(n)) if *n >= ENOUGH);
        let (mut quiet, mut end) = (0, Port::Silent);
        for _ in 0..TRIES {
            if quiet == QUIET || needless() {
                break;
            }
            if quiet > 0 {
                sleep(LOOK).await;
            }
            turn().await;
            // others may have told by now
            if needless() {
                break;
            }
            let began = Instant::now();
            let Some(tcp) = connect(to).await else {
                if !lost(began).await {
                    quiet += 1;
                    *silent.lock().unwrap().entry(to).or_default() += 1;
                }
                continue;
            };
            silent.lock().unwrap().remove(&to);
            let connected = began.elapsed();
            let turn = shaking.acquire().await;
            let began = Instant::now();
            let shaken = timeout(SHAKE, crate::tls::connect(tcp, name, hello)).await;
            drop(turn);
            match shaken {
                Ok(Ok(_)) => {
                    Proof::keep(&mut proof.lock().unwrap().good, to);
                    return Port::Open(to.port(), connected + began.elapsed());
                }
                // a filter's own answer, and quick
                Ok(Err(_)) => return Port::Cut,
                Err(_) => if !lost(began).await {
                    quiet += 1;
                    end = Port::Cut;
                }
            }
        }
        end
    };
    let (find, turn, lost) = (&find, &turn, &lost);
    let port = &port;
    let mut all = stream::iter(names).map(|&(cdn, name)| async move {
        let mut ips = vec![];
        for _ in 0..TRIES {
            turn().await;
            let began = Instant::now();
            ips = find(name.to_string()).await;
            if !ips.is_empty() || !lost(began).await {
                break;
            }
        }
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Outcome::NoAddress;
        }
        let each = ips.into_iter().map(|ip| async move { (ip, future::join_all(ports.iter().map(|&p| port(cdn, name, (ip, p).into()))).await) });
        let (mut reached, mut cut) = (vec![], false);
        for (ip, answers) in future::join_all(each).await {
            cut |= answers.iter().any(|a| matches!(a, Port::Cut));
            // an address that answers nowhere says nothing of a port
            if answers.iter().any(|a| !matches!(a, Port::Silent)) {
                let mut without = without.lock().unwrap();
                for (&p, answer) in ports.iter().zip(&answers) {
                    let n = without.entry((cdn, p)).or_insert(Some(0));
                    *n = n.filter(|_| matches!(answer, Port::Silent)).map(|n| n + 1);
                }
            }
            let open: Vec<_> = answers.iter().filter_map(|a| if let Port::Open(port, took) = a { Some((*port, *took)) } else { None }).collect();
            if let Some(took) = open.iter().map(|o| o.1).min() {
                reached.push(Found { name: name.into(), ip, ports: open.iter().map(|o| o.0).collect(), took });
            }
        }
        match (reached.is_empty(), cut) {
            (false, _) => Outcome::Reached(reached),
            (true, true) => Outcome::Cut,
            (true, false) => Outcome::Silent,
        }
    }).buffer_unordered(NAMES_AT_ONCE);
    while let Some(one) = all.next().await {
        told(Event::Site(one));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[test]
    fn the_lists_are_names_each_once() {
        let all = names(None);
        assert_eq!(all.len(), (0..CDNS.len()).map(|i| names(Some(i)).len()).sum::<usize>());
        assert_eq!(all.iter().find(|n| !crate::spoof::is_domain(n.1)), None);
        assert_eq!(all.iter().map(|n| n.1).collect::<std::collections::HashSet<_>>().len(), all.len());
        // by turns, so that a scan that is stopped has some of each
        assert_eq!(all[..3], [0, 1, 2].map(|i| names(Some(i))[0]));
    }

    /// Of a site's addresses only those, and of their ports only those, that answer with its certificate.
    #[tokio::test]
    async fn what_is_reached_and_where() {
        let dir = std::env::temp_dir().join(format!("jiyu-cdn-{}", std::process::id()));
        let ca = crate::mhr::Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap();
        crate::tls::trust_for_tests(btls::x509::X509::from_pem(&ca.pem()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (site, acceptor) = (listener.local_addr().unwrap(), ca.acceptor("a.test", b"\x08http/1.1").unwrap());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                tokio::spawn(async move { std::pin::Pin::new(&mut tls).accept().await });
            }
        });
        // 5.5.5.5 has the site on two ports, 6.6.6.6 nothing
        let dialled = Arc::new(AtomicUsize::new(0));
        let dial: Dial = Arc::new({
            let dialled = dialled.clone();
            move |to| {
                dialled.fetch_add(1, SeqCst);
                Box::pin(async move {
                    if to.ip().to_string() == "5.5.5.5" && to.port() != 2053 { crate::mhr::plain_dial()(site).await } else { Err(std::io::Error::other("silent")) }
                })
            }
        });
        let find = async |name: String| -> Vec<IpAddr> {
            let ips: &[&str] = match name.as_str() {
                "gone.test" => &[],
                "a.test" | "other.test" => &["6.6.6.6", "5.5.5.5", "5.5.5.5"],
                _ => &["6.6.6.6"],
            };
            ips.iter().map(|ip| ip.parse().unwrap()).collect()
        };
        let silent: Vec<String> = (0..20).map(|i| format!("silent{i}.test")).collect();
        let names: Vec<_> = ["a.test", "other.test", "gone.test"].into_iter().chain(silent.iter().map(String::as_str)).map(|name| (0, name)).collect();
        let told = RefCell::new(vec![]);
        scan(&names, &[443, 2053, 8443], find, &dial, crate::tls::hello(""), &Default::default(), |one| told.borrow_mut().push(one)).await;
        let (mut found, mut others) = (vec![], [0; 3]);
        for one in told.into_inner() {
            match one {
                Event::Site(Outcome::Reached(f)) => found.extend(f),
                Event::Site(Outcome::Cut) => others[0] += 1,
                Event::Site(Outcome::Silent) => others[1] += 1,
                Event::Site(Outcome::NoAddress) => others[2] += 1,
                Event::Waiting(_) => panic!("the line is there"),
            }
        }
        // other.test is answered with a.test's certificate
        assert_eq!(others, [1, 20, 1], "{found:?}");
        let [one] = &found[..] else { panic!("{found:?}") };
        assert_eq!((one.name.as_str(), one.ip.to_string().as_str(), &one.ports[..]), ("a.test", "5.5.5.5", &[443, 8443][..]));
        // 126 without the memory of the silent ones: 4 that answer, 2 each of the 4 silent, and the looks at the line
        assert!(dialled.load(SeqCst) <= 20, "{dialled:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A port that a CDN has nowhere is left alone after some addresses; one that it has somewhere, never, nor another CDN's.
    #[tokio::test(start_paused = true)]
    async fn a_port_no_address_has() {
        let dialled: Arc<Mutex<HashMap<(u8, u16), u32>>> = Default::default();
        let dial: Dial = Arc::new({
            let dialled = dialled.clone();
            move |to| {
                let IpAddr::V4(ip) = to.ip() else { unreachable!() };
                *dialled.lock().unwrap().entry((ip.octets()[0], to.port())).or_default() += 1;
                Box::pin(async move {
                    // all take 443 and end it there; of 5.0.0.0/8 one in twenty has 2053 too
                    let open = to.port() == 443 || to.port() == 2053 && ip.octets()[0] == 5 && ip.octets()[3] % 20 == 0;
                    if !open { return Err(std::io::Error::other("silent")) }
                    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                    crate::mhr::plain_dial()(listener.local_addr()?).await
                })
            }
        });
        let all: Vec<(usize, String)> = (0..400).map(|i| (i % 2, format!("{}.test", i / 2))).collect();
        let all: Vec<(usize, &str)> = all.iter().map(|(cdn, name)| (*cdn, name.as_str())).collect();
        // the two CDNs' names are alike: an address of each in turn
        let next = AtomicUsize::new(0);
        let find = async |name: String| vec![IpAddr::from([5 + (next.fetch_add(1, SeqCst) % 2) as u8, 1, 1, name.trim_end_matches(".test").parse().unwrap()])];
        let ends = Cell::new(0);
        scan(&all, &[443, 2053], find, &dial, crate::tls::hello(""), &Default::default(), |one| ends.set(ends.get() + usize::from(one == Event::Site(Outcome::Cut)))).await;
        let dialled = dialled.lock().unwrap();
        // and the looks at the line, where nothing else had proven it
        assert!(ends.get() == 400 && dialled[&(5, 2053)] >= 200, "{ends:?} {dialled:?}");
        // 400 without the rule
        assert!((ENOUGH..200).contains(&dialled[&(6, 2053)]), "{dialled:?}");
    }

    /// A router that takes no more than some connections in some time, for a while: what is asked meanwhile is no site's fault.
    #[tokio::test(start_paused = true)]
    async fn a_line_that_is_full() {
        // it holds 300, each for two minutes
        let held: Arc<Mutex<(Vec<Instant>, usize)>> = Default::default();
        let dial: Dial = Arc::new({
            let held = held.clone();
            move |to| {
                let held = held.clone();
                Box::pin(async move {
                    let full = {
                        let mut held = held.lock().unwrap();
                        held.0.retain(|began| began.elapsed() < Duration::from_secs(120));
                        let full = held.0.len() >= 300;
                        if full { held.1 += 1 } else { held.0.push(Instant::now()) }
                        full
                    };
                    if full || to.port() == 2053 {
                        sleep(Duration::from_secs(60)).await;
                    }
                    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                    crate::mhr::plain_dial()(listener.local_addr()?).await
                })
            }
        });
        let all: Vec<String> = (0..1000).map(|i| format!("{i}.test")).collect();
        let all: Vec<(usize, &str)> = all.iter().map(|name| (0, name.as_str())).collect();
        let find = async |name: String| {
            let n: u16 = name.trim_end_matches(".test").parse().unwrap();
            vec![IpAddr::from([5, 5, (n >> 8) as u8, n as u8])]
        };
        let (cut, waited) = (Cell::new(0), Cell::new(0));
        scan(&all, &[443, 2053], find, &dial, crate::tls::hello(""), &Default::default(), |one| match one {
            Event::Site(Outcome::Cut) => cut.set(cut.get() + 1),
            Event::Site(other) => panic!("{other:?}"),
            Event::Waiting(waits) => waited.set(waited.get() + usize::from(waits)),
        }).await;
        assert_eq!(cut.get(), 1000);
        assert!((1..=8).contains(&waited.get()), "{waited:?}");
    }

    /// A filter that has seen a name it drops keeps that address silent for minutes. Many silent sites after it are no full line.
    #[tokio::test(start_paused = true)]
    async fn a_silent_witness_is_no_full_line() {
        let asked: Arc<Mutex<HashMap<IpAddr, u32>>> = Default::default();
        let dial: Dial = Arc::new(move |to| {
            let times = { let mut asked = asked.lock().unwrap(); let n = asked.entry(to.ip()).or_default(); *n += 1; *n };
            Box::pin(async move {
                let IpAddr::V4(ip) = to.ip() else { unreachable!() };
                // 6.0.0.0/8 never answers; of 5.0.0.0/8 each other one does once
                if ip.octets()[0] == 6 || ip.octets()[3] % 2 == 1 && times > 1 {
                    sleep(Duration::from_secs(60)).await;
                }
                let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                crate::mhr::plain_dial()(listener.local_addr()?).await
            })
        });
        // the last that answers before the silent ones is of those that do once
        let all: Vec<String> = (0..220).map(|i| format!("{i}.test")).collect();
        let all: Vec<(usize, &str)> = all.iter().map(|name| (0, name.as_str())).collect();
        let find = async |name: String| {
            let n: u8 = name.trim_end_matches(".test").parse().unwrap();
            vec![IpAddr::from([if (10..210).contains(&n) { 6 } else { 5 }, 1, 1, n])]
        };
        let ends = RefCell::new([0; 2]);
        scan(&all, &[443], find, &dial, crate::tls::hello(""), &Default::default(), |one| match one {
            Event::Site(Outcome::Cut) => ends.borrow_mut()[0] += 1,
            Event::Site(Outcome::Silent) => ends.borrow_mut()[1] += 1,
            other => panic!("{other:?}"),
        }).await;
        assert_eq!(ends.into_inner(), [20, 200]);
    }

    /// The line takes ten connections and then none, ever: told to go on, the scan does, and does not wait again.
    #[tokio::test(start_paused = true)]
    async fn told_to_go_on_it_does() {
        let taken = Arc::new(AtomicUsize::new(0));
        let dial: Dial = Arc::new(move |_| {
            let full = taken.fetch_add(1, SeqCst) >= 10;
            Box::pin(async move {
                if full {
                    sleep(Duration::from_secs(60)).await;
                }
                let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                crate::mhr::plain_dial()(listener.local_addr()?).await
            })
        });
        let all: Vec<String> = (0..200).map(|i| format!("{i}.test")).collect();
        let all: Vec<(usize, &str)> = all.iter().map(|name| (0, name.as_str())).collect();
        let find = async |name: String| vec![IpAddr::from([5, 1, 1, name.trim_end_matches(".test").parse().unwrap()])];
        let (force, seen, began) = (tokio::sync::Notify::new(), RefCell::new((0, vec![])), Instant::now());
        scan(&all, &[443], find, &dial, crate::tls::hello(""), &force, |one| match one {
            Event::Site(_) => seen.borrow_mut().0 += 1,
            Event::Waiting(waits) => {
                seen.borrow_mut().1.push(waits);
                if waits { force.notify_one() }
            }
        }).await;
        assert_eq!(seen.into_inner(), (200, vec![true, false]));
        assert!(began.elapsed() < GONE, "{:?}", began.elapsed());
    }

    #[test]
    fn who_is_asked_about_the_line() {
        let at = |ip: u8, port| SocketAddr::from(([5, 1, 1, ip], port));
        let mut proof = Proof { begun: Instant::now(), good: vec![], others: vec![] };
        for ip in 1..=5 {
            Proof::keep(&mut proof.others, at(ip, 443));
        }
        Proof::keep(&mut proof.others, at(5, 8443));
        assert_eq!(proof.witnesses(), [at(5, 8443), at(4, 443), at(3, 443)], "the last, each address once");
        Proof::keep(&mut proof.good, at(4, 2053));
        assert_eq!(proof.witnesses(), [at(4, 2053), at(5, 8443), at(3, 443)], "those with TLS first");
    }

    /// From this network, past a VPN that runs: `CDN=` 0 to 2, `N=` how many of its sites after the first `SKIP=`, `DNS=` a server.
    #[tokio::test]
    #[ignore]
    async fn live() {
        let number = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<usize>().ok());
        let (mut names, ways) = (names(number("CDN")), crate::argo::past_tunnel());
        names.drain(..number("SKIP").unwrap_or(0));
        let dns = std::env::var("DNS").unwrap_or("local".into());
        let servers = Client::both(&serde_json::json!({"direct-dns-address": dns, "remote-dns-address": "tcp://8.8.8.8"}), &ways).unwrap();
        let (began, seen) = (Instant::now(), RefCell::new(([0; 5], HashMap::<u16, usize>::new())));
        scan(&names[..number("N").unwrap_or(60).min(names.len())], &PORTS, |name| addresses(servers.clone(), name), &ways.tcp, crate::tls::hello(""), &Default::default(), |one| {
            let (count, by_port) = &mut *seen.borrow_mut();
            count[match &one { Event::Site(Outcome::Reached(_)) => 0, Event::Site(Outcome::Cut) => 1, Event::Site(Outcome::Silent) => 2, Event::Site(Outcome::NoAddress) => 3, Event::Waiting(_) => 4 }] += 1;
            match one {
                Event::Site(Outcome::Reached(found)) => for f in found {
                    println!("{} {} {:?} {} ms", f.name, f.ip, f.ports, f.took.as_millis());
                    f.ports.iter().for_each(|&p| *by_port.entry(p).or_default() += 1);
                },
                Event::Waiting(waits) => println!("waiting: {waits}, after {:?}", began.elapsed()),
                _ => {}
            }
        }).await;
        let (count, by_port) = seen.into_inner();
        println!("reached, cut, silent, no address, waits: {count:?}; addresses by port: {by_port:?}; {:?}", began.elapsed());
    }
}
