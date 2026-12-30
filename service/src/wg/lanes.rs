//! The engine's threads: one, and another only once those there are full. Each lane is a runtime of one
//! thread, with the connections carried on it, so nothing is passed between threads; a connection goes to
//! another lane whole, as it runs. With less to do the lanes are given up again, down to the one.

use futures_util::task::AtomicWaker;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::runtime::{Builder, Handle, Runtime};

/// A lane is full when its thread runs this much of the time
const FULL: f64 = 0.85;
/// The ticks in a row before another lane comes (half a second), and before one goes (2 s)
const GROW: u32 = 2;
const SHRINK: u32 = 8;
/// One less must leave the others this much at most
const ROOM: f64 = 0.6;
/// What the connections but the largest must take of a full lane for another to help
const MOVABLE: f64 = 0.15;
/// A connection that takes less of a thread is not worth a move
const SMALL: f64 = 0.02;

/// One thread's runtime for the engine; the second value tells its thread's clock once it runs.
pub fn runtime(threads: usize, nap: bool) -> std::io::Result<(Runtime, Clock)> {
    let clock = Clock::default();
    let first = clock.0.clone();
    let mut builder = Builder::new_multi_thread();
    builder.worker_threads(threads).thread_name("jiyu-wg").enable_all().on_thread_start(move || {
        // its worker starts before any thread for blocking calls
        if let Some(id) = this_thread() {
            let _ = first.set(id);
        }
    });
    if nap {
        builder.on_thread_park(super::nap::before_wait).on_thread_unpark(super::nap::after_wait);
    }
    Ok((builder.build()?, clock))
}

/// The CPU time a lane's thread has used.
#[derive(Clone, Default)]
pub struct Clock(Arc<OnceLock<Thread>>);

#[cfg(unix)]
type Thread = libc::clockid_t;
/// A handle, which stays open as long as the service runs
#[cfg(windows)]
type Thread = isize;

#[cfg(unix)]
fn this_thread() -> Option<Thread> {
    let mut id = 0;
    // SAFETY: this thread's own clock
    (unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut id) } == 0).then_some(id)
}

#[cfg(windows)]
fn this_thread() -> Option<Thread> {
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_QUERY_LIMITED_INFORMATION};
    // SAFETY: a handle of this thread's, for others to ask by
    let handle = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, GetCurrentThreadId()) };
    (!handle.is_null()).then_some(handle as isize)
}

#[cfg(windows)]
fn used(thread: Thread) -> Duration {
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetThreadTimes};
    let mut times = [FILETIME::default(); 4];
    let [made, ended, kernel, user] = &mut times;
    // SAFETY: a handle that is open, and four times to write to
    unsafe { GetThreadTimes(thread as _, made, ended, kernel, user) };
    // in tenths of a microsecond
    let of = |t: &FILETIME| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
    Duration::from_nanos((of(&times[2]) + of(&times[3])) * 100)
}

#[cfg(unix)]
fn used(thread: Thread) -> Duration {
    // SAFETY: a timespec to write to; a thread that ended is an error, and the time stays 0
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(thread, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

impl Clock {
    fn read(&self) -> Duration {
        self.0.get().map_or(Duration::ZERO, |&thread| used(thread))
    }
}

/// A connection's place: its lane, and the time it took there.
#[derive(Default)]
pub struct Card {
    pub lane: Arc<AtomicUsize>,
    busy: AtomicU64,
    /// its part of its lane's load at the last tick, in millionths of a thread
    weight: AtomicU64,
    waker: AtomicWaker,
}

struct Lane {
    handle: Handle,
    /// None: the engine's own, the first
    runtime: Option<Runtime>,
    clock: Clock,
    used: Duration,
}

/// The lanes' and connections' loads, in parts of a thread, and what to do about them.
#[derive(Default)]
struct Balance {
    at: Option<Instant>,
    full: u32,
    slack: u32,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Stay,
    Grow,
    Shrink,
    /// as many, but the connections put anew
    Spread,
}

impl Balance {
    /// After a tick: `loads` of the lanes in use, the connections' as (lane, load), `most` lanes at most;
    /// `stages`: the work itself is in parts for two lanes now, with no connections.
    fn judge(&mut self, loads: &[f64], cards: &[(usize, f64)], most: usize, stages: bool) -> Verdict {
        let fullest = (0..loads.len()).max_by(|&a, &b| loads[a].total_cmp(&loads[b])).unwrap_or(0);
        let (high, low) = (loads[fullest], loads.iter().copied().fold(f64::MAX, f64::min));
        // a lane full of one connection: no other can help it
        let there = cards.iter().filter(|c| c.0 == fullest).map(|c| c.1);
        let parts = stages || there.clone().sum::<f64>() - there.fold(0.0, f64::max) >= MOVABLE;
        let more = low >= FULL && loads.len() < most;
        self.full = if high >= FULL && parts && (more || (!stages && low < 0.5)) { self.full + 1 } else { 0 };
        self.slack = if loads.len() > 1 && loads.iter().sum::<f64>() < ROOM * (loads.len() - 1) as f64 { self.slack + 1 } else { 0 };
        if self.full >= GROW {
            self.full = 0;
            return if more { Verdict::Grow } else { Verdict::Spread };
        }
        if self.slack >= SHRINK {
            self.slack = 0;
            return Verdict::Shrink;
        }
        Verdict::Stay
    }
}

/// A lane's whole load shared among its connections as their own work is: the TUN's packets go where they go.
fn share(loads: &[f64], cards: &mut [(usize, f64)]) {
    for (lane, load) in loads.iter().enumerate() {
        let of: f64 = cards.iter().filter(|c| c.0 == lane).map(|c| c.1).sum();
        for card in cards.iter_mut().filter(|c| c.0 == lane && of > 0.0) {
            card.1 *= load / of;
        }
    }
}

/// Where each connection goes of `lanes`, the busiest first, each to the one with the least so far. One of
/// no weight stays, when its lane does.
fn places(lanes: usize, cards: &[(usize, f64)]) -> Vec<usize> {
    let mut loads = vec![0.0f64; lanes];
    let mut order: Vec<usize> = (0..cards.len()).collect();
    order.sort_by(|&a, &b| cards[b].1.total_cmp(&cards[a].1));
    let mut to = vec![0; cards.len()];
    for i in order {
        let (lane, load) = cards[i];
        to[i] = if load < SMALL && lane < loads.len() { lane } else { (0..loads.len()).min_by(|&a, &b| loads[a].total_cmp(&loads[b])).unwrap() };
        loads[to[i]] += load;
    }
    to
}

pub struct Lanes {
    most: usize,
    lanes: Mutex<Vec<Lane>>,
    active: AtomicUsize,
    cards: Mutex<Vec<Weak<Card>>>,
    balance: Mutex<Balance>,
}

impl Lanes {
    /// On the engine's own runtime, where this is called: the first lane. `most` lanes at most, and no more
    /// than the processor has for them.
    pub fn new(clock: Clock, most: usize) -> Arc<Lanes> {
        let most = most.min(std::thread::available_parallelism().map_or(1, |n| n.get()));
        let first = Lane { handle: Handle::current(), runtime: None, clock, used: Duration::ZERO };
        Arc::new(Lanes { most, lanes: Mutex::new(vec![first]), active: AtomicUsize::new(1), cards: Mutex::default(), balance: Mutex::default() })
    }

    pub fn most(&self) -> usize {
        self.most
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn handle(&self, lane: usize) -> Handle {
        let lanes = self.lanes.lock().unwrap();
        lanes.get(lane).unwrap_or(&lanes[0]).handle.clone()
    }

    /// Runs a connection on the lane with the least to do, `lane` then telling which, wherever it goes later.
    pub fn run(self: &Arc<Self>, lane: Arc<AtomicUsize>, work: impl Future<Output = ()> + Send + 'static) {
        let card = Arc::new(Card { lane, ..Default::default() });
        {
            // those that run now: one that just ended has left its place free
            let mut cards = self.cards.lock().unwrap();
            let (mut loads, mut all, mut count) = (vec![0; self.active()], 0, 0);
            cards.retain(|other| {
                let Some(other) = other.upgrade() else { return false };
                let weight = other.weight.load(Ordering::Relaxed);
                if let Some(load) = loads.get_mut(other.lane.load(Ordering::Relaxed)) {
                    *load += weight;
                }
                (all, count) = (all + weight, count + 1);
                true
            });
            // till the next tick tells, as heavy as the others are
            card.weight.store((all / count.max(1)).max((SMALL * 1e6) as u64), Ordering::Relaxed);
            let least = (0..loads.len()).min_by_key(|&lane| loads[lane]).unwrap_or(0);
            card.lane.store(least, Ordering::Relaxed);
            cards.push(Arc::downgrade(&card));
        }
        self.launch(card, Box::pin(work));
    }

    fn launch(self: &Arc<Self>, card: Arc<Card>, mut work: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let lane = card.lane.load(Ordering::Relaxed);
        let lanes = self.clone();
        self.handle(lane).spawn(async move {
            let done = poll_fn(|cx| {
                card.waker.register(cx.waker());
                if card.lane.load(Ordering::Relaxed) != lane {
                    return Poll::Ready(false);
                }
                let start = Instant::now();
                let polled = work.as_mut().poll(cx).map(|()| true);
                card.busy.fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
                polled
            })
            .await;
            if !done {
                lanes.launch(card, work);
            }
        });
    }

    /// Looks at the threads, some times a second; `stages`: the engine's own work is in parts now. Some(n): n lanes from now on; `open` readies one more
    /// before anything goes there.
    pub fn tick(&self, stages: bool, open: impl FnOnce(usize)) -> Option<usize> {
        if self.most < 2 {
            return None;
        }
        let mut balance = self.balance.lock().unwrap();
        let now = Instant::now();
        let since = balance.at.replace(now).map_or(0.0, |at| (now - at).as_secs_f64());
        let active = self.active();
        let loads: Vec<f64> = self.lanes.lock().unwrap().iter_mut().take(active).map(|lane| {
            let used = std::mem::replace(&mut lane.used, lane.clock.read());
            lane.used.saturating_sub(used).as_secs_f64() / since
        }).collect();
        let mut cards = Vec::new();
        self.cards.lock().unwrap().retain(|card| card.upgrade().map(|card| cards.push(card)).is_some());
        let mut weights: Vec<(usize, f64)> = cards.iter().map(|c| (c.lane.load(Ordering::Relaxed), c.busy.swap(0, Ordering::Relaxed) as f64 / 1e9 / since)).collect();
        if since == 0.0 {
            return None;
        }
        share(&loads, &mut weights);
        for (card, &(_, weight)) in cards.iter().zip(&weights) {
            card.weight.store((weight * 1e6) as u64, Ordering::Relaxed);
        }
        let verdict = balance.judge(&loads, &weights, self.most, stages);
        let next = match verdict {
            Verdict::Stay => return None,
            Verdict::Grow => active + 1,
            Verdict::Shrink => active - 1,
            Verdict::Spread => active,
        };
        if next > self.lanes.lock().unwrap().len() {
            let (runtime, clock) = runtime(1, true).ok()?;
            self.lanes.lock().unwrap().push(Lane { handle: runtime.handle().clone(), runtime: Some(runtime), clock, used: Duration::ZERO });
        }
        if next > active {
            {
                let mut lanes = self.lanes.lock().unwrap();
                lanes[active].used = lanes[active].clock.read();
            }
            open(active);
        }
        self.active.store(next, Ordering::Relaxed);
        for (card, to) in cards.iter().zip(places(next, &weights)) {
            if card.lane.swap(to, Ordering::Relaxed) != to {
                card.waker.wake();
            }
        }
        (next != active).then_some(next)
    }

    /// Ends the threads but the first, without waiting: a runtime dropped in an async context panics.
    pub fn close(&self) {
        self.active.store(1, Ordering::Relaxed);
        for lane in self.lanes.lock().unwrap().iter_mut() {
            if let Some(runtime) = lane.runtime.take() {
                runtime.shutdown_background();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn another_thread_is_the_last_resort() {
        let mut b = Balance::default();
        let two = [(0, 0.4), (0, 0.4)];
        // busy, but not full; full for a moment; full of one connection
        assert_eq!((0..9).map(|_| b.judge(&[0.8], &two, 4, false)).find(|v| *v != Verdict::Stay), None);
        assert_eq!((b.judge(&[0.9], &two, 4, false), b.judge(&[0.5], &two, 4, false), b.judge(&[0.9], &two, 4, false)), (Verdict::Stay, Verdict::Stay, Verdict::Stay));
        assert_eq!(b.judge(&[0.95], &two, 4, false), Verdict::Grow);
        assert_eq!((0..9).map(|_| b.judge(&[1.0], &[(0, 0.9), (0, 0.01)], 4, false)).find(|v| *v != Verdict::Stay), None);
        // many small ones are worth another
        let eight = [(0, 0.06); 8];
        assert_eq!((b.judge(&[1.0], &eight, 4, false), b.judge(&[1.0], &eight, 4, false)), (Verdict::Stay, Verdict::Grow));
        // no more than there may be
        assert_eq!((0..9).map(|_| b.judge(&[1.0], &two, 1, false)).find(|v| *v != Verdict::Stay), None);
        // two lanes, one full: spread, not a third
        let spread = [(0, 0.5), (0, 0.5), (1, 0.1)];
        assert_eq!((b.judge(&[1.0, 0.2], &spread, 4, false), b.judge(&[1.0, 0.2], &spread, 4, false)), (Verdict::Stay, Verdict::Spread));
        // WireGuard's parts need no connections
        assert_eq!((b.judge(&[1.0], &[], 2, true), b.judge(&[1.0], &[], 2, true)), (Verdict::Stay, Verdict::Grow));
    }

    #[test]
    fn a_thread_goes_when_the_others_have_room() {
        let mut b = Balance::default();
        let seen: Vec<Verdict> = (0..8).map(|_| b.judge(&[0.3, 0.2], &[], 4, false)).collect();
        assert!(seen[..7].iter().all(|v| *v == Verdict::Stay) && seen[7] == Verdict::Shrink, "{seen:?}");
        assert_eq!((0..20).map(|_| b.judge(&[0.5, 0.3], &[], 4, false)).find(|v| *v != Verdict::Stay), None, "one would be too full again");
    }

    #[test]
    fn the_busiest_are_spread() {
        assert_eq!(places(2, &[(0, 0.4), (0, 0.3), (0, 0.2)]), [0, 1, 1]);
        assert_eq!(places(2, &[(1, 0.0), (0, 0.01)]), [1, 0], "quiet ones stay");
        assert_eq!(places(1, &[(1, 0.0), (1, 0.3)]), [0, 0], "none on a lane given up");
        let mut cards = [(0, 0.1), (0, 0.3), (1, 0.0)];
        share(&[0.8, 0.5], &mut cards);
        assert!((cards[0].1 - 0.2).abs() < 1e-9 && (cards[1].1 - 0.6).abs() < 1e-9 && cards[2].1 == 0.0, "{cards:?}");
    }

    /// New ones fill the places of those that ended.
    #[tokio::test]
    async fn a_new_connection_goes_where_there_is_room() {
        let lanes = Lanes::new(Clock::default(), 2);
        if lanes.most() < 2 {
            return;
        }
        lanes.active.store(2, Ordering::Relaxed); // the second's work runs on the first here
        let start = || {
            let (lane, (end, ended)) = (Arc::<AtomicUsize>::default(), tokio::sync::oneshot::channel::<()>());
            lanes.run(lane.clone(), async { drop(ended.await) });
            (lane, end)
        };
        let mut running: Vec<_> = (0..4).map(|_| start()).collect();
        let on = |r: &(Arc<AtomicUsize>, _)| r.0.load(Ordering::Relaxed);
        assert_eq!(running.iter().map(on).collect::<Vec<_>>(), [0, 1, 0, 1]);
        for lane in [1, 0, 0] {
            let i = running.iter().position(|r| on(r) == lane).unwrap();
            drop(running.remove(i));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            running.push(start());
            assert_eq!(on(running.last().unwrap()), lane);
        }
    }

    /// A connection moved between threads again and again, its bytes all there and in order.
    #[test]
    fn a_connection_moves_as_it_runs() {
        let (runtime, clock) = runtime(1, false).unwrap();
        runtime.block_on(async {
            let lanes = tokio::spawn(async move { Lanes::new(clock, 4) }).await.unwrap();
            if lanes.most() < 2 {
                return;
            }
            let (other, clock) = super::runtime(1, true).unwrap();
            lanes.lanes.lock().unwrap().push(Lane { handle: other.handle().clone(), runtime: Some(other), clock, used: Duration::ZERO });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut app = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut echo = jiyu_net::roam::Roaming::new(stream);
            let lane = Arc::new(AtomicUsize::new(0));
            let threads = Arc::new(Mutex::new(std::collections::HashSet::new()));
            let seen = threads.clone();
            lanes.run(lane.clone(), async move {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = echo.read(&mut buf).await {
                    seen.lock().unwrap().insert(std::thread::current().id());
                    echo.write_all(&buf[..n]).await.unwrap();
                }
            });
            for round in 0..200u32 {
                let sent: Vec<u8> = (0..5000u32).map(|i| (i * round) as u8).collect();
                let mut back = vec![0; sent.len()];
                let (w, r) = tokio::time::timeout(Duration::from_secs(5), async {
                    let (mut read, mut write) = app.split();
                    tokio::join!(write.write_all(&sent), read.read_exact(&mut back))
                })
                .await
                .expect("stuck");
                (w.unwrap(), r.unwrap());
                assert_eq!(back, sent);
                let card = lanes.cards.lock().unwrap()[0].upgrade().unwrap();
                card.lane.store(round as usize % 2, Ordering::Relaxed);
                card.waker.wake();
            }
            assert_eq!(threads.lock().unwrap().len(), 2);
            lanes.close();
        });
        runtime.shutdown_background();
    }
}
