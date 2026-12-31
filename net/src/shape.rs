//! The switch Smooth upload, for what goes over UDP with nobody to say how fast (WireGuard, and all that is it): a line with little upload
//! keeps what comes too fast in its modem, some packets of whatever kind, and drops the rest, so that beside an upload a game waits and loses.
//! Here the queue is ours: sent just under the line's rate, what is small first (`tunsafe::Waiting`). Nobody tells that rate. While there is
//! an upload a small ping goes through the tunnel four times a second: once they come late the line is full, and what it took is its rate.
//! What makes them late may be a download too, or another device's: so each time that less is sent, it is seen whether that helped, and
//! undone if not. A line that takes `FAST` is left alone, with not even a ping.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::time::Instant;

/// Bytes a second of a line's own: from here on there is an upload worth a look,
const BUSY: f64 = 25_000.0;
/// and from here on (10 Mbit/s) none that a game would feel
const FAST: f64 = 1_400_000.0;
const LEAST: f64 = 15_000.0;
/// What is sent of what the line takes
const UNDER: f64 = 0.9;
const LOST: Duration = Duration::from_secs(1);
/// So many pings with no upload there: the first go beside the MTU's test
const CALM: u32 = 8;
/// The rate stays after it was found, longer each time that it is the same
const HOLD: Duration = Duration::from_secs(2);
const HOLD_MOST: Duration = Duration::from_secs(16);
/// Nothing is made of late pings after sending less did not help, longer each time
const DEAF: Duration = Duration::from_secs(2);
const DEAF_MOST: Duration = Duration::from_secs(60);
/// More is tried by so much while near the rate that was too much, and then by twice as much each time
const STEP: f64 = 0.03;

/// What a UDP packet of `length` bytes takes of a line. In ATM's cells, as DSL has it: a small packet takes far more there than its bytes, and
/// elsewhere it is counted a little dear.
pub fn cost(length: usize) -> u64 {
    // IP's and UDP's headers, and what PPPoE and ATM have beside
    ((length + 28 + 40).div_ceil(48) * 53) as u64
}

/// Where a ping is sent, and its number.
pub type Ask = (Ipv4Addr, u16);

struct Asked {
    number: u16,
    at: Instant,
    /// all that was sent before it
    sent: u64,
}

/// Less is sent, and it is not known yet whether that helps.
struct Trial {
    /// the rate before
    before: Option<f64>,
    /// how late the pings were
    late: Duration,
    /// till then half as much goes, for the line's queue to empty; then one ping tells
    until: Instant,
    asked: Option<u16>,
}

struct State {
    /// none: all goes at once
    rate: Option<f64>,
    room: f64,
    filled: Instant,
    /// something waited for `room` then
    limited: Option<Instant>,
    looked: (Instant, u64),
    load: f64,
    number: u16,
    asked: VecDeque<Asked>,
    /// the pings nobody ever answered
    unanswered: u32,
    /// a ping's time with no queue, and how many said so while the line was `CALM`'s
    base: Option<Duration>,
    calm: u32,
    came: Option<(Instant, u64)>,
    late: u32,
    trial: Option<Trial>,
    /// what was too much last
    ceiling: Option<f64>,
    hold: Duration,
    held: Instant,
    step: f64,
    raised: Instant,
    deaf: (Instant, Duration),
}

impl State {
    fn new(now: Instant) -> State {
        State {
            rate: None, room: 0.0, filled: now, limited: None, looked: (now, 0), load: 0.0, number: 0, asked: VecDeque::new(), unanswered: 0, base: None, calm: 0, came: None,
            late: 0, trial: None, ceiling: None, hold: HOLD, held: now, step: STEP, raised: now, deaf: (now, DEAF),
        }
    }

    fn pace(&self) -> Option<f64> {
        let emptying = self.trial.as_ref().is_some_and(|t| t.asked.is_none());
        self.rate.map(|rate| if emptying { rate / 2.0 } else { rate })
    }

    /// The pings come `late`: from now on less than the line took.
    fn less(&mut self, now: Instant, late: Duration, took: f64) {
        let most = took.min(self.load).min(self.rate.unwrap_or(f64::MAX));
        if most > FAST || self.load < BUSY {
            return;
        }
        let same = self.ceiling.is_some_and(|c| (c - most).abs() < c / 5.0);
        self.hold = if same { (self.hold * 2).min(HOLD_MOST) } else { HOLD };
        self.ceiling = Some(most);
        let before = self.rate.replace((most * UNDER).max(LEAST));
        self.trial = Some(Trial { before, late, until: now + (late * 2).min(Duration::from_millis(600)), asked: None });
        self.late = 0;
    }

    /// The first ping after the line's queue had time to empty.
    fn judge(&mut self, now: Instant, trial: Trial, time: Duration, late: Duration) {
        (self.came, self.raised, self.step) = (None, now, STEP);
        if late <= trial.late.mul_f64(0.6) {
            (self.held, self.deaf.1) = (now + self.hold, DEAF);
            return;
        }
        // not our upload's doing: as before, and so late is usual now
        (self.rate, self.base, self.ceiling, self.calm) = (trial.before, Some(time), None, 0);
        self.deaf = (now + self.deaf.1, (self.deaf.1 * 2).min(DEAF_MOST));
    }

    /// In time: a little more, where more waits.
    fn more(&mut self, now: Instant, asked: Instant) {
        let limited = self.limited.is_some_and(|at| now - at < Duration::from_millis(500));
        let Some(rate) = self.rate.filter(|_| limited && now >= self.held && asked >= self.raised) else { return };
        self.step = if self.ceiling.is_some_and(|c| rate < c * 1.2) { STEP } else { (self.step * 2.0).min(0.5) };
        self.raised = now;
        self.rate = Some(rate * (1.0 + self.step)).filter(|rate| *rate < FAST);
        if self.rate.is_none() {
            self.ceiling = None;
        }
    }
}

/// A socket's upload.
pub struct Shape {
    /// all that was sent
    sent: AtomicU64,
    on: AtomicBool,
    state: Mutex<State>,
}

impl Default for Shape {
    fn default() -> Shape {
        Shape { sent: AtomicU64::new(0), on: AtomicBool::new(false), state: Mutex::new(State::new(Instant::now())) }
    }
}

impl Shape {
    /// Another socket, which may be another line.
    pub fn renew(&self) {
        *self.state.lock().unwrap() = State::new(Instant::now());
        self.state.lock().unwrap().looked.1 = self.sent.load(Relaxed);
        self.on.store(false, Relaxed);
    }

    /// Whether what is to go waits its turn; else it goes at once.
    pub fn on(&self) -> bool {
        self.on.load(Relaxed)
    }

    /// That much went, by `cost`.
    pub fn sent(&self, cost: u64) {
        self.sent.fetch_add(cost, Relaxed);
        if self.on() {
            self.state.lock().unwrap().room -= cost as f64;
        }
    }

    /// How long nothing goes yet, where something `waits`.
    pub fn wait(&self, now: Instant, waits: bool) -> Option<Duration> {
        if !self.on() {
            return None;
        }
        let mut s = self.state.lock().unwrap();
        let pace = s.pace()?;
        // two packets in a row at most, and what is one too many
        s.room = (s.room + pace * (now - s.filled).as_secs_f64()).min(3300.0);
        s.filled = now;
        if s.room > 0.0 {
            return None;
        }
        if waits {
            s.limited = Some(now);
        }
        Some(Duration::from_secs_f64(-s.room / pace) + Duration::from_micros(100))
    }

    /// To be asked by a timer, some four times a second: the ping that is to go now.
    pub fn tick(&self, now: Instant) -> Option<Ask> {
        let s = &mut *self.state.lock().unwrap();
        let (sent, took) = (self.sent.load(Relaxed), (now - s.looked.0).as_secs_f64());
        if took < 0.1 {
            return None;
        }
        s.load = (sent - s.looked.1) as f64 / took;
        s.looked = (now, sent);
        while s.asked.front().is_some_and(|a| now - a.at > LOST) {
            let lost = s.asked.pop_front().expect("looked at");
            match &mut s.trial {
                Some(trial) if trial.asked == Some(lost.number) => trial.asked = None,
                Some(_) => {}
                None if s.base.is_none() => s.unanswered += 1,
                // a full line drops them too
                None => {
                    s.late += 1;
                    if s.late >= 2 { s.less(now, Duration::from_millis(200), f64::MAX) }
                }
            }
        }
        let wanted = match (&s.trial, s.base) {
            (Some(trial), _) => trial.asked.is_none() && now >= trial.until,
            // where nobody answers there is nothing to go by
            (None, None) => s.asked.is_empty() && s.unanswered < 6,
            (None, _) if s.load < BUSY => s.asked.is_empty() && s.calm < CALM,
            (None, _) => now >= s.deaf.0 && (s.rate.is_some() || s.load < FAST),
        };
        self.on.store(s.rate.is_some(), Relaxed);
        if !wanted {
            if s.trial.is_none() { s.late = 0 }
            return None;
        }
        s.number = s.number.wrapping_add(1);
        if let Some(trial) = &mut s.trial {
            trial.asked = Some(s.number);
        }
        s.asked.push_back(Asked { number: s.number, at: now, sent });
        Some((if s.unanswered < 3 { Ipv4Addr::new(1, 1, 1, 1) } else { Ipv4Addr::new(8, 8, 8, 8) }, s.number))
    }

    /// A ping's answer.
    pub fn came(&self, number: u16, now: Instant) {
        let s = &mut *self.state.lock().unwrap();
        let Some(at) = s.asked.iter().position(|a| a.number == number) else { return };
        let asked = s.asked.drain(..=at).next_back().expect("found");
        let time = now - asked.at;
        let base = s.base.map_or(time, |base| base.min(time));
        s.base = Some(base);
        s.calm += u32::from(s.load < BUSY);
        let late = time - base;
        if let Some(trial) = s.trial.take_if(|t| t.asked == Some(number)) {
            s.judge(now, trial, time, late);
        } else if s.trial.is_none() {
            let before = s.came.replace((now, asked.sent));
            if late > Duration::from_millis(30).max(base / 4) {
                s.late += 1;
                // between two answers came what was sent between the two pings
                let took = before.map_or(f64::MAX, |(at, sent)| (asked.sent - sent) as f64 / (now - at).as_secs_f64().max(0.02));
                if s.late >= 2 { s.less(now, late, took) }
            } else {
                s.late = 0;
                s.more(now, asked.at);
            }
        }
        self.on.store(s.rate.is_some(), Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line up with a modem's queue, 100 ms there and back, and an upload of TCP's: so much on its way at once, twice what fits as BBR has it.
    struct Line {
        /// bytes a second, by `cost`
        takes: f64,
        /// how long everything waits on the way back, as by a download
        back: Duration,
        /// so much is there to send; none: as much as goes
        wants: Option<f64>,
        shape: Option<Shape>,
        now: Instant,
        /// in the modem: what each costs, a ping's number
        queue: VecDeque<(u64, Option<u16>)>,
        busy: f64,
        /// what comes back when: a ping's number, or bytes of the upload
        back_at: VecDeque<(Instant, Option<u16>, u64)>,
        ours: VecDeque<u64>,
        flight: f64,
        given: f64,
        delivered: u64,
        games: Vec<Duration>,
        game: VecDeque<Instant>,
    }

    impl Line {
        fn new(takes: f64) -> Line {
            Line { takes, back: Duration::ZERO, wants: None, shape: Some(Shape::default()), now: Instant::now(), queue: VecDeque::new(), busy: 0.0, back_at: VecDeque::new(), ours: VecDeque::new(),
                flight: 0.0, given: 0.0, delivered: 0, games: vec![], game: VecDeque::new() }
        }

        fn send(&mut self, cost: u64, number: Option<u16>) {
            if let Some(shape) = &self.shape { shape.sent(cost) }
            let room = if self.takes > 1e6 { 400 } else { 16 };
            if self.queue.len() < room {
                self.queue.push_back((cost, number));
            } else if number.is_none() {
                // lost: known and sent again a while later
                self.back_at.push_back((self.now + Duration::from_millis(200), None, 0));
            }
        }

        /// Goes on for `seconds`: the upload's bytes a second, and a game's mean wait in ms.
        fn run(&mut self, seconds: u64) -> (f64, f64) {
            let (packet, ms) = (cost(1441), Duration::from_millis(1));
            (self.delivered, self.games) = (0, vec![]);
            for step in 0..seconds * 1000 {
                self.now += ms;
                // the line
                self.busy -= self.takes / 1000.0;
                while self.busy <= 0.0 && let Some((cost, number)) = self.queue.pop_front() {
                    self.busy += cost as f64;
                    self.back_at.push_back((self.now + Duration::from_millis(100) + self.back, number, if number.is_none() { cost } else { 0 }));
                }
                self.busy = self.busy.max(0.0);
                self.back_at.make_contiguous().sort_by_key(|b| b.0);
                while self.back_at.front().is_some_and(|b| b.0 <= self.now) {
                    let (_, number, bytes) = self.back_at.pop_front().unwrap();
                    match number {
                        Some(0) => { let at = self.game.pop_front().unwrap(); self.games.push(self.now - at) }
                        Some(number) => if let Some(shape) = &self.shape { shape.came(number, self.now) },
                        None => { self.flight -= packet as f64; self.delivered += bytes }
                    }
                }
                // the upload
                self.given = (self.given + self.wants.unwrap_or(1e12) / 1000.0).min(1e6);
                let most = (2.0 * self.takes * 0.1).max(10.0 * packet as f64);
                while self.flight + packet as f64 <= most && self.given >= packet as f64 && self.ours.len() < 200 {
                    (self.flight, self.given) = (self.flight + packet as f64, self.given - packet as f64);
                    self.ours.push_back(packet);
                }
                while !self.ours.is_empty() && self.shape.as_ref().is_none_or(|s| s.wait(self.now, true).is_none()) {
                    let cost = self.ours.pop_front().unwrap();
                    self.send(cost, None);
                }
                // a game's, before all that waits here
                if step % 50 == 0 && self.queue.len() < 16 {
                    self.game.push_back(self.now);
                    self.send(cost(141), Some(0));
                }
                if step % 250 == 0 && let Some((_, number)) = self.shape.as_ref().and_then(|s| s.tick(self.now)) {
                    self.send(cost(105), Some(number));
                }
            }
            (self.delivered as f64 / seconds as f64, self.games.iter().map(|g| g.as_secs_f64() * 1000.0).sum::<f64>() / self.games.len() as f64)
        }
    }

    const SLOW: f64 = 125_000.0;

    #[test]
    fn a_game_does_not_wait_beside_an_upload_on_a_slow_line() {
        let mut bare = Line { shape: None, ..Line::new(SLOW) };
        let (_, waited) = bare.run(20);
        assert!(waited > 150.0, "the modem's queue is there without it: {waited}");
        let mut line = Line { wants: Some(0.0), ..Line::new(SLOW) };
        line.run(3);
        line.wants = None;
        line.run(5);
        let (took, waited) = line.run(60);
        assert!(line.shape.as_ref().unwrap().on() && waited < 125.0, "{waited} ms");
        assert!(took > SLOW * 0.8, "{took} of {SLOW}");
        // the upload is over, and there is another
        line.wants = Some(0.0);
        line.run(10);
        line.wants = None;
        let (took, waited) = line.run(20);
        assert!(waited < 125.0 && took > SLOW * 0.8, "{waited} ms, {took}");
    }

    #[test]
    fn a_fast_line_is_left_alone() {
        for wants in [None, Some(500_000.0), Some(60_000.0)] {
            let mut line = Line { wants, ..Line::new(12_500_000.0) };
            for _ in 0..20 {
                line.run(1);
                assert!(!line.shape.as_ref().unwrap().on(), "{wants:?}");
            }
        }
    }

    /// A download that fills its own way makes pings late too, and is no reason to send less for long.
    #[test]
    fn what_a_download_does_is_not_the_uploads() {
        let mut line = Line { wants: Some(400_000.0), ..Line::new(12_500_000.0) };
        line.run(5);
        line.back = Duration::from_millis(150);
        let (took, _) = line.run(30);
        assert!(took > 400_000.0 * 0.95, "{took}");
        assert!(!line.shape.as_ref().unwrap().on());
        // nor is a way whose time goes up and down, as by a bad Wi-Fi
        let mut all = 0.0;
        for i in 0..60 {
            line.back = Duration::from_millis([0, 90, 20, 150, 60][i % 5]);
            all += line.run(1).0;
        }
        assert!(all / 60.0 > 400_000.0 * 0.95, "{}", all / 60.0);
    }

    #[test]
    fn a_line_that_is_faster_or_slower_later() {
        let mut line = Line { wants: Some(0.0), ..Line::new(SLOW) };
        line.run(3);
        line.wants = None;
        line.run(30);
        assert!(line.shape.as_ref().unwrap().on());
        line.takes = 12_500_000.0;
        line.run(40);
        assert!(!line.shape.as_ref().unwrap().on(), "out of the way again");
        line.takes = SLOW * 3.0;
        line.run(10);
        let (took, waited) = line.run(30);
        assert!(took > SLOW * 3.0 * 0.8 && waited < 125.0, "{took}, {waited} ms");
    }

    #[test]
    fn where_no_ping_is_answered_nothing_changes() {
        let (shape, mut now) = (Shape::default(), Instant::now());
        let mut asked = vec![];
        for _ in 0..400 {
            now += Duration::from_millis(250);
            shape.sent(50_000);
            asked.extend(shape.tick(now));
        }
        assert!(asked.len() == 6 && asked[0].0 != asked[5].0 && !shape.on(), "{asked:?}");
    }

    #[test]
    fn a_small_packet_is_dear() {
        assert_eq!((cost(100), cost(715), cost(1300)), (4 * 53, 17 * 53, 29 * 53));
    }
}
