//! Jiyu: what is on its way to the other end, what of it is lost, and when more may go. Lost is what was sent well before something
//! that has arrived (RACK, RFC 8985, by selective acknowledgements); a tail with nothing after it is asked about by a probe. How
//! much goes follows what the path is seen to carry and how far it is (BBR), so a line that loses some packets is not taken for
//! a full one, as Reno and CUBIC take it.

use alloc::collections::VecDeque;

use crate::time::{Duration, Instant};
use crate::wire::TcpSeqNumber;

/// A timer's grain: what may go within it goes now
const GRAIN: Duration = Duration::from_millis(1);
/// What a late timer has missed is made up for, up to this
const CREDIT: Duration = Duration::from_millis(3);
/// The other end may hold an acknowledgement back: Linux for 40 ms, others for longer
const HELD: Duration = Duration::from_millis(45);
const UNPACED: u64 = 64 << 10;
const LEAST_RTO: Duration = Duration::from_millis(200);
const MOST_RTO: Duration = Duration::from_secs(8);
/// With no answer for so long, the other end is gone
const GONE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Way,
    There,
    Lost,
}

/// How far things were when a segment went: a rate is what arrived between then and its own arrival.
#[derive(Debug, Clone, Copy)]
struct Then {
    delivered: u64,
    at: Instant,
    /// when the first of its flight went
    first: Instant,
    /// there was too little to send, so the rate says little
    idle: bool,
}

#[derive(Debug, Clone, Copy)]
struct Segment {
    seq: TcpSeqNumber,
    /// its bytes, and one for a FIN
    len: usize,
    fin: bool,
    fate: Fate,
    /// it has gone more than once: which one an answer is to, nobody knows
    again: bool,
    sent: Instant,
    then: Then,
}

impl Segment {
    fn end(&self) -> TcpSeqNumber {
        self.seq + self.len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Plan {
    Send { seq: TcpSeqNumber, len: usize, fin: bool, again: Option<usize> },
    At(Instant),
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// something may have been overtaken for too long
    Look,
    /// nothing came after the last ones
    Probe,
    /// nothing comes at all
    Again,
}

#[derive(Debug)]
pub(super) struct Sender {
    segments: VecDeque<Segment>,
    mss: usize,
    /// bytes on their way, and bytes lost that have not gone again
    flight: usize,
    lost: usize,
    smooth: Duration,
    vary: Duration,
    least: Duration,
    /// of the segments that arrived, when the last sent of them went, its end, and how long it took
    newest: (Instant, TcpSeqNumber),
    took: Duration,
    /// the furthest that arrived; whether one before it has come later; how many have since the last that is missing
    furthest: TcpSeqNumber,
    swapped: bool,
    behind: usize,
    /// the acknowledged ranges that were gone through already
    seen: [Option<(TcpSeqNumber, TcpSeqNumber)>; 4],
    timer: Option<(Instant, What)>,
    probed: bool,
    backoff: u32,
    silent: Option<Instant>,
    delivered: u64,
    delivered_at: Instant,
    first: Instant,
    /// all there was has gone; and all that is delivered till then was sent for want of more
    dry: bool,
    waits: Option<Instant>,
    idle_till: u64,
    path: Option<Path>,
    /// when the next may go, by the path's rate
    next: Instant,
}

impl Sender {
    /// `rtt`: the handshake's. `far`: over a network, not to this device's own kernel; `careful`: slower there after a loss.
    pub fn new(now: Instant, mss: usize, rtt: Option<Duration>, far: bool, careful: bool) -> Sender {
        let smooth = rtt.unwrap_or(if far { Duration::from_millis(300) } else { Duration::ZERO });
        Sender {
            segments: VecDeque::new(),
            mss,
            flight: 0,
            lost: 0,
            smooth,
            vary: smooth / 2,
            least: smooth,
            newest: (Instant::ZERO, TcpSeqNumber(0)),
            took: smooth,
            furthest: TcpSeqNumber(0),
            swapped: false,
            behind: 0,
            seen: [None; 4],
            timer: None,
            probed: false,
            backoff: 0,
            silent: None,
            delivered: 0,
            delivered_at: now,
            first: now,
            dry: false,
            waits: None,
            idle_till: 0,
            path: far.then(|| Path::new(now, mss, smooth.max(GRAIN), careful)),
            next: Instant::ZERO,
        }
    }

    fn rto(&self) -> Duration {
        let rto = self.smooth + (self.vary * 4).max(LEAST_RTO);
        (rto * (1 << self.backoff.min(6))).min(MOST_RTO)
    }

    /// When something is to be done though nothing comes.
    pub fn at(&self) -> Option<Instant> {
        self.timer.map(|(at, _)| at)
    }

    pub fn gone(&self, now: Instant) -> bool {
        self.silent.is_some_and(|since| since + GONE <= now)
    }

    /// How many bytes may wait to be sent, beside those on their way: 20 ms of them, as more would only grow old here.
    pub fn ahead(&self) -> usize {
        self.path.as_ref().map_or(usize::MAX, |p| (p.pace() / 50).max(64 << 10) as usize)
    }

    /// What goes next: of what is lost the first, or else the bytes after `next` of the `queued` ones that begin at `una`, within the
    /// other end's `window`; `fin`: they are the last.
    pub fn plan(&self, now: Instant, una: TcpSeqNumber, next: TcpSeqNumber, queued: usize, window: usize, fin: bool) -> Plan {
        let (seq, len, fin, again) = if self.lost > 0
            && let Some((i, s)) = self.segments.iter().enumerate().find(|(_, s)| s.fate == Fate::Lost)
        {
            (s.seq, s.len - usize::from(s.fin), s.fin, Some(i))
        } else {
            let gone = next - una;
            // the FIN went too
            let Some(rest) = queued.checked_sub(gone) else { return Plan::Wait };
            let len = rest.min(window.saturating_sub(gone)).min(self.mss);
            let fin = fin && len == rest;
            // a little of it now, for want of a window, is more packets in the end
            if len == 0 && !fin || len < self.mss && len < rest && self.flight > 0 {
                return Plan::Wait;
            }
            (next, len, fin, None)
        };
        if let Some(path) = &self.path {
            if self.flight > 0 && self.flight + len > path.window {
                return Plan::Wait;
            }
            if now + GRAIN < self.next {
                return Plan::At(self.next - GRAIN);
            }
        }
        Plan::Send { seq, len, fin, again }
    }

    /// There is more to send. If it could have gone before and was not there, what is on its way says little of the path.
    pub fn filled(&mut self, now: Instant) {
        self.dry = false;
        if self.waits.take().is_some_and(|since| since + CREDIT < now) && self.lost == 0 {
            self.idle_till = (self.delivered + self.flight as u64).max(1);
        }
    }

    /// Since when more could go and there is none.
    fn dried(&mut self, now: Instant) {
        if self.dry && self.waits.is_none() && self.path.as_ref().is_some_and(|p| self.flight + self.mss <= p.window) {
            self.waits = Some(self.next.max(now));
        }
    }

    /// `more`: there is more to send after it.
    pub fn sent(&mut self, now: Instant, seq: TcpSeqNumber, len: usize, fin: bool, again: Option<usize>, more: bool) {
        if self.flight == 0 {
            (self.first, self.delivered_at) = (now, now);
        }
        if again.is_none() {
            self.dry = !more;
        }
        let len = len + usize::from(fin);
        let then = Then { delivered: self.delivered, at: self.delivered_at, first: self.first, idle: self.idle_till > self.delivered };
        match again.and_then(|i| self.segments.get_mut(i)) {
            Some(s) => {
                self.lost -= s.len;
                (s.fate, s.again, s.sent, s.then) = (Fate::Way, true, now, then);
            }
            None => self.segments.push_back(Segment { seq, len, fin, fate: Fate::Way, again: false, sent: now, then }),
        }
        self.flight += len;
        // the first ones go as soon as they may: most of what is sent is no more than these, and nobody's queue minds them
        if let Some(path) = &self.path
            && self.delivered + self.flight as u64 > UNPACED
        {
            let takes = Duration::from_micros(len as u64 * 1_000_000 / path.pace().max(1));
            self.next = self.next.max(now - CREDIT) + takes;
        }
        self.dried(now);
        self.rearm(now, None);
    }

    fn rearm(&mut self, now: Instant, look: Option<Instant>) {
        self.timer = if let Some(at) = look {
            Some((at, What::Look))
        } else if self.flight == 0 && self.lost == 0 {
            None
        } else if !self.probed && self.backoff == 0 && self.flight > 0 {
            Some((now + (self.smooth + (self.vary * 4).max(GRAIN * 5) + HELD).min(self.rto()), What::Probe))
        } else {
            Some((now + self.rto(), What::Again))
        };
    }

    /// Does what the timer is for, if it has run out.
    pub fn on_time(&mut self, now: Instant) {
        let Some((_, what)) = self.timer.filter(|(at, _)| *at <= now) else { return };
        match what {
            What::Look => {
                let look = self.overtaken(now);
                self.rearm(now, look);
            }
            What::Probe => {
                self.probed = true;
                if let Some(path) = &mut self.path {
                    path.trouble = true;
                }
                // the last one again: its answer says what came before it
                if let Some(s) = self.segments.iter_mut().rev().find(|s| s.fate == Fate::Way) {
                    s.fate = Fate::Lost;
                    (self.flight, self.lost) = (self.flight - s.len, self.lost + s.len);
                }
                self.rearm(now, None);
            }
            What::Again => {
                self.silent.get_or_insert(now);
                for s in self.segments.iter_mut().filter(|s| s.fate == Fate::Way) {
                    s.fate = Fate::Lost;
                    (self.flight, self.lost) = (self.flight - s.len, self.lost + s.len);
                }
                if let Some(path) = &mut self.path {
                    path.silent();
                }
                self.backoff += 1;
                self.next = now;
                self.rearm(now, None);
            }
        }
    }

    /// Those that something sent later has overtaken for too long are lost; when the next would be.
    fn overtaken(&mut self, now: Instant) -> Option<Instant> {
        // three that came after it are enough, where none has ever been overtaken
        let late = self.took + if self.behind >= 3 && !self.swapped { Duration::ZERO } else { (self.least / 4).max(GRAIN) };
        let (mut next, lost): (Option<Instant>, _) = (None, self.lost);
        for s in &mut self.segments {
            if s.fate != Fate::Way {
                continue;
            }
            if (s.sent, s.end()) > self.newest {
                // those behind it went later still, but for some that went again
                if !s.again {
                    break;
                }
                continue;
            }
            let due = s.sent + late;
            if due <= now {
                s.fate = Fate::Lost;
                (self.flight, self.lost) = (self.flight - s.len, self.lost + s.len);
            } else {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        if self.lost > lost && let Some(path) = &mut self.path {
            path.lost();
        }
        next
    }

    /// An acknowledgement of all before `ack`, and of these ranges after it.
    pub fn on_ack(&mut self, now: Instant, ack: TcpSeqNumber, ranges: [Option<(u32, u32)>; 3]) {
        let before = self.delivered;
        let mut came = Came { rtt: None, latest: None };
        while let Some(&front) = self.segments.front()
            && front.seq < ack
        {
            if front.end() > ack {
                // a part of it
                let part = ack - front.seq;
                let s = &mut self.segments[0];
                (s.seq, s.len) = (ack, s.len - part);
                match s.fate {
                    Fate::Way => self.flight -= part,
                    Fate::Lost => self.lost -= part,
                    Fate::There => {}
                }
                if s.fate != Fate::There {
                    self.delivered += part as u64;
                }
                break;
            }
            self.arrived(0, now, &mut came);
            self.segments.pop_front();
        }
        // a connection with nothing on its way keeps no room for more than a little
        if self.segments.is_empty() && self.segments.capacity() > 32 {
            self.segments = VecDeque::new();
        }
        let ranges = ranges.map(|r| r.map(|(a, b)| (TcpSeqNumber(a as i32), TcpSeqNumber(b as i32))).filter(|r| r.0 < r.1 && r.1 > ack));
        for (left, right) in ranges.into_iter().flatten() {
            // what of it was there the last time
            let done = self.seen.iter().flatten().find(|s| s.0 == left).map_or(left, |s| s.1.min(right));
            let mut i = self.segments.partition_point(|s| s.seq < done);
            while self.segments.get(i).is_some_and(|s| s.end() <= right) {
                self.arrived(i, now, &mut came);
                i += 1;
            }
        }
        if ranges.iter().any(Option::is_some) || self.seen[0].is_some() {
            self.seen = [ranges[0], ranges[1], ranges[2], None];
        }
        if self.delivered == before {
            return;
        }
        self.delivered_at = now;
        (self.probed, self.backoff, self.silent) = (false, 0, None);
        if let Some(rtt) = came.rtt {
            self.measured(rtt);
        }
        self.behind = self.segments.iter().rev().take_while(|s| s.seq >= ack).filter(|s| s.fate == Fate::There).take(3).count();
        let look = self.overtaken(now);
        if let Some(path) = &mut self.path {
            let rate = came.latest.and_then(|s: Segment| {
                self.first = self.first.max(s.sent);
                let took = (now - s.then.at).max(s.sent - s.then.first);
                let bytes = self.delivered - s.then.delivered;
                (took >= self.least && took > Duration::ZERO).then(|| (bytes * 1_000_000 / took.total_micros(), s.then))
            });
            path.on_ack(now, self.delivered, (self.delivered - before) as usize, self.flight, came.rtt, rate);
        }
        self.dried(now);
        self.rearm(now, look);
    }

    fn measured(&mut self, rtt: Duration) {
        let apart = if self.smooth > rtt { self.smooth - rtt } else { rtt - self.smooth };
        self.vary = (self.vary * 3 + apart) / 4;
        self.smooth = (self.smooth * 7 + rtt) / 8;
        self.least = self.path.as_ref().map_or(self.least.min(rtt), |p| p.least.min(rtt));
    }

    /// The segment at `i` is there.
    fn arrived(&mut self, i: usize, now: Instant, came: &mut Came) {
        let s = &mut self.segments[i];
        match s.fate {
            Fate::Way => self.flight -= s.len,
            Fate::Lost => self.lost -= s.len,
            Fate::There => return,
        }
        if self.delivered == 0 || s.end() > self.furthest {
            self.furthest = s.end();
        } else if !s.again {
            self.swapped = true;
        }
        s.fate = Fate::There;
        self.delivered += s.len as u64;
        let took = now - s.sent;
        // too soon for the last one: it was an earlier one that came after all
        if s.again && took < self.least {
            return;
        }
        if (s.sent, s.end()) > self.newest {
            (self.newest, self.took) = ((s.sent, s.end()), took);
            if !s.again {
                came.rtt = Some(took);
            }
        }
        if came.latest.is_none_or(|l| s.then.delivered >= l.then.delivered) {
            came.latest = Some(*s);
        }
    }
}

/// What an acknowledgement told of the segments it was for.
struct Came {
    rtt: Option<Duration>,
    latest: Option<Segment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// twice as fast each round, till that brings no more
    Start,
    /// what that left standing in queues goes
    Drain,
    /// at the path's rate, now and then a little above it to see whether there is more, and as much below it after
    Cruise,
    /// hardly anything, for a moment, to see how far it is with nothing standing
    Rest,
}

/// What the path carries and how far it is (BBR, draft-cardwell-iccrg-bbr-congestion-control).
#[derive(Debug)]
struct Path {
    mode: Mode,
    mss: usize,
    /// bytes that may be on their way
    window: usize,
    before: Option<usize>,
    /// the best rates of the last rounds, in bytes a second, the best first
    rates: VecDeque<(u64, u64)>,
    round: u64,
    round_ends: u64,
    /// what the rate was when it last grew by a quarter, and for how many rounds it has not
    full: u64,
    flat: u8,
    /// of this round: it had to wait for a timer; the shortest way there and back
    trouble: bool,
    nearest: Option<Duration>,
    /// the rate before more was tried
    tried: u64,
    filled: bool,
    least: Duration,
    least_at: Instant,
    phase: usize,
    phase_at: Instant,
    rest_till: Option<Instant>,
    /// a loss is taken for a full line, as Reno and CUBIC take it: what the rate is held to since, and the round of the last one
    careful: bool,
    most: u64,
    gave: u64,
}

/// 2/ln 2: the least that doubles each round
const HIGH: u64 = 289;
const PHASES: [u64; 8] = [125, 75, 100, 100, 100, 100, 100, 100];
const ROUNDS: u64 = 10;
const LEAST_FOR: Duration = Duration::from_secs(10);
const REST: Duration = Duration::from_millis(200);

impl Path {
    fn new(now: Instant, mss: usize, rtt: Duration, careful: bool) -> Path {
        Path {
            mode: Mode::Start, mss, window: 10 * mss, before: None, rates: VecDeque::new(), round: 0, round_ends: 0, full: 0, flat: 0, trouble: false, nearest: None, tried: 0,
            filled: false, least: rtt, least_at: now, phase: 0, phase_at: now, rest_till: None, careful, most: u64::MAX, gave: u64::MAX,
        }
    }

    /// Bytes a second, as far as is known.
    fn rate(&self) -> u64 {
        self.rates.front().map_or(10 * self.mss as u64 * 1_000_000 / self.least.total_micros().max(1), |r| r.1).min(self.most)
    }

    /// Something is lost: to seven tenths where that says the line is full, once a round.
    fn lost(&mut self) {
        if self.careful && self.gave != self.round {
            (self.most, self.gave) = ((self.rate() * 7 / 10).max(10 * self.mss as u64), self.round);
        }
    }

    fn pace(&self) -> u64 {
        let gain = match self.mode {
            Mode::Start => HIGH,
            Mode::Drain => 10_000 / HIGH,
            Mode::Cruise => PHASES[self.phase],
            Mode::Rest => 100,
        };
        self.rate() * gain / 101
    }

    /// `gain` hundredths of what fits on the way.
    fn fits(&self, gain: u64) -> usize {
        (self.rate() as u128 * self.least.total_micros() as u128 / 1_000_000 * gain as u128 / 100) as usize
    }

    /// Nothing has come for too long: one packet at a time, till something does.
    fn silent(&mut self) {
        self.trouble = true;
        self.before.get_or_insert(self.window);
        self.window = self.mss;
    }

    /// `rate`: what the latest segment that arrived says of it, and how things were when that one went.
    fn on_ack(&mut self, now: Instant, delivered: u64, more: usize, flight: usize, rtt: Option<Duration>, rate: Option<(u64, Then)>) {
        if let Some(before) = self.before.take() {
            self.window = before;
        }
        self.nearest = self.nearest.into_iter().chain(rtt).min();
        let mut new_round = false;
        if let Some((rate, then)) = rate {
            if then.delivered >= self.round_ends {
                (self.round, self.round_ends, new_round) = (self.round + 1, delivered, true);
            }
            if !then.idle || rate >= self.rate() {
                while self.rates.back().is_some_and(|r| r.1 <= rate) {
                    self.rates.pop_back();
                }
                self.rates.push_back((self.round, rate));
            }
            while self.rates.len() > 1 && self.rates[0].0 + ROUNDS < self.round {
                self.rates.pop_front();
            }
            if new_round && !self.filled && !then.idle {
                if self.rate() >= self.full * 5 / 4 {
                    (self.full, self.flat) = (self.rate(), 0);
                } else if !self.trouble {
                    self.flat += 1;
                    // no faster, and what goes stands in a queue: it is full
                    self.filled = self.flat >= 3 || self.nearest.is_some_and(|n| n > self.least * 5 / 4 + GRAIN * 2);
                }
            }
            if new_round {
                if self.gave != self.round - 1 {
                    self.most = self.most.saturating_add(self.most / 16);
                }
                (self.trouble, self.nearest) = (false, None);
            }
        }
        if self.mode == Mode::Start && self.filled {
            self.mode = Mode::Drain;
        }
        if self.mode == Mode::Drain && flight <= self.fits(100) {
            self.cruise(now);
        }
        if self.mode == Mode::Cruise {
            let long = now - self.phase_at > self.least;
            let over = match PHASES[self.phase] {
                125 => long && flight >= self.fits(125).min(self.window * 9 / 10),
                75 => long || flight <= self.fits(100),
                _ => long,
            };
            // looking for more that takes too long has found the end of it
            if over || now - self.phase_at > self.least * 3 {
                (self.phase, self.phase_at) = ((self.phase + 1) % PHASES.len(), now);
                match self.phase {
                    0 => self.tried = self.rate(),
                    // more did bring more: it was not full, or is no longer
                    2 if self.rate() >= self.tried * 9 / 8 && self.tried > 0 => {
                        (self.mode, self.filled, self.full, self.flat) = (Mode::Start, false, self.rate(), 0);
                    }
                    _ => {}
                }
            }
        }
        let old = now > self.least_at + LEAST_FOR;
        if let Some(rtt) = rtt
            && (rtt <= self.least || old)
        {
            (self.least, self.least_at) = (rtt.max(Duration::from_micros(1)), now);
        }
        if old && self.mode != Mode::Rest {
            (self.mode, self.rest_till) = (Mode::Rest, None);
        }
        let little = (self.fits(50)).max(4 * self.mss);
        if self.mode == Mode::Rest {
            match self.rest_till {
                None if flight <= little => self.rest_till = Some(now + REST.max(self.least)),
                Some(till) if till <= now => {
                    self.least_at = now;
                    if self.filled { self.cruise(now) } else { self.mode = Mode::Start }
                }
                _ => {}
            }
        }
        let most = self.fits(200) + 3 * self.mss;
        self.window = if self.filled { (self.window + more).min(most) } else if self.window < most { self.window + more } else { self.window };
        self.window = self.window.max(4 * self.mss);
        if self.mode == Mode::Rest {
            self.window = self.window.min(little);
        }
    }

    fn cruise(&mut self, now: Instant) {
        // not all at the same one, where there are many
        (self.mode, self.phase, self.phase_at) = (Mode::Cruise, 2 + (now.total_micros() as usize / 7) % 6, now);
    }
}
