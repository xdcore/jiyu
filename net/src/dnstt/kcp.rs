//! KCP as kcp-go speaks it (no FEC, no cipher, stream mode), the client's side. A packet is made only when a question is
//! about to carry it, so its acknowledgements are the newest and nothing waits in a queue.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

const PUSH: u8 = 81;
const ACK: u8 = 82;
const ASK_WINDOW: u8 = 83;
const TELL_WINDOW: u8 = 84;
pub const HEADER: usize = 24;
/// What the server may send ahead of what is acknowledged
const RECEIVE: u32 = 1024;
/// Our segments under way
const SEND: u32 = 256;
const LEAST_RTO: u32 = 200;
const MOST_RTO: u32 = 8000;
const STEADY: u32 = 60_000;
/// Longer than a packet is late
const AGAIN: Duration = Duration::from_secs(4);

struct Sent {
    number: u32,
    data: Vec<u8>,
    due: u32,
    rto: u32,
    times: u32,
}

pub struct Kcp {
    conversation: u32,
    most: usize,
    start: Instant,
    // sending
    queue: VecDeque<Vec<u8>>,
    window: VecDeque<Sent>,
    next: u32,
    theirs: u32,
    // the round trip
    srtt: u32,
    variation: u32,
    rto: u32,
    // receiving
    came: BTreeMap<u32, Vec<u8>>,
    expected: u32,
    acks: Vec<(u32, u32)>,
    tell: bool,
    /// where the acknowledgements said again go on, and the server's time in its newest segment
    again: u32,
    latest: u32,
    #[cfg(test)]
    counts: [u32; 3],
    /// up to where the server had all in order, and when it last said no less
    had: (u32, Instant),
    /// it says less now, and goes on so: it started over, and knows nothing of this conversation
    pub forgotten: bool,
    /// when the server last acknowledged something new, or had all
    pub moved: Instant,
    /// the other way round each time the data of the last packet goes: a filter that dropped it for a word in its letters
    /// is to see others
    pub turn: bool,
}

/// a after b, on a counter that comes round again
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

impl Kcp {
    /// `mtu`: a packet's most bytes.
    pub fn new(conversation: u32, mtu: usize) -> Kcp {
        Kcp {
            conversation, most: mtu - HEADER, start: Instant::now(), queue: VecDeque::new(), window: VecDeque::new(), next: 0, theirs: 32,
            srtt: 0, variation: 0, rto: 1000, came: BTreeMap::new(), expected: 0, acks: Vec::new(), tell: false, again: 0, latest: 0, #[cfg(test)] counts: [0; 3], moved: Instant::now(), turn: false, had: (0, Instant::now()), forgotten: false,
        }
    }

    /// One over a way that loses nothing as long as it is there: what is on it goes again when `hurry` says so, not by the time.
    pub fn steady(conversation: u32, mtu: usize) -> Kcp {
        Kcp { rto: STEADY, ..Kcp::new(conversation, mtu) }
    }

    fn now(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    /// Whether more of the app's is wanted.
    pub fn room(&self) -> bool {
        self.queue.len() < 64
    }

    pub fn idle(&self) -> bool {
        self.queue.is_empty() && self.window.is_empty()
    }

    pub fn push(&mut self, mut data: &[u8]) {
        if self.idle() {
            self.moved = Instant::now();
        }
        if let Some(last) = self.queue.back_mut() {
            let n = data.len().min(self.most - last.len());
            last.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        self.queue.extend(data.chunks(self.most).map(<[u8]>::to_vec));
    }

    /// What a packet of the server's brings, in order, onto `out`.
    pub fn input(&mut self, mut packet: &[u8], out: &mut Vec<u8>) {
        let now = self.now();
        while let Some((head, rest)) = packet.split_at_checked(HEADER) {
            let long = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().expect("4 bytes"));
            let (command, window) = (head[4], u16::from_le_bytes([head[6], head[7]]));
            let (timestamp, number, below, length) = (long(8), long(12), long(16), long(20) as usize);
            let Some((data, rest)) = rest.split_at_checked(length).filter(|_| long(0) == self.conversation) else { return };
            packet = rest;
            self.theirs = window.into();
            if !after(self.had.0, below) {
                self.had = (below, Instant::now());
            } else if self.had.1.elapsed() > AGAIN {
                self.forgotten = true;
            }
            let before = self.window.len();
            while self.window.front().is_some_and(|s| after(below, s.number)) {
                self.window.pop_front();
            }
            match command {
                ACK => {
                    if let Some(at) = self.window.iter().position(|s| s.number == number) {
                        // one sent twice says nothing of the way's time
                        if self.window[at].times == 1 && !after(timestamp, now) {
                            self.round_trip(now.wrapping_sub(timestamp));
                        }
                        self.window.remove(at);
                    }
                }
                PUSH if after(self.expected.wrapping_add(RECEIVE), number) => {
                    #[cfg(test)]
                    { self.counts[usize::from(after(self.expected, number) || self.came.contains_key(&number))] += 1; }
                    self.acks.push((number, timestamp));
                    if after(timestamp, self.latest) || self.expected == 0 {
                        self.latest = timestamp;
                    }
                    if !after(self.expected, number) {
                        self.came.entry(number).or_insert_with(|| data.to_vec());
                    }
                    while let Some(data) = self.came.remove(&self.expected) {
                        out.extend_from_slice(&data);
                        self.expected = self.expected.wrapping_add(1);
                    }
                }
                ASK_WINDOW => self.tell = true,
                _ => {}
            }
            if self.window.len() != before {
                self.moved = Instant::now();
            }
        }
    }

    fn round_trip(&mut self, rtt: u32) {
        if self.rto == STEADY {
            return;
        }
        if self.srtt == 0 {
            (self.srtt, self.variation) = (rtt.max(1), rtt / 2);
        } else {
            self.variation = (3 * self.variation + rtt.abs_diff(self.srtt)) / 4;
            self.srtt = ((7 * self.srtt + rtt) / 8).max(1);
        }
        self.rto = (self.srtt + (4 * self.variation).max(50)).clamp(LEAST_RTO, MOST_RTO);
    }

    /// Whether data waits to go now; acknowledgements alone do not count.
    pub fn due(&self) -> bool {
        let now = self.now();
        self.opens() || self.window.iter().any(|s| !after(s.due, now))
    }

    pub fn owes(&self) -> bool {
        self.tell || !self.acks.is_empty()
    }

    /// In how long a segment is to be sent again, in ms.
    pub fn wait(&self) -> Option<u32> {
        let now = self.now();
        self.window.iter().map(|s| if after(s.due, now) { s.due.wrapping_sub(now) } else { 0 }).min()
    }

    /// All that is not acknowledged goes again now: what carried it is gone.
    pub fn hurry(&mut self) {
        let now = self.now();
        self.window.iter_mut().for_each(|s| s.due = now);
        self.tell = true;
    }

    fn opens(&self) -> bool {
        !self.queue.is_empty() && (self.window.len() as u32) < SEND.min(self.theirs.max(1))
    }

    /// The next packet: acknowledgements first, then data that is due. Empty: there is nothing to say.
    /// `ahead`: as many as the server is to have under way, one a question: more would only wait there.
    pub fn packet(&mut self, ahead: u32) -> Vec<u8> {
        let (now, mtu) = (self.now(), self.most + HEADER);
        let mut out = Vec::with_capacity(mtu);
        // with no data each time, too: the word may be in what all packets begin with
        self.turn = !self.turn;
        let mut turn = None;
        let (conversation, expected, room) = (self.conversation, self.expected, (ahead + self.came.len() as u32).min(RECEIVE) as u16);
        let mut segment = |command: u8, timestamp: u32, number: u32, data: &[u8]| {
            if out.len() + HEADER + data.len() > mtu {
                return false;
            }
            out.extend_from_slice(&conversation.to_le_bytes());
            out.extend_from_slice(&[command, 0]);
            out.extend_from_slice(&room.to_le_bytes());
            [timestamp, number, expected, data.len() as u32].iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
            out.extend_from_slice(data);
            true
        };
        if std::mem::take(&mut self.tell) {
            segment(TELL_WINDOW, now, 0, &[]);
        }
        // every segment says what came in order: only the last of those needs one of its own, for its time
        let last = self.acks.iter().rev().find(|a| after(expected, a.0)).copied();
        self.acks.retain(|a| !after(expected, a.0));
        self.acks.extend(last);
        while let Some(&(number, timestamp)) = self.acks.last() {
            if !segment(ACK, timestamp, number, &[]) {
                return out;
            }
            self.acks.pop();
        }
        for s in self.window.iter_mut().filter(|s| !after(s.due, now)) {
            if !segment(PUSH, now, s.number, &s.data) {
                return out;
            }
            s.times += 1;
            self.turn = *turn.get_or_insert((s.number ^ s.times) & 1 == 1);
            s.rto = (s.rto * 3 / 2).min(MOST_RTO);
            s.due = now.wrapping_add(s.rto);
        }
        while !self.queue.is_empty() && (self.window.len() as u32) < SEND.min(self.theirs.max(1)) {
            if !segment(PUSH, now, self.next, &self.queue[0]) {
                break;
            }
            self.turn = *turn.get_or_insert((self.next ^ 1) & 1 == 1);
            let data = self.queue.pop_front().expect("one is there");
            self.window.push_back(Sent { number: self.next, data, due: now.wrapping_add(self.rto), rto: self.rto, times: 1 });
            self.next = self.next.wrapping_add(1);
        }
        // in the room left, what came past a gap is said again: the first time may be lost. The time is the server's own,
        // which it takes the way's from
        for &number in self.came.range(self.again..).map(|c| c.0).chain(self.came.keys()).take(self.came.len()) {
            if !segment(ACK, self.latest, number, &[]) {
                self.again = number;
                break;
            }
        }
        out
    }

    #[cfg(test)]
    pub fn state(&self) -> String {
        format!("data {:?} rto {} srtt {} window {} queue {} came {} acks {} expected {}", self.counts, self.rto, self.srtt, self.window.len(), self.queue.len(), self.came.len(), self.acks.len(), self.expected)
    }
}
