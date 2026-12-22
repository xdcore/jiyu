//! The resolvers a tunnel's questions are spread over. Each has a window of its own, wider while it answers and narrower
//! once it loses many: the good ones carry the most, and one that is silent only an empty question now and then.

use crate::dns;
use crate::v2ray::Outbound;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// The questions a resolver has at once: at first, and at the most
const FIRST: f32 = 8.0;
const MOST: f32 = 64.0;
/// The share lost past which a window widens no more, and narrows: less is the network's own
const LOSS: f32 = 0.25;
const MUCH: f32 = 0.6;
/// The server holds a question up to a second for data to come
const HOLD: Duration = Duration::from_millis(1500);
const LONGEST: Duration = Duration::from_secs(5);
/// How unlike the times of two answers are
const SPREAD: Duration = Duration::from_millis(60);
/// Lost one after the other, a resolver is silent
const PAUSE: u32 = 4;
const SILENT: u32 = 6;
const SILENCE: Duration = Duration::from_secs(3);
const PROBE: Duration = Duration::from_secs(4);
/// How long an answer is still taken for its question
const LATE: Duration = Duration::from_secs(20);

enum Socket {
    Udp(Arc<UdpSocket>, SocketAddr),
    Client(Arc<dns::Client>),
}

struct Way {
    socket: Socket,
    window: f32,
    out: u32,
    lost: f32,
    /// how many in a row
    silent: u32,
    narrowed: Instant,
    probed: Instant,
    /// up to where the window doubles in a round trip: just under what it was when it last lost too many
    gentle: f32,
    /// when it last answered, and when the newest question it answered was asked
    heard: Instant,
    newest: Instant,
    /// nothing at all came for a while before its last answer
    gap: bool,
    left: bool,
    /// it has answered: before that it has one question at a time, while others answer
    proven: bool,
    /// how long its answers take, and the least
    time: Duration,
    least: Duration,
    /// the answers since `second` began, and a second's before
    count: u32,
    second: Instant,
    rate: f32,
}

impl Way {
    fn good(&self) -> bool {
        !self.left && (self.silent < SILENT || self.heard.elapsed() < SILENCE)
    }
    /// The share of its window in use.
    fn used(&self) -> f32 {
        self.out as f32 / self.window
    }
    /// Whether the question asked `at` is lost: nothing in the longest it could take, or one asked after it was
    /// answered, as the server answers in turn.
    fn lost(&self, at: Instant, now: Instant) -> bool {
        now - at >= if self.newest > at { self.time * 3 / 2 + SPREAD } else { (self.time * 3 + HOLD).min(LONGEST) }
    }
    /// Whether nothing at all comes from it just now, as from one that has had its questions of this second.
    fn pauses(&self) -> bool {
        self.silent >= PAUSE && self.heard.elapsed() > self.time * 2 + SPREAD
    }
    fn free(&self) -> bool {
        self.good() && self.used() < 1.0 && !self.pauses()
    }
    /// Whether one question more than it has room for is to go: it says whether those before it are lost, or it answers
    /// again.
    fn stuck(&self, now: Instant) -> bool {
        self.good() && !self.free() && now - self.heard.max(self.probed) > self.time * 2 + SPREAD
    }
}

struct Asked {
    way: usize,
    at: Instant,
    given_up: bool,
}

pub struct Ways {
    ways: Vec<Way>,
    /// the questions under way, by their id
    asked: HashMap<u16, Asked>,
    /// how many ways each question goes by
    copies: usize,
    answers: mpsc::Sender<(usize, Vec<u8>)>,
    turn: usize,
}

impl Ways {
    /// Sockets to the resolvers over `outbound`'s way out, and where their answers come. `clients`: the resolvers, when
    /// they are asked over TCP, TLS or HTTPS.
    pub fn new(outbound: &Outbound, resolvers: &[SocketAddr], clients: Vec<Arc<dns::Client>>, copies: usize) -> io::Result<(Ways, mpsc::Receiver<(usize, Vec<u8>)>)> {
        let (answers, received) = mpsc::channel(1024);
        let mut sockets: Vec<_> = clients.into_iter().map(Socket::Client).collect();
        if sockets.is_empty() {
            for (i, &to) in resolvers.iter().enumerate() {
                let (socket, to) = outbound.datagrams(to)?;
                let socket = Arc::new(socket);
                let (weak, answers) = (Arc::downgrade(&socket), answers.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    // until the tunnel is over: it alone keeps the socket
                    while let Some(socket) = weak.upgrade() {
                        // an ICMP error is one question's, not the socket's
                        let got = tokio::time::timeout(Duration::from_secs(30), socket.recv_from(&mut buf)).await;
                        if let Ok(Ok((n, from))) = got
                            && from == to
                            && answers.send((i, buf[..n].to_vec())).await.is_err()
                        {
                            return;
                        }
                    }
                });
                sockets.push(Socket::Udp(socket, to));
            }
        }
        let now = Instant::now();
        let ways = sockets.into_iter().map(|socket| Way { socket, window: FIRST, out: 0, lost: 0.0, silent: 0, narrowed: now, probed: now, gentle: MOST, heard: now, newest: now, gap: false, left: false, proven: false, time: Duration::from_millis(500), least: LONGEST, count: 0, second: now, rate: 0.0 }).collect::<Vec<_>>();
        let copies = if copies == 0 { ways.len() } else { copies.min(ways.len()) };
        Ok((Ways { ways, asked: HashMap::new(), copies, answers, turn: 0 }, received))
    }

    /// Whether a question may go now; with none that answers, one a way at a time.
    pub fn room(&self) -> bool {
        let (good, now) = (self.ways.iter().any(Way::good), Instant::now());
        self.ways.iter().any(|w| if good { w.free() || w.stuck(now) } else { w.out == 0 && !w.left })
    }

    /// The questions that wait for an answer.
    pub fn out(&self) -> u32 {
        self.ways.iter().map(|w| w.out).sum::<u32>().div_ceil(self.copies as u32)
    }

    fn id(&mut self, way: usize, now: Instant) -> u16 {
        loop {
            let id = u16::from_be_bytes(crate::noise::random_bytes(2).try_into().expect("2 bytes"));
            if let std::collections::hash_map::Entry::Vacant(free) = self.asked.entry(id) {
                free.insert(Asked { way, at: now, given_up: false });
                self.ways[way].out += 1;
                return id;
            }
        }
    }

    fn send(&mut self, way: usize, question: Vec<u8>) {
        match &self.ways[way].socket {
            // a full socket loses it, as the network would
            Socket::Udp(socket, to) => drop(socket.try_send_to(&question, *to)),
            Socket::Client(client) => {
                let (client, answers) = (client.clone(), self.answers.clone());
                tokio::spawn(async move {
                    if let Ok(answer) = client.ask(&question).await {
                        let _ = answers.send((way, answer)).await;
                    }
                });
            }
        }
    }

    /// A question to the ways with the most room, each copy its own: `make` writes it for its id.
    pub fn ask(&mut self, make: impl Fn(u16) -> Vec<u8>) {
        for way in self.pick() {
            self.ask_way(way, &make);
        }
    }

    pub fn len(&self) -> usize {
        self.ways.len()
    }

    /// The ways the next question is to go by.
    pub fn pick(&mut self) -> Vec<usize> {
        let now = Instant::now();
        let any = !self.ways.iter().any(Way::good);
        let count = self.ways.len();
        self.turn = (self.turn + 1) % count;
        // equal ones take turns
        let mut order: Vec<usize> = (0..count).map(|i| (i + self.turn) % count).filter(|&i| any && !self.ways[i].left || self.ways[i].good()).collect();
        if self.ways.iter().any(|w| w.proven && w.free()) {
            order.retain(|w| self.ways[*w].proven || self.ways[*w].out == 0);
        }
        order.sort_by(|a, b| self.ways[*a].used().total_cmp(&self.ways[*b].used()));
        if !any {
            // the stuck first: one question each says how they are
            order.sort_by_key(|w| !self.ways[*w].stuck(now));
            order.retain(|w| self.ways[*w].free() || self.ways[*w].stuck(now));
        }
        order.truncate(self.copies);
        order.iter().for_each(|w| self.ways[*w].probed = now);
        order
    }

    /// A question to this way alone; its id.
    pub fn ask_way(&mut self, way: usize, make: impl FnOnce(u16) -> Vec<u8>) -> u16 {
        let id = self.id(way, Instant::now());
        self.send(way, make(id));
        id
    }

    /// Asks this way no more.
    pub fn leave(&mut self, way: usize) {
        self.ways[way].left = true;
    }

    /// Asks the silent ways whether they answer again, with a question that carries nothing.
    pub fn probe(&mut self, make: impl Fn(u16) -> Vec<u8>) {
        for way in self.silent() {
            self.ask_way(way, &make);
        }
    }

    /// Those that are to be asked so now.
    pub fn silent(&mut self) -> Vec<usize> {
        let now = Instant::now();
        let is = |w: &Way| !w.good() && !w.left && now - w.probed > PROBE;
        self.ways.iter_mut().enumerate().filter(|(_, w)| is(w)).map(|(i, w)| { w.probed = now; i }).collect()
    }

    /// Whether an answer is to a question of ours, and its way.
    pub fn known(&self, way: usize, message: &[u8]) -> bool {
        message.len() >= 12 && self.asked.get(&u16::from_be_bytes([message[0], message[1]])).is_some_and(|a| a.way == way)
    }

    /// The tunnel's server answered: one a censor forged before it is not counted, and this one still taken.
    pub fn answered(&mut self, message: &[u8]) {
        let Some(asked) = self.asked.remove(&u16::from_be_bytes([message[0], message[1]])) else { return };
        let way = &mut self.ways[asked.way];
        way.gap = way.heard.elapsed() > way.time * 2 + SPREAD || way.gap && way.newest >= asked.at;
        (way.silent, way.heard, way.newest, way.proven) = (0, Instant::now(), way.newest.max(asked.at), true);
        let took = asked.at.elapsed();
        (way.time, way.least) = ((way.time * 7 + took) / 8, way.least.min(took));
        way.count += 1;
        if way.second.elapsed() > Duration::from_secs(1) {
            way.rate = way.count as f32 / way.second.elapsed().as_secs_f32();
            (way.count, way.second) = (0, Instant::now());
        }
        // a window not used says nothing of what the way takes
        let used = way.used() > 0.6;
        if !asked.given_up {
            way.out -= 1;
            way.lost *= 1.0 - 1.0 / 32.0;
        }
        if used && way.lost < LOSS {
            // past where it lost, slowly, and the faster the longer ago that was
            let slowly = 0.1 * way.narrowed.elapsed().as_secs_f32().max(1.0) * way.time.as_secs_f32();
            way.window = (way.window + if way.window < way.gentle { 1.0 } else { slowly }).min(MOST);
        }
    }

    /// Gives up the questions no answer came to: their ids. A late answer is still taken.
    pub fn check(&mut self) -> Vec<u16> {
        let (now, mut lost) = (Instant::now(), Vec::new());
        self.asked.retain(|_, a| now - a.at < LATE);
        let full: Vec<bool> = self.ways.iter().map(|w| w.used() > 0.5).collect();
        for (id, asked) in self.asked.iter_mut().filter(|a| !a.1.given_up) {
            let way = &mut self.ways[asked.way];
            if !way.lost(asked.at, now) {
                continue;
            }
            asked.given_up = true;
            lost.push(*id);
            way.out -= 1;
            way.silent += 1;
            // asked before the window was last narrowed: it is so for them too
            if asked.at <= way.narrowed {
                continue;
            }
            way.lost += (1.0 - way.lost) / 32.0;
            // several in a row and nothing else came, the window full: it takes no more in a second. Here and there is the
            // network's own
            if full[asked.way] && (way.silent >= PAUSE && way.gap || way.lost > MUCH) {
                way.gap = false;
                way.narrowed = now;
                // as many as it answers in a round trip: at once, not step by step
                let answers = way.rate.max(way.count as f32) * way.least.as_secs_f32() * 1.1;
                way.window = answers.clamp(2.0, (way.window * 0.8).max(2.0));
                way.gentle = way.window;
                way.lost = LOSS / 2.0;
            }
        }
        lost
    }

    #[cfg(test)]
    pub fn state(&self) -> String {
        self.ways.iter().map(|w| format!("[{:.0} {} {:.2} {} {}ms]", w.window, w.out, w.lost, w.silent, w.time.as_millis())).collect()
    }
}
