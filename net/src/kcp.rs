//! mKCP, Xray's reliable stream over UDP (transport/internet/kcp), the client's side: segments sent again until they are
//! acknowledged, in packets hidden as Xray hides them (a checksum or a seed's AES, under a header of another protocol's).

use crate::noise::{Range, random_bytes};
use crate::v2ray::Outbound;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;

const ACK: u8 = 0;
const DATA: u8 = 1;
const TERMINATE: u8 = 2;
const PING: u8 = 3;
/// A segment's option: its sender has no more to say
const CLOSE: u8 = 1;
const OVERHEAD: usize = 18;
/// What arrived and the app has not taken: no more is acknowledged then
const UNREAD: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq)]
enum Mask {
    /// a checksum, the length, and every word XORed with the one before
    Original,
    /// AES-128-GCM of a seed
    Seed([u8; 16]),
    /// bytes in front, another protocol's
    Header(&'static str, Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    mtu: usize,
    tti: u32,
    /// segments sent at once, and how many may wait to be
    sending: u32,
    buffer: usize,
    receiving: u32,
    multiplier: u32,
    /// as Xray lists them: the outermost last
    masks: Vec<Mask>,
}

impl Config {
    pub fn parse(t: &Value) -> Result<Config, String> {
        let number = |k: &str, none: u32| t[k].as_u64().filter(|n| *n > 0).map_or(none, |n| n.min(u32::MAX.into()) as u32);
        let (mtu, tti) = (number("mtu", 1350), number("tti", 50));
        if !(100..=9000).contains(&mtu) || !(10..=1000).contains(&tti) {
            return Err("mKCP: an mtu of 100 to 9000 and a tti of 10 to 1000".into());
        }
        let flight = |megabytes: u32| (u64::from(megabytes) * 1024 * 1024 / u64::from(mtu) / u64::from(1000 / tti)).clamp(8, 1 << 20) as u32;
        let mut masks = vec![];
        for m in t["masks"].as_array().into_iter().flatten() {
            let value = m["value"].as_str().unwrap_or("");
            masks.push(match m["header"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                "" | "none" if value.is_empty() => Mask::Original,
                "" | "none" => Mask::Seed(ring::digest::digest(&ring::digest::SHA256, value.as_bytes()).as_ref()[..16].try_into().expect("16 bytes")),
                "srtp" => Mask::Header("srtp", vec![0xb5, 0xe8, 0, 0]),
                "utp" => Mask::Header("utp", [&random_bytes(2)[..], &[1, 0]].concat()),
                "wechat" | "wechat-video" => Mask::Header("wechat", vec![0xa1, 0x08, 0, 0, 0, 0, 0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]),
                "dtls" => Mask::Header("dtls", [&[23, 254, 253][..], &random_bytes(2), &[0, 0, 0, 0, 0, 0, 0, 17]].concat()),
                "wireguard" => Mask::Header("wireguard", vec![4, 0, 0, 0]),
                "dns" => {
                    let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                    for label in (if value.is_empty() { "www.baidu.com" } else { value }).split('.') {
                        query.push(u8::try_from(label.len()).ok().filter(|n| (1..64).contains(n)).ok_or("mKCP: a name for its DNS header")?);
                        query.extend_from_slice(label.as_bytes());
                    }
                    query.extend([0, 0, 1, 0, 1]);
                    Mask::Header("dns", query)
                }
                other => return Err(format!("mKCP with the header {other}")),
            });
        }
        Ok(Config {
            mtu: mtu as usize,
            tti,
            sending: flight(number("uplink_capacity", 5)),
            buffer: (number("max_sending_window", 2 << 20) / mtu).max(8) as usize,
            receiving: flight(number("downlink_capacity", 20)),
            multiplier: number("cwnd_multiplier", 1),
            masks,
        })
    }

    /// The most a segment's data may be.
    fn most(&self) -> usize {
        let hidden: usize = self.masks.iter().map(|m| match m { Mask::Original => 6, Mask::Seed(_) => 12 + 16, Mask::Header(_, h) => h.len() }).sum();
        self.mtu.saturating_sub(OVERHEAD + hidden).max(1)
    }

    fn hide(&mut self, mut packet: Vec<u8>) -> Vec<u8> {
        for mask in &mut self.masks {
            packet = match mask {
                Mask::Original => {
                    let mut out = [&[0; 4][..], &(packet.len() as u16).to_be_bytes(), &packet].concat();
                    let sum = crate::vmess::fnv1a(&out[4..]).to_be_bytes();
                    out[..4].copy_from_slice(&sum);
                    (4..out.len()).for_each(|i| out[i] ^= out[i - 4]);
                    out
                }
                Mask::Seed(key) => {
                    let nonce = random_bytes(12);
                    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("16 bytes"));
                    let mut sealed = packet;
                    key.seal_in_place_append_tag(Nonce::try_assume_unique_for_key(&nonce).expect("12 bytes"), Aad::empty(), &mut sealed).expect("a short packet");
                    [nonce, sealed].concat()
                }
                Mask::Header(kind, header) => {
                    // the parts that count
                    let (at, by): (_, u32) = match *kind { "srtp" => (2..4, 1), "wechat" => (2..6, 1), "dtls" => (7..11, 1), "dns" => (0..2, Range { from: 1, to: 65535 }.rand()), _ => (0..0, 0) };
                    let count = header[at.clone()].iter().fold(0u32, |n, b| n << 8 | u32::from(*b)).wrapping_add(by);
                    let size = at.len();
                    header[at].copy_from_slice(&count.to_be_bytes()[4 - size..]);
                    [&header[..], &packet].concat()
                }
            };
        }
        packet
    }

    fn show(&self, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        for mask in self.masks.iter().rev() {
            packet = match mask {
                Mask::Original => {
                    if packet.len() < 6 {
                        return None;
                    }
                    (4..packet.len()).rev().for_each(|i| packet[i] ^= packet[i - 4]);
                    let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                    if crate::vmess::fnv1a(&packet[4..]).to_be_bytes() != packet[..4] || packet.len() != 6 + length {
                        return None;
                    }
                    packet.split_off(6)
                }
                Mask::Seed(key) => {
                    if packet.len() < 28 {
                        return None;
                    }
                    let mut sealed = packet.split_off(12);
                    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("16 bytes"));
                    let size = key.open_in_place(Nonce::try_assume_unique_for_key(&packet).ok()?, Aad::empty(), &mut sealed).ok()?.len();
                    sealed.truncate(size);
                    sealed
                }
                Mask::Header(_, header) => {
                    if packet.len() < header.len() {
                        return None;
                    }
                    packet.split_off(header.len())
                }
            };
        }
        Some(packet)
    }
}

/// Before or after, on a counter that comes round again.
fn past(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 0x7fff_ffff
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Active,
    /// we have no more to say
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct Sent {
    number: u32,
    data: Vec<u8>,
    timeout: u32,
    transmit: u32,
}

/// A segment as it came.
enum Segment<'a> {
    Data { timestamp: u32, number: u32, sending_next: u32, data: &'a [u8] },
    Ack { window: u32, next: u32, timestamp: u32, numbers: Vec<u32> },
    Command { command: u8, sending_next: u32, receiving_next: u32, rto: u32 },
}

/// The segment at the front of `b`: its conversation and option.
fn segment<'a>(b: &mut crate::quic_way::Bytes<'a>) -> Option<(u16, u8, Segment<'a>)> {
    let (conversation, command, option) = (b.u16()?, b.u8()?, b.u8()?);
    let segment = match command {
        DATA => {
            let (timestamp, number, sending_next, length) = (b.u32()?, b.u32()?, b.u32()?, b.u16()?);
            Segment::Data { timestamp, number, sending_next, data: b.take(length.into())? }
        }
        ACK => {
            let (window, next, timestamp, count) = (b.u32()?, b.u32()?, b.u32()?, b.u8()?);
            Segment::Ack { window, next, timestamp, numbers: (0..count).map(|_| b.u32()).collect::<Option<_>>()? }
        }
        command => Segment::Command { command, sending_next: b.u32()?, receiving_next: b.u32()?, rto: b.u32()? },
    };
    Some((conversation, option, segment))
}

struct Connection {
    config: Config,
    conversation: u16,
    start: Instant,
    state: State,
    since: u32,
    heard: u32,
    pinged: u32,
    // round trips
    srtt: u32,
    variation: u32,
    rto: u32,
    rtt_at: u32,
    // sending
    window: VecDeque<Sent>,
    next: u32,
    unacknowledged: u32,
    moved: bool,
    remote_next: u32,
    control: u32,
    in_flight: u32,
    // receiving
    came: BTreeMap<u32, Vec<u8>>,
    receiving_next: u32,
    /// numbers to acknowledge, when they were sent, when to say so again
    acks: Vec<(u32, u32, u32)>,
    dirty: bool,
    unread: VecDeque<u8>,
    out: Vec<Vec<u8>>,
}

impl Connection {
    fn new(config: Config) -> Connection {
        let conversation = random_bytes(2);
        Connection {
            conversation: u16::from_be_bytes([conversation[0], conversation[1]]), start: Instant::now(), state: State::Active, since: 0, heard: 0, pinged: 0,
            srtt: 0, variation: 0, rto: 100, rtt_at: 0,
            window: VecDeque::new(), next: 0, unacknowledged: 0, moved: false, remote_next: 32, control: config.sending, in_flight: 0,
            came: BTreeMap::new(), receiving_next: 0, acks: Vec::new(), dirty: false, unread: VecDeque::new(), out: Vec::new(), config,
        }
    }

    fn now(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn enter(&mut self, state: State) {
        (self.state, self.since) = (state, self.now());
        if !matches!(state, State::Active | State::ReadyToClose) {
            self.window.clear();
            self.find_first();
        }
    }

    fn option(&self) -> u8 {
        if self.state == State::ReadyToClose { CLOSE } else { 0 }
    }

    fn segment(&self, command: u8, parts: &[&[u8]]) -> Vec<u8> {
        [&self.conversation.to_be_bytes()[..], &[command, self.option()], &parts.concat()].concat()
    }

    fn ping(&mut self, now: u32, command: u8) {
        let segment = self.segment(command, &[&self.unacknowledged.to_be_bytes(), &self.receiving_next.to_be_bytes(), &self.rto.to_be_bytes()]);
        self.out.push(segment);
        self.pinged = now;
    }

    /// Room for more of the app's.
    fn room(&self) -> bool {
        self.state == State::Active && self.window.len() <= self.config.buffer
    }

    fn push(&mut self, data: &[u8]) {
        for data in data.chunks(self.config.most()) {
            self.window.push_back(Sent { number: self.next, data: data.to_vec(), timeout: 0, transmit: 0 });
            self.next = self.next.wrapping_add(1);
        }
    }

    fn find_first(&mut self) {
        let first = self.window.front().map_or(self.next, |s| s.number);
        self.moved |= first != std::mem::replace(&mut self.unacknowledged, first);
    }

    fn acknowledged_to(&mut self, next: u32) {
        while self.window.front().is_some_and(|s| !past(s.number, next)) {
            self.window.pop_front();
        }
        self.find_first();
    }

    fn round_trip(&mut self, rtt: u32, now: u32) {
        if self.srtt == 0 {
            (self.srtt, self.variation) = (rtt, rtt / 2);
        } else {
            self.variation = (3 * self.variation + rtt.abs_diff(self.srtt)) / 4;
            self.srtt = ((7 * self.srtt + rtt) / 8).max(self.config.tti);
        }
        let rto = self.srtt + if self.config.tti < 4 * self.variation { 4 * self.variation } else { self.variation };
        (self.rto, self.rtt_at) = (rto.min(10_000) * 5 / 4, now);
    }

    fn input(&mut self, packet: &[u8]) {
        let now = self.now();
        self.heard = now;
        let mut rest = crate::quic_way::Bytes(packet);
        while let Some((conversation, option, segment)) = segment(&mut rest) {
            if conversation != self.conversation {
                return;
            }
            if option & CLOSE != 0 {
                match self.state {
                    State::ReadyToClose => self.enter(State::Terminating),
                    State::Active => self.enter(State::PeerClosed),
                    _ => {}
                }
            }
            match segment {
                Segment::Data { timestamp, number, sending_next, data } => {
                    if number.wrapping_sub(self.receiving_next) >= self.config.receiving {
                        // one that came before, whose acknowledgement was lost, is told so by the pings
                        continue;
                    }
                    self.acks.retain(|a| past(a.0, sending_next));
                    self.acks.push((number, timestamp, 0));
                    self.dirty = true;
                    self.came.entry(number).or_insert_with(|| data.to_vec());
                    self.deliver();
                }
                Segment::Ack { window, next, timestamp, numbers } => {
                    if past(window, self.remote_next) {
                        self.remote_next = window;
                    }
                    self.acknowledged_to(next);
                    let mut last = None;
                    for number in numbers {
                        let at = self.window.iter().position(|s| s.number == number);
                        if let Some(at) = at {
                            self.window.remove(at);
                            self.in_flight = self.in_flight.saturating_sub(1);
                        }
                        if last.is_none_or(|(n, _)| past(number, n)) {
                            last = Some((number, at.is_some()));
                        }
                    }
                    self.find_first();
                    if let Some((number, true)) = last {
                        // those before the last that arrived are sent again sooner
                        let sooner = self.rto / 3;
                        for s in self.window.iter_mut().take_while(|s| !past(s.number, number)).filter(|s| s.transmit > 0 && s.timeout > sooner) {
                            s.timeout -= sooner;
                        }
                        let rtt = now.wrapping_sub(timestamp);
                        if rtt < 10_000 {
                            self.round_trip(rtt, now);
                        }
                    }
                }
                Segment::Command { command, sending_next, receiving_next, rto } => {
                    if command == TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => self.enter(State::PeerTerminating),
                            State::ReadyToClose => self.enter(State::Terminating),
                            State::Terminating => self.enter(State::Terminated),
                            _ => {}
                        }
                    }
                    self.acknowledged_to(receiving_next);
                    let before = self.acks.len();
                    self.acks.retain(|a| past(a.0, sending_next));
                    self.dirty |= before != self.acks.len();
                    if now.wrapping_sub(self.rtt_at) >= 3000 {
                        (self.rto, self.rtt_at) = (rto, now);
                    }
                }
            }
        }
    }

    /// What came in order goes to the app, while it takes it.
    fn deliver(&mut self) {
        while self.unread.len() < UNREAD && let Some(data) = self.came.remove(&self.receiving_next) {
            self.unread.extend(data);
            self.receiving_next = self.receiving_next.wrapping_add(1);
        }
    }

    fn flush_acks(&mut self, now: u32) {
        let most = ((self.config.most() + OVERHEAD - 17) / 4).clamp(1, 128);
        let again = now + (self.rto / 2).max(20);
        let (mut due, mut waiting) = (Vec::new(), Vec::new());
        for ack in &mut self.acks {
            if ack.2 > now {
                waiting.push(ack.0);
            } else {
                ack.2 = again;
                due.push((ack.0, ack.1));
            }
        }
        if due.is_empty() && !self.dirty {
            return;
        }
        let count = due.len().div_ceil(most).max(1);
        for i in 0..count {
            let part = &due[(i * most).min(due.len())..((i + 1) * most).min(due.len())];
            let timestamp = part.iter().map(|a| a.1).fold(0, |last, t| if past(t, last) { t } else { last });
            let numbers: Vec<u32> = part.iter().map(|a| a.0).chain(waiting.iter().copied().filter(|_| i + 1 == count).take(most - part.len())).collect();
            let window = self.receiving_next.wrapping_add(self.config.receiving);
            let numbers: Vec<u8> = [&[numbers.len() as u8][..], &numbers.iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<_>>()].concat();
            let segment = self.segment(ACK, &[&window.to_be_bytes(), &self.receiving_next.to_be_bytes(), &timestamp.to_be_bytes(), &numbers]);
            self.out.push(segment);
        }
        self.dirty = false;
    }

    fn flush_data(&mut self, now: u32) {
        let most = self.config.sending.min(self.remote_next.wrapping_sub(self.unacknowledged)).min(self.control) * self.config.multiplier;
        let (mut lost, mut sent) = (0, 0);
        let (head, first) = ([&self.conversation.to_be_bytes()[..], &[DATA, self.option()]].concat(), self.unacknowledged.to_be_bytes());
        for s in &mut self.window {
            if now.wrapping_sub(s.timeout) >= 0x7fff_ffff {
                continue;
            }
            if s.transmit == 0 { self.in_flight += 1 } else { lost += 1 }
            (s.timeout, s.transmit, sent) = (now + self.rto, s.transmit + 1, sent + 1);
            self.out.push([&head[..], &now.to_be_bytes(), &s.number.to_be_bytes(), &first, &(s.data.len() as u16).to_be_bytes(), &s.data].concat());
            if sent >= most {
                break;
            }
        }
        if sent > 0 && self.in_flight > 0 {
            match lost * 100 / self.in_flight {
                15.. => self.control = 3 * self.control / 4,
                0..=5 => self.control += self.control / 4,
                _ => {}
            }
            self.control = self.control.max(16).min(self.config.sending);
        }
        let moved = std::mem::take(&mut self.moved);
        if moved && sent == 0 {
            self.ping(now, PING);
        }
    }

    fn flush(&mut self) {
        let now = self.now();
        let age = now.wrapping_sub(self.since);
        if self.state == State::Active && now.wrapping_sub(self.heard) >= 30_000 {
            self.enter(State::ReadyToClose);
        }
        if self.state == State::ReadyToClose && (self.window.is_empty() || age > 15_000) || self.state == State::PeerTerminating && age > 4000 {
            self.enter(State::Terminating);
        }
        if self.state == State::Terminating {
            self.ping(now, TERMINATE);
            if now.wrapping_sub(self.since) > 8000 {
                self.enter(State::Terminated);
            }
            return;
        }
        if self.state == State::Terminated {
            return;
        }
        self.flush_acks(now);
        self.flush_data(now);
        if now.wrapping_sub(self.pinged) >= 3000 {
            self.ping(now, PING);
        }
    }

    /// Whether something waits for the next flush.
    fn busy(&self) -> bool {
        !self.window.is_empty() || !self.acks.is_empty() || self.dirty
    }
}

/// A connection to `address`.
pub(crate) async fn connect(outbound: &Outbound, address: SocketAddr, config: &Config) -> io::Result<DuplexStream> {
    let (socket, to) = outbound.datagrams(address)?;
    for (packet, wait) in outbound.udp_noise.iter().flat_map(|n| n.build()) {
        let _ = socket.send_to(&packet, to).await;
        tokio::time::sleep(Duration::from_millis(wait.into())).await;
    }
    let (app, ours) = tokio::io::duplex(64 << 10);
    tokio::spawn(run(Connection::new(config.clone()), socket, to, ours));
    Ok(app)
}

async fn run(mut c: Connection, socket: UdpSocket, to: SocketAddr, app: DuplexStream) {
    let (mut read, mut write) = tokio::io::split(app);
    let (mut packet, mut taken) = (vec![0; 65536], vec![0; 32 << 10]);
    let tti = Duration::from_millis(c.config.tti.into());
    // a device's sleep ends it, as the server has
    let woke = crate::quic_way::woke(Duration::from_secs(30));
    tokio::pin!(woke);
    let (mut flushed, mut ended, mut told) = (tokio::time::Instant::now(), false, false);
    loop {
        for segment in std::mem::take(&mut c.out) {
            let _ = socket.send_to(&c.config.hide(segment), to).await;
        }
        if c.state == State::Terminated {
            return;
        }
        // the end of what the server says, once the app has all of it
        let over = c.unread.is_empty() && c.came.is_empty() && matches!(c.state, State::PeerClosed | State::PeerTerminating | State::Terminating);
        if over && !std::mem::replace(&mut told, true) {
            let _ = write.shutdown().await;
        }
        // mKCP has one end for both ways: it is told only once the app is gone, not when it has no more to say
        if ended && matches!(c.state, State::Active | State::PeerClosed | State::PeerTerminating)
            && tokio::select! { biased; r = write.write(&[]) => r.is_err(), _ = std::future::ready(()) => false }
        {
            c.enter(match c.state {
                State::Active => State::ReadyToClose,
                State::PeerClosed => State::Terminating,
                _ => State::Terminated,
            });
            continue;
        }
        let wait = if c.busy() { tti } else if ended || !matches!(c.state, State::Active) { Duration::from_millis(500) } else { Duration::from_secs(3) };
        tokio::select! {
            r = socket.recv_from(&mut packet) => {
                let Ok((n, _)) = r else { continue };
                if let Some(shown) = c.config.show(packet[..n].to_vec()) {
                    let idle = !c.busy();
                    c.input(&shown);
                    if idle && c.busy() && flushed.elapsed() >= tti {
                        c.flush();
                        flushed = tokio::time::Instant::now();
                    }
                }
            }
            r = read.read(&mut taken), if !ended && c.room() => match r {
                Ok(n) if n > 0 => {
                    let idle = c.window.is_empty();
                    c.push(&taken[..n]);
                    if idle && flushed.elapsed() >= tti {
                        c.flush();
                        flushed = tokio::time::Instant::now();
                    }
                }
                _ => ended = true,
            },
            r = async { write.write(c.unread.as_slices().0).await }, if !c.unread.is_empty() => match r {
                Ok(n) if n > 0 => {
                    c.unread.drain(..n);
                    let before = c.receiving_next;
                    c.deliver();
                    c.dirty |= before != c.receiving_next;
                }
                _ => {
                    c.unread.clear();
                    c.enter(State::Terminating);
                }
            },
            _ = tokio::time::sleep_until(flushed + wait) => {
                c.flush();
                flushed = tokio::time::Instant::now();
            }
            _ = &mut woke => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn all() -> [Value; 5] {
        [json!([]), json!([{"value": ""}]), json!([{"value": "seed"}]), json!([{"value": ""}, {"header": "wechat-video"}]), json!([{"header": "none", "value": "s"}, {"header": "dns", "value": "a.test"}])]
    }

    #[test]
    fn packets_are_hidden_and_shown() {
        for masks in all() {
            let mut config = Config::parse(&json!({"masks": masks})).unwrap();
            for size in [0, 1, 2, 3, 4, 1000] {
                let packet: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let hidden = config.hide(packet.clone());
                assert!(hidden.len() + config.most() <= 1350 - OVERHEAD + packet.len());
                assert_eq!(config.show(hidden.clone()).unwrap(), packet, "{masks}");
                if masks != json!([]) {
                    let mut broken = hidden;
                    *broken.last_mut().unwrap() ^= 1;
                    assert!(config.show(broken).is_none());
                }
            }
        }
        assert!(Config::parse(&json!({"masks": [{"header": "x"}]})).is_err());
        assert!(Config::parse(&json!({"tti": 5})).is_err());
    }

    /// Both ends, a fifth of the packets lost.
    #[test]
    fn everything_arrives_in_order() {
        let config = Config::parse(&json!({"tti": 10})).unwrap();
        let mut ends = [Connection::new(config.clone()), Connection::new(config)];
        ends[1].conversation = ends[0].conversation;
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        ends[0].push(&data);
        let (mut got, mut n) = (Vec::new(), 0);
        let begin = Instant::now();
        while got.len() < data.len() {
            assert!(begin.elapsed() < Duration::from_secs(20), "{} of {}", got.len(), data.len());
            for i in 0..2 {
                ends[i].flush();
                for packet in std::mem::take(&mut ends[i].out) {
                    n += 1;
                    if n % 5 != 0 {
                        ends[1 - i].input(&packet);
                    }
                }
            }
            got.extend(std::mem::take(&mut ends[1].unread));
            ends[1].deliver();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(got == data);
        // the end: said, answered, and over
        ends[0].enter(State::ReadyToClose);
        for _ in 0..200 {
            for i in 0..2 {
                ends[i].flush();
                for packet in std::mem::take(&mut ends[i].out) {
                    ends[1 - i].input(&packet);
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(matches!(ends[1].state, State::PeerClosed | State::PeerTerminating), "{:?}", ends[1].state);
    }
}
