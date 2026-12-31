//! The switch Fewer ACKs inside a tunnel of IP packets (WireGuard, WARP, Proton): there an app's TCP, or our stack's, acknowledges every
//! other packet of a download, each a packet of the tunnel's own. While a download is full its bare acknowledgements go as seldom as
//! `roam::Pace` has a stream read, the newest in the place of those before. Nothing else in the tunnel waits: not a game, not a call.

use crate::packet::{Flow, TCP, parse};
use crate::roam::{ENOUGH, Pace};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;

/// An acknowledgement and nothing else: its flow and its number. None for one that says more, by data, a flag, or a SACK's blocks.
pub(crate) fn bare(packet: &[u8]) -> Option<(Flow, u32)> {
    let flow = parse(packet)?.flow;
    let tcp = packet.get(if packet[0] >> 4 == 4 { usize::from(packet[0] & 15) * 4 } else { 40 }..)?;
    // no options, or the time alone
    let says_no_more = flow.protocol == TCP && tcp.get(13) == Some(&0x10) && usize::from(tcp[12] >> 4) * 4 == tcp.len()
        && tcp.len() <= 32 && matches!(tcp.get(20..), Some([] | [1, 1, 8, 10, ..]));
    says_no_more.then(|| (flow, u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]])))
}

struct Seen {
    number: u32,
    pace: Pace,
    /// none goes before this
    till: Option<Instant>,
    /// the newest since; empty: none
    held: Vec<u8>,
}

#[derive(Default)]
pub struct Acks {
    flows: HashMap<Flow, Seen>,
    /// those with one held
    holding: Vec<Flow>,
}

impl Acks {
    /// Of so many flows the quiet ones are forgotten
    const MANY: usize = 1024;

    /// Whether `packet`, with `header` bytes before its IP header, is kept back, for a newer one or `due` to go instead.
    pub fn take(&mut self, packet: &[u8], header: usize) -> bool {
        // an acknowledgement's length at most, looked at first: most packets of an upload are longer
        if packet.len() > header + 40 + 32 || !crate::congestion::fewer_acks() {
            return false;
        }
        let Some((flow, number)) = bare(&packet[header..]) else { return false };
        let now = Instant::now();
        if self.flows.len() >= Self::MANY && !self.flows.contains_key(&flow) {
            self.flows.retain(|_, seen| !seen.held.is_empty() || now - seen.pace.since < Duration::from_secs(10));
        }
        let seen = self.flows.entry(flow).or_insert_with(|| Seen { number, pace: Pace::new(), till: None, held: vec![] });
        let more = number.wrapping_sub(seen.number) as i32;
        if more <= 0 {
            // the same again tells of a loss, or of room: at once, and it says what the held one does
            if more == 0 {
                seen.held.clear();
            }
            return false;
        }
        (seen.number, seen.pace.got) = (number, seen.pace.got + more as usize);
        // never for more than `ENOUGH`: what comes in waves looks slow by the first of each
        if seen.till.is_some_and(|till| now < till) && seen.pace.got < ENOUGH as usize {
            if seen.held.is_empty() && !self.holding.contains(&flow) {
                self.holding.push(flow);
            }
            seen.held.clear();
            seen.held.extend_from_slice(packet);
            return true;
        }
        seen.held.clear();
        seen.till = seen.pace.wait(now).map(|wait| now + wait);
        false
    }

    /// When the next one held is to go.
    pub fn next(&self) -> Option<Instant> {
        self.holding.iter().filter_map(|flow| self.flows.get(flow)?.till).min()
    }

    /// One whose time has come.
    pub fn due(&mut self) -> Option<Vec<u8>> {
        let now = Instant::now();
        while let Some(at) = self.holding.iter().position(|flow| self.flows.get(flow).and_then(|seen| seen.till).is_none_or(|till| till <= now)) {
            let Some(seen) = self.flows.get_mut(&self.holding.swap_remove(at)) else { continue };
            if !seen.held.is_empty() {
                seen.till = seen.pace.wait(now).map(|wait| now + wait);
                return Some(std::mem::take(&mut seen.held));
            }
        }
        None
    }
}

/// The packets for a link, but for the acknowledgements that wait.
pub(crate) struct Up {
    pub packets: Receiver<Vec<u8>>,
    pub acks: Acks,
}

impl Up {
    /// As `Receiver::recv_many`: how many more are in `into`; 0 when none come any more.
    pub async fn recv_many(&mut self, into: &mut Vec<Vec<u8>>, most: usize) -> usize {
        let before = into.len();
        loop {
            let next = self.acks.next();
            tokio::select! {
                count = self.packets.recv_many(into, most) => {
                    if count == 0 {
                        return 0;
                    }
                    let mut at = 0;
                    into.retain(|packet| {
                        at += 1;
                        at <= before || !self.acks.take(packet, 0)
                    });
                }
                () = async { tokio::time::sleep_until(next.unwrap()).await }, if next.is_some() => {}
            }
            // never more than `most`, which the reader has room for: the others are in the next, by `next`
            while into.len() - before < most && let Some(packet) = self.acks.due() {
                into.push(packet);
            }
            if into.len() > before {
                return into.len() - before;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(port: u16, number: u32) -> Vec<u8> {
        crate::tunsafe::tests::tcp(port, number, 0x10, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2], 0)
    }

    /// A download's: seldom once it is full for a while, the last always there; others, and what says more, at once.
    #[tokio::test(start_paused = true)]
    async fn a_full_downloads_go_together() {
        let _turned = crate::congestion::TURNED.lock().await;
        let (send, packets) = tokio::sync::mpsc::channel(1024);
        let mut up = Up { packets, acks: Acks::default() };
        // an acknowledgement a millisecond for 2,800 bytes: 22 Mbit/s
        let steady = tokio::spawn(async move {
            for n in 1..=3000u32 {
                send.send(ack(1, n.wrapping_mul(2800).wrapping_sub(5_000_000))).await.unwrap();
                if n % 100 == 0 {
                    // a chat, and the same number again
                    send.send(ack(2, n)).await.unwrap();
                    send.send(ack(1, n.wrapping_mul(2800).wrapping_sub(5_000_000))).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let (began, mut got) = (Instant::now(), vec![]);
        let mut came = vec![];
        while up.recv_many(&mut got, 64).await > 0 {
            came.extend(got.drain(..).map(|packet| (began.elapsed(), bare(&packet).unwrap())));
        }
        steady.await.unwrap();
        let of = |port, from, to| came.iter().filter(|(at, (flow, _))| flow.src_port == port && (from..to).contains(&at.as_millis())).count();
        assert!(of(1, 0, 1000) > 950, "{}: its server still finds the line's speed", of(1, 0, 1000));
        assert!(of(1, 1100, 5000) < 300, "{} of 1900", of(1, 1100, 5000));
        assert_eq!(of(2, 0, 5000), 30);
        assert!(came.iter().filter(|(_, (flow, _))| flow.src_port == 2).all(|(at, (_, n))| at.as_millis() <= u128::from(*n)), "a chat's wait for nothing");
        let numbers: Vec<_> = came.iter().filter(|(_, (flow, _))| flow.src_port == 1).map(|(_, (_, n))| n.wrapping_add(5_000_000)).collect();
        assert_eq!(numbers.last(), Some(&(3000 * 2800)), "the last is never kept");
        assert!(numbers.is_sorted());

        // 4 Mbit/s, one for two packets: these too are held back, on the lines that need it most
        let (mut acks, mut gone) = (Acks::default(), 0);
        for n in 1..=700u32 {
            gone += u32::from(!acks.take(&ack(1, n * 2800), 0) && n > 200);
            for _ in 0..56 {
                tokio::time::advance(Duration::from_micros(100)).await;
                gone += u32::from(acks.due().is_some() && n > 200);
            }
        }
        assert!((200..300).contains(&gone), "{gone} in 2.8 s");

        // 2 MB in waves 4 ms apart, a gigabit's: what one acknowledgement stands for is never much
        let (mut acks, mut number, mut said, mut most) = (Acks::default(), 0u32, 0, 0);
        for _ in 0..1000 {
            for _ in 0..700 {
                number += 2800;
                if !acks.take(&ack(3, number), 0) {
                    said = number;
                }
                most = most.max(number - said);
            }
            tokio::time::advance(Duration::from_millis(4)).await;
            if let Some(packet) = acks.due() {
                said = bare(&packet).unwrap().1;
            }
        }
        assert!(most <= ENOUGH as u32, "{most} bytes with no acknowledgement");
    }

    /// A batch is never longer than asked for, as its reader has room for no more: one held, whose time has come, is in the next.
    #[tokio::test(start_paused = true)]
    async fn one_held_does_not_overfill_a_batch() {
        let _turned = crate::congestion::TURNED.lock().await;
        let (send, packets) = tokio::sync::mpsc::channel(64);
        let mut up = Up { packets, acks: Acks::default() };
        let mut number = 0;
        while !up.acks.take(&ack(1, number), 0) {
            number += 2800;
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..32 {
            send.send(vec![0x45; 1000]).await.unwrap();
        }
        let (mut got, mut came) = (vec![], 0);
        while came < 33 {
            let count = up.recv_many(&mut got, 16).await;
            assert!(count <= 16 && count == got.len(), "{count}");
            came += got.drain(..).count();
        }
    }
}
