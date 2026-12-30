//! Many TCP packets as one, the way the kernel hands them over a TUN with a virtio header: a big one of an
//! app's split into packets of the tunnel's size (TSO), and the tunnel's packets joined into a big one
//! for the app (GRO), as wireguard-go does. A packet alone passes as it is, its checksum filled in.

use crate::packet::TCP;
use std::ops::Range;

/// The packets in a joined one: a writev takes 1024 parts. Windows' TUN takes packets one by one
const PACKETS: usize = if cfg!(windows) { 1 } else { 1000 };
/// struct virtio_net_hdr
pub const VIRTIO: usize = 10;
const NEEDS_CSUM: u8 = 1;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_ECN: u8 = 0x80;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const CWR: u8 = 0x80;

/// The sum of 16-bit words as they lie in memory (one's complement sums do not mind the byte order).
fn sum(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    let mut last = [0u8; 4];
    last[..rest.len()].copy_from_slice(rest);
    words.iter().map(|w| u64::from(u32::from_ne_bytes(*w))).sum::<u64>() + u64::from(u32::from_ne_bytes(last))
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The TCP pseudo header's sum of an IP packet, for `length` bytes of TCP.
fn pseudo(packet: &[u8], length: usize) -> u64 {
    let addresses = if packet[0] >> 4 == 4 { &packet[12..20] } else { &packet[8..40] };
    sum(addresses) + u64::from(u16::from(TCP).to_be()) + u64::from((length as u16).to_be())
}

/// The packet's length put in its IP header, and IPv4's checksum over it.
fn set_length(packet: &mut [u8], length: usize) {
    if packet[0] >> 4 == 4 {
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[10..12].fill(0);
        let check = !fold(sum(&packet[..usize::from(packet[0] & 0x0f) * 4]));
        packet[10..12].copy_from_slice(&check.to_ne_bytes());
    } else {
        packet[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
    }
}

/// `packet` as it goes on a wire, by its virtio header: whole, its checksum filled in, or split into its
/// TCP packets, each made in `room`.
pub fn split(virtio: &[u8], packet: &mut [u8], room: &mut Vec<u8>, mut each: impl FnMut(&[u8])) {
    let field = |i: usize| usize::from(u16::from_ne_bytes([virtio[i], virtio[i + 1]]));
    let (size, start, offset) = (field(4), field(6), field(8));
    if virtio[0] & NEEDS_CSUM == 0 {
        return each(packet);
    }
    if start + offset + 2 > packet.len() {
        return;
    }
    if !matches!(virtio[1] & !GSO_ECN, GSO_TCPV4 | GSO_TCPV6) {
        // the field holds the pseudo header's sum; a UDP checksum of 0 would mean none
        let check = match !fold(sum(&packet[start..])) {
            0 => 0xffff,
            check => check,
        };
        packet[start + offset..start + offset + 2].copy_from_slice(&check.to_ne_bytes());
        return each(packet);
    }
    if start < 20 || start + 20 > packet.len() || size == 0 {
        return;
    }
    let head = start + usize::from(packet[start + 12] >> 4) * 4;
    if head < start + 20 || head >= packet.len() {
        return;
    }
    let (header, data) = packet.split_at(head);
    let id = u16::from_be_bytes([header[4], header[5]]);
    let seq = u32::from_be_bytes(header[start + 4..start + 8].try_into().unwrap());
    let flags = header[start + 13];
    let last = data.len().div_ceil(size) - 1;
    if room.len() < head + size {
        room.resize(head + size, 0);
    }
    for (i, part) in data.chunks(size).enumerate() {
        let one = &mut room[..head + part.len()];
        one[..head].copy_from_slice(header);
        one[head..].copy_from_slice(part);
        if one[0] >> 4 == 4 {
            one[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
        }
        set_length(one, head + part.len());
        one[start + 4..start + 8].copy_from_slice(&seq.wrapping_add((i * size) as u32).to_be_bytes());
        one[start + 13] = flags & if i == last { 0xff } else { !(FIN | PSH) } & if i == 0 { 0xff } else { !CWR };
        one[start + 16..start + 18].fill(0);
        let check = !fold(pseudo(one, head - start + part.len()) + sum(&one[start..]));
        one[start + 16..start + 18].copy_from_slice(&check.to_ne_bytes());
        each(one);
    }
}

/// What can be joined of a packet: TCP data with nothing but ACK (and PSH) to say.
struct Segment {
    /// where TCP starts, and its data
    start: usize,
    head: usize,
    seq: u32,
}

fn segment(packet: &[u8]) -> Option<Segment> {
    let start = match packet.first()? >> 4 {
        // no options, not a fragment
        4 if packet.len() > 40 && packet[0] == 0x45 && packet[9] == TCP && packet[6] & 0x3f == 0 && packet[7] == 0 && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len() => 20,
        6 if packet.len() > 60 && packet[6] == TCP && 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len() => 40,
        _ => return None,
    };
    let head = start + usize::from(packet[start + 12] >> 4) * 4;
    if head < start + 20 || head >= packet.len() || packet[start + 13] & !PSH != ACK {
        return None;
    }
    Some(Segment { start, head, seq: u32::from_be_bytes(packet[start + 4..start + 8].try_into().unwrap()) })
}

/// Whether two segments are of one connection.
fn same_flow(a: &[u8], b: &[u8], start: usize) -> bool {
    let addresses = if start == 20 { 12..20 } else { 8..40 };
    a[0] >> 4 == b[0] >> 4 && a[addresses.clone()] == b[addresses] && a[start..start + 4] == b[start..start + 4]
}

/// Whether two segments of a connection say the same but for their data: the IP header's TOS and TTL, the
/// ACK, TCP's options.
fn same_header(a: &[u8], b: &[u8], start: usize, head: usize) -> bool {
    let ip = if start == 20 { a[1] == b[1] && a[6] == b[6] && a[8] == b[8] } else { a[..4] == b[..4] && a[7] == b[7] };
    ip && a[start + 8..start + 13] == b[start + 8..start + 13] && a[start + 20..head] == b[start + 20..head]
}

fn right_checksum(packet: &[u8], start: usize) -> bool {
    fold(pseudo(packet, packet.len() - start) + sum(&packet[start..])) == 0xffff
}

/// One packet for a TUN: its virtio header, and what of the batch it is made of.
pub struct Joined {
    pub virtio: [u8; VIRTIO],
    pub length: usize,
    first: usize,
    last: usize,
    count: usize,
    start: usize,
    head: usize,
    /// its packets' data, but the last's
    size: usize,
    next: u32,
    open: bool,
    push: bool,
}

/// Joins a batch's packets, in their order within each connection.
#[derive(Default)]
pub struct Joiner {
    /// the packets, as ranges of the batch's buffer, and the one that follows each in its joined one
    packets: Vec<(Range<usize>, usize)>,
    pub joined: Vec<Joined>,
}

impl Joiner {
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn clear(&mut self) {
        self.packets.clear();
        self.joined.clear();
    }

    /// The next packet, at `range` of `buffer`.
    pub fn add(&mut self, buffer: &[u8], range: Range<usize>) {
        let (index, packet) = (self.packets.len(), &buffer[range.clone()]);
        self.packets.push((range, usize::MAX));
        let mut new = Joined { virtio: [0; VIRTIO], length: packet.len(), first: index, last: index, count: 1, start: 0, head: 0, size: 0, next: 0, open: false, push: false };
        if let Some(s) = segment(packet) {
            let data = packet.len() - s.head;
            let push = packet[s.start + 13] & PSH != 0;
            // the connection's latest: an older one is closed by it
            let found = self.joined.iter_mut().rev().find(|j| j.start == s.start && same_flow(&buffer[self.packets[j.first].0.clone()], packet, s.start));
            if let Some(j) = found
                && j.open
                && j.next == s.seq
                && j.head == s.head
                && data <= j.size
                && j.count < PACKETS
                && j.length + data <= usize::from(u16::MAX)
                && same_header(&buffer[self.packets[j.first].0.clone()], packet, s.start, s.head)
                // the kernel does not look at a joined one's checksum: each is looked at here
                && right_checksum(packet, s.start)
                && (j.first != j.last || right_checksum(&buffer[self.packets[j.first].0.clone()], s.start))
            {
                self.packets[j.last].1 = index;
                (j.last, j.next, j.length) = (index, s.seq.wrapping_add(data as u32), j.length + data);
                j.count += 1;
                j.push |= push;
                j.open = data == j.size && !push;
                return;
            }
            new = Joined { start: s.start, head: s.head, size: data, next: s.seq.wrapping_add(data as u32), open: !push, push, ..new };
        }
        // an end, or anything else of a connection, comes after what was joined of it: joined no further
        else if let Some(p) = crate::packet::parse(packet).filter(|p| p.flow.protocol == TCP) {
            let start = if p.flow.src.is_ipv4() { usize::from(packet[0] & 0x0f) * 4 } else { 40 };
            for j in self.joined.iter_mut().filter(|j| j.open && j.start == start) {
                j.open = !same_flow(&buffer[self.packets[j.first].0.clone()], packet, start);
            }
        }
        self.joined.push(new);
    }

    /// The headers of the joined ones, once all were added.
    pub fn finish(&mut self, buffer: &mut [u8]) {
        for j in self.joined.iter_mut().filter(|j| j.first != j.last) {
            let packet = &mut buffer[self.packets[j.first].0.clone()];
            set_length(packet, j.length);
            if j.push {
                packet[j.start + 13] |= PSH;
            }
            // the pseudo header's sum: the rest is left to whoever splits it, if anyone does
            let check = fold(pseudo(packet, j.length - j.start));
            packet[j.start + 16..j.start + 18].copy_from_slice(&check.to_ne_bytes());
            j.virtio[0] = NEEDS_CSUM;
            j.virtio[1] = if j.start == 20 { GSO_TCPV4 } else { GSO_TCPV6 };
            for (i, v) in [(2, j.head), (4, j.size), (6, j.start), (8, 16)] {
                j.virtio[i..i + 2].copy_from_slice(&(v as u16).to_ne_bytes());
            }
        }
    }

    /// The pieces of a joined one, in the batch's buffer: its first packet whole, then the others' data.
    pub fn pieces<'a>(&'a self, joined: &'a Joined) -> impl Iterator<Item = Range<usize>> + 'a {
        let mut at = joined.first;
        std::iter::from_fn(move || {
            let (range, next) = self.packets.get(at)?;
            let skip = if at == joined.first { 0 } else { joined.head };
            at = *next;
            Some(range.start + skip..range.end)
        })
    }
}

#[cfg(test)]
#[cfg_attr(windows, allow(dead_code))]
mod tests {
    use super::*;

    /// A TCP packet with right checksums; `v6`: IPv6.
    fn tcp(v6: bool, port: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let start = if v6 { 40 } else { 20 };
        let mut p = vec![0u8; start + 32];
        if v6 {
            p[0] = 0x60;
            (p[6], p[7]) = (TCP, 64);
            p[8..40].copy_from_slice(&std::array::from_fn::<u8, 32, _>(|i| i as u8));
        } else {
            (p[0], p[6], p[8], p[9]) = (0x45, 0x40, 64, TCP);
            p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        }
        p[start..start + 2].copy_from_slice(&443u16.to_be_bytes());
        p[start + 2..start + 4].copy_from_slice(&port.to_be_bytes());
        p[start + 4..start + 8].copy_from_slice(&seq.to_be_bytes());
        (p[start + 11], p[start + 12], p[start + 13]) = (9, 0x80, flags);
        p[start + 20..start + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 6]);
        p.extend_from_slice(data);
        let length = p.len();
        set_length(&mut p, length);
        let check = !fold(pseudo(&p, length - start) + sum(&p[start..]));
        p[start + 16..start + 18].copy_from_slice(&check.to_ne_bytes());
        p
    }

    fn join(packets: &[Vec<u8>]) -> (Vec<u8>, Joiner) {
        let (mut buffer, mut joiner) = (Vec::new(), Joiner::default());
        for p in packets {
            buffer.extend_from_slice(p);
        }
        let mut at = 0;
        for p in packets {
            joiner.add(&buffer, at..at + p.len());
            at += p.len();
        }
        joiner.finish(&mut buffer);
        (buffer, joiner)
    }

    fn whole(buffer: &[u8], joiner: &Joiner, j: &Joined) -> Vec<u8> {
        joiner.pieces(j).flat_map(|r| buffer[r].to_vec()).collect()
    }

    // Wintun takes no packet that is many in one: nothing is joined there
    #[test]
    #[cfg(unix)]
    fn joined_then_split_is_the_same() {
        let data: Vec<u8> = (0..4321u32).map(|i| (i * 7) as u8).collect();
        for v6 in [false, true] {
            // the sequence number wraps on the way
            let first = u32::MAX - 1500;
            let packets: Vec<Vec<u8>> = data
                .chunks(1001)
                .enumerate()
                .map(|(i, d)| tcp(v6, 80, first.wrapping_add(i as u32 * 1001), if i == 4 { ACK | PSH } else { ACK }, d))
                .collect();
            let (buffer, joiner) = join(&packets);
            assert_eq!(joiner.joined.len(), 1);
            let j = &joiner.joined[0];
            let mut big = whole(&buffer, &joiner, j);
            assert_eq!(big.len(), j.length);
            assert!(big.ends_with(&data));
            let (mut room, mut out) = (Vec::new(), Vec::new());
            split(&j.virtio, &mut big, &mut room, |p| out.push(p.to_vec()));
            // an IPv4 packet's id counts up where it is split
            let expected: Vec<Vec<u8>> = packets
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut p = p.clone();
                    if !v6 {
                        p[5] = i as u8;
                        let length = p.len();
                        set_length(&mut p, length);
                    }
                    p
                })
                .collect();
            assert_eq!(out, expected);
            assert!(out.iter().all(|p| right_checksum(p, if v6 { 40 } else { 20 })));
        }
    }

    #[test]
    #[cfg(unix)]
    fn only_what_follows_is_joined() {
        let d = [7u8; 100];
        let count = |packets: &[Vec<u8>]| join(packets).1.joined.iter().map(|j| j.length).collect::<Vec<_>>();
        let one = |seq, flags| tcp(false, 80, seq, flags, &d);
        assert_eq!(count(&[one(0, ACK), one(100, ACK)]), [252]);
        assert_eq!(count(&[one(0, ACK), one(200, ACK)]), [152, 152], "a gap");
        assert_eq!(count(&[one(100, ACK), one(0, ACK)]), [152, 152], "out of order");
        assert_eq!(count(&[one(0, ACK | PSH), one(100, ACK)]), [152, 152], "a push ends it");
        assert_eq!(count(&[one(0, ACK), one(100, ACK | FIN)]), [152, 152], "an end goes alone");
        assert_eq!(count(&[one(0, ACK), tcp(false, 80, 100, ACK, &[1; 50]), one(150, ACK)]), [202, 152], "a short one is the last");
        assert_eq!(count(&[one(0, ACK), tcp(false, 80, 100, ACK, &[1; 150])]), [152, 202], "a longer one is not joined");
        // two connections mixed: each its own; what stands between two of one keeps its place
        assert_eq!(count(&[one(0, ACK), tcp(false, 81, 0, ACK, &d), one(100, ACK), tcp(false, 81, 100, ACK, &d)]), [252, 252]);
        assert_eq!(count(&[one(0, ACK), tcp(false, 80, 100, ACK, b""), one(100, ACK)]), [152, 52, 152]);
        // a wrong checksum goes alone, for the kernel to drop
        let mut bad = one(100, ACK);
        bad[60] ^= 1;
        assert_eq!(count(&[one(0, ACK), bad.clone()]), [152, 152]);
        assert_eq!(count(&[bad, one(200, ACK)]), [152, 152]);
        // another ACK, another TTL
        let mut other = one(100, ACK);
        other[8] = 63;
        assert_eq!(count(&[one(0, ACK), other]), [152, 152]);
        // no more than an IP packet holds
        let many: Vec<_> = (0..700).map(|i| one(i * 100, ACK)).collect();
        let lengths = count(&many);
        assert_eq!((lengths.len(), lengths.iter().map(|l| l - 52).sum::<usize>()), (2, 70000));
        // what is no TCP at all
        assert_eq!(count(&[vec![0x45; 10], vec![], vec![0x60; 70]]), [10, 0, 70]);
    }

    #[test]
    fn a_lone_packet_gets_its_checksum() {
        let mut udp = crate::packet::udp("10.0.0.1".parse().unwrap(), 5, "10.0.0.2".parse().unwrap(), 53, b"abc").unwrap();
        let right = udp.clone();
        let partial = fold(sum(&udp[12..20]) + u64::from(17u16.to_be()) + u64::from(11u16.to_be()));
        udp[26..28].copy_from_slice(&partial.to_ne_bytes());
        let mut virtio = [0u8; VIRTIO];
        virtio[0] = NEEDS_CSUM;
        virtio[6..8].copy_from_slice(&20u16.to_ne_bytes());
        virtio[8..10].copy_from_slice(&6u16.to_ne_bytes());
        let mut out = Vec::new();
        split(&virtio, &mut udp.clone(), &mut Vec::new(), |p| out.push(p.to_vec()));
        split(&[0; VIRTIO], &mut udp, &mut Vec::new(), |p| out.push(p.to_vec()));
        assert_eq!(out[0], right);
        assert_eq!(out[1], udp, "no checksum asked for");
        // a header that points past the packet: nothing, not a panic
        virtio[6..8].copy_from_slice(&60000u16.to_ne_bytes());
        split(&virtio, &mut udp, &mut Vec::new(), |_| panic!());
        for kind in [GSO_TCPV4, GSO_TCPV6] {
            virtio[1] = kind;
            for start in 0..40u16 {
                virtio[6..8].copy_from_slice(&start.to_ne_bytes());
                split(&virtio, &mut udp, &mut Vec::new(), |_| {});
            }
        }
    }
}
