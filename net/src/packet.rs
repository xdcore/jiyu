//! The IP packets the TUN carries: what the engine reads of them (addresses, ports, the end of a TCP
//! connection) and the UDP replies it writes itself (its DNS answers).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// A packet's flow: protocol, source and destination with their ports (0 for other protocols).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub protocol: u8,
    pub src: IpAddr,
    pub src_port: u16,
    pub dst: IpAddr,
    pub dst_port: u16,
}

pub struct Parsed<'a> {
    pub flow: Flow,
    /// the transport's payload (UDP's data), empty for others
    pub payload: &'a [u8],
    /// TCP's FIN or RST
    pub tcp_end: bool,
    /// TCP's first packet: SYN without ACK
    pub syn: bool,
}

pub fn parse(packet: &[u8]) -> Option<Parsed<'_>> {
    let (protocol, src, dst, header) = match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
            // a fragment past the first has no ports
            let offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if ihl < 20 || total < ihl || offset != 0 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
            (packet[9], src, dst, &packet[ihl..total])
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let total = (40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))).min(packet.len());
            let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?));
            let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?));
            // shortcut: extension headers are not walked (no ports then); add it if they show up
            (packet[6], src, dst, &packet[40..total])
        }
        _ => return None,
    };
    let (mut src_port, mut dst_port, mut payload, mut tcp_end, mut syn) = (0, 0, &[][..], false, false);
    match protocol {
        UDP if header.len() >= 8 => {
            src_port = u16::from_be_bytes([header[0], header[1]]);
            dst_port = u16::from_be_bytes([header[2], header[3]]);
            payload = &header[8..];
        }
        TCP if header.len() >= 20 => {
            src_port = u16::from_be_bytes([header[0], header[1]]);
            dst_port = u16::from_be_bytes([header[2], header[3]]);
            tcp_end = header[13] & 0x05 != 0; // FIN or RST
            syn = header[13] & 0x12 == 0x02;
        }
        _ => {}
    }
    Some(Parsed { flow: Flow { protocol, src, src_port, dst, dst_port }, payload, tcp_end, syn })
}

/// A packet's source and destination, a later fragment's too.
pub fn ends(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let v4 = |at: usize| packet.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(IpAddr::from);
    let v6 = |at: usize| packet.get(at..at + 16).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(IpAddr::from);
    match packet.first()? >> 4 {
        4 => Some((v4(12)?, v4(16)?)),
        6 => Some((v6(8)?, v6(24)?)),
        _ => None,
    }
}

pub(crate) fn checksum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

pub(crate) fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A checksum after `old` (16-bit words) became `new` in what it covers (RFC 1624).
pub(crate) fn adjust(check: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut sum = u32::from(!check);
    for c in old.chunks_exact(2) {
        sum += u32::from(!u16::from_be_bytes([c[0], c[1]]));
    }
    fold(checksum(sum, new))
}

/// ICMP's codes for what is not reached: no such port, and what is not let through
const PORT: u8 = 3;
pub const PROHIBITED: u8 = 13;

/// ICMP's port unreachable for an IPv4 packet: a UDP flow that is refused.
pub fn port_unreachable(packet: &[u8]) -> Option<Vec<u8>> {
    unreachable(packet, PORT)
}

/// ICMP's "unreachable", and why, for an IPv4 packet: from its destination back to its source, quoting its
/// header and first 8 bytes of payload (RFC 792). None for IPv6 or a packet too short.
// shortcut: IPv4 only, as Jiyu TUN; add ICMPv6's when it takes IPv6
pub fn unreachable(packet: &[u8], why: u8) -> Option<Vec<u8>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let quoted = &packet[..(ihl + 8).min(packet.len())];
    let address = |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
    Some(icmp(address(16), address(12), &[&[3, why, 0, 0, 0, 0, 0, 0], quoted].concat()))
}

/// An IPv4 packet of this ICMP message, 4 bytes or more, whose checksum is made here.
pub fn icmp(src: Ipv4Addr, dst: Ipv4Addr, message: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, ICMP, 0, 0];
    ip[2..4].copy_from_slice(&((20 + message.len()) as u16).to_be_bytes());
    ip.extend(src.octets());
    ip.extend(dst.octets());
    let sum = fold(checksum(0, &ip));
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(message);
    ip[22..24].fill(0);
    let sum = fold(checksum(0, &ip[20..]));
    ip[22..24].copy_from_slice(&sum.to_be_bytes());
    ip
}

/// The ICMP message of a whole IPv4 packet, of 8 bytes or more, and whom it is between.
pub fn message(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, &[u8])> {
    // looked at first, as every packet comes by here
    if packet.get(9) != Some(&ICMP) || packet[0] >> 4 != 4 {
        return None;
    }
    let parsed = parse(packet)?;
    let (IpAddr::V4(src), IpAddr::V4(dst), ICMP) = (parsed.flow.src, parsed.flow.dst, parsed.flow.protocol) else { return None };
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let message = packet.get(usize::from(packet[0] & 0x0f) * 4..total)?;
    // the first of its fragments is not all of it
    (packet[6] & 0x20 == 0 && message.len() >= 8).then_some((src, dst, message))
}

/// A ping's `message`: an app's question, to one host.
pub fn ping(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, &[u8])> {
    message(packet).filter(|(_, to, message)| message[..2] == [8, 0] && !to.is_multicast() && !to.is_broadcast())
}

/// What `forged` changes of the kernel's packet.
#[derive(Clone, Copy, Debug)]
pub struct Change {
    pub ttl: u8,
    /// added to its number
    pub seq: u32,
    /// taken off what it acknowledges; None: it acknowledges nothing, has no ACK flag and echoes no timestamp
    pub ack: Option<u32>,
    /// taken off its timestamp, in ms
    pub stamp: u32,
    pub push: bool,
    /// it says that the connection is over (RST)
    pub reset: bool,
    /// it has no window
    pub shut: bool,
    /// it has an MD5 signature (RFC 2385) of nothing, 20 bytes more of header
    pub signed: bool,
    /// its checksum is wrong
    pub wrong_sum: bool,
}

/// `sample`, a packet of the kernel's own with no data (IPv4, TCP), with these changes and `data`: all else in it is as in
/// the connection's other packets. The kernel writes the IP length and checksum itself (IP_HDRINCL). None: no such packet.
pub fn forged(sample: &[u8], change: Change, data: &[u8]) -> Option<Vec<u8>> {
    let at = usize::from(sample.first()? & 15) * 4;
    let mut size = usize::from(sample.get(at + 12)? >> 4) * 4;
    let mut packet = sample.get(..at + size).filter(|_| at >= 20 && size >= 20 && !(change.signed && size > 40))?.to_vec();
    if change.signed {
        // before the others, as Linux puts it
        packet.splice(at + 20..at + 20, [1, 1, 19, 18].into_iter().chain(crate::noise::random_bytes(16)));
        packet[at + 12] += 5 << 4;
        size += 20;
    }
    packet[8] = change.ttl;
    let (ip, tcp) = packet.split_at_mut(at);
    let word = |tcp: &[u8], at: usize| u32::from_be_bytes([tcp[at], tcp[at + 1], tcp[at + 2], tcp[at + 3]]);
    let seq = word(tcp, 4).wrapping_add(change.seq);
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    let ack = change.ack.map_or(0, |older| word(tcp, 8).wrapping_sub(older));
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[13] = if change.ack.is_some() { 0x10 } else { 0 } | if change.push { 8 } else { 0 } | if change.reset { 4 } else { 0 };
    if change.shut {
        tcp[14..16].fill(0);
    }
    let mut option = 20;
    while option < size {
        match tcp[option] {
            0 => break,
            1 => option += 1,
            8 if option + 10 <= size => {
                let stamp = word(tcp, option + 2).wrapping_sub(change.stamp);
                tcp[option + 2..option + 6].copy_from_slice(&stamp.to_be_bytes());
                if change.ack.is_none() {
                    tcp[option + 6..option + 10].fill(0);
                }
                break;
            }
            _ => option += usize::from(*tcp.get(option + 1)?).max(2),
        }
    }
    tcp[16..18].fill(0);
    let pseudo = checksum(u32::from(TCP) + (size + data.len()) as u32, &ip[12..20]);
    let sum = fold(checksum(checksum(pseudo, tcp), data)) ^ if change.wrong_sum { 0x5a5a } else { 0 };
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(data);
    Some(packet)
}

/// The longest packet a tunnel is tried with: 1500 without WireGuard's 80 over IPv6.
pub const LONGEST: u16 = 1420;
/// Marks our echoes among the user's own pings
const ECHO: [u8; 2] = *b"Jy";

/// Pings from `src` through a tunnel to find the longest packet it carries here, the longest first: each length to two sites,
/// as one may be lost or not answer. Down to what every tunnel is given anyway, 1280.
pub fn echoes(src: Ipv4Addr) -> impl Iterator<Item = Vec<u8>> {
    (1281..=LONGEST).rev().step_by(20).flat_map(move |size| {
        [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)].map(|to| {
            let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 1, 0, 0]; // not to be fragmented
            ip[2..4].copy_from_slice(&size.to_be_bytes());
            ip.extend(src.octets());
            ip.extend(to.octets());
            let sum = fold(checksum(0, &ip));
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            ip.extend([8, 0, 0, 0, ECHO[0], ECHO[1], 0, 0]);
            ip.resize(usize::from(size), 0);
            let sum = fold(checksum(0, &ip[20..]));
            ip[22..24].copy_from_slice(&sum.to_be_bytes());
            ip
        })
    })
}

/// A small ping from `src`, by its number: how long the way takes just now (`crate::shape`).
pub fn echo(src: Ipv4Addr, (to, number): crate::shape::Ask) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 64, 0, 0, 0x40, 0, 64, 1, 0, 0];
    ip.extend(src.octets());
    ip.extend(to.octets());
    let sum = fold(checksum(0, &ip));
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend([8, 0, 0, 0, ECHO[0], ECHO[1]]);
    ip.extend(number.to_be_bytes());
    ip.resize(64, 0);
    let sum = fold(checksum(0, &ip[20..]));
    ip[22..24].copy_from_slice(&sum.to_be_bytes());
    ip
}

/// The number of an `echo` that came back.
pub fn answered(packet: &[u8]) -> Option<u16> {
    (packet.len() == 64 && echoed(packet).is_some()).then(|| u16::from_be_bytes([packet[26], packet[27]]))
}

/// The length of one of `echoes` that came back.
pub fn echoed(packet: &[u8]) -> Option<u16> {
    (packet.len() >= 28 && packet[0] == 0x45 && packet[9] == 1 && packet[20] == 0 && packet[24..26] == ECHO).then_some(packet.len() as u16)
}

/// The longest of the `echoes` sent just now, whose lengths come till then; none where no site answers.
pub struct Longest {
    pub most: Option<u16>,
    pub until: tokio::time::Instant,
}

impl Longest {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Longest { most: None, until: tokio::time::Instant::now() + Duration::from_secs(1) }
    }

    /// One came back; whether it is worth to wait for another.
    pub fn came(&mut self, size: u16) -> bool {
        if self.most.is_none() {
            // they left together: the others are here soon or were lost
            self.until = self.until.min(tokio::time::Instant::now() + Duration::from_millis(300));
        }
        self.most = self.most.max(Some(size));
        size < LONGEST
    }
}

/// While `on`, datagrams too long for the way are lost, not sent in pieces: so `echoes` tell what goes in one.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn in_one_piece(socket: &tokio::net::UdpSocket, on: bool) {
    use std::os::fd::AsRawFd;
    let v4 = socket.local_addr().is_ok_and(|a| a.is_ipv4());
    let (level, name) = if v4 { (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER) } else { (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER) };
    // the same two numbers for IPv6
    let value = if on { libc::IP_PMTUDISC_PROBE } else { libc::IP_PMTUDISC_WANT };
    // SAFETY: setsockopt with an int
    unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&raw const value).cast(), 4) };
    // "too long", said by a router of an echo, is no error of the tunnel's
    let _ = socket.take_error();
}
#[cfg(windows)]
pub fn in_one_piece(socket: &tokio::net::UdpSocket, on: bool) {
    use crate::fd::AsRawFd;
    use windows_sys::Win32::Networking::WinSock::{IP_MTU_DISCOVER, IP_PMTUDISC_NOT_SET, IP_PMTUDISC_PROBE, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU_DISCOVER};
    let (level, name) = if socket.local_addr().is_ok_and(|a| a.is_ipv4()) { (IPPROTO_IP, IP_MTU_DISCOVER) } else { (IPPROTO_IPV6, IPV6_MTU_DISCOVER) };
    let _ = crate::windows::set(socket.as_raw_fd(), level, name, if on { IP_PMTUDISC_PROBE } else { IP_PMTUDISC_NOT_SET });
}

/// A send or a receive's error of a datagram that is too long for the way.
#[cfg(unix)]
pub const TOO_LONG: i32 = libc::EMSGSIZE;
#[cfg(windows)]
pub const TOO_LONG: i32 = windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

/// A UDP packet from src to dst with data, both of one family.
pub fn udp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, data: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8 + data.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend(src_port.to_be_bytes());
    udp.extend(dst_port.to_be_bytes());
    udp.extend((udp_len as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend_from_slice(data);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            if 20 + udp_len > 65535 {
                return None;
            }
            let mut pseudo = checksum(0, &s.octets());
            pseudo = checksum(pseudo, &d.octets());
            pseudo += u32::from(UDP) + udp_len as u32;
            let sum = fold(checksum(pseudo, &udp));
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, UDP, 0, 0];
            ip[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
            ip.extend(s.octets());
            ip.extend(d.octets());
            let sum = fold(checksum(0, &ip));
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            ip.extend(udp);
            Some(ip)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pseudo = checksum(0, &s.octets());
            pseudo = checksum(pseudo, &d.octets());
            pseudo += udp_len as u32 + u32::from(UDP);
            let sum = fold(checksum(pseudo, &udp));
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let mut ip = vec![0x60, 0, 0, 0];
            ip.extend((udp_len as u16).to_be_bytes());
            ip.extend([UDP, 64]);
            ip.extend(s.octets());
            ip.extend(d.octets());
            ip.extend(udp);
            Some(ip)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn echoes_tell_the_longest_packet() {
        let src = "10.2.0.2".parse().unwrap();
        let sizes: Vec<_> = echoes(src).map(|p| p.len()).collect();
        assert_eq!((sizes.len(), sizes[0], sizes[13]), (14, 1420, 1300));
        for mut p in echoes(src) {
            assert_eq!((fold(checksum(0, &p[..20])), fold(checksum(0, &p[20..]))), (0, 0));
            assert_eq!(echoed(&p), None, "a question");
            p[20] = 0;
            assert_eq!(echoed(&p), Some(p.len() as u16));
        }
        let mut found = Longest::new();
        assert!(found.came(1360) && found.came(1380) && found.came(1300));
        assert_eq!(found.most, Some(1380));
        assert!(found.until <= tokio::time::Instant::now() + Duration::from_millis(300));
        assert!(!found.came(LONGEST), "nothing longer to wait for");
    }

    #[test]
    fn a_forged_packet_is_the_kernels_but_for_the_change() {
        // a kernel's own: TOS 0x10, ID 0xea01, DF; its number 1000, it acknowledges 5000, stamps 7000 and echoes 9000
        let mut sample = vec![0x45, 0x10, 0, 52, 0xea, 1, 0x40, 0, 1, TCP, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1];
        for word in [0x9c40_01bbu32, 1000, 5000, 0x8010_003f, 0, 0x0101_080a, 7000, 9000] {
            sample.extend(word.to_be_bytes());
        }
        let same = Change { ttl: 64, seq: 1, ack: Some(0), stamp: 0, push: true, reset: false, shut: false, signed: false, wrong_sum: false };
        let of = |change, data: &[u8]| {
            let made = forged(&sample, change, data).unwrap();
            // the checksum is right, and the change is all there is
            let pseudo = checksum(u32::from(TCP) + (made.len() - 20) as u32, &made[12..20]);
            assert_eq!(fold(checksum(pseudo, &made[20..])), 0);
            let changed: Vec<usize> = (0..sample.len()).filter(|&i| made[i] != sample[i] && !(36..38).contains(&i)).collect();
            assert_eq!(&made[sample.len()..], data);
            (changed, made)
        };
        assert_eq!(of(same, b"odd").0, [8, 27, 33], "the TTL, the number, PSH");
        assert_eq!(of(Change { stamp: 1200, push: false, ..same }, b"").0, [8, 27, 46, 47]);
        let (changed, over) = of(Change { push: false, reset: true, shut: true, ..same }, b"odd");
        assert_eq!((changed, &over[33..36]), (vec![8, 27, 33, 35], &[0x14, 0, 0][..]), "RST and ACK, no window");
        let (_, old) = of(Change { ack: Some(66_000), ..same }, b"even");
        assert_eq!(old[28..32], 5000u32.wrapping_sub(66_000).to_be_bytes());
        let (_, none) = of(Change { ack: None, ..same }, b"even");
        assert_eq!((&none[28..32], none[33], &none[44..52]), (&[0; 4][..], 8, &[0, 0, 0x1b, 0x58, 0, 0, 0, 0][..]), "no ACK, no echo, but its own time");
        let sum = |made: &[u8]| fold(checksum(checksum(u32::from(TCP) + (made.len() - 20) as u32, &made[12..20]), &made[20..]));
        let signed = forged(&sample, Change { signed: true, ..same }, b"odd").unwrap();
        assert_eq!((signed.len(), signed[32], &signed[40..44], &signed[60..72], sum(&signed)), (75, 0xd0, &[1, 1, 19, 18][..], &sample[40..], 0), "the signature, then the options there were");
        let wrong = forged(&sample, Change { wrong_sum: true, ..same }, b"odd").unwrap();
        assert!(sum(&wrong) != 0 && wrong[..36] == of(same, b"odd").1[..36], "the checksum alone");
        // no timestamps: nothing of them is made up
        let mut plain = sample[..40].to_vec();
        plain[32] = 5 << 4;
        assert_eq!(forged(&plain, Change { stamp: 5, ..same }, b"x").unwrap().len(), 41);
        for size in 0..sample.len() {
            assert!(forged(&sample[..size], same, b"").is_none(), "{size}");
        }
    }

    #[test]
    fn udp_round_trip() {
        for (src, dst) in [("10.0.0.2", "1.1.1.1"), ("fd00::2", "2606:4700::1111")] {
            let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
            let packet = udp(src, 5353, dst, 53, b"hello").unwrap();
            let p = parse(&packet).unwrap();
            assert_eq!(p.flow, Flow { protocol: UDP, src, src_port: 5353, dst, dst_port: 53 });
            assert_eq!(p.payload, b"hello");
            // a packet's checksums add up to all ones
            if src.is_ipv4() {
                assert_eq!(fold(checksum(0, &packet[..20])), 0);
            }
        }
    }

    #[test]
    fn port_unreachable_goes_back() {
        let sent = udp("172.19.0.1".parse().unwrap(), 5000, "8.8.8.8".parse().unwrap(), 443, b"quic hello").unwrap();
        let r = port_unreachable(&sent).unwrap();
        assert_eq!((&r[12..16], &r[16..20], r[9], r[20], r[21]), (&[8, 8, 8, 8][..], &[172, 19, 0, 1][..], 1, 3, 3));
        assert_eq!(&r[28..], &sent[..28], "the header and 8 bytes quoted");
        assert_eq!((fold(checksum(0, &r[..20])), fold(checksum(0, &r[20..]))), (0, 0));
        assert!(port_unreachable(&udp("fd00::1".parse().unwrap(), 1, "fd00::2".parse().unwrap(), 2, b"x").unwrap()).is_none());
    }

    #[test]
    fn a_ping_is_read_and_answered() {
        let (app, site) = (Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(8, 8, 8, 8));
        let sent = icmp(app, site, &[8, 0, 9, 9, 1, 2, 0, 1, b'x']);
        let (src, dst, message) = ping(&sent).unwrap();
        assert_eq!((src, dst, message.len(), &message[4..]), (app, site, 9, &[1, 2, 0, 1, b'x'][..]));
        assert_eq!((fold(checksum(0, &sent[..20])), fold(checksum(0, &sent[20..]))), (0, 0));
        let refused = unreachable(&sent, PROHIBITED).unwrap();
        assert_eq!((&refused[12..20], &refused[20..22]), (&[8, 8, 8, 8, 172, 19, 0, 1][..], &[3, 13][..]));
        let to_all = |to: [u8; 4]| ping(&icmp(app, to.into(), &[8, 0, 9, 9, 1, 2, 0, 1])).is_none();
        assert!(to_all([224, 0, 0, 1]) && to_all([255; 4]));
        // an answer, a piece, one cut short and one of nothing are no question
        assert!(ping(&icmp(site, app, &[0; 8])).is_none() && ping(&icmp(app, site, &[8, 0, 0, 0])).is_none() && ping(&sent[..25]).is_none());
        let mut piece = sent.clone();
        piece[6] = 0x20;
        assert!(ping(&piece).is_none());
    }

    #[test]
    fn known_ipv4_checksum() {
        // 10.0.0.1:1000 -> 10.0.0.2:2000, "abc": checked with Linux's own (tcpdump -vv)
        let p = udp("10.0.0.1".parse().unwrap(), 1000, "10.0.0.2".parse().unwrap(), 2000, b"abc").unwrap();
        let mut pseudo = checksum(0, &[10, 0, 0, 1, 10, 0, 0, 2]);
        pseudo += 17 + 11;
        assert_eq!(fold(checksum(pseudo, &p[20..])), 0, "the UDP checksum verifies");
    }

    #[test]
    fn tcp_end_and_garbage() {
        let mut tcp = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1];
        tcp.extend([0x13, 0x88, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x11, 0, 0, 0, 0, 0, 0]);
        let p = parse(&tcp).unwrap();
        assert!(p.tcp_end);
        assert_eq!((p.flow.src_port, p.flow.dst_port), (5000, 443));
        assert!(parse(&[0x45, 0]).is_none());
        assert!(parse(&[0x00; 40]).is_none());
    }
}
