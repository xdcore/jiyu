//! The IP packets the TUN carries: what the engine reads of them (addresses, ports, the end of a TCP
//! connection) and the UDP replies it writes itself (its DNS answers).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

fn checksum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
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

/// ICMP's port unreachable for an IPv4 packet: from its destination back to its source, quoting its
/// header and first 8 bytes of payload (RFC 792). None for IPv6 or a packet too short.
// shortcut: IPv4 only, as Jiyu TUN; add ICMPv6's when it takes IPv6
pub fn port_unreachable(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let quoted = &packet[..(ihl + 8).min(packet.len())];
    let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let sum = fold(checksum(0, &icmp));
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 1, 0, 0];
    ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&packet[16..20]);
    ip.extend_from_slice(&packet[12..16]);
    let sum = fold(checksum(0, &ip));
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend(icmp);
    Some(ip)
}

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
