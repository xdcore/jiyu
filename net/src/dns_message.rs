//! DNS as the engine sees it: the question of a query, the addresses of an answer (for the routes a
//! rule sets), and the answers it makes itself (refused for a blocked name, empty for IPv6 when the
//! settings are IPv4 only).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const REFUSED: u8 = 5;

pub struct Question {
    pub name: String,
    pub qtype: u16,
}

/// The first question of a query: its name in lower case, without the root's dot.
pub fn question(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let (name, at) = read_name(msg, 12)?;
    let qtype = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
    Some(Question { name: name.trim_end_matches('.').to_ascii_lowercase(), qtype })
}

/// A name at at, following compression pointers; and where the bytes after it start.
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(at)? as usize;
        match len {
            0 => {
                return Some((labels.join("."), end.unwrap_or(at + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let pointer = (l & 0x3f) << 8 | *msg.get(at + 1)? as usize;
                end.get_or_insert(at + 2);
                at = pointer;
            }
            l if l < 64 => {
                let label = msg.get(at + 1..at + 1 + l)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + l;
            }
            _ => return None,
        }
    }
    None
}

/// The A and AAAA addresses of an answer, each with its TTL in seconds.
pub fn addresses(msg: &[u8]) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    if msg.len() < 12 {
        return out;
    }
    let questions = u16::from_be_bytes([msg[4], msg[5]]);
    let answers = u16::from_be_bytes([msg[6], msg[7]]);
    let mut at = 12;
    for _ in 0..questions {
        let Some((_, next)) = read_name(msg, at) else { return out };
        at = next + 4;
    }
    for _ in 0..answers {
        let Some((_, next)) = read_name(msg, at) else { return out };
        let Some(fixed) = msg.get(next..next + 10) else { return out };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let len = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let Some(data) = msg.get(next + 10..next + 10 + len) else { return out };
        match (rtype, len) {
            (TYPE_A, 4) => out.push((IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])), ttl)),
            (TYPE_AAAA, 16) => out.push((IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())), ttl)),
            _ => {}
        }
        at = next + 10 + len;
    }
    out
}

/// The query's header and question, made an answer with rcode and no records.
fn reply(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let (_, at) = read_name(query, 12)?;
    let question_end = at + 4;
    let mut out = query.get(..question_end)?.to_vec();
    out[2] = 0x80 | (query[2] & 0x79); // QR, the query's opcode and RD
    out[3] = 0x80 | rcode; // RA
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// Refused: a blocked name, as the core answers it (REFUSED).
pub fn refused(query: &[u8]) -> Option<Vec<u8>> {
    reply(query, REFUSED)
}

pub fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    reply(query, 2)
}

/// No address, no error: IPv6 asked while the settings are IPv4 only.
pub fn empty(query: &[u8]) -> Option<Vec<u8>> {
    reply(query, 0)
}

/// One A record, the name's fake address (MHR goes by name), for a minute.
pub fn fake_a(query: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    fake_address(query, ip.into(), 60)
}

pub(crate) fn fake_address(query: &[u8], ip: IpAddr, ttl: u32) -> Option<Vec<u8>> {
    with_addresses(query, &[ip], ttl)
}

/// The query's answer with these addresses, which are of the family it asks for.
pub(crate) fn with_addresses(query: &[u8], ips: &[IpAddr], ttl: u32) -> Option<Vec<u8>> {
    let mut out = reply(query, 0)?;
    out[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
    for ip in ips {
        let (qtype, data) = match ip {
            IpAddr::V4(ip) => (TYPE_A, ip.octets().to_vec()),
            IpAddr::V6(ip) => (TYPE_AAAA, ip.octets().to_vec()),
        };
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend(label.as_bytes());
        }
        q.push(0);
        q.extend(qtype.to_be_bytes());
        q.extend(1u16.to_be_bytes());
        q
    }

    #[test]
    fn reads_the_question() {
        let q = question(&query("WWW.Example.COM", TYPE_AAAA)).unwrap();
        assert_eq!(q.name, "www.example.com");
        assert_eq!(q.qtype, TYPE_AAAA);
    }

    #[test]
    fn reads_compressed_answers() {
        let mut msg = query("example.com", TYPE_A);
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[7] = 2; // two answers
        // CNAME www -> pointer, then A with a pointer to the question's name
        msg.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        msg.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]);
        assert_eq!(addresses(&msg), vec![("93.184.216.34".parse().unwrap(), 300)]);
    }

    #[test]
    fn makes_refused_and_empty() {
        let q = query("ads.example", TYPE_A);
        let r = refused(&q).unwrap();
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0f, 5);
        assert_eq!(question(&q).unwrap().name, "ads.example");
        let e = empty(&q).unwrap();
        assert_eq!(e[3] & 0x0f, 0);
        assert!(addresses(&e).is_empty());
        let fake = fake_a(&q, Ipv4Addr::new(198, 18, 0, 7)).unwrap();
        assert_eq!(addresses(&fake), vec![("198.18.0.7".parse().unwrap(), 60)]);
    }
}
