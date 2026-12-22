//! ECH configs for a TLS hello, as sing-box's ECH options: one given (base64, or PEM's ECH CONFIGS), or
//! the one in a name's HTTPS record (its SvcParam ech), asked of a DNS server (crate::dns).

use std::net::IpAddr;

/// An ECHConfigList from text: base64, PEM armor and whitespace allowed. None: not one.
pub fn parse(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let body: String = text.lines().filter(|l| !l.trim_start().starts_with("-----")).flat_map(|l| l.split_whitespace()).collect();
    let list = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    // the list's own length first
    (list.len() > 2 && usize::from(u16::from_be_bytes([list[0], list[1]])) == list.len() - 2).then_some(list)
}

/// A DNS query for `name`'s records of `kind` (1 A, 65 HTTPS), recursion desired.
pub fn query(name: &str, kind: u8, id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, kind, 0, 1]);
    q
}

/// Past a name at `i` (labels or a compression pointer).
fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *msg.get(i)?;
        match len {
            0 => return Some(i + 1),
            l if l & 0xc0 == 0xc0 => return Some(i + 2),
            l => i += 1 + usize::from(l),
        }
    }
}

fn u16_at(msg: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]))
}

/// The ECH config list in an answer's first HTTPS record that has one.
pub fn from_answer(msg: &[u8]) -> Option<Vec<u8>> {
    let (questions, answers) = (u16_at(msg, 4)?, u16_at(msg, 6)?);
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(msg, i)? + 4;
    }
    for _ in 0..answers {
        i = skip_name(msg, i)?;
        let (kind, len) = (u16_at(msg, i)?, usize::from(u16_at(msg, i + 8)?));
        let data = msg.get(i + 10..i + 10 + len)?;
        i += 10 + len;
        if kind != 65 {
            continue;
        }
        // priority, the target (never compressed), then the parameters: key, length, value
        let mut p = skip_name(data, 2)?;
        while p + 4 <= data.len() {
            let (key, len) = (u16_at(data, p)?, usize::from(u16_at(data, p + 2)?));
            let value = data.get(p + 4..p + 4 + len)?;
            if key == 5 {
                return Some(value.to_vec());
            }
            p += 4 + len;
        }
    }
    None
}

/// The A records of an answer.
pub(crate) fn a_records(msg: &[u8]) -> Option<Vec<IpAddr>> {
    address_records(msg, 1)
}

pub(crate) fn address_records(msg: &[u8], query_type: u16) -> Option<Vec<IpAddr>> {
    let (mut at, mut found) = (12, Vec::new());
    for _ in 0..u16_at(msg, 4)? {
        at = skip_name(msg, at)? + 4;
    }
    for _ in 0..u16_at(msg, 6)? {
        at = skip_name(msg, at)?;
        let (kind, len) = (u16_at(msg, at)?, usize::from(u16_at(msg, at + 8)?));
        let data = msg.get(at + 10..at + 10 + len)?;
        if kind == query_type {
            match (kind, data) {
                (1, &[a, b, c, d]) => found.push(IpAddr::from([a, b, c, d])),
                (28, data) if let Ok(ip) = <[u8; 16]>::try_from(data) => found.push(IpAddr::from(ip)),
                _ => (),
            }
        }
        at += 10 + len;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_parse_as_given() {
        let list = [&[0u8, 4][..], &[0xfe, 0x0d, 0, 0]].concat();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&list);
        assert_eq!(parse(&b64), Some(list.clone()));
        assert_eq!(parse(&format!("-----BEGIN ECH CONFIGS-----\n{}\n{}\n-----END ECH CONFIGS-----\n", &b64[..4], &b64[4..])), Some(list));
        assert_eq!(parse("AAAA"), None, "a length that is not the list's");
        assert_eq!(parse("not base64!"), None);
    }

    #[test]
    fn a_records_past_a_cname() {
        let mut m = query("a.test", 1, 7);
        m[2] = 0x81;
        m[7] = 2;
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'b', 0xc0, 14]);
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        assert_eq!(a_records(&m), Some(vec!["192.0.2.7".parse().unwrap()]));
        assert_eq!(a_records(&m[..m.len() - 1]), None, "cut short");
    }

    /// An answer as a resolver sends it: the question, a CNAME-free HTTPS record with alpn and ech.
    #[test]
    fn the_ech_parameter_is_read_from_an_answer() {
        let q = query("crypto.cloudflare.com", 65, 0x1234);
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        let ech = vec![0, 3, 1, 2, 3];
        let mut data = vec![0, 1, 0];
        data.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
        data.extend_from_slice(&[0, 5, 0, ech.len() as u8]);
        data.extend_from_slice(&ech);
        a.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0, 0, data.len() as u8]);
        a.extend_from_slice(&data);
        assert_eq!(from_answer(&a), Some(ech));
        assert_eq!(from_answer(&q), None, "no answer");
        assert_eq!(from_answer(&a[..a.len() - 2]), None, "cut short");
    }
}
