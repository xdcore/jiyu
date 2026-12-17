//! The little of HTTP/3 that MASQUE's CONNECT-IP needs (RFC 9114, 9204, 9297, 9220), as quic-go's http3
//! sends it for the core: a control stream with SETTINGS (HTTP datagrams, and the draft's 0x276 as WARP's
//! client), one request's HEADERS in QPACK's static table and plain literals (no dynamic table, no
//! Huffman), its response's status, DATA frames, varints.

/// A QUIC variable-length integer.
pub fn varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        16384..=1073741823 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// A varint at the start of `b` and its length.
pub fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let n = 1usize << (b.first()? >> 6);
    let bytes = b.get(..n)?;
    Some((bytes[1..].iter().fold(u64::from(bytes[0] & 0x3f), |v, x| v << 8 | u64::from(*x)), n))
}

pub const DATA: u64 = 0x00;
pub const HEADERS: u64 = 0x01;
pub const SETTINGS: u64 = 0x04;
/// SETTINGS_H3_DATAGRAM, and its draft-00 codepoint
pub const H3_DATAGRAM: u64 = 0x33;
pub const H3_DATAGRAM_00: u64 = 0x276;
pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

pub fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    varint(kind, &mut out);
    varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// The start of our control stream: its type (0), then SETTINGS.
pub fn control_stream() -> Vec<u8> {
    let mut settings = Vec::new();
    for (k, v) in [(H3_DATAGRAM, 1), (H3_DATAGRAM_00, 1)] {
        varint(k, &mut settings);
        varint(v, &mut settings);
    }
    [vec![0], frame(SETTINGS, &settings)].concat()
}

/// SETTINGS' identifiers and values.
pub fn settings(payload: &[u8]) -> Vec<(u64, u64)> {
    let (mut out, mut i) = (Vec::new(), 0);
    while let Some((k, a)) = read_varint(&payload[i..]) {
        let Some((v, b)) = read_varint(&payload[i + a..]) else { break };
        out.push((k, v));
        i += a + b;
    }
    out
}

// The static table's entries a request here uses (RFC 9204 Appendix A)
const STATIC: [(u64, &str, &str); 5] = [(0, ":authority", ""), (1, ":path", "/"), (15, ":method", "CONNECT"), (23, ":scheme", "https"), (95, "user-agent", "")];
// and the :status ones a response may name
const STATUS: [(u64, u16); 14] = [(24, 103), (25, 200), (26, 304), (27, 404), (28, 503), (63, 100), (64, 204), (65, 206), (66, 302), (67, 400), (68, 403), (69, 421), (70, 425), (71, 500)];

/// An integer with an n-bit prefix, the prefix's other bits `flags` (RFC 7541 5.1).
fn prefixed(v: u64, n: u32, flags: u8, out: &mut Vec<u8>) {
    let max = (1u64 << n) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    let mut rest = v - max;
    while rest >= 128 {
        out.push(0x80 | (rest & 0x7f) as u8);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn read_prefixed(b: &[u8], n: u32) -> Option<(u64, usize)> {
    let max = (1u64 << n) - 1;
    let first = u64::from(*b.first()?) & max;
    if first < max {
        return Some((first, 1));
    }
    let (mut v, mut shift) = (max, 0);
    for (i, byte) in b[1..].iter().enumerate() {
        v += u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((v, i + 2));
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
    None
}

/// A request's field section.
pub fn request(fields: &[(&str, &str)]) -> Vec<u8> {
    // required insert count 0, base 0
    let mut out = vec![0, 0];
    for (name, value) in fields {
        if let Some((i, ..)) = STATIC.iter().find(|(_, n, v)| n == name && v == value) {
            prefixed(*i, 6, 0xc0, &mut out);
            continue;
        }
        match STATIC.iter().find(|(_, n, _)| n == name) {
            Some((i, ..)) => prefixed(*i, 4, 0x50, &mut out),
            None => {
                prefixed(name.len() as u64, 3, 0x20, &mut out);
                out.extend_from_slice(name.as_bytes());
            }
        }
        prefixed(value.len() as u64, 7, 0, &mut out);
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// Huffman's digits (RFC 7541 Appendix B): a status's value as a server may code it.
fn huffman_digits(b: &[u8]) -> Option<String> {
    const CODES: [(u32, u32); 10] = [(0b00000, 5), (0b00001, 5), (0b00010, 5), (0b011001, 6), (0b011010, 6), (0b011011, 6), (0b011100, 6), (0b011101, 6), (0b011110, 6), (0b011111, 6)];
    let bits: Vec<u8> = b.iter().flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1)).collect();
    let (mut out, mut i) = (String::new(), 0);
    'next: while i < bits.len() {
        for (digit, (code, len)) in CODES.iter().enumerate() {
            let len = *len as usize;
            if i + len <= bits.len() && bits[i..i + len].iter().fold(0u32, |v, b| v << 1 | u32::from(*b)) == *code {
                out.push(char::from(b'0' + digit as u8));
                i += len;
                continue 'next;
            }
        }
        // the padding: fewer than 8 ones
        return (bits.len() - i < 8 && bits[i..].iter().all(|b| *b == 1)).then_some(out);
    }
    Some(out)
}

/// A response's :status; None: it names none this reads.
pub fn status(section: &[u8]) -> Option<u16> {
    // required insert count, then the base
    let (_, a) = read_prefixed(section, 8)?;
    let (_, b) = read_prefixed(section.get(a..)?, 7)?;
    let mut i = a + b;
    while i < section.len() {
        let first = section[i];
        if first & 0x80 != 0 {
            // indexed; static when T
            let (index, n) = read_prefixed(&section[i..], 6)?;
            if first & 0x40 != 0
                && let Some((_, s)) = STATUS.iter().find(|(x, _)| *x == index)
            {
                return Some(*s);
            }
            i += n;
        } else if first & 0x40 != 0 {
            // a static or dynamic name with a literal value
            let (index, n) = read_prefixed(&section[i..], 4)?;
            let (len, m) = read_prefixed(section.get(i + n..)?, 7)?;
            let value = section.get(i + n + m..i + n + m + len as usize)?;
            if first & 0x10 != 0 && STATUS.iter().any(|(x, _)| *x == index) {
                let text = if section[i + n] & 0x80 != 0 { huffman_digits(value)? } else { String::from_utf8(value.to_vec()).ok()? };
                return text.parse().ok();
            }
            i += n + m + len as usize;
        } else if first & 0x20 != 0 {
            // a literal name and value
            let (len, n) = read_prefixed(&section[i..], 3)?;
            let name_end = i + n + len as usize;
            let (vlen, m) = read_prefixed(section.get(name_end..)?, 7)?;
            i = name_end + m + vlen as usize;
        } else {
            // post-base lines: a dynamic table this never allows
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for v in [0, 63, 64, 16383, 16384, 1073741823, 1073741824] {
            let mut b = Vec::new();
            varint(v, &mut b);
            assert_eq!(read_varint(&b), Some((v, b.len())));
        }
    }

    #[test]
    fn the_connect_request_encodes() {
        let r = request(&[(":method", "CONNECT"), (":protocol", "cf-connect-ip"), (":authority", "cloudflareaccess.com"), (":path", "/"), ("user-agent", "")]);
        let mut want = vec![0, 0, 0xcf, 0x27, 0x02];
        want.extend_from_slice(b":protocol");
        want.push(13);
        want.extend_from_slice(b"cf-connect-ip");
        want.extend_from_slice(&[0x50, 20]);
        want.extend_from_slice(b"cloudflareaccess.com");
        // :path / is 1; user-agent "" is 95: 63 then 32
        want.extend_from_slice(&[0xc1, 0xff, 32]);
        assert_eq!(r, want);
    }

    #[test]
    fn statuses_are_read() {
        assert_eq!(status(&[0, 0, 0xd9]), Some(200), "indexed");
        assert_eq!(status(&[0, 0, 0xff, 0x05]), Some(403), "indexed past the prefix (68)");
        // a literal name first, then :status 429 as a literal on 200's name
        let mut s = vec![0, 0, 0x23];
        s.extend_from_slice(b"via");
        s.push(1);
        s.push(b'x');
        s.extend_from_slice(&[0x5f, 0x0a, 3]);
        s.extend_from_slice(b"429");
        assert_eq!(status(&s), Some(429));
        // Huffman's "429": 011010 00010 011111, then padding ones
        let bits = "011010000100111111111111";
        let bytes: Vec<u8> = bits.as_bytes().chunks(8).filter(|c| c.len() == 8).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap()).collect();
        assert_eq!(huffman_digits(&bytes).as_deref(), Some("429"));
        assert_eq!(status(&[0, 0]), None);
    }

    #[test]
    fn settings_read() {
        let c = control_stream();
        assert_eq!(c[0], 0, "a control stream");
        let (kind, a) = read_varint(&c[1..]).unwrap();
        let (len, b) = read_varint(&c[1 + a..]).unwrap();
        assert_eq!(kind, SETTINGS);
        assert_eq!(settings(&c[1 + a + b..1 + a + b + len as usize]), vec![(H3_DATAGRAM, 1), (H3_DATAGRAM_00, 1)]);
    }
}
