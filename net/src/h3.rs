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

/// The lengths of HPACK's Huffman codes (RFC 7541 Appendix B), whose codes follow from them: the shorter first, those of
/// one length in the bytes' order.
#[rustfmt::skip]
const HUFFMAN: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn huffman(b: &[u8]) -> Option<Vec<u8>> {
    /// the codes of a length: the first, how many, and the bytes they are for
    static CODES: std::sync::OnceLock<Vec<(u32, Vec<u8>)>> = std::sync::OnceLock::new();
    let codes = CODES.get_or_init(|| {
        let mut first = 0u32;
        (0..=30u8).map(|length| {
            let bytes: Vec<u8> = (0..=255u8).filter(|b| length > 0 && HUFFMAN[usize::from(*b)] == length).collect();
            let start = first;
            first = (first + bytes.len() as u32) << 1;
            (start, bytes)
        }).collect()
    });
    let (mut out, mut code, mut length) = (Vec::new(), 0u32, 0usize);
    for bit in b.iter().flat_map(|byte| (0..8).rev().map(move |i| u32::from(byte >> i) & 1)) {
        (code, length) = (code << 1 | bit, length + 1);
        let (first, bytes) = codes.get(length)?;
        if let Some(byte) = code.checked_sub(*first).and_then(|i| bytes.get(i as usize)) {
            out.push(*byte);
            (code, length) = (0, 0);
        }
    }
    // the padding: fewer than 8 ones
    (length < 8 && code == (1 << length) - 1).then_some(out)
}

/// A string, coded or not, whose length is in the low `n` bits of its first byte, the code's flag above them; and where
/// it ends.
fn read_text(b: &[u8], n: u32) -> Option<(String, usize)> {
    let (length, start) = read_prefixed(b, n)?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    let bytes = b.get(start..end)?;
    let bytes = if b[0] >> n & 1 == 1 { huffman(bytes)? } else { bytes.to_vec() };
    Some((String::from_utf8(bytes).ok()?, end))
}

/// A response's fields: names of the static table that are neither the status nor a cookie's are empty; None for what this does not read.
pub fn fields(section: &[u8]) -> Option<Vec<(String, String)>> {
    let named = |index: u64| match STATUS.iter().find(|(x, _)| *x == index) {
        Some((_, s)) => (":status".to_string(), s.to_string()),
        None if index == 14 => ("set-cookie".into(), String::new()),
        None => Default::default(),
    };
    // required insert count, then the base
    let (_, a) = read_prefixed(section, 8)?;
    let (_, b) = read_prefixed(section.get(a..)?, 7)?;
    let (mut out, mut rest) = (Vec::new(), section.get(a + b..)?);
    while let Some(first) = rest.first() {
        let used = if first & 0x80 != 0 {
            // indexed; static when T
            let (index, n) = read_prefixed(rest, 6)?;
            out.push(if first & 0x40 != 0 { named(index) } else { Default::default() });
            n
        } else if first & 0x40 != 0 {
            // a static or dynamic name with a literal value
            let (index, n) = read_prefixed(rest, 4)?;
            let (value, m) = read_text(rest.get(n..)?, 7)?;
            out.push((if first & 0x10 != 0 { named(index).0 } else { String::new() }, value));
            n + m
        } else if first & 0x20 != 0 {
            let (name, n) = read_text(rest, 3)?;
            let (value, m) = read_text(rest.get(n..)?, 7)?;
            out.push((name, value));
            n + m
        } else {
            // post-base lines: a dynamic table this never allows
            return None;
        };
        rest = &rest[used..];
    }
    Some(out)
}

/// A response's :status; None: it names none this reads.
pub fn status(section: &[u8]) -> Option<u16> {
    fields(section)?.into_iter().find(|(name, _)| name == ":status")?.1.parse().ok()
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
        assert_eq!(huffman(&bytes).unwrap(), b"429");
        // RFC 7541 C.4.1 and C.6.1
        let hex = |t: &str| (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap()).collect::<Vec<_>>();
        assert_eq!(huffman(&hex("f1e3c2e5f23a6ba0ab90f4ff")).unwrap(), b"www.example.com");
        assert_eq!(huffman(&hex("9d29ad171863c78f0b97c8e9ae82ae43d3")).unwrap(), b"https://www.example.com");
        assert_eq!(huffman(&[0xff]), None, "a padding too long");
        // a name in the code, a value not
        assert_eq!(fields(&[&[0, 0, 0xd9, 0x2f, 5][..], &hex("f1e3c2e5f23a6ba0ab90f4ff"), &[2], b"ok"].concat()).unwrap(), [(":status".into(), "200".into()), ("www.example.com".into(), "ok".to_string())]);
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
