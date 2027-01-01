//! What a DNS question and its answer carry: DNSTT's encoding, NoizDNS's (the same, with labels of any length) and
//! VayDNS's, with an answer in any kind of record.

use crate::noise::random_bytes;

/// A records whose first byte says each one's place, as resolvers change their order; only where a config asks for it
pub const NUMBERED: u16 = 0x8001;
pub const RECORDS: [(&str, u16); 10] = [("txt", 16), ("cname", 5), ("a", 1), ("a-numbered", NUMBERED), ("aaaa", 28), ("mx", 15), ("ns", 2), ("srv", 33), ("null", 10), ("caa", 257)];
const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// The filter drops a question with this in a label, and by chance one in thousands has it.
const WORD: &[u8] = b"v2ra";

/// How packets are put in a question.
#[derive(Clone, Debug, PartialEq)]
pub struct Wire {
    /// the tunnel's domain, its labels
    pub domain: Vec<Vec<u8>>,
    /// VayDNS's own: no byte of padding's length
    pub short: bool,
    /// 0: Slipstream, whose packet is all there is
    pub client_id: usize,
    /// bytes before the data, of which `question` may leave out one, and with none (so that no cache answers)
    pub padding: (usize, usize),
    /// the most bytes of the whole name, and labels of data in it (0: any)
    pub name: usize,
    pub labels: usize,
    pub label: std::ops::RangeInclusive<usize>,
    pub record: u16,
    /// the answer's most bytes, as we say it
    pub answer: u16,
}

impl Wire {
    /// The most bytes of a packet in a question.
    pub fn most(&self) -> usize {
        let left = self.name.saturating_sub(self.domain.iter().map(|l| l.len() + 1).sum());
        let least = *self.label.start();
        let mut letters = left * least / (least + 1);
        if self.labels > 0 {
            letters = letters.min(self.labels * least);
        }
        if self.client_id == 0 {
            return letters * 5 / 8;
        }
        // the client's id, the packet's length, and what says the padding's
        (letters * 5 / 8).saturating_sub(self.client_id + 1 + self.padding.0 + usize::from(!self.short)).min(if self.short { 255 } else { 223 })
    }

    /// The question that carries `packet` of `client`; empty: nothing, only asking for more. `turn`: with one byte less
    /// before the packet, so that all its letters are others.
    pub fn question(&self, id: u16, client: &[u8], packet: &[u8], turn: bool) -> Vec<u8> {
        let letters = |turn: bool| {
            let padding = if packet.is_empty() { self.padding.1 } else { self.padding.0.saturating_sub(turn.into()) };
            let mut data = client.to_vec();
            if !self.short {
                data.push(224 + padding as u8);
            }
            // VayDNS's server skips a zero, as a packet of no bytes
            data.extend(if self.short && !packet.is_empty() { vec![0; padding] } else { random_bytes(padding) });
            if !packet.is_empty() {
                if self.client_id > 0 {
                    data.push(packet.len() as u8);
                }
                data.extend_from_slice(packet);
            }
            base32(&data)
        };
        let letters = [turn, !turn].into_iter().map(letters).find(|l| word(l).is_none()).unwrap_or_else(|| letters(turn));
        let mut out = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]].concat();
        let mut rest = &letters[..];
        while !rest.is_empty() {
            let (least, most) = (*self.label.start(), *self.label.end());
            let mut n = least + usize::from(random_bytes(1)[0]) % (most - least + 1);
            // no stump at the end: `most` counted whole labels
            if n > rest.len() || (rest.len() - n < least && least < most && rest.len() <= 63) {
                n = rest.len();
            }
            out.push(n as u8);
            out.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        for label in &self.domain {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&[&(self.record & 0x7fff).to_be_bytes()[..], &[0, 1], &[0, 0, 41], &self.answer.to_be_bytes(), &[0; 6]].concat());
        out
    }

    /// The packets an answer carries; None: no answer of the tunnel's server.
    pub fn answer(&self, message: &[u8]) -> Option<Vec<Vec<u8>>> {
        let short = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
        // an answer, no error in it, nor cut
        if message.get(2)? & 0x82 != 0x80 || message.get(3)? & 0x0f != 0 {
            return None;
        }
        let (questions, answers) = (short(4)?, short(6)?);
        let mut at = 12;
        for _ in 0..questions {
            at = name(message, at)?.1 + 4;
        }
        let mut data = Vec::new();
        let mut found = false;
        let mut numbered = Vec::new();
        for _ in 0..answers {
            at = name(message, at)?.1;
            let (kind, size) = (short(at)?, usize::from(short(at + 8)?));
            let (start, end) = (at + 10, at + 10 + size);
            let record = message.get(start..end)?;
            at = end;
            if kind != self.record & 0x7fff {
                continue;
            }
            found = true;
            match kind {
                16 => {
                    let mut rest = record;
                    while let Some((n, more)) = rest.split_first() {
                        let (text, more) = more.split_at_checked((*n).into())?;
                        data.extend_from_slice(text);
                        rest = more;
                    }
                }
                1 if self.record == NUMBERED => numbered.push(record),
                257 => data.extend_from_slice(record.get(2 + usize::from(*record.get(1)?)..)?),
                5 | 2 => data.extend(self.named(message, start)?),
                15 => data.extend(self.named(message, start + 2)?),
                33 => data.extend(self.named(message, start + 6)?),
                _ => data.extend_from_slice(record),
            }
        }
        if self.client_id == 0 {
            // its server has a record only for a packet
            return Some(if data.is_empty() { vec![] } else { vec![data] });
        }
        if !found {
            return None;
        }
        if self.record == NUMBERED {
            data = in_order(message, &numbered)?;
        }
        // addresses are filled to their size: the data's length goes before it
        if matches!(self.record, 1 | 28) {
            let n = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
            data = data.get(2..2 + n)?.to_vec();
        }
        let (mut packets, mut rest) = (Vec::new(), &data[..]);
        while let Some((size, more)) = rest.split_at_checked(2) {
            let Some((packet, more)) = more.split_at_checked(u16::from_be_bytes([size[0], size[1]]).into()) else { break };
            packets.push(packet.to_vec());
            rest = more;
        }
        Some(packets)
    }

    /// The data in a name of the tunnel's, before its domain.
    fn named(&self, message: &[u8], at: usize) -> Option<Vec<u8>> {
        let labels = name(message, at)?.0;
        let data = labels.len().checked_sub(self.domain.len())?;
        labels[data..].iter().zip(&self.domain).all(|(a, b)| a.eq_ignore_ascii_case(b)).then_some(())?;
        from_base32(&labels[..data].concat())
    }
}

/// The payload of numbered A records: its length, then the bytes, three in each. The first bytes are those of public
/// addresses, from one that the question's name says.
pub(crate) fn in_order(message: &[u8], records: &[&[u8]]) -> Option<Vec<u8>> {
    let first: Vec<u8> = (1..224).filter(|b| !matches!(b, 10 | 100 | 127 | 169 | 172 | 192 | 198 | 203)).collect();
    let turn: usize = message.get(12..name(message, 12)?.1)?.iter().map(|b| usize::from(b.to_ascii_lowercase())).sum();
    let mut parts = vec![None; records.len()];
    for r in records {
        let [b, data @ ..] = <[u8; 4]>::try_from(*r).ok()?;
        let at = first.iter().position(|f| *f == b)?;
        *parts.get_mut((at + first.len() - turn % first.len()) % first.len())? = Some(data);
    }
    let all: Vec<u8> = parts.into_iter().collect::<Option<Vec<_>>>()?.concat();
    Some(all.get(1..1 + usize::from(*all.first()?))?.to_vec())
}

/// The payload of addresses that each begin with their place: its length in two bytes, then the bytes.
pub(crate) fn placed(mut parts: Vec<&[u8]>) -> Option<Vec<u8>> {
    parts.sort_by_key(|p| p[0]);
    if parts.iter().enumerate().any(|(i, p)| usize::from(p[0]) != i) {
        return None;
    }
    let all: Vec<u8> = parts.iter().flat_map(|p| &p[1..]).copied().collect();
    Some(all.get(2..2 + usize::from(u16::from_be_bytes([*all.first()?, *all.get(1)?])))?.to_vec())
}

/// Where the filter's word is in a question's letters.
pub(crate) fn word(letters: &[u8]) -> Option<usize> {
    letters.windows(WORD.len()).position(|w| w == WORD)
}

/// A name in a message, its pointers followed, and where what is after it starts.
pub(crate) fn name(message: &[u8], mut at: usize) -> Option<(Vec<&[u8]>, usize)> {
    let (mut labels, mut end) = (Vec::new(), None);
    // no more labels than a name has room for: pointers may go round
    for _ in 0..128 {
        let n = usize::from(*message.get(at)?);
        match n {
            0 => return Some((labels, end.unwrap_or(at + 1))),
            1..64 => {
                labels.push(message.get(at + 1..at + 1 + n)?);
                at += 1 + n;
            }
            192.. => {
                end.get_or_insert(at + 2);
                at = (n & 63) << 8 | usize::from(*message.get(at + 1)?);
            }
            _ => return None,
        }
    }
    None
}

fn base32(data: &[u8]) -> Vec<u8> {
    let bits = data.len() * 8;
    (0..bits.div_ceil(5))
        .map(|i| {
            let (byte, bit) = (i * 5 / 8, i * 5 % 8);
            let two = u16::from_be_bytes([data[byte], data.get(byte + 1).copied().unwrap_or(0)]);
            LETTERS[usize::from(two >> (11 - bit) & 31)]
        })
        .collect()
}

fn from_base32(text: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut held, mut bits) = (Vec::with_capacity(text.len() * 5 / 8), 0u32, 0);
    for letter in text {
        let value = LETTERS.iter().position(|l| *l == letter.to_ascii_lowercase())?;
        (held, bits) = (held << 5 | value as u32, bits + 5);
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of the format's own guide, made by the server's side.
    #[test]
    fn addresses_come_in_any_order() {
        let question = [&[0; 12][..], b"\x04aBc7\x01v\x07example\x03com\0\0\x01\0\x01"].concat();
        let mut all: Vec<&[u8]> = vec![&[46, 16, 104, 101], &[47, 108, 108, 111], &[48, 32, 110, 117], &[49, 109, 98, 101], &[50, 114, 101, 100], &[51, 32, 65, 0]];
        for _ in 0..all.len() {
            all.rotate_left(1);
            all.swap(1, 3);
            assert_eq!(in_order(&question, &all).unwrap(), b"hello numbered A");
        }
        // one that is missing, and a filter's own address
        assert_eq!(in_order(&question, &all[1..]), None);
        all[0] = &[10, 10, 34, 34];
        assert_eq!(in_order(&question, &all), None);
        assert_eq!(in_order(&question, &[]), None);
    }
}
