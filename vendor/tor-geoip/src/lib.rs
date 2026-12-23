//! Which country an IPv4 address is in (README.md).

use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

/// Two letters of ISO 3166.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CountryCode([u8; 2]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoCountry(String);
impl fmt::Display for NoCountry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is no country's code", self.0)
    }
}
impl std::error::Error for NoCountry {}

impl FromStr for CountryCode {
    type Err = NoCountry;
    fn from_str(text: &str) -> Result<Self, NoCountry> {
        match text.to_ascii_uppercase().as_bytes() {
            &[a @ b'A'..=b'Z', b @ b'A'..=b'Z'] => Ok(CountryCode([a, b])),
            _ => Err(NoCountry(text.into())),
        }
    }
}
impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.0[0] as char, self.0[1] as char)
    }
}

pub trait HasCountryCode {
    fn country_code(&self) -> Option<CountryCode>;
}

/// How many ranges there are between two that are found at once
const STEP: usize = 512;
const NONE: u8 = 255;

/// The table, unpacked.
#[derive(Clone, Debug)]
pub struct GeoipDb {
    names: Vec<CountryCode>,
    /// each range's country, then how far each begins from the one before
    bytes: Vec<u8>,
    ranges: usize,
    /// of every `STEP`th range: its first /24, and where the next one's distance is
    marks: Vec<(u32, usize)>,
}

impl GeoipDb {
    pub fn new_embedded() -> Arc<GeoipDb> {
        let all = include_bytes!("countries");
        let (names, rest) = all[1..].split_at(2 * usize::from(all[0]));
        let ranges = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let mut bytes = Vec::with_capacity(ranges * 5 / 2);
        flate2::read::ZlibDecoder::new(&rest[4..]).read_to_end(&mut bytes).expect("the table is whole");
        let mut db = GeoipDb { names: names.chunks(2).map(|c| CountryCode([c[0], c[1]])).collect(), bytes, ranges, marks: Vec::with_capacity(ranges / STEP + 1) };
        let (mut at, mut first) = (ranges, 0);
        for i in 0..ranges {
            first += db.distance(&mut at);
            if i % STEP == 0 {
                db.marks.push((first, at));
            }
        }
        Arc::new(db)
    }

    fn distance(&self, at: &mut usize) -> u32 {
        let (mut value, mut shift) = (0, 0);
        loop {
            let byte = self.bytes[*at];
            *at += 1;
            value |= u32::from(byte & 127) << shift;
            if byte < 128 {
                return value;
            }
            shift += 7;
        }
    }

    pub fn lookup_country_code(&self, ip: IpAddr) -> Option<&CountryCode> {
        let IpAddr::V4(ip) = ip else { return None };
        let wanted = ip.to_bits() >> 8;
        let mark = self.marks.partition_point(|m| m.0 <= wanted).checked_sub(1)?;
        let ((mut first, mut at), mut i) = (self.marks[mark], mark * STEP);
        while i + 1 < self.ranges {
            first += self.distance(&mut at);
            if first > wanted {
                break;
            }
            i += 1;
        }
        self.names.get(usize::from(Some(self.bytes[i]).filter(|&c| c != NONE)?))
    }

    /// Of a relay's addresses, the first that says one.
    pub fn lookup_country_code_multi<I: IntoIterator<Item = IpAddr>>(&self, ips: I) -> Option<&CountryCode> {
        ips.into_iter().find_map(|ip| self.lookup_country_code(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_where() {
        let db = GeoipDb::new_embedded();
        let at = |ip: &str| db.lookup_country_code(ip.parse().unwrap()).map(|c| c.to_string());
        // Tor's own table says so of these
        for (ip, country) in [("1.0.0.1", Some("AU")), ("1.1.0.0", Some("CN")), ("1.0.70.0", Some("JP")), ("0.0.0.1", None), ("10.0.0.1", None), ("255.255.255.255", None), ("::1", None)] {
            assert_eq!(at(ip).as_deref(), country, "{ip}");
        }
        assert_eq!("de".parse::<CountryCode>().unwrap().to_string(), "DE");
        assert!(["", "d", "deu", "é1"].iter().all(|bad| bad.parse::<CountryCode>().is_err()));
    }
}
