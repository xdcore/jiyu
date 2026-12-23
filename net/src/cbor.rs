//! CBOR (RFC 8949), as much of it as Psiphon's brokers speak.

use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
    Float(f64),
}

impl From<&Value> for Cbor {
    fn from(v: &Value) -> Cbor {
        match v {
            Value::Null => Cbor::Null,
            Value::Bool(b) => Cbor::Bool(*b),
            Value::Number(n) => n.as_i64().map_or_else(|| Cbor::Float(n.as_f64().unwrap_or(0.0)), Cbor::Int),
            Value::String(s) => Cbor::Text(s.clone()),
            Value::Array(all) => Cbor::List(all.iter().map(Cbor::from).collect()),
            Value::Object(map) => Cbor::Map(map.iter().map(|(k, v)| (Cbor::Text(k.clone()), v.into())).collect()),
        }
    }
}

impl Cbor {
    /// A map of numbered fields, as Go's structs with keyasint are; those that are None left out.
    pub fn fields(all: impl IntoIterator<Item = (i64, Option<Cbor>)>) -> Cbor {
        Cbor::Map(all.into_iter().filter_map(|(k, v)| Some((Cbor::Int(k), v?))).collect())
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let mut head = |kind: u8, n: u64| match n {
            0..24 => out.push(kind << 5 | n as u8),
            24..0x100 => out.extend([kind << 5 | 24, n as u8]),
            0x100..0x1_0000 => out.extend([&[kind << 5 | 25][..], &(n as u16).to_be_bytes()].concat()),
            0x1_0000..0x1_0000_0000 => out.extend([&[kind << 5 | 26][..], &(n as u32).to_be_bytes()].concat()),
            _ => out.extend([&[kind << 5 | 27][..], &n.to_be_bytes()].concat()),
        };
        match self {
            Cbor::Int(n) if *n < 0 => head(1, !*n as u64),
            Cbor::Int(n) => head(0, *n as u64),
            Cbor::Bytes(b) => {
                head(2, b.len() as u64);
                out.extend(b);
            }
            Cbor::Text(s) => {
                head(3, s.len() as u64);
                out.extend(s.as_bytes());
            }
            Cbor::List(all) => {
                head(4, all.len() as u64);
                all.iter().for_each(|v| v.write(out));
            }
            Cbor::Map(all) => {
                head(5, all.len() as u64);
                all.iter().for_each(|(k, v)| {
                    k.write(out);
                    v.write(out);
                });
            }
            Cbor::Bool(b) => out.push(0xf4 + u8::from(*b)),
            Cbor::Null => out.push(0xf6),
            Cbor::Float(f) => out.extend([&[0xfb][..], &f.to_be_bytes()].concat()),
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = vec![];
        self.write(&mut out);
        out
    }

    /// The one value `data` is; None: it is cut, has more after it, or is of a kind not here.
    pub fn read(data: &[u8]) -> Option<Cbor> {
        let mut rest = data;
        let value = Self::next(&mut rest, 0)?;
        rest.is_empty().then_some(value)
    }

    fn next(rest: &mut &[u8], depth: u8) -> Option<Cbor> {
        let (&first, after) = rest.split_first()?;
        *rest = after;
        let size = match first & 31 { 24 => 1, 25 => 2, 26 => 4, 27 => 8, 28.. => return None, _ => 0 };
        let (number, after) = rest.split_at_checked(size)?;
        *rest = after;
        let n = if size == 0 { u64::from(first & 31) } else { number.iter().fold(0, |n, b| n << 8 | u64::from(*b)) };
        let mut take = |n: u64| -> Option<Vec<u8>> {
            let (taken, after) = rest.split_at_checked(usize::try_from(n).ok()?)?;
            *rest = after;
            Some(taken.to_vec())
        };
        Some(match first >> 5 {
            0 => Cbor::Int(i64::try_from(n).ok()?),
            1 => Cbor::Int(!i64::try_from(n).ok()?),
            2 => Cbor::Bytes(take(n)?),
            3 => Cbor::Text(String::from_utf8(take(n)?).ok()?),
            // an item is a byte at least, so no count is believed that has not as many
            4 | 5 if depth > 16 || n > rest.len() as u64 => return None,
            4 => Cbor::List((0..n).map(|_| Self::next(rest, depth + 1)).collect::<Option<_>>()?),
            5 => Cbor::Map((0..n).map(|_| Some((Self::next(rest, depth + 1)?, Self::next(rest, depth + 1)?))).collect::<Option<_>>()?),
            7 => match (first & 31, size) {
                (20 | 21, _) => Cbor::Bool(first & 1 == 1),
                (22 | 23, _) => Cbor::Null,
                (_, 4) => Cbor::Float(f32::from_bits(n as u32).into()),
                (_, 8) => Cbor::Float(f64::from_bits(n)),
                _ => return None,
            },
            _ => return None,
        })
    }

    pub fn get(&self, field: i64) -> Option<&Cbor> {
        let Cbor::Map(all) = self else { return None };
        all.iter().find(|(k, _)| *k == Cbor::Int(field)).map(|(_, v)| v)
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self { Some(b) } else { None }
    }

    pub fn text(&self) -> Option<&str> {
        if let Cbor::Text(t) = self { Some(t) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8949's examples (appendix A), both ways.
    #[test]
    fn the_rfcs_examples() {
        let hex = |t: &str| -> Vec<u8> { (0..t.len() / 2).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()).collect() };
        let text = |t: &str| Cbor::Text(t.into());
        for (value, says) in [
            (Cbor::Int(0), "00"), (Cbor::Int(23), "17"), (Cbor::Int(24), "1818"), (Cbor::Int(1000), "1903e8"), (Cbor::Int(1_000_000), "1a000f4240"), (Cbor::Int(1_000_000_000_000), "1b000000e8d4a51000"),
            (Cbor::Int(-1), "20"), (Cbor::Int(-100), "3863"), (Cbor::Int(-1000), "3903e7"), (Cbor::Float(1.1), "fb3ff199999999999a"), (Cbor::Bool(false), "f4"), (Cbor::Bool(true), "f5"), (Cbor::Null, "f6"),
            (Cbor::Bytes(vec![1, 2, 3, 4]), "4401020304"), (text("IETF"), "6449455446"), (text("水"), "63e6b0b4"),
            (Cbor::List(vec![Cbor::Int(1), Cbor::List(vec![Cbor::Int(2), Cbor::Int(3)])]), "8201820203"),
            (Cbor::Map(vec![(text("a"), Cbor::Int(1)), (text("b"), Cbor::List(vec![Cbor::Int(2), Cbor::Int(3)]))]), "a26161016162820203"),
        ] {
            assert_eq!(value.to_vec(), hex(says), "{value:?}");
            assert_eq!(Cbor::read(&hex(says)), Some(value));
        }
        assert_eq!(Cbor::read(&hex("fa47c35000")), Some(Cbor::Float(100000.0)));
        // cut, with more than one, or with a count that is no truth
        for bad in ["", "18", "4401", "0000", "9b00ffffffffffffff", "5b00ffffffffffffff", "bf", "a101"] {
            assert_eq!(Cbor::read(&hex(bad)), None, "{bad}");
        }
        assert_eq!(Cbor::read(&[0x81; 99]), None, "no end of lists");
    }
}
