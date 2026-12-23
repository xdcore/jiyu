//! Conjure (refraction networking): a registrar is told of a connection to come, over HTTPS, and names an address of a provider's
//! where nothing is. What is sent there passes a station of the network's in that provider, which knows it by the tag it begins
//! with and carries it where the registration said: no filter can list such addresses. Psiphon's servers and one of Tor's bridges
//! are reached so. The transport is "min", the tag and then the bytes as they are, which here are sealed already.

use crate::framing::Begins;
use crate::front::{Net, Site};
use crate::noise::random_bytes;
use crate::v2ray::Stream;
use ring::hmac;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const REGISTER: Duration = Duration::from_secs(20);
/// Nothing answers there until the station has heard of the registration
const CONNECT: Duration = Duration::from_secs(12);

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Conjure: {e}"))
}

/// Refraction networking's own registrar, which any client may use.
pub(crate) fn registrar() -> Site {
    #[cfg(test)]
    if let Ok(lab) = std::env::var("REGISTRAR") {
        return Site { host: "lab".into(), path: String::new(), fronts: vec![lab] };
    }
    Site::parse("https://registration.refraction.network", "").expect("a site")
}

/// Protobuf: a number, and bytes, of a field.
fn number(field: u32, n: u64) -> Vec<u8> {
    [varint(u64::from(field) << 3), varint(n)].concat()
}
fn bytes(field: u32, value: &[u8]) -> Vec<u8> {
    [&varint(u64::from(field) << 3 | 2)[..], &varint(value.len() as u64), value].concat()
}
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = vec![];
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

/// A field of a message.
#[derive(Debug, PartialEq)]
enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn fields(mut data: &[u8]) -> Option<Vec<(u64, Field<'_>)>> {
    fn number(data: &mut &[u8]) -> Option<u64> {
        let end = data.iter().take(10).position(|b| b & 0x80 == 0)?;
        let n = data[..=end].iter().rev().fold(0, |n, b| n << 7 | u64::from(b & 0x7f));
        *data = &data[end + 1..];
        Some(n)
    }
    let mut all = vec![];
    while !data.is_empty() {
        let key = number(&mut data)?;
        let mut take = |n: usize| -> Option<&[u8]> { let (taken, rest) = data.split_at_checked(n)?; data = rest; Some(taken) };
        let value = match key & 7 {
            1 => Field::Number(u64::from_le_bytes(take(8)?.try_into().ok()?)),
            5 => Field::Number(u32::from_le_bytes(take(4)?.try_into().ok()?).into()),
            0 => Field::Number(number(&mut data)?),
            2 => { let n = number(&mut data)?; let (taken, rest) = data.split_at_checked(usize::try_from(n).ok()?)?; data = rest; Field::Bytes(taken) }
            _ => return None,
        };
        all.push((key >> 3, value));
    }
    Some(all)
}

/// What the registrar is told: the secret the station knows the connection by, and where it is for.
fn registration(secret: &[u8; 32], covert: &str, v6: bool) -> Vec<u8> {
    // any port of the address, where the provider's network has it
    let params = bytes(13, &bytes(2, &number(13, 1)));
    let mut to_station = [
        // the first list of addresses, which every station still has, and the library's version
        number(2, 1), number(5, 4), number(6, 0), number(12, 1), params, bytes(20, covert.as_bytes()), number(22, v6.into()), number(23, 1),
        // the server behind is told whose it is, as the PROXY protocol does
        bytes(24, &[number(1, 0), number(3, 1), number(4, 0)].concat()),
    ].concat();
    let padding = (0..3).find(|n| (to_station.len() + if *n > 0 { 3 + n } else { 0 } + 16) % 3 == 0).unwrap_or(0);
    if padding > 0 {
        to_station.extend(bytes(100, &vec![0; padding]));
    }
    // from the API that answers
    [bytes(1, secret), bytes(3, &to_station), number(4, 4)].concat()
}

/// The addresses a registrar's answer names.
fn answered(answer: &[u8]) -> io::Result<Vec<SocketAddr>> {
    let all = fields(answer).ok_or_else(|| other("the registrar's answer is none"))?;
    let (mut v4, mut v6, mut port) = (None, None, 443);
    for (field, value) in all {
        match (field, value) {
            (1, Field::Number(n)) => v4 = Some(IpAddr::from((n as u32).to_be_bytes())).filter(|ip| !ip.is_unspecified()),
            (2, Field::Bytes(b)) => v6 = <[u8; 16]>::try_from(b).ok().map(IpAddr::from).filter(|ip| !ip.is_unspecified()),
            (3, Field::Number(n)) if (1..65536).contains(&n) => port = n as u16,
            (5, Field::Bytes(why)) if !why.is_empty() => return Err(other(format!("the registrar refuses: {}", String::from_utf8_lossy(why)))),
            _ => {}
        }
    }
    let to: Vec<_> = [v4, v6].into_iter().flatten().map(|ip| SocketAddr::new(ip, port)).collect();
    if to.is_empty() { Err(other("the registrar names no address")) } else { Ok(to) }
}

/// A connection to `covert`, an address, by way of one that is nobody's.
pub(crate) async fn dial(net: &Net, registrar: &Site, covert: &str) -> io::Result<Stream> {
    let secret: [u8; 32] = random_bytes(32).try_into().expect("32 bytes");
    let ask = registration(&secret, covert, false);
    let answer = registrar.ask(net, "POST", "/api/register-bidirectional", &[], ask, REGISTER).await.map_err(|e| other(format!("the registrar: {e}")))?;
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), b"MinTrasportHMACString");
    let mut failed = other("no address");
    for to in answered(&answer)? {
        match tokio::time::timeout(CONNECT, (net.hop.dial())(to)).await {
            Ok(Ok(tcp)) => return Ok(Box::new(Begins::new(crate::roam::Roaming::new(tcp), tag.as_ref()))),
            Ok(Err(e)) => failed = other(format!("{to}: {e}")),
            Err(_) => failed = other(format!("{to}: no answer, the station did not see it")),
        }
    }
    Err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_and_answered() {
        let said = registration(&[7; 32], "192.0.2.1:80", false);
        let all = fields(&said).unwrap();
        assert_eq!((&all[0], &all[2]), (&(1, Field::Bytes(&[7; 32])), &(4, Field::Number(4))));
        let Field::Bytes(station) = &all[1].1 else { panic!() };
        assert_eq!((station.len() + 16) % 3, 0, "as the library pads it");
        assert!(fields(station).unwrap().contains(&(20, Field::Bytes(b"192.0.2.1:80"))));
        let answer = [&[1 << 3 | 5][..], &0xc07a_be05u32.to_le_bytes(), &number(3, 8443), &bytes(2, &[0; 16])].concat();
        assert_eq!(answered(&answer).unwrap(), ["192.122.190.5:8443".parse().unwrap()]);
        assert!(answered(&bytes(5, b"full")).unwrap_err().to_string().contains("full"));
        assert!(answered(b"<html>").is_err());
    }
}
