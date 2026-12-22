//! Per-connection fake DNS mappings. Forwarders restore the real address before dialing.
use crate::dns_message::{self as dns, TYPE_A, TYPE_AAAA};
use std::{collections::HashMap, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::Mutex};

#[derive(Default)]
pub struct FakeDns(Mutex<Mappings>);

#[derive(Default)]
struct Mappings {
    fake: HashMap<(String, IpAddr), IpAddr>,
    real: HashMap<IpAddr, IpAddr>,
    next_v4: u32,
    next_v6: u32,
}

impl FakeDns {
    pub fn answer(&self, query: &[u8], name: &str, qtype: u16, answer: Vec<u8>) -> Vec<u8> {
        if !matches!(qtype, TYPE_A | TYPE_AAAA) || answer.get(3).is_none_or(|b| b & 0x0f != 0) {
            return answer;
        }
        let Some((real, ttl)) = dns::addresses(&answer).into_iter().find(|(ip, _)| ip.is_ipv4() == (qtype == TYPE_A)) else {
            return answer;
        };
        let mut map = self.0.lock().unwrap();
        let key = (name.to_owned(), real);
        let fake = if let Some(fake) = map.fake.get(&key) {
            *fake
        } else {
            if map.real.len() >= 32768 { return answer }
            let fake = if real.is_ipv4() {
                let fake = Ipv4Addr::from(0xc612_0002 + map.next_v4);
                map.next_v4 += 1;
                IpAddr::V4(fake)
            } else {
                let fake = Ipv6Addr::from((0xfc00_u128 << 112) + u128::from(map.next_v6) + 2);
                map.next_v6 += 1;
                IpAddr::V6(fake)
            };
            map.fake.insert(key, fake);
            map.real.insert(fake, real);
            fake
        };
        dns::fake_address(query, fake, ttl.min(60)).unwrap_or(answer)
    }

    pub fn destination(&self, to: SocketAddr) -> SocketAddr {
        let map = self.0.lock().unwrap();
        SocketAddr::new(map.real.get(&to.ip()).copied().unwrap_or(to.ip()), to.port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_per_name_and_restores_destination() {
        let query = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let real = Ipv4Addr::new(192, 0, 2, 1);
        let answer = dns::fake_a(&query, real).unwrap();
        let map = FakeDns::default();
        let first = map.answer(&query, "a", TYPE_A, answer.clone());
        assert_eq!(first, map.answer(&query, "a", TYPE_A, answer.clone()));
        let alias = dns::addresses(&first)[0].0;
        assert_ne!(alias, IpAddr::V4(real));
        assert_eq!(map.destination(SocketAddr::new(alias, 443)), SocketAddr::new(real.into(), 443));
        assert_ne!(first, map.answer(&query, "b", TYPE_A, answer));
    }
}
