//! Tactics: what Psiphon's servers tell a client of its network, by its country and provider: which protocols get through now,
//! which names a hello may have, and where Conduit's brokers are. They come with every handshake, for a day; before the first
//! there are those of the day Jiyu was built, for Iran.
// shortcut: they are not asked for before a tunnel is there, as Psiphon's own client does: the three servers that would answer
// are behind the CDN, and where they are reached so is a tunnel

use super::edges::drawn;
use crate::sealed::between;
use serde_json::{Map, Value, json};
use std::io::Read;

const BUILT_IN: &[u8] = include_bytes!("tactics");
/// What is made use of here; the rest is of ways of Go's client
const USED: [&str; 8] = [
    "InproxyBrokerSpecs", "InproxyCommonCompartmentIDs", "InproxySTUNServerAddresses", "InproxyTunnelProtocolSelectionProbability",
    "LimitTunnelProtocols", "RestrictDirectProviderRegions", "CustomHostNameRegexes", "CustomHostNameProbability",
];

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Tactics {
    pub tag: String,
    parameters: Map<String, Value>,
}

impl Tactics {
    /// Those kept from the last handshake, or the ones built in.
    pub fn read(kept: &str) -> Tactics {
        let of = |text: &str| Tactics::default().with(&serde_json::from_str(text).ok()?);
        of(kept).or_else(|| {
            let mut text = String::new();
            flate2::read::ZlibDecoder::new(BUILT_IN).read_to_string(&mut text).ok()?;
            of(&text)
        }).unwrap_or_default()
    }

    /// These after a handshake's word of them; None: nothing new.
    pub fn with(&self, payload: &Value) -> Option<Tactics> {
        let tag = payload["Tag"].as_str().filter(|t| !t.is_empty() && *t != self.tag)?;
        let parameters = payload["Tactics"]["Parameters"].as_object()?;
        Some(Tactics { tag: tag.into(), parameters: parameters.iter().filter(|(name, _)| USED.contains(&name.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect() })
    }

    /// As `read` takes them.
    pub fn to_json(&self) -> Value {
        json!({"Tag": self.tag, "Tactics": {"Parameters": self.parameters}})
    }

    pub fn value(&self, name: &str) -> &Value {
        self.parameters.get(name).unwrap_or(&Value::Null)
    }

    pub fn texts(&self, name: &str) -> Vec<&str> {
        self.value(name).as_array().into_iter().flatten().filter_map(Value::as_str).collect()
    }

    /// Whether something this likely is to be now.
    fn likely(&self, name: &str, otherwise: f64) -> bool {
        f64::from(between(0, 1 << 20)) < self.value(name).as_f64().unwrap_or(otherwise) * f64::from(1 << 20)
    }

    /// Whether Psiphon still has this protocol tried here.
    pub fn takes(&self, protocol: &str) -> bool {
        let (all, base) = (self.texts("LimitTunnelProtocols"), protocol.replacen("-CDN", "", 1));
        // what is said of nothing is of all but Conjure, whose few addresses are not for everybody
        all.contains(&base.as_str()) || all.is_empty() && protocol != super::CONJURE
    }

    /// Whether a server of this provider is one that volunteers alone reach.
    pub fn volunteers_only(&self, provider: &str) -> bool {
        self.value("RestrictDirectProviderRegions")[provider].as_array().is_some_and(|regions| regions.iter().any(|r| r == ""))
    }

    /// A name for a hello, of those that get through here; None: any will do.
    pub fn name(&self) -> Option<String> {
        let all = self.texts("CustomHostNameRegexes");
        if all.is_empty() || !self.likely("CustomHostNameProbability", 0.0) {
            return None;
        }
        let name = drawn(&regex_syntax::parse(all[between(0, all.len() as u32) as usize]).ok()?);
        (name.contains('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')).then_some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ones_built_in_and_a_handshakes() {
        let built_in = Tactics::read("");
        assert!(!built_in.tag.is_empty() && built_in.value("InproxyBrokerSpecs").as_array().unwrap().len() > 3);
        assert_eq!(Tactics::read(&built_in.to_json().to_string()), built_in, "kept as they were");
        assert_eq!(Tactics::read("damaged"), built_in);
        assert_eq!(built_in.with(&json!({"Tag": built_in.tag, "Tactics": null})), None, "the same");
        let new = built_in.with(&json!({"Tag": "t", "Tactics": {"TTL": "24h", "Parameters": {"LimitTunnelProtocols": ["OSSH", "FRONTED-MEEK-OSSH"], "Unknown": 1, "RestrictDirectProviderRegions": {"A": [""], "B": ["US"]}}}})).unwrap();
        assert!(new.takes("OSSH") && new.takes("FRONTED-MEEK-CDN-OSSH") && !new.takes("SSH") && Tactics::default().takes("SSH"));
        assert!(new.volunteers_only("A") && !new.volunteers_only("B") && !new.volunteers_only("C"));
        assert!(new.value("Unknown").is_null());
    }

    #[test]
    fn names_for_a_hello() {
        assert_eq!(Tactics::default().name(), None);
        let some = |p: f64| Tactics::default().with(&json!({"Tag": "t", "Tactics": {"Parameters": {"CustomHostNameRegexes": [r"(|www\.)a\.test"], "CustomHostNameProbability": p}}})).unwrap();
        assert_eq!(some(0.0).name(), None);
        assert!(["a.test", "www.a.test"].contains(&some(1.0).name().unwrap().as_str()));
        let names: Vec<_> = (0..200).filter_map(|_| Tactics::read("").name()).collect();
        assert!(names.len() > 100, "{} of 200", names.len());
    }
}
