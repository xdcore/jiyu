//! Psiphon's servers: what the entries of its signed list say of each.

use super::edges::{CDNS, Cdn};
use btls::hash::MessageDigest;
use btls::pkey::PKey;
use btls::sign::Verifier;
use serde_json::{Map, Value};
use std::io::Read;

/// The regions Psiphon can exit in (Hiddify's PsiphonRegion), AUTO first.
pub const REGIONS: [(&str, &str); 35] = [
    ("AUTO", "Auto"),
    ("AT", "Austria"),
    ("AU", "Australia"),
    ("BE", "Belgium"),
    ("BG", "Bulgaria"),
    ("BR", "Brazil"),
    ("CA", "Canada"),
    ("CH", "Switzerland"),
    ("CZ", "Czech Republic"),
    ("DE", "Germany"),
    ("DK", "Denmark"),
    ("EE", "Estonia"),
    ("ES", "Spain"),
    ("FI", "Finland"),
    ("FR", "France"),
    ("GB", "United Kingdom"),
    ("HR", "Croatia"),
    ("HU", "Hungary"),
    ("ID", "Indonesia"),
    ("IE", "Ireland"),
    ("IN", "India"),
    ("IT", "Italy"),
    ("JP", "Japan"),
    ("LT", "Lithuania"),
    ("LV", "Latvia"),
    ("NL", "Netherlands"),
    ("NO", "Norway"),
    ("PL", "Poland"),
    ("PT", "Portugal"),
    ("RO", "Romania"),
    ("RS", "Serbia"),
    ("SE", "Sweden"),
    ("SG", "Singapore"),
    ("SK", "Slovakia"),
    ("US", "United States"),
];

/// The tunnel protocols it can be held to. The CDN forms go to edges that the scanner finds, or the user's own, the other
/// fronted ones to those the server's entry names.
pub const PROTOCOLS: [&str; 17] = [
    "SSH",
    "OSSH",
    "INPROXY-WEBRTC-OSSH",
    "INPROXY-WEBRTC-SSH",
    "CONJURE-OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "QUIC-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
];

/// A protocol's name on the page: Conduit's have that of what carries them.
pub fn called(protocol: &str) -> String {
    protocol.replace("INPROXY-WEBRTC", "CONDUIT")
}

/// Where Psiphon publishes its list.
pub const LIST_URL: &str = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

/// What signs its lists (SubjectPublicKeyInfo).
const SIGNER: &str = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=";

pub fn country(code: &str) -> String {
    REGIONS.iter().skip(1).find(|r| r.0 == code).map_or(code, |r| r.1).to_string()
}

/// One server.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Server {
    pub ip: String,
    /// its country code
    pub region: String,
    /// the PROTOCOLS it runs
    pub protocols: Vec<String>,
    /// those it runs over TCP to its own address, with their ports
    pub tcp_ports: Vec<(String, u16)>,
    /// its entry, the names in lower case: the lists have TlsOSSHPort beside sshPort, which Psiphon's own reader takes alike
    entry: Map<String, Value>,
    /// it as Psiphon signed it, of a server that volunteers' devices lead to: their broker asks for it
    pub(super) signed: Option<std::sync::Arc<Map<String, Value>>>,
}

impl Server {
    /// Whether Psiphon can reach it with protocol ("" any).
    pub fn runs(&self, protocol: &str) -> bool {
        protocol.is_empty() || self.protocols.iter().any(|p| p == protocol)
    }

    /// The port a TCP test dials: protocol's when it runs it over TCP, else its first.
    pub fn tcp_port(&self, protocol: &str) -> Option<u16> {
        self.tcp_ports.iter().find(|p| p.0 == protocol).or(self.tcp_ports.first()).map(|p| p.1)
    }

    /// The one port it has for a protocol that goes to its own address.
    pub fn port_of(&self, protocol: &str) -> Option<u16> {
        match protocol {
            "QUIC-OSSH" => self.port("sshobfuscatedquicport").filter(|_| self.runs(protocol)),
            _ => self.tcp_ports.iter().find(|p| p.0 == protocol).map(|p| p.1),
        }
    }

    /// The CDN in front of it, where there is one.
    pub fn cdn(&self) -> &'static Cdn {
        // a new one is taken for the one that most are behind
        CDNS.iter().find(|c| c.id == self.text("frontingproviderid")).unwrap_or(&CDNS[0])
    }

    /// Whether its CDN takes no other site's name in the hello, so that there is to be none.
    pub(super) fn nameless(&self) -> bool {
        self.entry.get("meekfrontingdisablesni") == Some(&Value::Bool(true))
    }

    /// What its CDN knows it by.
    pub(super) fn hosts(&self) -> Vec<&str> {
        self.list("meekfrontinghosts").into_iter().chain([self.text("meekfrontinghost")]).filter(|h| !h.is_empty()).collect()
    }

    pub(super) fn text(&self, name: &str) -> &str {
        self.entry.get(name).and_then(Value::as_str).unwrap_or_default()
    }

    pub(super) fn list(&self, name: &str) -> Vec<&str> {
        self.entry.get(name).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect()
    }

    pub(super) fn port(&self, name: &str) -> Option<u16> {
        self.entry.get(name).and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0)
    }

    pub(super) fn has(&self, capability: &str) -> bool {
        self.list("capabilities").contains(&capability)
    }

    /// The entry of a line: four fields, then its JSON, all in hex.
    pub(super) fn read(line: &str) -> Option<Server> {
        let hex = line.trim();
        if hex.is_empty() || hex.len() % 2 == 1 || !hex.is_ascii() {
            return None;
        }
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<_, _>>().ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let written: Map<String, Value> = serde_json::from_str(&text[text.find('{')?..]).ok()?;
        let entry = written.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.clone())).collect();
        let mut server = Server { entry, ..Default::default() };
        if server.list("capabilities").iter().any(|c| c.starts_with("INPROXY-")) && !server.text("tag").is_empty() && !server.text("signature").is_empty() {
            server.signed = Some(written.into());
        }
        server.ip = server.text("ipaddress").parse::<std::net::IpAddr>().ok()?.to_string();
        server.region = server.text("region").to_string();
        server.protocols = PROTOCOLS.iter().filter(|p| server_runs(&server.list("capabilities"), p)).map(|p| p.to_string()).collect();
        let meek = server.port("meekserverport");
        // TLS-OSSH shares the meek port without its own
        let ports = [
            ("OSSH", server.port("sshobfuscatedport")),
            ("TLS-OSSH", server.port("tlsosshport").or(meek)),
            ("SSH", server.port("sshport")),
            ("SHADOWSOCKS-OSSH", server.port("sshshadowsocksport")),
            ("UNFRONTED-MEEK-HTTPS-OSSH", meek),
            ("UNFRONTED-MEEK-SESSION-TICKET-OSSH", meek),
            ("UNFRONTED-MEEK-OSSH", meek),
        ];
        server.tcp_ports = ports.iter().filter_map(|(p, port)| Some((p.to_string(), (*port)?))).filter(|p| server.runs(&p.0)).collect();
        Some(server)
    }
}

/// The servers of a Psiphon server list: zlib-compressed signed JSON whose data has a server entry a line. A line it cannot
/// read is left out; an error when it is not a list of Psiphon's (a captive portal's page, a cut download).
pub fn read_servers(bytes: &[u8]) -> Result<Vec<Server>, String> {
    let not_a_list = || "not a Psiphon server list".to_string();
    let mut text = String::new();
    flate2::read::ZlibDecoder::new(bytes).read_to_string(&mut text).map_err(|_| not_a_list())?;
    let package: Value = serde_json::from_str(&text).map_err(|_| not_a_list())?;
    let (Some(data), Some(signature)) = (package["data"].as_str(), package["signature"].as_str()) else {
        return Err(not_a_list());
    };
    if !signed(data, signature).unwrap_or(false) {
        return Err("a server list Psiphon did not sign".into());
    }
    Ok(server_entries(data))
}

fn signed(data: &str, signature: &str) -> Option<bool> {
    use base64::Engine;
    let read = |text: &str| base64::engine::general_purpose::STANDARD.decode(text).ok();
    let key = PKey::public_key_from_der(&read(SIGNER)?).ok()?;
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key).ok()?;
    verifier.update(data.as_bytes()).ok()?;
    verifier.verify(&read(signature)?).ok()
}

pub fn server_entries(data: &str) -> Vec<Server> {
    data.lines().filter_map(Server::read).collect()
}

/// Whether a server of these capabilities runs protocol, as Psiphon decides it: the name without -OSSH (and -CDN, ours),
/// PASSTHROUGH suffixes and QUICv1 read as plain, TLS-OSSH also on the meek HTTPS ports with PASSTHROUGH-v2.
pub fn server_runs(capabilities: &[&str], protocol: &str) -> bool {
    if protocol.starts_with("INPROXY-") {
        return capabilities.contains(&protocol);
    }
    let base = protocol.replacen("-CDN", "", 1);
    let required = base.strip_suffix("-OSSH").unwrap_or(&base);
    capabilities.iter().any(|&original| {
        let mut capability = original.replace("-PASSTHROUGH-v2", "").replace("-PASSTHROUGH", "");
        if capability == "QUICv1" {
            capability = "QUIC".into();
        }
        capability == required
            || required == "TLS" && matches!(original, "UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2" | "UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH-v2")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn reads_entries() {
        // names in any case, as the lists have them
        let a = hex(r#"1.2.3.4 0 x y {"ipAddress":"1.2.3.4","region":"DE","capabilities":["OSSH","QUICv1","UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2","SHADOWSOCKS"],"sshObfuscatedPort":443,"meekServerPort":8443,"SshShadowsocksPort":554}"#);
        let b = hex(r#"5.6.7.8 0 x y {"ipAddress":"5.6.7.8","region":"US","capabilities":["SSH"],"sshPort":22}"#);
        let servers = server_entries(&format!("{a}\nnot hex\n{b}\n"));
        assert_eq!(servers.len(), 2);
        let s = &servers[0];
        assert_eq!((s.ip.as_str(), s.region.as_str()), ("1.2.3.4", "DE"));
        assert_eq!(s.protocols, ["OSSH", "TLS-OSSH", "SHADOWSOCKS-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "QUIC-OSSH"]);
        // TLS-OSSH on the meek port; QUIC has no TCP port
        let ports = [("OSSH", 443), ("TLS-OSSH", 8443), ("SHADOWSOCKS-OSSH", 554), ("UNFRONTED-MEEK-HTTPS-OSSH", 8443)];
        assert_eq!(s.tcp_ports, ports.map(|(p, port)| (p.to_string(), port)));
        assert!(s.runs("") && s.runs("QUIC-OSSH") && !s.runs("SSH"));
        assert_eq!(["OSSH", "TLS-OSSH", "SSH", "QUIC-OSSH"].map(|p| s.port_of(p)), [Some(443), Some(8443), None, None]);
        assert_eq!((s.tcp_port("TLS-OSSH"), s.tcp_port("QUIC-OSSH")), (Some(8443), Some(443)));
        assert_eq!(servers[1].tcp_port(""), Some(22));
    }

    #[test]
    fn only_a_signed_list_is_one() {
        use std::io::Write;
        let built_in = super::super::BUILT_IN;
        assert!(read_servers(built_in).unwrap().len() > 100);
        let mut text = String::new();
        flate2::read::ZlibDecoder::new(built_in).read_to_string(&mut text).unwrap();
        let mut package: Value = serde_json::from_str(&text).unwrap();
        // a line more than Psiphon signed
        package["data"] = format!("{}\n00", package["data"].as_str().unwrap()).into();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(package.to_string().as_bytes()).unwrap();
        assert!(read_servers(&z.finish().unwrap()).unwrap_err().contains("sign"));
        assert!(read_servers(b"<html>").is_err());
    }

    #[test]
    fn ports_are_of_the_protocols_that_have_several() {
        let ossh = super::super::ports("OSSH");
        assert!(ossh.len() > 10 && ossh.iter().any(|p| p.0 == 53) && ossh.is_sorted_by_key(|p| std::cmp::Reverse(p.1)), "{ossh:?}");
        assert!(super::super::ports("QUIC-OSSH").len() > 5);
        assert!(["", "SSH", "TLS-OSSH", "FRONTED-MEEK-OSSH", "INPROXY-WEBRTC-OSSH"].iter().all(|p| super::super::ports(p).is_empty()));
    }

    #[test]
    fn a_name_is_for_those_where_a_filter_sees_it() {
        let none: Vec<_> = PROTOCOLS.into_iter().filter(|p| !super::super::takes_name(p)).collect();
        assert_eq!(none, ["SSH", "OSSH", "CONJURE-OSSH", "SHADOWSOCKS-OSSH", "FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-CDN-HTTP-OSSH", "QUIC-OSSH"]);
        assert!(super::super::takes_name(""));
    }

    #[test]
    fn fronted_cdn_forms_read_as_fronted() {
        assert!(server_runs(&["FRONTED-MEEK"], "FRONTED-MEEK-CDN-OSSH"));
        assert!(server_runs(&["UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH"], "UNFRONTED-MEEK-SESSION-TICKET-OSSH"));
        assert!(!server_runs(&["OSSH"], "SSH"));
    }
}
