/// The regions Psiphon can exit in (the current app's PsiphonRegion), AUTO first.
pub const REGIONS: [(&str, &str); 32] = [
    ("AUTO", "Auto"),
    ("AT", "Austria"),
    ("AU", "Australia"),
    ("BE", "Belgium"),
    ("BG", "Bulgaria"),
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
    ("IE", "Ireland"),
    ("IN", "India"),
    ("IT", "Italy"),
    ("JP", "Japan"),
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

/// The tunnel protocols Psiphon can be held to (the current app's psiphonProtocols).
pub const PROTOCOLS: [&str; 15] = [
    "SSH",
    "OSSH",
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
    "CONJURE-OSSH",
];

/// The CDNs domain fronting goes through, by the core's set names (hiddify-sing-box
/// protocol/psiphon/h_cdn_edges.go), with the names shown.
pub const CDNS: [(&str, &str); 10] = [
    ("psiphon-akamai", "Akamai"),
    ("legacy-android-overrides", "Akamai (legacy)"),
    ("curated-fronting", "Akamai (curated)"),
    ("fastly", "Fastly"),
    ("cloudflare", "Cloudflare"),
    ("cloudfront", "Amazon CloudFront"),
    ("psiphon-bunny", "Bunny CDN"),
    ("google", "Google"),
    ("github", "GitHub"),
    ("vercel", "Vercel"),
];

/// Where Psiphon publishes its list (hiddify-core config.PsiphonServerListURL).
pub const LIST_URL: &str = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";


use std::io::Read;

pub fn country(code: &str) -> String {
    REGIONS.iter().skip(1).find(|r| r.0 == code).map_or(code, |r| r.1).to_string()
}

/// One server of the list.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub ip: String,
    /// its country code
    pub region: String,
    /// the PROTOCOLS it runs
    pub protocols: Vec<String>,
    /// those it runs over TCP to its own address, with their ports
    pub tcp_ports: Vec<(String, u16)>,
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
}

/// The servers of a Psiphon server list: zlib-compressed signed JSON whose data has a server entry
/// per line, in hex (four fields, then its JSON). A line it cannot read is left out; an error when
/// it is not a list at all (a captive portal's page, a cut download).
pub fn read_servers(bytes: &[u8]) -> Result<Vec<Server>, String> {
    let not_a_list = || "not a Psiphon server list".to_string();
    let mut text = String::new();
    flate2::read::ZlibDecoder::new(bytes).read_to_string(&mut text).map_err(|_| not_a_list())?;
    let package: serde_json::Value = serde_json::from_str(&text).map_err(|_| not_a_list())?;
    let (Some(data), Some(_)) = (package["data"].as_str(), package["signature"].as_str()) else {
        return Err(not_a_list());
    };
    Ok(server_entries(data))
}

pub fn server_entries(data: &str) -> Vec<Server> {
    data.lines().filter_map(read_entry).collect()
}

fn read_entry(line: &str) -> Option<Server> {
    let hex = line.trim();
    if hex.is_empty() || hex.len() % 2 == 1 || !hex.is_ascii() {
        return None;
    }
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<_, _>>().ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let entry: serde_json::Value = serde_json::from_str(&text[text.find('{')?..]).ok()?;
    let capabilities: Vec<&str> = entry["capabilities"].as_array().map(|a| a.iter().filter_map(|c| c.as_str()).collect()).unwrap_or_default();
    let port = |key: &str| entry[key].as_u64().filter(|&p| p > 0 && p <= 65535).map(|p| p as u16);
    let meek = port("meekServerPort");
    // the ports Psiphon dials for each (GetDialPortNumber); TLS-OSSH shares the meek port without its own
    let ports = [
        ("OSSH", port("sshObfuscatedPort")),
        ("TLS-OSSH", port("tlsOSSHPort").or(meek)),
        ("SSH", port("sshPort")),
        ("SHADOWSOCKS-OSSH", port("sshShadowsocksPort")),
        ("UNFRONTED-MEEK-HTTPS-OSSH", meek),
        ("UNFRONTED-MEEK-SESSION-TICKET-OSSH", meek),
        ("UNFRONTED-MEEK-OSSH", meek),
    ];
    let protocols: Vec<String> = PROTOCOLS.iter().filter(|p| server_runs(&capabilities, p)).map(|p| p.to_string()).collect();
    Some(Server {
        ip: entry["ipAddress"].as_str()?.to_string(),
        region: entry["region"].as_str().unwrap_or_default().to_string(),
        tcp_ports: ports.iter().filter_map(|(p, port)| Some((p.to_string(), (*port)?))).filter(|p| protocols.contains(&p.0)).collect(),
        protocols,
    })
}

/// Whether a server of these capabilities runs protocol, as Psiphon decides it (serverEntry.go
/// hasCapability): the name without -OSSH (and -CDN, the fork's CDN forms of the fronted ones),
/// PASSTHROUGH suffixes and QUICv1 read as plain, TLS-OSSH also on the meek HTTPS ports with
/// PASSTHROUGH-v2.
pub fn server_runs(capabilities: &[&str], protocol: &str) -> bool {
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

/// The settings' TLS tricks, as the program's options have them.
pub fn tls_fragment(settings: &serde_json::Value) -> serde_json::Value {
    let tricks = &settings["tls-tricks"];
    let text = |key: &str| tricks[key].as_str().unwrap_or_default();
    serde_json::json!({
        "enabled": tricks["enable-fragment"].as_bool().unwrap_or_default(), "method": text("fragment-method"),
        "size": text("fragment-size"), "sleep": text("fragment-sleep"), "max_split": text("fragment-max-split"),
    })
}
