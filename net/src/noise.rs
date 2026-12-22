//! The app's UDP noise for WireGuard: fake packets before every handshake initiation, so a filter
//! that blocks a flow by its first packets lets it through; the server drops them. A port of the
//! core's levels (config/wireguard_noise.go) and the WireGuard fork's packet templates
//! (replace/wireguard-go/hiddify): the same packets, the same delays.

/// An inclusive range, as the core's hiddify.Range ("3", "40-120").
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    const fn of(from: u32, to: u32) -> Self {
        Range { from, to }
    }

    pub fn parse(text: &str) -> Option<Range> {
        let text = text.trim();
        let (a, b) = text.split_once('-').unwrap_or((text, text));
        let (from, to) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        (from <= to).then_some(Range { from, to })
    }

    pub fn rand(self) -> u32 {
        if self.to <= self.from {
            return self.from;
        }
        self.from + (u64::from(random_u32()) % (u64::from(self.to - self.from) + 1)) as u32
    }
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    u32::from_le_bytes(b)
}

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut data = vec![0u8; n];
    let _ = getrandom::fill(&mut data);
    data
}

/// A level's packets: the templates in order, then count packets of size random bytes, each
/// followed by a wait of delay milliseconds (none after the last).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Noise {
    pub packets: Vec<String>,
    pub count: Range,
    pub size: Range,
    pub delay: Range,
}

fn hex_text(text: &str) -> String {
    format!("<b 0x{}>", text.bytes().map(|b| format!("{b:02x}")).collect::<String>())
}

fn with_junk(packets: Vec<String>) -> Noise {
    Noise { packets, count: Range::of(3, 3), size: Range::of(40, 120), delay: Range::of(3, 3) }
}

const STUN_BINDING: &str = "<b 0x000100002112a442><r 12>";
const SIP_INVITE: &str = "<b 0x494e56495445207369703a6672616e6b407369702e6578616d706c652e6f7267205349502f322e300d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a4d61782d466f7277617264733a2036390d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e746163743a203c7369703a6572696e40706331372e736f667470686f6e652e6578616d706c652e6e65743e0d0a436f6e74656e742d547970653a206170706c69636174696f6e2f7364700d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>";
const SIP_TRYING: &str = "<b 0x5349502f322e302031303020547279696e670d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>";

pub const LEVELS: [&str; 16] = [
    "off", "light", "balanced", "high", "sip", "stun", "stun-lite", "stun-classic",
    "turn", "sip-options", "sip-register", "discord", "dht", "tftp", "ssdp", "custom",
];

pub fn from_settings(settings: &serde_json::Value) -> Result<Option<Noise>, String> {
    let noise = &settings["wireguard-noise"];
    let text = |key: &str| noise[key].as_str().unwrap_or_default();
    level(text("level"), text("count"), text("size"), text("delay"))
}

/// The level's noise, None when it is off, an error for a level or custom value it cannot read.
pub fn level(level: &str, count: &str, size: &str, delay: &str) -> Result<Option<Noise>, String> {
    let s = |v: &str| v.to_string();
    let noise = match level {
        "" | "off" => return Ok(None),
        "custom" => Noise {
            packets: vec![],
            count: Range::parse(count).filter(|r| r.to > 0).ok_or(format!("noise: invalid count {count:?}"))?,
            size: Range::parse(size).filter(|r| r.to > 0).ok_or(format!("noise: invalid size {size:?}"))?,
            delay: if delay.trim().is_empty() { Range::default() } else { Range::parse(delay).ok_or(format!("noise: invalid delay {delay:?}"))? },
        },
        // Aether's noize levels
        "light" => Noise { packets: vec![s("<b 0x0d0a0d0a><t><r 16>")], count: Range::of(1, 1), size: Range::of(32, 96), delay: Range::of(3, 3) },
        "balanced" => Noise { packets: vec![s("<b 0x0d0a0d0a><t><r 24>"), s("<r 48>")], count: Range::of(4, 4), size: Range::of(48, 190), delay: Range::of(4, 4) },
        "high" => Noise { packets: vec![s("<b 0x0d0a0d0a><t><r 24>"), s("<r 32>")], count: Range::of(3, 3), size: Range::of(64, 256), delay: Range::of(5, 5) },
        // the fork's presets
        "sip" => Noise { packets: vec![s(SIP_INVITE), s(SIP_TRYING)], count: Range::of(10, 10), size: Range::of(42, 224), delay: Range::default() },
        "stun" => Noise {
            packets: vec![s(STUN_BINDING), s("<b 0x000100082112a442><r 12><b 0x0024000400000000>")],
            count: Range::of(4, 4),
            size: Range::of(40, 120),
            delay: Range::default(),
        },
        // imitations: the flow starts like another UDP protocol, then junk
        "stun-lite" => Noise {
            count: Range::default(),
            size: Range::default(),
            ..with_junk(vec![s(STUN_BINDING), s("<b 0x000100082112a442><r 12><b 0x0024000400000000>")])
        },
        "stun-classic" => with_junk(vec![s("<b 0x00010000><r 16>"), s("<b 0x00010000><r 16>")]),
        "turn" => with_junk(vec![s("<b 0x000300082112a442><r 12><b 0x0019000411000000>"), s(STUN_BINDING)]),
        "sip-options" => with_junk(vec![hex_text(
            "OPTIONS sip:100@sip.example.org SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bK776asdhds\r\nMax-Forwards: 70\r\nTo: <sip:100@sip.example.org>\r\nFrom: <sip:200@sip.example.org>;tag=1928301774\r\nCall-ID: a84b4c76e66710@pc33.example.org\r\nCSeq: 63104 OPTIONS\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n",
        )]),
        "sip-register" => with_junk(vec![hex_text(
            "REGISTER sip:registrar.example.org SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKnashds7\r\nMax-Forwards: 70\r\nTo: Bob <sip:bob@example.org>\r\nFrom: Bob <sip:bob@example.org>;tag=456248\r\nCall-ID: 843817637684230@998sdasdh09\r\nCSeq: 1826 REGISTER\r\nContact: <sip:bob@192.168.1.20>\r\nExpires: 7200\r\nContent-Length: 0\r\n\r\n",
        )]),
        // Discord's voice IP discovery request: type, length 70, SSRC, an empty address and port
        "discord" => with_junk(vec![format!("<b 0x00010046><r 4><b 0x{}>", "00".repeat(66))]),
        // a BitTorrent DHT ping from a random node id
        "dht" => with_junk(vec![format!("{}<r 20>{}<rc 2>{}", hex_text("d1:ad2:id20:"), hex_text("e1:q4:ping1:t2:"), hex_text("1:y1:qe"))]),
        "tftp" => with_junk(vec![format!("<b 0x0001>{}", hex_text("boot.bin\0octet\0"))]),
        "ssdp" => with_junk(vec![hex_text("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")]),
        other => return Err(format!("noise: unknown level {other:?}")),
    };
    // the templates must expand, as the core checks them when it reads the config
    for template in &noise.packets {
        expand(template)?;
    }
    Ok(Some(noise))
}

/// A packet from a template in the AmneziaWG I1–I5 syntax: <b 0xHEX>, <r N>, <rc N>, <rd N>, <t>.
pub fn expand(template: &str) -> Result<Vec<u8>, String> {
    let mut packet = Vec::new();
    let mut rest = template;
    loop {
        let Some(start) = rest.find('<') else {
            if !rest.trim().is_empty() {
                return Err(format!("text outside a tag: {:?}", rest.trim()));
            }
            break;
        };
        if !rest[..start].trim().is_empty() {
            return Err(format!("text outside a tag: {:?}", rest[..start].trim()));
        }
        let end = rest[start..].find('>').ok_or(format!("missing > in {:?}", &rest[start..]))?;
        let fields: Vec<&str> = rest[start + 1..start + end].split_whitespace().collect();
        rest = &rest[start + end + 1..];
        let value = fields.get(1).copied().unwrap_or("");
        let size = || value.parse::<usize>().ok().filter(|&n| n <= 65535).ok_or(format!("<{}> needs a length, not {value:?}", fields[0]));
        match fields.first().copied() {
            Some("b") => {
                let hex = value.trim_start_matches("0x").trim_start_matches("0X");
                if hex.len() % 2 != 0 {
                    return Err("<b> needs hex bytes".into());
                }
                for i in (0..hex.len()).step_by(2) {
                    packet.push(u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| "<b> needs hex bytes".to_string())?);
                }
            }
            Some("r") => packet.extend(random_bytes(size()?)),
            Some(kind @ ("rc" | "rd")) => {
                let charset: &[u8] = if kind == "rd" { b"0123456789" } else { b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" };
                packet.extend(random_bytes(size()?).into_iter().map(|b| charset[b as usize % charset.len()]));
            }
            Some("t") => {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                packet.extend((now as u32).to_be_bytes());
            }
            Some(other) => return Err(format!("unknown tag <{other}>")),
            None => return Err("empty tag".into()),
        }
    }
    if packet.is_empty() {
        return Err("empty packet".into());
    }
    Ok(packet)
}

impl Noise {
    /// The packets to send before an initiation, each with the wait after it in ms (none after the last).
    pub fn build(&self) -> Vec<(Vec<u8>, u32)> {
        let mut packets: Vec<(Vec<u8>, u32)> = self.packets.iter().filter_map(|t| expand(t).ok()).map(|p| (p, self.delay.rand())).collect();
        if self.count.to > 0 && self.size.to > 0 {
            for _ in 0..self.count.rand() {
                packets.push((random_bytes(self.size.rand() as usize), self.delay.rand()));
            }
        }
        if let Some(last) = packets.last_mut() {
            last.1 = 0;
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_expand() {
        assert_eq!(expand("<b 0x0d0a>").unwrap(), vec![0x0d, 0x0a]);
        assert_eq!(expand("<r 5>").unwrap().len(), 5);
        assert!(expand("<rd 4>").unwrap().iter().all(u8::is_ascii_digit));
        assert_eq!(expand("<b 0x01><t>").unwrap().len(), 5);
        assert!(expand("x<r 1>").is_err());
        assert!(expand("<q 1>").is_err());
        assert!(expand("").is_err());
    }

    #[test]
    fn levels_build_their_packets() {
        let dht = level("dht", "", "", "").unwrap().unwrap();
        let packets = dht.build();
        // the ping, then 3 junk packets of 40 to 120 bytes, 3 ms apart, none after the last
        assert_eq!(packets.len(), 4);
        assert!(packets[0].0.starts_with(b"d1:ad2:id20:") && packets[0].0.ends_with(b"1:y1:qe"));
        assert!(packets[1..].iter().all(|(p, _)| (40..=120).contains(&p.len())));
        assert_eq!(packets[0].1, 3);
        assert_eq!(packets.last().unwrap().1, 0);
        // stun-lite: the two requests alone
        assert_eq!(level("stun-lite", "", "", "").unwrap().unwrap().build().len(), 2);
        assert_eq!(level("off", "", "", "").unwrap(), None);
        let custom = level("custom", "2", "10-20", "").unwrap().unwrap().build();
        assert_eq!(custom.len(), 2);
        assert!(level("custom", "0", "10", "").is_err());
        assert!(level("nope", "", "", "").is_err());
        for name in ["light", "balanced", "high", "sip", "stun", "stun-classic", "turn", "sip-options", "sip-register", "discord", "tftp", "ssdp"] {
            assert!(!level(name, "", "", "").unwrap().unwrap().build().is_empty(), "{name}");
        }
    }
}
