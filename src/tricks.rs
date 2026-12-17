//! The fragment page's values, as the current app's tls_tricks_page.dart takes them: ranges the
//! core reads, the OOB bytes, the method and the presets.

use crate::store::TlsTricks;

/// A range "a" or "a-b" of whole numbers, a <= b, as the core reads it; empty only where it means
/// no limit. None when it is not one.
pub fn range(input: &str, allow_empty: bool) -> Option<String> {
    let t = input.trim();
    if t.is_empty() {
        return allow_empty.then(String::new);
    }
    let Some((a, b)) = t.split_once('-') else {
        return t.parse::<u32>().ok().map(|a| a.to_string());
    };
    let (a, b) = (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?);
    (a <= b).then(|| format!("{a}-{b}"))
}

fn min(range: &str) -> u32 {
    range.split('-').next().and_then(|m| m.parse().ok()).unwrap_or(0)
}

/// The OOB bytes: 0..255, decimal or 0x hex, split on commas or spaces; joined with ", ".
pub fn oob_bytes(input: &str) -> Option<String> {
    let parts: Vec<&str> = input.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).collect();
    let byte = |p: &str| match p.to_ascii_lowercase().strip_prefix("0x") {
        Some(hex) => u8::from_str_radix(hex, 16).is_ok(),
        None => p.parse::<u8>().is_ok(),
    };
    (!parts.is_empty() && parts.iter().all(|p| byte(p))).then(|| parts.join(", "))
}

/// A field of the page checked by its kind, as the core will read it: "range" (size, sleep),
/// "packets" (the segments, from 1), "split" (empty no limit, else from 1) or "oob".
pub fn check(input: &str, kind: &str) -> Option<String> {
    match kind {
        // Xray refuses segment 0
        "packets" => range(input, false).filter(|r| min(r) >= 1),
        "split" => range(input, true).filter(|r| r.is_empty() || min(r) >= 1),
        "oob" => oob_bytes(input),
        _ => range(input, false),
    }
}

/// Takes a field's input when it is valid; what is not stays as it was.
pub fn take(field: &mut String, input: &str, kind: &str) {
    if let Some(v) = check(input, kind) {
        *field = v;
    }
}

/// Picks the ClientHello's method; the SNI cut needs no pause, and the default sleep would slow
/// every handshake.
pub fn set_method(t: &mut TlsTricks, method: &str) {
    if method == "sni" && t.method != "sni" {
        t.sleep = "0".into();
    }
    t.method = method.into();
}

/// The current app's presets (report.md's strong and max, and a light one without segments).
pub const PRESETS: [&str; 3] = ["Strong", "Max", "Light 2-4"];

pub fn preset(t: &mut TlsTricks, i: usize) {
    let (size, segments) = match i {
        0 => ("1-3", Some(["1-1", "1-5", "10-20", "8"])),
        1 => ("1-2", Some(["1-1", "1-3", "20-40", "16"])),
        _ => ("2-4", None),
    };
    t.hello = true;
    t.method = String::new();
    t.size = size.into();
    t.sleep = "0".into();
    t.max_split = String::new();
    t.segments = segments.is_some();
    // the light one turns the segments off and keeps their values
    if let Some([packets, size, sleep, split]) = segments {
        t.segment_packets = packets.into();
        t.segment_size = size.into();
        t.segment_sleep = sleep.into();
        t.segment_max_split = split.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(range(" 10-30 ", false).as_deref(), Some("10-30"));
        assert_eq!(range("5", false).as_deref(), Some("5"));
        assert_eq!(range("0", false).as_deref(), Some("0"));
        for bad in ["", "30-10", "1-2-3", "a", "-5", "5-", "1.5"] {
            assert_eq!(range(bad, false), None, "{bad}");
        }
        assert_eq!(range("", true).as_deref(), Some(""));
    }

    #[test]
    fn kinds() {
        assert_eq!(check("0-2", "packets"), None);
        assert_eq!(check("1-1", "packets").as_deref(), Some("1-1"));
        assert_eq!(check("", "split").as_deref(), Some(""));
        assert_eq!(check("0", "split"), None);
        assert_eq!(check("8", "split").as_deref(), Some("8"));
        assert_eq!(check("", "range"), None);
        let mut field = "10-30".to_string();
        take(&mut field, "40-20", "range");
        assert_eq!(field, "10-30");
        take(&mut field, "20-40", "range");
        assert_eq!(field, "20-40");
    }

    #[test]
    fn oob() {
        assert_eq!(oob_bytes("0,65  0x41").as_deref(), Some("0, 65, 0x41"));
        assert_eq!(oob_bytes("255, 0XFF").as_deref(), Some("255, 0XFF"));
        for bad in ["", " , ", "256", "0x100", "0x", "-1", "a"] {
            assert_eq!(oob_bytes(bad), None, "{bad}");
        }
    }

    #[test]
    fn sni_cut_drops_the_sleep_once() {
        let mut t = TlsTricks::default();
        set_method(&mut t, "sni");
        assert_eq!((t.method.as_str(), t.sleep.as_str()), ("sni", "0"));
        t.sleep = "5".into();
        set_method(&mut t, "sni");
        assert_eq!(t.sleep, "5");
        set_method(&mut t, "");
        assert_eq!((t.method.as_str(), t.sleep.as_str()), ("", "5"));
    }

    #[test]
    fn presets() {
        let mut t = TlsTricks { method: "sni".into(), max_split: "4".into(), ..Default::default() };
        preset(&mut t, 0);
        assert!(t.hello && t.segments);
        assert_eq!([&t.method, &t.size, &t.sleep, &t.max_split], ["", "1-3", "0", ""]);
        assert_eq!([&t.segment_packets, &t.segment_size, &t.segment_sleep, &t.segment_max_split], ["1-1", "1-5", "10-20", "8"]);
        preset(&mut t, 1);
        assert_eq!([&t.size, &t.segment_size, &t.segment_sleep, &t.segment_max_split], ["1-2", "1-3", "20-40", "16"]);
        preset(&mut t, 2);
        assert!(t.hello && !t.segments);
        assert_eq!([&t.size, &t.segment_size], ["2-4", "1-3"]);
        // every preset's values are valid fields
        for i in 0..PRESETS.len() {
            preset(&mut t, i);
            for (v, kind) in [(&t.size, "range"), (&t.sleep, "range"), (&t.segment_packets, "packets"), (&t.segment_max_split, "split")] {
                assert_eq!(check(v, kind).as_deref(), Some(v.as_str()));
            }
        }
    }
}
