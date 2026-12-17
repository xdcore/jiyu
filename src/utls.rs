//! The uTLS fingerprints Jiyu's Rust TLS (jiyu_net::tls::HELLOS) has, and the core keeps only those: by browser,
//! newest first, under the names the core reads (hiddify-sing-box h_utls_xray_names.go). "" is Auto.

/// The families in the page's order; its logos (ui/app.slint) follow the same order.
pub const FAMILIES: [(&str, &[(&str, &str)]); 2] = [
    (
        "Chrome",
        &[
            ("hellochrome_155", "Chrome 155"),
            ("hellochrome_133", "Chrome 133"),
            ("hellochrome_131", "Chrome 131"),
            ("hellochrome_120_pq", "Chrome 120 PQ"),
            ("hellochrome_120", "Chrome 120"),
            ("hellochrome_115_pq_psk", "Chrome 115 PQ PSK"),
            ("hellochrome_115_pq", "Chrome 115 PQ"),
            ("hellochrome_114_padding_psk_shuf", "Chrome 114 padding, PSK, shuffle"),
        ],
    ),
    (
        "Firefox",
        &[
            ("hellofirefox_148", "Firefox 148"),
            ("hellofirefox_120", "Firefox 120"),
            ("hellofirefox_105", "Firefox 105"),
            ("hellofirefox_102", "Firefox 102"),
        ],
    ),
];

/// The family a fingerprint is listed under; Chrome for Auto, or one the list does not have.
pub fn family_of(value: &str) -> usize {
    FAMILIES.iter().position(|(_, list)| list.iter().any(|(v, _)| *v == value)).unwrap_or(0)
}

/// What the page shows for a fingerprint: its label, "Auto", or the core's name of one not listed.
pub fn label_of(value: &str) -> String {
    if value.is_empty() {
        return "Auto".into();
    }
    FAMILIES.iter().flat_map(|(_, list)| list.iter()).find(|(v, _)| *v == value).map_or(value, |(_, l)| l).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fingerprint_once() {
        let mut all: Vec<&str> = FAMILIES.iter().flat_map(|(_, l)| l.iter().map(|(v, _)| *v)).collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
        assert!(!all.contains(&""));
    }

    #[test]
    fn families_and_labels() {
        assert_eq!(family_of("hellofirefox_120"), 1);
        assert_eq!(family_of(""), 0);
        assert_eq!(family_of("hellochrome_999"), 0);
        assert_eq!(label_of(""), "Auto");
        assert_eq!(label_of("hellofirefox_105"), "Firefox 105");
        assert_eq!(label_of("hellochrome_999"), "hellochrome_999");
    }
}
