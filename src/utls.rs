//! The uTLS fingerprints the core bundles (refraction-networking/utls u_common.go), by browser,
//! newest first, under the names the core reads (hiddify-sing-box h_utls_xray_names.go): the
//! current app's utls_page.dart. "" is Auto: the core picks one for this system.

/// The families in the page's order; its logos (ui/app.slint) follow the same order.
pub const FAMILIES: [(&str, &[(&str, &str)]); 9] = [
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
            ("hellochrome_112_psk_shuf", "Chrome 112 PSK, shuffle"),
            ("hellochrome_106_shuffle", "Chrome 106 shuffle"),
            ("hellochrome_102", "Chrome 102"),
            ("hellochrome_100_psk", "Chrome 100 PSK"),
            ("hellochrome_100", "Chrome 100"),
            ("hellochrome_96", "Chrome 96"),
            ("hellochrome_87", "Chrome 87"),
            ("hellochrome_83", "Chrome 83"),
            ("hellochrome_72", "Chrome 72"),
            ("hellochrome_70", "Chrome 70"),
            ("hellochrome_62", "Chrome 62"),
            ("hellochrome_58", "Chrome 58"),
        ],
    ),
    (
        "Firefox",
        &[
            ("hellofirefox_148", "Firefox 148"),
            ("hellofirefox_120", "Firefox 120"),
            ("hellofirefox_105", "Firefox 105"),
            ("hellofirefox_102", "Firefox 102"),
            ("hellofirefox_99", "Firefox 99"),
            ("hellofirefox_65", "Firefox 65"),
            ("hellofirefox_63", "Firefox 63"),
            ("hellofirefox_56", "Firefox 56"),
            ("hellofirefox_55", "Firefox 55"),
        ],
    ),
    ("Safari", &[("hellosafari_26_3", "Safari 26.3"), ("hellosafari_16_0", "Safari 16.0")]),
    ("iOS", &[("helloios_14", "iOS 14"), ("helloios_13", "iOS 13"), ("helloios_12_1", "iOS 12.1"), ("helloios_11_1", "iOS 11.1")]),
    ("Edge", &[("helloedge_106", "Edge 106"), ("helloedge_85", "Edge 85")]),
    ("Android", &[("helloandroid_11_okhttp", "Android 11 (OkHttp)")]),
    ("360", &[("hello360_11_0", "360 Browser 11.0"), ("hello360_7_5", "360 Browser 7.5")]),
    ("QQ", &[("helloqq_11_1", "QQ Browser 11.1")]),
    (
        "Other",
        &[
            ("random", "A random browser (each start)"),
            ("randomized", "Randomized"),
            ("hellorandomizedalpn", "Randomized, with ALPN"),
            ("hellorandomizednoalpn", "Randomized, no ALPN"),
            ("hellogolang", "Go (no imitation)"),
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
        assert_eq!(family_of("hellogolang"), FAMILIES.len() - 1);
        assert_eq!(family_of(""), 0);
        assert_eq!(family_of("hellochrome_999"), 0);
        assert_eq!(label_of(""), "Auto");
        assert_eq!(label_of("helloios_12_1"), "iOS 12.1");
        assert_eq!(label_of("hellochrome_999"), "hellochrome_999");
    }
}
