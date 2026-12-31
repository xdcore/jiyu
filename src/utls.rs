//! The uTLS page of both apps: the fingerprints Jiyu's TLS (jiyu_net::tls::HELLOS) has, by browser, newest first, under
//! the names `tls-fingerprint` takes. "" is Auto.

use slint::{ModelRc, SharedString, VecModel};

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, UtlsChoice};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, UtlsChoice};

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

/// The family that lists a fingerprint, -1 for Auto or one that is not listed.
fn used_family(value: &str) -> i32 {
    let f = family_of(value);
    if FAMILIES[f].1.iter().any(|(v, _)| *v == value) { f as i32 } else { -1 }
}

/// The page's own User-Agent; "": Auto, or a Custom with nothing in it.
pub fn agent(ui: &AppWindow) -> String {
    if ui.get_utls_agent_custom() == 1 { ui.get_utls_agent().trim().into() } else { String::new() }
}

/// The page with the fingerprint in use, the family it is in opened, and the user's own User-Agent.
pub fn show_page(ui: &AppWindow, value: &str, agent: &str) {
    ui.set_utls_agent(agent.into());
    ui.set_utls_agent_custom(i32::from(!agent.is_empty()));
    let names: Vec<SharedString> = FAMILIES.iter().map(|f| f.0.into()).collect();
    ui.set_utls_families(ModelRc::new(VecModel::from(names)));
    show(ui, value);
    open_family(ui, family_of(value));
}

/// The fingerprint in use: the settings list's line, the selection and the family's dot. One the list no longer has is
/// Auto, as the engine takes it.
pub fn show(ui: &AppWindow, value: &str) {
    let value = if used_family(value) < 0 { "" } else { value };
    ui.set_utls_current(format!("Every TLS handshake looks like: {}", label_of(value)).into());
    ui.set_utls_value(value.into());
    ui.set_utls_agent_auto(jiyu_net::tls::hello(value).user_agent().into());
    ui.set_utls_used_family(used_family(value));
}

/// Opens a browser family's list.
pub fn open_family(ui: &AppWindow, i: usize) {
    let i = i.min(FAMILIES.len() - 1);
    let (name, list) = FAMILIES[i];
    let rows: Vec<UtlsChoice> = list.iter().map(|&(value, label)| UtlsChoice { value: value.into(), label: label.into() }).collect();
    ui.set_utls_family(i as i32);
    ui.set_utls_family_title(format!("{} FINGERPRINTS", name.to_uppercase()).into());
    ui.set_utls_choices(ModelRc::new(VecModel::from(rows)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn used_family_of_a_fingerprint() {
        assert_eq!(used_family(""), -1);
        assert_eq!(used_family("hellochrome_999"), -1);
        assert_eq!(used_family("hellochrome_120"), 0);
        assert_eq!(used_family("hellofirefox_120"), 1);
        assert_eq!(used_family("hellogolang"), -1, "gone with the fingerprints Rust has not");
    }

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
