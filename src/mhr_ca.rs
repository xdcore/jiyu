//! MHR's CA in this system's trust, as hiddify-app's features/mhr/data/mhr_ca.dart does it on Linux:
//! browsers need it there to open the sites MHR relays. Added to the system's store (pkexec asks for the
//! password), and to the NSS store of Chrome, Brave, Edge and Chromium, which do not read the system's,
//! when NSS's certutil (libnss3-tools) is installed.

use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
const BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",               // Debian, Ubuntu, Mint
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem", // Arch
    "/etc/pki/tls/certs/ca-bundle.crt",                 // Fedora
    "/etc/ssl/cert.pem",
];
#[cfg(unix)]
const SYSTEM_FILE: &str = "/usr/local/share/ca-certificates/jiyu-mhr.crt";
#[cfg(unix)]
const NSS_NAME: &str = "Jiyu MHR CA";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Missing,
    Untrusted,
    Trusted,
}

pub fn certificate() -> PathBuf {
    crate::store::data_dir().join("mhr").join("ca.crt")
}

/// The CA made when missing (one per install, as at a connect), then whether the system trusts it.
pub fn state() -> State {
    if crate::store::mhr_ca().is_err() {
        return State::Missing;
    }
    let Ok(pem) = std::fs::read_to_string(certificate()) else { return State::Missing };
    #[cfg(windows)]
    let trusted = der(&pem).is_some_and(|der| crate::windows::trust::has(&der));
    #[cfg(unix)]
    let trusted = {
        let bundles: Vec<String> = BUNDLES.iter().filter_map(|b| std::fs::read_to_string(b).ok()).collect();
        trusted_in(&pem, &bundles)
    };
    if trusted { State::Trusted } else { State::Untrusted }
}

/// A PEM's base64 alone, no lines nor spaces.
fn body(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).flat_map(|l| l.split_whitespace()).collect()
}

#[cfg(unix)]
fn trusted_in(pem: &str, bundles: &[String]) -> bool {
    let body = body(pem);
    !body.is_empty() && bundles.iter().any(|b| b.split_whitespace().collect::<String>().contains(&body))
}

/// The certificate itself, of its PEM.
#[cfg(windows)]
fn der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(body(pem)).ok()
}

#[cfg(windows)]
fn ours() -> Result<Vec<u8>, String> {
    let pem = std::fs::read_to_string(certificate()).map_err(|e| e.to_string())?;
    der(&pem).ok_or_else(|| "a certificate that cannot be read".into())
}

/// Adds the CA to those the user trusts, which every browser of Windows reads; Windows asks. Ok(false): they said no.
#[cfg(windows)]
pub fn install() -> Result<(bool, Option<&'static str>), String> {
    crate::windows::trust::add(&ours()?).map(|added| (added, None)).map_err(|e| e.to_string())
}

/// Takes it out again. Ok(false): they said no.
#[cfg(windows)]
pub fn remove() -> Result<bool, String> {
    crate::windows::trust::remove(&ours()?).map_err(|e| e.to_string())
}

/// Adds the CA to the system's store, and the browsers' when certutil is there. Ok(false): the user
/// closed the password prompt. Ok(true) with a note when Chromium's family still needs it by hand.
#[cfg(unix)]
pub fn install() -> Result<(bool, Option<&'static str>), String> {
    let path = certificate();
    let nss = nss(&["-A", "-t", "C,,", "-n", NSS_NAME, "-i", &path.to_string_lossy()]);
    let script = format!(
        "set -e; if command -v update-ca-certificates >/dev/null; then install -m 644 \"$1\" {SYSTEM_FILE}; update-ca-certificates; \
         elif command -v trust >/dev/null; then trust anchor --store \"$1\"; \
         else echo 'no update-ca-certificates or trust' >&2; exit 3; fi"
    );
    let out = Command::new("pkexec").args(["sh", "-c", &script, "sh"]).arg(&path).output().map_err(|e| format!("pkexec: {e}"))?;
    match out.status.code() {
        Some(0) => Ok((true, (!nss).then_some("Added to the system. Brave, Chrome and Edge don't read it: import the saved certificate in the browser, or install libnss3-tools and tap Install again."))),
        // the prompt closed
        Some(126) => Ok((false, None)),
        _ => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
    }
}

/// Takes the CA out of the system's store and the browsers'. Ok(false): the user closed the prompt.
#[cfg(unix)]
pub fn remove() -> Result<bool, String> {
    nss(&["-D", "-n", NSS_NAME]);
    let script = format!(
        "if command -v update-ca-certificates >/dev/null; then rm -f {SYSTEM_FILE}; update-ca-certificates --fresh; \
         elif command -v trust >/dev/null; then trust anchor --remove \"$1\"; fi"
    );
    let out = Command::new("pkexec").args(["sh", "-c", &script, "sh"]).arg(certificate()).output().map_err(|e| format!("pkexec: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(126) => Ok(false),
        _ => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
    }
}

/// The certificate saved where the user finds it, to import in a browser by hand.
pub fn save() -> Result<PathBuf, String> {
    let to = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default().join("jiyu-mhr-ca.crt");
    std::fs::copy(certificate(), &to).map_err(|e| e.to_string())?;
    Ok(to)
}

/// certutil on the NSS user database of Chrome, Brave, Edge and Chromium, made when the browser has not
/// made it yet: false when NSS's certutil is not installed.
#[cfg(unix)]
fn nss(arguments: &[&str]) -> bool {
    let Some(home) = dirs::home_dir() else { return false };
    if Command::new("sh").args(["-c", "command -v certutil"]).output().map_or(true, |o| !o.status.success()) {
        return false;
    }
    let db = home.join(".pki").join("nssdb");
    let at = format!("sql:{}", db.display());
    if !db.join("cert9.db").exists() {
        let _ = std::fs::create_dir_all(&db);
        let _ = Command::new("certutil").args(["-N", "-d", &at, "--empty-password"]).output();
    }
    let _ = Command::new("certutil").args(["-d", &at]).args(arguments).output();
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn trusted_when_a_bundle_holds_it() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIBabc\ndef==\n-----END CERTIFICATE-----\n";
        // update-ca-certificates cuts lines its own way
        let bundle = "-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBa\nbcdef==\n-----END CERTIFICATE-----\n".to_string();
        assert!(trusted_in(pem, &[bundle.clone()]));
        assert!(!trusted_in(pem, &["-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----\n".into()]));
        assert!(!trusted_in("", &[bundle]));
    }
}
