//! REALITY's client (Xray's transport/internet/reality): a browser's handshake to a real site, whose session
//! ID tells the server, and no one else, that it is from one of its own; the server then answers for the site
//! with a certificate that only this client can tell from any other.

use crate::tls::{Hello, TlsStream};
use btls_sys as sys;
use foreign_types::{ForeignType, ForeignTypeRef};
use ring::{aead, hkdf, hmac};
use std::ffi::{c_int, c_void};
use std::io;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

/// Xray's version a client says it is: a server may refuse an old one
const VERSION: [u8; 3] = [26, 11, 9];
/// Where a ClientHello's random and session ID are
const RANDOM: usize = 4 + 2;
const SESSION_ID: usize = RANDOM + 32 + 1;

#[derive(Clone, PartialEq)]
pub struct Reality {
    public_key: [u8; 32],
    short_id: [u8; 8],
    /// ML-DSA-65's public key, when the server signs with one too
    verify: Option<Vec<u8>>,
}

// the keys are the config's
impl std::fmt::Debug for Reality {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reality(ML-DSA-65: {})", self.verify.is_some())
    }
}

impl Reality {
    /// A config's pbk, sid and pqv.
    pub fn new(public_key: &str, short_id: &str, verify: &str) -> Result<Reality, String> {
        use base64::Engine as _;
        let decode = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.trim().trim_end_matches('=').replace('+', "-").replace('/', "_"));
        let public_key = decode(public_key).ok().and_then(|k| k.try_into().ok()).ok_or("REALITY: a public key that is not 32 bytes")?;
        let text = short_id.trim();
        let mut short_id = [0; 8];
        if text.len() > 16 || text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("REALITY: a short ID that is not hex".into());
        }
        for (i, byte) in short_id.iter_mut().take(text.len() / 2).enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
        }
        let verify = if verify.trim().is_empty() { None } else { Some(decode(verify).ok().filter(|k| k.len() == sys::MLDSA65_PUBLIC_KEY_BYTES as usize).ok_or("REALITY: an ML-DSA-65 key that is not one")?) };
        Ok(Reality { public_key, short_id, verify })
    }
}

/// What a handshake's callbacks keep.
struct State {
    reality: Reality,
    /// the key only the server and this client have
    key: [u8; 32],
    hello: Vec<u8>,
    server_hello: Vec<u8>,
}

impl State {
    /// The session ID of `hello`: the version, the time and the short ID, sealed with all else that is in it.
    fn sign(&mut self, hello: &mut [u8], private: &[u8; 32]) -> Option<()> {
        let mut shared = [0u8; 32];
        // SAFETY: three arrays of 32 bytes
        if unsafe { sys::X25519(shared.as_mut_ptr(), private.as_ptr(), self.reality.public_key.as_ptr()) } != 1 {
            return None;
        }
        let random: [u8; 32] = hello[RANDOM..RANDOM + 32].try_into().ok()?;
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]).extract(&shared);
        secret.expand(&[b"REALITY"], hkdf::HKDF_SHA256).ok()?.fill(&mut self.key).ok()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as u32;
        let mut id = [0u8; 32];
        id[..3].copy_from_slice(&VERSION);
        id[4..8].copy_from_slice(&now.to_be_bytes());
        id[8..16].copy_from_slice(&self.reality.short_id);
        hello[SESSION_ID..SESSION_ID + 32].fill(0);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &self.key).ok()?);
        let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..]).ok()?;
        let tag = key.seal_in_place_separate_tag(nonce, aead::Aad::from(&*hello), &mut id[..16]).ok()?;
        id[16..].copy_from_slice(tag.as_ref());
        hello[SESSION_ID..SESSION_ID + 32].copy_from_slice(&id);
        self.hello = hello.to_vec();
        Some(())
    }

    /// Whether the certificate is the server's answer to this client.
    fn verified(&self, cert: &btls::x509::X509Ref) -> bool {
        let mut public = [0u8; 32];
        let Ok(key) = cert.public_key() else { return false };
        if key.id() != btls::pkey::Id::ED25519 || key.raw_public_key(&mut public).map(|k| k.len()).unwrap_or(0) != 32 {
            return false;
        }
        let mac = hmac::Key::new(hmac::HMAC_SHA512, &self.key);
        if hmac::verify(&mac, &public, cert.signature().as_slice()).is_err() {
            return false;
        }
        let Some(verify) = &self.reality.verify else { return true };
        let message = hmac::sign(&mac, &[&public[..], &self.hello, &self.server_hello].concat());
        // SAFETY: the extension's data is the certificate's, which outlives this; the key's struct is filled
        // by parsing it
        unsafe {
            let extension = sys::X509_get_ext(cert.as_ptr(), 0);
            if extension.is_null() {
                return false;
            }
            let data = sys::X509_EXTENSION_get_data(extension);
            let signature = std::slice::from_raw_parts(sys::ASN1_STRING_get0_data(data), sys::ASN1_STRING_length(data) as usize);
            let mut key: Box<sys::MLDSA65_public_key> = Box::new(std::mem::zeroed());
            let mut from = sys::CBS { data: verify.as_ptr(), len: verify.len() };
            sys::MLDSA65_parse_public_key(&mut *key, &mut from) == 1
                && sys::MLDSA65_verify(&*key, signature.as_ptr(), signature.len(), message.as_ref().as_ptr(), message.as_ref().len(), std::ptr::null(), 0) == 1
        }
    }
}

unsafe extern "C" fn client_hello(_: *mut sys::SSL, hello: *mut u8, length: usize, private: *const u8, state: *mut c_void) -> c_int {
    // SAFETY: BoringSSL's own message, of at least a session ID's end, and a key of 32 bytes; `state` is
    // connect's, which is waiting for this handshake
    let (state, hello, private) = unsafe { (&mut *state.cast::<State>(), std::slice::from_raw_parts_mut(hello, length), &*private.cast::<[u8; 32]>()) };
    c_int::from(state.sign(hello, private).is_some())
}

unsafe extern "C" fn message(sent: c_int, _: c_int, kind: c_int, data: *const c_void, length: usize, _: *mut sys::SSL, state: *mut c_void) {
    // SAFETY: a handshake's message (22) of `length` bytes; `state` as above
    let (state, data) = unsafe { (&mut *state.cast::<State>(), std::slice::from_raw_parts(data.cast::<u8>(), length)) };
    if sent == 0 && kind == 22 && data.first() == Some(&2) && state.server_hello.is_empty() {
        state.server_hello = data.to_vec();
    }
}

/// A handshake as `hello` to `server_name`'s site at a REALITY server.
pub async fn connect<S>(stream: S, server_name: &str, hello: &Hello, reality: &Reality) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    let mut state = Box::new(State { reality: reality.clone(), key: [0; 32], hello: Vec::new(), server_hello: Vec::new() });
    let ssl = crate::tls::unverified_ssl(server_name, hello)?;
    // SAFETY: `state` is boxed and lives until the handshake is over, after which both are taken off; a handshake given up on
    // drops `tls` before it
    let state_ptr = (&raw mut *state).cast::<c_void>();
    unsafe {
        sys::SSL_set_client_hello_cb(ssl.as_ptr(), Some(client_hello), state_ptr);
        sys::SSL_set_msg_callback(ssl.as_ptr(), Some(message));
        sys::SSL_set_msg_callback_arg(ssl.as_ptr(), state_ptr);
    }
    let mut tls = TlsStream::new(ssl, stream).map_err(io::Error::other)?;
    let done = Pin::new(&mut tls).connect().await;
    // SAFETY: the same connection, which outlives `state`
    unsafe {
        let ssl = tls.ssl().as_ptr();
        sys::SSL_set_client_hello_cb(ssl, None, std::ptr::null_mut());
        sys::SSL_set_msg_callback(ssl, None);
        sys::SSL_set_msg_callback_arg(ssl, std::ptr::null_mut());
    }
    done.map_err(|e| io::Error::other(format!("REALITY: {e}")))?;
    // shortcut: Xray's client then browses the real site a while, so as not to be told apart (its spiderX);
    // add it if servers behind such a redirection turn out to be watched
    if !tls.ssl().peer_certificate().is_some_and(|cert| state.verified(&cert)) {
        return Err(io::Error::other(format!("REALITY: {server_name} itself answered, not the server (its key, short ID or the clock?)")));
    }
    Ok(tls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_config_says() {
        let key = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        assert_eq!(Reality::new(key, "6ba85179e30d4fc2", "").unwrap().short_id, [0x6b, 0xa8, 0x51, 0x79, 0xe3, 0x0d, 0x4f, 0xc2]);
        assert_eq!(Reality::new(key, "ab", "").unwrap().short_id, [0xab, 0, 0, 0, 0, 0, 0, 0]);
        for (key, id, verify) in [("short", "", ""), (key, "xyz1", ""), (key, "abc", ""), (key, "00112233445566778899", ""), (key, "é1", ""), (key, "", "AAAA")] {
            assert!(Reality::new(key, id, verify).is_err(), "{key} {id} {verify}");
        }
    }
}
