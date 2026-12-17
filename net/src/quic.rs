//! QUIC whose TLS is BoringSSL's, set up as a browser's hello (crate::tls::quic_ssl), for quinn: BoringSSL
//! runs the handshake through its QUIC API and hands over each level's secrets, which become quinn's
//! packet and header keys (RFC 9001: its HKDF labels, ring's AEADs and header protection).

use bytes::BytesMut;
use foreign_types::ForeignType;
use quinn_proto::crypto::{self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use ring::{aead, hkdf};
use std::any::Any;
use std::os::raw::{c_int, c_void};
use std::sync::{Arc, Mutex, OnceLock};

/// BoringSSL's levels: initial, early data, handshake, application.
const INITIAL: usize = 0;
const HANDSHAKE: usize = 2;
const APPLICATION: usize = 3;

/// QUIC v1's initial salt and Retry key and nonce (RFC 9001 5.2, 5.8).
const SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const RETRY_KEY: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_NONCE: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Suite {
    Aes128,
    Aes256,
    Chacha,
}

impl Suite {
    fn of(protocol_id: u16) -> Option<Suite> {
        match protocol_id {
            0x1301 => Some(Suite::Aes128),
            0x1302 => Some(Suite::Aes256),
            0x1303 => Some(Suite::Chacha),
            _ => None,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        if self == Suite::Aes256 { hkdf::HKDF_SHA384 } else { hkdf::HKDF_SHA256 }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Suite::Aes128 => &aead::AES_128_GCM,
            Suite::Aes256 => &aead::AES_256_GCM,
            Suite::Chacha => &aead::CHACHA20_POLY1305,
        }
    }

    fn hp(self) -> &'static aead::quic::Algorithm {
        match self {
            Suite::Aes128 => &aead::quic::AES_128,
            Suite::Aes256 => &aead::quic::AES_256,
            Suite::Chacha => &aead::quic::CHACHA20,
        }
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3's HKDF-Expand-Label with no context.
fn expand_label(prk: &hkdf::Prk, label: &[u8], len: usize) -> Vec<u8> {
    let length = (len as u16).to_be_bytes();
    let label_len = [6 + label.len() as u8];
    let info: [&[u8]; 5] = [&length, &label_len, b"tls13 ", label, &[0]];
    let mut out = vec![0u8; len];
    prk.expand(&info, Len(len)).and_then(|okm| okm.fill(&mut out)).expect("HKDF lengths within bounds");
    out
}

/// One direction's traffic secret at a level.
#[derive(Clone)]
struct Secret {
    suite: Suite,
    bytes: Vec<u8>,
}

impl Secret {
    fn label(&self, label: &[u8], len: usize) -> Vec<u8> {
        expand_label(&hkdf::Prk::new_less_safe(self.suite.hkdf(), &self.bytes), label, len)
    }

    fn packet(&self) -> Box<dyn PacketKey> {
        let key = self.label(b"quic key", self.suite.aead().key_len());
        let iv: [u8; 12] = self.label(b"quic iv", 12).try_into().expect("12 bytes");
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(self.suite.aead(), &key).expect("the suite's key length"));
        Box::new(Packet { key, iv, suite: self.suite })
    }

    fn header(&self) -> Box<dyn HeaderKey> {
        let key = self.label(b"quic hp", self.suite.hp().key_len());
        Box::new(Header(aead::quic::HeaderProtectionKey::new(self.suite.hp(), &key).expect("the suite's key length")))
    }

    /// The next generation of 1-RTT keys (key update).
    fn updated(&self) -> Secret {
        Secret { suite: self.suite, bytes: self.label(b"quic ku", self.bytes.len()) }
    }
}

fn keys(local: &Secret, remote: &Secret) -> Keys {
    Keys { header: KeyPair { local: local.header(), remote: remote.header() }, packet: KeyPair { local: local.packet(), remote: remote.packet() } }
}

struct Packet {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    suite: Suite,
}

impl Packet {
    fn nonce(&self, number: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        for (n, b) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *n ^= b;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for Packet {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag) = rest.split_at_mut(rest.len() - 16);
        let sealed = self.key.seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&*header), payload).expect("a packet within AEAD limits");
        tag.copy_from_slice(sealed.as_ref());
    }

    fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let plain = self.key.open_in_place(self.nonce(packet), aead::Aad::from(header), payload.as_mut()).map_err(|_| CryptoError)?.len();
        payload.truncate(plain);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    // RFC 9001 6.6
    fn confidentiality_limit(&self) -> u64 {
        if self.suite == Suite::Chacha { u64::MAX } else { 1 << 23 }
    }

    fn integrity_limit(&self) -> u64 {
        if self.suite == Suite::Chacha { 1 << 36 } else { 1 << 52 }
    }
}

struct Header(aead::quic::HeaderProtectionKey);

impl Header {
    /// Masks or unmasks the first byte's low bits and the packet number (RFC 9001 5.4.1).
    fn xor(&self, pn_offset: usize, packet: &mut [u8], unmasking: bool) {
        let mask = self.0.new_mask(&packet[pn_offset + 4..pn_offset + 20]).expect("a 16-byte sample");
        let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        if unmasking {
            packet[0] ^= mask[0] & bits;
        }
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        if !unmasking {
            packet[0] ^= mask[0] & bits;
        }
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

impl HeaderKey for Header {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, true)
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, false)
    }

    fn sample_size(&self) -> usize {
        16
    }
}

/// What BoringSSL's callbacks leave for the session: handshake bytes to send at each level, each level's
/// secrets as they come, the alert of a failed handshake.
#[derive(Default)]
struct Callbacks {
    out: [Vec<u8>; 4],
    read: [Option<Secret>; 4],
    write: [Option<Secret>; 4],
    alert: Option<u8>,
}

fn index() -> c_int {
    static INDEX: OnceLock<c_int> = OnceLock::new();
    // SAFETY: a new ex_data index with no callbacks
    *INDEX.get_or_init(|| unsafe { btls_sys::SSL_get_ex_new_index(0, std::ptr::null_mut(), std::ptr::null_mut(), None, None) })
}

/// SAFETY: `ssl` is a session's, whose ex_data at index() is its Callbacks, alive as long as the SSL.
unsafe fn callbacks<'a>(ssl: *const btls_sys::SSL) -> &'a mut Callbacks {
    unsafe { &mut *(btls_sys::SSL_get_ex_data(ssl, index()) as *mut Callbacks) }
}

fn secret(cipher: *const btls_sys::SSL_CIPHER, secret: *const u8, len: usize) -> Option<Secret> {
    // SAFETY: BoringSSL hands a valid cipher and secret for the call
    let suite = Suite::of(unsafe { btls_sys::SSL_CIPHER_get_protocol_id(cipher) })?;
    Some(Secret { suite, bytes: unsafe { std::slice::from_raw_parts(secret, len) }.to_vec() })
}

unsafe extern "C" fn set_read_secret(ssl: *mut btls_sys::SSL, level: btls_sys::ssl_encryption_level_t, cipher: *const btls_sys::SSL_CIPHER, s: *const u8, len: usize) -> c_int {
    let Some(s) = secret(cipher, s, len) else { return 0 };
    unsafe { callbacks(ssl) }.read[level.0 as usize] = Some(s);
    1
}

unsafe extern "C" fn set_write_secret(ssl: *mut btls_sys::SSL, level: btls_sys::ssl_encryption_level_t, cipher: *const btls_sys::SSL_CIPHER, s: *const u8, len: usize) -> c_int {
    let Some(s) = secret(cipher, s, len) else { return 0 };
    unsafe { callbacks(ssl) }.write[level.0 as usize] = Some(s);
    1
}

unsafe extern "C" fn add_handshake_data(ssl: *mut btls_sys::SSL, level: btls_sys::ssl_encryption_level_t, data: *const u8, len: usize) -> c_int {
    unsafe { callbacks(ssl) }.out[level.0 as usize].extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    1
}

unsafe extern "C" fn flush_flight(_: *mut btls_sys::SSL) -> c_int {
    1
}

unsafe extern "C" fn send_alert(ssl: *mut btls_sys::SSL, _: btls_sys::ssl_encryption_level_t, alert: u8) -> c_int {
    unsafe { callbacks(ssl) }.alert = Some(alert);
    1
}

static METHOD: btls_sys::SSL_QUIC_METHOD = btls_sys::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

/// A client's QUIC TLS: the BoringSSL connection made for it (crate::tls::quic_ssl), used by one connect.
pub struct Client(Mutex<Option<btls::ssl::Ssl>>);

impl Client {
    pub fn new(ssl: btls::ssl::Ssl) -> Arc<Client> {
        Arc::new(Client(Mutex::new(Some(ssl))))
    }
}

impl crypto::ClientConfig for Client {
    fn start_session(self: Arc<Self>, version: u32, _server_name: &str, params: &TransportParameters) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != 1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let ssl = self.0.lock().unwrap().take().ok_or_else(|| ConnectError::InvalidServerName("this TLS connection was used".into()))?;
        Session::start(ssl, params).map(|s| Box::new(s) as Box<dyn crypto::Session>).map_err(ConnectError::InvalidServerName)
    }
}

struct Session {
    ssl: btls::ssl::Ssl,
    // after ssl: BoringSSL's callbacks write here until the SSL is freed
    callbacks: Box<Callbacks>,
    /// quinn's space: INITIAL, HANDSHAKE or APPLICATION
    level: usize,
    done: bool,
    /// the server's parameters and ALPN told to quinn
    ready: bool,
    /// the 1-RTT secrets (local, remote) of the last generation handed out
    one_rtt: Option<(Secret, Secret)>,
}

// SAFETY: the SSL and its callbacks are only touched through &mut self or &self's read-only calls
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    fn start(ssl: btls::ssl::Ssl, params: &TransportParameters) -> Result<Session, String> {
        let mut s = Session { ssl, callbacks: Box::default(), level: INITIAL, done: false, ready: false, one_rtt: None };
        let mut tp = Vec::new();
        params.write(&mut tp);
        let p = s.ssl.as_ptr();
        // SAFETY: p is s.ssl's; the callbacks' box outlives it (dropped after it)
        unsafe {
            btls_sys::SSL_set_ex_data(p, index(), &mut *s.callbacks as *mut Callbacks as *mut c_void);
            if btls_sys::SSL_set_quic_method(p, &METHOD) != 1 || btls_sys::SSL_set_quic_transport_params(p, tp.as_ptr(), tp.len()) != 1 {
                return Err("BoringSSL refused QUIC".into());
            }
            btls_sys::SSL_set_quic_use_legacy_codepoint(p, 0);
            btls_sys::SSL_set_connect_state(p);
        }
        s.step().map_err(|e| e.reason)?;
        Ok(s)
    }

    /// Runs the handshake (or the messages after it) as far as the data given allows.
    fn step(&mut self) -> Result<(), TransportError> {
        let p = self.ssl.as_ptr();
        // SAFETY: p is self.ssl's
        unsafe {
            if self.done {
                return if btls_sys::SSL_process_quic_post_handshake(p) == 1 { Ok(()) } else { Err(self.failed()) };
            }
            let r = btls_sys::SSL_do_handshake(p);
            if r == 1 {
                self.done = true;
                return Ok(());
            }
            if btls_sys::SSL_get_error(p, r) == btls_sys::SSL_ERROR_WANT_READ { Ok(()) } else { Err(self.failed()) }
        }
    }

    fn failed(&self) -> TransportError {
        let reason = format!("TLS: {}", btls::error::ErrorStack::get());
        // internal_error when BoringSSL sent no alert
        TransportError { code: TransportErrorCode::crypto(self.callbacks.alert.unwrap_or(80)), frame: None, reason }
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT).extract(dst_cid);
        let secret = |label: &[u8]| Secret { suite: Suite::Aes128, bytes: expand_label(&initial, label, 32) };
        let (client, server) = (secret(b"client in"), secret(b"server in"));
        if side.is_client() { keys(&client, &server) } else { keys(&server, &client) }
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.ready.then(|| Box::new(()) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !self.done
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let p = self.ssl.as_ptr();
        // SAFETY: p is self.ssl's; the data is copied by BoringSSL
        unsafe {
            if btls_sys::SSL_provide_quic_data(p, btls_sys::SSL_quic_read_level(p), buf.as_ptr(), buf.len()) != 1 {
                return Err(self.failed());
            }
        }
        self.step()?;
        // the server's EncryptedExtensions came with its Finished: the 1-RTT read secret is there
        if !self.ready && self.callbacks.read[APPLICATION].is_some() {
            self.ready = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let (mut ptr, mut len) = (std::ptr::null(), 0usize);
        // SAFETY: BoringSSL points into its own copy, valid while self.ssl lives
        unsafe { btls_sys::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut ptr, &mut len) };
        if len == 0 {
            return Ok(None);
        }
        let mut params = unsafe { std::slice::from_raw_parts(ptr, len) };
        TransportParameters::read(Side::Client, &mut params).map(Some).map_err(Into::into)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        buf.append(&mut self.callbacks.out[self.level]);
        let next = match self.level {
            INITIAL => HANDSHAKE,
            HANDSHAKE => APPLICATION,
            _ => return None,
        };
        let (local, remote) = (self.callbacks.write[next].clone()?, self.callbacks.read[next].clone()?);
        self.level = next;
        let keys = keys(&local, &remote);
        if next == APPLICATION {
            self.one_rtt = Some((local, remote));
        }
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (local, remote) = self.one_rtt.as_mut()?;
        *local = local.updated();
        *remote = remote.updated();
        Some(KeyPair { local: local.packet(), remote: remote.packet() })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else { return false };
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        let tag_start = pseudo.len() + tag_start;
        pseudo.extend_from_slice(payload);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_KEY).expect("16 bytes"));
        let (aad, tag) = pseudo.split_at_mut(tag_start);
        key.open_in_place(aead::Nonce::assume_unique_for_key(RETRY_NONCE), aead::Aad::from(&*aad), tag).is_ok()
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        // SAFETY: the buffers are valid for their lengths
        let ok = unsafe {
            btls_sys::SSL_export_keying_material(self.ssl.as_ptr(), output.as_mut_ptr(), output.len(), label.as_ptr().cast(), label.len(), context.as_ptr(), context.len(), 1)
        };
        if ok == 1 { Ok(()) } else { Err(ExportKeyingMaterialError) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9001 A.1 and A.2: the client's initial keys from its first destination connection ID, and the
    /// header protection of its Initial (only the parts this file computes).
    #[test]
    fn rfc_9001_initial_keys() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT).extract(&dcid);
        let client = Secret { suite: Suite::Aes128, bytes: expand_label(&initial, b"client in", 32) };
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&client.bytes), "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
        assert_eq!(hex(&client.label(b"quic key", 16)), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&client.label(b"quic iv", 12)), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&client.label(b"quic hp", 16)), "9f50449e04a0e810283a1e9933adedd2");
        // A.2: the sample d1b1c98dd7689fb8ec11d242b123dc9b masks c300000001 ... 00000002 into c000000001 ... 7b9aec34
        let mut packet = vec![0xc3, 0, 0, 0, 1, 0, 0, 0, 2];
        packet.extend_from_slice(&[0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b]);
        client.header().encrypt(5, &mut packet);
        assert_eq!(hex(&packet[..9]), "c0000000017b9aec34");
        client.header().decrypt(5, &mut packet);
        assert_eq!(hex(&packet[..9]), "c30000000100000002");
    }

    #[test]
    fn rfc_9001_key_update_and_chacha() {
        // A.5: the ChaCha20 secret's key, iv, hp and next generation
        let s = Secret { suite: Suite::Chacha, bytes: vec![0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b] };
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&s.label(b"quic key", 32)), "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
        assert_eq!(hex(&s.label(b"quic iv", 12)), "e0459b3474bdd0e44a41c144");
        assert_eq!(hex(&s.label(b"quic hp", 32)), "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
        assert_eq!(hex(&s.updated().bytes), "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9");
    }

    #[test]
    fn a_packet_round_trips() {
        let s = Secret { suite: Suite::Aes256, bytes: vec![7; 48] };
        let (sealer, opener) = (s.packet(), s.packet());
        let mut buf = b"head".to_vec();
        buf.extend_from_slice(b"payload");
        buf.extend_from_slice(&[0; 16]);
        sealer.encrypt(9, &mut buf, 4);
        let mut payload = BytesMut::from(&buf[4..]);
        opener.decrypt(9, &buf[..4], &mut payload).unwrap();
        assert_eq!(&payload[..], b"payload");
        let mut payload = BytesMut::from(&buf[4..]);
        assert!(opener.decrypt(10, &buf[..4], &mut payload).is_err(), "another packet number");
    }
}
