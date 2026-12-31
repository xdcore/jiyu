//! TLS that looks like a browser's: BoringSSL (btls, with the extension order, record size limit and
//! delegated credentials knobs, and Jiyu's patch in vendor/btls-sys), set up as each browser's ClientHello
//! is, so the hello is a browser library's own, not a copy of its bytes. The references are the uTLS
//! hellos the core sends for the same names (src/hellos/*.hex, written by uTLS); the tests compare them.

use btls::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, KeyShare, SslConnector, SslMethod, SslOptions, SslVerifyMode, SslVersion};
use btls::x509::X509;
use btls::x509::store::{X509Store, X509StoreBuilder};
use foreign_types::{ForeignType, ForeignTypeRef};
use futures_util::FutureExt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncRead, AsyncWrite};

pub type TlsStream<S> = tokio_btls::SslStream<S>;

/// One browser's ClientHello.
#[derive(Debug, PartialEq)]
pub struct Hello {
    pub name: &'static str,
    /// BoringSSL's cipher list; with `tls13` its TLS 1.3 suites first, in this order (Firefox's)
    ciphers: &'static str,
    tls13: bool,
    groups: &'static str,
    /// the key shares sent; empty is BoringSSL's (Chrome's): the first group, and X25519 after a hybrid
    key_shares: &'static [KeyShare],
    sigalgs: &'static [u16],
    /// Chrome's GREASE and shuffled extensions, else this fixed order (Firefox)
    order: &'static [u16],
    alpn: &'static [u8],
    /// ALPS for h2: Some(true) on its new codepoint (Chrome 133 and later)
    alps: Option<bool>,
    /// certificate compression: brotli (Chrome), or zlib, brotli and zstd (Firefox 148)
    compression: &'static [u16],
    /// GREASE ECH, with Firefox's fixed payload length when not 0
    ech: Option<u16>,
    /// Chrome 155's trust anchors and GREASE signature algorithm
    trust_anchors: bool,
    sct: bool,
    ticket: bool,
    psk_modes: bool,
    delegated_credentials: Option<&'static str>,
    record_size_limit: Option<u16>,
}

const CHROME_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:\
ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
const FIREFOX_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:\
ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:\
ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
// ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384,
// rsa_pkcs1_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha512
const CHROME_SIGALGS: &[u16] = &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
// ML-DSA 44, 65, 87 first (advertised only: vendor/btls-sys/patches/jiyu.patch)
const CHROME_155_SIGALGS: &[u16] = &[0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
const FIREFOX_SIGALGS: &[u16] = &[0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201];
const FIREFOX_DC: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1";
const H2_H1: &[u8] = b"\x02h2\x08http/1.1";
const BROTLI: &[u16] = &[2];
// sni, ems, renegotiation_info, groups, ec_point_formats, session_ticket, alpn, status_request,
// delegated_credentials, key_share, supported_versions, sigalgs, psk_key_exchange_modes, record_size_limit, ECH
const FIREFOX_ORDER: &[u16] = &[0, 23, 0xff01, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 0xfe0d];
// Firefox 148's: no session_ticket nor psk_key_exchange_modes, SCT and compress_certificate added
const FIREFOX_148_ORDER: &[u16] = &[0, 23, 0xff01, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, 0xfe0d];

const fn chrome(name: &'static str, groups: &'static str, alps_new: bool, ech: bool) -> Hello {
    Hello {
        name,
        ciphers: CHROME_CIPHERS,
        tls13: false,
        groups,
        key_shares: &[],
        sigalgs: CHROME_SIGALGS,
        order: &[],
        alpn: H2_H1,
        alps: Some(alps_new),
        compression: BROTLI,
        ech: if ech { Some(0) } else { None },
        trust_anchors: false,
        sct: true,
        ticket: true,
        psk_modes: true,
        delegated_credentials: None,
        record_size_limit: None,
    }
}

const fn firefox(name: &'static str, alpn: &'static [u8], ech: bool) -> Hello {
    Hello {
        name,
        ciphers: FIREFOX_CIPHERS,
        tls13: true,
        groups: "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
        key_shares: &[KeyShare::X25519, KeyShare::P256],
        sigalgs: FIREFOX_SIGALGS,
        order: FIREFOX_ORDER,
        alpn,
        alps: None,
        compression: &[],
        ech: if ech { Some(223) } else { None },
        trust_anchors: false,
        sct: false,
        ticket: true,
        psk_modes: true,
        delegated_credentials: Some(FIREFOX_DC),
        record_size_limit: Some(0x4001),
    }
}

const PQ_DRAFT: &str = "X25519Kyber768Draft00:X25519:P-256:P-384";
const MLKEM: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// Chrome 114 to 155 and Firefox 102 to 148, as uTLS has them. The PSK ones are their hellos without a
/// session to resume: no pre_shared_key, as the browser's first connection.
pub const HELLOS: [Hello; 12] = [
    Hello { sigalgs: CHROME_155_SIGALGS, trust_anchors: true, ..chrome("hellochrome_155", MLKEM, true, true) },
    chrome("hellochrome_133", MLKEM, true, true),
    chrome("hellochrome_131", MLKEM, false, true),
    chrome("hellochrome_120_pq", PQ_DRAFT, false, true),
    chrome("hellochrome_120", "X25519:P-256:P-384", false, true),
    chrome("hellochrome_115_pq_psk", PQ_DRAFT, false, false),
    chrome("hellochrome_115_pq", PQ_DRAFT, false, false),
    chrome("hellochrome_114_padding_psk_shuf", "X25519:P-256:P-384", false, false),
    Hello {
        groups: "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
        key_shares: &[KeyShare::X25519_MLKEM768, KeyShare::X25519, KeyShare::P256],
        order: FIREFOX_148_ORDER,
        compression: &[1, 2, 3],
        sct: true,
        ticket: false,
        psk_modes: false,
        ..firefox("hellofirefox_148", H2_H1, true)
    },
    firefox("hellofirefox_120", H2_H1, true),
    firefox("hellofirefox_105", H2_H1, false),
    firefox("hellofirefox_102", b"\x02h2", false),
];

/// The hello a `tls-fingerprint` setting names: the core's names (sing-box's short ones, Xray's hello
/// names, in any case). Auto (""), and a name the core no longer has (Safari, iOS, random and the like:
/// it keeps only these), are this system's browser, as the core's systemFingerprint: Firefox on Linux,
/// Chrome elsewhere.
pub fn hello(name: &str) -> &'static Hello {
    let name = name.to_ascii_lowercase();
    let name = match name.as_str() {
        "chrome" | "hellochrome_auto" | "chrome_psk" | "chrome_psk_shuffle" | "chrome_padding_psk_shuffle" | "chrome_pq" | "chrome_pq_psk" => "hellochrome_155",
        "firefox" | "hellofirefox_auto" => "hellofirefox_148",
        other => other,
    };
    let auto = if cfg!(target_os = "linux") { "hellofirefox_148" } else { "hellochrome_155" };
    let find = |name: &str| HELLOS.iter().find(|h| h.name == name);
    find(name).or_else(|| find(auto)).expect("Auto's hello is in HELLOS")
}

/// What web requests with no User-Agent of their own say they are
static AGENT: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// The settings' own, else that of the browser their fingerprint is of: a hello of Firefox's with a request of Chrome's is no browser's.
fn agent_of(settings: &serde_json::Value) -> String {
    // it goes in a header
    let own: String = settings["user-agent"].as_str().unwrap_or("").chars().filter(|c| matches!(c, ' '..='~')).collect();
    match own.trim() {
        "" => hello(settings["tls-fingerprint"].as_str().unwrap_or("")).user_agent(),
        own => own.into(),
    }
}

/// This process's requests go by these settings' User-Agent.
pub fn set(settings: &serde_json::Value) {
    *AGENT.write().unwrap() = Some(agent_of(settings).into());
}

pub fn user_agent() -> Arc<str> {
    AGENT.read().unwrap().clone().unwrap_or_else(|| hello("").user_agent().into())
}

/// What Chrome sends beside its User-Agent; nothing for another's.
pub fn client_hints(agent: &str) -> Vec<(&'static str, String)> {
    let major = || agent.strip_suffix("Safari/537.36")?.split_once(" Chrome/")?.1.split('.').next()?.parse::<usize>().ok();
    let Some(major) = major() else { return vec![] };
    // Chromium's GetGreasedUserAgentBrandVersion and ShuffleBrandList
    let odd = |i: usize| [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"][i % 11];
    let brands = [format!("\"Not{}A{}Brand\";v=\"{}\"", odd(major), odd(major + 1), ["8", "99", "24"][major % 3]), format!("\"Chromium\";v=\"{major}\""), format!("\"Google Chrome\";v=\"{major}\"")];
    let order = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]][major % 6];
    let mut placed = [""; 3];
    brands.iter().zip(order).for_each(|(brand, at)| placed[at] = brand);
    let system = ["Windows", "Android", "Mac OS X"].into_iter().find(|s| agent.contains(s)).map_or("Linux", |s| if s == "Mac OS X" { "macOS" } else { s });
    vec![("Sec-CH-UA", placed.join(", ")), ("Sec-CH-UA-Mobile", format!("?{}", u8::from(agent.contains(" Mobile ")))), ("Sec-CH-UA-Platform", format!("\"{system}\""))]
}

impl Hello {
    /// The browser's on this system, whose TCP the connections have.
    pub fn user_agent(&self) -> String {
        let major = self.name.split('_').nth(1).unwrap_or_default();
        let (system, phone) = if cfg!(target_os = "android") { ("Linux; Android 10; K", " Mobile") } else if cfg!(windows) { ("Windows NT 10.0; Win64; x64", "") } else { ("X11; Linux x86_64", "") };
        match self.name.starts_with("hellofirefox") {
            true if phone.is_empty() => format!("Mozilla/5.0 ({system}; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"),
            true => format!("Mozilla/5.0 (Android 16; Mobile; rv:{major}.0) Gecko/{major}.0 Firefox/{major}.0"),
            false => format!("Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0{phone} Safari/537.36"),
        }
    }

    /// Err: the browser has no ECH, so no hello of its can carry one.
    pub fn takes_ech(&self) -> Result<(), String> {
        let name = self.name.trim_start_matches("hello").replace('_', " ");
        self.ech.map(drop).ok_or(format!("ECH: the fingerprint {name} has none. Pick a newer one or Auto in Settings > uTLS, or turn ECH off"))
    }
}

struct Brotli;
struct Zlib;
struct Zstd;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut &input[..], output)
    }
}

impl CertificateCompressor for Zlib {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        io::copy(&mut flate2::read::ZlibDecoder::new(input), output).map(|_| ())
    }
}

impl CertificateCompressor for Zstd {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZSTD;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(input).map_err(io::Error::other)?;
        io::copy(&mut decoder, output).map(|_| ())
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("TLS: {e}"))
}

/// A handshake to `server_name` over `stream` as `hello`, its certificate not checked: Proton's Stealth,
/// whose WireGuard handshake authenticates.
pub async fn connect_unverified<S>(stream: S, server_name: &str, hello: &Hello) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    handshake(stream, server_name, hello, Verify::Nothing, None, None).await
}

/// A handshake to `server_name` over `stream` as `hello`, its certificate checked against the system's roots.
pub async fn connect<S>(stream: S, server_name: &str, hello: &Hello) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    handshake(stream, server_name, hello, Verify::Roots, None, None).await
}

/// The same, one that `own` signed taken too: MHR's, which ends the TLS of what goes through this device's own connection.
pub(crate) async fn connect_own<S>(stream: S, server_name: &str, hello: &Hello, own: Option<X509>) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    handshake(stream, server_name, hello, own.map_or(Verify::Roots, Verify::Own), None, None).await
}

/// A handshake as `hello` with this client certificate, the server's certificate taken only with the
/// public key `pinned` (SubjectPublicKeyInfo DER, or its SHA-256, or several of those; None: any), as WARP's MASQUE pins
/// Cloudflare's edge;
/// `ech`: an ECHConfigList to hide the server name in.
pub async fn connect_pinned_or_any<S>(stream: S, server_name: &str, hello: &Hello, pinned: Option<&[u8]>, identity: &Identity, ech: Option<&[u8]>) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    let verify = pinned.map_or(Verify::Nothing, |k| Verify::Pinned(k.to_vec()));
    handshake(stream, server_name, hello, verify, Some(identity), ech).await
}

/// How the server's certificate is checked.
enum Verify {
    Nothing,
    Roots,
    /// the roots, and this one
    Own(X509),
    /// of a site by this name, whatever the hello's
    Named(String),
    Pinned(Vec<u8>),
    /// the certificate itself is one of these (SHA-256)
    Certificate(Vec<[u8; 32]>),
}

/// A client certificate and its key.
pub struct Identity {
    pub cert: X509,
    pub key: btls::pkey::PKey<btls::pkey::Private>,
}

impl Identity {
    /// A self-signed certificate of an EC key (SEC1 DER), good for a day, as WARP's client makes one
    /// (usque GenerateCert: serial 0, no names).
    pub fn self_signed(ec_der: &[u8]) -> io::Result<Identity> {
        use btls::asn1::Asn1Time;
        use btls::bn::BigNum;
        use btls::x509::{X509Builder, X509NameBuilder};
        let key = btls::pkey::PKey::from_ec_key(btls::ec::EcKey::private_key_from_der(ec_der).map_err(other)?).map_err(other)?;
        let mut b = X509Builder::new().map_err(other)?;
        b.set_version(2).map_err(other)?;
        let serial = BigNum::from_u32(0).and_then(|n| n.to_asn1_integer()).map_err(other)?;
        let (from, to) = (Asn1Time::days_from_now(0).map_err(other)?, Asn1Time::days_from_now(1).map_err(other)?);
        b.set_serial_number(&serial).map_err(other)?;
        b.set_not_before(&from).map_err(other)?;
        b.set_not_after(&to).map_err(other)?;
        let empty = X509NameBuilder::new().map_err(other)?.build();
        b.set_subject_name(&empty).map_err(other)?;
        b.set_issuer_name(&empty).map_err(other)?;
        b.set_pubkey(&key).map_err(other)?;
        b.sign(&key, btls::hash::MessageDigest::sha256()).map_err(other)?;
        Ok(Identity { cert: b.build(), key })
    }
}

#[cfg(test)]
static TEST_ROOTS: std::sync::Mutex<Vec<X509>> = std::sync::Mutex::new(Vec::new());

/// A root the tests' local servers' certificates chain to, trusted with the system's.
#[cfg(test)]
pub fn trust_for_tests(root: X509) {
    TEST_ROOTS.lock().unwrap().push(root);
}

/// The system's root certificates, read once: reading them for each handshake took far longer than the handshake.
fn roots() -> io::Result<X509Store> {
    static ROOTS: std::sync::OnceLock<X509Store> = std::sync::OnceLock::new();
    #[cfg(test)]
    if !TEST_ROOTS.lock().unwrap().is_empty() {
        return store([system_roots().unwrap_or_default(), TEST_ROOTS.lock().unwrap().clone()].concat());
    }
    if let Some(roots) = ROOTS.get() {
        return Ok((**roots).to_owned());
    }
    let read = store(system_roots()?)?;
    Ok((**ROOTS.get_or_init(|| read)).to_owned())
}

fn store(roots: Vec<X509>) -> io::Result<X509Store> {
    let mut store = X509StoreBuilder::new().map_err(other)?;
    for root in roots {
        store.add_cert(root).map_err(other)?;
    }
    Ok(store.build())
}

/// Windows has those the user added and the few it has needed so far, as it gets each when it first wants it: Mozilla's beside them.
#[cfg(windows)]
fn system_roots() -> io::Result<Vec<X509>> {
    let mozillas = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|der| der.to_vec());
    Ok(crate::windows::roots().into_iter().chain(mozillas).filter_map(|der| X509::from_der(&der).ok()).collect())
}

/// The bundle SSL_CERT_FILE names, or the distribution's; Android has a file for each.
#[cfg(unix)]
fn system_roots() -> io::Result<Vec<X509>> {
    #[cfg(target_os = "android")]
    for directory in ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"] {
        let Ok(entries) = std::fs::read_dir(directory) else { continue };
        let roots: Vec<_> = entries.flatten()
            .filter_map(|file| std::fs::read(file.path()).ok())
            .filter_map(|pem| X509::from_pem(&pem).ok())
            .collect();
        if !roots.is_empty() {
            return Ok(roots);
        }
    }
    let path = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from).into_iter().chain(
        ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"].map(std::path::PathBuf::from),
    );
    for path in path {
        if let Ok(pem) = std::fs::read(&path) {
            return X509::stack_from_pem(&pem).map_err(other);
        }
    }
    Err(other("no root certificates on this system"))
}

// Chrome 155's trust anchor IDs (uTLS chrome155TrustAnchorIDs)
const TRUST_ANCHORS: [&[u8]; 28] = [
    &[0x82, 0xdf, 0x13, 0x02, 0x01], &[0x82, 0xdf, 0x13, 0x02, 0x06], &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e], &[0x82, 0xdf, 0x13, 0x02, 0x0f], &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13], &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07], &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09], &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b], &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d], &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01], &[0xd6, 0x79, 0x09, 0x04], &[0xd6, 0x79, 0x09, 0x05], &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07], &[0xd6, 0x79, 0x09, 0x08], &[0xd6, 0x79, 0x09, 0x0a], &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c], &[0xd6, 0x79, 0x09, 0x0d], &[0xd6, 0x79, 0x09, 0x0f],
];

async fn handshake<S>(stream: S, server_name: &str, h: &Hello, verify: Verify, identity: Option<&Identity>, ech: Option<&[u8]>) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    shake(ssl(server_name, h, verify, identity, false, ech, None)?, stream).await
}

async fn shake<S>(ssl: btls::ssl::Ssl, stream: S) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    let mut tls = TlsStream::new(ssl, stream).map_err(other)?;
    match Pin::new(&mut tls).connect().await {
        Ok(()) => Ok(tls),
        Err(e) if ech_rejected(&e) => Err(io::Error::other(EchRejected(tls.ssl().get_ech_retry_configs().map(<[u8]>::to_vec)))),
        Err(e) => Err(other(e)),
    }
}

/// A QUIC handshake's TLS as `hello` (crate::quic drives it): TLS 1.3 only, ALPN h3, no ALPS (h2's) or
/// record size limit, the client certificate and pinned key as connect_pinned_or_any's.
pub fn quic_ssl(server_name: &str, hello: &Hello, pinned: Option<&[u8]>, identity: &Identity, ech: Option<&[u8]>) -> io::Result<btls::ssl::Ssl> {
    let verify = pinned.map_or(Verify::Nothing, |k| Verify::Pinned(k.to_vec()));
    ssl(server_name, hello, verify, Some(identity), true, ech, None)
}

/// A QUIC handshake's TLS as `hello` offering `alpn` (wire format), the certificate checked against the
/// system's roots: an ordinary server's.
pub fn quic_ssl_checked(server_name: &str, hello: &Hello, alpn: &[u8]) -> io::Result<btls::ssl::Ssl> {
    ssl(server_name, hello, Verify::Roots, None, true, None, Some(alpn))
}

/// A QUIC handshake's TLS as `hello` to an HTTP/3 server; `insecure` and `ech` as connect_alpn's.
pub fn quic_ssl_to(server_name: &str, hello: &Hello, insecure: bool, ech: Option<&[u8]>) -> io::Result<btls::ssl::Ssl> {
    ssl(server_name, hello, if insecure { Verify::Nothing } else { Verify::Roots }, None, true, ech, Some(b"\x02h3"))
}

/// A QUIC handshake's TLS to a proxy of any `alpn` (wire format), as `tls` has it; its name left out of the hello when
/// `named` is not.
pub fn quic_ssl_as(tls: &crate::v2ray::Tls, alpn: &[u8], named: bool) -> io::Result<btls::ssl::Ssl> {
    let verify = match tls {
        t if !t.pins.is_empty() => Verify::Certificate(t.pins.clone()),
        t if t.insecure => Verify::Nothing,
        _ => Verify::Roots,
    };
    let made = ssl(&tls.server_name, tls.hello, verify, None, true, tls.ech.as_ref().map(crate::ech::Key::list).as_deref(), Some(alpn))?;
    if !named {
        // SAFETY: an SSL of ours; no name is sent, the certificate's is still checked
        unsafe { btls_sys::SSL_set_tlsext_host_name(made.as_ptr(), std::ptr::null()) };
    }
    Ok(made)
}

/// TLS to a proxy's server as `tls` has it, for the caller to run.
pub(crate) fn proxy_ssl(tls: &crate::v2ray::Tls) -> io::Result<btls::ssl::Ssl> {
    let verify = match tls {
        t if !t.pins.is_empty() => Verify::Certificate(t.pins.clone()),
        t if t.insecure => Verify::Nothing,
        _ => Verify::Roots,
    };
    ssl(&tls.server_name, tls.hello, verify, None, false, tls.ech.as_ref().map(crate::ech::Key::list).as_deref(), None)
}

/// connect's handshake offering only HTTP/1.1 in its ALPN: a server that would take h2 speaks 1.1.
pub async fn connect_http1<S>(stream: S, server_name: &str, hello: &Hello) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    connect_alpn(stream, server_name, hello, false, Some(b"\x08http/1.1"), None).await
}

/// A handshake as `hello` offering `alpn` (wire format; None: the hello's own), the certificate
/// checked against the system's roots, or not at all when `insecure` (a proxy's own setting); `ech`: an
/// ECHConfigList to hide the server name in.
pub async fn connect_alpn<S>(stream: S, server_name: &str, hello: &Hello, insecure: bool, alpn: Option<&[u8]>, ech: Option<&[u8]>) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    shake(ssl(server_name, hello, if insecure { Verify::Nothing } else { Verify::Roots }, None, false, ech, alpn)?, stream).await
}

/// One whose certificate is of `named`, whatever name the hello has.
pub(crate) async fn connect_named<S>(stream: S, server_name: &str, named: &str, hello: &Hello, alpn: Option<&[u8]>) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    shake(ssl(server_name, hello, Verify::Named(named.into()), None, false, None, alpn)?, stream).await
}

/// A handshake's TLS as `hello`, its certificate for the caller to check (crate::reality).
pub(crate) fn unverified_ssl(server_name: &str, hello: &Hello) -> io::Result<btls::ssl::Ssl> {
    ssl(server_name, hello, Verify::Nothing, None, false, None, None)
}

/// The random its ClientHello has.
pub(crate) fn set_random(ssl: &mut btls::ssl::Ssl, random: &[u8; 32]) {
    // SAFETY: an SSL of ours, which copies the 32 bytes
    unsafe { btls_sys::SSL_set_client_random(ssl.as_ptr(), random.as_ptr()) };
}

/// A ClientHello's record as `hello`, for no connection (crate::spoof's fake one).
pub(crate) fn client_hello(server_name: &str, hello: &Hello) -> io::Result<Vec<u8>> {
    let (near, mut far) = tokio::io::duplex(1 << 14);
    let mut tls = TlsStream::new(unverified_ssl(server_name, hello)?, near).map_err(other)?;
    // it waits for an answer once it has written the hello. Unconstrained: memory is always ready, but tokio says it is not to a task that
    // has done much in this turn, as one that opens many connections
    let _ = tokio::task::unconstrained(Pin::new(&mut tls).connect()).now_or_never();
    let mut record = vec![0; 1 << 14];
    let n = tokio::task::unconstrained(tokio::io::AsyncReadExt::read(&mut far, &mut record)).now_or_never().ok_or_else(|| other("no ClientHello"))??;
    record.truncate(n);
    Ok(record)
}

/// The server took no ECH from the config offered; with the configs it has now, where it told them.
#[derive(Debug)]
struct EchRejected(Option<Vec<u8>>);

impl std::fmt::Display for EchRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ECH: the server refused it (ECH_REJECTED)")
    }
}

impl std::error::Error for EchRejected {}

/// The ECH configs that a server which refused the one offered has now: the caller tries again with them.
pub(crate) fn ech_now(e: &io::Error) -> Option<&Vec<u8>> {
    e.get_ref()?.downcast_ref::<EchRejected>()?.0.as_ref()
}

/// The server took no ECH from the config offered (BoringSSL's ECH_REJECTED): the caller tries without.
pub fn ech_rejected(e: &impl std::fmt::Display) -> bool {
    e.to_string().contains("ECH_REJECTED")
}

fn ssl(server_name: &str, h: &Hello, verify: Verify, identity: Option<&Identity>, quic: bool, ech: Option<&[u8]>, alpn: Option<&[u8]>) -> io::Result<btls::ssl::Ssl> {
    let refused = |what: &str| other(format!("BoringSSL refused {}'s {what}", h.name));
    let chrome = h.order.is_empty();
    // bare: the other reads the system's roots again, each time
    let mut b = SslConnector::bare_builder(SslMethod::tls()).map_err(other)?;
    b.set_min_proto_version(Some(if quic { SslVersion::TLS1_3 } else { SslVersion::TLS1_2 })).map_err(other)?;
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).map_err(other)?;
    b.set_preserve_tls13_cipher_list(h.tls13);
    b.set_cipher_list(h.ciphers).map_err(other)?;
    b.set_curves_list(h.groups).map_err(other)?;
    b.set_grease_enabled(chrome);
    b.set_permute_extensions(chrome);
    if !chrome {
        // the hello's order; BoringSSL puts any extension it does not list after these
        unsafe {
            if btls_sys::SSL_CTX_set_extension_order(b.as_ptr(), h.order.as_ptr(), h.order.len() as _) != 1 {
                return Err(refused("extension order"));
            }
        }
    }
    b.enable_ocsp_stapling();
    if h.sct {
        b.enable_signed_cert_timestamps();
    }
    if !h.ticket {
        b.set_options(SslOptions::NO_TICKET);
    }
    b.set_alpn_protos(alpn.unwrap_or(if quic { b"\x02h3" } else { h.alpn })).map_err(other)?;
    for algorithm in h.compression {
        match algorithm {
            1 => b.add_certificate_compression_algorithm(Zlib),
            2 => b.add_certificate_compression_algorithm(Brotli),
            _ => b.add_certificate_compression_algorithm(Zstd),
        }
        .map_err(other)?;
    }
    if let Some(sigalgs) = h.delegated_credentials {
        b.set_delegated_credentials(sigalgs).map_err(other)?;
    }
    if let Some(limit) = h.record_size_limit.filter(|_| !quic) {
        b.set_record_size_limit(limit);
    }
    let named = match &verify {
        Verify::Roots | Verify::Own(_) => Some(server_name.to_string()),
        Verify::Named(name) => Some(name.clone()),
        _ => None,
    };
    match verify {
        Verify::Roots | Verify::Named(_) => {
            b.set_verify_cert_store(roots()?).map_err(other)?;
            b.set_verify(SslVerifyMode::PEER);
        }
        Verify::Own(own) => {
            b.set_verify_cert_store(store([system_roots()?, vec![own]].concat())?).map_err(other)?;
            b.set_verify(SslVerifyMode::PEER);
        }
        Verify::Nothing => b.set_verify(SslVerifyMode::NONE),
        Verify::Certificate(hashes) => b.set_verify_callback(SslVerifyMode::PEER, move |_, ctx| {
            ctx.error_depth() > 0 || ctx.current_cert().and_then(|c| c.digest(btls::hash::MessageDigest::sha256()).ok()).is_some_and(|d| hashes.iter().any(|h| h[..] == d[..]))
        }),
        // the leaf's key is the one; the chain above it is not asked about
        Verify::Pinned(pinned) => b.set_verify_callback(SslVerifyMode::PEER, move |_, ctx| {
            ctx.error_depth() > 0 || ctx.current_cert().and_then(|c| c.public_key().ok()).and_then(|k| k.public_key_to_der().ok()).is_some_and(|k| k == pinned || pinned.chunks(32).any(|hash| ring::digest::digest(&ring::digest::SHA256, &k).as_ref() == hash))
        }),
    }
    if let Some(id) = identity {
        b.set_certificate(&id.cert).map_err(other)?;
        b.set_private_key(&id.key).map_err(other)?;
    }
    unsafe {
        let ctx = b.as_ptr();
        if btls_sys::SSL_CTX_set_verify_algorithm_prefs(ctx, h.sigalgs.as_ptr(), h.sigalgs.len()) != 1 {
            return Err(refused("signature algorithms"));
        }
        if h.trust_anchors {
            let anchors: Vec<u8> = TRUST_ANCHORS.iter().flat_map(|id| [&[id.len() as u8][..], id].concat()).collect();
            if btls_sys::SSL_CTX_set1_requested_trust_anchors(ctx, anchors.as_ptr(), anchors.len()) != 1 {
                return Err(refused("trust anchors"));
            }
        }
    }
    let mut config = b.build().configure().map_err(other)?;
    // set below: the name to check may be another than the hello's
    config.set_verify_hostname(false);
    if let Some(name) = named {
        let param = config.verify_param_mut();
        param.set_hostflags(btls::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
        match name.parse() { Ok(ip) => param.set_ip(ip), Err(_) => param.set_host(&name) }.map_err(other)?;
    }
    if let Some(payload) = h.ech {
        config.set_enable_ech_grease(true);
        unsafe { btls_sys::SSL_set_ech_grease_payload_len(config.as_ptr(), payload) };
    }
    // AES first, as uTLS's Chrome on any machine; Firefox's GREASE ECH takes AES-GCM or ChaCha20 at random, as uTLS's
    config.set_aes_hw_override(chrome || random_bit());
    if !h.key_shares.is_empty() {
        config.set_client_key_shares(h.key_shares).map_err(other)?;
    }
    unsafe {
        let ssl = config.as_ptr();
        btls_sys::SSL_set_omit_psk_key_exchange_modes(ssl, (!h.psk_modes).into());
        btls_sys::SSL_set_grease_sigalgs(ssl, h.trust_anchors.into());
        if let Some(new_codepoint) = h.alps.filter(|_| !quic) {
            if btls_sys::SSL_add_application_settings(ssl, b"h2".as_ptr(), 2, std::ptr::null(), 0) != 1 {
                return Err(refused("ALPS"));
            }
            btls_sys::SSL_set_alps_use_new_codepoint(ssl, new_codepoint.into());
        }
    }
    let ssl = config.into_ssl(server_name).map_err(other)?;
    if let Some(list) = ech {
        if unsafe { btls_sys::SSL_set1_ech_config_list(ssl.as_ptr(), list.as_ptr(), list.len()) } != 1 {
            return Err(other("the ECH config does not parse"));
        }
    }
    Ok(ssl)
}

fn random_bit() -> bool {
    let mut b = [0u8];
    let _ = getrandom::fill(&mut b);
    b[0] & 1 == 1
}

#[cfg(test)]
mod tests {
    use super::{HELLOS, Hello, agent_of, client_hints, connect_unverified, hello};
    use tokio::io::AsyncReadExt;

    /// The User-Agent is the fingerprint's browser's, till the user says another.
    #[test]
    fn a_request_is_of_the_hellos_browser() {
        let of = |fingerprint: &str, own: &str| agent_of(&serde_json::json!({"tls-fingerprint": fingerprint, "user-agent": own}));
        for h in &HELLOS {
            let (agent, major) = (h.user_agent(), h.name.split('_').nth(1).unwrap());
            assert!(agent.contains(&format!("{}/{major}.0", if h.name.contains("firefox") { "Firefox" } else { "Chrome" })), "{agent}");
            assert_eq!(client_hints(&agent).is_empty(), h.name.contains("firefox"));
        }
        assert_eq!(of("", ""), hello("").user_agent());
        assert_ne!(of("hellochrome_155", ""), of("hellofirefox_148", " "));
        assert_eq!((of("hellochrome_155", " me/1\r\nX: y ").as_str(), of("hellofirefox_148", "me").as_str()), ("me/1X: y", "me"), "the user's stays, and is one line");
        // as these versions' own, and Xray's of 144
        let brands = |major: u32| client_hints(&format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"));
        assert_eq!(brands(144), [("Sec-CH-UA", r#""Not(A:Brand";v="8", "Chromium";v="144", "Google Chrome";v="144""#.to_string()), ("Sec-CH-UA-Mobile", "?0".into()), ("Sec-CH-UA-Platform", r#""Windows""#.into())]);
        assert_eq!(brands(131)[0].1, r#""Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24""#);
        assert_eq!(brands(133)[0].1, r#""Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133""#);
        assert!(client_hints("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0").is_empty(), "another browser's brands");
    }

    /// The ClientHello the client sends: its record, read on a local listener that never answers.
    async fn sent(h: &'static Hello) -> Vec<u8> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let _ = connect_unverified(stream, "www.example.com", h).await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 5];
        server.read_exact(&mut header).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        server.read_exact(&mut body).await.unwrap();
        client.abort();
        [header.to_vec(), body].concat()
    }

    fn reference(name: &str) -> Vec<u8> {
        // HELLOS: their folder, where the tests run on another computer than the one that built them
        let folder = std::env::var("HELLOS").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/src/hellos").into());
        let path = format!("{folder}/{}.hex", name.trim_start_matches("hello"));
        let hex = std::fs::read_to_string(path).unwrap();
        (0..hex.trim().len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn u16_at(b: &[u8], i: usize) -> u16 {
        u16::from_be_bytes([b[i], b[i + 1]])
    }

    fn grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
    }

    /// A list of u16 with GREASE values as 0x0a0a.
    fn u16s(b: &[u8]) -> Vec<u16> {
        b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).map(|v| if grease(v) { 0x0a0a } else { v }).collect()
    }

    /// What of a hello is the browser's, the random parts left out: the versions, the session ID's length,
    /// the cipher suites, the extensions (in order, or sorted for a shuffled hello) and their bodies, a key
    /// share's group and length, the ECH GREASE's suite and payload length, the padding's length.
    fn shape(record: &[u8], shuffled: bool) -> Vec<String> {
        assert_eq!(record[0], 22, "a handshake record");
        let h = &record[5..];
        assert_eq!(h[0], 1, "a ClientHello");
        let mut out = vec![format!("record {:02x}{:02x} hello {:02x}{:02x} session id {}", record[1], record[2], h[4], h[5], h[38])];
        let mut i = 4 + 2 + 32 + 1 + usize::from(h[38]);
        let n = usize::from(u16_at(h, i));
        out.push(format!("ciphers {:04x?}", u16s(&h[i + 2..i + 2 + n])));
        i += 2 + n;
        out.push(format!("compression {:02x?}", &h[i..i + 1 + usize::from(h[i])]));
        i += 1 + usize::from(h[i]);
        let end = i + 2 + usize::from(u16_at(h, i));
        i += 2;
        let mut extensions = Vec::new();
        while i < end {
            let kind = u16_at(h, i);
            let body = &h[i + 4..i + 4 + usize::from(u16_at(h, i + 2))];
            i += 4 + body.len();
            let kind = if grease(kind) { 0x0a0a } else { kind };
            let body = match kind {
                10 | 13 => format!("{:04x?}", u16s(&body[2..])),
                43 => format!("{:04x?}", u16s(&body[1..])),
                51 => {
                    let (mut shares, mut j) = (Vec::new(), 2);
                    while j < body.len() {
                        let n = usize::from(u16_at(body, j + 2));
                        shares.push(format!("{:04x}:{n}", u16s(&body[j..j + 2])[0]));
                        j += 4 + n;
                    }
                    shares.join(" ")
                }
                // kdf, AEAD (AES-128-GCM or ChaCha20), the enc's and the payload's lengths
                0xfe0d => format!("kdf {:04x} aead {} enc {} payload {}", u16_at(body, 1), if [1, 3].contains(&u16_at(body, 3)) { "ok" } else { "?" }, u16_at(body, 6), body.len() - 42),
                21 => format!("{} zeros", body.iter().filter(|b| **b == 0).count()),
                _ => body.iter().map(|b| format!("{b:02x}")).collect(),
            };
            extensions.push(format!("{kind:04x} {body}"));
        }
        if shuffled {
            // GREASE first and last, padding after it; between them any order
            let last = extensions.iter().rposition(|e| e.starts_with("0a0a")).unwrap();
            extensions[1..last].sort();
        }
        out.extend(extensions);
        out
    }

    #[tokio::test]
    async fn each_hello_is_utls_s() {
        for h in &HELLOS {
            let shuffled = h.order.is_empty();
            let mut want = shape(&reference(h.name), shuffled);
            let mut got = shape(&sent(h).await, shuffled);
            // Chrome's GREASE ECH payload is one of BoringSSL's four lengths, uTLS's too
            for shape in [&mut want, &mut got] {
                for line in shape.iter_mut().filter(|l| l.starts_with("fe0d") && h.ech == Some(0)) {
                    let payload: usize = line.rsplit(' ').next().unwrap().parse().unwrap();
                    assert!([144, 176, 208, 240].contains(&payload), "{}: {line}", h.name);
                    *line = line.replace(&format!("payload {payload}"), "payload chrome's");
                }
            }
            if h.ech == Some(0) {
                // a short ECH payload can leave the hello under 512 bytes, which BoringSSL pads, as Chrome itself; uTLS never
                got.retain(|line| !line.starts_with("0015"));
            }
            assert_eq!(got, want, "{}", h.name);
        }
    }

    #[tokio::test]
    async fn chrome_shuffles_its_extensions() {
        let order = |record: Vec<u8>| shape(&record, false);
        let h = hello("chrome");
        assert_ne!(order(sent(h).await), order(sent(h).await));
    }

    /// More of them in one turn of a task than tokio lets it read and write.
    #[tokio::test]
    async fn many_hellos_at_once() {
        for _ in 0..200 {
            super::client_hello("a.test", hello("chrome")).unwrap();
        }
    }

    #[test]
    fn names_reach_their_hellos() {
        assert_eq!(hello("chrome").name, "hellochrome_155");
        assert_eq!(hello("HelloChrome_120").name, "hellochrome_120");
        assert_eq!(hello("chrome_pq").name, "hellochrome_155");
        assert_eq!(hello("firefox").name, "hellofirefox_148");
        let auto = if cfg!(windows) { "hellochrome_155" } else { "hellofirefox_148" };
        assert_eq!(hello("").name, auto, "Auto on Linux is Firefox, as the core's");
        for gone in ["hellochrome_112_psk_shuf", "safari", "random", "hellogolang"] {
            assert_eq!(hello(gone).name, auto, "{gone}: no longer the core's, so Auto");
        }
    }
}
