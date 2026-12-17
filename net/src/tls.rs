//! TLS that is Chrome's: BoringSSL, the library Chrome itself runs, set up as Chrome 155 sets it
//! (net/socket/ssl_client_socket_impl.cc), so its ClientHello is Chrome's own, not a copy of it.
//! uTLS's HelloChrome_155 is the reference the tests compare it to.

use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use foreign_types::ForeignTypeRef;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};

pub type TlsStream<S> = tokio_boring::SslStream<S>;

const CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:\
ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";
// ML-DSA 44, 65, 87, then ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256,
// ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384, rsa_pkcs1_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha512
const SIGALGS: [u16; 11] = [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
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

/// Brotli, the one certificate compression Chrome offers.
struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut &input[..], output)
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Chrome TLS: {e}"))
}

/// A Chrome handshake to `server_name` over `stream`, its certificate not checked: Proton's Stealth,
/// whose WireGuard handshake authenticates.
pub async fn connect_unverified<S>(stream: S, server_name: &str) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    handshake(stream, server_name, false).await
}

/// A Chrome handshake to `server_name` over `stream`, its certificate checked against the system's roots.
pub async fn connect<S>(stream: S, server_name: &str) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    handshake(stream, server_name, true).await
}

/// The system's root certificates: the bundle SSL_CERT_FILE names, or the distribution's.
fn roots() -> io::Result<Vec<X509>> {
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

async fn handshake<S>(stream: S, server_name: &str, verify: bool) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug,
{
    let mut b = SslConnector::builder(SslMethod::tls()).map_err(other)?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2)).map_err(other)?;
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).map_err(other)?;
    b.set_cipher_list(CIPHERS).map_err(other)?;
    b.set_curves_list(GROUPS).map_err(other)?;
    b.set_grease_enabled(true);
    b.set_permute_extensions(true);
    b.enable_ocsp_stapling();
    b.set_alpn_protos(b"\x02h2\x08http/1.1").map_err(other)?;
    b.add_certificate_compression_algorithm(Brotli).map_err(other)?;
    if verify {
        let mut store = X509StoreBuilder::new().map_err(other)?;
        for root in roots()? {
            store.add_cert(root).map_err(other)?;
        }
        b.set_verify_cert_store(store.build()).map_err(other)?;
        b.set_verify(SslVerifyMode::PEER);
    } else {
        b.set_verify(SslVerifyMode::NONE);
    }
    let anchors: Vec<u8> = TRUST_ANCHORS.iter().flat_map(|id| [&[id.len() as u8][..], id].concat()).collect();
    unsafe {
        let ctx = b.as_ptr();
        boring_sys::SSL_CTX_enable_signed_cert_timestamps(ctx);
        if boring_sys::SSL_CTX_set_verify_algorithm_prefs(ctx, SIGALGS.as_ptr(), SIGALGS.len()) != 1
            || boring_sys::SSL_CTX_set1_requested_trust_anchors(ctx, anchors.as_ptr(), anchors.len()) != 1
        {
            return Err(other("BoringSSL refused Chrome's settings"));
        }
    }
    let mut config = b.build().configure().map_err(other)?;
    config.set_verify_hostname(verify);
    config.set_enable_ech_grease(true);
    unsafe {
        let ssl = config.as_ptr();
        // ALPS for h2, on its new codepoint (17613) as Chrome 133 and later
        if boring_sys::SSL_add_application_settings(ssl, b"h2".as_ptr(), 2, std::ptr::null(), 0) != 1 {
            return Err(other("BoringSSL refused ALPS"));
        }
        boring_sys::SSL_set_alps_use_new_codepoint(ssl, 1);
    }
    tokio_boring::connect(config, server_name, stream).await.map_err(other)
}

#[cfg(test)]
mod tests {
    use super::connect_unverified;
    use tokio::io::AsyncReadExt;

    /// The ClientHello the client sends: its record, read on a local listener that never answers.
    async fn hello() -> Vec<u8> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let _ = connect_unverified(stream, "www.example.com").await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 5];
        server.read_exact(&mut header).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        server.read_exact(&mut body).await.unwrap();
        client.abort();
        [header.to_vec(), body].concat()
    }

    fn u16s(b: &[u8]) -> Vec<u16> {
        b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }

    fn grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
    }

    /// cipher suites, extensions in order, and each extension's body
    fn parse(record: &[u8]) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
        assert_eq!(record[0], 22, "a handshake record");
        let h = &record[5..];
        assert_eq!(h[0], 1, "a ClientHello");
        let mut i = 4 + 2 + 32;
        assert_eq!(h[i], 32, "a 32-byte session ID, as Chrome's");
        i += 1 + 32;
        let n = usize::from(u16::from_be_bytes([h[i], h[i + 1]]));
        let ciphers = u16s(&h[i + 2..i + 2 + n]);
        i += 2 + n;
        assert_eq!(&h[i..i + 2], &[1, 0], "no compression");
        i += 2;
        let end = i + 2 + usize::from(u16::from_be_bytes([h[i], h[i + 1]]));
        i += 2;
        let mut extensions = Vec::new();
        while i < end {
            let kind = u16::from_be_bytes([h[i], h[i + 1]]);
            let n = usize::from(u16::from_be_bytes([h[i + 2], h[i + 3]]));
            extensions.push((kind, h[i + 4..i + 4 + n].to_vec()));
            i += 4 + n;
        }
        (ciphers, extensions)
    }

    #[tokio::test]
    async fn client_hello_is_chrome_155s() {
        let (ciphers, extensions) = parse(&hello().await);
        assert!(grease(ciphers[0]), "GREASE first");
        assert_eq!(
            ciphers[1..],
            [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]
        );
        // uTLS HelloChrome_155's: GREASE twice, then each once
        let kinds: Vec<u16> = extensions.iter().map(|e| e.0).collect();
        assert!(grease(kinds[0]) && grease(*kinds.last().unwrap()), "GREASE first and last: {kinds:x?}");
        let mut middle = kinds[1..kinds.len() - 1].to_vec();
        middle.sort();
        let mut chrome = vec![0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 0xca34, 0xfe0d, 0xff01];
        chrome.sort();
        assert_eq!(middle, chrome);
        let body = |kind: u16| extensions.iter().find(|e| e.0 == kind).unwrap().1.clone();
        let groups = u16s(&body(10)[2..]);
        assert!(grease(groups[0]));
        assert_eq!(groups[1..], [0x11ec, 0x001d, 0x0017, 0x0018]);
        let sigalgs = u16s(&body(13)[2..]);
        assert!(grease(sigalgs[0]));
        assert_eq!(sigalgs[1..], [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
        assert_eq!(body(16), b"\x00\x0c\x02h2\x08http/1.1");
        assert_eq!(body(17613), b"\x00\x03\x02h2");
        assert_eq!(body(27), [2, 0, 2], "brotli");
        assert_eq!(body(45), [1, 1], "psk_dhe_ke");
        assert_eq!(body(11), [1, 0]);
        assert_eq!(body(5), [1, 0, 0, 0, 0]);
        let versions = u16s(&body(43)[1..]);
        assert!(grease(versions[0]));
        assert_eq!(versions[1..], [0x0304, 0x0303]);
        // key shares: GREASE (one byte), X25519MLKEM768 (1216 bytes), X25519 (32)
        let shares = body(51);
        let mut i = 2;
        let mut got = Vec::new();
        while i < shares.len() {
            let group = u16::from_be_bytes([shares[i], shares[i + 1]]);
            let n = usize::from(u16::from_be_bytes([shares[i + 2], shares[i + 3]]));
            got.push((if grease(group) { 0x0a0a } else { group }, n));
            i += 4 + n;
        }
        assert_eq!(got, [(0x0a0a, 1), (0x11ec, 1216), (0x001d, 32)]);
        assert_eq!(body(0xca34).len(), 2 + 8 * 6 + 9 * 9 + 11 * 5, "the 28 trust anchor IDs");
        assert!([144, 176, 208, 240].contains(&(body(0xfe0d).len() - 42)), "ECH GREASE's payload, as BoringSSL's");
        // Chrome shuffles its extensions each time
        let again: Vec<u16> = parse(&hello().await).1.iter().map(|e| e.0).collect();
        assert_ne!(again[1..again.len() - 1], kinds[1..kinds.len() - 1]);
    }
}
