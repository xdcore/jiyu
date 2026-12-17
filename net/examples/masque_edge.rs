//! A MASQUE edge for the engine's tests (service/tests/wg.sh): HTTP/2 in TLS on ADDRESS, a client
//! certificate asked for, a CONNECT with cf-connect-proto: cf-connect-ip taken, and every IPv4 ping
//! that comes in a capsule answered in one. Writes its certificate key (SubjectPublicKeyInfo DER,
//! base64) to KEY_FILE; logs each CONNECT and packet to stderr.
//! Usage: masque_edge ADDRESS KEY_FILE

use bytes::Bytes;
use jiyu_net::masque::{capsule, receive};

/// The echo reply to an IPv4 ICMP echo request, None for any other packet.
fn pong(p: &[u8]) -> Option<Vec<u8>> {
    let header = usize::from(p.first()? & 0x0f) * 4;
    if p[0] >> 4 != 4 || p.get(9) != Some(&1) || p.get(header) != Some(&8) {
        return None;
    }
    let mut r = p.to_vec();
    r[12..16].copy_from_slice(&p[16..20]);
    r[16..20].copy_from_slice(&p[12..16]);
    r[header] = 0;
    let sum = |b: &[u8]| {
        let mut s: u32 = b.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    };
    r[header + 2..header + 4].fill(0);
    let c = sum(&r[header..]);
    r[header + 2..header + 4].copy_from_slice(&c.to_be_bytes());
    r[10..12].fill(0);
    let c = sum(&r[..header]);
    r[10..12].copy_from_slice(&c.to_be_bytes());
    Some(r)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    use btls::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
    let args: Vec<String> = std::env::args().collect();
    let (address, key_file) = (&args[1], &args[2]);
    let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
    let id = jiyu_net::tls::Identity::self_signed(&btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap()).unwrap();
    use base64::Engine;
    std::fs::write(key_file, base64::engine::general_purpose::STANDARD.encode(id.key.public_key_to_der().unwrap())).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(&id.cert).unwrap();
    acceptor.set_private_key(&id.key).unwrap();
    acceptor.set_alpn_select_callback(|_, _| Ok(b"h2"));
    acceptor.set_verify_callback(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT, |_, _| true);
    let acceptor = acceptor.build();
    let listener = tokio::net::TcpListener::bind(address).await.unwrap();
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
            if let Err(e) = std::pin::Pin::new(&mut tls).accept().await {
                eprintln!("tls refused: {e}");
                return;
            }
            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
            while let Some(Ok((request, mut respond))) = h2.accept().await {
                let proto = request.headers().get("cf-connect-proto").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                eprintln!("connect {} {proto}", request.method());
                let Ok(mut send) = respond.send_response(http::Response::new(()), false) else { continue };
                let mut body = request.into_body();
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    while let Some(packets) = receive(&mut body, &mut pending).await {
                        for p in packets {
                            eprintln!("packet {}", p.len());
                            if let Some(reply) = pong(&p) {
                                let _ = send.send_data(Bytes::from(capsule(&reply)), false);
                            }
                        }
                    }
                });
            }
        });
    }
}
