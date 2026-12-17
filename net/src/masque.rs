//! WARP over MASQUE on HTTP/2, as the core's (transport/masque, connect-ip-go DialH2): a WARP device
//! whose key is an ECDSA one enrolled for MASQUE, a TLS connection to Cloudflare's edge with that key's
//! certificate and the edge's key pinned, a CONNECT with cf-connect-proto: cf-connect-ip, then IP
//! packets both ways in DATAGRAM capsules (type 0, a length, the packet) on its stream.

use bytes::Bytes;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;

const API: &str = "https://api.cloudflareclient.com/v0a4471/";
/// The edge's certificate key, for a profile that has none (cloudflare MASQUEEndpointPublicKey)
pub const EDGE_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";
/// The edge's server name and HTTP/2 address (cloudflare ConnectSNI, DefaultEndpointH2V4)
pub const SERVER_NAME: &str = "consumer-masque.cloudflareclient.com";
pub const H2_EDGE: &str = "162.159.198.2:443";
const CONNECT_AUTHORITY: &str = "cloudflareaccess.com:443";

fn b64(v: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(v)
}

fn unb64(t: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(t.trim()).ok()
}

/// A device's MASQUE key and what Cloudflare answered its enrollment.
#[derive(Clone, Debug, PartialEq)]
pub struct Keys {
    /// the ECDSA P-256 key, SEC1 DER
    pub private: Vec<u8>,
    /// the edge's certificate key, SubjectPublicKeyInfo DER
    pub edge_key: Vec<u8>,
    pub v4: String,
    pub v6: String,
}

impl Keys {
    pub fn to_json(&self) -> Value {
        json!({"private": b64(&self.private), "edge_key": b64(&self.edge_key), "v4": self.v4, "v6": self.v6})
    }

    pub fn from_json(v: &Value) -> Option<Keys> {
        let t = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        Some(Keys { private: unb64(t("private"))?, edge_key: unb64(t("edge_key"))?, v4: t("v4").into(), v6: t("v6").into() })
    }
}

/// Enrolls a new ECDSA key for MASQUE on device `id` (cloudflare EnrollKey), as WARP's Android app.
pub async fn enroll(id: &str, token: &str) -> Result<Keys, String> {
    let e = |e: btls::error::ErrorStack| format!("MASQUE: {e}");
    let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).map_err(e)?;
    let key = btls::ec::EcKey::generate(&group).map_err(e)?;
    let private = key.private_key_to_der().map_err(e)?;
    let public = btls::pkey::PKey::from_ec_key(key).map_err(e)?.public_key_to_der().map_err(e)?;
    let body = json!({"name": "PC", "key": b64(&public), "key_type": "secp256r1", "tunnel_type": "masque"});
    let headers = [
        ("user-agent", "WARP for Android".to_string()),
        ("cf-client-version", "a-6.35-4471".to_string()),
        ("content-type", "application/json; charset=UTF-8".to_string()),
        ("authorization", format!("Bearer {token}")),
    ];
    let hello = crate::tls::hello("chrome").ok_or("MASQUE: no TLS")?;
    let (status, answer) =
        crate::https::request("PATCH", &format!("{API}reg/{id}"), &headers, Some(body.to_string().into_bytes()), Duration::from_secs(30), hello, &Default::default())
            .await?;
    if status != 200 {
        return Err(format!("MASQUE: Cloudflare refused the key ({status})"));
    }
    let answer: Value = serde_json::from_slice(&answer).map_err(|e| format!("MASQUE: {e}"))?;
    let answer = answer.get("result").unwrap_or(&answer);
    let text = |p: &str| answer.pointer(p).and_then(Value::as_str).unwrap_or("").to_string();
    let edge_key = unb64(&text("/config/peers/0/public_key")).or_else(|| unb64(EDGE_KEY)).ok_or("MASQUE: no edge key")?;
    let keys = Keys { private, edge_key, v4: text("/config/interface/addresses/v4"), v6: text("/config/interface/addresses/v6") };
    if keys.v4.is_empty() && keys.v6.is_empty() {
        return Err("MASQUE: Cloudflare's answer has no address".into());
    }
    Ok(keys)
}

/// A QUIC variable-length integer.
fn varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        16384..=1073741823 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let n = 1usize << (b.first()? >> 6);
    let bytes = b.get(..n)?;
    Some((bytes[1..].iter().fold(u64::from(bytes[0] & 0x3f), |v, x| v << 8 | u64::from(*x)), n))
}

/// A packet as a DATAGRAM capsule.
pub fn capsule(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 4);
    varint(0, &mut out);
    varint(packet.len() as u64, &mut out);
    out.extend_from_slice(packet);
    out
}

/// The DATAGRAM capsules' packets at the start of `buf`, taken out of it; other capsules skipped.
pub fn packets(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let (mut out, mut i) = (Vec::new(), 0);
    while let Some((kind, a)) = read_varint(&buf[i..]) {
        let Some((len, b)) = read_varint(&buf[i + a..]) else { break };
        let (start, end) = (i + a + b, i + a + b + len as usize);
        if end > buf.len() {
            break;
        }
        if kind == 0 {
            out.push(buf[start..end].to_vec());
        }
        i = end;
    }
    buf.drain(..i);
    out
}

/// The stream's halves.
pub type Sender = h2::SendStream<Bytes>;
pub type Receiver = h2::RecvStream;
pub type Stream = (Sender, Receiver);

/// Opens the CONNECT-IP stream over `tcp` (connected to the edge), in `hello`'s TLS with the device's
/// certificate, the edge's key pinned (`insecure`: any).
pub async fn connect(tcp: tokio::net::TcpStream, keys: &Keys, server_name: &str, hello: &crate::tls::Hello, insecure: bool) -> Result<Stream, String> {
    let identity = crate::tls::Identity::self_signed(&keys.private).map_err(|e| e.to_string())?;
    let tls = if insecure {
        crate::tls::connect_pinned_or_any(tcp, server_name, hello, None, &identity).await
    } else {
        crate::tls::connect_pinned_or_any(tcp, server_name, hello, Some(&keys.edge_key), &identity).await
    }
    .map_err(|e| format!("MASQUE: {e}"))?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(4 << 20)
        .initial_connection_window_size(8 << 20)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|e| format!("MASQUE: HTTP/2: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(CONNECT_AUTHORITY)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .body(())
        .map_err(|e| e.to_string())?;
    let (response, send) = client.send_request(request, false).map_err(|e| format!("MASQUE: {e}"))?;
    let response = tokio::time::timeout(Duration::from_secs(15), response).await.map_err(|_| "MASQUE: no answer to CONNECT".to_string())?.map_err(|e| format!("MASQUE: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("MASQUE: the edge answered {}", response.status()));
    }
    Ok((send, response.into_body()))
}

/// Sends one packet, waiting for the stream's window.
pub async fn send(stream: &mut h2::SendStream<Bytes>, packet: &[u8]) -> Result<(), String> {
    let frame = capsule(packet);
    stream.reserve_capacity(frame.len());
    while stream.capacity() < frame.len() {
        match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err("MASQUE: the stream ended".into()),
        }
    }
    stream.send_data(Bytes::from(frame), false).map_err(|e| e.to_string())
}

/// The next packets from the stream (None: it ended), `pending` keeping a capsule split across frames.
pub async fn receive(stream: &mut h2::RecvStream, pending: &mut Vec<u8>) -> Option<Vec<Vec<u8>>> {
    loop {
        let data = stream.data().await?.ok()?;
        let _ = stream.flow_control().release_capacity(data.len());
        pending.extend_from_slice(&data);
        let packets = packets(pending);
        if !packets.is_empty() {
            return Some(packets);
        }
    }
}

/// Where the HTTP/2 edge is: the default one, as the core's EnrollWARP gives every device.
pub fn h2_edge() -> SocketAddr {
    H2_EDGE.parse().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsules_carry_packets() {
        let mut stream = [capsule(&[1, 2, 3]), vec![0x01, 0x02, 9, 9], capsule(&vec![7; 300])].concat();
        let tail = stream.split_off(stream.len() - 10);
        let first = packets(&mut stream);
        assert_eq!(first, vec![vec![1, 2, 3]], "the unknown capsule skipped, the split one kept");
        stream.extend(tail);
        assert_eq!(packets(&mut stream), vec![vec![7; 300]]);
        assert!(stream.is_empty());
        let mut big = Vec::new();
        varint(16384, &mut big);
        assert_eq!(read_varint(&big), Some((16384, 4)));
    }

    #[test]
    fn keys_are_kept_whole() {
        let k = Keys { private: vec![1, 2], edge_key: unb64(EDGE_KEY).unwrap(), v4: "172.16.0.2".into(), v6: String::new() };
        assert_eq!(Keys::from_json(&k.to_json()), Some(k));
    }

    /// A local HTTP/2 edge in TLS that asks for a client certificate: the CONNECT reaches it with
    /// Cloudflare's headers, a packet goes each way, and a wrong pinned key is refused.
    #[tokio::test]
    async fn a_packet_each_way_through_connect() {
        use btls::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
        let e = |e: btls::error::ErrorStack| e.to_string();
        let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).unwrap();
        let server_key = btls::ec::EcKey::generate(&group).unwrap();
        let server_id = crate::tls::Identity::self_signed(&server_key.private_key_to_der().unwrap()).unwrap();
        let edge_key = server_id.key.public_key_to_der().unwrap();
        let client_key = btls::ec::EcKey::generate(&group).unwrap().private_key_to_der().unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(e).unwrap();
        acceptor.set_certificate(&server_id.cert).unwrap();
        acceptor.set_private_key(&server_id.key).unwrap();
        acceptor.set_alpn_select_callback(|_, _| Ok(b"h2"));
        acceptor.set_verify_callback(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT, |_, _| true);
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
                    let mut tls = tokio_btls::SslStream::new(ssl, tcp).unwrap();
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    assert!(tls.ssl().peer_certificate().is_some(), "the client's certificate");
                    let mut h2 = h2::server::handshake(tls).await.unwrap();
                    while let Some(Ok((request, mut respond))) = h2.accept().await {
                        assert_eq!((request.method(), request.headers()["cf-connect-proto"].to_str().unwrap()), (&http::Method::CONNECT, "cf-connect-ip"));
                        let mut send = respond.send_response(http::Response::new(()), false).unwrap();
                        let mut body = request.into_body();
                        tokio::spawn(async move {
                            let mut pending = Vec::new();
                            while let Some(packets) = receive(&mut body, &mut pending).await {
                                for p in packets {
                                    let echoed: Vec<u8> = p.iter().map(|b| b ^ 0xff).collect();
                                    send.send_data(Bytes::from(capsule(&echoed)), false).unwrap();
                                }
                            }
                        });
                    }
                });
            }
        });
        let keys = Keys { private: client_key, edge_key, v4: "172.16.0.2".into(), v6: String::new() };
        let chrome = crate::tls::hello("chrome").unwrap();
        let (mut send_half, mut recv) = connect(tokio::net::TcpStream::connect(address).await.unwrap(), &keys, "edge.test", chrome, false).await.unwrap();
        send(&mut send_half, &[1, 2, 3]).await.unwrap();
        let mut pending = Vec::new();
        assert_eq!(receive(&mut recv, &mut pending).await, Some(vec![vec![0xfe, 0xfd, 0xfc]]));
        let wrong = Keys { edge_key: unb64(EDGE_KEY).unwrap(), ..keys };
        assert!(connect(tokio::net::TcpStream::connect(address).await.unwrap(), &wrong, "edge.test", chrome, false).await.is_err(), "another edge key");
    }
}
