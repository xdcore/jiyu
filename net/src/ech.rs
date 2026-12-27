//! ECH configs for a TLS hello, as sing-box's ECH options: one given (base64, or PEM's ECH CONFIGS), or
//! the one in a name's HTTPS record (its SvcParam ech), asked of a DNS server (crate::dns). Argo's servers
//! have it where the settings want it (Settings > Fragment).

use crate::dns::Client;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Where the key is that every edge of Cloudflare's takes, whatever site is asked of it, those too that have none in DNS. The
/// second is the name such a hello shows, and a filter that drops it there drops the question too (the owner's network,
/// 2026-12-27).
const CLOUDFLARE: [&str; 2] = ["crypto.cloudflare.com", "cloudflare-ech.com"];

/// An ECHConfigList that the connections to a server share: servers change theirs, and tell the new one to who comes with
/// the old.
#[derive(Clone)]
pub struct Key(Arc<Mutex<Vec<u8>>>);

impl Key {
    pub fn new(list: Vec<u8>) -> Key {
        Key(Arc::new(Mutex::new(list)))
    }

    pub fn list(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }

    pub(crate) fn renew(&self, list: Vec<u8>) {
        *self.0.lock().unwrap() = list;
    }
}

/// What an Argo hello with ECH is combined with, as a filter may drop the name it shows: `ech-with`, and its label.
pub const WITH: [(&str, &str); 3] = [("", "Nothing"), ("fragment", "Fragment"), ("spoof", "Spoof")];

/// The key in `name`'s record, from the first of `servers` that has it.
pub async fn key(servers: &[Arc<Client>], name: &str) -> Result<Key, String> {
    asked(servers, name).await?.ok_or_else(|| format!("ECH: {name} has no key for it in its HTTPS record"))
}

/// The key that all sites at Cloudflare share.
pub async fn shared(servers: &[Arc<Client>]) -> Result<Key, String> {
    let mut why = String::new();
    for name in CLOUDFLARE {
        match asked(servers, name).await {
            Ok(Some(key)) => return Ok(key),
            Ok(None) => why = format!("ECH: DNS did not give its key: the answer for {name} has none"),
            Err(e) => why = e,
        }
    }
    Err(why)
}

/// The same over a fetch route, as DNS over HTTPS: for a network whose DNS does not give it.
pub async fn fetched(route: &crate::fetch::Route) -> Result<Key, String> {
    use base64::Engine;
    let question = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query(CLOUDFLARE[0], 65, 0));
    let (status, _, answer) = route.get(&format!("https://1.1.1.1/dns-query?dns={question}"), &[("accept", "application/dns-message".into())], Duration::from_secs(10)).await?;
    from_answer(&answer).map(Key::new).ok_or_else(|| format!("HTTP {status} with no key"))
}

/// The key in `name`'s HTTPS record; None: the record has none. Err: no server answered.
async fn asked(servers: &[Arc<Client>], name: &str) -> Result<Option<Key>, String> {
    let (mut answered, mut why) = (false, String::new());
    for (i, client) in servers.iter().enumerate() {
        if servers[..i].iter().any(|c| c.server() == client.server()) {
            continue;
        }
        match client.ech(name).await {
            Ok(Some(list)) => return Ok(Some(Key::new(list))),
            Ok(None) => answered = true,
            Err(e) => why = e,
        }
    }
    if answered { Ok(None) } else { Err(format!("ECH: DNS did not give its key: {why}")) }
}

/// An ECHConfigList from text: base64, PEM armor and whitespace allowed. None: not one.
pub fn parse(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let body: String = text.lines().filter(|l| !l.trim_start().starts_with("-----")).flat_map(|l| l.split_whitespace()).collect();
    let list = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    // the list's own length first
    (list.len() > 2 && usize::from(u16::from_be_bytes([list[0], list[1]])) == list.len() - 2).then_some(list)
}

/// A DNS query for `name`'s records of `kind` (1 A, 65 HTTPS), recursion desired.
pub fn query(name: &str, kind: u8, id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, kind, 0, 1]);
    q
}

/// Past a name at `i` (labels or a compression pointer).
fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *msg.get(i)?;
        match len {
            0 => return Some(i + 1),
            l if l & 0xc0 == 0xc0 => return Some(i + 2),
            l => i += 1 + usize::from(l),
        }
    }
}

fn u16_at(msg: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]))
}

/// The ECH config list in an answer's first HTTPS record that has one.
pub fn from_answer(msg: &[u8]) -> Option<Vec<u8>> {
    let (questions, answers) = (u16_at(msg, 4)?, u16_at(msg, 6)?);
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(msg, i)? + 4;
    }
    for _ in 0..answers {
        i = skip_name(msg, i)?;
        let (kind, len) = (u16_at(msg, i)?, usize::from(u16_at(msg, i + 8)?));
        let data = msg.get(i + 10..i + 10 + len)?;
        i += 10 + len;
        if kind != 65 {
            continue;
        }
        // priority, the target (never compressed), then the parameters: key, length, value
        let mut p = skip_name(data, 2)?;
        while p + 4 <= data.len() {
            let (key, len) = (u16_at(data, p)?, usize::from(u16_at(data, p + 2)?));
            let value = data.get(p + 4..p + 4 + len)?;
            if key == 5 {
                return Some(value.to_vec());
            }
            p += 4 + len;
        }
    }
    None
}

/// The A records of an answer.
pub(crate) fn a_records(msg: &[u8]) -> Option<Vec<IpAddr>> {
    address_records(msg, 1)
}

pub(crate) fn address_records(msg: &[u8], query_type: u16) -> Option<Vec<IpAddr>> {
    let (mut at, mut found) = (12, Vec::new());
    for _ in 0..u16_at(msg, 4)? {
        at = skip_name(msg, at)? + 4;
    }
    for _ in 0..u16_at(msg, 6)? {
        at = skip_name(msg, at)?;
        let (kind, len) = (u16_at(msg, at)?, usize::from(u16_at(msg, at + 8)?));
        let data = msg.get(at + 10..at + 10 + len)?;
        if kind == query_type {
            match (kind, data) {
                (1, &[a, b, c, d]) => found.push(IpAddr::from([a, b, c, d])),
                (28, data) if let Ok(ip) = <[u8; 16]>::try_from(data) => found.push(IpAddr::from(ip)),
                _ => (),
            }
        }
        at += 10 + len;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_parse_as_given() {
        let list = [&[0u8, 4][..], &[0xfe, 0x0d, 0, 0]].concat();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&list);
        assert_eq!(parse(&b64), Some(list.clone()));
        assert_eq!(parse(&format!("-----BEGIN ECH CONFIGS-----\n{}\n{}\n-----END ECH CONFIGS-----\n", &b64[..4], &b64[4..])), Some(list));
        assert_eq!(parse("AAAA"), None, "a length that is not the list's");
        assert_eq!(parse("not base64!"), None);
    }

    #[test]
    fn a_records_past_a_cname() {
        let mut m = query("a.test", 1, 7);
        m[2] = 0x81;
        m[7] = 2;
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'b', 0xc0, 14]);
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        assert_eq!(a_records(&m), Some(vec!["192.0.2.7".parse().unwrap()]));
        assert_eq!(a_records(&m[..m.len() - 1]), None, "cut short");
    }

    /// An answer with an HTTPS record that has `ech`.
    fn answer(question: &[u8], ech: &[u8]) -> Vec<u8> {
        let mut a = question.to_vec();
        (a[2], a[3], a[7]) = (0x81, 0x80, 1);
        let data = [&[0, 1, 0, 0, 5, 0, ech.len() as u8][..], ech].concat();
        a.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0, 0, data.len() as u8]);
        a.extend_from_slice(&data);
        a
    }

    /// A DNS server on UDP, as the settings name it: own.test has a key, Cloudflare too, broken.test is refused.
    async fn dns() -> serde_json::Value {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = format!("udp://{}", socket.local_addr().unwrap());
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let (question, has) = (&buf[..n], |name: &[u8]| buf[..n].windows(name.len()).any(|w| w == name));
                let mut back = question.to_vec();
                (back[2], back[3]) = (0x81, if has(b"broken") { 0x82 } else { 0x80 });
                if has(b"own") {
                    back = answer(question, b"own's");
                } else if has(b"crypto") {
                    back = answer(question, b"shared");
                }
                socket.send_to(&back, from).await.unwrap();
            }
        });
        serde_json::json!({"direct-dns-address": at, "remote-dns-address": at})
    }

    #[tokio::test]
    async fn the_key_or_which_of_the_two_is_wrong() {
        let settings = dns().await;
        let servers = Client::both(&settings, &crate::dns::Ways::plain()).unwrap();
        assert_eq!(key(&servers, "own.test").await.map(|k| k.list()), Ok(b"own's".to_vec()));
        assert!(key(&servers, "none.test").await.is_err_and(|e| e.starts_with("ECH: none.test has no key")));
        assert!(key(&servers, "broken.test").await.is_err_and(|e| e.starts_with("ECH: DNS did not give its key")));
        assert_eq!(shared(&servers).await.map(|k| k.list()), Ok(b"shared".to_vec()));
    }

    /// A server whose key is another than the one looked up tells it, and the connection is made with that.
    #[tokio::test]
    async fn a_new_key_is_taken_from_the_server() {
        let ((old, unused), (now, keys)) = (crate::masque::tests::ech_keys("public.test"), crate::masque::tests::ech_keys("public.test"));
        let (cert, private) = crate::relay::tests::identity();
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).unwrap();
        acceptor.set_certificate(&btls::x509::X509::from_pem(cert.as_bytes()).unwrap()).unwrap();
        acceptor.set_private_key(&btls::pkey::PKey::private_key_from_pem(private.as_bytes()).unwrap()).unwrap();
        // SAFETY: the context takes its own reference to the keys; the other's are not used by anything
        unsafe {
            btls_sys::SSL_ECH_KEYS_free(unused);
            assert_eq!(btls_sys::SSL_CTX_set1_ech_keys(acceptor.as_ptr(), keys), 1);
        }
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let mut refused = 0;
            loop {
                let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), listener.accept().await.unwrap().0).unwrap();
                if std::pin::Pin::new(&mut tls).accept().await.is_ok() && tls.ssl().ech_accepted() {
                    return (refused, tls.ssl().servername(btls::ssl::NameType::HOST_NAME).map(String::from));
                }
                refused += 1;
            }
        });
        let key = Key::new(old);
        let tls = crate::v2ray::Tls { server_name: "hidden.test".into(), insecure: true, hello: crate::tls::hello("chrome"), tricks: Default::default(), ech: Some(key.clone()), reality: None, pins: vec![] };
        let way = crate::v2ray::Outbound::new(vec![address], Some(tls), crate::v2ray::Transport::Tcp, crate::mhr::plain_dial());
        assert!(way.open().await.is_ok());
        assert_eq!((served.await.unwrap(), key.list()), ((1, Some("hidden.test".into())), now));
    }

    /// An answer as a resolver sends it: the question, a CNAME-free HTTPS record with alpn and ech.
    #[test]
    fn the_ech_parameter_is_read_from_an_answer() {
        let q = query("crypto.cloudflare.com", 65, 0x1234);
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        let ech = vec![0, 3, 1, 2, 3];
        let mut data = vec![0, 1, 0];
        data.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
        data.extend_from_slice(&[0, 5, 0, ech.len() as u8]);
        data.extend_from_slice(&ech);
        a.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0, 0, data.len() as u8]);
        a.extend_from_slice(&data);
        assert_eq!(from_answer(&a), Some(ech));
        assert_eq!(from_answer(&q), None, "no answer");
        assert_eq!(from_answer(&a[..a.len() - 2]), None, "cut short");
    }
}
