use jiyu_net::{dns_message, mhr::{self, Authority, Relay}, tun::UdpFlow};
use std::{collections::HashMap, net::{IpAddr, Ipv4Addr, SocketAddr}, path::Path, sync::{Arc, Mutex}};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) fn authority(data: &Path) -> Result<Authority, String> {
    let dir = data.join("mhr");
    std::fs::create_dir_all(&dir).map_err(|e| format!("MHR: cannot create the CA directory: {e}"))?;
    Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key"))
}

#[derive(Default)]
struct Names {
    by_ip: HashMap<Ipv4Addr, String>,
    by_name: HashMap<String, Ipv4Addr>,
    next: u32,
}

impl Names {
    fn answer(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        let question = dns_message::question(query)?;
        if question.qtype != dns_message::TYPE_A {
            return dns_message::empty(query);
        }
        if let Some(&ip) = self.by_name.get(&question.name) {
            return dns_message::fake_a(query, ip);
        }
        let ip = Ipv4Addr::from(0xc612_0002 + self.next);
        self.next = (self.next + 1) % 0x1_fffd;
        if let Some(old) = self.by_ip.insert(ip, question.name.clone()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(question.name, ip);
        dns_message::fake_a(query, ip)
    }
}

pub(crate) struct Mhr {
    relay: Arc<Relay>,
    authority: Arc<Authority>,
    names: Mutex<Names>,
}

impl Mhr {
    pub(crate) fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.names.lock().unwrap().answer(query)
    }

    pub(crate) async fn open(settings: &serde_json::Value, data: &Path) -> Result<Arc<Self>, String> {
        Self::via(settings, data, mhr::plain_dial()).await
    }

    pub(crate) async fn via(settings: &serde_json::Value, data: &Path, dial: mhr::Dial) -> Result<Arc<Self>, String> {
        let relay = Relay::new(mhr::Options::from_settings(settings)?, dial);
        let authority = Arc::new(authority(data)?);
        relay.front().await?;
        Ok(Arc::new(Self { relay, authority, names: Mutex::default() }))
    }

    pub(crate) async fn tcp(&self, mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, dst: SocketAddr) {
        if dst.port() == 53 {
            while let Ok(size) = stream.read_u16().await {
                let mut query = vec![0; size.into()];
                if stream.read_exact(&mut query).await.is_err() { return }
                let answer = self.names.lock().unwrap().answer(&query);
                let Some(answer) = answer else { return };
                if stream.write_u16(answer.len() as u16).await.is_err() ||
                    stream.write_all(&answer).await.is_err() { return }
            }
            return;
        }
        let name = match dst.ip() {
            IpAddr::V4(ip) => self.names.lock().unwrap().by_ip.get(&ip).cloned(),
            IpAddr::V6(_) => None,
        }.unwrap_or_else(|| dst.ip().to_string());
        self.named(stream, dst.port(), name).await;
    }

    pub(crate) async fn named(&self, stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, port: u16, name: String) {
        let _ = mhr::serve(self.relay.clone(), self.authority.clone(), stream, port, name).await;
    }

    pub(crate) async fn udp(&self, mut flow: UdpFlow) {
        if flow.dst.port() != 53 { return }
        while let Ok(Some(query)) = tokio::time::timeout(std::time::Duration::from_secs(60), flow.datagrams.recv()).await {
            let answer = self.names.lock().unwrap().answer(&query);
            if let Some(answer) = answer && !flow.send(&answer) { return }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_dns_names_match_the_destinations_taken_from_the_interface() {
        let mut names = Names::default();
        let query = jiyu_net::ech::query("example.org", 1, 7);
        let answer = names.answer(&query).unwrap();
        let expected = Ipv4Addr::new(198, 18, 0, 2);
        assert_eq!(dns_message::addresses(&answer), [(IpAddr::V4(expected), 60)]);
        assert_eq!(names.by_ip.get(&expected).map(String::as_str), Some("example.org"));
        assert_eq!(names.answer(&query), Some(answer));
    }
}
