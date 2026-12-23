//! UDP by Psiphon's servers. What goes to this address of theirs they answer themselves, in the protocol of badvpn's udpgw: every
//! flow on the one channel, each datagram after a head. What their rules let nobody send, they drop without a word.

use super::Mux;
use crate::relay::Target;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;

const GATEWAY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7300);
/// The longest datagram; the servers take 32 KB, a stream here 16
pub const LONGEST: usize = 15000;
/// The flags of a head: the flow's first datagram, whose number may have been another's, and an IPv6 address
const NEW: u8 = 2;
const IPV6: u8 = 8;
/// Datagrams that wait for one flow, or for the channel, before more are lost
const WAITING: usize = 256;

/// The flows by their numbers: how long the head of what comes for it is, as an answer does not say what kind its address is of.
type Flows = Arc<Mutex<HashMap<u16, (usize, mpsc::Sender<Vec<u8>>)>>>;

/// The channel, while its connection lasts.
pub struct Gateway {
    pub mux: Arc<Mux>,
    flows: Flows,
    send: mpsc::Sender<Vec<u8>>,
    next: Mutex<u16>,
}

impl Gateway {
    /// None: the connection is over.
    pub async fn open(mux: &Arc<Mux>) -> io::Result<Option<Arc<Gateway>>> {
        let Some(channel) = mux.open(&Target::Ip(GATEWAY)).await? else { return Ok(None) };
        let (mut read, mut write) = tokio::io::split(channel);
        let (send, mut waiting) = mpsc::channel::<Vec<u8>>(WAITING);
        let flows = Flows::default();
        let theirs = flows.clone();
        tokio::spawn(async move {
            let up = async {
                let mut all = Vec::new();
                while let Some(first) = waiting.recv().await {
                    all.clear();
                    all.extend(first);
                    while let (true, Ok(next)) = (all.len() < 16 << 10, waiting.try_recv()) {
                        all.extend(next);
                    }
                    write.write_all(&all).await?;
                    write.flush().await?;
                }
                io::Result::Ok(())
            };
            let down = async {
                loop {
                    let mut message = vec![0; read.read_u16_le().await?.into()];
                    read.read_exact(&mut message).await?;
                    let &[_, a, b, ..] = &message[..] else { return Err(io::ErrorKind::InvalidData.into()) };
                    // a flow that does not keep up loses its own
                    if let Some((head, flow)) = theirs.lock().unwrap().get(&u16::from_le_bytes([a, b])).filter(|f| message.len() >= f.0) {
                        let _ = flow.try_send(message.split_off(*head));
                    }
                }
            };
            let _: io::Result<()> = tokio::select! { r = up => r, r = down => r };
            // whoever listens yet hears the end
            theirs.lock().unwrap().clear();
        });
        Ok(Some(Arc::new(Gateway { mux: mux.clone(), flows, send, next: Mutex::default() })))
    }

    pub fn over(&self) -> bool {
        self.send.is_closed() || self.mux.over().is_some()
    }

    /// A flow to `to`, as the stream its datagrams go on, each after its length.
    pub fn flow(self: Arc<Self>, to: SocketAddr) -> io::Result<DuplexStream> {
        let (tell, mut heard) = mpsc::channel::<Vec<u8>>(WAITING);
        let id = {
            let (mut next, mut flows) = (self.next.lock().unwrap(), self.flows.lock().unwrap());
            if flows.len() >= usize::from(u16::MAX) {
                return Err(io::Error::other("Psiphon: too many UDP flows"));
            }
            while flows.contains_key(&next) {
                *next = next.wrapping_add(1);
            }
            flows.insert(*next, (if to.is_ipv6() { 21 } else { 9 }, tell));
            let id = *next;
            *next = next.wrapping_add(1);
            id
        };
        let (ours, theirs) = tokio::io::duplex(64 << 10);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(theirs);
            let up = async {
                let mut flags = NEW;
                loop {
                    let size = usize::from(read.read_u16().await?);
                    let mut message = message(flags, id, to, size);
                    let at = message.len() - size;
                    read.read_exact(&mut message[at..]).await?;
                    flags = 0;
                    if self.send.send(message).await.is_err() {
                        return io::Result::Ok(());
                    }
                }
            };
            let down = async {
                while let Some(datagram) = heard.recv().await {
                    write.write_u16(datagram.len() as u16).await?;
                    write.write_all(&datagram).await?;
                }
                io::Result::Ok(())
            };
            let _ = tokio::select! { r = up => r, r = down => r };
            self.flows.lock().unwrap().remove(&id);
        });
        Ok(ours)
    }
}

/// A message's length and head, and room for the datagram.
fn message(flags: u8, flow: u16, to: SocketAddr, size: usize) -> Vec<u8> {
    let (v6, ip) = match to.ip() {
        IpAddr::V4(ip) => (0, ip.octets().to_vec()),
        IpAddr::V6(ip) => (IPV6, ip.octets().to_vec()),
    };
    let after = (3 + ip.len() + 2 + size) as u16;
    let mut all = [&after.to_le_bytes()[..], &[flags | v6], &flow.to_le_bytes(), &ip, &to.port().to_be_bytes()].concat();
    all.resize(all.len() + size, 0);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_as_badvpn_reads_it() {
        assert_eq!(message(NEW, 0x0102, "1.2.3.4:53".parse().unwrap(), 2), [11, 0, 2, 2, 1, 1, 2, 3, 4, 0, 53, 0, 0]);
        let six = message(0, 7, "[2001:db8::1]:443".parse().unwrap(), 0);
        assert_eq!((six.len(), &six[..5], &six[21..]), (23, &[21, 0, IPV6, 7, 0][..], &[1, 187][..]));
    }

    /// On the internet, `DATA=` a folder: which ports its servers' rules let UDP go to.
    #[tokio::test]
    #[ignore]
    async fn live() {
        use crate::chain::{Chain, Plan};
        let data = std::path::PathBuf::from(std::env::var("DATA").unwrap());
        let plan = Plan::single(&serde_json::json!({"builtin-profile": "psiphon"}), "");
        let chain = Chain::open(&plan, crate::dns::Ways::plain(), &data, Arc::new(|_, says| println!("{says}"))).await.unwrap();
        let (client, way) = chain.exit.parts().unwrap();
        let stun = [&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42][..], &[7; 12]].concat();
        let ntp = [&[0x1b][..], &[0; 47]].concat();
        // a version nobody has is answered with those there are
        let quic = [&[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8][..], &[5; 8], &[8], &[6; 8], &[0; 1180]].concat();
        let dns = crate::ech::query("example.com", 1, 9);
        for (what, to, ask) in [("STUN", "74.125.250.129:19302", &stun), ("STUN", "162.159.207.0:3478", &stun), ("NTP", "162.159.200.1:123", &ntp), ("QUIC", "1.1.1.1:443", &quic), ("DNS", "1.1.1.1:53", &dns)] {
            let (mut send, mut receive) = client.open(way, &Target::Ip(to.parse().unwrap()), true).await.unwrap();
            let began = std::time::Instant::now();
            send.send(ask).await.unwrap();
            let answer = tokio::time::timeout(std::time::Duration::from_secs(5), receive.receive()).await;
            println!("{what} to {to}: {}", answer.map_or("nothing".into(), |r| format!("{} bytes in {:?}", r.map_or(0, |r| r.len()), began.elapsed())));
        }
    }
}
