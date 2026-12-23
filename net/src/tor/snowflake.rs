//! Snowflake: a volunteer's browser carries the connection to the bridge. A broker, asked through a CDN or Google's AMP cache,
//! pairs the two, and WebRTC goes to it. Volunteers come and go: the stream is one of smux on KCP, which goes on over the next.

use super::bridges::Line;
use crate::dnstt::kcp::Kcp;
use crate::front::{Net, Site};
use crate::noise::random_bytes;
use crate::v2ray::Stream;
use crate::webrtc::{Bytewise, Nat, Offer};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// What a connection to a volunteer begins with, for the server to know that packets come: then whose they are
const TOKEN: [u8; 8] = [0x12, 0x93, 0x60, 0x5d, 0x27, 0x81, 0x75, 0xf5];
/// The bridge of a line that names none
const BRIDGE: &str = "2B280B23E1107BB62ABFC40DDCC8824814F80A72";
/// How long the broker may take to find a volunteer
const PAIR: Duration = Duration::from_secs(20);
/// With nothing from a volunteer for this long, it is gone; and how long the next may take to be found, all tries of it
const GONE: Duration = Duration::from_secs(20);
const NEXT: Duration = Duration::from_secs(60);
/// Another is asked for this long after one that is not reached yet, and this long after the broker had none
const BESIDE: Duration = Duration::from_secs(4);
const SOON: Duration = Duration::from_secs(2);
/// smux says something this often
const KEEP: Duration = Duration::from_secs(10);

/// smux's frames, version 2, all of the one stream
const SYN: u8 = 0;
const FIN: u8 = 1;
const PSH: u8 = 2;
const NOP: u8 = 3;
const UPD: u8 = 4;
const STREAM: u32 = 3;
/// What we take ahead of what is read, what the server takes at first, and a packet's most
const WINDOW: u32 = 1 << 20;
const THEIRS: u32 = 1 << 18;
const PACKET: usize = 1400;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Snowflake: {e}"))
}

/// Where volunteers are asked for.
struct Broker {
    site: Site,
    /// an AMP cache in front of it, which hands on a GET alone
    cache: Option<Site>,
    stun: Vec<String>,
    bridge: String,
    net: Net,
    /// whether a volunteer was not reached so far
    missed: AtomicBool,
}

impl Broker {
    fn new(line: &Line, net: &Net) -> io::Result<Broker> {
        let fronts = line.arg("fronts").or(line.arg("front")).unwrap_or_default();
        let url = line.arg("url").ok_or_else(|| other("the bridge's line has no broker"))?;
        let cache = line.arg("ampcache").filter(|c| !c.is_empty());
        let site = Site::parse(url, if cache.is_some() { "" } else { fronts }).ok_or_else(|| other("the broker's url"))?;
        let cache = cache.map(|c| {
            let mut cache = Site::parse(c, fronts).ok_or_else(|| other("the AMP cache's url"))?;
            cache.path = format!("{}/c/s/{}{}/amp/client/", cache.path, site.host, site.path);
            cache.host = format!("{}.{}", prefix(&site.host), cache.host);
            Ok::<_, io::Error>(cache)
        }).transpose()?;
        let mut stun: Vec<String> = line.arg("ice").unwrap_or_default().split(',').filter_map(|s| s.trim().strip_prefix("stun:")).map(String::from).collect();
        crate::sealed::shuffle(&mut stun);
        stun.truncate(3);
        Ok(Broker { site, cache, stun, bridge: line.arg("fingerprint").unwrap_or(BRIDGE).into(), net: net.clone(), missed: AtomicBool::new(false) })
    }

    /// The broker's word on this offer: a volunteer's answer.
    async fn pair(&self, offer: &str, nat: Nat) -> io::Result<String> {
        let sdp = json!({"type": "offer", "sdp": offer}).to_string();
        // one that is not known is told as an open one till a volunteer is not reached, as Tor's own client does: one of any kind may do
        let nat = match nat { Nat::Hard => "restricted", Nat::Unknown if self.missed.load(Relaxed) => "unknown", _ => "unrestricted" };
        let ask = format!("1.0\n{}", json!({"offer": sdp, "nat": nat, "fingerprint": self.bridge})).into_bytes();
        let answer = match &self.cache {
            None => self.site.ask(&self.net, "POST", "/client", &[], ask, PAIR).await?,
            Some(cache) => {
                let path = format!("0{}/{}", URL_SAFE_NO_PAD.encode(random_bytes(9)), URL_SAFE_NO_PAD.encode(ask));
                unarmoured(&cache.ask(&self.net, "GET", &path, &[], vec![], PAIR).await?).ok_or_else(|| other("the AMP cache's page has no answer"))?
            }
        };
        let answer: Value = serde_json::from_slice(&answer).map_err(|_| other("not a broker's answer"))?;
        if let Some(why) = answer["error"].as_str().filter(|e| !e.is_empty()) {
            return Err(other(format!("the broker: {why}")));
        }
        let answer: Value = serde_json::from_str(answer["answer"].as_str().unwrap_or_default()).map_err(|_| other("not a broker's answer"))?;
        Ok(answer["sdp"].as_str().unwrap_or_default().into())
    }

    /// A channel to a volunteer.
    async fn volunteer(&self) -> io::Result<Bytewise> {
        let udp = self.net.hop.here().ok_or_else(|| other("it needs this device's own UDP"))?;
        let asked = self.stun.iter().map(|name| async move {
            let (host, port) = name.rsplit_once(':')?;
            let port = port.parse().ok()?;
            let ip = match host.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => tokio::time::timeout(Duration::from_secs(3), crate::dns::lookup(&self.net.servers, host)).await.ok()?.ok()?.into_iter().find(IpAddr::is_ipv4)?,
            };
            Some(SocketAddr::new(ip, port))
        });
        let servers: Vec<_> = futures_util::future::join_all(asked).await.into_iter().flatten().collect();
        // with no such server a test's: addresses of a network of its own
        let offer = Offer::make(udp, &servers, self.stun.is_empty()).await?;
        let answer = self.pair(&offer.sdp, offer.nat).await?;
        let label: String = random_bytes(8).iter().map(|b| format!("{b:02x}")).collect();
        let made = offer.connect(&answer, &format!("snowflake-{label}"), true).await;
        self.missed.fetch_or(made.is_err(), Relaxed);
        Ok(Bytewise::new(made?))
    }

    /// The first volunteer that is reached: some are gone, or behind a NAT that ours does not get through to.
    async fn next(&self) -> io::Result<Bytewise> {
        let until = tokio::time::Instant::now() + NEXT;
        let (mut asked, mut tick, mut failed) = (futures_util::stream::FuturesUnordered::new(), tokio::time::interval(BESIDE), None);
        loop {
            tokio::select! {
                _ = tick.tick(), if asked.len() < 3 => asked.push(self.volunteer()),
                Some(made) = asked.next() => match made {
                    Ok(channel) => return Ok(channel),
                    Err(e) => {
                        failed = Some(e);
                        if asked.is_empty() {
                            tick.reset_after(SOON);
                        }
                    }
                },
                () = tokio::time::sleep_until(until) => return Err(failed.unwrap_or_else(|| other("no volunteer"))),
            }
        }
    }
}

/// A site's name as the label an AMP cache has for it.
fn prefix(host: &str) -> String {
    let label = host.replace('-', "--").replace('.', "-");
    if label.get(2..4) == Some("--") { format!("0-{label}-0") } else { label }
}

/// What the page's `pre` elements hold.
fn unarmoured(page: &[u8]) -> Option<Vec<u8>> {
    let page = String::from_utf8_lossy(page);
    let text: String = page.split("<pre>").skip(1).filter_map(|p| p.split("</pre>").next()).flat_map(str::split_whitespace).collect();
    STANDARD.decode(text.strip_prefix('0')?).ok()
}

/// A packet's length, before it.
fn length(n: usize) -> Vec<u8> {
    if n < 1 << 6 { vec![0x80 | n as u8] } else if n < 1 << 13 { vec![0xc0 | (n >> 7) as u8, n as u8 & 0x7f] } else { vec![0xc0 | (n >> 14) as u8, 0x80 | (n >> 7) as u8 & 0x7f, n as u8 & 0x7f] }
}

/// The packet at the start of `came`, and how much of it that is; padding is an empty one.
fn packet(came: &[u8]) -> io::Result<Option<(std::ops::Range<usize>, usize)>> {
    let Some(&first) = came.first() else { return Ok(None) };
    let (mut n, mut more, mut at) = (usize::from(first & 0x3f), first & 0x40 != 0, 1);
    while more {
        let Some(&next) = came.get(at) else { return Ok(None) };
        if at == 3 {
            return Err(other("a packet's length has no end"));
        }
        (n, more, at) = (n << 7 | usize::from(next & 0x7f), next & 0x80 != 0, at + 1);
    }
    Ok((came.len() >= at + n).then(|| (if first & 0x80 != 0 { at..at + n } else { at..at }, at + n)))
}

pub(super) async fn dial(line: &Line, net: &Net) -> io::Result<Stream> {
    let broker = Broker::new(line, net)?;
    let first = broker.next().await?;
    let (near, far) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        // its end is the stream's
        let _ = Session::new().run(first, broker, far).await;
    });
    Ok(Box::new(near))
}

/// The stream, whichever volunteer carries it.
struct Session {
    client: Vec<u8>,
    kcp: Kcp,
    /// of KCP's bytes, those that are no whole frame yet
    frames: Vec<u8>,
    /// what the server takes yet, and up to where it said so
    room: u32,
    granted: u32,
    /// what the app read, and what the server was told of it
    read: u32,
    told: u32,
    ended: bool,
}

impl Session {
    fn new() -> Session {
        let conversation = u32::from_le_bytes(random_bytes(4).try_into().expect("4 bytes"));
        let mut s = Session { client: random_bytes(8), kcp: Kcp::steady(conversation, PACKET), frames: vec![], room: THEIRS, granted: THEIRS, read: 0, told: 0, ended: false };
        s.say(SYN, &[]);
        s
    }

    fn say(&mut self, command: u8, data: &[u8]) {
        self.kcp.push(&[&[2, command][..], &(data.len() as u16).to_le_bytes(), &STREAM.to_le_bytes(), data].concat());
    }

    /// What a packet of the server's brings for the app.
    fn take(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        self.kcp.input(packet, &mut self.frames);
        let (frames, mut app) = (std::mem::take(&mut self.frames), vec![]);
        let mut rest = &frames[..];
        while let Some((head, more)) = rest.split_at_checked(8) {
            let Some((data, more)) = more.split_at_checked(u16::from_le_bytes([head[2], head[3]]).into()) else { break };
            rest = more;
            match (head[0], head[1]) {
                (2, PSH) => app.extend_from_slice(data),
                (2, FIN) => self.ended = true,
                (2, UPD) if data.len() == 8 => {
                    let long = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
                    let to = long(0).wrapping_add(long(4));
                    let more = to.wrapping_sub(self.granted);
                    if more as i32 > 0 {
                        (self.room, self.granted) = (self.room.saturating_add(more), to);
                    }
                }
                (2, _) => {}
                _ => return Err(other("a frame of another version of smux")),
            }
        }
        self.frames = rest.to_vec();
        Ok(app)
    }

    async fn run(mut self, first: Bytewise, broker: Broker, app: DuplexStream) -> io::Result<()> {
        let (mut from, mut to) = tokio::io::split(app);
        let broker = Arc::new(broker);
        let mut channel = Some(first);
        let mut finding: Option<Pin<Box<dyn Future<Output = io::Result<Bytewise>> + Send>>> = None;
        // on its way to the volunteer, and from it
        let (mut out, mut at, mut came) = ([&TOKEN[..], &self.client].concat(), 0, Vec::<u8>::new());
        let (mut up, mut down) = (vec![0; 32 << 10], vec![0; 32 << 10]);
        let (mut heard, mut said) = (Instant::now(), Instant::now());
        loop {
            // packets are made only when the volunteer takes them: the newest acknowledgements, and nothing waits
            while channel.is_some() && out.len() < 32 << 10 && (self.kcp.due() || self.kcp.owes()) {
                let packet = self.kcp.packet(u32::MAX / 2);
                if packet.is_empty() {
                    break;
                }
                out.extend(length(packet.len()));
                out.extend(packet);
            }
            let wait = self.kcp.wait().map_or(1000, |ms| ms.clamp(5, 1000));
            let mut reader = None;
            let mut writer = None;
            if let Some(io) = &mut channel {
                let (r, w) = tokio::io::split(io);
                (reader, writer) = (Some(r), Some(w));
            }
            let mut lost = None;
            tokio::select! {
                r = async { reader.as_mut().expect("asked").read(&mut down).await }, if reader.is_some() => match r {
                    Ok(n @ 1..) => {
                        heard = Instant::now();
                        came.extend_from_slice(&down[..n]);
                    }
                    Ok(0) => lost = Some(other("the volunteer is gone")),
                    Err(e) => lost = Some(e),
                },
                w = async { writer.as_mut().expect("asked").write(&out[at..]).await }, if writer.is_some() && at < out.len() => match w {
                    Ok(n) => {
                        at += n;
                        if at == out.len() {
                            (out, at) = (vec![], 0);
                        }
                    }
                    Err(e) => lost = Some(e),
                },
                r = from.read(&mut up[..(self.room as usize).min(32 << 10)]), if self.room > 0 && self.kcp.room() => match r {
                    Ok(n @ 1..) => {
                        self.room -= n as u32;
                        self.say(PSH, &up[..n]);
                    }
                    // the app is done: Tor's stream has no half
                    _ => return Ok(()),
                },
                found = async { finding.as_mut().expect("asked").await }, if finding.is_some() => {
                    finding = None;
                    channel = Some(found?);
                    (out, at, came) = ([&TOKEN[..], &self.client].concat(), 0, vec![]);
                    heard = Instant::now();
                    self.kcp.hurry();
                }
                () = tokio::time::sleep(Duration::from_millis(wait.into())) => {}
            }
            let mut taken = 0;
            while let Some((data, end)) = packet(&came[taken..])? {
                let bytes = self.take(&came[taken + data.start..taken + data.end])?;
                taken += end;
                if !bytes.is_empty() {
                    to.write_all(&bytes).await?;
                    self.read = self.read.wrapping_add(bytes.len() as u32);
                }
            }
            came.drain(..taken);
            if self.ended {
                return Ok(());
            }
            if self.told == 0 && self.read > 0 || self.read.wrapping_sub(self.told) >= WINDOW / 2 {
                self.told = self.read;
                self.say(UPD, &[self.read.to_le_bytes(), WINDOW.to_le_bytes()].concat());
            }
            if said.elapsed() > KEEP {
                said = Instant::now();
                self.say(NOP, &[]);
            }
            if channel.is_some() && (lost.is_some() || heard.elapsed() > GONE) {
                channel = None;
                let broker = broker.clone();
                finding = Some(Box::pin(async move { broker.next().await }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_and_pages() {
        // of the encapsulation's own tests
        for (n, head) in [(0usize, vec![0x80u8]), (63, vec![0xbf]), (64, vec![0xc0, 0x40]), (8191, vec![0xff, 0x7f]), (8192, vec![0xc0, 0xc0, 0x00])] {
            assert_eq!(length(n), head, "{n}");
            let whole = [head.clone(), vec![7; n]].concat();
            assert_eq!(packet(&whole).unwrap(), Some((head.len()..head.len() + n, whole.len())));
            assert!(n == 0 || packet(&whole[..whole.len() - 1]).unwrap().is_none());
        }
        // padding
        assert_eq!(packet(&[0x03, 0, 0, 0, 9]).unwrap(), Some((1..1, 4)));
        assert_eq!(packet(&[0x40]).unwrap(), None);
        assert!(packet(&[0xff, 0xff, 0xff, 0xff]).is_err());
        assert_eq!(prefix("snowflake-broker.torproject.net"), "snowflake--broker-torproject-net");
        assert_eq!(prefix("ab.-x"), "0-ab---x-0".to_string());
        assert_eq!(unarmoured(b"<html><pre>\n0aGVs\n</pre><pre>bG8=\n</pre>"), Some(b"hello".to_vec()));
    }
}
