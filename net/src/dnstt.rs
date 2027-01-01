//! DNS tunnels under a proxy of the server's: Slipstream (crate::slipstream), and dnstt's kind: DNSTT, NoizDNS and VayDNS. Streams (smux) in Noise, on KCP, whose packets are the names of
//! DNS questions and what their answers hold; the questions spread over several resolvers. One tunnel for every
//! connection, made again when it is over. Its server only answers, so what comes in is as fast as questions are out.

pub(crate) mod kcp;
mod noise;
#[cfg(test)]
mod tests;
pub(crate) mod ways;
pub(crate) mod wire;

use crate::dns;
use crate::noise::random_bytes;
use crate::resolvers::Resolver;
use crate::v2ray::{Outbound, Stream};
use kcp::Kcp;
use noise::{Cipher, Handshake};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use ways::Ways;
use wire::{RECORDS, Wire};

/// How many resolvers share a tunnel's questions, as the page offers them.
pub const BALANCE: [usize; 4] = [1, 8, 12, 16];
const HANDSHAKE: Duration = Duration::from_secs(30);
/// Nothing acknowledged, or no answer at all, for so long: the tunnel is over
pub(crate) const STUCK: Duration = Duration::from_secs(40);
/// Questions out at once, at the most
const QUESTIONS: f32 = 512.0;
/// A tunnel nobody has a stream on for so long ends, and the next stream makes another: kept, it asks for nothing thousands of
/// times a day, all under one domain
const UNUSED: Duration = Duration::from_secs(20);
/// The least share of answers that is to have something in it
const FULL: f32 = 0.4;
/// The timed questions of a tunnel at rest
const SOON: Duration = Duration::from_millis(250);
const LATEST: Duration = Duration::from_secs(5);
/// An acknowledgement waits so long for a question that goes anyway
const ACK: Duration = Duration::from_millis(5);
// smux, version 2
const SYN: u8 = 0;
const FIN: u8 = 1;
const PSH: u8 = 2;
const NOP: u8 = 3;
const UPD: u8 = 4;
/// What the server sends on a stream before we say more was read, and what it takes at first
const WINDOW: u32 = 1 << 20;
const THEIRS: u32 = 1 << 18;

type Opens = (mpsc::Sender<DuplexStream>, Arc<OnceLock<String>>);

pub struct Config {
    pub(crate) wire: Wire,
    /// the server's; Slipstream's has none
    key: Option<[u8; 32]>,
    resolvers: Vec<SocketAddr>,
    /// the resolvers when not over UDP: TCP, TLS, or HTTPS's one address
    clients: Vec<dns::Server>,
    /// what looks up HTTPS's name, and TLS's hello and tricks
    by: dns::Server,
    hello: &'static crate::tls::Hello,
    tricks: crate::fragment::Tricks,
    /// ways each question goes by; 0: all
    copies: usize,
    /// a packet's most bytes, and questions a second (0: any)
    pub(crate) mtu: usize,
    rate: f64,
    keepalive: Duration,
    tunnel: Mutex<Option<Opens>>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a DNS tunnel over {} resolvers", self.resolvers.len().max(self.clients.len()))
    }
}
impl PartialEq for Config {
    fn eq(&self, other: &Config) -> bool {
        std::ptr::eq(self, other)
    }
}

/// The config that connects with a tunnel as crate::tunnel_links reads it: its own resolvers, then the bank's best, up to
/// as many as it is to be spread over.
pub fn config(tunnel: &Value, bank: &[Resolver]) -> Result<String, String> {
    crate::tunnel_links::check(tunnel)?;
    let s = |k: &str| tunnel[k].as_str().unwrap_or("");
    // it goes through no resolver
    if s("protocol") == "tor" {
        return Ok(json!({"outbounds": [crate::tunnel_links::tor(tunnel)]}).to_string());
    }
    let balance = tunnel["balance"].as_u64().unwrap_or(8) as usize;
    let mut resolvers: Vec<SocketAddr> = Vec::new();
    // the bank's that let the tunnel's own records by, and then the others
    let record = match s("protocol") {
        "soar" => crate::soar::records(s("jiyu_a"))?.to_vec(),
        "masterdns" if s("engine") == "cottenmax" => crate::soar::records("")?.to_vec(),
        "vaydns" | "masterdns" => vec![RECORDS.iter().find(|r| r.0.eq_ignore_ascii_case(s("record"))).map_or(16, |r| r.1 & 0x7fff)],
        _ => vec![16],
    };
    let (pass, others): (Vec<&Resolver>, Vec<&Resolver>) = bank.iter().partition(|b| b.records().any(|r| record.contains(&r.1)));
    for r in addresses(s("resolvers")).into_iter().chain(addresses(s("candidates"))).chain(pass.into_iter().chain(others).map(|r| SocketAddr::new(IpAddr::V4(r.ip), 53))) {
        if resolvers.len() < balance && !resolvers.contains(&r) {
            resolvers.push(r);
        }
    }
    if resolvers.is_empty() && s("dns") != "doh" {
        return Err("No resolver to go through: write some, or scan for the bank".into());
    }
    let list = resolvers.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", ");
    if s("protocol") == "masterdns" && s("engine") == "cottenmax" {
        let o = json!({"type": "soardns", "tag": "dnstt", "server": resolvers[0].ip().to_string(), "server_port": resolvers[0].port(), "resolvers": list, "domain": s("domain"), "secret": s("key"),
            "copies": tunnel["copies"].as_u64().unwrap_or(1)});
        return Ok(json!({"outbounds": [o]}).to_string());
    }
    if s("protocol") == "masterdns" {
        let mut o = json!({"type": "masterdnsvpn", "tag": "dnstt", "server": resolvers[0].ip().to_string(), "server_port": resolvers[0].port(), "resolvers": list});
        ["domain", "more_domains", "spare_domains", "key", "method", "copies", "engine", "record"].iter().filter(|k| !tunnel[**k].is_null()).for_each(|k| o[*k] = tunnel[*k].clone());
        return Ok(json!({"outbounds": [o]}).to_string());
    }
    let ssh = || {
        let key = s("ssh_key").trim();
        json!({"type": "ssh", "user": s("username"), "password": s("password"), "private_key": if key.is_empty() { Value::Null } else { json!(format!("{key}\n")) }, "private_key_passphrase": s("ssh_passphrase")})
    };
    let with = |mut o: Value, more: Value| {
        o.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone().into_iter().filter(|(_, v)| !v.is_null() && v != ""));
        o
    };
    if s("protocol") == "soar" {
        let mut all = vec![json!({"type": "soardns", "tag": "soar", "server": resolvers[0].ip().to_string(), "server_port": resolvers[0].port(), "resolvers": list, "domain": s("domain"), "key": s("key"),
            "copies": tunnel["copies"].as_u64().unwrap_or(1), "tcp": s("tcp"), "jiyu_a": s("jiyu_a")})];
        if s("through") == "ssh" {
            // its server opens each connection itself: the SSH server is one it reaches
            let host = Some(s("ssh_host").trim()).filter(|h| !h.is_empty()).unwrap_or("127.0.0.1");
            all.push(with(json!({"tag": "dnstt", "server": host, "server_port": tunnel["ssh_port"].as_u64().unwrap_or(22), "detour": "soar"}), ssh()));
        }
        return Ok(json!({"outbounds": all}).to_string());
    }
    let mut transport = tunnel.clone();
    transport["type"] = "dnstt".into();
    transport["resolvers"] = list.into();
    let server = resolvers.first().copied().unwrap_or(SocketAddr::from(([127, 0, 0, 1], 53)));
    let o = json!({"tag": "dnstt", "server": server.ip().to_string(), "server_port": server.port(), "transport": transport});
    let more = if s("through") == "ssh" {
        ssh()
    } else {
        json!({"type": "socks", "version": "5", "username": s("username"), "password": s("password"), "network": "tcp"})
    };
    Ok(json!({"outbounds": [with(o, more)]}).to_string())
}

/// The addresses in a list; a name is none, there is nothing yet to look it up with.
pub(crate) fn addresses(list: &str) -> Vec<SocketAddr> {
    let one = |r: &str| r.parse().ok().or_else(|| Some(SocketAddr::new(r.trim_matches(['[', ']']).parse().ok()?, 53)));
    list.split([',', ' ', '\n', '\r', '\t', ';']).filter_map(one).collect()
}

impl Config {
    pub fn parse(t: &Value, settings: &Value) -> Result<Config, String> {
        let s = |k: &str| t[k].as_str().unwrap_or("");
        let n = |k: &str| t[k].as_u64().unwrap_or(0) as usize;
        let on = |k: &str| t[k] == true;
        let kind = s("protocol");
        let domain: Vec<Vec<u8>> = s("domain").trim().trim_end_matches('.').split('.').map(|l| l.as_bytes().to_vec()).collect();
        let whole = 63..=63;
        let base = Wire { domain, short: false, client_id: 8, padding: (3, 8), name: 254, labels: 0, label: whole, record: 16, answer: 4096 };
        let wire = match kind {
            "dnstt" => base,
            "noizdns" if on("stealth") => Wire { padding: (1, 8), name: 253, label: 25..=40, answer: 1232, ..base },
            "noizdns" => Wire { padding: (1, 8), answer: 1232, ..base },
            "vaydns" => {
                let name = s("record");
                let record = if name.is_empty() { 16 } else { RECORDS.iter().find(|r| r.0.eq_ignore_ascii_case(name)).ok_or_else(|| format!("VayDNS: no record {name}"))?.1 };
                let compat = on("compat");
                let name = match (t["name_length"].as_u64().unwrap_or(if compat { 0 } else { 101 }), compat) {
                    (1..=253, _) => n("name_length").max(if t["name_length"].is_null() { 101 } else { 1 }),
                    (_, false) if t["name_length"].is_null() || n("name_length") == 0 => 101,
                    _ => 253,
                };
                let labels = n("labels");
                if compat {
                    Wire { name, labels, record, ..base }
                } else {
                    let client_id = match n("client_id") { 0 => 2, n => n.min(16) };
                    Wire { short: true, client_id, padding: (1, 4), name, labels, record, ..base }
                }
            }
            // QUIC's packets as they are
            "slipstream" => Wire { short: true, client_id: 0, padding: (0, 0), name: 253, answer: 1232, ..base },
            other => return Err(format!("not a tunnel of this kind: {other}")),
        };
        let mut mtu = wire.most();
        if kind == "slipstream" && mtu < crate::slipstream::LEAST {
            return Err("The domain is too long for Slipstream: 40 letters at the most".into());
        }
        if n("payload") >= 50 {
            mtu = mtu.min(n("payload"));
        }
        if mtu < kcp::HEADER + 1 {
            return Err(format!("The domain is too long for this tunnel: {mtu} bytes a question are left"));
        }
        let resolvers = addresses(s("resolvers"));
        let server = |text: String| dns::Server::parse(&text);
        let clients = match s("dns") {
            "" | "udp" => Vec::new(),
            "tcp" => resolvers.iter().map(|r| server(format!("tcp://{r}"))).collect::<Result<_, _>>()?,
            "dot" => resolvers.iter().map(|r| server(format!("tls://{}", SocketAddr::new(r.ip(), if r.port() == 53 { 853 } else { r.port() })))).collect::<Result<_, _>>()?,
            "doh" => vec![server(s("doh_url").into())?],
            other => return Err(format!("no way to ask resolvers: {other}")),
        };
        if resolvers.is_empty() && clients.is_empty() {
            return Err("no resolver".into());
        }
        // the server ends a tunnel it hears nothing of: VayDNS's after 10 s
        let keepalive = match n("keepalive") { 0 if kind == "vaydns" && !on("compat") => 2, 0 => 10, n => n };
        Ok(Config {
            wire, resolvers, clients, mtu,
            key: if kind == "slipstream" { None } else { Some(crate::tunnel_links::hex(s("key")).ok_or("the server's public key is 64 hex digits")?) },
            by: dns::Server::from_settings(settings, "direct-dns-address")?,
            hello: crate::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or("")),
            tricks: crate::fragment::Tricks::from_settings(settings, false)?,
            copies: t["copies"].as_u64().unwrap_or(1) as usize,
            rate: t["rate"].as_f64().unwrap_or(0.0),
            keepalive: Duration::from_secs(keepalive as u64),
            tunnel: Default::default(),
        })
    }
}

/// A stream through the tunnel, which is made if there is none.
pub(crate) fn connect(outbound: &Outbound, config: &Arc<Config>) -> io::Result<Stream> {
    let (near, far) = tokio::io::duplex(1 << 16);
    let mut kept = config.tunnel.lock().unwrap_or_else(|e| e.into_inner());
    let mut far = Some(far);
    if let Some((opens, over)) = kept.as_ref() {
        match opens.try_send(far.take().expect("there")) {
            Ok(()) => return Ok(Box::new(Tube::new(near, over.clone(), false))),
            Err(mpsc::error::TrySendError::Full(_)) => return Err(io::Error::other("too many connections wait for the DNS tunnel")),
            Err(mpsc::error::TrySendError::Closed(pipe)) => far = Some(pipe),
        }
    }
    let ways = dns::Ways { udp: outbound.udp.clone(), tcp: outbound.dial.clone() };
    let by = dns::Client::new(config.by.clone(), ways.clone(), config.hello, config.tricks.clone(), None);
    let clients = config.clients.iter().map(|s| dns::Client::new(s.clone(), ways.clone(), config.hello, config.tricks.clone(), Some(by.clone()))).collect();
    let (ways, answers) = Ways::new(outbound, &config.resolvers, clients, config.copies)?;
    let (opens, asked) = mpsc::channel(256);
    let over = Arc::new(OnceLock::new());
    opens.try_send(far.expect("there")).expect("room for the first");
    *kept = Some((opens, over.clone()));
    let said = over.clone();
    match config.key {
        Some(key) => drop(tokio::spawn(Tunnel::new(config, key, ways).run(asked, answers, said))),
        None => drop(tokio::spawn(crate::slipstream::run(config.clone(), ways, asked, answers, said))),
    }
    Ok(Box::new(Tube::new(near, over, false)))
}

/// An app's end of a stream.
pub(crate) struct Tube {
    pipe: DuplexStream,
    /// why the tunnel is over
    over: Arc<OnceLock<String>>,
    /// whether the server can be told that no more is to come and still be listened to: smux cannot, only a drop ends
    /// its streams
    half: bool,
}

impl Tube {
    pub(crate) fn new(pipe: DuplexStream, over: Arc<OnceLock<String>>, half: bool) -> Tube {
        Tube { pipe, over, half }
    }
}

impl AsyncRead for Tube {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.pipe).poll_read(cx, buf))?;
        match self.over.get() {
            Some(why) if buf.filled().len() == before && buf.remaining() > 0 => Poll::Ready(Err(io::Error::other(why.clone()))),
            _ => Poll::Ready(Ok(())),
        }
    }
}
impl AsyncWrite for Tube {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = ready!(Pin::new(&mut self.pipe).poll_write(cx, buf));
        Poll::Ready(match self.over.get() {
            Some(why) if r.is_err() => Err(io::Error::other(why.clone())),
            _ => r,
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.half { Pin::new(&mut self.pipe).poll_shutdown(cx) } else { Poll::Ready(Ok(())) }
    }
}

struct Open {
    /// what comes, to its writer; None once the server ended it
    incoming: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// what the server takes yet, and up to where it said so
    window: Arc<Semaphore>,
    granted: u32,
}

struct Tunnel {
    config: Arc<Config>,
    client: Vec<u8>,
    kcp: Kcp,
    ways: Ways,
    handshake: Handshake,
    /// what seals ours and opens theirs, after the handshake
    ciphers: Option<(Cipher, Cipher)>,
    /// bytes that came: Noise's, and smux's
    sealed: Vec<u8>,
    frames: Vec<u8>,
    streams: HashMap<u32, Open>,
    last: u32,
    /// questions to keep out for what comes, and the share of the last answers that had something
    want: f32,
    full: f32,
    owed: Option<Instant>,
    rest: Duration,
    asked: Instant,
    heard: Instant,
    any: bool,
    said: Instant,
    /// the rate's questions to spend
    tokens: f64,
    filled: Instant,
}

impl Tunnel {
    fn new(config: &Arc<Config>, key: [u8; 32], ways: Ways) -> Tunnel {
        let conversation = u32::from_le_bytes(random_bytes(4).try_into().expect("4 bytes"));
        let mut kcp = Kcp::new(conversation, config.mtu);
        let (handshake, first) = Handshake::new(key);
        kcp.push(&first);
        let now = Instant::now();
        Tunnel {
            client: random_bytes(config.wire.client_id), kcp, ways, handshake, ciphers: None, sealed: Vec::new(), frames: Vec::new(), streams: HashMap::new(), last: 1,
            want: 1.0, full: 1.0, owed: None, rest: SOON, asked: now, heard: now, any: false, said: now, tokens: 1.0, filled: now, config: config.clone(),
        }
    }

    async fn run(mut self, mut opens: mpsc::Receiver<DuplexStream>, mut answers: mpsc::Receiver<(usize, Vec<u8>)>, over: Arc<OnceLock<String>>) {
        let start = Instant::now();
        // streams' bytes for the server (none: the end), and how much of theirs was read
        let (data, mut up) = mpsc::channel::<(u32, Vec<u8>)>(8);
        let (read, mut consumed) = mpsc::unbounded_channel::<(u32, u32)>();
        let (mut wanted, mut used) = (true, start);
        #[cfg(test)]
        let mut last = start;
        let why = loop {
            self.send();
            let ready = self.ciphers.is_some();
            tokio::select! {
                Some((way, message)) = answers.recv() => {
                    let mut bad = self.take(way, &message).err();
                    // all that is there, before the next questions
                    while bad.is_none() && let Ok((way, message)) = answers.try_recv() {
                        bad = self.take(way, &message).err();
                    }
                    if let Some(why) = bad { break format!("the DNS tunnel: {why}") }
                }
                pipe = opens.recv(), if ready && wanted => match pipe {
                    Some(pipe) => self.open(pipe, &data, &read),
                    None => wanted = false,
                },
                Some((id, bytes)) = up.recv(), if self.kcp.room() => {
                    if bytes.is_empty() {
                        self.streams.remove(&id);
                        self.say(FIN, id, &[]);
                    } else {
                        self.say(PSH, id, &bytes);
                    }
                }
                Some((id, count)) = consumed.recv() => self.say(UPD, id, &[count.to_le_bytes(), WINDOW.to_le_bytes()].concat()),
                _ = tokio::time::sleep(self.wait()) => {}
            }
            self.ways.check();
            #[cfg(test)]
            if std::env::var("TRACE").is_ok() && last.elapsed() > Duration::from_millis(500) {
                last = Instant::now();
                eprintln!("{:?} {:.1}s want {:.0} full {:.2} out {} {} {}", self.config, start.elapsed().as_secs_f32(), self.want, self.full, self.ways.out(), self.kcp.state(), self.ways.state());
            }
            let (heard, name) = (self.heard.elapsed(), if self.any { "the DNS tunnel's server stopped answering" } else { "no answer from the DNS tunnel's server through these resolvers" });
            if self.ciphers.is_none() && start.elapsed() > HANDSHAKE {
                break if self.any { "the DNS tunnel's server answers, but does not take us: is the key its own?".into() } else { name.into() };
            }
            if self.ciphers.is_some() && (heard > STUCK || !self.kcp.idle() && self.kcp.moved.elapsed() > STUCK) {
                break name.into();
            }
            if self.kcp.forgotten {
                break "the DNS tunnel's server started over".into();
            }
            if !self.streams.is_empty() {
                used = Instant::now();
            } else if ready && used.elapsed() > UNUSED {
                // one that waits in there still comes
                opens.close();
            }
            if !wanted && self.streams.is_empty() && self.kcp.idle() {
                break String::new();
            }
            if self.ciphers.is_some() && self.said.elapsed() > self.config.keepalive {
                self.say(NOP, 0, &[]);
            }
        };
        // before the pipes close: their ends say why
        let _ = over.set(why);
    }

    /// A smux frame to the server.
    fn say(&mut self, command: u8, stream: u32, data: &[u8]) {
        let Some((seal, _)) = &mut self.ciphers else { return };
        let frame = [&[2, command][..], &(data.len() as u16).to_le_bytes(), &stream.to_le_bytes(), data].concat();
        self.kcp.push(&seal.messages(&frame));
        self.said = Instant::now();
        if command != NOP {
            self.rest = SOON;
        }
    }

    fn open(&mut self, pipe: DuplexStream, data: &mpsc::Sender<(u32, Vec<u8>)>, read: &mpsc::UnboundedSender<(u32, u32)>) {
        self.last = self.last.wrapping_add(2);
        let id = self.last;
        self.say(SYN, id, &[]);
        let (mut from, mut to) = tokio::io::split(pipe);
        let (incoming, mut came) = mpsc::unbounded_channel::<Vec<u8>>();
        let window = Arc::new(Semaphore::new(THEIRS as usize));
        self.streams.insert(id, Open { incoming: Some(incoming), window: window.clone(), granted: THEIRS });
        let data = data.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 4080];
            loop {
                let n = from.read(&mut buf).await.unwrap_or(0);
                match window.acquire_many(n as u32).await {
                    Ok(permit) => permit.forget(),
                    Err(_) => return,
                }
                if data.send((id, buf[..n].to_vec())).await.is_err() || n == 0 {
                    return;
                }
            }
        });
        let read = read.clone();
        tokio::spawn(async move {
            let (mut total, mut told) = (0u32, 0u32);
            while let Some(bytes) = came.recv().await {
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
                let first = total == 0;
                total = total.wrapping_add(bytes.len() as u32);
                if first || total.wrapping_sub(told) >= WINDOW / 2 {
                    told = total;
                    let _ = read.send((id, total));
                }
            }
            let _ = to.shutdown().await;
        });
    }

    /// What an answer brings.
    fn take(&mut self, way: usize, message: &[u8]) -> Result<(), &'static str> {
        if !self.ways.known(way, message) {
            return Ok(());
        }
        // none of the server's: an error, a censor's; the true one may come yet
        let Some(packets) = self.config.wire.answer(message) else { return Ok(()) };
        self.ways.answered(message);
        (self.heard, self.any) = (Instant::now(), true);
        // an empty one now and then is the price of never keeping the server waiting
        self.full += (if packets.is_empty() { 0.0 } else { 1.0 } - self.full) / 16.0;
        // at the start of something each that has some doubles them
        let step = if self.full >= FULL || !packets.is_empty() && self.want < 32.0 { 1.0 } else { -1.0 };
        let most = if self.ciphers.is_some() && self.streams.is_empty() { 1.0 } else { QUESTIONS };
        self.want = (self.want + step).clamp(if packets.is_empty() { 0.0 } else { 1.0 }, most);
        if packets.is_empty() {
            return Ok(());
        }
        self.rest = SOON;
        packets.iter().for_each(|p| self.kcp.input(p, &mut self.sealed));
        if self.kcp.owes() {
            self.owed.get_or_insert(Instant::now());
        }
        if self.ciphers.is_none() {
            match self.handshake.finish(&mut self.sealed) {
                None => return Ok(()),
                Some(made) => self.ciphers = Some(made?),
            }
        }
        let (_, open) = self.ciphers.as_mut().expect("made");
        self.frames.extend(open.read(&mut self.sealed)?);
        let frames = std::mem::take(&mut self.frames);
        let mut rest = &frames[..];
        while let Some((head, more)) = rest.split_at_checked(8) {
            let id = u32::from_le_bytes(head[4..].try_into().expect("4 bytes"));
            let Some((data, more)) = more.split_at_checked(u16::from_le_bytes([head[2], head[3]]).into()) else { break };
            rest = more;
            if head[0] != 2 {
                return Err("a frame of another version of smux");
            }
            let Some(stream) = self.streams.get_mut(&id) else { continue };
            match head[1] {
                PSH => drop(stream.incoming.as_ref().map(|i| i.send(data.to_vec()))),
                FIN => stream.incoming = None,
                UPD if data.len() == 8 => {
                    let long = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
                    let to = long(0).wrapping_add(long(4));
                    let more = to.wrapping_sub(stream.granted) as i32;
                    if more > 0 {
                        stream.window.add_permits(more as usize);
                        stream.granted = to;
                    }
                }
                _ => {}
            }
        }
        self.frames = rest.to_vec();
        Ok(())
    }

    /// The questions that are to go now.
    fn send(&mut self) {
        let now = Instant::now();
        let rate = self.config.rate;
        if rate > 0.0 {
            self.tokens = (self.tokens + (now - self.filled).as_secs_f64() * rate).min(rate.max(1.0));
            self.filled = now;
        }
        while self.ways.room() && (rate <= 0.0 || self.tokens >= 1.0) {
            let data = self.kcp.due();
            let timed = now.duration_since(self.asked) >= self.rest;
            let acks = self.owed.is_some_and(|at| now - at >= ACK);
            if !(data || acks || timed || (self.ways.out() as f32) < self.want) {
                break;
            }
            let packet = self.kcp.packet(self.ways.out() * 5 / 4 + 8);
            if timed && packet.is_empty() {
                self.rest = (self.rest * 2).min(LATEST);
            }
            if !self.kcp.owes() {
                self.owed = None;
            }
            let (wire, client, turn) = (&self.config.wire, &self.client, self.kcp.turn);
            self.ways.ask(|id| wire.question(id, client, &packet, turn));
            self.asked = now;
            self.tokens -= 1.0;
        }
        let (wire, client) = (&self.config.wire, &self.client);
        self.ways.probe(|id| wire.question(id, client, &[], false));
    }

    /// How long nothing is to be done, if nothing comes.
    fn wait(&self) -> Duration {
        let mut wait = Duration::from_millis(500).min(self.rest.saturating_sub(self.asked.elapsed()));
        if let Some(ms) = self.kcp.wait() {
            wait = wait.min(Duration::from_millis(ms.into()));
        }
        if let Some(at) = self.owed {
            wait = wait.min(ACK.saturating_sub(at.elapsed()));
        }
        // with no room, or none of the rate left, an answer or the clock brings it
        wait.max(Duration::from_millis(if self.ways.room() { 1 } else { 10 }))
    }
}
