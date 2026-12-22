//! Hysteria's clients, the second version (HTTP/3's look: a request that signs in, a stream a connection) and the first,
//! after sing-quic's hysteria2 and hysteria: UDP in datagrams cut to size, Brutal when a bandwidth is given.

use crate::congestion::Rate;
use crate::framing::{Headed, Packets, Piece};
use crate::h3;
use crate::pool::Buffer;
use crate::relay::{Opening, Protocol, Target};
use crate::noise::{Range, random_bytes};
use crate::quic_way::{Bytes, Session, Shared, Way};
use crate::v2ray::Outbound;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The longest datagram the servers take
const DATAGRAM: usize = 4096;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Hysteria: {e}"))
}

pub(crate) struct Client {
    pub second: bool,
    pub password: String,
    pub way: Way,
    /// bytes a second, 0 for what the path takes (the second version alone)
    pub up: u64,
    pub down: u64,
    session: Shared,
    /// the server carries UDP
    udp: AtomicBool,
}

fn padding(from: u32, to: u32) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    random_bytes(Range { from, to }.rand() as usize).into_iter().map(|b| LETTERS[usize::from(b) % LETTERS.len()] as char).collect()
}

/// An address as Go writes it: "1.2.3.4:5", "[::1]:5", "name:5".
fn address(target: &Target) -> String {
    match target {
        Target::Ip(a) => a.to_string(),
        Target::Name(name, port) => format!("{name}:{port}"),
    }
}

fn host_port(target: &Target) -> (String, u16) {
    match target {
        Target::Ip(a) => (a.ip().to_string(), a.port()),
        Target::Name(name, port) => (name.clone(), *port),
    }
}

/// A string after its length, a varint.
fn sized(text: &[u8], out: &mut Vec<u8>) {
    h3::varint(text.len() as u64, out);
    out.extend_from_slice(text);
}

/// Hysteria 2's message: its session, packet, place, count and address, then the data.
fn read_second(message: &[u8]) -> Option<(u32, Piece)> {
    let mut b = Bytes(message);
    let (id, packet, index, total) = (b.u32()?, b.u16()?, b.u8()?, b.u8()?);
    b.sized()?;
    Some((id, Piece { packet, index, total, data: b.0.to_vec() }))
}

/// Hysteria 1's: its session, address, packet, place, count and length.
fn read_first(message: &[u8]) -> Option<(u32, Piece)> {
    let mut b = Bytes(message);
    let id = b.u32()?;
    let host = b.u16()?;
    b.take(usize::from(host) + 2)?;
    let (packet, index, total, length) = (b.u16()?, b.u8()?, b.u8()?, b.u16()?);
    (b.0.len() == usize::from(length)).then(|| (id, Piece { packet, index, total, data: b.0.to_vec() }))
}

/// A stream's answer of the second version: whether it is taken, why not, and padding.
fn answer_second(b: &[u8]) -> io::Result<Option<usize>> {
    let mut at = Bytes(b);
    let Some((status, why, _)) = (|| Some((at.u8()?, at.sized()?, at.sized()?)))() else { return Ok(None) };
    if status == 0 { Ok(Some(b.len() - at.0.len())) } else { Err(other(String::from_utf8_lossy(why))) }
}

/// The first's: with a UDP session's number.
fn answer_first(b: &[u8]) -> io::Result<Option<(usize, u32)>> {
    let mut at = Bytes(b);
    let read = (|| {
        let (fine, id, length) = (at.u8()?, at.u32()?, at.u16()?);
        Some((fine, id, at.take(length.into())?))
    })();
    match read {
        None => Ok(None),
        Some((1, id, _)) => Ok(Some((b.len() - at.0.len(), id))),
        Some((_, _, why)) => Err(other(String::from_utf8_lossy(why))),
    }
}

impl Client {
    pub fn new(second: bool, password: &str, way: Way, up: u64, down: u64) -> Client {
        Client { second, password: password.into(), way, up, down, session: Shared::default(), udp: AtomicBool::new(true) }
    }

    async fn session(&self, outbound: &Outbound) -> io::Result<Arc<Session>> {
        self.session.get(async {
            let rate = Rate::default();
            let conn = self.way.connect(outbound, Arc::new(rate.clone())).await?;
            let signed = tokio::time::timeout(Duration::from_secs(15), async { if self.second { self.sign_in(&conn, &rate).await } else { self.greet(&conn, &rate).await } });
            signed.await.map_err(|_| other("no answer to the sign-in"))??;
            Ok(Session::new(conn, if self.second { read_second } else { read_first }))
        }).await
    }

    /// The second version's: a POST the server answers with 233.
    async fn sign_in(&self, conn: &quinn::Connection, rate: &Rate) -> io::Result<()> {
        let mut control = conn.open_uni().await.map_err(other)?;
        control.write_all(&[vec![0], h3::frame(h3::SETTINGS, &[])].concat()).await?;
        // HTTP/3's control stream lasts as long as the connection
        let held = conn.clone();
        tokio::spawn(async move {
            held.closed().await;
            drop(control);
        });
        let (mut send, mut receive) = conn.open_bi().await.map_err(other)?;
        let (down, pad) = (self.down.to_string(), padding(256, 2047));
        let request = h3::request(&[
            (":authority", "hysteria"), (":method", "POST"), (":path", "/auth"), (":scheme", "https"),
            ("hysteria-auth", &self.password), ("hysteria-cc-rx", &down), ("hysteria-padding", &pad), ("content-length", "0"),
        ]);
        send.write_all(&h3::frame(h3::HEADERS, &request)).await?;
        let _ = send.finish();
        let mut read = Vec::new();
        let fields = loop {
            let mut b = Bytes(&read);
            if let (Some(kind), Some(payload)) = (b.varint(), b.sized()) {
                if kind == h3::HEADERS {
                    break h3::fields(payload).ok_or_else(|| other("an answer it cannot read"))?;
                }
                read = b.0.to_vec();
                continue;
            }
            let mut more = [0; 2048];
            match AsyncReadExt::read(&mut receive, &mut more).await? {
                0 => return Err(other("the server closed the connection")),
                n => read.extend_from_slice(&more[..n]),
            }
            if read.len() > 1 << 16 {
                return Err(other("an answer with no end"));
            }
        };
        let field = |name: &str| fields.iter().find(|f| f.0 == name).map_or("", |f| f.1.as_str());
        if field(":status") != "233" {
            return Err(other(format!("the server refused the password ({})", field(":status"))));
        }
        self.udp.store(field("hysteria-udp") == "true", Ordering::Relaxed);
        if field("hysteria-cc-rx") != "auto" {
            let most = field("hysteria-cc-rx").parse().unwrap_or(0);
            rate.set(if most == 0 { self.up } else { self.up.min(most) });
        }
        Ok(())
    }

    /// The first version's: a stream of its own, with both bandwidths and the password.
    async fn greet(&self, conn: &quinn::Connection, rate: &Rate) -> io::Result<()> {
        let (mut send, mut receive) = conn.open_bi().await.map_err(other)?;
        let password = self.password.as_bytes();
        let hello = [&[3][..], &self.up.to_be_bytes(), &self.down.to_be_bytes(), &(password.len() as u16).to_be_bytes(), password].concat();
        send.write_all(&hello).await?;
        let fine = receive.read_u8().await?;
        let (_, down) = (receive.read_u64().await?, receive.read_u64().await?);
        let mut why = vec![0; receive.read_u16().await?.into()];
        AsyncReadExt::read_exact(&mut receive, &mut why).await?;
        if fine != 1 {
            return Err(other(String::from_utf8_lossy(&why)));
        }
        rate.set(self.up.min(down));
        let held = conn.clone();
        tokio::spawn(async move {
            held.closed().await;
            drop((send, receive));
        });
        Ok(())
    }

    async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<Opening> {
        let session = self.session(outbound).await?;
        let mut request = Buffer::default();
        if udp && !self.udp.load(Ordering::Relaxed) {
            return Err(other("the server takes no UDP"));
        }
        if self.second {
            if udp {
                let mut to = Vec::new();
                sized(address(target).as_bytes(), &mut to);
                let flow = session.flow(None, move |id, packet, index, total, data| [&id.to_be_bytes()[..], &packet.to_be_bytes(), &[index, total], &to, data].concat());
                return Ok((Box::new(Packets::new(flow)), request));
            }
            let mut head = Vec::new();
            h3::varint(0x401, &mut head);
            sized(address(target).as_bytes(), &mut head);
            sized(padding(64, 511).as_bytes(), &mut head);
            request.put(&head);
            return Ok((Box::new(Headed::new(session.stream().await?, Box::new(answer_second))), request));
        }
        let (host, port) = host_port(target);
        let to = [&(host.len() as u16).to_be_bytes()[..], host.as_bytes(), &port.to_be_bytes()].concat();
        let mut stream = session.stream().await?;
        if !udp {
            request.put(&[0]);
            request.put(&to);
            return Ok((Box::new(Headed::new(stream, Box::new(|b| Ok(answer_first(b)?.map(|a| a.0))))), request));
        }
        stream.write_all(&[&[1][..], &to].concat()).await?;
        let mut read = Vec::new();
        let id = loop {
            if let Some((_, id)) = answer_first(&read)? {
                break id;
            }
            read.push(stream.read_u8().await?);
        };
        let mut flow = session.flow(Some(id), move |id, packet, index, total, data| {
            [&id.to_be_bytes()[..], &to, &packet.to_be_bytes(), &[index, total], &(data.len() as u16).to_be_bytes(), data].concat()
        });
        // the session lasts as long as its stream
        flow.over = Some(Box::new(move |_, _| drop(stream)));
        Ok((Box::new(Packets::new(flow)), request))
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        if self.second { "Hysteria 2" } else { "Hysteria" }
    }
    fn datagram(&self) -> usize {
        DATAGRAM
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}
