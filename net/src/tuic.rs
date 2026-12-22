//! TUIC version 5's client (sing-quic's tuic): the user's token out of the TLS session, a stream a connection, UDP in
//! datagrams or on streams of their own.

use crate::framing::{Packets, Piece};
use crate::pool::Buffer;
use crate::quic_way::{Bytes, Session, Shared, Way};
use crate::relay::{Opening, Protocol, Target};
use crate::v2ray::Outbound;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const VERSION: u8 = 5;
const AUTHENTICATE: u8 = 0;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const HEARTBEAT: u8 = 4;
const DATAGRAM: usize = 15000;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("TUIC: {e}"))
}

/// How UDP goes.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Udp {
    Native,
    Quic,
    /// sing-box's own: over a TCP connection of the proxy's
    OverStream,
}

pub(crate) struct Client {
    pub uuid: [u8; 16],
    pub password: String,
    pub way: Way,
    pub udp: Udp,
    pub heartbeat: Duration,
    pub congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
    pub session: Shared,
}

/// The kinds of address are TUIC's own.
fn address(target: &Target) -> io::Result<Vec<u8>> {
    let (mut out, port) = match target {
        Target::Ip(a) => match a.ip() {
            IpAddr::V4(ip) => ([&[1][..], &ip.octets()].concat(), a.port()),
            IpAddr::V6(ip) => ([&[2][..], &ip.octets()].concat(), a.port()),
        },
        Target::Name(name, port) => {
            let length = u8::try_from(name.len()).map_err(|_| other("a name over 255 bytes"))?;
            ([&[0, length][..], name.as_bytes()].concat(), *port)
        }
    };
    out.extend(port.to_be_bytes());
    Ok(out)
}

/// A packet's message: the session, the packet's number, how many pieces and which, its length and address.
fn read(message: &[u8]) -> Option<(u32, Piece)> {
    let mut b = Bytes(message);
    if b.u8()? != VERSION || b.u8()? != PACKET {
        return None;
    }
    let (id, packet, total, index, length) = (b.u16()?, b.u16()?, b.u8()?, b.u8()?, b.u16()?);
    let address = match b.u8()? {
        0 => usize::from(b.u8()?) + 2,
        1 => 4 + 2,
        2 => 16 + 2,
        // a later piece's
        0xff => 0,
        _ => return None,
    };
    b.take(address)?;
    (b.0.len() == usize::from(length)).then(|| (id.into(), Piece { packet, index, total, data: b.0.to_vec() }))
}

impl Client {
    async fn session(&self, outbound: &Outbound) -> io::Result<Arc<Session>> {
        self.session.get(async {
            let conn = self.way.connect(outbound, self.congestion.clone()).await?;
            let mut token = [0; 32];
            conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes()).map_err(|_| other("no token of the TLS session"))?;
            let mut hello = conn.open_uni().await.map_err(other)?;
            hello.write_all(&[&[VERSION, AUTHENTICATE][..], &self.uuid, &token].concat()).await?;
            let _ = hello.finish();
            let session = Session::new(conn.clone(), read);
            let (alive, every) = (conn.clone(), self.heartbeat);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(every).await;
                    if alive.send_datagram(bytes::Bytes::from_static(&[VERSION, HEARTBEAT])).is_err() {
                        return;
                    }
                }
            });
            if self.udp == Udp::Quic {
                let weak = Arc::downgrade(&session);
                tokio::spawn(async move {
                    while let Ok(mut stream) = conn.accept_uni().await {
                        let weak = weak.clone();
                        tokio::spawn(async move {
                            if let Ok(message) = stream.read_to_end(1 << 16).await
                                && let (Some((id, piece)), Some(session)) = (read(&message), weak.upgrade())
                            {
                                session.take(id, piece);
                            }
                        });
                    }
                });
            }
            Ok(session)
        }).await
    }

    async fn open(&self, outbound: &Outbound, target: &Target, udp: bool) -> io::Result<Opening> {
        let session = self.session(outbound).await?;
        let mut request = Buffer::default();
        if udp && self.udp != Udp::OverStream {
            let to = address(target)?;
            // the numbers are of 16 bits
            let mut flow = session.flow(None, move |id, packet, index, total, data| {
                let to = if index == 0 { &to[..] } else { &[0xff] };
                [&[VERSION, PACKET][..], &(id as u16).to_be_bytes(), &packet.to_be_bytes(), &[total, index], &(data.len() as u16).to_be_bytes(), to, data].concat()
            });
            flow.on_streams = self.udp == Udp::Quic;
            flow.over = Some(Box::new(|session, id| {
                let Some(conn) = session.upgrade().map(|s| s.conn.clone()) else { return };
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        if let Ok(mut stream) = conn.open_uni().await {
                            let _ = stream.write_all(&[&[VERSION, DISSOCIATE][..], &(id as u16).to_be_bytes()].concat()).await;
                            let _ = stream.finish();
                        }
                    });
                }
            }));
            return Ok((Box::new(Packets::new(flow)), request));
        }
        request.put(&[VERSION, CONNECT]);
        if udp {
            let (to, head) = crate::framing::over_tcp(target)?;
            request.put(&address(&to)?);
            request.put(&head);
        } else {
            request.put(&address(target)?);
        }
        Ok((Box::new(session.stream().await?), request))
    }
}

impl Protocol for Client {
    fn name(&self) -> &'static str {
        "TUIC"
    }
    fn datagram(&self) -> usize {
        DATAGRAM
    }
    fn open<'a>(&'a self, outbound: &'a Outbound, target: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(self.open(outbound, target, udp))
    }
}
