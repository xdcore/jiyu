//! Shadowsocks' plugins, in this process: simple-obfs (obfs-local, HTTP's look or TLS's), v2ray-plugin (a WebSocket, with
//! its mux of one connection) and shadow-tls (crate::shadowtls).

use crate::framing::{Codec, Framed, Headed};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::shadowtls::ShadowTls;
use crate::v2ray::{Outbound, Stream};
use base64::Engine as _;
use std::io;
use std::ops::Range;

#[derive(Default)]
pub(crate) enum Plugin {
    #[default]
    None,
    ObfsHttp(String),
    ObfsTls(String),
    /// the outbound's own transport and TLS, set from its options; in a mux or not
    V2ray { mux: bool },
    ShadowTls(ShadowTls),
}

/// SIP003's options, "a=b;c": a flag is itself.
pub(crate) fn options(text: &str) -> Vec<(String, String)> {
    text.split(';').map(str::trim).filter(|o| !o.is_empty()).map(|o| o.split_once('=').unwrap_or((o, "true"))).map(|(k, v)| (k.trim().into(), v.trim().into())).collect()
}

impl Plugin {
    /// A stream to the server through it.
    pub async fn connect(&self, outbound: &Outbound) -> io::Result<Stream> {
        let port = outbound.addresses.first().map_or(80, |a| a.port());
        Ok(match self {
            Plugin::None => outbound.open().await?,
            Plugin::V2ray { mux: false } => outbound.open().await?,
            Plugin::V2ray { mux: true } => Box::new(Framed::new(outbound.open().await?, Mux::default())),
            Plugin::ObfsHttp(host) => {
                let answered = Box::new(|b: &[u8]| Ok(b.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4)));
                Box::new(Framed::new(Headed::new(outbound.open().await?, answered), HttpLook { host: Some(if port == 80 { host.clone() } else { format!("{host}:{port}") }) }))
            }
            Plugin::ObfsTls(host) => Box::new(Framed::new(outbound.open().await?, TlsLook { host: Some(host.clone()), answered: false })),
            Plugin::ShadowTls(s) => s.connect(outbound).await?,
        })
    }
}

/// A WebSocket's request in front of the first bytes, and nothing after.
struct HttpLook {
    host: Option<String>,
}

impl Codec for HttpLook {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let data = &data[..data.len().min(16 << 10)];
        if let Some(host) = self.host.take() {
            let key = base64::engine::general_purpose::URL_SAFE.encode(random_bytes(16));
            let version = random_bytes(1)[0] % 54;
            out.put(format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.{version}.0\r\nContent-Length: {}\r\nConnection: Upgrade\r\nSec-Websocket-Key: {key}\r\nUpgrade: websocket\r\n\r\n", data.len()).as_bytes());
        }
        out.put(data);
        Ok(data.len())
    }
    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(Some(there.len()))
    }
    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        Ok(0..frame.len())
    }
}

/// A ClientHello whose session ticket is the first bytes, then records of application data.
struct TlsLook {
    host: Option<String>,
    answered: bool,
}

fn hello(data: &[u8], host: &str) -> Vec<u8> {
    let u16s = |n: usize| (n as u16).to_be_bytes();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
    const CIPHERS: [u8; 56] = [
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
        0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ];
    const REST: [u8; 66] = [
        // ec_point_formats, supported_groups, signature_algorithms, encrypt_then_mac, extended_master_secret
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06,
        0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
    ];
    let more = data.len() + host.len();
    [
        &[22, 3, 1][..], &u16s(212 + more), &[1, 0], &u16s(208 + more), &[3, 3], &now.to_be_bytes(), &random_bytes(28), &[32], &random_bytes(32), &u16s(CIPHERS.len()), &CIPHERS, &[1, 0], &u16s(79 + more),
        &[0, 0x23], &u16s(data.len()), data, &[0, 0], &u16s(host.len() + 5), &u16s(host.len() + 3), &[0], &u16s(host.len()), host.as_bytes(), &REST,
    ].concat()
}

impl Codec for TlsLook {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let data = &data[..data.len().min(1 << 14)];
        if let Some(host) = self.host.take() {
            out.put(&hello(data, &host));
            return Ok(data.len());
        }
        out.put(&[0x17, 3, 3]);
        out.put(&(data.len() as u16).to_be_bytes());
        out.put(data);
        Ok(data.len())
    }

    /// Records; before the first, a ServerHello and a ChangeCipherSpec of a fixed length.
    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        let head = if self.answered { 3 } else { 105 };
        Ok(there.get(head..head + 2).map(|b| head + 2 + usize::from(u16::from_be_bytes([b[0], b[1]]))))
    }

    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        let head = if std::mem::replace(&mut self.answered, true) { 3 } else { 105 };
        Ok(head + 2..frame.len())
    }
}

/// Mux.Cool with one connection in it.
#[derive(Default)]
struct Mux {
    asked: bool,
}

impl Codec for Mux {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let data = &data[..data.len().min(8 << 10)];
        if std::mem::replace(&mut self.asked, true) {
            out.put(&[0, 4, 0, 0, 2, 1]);
        } else {
            // a new connection, over TCP, to v2ray's own name for its mux, port 666
            let name = b"v1.mux.cool";
            out.put(&[0, 5 + 4 + name.len() as u8, 0, 0, 1, 1, 1, 0x02, 0x9a, 2, name.len() as u8]);
            out.put(name);
        }
        out.put(&(data.len() as u16).to_be_bytes());
        out.put(data);
        Ok(data.len())
    }

    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(&[high, low, _, _, status, option]) = there.get(..6) else { return Ok(None) };
        let head = 2 + usize::from(u16::from_be_bytes([high, low]));
        if status == 3 || option & 2 != 0 {
            return Ok(Some(0));
        }
        if option & 1 == 0 {
            return Ok(Some(head.max(6)));
        }
        Ok(there.get(head..head + 2).map(|b| head + 2 + usize::from(u16::from_be_bytes([b[0], b[1]]))))
    }

    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        let head = 2 + usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        Ok(if frame[5] & 1 == 1 && frame[4] == 2 { head + 2..frame.len() } else { 0..0 })
    }
}
