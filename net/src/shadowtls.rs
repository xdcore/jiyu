//! ShadowTLS' client: a real TLS handshake with another's site, which the server passes on, then the connection's own
//! bytes in what look like that session's records. Its three versions (sing-shadowtls).

use crate::framing::{Codec, Framed};
use crate::noise::random_bytes;
use crate::pool::Buffer;
use crate::relay::{Opening, Protocol, Target};
use crate::tls::TlsStream;
use crate::v2ray::{Outbound, Stream, Tls};
use btls_sys as sys;
use foreign_types::{ForeignType, ForeignTypeRef};
use ring::hmac;
use std::ffi::{c_int, c_void};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
/// Where a record's ServerHello has its random; a ClientHello message its session ID
const SERVER_RANDOM: usize = 5 + 1 + 3 + 2;
const SESSION_ID: usize = 1 + 3 + 2 + 32 + 1;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("ShadowTLS: {e}"))
}

pub(crate) struct ShadowTls {
    pub version: u8,
    pub password: String,
    /// the handshake's own, when the outbound has none (a plugin's)
    pub tls: Option<Tls>,
}

fn keyed(password: &str) -> hmac::Context {
    hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes()))
}

fn four(mac: &hmac::Context) -> [u8; 4] {
    mac.clone().sign().as_ref()[..4].try_into().expect("20 bytes")
}

/// The server's records while the handshake goes on.
#[derive(Debug)]
struct Under<S> {
    io: S,
    version: u8,
    password: String,
    /// version 2: a MAC of all that came
    all: Vec<u8>,
    /// a record as far as it is there; then what the handshake has not taken of it
    record: Vec<u8>,
    whole: bool,
    at: usize,
    /// version 3: the server's random, and the MAC of its records
    random: Option<[u8; 32]>,
    records: Vec<u8>,
    trusted: bool,
}

impl<S> Under<S> {
    /// A whole record, as the site sent it: the server marks and masks the site's data.
    fn unmask(&mut self) -> io::Result<()> {
        let r = &mut self.record;
        match r[0] {
            HANDSHAKE if self.random.is_none() && r.get(5) == Some(&2) && r.len() > SERVER_RANDOM + 32 => {
                self.random = Some(r[SERVER_RANDOM..SERVER_RANDOM + 32].try_into().expect("32 bytes"));
                // TLS 1.2: nothing of it is masked
                self.trusted = !r.windows(6).any(|w| w == [0, 0x2b, 0, 2, 3, 4]);
            }
            DATA if self.version == 3 => {
                let random = self.random.ok_or_else(|| other("data before the server's hello"))?;
                if r.len() < 9 {
                    return Err(other("a record that is not the server's"));
                }
                self.records.extend_from_slice(&r[9..]);
                let mut mac = keyed(&self.password);
                mac.update(&random);
                mac.update(&self.records);
                if four(&mac) != r[5..9] {
                    return Err(other("the site itself answered, not the server (a wrong password?)"));
                }
                let key = ring::digest::digest(&ring::digest::SHA256, &[self.password.as_bytes(), &random].concat());
                r[9..].iter_mut().zip(key.as_ref().iter().cycle()).for_each(|(b, k)| *b ^= k);
                r.drain(5..9);
                let size = (r.len() - 5) as u16;
                r[3..5].copy_from_slice(&size.to_be_bytes());
                self.trusted = true;
            }
            _ => {}
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Under<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while !s.whole {
            let size = s.record.get(3..5).map_or(5, |b| 5 + usize::from(u16::from_be_bytes([b[0], b[1]])));
            if s.record.len() == size && size > 5 {
                s.all.extend_from_slice(if s.version == 2 { &s.record } else { &[] });
                s.unmask()?;
                (s.whole, s.at) = (true, 0);
                break;
            }
            let there = s.record.len();
            // no further than the record's end: what follows the handshake is not this one's
            s.record.resize(size, 0);
            let mut more = ReadBuf::new(&mut s.record[there..]);
            let read = Pin::new(&mut s.io).poll_read(cx, &mut more);
            let n = more.filled().len();
            s.record.truncate(there + n);
            ready!(read)?;
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        let n = buf.remaining().min(s.record.len() - s.at);
        buf.put_slice(&s.record[s.at..s.at + n]);
        s.at += n;
        if s.at == s.record.len() {
            s.record.clear();
            s.whole = false;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Under<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// The session's own stream, its TLS left behind.
struct Left<S>(TlsStream<Under<S>>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Left<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0.get_mut().io).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Left<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0.get_mut().io).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0.get_mut().io).poll_shutdown(cx)
    }
}

/// Version 3: a hello whose session ID the server knows: random bytes, and a MAC of the hello with them.
unsafe extern "C" fn client_hello(_: *mut sys::SSL, hello: *mut u8, length: usize, _: *const u8, password: *mut c_void) -> c_int {
    // SAFETY: BoringSSL's own message, of at least a session ID's end; the password is connect's, which waits for this
    let (hello, password) = unsafe { (std::slice::from_raw_parts_mut(hello, length), &*password.cast::<String>()) };
    let Some(id) = hello.get_mut(SESSION_ID..SESSION_ID + 32) else { return 0 };
    id[..28].copy_from_slice(&random_bytes(28));
    id[28..].fill(0);
    let mut mac = keyed(password);
    mac.update(hello);
    let sum = four(&mac);
    hello[SESSION_ID + 28..SESSION_ID + 32].copy_from_slice(&sum);
    1
}

impl ShadowTls {
    pub async fn connect(&self, outbound: &Outbound) -> io::Result<Stream> {
        let tls = self.tls.as_ref().or(outbound.tls.as_ref()).ok_or_else(|| other("no TLS"))?;
        let mut plain = outbound.clone();
        (plain.tls, plain.transport) = (None, crate::v2ray::Transport::Tcp);
        let io = Named(plain.base(None).await?);
        let under = Under { io, version: self.version, password: self.password.clone(), all: vec![], record: vec![], whole: false, at: 0, random: None, records: vec![], trusted: false };
        let password = Box::new(self.password.clone());
        let ssl = crate::tls::proxy_ssl(tls)?;
        if self.version == 1 {
            // its server knows the handshake's end from TLS 1.2's alone
            // SAFETY: an SSL of ours
            unsafe { sys::SSL_set_max_proto_version(ssl.as_ptr(), sys::TLS1_2_VERSION as u16) };
        }
        if self.version == 3 {
            // SAFETY: `password` is boxed and lives until the handshake is over, after which this is taken off; a handshake given up
            // on drops `made` before it
            unsafe { sys::SSL_set_client_hello_cb(ssl.as_ptr(), Some(client_hello), (&raw const *password).cast_mut().cast()) };
        }
        let mut made = TlsStream::new(ssl, under).map_err(other)?;
        let shaken = tokio::time::timeout(std::time::Duration::from_secs(15), Pin::new(&mut made).connect()).await;
        // SAFETY: the same connection, which outlives `password`
        unsafe { sys::SSL_set_client_hello_cb(made.ssl().as_ptr(), None, std::ptr::null_mut()) };
        shaken.map_err(|_| other("the server did not answer"))?.map_err(other)?;
        drop(password);
        let under = made.get_mut();
        match self.version {
            1 => Ok(Box::new(Left(made))),
            2 => {
                let mut mac = keyed(&self.password);
                mac.update(&under.all);
                let sum = mac.sign().as_ref()[..8].to_vec();
                Ok(Box::new(Framed::new(Left(made), Second { sum: Some(sum) })))
            }
            _ => {
                let random = under.random.filter(|_| under.trusted).ok_or_else(|| other("the site itself answered, not the server (a wrong password?)"))?;
                let mac = |side: &[u8]| {
                    let mut mac = keyed(&self.password);
                    mac.update(&random);
                    mac.update(side);
                    mac
                };
                // the site's last records may still come
                let mut site = keyed(&self.password);
                site.update(&random);
                site.update(&under.records);
                let codec = Third { send: mac(b"C"), receive: mac(b"S"), site: Some(site) };
                Ok(Box::new(Framed::new(Left(made), codec)))
            }
        }
    }
}

/// TlsStream wants what it is on to be printable.
struct Named(Stream);
impl std::fmt::Debug for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a stream")
    }
}
impl AsyncRead for Named {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Named {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// A record's end.
fn record(there: &[u8]) -> Option<usize> {
    there.get(3..5).map(|b| 5 + usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// Version 2: records of data, the first with a MAC of the handshake.
struct Second {
    sum: Option<Vec<u8>>,
}

impl Codec for Second {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let sum = self.sum.take().unwrap_or_default();
        let data = &data[..data.len().min((1 << 14) - sum.len())];
        out.put(&[DATA, 3, 3]);
        out.put(&((sum.len() + data.len()) as u16).to_be_bytes());
        out.put(&sum);
        out.put(data);
        Ok(data.len())
    }
    fn greet(&mut self, out: &mut Buffer) -> io::Result<()> {
        if self.sum.is_some() { self.seal(&[], out).map(drop) } else { Ok(()) }
    }
    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(record(there))
    }
    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        if frame[0] == DATA { Ok(5..frame.len()) } else { Err(other("a record that is not the server's")) }
    }
}

/// Version 3: each record with a MAC of all those before it.
struct Third {
    send: hmac::Context,
    receive: hmac::Context,
    site: Option<hmac::Context>,
}

impl Codec for Third {
    fn seal(&mut self, data: &[u8], out: &mut Buffer) -> io::Result<usize> {
        let data = &data[..data.len().min(1 << 14)];
        self.send.update(data);
        let sum = four(&self.send);
        self.send.update(&sum);
        out.put(&[DATA, 3, 3]);
        out.put(&((4 + data.len()) as u16).to_be_bytes());
        out.put(&sum);
        out.put(data);
        Ok(data.len())
    }
    fn frame(&mut self, there: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(record(there))
    }
    fn open(&mut self, frame: &mut [u8]) -> io::Result<Range<usize>> {
        // an alert: the server's at our half-close, its data still to come; one that is the end closes the connection
        if frame[0] == 21 {
            return Ok(0..0);
        }
        if frame[0] != DATA || frame.len() < 9 {
            return Err(other("a record that is not the server's"));
        }
        if let Some(site) = &mut self.site {
            site.update(&frame[9..]);
            if four(site) == frame[5..9] {
                return Ok(0..0);
            }
            self.site = None;
        }
        self.receive.update(&frame[9..]);
        let sum = four(&self.receive);
        self.receive.update(&sum);
        if sum != frame[5..9] {
            return Err(other("data that was changed on the way"));
        }
        Ok(9..frame.len())
    }
}

impl Protocol for ShadowTls {
    fn name(&self) -> &'static str {
        "ShadowTLS"
    }
    fn datagram(&self) -> usize {
        0
    }
    /// The server has one place to send to, whatever is asked.
    fn open<'a>(&'a self, outbound: &'a Outbound, _: &'a Target, udp: bool) -> crate::relay::Opens<'a> {
        Box::pin(async move {
            if udp {
                return Err(other("no UDP"));
            }
            let opening: Opening = (self.connect(outbound).await?, Buffer::default());
            Ok(opening)
        })
    }
}
