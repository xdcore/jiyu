//! This host's own apps' TCP, straight to the engine over the loopback (as sing-box's auto_redirect): what
//! the routes send into the TUN never goes there, so its data is copied twice less. The TUN keeps the rest:
//! UDP, the DNS, and what the host forwards (containers, a hotspot).

use super::net;
use super::tunnel::Stats;
use jiyu_net::packet::{Flow, TCP};
use jiyu_net::roam::Roaming;
use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;

/// Connections taken: the stream, its source and the destination its app asked for.
pub type Taken = mpsc::UnboundedReceiver<(Counted, SocketAddr, SocketAddr)>;

/// Takes the apps' IPv4 TCP from now on, until the task is ended and the routing undone (`net::down`).
// shortcut: IPv4 only, as Jiyu TUN's TCP; a listener on ::1 beside it when the proxies' TUN has IPv6
pub fn start(stats: Arc<Stats>) -> Result<(tokio::task::JoinHandle<()>, Taken), String> {
    let listen = || {
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())?;
        let listener = socket.listen(4096)?;
        let port = listener.local_addr()?.port();
        io::Result::Ok((listener, port))
    };
    let (listener, port) = listen().map_err(|e| format!("its listener: {e}"))?;
    net::redirect(port)?;
    let (taken, accepted) = mpsc::unbounded_channel();
    Ok((tokio::spawn(accept(listener, stats, taken)), accepted))
}

async fn accept(listener: TcpListener, stats: Arc<Stats>, taken: mpsc::UnboundedSender<(Counted, SocketAddr, SocketAddr)>) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            // out of descriptors, say: a moment, not a spin
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // one to the listener itself was redirected by nobody: carried, it would come back here
        let to = match asked(&stream) {
            Ok(to) if stream.local_addr().is_ok_and(|here| here != to) => to,
            _ => continue,
        };
        let _ = stream.set_nodelay(true);
        if taken.send((Counted::new(stream, from, to, stats.clone()), from, to)).is_err() {
            return;
        }
    }
}

/// Where a redirected connection was going (SO_ORIGINAL_DST, the connection tracking's).
fn asked(stream: &TcpStream) -> io::Result<SocketAddr> {
    // SAFETY: an all-zero sockaddr_in is one; getsockopt writes at most its size
    let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_IP, libc::SO_ORIGINAL_DST, (&raw mut to).cast(), &raw mut size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketAddr::from((Ipv4Addr::from_bits(u32::from_be(to.sin_addr.s_addr)), u16::from_be(to.sin_port))))
}

/// A connection whose bytes are counted for the Traffic page, as a TUN's packets are.
pub struct Counted {
    stream: Roaming,
    flow: Flow,
    stats: Arc<Stats>,
}

impl Counted {
    fn new(stream: TcpStream, from: SocketAddr, to: SocketAddr, stats: Arc<Stats>) -> Counted {
        let flow = Flow { protocol: TCP, src: from.ip(), src_port: from.port(), dst: to.ip(), dst_port: to.port() };
        stats.began(flow);
        Counted { stream: Roaming::new(stream), flow, stats }
    }

    fn written(&self, sent: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(n)) = sent {
            self.stats.received(self.flow, n as u64, false);
        }
        sent
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.stats.received(self.flow, 0, true);
    }
}

impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        self.stats.outgoing(self.flow, buf.filled().len() - before, false);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let sent = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.written(sent)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let sent = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.written(sent)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Both ways counted under the app's own addresses, and its end told.
    #[tokio::test]
    async fn a_connection_is_counted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, from) = listener.accept().await.unwrap();
        let (to, stats) = ("203.0.113.5:443".parse().unwrap(), Arc::new(Stats::default()));
        let mut ours = Counted::new(stream, from, to, stats.clone());
        app.write_all(b"hello").await.unwrap();
        ours.read_exact(&mut [0u8; 5]).await.unwrap();
        ours.write_all(b"hi").await.unwrap();
        let state = || {
            let flows = stats.flows.lock().unwrap();
            let (flow, s) = flows.iter().next().unwrap();
            (flow.src_port, flow.dst, s.up, s.down, s.ended)
        };
        assert_eq!(state(), (from.port(), to.ip(), 5, 2, false));
        drop(ours);
        assert_eq!(state(), (from.port(), to.ip(), 5, 2, true));
        assert_eq!(stats.up.load(std::sync::atomic::Ordering::Relaxed), 5);
    }

    /// One that nobody redirected is not carried: it would come back here.
    #[tokio::test]
    async fn one_to_the_listener_itself_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (taken, mut accepted) = mpsc::unbounded_channel();
        let task = tokio::spawn(accept(listener, Arc::default(), taken));
        let mut app = TcpStream::connect(at).await.unwrap();
        assert_eq!(app.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
        assert!(accepted.try_recv().is_err());
        task.abort();
    }
}
