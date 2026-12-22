//! A TCP stream that goes where its task goes: polled on another runtime, it leaves the old one's reactor
//! for that one's, so a connection moved to another thread is wholly that thread's.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::{Handle, Id};

#[derive(Debug)]
pub struct Roaming {
    /// None only after a move that failed
    stream: Option<TcpStream>,
    home: Id,
}

impl Roaming {
    /// `stream`, of the runtime this is called on.
    pub fn new(stream: TcpStream) -> Roaming {
        Roaming { stream: Some(stream), home: Handle::current().id() }
    }

    fn here(self: Pin<&mut Self>) -> io::Result<Pin<&mut TcpStream>> {
        let this = self.get_mut();
        let here = Handle::current().id();
        if here != this.home
            && let Some(stream) = this.stream.take()
        {
            // what came meanwhile is seen at once: a new registration tells what is ready already
            this.stream = Some(TcpStream::from_std(stream.into_std()?)?);
            this.home = here;
        }
        this.stream.as_mut().map(Pin::new).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl std::os::fd::AsRawFd for Roaming {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.stream.as_ref().map_or(-1, |s| s.as_raw_fd())
    }
}

impl AsyncRead for Roaming {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.here()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Roaming {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.here()?.poll_write(cx, buf)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.here()?.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.here()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.here()?.poll_shutdown(cx)
    }
}
