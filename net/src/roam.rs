//! A TCP stream that goes where its task goes: polled on another runtime, it leaves the old one's reactor
//! for that one's, so a connection moved to another thread is wholly that thread's. And the switch Fewer ACKs of Settings > Inbound:
//! a download's acknowledgements leave a slow line's upload free (`Pace`).

use crate::mhr::Dial;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::{Handle, Id};
use tokio::time::{Instant, Sleep};

/// Between the reads of a stream that is full of data, at most: the kernel acknowledges once for each, not for every other packet.
const PACE: Duration = Duration::from_millis(10);
/// On a fast line, where waiting costs speed, a read for so many bytes is few enough.
pub(crate) const ENOUGH: f64 = 65536.0;
/// Full is this much within `WHILE`. Not in one look: a slow line gives a packet at a time.
const FULL: usize = 4 << 10;
const WHILE: Duration = Duration::from_millis(40);
/// A stream is full for this long first: its server finds the line's speed by then, and would take our wait for the line's end.
const SETTLED: Duration = Duration::from_secs(1);
/// After this long with less, the next download is another, whose speed is to be found again.
const QUIET: Duration = Duration::from_millis(250);

/// When a stream is read next: as `PACE` says while it is full, and at once else, so that a game or a chat waits for nothing.
#[derive(Debug)]
pub(crate) struct Pace {
    /// shut till then; a timer of the runtime that polls
    gate: Option<Pin<Box<Sleep>>>,
    /// what came since then
    pub got: usize,
    pub since: Instant,
    /// full from when till when
    full: (Instant, Instant),
}

impl Pace {
    pub fn new() -> Pace {
        let now = Instant::now();
        Pace { gate: None, got: 0, since: now, full: (now, now) }
    }

    /// All there was is taken: how long the next look is to wait, where there was enough.
    pub fn wait(&mut self, now: Instant) -> Option<Duration> {
        let (got, time) = (self.got, now - self.since);
        if got < FULL && time <= WHILE {
            // a slow line's download gives less than that in one wait, and is as full as it was
            return (now - self.full.1 <= WHILE && self.full.1 - self.full.0 >= SETTLED).then_some(PACE);
        }
        (self.got, self.since) = (0, now);
        if got < FULL {
            return None;
        }
        if now - self.full.1 > QUIET {
            self.full.0 = now;
        }
        self.full.1 = now;
        let wait = time.mul_f64(ENOUGH / got as f64).min(PACE);
        // the timer's own step is 1 ms
        (now - self.full.0 >= SETTLED && wait >= Duration::from_millis(1)).then_some(wait)
    }
}

#[derive(Debug)]
pub struct Roaming {
    /// None only after a move that failed
    stream: Option<TcpStream>,
    /// the runtime it is on; None: it stays where it was made
    home: Option<Id>,
    pace: Option<Box<Pace>>,
    /// no socket but memory, in the place of all that: a stream into another hop of a chain
    near: Option<DuplexStream>,
}

impl Roaming {
    /// `stream`, of the runtime this is called on.
    pub fn new(stream: TcpStream) -> Roaming {
        Roaming { stream: Some(stream), home: Some(Handle::current().id()), pace: None, near: None }
    }

    /// One that stays on its runtime till `roams`: the tasks of two threads may each have a half of it (Proton's TCP), which would take
    /// it from each other for ever.
    pub fn still(stream: TcpStream) -> Roaming {
        Roaming { stream: Some(stream), home: None, pace: None, near: None }
    }

    /// The near end of a stream of this process's own, which goes anywhere as it is.
    pub fn near(stream: DuplexStream) -> Roaming {
        Roaming { stream: None, home: None, pace: None, near: Some(stream) }
    }

    /// The same over the network, whose reads are as the switch Fewer ACKs says. Not on Windows, which acknowledges by the packets that came,
    /// whoever reads them, and gives a stream read late a small window: MASQUE over HTTP/2 went from 140 to 34 Mbit/s. The service has
    /// another way there (`sends`, service/src/wg/windows/net.rs).
    pub fn out(stream: TcpStream) -> Roaming {
        let paced = cfg!(not(windows)) && crate::congestion::fewer_acks();
        Roaming { pace: paced.then(|| Box::new(Pace::new())), ..Roaming::still(stream) }
    }

    /// It is one task's from now on, and goes where that goes.
    pub fn roams(mut self) -> Roaming {
        self.home = Some(Handle::current().id());
        self
    }

    fn here(self: Pin<&mut Self>) -> io::Result<Pin<&mut TcpStream>> {
        let this = self.get_mut();
        if let Some(home) = &mut this.home
            && let here = Handle::current().id()
            && here != *home
            && let Some(stream) = this.stream.take()
        {
            // what came meanwhile is seen at once: a new registration tells what is ready already
            this.stream = Some(TcpStream::from_std(stream.into_std()?)?);
            *home = here;
            if let Some(pace) = &mut this.pace {
                pace.gate = None;
            }
        }
        this.stream.as_mut().map(Pin::new).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl crate::fd::AsRawFd for Roaming {
    fn as_raw_fd(&self) -> crate::fd::RawFd {
        self.stream.as_ref().map_or(-1, |s| s.as_raw_fd())
    }
}

impl AsyncRead for Roaming {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(near) = &mut self.near {
            return Pin::new(near).poll_read(cx, buf);
        }
        self.as_mut().here()?;
        let Roaming { stream: Some(stream), pace, .. } = self.get_mut() else { return Poll::Pending };
        let Some(pace) = pace else { return Pin::new(stream).poll_read(cx, buf) };
        loop {
            if let Some(gate) = &mut pace.gate {
                ready!(gate.as_mut().poll(cx));
                pace.gate = None;
            }
            let before = buf.filled().len();
            if let Poll::Ready(read) = Pin::new(&mut *stream).poll_read(cx, buf) {
                pace.got += buf.filled().len() - before;
                return Poll::Ready(read);
            }
            let now = Instant::now();
            match pace.wait(now) {
                Some(wait) => pace.gate = Some(Box::pin(tokio::time::sleep_until(now + wait))),
                None => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for Roaming {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(near) = &mut self.near {
            return Pin::new(near).poll_write(cx, buf);
        }
        self.here()?.poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        if let Some(near) = &mut self.near {
            return Pin::new(near).poll_write_vectored(cx, bufs);
        }
        self.here()?.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(near) = &mut self.near {
            return Pin::new(near).poll_flush(cx);
        }
        self.here()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(near) = &mut self.near {
            return Pin::new(near).poll_shutdown(cx);
        }
        self.here()?.poll_shutdown(cx)
    }
}

/// Little of what `dial`'s streams send waits in the kernel, where nothing can go before it any more: for one that carries many
/// connections at once, where an upload's bytes would be before another's question.
pub fn little_waits(dial: Dial) -> Dial {
    Arc::new(move |to| {
        let stream = dial(to);
        Box::pin(async move {
            let stream = stream.await?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(tcp) = &stream.stream {
                use std::os::fd::AsRawFd;
                let least: libc::c_int = 16 << 10;
                // SAFETY: setsockopt with an int
                unsafe { libc::setsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, (&raw const least).cast(), 4) };
            }
            Ok(stream)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// When a full stream is read next: seldom once its server has found the line's speed, by how much comes, and at once when little does.
    #[tokio::test(start_paused = true)]
    async fn a_full_stream_is_read_once_in_a_while() {
        // for `lasting`, `bytes` each millisecond; how often it was read
        let mut pace = Pace::new();
        let mut reads = async |bytes: usize, lasting: u64| {
            let (mut reads, mut next) = (0, Instant::now());
            for _ in 0..lasting {
                tokio::time::advance(Duration::from_millis(1)).await;
                pace.got += bytes;
                if next <= Instant::now() {
                    reads += 1;
                    next = Instant::now() + pace.wait(Instant::now()).unwrap_or_default();
                }
            }
            reads
        };
        assert_eq!(reads(50, 2000).await, 2000, "a chat waits for nothing");
        assert!(reads(1400, 1000).await > 950, "its server still finds the line's speed");
        let slow = reads(1400, 2000).await;
        assert!(slow < 300, "{slow} reads of 2000 packets");
        let fast = reads(65536, 1000).await;
        assert!(fast > 900, "{fast}: 500 Mbit/s, where a wait would cost speed");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(reads(1400, 900).await > 850, "another download, its speed to be found again");
    }

    /// Whole through a real socket, after a move to another runtime while its gate is shut too.
    #[test]
    #[cfg(unix)]
    fn no_byte_is_lost_on_the_way_to_another_thread() {
        let _turned = crate::congestion::TURNED.blocking_lock();
        let runtime = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (first, second) = (runtime(), runtime());
        let sent: Vec<u8> = (0..6_000_000u32).map(|i| (i ^ i >> 9) as u8).collect();
        let (listener, all) = (std::net::TcpListener::bind("127.0.0.1:0").unwrap(), sent.clone());
        let to = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut tcp = listener.accept().unwrap().0;
            for part in all.chunks(3000) {
                std::io::Write::write_all(&mut tcp, part).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let mut got = vec![];
        let mut stream = first.block_on(async {
            let mut stream = Roaming::out(TcpStream::connect(to).await.unwrap()).roams();
            // till it waits between its reads
            while stream.pace.as_ref().unwrap().gate.is_none() {
                let _ = tokio::time::timeout(Duration::from_millis(1), stream.read_buf(&mut got)).await;
            }
            stream
        });
        assert!(got.len() > 1_000_000, "{}: it waited before it was full for a second", got.len());
        drop(first);
        second.block_on(async {
            stream.read_to_end(&mut got).await.unwrap();
            let _ = stream.shutdown().await;
        });
        server.join().unwrap();
        assert!(got == sent, "{} of {}", got.len(), sent.len());
    }

    /// One between two hops: all that was said before its end arrives, and the answer after it.
    #[tokio::test]
    async fn a_near_stream_ends_one_way_at_a_time() {
        let (near, mut far) = tokio::io::duplex(1000);
        let mut near = Roaming::near(near);
        let server = tokio::spawn(async move {
            let mut got = vec![];
            far.read_to_end(&mut got).await.unwrap();
            far.write_all(&got).await.unwrap();
        });
        let said: Vec<u8> = (0..900u32).map(|i| i as u8).collect();
        near.write_all(&said).await.unwrap();
        near.shutdown().await.unwrap();
        let mut back = vec![];
        near.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, said);
        server.await.unwrap();
    }

    /// Its halves on two threads at once, as Proton's TCP has them: neither takes the socket from the other.
    #[test]
    fn two_threads_have_a_half_each() {
        const EACH: usize = 20_000_000;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let echo = std::thread::spawn(move || {
            let mut tcp = listener.accept().unwrap().0;
            std::io::copy(&mut tcp.try_clone().unwrap(), &mut tcp).unwrap();
        });
        let runtime = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let first = runtime();
        let stream = first.block_on(async { Roaming::out(TcpStream::connect(to).await.unwrap()) });
        let (mut read, mut write) = tokio::io::split(stream);
        let sender = std::thread::spawn(move || runtime().block_on(async move {
            for _ in 0..EACH / 10_000 {
                write.write_all(&[7; 10_000]).await.unwrap();
            }
            write.shutdown().await.unwrap();
            write
        }));
        let got = first.block_on(async {
            let (mut got, mut buf) = (0, vec![0; 1 << 16]);
            while let n @ 1.. = tokio::time::timeout(Duration::from_secs(5), read.read(&mut buf)).await.expect("stuck").unwrap() {
                got += n;
            }
            got
        });
        assert_eq!(got, EACH);
        drop(sender.join().unwrap());
        echo.join().unwrap();
    }
}
