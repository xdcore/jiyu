use std::{
    fs::File,
    io::{self, Read, Write},
    sync::{Arc, atomic::{AtomicU64, Ordering::Relaxed}},
    time::Instant,
};
#[cfg(target_os = "android")]
use std::sync::Mutex;
use tokio::io::{Interest, unix::AsyncFd};

#[derive(Default)]
struct Counters {
    up: AtomicU64,
    down: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sample {
    pub(crate) up: i64,
    pub(crate) down: i64,
    pub(crate) up_total: i64,
    pub(crate) down_total: i64,
}

/// Both Android packet engines count bytes at the application-facing VPN fd.
pub(crate) struct Tun {
    io: AsyncFd<File>,
    counters: Arc<Counters>,
}

impl Tun {
    pub(crate) fn new(file: File) -> Result<Self, String> {
        // SAFETY: the File owns a nonblocking descriptor that stays open in AsyncFd.
        let io = unsafe { AsyncFd::register(file) }.map_err(|_| "Cannot monitor the VPN interface.")?;
        Ok(Self { io, counters: Arc::default() })
    }

    #[cfg(target_os = "android")]
    pub(crate) fn track(&self) {
        *SESSION.lock().unwrap() = Some(Meter::new(self.counters.clone(), Instant::now()));
    }

    pub(crate) async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.io.async_io(Interest::READABLE, |mut fd| fd.read(bytes)).await?;
        self.counters.up.fetch_add(n as u64, Relaxed);
        Ok(n)
    }

    pub(crate) async fn write(&self, packet: &[u8]) -> Result<(), String> {
        self.io.async_io(Interest::WRITABLE, |mut fd| {
            if fd.write(packet)? != packet.len() { return Err(io::ErrorKind::WriteZero.into()); }
            Ok(())
        }).await.map_err(|_| "VPN write failed.")?;
        self.counters.down.fetch_add(packet.len() as u64, Relaxed);
        Ok(())
    }
}

struct Meter {
    counters: Arc<Counters>,
    at: Instant,
    latest: Sample,
}

impl Meter {
    fn new(counters: Arc<Counters>, now: Instant) -> Self {
        Self { counters, at: now, latest: Sample::default() }
    }

    fn sample(&mut self, now: Instant) -> Sample {
        let elapsed = now.duration_since(self.at).as_secs_f64();
        if elapsed == 0.0 { return self.latest }
        let up_total = self.counters.up.load(Relaxed).min(i64::MAX as u64) as i64;
        let down_total = self.counters.down.load(Relaxed).min(i64::MAX as u64) as i64;
        self.latest = Sample {
            up: ((up_total - self.latest.up_total) as f64 / elapsed).round() as i64,
            down: ((down_total - self.latest.down_total) as f64 / elapsed).round() as i64,
            up_total,
            down_total,
        };
        self.at = now;
        self.latest
    }
}

#[cfg(target_os = "android")]
static SESSION: Mutex<Option<Meter>> = Mutex::new(None);

#[cfg(target_os = "android")]
pub(crate) fn sample() -> Option<Sample> {
    SESSION.lock().unwrap().as_mut().map(|meter| meter.sample(Instant::now()))
}

/// The last connection's numbers are not the next one's.
#[cfg(target_os = "android")]
pub(crate) fn forget() {
    *SESSION.lock().unwrap() = None;
}

#[cfg(target_os = "android")]
pub(crate) fn latest() -> Sample {
    SESSION.lock().unwrap().as_ref().map_or_else(Sample::default, |meter| meter.latest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::fd::OwnedFd, time::Duration};
    use tokio::net::UnixDatagram;

    #[tokio::test]
    async fn counts_vpn_packets_and_samples_elapsed_time() {
        let (app, tunnel) = UnixDatagram::pair().unwrap();
        let tun = Tun::new(OwnedFd::from(tunnel.into_std().unwrap()).into()).unwrap();
        let start = Instant::now();
        let mut meter = Meter::new(tun.counters.clone(), start);
        app.send(b"request!").await.unwrap();
        assert_eq!(tun.read(&mut [0; 64]).await.unwrap(), 8);
        tun.write(b"response!!!!").await.unwrap();
        assert_eq!(app.recv(&mut [0; 64]).await.unwrap(), 12);
        assert_eq!(meter.sample(start + Duration::from_secs(2)), Sample {
            up: 4, down: 6, up_total: 8, down_total: 12,
        });
        assert_eq!(meter.sample(start + Duration::from_secs(3)), Sample {
            up: 0, down: 0, up_total: 8, down_total: 12,
        });
    }
}
