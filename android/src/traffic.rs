pub(crate) use jiyu_net::stack::Tun;
use jiyu_net::stack::Counters;
use std::{sync::{Arc, atomic::Ordering::Relaxed}, time::Instant};
#[cfg(target_os = "android")]
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sample {
    pub(crate) up: i64,
    pub(crate) down: i64,
    pub(crate) up_total: i64,
    pub(crate) down_total: i64,
}

/// The engines count at the VPN's interface, and the local proxy, whose bytes are not seen there, for itself.
#[cfg(target_os = "android")]
pub(crate) fn track(counters: &Arc<Counters>) {
    *SESSION.lock().unwrap() = Some(Meter::new(counters.clone(), Instant::now()));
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
        let tun = Tun::new(OwnedFd::from(tunnel.into_std().unwrap())).unwrap();
        let start = Instant::now();
        let mut meter = Meter::new(tun.counters.clone(), start);
        app.send(b"request!").await.unwrap();
        assert_eq!(tun.read(&mut [0; 64]).await.unwrap(), 8);
        tun.write(b"response", b"!!!!").unwrap();
        assert_eq!(app.recv(&mut [0; 64]).await.unwrap(), 12);
        assert_eq!(meter.sample(start + Duration::from_secs(2)), Sample {
            up: 4, down: 6, up_total: 8, down_total: 12,
        });
        assert_eq!(meter.sample(start + Duration::from_secs(3)), Sample {
            up: 0, down: 0, up_total: 8, down_total: 12,
        });
    }
}
