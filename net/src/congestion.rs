//! Hysteria's Brutal for quinn: as fast as the user said, whatever is lost (sing-quic's hysteria/congestion); and until
//! the server has answered what it takes, or when it says so, BBR. And the switches of Settings > Inbound for TCP. BBR: what is lost
//! does not slow it down either. That is of what this side sends; how fast a server sends is its own system's to say.

use quinn::congestion::{Bbr, BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::Arc;
use crate::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

static BBR: AtomicBool = AtomicBool::new(true);
static FEWER_ACKS: AtomicBool = AtomicBool::new(true);
static SMOOTH_UPLOAD: AtomicBool = AtomicBool::new(true);

/// Takes the settings' "bbr", "fewer-acks" and "smooth-upload", for this process: on unless they are off. Where the kernel has no BBR nothing shows
/// the switch, and our own TCP, inside the tunnels, always has it.
pub fn set(settings: &serde_json::Value) {
    BBR.store(settings["bbr"] != false || !kernel_has_bbr(), Ordering::Relaxed);
    FEWER_ACKS.store(settings["fewer-acks"] != false, Ordering::Relaxed);
    SMOOTH_UPLOAD.store(settings["smooth-upload"] != false, Ordering::Relaxed);
}

/// Whether an upload over UDP is kept under a slow line's rate (`crate::shape`).
pub fn smooth_upload() -> bool {
    SMOOTH_UPLOAD.load(Ordering::Relaxed)
}

/// Whether a download by TCP is acknowledged seldom (`crate::roam`).
pub fn fewer_acks() -> bool {
    FEWER_ACKS.load(Ordering::Relaxed)
}

/// For the tests that read the switches, beside one that turns them.
#[cfg(test)]
pub(crate) static TURNED: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn bbr() -> bool {
    BBR.load(Ordering::Relaxed)
}

/// Has the kernel send on `tcp` by BBR where the switch says so; whether it does. A phone's kernel may have none.
pub fn choose(tcp: &impl AsRawFd) -> bool {
    // as Linux's connections all have, and the spoof's mode of that name needs: Windows asks for them only when it is told to
    #[cfg(windows)]
    let _ = crate::windows::stamped(tcp);
    bbr() && by_bbr(tcp)
}

/// A connection to `to` that sends as `choose` has it, which Windows takes before it connects alone.
pub async fn connect(to: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if to.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    choose(&socket);
    socket.connect(to).await
}

#[cfg(windows)]
use crate::windows::by_bbr;

#[cfg(unix)]
fn by_bbr(tcp: &impl AsRawFd) -> bool {
    // SAFETY: setsockopt with a name of that length
    unsafe { libc::setsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONGESTION, c"bbr".as_ptr().cast(), 3) == 0 }
}

/// Whether this system's kernel has BBR: for an app now, or as a module that it loads once root, as the service is, asks for it.
pub fn kernel_has_bbr() -> bool {
    #[cfg(windows)]
    static HAS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(crate::windows::has_bbr);
    #[cfg(unix)]
    static HAS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::net::TcpListener::bind("127.0.0.1:0").is_ok_and(|any| by_bbr(&any)) || cfg!(target_os = "linux") && std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .and_then(|release| std::fs::read_to_string(format!("/lib/modules/{}/modules.dep", release.trim())))
            .is_ok_and(|modules| modules.contains("/tcp_bbr.ko"))
    });
    *HAS
}

/// The seconds the losses are counted over
const SLOTS: u64 = 5;
/// Bytes sent before the losses say anything
const SAMPLE: u64 = 50 * 1200;
/// As much as half again is sent for what is lost, no more
const LEAST: f64 = 0.8;

/// Bytes a second; 0: BBR.
#[derive(Clone, Default)]
pub struct Rate(Arc<AtomicU64>);

impl Rate {
    pub fn set(&self, bytes: u64) {
        self.0.store(bytes, Ordering::Relaxed);
    }
}

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = Arc::new(BbrConfig::default()).build(now, current_mtu).into_any().downcast().expect("BBR's own");
        Box::new(Brutal { rate: (*self).clone(), bbr: *bbr, start: now, slots: [(0, 0, 0); SLOTS as usize], kept: 1.0, rtt: 0.0, mtu: current_mtu.into() })
    }
}

#[derive(Clone)]
struct Brutal {
    rate: Rate,
    bbr: Bbr,
    start: Instant,
    /// a second, the bytes that arrived in it, and those lost
    slots: [(u64, u64, u64); SLOTS as usize],
    /// the part that arrives
    kept: f64,
    rtt: f64,
    mtu: u64,
}

impl Brutal {
    fn count(&mut self, now: Instant, arrived: u64, lost: u64) {
        let second = now.duration_since(self.start).as_secs();
        let slot = &mut self.slots[(second % SLOTS) as usize];
        if slot.0 != second {
            *slot = (second, 0, 0);
        }
        (slot.1, slot.2) = (slot.1 + arrived, slot.2 + lost);
        let (arrived, lost) = self.slots.iter().filter(|s| s.0 + SLOTS > second).fold((0, 0), |all, s| (all.0 + s.1, all.1 + s.2));
        self.kept = if arrived + lost < SAMPLE { 1.0 } else { (arrived as f64 / (arrived + lost) as f64).max(LEAST) };
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        self.rtt = rtt.get().as_secs_f64();
        self.count(now, bytes, 0);
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest_packet_num_acked: Option<u64>) {
        self.bbr.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, is_persistent_congestion: bool, lost_bytes: u64) {
        self.count(now, 0, lost_bytes);
        self.bbr.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.into();
        self.bbr.on_mtu_update(new_mtu);
    }

    /// What is on its way at the rate for one round trip: quinn paces a window a round trip.
    fn window(&self) -> u64 {
        match self.rate.0.load(Ordering::Relaxed) {
            0 => self.bbr.window(),
            rate => ((rate as f64 * self.rtt / self.kept) as u64).max(32 * self.mtu),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection to a server sends by BBR where the kernel has it.
    #[tokio::test]
    async fn the_kernels_tcp_is_bbrs() {
        let _turned = TURNED.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = crate::mhr::plain_dial()(listener.local_addr().unwrap()).await.unwrap();
        // 6 is BBR's number on Windows
        #[cfg(windows)]
        assert_eq!(crate::windows::get(tcp.as_raw_fd(), 6, 12).unwrap() == 6, kernel_has_bbr());
        #[cfg(unix)]
        {
            let (mut name, mut size) = ([0u8; 16], 16);
            // SAFETY: getsockopt into a buffer of that size
            unsafe { libc::getsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_mut_ptr().cast(), &mut size) };
            let has = by_bbr(&std::net::TcpListener::bind("127.0.0.1:0").unwrap());
            assert_eq!(name.starts_with(b"bbr\0"), has, "{:?}", String::from_utf8_lossy(&name));
            assert!(!has || kernel_has_bbr());
        }
    }
    use std::time::Duration;

    #[test]
    fn as_fast_as_said_and_more_for_what_is_lost() {
        let rate = Rate::default();
        let now = Instant::now();
        let built = Arc::new(rate.clone()).build(now, 1200);
        let bbr = built.window();
        let mut c: Box<Brutal> = built.into_any().downcast().unwrap();
        rate.set(10_000_000);
        assert_eq!(c.window(), 32 * 1200, "no round trip timed yet");
        assert_ne!(bbr, c.window());
        c.rtt = 0.1;
        assert_eq!(c.window(), 1_000_000);
        c.count(now, 900_000, 0);
        c.on_congestion_event(now, now, false, 100_000);
        assert_eq!(c.window(), 1_111_111, "a tenth lost");
        c.on_congestion_event(now, now, true, 9_000_000);
        assert_eq!(c.window(), 1_250_000, "no more than that");
        c.count(now + Duration::from_secs(20), 1200, 0);
        assert_eq!(c.window(), 1_000_000, "long ago");
    }
}
