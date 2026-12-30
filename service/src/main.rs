//! Jiyu's VPN service, JiyuAdminBG: run as root by systemd, started by its socket at a connect and
//! stopped when idle. It holds what outlives an engine (the kill switch, the service's own life) and
//! runs the engine (wg/) from a connect to its disconnect. Jiyu reaches the engine's API through it
//! (the allowed calls only), with the same secret and port as the Go service it replaced.

mod engine;
#[cfg(windows)]
#[path = "windows/firewall.rs"]
mod firewall;
#[cfg_attr(windows, path = "windows/install.rs")]
mod install;
mod killswitch;
#[cfg(windows)]
#[path = "windows/scm.rs"]
mod scm;
mod wg;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub mod proto {
    pub mod hcommon {
        tonic::include_proto!("hcommon");
    }
    pub mod adminbgservice {
        tonic::include_proto!("adminbgservice");
    }
    #[allow(dead_code)]
    pub mod hcore {
        tonic::include_proto!("hcore");
    }
}

pub const SERVICE: &str = "JiyuAdminBG";
pub const PORT: u16 = 18030;
pub const SECRET_HEADER: &str = "x-hiddify-secret";
pub const MIN_SECRET: usize = 32;
/// The nftables table of the kill switch (the core's serviceid.KillSwitchTable for Jiyu).
#[cfg(unix)]
pub const KILL_SWITCH_TABLE: &str = "jiyu_killswitch";
/// How long the service stays up with nothing to do, when systemd starts it again on demand.
const IDLE_AFTER: Duration = Duration::from_secs(60);

/// The service's folder: its secret, the engine's work folder, the kill switch's owner.
pub fn data_dir() -> PathBuf {
    std::env::var_os("JIYU_SERVICE_DATA").map(PathBuf::from).unwrap_or_else(|| {
        #[cfg(unix)]
        return "/var/lib/jiyu-admin-bgservice".into();
        #[cfg(windows)]
        return PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join("Jiyu");
    })
}

/// Where the engine module's socket is: root's only.
pub fn run_dir() -> PathBuf {
    std::env::var_os("JIYU_SERVICE_RUN").map(PathBuf::from).unwrap_or_else(|| "/run/jiyu-service".into())
}

pub fn secret_path() -> PathBuf {
    data_dir().join("control.secret")
}

/// Compares in constant time, as the Go service did.
pub fn same_secret(given: &[u8], secret: &[u8]) -> bool {
    given.len() == secret.len() && given.iter().zip(secret).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// The calls under way and when the last one began or ended: the service stops when idle.
#[derive(Default)]
pub struct Activity {
    open: AtomicI32,
    last: AtomicU64,
    closing: AtomicBool,
    start: std::sync::OnceLock<Instant>,
}

pub struct Busy<'a>(&'a Activity);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Activity {
    fn now(&self) -> u64 {
        self.start.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    fn touch(&self) {
        self.last.store(self.now(), Ordering::SeqCst);
    }

    pub fn begin(&self) -> Result<Busy<'_>, tonic::Status> {
        self.open.fetch_add(1, Ordering::SeqCst);
        self.touch();
        // after open: either the idle check sees this call, or this call sees closing
        if self.closing.load(Ordering::SeqCst) {
            drop(Busy(self));
            return Err(tonic::Status::unavailable("the VPN service is stopping; try again"));
        }
        Ok(Busy(self))
    }

    /// Reports, and then holds (closing), that nothing needs the service.
    fn idle(&self, busy_elsewhere: bool) -> bool {
        if busy_elsewhere || self.now().saturating_sub(self.last.load(Ordering::SeqCst)) < IDLE_AFTER.as_millis() as u64 {
            return false;
        }
        self.closing.store(true, Ordering::SeqCst);
        if self.open.load(Ordering::SeqCst) > 0 {
            self.closing.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }
}

pub struct State {
    pub secret: String,
    pub activity: Activity,
    pub engine: engine::Engine,
    pub kill_switch: killswitch::KillSwitch,
}

/// The socket systemd handed the service when it started it for a connection: then it is on demand.
#[cfg(windows)]
fn systemd_listener() -> Option<std::net::TcpListener> {
    None
}

#[cfg(unix)]
fn systemd_listener() -> Option<std::net::TcpListener> {
    use std::os::fd::FromRawFd;
    let ours = std::env::var("LISTEN_PID").ok()? == std::process::id().to_string();
    let one = std::env::var("LISTEN_FDS").ok()? == "1";
    for name in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        // SAFETY: before any other thread starts; not for the processes the service starts
        unsafe { std::env::remove_var(name) };
    }
    if !(ours && one) {
        return None;
    }
    // SAFETY: systemd passes the socket as fd 3 (SD_LISTEN_FDS_START), ours alone
    let listener = unsafe { std::net::TcpListener::from_raw_fd(3) };
    listener.set_nonblocking(true).ok()?;
    Some(listener)
}

fn load_secret() -> Result<String, String> {
    let secret = std::fs::read_to_string(secret_path()).map_err(|e| format!("the control secret ({}): {e}", secret_path().display()))?;
    let secret = secret.trim().to_string();
    if secret.len() < MIN_SECRET {
        return Err("the control secret is too short".into());
    }
    Ok(secret)
}

fn run() -> ExitCode {
    let from_systemd = systemd_listener();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("the runtime");
    runtime.block_on(async move {
        // unlike the Go service, no secret, no service: it would let any local program run an engine as root
        let secret = match load_secret() {
            Ok(secret) => secret,
            Err(e) => {
                eprintln!("{SERVICE}: {e}; install the service again");
                return ExitCode::FAILURE;
            }
        };
        let on_demand = from_systemd.is_some();
        let listener = match from_systemd {
            Some(listener) => tokio::net::TcpListener::from_std(listener),
            None => {
                let address = std::env::var("JIYU_SERVICE_LISTEN").unwrap_or_else(|_| format!("127.0.0.1:{PORT}"));
                tokio::net::TcpListener::bind(address).await
            }
        };
        let listener = match listener {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("{SERVICE}: listen: {e}");
                return ExitCode::FAILURE;
            }
        };
        let state = Arc::new(State {
            secret,
            activity: Activity::default(),
            engine: engine::Engine::default(),
            kill_switch: killswitch::KillSwitch::default(),
        });
        state.activity.touch();
        // an engine killed with the service (a crash, SIGKILL) left its TUN's routing behind: the host
        // has no network until the next connect, so undo it before waiting for the app
        wg::net::cleanup_leftovers();
        state.kill_switch.restore();
        eprintln!("{SERVICE}: listening on {:?} (from systemd: {on_demand})", listener.local_addr().ok());

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        if on_demand {
            let state = state.clone();
            let stop_tx = stop_tx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(IDLE_AFTER / 4);
                loop {
                    tick.tick().await;
                    if state.activity.idle(state.engine.running() || state.kill_switch.held()) {
                        eprintln!("{SERVICE}: idle for {IDLE_AFTER:?}: stopping until the app needs it again");
                        let _ = stop_tx.send(true);
                        return;
                    }
                }
            });
        }
        {
            let state = state.clone();
            let stop_tx = stop_tx.clone();
            tokio::spawn(async move {
                #[cfg(unix)]
                {
                    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else { return };
                    term.recv().await;
                }
                #[cfg(windows)]
                scm::stopped().await;
                // a service stopped on purpose (an update, an uninstall) leaves no block nothing would lift;
                // one that crashed keeps it, and takes it back when it starts again (restore)
                state.engine.unload().await;
                if let Err(e) = state.kill_switch.off() {
                    eprintln!("{SERVICE}: kill switch: {e}");
                }
                let _ = stop_tx.send(true);
            });
        }

        let server = engine::server(state.clone(), stop_tx);
        let mut stop = stop_rx;
        let shutdown = async move {
            let _ = stop.wait_for(|stop| *stop).await;
        };
        if let Err(e) = server.serve_with_incoming_shutdown(tokio_stream::wrappers::TcpListenerStream::new(listener), shutdown).await {
            eprintln!("{SERVICE}: {e}");
            return ExitCode::FAILURE;
        }
        state.engine.unload().await;
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        #[cfg(unix)]
        None | Some("run") => run(),
        #[cfg(windows)]
        None | Some("run") => scm::run(),
        Some("install") => install::install(args.get(1).map(String::as_str).unwrap_or("")),
        Some("uninstall") => install::uninstall(),
        Some(other) => {
            eprintln!("usage: jiyu-service [run | install <owner> | uninstall] ({other}?)");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_compare_whole() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(!same_secret(b"abd", b"abc"));
        assert!(!same_secret(b"ab", b"abc"));
        assert!(!same_secret(b"", b"abc"));
    }

    #[test]
    fn idle_waits_for_calls_and_time() {
        let fresh = Activity::default();
        fresh.touch();
        assert!(!fresh.idle(false), "a call just ended");
        // the last call long ago
        let a = Activity { start: std::sync::OnceLock::from(Instant::now() - IDLE_AFTER * 2), ..Default::default() };
        let busy = a.begin().unwrap();
        a.last.store(0, Ordering::SeqCst);
        assert!(!a.idle(false), "a call is open");
        drop(busy);
        a.last.store(0, Ordering::SeqCst);
        assert!(!a.idle(true), "an engine or the kill switch holds it");
        assert!(a.idle(false));
        assert!(a.begin().is_err(), "closing refuses new calls");
    }
}
