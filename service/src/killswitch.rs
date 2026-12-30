//! The kill switch: the host stays off the network while the VPN is down, from a start that asks for
//! it (the settings' kill-switch) until the app that asked (the start's owner) is gone, or a start or
//! reload without it. It outlives the engine module: through a stop, a restart and a failed start, so
//! a reconnect lets nothing out from the real address. The app (its tests, updates and fetches) and
//! this service with its engine stay exempt. The rules are the Go service's (killswitch_linux.go).

use crate::proto::adminbgservice::AdminBgStartRequest;
#[cfg(unix)]
use crate::KILL_SWITCH_TABLE;
use crate::{SERVICE, data_dir};
use std::io::Write;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// sing-tun's DefaultAutoRedirectInputMark: auto_redirect marks the UDP and ICMP it takes into the TUN.
#[cfg(unix)]
const AUTO_REDIRECT_INPUT_MARK: u32 = 0x2023;

/// Whether the block is in the host: the Rust engine's direct addresses go into its sets only then.
static ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Default)]
pub struct KillSwitch {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    // the app the block is held for; 0 while off
    owner: i32,
    watch: Option<tokio::task::AbortHandle>,
}

fn owner_path() -> std::path::PathBuf {
    data_dir().join("killswitch.owner")
}

impl KillSwitch {
    pub fn held(&self) -> bool {
        self.inner.lock().unwrap().owner != 0
    }

    /// On or off as the request's settings say; in proxy mode it is off.
    pub fn apply(&self, start: &AdminBgStartRequest) -> Result<(), String> {
        let wanted = if start.settings_json.is_empty() {
            false
        } else {
            let settings: serde_json::Value = serde_json::from_str(&start.settings_json).map_err(|e| format!("settings: {e}"))?;
            settings.get("kill-switch").and_then(|v| v.as_bool()).unwrap_or(false)
        };
        if !wanted || start.proxy_only {
            return self.off();
        }
        self.on(start.owner_pid)
    }

    fn on(&self, owner: i32) -> Result<(), String> {
        if owner <= 0 {
            return Err("kill switch: the app's process is not known".into());
        }
        let mut inner = self.inner.lock().unwrap();
        block(owner)?;
        ON.store(true, std::sync::atomic::Ordering::SeqCst);
        if inner.owner != owner {
            self.watch_locked(&mut inner, owner);
            let _ = std::fs::create_dir_all(data_dir());
            write_private(&owner_path(), owner.to_string().as_bytes());
        }
        Ok(())
    }

    pub fn off(&self) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        if inner.owner == 0 {
            return Ok(());
        }
        off_locked(&mut inner)
    }

    /// Lifts the block once owner is gone (two checks in a row): it holds only while the app is open.
    fn watch_locked(&self, inner: &mut Inner, owner: i32) {
        if let Some(watch) = inner.watch.take() {
            watch.abort();
        }
        inner.owner = owner;
        let shared = self.inner.clone();
        let task = tokio::spawn(async move {
            let mut gone = 0;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if alive(owner) {
                    gone = 0;
                    continue;
                }
                gone += 1;
                if gone >= 2 {
                    break;
                }
            }
            let mut inner = shared.lock().unwrap();
            if inner.owner == owner {
                inner.watch = None;
                if let Err(e) = off_locked(&mut inner) {
                    eprintln!("{SERVICE}: kill switch: lifting it after the app closed: {e}");
                }
            }
        });
        inner.watch = Some(task.abort_handle());
    }

    /// Takes the block of the service's previous run back when its app still runs (the service
    /// restarted under it: the table is still in the host), and lifts it otherwise.
    pub fn restore(&self) {
        let owner = std::fs::read_to_string(owner_path()).ok().and_then(|s| s.trim().parse::<i32>().ok()).unwrap_or(0);
        let mut inner = self.inner.lock().unwrap();
        if owner > 0 && alive(owner) {
            self.watch_locked(&mut inner, owner);
            ON.store(true, std::sync::atomic::Ordering::SeqCst);
            // the engine that put addresses in it is gone with the last run
            #[cfg(unix)]
            forget_direct();
            #[cfg(windows)]
            OWNER.store(owner, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        let _ = std::fs::remove_file(owner_path());
        if let Err(e) = unblock() {
            eprintln!("{SERVICE}: kill switch: lifting a leftover block: {e}");
        }
    }
}

/// Puts the block in the host. Again at every start: the app's cgroup is read anew.
#[cfg(unix)]
fn block(owner: i32) -> Result<(), String> {
    let app = cgroup_of(&owner.to_string()).map_err(|e| format!("kill switch: the app's cgroup: {e}"))?;
    let service = cgroup_of("self").map_err(|e| format!("kill switch: the service's cgroup: {e}"))?;
    nft(&rules(&app, &service)).map_err(|e| format!("kill switch: {e}"))
}

/// The TUN's LUID while there is one, and the app the block is held for: Windows' block names both
#[cfg(windows)]
static TUNNEL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(windows)]
static OWNER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(windows)]
fn block(owner: i32) -> Result<(), String> {
    use std::sync::atomic::Ordering::SeqCst;
    let app = crate::wg::program(owner as u32).ok_or("kill switch: the app's program is not known")?;
    crate::firewall::block(&app, Some(TUNNEL.load(SeqCst)).filter(|luid| *luid != 0)).map_err(|e| format!("kill switch: {e}"))?;
    OWNER.store(owner, SeqCst);
    Ok(())
}

/// The TUN is a new one: what goes into it passes the block that is there.
#[cfg(windows)]
pub fn tunnel_is(luid: u64) {
    use std::sync::atomic::Ordering::SeqCst;
    TUNNEL.store(luid, SeqCst);
    if ON.load(SeqCst)
        && let Err(e) = block(OWNER.load(SeqCst))
    {
        eprintln!("{SERVICE}: the tunnel: {e}");
    }
}

fn off_locked(inner: &mut Inner) -> Result<(), String> {
    if let Some(watch) = inner.watch.take() {
        watch.abort();
    }
    inner.owner = 0;
    let _ = std::fs::remove_file(owner_path());
    unblock()
}

fn write_private(path: &std::path::Path, content: &[u8]) {
    if let Ok(mut file) = jiyu_net::own_file().create(true).truncate(true).open(path) {
        let _ = file.write_all(content);
    }
}

#[cfg(windows)]
pub fn alive(pid: i32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
    // SAFETY: a handle of its own, closed at once; a process that runs is one that waiting for would take time
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid as u32);
        if process.is_null() {
            return false;
        }
        let runs = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
        CloseHandle(process);
        runs
    }
}

#[cfg(unix)]
pub fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks the process exists; EPERM means it does
    let result = unsafe { libc::kill(pid, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Removes the kill switch's table, if there is one.
pub fn unblock() -> Result<(), String> {
    ON.store(false, std::sync::atomic::Ordering::SeqCst);
    #[cfg(windows)]
    return crate::firewall::unblock();
    #[cfg(unix)]
    {
        if !nft_installed() {
            return Ok(()); // no nftables: no table of ours either
        }
        // made, then deleted, in one transaction: no error when there was none
        nft(&format!("table inet {KILL_SWITCH_TABLE}\ndelete table inet {KILL_SWITCH_TABLE}\n"))
    }
}

/// The table: what goes into a TUN (any tun*: traffic into a TUN does not leave from the real
/// address), to the host or the local network (with DHCP and NDP), and what the app and this service
/// (its engine module too, a child in its cgroup) send. With auto_redirect the VPN takes the apps'
/// traffic earlier in the same hook while the output interface this chain sees is still the one
/// before: TCP redirected to the engine (to 127.0.0.1 or ::1 now), UDP and ICMP marked to go into the
/// TUN. A cgroup is matched by its path, whose depth nft needs (level). TCP is refused with a reset.
// shortcut: DNS to a resolver on the local network still goes out while the VPN is down, forwarded
// traffic (containers, VMs) is not blocked; add rules if that matters
#[cfg(unix)]
fn rules(app: &str, service: &str) -> String {
    let level = |cgroup: &str| cgroup.matches('/').count() + 1;
    format!(
        r#"table inet {table}
delete table inet {table}
table inet {table} {{
	set direct4 {{ type ipv4_addr; flags interval; auto-merge; }}
	set direct6 {{ type ipv6_addr; flags interval; auto-merge; }}
	chain output {{
		type filter hook output priority filter; policy accept;
		oifname "lo" accept
		oifname "tun*" accept
		ip daddr 127.0.0.0/8 accept
		ip6 daddr ::1 accept
		meta mark {mark:#x} accept
		socket cgroupv2 level {app_level} "{app}" accept
		socket cgroupv2 level {service_level} "{service}" accept
		ip daddr @direct4 accept
		ip6 daddr @direct6 accept
		ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }} accept
		ip6 daddr {{ fc00::/7, fe80::/10, ff00::/8 }} accept
		meta l4proto tcp reject with tcp reset
		reject
	}}
}}
"#,
        table = KILL_SWITCH_TABLE,
        mark = AUTO_REDIRECT_INPUT_MARK,
        app_level = level(app),
        service_level = level(service),
    )
}

/// The cgroup v2 path of a process (a pid, or self), without its leading /.
#[cfg(unix)]
fn cgroup_of(process: &str) -> Result<String, String> {
    let content = std::fs::read_to_string(format!("/proc/{process}/cgroup")).map_err(|e| e.to_string())?;
    for line in content.lines() {
        if let Some(path) = line.strip_prefix("0::/") {
            if path.is_empty() {
                return Err("the root cgroup cannot be told apart".into());
            }
            // a path is a cgroup's name, quoted in the rules: refuse what would end the quote
            if path.contains(['"', '\n', '\\']) {
                return Err(format!("an odd cgroup path: {path:?}"));
            }
            return Ok(path.to_string());
        }
    }
    Err("no cgroup v2 (the kill switch needs it)".into())
}

#[cfg(unix)]
fn nft_installed() -> bool {
    Command::new("nft").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

/// Lets the engine's direct addresses through the block while it runs: it routes them back to the host's table, from the
/// app's own socket.
// shortcut: one nft run a lookup that routes new direct addresses (a few ms); batch them if lookups slow down
#[cfg(unix)]
pub fn allow_direct(nets: &[(std::net::IpAddr, u8)]) {
    if nets.is_empty() || !ON.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    if let Err(e) = nft(&elements(nets)) {
        eprintln!("{SERVICE}: kill switch: direct addresses: {e}");
    }
}

/// Takes them out again: once the engine stops nothing leaves from the real address.
#[cfg(unix)]
pub fn forget_direct() {
    if ON.load(std::sync::atomic::Ordering::SeqCst) {
        let _ = nft(&format!("flush set inet {KILL_SWITCH_TABLE} direct4\nflush set inet {KILL_SWITCH_TABLE} direct6\n"));
    }
}

/// The nft commands that add the networks to the sets, each address cut to its prefix.
#[cfg(unix)]
fn elements(nets: &[(std::net::IpAddr, u8)]) -> String {
    use std::net::IpAddr;
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for &(ip, prefix) in nets {
        match ip {
            IpAddr::V4(a) => {
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
                v4.push(format!("{}/{prefix}", std::net::Ipv4Addr::from(u32::from(a) & mask)));
            }
            IpAddr::V6(a) => {
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix.min(128))) };
                v6.push(format!("{}/{prefix}", std::net::Ipv6Addr::from(u128::from(a) & mask)));
            }
        }
    }
    let mut out = String::new();
    for (set, list) in [("direct4", v4), ("direct6", v6)] {
        if !list.is_empty() {
            out += &format!("add element inet {KILL_SWITCH_TABLE} {set} {{ {} }}\n", list.join(", "));
        }
    }
    out
}

#[cfg(unix)]
fn nft(ruleset: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nftables (the nft command): {e}"))?;
    child.stdin.take().unwrap().write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("nft: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn rules_exempt_both_cgroups_at_their_depth() {
        let r = rules("user.slice/user-1000.slice/app-jiyu.scope", "system.slice/JiyuAdminBG.service");
        assert!(r.contains(r#"socket cgroupv2 level 3 "user.slice/user-1000.slice/app-jiyu.scope" accept"#), "{r}");
        assert!(r.contains(r#"socket cgroupv2 level 2 "system.slice/JiyuAdminBG.service" accept"#), "{r}");
        assert!(r.contains("meta mark 0x2023 accept"));
        let direct = r.find("ip daddr @direct4 accept").expect("the Rust engine's direct addresses");
        assert!(direct < r.find("reject").unwrap() && r.contains("set direct6 { type ipv6_addr; flags interval; auto-merge; }"));
        assert!(r.starts_with("table inet jiyu_killswitch\ndelete table inet jiyu_killswitch\n"));
    }

    #[test]
    #[cfg(unix)]
    fn direct_networks_cut_to_their_prefix() {
        let nets = [("1.2.3.4".parse().unwrap(), 24), ("8.8.8.8".parse().unwrap(), 32), ("2001:db8::1".parse().unwrap(), 32)];
        assert_eq!(
            elements(&nets),
            "add element inet jiyu_killswitch direct4 { 1.2.3.0/24, 8.8.8.8/32 }\nadd element inet jiyu_killswitch direct6 { 2001:db8::/32 }\n"
        );
        assert_eq!(elements(&[]), "");
    }

    #[test]
    #[cfg(unix)]
    fn this_process_has_a_cgroup() {
        // cgroup v2 on the build machine; the quoting guard keeps the rules whole
        if let Ok(path) = cgroup_of("self") {
            assert!(!path.starts_with('/') && !path.contains('"'));
        }
    }

    #[test]
    fn settings_decide() {
        let ks = KillSwitch::default();
        // off with nothing held does nothing (no nft call)
        let off = AdminBgStartRequest { settings_json: r#"{"kill-switch": false}"#.into(), owner_pid: 1, ..Default::default() };
        assert!(ks.apply(&off).is_ok());
        let proxy = AdminBgStartRequest { settings_json: r#"{"kill-switch": true}"#.into(), proxy_only: true, ..Default::default() };
        assert!(ks.apply(&proxy).is_ok());
        let no_owner = AdminBgStartRequest { settings_json: r#"{"kill-switch": true}"#.into(), ..Default::default() };
        assert!(ks.apply(&no_owner).is_err());
        assert!(ks.apply(&AdminBgStartRequest { settings_json: "{".into(), ..Default::default() }).is_err());
    }
}
