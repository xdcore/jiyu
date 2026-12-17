//! Installs the service as the package's postinst does (as root): its control secret, which the
//! installing user can read, and systemd's socket, which starts it at a connect. Uninstall undoes it.

use crate::{MIN_SECRET, PORT, SERVICE, data_dir, killswitch, secret_path};
use base64::Engine as _;
use std::ffi::CString;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode};

fn unit_path(kind: &str) -> String {
    format!("/etc/systemd/system/{SERVICE}.{kind}")
}

fn service_unit(exe: &Path) -> String {
    // RestartSec=2: a service that dies while its engine runs restarts at once, and undoes the
    // routing the engine left, so the host is not without network for long
    format!(
        "[Unit]\nDescription=Jiyu VPN service\nConditionFileIsExecutable={exe}\n\n[Service]\nStartLimitInterval=5\nStartLimitBurst=10\nExecStart={exe} run\nWorkingDirectory={data}\nRestart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n",
        exe = exe.display(),
        data = data_dir().display(),
    )
}

fn socket_unit() -> String {
    format!("[Unit]\nDescription=Jiyu VPN service, started when the app connects\n\n[Socket]\nListenStream=127.0.0.1:{PORT}\n\n[Install]\nWantedBy=sockets.target\n")
}

/// The uid of a user name, or a uid as it is.
fn uid_of(owner: &str) -> Result<u32, String> {
    if let Ok(uid) = owner.parse() {
        return Ok(uid);
    }
    let name = CString::new(owner).map_err(|_| format!("a bad user name: {owner:?}"))?;
    // SAFETY: getpwnam returns null or a pointer to a static record, read at once
    let record = unsafe { libc::getpwnam(name.as_ptr()) };
    if record.is_null() {
        return Err(format!("no user {owner:?}"));
    }
    Ok(unsafe { (*record).pw_uid })
}

/// A random secret the installing user can read, kept if there is one.
fn ensure_secret(owner: &str) -> Result<(), String> {
    let path = secret_path();
    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let kept = std::fs::read_to_string(&path).map(|s| s.trim().len() >= MIN_SECRET).unwrap_or(false);
    if !kept {
        let mut raw = [0u8; 48];
        getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
        let secret = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw);
        let _ = std::fs::remove_file(&path);
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        file.write_all(secret.as_bytes()).map_err(|e| e.to_string())?;
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    if !owner.is_empty() {
        let uid = uid_of(owner)?;
        std::os::unix::fs::chown(&path, Some(uid), None).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("systemctl").args(args).output().map_err(|e| format!("systemctl: {e}"))?;
    if !output.status.success() {
        return Err(format!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(())
}

pub fn install(owner: &str) -> ExitCode {
    let result = (|| -> Result<(), String> {
        ensure_secret(owner)?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        // the Go service of an earlier Jiyu, or this one, stops first: it has the same name and port
        let _ = systemctl(&["stop", &format!("{SERVICE}.socket"), &format!("{SERVICE}.service")]);
        std::fs::write(unit_path("service"), service_unit(&exe)).map_err(|e| e.to_string())?;
        std::fs::write(unit_path("socket"), socket_unit()).map_err(|e| e.to_string())?;
        systemctl(&["daemon-reload"])?;
        // on demand: the socket starts the service at a connect, never at boot
        let _ = systemctl(&["disable", &format!("{SERVICE}.service")]);
        systemctl(&["enable", "--now", &format!("{SERVICE}.socket")])
    })();
    match result {
        Ok(()) => {
            println!("{SERVICE} installed");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{SERVICE}: install: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn uninstall() -> ExitCode {
    let _ = systemctl(&["disable", "--now", &format!("{SERVICE}.socket")]);
    let _ = systemctl(&["stop", &format!("{SERVICE}.service")]);
    // the service lifts it when it stops; again, in case it was not running
    if let Err(e) = killswitch::unblock() {
        eprintln!("{SERVICE}: kill switch: {e}");
    }
    let _ = std::fs::remove_file(data_dir().join("killswitch.owner"));
    for kind in ["socket", "service"] {
        let _ = std::fs::remove_file(unit_path(kind));
    }
    let _ = systemctl(&["daemon-reload"]);
    println!("{SERVICE} uninstalled");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_start_on_demand() {
        let unit = service_unit(Path::new("/opt/jiyu/jiyu-service"));
        assert!(unit.contains("ExecStart=/opt/jiyu/jiyu-service run\n"));
        assert!(unit.contains("Restart=on-failure\n"));
        assert!(socket_unit().contains("ListenStream=127.0.0.1:18030\n"));
    }

    #[test]
    fn owners_by_name_or_uid() {
        assert_eq!(uid_of("0"), Ok(0));
        assert_eq!(uid_of("root"), Ok(0));
        assert!(uid_of("no-such-user-here").is_err());
        assert!(uid_of("a\0b").is_err());
    }
}
