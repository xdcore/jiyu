//! Installs the service, as Jiyu's installer does (an administrator): its folder, its control secret, which the people who log in to this
//! computer can read, and the service itself, which starts with Windows and again should it fail. Uninstall undoes it.

use crate::scm::wide;
use crate::{MIN_SECRET, SERVICE, data_dir, firewall, secret_path};
use base64::Engine as _;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, GetLastError};
use windows_sys::Win32::System::Services::*;

/// What a call's last error was, unless it is `fine`.
fn last(what: &str, fine: &[u32]) -> Result<(), String> {
    // SAFETY: only reads this thread's last error
    let code = unsafe { GetLastError() };
    if fine.contains(&code) { Ok(()) } else { Err(format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))) }
}

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this value's own handle, once
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> Result<Handle, String> {
    // SAFETY: this computer's manager
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if manager.is_null() {
        last("the service manager", &[])?;
    }
    Ok(Handle(manager))
}

/// The service, if there is one.
fn there(manager: &Handle) -> Result<Option<Handle>, String> {
    // SAFETY: an open manager and a name that ends in a zero
    let service = unsafe { OpenServiceW(manager.0, wide(SERVICE).as_ptr(), SERVICE_ALL_ACCESS) };
    if service.is_null() {
        last("the service", &[ERROR_SERVICE_DOES_NOT_EXIST])?;
        return Ok(None);
    }
    Ok(Some(Handle(service)))
}

/// Stops it, and waits until it has: its program's file is free then.
fn stop(service: &Handle) -> Result<(), String> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: an open service and a status to write to, here and below
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        return last("stopping the service", &[ERROR_SERVICE_NOT_ACTIVE]);
    }
    for _ in 0..250 {
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 || status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the service did not stop in 25 s".into())
}

/// Who may do what with a file or a folder, and nobody else: Windows' own command for it. By number, as their names are translated.
fn only(path: &std::path::Path, who: &[&str]) -> Result<(), String> {
    let mut command = Command::new("icacls");
    command.arg(path).args(["/inheritance:r", "/grant:r"]).args(who).stdin(Stdio::null());
    let output = command.output().map_err(|e| format!("icacls: {e}"))?;
    if output.status.success() { Ok(()) } else { Err(format!("icacls {}: {}", path.display(), String::from_utf8_lossy(&output.stderr).trim())) }
}

/// The system, and this computer's administrators
const SYSTEM: &str = "*S-1-5-18:(OI)(CI)F";
const ADMINISTRATORS: &str = "*S-1-5-32-544:(OI)(CI)F";

/// A random secret, kept if there is one; read by the system, the administrators, and who is logged in at this computer.
fn ensure_secret() -> Result<(), String> {
    let (path, dir) = (secret_path(), data_dir());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // before anything is in it: whoever made the folder before us could have put a secret of theirs there
    only(&dir, &[SYSTEM, ADMINISTRATORS])?;
    let kept = std::fs::read_to_string(&path).map(|s| s.trim().len() >= MIN_SECRET).unwrap_or(false);
    if !kept {
        let mut raw = [0u8; 48];
        getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
        std::fs::write(&path, base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    only(&path, &["*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-5-4:R"])
}

fn installed() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // quoted: its folder has a space in its name
    let command = wide(format!("\"{}\" run", exe.display()));
    let manager = manager()?;
    let service = match there(&manager)? {
        Some(service) => {
            stop(&service)?;
            // SAFETY: an open service, and texts that end in a zero
            if unsafe { ChangeServiceConfigW(service.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null()) } == 0 {
                last("the service's settings", &[])?;
            }
            service
        }
        None => {
            // SAFETY: an open manager, and texts that end in a zero; no account: the system's
            let made = unsafe { CreateServiceW(manager.0, wide(SERVICE).as_ptr(), wide("Jiyu VPN service").as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null()) };
            if made.is_null() {
                last("making the service", &[])?;
            }
            Handle(made)
        }
    };
    ensure_secret()?;
    // one that fails is started again after 2 s, as systemd does it, and the count begins anew after a minute
    let mut again = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 2000 }; 3];
    let failure = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 60, cActions: 3, lpsaActions: again.as_mut_ptr(), ..Default::default() };
    let also = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    let mut text = wide("Carries Jiyu's VPN, so that the app itself needs no administrator.");
    let about = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    // SAFETY: each is the struct that its number says, and lives through it
    unsafe {
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const failure).cast());
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const also).cast());
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast());
    }
    // SAFETY: an open service, with no words of ours
    if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
        last("starting the service", &[ERROR_SERVICE_ALREADY_RUNNING])?;
    }
    Ok(())
}

pub fn install(_owner: &str) -> ExitCode {
    match installed() {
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
    let gone = || -> Result<(), String> {
        let manager = manager()?;
        if let Some(service) = there(&manager)? {
            stop(&service)?;
            // SAFETY: an open service
            if unsafe { DeleteService(service.0) } == 0 {
                last("removing the service", &[])?;
            }
        }
        Ok(())
    };
    let gone = gone();
    // the service lifts it when it stops; again, in case it was not running
    if let Err(e) = firewall::unblock() {
        eprintln!("{SERVICE}: kill switch: {e}");
    }
    let _ = std::fs::remove_file(data_dir().join("killswitch.owner"));
    if let Err(e) = gone {
        eprintln!("{SERVICE}: uninstall: {e}");
        return ExitCode::FAILURE;
    }
    println!("{SERVICE} uninstalled");
    ExitCode::SUCCESS
}
