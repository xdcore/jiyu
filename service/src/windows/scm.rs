//! JiyuAdminBG as a service of Windows' own: it starts with the computer, as the system, and stays; nobody is asked for a password at a
//! connect. Here is what Windows' service manager says to it and hears from it.

use crate::{SERVICE, data_dir};
use std::process::ExitCode;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GetLastError, HANDLE, NO_ERROR};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
use windows_sys::Win32::System::Services::*;

static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
/// It is to stop
static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// A log longer than this begins anew at the next start
const LOG: u64 = 1 << 20;

pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

/// Waits until Windows says so: a stop, an update, the computer's end.
pub async fn stopped() {
    STOP.notified().await;
}

fn tell(state: SERVICE_STATUS_CURRENT_STATE, code: u32) {
    let takes = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    // within 20 s of what is under way
    let hint = if matches!(state, SERVICE_RUNNING | SERVICE_STOPPED) { 0 } else { 20_000 };
    let status = SERVICE_STATUS { dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state, dwControlsAccepted: takes, dwWin32ExitCode: code, dwServiceSpecificExitCode: 0, dwCheckPoint: 0, dwWaitHint: hint };
    // SAFETY: the handle Windows gave this service, and a status that lives through it
    unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst), &status) };
}

unsafe extern "system" fn control(what: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match what {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            tell(SERVICE_STOP_PENDING, NO_ERROR);
            STOP.notify_one();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn begin(_: u32, _: *mut windows_sys::core::PWSTR) {
    // SAFETY: a name that ends in a zero, and a function that is always there
    let status = unsafe { RegisterServiceCtrlHandlerExW(wide(SERVICE).as_ptr(), Some(control), std::ptr::null()) };
    if status.is_null() {
        return;
    }
    STATUS.store(status, Ordering::SeqCst);
    log();
    tell(SERVICE_RUNNING, NO_ERROR);
    let ended = crate::run();
    // one that failed is started again by Windows (install.rs), and told apart by its code
    tell(SERVICE_STOPPED, if ended == ExitCode::SUCCESS { NO_ERROR } else { 1 });
}

/// What the service says, which on Linux is the journal's, into a file of its folder.
fn log() {
    let path = data_dir().join("service.log");
    let old = std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG);
    let file = std::fs::File::options().create(true).write(true).append(!old).truncate(old).open(path);
    if let Ok(file) = file {
        // SAFETY: a handle that is never closed: this process's errors go there until it ends
        unsafe { SetStdHandle(STD_ERROR_HANDLE, std::os::windows::io::IntoRawHandle::into_raw_handle(file) as HANDLE) };
    }
}

/// Runs as the service Windows started, or as a program in a console, for a test.
pub fn run() -> ExitCode {
    let mut name = wide(SERVICE);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(begin) }, SERVICE_TABLE_ENTRYW::default()];
    // SAFETY: a table that ends in an empty row, and lives as long as the service: the call returns at its end
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0 {
        return ExitCode::SUCCESS;
    }
    // SAFETY: only reads this thread's last error
    match unsafe { GetLastError() } {
        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT => crate::run(),
        code => {
            eprintln!("{SERVICE}: {}", std::io::Error::from_raw_os_error(code as i32));
            ExitCode::FAILURE
        }
    }
}
