//! What the app asks of Windows: the registry's few values (the theme, the proxy, the start at login), its dialogs, the certificate store,
//! the service's installer, and the pipe by which a second Jiyu finds the first.

use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE};
use windows_sys::Win32::System::Registry::*;

pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

/// The user's own part of the registry: a key's values.
#[derive(Clone, Copy)]
pub struct Key(pub &'static str);

pub const RUN: Key = Key("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const THEME: Key = Key("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
const COLOURS: Key = Key("Software\\Microsoft\\Windows\\DWM");
const PROXY: Key = Key("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Number(u32),
    Text(String),
}

fn told(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

impl Key {
    pub fn number(self, name: &str) -> Option<u32> {
        let (mut value, mut size) = (0u32, 4);
        // SAFETY: names that end in a zero, and a number of the size told
        let code = unsafe { RegGetValueW(HKEY_CURRENT_USER, wide(self.0).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&raw mut value).cast(), &mut size) };
        (code == 0).then_some(value)
    }

    pub fn text(self, name: &str) -> Option<String> {
        let (mut value, mut size) = (vec![0u16; 4096], 8192);
        // SAFETY: names that end in a zero, and room of the size told
        let code = unsafe { RegGetValueW(HKEY_CURRENT_USER, wide(self.0).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), value.as_mut_ptr().cast(), &mut size) };
        // its zero is counted
        (code == 0).then(|| String::from_utf16_lossy(&value[..(size as usize / 2).saturating_sub(1)]))
    }

    pub fn set(self, name: &str, value: &Value) -> io::Result<()> {
        let text;
        let (kind, at, size): (_, *const core::ffi::c_void, _) = match value {
            Value::Number(n) => (REG_DWORD, (&raw const *n).cast(), 4),
            Value::Text(t) => {
                text = wide(t);
                (REG_SZ, text.as_ptr().cast(), text.len() * 2)
            }
        };
        // SAFETY: names that end in a zero, and a value of the size told
        told(unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, wide(self.0).as_ptr(), wide(name).as_ptr(), kind, at, size as u32) })
    }

    pub fn remove(self, name: &str) -> io::Result<()> {
        // SAFETY: names that end in a zero
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(self.0).as_ptr(), wide(name).as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => told(code),
        }
    }
}

/// Whether Windows' apps are dark, and its colour as (red, green, blue).
pub fn look() -> (bool, Option<(u8, u8, u8)>) {
    let colour = COLOURS.number("AccentColor").map(|c| c.to_le_bytes()).map(|[r, g, b, _]| (r, g, b));
    (THEME.number("AppsUseLightTheme") == Some(0), colour)
}

/// Whether the taskbar is light, which is another switch than the apps'.
pub fn taskbar_is_light() -> bool {
    THEME.number("SystemUsesLightTheme") == Some(1)
}

/// Calls `changed` each time the user picks another theme or colour, for as long as the app runs.
pub fn watch_look(changed: impl Fn() + Send + 'static) {
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForMultipleObjects};
    std::thread::spawn(move || {
        let mut events = vec![];
        let mut keys = vec![];
        for key in [THEME, COLOURS] {
            let mut open = std::ptr::null_mut();
            // SAFETY: a name that ends in a zero; the key and the event stay open for as long as the app runs
            unsafe {
                if RegOpenKeyExW(HKEY_CURRENT_USER, wide(key.0).as_ptr(), 0, KEY_NOTIFY, &mut open) == 0 {
                    keys.push(open);
                    events.push(CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()));
                }
            }
        }
        if events.is_empty() {
            return;
        }
        loop {
            for (key, event) in keys.iter().zip(&events) {
                // SAFETY: an open key and an open event: it is told of once, so asked again each time
                unsafe { RegNotifyChangeKeyValue(*key, 0, REG_NOTIFY_CHANGE_LAST_SET, *event, 1) };
            }
            // SAFETY: as many open events
            if unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, INFINITE) } >= events.len() as u32 {
                return;
            }
            changed();
        }
    });
}

/// Windows' proxy settings, the user's own, put back as they were when this goes.
pub struct SystemProxy(Vec<(&'static str, Option<Value>)>);

impl SystemProxy {
    pub fn enable(address: &str) -> Result<SystemProxy, String> {
        let _: std::net::SocketAddr = address.parse().map_err(|_| "Invalid system proxy address")?;
        // for every protocol; the listener takes HTTP and SOCKS on one port
        let local = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2?.*;172.30.*;172.31.*;192.168.*;<local>";
        let mut old = SystemProxy(vec![]);
        for (name, value) in [("ProxyServer", Value::Text(address.into())), ("ProxyOverride", Value::Text(local.into())), ("ProxyEnable", Value::Number(1))] {
            let before = match value {
                Value::Number(_) => PROXY.number(name).map(Value::Number),
                Value::Text(_) => PROXY.text(name).map(Value::Text),
            };
            old.0.push((name, before));
            PROXY.set(name, &value).map_err(|e| format!("{name}: {e}"))?;
        }
        tell_of_proxy();
        Ok(old)
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        for (name, before) in self.0.drain(..).rev() {
            let back = match &before {
                Some(value) => PROXY.set(name, value),
                None => PROXY.remove(name),
            };
            if let Err(e) = back {
                eprintln!("System Proxy: {name}: {e}");
            }
        }
        tell_of_proxy();
    }
}

/// The programs that run read the settings again.
fn tell_of_proxy() {
    use windows_sys::Win32::Networking::WinInet::{INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW};
    for what in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        // SAFETY: two options without a value, of no one connection
        unsafe { InternetSetOptionW(std::ptr::null(), what, std::ptr::null(), 0) };
    }
}

/// The file the user picks; None: none.
pub fn pick_file(title: &str) -> Option<String> {
    use windows_sys::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OPENFILENAMEW};
    let (title, mut name) = (wide(title), vec![0u16; 4096]);
    let mut ask = OPENFILENAMEW { lStructSize: size_of::<OPENFILENAMEW>() as u32, lpstrFile: name.as_mut_ptr(), nMaxFile: name.len() as u32, lpstrTitle: title.as_ptr(), Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR, ..Default::default() };
    // SAFETY: a struct of its size, whose room and title live through it
    let picked = unsafe { GetOpenFileNameW(&mut ask) } != 0;
    picked.then(|| String::from_utf16_lossy(name.split(|c| *c == 0).next().unwrap_or_default()))
}

/// Opens one of the app's own links, which begins with https://, in the user's browser.
pub fn open_url(url: &str) {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    // SAFETY: texts that end in a zero
    unsafe { ShellExecuteW(std::ptr::null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
}

/// Runs a program of ours as an administrator, which Windows asks the user for, and waits for it: its exit code. None: they said no.
pub fn as_administrator(program: &Path, arguments: &str) -> io::Result<Option<u32>> {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    let (verb, file, words) = (wide("runas"), wide(program), wide(arguments));
    let mut ask = SHELLEXECUTEINFOW { cbSize: size_of::<SHELLEXECUTEINFOW>() as u32, fMask: SEE_MASK_NOCLOSEPROCESS, lpVerb: verb.as_ptr(), lpFile: file.as_ptr(), lpParameters: words.as_ptr(), ..Default::default() };
    // SAFETY: a struct of its size, whose texts live through it; the process it gives is waited for, then closed
    unsafe {
        if ShellExecuteExW(&mut ask) == 0 {
            return if GetLastError() == ERROR_CANCELLED { Ok(None) } else { Err(io::Error::last_os_error()) };
        }
        let mut code = 1;
        WaitForSingleObject(ask.hProcess, INFINITE);
        GetExitCodeProcess(ask.hProcess, &mut code);
        windows_sys::Win32::Foundation::CloseHandle(ask.hProcess);
        Ok(Some(code))
    }
}

/// The service's folder (service/src/main.rs `data_dir`), and its program, which the installer puts beside this one.
pub fn service_secret() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join("Jiyu").join("control.secret")
}

pub fn service_program() -> io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("jiyu-service.exe"))
}

/// The certificates this user trusts, which Edge, Chrome and Brave read, and Firefox too.
pub mod trust {
    use super::*;
    use windows_sys::Win32::Security::Cryptography::*;

    struct Store(HCERTSTORE);

    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: this value's own, once
            unsafe { CertCloseStore(self.0, 0) };
        }
    }

    fn store() -> io::Result<Store> {
        // SAFETY: a name that ends in a zero
        let store = unsafe { CertOpenSystemStoreW(0, wide("ROOT").as_ptr()) };
        if store.is_null() { Err(io::Error::last_os_error()) } else { Ok(Store(store)) }
    }

    /// Calls `with` on the certificate as the store has it, if it does.
    fn found<T>(der: &[u8], with: impl FnOnce(*const CERT_CONTEXT) -> T) -> io::Result<Option<T>> {
        let store = store()?;
        // SAFETY: a certificate of the size told; what is found is freed, or given to who frees it
        unsafe {
            let ours = CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
            if ours.is_null() {
                return Err(io::Error::last_os_error());
            }
            let there = CertFindCertificateInStore(store.0, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, ours.cast(), std::ptr::null());
            CertFreeCertificateContext(ours);
            Ok((!there.is_null()).then(|| with(there)))
        }
    }

    pub fn has(der: &[u8]) -> bool {
        // SAFETY: what was found, once
        found(der, |there| unsafe { CertFreeCertificateContext(there) }).is_ok_and(|f| f.is_some())
    }

    /// Windows shows the certificate and asks the user itself. false: they said no.
    pub fn add(der: &[u8]) -> io::Result<bool> {
        let store = store()?;
        // SAFETY: an open store, and a certificate of the size told
        let added = unsafe { CertAddEncodedCertificateToStore(store.0, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_REPLACE_EXISTING, std::ptr::null_mut()) } != 0;
        refused(added)
    }

    /// The same for taking it out.
    pub fn remove(der: &[u8]) -> io::Result<bool> {
        // SAFETY: what was found, which this frees
        found(der, |there| unsafe { CertDeleteCertificateFromStore(there) } != 0)?.map_or(Ok(true), refused)
    }

    fn refused(done: bool) -> io::Result<bool> {
        let e = io::Error::last_os_error();
        if done { Ok(true) } else if e.raw_os_error() == Some(ERROR_CANCELLED as i32) { Ok(false) } else { Err(e) }
    }
}

/// A command's words go to the console it was typed in, which Windows gives no program with windows of its own.
pub fn talk_to_console() {
    use windows_sys::Win32::System::Console::*;
    // SAFETY: handles that stay open for as long as the process, and only where there are none: a pipe or a file is left alone
    unsafe {
        if !GetStdHandle(STD_OUTPUT_HANDLE).is_null() || AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        if let Ok(console) = std::fs::File::options().read(true).write(true).open("CONOUT$") {
            let console = std::os::windows::io::IntoRawHandle::into_raw_handle(console) as HANDLE;
            SetStdHandle(STD_OUTPUT_HANDLE, console);
            SetStdHandle(STD_ERROR_HANDLE, console);
        }
    }
}

/// The pipe by which the next Jiyu finds this one, as the socket is on Linux.
pub struct Listener {
    name: PathBuf,
    next: tokio::sync::Mutex<tokio::net::windows::named_pipe::NamedPipeServer>,
}

/// One for each user, as two may be logged in.
pub fn pipe() -> PathBuf {
    let user: String = std::env::var("USERNAME").unwrap_or_default().chars().filter(|c| *c != '\\').collect();
    PathBuf::from(format!("\\\\.\\pipe\\jiyu-{user}"))
}

impl Listener {
    fn make(name: &Path, first: bool) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true).create(name)
    }

    pub async fn accept(&self) -> io::Result<(tokio::net::windows::named_pipe::NamedPipeServer, ())> {
        let mut next = self.next.lock().await;
        next.connect().await?;
        let after = Listener::make(&self.name, false)?;
        Ok((std::mem::replace(&mut *next, after), ()))
    }
}

/// None: there is a Jiyu already, which shows its window now.
pub fn alone(name: &Path) -> Option<io::Result<Listener>> {
    match Listener::make(name, true) {
        Err(_) if knock(name).is_ok() => None,
        made => Some(made.map(|next| Listener { name: name.into(), next: tokio::sync::Mutex::new(next) })),
    }
}

/// The app that runs, spoken to as a file.
pub fn knock(name: &Path) -> io::Result<std::fs::File> {
    const BUSY: i32 = windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32;
    let open = || std::fs::File::options().read(true).write(true).open(name);
    for _ in 0..20 {
        match open() {
            // between one that came and the next
            Err(e) if e.raw_os_error() == Some(BUSY) => std::thread::sleep(std::time::Duration::from_millis(50)),
            opened => return opened,
        }
    }
    open()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_come_back() {
        let key = Key("Software\\JiyuTest");
        assert_eq!(key.number("n"), None);
        key.set("n", &Value::Number(7)).unwrap();
        key.set("t", &Value::Text("\"C:\\a b\\ژیو.exe\" run".into())).unwrap();
        assert_eq!((key.number("n"), key.text("t").as_deref()), (Some(7), Some("\"C:\\a b\\ژیو.exe\" run")));
        key.remove("n").unwrap();
        key.remove("n").unwrap();
        key.remove("t").unwrap();
        assert_eq!((key.number("n"), key.text("t")), (None, None));
    }

    /// The proxy is set, and what was there is back after it.
    #[test]
    fn the_proxy_is_put_back() {
        let there = || (PROXY.number("ProxyEnable"), PROXY.text("ProxyServer"), PROXY.text("ProxyOverride"));
        let before = there();
        let on = SystemProxy::enable("127.0.0.1:12334").unwrap();
        assert_eq!((there().0, there().1.as_deref()), (Some(1), Some("127.0.0.1:12334")));
        drop(on);
        assert_eq!(there(), before);
    }

    #[tokio::test]
    async fn a_second_one_finds_the_first() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let name = PathBuf::from(format!("\\\\.\\pipe\\jiyu-test-{}", std::process::id()));
        let first = alone(&name).expect("nobody else").unwrap();
        let second = { let name = name.clone(); tokio::task::spawn_blocking(move || alone(&name).is_none()) };
        first.accept().await.unwrap();
        assert!(second.await.unwrap());
        let said = { let name = name.clone(); tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut app = knock(&name).unwrap();
            app.write_all(b"hi").unwrap();
            let mut answer = String::new();
            app.read_to_string(&mut answer).unwrap();
            answer
        }) };
        let (mut one, ()) = first.accept().await.unwrap();
        let mut got = [0; 2];
        one.read_exact(&mut got).await.unwrap();
        one.write_all(b"there").await.unwrap();
        one.flush().await.unwrap();
        // what was written is read before the pipe ends
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        drop(one);
        assert_eq!((&got, said.await.unwrap().as_str()), (b"hi", "there"));
    }
}
