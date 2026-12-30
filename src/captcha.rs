//! Proton's CAPTCHA page in a window of its own, as Hiddify shows it on Linux (its
//! linux/proton_captcha.cc, ProtonCaptchaPage): once solved the page posts `{type: "pm_captcha", token}`,
//! and the window closes with that token. WebKitGTK is opened when needed, not linked: Jiyu starts and
//! builds without it. GTK wants a main loop of its own, so the window runs in a process of its own,
//! `jiyu --proton-captcha <url>`, which prints the token.

#[cfg(unix)]
use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_void};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};

#[cfg(windows)]
#[path = "captcha_windows.rs"]
mod window;
#[cfg(windows)]
pub use window::run;

pub const ARG: &str = "--proton-captcha";

/// Opens the page and returns the token it posts once solved, or None when the user closed the window.
pub async fn solve(url: &str) -> Result<Option<String>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = tokio::process::Command::new(exe)
        .arg(ARG)
        .arg(url)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("CAPTCHA window: {e}"))?;
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !token.is_empty() {
        return Ok(Some(token));
    }
    if out.status.success() {
        return Ok(None);
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("The CAPTCHA window failed").trim().to_string())
}

// the page posts to its parent, itself when it is the top page; the message may come as a JSON string
#[cfg(unix)]
const LISTENER: &CStr = c"window.addEventListener('message', function (e) {
  var d = e.data;
  if (typeof d === 'string') { try { d = JSON.parse(d); } catch (_) { return; } }
  if (d && d.type === 'pm_captcha' && typeof d.token === 'string') {
    window.webkit.messageHandlers.protonCaptcha.postMessage(d.token);
  }
});";

#[cfg(unix)]
type P = *mut c_void;

#[cfg(unix)]
struct Api {
    get_uri: unsafe extern "C" fn(P) -> *const c_char,
    js_value: unsafe extern "C" fn(P) -> P,
    to_string: unsafe extern "C" fn(P) -> *mut c_char,
    g_free: unsafe extern "C" fn(P),
    main_quit: unsafe extern "C" fn(),
}

#[cfg(unix)]
static API: OnceLock<Api> = OnceLock::new();
static PAGE_HOST: OnceLock<String> = OnceLock::new();
static TOKEN: Mutex<Option<String>> = Mutex::new(None);

fn host_of(uri: &str) -> Option<String> {
    url::Url::parse(uri).ok()?.host_str().map(str::to_string)
}

#[cfg(unix)]
unsafe extern "C" fn on_message(_manager: P, result: P, view: P) {
    let api = API.get().unwrap();
    // only Proton's page may answer: a link it opens could be another site's
    let uri = unsafe { (api.get_uri)(view) };
    let host = (!uri.is_null()).then(|| unsafe { CStr::from_ptr(uri) }.to_string_lossy().into_owned()).and_then(|u| host_of(&u));
    if host.is_none() || host.as_ref() != PAGE_HOST.get() {
        return;
    }
    let text = unsafe { (api.to_string)((api.js_value)(result)) };
    if text.is_null() {
        return;
    }
    *TOKEN.lock().unwrap() = Some(unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned());
    unsafe {
        (api.g_free)(text.cast());
        (api.main_quit)();
    }
}

#[cfg(unix)]
unsafe extern "C" fn on_destroy(_window: P, _data: P) {
    unsafe { (API.get().unwrap().main_quit)() };
}

/// The window's process: shows url, prints the token it posts; exit 0 also when the user closed it.
#[cfg(unix)]
pub fn run(url: &str) -> i32 {
    let (Some(host), Ok(c_url)) = (host_of(url), CString::new(url)) else {
        eprintln!("Not a CAPTCHA page: {url}");
        return 2;
    };
    PAGE_HOST.set(host).unwrap();
    unsafe {
        let webkit = libc::dlopen(c"libwebkit2gtk-4.1.so.0".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if webkit.is_null() {
            eprintln!("The CAPTCHA page needs WebKitGTK: install libwebkit2gtk-4.1-0 (Arch, Fedora: webkit2gtk-4.1)");
            return 2;
        }
        // WebKit's own and those of its dependencies (GTK, GLib, JavaScriptCore): dlsym looks through them all
        macro_rules! sym {
            ($name:literal, $t:ty) => {{
                let f = libc::dlsym(webkit, concat!($name, "\0").as_ptr().cast());
                if f.is_null() {
                    eprintln!("WebKitGTK lacks {}", $name);
                    return 2;
                }
                std::mem::transmute::<*mut c_void, $t>(f)
            }};
        }
        let gtk_init = sym!("gtk_init", unsafe extern "C" fn(*mut c_int, *mut c_void));
        let new_context = sym!("webkit_web_context_new_ephemeral", unsafe extern "C" fn() -> P);
        let new_view = sym!("webkit_web_view_new_with_context", unsafe extern "C" fn(P) -> P);
        let get_settings = sym!("webkit_web_view_get_settings", unsafe extern "C" fn(P) -> P);
        let set_acceleration = sym!("webkit_settings_set_hardware_acceleration_policy", unsafe extern "C" fn(P, c_int));
        let get_manager = sym!("webkit_web_view_get_user_content_manager", unsafe extern "C" fn(P) -> P);
        let new_script = sym!("webkit_user_script_new", unsafe extern "C" fn(*const c_char, c_int, c_int, P, P) -> P);
        let add_script = sym!("webkit_user_content_manager_add_script", unsafe extern "C" fn(P, P));
        let register = sym!("webkit_user_content_manager_register_script_message_handler", unsafe extern "C" fn(P, *const c_char) -> c_int);
        let connect = sym!("g_signal_connect_data", unsafe extern "C" fn(P, *const c_char, P, P, P, c_int) -> c_ulong);
        let load_uri = sym!("webkit_web_view_load_uri", unsafe extern "C" fn(P, *const c_char));
        let window_new = sym!("gtk_window_new", unsafe extern "C" fn(c_int) -> P);
        let set_title = sym!("gtk_window_set_title", unsafe extern "C" fn(P, *const c_char));
        let set_size = sym!("gtk_window_set_default_size", unsafe extern "C" fn(P, c_int, c_int));
        let container_add = sym!("gtk_container_add", unsafe extern "C" fn(P, P));
        let show_all = sym!("gtk_widget_show_all", unsafe extern "C" fn(P));
        let gtk_main = sym!("gtk_main", unsafe extern "C" fn());
        let _ = API.set(Api {
            get_uri: sym!("webkit_web_view_get_uri", unsafe extern "C" fn(P) -> *const c_char),
            js_value: sym!("webkit_javascript_result_get_js_value", unsafe extern "C" fn(P) -> P),
            to_string: sym!("jsc_value_to_string", unsafe extern "C" fn(P) -> *mut c_char),
            g_free: sym!("g_free", unsafe extern "C" fn(P)),
            main_quit: sym!("gtk_main_quit", unsafe extern "C" fn()),
        });

        gtk_init(std::ptr::null_mut(), std::ptr::null_mut());
        let view = new_view(new_context()); // ephemeral: keeps no cookies
        // WebKit's GPU drawing crashes in NVIDIA's driver each time the page closes
        set_acceleration(get_settings(view), 2 /* never */);
        let manager = get_manager(view);
        add_script(manager, new_script(LISTENER.as_ptr(), 1 /* the top frame */, 0 /* at document start */, std::ptr::null_mut(), std::ptr::null_mut()));
        connect(manager, c"script-message-received::protonCaptcha".as_ptr(), on_message as P, view, std::ptr::null_mut(), 0);
        register(manager, c"protonCaptcha".as_ptr());
        let window = window_new(0 /* toplevel */);
        set_title(window, c"Proton verification".as_ptr());
        set_size(window, 480, 680);
        connect(window, c"destroy".as_ptr(), on_destroy as P, std::ptr::null_mut(), std::ptr::null_mut(), 0);
        container_add(window, view);
        show_all(window);
        load_uri(view, c_url.as_ptr());
        gtk_main();
    }
    if let Some(token) = TOKEN.lock().unwrap().take() {
        println!("{token}");
    }
    0
}
