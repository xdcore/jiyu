//! Proton's CAPTCHA window on Windows: WebView2, Edge's own, which Windows 11 has and Windows 10 got with its updates. As on Linux it is a
//! process of its own that prints the token, with a profile that is gone after it. Its COM interfaces are called by their places in the
//! tables of WebView2.h, as only a few are needed.

use super::{PAGE_HOST, TOKEN, host_of};
use crate::windows::wide;
use std::cell::Cell;
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, HBRUSH, UpdateWindow};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, SetProcessDpiAwarenessContext};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::GUID;

// the page posts to its parent, itself when it is the top page; the message may come as a JSON string
const LISTENER: &str = "window.addEventListener('message', function (e) {
  var d = e.data;
  if (typeof d === 'string') { try { d = JSON.parse(d); } catch (_) { return; } }
  if (d && d.type === 'pm_captcha' && typeof d.token === 'string') {
    window.chrome.webview.postMessage(d.token);
  }
});";

type P = *mut c_void;
const FINE: i32 = 0;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;

/// Calls the method at place `$at` of a COM object's table.
macro_rules! call {
    ($object:expr, $at:literal, ($($kind:ty),*) $(, $value:expr)*) => {{
        let object: P = $object;
        let table = *object.cast::<*const *const c_void>();
        let method: unsafe extern "system" fn(P $(, $kind)*) -> i32 = std::mem::transmute(*table.add($at));
        method(object $(, $value)*)
    }};
}

/// What WebView2 calls back: IUnknown, and Invoke with two words.
#[repr(C)]
struct Handler {
    table: &'static Table,
    id: GUID,
    then: unsafe fn(P, P),
}

#[repr(C)]
struct Table {
    query: unsafe extern "system" fn(*mut Handler, *const GUID, *mut P) -> i32,
    add: unsafe extern "system" fn(*mut Handler) -> u32,
    release: unsafe extern "system" fn(*mut Handler) -> u32,
    invoke: unsafe extern "system" fn(*mut Handler, P, P) -> i32,
}

static TABLE: Table = Table { query, add, release: add, invoke };
const UNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

fn same(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

unsafe extern "system" fn query(this: *mut Handler, id: *const GUID, to: *mut P) -> i32 {
    // SAFETY: COM's own promise of what the three are
    unsafe {
        let ours = same(&*id, &UNKNOWN) || same(&*id, &(*this).id);
        *to = if ours { this.cast() } else { std::ptr::null_mut() };
        if ours { FINE } else { NO_INTERFACE }
    }
}

/// They live as long as the process, which ends with the window.
unsafe extern "system" fn add(_: *mut Handler) -> u32 {
    1
}

unsafe extern "system" fn invoke(this: *mut Handler, a: P, b: P) -> i32 {
    // SAFETY: a handler of ours, with what it is for
    unsafe { ((*this).then)(a, b) };
    FINE
}

fn handler(id: u128, then: unsafe fn(P, P)) -> P {
    Box::into_raw(Box::new(Handler { table: &TABLE, id: GUID::from_u128(id), then })).cast()
}

thread_local! {
    static WINDOW: Cell<HWND> = const { Cell::new(std::ptr::null_mut()) };
    static CONTROLLER: Cell<P> = const { Cell::new(std::ptr::null_mut()) };
    static ADDRESS: Cell<&'static [u16]> = const { Cell::new(&[]) };
    static FAILED: Cell<i32> = const { Cell::new(0) };
}

/// The window ends for this error of COM's.
fn fail(code: usize) {
    FAILED.set(code as i32);
    // SAFETY: this thread's own loop
    unsafe { PostQuitMessage(0) };
}

/// (its error, ICoreWebView2Environment)
unsafe fn environment(error: P, environment: P) {
    if environment.is_null() {
        return fail(error as usize);
    }
    let then = handler(0x6c4819f3_c9b7_4260_8127_c9f5bde7f68c, controller);
    // SAFETY: CreateCoreWebView2Controller(window, handler)
    let code = unsafe { call!(environment, 3, (HWND, P), WINDOW.get(), then) };
    if code < 0 {
        fail(code as usize);
    }
}

/// (its error, ICoreWebView2Controller)
unsafe fn controller(error: P, controller: P) {
    if controller.is_null() {
        return fail(error as usize);
    }
    // SAFETY: the calls are those of the names beside them, with what they want; what is kept is held by AddRef
    unsafe {
        call!(controller, 1, ()); // AddRef
        CONTROLLER.set(controller);
        fit();
        let mut view: P = std::ptr::null_mut();
        call!(controller, 25, (*mut P), &mut view); // get_CoreWebView2
        if view.is_null() {
            return fail(NO_INTERFACE as usize);
        }
        call!(view, 27, (*const u16, P), wide(LISTENER).as_ptr(), std::ptr::null_mut()); // AddScriptToExecuteOnDocumentCreated
        let mut token = 0i64;
        call!(view, 34, (P, *mut i64), handler(0x57213f19_00e6_49fa_8e07_898ea01ecbd2, message), &mut token); // add_WebMessageReceived
        let code = call!(view, 5, (*const u16), ADDRESS.get().as_ptr()); // Navigate
        if code < 0 {
            fail(code as usize);
        }
    }
}

/// A text that COM made, read and freed.
unsafe fn text(at: *mut u16) -> Option<String> {
    if at.is_null() {
        return None;
    }
    // SAFETY: it ends in a zero, and is this side's to free
    unsafe {
        let length = (0..).take_while(|&i| *at.add(i) != 0).count();
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(at, length));
        CoTaskMemFree(at.cast());
        Some(text)
    }
}

/// (ICoreWebView2, ICoreWebView2WebMessageReceivedEventArgs)
unsafe fn message(_: P, args: P) {
    let (mut from, mut said) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: get_Source and TryGetWebMessageAsString, each with a text to write to
    let (from, said) = unsafe {
        call!(args, 3, (*mut *mut u16), &mut from);
        call!(args, 5, (*mut *mut u16), &mut said);
        (text(from), text(said))
    };
    // only Proton's page may answer: a link it opens could be another site's
    let host = from.and_then(|uri| host_of(&uri));
    if host.is_none() || host.as_ref() != PAGE_HOST.get() {
        return;
    }
    if let Some(token) = said {
        *TOKEN.lock().unwrap() = Some(token);
        // SAFETY: this thread's own loop
        unsafe { PostQuitMessage(0) };
    }
}

/// The page is as large as the window.
fn fit() {
    let (controller, mut area) = (CONTROLLER.get(), RECT::default());
    if !controller.is_null() {
        // SAFETY: this thread's window, and put_Bounds
        unsafe {
            GetClientRect(WINDOW.get(), &mut area);
            call!(controller, 6, (RECT), area);
        }
    }
}

unsafe extern "system" fn window(of: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match what {
        WM_SIZE => fit(),
        // SAFETY: this thread's own loop
        WM_DESTROY => unsafe { PostQuitMessage(0) },
        // SAFETY: Windows' own words, passed on
        _ => return unsafe { DefWindowProcW(of, what, w, l) },
    }
    0
}

/// The window's process: shows url, prints the token it posts; exit 0 also when the user closed it.
pub fn run(url: &str) -> i32 {
    let Some(host) = host_of(url) else {
        eprintln!("Not a CAPTCHA page: {url}");
        return 2;
    };
    PAGE_HOST.set(host).unwrap();
    ADDRESS.set(Box::leak(wide(url).into_boxed_slice()));
    let profile = std::env::temp_dir().join(format!("jiyu-captcha-{}", std::process::id()));
    // SAFETY: a window of this thread's, whose class and texts live through the calls; the loader's one function as WebView2.h has it
    let code = unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let path = std::env::current_exe().unwrap_or_default().with_file_name("WebView2Loader.dll");
        let loader = LoadLibraryW(wide(&path).as_ptr());
        let create = if loader.is_null() { None } else { GetProcAddress(loader, c"CreateCoreWebView2EnvironmentWithOptions".as_ptr().cast()) };
        let Some(create) = create else {
            eprintln!("The CAPTCHA page needs {}: install Jiyu again", path.display());
            return 2;
        };
        let create: unsafe extern "system" fn(*const u16, *const u16, P, P) -> i32 = std::mem::transmute(create);
        let (instance, class) = (GetModuleHandleW(std::ptr::null()), wide("JiyuCaptcha"));
        RegisterClassW(&WNDCLASSW { lpfnWndProc: Some(window), hInstance: instance, hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW), hIcon: LoadIconW(instance, 1 as _), hbrBackground: (COLOR_WINDOW + 1) as usize as HBRUSH, lpszClassName: class.as_ptr(), ..Default::default() });
        let size = |n: i32| n * GetDpiForSystem() as i32 / 96;
        let made = CreateWindowExW(0, class.as_ptr(), wide("Proton verification").as_ptr(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, size(480), size(680), std::ptr::null_mut(), std::ptr::null_mut(), instance, std::ptr::null());
        WINDOW.set(made);
        ShowWindow(made, SW_SHOWNORMAL);
        UpdateWindow(made);
        SetForegroundWindow(made);
        let code = create(std::ptr::null(), wide(&profile).as_ptr(), std::ptr::null_mut(), handler(0x4e8a3389_c9d8_4bd2_b6b5_124fee6cc14d, environment));
        if code >= 0 {
            let mut next = MSG::default();
            while GetMessageW(&mut next, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&next);
                DispatchMessageW(&next);
            }
            if !CONTROLLER.get().is_null() {
                call!(CONTROLLER.get(), 24, ()); // Close
            }
            FAILED.get()
        } else {
            code
        }
    };
    // its browser lets go of the profile a moment after the window
    for _ in 0..20 {
        if std::fs::remove_dir_all(&profile).is_ok() || !profile.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if code != 0 {
        eprintln!("The CAPTCHA page needs Microsoft Edge WebView2 (developer.microsoft.com/microsoft-edge/webview2): {code:#x}");
        return 2;
    }
    if let Some(token) = TOKEN.lock().unwrap().take() {
        println!("{token}");
    }
    0
}
