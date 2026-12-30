//! The TUN on Windows: Wintun's driver, one packet at a time in a ring that both sides see. Each comes to the engine with an empty virtio
//! header before it, as Linux gives them (`jiyu_net::offload`): whole, its checksum in it.

use jiyu_net::offload::VIRTIO;
use jiyu_net::windows::TUN as ADAPTER;
use std::ffi::c_void;
use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows_sys::core::GUID;

/// The ring's size, a power of two: what waits in it while the engine is busy
const RING: u32 = 8 << 20;

type P = *mut c_void;

/// wintun.h, 0.14
struct Api {
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> P,
    close: unsafe extern "system" fn(P),
    start: unsafe extern "system" fn(P, u32) -> P,
    end: unsafe extern "system" fn(P),
    event: unsafe extern "system" fn(P) -> HANDLE,
    receive: unsafe extern "system" fn(P, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(P, *const u8),
    allocate: unsafe extern "system" fn(P, u32) -> *mut u8,
    send: unsafe extern "system" fn(P, *const u8),
}

pub(crate) fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

impl Api {
    fn load() -> io::Result<Api> {
        // beside this program and nowhere else: a library of that name in another folder were run as the system
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        // SAFETY: a whole path that ends in a zero; the library stays loaded
        let library = unsafe { LoadLibraryW(wide(&path).as_ptr()) };
        if library.is_null() {
            return Err(io::Error::other(format!("{}: {}", path.display(), io::Error::last_os_error())));
        }
        macro_rules! call {
            ($name:literal) => {
                // SAFETY: Wintun 0.14's own declaration of it, as the field has it
                unsafe { std::mem::transmute(GetProcAddress(library, $name.as_ptr().cast()).ok_or_else(io::Error::last_os_error)?) }
            };
        }
        Ok(Api {
            create: call!(c"WintunCreateAdapter"),
            close: call!(c"WintunCloseAdapter"),
            start: call!(c"WintunStartSession"),
            end: call!(c"WintunEndSession"),
            event: call!(c"WintunGetReadWaitEvent"),
            receive: call!(c"WintunReceivePacket"),
            release: call!(c"WintunReleaseReceivePacket"),
            allocate: call!(c"WintunAllocateSendPacket"),
            send: call!(c"WintunSendPacket"),
        })
    }
}

/// The adapter, with its addresses and routes: all the host's traffic goes there while it is.
pub struct Tun {
    api: Api,
    /// None: closed. A call on the session holds it meanwhile
    open: RwLock<Option<Opened>>,
    /// packets wait, or none ever will
    more: Arc<Notify>,
}

struct Opened {
    adapter: P,
    session: P,
    quit: HANDLE,
    waiter: Option<std::thread::JoinHandle<()>>,
}

// SAFETY: Wintun's session may be used by any thread, each call its own (wintun.h)
unsafe impl Send for Opened {}
// SAFETY: as above
unsafe impl Sync for Opened {}

/// The one there is: `close` does not wait for whoever has it still
static THERE: Mutex<Weak<Tun>> = Mutex::new(Weak::new());

/// Takes the TUN away, and with it what `net::up` made: the host is on its own network again, whatever work of the engine's ends late.
pub fn close() {
    if let Some(tun) = THERE.lock().unwrap().upgrade() {
        tun.end();
    }
}

/// Wintun's packets have their checksums.
pub fn partial_checksum(_: &[u8]) -> bool {
    false
}

/// The kernel's TCP for the apps' connections wants a network apart from the host's, which Windows has none of: the engine's own stack.
pub fn apart(_: Ipv4Addr, _: u16, _: usize) -> Result<(Vec<Arc<Tun>>, TcpListener), String> {
    Err("Windows has no network namespaces".into())
}

impl Tun {
    /// The adapter named name, made anew. Wintun has one queue, whatever `many`.
    pub fn open(name: &str, _many: usize) -> io::Result<Vec<Arc<Tun>>> {
        let api = Api::load()?;
        // SAFETY: names that end in a zero, and a GUID that lives through it
        let adapter = unsafe { (api.create)(wide(name).as_ptr(), wide(name).as_ptr(), &ADAPTER) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the adapter just made
        let session = unsafe { (api.start)(adapter, RING) };
        if session.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: as above, once
            unsafe { (api.close)(adapter) };
            return Err(e);
        }
        // SAFETY: an event that stays set once it is
        let quit = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        // SAFETY: the session's own event, there as long as it
        let events = unsafe { [(api.event)(session) as usize, quit as usize] };
        // from here on dropping it undoes it all
        let tun = Arc::new(Tun { api, open: RwLock::new(Some(Opened { adapter, session, quit, waiter: None })), more: Arc::default() });
        let more = tun.more.clone();
        let waiter = std::thread::Builder::new().name("jiyu-tun".into()).spawn(move || {
            let events = events.map(|e| e as HANDLE);
            // SAFETY: both are open until this thread has ended (`end`)
            while unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) } == WAIT_OBJECT_0 {
                more.notify_one();
            }
        })?;
        if let Some(open) = &mut *tun.open.write().unwrap() {
            open.waiter = Some(waiter);
        }
        *THERE.lock().unwrap() = Arc::downgrade(&tun);
        Ok(vec![tun])
    }

    fn end(&self) {
        let Some(open) = self.open.write().unwrap().take() else { return };
        // SAFETY: each once, in the order wintun.h wants, and nobody is in a call on them: this had the lock
        unsafe {
            SetEvent(open.quit);
            if let Some(waiter) = open.waiter {
                let _ = waiter.join();
            }
            CloseHandle(open.quit);
            (self.api.end)(open.session);
            (self.api.close)(open.adapter);
        }
        self.more.notify_one();
    }

    pub fn in_use(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn reader(self: &Arc<Self>, _spare: bool) -> io::Result<Reader> {
        Ok(Reader { tun: self.clone() })
    }

    /// A packet of the engine's own, whole and with its checksums.
    pub fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.put(&[IoSlice::new(packet)])
    }

    /// A packet in parts, its virtio header the first. One that finds the ring full is lost, as on any network.
    pub fn write_parts(&self, parts: &[IoSlice]) -> io::Result<()> {
        match parts {
            // all in one part
            [one] => self.put(&[IoSlice::new(one.get(VIRTIO..).unwrap_or_default())]),
            [_, packet @ ..] => self.put(packet),
            [] => Ok(()),
        }
    }

    fn put(&self, parts: &[IoSlice]) -> io::Result<()> {
        let size: usize = parts.iter().map(|p| p.len()).sum();
        if size == 0 || size > 0xffff {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let open = self.open.read().unwrap();
        let session = open.as_ref().ok_or(io::ErrorKind::NotConnected)?.session;
        // SAFETY: room of that size in the ring, or null; sent once it is filled
        unsafe {
            let mut at = (self.api.allocate)(session, size as u32);
            if at.is_null() {
                return Err(io::Error::last_os_error());
            }
            let whole = at;
            for part in parts {
                std::ptr::copy_nonoverlapping(part.as_ptr(), at, part.len());
                at = at.add(part.len());
            }
            (self.api.send)(session, whole);
        }
        Ok(())
    }

    /// The next packet, if there is one.
    fn take(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let open = self.open.read().unwrap();
        let session = open.as_ref().ok_or(io::ErrorKind::NotConnected)?.session;
        let mut size = 0;
        // SAFETY: a packet of the size told, ours until it is released
        unsafe {
            let packet = (self.api.receive)(session, &mut size);
            if packet.is_null() {
                let e = io::Error::last_os_error();
                return if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) { Ok(None) } else { Err(e) };
            }
            let size = (size as usize).min(buf.len() - VIRTIO);
            buf[..VIRTIO].fill(0);
            std::ptr::copy_nonoverlapping(packet, buf[VIRTIO..].as_mut_ptr(), size);
            (self.api.release)(session, packet);
            Ok(Some(VIRTIO + size))
        }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        self.end();
    }
}

pub struct Reader {
    tun: Arc<Tun>,
}

impl Reader {
    /// A packet, its virtio header before it.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(size) = self.tun.take(buf)? {
                return Ok(size);
            }
            self.tun.more.notified().await;
        }
    }

    /// The next packet, when there is one already.
    pub fn read_now(&self, buf: &mut [u8]) -> Option<usize> {
        self.tun.take(buf).ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    /// The TUN from end to end: a download of 22 Mbit/s as over a slow line, whole, and what the system acknowledges of it, read at once and
    /// as the switch Fewer ACKs has it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    #[ignore = "an administrator, on a computer to throw away"]
    async fn acks_of_a_slow_line() {
        const PACKETS: u32 = 8000;
        const DATA: usize = 1348;
        let _ticks = jiyu_net::windows::Ticks::fine();
        jiyu_net::congestion::set(&serde_json::json!({ "bbr": false, "fewer-acks": false }));
        let tun = Tun::open("Jiyu", 1).unwrap().remove(0);
        crate::wg::net::up(&[(Ipv4Addr::new(172, 19, 0, 1).into(), 30)], 1400, &[], &mut crate::wg::net::Netlink::open().unwrap(), false).unwrap();
        let (to_stack, from_tun) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (to_tun, mut from_stack) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (_stack, mut accepted) = jiyu_net::stack::Stack::inbound(1400, to_tun, from_tun);
        let (acks, sent) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let (reader, seen) = (tun.reader(false).unwrap(), acks.clone());
        tokio::spawn(async move {
            let mut buf = vec![0; 1 << 16];
            while let Ok(size) = reader.read(&mut buf).await {
                let packet = &buf[VIRTIO..size];
                // TCP to the port of the test
                if packet[0] == 0x45 && packet[9] == 6 && packet[22..24] == 4177u16.to_be_bytes() {
                    seen.fetch_add(1, Relaxed);
                }
                let _ = to_stack.try_send(packet.to_vec());
            }
        });
        let (out, went) = (tun.clone(), sent.clone());
        tokio::spawn(async move {
            while let Some(packet) = from_stack.recv().await {
                went.fetch_add(u32::from(packet.len() > 1000), Relaxed);
                let _ = out.write(&packet);
            }
        });
        tokio::spawn(async move {
            while let Some((mut to, _, _)) = accepted.recv().await {
                tokio::spawn(async move {
                    let mut each = tokio::time::interval(Duration::from_millis(1));
                    for _ in 0..PACKETS / 2 {
                        each.tick().await;
                        if to.write_all(&[7; 2 * DATA]).await.is_err() { return }
                    }
                    let _ = to.shutdown().await;
                });
            }
        });
        for fewer in [false, true] {
            jiyu_net::congestion::set(&serde_json::json!({ "bbr": false, "fewer-acks": fewer }));
            let _there = crate::wg::net::sends();
            (acks.store(0, Relaxed), sent.store(0, Relaxed));
            let mut from = jiyu_net::roam::Roaming::out(jiyu_net::congestion::connect("203.0.113.9:4177".parse().unwrap()).await.unwrap());
            let (mut room, mut came) = (vec![0; 1 << 16], 0);
            while let n @ 1.. = tokio::time::timeout(Duration::from_secs(5), from.read(&mut room)).await.unwrap().unwrap() {
                came += n;
            }
            println!("fewer {fewer}: {} ACKs for {} packets", acks.load(Relaxed), sent.load(Relaxed));
            assert_eq!(came, PACKETS as usize * DATA, "whole");
            assert!(!fewer || acks.load(Relaxed) < PACKETS / 6, "the switch does nothing");
        }
        crate::wg::net::down();
    }
}
