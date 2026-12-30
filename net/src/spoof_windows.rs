//! What the spoof asks of Windows. A packet of our own goes by WinDivert's driver, an administrator's: Windows' raw sockets send no TCP.
//! The ttl way needs neither: a file's pages that TransmitFile sent are read again when the segment goes again.

use super::{MS, SECOND, other};
use crate::fd::{AsRawFd, RawFd};
use crate::packet::{checksum, fold};
use crate::windows::{get, set};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Seek, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::windows::io::{AsRawHandle, FromRawHandle, FromRawSocket};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::CreateEventW;

/// The TTL a socket has while the system is asked for a packet of its connection: by it the driver knows ours, which never leave this
/// host, and takes nobody else's.
const OURS: i32 = 213;

pub(super) fn stream(fd: RawFd) -> TcpStream {
    // SAFETY: the caller's word that it is one, and that nothing closes it here
    unsafe { TcpStream::from_raw_socket(fd as _) }
}

/// What a socket sends from now on dies at the first router, until it is dropped.
#[derive(Debug)]
pub(crate) struct Low {
    fd: RawFd,
    option: (i32, i32),
    own: i32,
    sent: u64,
    since: Instant,
}

impl Low {
    /// None: no socket of the kernel's.
    pub(crate) fn new(fd: RawFd) -> Option<Low> {
        if fd < 0 {
            return None;
        }
        let option = match std::mem::ManuallyDrop::new(stream(fd)).local_addr().ok()? {
            SocketAddr::V4(_) => (IPPROTO_IP, IP_TTL),
            SocketAddr::V6(_) => (IPPROTO_IPV6, IPV6_UNICAST_HOPS),
        };
        let (own, sent) = (get(fd, option.0, option.1).ok()?, Info::by(fd).ok()?.0.BytesOut);
        set(fd, option.0, option.1, 1).ok()?;
        Some(Low { fd, option, own, sent, since: Instant::now() })
    }

    /// Whether what was written waits here still: its TTL is the socket's as it goes.
    pub(crate) fn waits(&self) -> bool {
        self.since.elapsed() < SECOND && Info::by(self.fd).is_ok_and(|i| i.established() && i.0.BytesOut == self.sent)
    }
}

impl Drop for Low {
    fn drop(&mut self) {
        let _ = set(self.fd, self.option.0, self.option.1, self.own);
    }
}

/// What the kernel says of a connection.
pub(super) struct Info(TCP_INFO_v0);

impl Info {
    pub(super) fn of(socket: &TcpStream) -> io::Result<Info> {
        Info::by(socket.as_raw_fd())
    }

    fn by(fd: RawFd) -> io::Result<Info> {
        let (version, mut info, mut size) = (0u32, TCP_INFO_v0::default(), 0);
        // SAFETY: the version it is asked in, and room for what that one has
        let r = unsafe { WSAIoctl(fd as SOCKET, SIO_TCP_INFO, (&raw const version).cast(), 4, (&raw mut info).cast(), size_of::<TCP_INFO_v0>() as u32, &mut size, std::ptr::null_mut(), None) };
        if r == 0 { Ok(Info(info)) } else { Err(io::Error::last_os_error()) }
    }

    pub(super) fn established(&self) -> bool {
        self.0.State == TCPSTATE_ESTABLISHED
    }

    /// Whether both sides put timestamps on their packets.
    pub(super) fn stamped(&self) -> bool {
        self.0.TimestampsEnabled
    }

    pub(super) fn mss(&self) -> usize {
        self.0.Mss.clamp(256, 1460) as usize
    }

    /// The round trip, and how much it may vary: Windows does not say.
    pub(super) fn rtt(&self) -> (Duration, Duration) {
        let rtt = Duration::from_micros(self.0.RttUs.into());
        (rtt, rtt / 4)
    }

    pub(super) fn retransmitted(&self) -> (u32, u64) {
        (self.0.TimeoutEpisodes, self.0.BytesRetrans.into())
    }

    pub(super) fn acknowledged(&self) -> u64 {
        self.0.BytesOut.saturating_sub(u64::from(self.0.BytesInFlight) + u64::from(self.0.BytesRetrans))
    }

    /// Not told; `dropped` does not wait for a server's answer here.
    pub(super) fn segments_in(&self) -> u32 {
        0
    }

    pub(super) fn takes(&self) -> u32 {
        self.0.RcvWnd
    }
}

/// The interface `from` leaves by, on `to` too.
pub(super) fn same_way(from: &TcpStream, to: RawFd) -> io::Result<()> {
    set(to, IPPROTO_IP, IP_UNICAST_IF, get(from.as_raw_fd(), IPPROTO_IP, IP_UNICAST_IF)?)
}

/// A socket's end is a reset: nothing of it stays at the server.
pub(super) fn ends_at_once(socket: &impl AsRawFd) {
    let linger = LINGER { l_onoff: 1, l_linger: 0 };
    // SAFETY: setsockopt with a linger
    unsafe { setsockopt(socket.as_raw_fd() as SOCKET, SOL_SOCKET, SO_LINGER, (&raw const linger).cast(), size_of::<LINGER>() as i32) };
}

// WINDIVERT_ADDRESS (windivert.h): its time, its bits, and 64 bytes of the layer's
#[repr(C)]
struct Address {
    time: i64,
    bits: u32,
    reserved: u32,
    layer: [u32; 16],
}
const OUTBOUND: u32 = 1 << 17;
/// The IP and TCP checksums are right
const SUMMED: u32 = 1 << 21 | 1 << 22;
const SEND_ONLY: u64 = 8;

type Open = unsafe extern "C" fn(*const u8, i32, i16, u64) -> HANDLE;
type Recv = unsafe extern "C" fn(HANDLE, *mut u8, u32, *mut u32, *mut Address) -> i32;
type Send = unsafe extern "C" fn(HANDLE, *const u8, u32, *mut u32, *const Address) -> i32;
type Close = unsafe extern "C" fn(HANDLE) -> i32;
type Shutdown = unsafe extern "C" fn(HANDLE, i32) -> i32;

type Ends = (SocketAddrV4, SocketAddrV4);

/// WinDivert, open: one way for packets out, and one in that has only those of `OURS`.
pub(super) struct Divert {
    out: isize,
    own: isize,
    send: Send,
    shutdown: Shutdown,
    close: Close,
    waiting: Mutex<HashMap<Ends, mpsc::UnboundedSender<Vec<u8>>>>,
}

static DIVERT: Mutex<Option<Arc<Divert>>> = Mutex::new(None);
/// Why there is none, for good: it is asked for once
static NONE: OnceLock<String> = OnceLock::new();

/// Whether packets of our own may go out.
pub(super) fn is_root() -> bool {
    divert().is_ok()
}

/// The driver is let go, till a connection wants it again: some games start beside none.
pub fn rest() {
    if let Some(divert) = DIVERT.lock().unwrap().take() {
        // SAFETY: a handle that is open till the last holder drops it; the thread that reads it ends
        unsafe { (divert.shutdown)(divert.own as HANDLE, 1) };
    }
}

fn divert() -> io::Result<Arc<Divert>> {
    let mut there = DIVERT.lock().unwrap();
    if let Some(divert) = &*there {
        return Ok(divert.clone());
    }
    if let Some(why) = NONE.get() {
        return Err(other(why));
    }
    match Divert::open() {
        Ok(divert) => Ok(there.insert(divert).clone()),
        Err(e) => {
            // only an administrator may, and what may not now may not later
            let _ = NONE.set(format!("this mode works only in the VPN service, by WinDivert: {e}"));
            Err(e)
        }
    }
}

impl Divert {
    fn open() -> io::Result<Arc<Divert>> {
        // beside this program and nowhere else: a library of that name in another folder were run as the system
        let path = std::env::current_exe()?.with_file_name("WinDivert.dll");
        if !path.exists() {
            return Err(other(format!("no {}", path.display())));
        }
        let wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str()).chain([0]).collect();
        // SAFETY: a path that ends in a zero; the library stays loaded
        let library = unsafe { LoadLibraryW(wide.as_ptr()) };
        if library.is_null() {
            return Err(io::Error::last_os_error());
        }
        macro_rules! call {
            ($name:literal, $kind:ty) => {
                // SAFETY: WinDivert 2.2's own declaration of it (windivert.h)
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(GetProcAddress(library, $name.as_ptr().cast()).ok_or_else(io::Error::last_os_error)?) }
            };
        }
        let (open, recv, send) = (call!(c"WinDivertOpen", Open), call!(c"WinDivertRecv", Recv), call!(c"WinDivertSend", Send));
        let (close, shutdown) = (call!(c"WinDivertClose", Close), call!(c"WinDivertShutdown", Shutdown));
        let made = |filter: &str, priority, flags| {
            // SAFETY: a filter that ends in a zero, at the network's layer (0)
            let handle = unsafe { open([filter, "\0"].concat().as_ptr(), 0, priority, flags) };
            if handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(handle as isize) }
        };
        let own = made(&format!("outbound and !loopback and !impostor and ip and tcp and ip.TTL == {OURS}"), 0, 0)?;
        // of its own priority, so that none of its packets comes to the other
        let out = made("false", -1, SEND_ONLY).inspect_err(|_| {
            // SAFETY: opened above, and nobody else's
            unsafe { close(own as HANDLE) };
        })?;
        let divert = Arc::new(Divert { out, own, send, shutdown, close, waiting: Mutex::default() });
        let taker = divert.clone();
        std::thread::Builder::new().name("jiyu-divert".into()).spawn(move || taker.take(recv))?;
        Ok(divert)
    }

    /// The connections' own packets, each to whoever waits for one of its connection; until `rest`.
    fn take(&self, recv: Recv) {
        let (mut packet, mut size, mut address) = (vec![0u8; 65_575], 0, Address { time: 0, bits: 0, reserved: 0, layer: [0; 16] });
        // SAFETY: room of the size told, and an address of its layout
        while unsafe { recv(self.own as HANDLE, packet.as_mut_ptr(), packet.len() as u32, &mut size, &mut address) } != 0 {
            let packet = &mut packet[..size as usize];
            let Some((ends, carries)) = read(packet) else { continue };
            // the probe of a connection that rests has a byte at most, of nothing
            if carries <= 1 && let Some(waiting) = self.waiting.lock().unwrap().get(&ends) {
                let _ = waiting.send(packet.to_vec());
            } else if carries > 1 {
                // an app's after all: on its way, as the system sends
                packet[8] = 128;
                let _ = self.out(packet);
            }
        }
    }

    /// Sends a whole IPv4 packet, its TCP checksum right already.
    fn out(&self, packet: &mut [u8]) -> io::Result<()> {
        let (length, head) = (packet.len() as u16, usize::from(packet[0] & 15) * 4);
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[10..12].fill(0);
        let sum = fold(checksum(0, &packet[..head]));
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        let address = Address { time: 0, bits: OUTBOUND | SUMMED, reserved: 0, layer: [0; 16] };
        // SAFETY: a packet and an address that live through it; the driver does not write how much went where that is null
        let sent = unsafe { (self.send)(self.out as HANDLE, packet.as_ptr(), packet.len() as u32, std::ptr::null_mut(), &address) };
        if sent == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        // SAFETY: the two handles, once
        unsafe {
            (self.close)(self.own as HANDLE);
            (self.close)(self.out as HANDLE);
        }
    }
}

/// The two ends of an IPv4 TCP packet, and how many bytes it carries.
fn read(packet: &[u8]) -> Option<(Ends, usize)> {
    let head = usize::from(packet.first()? & 15) * 4;
    let tcp = packet.get(head..).filter(|tcp| head >= 20 && tcp.len() >= 20)?;
    let ip = |at: usize| Ipv4Addr::from([packet[at], packet[at + 1], packet[at + 2], packet[at + 3]]);
    let port = |at: usize| u16::from_be_bytes([tcp[at], tcp[at + 1]]);
    let carries = tcp.len().saturating_sub(usize::from(tcp[12] >> 4) * 4);
    Some(((SocketAddrV4::new(ip(12), port(0)), SocketAddrV4::new(ip(16), port(2))), carries))
}

pub(super) fn raw(_: &TcpStream, _: SocketAddrV4, _: SocketAddrV4) -> io::Result<Arc<Divert>> {
    divert()
}

pub(super) fn out(raw: &Arc<Divert>, mut packet: Vec<u8>) -> io::Result<()> {
    raw.out(&mut packet)
}

/// `count` packets of the kernel's own on this connection, which ours are made from: the probes it sends of one that rests, taken before
/// they leave. Each leaves its place among the connection's packets (IP's ID) to one of ours.
pub(super) async fn samples(socket: &TcpStream, from: SocketAddrV4, to: SocketAddrV4, count: usize) -> io::Result<Vec<Vec<u8>>> {
    let (divert, own) = (divert()?, socket.ttl()?);
    let (waiting, mut taken) = mpsc::unbounded_channel();
    divert.waiting.lock().unwrap().insert((from, to), waiting);
    // on: after a ms; off again before the next, as ten that nobody answered end a connection
    let probe = |on: u32| {
        let (rests, mut size) = (tcp_keepalive { onoff: on, keepalivetime: 1, keepaliveinterval: 1000 }, 0);
        // SAFETY: an ioctl with a struct of its own
        let r = unsafe { WSAIoctl(socket.as_raw_fd() as SOCKET, SIO_KEEPALIVE_VALS, (&raw const rests).cast(), size_of::<tcp_keepalive>() as u32, std::ptr::null_mut(), 0, &mut size, std::ptr::null_mut(), None) };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    };
    let gather = async {
        let mut samples: Vec<Vec<u8>> = vec![];
        socket.set_ttl(OURS as u32)?;
        for _ in 0..count {
            probe(1)?;
            let sample = tokio::time::timeout(SECOND / 2, taken.recv()).await;
            probe(0)?;
            samples.push(sample.ok().flatten().ok_or_else(|| other("the system's own packets were not seen"))?);
        }
        Ok(samples)
    };
    let samples = gather.await;
    divert.waiting.lock().unwrap().remove(&(from, to));
    socket.set_ttl(own)?;
    samples
}

/// The pages of a file that a segment is sent from: what is in them when it goes again is what goes.
pub(super) struct Pages {
    file: File,
    size: usize,
}

static COUNT: LazyLock<std::sync::atomic::AtomicU32> = LazyLock::new(Default::default);

impl Pages {
    pub(super) fn of(data: &[u8]) -> io::Result<Pages> {
        use std::os::windows::fs::OpenOptionsExt;
        const TEMPORARY: u32 = 0x100;
        const DELETE_ON_CLOSE: u32 = 0x0400_0000;
        let name = format!("jiyu-{}-{}", std::process::id(), COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        // in memory alone, and gone with its handle
        let file = File::options().read(true).write(true).create_new(true).attributes(TEMPORARY).custom_flags(DELETE_ON_CLOSE).open(std::env::temp_dir().join(name))?;
        let mut pages = Pages { file, size: data.len() };
        pages.fill(data)?;
        Ok(pages)
    }

    pub(super) fn fill(&mut self, data: &[u8]) -> io::Result<()> {
        assert_eq!(data.len(), self.size);
        self.file.rewind()?;
        self.file.write_all(data)
    }

    /// Sends it, and waits until it has left this host. false: this system has no such way, and nothing went.
    pub(super) async fn send(&self, socket: &TcpStream, info: &Info) -> io::Result<bool> {
        const WRITE_BEHIND: u32 = 4;
        const KERNEL_APC: u32 = 32;
        let before = info.0.BytesOut;
        {
            // SAFETY: an event of this block's own, by which the end is waited for: with none that is refused at once
            let done = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null())) };
            let mut at = windows_sys::Win32::System::IO::OVERLAPPED { hEvent: done.as_raw_handle(), ..Default::default() };
            // SAFETY: an open file and a connected socket; it ends before the call does, or is waited for below, while `at` lives
            let sent = unsafe { TransmitFile(socket.as_raw_fd() as SOCKET, self.file.as_raw_handle() as HANDLE, self.size as u32, 0, &mut at, std::ptr::null(), WRITE_BEHIND | KERNEL_APC) };
            if sent == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(WSA_IO_PENDING) {
                    return if Info::of(socket)?.established() { Ok(false) } else { Err(other(format!("the fake packet: {e}"))) };
                }
                let (mut size, mut flags) = (0, 0);
                // SAFETY: the same socket and overlapped one, waited for to its end
                if unsafe { WSAGetOverlappedResult(socket.as_raw_fd() as SOCKET, &at, &mut size, 1, &mut flags) } == 0 {
                    return Err(other(format!("the fake packet: {}", io::Error::last_os_error())));
                }
            }
        }
        let until = Instant::now() + SECOND;
        while Info::of(socket)?.0.BytesOut < before + self.size as u64 {
            if Instant::now() > until {
                return Err(other("the fake packet did not go out"));
            }
            tokio::time::sleep(MS).await;
        }
        let (rtt, varies) = info.rtt();
        // Windows sends it again after 300 ms or more: the real one is there by then
        tokio::time::sleep((rtt + varies).clamp(5 * MS, 250 * MS)).await;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What this Windows and its network do with a connection's TTL, its timestamps and a file's pages, to be read.
    #[tokio::test]
    #[ignore = "the internet, an administrator"]
    async fn this_windows() {
        let to: SocketAddr = std::env::var("TO").unwrap_or("1.1.1.1:443".into()).parse().unwrap();
        for ttl in [3, 6, 9, 12, 20, 30, 64, 128] {
            let (socket, began) = (tokio::net::TcpSocket::new_v4().unwrap(), Instant::now());
            set(socket.as_raw_fd(), IPPROTO_IP, IP_TTL, ttl).unwrap();
            let opened = tokio::time::timeout(3 * SECOND, socket.connect(to)).await.map(|r| r.map(drop));
            println!("TTL {ttl}: {opened:?} in {:?}", began.elapsed());
        }
        let tcp = crate::congestion::connect(to).await.unwrap();
        let socket = std::mem::ManuallyDrop::new(stream(tcp.as_raw_fd()));
        let (SocketAddr::V4(from), SocketAddr::V4(to)) = (socket.local_addr().unwrap(), socket.peer_addr().unwrap()) else { panic!("IPv4 only") };
        println!("stamped {}, RTT {:?}", Info::of(&socket).unwrap().stamped(), Info::of(&socket).unwrap().rtt().0);
        let began = Instant::now();
        for _ in 0..4 {
            let sample = samples(&socket, from, to, 1).await.unwrap().remove(0);
            println!("after {:?} the packet {:02x?}", began.elapsed(), sample);
            tokio::time::sleep(100 * MS).await;
        }
        let pages = Pages::of(&[7; 600]).unwrap();
        println!("pages sent: {:?}", pages.send(&socket, &Info::of(&socket).unwrap()).await);
    }
}
