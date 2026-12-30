//! Windows' side of what the shared code asks of the system: a socket's own options, the way past the tunnel, the clock that counts a
//! sleep, pings. It stands in for `std::os::fd` too, so that what takes a socket is written once.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Media::{timeBeginPeriod, timeEndPeriod};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::Security::Cryptography::{CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW};
use windows_sys::core::GUID;

/// A socket, as a file descriptor is elsewhere; below 0: none.
pub type RawFd = i64;

pub trait AsRawFd {
    fn as_raw_fd(&self) -> RawFd;
}

impl<T: AsRawSocket> AsRawFd for T {
    fn as_raw_fd(&self) -> RawFd {
        self.as_raw_socket() as RawFd
    }
}

/// The TUN's, whichever process asks: the service makes it by this name.
pub const TUN: GUID = GUID::from_u128(0x4a697975_7475_6e00_8000_6a697975766e);

pub fn set(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: setsockopt with an int that lives through it
    let r = unsafe { setsockopt(fd as SOCKET, level, name, (&raw const value).cast(), 4) };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub fn get(fd: RawFd, level: i32, name: i32) -> io::Result<i32> {
    let (mut value, mut size) = (0i32, 4);
    // SAFETY: getsockopt into an int of its size
    let r = unsafe { getsockopt(fd as SOCKET, level, name, (&raw mut value).cast(), &mut size) };
    if r == 0 { Ok(value) } else { Err(io::Error::last_os_error()) }
}

/// Has the system send on `tcp` by BBR (its second version), one that is not connected yet: later it is refused. So is it before Windows 11
/// 22H2. The number is in no document; asked of a Windows whose templates were set to each by name (2026-12-30).
pub fn by_bbr(tcp: &impl AsRawFd) -> bool {
    set(tcp.as_raw_fd(), IPPROTO_TCP, TCP_CONGESTION_ALGORITHM, 6).is_ok()
}

/// Timestamps on the packets of `tcp`, not connected yet, where the server has them too.
pub fn stamped(tcp: &impl AsRawFd) -> io::Result<()> {
    set(tcp.as_raw_fd(), IPPROTO_TCP, TCP_TIMESTAMPS, 1)
}

/// Whether this Windows has BBR.
pub fn has_bbr() -> bool {
    tokio::net::TcpSocket::new_v4().is_ok_and(|any| by_bbr(&any))
}

/// While it lives the clock that wakes this process ticks each millisecond, as Linux's: with Windows' own 16 a paced sender stands still
/// between its bursts.
pub struct Ticks(());

impl Ticks {
    pub fn fine() -> Ticks {
        // SAFETY: a number; undone once, by drop
        unsafe { timeBeginPeriod(1) };
        Ticks(())
    }
}

impl Drop for Ticks {
    fn drop(&mut self) {
        // SAFETY: what `fine` asked for
        unsafe { timeEndPeriod(1) };
    }
}

/// The certificates of Windows' store of roots.
pub fn roots() -> Vec<Vec<u8>> {
    let mut found = vec![];
    // SAFETY: a store opened and closed here; each certificate is there until the call for the next, which frees it
    unsafe {
        let store = CertOpenSystemStoreW(0, windows_sys::w!("ROOT"));
        let mut at = std::ptr::null_mut();
        while !store.is_null() {
            at = CertEnumCertificatesInStore(store, at);
            let Some(one) = at.as_ref() else { break };
            found.push(std::slice::from_raw_parts(one.pbCertEncoded, one.cbCertEncoded as usize).to_vec());
        }
        CertCloseStore(store, 0);
    }
    found
}

/// Of the system's address, whichever family.
pub fn address(of: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which of the two is there, and both have it first
    unsafe {
        match of.si_family {
            AF_INET => Some(Ipv4Addr::from(of.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(of.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub fn sockaddr(of: IpAddr) -> SOCKADDR_INET {
    let mut to = SOCKADDR_INET::default();
    match of {
        IpAddr::V4(ip) => to.Ipv4 = SOCKADDR_IN { sin_family: AF_INET, sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } }, ..Default::default() },
        IpAddr::V6(ip) => to.Ipv6 = SOCKADDR_IN6 { sin6_family: AF_INET6, sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: ip.octets() } }, ..Default::default() },
    }
    to
}

/// Whether `net`/`prefix` has `ip`.
fn has(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    let same = |a: u128, b: u128, bits: u32| prefix == 0 || (a ^ b) >> (bits - u32::from(prefix).min(bits)) == 0;
    match (net, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => same(u32::from(a).into(), u32::from(b).into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => same(a.into(), b.into(), 128),
        _ => false,
    }
}

/// The interface the system would send to `to` by, were there no tunnel of ours: as the main routing table's is on Linux.
pub fn interface(to: IpAddr) -> Option<u32> {
    let mut tun = NET_LUID_LH::default();
    // SAFETY: a GUID and a LUID of ours; it stays 0, which is no interface's, while there is no TUN
    unsafe { ConvertInterfaceGuidToLuid(&TUN, &mut tun) };
    let mut table = std::ptr::null_mut();
    // SAFETY: the system makes the table, which is freed below
    if unsafe { GetIpForwardTable2(if to.is_ipv4() { AF_INET } else { AF_INET6 }, &mut table) } != 0 {
        return None;
    }
    // SAFETY: as many rows as it says, until it is freed
    let rows = unsafe { std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(), (*table).NumEntries as usize) };
    // SAFETY: a LUID is a number, whole
    let ours = |row: &&MIB_IPFORWARD_ROW2| unsafe { row.InterfaceLuid.Value != tun.Value };
    let wanted = |row: &&MIB_IPFORWARD_ROW2| address(&row.DestinationPrefix.Prefix).is_some_and(|net| has(net, row.DestinationPrefix.PrefixLength, to));
    let best = rows.iter().filter(ours).filter(wanted).filter_map(|row| {
        let mut on = MIB_IPINTERFACE_ROW { Family: if to.is_ipv4() { AF_INET } else { AF_INET6 }, InterfaceLuid: row.InterfaceLuid, ..Default::default() };
        // SAFETY: a row with its two keys set
        let there = unsafe { GetIpInterfaceEntry(&mut on) } == 0 && on.Connected;
        there.then_some((std::cmp::Reverse(row.DestinationPrefix.PrefixLength), row.Metric.saturating_add(on.Metric), row.InterfaceIndex))
    }).min();
    // SAFETY: what GetIpForwardTable2 made, once
    unsafe { FreeMibTable(table.cast()) };
    best.map(|b| b.2)
}

/// Has a socket go to `to` past the tunnel. Nothing is done for this host itself, nor where there is no other way.
pub fn past(socket: &impl AsRawFd, to: IpAddr) -> io::Result<()> {
    if to.is_loopback() {
        return Ok(());
    }
    let Some(index) = interface(to) else { return Ok(()) };
    match to {
        // the one in the network's order, the other in this host's
        IpAddr::V4(_) => set(socket.as_raw_fd(), IPPROTO_IP, IP_UNICAST_IF, index.to_be() as i32),
        IpAddr::V6(_) => set(socket.as_raw_fd(), IPPROTO_IPV6, IPV6_UNICAST_IF, index as i32),
    }
}

/// An address of the interface that `past` takes, for what goes by its source.
fn source(to: IpAddr) -> Option<IpAddr> {
    let index = interface(to)?;
    let mut table = std::ptr::null_mut();
    // SAFETY: the system makes the table, which is freed below
    if unsafe { GetUnicastIpAddressTable(if to.is_ipv4() { AF_INET } else { AF_INET6 }, &mut table) } != 0 {
        return None;
    }
    // SAFETY: as many rows as it says, until it is freed
    let rows = unsafe { std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(), (*table).NumEntries as usize) };
    let found = rows.iter().filter(|row| row.InterfaceIndex == index).filter_map(|row| address(&row.Address)).find(|ip| !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()));
    // SAFETY: what GetUnicastIpAddressTable made, once
    unsafe { FreeMibTable(table.cast()) };
    found
}

/// The time since boot, a sleep's too.
pub fn boottime() -> Duration {
    // SAFETY: it only reads a clock
    Duration::from_millis(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() })
}

/// The first DNS server a network of this host's gave, not the tunnel's.
pub fn name_server(not: &[IpAddr]) -> Option<IpAddr> {
    let mut size = 32 << 10;
    let mut room: Vec<u64> = vec![];
    for _ in 0..3 {
        room.resize((size as usize).div_ceil(8), 0);
        // SAFETY: room of that many bytes, aligned for what goes there
        match unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS, std::ptr::null(), room.as_mut_ptr().cast(), &mut size) } {
            0 => break,
            windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW => continue,
            _ => return None,
        }
    }
    let (mut found, mut at) = (vec![], room.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>());
    // SAFETY: the lists the call made in `room`, each ended by a null
    unsafe {
        while let Some(adapter) = at.as_ref() {
            // one that is up (IfOperStatusUp) and leads out
            if adapter.OperStatus == 1 && !adapter.FirstGatewayAddress.is_null() {
                let mut server = adapter.FirstDnsServerAddress;
                while let Some(one) = server.as_ref() {
                    if let Some(ip) = one.Address.lpSockaddr.cast::<SOCKADDR_INET>().as_ref().and_then(address) {
                        found.push((adapter.Ipv4Metric, ip));
                    }
                    server = one.Next;
                }
            }
            at = adapter.Next;
        }
    }
    found.retain(|(_, ip)| !not.contains(ip));
    found.into_iter().min_by_key(|f| (f.1.is_ipv6(), f.0)).map(|f| f.1)
}

/// What `ping` has for a socket: Windows has none for pings that needs no administrator, but calls that send one and wait.
pub struct Pinger {
    past: bool,
    to: OnceLock<IpAddr>,
    answers: (tokio::sync::mpsc::UnboundedSender<Vec<u8>>, tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>),
}

impl Default for Pinger {
    fn default() -> Pinger {
        let (send, receive) = tokio::sync::mpsc::unbounded_channel();
        Pinger { past: false, to: OnceLock::new(), answers: (send, tokio::sync::Mutex::new(receive)) }
    }
}

impl Pinger {
    /// The same past the tunnel.
    pub fn past(self) -> Pinger {
        Pinger { past: true, ..self }
    }

    pub async fn connect(&self, to: impl Into<SocketAddr>) -> io::Result<()> {
        let _ = self.to.set(to.into().ip());
        Ok(())
    }

    /// Sends an echo, ICMP's header and what it carries; its answer has the same number.
    pub async fn send(&self, echo: &[u8]) -> io::Result<usize> {
        let (to, past, echo, answers) = (*self.to.get().ok_or(io::ErrorKind::NotConnected)?, self.past, echo.to_vec(), Arc::new(self.answers.0.clone()));
        let size = echo.len();
        tokio::task::spawn_blocking(move || {
            if let Some(data) = echoed(to, past, echo.get(8..).unwrap_or_default()) {
                let kind = if to.is_ipv4() { 0 } else { 129 };
                let _ = answers.send([&[kind, 0, 0, 0], &echo[4..8], &data[..]].concat());
            }
        });
        Ok(size)
    }

    pub async fn recv(&self, into: &mut [u8]) -> io::Result<usize> {
        let answer = self.answers.1.lock().await.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
        let size = answer.len().min(into.len());
        into[..size].copy_from_slice(&answer[..size]);
        Ok(size)
    }
}

/// What came back of an echo of `data`, waited for here.
// shortcut: IPv4 only, as the engine's pings; Net tools' to an IPv6 address wants Icmp6SendEcho2
fn echoed(to: IpAddr, past: bool, data: &[u8]) -> Option<Vec<u8>> {
    let number = |ip: Ipv4Addr| u32::from_ne_bytes(ip.octets());
    let IpAddr::V4(v4) = to else { return None };
    let from = match past.then(|| source(to)).flatten() {
        Some(IpAddr::V4(from)) => number(from),
        _ => 0,
    };
    // SAFETY: a handle of its own, closed below; the reply is in a buffer of the size told, aligned for it, which lives till it is read
    unsafe {
        let icmp = IcmpCreateFile();
        if icmp == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut reply = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 16).div_ceil(8)];
        let count = IcmpSendEcho2Ex(icmp, std::ptr::null_mut(), None, std::ptr::null(), from, number(v4), data.as_ptr().cast(), data.len() as u16, std::ptr::null(), reply.as_mut_ptr().cast(), (reply.len() * 8) as u32, 10_000);
        IcmpCloseHandle(icmp);
        let first = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
        // 0: IP_SUCCESS
        (count > 0 && first.Status == 0 && usize::from(first.DataSize) <= data.len()).then(|| std::slice::from_raw_parts(first.Data.cast::<u8>(), first.DataSize.into()).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nets_and_what_is_in_them() {
        let ip = |t: &str| t.parse::<IpAddr>().unwrap();
        assert!(has(ip("0.0.0.0"), 0, ip("8.8.8.8")));
        assert!(has(ip("10.1.0.0"), 16, ip("10.1.200.3")) && !has(ip("10.1.0.0"), 16, ip("10.2.0.1")));
        assert!(has(ip("10.1.0.7"), 32, ip("10.1.0.7")) && !has(ip("10.1.0.7"), 32, ip("10.1.0.6")));
        assert!(has(ip("fe80::"), 10, ip("fe80::1")) && !has(ip("::"), 0, ip("1.2.3.4")));
        for one in ["1.2.3.4", "2001:db8::7"] {
            assert_eq!(address(&sockaddr(ip(one))), Some(ip(one)));
        }
    }

    /// A download of 22 Mbit/s from this host itself, a packet at a time: how many ACKs it costs, read at once and by `roam::Pace`.
    #[test]
    #[ignore = "a quiet computer"]
    fn acks_of_a_slow_line() {
        use std::io::Write;
        use tokio::io::AsyncReadExt;
        const PORT: u16 = 4177;
        let segments = || {
            let mut all = MIB_TCPSTATS_LH::default();
            // SAFETY: a table of its size to be filled
            unsafe { GetTcpStatisticsEx(&mut all, AF_INET.into()) };
            all.dwOutSegs
        };
        let _ticks = Ticks::fine();
        let listener = std::net::TcpListener::bind(("127.0.0.1", PORT)).unwrap();
        let sender = std::thread::spawn(move || {
            for _ in 0..2 {
                let mut to = listener.accept().unwrap().0;
                to.set_nodelay(true).unwrap();
                let began = std::time::Instant::now();
                for i in 0..8000u32 {
                    while began.elapsed() < Duration::from_micros(500) * i {
                        std::thread::yield_now();
                    }
                    to.write_all(&[7; 1400]).unwrap();
                }
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for paced in [false, true] {
            let before = segments();
            runtime.block_on(async {
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", PORT)).await.unwrap();
                let (mut from, mut room) = (if paced { crate::roam::Roaming::out(tcp) } else { crate::roam::Roaming::still(tcp) }, vec![0; 1 << 16]);
                while from.read(&mut room).await.unwrap() > 0 {}
            });
            println!("paced {paced}: {} ACKs for 8000 packets", (segments() - before).saturating_sub(8000));
        }
        sender.join().unwrap();
    }

    /// This host's own network: it has a way out, a DNS server, and answers its own ping.
    #[tokio::test]
    #[ignore = "a network"]
    async fn this_host() {
        let out = "1.1.1.1".parse().unwrap();
        println!("out by interface {:?} from {:?}, DNS {:?}", interface(out), source(out), name_server(&[]));
        assert!(interface(out).is_some() && name_server(&[]).is_some());
        let ping = Pinger::default();
        ping.connect(([127, 0, 0, 1], 0)).await.unwrap();
        ping.send(&[8, 0, 0, 0, 1, 2, 3, 4, 9, 9, 9]).await.unwrap();
        let mut answer = [0; 64];
        let size = ping.recv(&mut answer).await.unwrap();
        assert_eq!(answer[..size], [0, 0, 0, 0, 1, 2, 3, 4, 9, 9, 9]);
    }
}
