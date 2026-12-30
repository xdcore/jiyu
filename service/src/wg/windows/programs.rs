//! The program behind each connection of this host, and this process's memory, as Windows tells them.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

pub fn rss() -> i64 {
    let mut of = PROCESS_MEMORY_COUNTERS { cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
    // SAFETY: this process, and a struct of the size told
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut of, of.cb) } == 0 { 0 } else { of.WorkingSetSize as i64 }
}

/// The rows of a table that `get` writes: how many there are, then each.
pub fn table<T: Copy>(get: impl Fn(*mut c_void, *mut u32) -> u32) -> io::Result<Vec<T>> {
    const { assert!(align_of::<T>() == 4) };
    let mut size = 32u32 << 10;
    loop {
        let mut room = vec![0u32; (size as usize).div_ceil(4)];
        match get(room.as_mut_ptr().cast(), &mut size) {
            // SAFETY: as many rows as it says, right after their number, in room that holds them
            0 => return Ok(unsafe { std::slice::from_raw_parts(room.as_ptr().add(1).cast::<T>(), room[0] as usize) }.to_vec()),
            // more came since it was asked
            ERROR_INSUFFICIENT_BUFFER => size += 4096,
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

/// The path of a process' program.
pub fn path(pid: u32) -> Option<PathBuf> {
    // SAFETY: a handle of its own, closed below; the name is written into room of the size told
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let (mut name, mut size) = ([0u16; 1024], 1024);
        let got = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut size);
        CloseHandle(process);
        (got != 0).then(|| <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&name[..size as usize]).into())
    }
}

/// The sockets of this host: TCP or UDP, this end, the other, and whose.
fn sockets() -> Vec<(u8, SocketAddr, Option<SocketAddr>, u32)> {
    let port = |number: u32| u16::from_be(number as u16);
    let v4 = |ip: u32| IpAddr::from(Ipv4Addr::from(ip.to_ne_bytes()));
    let v6 = |ip: [u8; 16]| Ipv6Addr::from(ip).to_canonical();
    let mut all = vec![];
    // SAFETY, of the four: room of the size told, for rows of the kind asked for
    let tcp = |family: u16| move |at: *mut c_void, size: *mut u32| unsafe { GetExtendedTcpTable(at, size, 0, family.into(), TCP_TABLE_OWNER_PID_ALL, 0) };
    let udp = |family: u16| move |at: *mut c_void, size: *mut u32| unsafe { GetExtendedUdpTable(at, size, 0, family.into(), UDP_TABLE_OWNER_PID, 0) };
    all.extend(table::<MIB_TCPROW_OWNER_PID>(tcp(AF_INET)).unwrap_or_default().iter().map(|r| (6, (v4(r.dwLocalAddr), port(r.dwLocalPort)).into(), Some((v4(r.dwRemoteAddr), port(r.dwRemotePort)).into()), r.dwOwningPid)));
    all.extend(table::<MIB_TCP6ROW_OWNER_PID>(tcp(AF_INET6)).unwrap_or_default().iter().map(|r| (6, (v6(r.ucLocalAddr), port(r.dwLocalPort)).into(), Some((v6(r.ucRemoteAddr), port(r.dwRemotePort)).into()), r.dwOwningPid)));
    all.extend(table::<MIB_UDPROW_OWNER_PID>(udp(AF_INET)).unwrap_or_default().iter().map(|r| (17, (v4(r.dwLocalAddr), port(r.dwLocalPort)).into(), None, r.dwOwningPid)));
    all.extend(table::<MIB_UDP6ROW_OWNER_PID>(udp(AF_INET6)).unwrap_or_default().iter().map(|r| (17, (v6(r.ucLocalAddr), port(r.dwLocalPort)).into(), None, r.dwOwningPid)));
    all
}

/// The program behind each local port, or of the one connection `exact` (its app, the other end).
pub fn programs(wanted: &[(u8, u16)], exact: Option<(SocketAddr, SocketAddr)>) -> HashMap<(u8, u16), (u32, PathBuf)> {
    let mut found = HashMap::new();
    for (protocol, local, remote, pid) in sockets() {
        let key = (protocol, local.port());
        let right = exact.is_none_or(|(src, dst)| match remote {
            Some(remote) => local.ip() == src.ip() && remote == dst,
            // a UDP socket's peer is not told
            None => local.ip() == src.ip() || local.ip().is_unspecified(),
        });
        // 0: one that is over, nobody's
        if pid != 0 && right && wanted.contains(&key) && !found.contains_key(&key) {
            found.insert(key, (pid, path(pid).unwrap_or_default()));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_its_own_connections() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (to, udp) = (listener.local_addr().unwrap(), std::net::UdpSocket::bind("0.0.0.0:0").unwrap());
        let app = std::net::TcpStream::connect(to).unwrap();
        let (from, port) = (app.local_addr().unwrap(), udp.local_addr().unwrap().port());
        let found = programs(&[(6, from.port()), (17, port)], None);
        let own = std::env::current_exe().unwrap();
        for key in [(6, from.port()), (17, port)] {
            let (pid, path) = &found[&key];
            assert_eq!((*pid, path.file_name()), (std::process::id(), own.file_name()), "{key:?}");
        }
        assert_eq!(programs(&[(6, from.port())], Some((from, to))).len(), 1);
        assert_eq!(programs(&[(6, from.port())], Some((from, "127.0.0.1:1".parse().unwrap()))).len(), 0);
        assert!(rss() > 1 << 20);
    }
}
