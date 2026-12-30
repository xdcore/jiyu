//! TCP terminate on Windows: the TCP connections to the internet that were open before the VPN, listed and closed by the IP helper.
// shortcut: IPv4 only, as Windows closes no IPv6 connection of another program's; those end by themselves once their way changes

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::AF_INET;

pub struct Open(MIB_TCPROW_LH);

/// To the internet: not this host, the local network, link-local or multicast.
pub fn to_internet(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(a) if !(a.is_unspecified() || a.is_loopback() || a.is_private() || a.is_link_local() || a.is_multicast() || a.is_broadcast()))
}

/// The TCP connections, established or connecting, whose far end `wanted` takes.
pub fn list(wanted: impl Fn(IpAddr) -> bool) -> io::Result<Vec<Open>> {
    let own = std::process::id();
    let rows = super::programs::table::<MIB_TCPROW_OWNER_PID>(|at, size| {
        // SAFETY: room of the size told
        unsafe { GetExtendedTcpTable(at, size, 0, AF_INET.into(), TCP_TABLE_OWNER_PID_ALL, 0) }
    })?;
    let open = [MIB_TCP_STATE_ESTAB as u32, MIB_TCP_STATE_SYN_SENT as u32];
    Ok(rows.into_iter().filter(|r| r.dwOwningPid != own && open.contains(&r.dwState) && wanted(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into())).map(|r| {
        // the state that closes it
        let state = MIB_TCPROW_LH_0 { dwState: MIB_TCP_STATE_DELETE_TCB as u32 };
        Open(MIB_TCPROW_LH { Anonymous: state, dwLocalAddr: r.dwLocalAddr, dwLocalPort: r.dwLocalPort, dwRemoteAddr: r.dwRemoteAddr, dwRemotePort: r.dwRemotePort })
    }).collect())
}

/// Closes the connections: how many it closed, and the last failure.
pub fn destroy(open: &[Open]) -> (usize, Option<io::Error>) {
    let (mut closed, mut last) = (0, None);
    for one in open {
        // SAFETY: a row of the table's own numbers
        match unsafe { SetTcpEntry(&one.0) } {
            0 => closed += 1,
            code => last = Some(io::Error::from_raw_os_error(code as i32)),
        }
    }
    (closed, last)
}
