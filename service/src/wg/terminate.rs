//! TCP terminate (the core's hcore/tcp_terminate_linux.go): the TCP connections to the internet that
//! were open before the VPN are closed once it is up, so the apps connect again through it. sock_diag
//! lists them (anyone may), SOCK_DESTROY closes them (root).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
pub(super) const NLMSG_ERROR: u16 = 2;
pub(super) const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
pub(super) const NLM_F_DUMP: u16 = 0x300;
/// TCP_ESTABLISHED and TCP_SYN_SENT, as bits of the states
const OPEN_STATES: u32 = 1 << 1 | 1 << 2;

/// An open connection: the inet_diag_req_v2 that destroys it (its family, TCP, its id).
pub struct Open {
    request: [u8; 56],
}

#[cfg(test)]
impl Open {
    fn local_port(&self) -> u16 {
        u16::from_be_bytes([self.request[8], self.request[9]])
    }
}

/// inet_diag_req_v2: family, protocol, ext, pad, the states, then the 48 bytes of inet_diag_sockid.
fn request(family: u8, states: u32, id: &[u8]) -> [u8; 56] {
    let mut r = [0u8; 56];
    r[0] = family;
    r[1] = libc::IPPROTO_TCP as u8;
    r[4..8].copy_from_slice(&states.to_ne_bytes());
    r[8..56].copy_from_slice(id);
    r
}

pub(super) struct Netlink(i32);

impl Drop for Netlink {
    fn drop(&mut self) {
        // SAFETY: the descriptor is this value's own
        unsafe { libc::close(self.0) };
    }
}

impl Netlink {
    pub fn open(protocol: i32) -> io::Result<Netlink> {
        // SAFETY: plain socket call
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = Netlink(fd);
        // an answer that never comes ends the wait in two seconds
        let wait = libc::timeval { tv_sec: 2, tv_usec: 0 };
        // SAFETY: wait is a timeval of the size given
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const wait).cast(), size_of::<libc::timeval>() as u32);
        }
        Ok(socket)
    }

    pub fn send(&self, kind: u16, flags: u16, body: &[u8]) -> io::Result<()> {
        let mut m = Vec::with_capacity(16 + body.len());
        m.extend(((16 + body.len()) as u32).to_ne_bytes());
        m.extend(kind.to_ne_bytes());
        m.extend((flags | NLM_F_REQUEST).to_ne_bytes());
        m.extend(1u32.to_ne_bytes());
        m.extend(0u32.to_ne_bytes());
        m.extend_from_slice(body);
        // SAFETY: an all-zero sockaddr_nl is the kernel's address
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: m and kernel live through the call, with the sizes given
        let n = unsafe { libc::sendto(self.0, m.as_ptr().cast(), m.len(), 0, (&raw const kernel).cast(), size_of::<libc::sockaddr_nl>() as u32) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// The messages of one read: their type and what follows their header.
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<Vec<(u16, Vec<u8>)>> {
        // SAFETY: buf is writable for its length
        let n = unsafe { libc::recv(self.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(messages(&buf[..n as usize]))
    }
}

/// The netlink messages in `b`: each one's type and payload, 4-byte aligned.
fn messages(b: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= b.len() {
        let len = u32::from_ne_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        if len < 16 || at + len > b.len() {
            break;
        }
        out.push((u16::from_ne_bytes([b[at + 4], b[at + 5]]), b[at + 16..at + len].to_vec()));
        at += (len + 3) & !3;
    }
    out
}

/// The kernel's error in an NLMSG_ERROR (0: an acknowledgement).
pub(super) fn error_of(payload: &[u8]) -> io::Result<()> {
    let code = payload.get(..4).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()));
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(-code)) }
}

/// The far end of an inet_diag_msg (family, state, timer, retrans, then the id: ports, source,
/// destination), an IPv4-mapped one as IPv4.
fn destination(msg: &[u8]) -> Option<IpAddr> {
    let dst = msg.get(24..40)?;
    Some(if i32::from(msg[0]) == libc::AF_INET {
        IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]))
    } else {
        Ipv6Addr::from(<[u8; 16]>::try_from(dst).ok()?).to_canonical()
    })
}

/// The TCP connections, established or connecting, whose far end `wanted` takes.
pub fn list(wanted: impl Fn(IpAddr) -> bool) -> io::Result<Vec<Open>> {
    let netlink = Netlink::open(NETLINK_SOCK_DIAG)?;
    let mut buf = vec![0u8; 1 << 16];
    let mut open = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        netlink.send(SOCK_DIAG_BY_FAMILY, NLM_F_DUMP, &request(family as u8, OPEN_STATES, &[0; 48]))?;
        'dump: loop {
            for (kind, msg) in netlink.receive(&mut buf)? {
                match kind {
                    NLMSG_DONE => break 'dump,
                    NLMSG_ERROR => error_of(&msg)?,
                    SOCK_DIAG_BY_FAMILY if msg.len() >= 72 => {
                        if destination(&msg).is_some_and(&wanted) {
                            open.push(Open { request: request(msg[0], u32::MAX, &msg[4..52]) });
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(open)
}

/// Closes the connections: how many it closed, and the last failure.
pub fn destroy(open: &[Open]) -> (usize, Option<io::Error>) {
    let netlink = match Netlink::open(NETLINK_SOCK_DIAG) {
        Ok(n) => n,
        Err(e) => return (0, Some(e)),
    };
    let mut buf = vec![0u8; 4096];
    let (mut closed, mut last) = (0, None);
    for o in open {
        let done = netlink.send(SOCK_DESTROY, NLM_F_ACK, &o.request).and_then(|_| {
            let answers = netlink.receive(&mut buf)?;
            answers.iter().filter(|(kind, _)| *kind == NLMSG_ERROR).try_for_each(|(_, msg)| error_of(msg))
        });
        match done {
            Ok(()) => closed += 1,
            Err(e) => last = Some(e),
        }
    }
    (closed, last)
}

/// To the internet: not this host, the local network, link-local or multicast (the core's
/// IsGlobalUnicast and not IsPrivate).
pub fn to_internet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_unspecified() || a.is_loopback() || a.is_private() || a.is_link_local() || a.is_multicast() || a.is_broadcast()),
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_internet() {
        for (ip, wanted) in [
            ("1.1.1.1", true),
            ("100.64.0.1", true),
            ("2606:4700::1111", true),
            ("::ffff:8.8.8.8", true),
            ("127.0.0.1", false),
            ("10.2.0.1", false),
            ("192.168.1.1", false),
            ("169.254.1.1", false),
            ("224.0.0.1", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("::1", false),
        ] {
            let ip: IpAddr = ip.parse::<IpAddr>().unwrap();
            let ip = if let IpAddr::V6(v6) = ip { v6.to_canonical() } else { ip };
            assert_eq!(to_internet(ip), wanted, "{ip}");
        }
    }

    #[test]
    fn messages_are_read_whole_and_aligned() {
        let one = |kind: u16, payload: &[u8]| {
            let mut m = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
            m.extend(kind.to_ne_bytes());
            m.extend([0u8; 10]);
            m.extend_from_slice(payload);
            while m.len() % 4 != 0 {
                m.push(0);
            }
            m
        };
        let b = [one(20, &[1, 2, 3]), one(3, &[])].concat();
        assert_eq!(messages(&b), vec![(20, vec![1, 2, 3]), (3, vec![])]);
        assert!(error_of(&0i32.to_ne_bytes()).is_ok());
        assert_eq!(error_of(&(-libc::EPERM).to_ne_bytes()).unwrap_err().raw_os_error(), Some(libc::EPERM));
    }

    /// The dump finds a connection of this test (to 127.0.0.1, which only this filter takes); closing
    /// it needs root, so that is not tried here.
    #[test]
    fn the_dump_finds_an_open_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let port = client.local_addr().unwrap().port();
        let open = list(|ip| ip.is_loopback()).unwrap();
        assert!(open.iter().any(|o| o.local_port() == port), "port {port} in {} connections", open.len());
        assert!(!list(to_internet).unwrap().iter().any(|o| o.local_port() == port), "loopback is not the internet's");
    }
}
