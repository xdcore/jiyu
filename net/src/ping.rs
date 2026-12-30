//! The apps' pings, where their packets end here. One goes on where the exit is a tunnel of IP packets (`chain::Hop::ping`), and by
//! the kernel's own socket for pings where it goes past the tunnel. A proxy carries no ICMP: there a ping is refused at once, as a
//! made-up answer would lie and none keeps the app waiting. `packet` is always one that `packet::ping` takes.

use crate::{chain::Hop, packet};
use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(unix)]
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

/// How long one is waited for, and how many are at once: more are lost, as on a full line
const PATIENCE: Duration = Duration::from_secs(10);
static UNDER_WAY: Semaphore = Semaphore::const_new(256);

#[cfg(unix)]
pub type Socket = UdpSocket;
#[cfg(windows)]
pub type Socket = crate::windows::Pinger;

#[cfg(windows)]
pub fn socket(v4: bool) -> std::io::Result<Socket> {
    if v4 { Ok(Socket::default()) } else { Err(std::io::ErrorKind::Unsupported.into()) }
}

/// The kernel's own socket for pings, which needs no root: it numbers them, and gives back the answers to them alone.
#[cfg(unix)]
pub fn socket(v4: bool) -> std::io::Result<Socket> {
    use std::os::fd::FromRawFd;
    let (family, protocol) = if v4 { (libc::AF_INET, libc::IPPROTO_ICMP) } else { (libc::AF_INET6, libc::IPPROTO_ICMPV6) };
    // SAFETY: a new socket, ours alone; what a UDP one does in std does here too
    let socket = unsafe {
        let fd = libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, protocol);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        std::net::UdpSocket::from_raw_fd(fd)
    };
    UdpSocket::from_std(socket)
}

/// What comes back, a packet too: a ping that no way carries.
pub fn refused(packet: &[u8]) -> Option<Vec<u8>> {
    packet::unreachable(packet, packet::PROHIBITED)
}

/// What comes back of one sent to `to` on `socket`, a new one for pings; where the system gives none, that is said.
pub async fn past(packet: &[u8], to: Ipv4Addr, socket: std::io::Result<Socket>) -> Option<Vec<u8>> {
    let Ok(socket) = socket else { return refused(packet) };
    let (_, dst, body) = packet::ping(packet)?;
    answered(packet, async {
        socket.connect((to, 0)).await.ok()?;
        socket.send(body).await.ok()?;
        let mut answer = vec![0; body.len()];
        loop {
            let size = socket.recv(&mut answer).await.ok()?;
            if size == body.len() && answer[0] == 0 && answer[6..8] == body[6..8] {
                return Some(answer);
            }
        }
    }, dst).await
}

/// What comes back of one sent to `to` by the exit `hop`; `own`: a socket, where the exit is this device itself.
pub async fn through(packet: &[u8], to: Ipv4Addr, hop: &Hop, own: impl FnOnce() -> std::io::Result<Socket>) -> Option<Vec<u8>> {
    if hop.here().is_some() {
        return past(packet, to, own()).await;
    }
    if !hop.pings() {
        return refused(packet);
    }
    let (_, dst, body) = packet::ping(packet)?;
    answered(packet, hop.ping(to, body), dst).await
}

/// The answer as the app's own: from whom it asked, `dst`, and with its own number.
async fn answered(packet: &[u8], answer: impl Future<Output = Option<Vec<u8>>>, dst: Ipv4Addr) -> Option<Vec<u8>> {
    let _one = UNDER_WAY.try_acquire().ok()?;
    let (src, _, body) = packet::ping(packet)?;
    let mut answer = tokio::time::timeout(PATIENCE, answer).await.ok()??;
    answer.get_mut(4..6)?.copy_from_slice(&body[4..6]);
    Some(packet::icmp(dst, src, &answer))
}
