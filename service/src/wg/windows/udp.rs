//! WireGuard's UDP socket on Windows, many messages a system call as on Linux: sent as one for the system to cut (USO), received joined
//! (URO). An older Windows has neither: they go one by one.

use std::io;
use jiyu_net::windows::{RawFd, set};
use std::sync::OnceLock;
use windows_sys::Win32::Networking::WinSock::*;

/// The messages one send may hold, and its bytes, as Linux's
const SEGMENTS: usize = 64;
const BYTES: usize = 65_000;
/// Reads at once, each of what URO may join
const SLOTS: usize = 32;
const SLOT: usize = 1 << 16;

/// WSACMSGHDR and one u32 after it
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Control {
    length: usize,
    level: i32,
    kind: i32,
    value: u32,
    rest: u32,
}
/// A header and its u32, without what fills it up
const ONE: usize = 20;

/// Readies a socket for batches.
pub fn ready(fd: RawFd) {
    let _ = set(fd, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE, SLOT as i32 - 1);
    for name in [SO_RCVBUF, SO_SNDBUF] {
        let _ = set(fd, SOL_SOCKET, name, 7 << 20);
    }
}

/// How many of `lengths`, from the first, one send takes: of one length, but the last may be shorter.
pub fn run(lengths: impl Iterator<Item = usize>) -> usize {
    let (mut size, mut count, mut bytes) = (0, 0, 0);
    for length in lengths {
        if count == 0 {
            size = length;
        } else if length > size || count == SEGMENTS || bytes + length > BYTES {
            break;
        }
        count += 1;
        bytes += length;
        if length < size {
            break;
        }
    }
    count
}

/// Sends `data` to the socket's peer as messages of `size` bytes, the last with what is left.
pub fn send(fd: RawFd, data: &[u8], size: usize) -> io::Result<()> {
    let mut part = WSABUF { len: data.len() as u32, buf: data.as_ptr().cast_mut() };
    let mut control = Control { length: ONE, level: IPPROTO_UDP, kind: UDP_SEND_MSG_SIZE, value: size as u32, rest: 0 };
    let mut message = WSAMSG { lpBuffers: &mut part, dwBufferCount: 1, ..Default::default() };
    if data.len() > size {
        message.Control = WSABUF { len: size_of::<Control>() as u32, buf: (&raw mut control).cast() };
    }
    let mut sent = 0;
    // SAFETY: what the message points to lives through the call, which waits for nothing on a socket that does not block
    let r = unsafe { WSASendMsg(fd as SOCKET, &message, 0, &mut sent, std::ptr::null_mut(), None) };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Whether a send's error is of the batch itself: no support for it.
pub fn no_gso(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(WSAEINVAL | WSAEOPNOTSUPP | WSAENOPROTOOPT | WSAEMSGSIZE))
}

/// Whether an error is of one packet that is lost alone: the socket is well.
pub fn lost_alone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(WSAEMSGSIZE | WSAENOBUFS | WSAEWOULDBLOCK))
}

/// WSARecvMsg, which only the socket's own provider gives.
fn receiver(fd: RawFd) -> io::Result<unsafe extern "system" fn(SOCKET, *mut WSAMSG, *mut u32, *mut windows_sys::Win32::System::IO::OVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) -> i32> {
    static RECEIVE: OnceLock<LPFN_WSARECVMSG> = OnceLock::new();
    if let Some(Some(known)) = RECEIVE.get() {
        return Ok(*known);
    }
    let (id, mut found, mut size): (_, LPFN_WSARECVMSG, _) = (WSAID_WSARECVMSG, None, 0);
    // SAFETY: a GUID in, a pointer out, of the sizes told
    let r = unsafe { WSAIoctl(fd as SOCKET, SIO_GET_EXTENSION_FUNCTION_POINTER, (&raw const id).cast(), size_of_val(&id) as u32, (&raw mut found).cast(), size_of_val(&found) as u32, &mut size, std::ptr::null_mut(), None) };
    match found {
        Some(receive) if r == 0 => {
            let _ = RECEIVE.set(found);
            Ok(receive)
        }
        _ => Err(io::Error::last_os_error()),
    }
}

/// What a read of the socket found.
pub struct Inbox {
    data: Vec<u8>,
    /// each slot's bytes, and the length of the messages in it
    slots: Vec<(usize, usize)>,
}

impl Inbox {
    pub fn new() -> Inbox {
        Inbox { data: vec![0; SLOTS * SLOT], slots: Vec::with_capacity(SLOTS) }
    }

    /// Reads what waits, without waiting itself; true: there may be more.
    pub fn receive(&mut self, fd: RawFd) -> io::Result<bool> {
        self.slots.clear();
        let receive = receiver(fd)?;
        for slot in self.data.chunks_exact_mut(SLOT) {
            let mut part = WSABUF { len: SLOT as u32, buf: slot.as_mut_ptr() };
            let mut control = [Control::default(); 2];
            let mut message = WSAMSG { lpBuffers: &mut part, dwBufferCount: 1, Control: WSABUF { len: size_of_val(&control) as u32, buf: control.as_mut_ptr().cast() }, ..Default::default() };
            let mut length = 0;
            // SAFETY: what the message points to lives through the call, which waits for nothing on a socket that does not block
            if unsafe { receive(fd as SOCKET, &mut message, &mut length, std::ptr::null_mut(), None) } != 0 {
                let e = io::Error::last_os_error();
                // what was read before it is there all the same; the next read has the error again, or it was the end
                return if self.slots.is_empty() { Err(e) } else { Ok(false) };
            }
            let joined = message.Control.len as usize >= ONE && (control[0].level, control[0].kind) == (IPPROTO_UDP, UDP_COALESCED_INFO as i32);
            self.slots.push((length as usize, if joined { control[0].value as usize } else { length as usize }));
        }
        Ok(true)
    }

    pub fn messages(&mut self) -> impl Iterator<Item = &mut [u8]> {
        self.data.chunks_exact_mut(SLOT).zip(&self.slots).flat_map(|(slot, &(length, size))| slot[..length].chunks_mut(size.max(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiyu_net::fd::AsRawFd;

    /// Sixty messages in one send, and what they are on the other side.
    #[test]
    fn many_messages_a_call() {
        let (a, b) = (std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        a.connect(b.local_addr().unwrap()).unwrap();
        b.set_nonblocking(true).unwrap();
        ready(b.as_raw_fd());
        let data: Vec<u8> = (0..60 * 1000 + 7u32).map(|i| (i / 1000) as u8).collect();
        send(a.as_raw_fd(), &data, 1000).unwrap();
        let (mut inbox, mut got) = (Inbox::new(), vec![]);
        for _ in 0..200 {
            match inbox.receive(b.as_raw_fd()) {
                Ok(_) => got.extend(inbox.messages().map(|m| m.to_vec())),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            }
            if got.len() == 61 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), [vec![1000; 60], vec![7]].concat());
        assert_eq!(got.concat(), data);
    }
}
