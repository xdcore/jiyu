//! WireGuard's UDP socket, many messages a system call: sent as one for the kernel (or the network card) to
//! cut (UDP GSO), received joined (UDP GRO) and several at a time (recvmmsg).

use std::io;
use std::os::fd::RawFd;

const SOL_UDP: libc::c_int = 17;
const UDP_SEGMENT: libc::c_int = 103;
const UDP_GRO: libc::c_int = 104;
/// The messages one send may hold (the kernel's UDP_MAX_SEGMENTS was 64), and its bytes
const SEGMENTS: usize = 64;
const BYTES: usize = 65_000;
/// Reads at once, each of what UDP GRO may join. Memory is the kernel's to give: only what is written to
const SLOTS: usize = 32;
const SLOT: usize = 1 << 16;
/// What may wait in the socket, as wireguard-go: a burst of a fast line, not a limit to memory in use
const BUFFER: libc::c_int = 7 << 20;

/// A control message with one int or u16 in it, aligned as the kernel wants.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Control([u8; 32]);

fn set(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> bool {
    // SAFETY: setsockopt with an int
    unsafe { libc::setsockopt(fd, level, name, (&value as *const libc::c_int).cast(), 4) == 0 }
}

/// Readies a socket for batches; a kernel without UDP GRO gives the messages one by one.
pub fn ready(fd: RawFd) {
    set(fd, SOL_UDP, UDP_GRO, 1);
    for (forced, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        if !set(fd, libc::SOL_SOCKET, forced, BUFFER) {
            set(fd, libc::SOL_SOCKET, plain, BUFFER);
        }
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
    let mut part = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    let mut control = Control([0; 32]);
    // SAFETY: a msghdr of zeros is an empty one; what it points to lives through the call, and the
    // control message is written inside its buffer
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        if data.len() > size {
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(2) as _;
            let c = libc::CMSG_FIRSTHDR(&message);
            (*c).cmsg_level = SOL_UDP;
            (*c).cmsg_type = UDP_SEGMENT;
            (*c).cmsg_len = libc::CMSG_LEN(2) as _;
            libc::CMSG_DATA(c).cast::<u16>().write_unaligned(size as u16);
        }
        libc::sendmsg(fd, &message, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
    };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Whether a send's error is of GSO itself: no support for it, or a device that cannot do its checksums.
pub fn no_gso(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EMSGSIZE))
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
        let mut controls = [Control([0; 32]); SLOTS];
        // SAFETY: iovec and mmsghdr of zeros are empty ones; each points to its own slot and control
        // buffer, which live through the call, and only what the kernel says it filled is read
        unsafe {
            let mut parts: [libc::iovec; SLOTS] = std::mem::zeroed();
            let mut messages: [libc::mmsghdr; SLOTS] = std::mem::zeroed();
            for (i, slot) in self.data.chunks_exact_mut(SLOT).enumerate() {
                parts[i] = libc::iovec { iov_base: slot.as_mut_ptr().cast(), iov_len: SLOT };
                let header = &mut messages[i].msg_hdr;
                header.msg_iov = &mut parts[i];
                header.msg_iovlen = 1;
                header.msg_control = controls[i].0.as_mut_ptr().cast();
                header.msg_controllen = controls[i].0.len() as _;
            }
            let n = libc::recvmmsg(fd, messages.as_mut_ptr(), SLOTS as _, libc::MSG_DONTWAIT as _, std::ptr::null_mut());
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            for message in &messages[..n as usize] {
                let mut size = message.msg_len as usize;
                let mut c = libc::CMSG_FIRSTHDR(&message.msg_hdr);
                while !c.is_null() {
                    if (*c).cmsg_level == SOL_UDP && (*c).cmsg_type == UDP_GRO {
                        size = libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned() as usize;
                    }
                    c = libc::CMSG_NXTHDR(&message.msg_hdr, c);
                }
                self.slots.push((message.msg_len as usize, size));
            }
        }
        Ok(self.slots.len() == SLOTS)
    }

    pub fn messages(&mut self) -> impl Iterator<Item = &mut [u8]> {
        self.data.chunks_exact_mut(SLOT).zip(&self.slots).flat_map(|(slot, &(length, size))| slot[..length].chunks_mut(size.max(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    #[test]
    fn messages_go_and_come_in_batches() {
        let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        ready(b.as_raw_fd());
        let mut inbox = Inbox::new();
        assert_eq!(inbox.receive(b.as_raw_fd()).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let data: Vec<u8> = (0..10_000u32).map(|i| (i / 39) as u8).collect();
        send(a.as_raw_fd(), &data, 1400).unwrap();
        send(a.as_raw_fd(), b"alone", 5).unwrap();
        assert!(!inbox.receive(b.as_raw_fd()).unwrap());
        let got: Vec<Vec<u8>> = inbox.messages().map(|m| m.to_vec()).collect();
        assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), [1400, 1400, 1400, 1400, 1400, 1400, 1400, 200, 5]);
        assert_eq!(got[..8].concat(), data);
        // more than one read takes
        for i in 0..40u8 {
            a.send(&vec![i; usize::from(i) + 1]).unwrap();
        }
        assert!(inbox.receive(b.as_raw_fd()).unwrap());
        let first = inbox.messages().count();
        assert!(!inbox.receive(b.as_raw_fd()).unwrap());
        assert_eq!(first + inbox.messages().count(), 40);
    }

    #[test]
    fn a_run_is_of_one_length() {
        let of = |l: &[usize]| run(l.iter().copied());
        assert_eq!((of(&[]), of(&[9]), of(&[9, 9, 9]), of(&[9, 9, 5, 9]), of(&[9, 10])), (0, 1, 3, 3, 1));
        assert_eq!((of(&[90; 100]), of(&[1452; 60])), (64, 44));
    }
}
