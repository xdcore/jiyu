//! The TUN device: IP packets in and out, each with a virtio header: TCP's data comes and goes in packets
//! of up to 64 KB, its checksum left out, as between two sockets of one machine (`jiyu_net::offload`).

use super::net::{TUN, run};
use jiyu_net::offload::VIRTIO;
use std::io::IoSlice;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use tokio::io::{Interest, unix::AsyncFd};

/// One queue of a TUN: the kernel gives a connection's packets to the queue its last reply was written to.
pub struct Tun {
    fd: OwnedFd,
}

impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
const IFF_ATTACH_QUEUE: libc::c_short = 0x0200;
const IFF_DETACH_QUEUE: libc::c_short = 0x0400;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUNSETQUEUE: libc::c_ulong = 0x4004_54d9;
const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
const TUN_F_TSO6: libc::c_ulong = 0x04;

/// Whether a packet's virtio header says its transport checksum is only its pseudo header's sum
/// (VIRTIO_NET_HDR_F_NEEDS_CSUM).
pub fn partial_checksum(header: &[u8]) -> bool {
    header.first().is_some_and(|flags| flags & 1 != 0)
}

/// The TUN named `name` (made, or taken over when one is left) in this thread's network namespace, or one
/// more queue of it (`many`: each of them says so).
fn device(name: &str, many: bool) -> std::io::Result<OwnedFd> {
    if name.len() >= 16 {
        return Err(std::io::Error::other("a TUN name of 16 bytes or more"));
    }
    // SAFETY: a plain open of a path; the fd is owned below
    let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: open returned this fd, nobody else holds it
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // struct ifreq: the name, then the flags
    let mut ifreq = [0u8; 40];
    ifreq[..name.len()].copy_from_slice(name.as_bytes());
    ifreq[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR | if many { IFF_MULTI_QUEUE } else { 0 }).to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes a struct ifreq, 40 bytes here
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, ifreq.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// A TUN's `queues`, the first in use, the others put aside.
fn queues(name: &str, queues: usize) -> std::io::Result<Vec<Arc<Tun>>> {
    let mut made = Vec::new();
    for i in 0..queues {
        let tun = Tun::on(device(name, queues > 1)?);
        if i > 0 {
            tun.in_use(false)?;
        }
        made.push(Arc::new(tun));
    }
    Ok(made)
}

/// Where the kernel does the apps' TCP: a TUN at `address` (its /30), with the virtio header, and a
/// listener there, in a network namespace of their own. On the host's own TUN the host's firewall (ufw,
/// firewalld) drops these connections as ones from outside. The namespace goes with the two.
pub fn apart(address: Ipv4Addr, mtu: u16, many: usize) -> Result<(Vec<Arc<Tun>>, TcpListener), String> {
    let made = std::thread::spawn(move || {
        // SAFETY: only this thread leaves the host's network, and it ends here
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
            return Err(format!("a network namespace: {}", std::io::Error::last_os_error()));
        }
        let tun = queues(TUN, many).map_err(|e| format!("its TUN: {e}"))?;
        run("ip", &["addr", "add", &format!("{address}/30"), "dev", TUN])?;
        run("ip", &["link", "set", "dev", TUN, "mtu", &mtu.to_string(), "up"])?;
        let listener = TcpListener::bind((address, 0)).map_err(|e| format!("its listener: {e}"))?;
        Ok((tun, listener))
    });
    made.join().map_err(|_| "its thread".to_string())?
}

impl Tun {
    /// Opens the TUN named name (made, or taken over when one is left) with so many queues, the first in use.
    pub fn open(name: &str, many: usize) -> std::io::Result<Vec<Arc<Tun>>> {
        queues(name, many)
    }

    fn on(fd: OwnedFd) -> Tun {
        // TCP's packets whole, up to 64 KB, with their checksums left out. Refused, they come as from any TUN
        // SAFETY: TUNSETOFFLOAD takes its flags by value
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6) } < 0 {
            eprintln!("{}: the TUN's offloads: {}", crate::SERVICE, std::io::Error::last_os_error());
        }
        Tun { fd }
    }

    /// Puts a queue in use, or aside: the kernel then gives it nothing.
    pub fn in_use(&self, used: bool) -> std::io::Result<()> {
        let mut ifreq = [0u8; 40];
        ifreq[16..18].copy_from_slice(&if used { IFF_ATTACH_QUEUE } else { IFF_DETACH_QUEUE }.to_ne_bytes());
        // SAFETY: TUNSETQUEUE reads a struct ifreq, 40 bytes here
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), TUNSETQUEUE, ifreq.as_mut_ptr()) } < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Its reader, of the runtime this is called on. `spare`: one that waits while its queue is put aside.
    pub fn reader(self: &Arc<Self>, spare: bool) -> std::io::Result<Reader> {
        // SAFETY: the Arc keeps the Tun's fd open, the same one, until the AsyncFd drops it
        let tun = unsafe { AsyncFd::register_with_interest(self.clone(), Interest::READABLE) }.map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Reader { tun, spare })
    }

    /// A packet of the engine's own, whole and with its checksums.
    pub fn write(&self, packet: &[u8]) -> std::io::Result<()> {
        self.write_parts(&[IoSlice::new(&[0; VIRTIO]), IoSlice::new(packet)])
    }

    /// A packet in parts, its virtio header the first. A TUN takes it at once, or not at all.
    pub fn write_parts(&self, parts: &[IoSlice]) -> std::io::Result<()> {
        // SAFETY: an IoSlice is an iovec; they live through the call
        let n = unsafe { libc::writev(self.fd.as_raw_fd(), parts.as_ptr().cast(), parts.len() as _) };
        if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    }
}

pub struct Reader {
    tun: AsyncFd<Arc<Tun>>,
    spare: bool,
}

impl Reader {
    /// A packet, its virtio header before it.
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tun.async_io(Interest::READABLE, |tun| self.take(tun, buf)).await
    }

    /// The next packet, when there is one already.
    pub fn read_now(&self, buf: &mut [u8]) -> Option<usize> {
        self.tun.try_io(Interest::READABLE, |tun| self.take(tun, buf)).ok()
    }

    fn take(&self, tun: &Tun, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: read into buf, at most its length
        let n = unsafe { libc::read(tun.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        match std::io::Error::last_os_error() {
            e if self.spare && e.raw_os_error() == Some(libc::EBADFD) => Err(std::io::ErrorKind::WouldBlock.into()),
            e => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Tun, VIRTIO, partial_checksum};
    use jiyu_net::tun::{Tcp, Udp, Way};
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Jiyu TUN on a real TUN, in a network namespace of its own (needs root there):
    /// `unshare -rn <the test binary> --ignored real_tun`
    #[tokio::test]
    #[ignore]
    async fn real_tun_kernel_tcp_and_our_udp() {
        let tun = Tun::open("jiyutest0", 2).unwrap().remove(0);
        let ip = |args: &str| assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "ip {args}");
        ip("addr add 172.19.0.1/30 dev jiyutest0");
        ip("link set jiyutest0 up");
        ip("route add 10.9.0.0/24 dev jiyutest0");
        let (listeners, listener) = super::apart("172.19.0.1".parse().unwrap(), 1500, 2).unwrap();
        let listeners = &listeners[0];
        let replying = listeners.reader(false).unwrap();
        let (reader, listeners) = (tun.reader(false).unwrap(), listeners.clone());
        assert!(std::net::TcpStream::connect_timeout(&listener.local_addr().unwrap(), std::time::Duration::from_secs(1)).is_err(), "the host reaches the listener");
        let (tcp, mut accepted) = Tcp::new(listener).unwrap();
        let (to_tun, mut replies) = tokio::sync::mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
        let (udp, mut flows) = Udp::new(to_tun);
        let most = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let largest = most.clone();
        let pump = tokio::spawn(async move {
            let (mut buf, mut back, mut biggest) = (vec![0u8; 65536 + 10], vec![0u8; 65536 + 10], 0);
            loop {
                tokio::select! {
                    n = reader.read(&mut buf) => {
                        let raw = &mut buf[..n.unwrap()];
                        let (header, packet) = raw.split_at_mut(VIRTIO);
                        if packet.len() > biggest {
                            biggest = packet.len();
                            largest.store(biggest, std::sync::atomic::Ordering::SeqCst);
                        }
                        if tcp.rewrite(packet, partial_checksum(header), Way::Out).is_some() {
                            listeners.write_parts(&[std::io::IoSlice::new(raw)]).unwrap();
                        } else {
                            udp.take(packet);
                        }
                    }
                    n = replying.read(&mut back) => {
                        let raw = &mut back[..n.unwrap()];
                        let (header, packet) = raw.split_at_mut(VIRTIO);
                        if tcp.rewrite(packet, partial_checksum(header), Way::Back).is_some() {
                            tun.write_parts(&[std::io::IoSlice::new(raw)]).unwrap();
                        }
                    }
                    Some(reply) = replies.recv() => tun.write(&reply).unwrap(),
                }
            }
        });
        // TCP: an app's connection to 10.9.0.5:80 is ours, with the address it asked for; both ways
        let mut app = tokio::net::TcpStream::connect("10.9.0.5:80").await.unwrap();
        let (mut ours, src, dst) = accepted.recv().await.unwrap();
        assert_eq!((src, dst), (app.local_addr().unwrap(), "10.9.0.5:80".parse().unwrap()));
        let big = vec![7u8; 1 << 20];
        let mut got = vec![0u8; big.len()];
        let (sent, read) = tokio::join!(app.write_all(&big), ours.read_exact(&mut got));
        (sent.unwrap(), read.unwrap());
        assert_eq!(got, big);
        ours.write_all(b"pong").await.unwrap();
        let mut pong = [0u8; 4];
        app.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        // UDP: a datagram to 10.9.0.6:9999 is a flow of ours; the reply comes from that address
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        socket.send_to(b"ping", "10.9.0.6:9999").await.unwrap();
        let mut flow = flows.recv().await.unwrap();
        assert_eq!((flow.dst, flow.datagrams.recv().await.unwrap()), ("10.9.0.6:9999".parse().unwrap(), b"ping".to_vec()));
        assert!(flow.send(b"pong"));
        let mut buf = [0u8; 16];
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"pong"[..], "10.9.0.6:9999".parse().unwrap()));
        assert!(most.load(std::sync::atomic::Ordering::SeqCst) > 1500, "TCP's data in big packets");
        // the TUN goes with its last holder: the next one is new
        pump.abort();
        let _ = pump.await;
    }
}
