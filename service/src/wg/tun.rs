//! The TUN device: IP packets in and out. Where the kernel does the apps' TCP (Jiyu TUN) each comes with
//! a virtio header: TCP's data in packets of up to 64 KB, its checksum left out, as between two sockets
//! of one machine.

use super::net::{TUN, run};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

pub struct Tun {
    fd: AsyncFd<OwnedFd>,
    /// the virtio header's length before each packet read, 0: none
    pub header: usize,
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
/// struct virtio_net_hdr
const VIRTIO: usize = 10;

/// Whether a packet's virtio header says its transport checksum is only its pseudo header's sum
/// (VIRTIO_NET_HDR_F_NEEDS_CSUM).
pub fn partial_checksum(header: &[u8]) -> bool {
    header.first().is_some_and(|flags| flags & 1 != 0)
}

/// The TUN named `name` (made, or taken over when one is left) in this thread's network namespace.
fn device(name: &str, virtio: bool) -> std::io::Result<OwnedFd> {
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
    ifreq[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI | if virtio { IFF_VNET_HDR } else { 0 }).to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes a struct ifreq, 40 bytes here
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, ifreq.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// Where the kernel does the apps' TCP: a TUN at `address` (its /30), with the virtio header, and a
/// listener there, in a network namespace of their own. On the host's own TUN the host's firewall (ufw,
/// firewalld) drops these connections as ones from outside. The namespace goes with the two.
pub fn apart(address: Ipv4Addr, mtu: u16) -> Result<(Tun, TcpListener), String> {
    let made = std::thread::spawn(move || {
        // SAFETY: only this thread leaves the host's network, and it ends here
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
            return Err(format!("a network namespace: {}", std::io::Error::last_os_error()));
        }
        let fd = device(TUN, true).map_err(|e| format!("its TUN: {e}"))?;
        run("ip", &["addr", "add", &format!("{address}/30"), "dev", TUN])?;
        run("ip", &["link", "set", "dev", TUN, "mtu", &mtu.to_string(), "up"])?;
        let listener = TcpListener::bind((address, 0)).map_err(|e| format!("its listener: {e}"))?;
        Ok((fd, listener))
    });
    let (fd, listener) = made.join().map_err(|_| "its thread".to_string())??;
    let tun = Tun::on(fd, true).map_err(|e| format!("its TUN: {e}"))?;
    tun.offload().map_err(|e| format!("its TUN's offloads: {e}"))?;
    Ok((tun, listener))
}

impl Tun {
    /// Opens the TUN named name (made, or taken over when one is left); `virtio`: with the header.
    pub fn open(name: &str, virtio: bool) -> std::io::Result<Tun> {
        Tun::on(device(name, virtio)?, virtio)
    }

    fn on(fd: OwnedFd, virtio: bool) -> std::io::Result<Tun> {
        // SAFETY: an OwnedFd stays open, the same fd, until the AsyncFd drops it
        let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Tun { fd, header: if virtio { VIRTIO } else { 0 } })
    }

    /// Lets the kernel give TCP's packets whole, up to 64 KB, with their checksums left out: for a TUN
    /// with the header whose TCP goes into another TUN. Refused, they come as from any TUN.
    pub fn offload(&self) -> std::io::Result<()> {
        // SAFETY: TUNSETOFFLOAD takes its flags by value
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4) } < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    }

    /// A packet, its header before it.
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            // SAFETY: read into buf, at most its length
            match guard.try_io(|fd| {
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// A packet of the engine's own, whole and with its checksums.
    pub async fn write(&self, packet: &[u8]) -> std::io::Result<()> {
        self.write_parts(&[0; VIRTIO][..self.header], packet).await
    }

    /// A packet as `read` gave it, header and all.
    pub async fn write_back(&self, packet: &[u8]) -> std::io::Result<()> {
        self.write_parts(&[], packet).await
    }

    async fn write_parts(&self, header: &[u8], packet: &[u8]) -> std::io::Result<()> {
        loop {
            let mut guard = self.fd.writable().await?;
            let parts = [std::io::IoSlice::new(header), std::io::IoSlice::new(packet)];
            // SAFETY: IoSlice is an iovec; these two live through the call
            match guard.try_io(|fd| {
                let n = unsafe { libc::writev(fd.as_raw_fd(), parts.as_ptr().cast(), 2) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Tun, partial_checksum};
    use jiyu_net::tun::{Tcp, Udp, Way};
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Jiyu TUN on a real TUN, in a network namespace of its own (needs root there):
    /// `unshare -rn <the test binary> --ignored real_tun`
    #[tokio::test]
    #[ignore]
    async fn real_tun_kernel_tcp_and_our_udp() {
        let tun = std::sync::Arc::new(Tun::open("jiyutest0", true).unwrap());
        tun.offload().unwrap();
        let ip = |args: &str| assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "ip {args}");
        ip("addr add 172.19.0.1/30 dev jiyutest0");
        ip("link set jiyutest0 up");
        ip("route add 10.9.0.0/24 dev jiyutest0");
        let (listeners, listener) = super::apart("172.19.0.1".parse().unwrap(), 1500).unwrap();
        assert!(std::net::TcpStream::connect_timeout(&listener.local_addr().unwrap(), std::time::Duration::from_secs(1)).is_err(), "the host reaches the listener");
        let (tcp, mut accepted) = Tcp::new(listener).unwrap();
        let (to_tun, mut replies) = tokio::sync::mpsc::unbounded_channel();
        let (udp, mut flows) = Udp::new(to_tun);
        let reader = tun.clone();
        let most = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let largest = most.clone();
        let pump = tokio::spawn(async move {
            let (mut buf, mut back, mut biggest) = (vec![0u8; 65536 + 10], vec![0u8; 65536 + 10], 0);
            loop {
                tokio::select! {
                    n = reader.read(&mut buf) => {
                        let raw = &mut buf[..n.unwrap()];
                        let (header, packet) = raw.split_at_mut(reader.header);
                        if packet.len() > biggest {
                            biggest = packet.len();
                            largest.store(biggest, std::sync::atomic::Ordering::SeqCst);
                        }
                        if tcp.rewrite(packet, partial_checksum(header), Way::Out).is_some() {
                            listeners.write_back(raw).await.unwrap();
                        } else {
                            udp.take(packet);
                        }
                    }
                    n = listeners.read(&mut back) => {
                        let raw = &mut back[..n.unwrap()];
                        let (header, packet) = raw.split_at_mut(listeners.header);
                        if tcp.rewrite(packet, partial_checksum(header), Way::Back).is_some() {
                            reader.write_back(raw).await.unwrap();
                        }
                    }
                    Some(reply) = replies.recv() => reader.write(&reply).await.unwrap(),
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
