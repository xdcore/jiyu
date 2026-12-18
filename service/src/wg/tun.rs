//! The TUN device: IP packets in and out, nothing else (no packet info header).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

pub struct Tun {
    fd: AsyncFd<OwnedFd>,
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

impl Tun {
    /// Opens the TUN named name (made, or taken over when one is left).
    pub fn open(name: &str) -> std::io::Result<Tun> {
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
        ifreq[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI).to_ne_bytes());
        // SAFETY: TUNSETIFF reads and writes a struct ifreq, 40 bytes here
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, ifreq.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: an OwnedFd stays open, the same fd, until the AsyncFd drops it
        let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Tun { fd })
    }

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

    pub async fn write(&self, packet: &[u8]) -> std::io::Result<()> {
        loop {
            let mut guard = self.fd.writable().await?;
            // SAFETY: write packet's bytes
            match guard.try_io(|fd| {
                let n = unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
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
    use super::Tun;
    use jiyu_net::tun::{Tcp, Udp};
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Jiyu TUN on a real TUN, in a network namespace of its own (needs root there):
    /// `unshare -rn <the test binary> --ignored real_tun`
    #[tokio::test]
    #[ignore]
    async fn real_tun_kernel_tcp_and_our_udp() {
        let tun = std::sync::Arc::new(Tun::open("jiyutest0").unwrap());
        let ip = |args: &str| assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "ip {args}");
        ip("addr add 172.19.0.1/30 dev jiyutest0");
        ip("link set jiyutest0 up");
        ip("route add 10.9.0.0/24 dev jiyutest0");
        let (tcp, mut accepted) = Tcp::bind("172.19.0.1".parse().unwrap()).unwrap();
        let (to_tun, mut replies) = tokio::sync::mpsc::unbounded_channel();
        let (udp, mut flows) = Udp::new(to_tun);
        let reader = tun.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    n = reader.read(&mut buf) => {
                        let mut packet = buf[..n.unwrap()].to_vec();
                        if tcp.rewrite(&mut packet).is_some() {
                            reader.write(&packet).await.unwrap();
                        } else {
                            udp.take(&packet);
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
    }
}
