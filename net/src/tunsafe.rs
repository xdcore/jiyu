//! TunSafe's framing of WireGuard on a stream, as Proton runs it (ProtonVPN/wireguard-go
//! conn/bind_std_tcp.go): 2 bits of type, 14 of length; type 0 is a whole packet, type 2 a data
//! packet without its 16-byte header, which the side reading it rebuilds.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub type Reader = Box<dyn AsyncRead + std::marker::Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + std::marker::Send + Unpin>;

/// A connected TCP stream's halves for the frames: bare, or in a browser's TLS to a server name (Stealth;
/// its handshake within 5 s, as Proton's client), with the TLS tricks' fragments on its writes. Proton's
/// servers lose a handshake sent right after the connect, so it waits 100 ms first (bind_std_tcp.go).
pub async fn open(tcp: tokio::net::TcpStream, tls: Option<(&str, &crate::tls::Hello)>, tricks: &crate::fragment::Tricks) -> std::io::Result<(Reader, Writer)> {
    let (read, write): (Reader, Writer) = match tls {
        Some((name, hello)) => {
            let tls = tokio::time::timeout(Duration::from_secs(5), crate::tls::connect_unverified(tricks.wrap(tcp), name, hello))
                .await
                .map_err(|_| std::io::Error::other("TLS handshake timed out"))??;
            let (read, write) = tokio::io::split(tls);
            (Box::new(read), Box::new(write))
        }
        None if !tricks.is_off() => {
            let (read, write) = tokio::io::split(tricks.wrap(tcp));
            (Box::new(read), Box::new(write))
        }
        None => {
            let (read, write) = tcp.into_split();
            (Box::new(read), Box::new(write))
        }
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // two reads a frame (its header, then its bytes): from a buffer, not a syscall each
    Ok((Box::new(tokio::io::BufReader::with_capacity(1 << 16, read)), write))
}

/// The sender's side, as Proton's client (wgToTunSafe): a data packet whose header the server can
/// tell (the last data packet's, the counter one higher; the server counts every frame) goes as type 2,
/// without its 16 bytes; any other packet whole, as type 0. A new stream starts it again.
#[derive(Default)]
pub struct Send {
    prefix: Option<[u8; 8]>,
    next: u64,
}

impl Send {
    pub fn frame(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + packet.len());
        self.frame_into(packet, &mut out);
        out
    }

    /// `packet`'s frame, after what is in `out`.
    pub fn frame_into(&mut self, packet: &[u8], out: &mut Vec<u8>) {
        let data = packet.len() >= 16 && packet[..4] == [4, 0, 0, 0];
        let counter = if data { u64::from_le_bytes(packet[8..16].try_into().unwrap()) } else { 0 };
        if data && self.prefix.as_ref() == Some(packet[..8].try_into().unwrap()) && counter == self.next {
            let body = &packet[16..];
            out.extend([0x80 | (body.len() >> 8) as u8, body.len() as u8]);
            out.extend_from_slice(body);
        } else {
            if data {
                self.prefix = Some(packet[..8].try_into().unwrap());
                self.next = counter;
            }
            out.extend((packet.len() as u16).to_be_bytes());
            out.extend_from_slice(packet);
        }
        self.next = self.next.wrapping_add(1);
    }
}

/// The reader's side: the last whole data packet's header and the count of frames since.
#[derive(Default)]
pub struct Receive {
    prefix: [u8; 8],
    count: u64,
}

impl Receive {
    /// The next packet on the stream, its header rebuilt; an error at its end or an unknown type.
    pub async fn packet<R: AsyncRead + Unpin>(&mut self, read: &mut R) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 2];
        read.read_exact(&mut header).await?;
        let (kind, size) = (header[0] >> 6, usize::from(header[0] & 0x3f) << 8 | usize::from(header[1]));
        let mut packet = match kind {
            0 => vec![0u8; size],
            2 => vec![0u8; 16 + size],
            _ => return Err(std::io::Error::other(format!("TunSafe: a frame of type {kind}"))),
        };
        read.read_exact(if kind == 2 { &mut packet[16..] } else { &mut packet[..] }).await?;
        if kind == 0 {
            if size >= 16 && packet[..4] == [4, 0, 0, 0] {
                self.prefix.copy_from_slice(&packet[..8]);
                self.count = u64::from_le_bytes(packet[8..16].try_into().unwrap());
            }
        } else {
            packet[..8].copy_from_slice(&self.prefix);
            packet[8..16].copy_from_slice(&self.count.to_le_bytes());
        }
        self.count += 1;
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::{Receive, Send};

    fn data(index: u8, counter: u64) -> Vec<u8> {
        let mut p = vec![4, 0, 0, 0, index, 0, 0, 0];
        p.extend(counter.to_le_bytes());
        p.extend([0xaa; 5]);
        p
    }

    #[test]
    fn send_leaves_out_the_header_the_server_can_tell() {
        let mut f = Send::default();
        let init = [1u8; 148];
        assert_eq!(f.frame(&init)[..2], [0, 148]); // a handshake: whole
        assert_eq!(f.frame(&data(7, 0))[..2], [0, 21]); // the first data packet: whole
        assert_eq!(f.frame(&data(7, 1)), [0x80, 5, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa]);
        assert_eq!(f.frame(&data(7, 3))[0], 0); // a counter skipped: whole again
        assert_eq!(f.frame(&data(7, 4))[0], 0x80);
        f.frame(&init); // the server counts this frame too
        assert_eq!(f.frame(&data(7, 5))[0], 0); // so 5 is not the one it expects
        assert_eq!(f.frame(&data(9, 6))[0], 0); // a new session's index: whole
        assert_eq!(f.frame(&data(9, 7))[0], 0x80);
    }

    #[tokio::test]
    async fn receive_rebuilds_what_send_left_out() {
        let (mut f, mut r) = (Send::default(), Receive::default());
        let packets = [vec![1u8; 148], data(7, 0), data(7, 1), data(7, 2), vec![2u8; 92], data(7, 4), data(7, 9)];
        let stream: Vec<u8> = packets.iter().flat_map(|p| f.frame(p)).collect();
        let mut read = &stream[..];
        for p in &packets {
            assert_eq!(&r.packet(&mut read).await.unwrap(), p);
        }
        assert!(r.packet(&mut read).await.is_err(), "the stream's end");
    }
}
