use super::*;

use crate::socket::PollAt;
use crate::socket::tcp::Socket;
use crate::wire::ip::checksum;

/// Jiyu: one socket at a time, which the caller knows by its addresses, instead of all of a set for every packet. A packet goes to
/// `send` in two parts, its headers and the bytes it carries, which are still the socket's.
impl Interface {
    /// A TCP packet for `socket`; None: there is none for it, as its sender is told. What answers it at once goes out.
    pub fn tcp_ingress(
        &mut self,
        now: Instant,
        packet: &[u8],
        socket: Option<&mut Socket<'_>>,
        send: &mut dyn FnMut(&[u8], &[u8]),
    ) {
        self.inner.now = now;
        let caps = self.inner.caps.checksum.clone();
        let (ip, payload) = match IpVersion::of_packet(packet) {
            #[cfg(feature = "proto-ipv4")]
            Ok(IpVersion::Ipv4) => {
                let Ok(packet) = Ipv4Packet::new_checked(packet) else { return };
                let Ok(ip) = Ipv4Repr::parse(&packet, &caps) else { return };
                if packet.more_frags() || packet.frag_offset() != 0 {
                    return;
                }
                (IpRepr::Ipv4(ip), packet.payload())
            }
            #[cfg(feature = "proto-ipv6")]
            Ok(IpVersion::Ipv6) => {
                let Ok(packet) = Ipv6Packet::new_checked(packet) else { return };
                let Ok(ip) = Ipv6Repr::parse(&packet) else { return };
                (IpRepr::Ipv6(ip), packet.payload())
            }
            _ => return,
        };
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        if ip.next_header() != IpProtocol::Tcp || src.is_unspecified() || dst.is_unspecified() {
            return;
        }
        let Ok(packet) = TcpPacket::new_checked(payload) else { return };
        let Ok(tcp) = TcpRepr::parse(&packet, &src, &dst, &caps) else { return };
        let answer = match socket {
            Some(socket) if socket.accepts(&mut self.inner, &ip, &tcp) => {
                socket.process(&mut self.inner, &ip, &tcp)
            }
            _ if tcp.control == TcpControl::Rst => None,
            _ => Some(Socket::rst_reply(&ip, &tcp)),
        };
        if let Some((ip, tcp)) = answer {
            emit(&ip, &tcp, send);
        }
    }

    /// Sends one packet of this socket's if one is due; when the next is.
    pub fn tcp_egress(
        &mut self,
        now: Instant,
        socket: &mut Socket<'_>,
        send: &mut dyn FnMut(&[u8], &[u8]),
    ) -> PollAt {
        self.inner.now = now;
        match socket.poll_at(&mut self.inner) {
            PollAt::Now => {}
            PollAt::Time(at) if at <= now => {}
            later => return later,
        }
        let _ = socket.dispatch(&mut self.inner, |_, _, (ip, tcp)| {
            emit(&ip, &tcp, send);
            Ok::<_, ()>(())
        });
        PollAt::Now
    }

    /// Whether this socket has something to send now.
    pub fn tcp_due(&mut self, now: Instant, socket: &Socket<'_>) -> bool {
        self.inner.now = now;
        match socket.poll_at(&mut self.inner) {
            PollAt::Now => true,
            PollAt::Time(at) => at <= now,
            PollAt::Ingress => false,
        }
    }
}

fn emit(ip: &IpRepr, tcp: &TcpRepr, send: &mut dyn FnMut(&[u8], &[u8])) {
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    let mut head = [0; 40 + 60];
    let at = ip.header_len();
    ip.emit(&mut head[..at + tcp.header_len()], &ChecksumCapabilities::default());
    let bare = TcpRepr { payload: &[], ..*tcp };
    let head = &mut head[..at + bare.header_len()];
    let mut packet = TcpPacket::new_unchecked(&mut head[at..]);
    bare.emit(&mut packet, &src, &dst, &ChecksumCapabilities::ignored());
    let length = (tcp.header_len() + tcp.payload.len()) as u32;
    let sum = checksum::combine(&[
        checksum::pseudo_header(&src, &dst, IpProtocol::Tcp, length),
        checksum::data(packet.as_ref()),
        checksum::data(tcp.payload),
    ]);
    packet.set_checksum(!sum);
    send(head, tcp.payload)
}

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        for tcp_socket in sockets
            .items_mut()
            .filter_map(|i| Socket::downcast_mut(&mut i.socket))
        {
            if tcp_socket.accepts(self, &ip_repr, &tcp_repr) {
                return tcp_socket
                    .process(self, &ip_repr, &tcp_repr)
                    .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
