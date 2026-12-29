//! What the rules send direct goes by the kernel's routes, past the engine. The kernel counts it for Home (nftables), and says for the
//! Traffic page how much each connection had (connection tracking): TCP and UDP, this host's and what it forwards.

use super::net::{self, MARK, NFT_TABLE, TUN, attr};
use super::terminate::{NLM_F_DUMP, NLMSG_DONE, NLMSG_ERROR, Netlink, error_of};
use jiyu_net::packet::{Flow, TCP, UDP};
use std::io;
use std::net::IpAddr;

/// Of a direct connection, in the connection tracking
const DIRECT: u32 = MARK + 1;
/// Off, the connection tracking keeps no bytes
const ACCOUNTING: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";

// nfnetlink's subsystems and their messages (linux/netfilter/nfnetlink.h, nf_tables.h, nfnetlink_conntrack.h)
const GET_CONNECTION: u16 = 1 << 8 | 1;
const NEW_CONNECTION: u16 = 1 << 8;
const GET_OBJECT: u16 = 10 << 8 | 19;
const NEW_OBJECT: u16 = 10 << 8 | 18;

fn accounting_was_off() -> std::path::PathBuf {
    crate::data_dir().join("conntrack-accounting")
}

/// Counts from now on, until the routing is undone (`net::down`). After `net::up`, whose table it goes into.
pub fn start() -> Result<(), String> {
    let here = format!("{{ \"lo\", \"{TUN}\" }}");
    net::nft(&format!(
        "table inet {NFT_TABLE} {{
	counter direct_up {{ }}
	counter direct_down {{ }}
	chain direct_out {{
		type filter hook postrouting priority -149; policy accept;
		oifname {here} return
		ct direction reply return
		meta mark != {MARK:#x} ct mark 0 ip daddr != {{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} ct mark set {DIRECT:#x}
		meta mark != {MARK:#x} ct mark 0 ip6 daddr != {{ ::1, fc00::/7, fe80::/10, ff00::/8 }} ct mark set {DIRECT:#x}
		ct mark {DIRECT:#x} counter name direct_up
	}}
	chain direct_in {{
		type filter hook prerouting priority -149; policy accept;
		iifname {here} return
		ct direction reply ct mark {DIRECT:#x} counter name direct_down
	}}
}}
"
    ))?;
    if std::fs::read_to_string(ACCOUNTING).is_ok_and(|on| on.trim() == "0") {
        std::fs::write(accounting_was_off(), b"0").and_then(|()| std::fs::write(ACCOUNTING, b"1")).map_err(|e| format!("{ACCOUNTING}: {e}"))?;
    }
    Ok(())
}

/// The system's setting as it was; the counters go with the table.
pub fn stop() {
    if accounting_was_off().exists() {
        let _ = std::fs::write(ACCOUNTING, b"0");
        let _ = std::fs::remove_file(accounting_was_off());
    }
}

/// The attributes in `b`, each its kind and what it holds.
fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes([*b.first()?, *b.get(1)?]));
        let one = b.get(..len).filter(|one| one.len() >= 4)?;
        b = b.get((len + 3) & !3..).unwrap_or_default();
        // without the flags of a nested one and of the network's byte order
        Some((u16::from_ne_bytes([one[2], one[3]]) & 0x3fff, &one[4..]))
    })
}

/// What is at `path` of nested attributes.
fn at<'a>(b: &'a [u8], path: &[u16]) -> Option<&'a [u8]> {
    path.iter().try_fold(b, |b, kind| attributes(b).find(|a| a.0 == *kind).map(|a| a.1))
}

fn number(b: &[u8], path: &[u16]) -> Option<u64> {
    at(b, path).map(|n| n.iter().fold(0, |all, byte| all << 8 | u64::from(*byte)))
}

/// The bytes that went direct since the start, up and down.
pub fn bytes() -> io::Result<(u64, u64)> {
    let netlink = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut buf = vec![0; 4096];
    let mut one = |name: &str| -> io::Result<u64> {
        // of the family inet, a counter
        let mut ask = vec![1, 0, 0, 0];
        for (kind, value) in [(1, format!("{NFT_TABLE}\0").as_bytes()), (2, format!("{name}\0").as_bytes()), (3, &1u32.to_be_bytes()[..])] {
            attr(&mut ask, kind, value);
        }
        netlink.send(GET_OBJECT, 0, &ask)?;
        for (kind, message) in netlink.receive(&mut buf)? {
            match kind {
                NEW_OBJECT => return number(message.get(4..).unwrap_or_default(), &[4, 1]).ok_or_else(|| io::ErrorKind::InvalidData.into()),
                NLMSG_ERROR => error_of(&message)?,
                _ => {}
            }
        }
        Err(io::ErrorKind::NotFound.into())
    };
    Ok((one("direct_up")?, one("direct_down")?))
}

/// A direct connection: its bytes so far, and whether it is over (the kernel remembers it for a while).
#[derive(Debug, PartialEq)]
pub struct Connection {
    pub flow: Flow,
    pub up: u64,
    pub down: u64,
    pub ended: bool,
}

fn read(message: &[u8]) -> Option<Connection> {
    let b = message.get(4..)?;
    if number(b, &[8]) != Some(DIRECT.into()) {
        return None;
    }
    let ip = |v4, v6| at(b, &[1, 1, v4]).and_then(|ip| <[u8; 4]>::try_from(ip).ok()).map(IpAddr::from)
        .or_else(|| at(b, &[1, 1, v6]).and_then(|ip| <[u8; 16]>::try_from(ip).ok()).map(IpAddr::from));
    let protocol = number(b, &[1, 2, 1])? as u8;
    if ![TCP, UDP].contains(&protocol) {
        return None;
    }
    let flow = Flow { protocol, src: ip(1, 3)?, src_port: number(b, &[1, 2, 2])? as u16, dst: ip(2, 4)?, dst_port: number(b, &[1, 2, 3])? as u16 };
    // of TCP's states: the last ACK, TIME_WAIT and closed
    let ended = number(b, &[4, 1, 1]).is_some_and(|state| state >= 6);
    Some(Connection { flow, up: number(b, &[9, 2]).unwrap_or(0), down: number(b, &[10, 2]).unwrap_or(0), ended })
}

pub fn connections() -> io::Result<Vec<Connection>> {
    let netlink = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut ask = vec![0; 4];
    attr(&mut ask, 8, &DIRECT.to_be_bytes());
    attr(&mut ask, 21, &u32::MAX.to_be_bytes());
    netlink.send(GET_CONNECTION, NLM_F_DUMP, &ask)?;
    let (mut buf, mut all) = (vec![0; 1 << 16], vec![]);
    loop {
        for (kind, message) in netlink.receive(&mut buf)? {
            match kind {
                NLMSG_DONE => return Ok(all),
                NLMSG_ERROR => error_of(&message)?,
                NEW_CONNECTION => all.extend(read(&message)),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(kind: u16, of: &[(u16, Vec<u8>)]) -> (u16, Vec<u8>) {
        (kind | 0x8000, of.iter().fold(vec![], |mut b, (kind, data)| { attr(&mut b, *kind, data); b }))
    }

    #[test]
    fn a_connection_is_read() {
        let made = |mark: u32, state: u8| {
            let ports = nested(2, &[(1, vec![6]), (2, 40000u16.to_be_bytes().into()), (3, 443u16.to_be_bytes().into())]);
            let counter = |kind, bytes: u64| nested(kind, &[(1, 3u64.to_be_bytes().into()), (2, bytes.to_be_bytes().into())]);
            let all = nested(0, &[
                nested(1, &[nested(1, &[(1, vec![192, 168, 1, 2]), (2, vec![185, 143, 234, 235])]), ports]),
                nested(4, &[nested(1, &[(1, vec![state])])]),
                (8, mark.to_be_bytes().into()), counter(9, 517), counter(10, 33_226_716),
            ]);
            read(&[&[2, 0, 0, 0], &all.1[..]].concat())
        };
        let flow = Flow { protocol: TCP, src: [192, 168, 1, 2].into(), src_port: 40000, dst: [185, 143, 234, 235].into(), dst_port: 443 };
        assert_eq!(made(DIRECT, 3), Some(Connection { flow, up: 517, down: 33_226_716, ended: false }));
        assert!(made(DIRECT, 7).unwrap().ended);
        assert_eq!(made(MARK, 3), None, "the tunnel's own");
        assert_eq!(read(&[2, 0, 0, 0, 200, 0, 1]), None, "cut short");
    }
}
