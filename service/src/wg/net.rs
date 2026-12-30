//! The host's side of the Rust engine, as wg-quick does it: everything into the TUN by a routing
//! table of its own, but the tunnel's own packets (marked) and what a rule sends direct (throw routes
//! back to the main table) or blocks (prohibit routes); its DNS server on the TUN for resolved. A mark
//! left on the host by an engine that died is undone at the service's next start.

use super::rules::{Action, Rule};
use crate::{SERVICE, data_dir};
use std::collections::HashSet;
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};

pub const TUN: &str = "tun-jiyu";
/// The tunnel's own sockets carry this mark: the main table routes them, not the TUN's.
pub const MARK: u32 = 0x4a59;
pub const TABLE: u32 = 0x4a59;
/// ip rule priorities, before the main table's and apart from sing-tun's (9000 on)
const PRIORITY: u32 = 8650;
pub(super) const NFT_TABLE: &str = "jiyu_engine";
/// The engine's DNS server, on the TUN: resolved asks it every name.
pub const DNS_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 53));

fn marker() -> std::path::PathBuf {
    data_dir().join("rust-engine.on")
}

pub(super) fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(())
}

pub(super) fn nft(ruleset: &str) -> Result<(), String> {
    let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| format!("nft: {e}"))?;
    child.stdin.take().unwrap().write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("nft: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(())
}

/// The MTU of the TUN that is up.
pub fn set_mtu(mtu: u16) -> Result<(), String> {
    run("ip", &["link", "set", "dev", TUN, "mtu", &mtu.to_string()])
}

/// Whether systemd-resolved answers: the engine's DNS takes the host's lookups through it.
pub fn resolved_runs() -> bool {
    std::env::var_os("JIYU_ENGINE_NO_RESOLVED").is_some()
        || Command::new("resolvectl").arg("status").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// What up found of IPv6: the tunnel carries it (an IPv6 address the host took), and the host
/// has a way of its own for it (a default route), which direct IPv6 needs.
#[derive(Clone, Copy, Debug, Default)]
pub struct V6 {
    pub tunnel: bool,
    pub host: bool,
}

/// Puts the routing in place for the TUN (up, with its addresses and MTU) and the rules' addresses.
/// IPv6 only as far as there is any: none in the tunnel (or IPv6 off on the host), none routed.
pub fn up(addresses: &[(IpAddr, u8)], mtu: u16, rules: &[Rule], netlink: &mut Netlink, router: bool) -> Result<V6, String> {
    std::fs::write(marker(), b"1").map_err(|e| format!("{}: {e}", marker().display()))?;
    run("ip", &["link", "set", "dev", TUN, "mtu", &mtu.to_string(), "up"])?;
    let mut v6 = V6::default();
    let mut added = Vec::new();
    for &(ip, prefix) in addresses {
        let result = run("ip", &["addr", "add", &format!("{ip}/{prefix}"), "dev", TUN]);
        match (result, ip.is_ipv6()) {
            (Ok(()), is_v6) => {
                v6.tunnel |= is_v6;
                added.push((ip, prefix));
            }
            (Err(e), false) => return Err(e),
            (Err(e), true) => eprintln!("{SERVICE}: no IPv6 in the tunnel: {e}"),
        }
    }
    v6.host = v6.tunnel
        && Command::new("ip").args(["-6", "route", "show", "default", "table", "main"]).stdin(Stdio::null()).output().is_ok_and(|o| !o.stdout.is_empty());
    let addresses = &added[..];
    let index = netlink.index(TUN)?;
    let table = TABLE.to_string();
    let default = |family: &str, by: &[&str]| {
        if !by.is_empty() && !jiyu_net::congestion::bbr() {
            return Err(String::new());
        }
        run("ip", &[&[family, "route", "replace", "default", "dev", TUN, "table", &table], by].concat())
    };
    for family in if v6.tunnel { &["-4", "-6"][..] } else { &["-4"][..] } {
        let steps = [
            // the apps' own TCP in the tunnel sends by BBR too, where the kernel has it
            default(family, &["congctl", "bbr"]).or_else(|_| default(family, &[])),
            run("ip", &[family, "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", &PRIORITY.to_string()]),
            run("ip", &[family, "rule", "add", "not", "fwmark", &format!("{MARK:#x}"), "table", &table, "priority", &(PRIORITY + 1).to_string()]),
        ];
        // IPv6 may be off on the host: then there is nothing of it to route
        if *family == "-4" {
            for step in steps {
                step?;
            }
        }
    }
    // the rules' addresses, the first rule's way for each: direct ones go back to the main table
    // shortcut: overlapping CIDRs of different rules take the longest prefix, not the rule order; a name's
    // own address (/32) is decided in the order (dns_route)
    let mut seen = HashSet::new();
    let mut routes = vec![(DNS_IP, 32, RouteKind::Dev)];
    for rule in rules {
        let kind = match rule.action {
            Action::Direct => RouteKind::Throw,
            Action::Block => RouteKind::Prohibit,
            Action::Proxy => RouteKind::Dev,
        };
        for (ip, prefix) in rule.addresses.cidrs() {
            if v6.routes(ip, kind) && seen.insert((ip, prefix)) {
                routes.push((ip, prefix, kind));
            }
        }
    }
    let failed = netlink.routes(&routes, TABLE, index)?;
    let direct: Vec<(IpAddr, u8)> = routes.iter().filter(|r| r.2 == RouteKind::Throw).map(|r| (r.0, r.1)).collect();
    crate::killswitch::allow_direct(&direct);
    if failed > 0 {
        eprintln!("{SERVICE}: {failed} of {} rule routes were not added", routes.len());
    }
    // wg-quick's: the tunnel's replies take its mark back (connection tracking), so reverse path
    // filtering checks them against the main table; nothing from outside reaches the TUN's addresses
    // (over the loopback the sites' answers do, from connections `redirect` took)
    // Forwarded DNAT sessions and WAN-originated connections to the gateway keep their reply path.
    let router_prerouting = if router {
        format!("ct status dnat ct direction reply meta mark set {MARK:#x}\n")
    } else { String::new() };
    let router_output = if router {
        format!("chain router_replies {{ type route hook output priority mangle; policy accept; ct direction reply meta mark set {MARK:#x}; }}")
    } else { String::new() };
    let mut spoof = String::new();
    for (ip, _) in addresses {
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        spoof += &format!("\t\tiifname != {{ \"lo\", \"{TUN}\" }} {family} daddr {ip} fib saddr type != local drop\n");
    }
    nft(&format!(
        "table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n\tchain preraw {{\n\t\ttype filter hook prerouting priority raw; policy accept;\n{spoof}\t}}\n\tchain premangle {{\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tct mark {MARK:#x} meta mark set ct mark\n\t\t{router_prerouting}\t}}\n\tchain postmangle {{\n\t\ttype filter hook postrouting priority mangle; policy accept;\n\t\tmeta mark {MARK:#x} ct mark set meta mark\n\t}}\n{router_output}\n}}\n"
    ))?;
    if router {
        for family in if v6.tunnel { &["ipv4", "ipv6"][..] } else { &["ipv4"][..] } {
            let path = format!("/proc/sys/net/{family}/conf/all/forwarding");
            let previous = std::fs::read_to_string(&path).map_err(|e| format!("Router: {path}: {e}"))?;
            if previous.trim() == "0" {
                let saved = data_dir().join(format!("router-{family}-forwarding"));
                std::fs::write(&saved, b"0").map_err(|e| format!("Router: {}: {e}", saved.display()))?;
                std::fs::write(&path, b"1").map_err(|e| format!("Router: {path}: {e}"))?;
            }
        }
    }
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", b"1");
    if std::env::var_os("JIYU_ENGINE_NO_RESOLVED").is_none() {
        run("resolvectl", &["dns", TUN, &DNS_IP.to_string()])?;
        run("resolvectl", &["domain", TUN, "~."])?;
        let _ = run("resolvectl", &["default-route", TUN, "true"]);
    }
    Ok(v6)
}

/// The IPv4 TCP of this host's own sockets that the routes send into the TUN, to `port` of the loopback
/// instead; before any other table's NAT (sing-tun's priority). It goes with up's table.
pub(super) fn redirect(port: u16) -> Result<(), String> {
    nft(&format!(
        "table inet {NFT_TABLE} {{\n\tchain apps {{\n\t\ttype nat hook output priority -148; policy accept;\n\t\toifname \"{TUN}\" meta nfproto ipv4 meta l4proto tcp redirect to :{port}\n\t}}\n}}\n"
    ))
}

impl V6 {
    /// Whether an address gets a route of this kind: IPv6 ones only when the tunnel carries IPv6,
    /// and direct ones (back to the host's table) only when the host has IPv6 of its own.
    pub fn routes(&self, ip: IpAddr, kind: RouteKind) -> bool {
        ip.is_ipv4() || (self.tunnel && (kind != RouteKind::Throw || self.host))
    }
}

/// Undoes up: the rules, the table, the firewall table; the TUN goes with its file. Also what an
/// engine that died left (the marker), at the service's start.
pub fn down() {
    for family in ["ipv4", "ipv6"] {
        let saved = data_dir().join(format!("router-{family}-forwarding"));
        if saved.exists() {
            if let Err(e) = std::fs::write(format!("/proc/sys/net/{family}/conf/all/forwarding"), b"0") {
                eprintln!("{SERVICE}: Router: restore {family} forwarding: {e}");
            } else {
                let _ = std::fs::remove_file(saved);
            }
        }
    }
    super::direct::stop();
    let table = TABLE.to_string();
    for family in ["-4", "-6"] {
        for priority in [PRIORITY, PRIORITY + 1] {
            while run("ip", &[family, "rule", "del", "priority", &priority.to_string()]).is_ok() {}
        }
        let _ = run("ip", &[family, "route", "flush", "table", &table]);
    }
    let _ = nft(&format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n"));
    crate::killswitch::forget_direct();
    let _ = run("ip", &["link", "del", TUN]);
    let _ = std::fs::remove_file(marker());
}

pub fn cleanup_leftovers() {
    if marker().exists() {
        down();
        eprintln!("{SERVICE}: undid the routing a stopped Rust engine left");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// back to the main table: direct
    Throw,
    /// refused: block
    Prohibit,
    /// into the TUN
    Dev,
}

/// rtnetlink, for routes: one at a time as a name resolves, acknowledged before its answer goes back.
pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

const RTM_NEWROUTE: u16 = 24;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 2;

pub(super) fn attr(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend((len as u16).to_ne_bytes());
    buf.extend(kind.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len() + (4 - len % 4) % 4, 0);
}

impl Netlink {
    pub fn open() -> Result<Netlink, String> {
        // SAFETY: a socket call; the fd is owned below
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if raw < 0 {
            return Err(format!("netlink: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: socket returned it
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: bind with a sockaddr_nl of its size
        if unsafe { libc::bind(fd.as_raw_fd(), (&address as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) } < 0 {
            return Err(format!("netlink: {}", std::io::Error::last_os_error()));
        }
        // each route's ack is a message of its own, a failed one carries the request back: room for a
        // batch of them (best effort: FORCE goes past rmem_max as root)
        let size: libc::c_int = 4 << 20;
        // SAFETY: setsockopt with an int
        unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&size as *const libc::c_int).cast(), 4) };
        Ok(Netlink { fd, seq: 1 })
    }

    pub fn index(&self, name: &str) -> Result<u32, String> {
        let name = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
        // SAFETY: a C string for the call
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 { Err(format!("no interface {name:?}")) } else { Ok(index) }
    }

    /// Adds or replaces the routes in table, oif the TUN's index for Dev routes; how many failed.
    pub fn routes(&mut self, routes: &[(IpAddr, u8, RouteKind)], table: u32, oif: u32) -> Result<usize, String> {
        let mut failed = 0;
        for chunk in routes.chunks(64) {
            let mut buf = Vec::with_capacity(chunk.len() * 64);
            for &(ip, prefix, kind) in chunk {
                let start = buf.len();
                self.seq = self.seq.wrapping_add(1);
                buf.extend([0u8; 4]); // length, set below
                buf.extend(RTM_NEWROUTE.to_ne_bytes());
                buf.extend((NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE).to_ne_bytes());
                buf.extend(self.seq.to_ne_bytes());
                buf.extend(0u32.to_ne_bytes());
                let (family, octets) = match ip {
                    IpAddr::V4(v4) => (libc::AF_INET as u8, v4.octets().to_vec()),
                    IpAddr::V6(v6) => (libc::AF_INET6 as u8, v6.octets().to_vec()),
                };
                let (rtype, scope) = match kind {
                    RouteKind::Throw => (9u8, 0u8),    // RTN_THROW, universe
                    RouteKind::Prohibit => (8, 0),      // RTN_PROHIBIT
                    RouteKind::Dev => (1, 253),         // RTN_UNICAST, link
                };
                // rtmsg: family, dst_len, src_len, tos, table (unspec: RTA_TABLE), protocol static, scope, type, flags
                buf.extend([family, prefix, 0, 0, 0, 4, scope, rtype]);
                buf.extend(0u32.to_ne_bytes());
                attr(&mut buf, 1, &octets); // RTA_DST
                attr(&mut buf, 15, &table.to_ne_bytes()); // RTA_TABLE
                if kind == RouteKind::Dev {
                    attr(&mut buf, 4, &oif.to_ne_bytes()); // RTA_OIF
                }
                let len = (buf.len() - start) as u32;
                buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
            }
            // SAFETY: send a buffer we own to the kernel (the socket's peer is the kernel by default)
            if unsafe { libc::send(self.fd.as_raw_fd(), buf.as_ptr().cast(), buf.len(), 0) } < 0 {
                return Err(format!("netlink: {}", std::io::Error::last_os_error()));
            }
            let mut acks = 0;
            let mut reply = vec![0u8; 65536];
            while acks < chunk.len() {
                // SAFETY: receive into a buffer we own
                let n = unsafe { libc::recv(self.fd.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
                if n < 0 {
                    return Err(format!("netlink: {}", std::io::Error::last_os_error()));
                }
                let mut at = 0;
                while at + 16 <= n as usize {
                    let len = u32::from_ne_bytes(reply[at..at + 4].try_into().unwrap()) as usize;
                    let kind = u16::from_ne_bytes(reply[at + 4..at + 6].try_into().unwrap());
                    if len < 16 {
                        break;
                    }
                    if kind == NLMSG_ERROR {
                        acks += 1;
                        let error = i32::from_ne_bytes(reply[at + 16..at + 20].try_into().unwrap());
                        if error != 0 {
                            failed += 1;
                        }
                    }
                    at += (len + 3) & !3;
                }
            }
        }
        Ok(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_routes_only_as_far_as_there_is_ipv6() {
        let (v4, v6): (IpAddr, IpAddr) = ("1.2.3.4".parse().unwrap(), "2001:db8::1".parse().unwrap());
        let none = V6::default();
        assert!(none.routes(v4, RouteKind::Throw) && !none.routes(v6, RouteKind::Dev) && !none.routes(v6, RouteKind::Prohibit));
        let tunnel_only = V6 { tunnel: true, host: false };
        assert!(tunnel_only.routes(v6, RouteKind::Dev) && tunnel_only.routes(v6, RouteKind::Prohibit));
        assert!(!tunnel_only.routes(v6, RouteKind::Throw), "direct IPv6 needs the host's own");
        assert!(V6 { tunnel: true, host: true }.routes(v6, RouteKind::Throw));
    }
}
