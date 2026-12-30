//! The host's side of the engine on Windows: the TUN's address, MTU, DNS server and default route, and nothing else of the host's
//! touched, so that all of it goes with the adapter, whatever ends the engine. The tunnel's own sockets go past it by their interface
//! (`jiyu_net::windows::past`). There is no table for the rules' addresses: with rules every connection comes into the TUN and the
//! engine judges it (`plan`), as on Android.

use super::rules::Rule;
use crate::{SERVICE, data_dir, firewall};
use jiyu_net::windows::{TUN as ADAPTER, interface, sockaddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, IpDadStatePreferred};

pub const TUN: &str = "Jiyu";
pub const TABLE: u32 = 0;
/// The engine's DNS server, on the TUN: the system asks it every name.
pub const DNS_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 53));

/// The lookups that would leave by another network's DNS server, held back while the TUN is up
static DNS_ALONE: Mutex<Option<firewall::DnsAlone>> = Mutex::new(None);

pub fn resolved_runs() -> bool {
    true
}

/// What up found of IPv6: the tunnel carries it, and the host has a way of its own for it.
#[derive(Clone, Copy, Debug, Default)]
pub struct V6 {
    pub tunnel: bool,
    pub host: bool,
}

impl V6 {
    pub fn routes(&self, _: IpAddr, _: RouteKind) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Throw,
    Prohibit,
    Dev,
}

/// Linux's routes for the rules' addresses, which there are none of here.
pub struct Netlink;

impl Netlink {
    pub fn open() -> Result<Netlink, String> {
        Ok(Netlink)
    }

    pub fn index(&self, _: &str) -> Result<u32, String> {
        Ok(0)
    }

    pub fn routes(&mut self, _: &[(IpAddr, u8, RouteKind)], _: u32, _: u32) -> Result<usize, String> {
        Ok(0)
    }
}

fn told(what: &str, code: u32) -> Result<(), String> {
    if code == 0 { Ok(()) } else { Err(format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))) }
}

fn luid() -> Result<NET_LUID_LH, String> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: a GUID and a LUID that live through it
    told("the TUN", unsafe { ConvertInterfaceGuidToLuid(&ADAPTER, &mut luid) })?;
    Ok(luid)
}

/// Changes what the system has of the TUN's IPv4 or IPv6, which it makes a moment after the adapter.
fn change(luid: NET_LUID_LH, family: u16, with: impl Fn(&mut MIB_IPINTERFACE_ROW)) -> Result<(), String> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let mut row = MIB_IPINTERFACE_ROW { Family: family, InterfaceLuid: luid, ..Default::default() };
        // SAFETY: a row with its two keys set
        match unsafe { GetIpInterfaceEntry(&mut row) } {
            0 => {
                with(&mut row);
                // what it gives for IPv4 it does not take back
                if family == AF_INET {
                    row.SitePrefixLength = 0;
                }
                // SAFETY: the row it gave
                return told("the TUN's settings", unsafe { SetIpInterfaceEntry(&mut row) });
            }
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            code => return told("the TUN's settings", code),
        }
    }
}

/// The MTU of the TUN that is up.
pub fn set_mtu(mtu: u16) -> Result<(), String> {
    change(luid()?, AF_INET, |row| row.NlMtu = mtu.into())
}

/// Puts the TUN's addresses, routes and DNS server in place.
pub fn up(addresses: &[(IpAddr, u8)], mtu: u16, _: &[Rule], _: &mut Netlink, router: bool) -> Result<V6, String> {
    let luid = luid()?;
    let tunnel = addresses.iter().any(|a| a.0.is_ipv6());
    for (family, any) in [(AF_INET, true), (AF_INET6, tunnel)] {
        if any {
            let set = change(luid, family, |row| {
                // before every other interface's
                (row.UseAutomaticMetric, row.Metric) = (false, 0);
                // IPv6 has none shorter
                row.NlMtu = if family == AF_INET { mtu.into() } else { u32::from(mtu).max(1280) };
                row.DadTransmits = 0;
                row.ForwardingEnabled = router;
            });
            match set {
                // a host whose IPv6 is off
                Err(e) if family == AF_INET6 => eprintln!("{SERVICE}: no IPv6 in the tunnel: {e}"),
                set => set?,
            }
        }
    }
    let mut v6 = V6::default();
    for &(ip, prefix) in addresses {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: a row to be filled
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        (row.InterfaceLuid, row.Address, row.OnLinkPrefixLength, row.DadState) = (luid, sockaddr(ip), prefix, IpDadStatePreferred);
        // SAFETY: the row filled above
        let made = match unsafe { CreateUnicastIpAddressEntry(&row) } {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            code => told(&format!("the address {ip}"), code),
        };
        match made {
            Err(e) if ip.is_ipv6() => eprintln!("{SERVICE}: no IPv6 in the tunnel: {e}"),
            made => {
                made?;
                v6.tunnel |= ip.is_ipv6();
            }
        }
    }
    v6.host = v6.tunnel && interface(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into()).is_some();
    // the DNS server's own, as another network of this host's (Docker's, WSL's) may have its address
    for (to, prefix) in [(DNS_IP, 32), (Ipv4Addr::UNSPECIFIED.into(), 0), (Ipv6Addr::UNSPECIFIED.into(), 0)] {
        if to.is_ipv6() && !v6.tunnel {
            continue;
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: a row to be filled
        unsafe { InitializeIpForwardEntry(&mut row) };
        (row.InterfaceLuid, row.DestinationPrefix, row.NextHop, row.Metric) = (luid, IP_ADDRESS_PREFIX { Prefix: sockaddr(to), PrefixLength: prefix }, sockaddr(if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }), 0);
        // SAFETY: the row filled above
        match unsafe { CreateIpForwardEntry2(&row) } {
            ERROR_OBJECT_ALREADY_EXISTS => {}
            code => told("the way into the tunnel", code)?,
        }
    }
    let mut server: Vec<u16> = DNS_IP.to_string().encode_utf16().chain([0]).collect();
    let settings = DNS_INTERFACE_SETTINGS { Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: DNS_SETTING_NAMESERVER.into(), NameServer: server.as_mut_ptr(), ..Default::default() };
    // SAFETY: the settings and the text in them live through it
    told("the TUN's DNS server", unsafe { SetInterfaceDnsSettings(ADAPTER, &settings) })?;
    // SAFETY: a LUID is a number, whole
    let number = unsafe { luid.Value };
    crate::killswitch::tunnel_is(number);
    // Windows asks the servers of all its networks at once, and takes the first answer: a leak, and a filter's word
    *DNS_ALONE.lock().unwrap() = Some(firewall::DnsAlone::new(number).map_err(|e| format!("the DNS of the other networks: {e}"))?);
    if jiyu_net::congestion::bbr() || jiyu_net::congestion::fewer_acks() {
        *APPS.lock().unwrap() = firewall::Template::new(Some(number)).ok();
    }
    // what was answered before the tunnel
    let _ = std::process::Command::new("ipconfig").arg("/flushdns").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).status();
    if router {
        forward()?;
    }
    Ok(v6)
}

/// Undoes up: the TUN is closed, and its addresses, routes and DNS server go with it.
pub fn down() {
    super::tun::close();
    DNS_ALONE.lock().unwrap().take();
    APPS.lock().unwrap().take();
    if let Ok(text) = std::fs::read_to_string(forwarded()) {
        for luid in text.lines().filter_map(|l| l.parse().ok()) {
            if let Err(e) = change(NET_LUID_LH { Value: luid }, AF_INET, |row| row.ForwardingEnabled = false) {
                eprintln!("{SERVICE}: Router: {e}");
            }
        }
        let _ = std::fs::remove_file(forwarded());
    }
}

/// What an engine that died left: the TUN went with it.
pub fn cleanup_leftovers() {
    down();
}

/// What the template's numbers are, as this service set them last
static NUMBERS: Mutex<String> = Mutex::new(String::new());
/// The apps' TCP that goes into the TUN
static APPS: Mutex<Option<firewall::Template>> = Mutex::new(None);

/// Has TCP go as the switches BBR and Fewer ACKs say, from now till what it returns is dropped: the tunnel's own, and from `up` on the apps' in
/// it. Linux has a route's `congctl` for the one, and for the other reads at intervals (`roam::Pace`), which do nothing here. None: both are off,
/// or Windows would not.
pub fn sends() -> Option<firewall::Template> {
    let (bbr, fewer) = (jiyu_net::congestion::bbr() && jiyu_net::congestion::kernel_has_bbr(), jiyu_net::congestion::fewer_acks());
    // one ACK for eight packets, or after 10 ms: a connection's first flight, of ten, still has its answer at once
    let numbers = format!("congestionprovider={} {}", if bbr { "bbr2" } else { "cubic" }, if fewer { "delayedackfrequency=8 delayedacktimeout=10" } else { "delayedackfrequency=2 delayedacktimeout=40" });
    let mut there = NUMBERS.lock().unwrap();
    if *there != numbers {
        // it takes a moment, and stays: Windows keeps them for a template that nobody else uses
        let none = std::process::Stdio::null;
        let set = std::process::Command::new("netsh").args(["int", "tcp", "set", "supplemental", "template=internetcustom"]).args(numbers.split(' ')).stdin(none()).stdout(none()).stderr(none()).status();
        if !set.is_ok_and(|s| s.success()) {
            return None;
        }
        *there = numbers;
    }
    if !bbr && !fewer {
        return None;
    }
    firewall::Template::new(None).inspect_err(|e| eprintln!("{SERVICE}: BBR and Fewer ACKs: {e}")).ok()
}

/// Router: the interfaces that did not forward before.
fn forwarded() -> std::path::PathBuf {
    data_dir().join("router-forwarding")
}

/// Has the host's IPv4 interfaces forward what comes to them, into the TUN.
fn forward() -> Result<(), String> {
    let mut table = std::ptr::null_mut();
    // SAFETY: the system makes the table, which is freed below
    told("Router", unsafe { GetIpInterfaceTable(AF_INET, &mut table) })?;
    // SAFETY: as many rows as it says, until it is freed
    let rows = unsafe { std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(), (*table).NumEntries as usize) };
    // SAFETY: a LUID is a number, whole
    let off: Vec<u64> = rows.iter().filter(|row| row.Connected && !row.ForwardingEnabled).map(|row| unsafe { row.InterfaceLuid.Value }).collect();
    // SAFETY: what GetIpInterfaceTable made, once
    unsafe { FreeMibTable(table.cast()) };
    // what is to be undone is known before it is done
    std::fs::write(forwarded(), off.iter().map(|l| format!("{l}\n")).collect::<String>()).map_err(|e| format!("Router: {e}"))?;
    for luid in off {
        change(NET_LUID_LH { Value: luid }, AF_INET, |row| row.ForwardingEnabled = true)?;
    }
    Ok(())
}
