//! Windows' own firewall (WFP), for three things: the kill switch's block, which stays in the system when the service dies and goes with a
//! restart of the computer, as Linux's table does; while the TUN is up, no lookup by the DNS servers of the other networks; and which TCP
//! goes by the template of `Template`. These two go with the service, whatever ends it. Only what this host's programs open is looked at,
//! as on Linux.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

/// The kill switch's: its sublayer, and each filter by its number after it.
const KILL_SWITCH: u128 = 0x4a697975_6b69_6c6c_8000_000000000000;
const DNS: u128 = 0x4a697975_646e_7300_8000_000000000000;
const TEMPLATE: u128 = 0x4a697975_7463_7000_8000_000000000000;
/// More filters than the kill switch ever had
const MOST: u128 = 64;

/// What the local network is (killswitch.rs `rules`)
const LOCAL: [(&str, u8); 9] = [
    ("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("169.254.0.0", 16), ("224.0.0.0", 4), ("255.255.255.255", 32),
    ("fc00::", 7), ("fe80::", 10), ("ff00::", 8),
];

/// What a filter is of; all of its conditions, any of those of one kind.
enum When<'a> {
    Loopback,
    NotLoopback,
    Program(&'a Path),
    /// by its LUID
    Interface(u64),
    Net(IpAddr, u8),
    Protocol(u8),
    Port(u16),
}

/// What is done with what a filter is of.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Pass,
    Block,
    /// its TCP goes by this one of Windows' templates
    Template(u64),
}

fn told(code: u32) -> Result<(), String> {
    if code == 0 { Ok(()) } else { Err(format!("Windows' firewall: {} ({code:#x})", std::io::Error::from_raw_os_error(code as i32))) }
}

struct Engine(HANDLE);

// SAFETY: the engine's handle may be used by any thread (fwpmu.h)
unsafe impl Send for Engine {}
// SAFETY: as above
unsafe impl Sync for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: this value's own handle, once
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

impl Engine {
    /// `dynamic`: what is added goes when this does.
    fn open(dynamic: bool) -> Result<Engine, String> {
        let session = FWPM_SESSION0 { flags: if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 }, ..Default::default() };
        let mut engine = std::ptr::null_mut();
        // SAFETY: a session that lives through it, and a handle to write to
        told(unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine) })?;
        Ok(Engine(engine))
    }

    /// All that `work` changes at once, or nothing.
    fn at_once(&self, work: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        // SAFETY: an open engine, here and below
        told(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        match work() {
            Ok(()) => told(unsafe { FwpmTransactionCommit0(self.0) }),
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    fn sublayer(&self, of: u128) -> Result<(), String> {
        let mut name = wide("Jiyu");
        let sublayer = FWPM_SUBLAYER0 { subLayerKey: GUID::from_u128(of), displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: std::ptr::null_mut() }, weight: u16::MAX, ..Default::default() };
        // SAFETY: the sublayer and its name live through it
        told(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, std::ptr::null_mut()) })
    }

    /// Takes a sublayer and its filters away, where they are there.
    fn remove(&self, of: u128) -> Result<(), String> {
        let gone = |code: u32, not_there: i32| if code == not_there as u32 { Ok(()) } else { told(code) };
        for i in 1..=MOST {
            // SAFETY: a key that lives through it, here and below
            gone(unsafe { FwpmFilterDeleteByKey0(self.0, &GUID::from_u128(of + i)) }, FWP_E_FILTER_NOT_FOUND)?;
        }
        gone(unsafe { FwpmSubLayerDeleteByKey0(self.0, &GUID::from_u128(of)) }, FWP_E_SUBLAYER_NOT_FOUND)
    }

    /// The next filter of the sublayer `of`, on the connections of both families, or of its address' own.
    fn filter(&self, of: u128, number: &mut u128, then: Then, when: &[When]) -> Result<(), String> {
        // what the conditions point to, in place till the filter is added
        let (mut blobs, mut numbers, mut v4s, mut v6s) = (vec![], vec![], vec![], vec![]);
        let mut conditions = vec![];
        let mut family = None;
        for one in when {
            let (field, how, kind, value) = match *one {
                When::Loopback => (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK }),
                When::NotLoopback => (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_NONE_SET, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK }),
                When::Program(path) => {
                    let mut blob = std::ptr::null_mut();
                    // SAFETY: a path that ends in a zero; what it makes is freed below
                    told(unsafe { FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob) }).map_err(|e| format!("{}: {e}", path.display()))?;
                    blobs.push(blob);
                    (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: blob })
                }
                When::Interface(luid) => {
                    numbers.push(Box::new(luid));
                    (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &raw mut **numbers.last_mut().expect("just put there") })
                }
                When::Net(IpAddr::V4(ip), prefix) => {
                    family = Some(4);
                    v4s.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: ip.into(), mask: u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0) }));
                    (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: &raw mut **v4s.last_mut().expect("just put there") })
                }
                When::Net(IpAddr::V6(ip), prefix) => {
                    family = Some(6);
                    v6s.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: prefix }));
                    (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: &raw mut **v6s.last_mut().expect("just put there") })
                }
                When::Protocol(number) => (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: number }),
                When::Port(port) => (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port }),
            };
            conditions.push(FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: how, conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } });
        }
        let mut name = wide("Jiyu");
        let mut added = Ok(());
        for (layer, of_family) in [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 4), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 6)] {
            if added.is_err() || family.is_some_and(|f| f != of_family) {
                continue;
            }
            *number += 1;
            let callout = if of_family == 4 { FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4 } else { FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V6 };
            let (kind, sublayer, context) = match then {
                Then::Pass => (FWP_ACTION_PERMIT, GUID::from_u128(of), 0),
                Then::Block => (FWP_ACTION_BLOCK, GUID::from_u128(of), 0),
                Then::Template(which) => (FWP_ACTION_CALLOUT_TERMINATING, FWPM_SUBLAYER_TCP_TEMPLATES, which),
            };
            let filter = FWPM_FILTER0 {
                filterKey: GUID::from_u128(of + *number),
                displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: std::ptr::null_mut() },
                layerKey: layer,
                subLayerKey: sublayer,
                // what passes is looked at before what blocks
                weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: if then == Then::Block { 0 } else { 15 } } },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 { r#type: kind, Anonymous: FWPM_ACTION0_0 { calloutKey: if let Then::Template(_) = then { callout } else { GUID::from_u128(0) } } },
                Anonymous: FWPM_FILTER0_0 { rawContext: context },
                ..Default::default()
            };
            // SAFETY: the filter and all it points to live through it
            added = told(unsafe { FwpmFilterAdd0(self.0, &filter, std::ptr::null_mut(), std::ptr::null_mut()) });
        }
        for mut blob in blobs {
            // SAFETY: what FwpmGetAppIdFromFileName0 made, once
            unsafe { FwpmFreeMemory0((&raw mut blob).cast()) };
        }
        added
    }
}

/// The app and this service, which the block and the DNS's do not hold back.
fn own(app: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let service = std::env::current_exe().map_err(|e| e.to_string())?;
    let app = app.map_or_else(|| service.with_file_name("jiyu.exe"), Path::to_path_buf);
    // one that is not there has no name in the firewall
    Ok([service, app].into_iter().filter(|p| p.exists()).collect())
}

/// Blocks all but this host, the local network, the tunnel, the app and this service.
// shortcut: Proton's CAPTCHA is WebView2's own program, which is held back too while the VPN is down
pub fn block(app: &Path, tunnel: Option<u64>) -> Result<(), String> {
    let engine = Engine::open(false)?;
    engine.at_once(|| {
        engine.remove(KILL_SWITCH)?;
        engine.sublayer(KILL_SWITCH)?;
        let mut number = 0;
        let mut pass = |when: &[When]| engine.filter(KILL_SWITCH, &mut number, Then::Pass, when);
        pass(&[When::Loopback])?;
        for program in own(Some(app))? {
            pass(&[When::Program(&program)])?;
        }
        if let Some(luid) = tunnel {
            pass(&[When::Interface(luid)])?;
        }
        for (net, prefix) in LOCAL {
            pass(&[When::Net(net.parse().expect("an address of ours"), prefix)])?;
        }
        engine.filter(KILL_SWITCH, &mut number, Then::Block, &[])
    })
}

/// Lifts the block, if there is one.
pub fn unblock() -> Result<(), String> {
    let engine = Engine::open(false)?;
    engine.at_once(|| engine.remove(KILL_SWITCH))
}

/// While it lives, lookups go by the TUN alone, but for this service's and the app's own.
pub struct DnsAlone(#[allow(dead_code)] Engine);

impl DnsAlone {
    pub fn new(tunnel: u64) -> Result<DnsAlone, String> {
        let engine = Engine::open(true)?;
        engine.at_once(|| {
            engine.sublayer(DNS)?;
            let mut number = 0;
            engine.filter(DNS, &mut number, Then::Pass, &[When::Loopback])?;
            engine.filter(DNS, &mut number, Then::Pass, &[When::Interface(tunnel)])?;
            for program in own(None)? {
                engine.filter(DNS, &mut number, Then::Pass, &[When::Program(&program)])?;
            }
            engine.filter(DNS, &mut number, Then::Block, &[When::Port(53), When::Protocol(6), When::Protocol(17)])
        })?;
        Ok(DnsAlone(engine))
    }
}

/// While it lives, TCP goes by a template that Windows has for whoever wants one, whose numbers are set for the switches BBR and Fewer ACKs
/// (`wg::net`): the tunnels' own, which this service opens, or all that goes into the tunnel. This host's own programs among themselves and
/// the local network's are left alone: Windows' BBR stalls some of them.
pub struct Template(#[allow(dead_code)] Engine);

/// InternetCustom, as NetTCPIP's `SettingName` counts them
const CUSTOM: u64 = 4;

impl Template {
    pub fn new(tunnel: Option<u64>) -> Result<Template, String> {
        Template::of(tunnel, CUSTOM)
    }

    fn of(tunnel: Option<u64>, which: u64) -> Result<Template, String> {
        let engine = Engine::open(true)?;
        let service = std::env::current_exe().map_err(|e| e.to_string())?;
        // each has its own numbers, as both may be there
        let mut number = if tunnel.is_some() { 2 } else { 0 };
        engine.at_once(|| match tunnel {
            Some(luid) => engine.filter(TEMPLATE, &mut number, Then::Template(which), &[When::Interface(luid)]),
            None => engine.filter(TEMPLATE, &mut number, Then::Template(which), &[When::Program(&service), When::NotLoopback]),
        })?;
        Ok(Template(engine))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Windows' own filters of its TCP templates are, and which of ours has the effect, on what goes out and on this host's own.
    #[test]
    #[ignore = "an administrator, a computer to throw away"]
    fn templates() {
        use jiyu_net::windows::get;
        let guid = |g: GUID| format!("{:08x}-{:04x}-{:04x}-{:02x?}", g.data1, g.data2, g.data3, g.data4);
        let netsh = |line: &str| {
            let began = std::time::Instant::now();
            let said = std::process::Command::new("netsh").args(["int", "tcp"]).args(line.split(' ')).output().unwrap().stdout;
            println!("netsh {line}: {} in {:?}", String::from_utf8_lossy(&said).trim(), began.elapsed());
        };
        netsh("set supplemental template=internetcustom congestionprovider=bbr2 delayedackfrequency=8 delayedacktimeout=10");
        for (i, name) in ["internet", "datacenter", "compat", "datacentercustom", "internetcustom", "automatic"].into_iter().enumerate() {
            netsh(&format!("add supplementalsubnet template={name} family=ipv4 address=203.0.{i}.0/24"));
        }
        {
            let engine = Engine::open(true).unwrap();
            let (mut all, mut entries, mut many) = (std::ptr::null_mut(), std::ptr::null_mut(), 0);
            // SAFETY: an open engine, and the list it makes, read while it is there
            unsafe {
                told(FwpmFilterCreateEnumHandle0(engine.0, std::ptr::null(), &mut all)).unwrap();
                told(FwpmFilterEnum0(engine.0, all, 100_000, &mut entries, &mut many)).unwrap();
                for filter in std::slice::from_raw_parts(entries, many as usize).iter().map(|f| &**f) {
                    if guid(filter.subLayerKey) == guid(FWPM_SUBLAYER_TCP_TEMPLATES) {
                        let to = (0..filter.numFilterConditions as usize).map(|i| &*filter.filterCondition.add(i)).map(|c| {
                            let value = if c.conditionValue.r#type == FWP_V4_ADDR_MASK { format!("{:08x}", (*c.conditionValue.Anonymous.v4AddrMask).addr) } else { format!("type {}", c.conditionValue.r#type) };
                            format!("{} {value}", guid(c.fieldKey))
                        }).collect::<Vec<_>>();
                        println!("a filter: layer {} action {:#x} callout {} context {:#x} flags {:#x} weight {} of {to:?}", guid(filter.layerKey), filter.action.r#type, guid(filter.action.Anonymous.calloutKey), filter.Anonymous.rawContext, filter.flags, filter.weight.r#type);
                    }
                }
            }
        }
        for i in 0..6 {
            netsh(&format!("delete supplementalsubnet family=ipv4 address=203.0.{i}.0/24"));
        }
        let by = |to: &str| TcpStream::connect(to).map(|tcp| get(jiyu_net::fd::AsRawFd::as_raw_fd(&tcp), 6, 12));
        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let here = here.local_addr().unwrap().to_string();
        println!("with none: out by {:?}, here by {:?}", by("1.1.1.1:443"), by(&here));
        for which in 0..12 {
            match Template::of(None, which) {
                Ok(_there) => println!("our filter {which}: out by {:?}, here by {:?}", by("1.1.1.1:443"), by(&here)),
                Err(e) => println!("our filter {which}: {e}"),
            }
        }
        println!("after them: out by {:?}", by("1.1.1.1:443"));
    }
    use std::net::{TcpStream, UdpSocket};
    use std::time::Duration;

    /// The block of another program than this one holds this one back, and not from this host; lifted, it is as before.
    #[test]
    #[ignore = "an administrator, a network"]
    fn holds_back_and_lets_go() {
        let opens = || TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), Duration::from_secs(4)).map(drop);
        opens().expect("no network to test on");
        let engine = Engine::open(true).unwrap();
        let mut number = 0;
        engine.at_once(|| {
            engine.sublayer(KILL_SWITCH + 1000)?;
            engine.filter(KILL_SWITCH + 1000, &mut number, Then::Pass, &[When::Loopback])?;
            engine.filter(KILL_SWITCH + 1000, &mut number, Then::Block, &[])
        }).unwrap();
        assert!(opens().is_err(), "not held back");
        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        TcpStream::connect(here.local_addr().unwrap()).unwrap();
        drop(engine);
        opens().expect("still held back");
        // the real one lets this program through, as the service
        block(Path::new("C:\\Windows\\System32\\notepad.exe"), None).unwrap();
        let own = opens();
        unblock().unwrap();
        own.expect("the service is held back");
        unblock().expect("nothing there to lift");
        // a lookup past the TUN, which there is none of, by this program: its own go through
        let alone = DnsAlone::new(1).unwrap();
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.send_to(&[0; 12], "1.1.1.1:53").unwrap();
        drop(alone);
    }
}
