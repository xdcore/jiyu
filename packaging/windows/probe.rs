// What this Windows lets one socket have: BBR, timestamps, fewer ACKs, UDP in batches. `rustc -O probe.rs && probe`
use std::ffi::c_void;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket};

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn socket(family: i32, kind: i32, protocol: i32) -> usize;
    fn connect(s: usize, name: *const c_void, len: i32) -> i32;
    fn setsockopt(s: usize, level: i32, name: i32, value: *const c_void, len: i32) -> i32;
    fn getsockopt(s: usize, level: i32, name: i32, value: *mut c_void, len: *mut i32) -> i32;
    fn WSAIoctl(s: usize, code: u32, i: *const c_void, il: u32, o: *mut c_void, ol: u32, n: *mut u32, a: *mut c_void, b: *mut c_void) -> i32;
    fn WSAGetLastError() -> i32;
}

fn set(s: usize, level: i32, name: i32, value: u32) -> Result<(), i32> {
    if unsafe { setsockopt(s, level, name, (&raw const value).cast(), 4) } == 0 { Ok(()) } else { Err(unsafe { WSAGetLastError() }) }
}

fn get(s: usize, level: i32, name: i32) -> Result<u32, i32> {
    let (mut value, mut len) = (0u32, 4);
    if unsafe { getsockopt(s, level, name, (&raw mut value).cast(), &mut len) } == 0 { Ok(value) } else { Err(unsafe { WSAGetLastError() }) }
}

fn open(before: impl Fn(usize)) -> TcpStream {
    let to = ("github.com", 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap();
    let std::net::SocketAddr::V4(v4) = to else { unreachable!() };
    unsafe {
        let s = socket(2, 1, 6);
        before(s);
        let mut name = [0u8; 16];
        name[0] = 2;
        name[2..4].copy_from_slice(&to.port().to_be_bytes());
        name[4..8].copy_from_slice(&v4.ip().octets());
        assert_eq!(connect(s, name.as_ptr().cast(), 16), 0, "connect: {}", WSAGetLastError());
        TcpStream::from_raw_socket(s as _)
    }
}

/// TCP_INFO_v0's bytes: State, Mss, ConnectionTimeMs, TimestampsEnabled at 16
fn info(tcp: &TcpStream) -> Result<[u8; 88], i32> {
    let (version, mut out, mut n) = (0u32, [0u8; 88], 0);
    let r = unsafe { WSAIoctl(tcp.as_raw_socket() as _, 3623878695, (&raw const version).cast(), 4, out.as_mut_ptr().cast(), 88, &mut n, std::ptr::null_mut(), std::ptr::null_mut()) };
    if r == 0 { Ok(out) } else { Err(unsafe { WSAGetLastError() }) }
}

fn main() {
    if std::env::args().nth(1).is_some() {
        return println!("a new connection's congestion algorithm: {:?}", get(open(|_| {}).as_raw_socket() as _, 6, 12));
    }
    let first = open(|_| {});
    // before std made its own socket nothing had started Winsock: `to_socket_addrs` did
    println!("congestion algorithm of a new connection: {:?}", get(first.as_raw_socket() as _, 6, 12));
    for v in 0..=12 {
        let tcp = open(|s| print!("congestion algorithm {v}: before connect {:?} reads {:?}; ", set(s, 6, 12, v), get(s, 6, 12)));
        let s = tcp.as_raw_socket() as usize;
        println!("after {:?} reads {:?}", set(s, 6, 12, v), get(s, 6, 12));
    }
    for on in [0, 1] {
        let tcp = open(|s| print!("timestamps {on}: {:?}; ", set(s, 6, 10, on)));
        println!("reads {:?}, enabled on the wire: {:?}", get(tcp.as_raw_socket() as _, 6, 10), info(&tcp).map(|i| i[16]));
    }
    // before and after the connect, as a byte and as an int
    let ack = |s: usize, bytes: u32, value: u32| {
        let mut n = 0;
        match unsafe { WSAIoctl(s, 2550136855, (&raw const value).cast(), bytes, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut(), std::ptr::null_mut()) } {
            0 => Ok(()),
            _ => Err(unsafe { WSAGetLastError() }),
        }
    };
    for value in [1, 2, 3, 4, 8, 16, 64, 255] {
        let tcp = open(|s| print!("an ACK for each {value}: before connect {:?} {:?}; ", ack(s, 1, value), ack(s, 4, value)));
        let s = tcp.as_raw_socket() as usize;
        println!("after {:?} {:?}", ack(s, 1, value), ack(s, 4, value));
    }
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    let s = udp.as_raw_socket() as usize;
    println!("UDP in one send: {:?}; in one read: {:?}", set(s, 17, 2, 1200), set(s, 17, 3, 65535));
}
