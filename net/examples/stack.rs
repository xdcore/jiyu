//! The user-space TCP stack on a TUN as Android has it, with this kernel's TCP in the place of its apps: `service/tests/stack.sh`.
//! `serve TUN MTU`: takes every connection the TUN gives, itself (`site`) or with DIRECT=an address as a relay to one there.
//! `site`: what a connection gets says its port: 1 bytes for ever, 2 takes them, 3 an echo, 4 as many MB a second as its address
//! ends in, 5 100 KB and then nothing, 6 so many as it asks for, 7 says how many came. `drive PID`: asks for them through the TUN,
//! with what the process PID spent on each.
//! `check HOW MANY`: so many connections, of every size and both ways at once, with every byte looked at (port 8).
//! `far TUN`: the stack in a tunnel, to the site behind the TUN, on a line of RTT= ms, RATE= MB a second, which loses LOSS= % and has
//! QUEUE= ms of room; TOGETHER= so many are lost at a time, LATE= % come 8 ms later than those behind them, MANY= at once. `bridge TUN TUN`: that line alone, for `ask`, which does the same with the kernel's TCP.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// The TUN of this name, as Android gives one: packets without a header of their own, nothing left to the kernel.
fn tun(name: &str) -> OwnedFd {
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    assert!(fd >= 0, "/dev/net/tun: {}", std::io::Error::last_os_error());
    let mut ask = unsafe { std::mem::zeroed::<libc::ifreq>() };
    name.bytes().zip(&mut ask.ifr_name).for_each(|(b, to)| *to = b as libc::c_char);
    ask.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    assert!(unsafe { libc::ioctl(fd, libc::TUNSETIFF, &ask) } >= 0, "{name}: {}", std::io::Error::last_os_error());
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// What is at `at` in the stream of this seed.
fn fill(seed: u64, at: u64, to: &mut [u8]) {
    for (i, b) in to.iter_mut().enumerate() {
        let at = at + i as u64;
        *b = ((seed ^ (at / 8)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (8 * (at % 8))) as u8;
    }
}

fn chance(seed: &mut u64, most: u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (*seed >> 33) % most.max(1)
}

/// Sends one stream whole and takes another at the same time, in pieces of any size and with rests; every byte is looked at.
async fn both(io: impl AsyncRead + AsyncWrite + Unpin, (seed, len): (u64, u64), (theirs, all): (u64, u64)) -> std::io::Result<()> {
    let (mut r, mut w) = tokio::io::split(io);
    let send = async {
        let (mut at, mut dice, mut buf) = (0, seed ^ 5, vec![0; 100_000]);
        while at < len {
            let n = (1 + chance(&mut dice, 100_000)).min(len - at) as usize;
            fill(seed, at, &mut buf[..n]);
            w.write_all(&buf[..n]).await?;
            at += n as u64;
            if chance(&mut dice, 20) == 0 { tokio::time::sleep(Duration::from_millis(chance(&mut dice, 60))).await }
        }
        w.shutdown().await
    };
    let take = async {
        let (mut at, mut dice, mut buf, mut right) = (0, theirs ^ 9, vec![0; 70_000], vec![0; 70_000]);
        loop {
            let most = 1 + chance(&mut dice, 70_000) as usize;
            let n = r.read(&mut buf[..most]).await?;
            if n == 0 { break }
            fill(theirs, at, &mut right[..n]);
            assert!(buf[..n] == right[..n], "BAD bytes after {at}");
            at += n as u64;
            if chance(&mut dice, 20) == 0 { tokio::time::sleep(Duration::from_millis(chance(&mut dice, 60))).await }
        }
        if at == all { Ok(()) } else { Err(std::io::Error::other(format!("{at} bytes of {all}"))) }
    };
    tokio::try_join!(send, take).map(drop)
}

/// Connections of every size, some given up in the middle.
async fn check<S: AsyncRead + AsyncWrite + Unpin>(many: u64, open: impl AsyncFn(u16) -> S) {
    let began = Instant::now();
    let done: Vec<bool> = futures_util::StreamExt::collect(futures_util::StreamExt::buffer_unordered(futures_util::stream::iter((0..many).map(async |i| {
        let mut dice = i * 7919 + number("SEED", 1.0) as u64;
        chance(&mut dice, 9);
        let mut size = || { let most = [1, 100, 5_000, 70_000, 400_000, 3_000_000][chance(&mut dice, 6) as usize]; chance(&mut dice, most) };
        let (up, down) = (size(), size());
        let mut io = open(8).await;
        for word in [i, up, down] { io.write_u64(word).await.unwrap() }
        if i % 9 == 8 {
            // gone in the middle, with bytes nobody read
            let mut some = vec![0; (down / 2) as usize];
            let _ = io.read_exact(&mut some).await;
            return true;
        }
        match tokio::time::timeout(Duration::from_secs(90), both(io, (i, up), (!i, down))).await {
            Ok(Ok(())) => true,
            other => { say(&format!("BAD connection {i}, {up} up and {down} down: {other:?}")); false }
        }
    })), number("AT", 60.0) as usize)).await;
    say(&format!("{} of {many} connections right, in {:.1} s", done.iter().filter(|d| **d).count(), began.elapsed().as_secs_f64()));
}

async fn site(mut io: impl AsyncRead + AsyncWrite + Unpin, to: SocketAddr) -> std::io::Result<()> {
    static SAYS: [u8; 1 << 16] = [7; 1 << 16];
    let mut buf = vec![0; if to.port() == 2 { 1 << 16 } else { 16 }];
    match to.port() {
        1 => loop { io.write_all(&SAYS).await? },
        2 => while io.read(&mut buf).await? > 0 {},
        3 => while let n @ 1.. = io.read(&mut buf).await? { io.write_all(&buf[..n]).await? },
        4 => {
            let std::net::IpAddr::V4(ip) = to.ip() else { return Ok(()) };
            // a TLS record at a time, as they come from a proxy
            let (each, began, mut sent) = (16 << 10, Instant::now(), 0u64);
            loop {
                let due = Duration::from_micros(sent / u64::from(ip.octets()[3]).max(1));
                tokio::time::sleep_until((began + due).into()).await;
                io.write_all(&SAYS[..each]).await?;
                sent += each as u64;
            }
        }
        6 => {
            let mut left = io.read_u64().await? as usize;
            while left > 0 {
                left -= io.write(&SAYS[..left.min(SAYS.len())]).await?;
            }
        }
        7 => {
            let (mut all, mut buf) = (0, vec![0; 1 << 16]);
            while let n @ 1.. = io.read(&mut buf).await? { all += n as u64 }
            io.write_u64(all).await?;
        }
        8 => {
            let (seed, theirs, ours) = (io.read_u64().await?, io.read_u64().await?, io.read_u64().await?);
            if let Err(e) = both(io, (!seed, ours), (seed, theirs)).await && seed % 9 != 8 { say(&format!("BAD end of {seed}: {e}")) }
        }
        _ => {
            io.write_all(&SAYS).await?;
            io.write_all(&SAYS[..34_464]).await?;
            while io.read(&mut buf).await? > 0 {}
        }
    }
    Ok(())
}

fn say(what: &str) {
    println!("{what}");
    let _ = std::io::stdout().flush();
}

async fn serve(name: &str, mtu: u16) {
    let direct = std::env::var("DIRECT").ok();
    let tun = jiyu_net::stack::Tun::new(tun(name)).unwrap();
    say("ready");
    jiyu_net::stack::run(&tun, mtu, |mut stream, _, to| {
        let direct = direct.clone();
        tokio::spawn(async move {
            let Some(at) = direct else { return drop(site(stream, to).await) };
            // as of whom the site is asked: the address says the rate
            let Ok(mut out) = tokio::net::TcpStream::connect(SocketAddr::new(if at == "there" { to.ip() } else { at.parse().unwrap() }, to.port())).await else { return };
            let _ = out.set_nodelay(true);
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut out, 1 << 16, 1 << 16).await;
        });
    }, |_| {}, |_, _| {}).await.unwrap();
}

fn number(name: &str, default: f64) -> f64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

/// One way of a line: a packet waits for those before it, then for the distance; some are lost, and those the queue has no room for.
async fn line(name: &str, mut from: mpsc::Receiver<Vec<u8>>, mut to: impl FnMut(Vec<u8>)) {
    let (rate, far, loss, room) = (number("RATE", 12.5) * 1e6, number("RTT", 100.0) / 2e3, number("LOSS", 0.0) / 100.0, number("QUEUE", 100.0) / 1e3);
    let (together, late, twice) = (number("TOGETHER", 1.0), number("LATE", 0.0) / 100.0, number("TWICE", 0.0) / 100.0);
    let (mut way, mut free, mut seed, mut losing) = (std::collections::BTreeMap::new(), Instant::now(), number("SEED", 1.0) as u64, 0.0);
    let mut draw = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as f64 / (1u64 << 31) as f64
    };
    let (mut n, tell, mut told, mut said) = (0u64, number("TELL", 0.0), Instant::now(), (0.0, 0, 0, 0.0f64));
    loop {
        if tell > 0.0 && told.elapsed().as_secs_f64() > tell {
            eprintln!("{name} {:5.2} MB/s, {} lost, {} without room, the queue {:.0} ms", said.0 / 1e6 / told.elapsed().as_secs_f64(), said.1, said.2, said.3 * 1e3);
            (told, said) = (Instant::now(), (0.0, 0, 0, 0.0));
        }
        let next = way.first_key_value().map(|((at, _), _): (&(Instant, u64), &Vec<u8>)| *at);
        tokio::select! {
            packet = from.recv() => {
                let Some(packet) = packet else { return };
                let now = Instant::now();
                free = free.max(now);
                if losing <= 0.0 && draw() < loss / together { losing = together }
                losing -= 1.0;
                let queue = (free - now).as_secs_f64();
                said.3 = said.3.max(queue);
                if losing >= 0.0 { said.1 += 1; continue }
                if queue > room { said.2 += 1; continue }
                said.0 += packet.len() as f64;
                free += Duration::from_secs_f64(packet.len() as f64 / rate);
                n += 1;
                let more = if draw() < late { 0.008 } else { 0.0 };
                if draw() < twice { way.insert((free + Duration::from_secs_f64(far + 0.003), u64::MAX - n), packet.clone()); }
                way.insert((free + Duration::from_secs_f64(far + more), n), packet);
            }
            () = async { match next { Some(at) => tokio::time::sleep_until(at.into()).await, None => std::future::pending().await } } => {
                let now = Instant::now();
                while way.first_key_value().is_some_and(|((at, _), _)| *at <= now) { to(way.pop_first().unwrap().1) }
            }
        }
    }
}

/// A TUN's packets as a channel's, and back.
fn ends(name: &str) -> (Arc<jiyu_net::stack::Tun>, mpsc::Receiver<Vec<u8>>) {
    let tun = Arc::new(jiyu_net::stack::Tun::new(tun(name)).unwrap());
    let (send, receive) = mpsc::channel(1 << 16);
    let from = tun.clone();
    tokio::spawn(async move {
        let mut packet = vec![0; 65535];
        while let Ok(n) = from.read(&mut packet).await { let _ = send.send(packet[..n].to_vec()).await; }
    });
    (tun, receive)
}

/// What is timed on such a line: a page, a download and an upload.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(name: &str, open: impl AsyncFn(u16) -> S) {
    let mb = number("MB", 5.0);
    let mut said = String::new();
    for (what, port, size) in [("100 KB", 6, 100_000), ("down", 6, (mb * 1e6) as usize), ("up", 7, (mb * 1e6) as usize)] {
        let began = Instant::now();
        let done = tokio::time::timeout(Duration::from_secs(40), futures_util::future::join_all((0..number("MANY", 1.0) as usize).map(async |_| {
            let mut io = open(port).await;
            let mut buf = vec![7; 1 << 16];
            let mut left = size;
            if port == 6 {
                io.write_u64(size as u64).await.unwrap();
                while left > 0 { left -= io.read(&mut buf).await.unwrap() }
            } else {
                while left > 0 { left -= io.write(&buf[..left.min(1 << 16)]).await.unwrap() }
                io.shutdown().await.unwrap();
                assert_eq!(io.read_u64().await.unwrap(), size as u64);
            }
        }))).await;
        let took = began.elapsed().as_secs_f64();
        said += &match (what, done) { (_, Err(_)) => format!("  {what} not in 40 s"), ("100 KB", _) => format!("  {what} in {:4.0} ms", took * 1e3), _ => format!("  {what} {:6.2} MB/s", number("MANY", 1.0) * size as f64 / 1e6 / took) };
    }
    say(&format!("{name:<12}{said}"));
}

/// Small things one after another, each on a connection of its own: how long half of them take, and nine of ten.
async fn small<S: AsyncRead + AsyncWrite + Unpin>(name: &str, open: impl AsyncFn(u16) -> S) {
    let mut said = String::new();
    for (what, port, size) in [("1 KB up", 7, 1000), ("30 KB up", 7, 30_000), ("30 KB down", 6, 30_000)] {
        let mut took: Vec<f64> = futures_util::future::join_all((0..number("TIMES", 100.0) as u64).map(async |i| {
            // not all at once: the line is not what holds them
            tokio::time::sleep(Duration::from_millis(i * 60)).await;
            let began = Instant::now();
            let mut io = open(port).await;
            if port == 6 {
                io.write_u64(size as u64).await.unwrap();
                io.read_exact(&mut vec![0; size]).await.unwrap();
            } else {
                io.write_all(&vec![7; size]).await.unwrap();
                io.shutdown().await.unwrap();
                io.read_u64().await.unwrap();
            }
            began.elapsed().as_secs_f64() * 1e3
        })).await;
        took.sort_by(f64::total_cmp);
        let at = |part: f64| took[(took.len() as f64 * part) as usize];
        said += &format!("  {what} {:4.0} {:5.0} {:5.0}", at(0.5), at(0.9), at(0.98));
    }
    say(&format!("{name:<12}{said}"));
}

/// Two stacks with nothing between them: what 100 MB in a tunnel cost both.
async fn pair() {
    let ((a_out, b_in), (b_out, a_in)) = (mpsc::channel(jiyu_net::stack::PACKET_QUEUE), mpsc::channel(jiyu_net::stack::PACKET_QUEUE));
    let (a, b): (std::net::IpAddr, std::net::IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
    let (one, other) = (jiyu_net::stack::Stack::new(&[(a, 32)], 1280, b, a_out, a_in), jiyu_net::stack::Stack::new(&[(b, 32)], 1280, a, b_out, b_in));
    let door = other.listen(80).unwrap();
    let mut io = one.connect(SocketAddr::new(b, 80)).await.unwrap();
    let mut there = door.await.unwrap();
    let all = 1u64 << 30;
    let (began, before) = (Instant::now(), spent("self"));
    let send = async { let buf = vec![7; 1 << 16]; for _ in 0..all >> 16 { io.write_all(&buf).await.unwrap() } };
    let take = async { let (mut buf, mut left) = (vec![0; 1 << 16], all); while left > 0 { left -= there.read(&mut buf).await.unwrap() as u64 } };
    tokio::join!(send, take);
    say(&format!("{:.0} MB/s, {:.1} ms per 100 MB", all as f64 / 1e6 / began.elapsed().as_secs_f64(), (spent("self").0 - before.0) as f64 / 1e6 / (all as f64 / 1e8)));
}

async fn far(name: &str) {
    let made = Instant::now();
    let (tun, came) = ends(name);
    let (out, went) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
    let (back, incoming) = mpsc::channel(jiyu_net::stack::PACKET_QUEUE);
    tokio::spawn(line("up", went, move |packet| drop(tun.write(&packet, &[]))));
    tokio::spawn(line("down", came, move |packet| drop(back.try_send(packet))));
    let stack = jiyu_net::stack::Stack::new(&[("10.2.0.2".parse().unwrap(), 32)], number("MTU", 1280.0) as u16, "10.2.0.1".parse().unwrap(), out, incoming);
    // the other end is made meanwhile
    tokio::time::sleep_until((made + Duration::from_millis(400)).into()).await;
    let name = std::env::var("NAME").unwrap_or("ours".into());
    let open = async |port| stack.connect(SocketAddr::new("172.19.0.1".parse().unwrap(), port)).await.unwrap();
    if number("CHECK", 0.0) > 0.0 { check(number("CHECK", 0.0) as u64, open).await } else if number("SMALL", 0.0) > 0.0 { small(&name, open).await } else { ask(&name, open).await }
}

/// What a process has spent: its processor time in ns, how often it slept, its memory in KB.
#[derive(Clone, Copy)]
struct Spent(u64, u64, u64);

fn spent(pid: &str) -> Spent {
    let mut all = Spent(0, 0, 0);
    let number = |text: &str, name: &str| text.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0);
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap().flatten() {
        let read = |file: &str| std::fs::read_to_string(task.path().join(file)).unwrap_or_default();
        all.0 += read("schedstat").split(' ').next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        all.1 += number(&read("status"), "voluntary_ctxt_switches:");
    }
    all.2 = number(&std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap(), "RssAnon:");
    all
}

fn open(at: &str) -> TcpStream {
    let io = TcpStream::connect(at).unwrap_or_else(|e| panic!("{at}: {e}"));
    io.set_nodelay(true).unwrap();
    io
}

/// `streams` at once to `at`, each reading or writing for a while: MB a second, what 100 MB cost, how often the process slept for one.
fn flood(pid: &str, name: &str, at: &str, streams: usize, up: bool) {
    let (moved, over) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let threads: Vec<_> = (0..streams).map(|_| {
        let (mut io, moved, over) = (open(at), moved.clone(), over.clone());
        std::thread::spawn(move || {
            let mut buf = vec![7; 1 << 17];
            while !over.load(Relaxed) && let Ok(n @ 1..) = if up { io.write(&buf) } else { io.read(&mut buf) } {
                moved.fetch_add(n as u64, Relaxed);
            }
        })
    }).collect();
    std::thread::sleep(Duration::from_millis(300));
    let (began, before, at_first) = (Instant::now(), spent(pid), moved.load(Relaxed));
    std::thread::sleep(Duration::from_millis(std::env::var("MS").map_or(1500, |v| v.parse().unwrap())));
    let (after, all, took) = (spent(pid), (moved.load(Relaxed) - at_first) as f64 / 1e6, began.elapsed().as_secs_f64());
    over.store(true, Relaxed);
    threads.into_iter().for_each(|t| drop(t.join()));
    say(&format!("{name:<34} {:>7.0} MB/s {:>6.1} ms per 100 MB {:>7.1} sleeps per MB", all / took, (after.0 - before.0) as f64 / 1e4 / all, (after.1 - before.1) as f64 / all));
}

fn drive(pid: &str) {
    let wants = |name: &str| std::env::var("ONLY").map_or(true, |o| o.split(',').any(|o| name.contains(o)));
    let begin = spent(pid).2;
    let run = |name: &str, at: &str, streams, up| if wants(name) { flood(pid, name, at, streams, up) };
    run("down, one stream", "10.9.0.1:1", 1, false);
    run("up, one stream", "10.9.0.1:2", 1, true);
    run("down, 8 streams", "10.9.0.1:1", 8, false);
    run("up, 8 streams", "10.9.0.1:2", 8, true);
    run("line of 100 Mbit, one stream", "10.9.0.12:4", 1, false);
    run("line of 500 Mbit, one stream", "10.9.0.62:4", 1, false);
    if wants("back and forth") {
        let (mut io, mut took, before) = (open("10.9.0.1:3"), vec![], spent(pid));
        for _ in 0..5000 {
            let began = Instant::now();
            io.write_all(b"x").unwrap();
            io.read_exact(&mut [0]).unwrap();
            took.push(began.elapsed().as_nanos() as f64 / 1e3);
        }
        took.sort_by(f64::total_cmp);
        say(&format!("{:<34} {:>7.1} us, of 100 the slowest {:.1} us, {:.1} us of processor", "back and forth, a byte", took[2500], took[4950], (spent(pid).0 - before.0) as f64 / 5e6));
    }
    if wants("beside") {
        let over = Arc::new(AtomicBool::new(false));
        let loads: Vec<_> = (0..8).map(|_| { let (mut io, over) = (open("10.9.0.1:1"), over.clone()); std::thread::spawn(move || { let mut buf = vec![0; 1 << 17]; while !over.load(Relaxed) && io.read(&mut buf).is_ok_and(|n| n > 0) {} }) }).collect();
        std::thread::sleep(Duration::from_millis(200));
        let (mut io, mut took) = (open("10.9.0.1:3"), vec![]);
        for _ in 0..2000 {
            let began = Instant::now();
            io.write_all(b"x").unwrap();
            io.read_exact(&mut [0]).unwrap();
            took.push(began.elapsed().as_nanos() as f64 / 1e3);
        }
        over.store(true, Relaxed);
        loads.into_iter().for_each(|t| drop(t.join()));
        took.sort_by(f64::total_cmp);
        say(&format!("{:<34} {:>7.0} us, of 100 the slowest {:.0} us, the worst {:.0}", "a byte beside 8 downloads", took[1000], took[1980], took[1999]));
    }
    if wants("burst") {
        let began = Instant::now();
        let threads: Vec<_> = (0..1000).map(|_| std::thread::Builder::new().stack_size(1 << 16).spawn(move || {
            let mut io = open("10.9.0.1:3");
            io.write_all(b"x").unwrap();
            io.read_exact(&mut [0]).unwrap();
            began.elapsed().as_secs_f64() * 1e3
        }).unwrap()).collect();
        let mut took: Vec<f64> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        took.sort_by(f64::total_cmp);
        say(&format!("{:<34} {:>7.0} ms till half had their answer, {:.0} till all", "a burst of 1000 connections", took[500], took[999]));
    }
    if wants("IPv6") && std::env::var_os("V6").is_some() {
        let mut io = open("[2001:db8::1]:3");
        io.write_all(b"six").unwrap();
        let mut back = [0; 3];
        io.read_exact(&mut back).unwrap();
        say(&format!("IPv6: {}", String::from_utf8_lossy(&back)));
    }
    if wants("connections") {
        let (began, before) = (Instant::now(), spent(pid));
        let each = 3000;
        let threads: Vec<_> = (0..8).map(|_| std::thread::spawn(move || for _ in 0..each / 8 {
            let mut io = open("10.9.0.1:3");
            io.write_all(b"x").unwrap();
            io.read_exact(&mut [0]).unwrap();
        })).collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        say(&format!("{:<34} {:>7.0} a second, {:.1} us of processor each", "connections, 8 at a time", each as f64 / began.elapsed().as_secs_f64(), (spent(pid).0 - before.0) as f64 / 1e3 / each as f64));
    }
    if wants("quiet") {
        // an app's: each has carried something once
        let before = spent(pid);
        let held: Vec<_> = (0..500).map(|_| { let mut io = open("10.9.0.1:5"); io.read_exact(&mut vec![0; 100_000]).unwrap(); io }).collect();
        std::thread::sleep(Duration::from_millis(1200));
        let after = spent(pid);
        say(&format!("{:<34} {:>7.1} KB each", "500 quiet connections", (after.2 as f64 - before.2 as f64) / 500.0));
        std::thread::sleep(Duration::from_secs(1));
        say(&format!("{:<34} {:>7.1} ms of processor a second, {} sleeps", "their upkeep", (spent(pid).0 - after.0) as f64 / 1e6, spent(pid).1 - after.1));
        flood(pid, "down, one stream beside the 500", "10.9.0.1:1", 1, false);
        flood(pid, "100 Mbit beside the 500", "10.9.0.12:4", 1, false);
        drop(held);
        std::thread::sleep(Duration::from_millis(500));
    }
    say(&format!("{:<34} {:>7.1} MB at first, {:.1} at the end", "memory", begin as f64 / 1e3, spent(pid).2 as f64 / 1e3));
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let one = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    match words[..] {
        ["serve", name, mtu] => one().block_on(serve(name, mtu.parse().unwrap())),
        ["site"] => one().block_on(async {
            for port in 1..=8 {
                let door = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.unwrap();
                tokio::spawn(async move {
                    while let Ok((io, _)) = door.accept().await {
                        let _ = io.set_nodelay(true);
                        let to = io.local_addr().unwrap();
                        tokio::spawn(site(io, to));
                    }
                });
            }
            say("ready");
            std::future::pending::<()>().await
        }),
        ["drive", pid] => drive(pid),
        ["pair"] => one().block_on(pair()),
        ["far", name] => one().block_on(far(name)),
        ["bridge", a, b] => one().block_on(async {
            let ((a, from_a), (b, from_b)) = (ends(a), ends(b));
            say("ready");
            tokio::join!(line("down", from_a, |packet| drop(b.write(&packet, &[]))), line("up", from_b, |packet| drop(a.write(&packet, &[]))));
        }),
        ["check", many] => one().block_on(check(many.parse().unwrap(), async |port| tokio::net::TcpStream::connect(("10.9.0.1", port)).await.unwrap())),
        ["ask", name] => one().block_on(async {
            let open = async |port| {
                let io = tokio::net::TcpStream::connect(("172.19.0.1", port)).await.unwrap();
                io.set_nodelay(true).unwrap();
                io
            };
            if number("SMALL", 0.0) > 0.0 { small(name, open).await } else { ask(name, open).await }
        }),
        _ => panic!("serve TUN MTU, site, drive PID, far TUN, bridge TUN TUN or ask NAME"),
    }
}
