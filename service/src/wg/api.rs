//! The engine's API Jiyu calls while connected, answered by the Rust engine itself: its state, its
//! traffic each second, its connections (with their program, looked up only while watched), its log.

use super::{direct, tunnel::Running};
use crate::proto::hcommon::Empty;
use crate::proto::hcore::core_server::Core;
use crate::proto::hcore::{ConnectionInfo, ConnectionList, CoreInfoResponse, CoreStates, LogMessage, LogRequest, SystemInfo};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

pub struct Api(pub Arc<Running>);

fn stream<T: Send + 'static>(rx: tokio::sync::mpsc::Receiver<Result<T, Status>>) -> Response<BoxStream<T>> {
    Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
}

#[cfg(windows)]
use super::programs::{programs, rss};

#[cfg(unix)]
fn rss() -> i64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.split_whitespace().next()?.parse::<i64>().ok()).unwrap_or(0) * 1024
}

impl Api {
    /// The apps' bytes, up and down: through the tunnel, the local proxy, and direct.
    fn total(&self) -> (u64, u64) {
        let stats = &self.0.stats;
        let mut past = stats.direct.lock().unwrap();
        if let Ok(now) = direct::bytes() {
            *past = now;
        }
        let (proxy, all) = (&stats.inbound, |a: &AtomicU64, b: &AtomicU64| a.load(Ordering::Relaxed) + b.load(Ordering::Relaxed));
        (all(&stats.up, &proxy.up) + past.0, all(&stats.down, &proxy.down) + past.1)
    }

    fn info(&self, last: &mut (u64, u64)) -> SystemInfo {
        let (up, down) = self.total();
        let speed = ((up - last.0) as i64, (down - last.1) as i64);
        *last = (up, down);
        let flows = self.0.stats.flows.lock().unwrap().len() as i32;
        SystemInfo {
            memory: rss(),
            connections_out: flows,
            traffic_available: true,
            uplink: speed.0,
            downlink: speed.1,
            uplink_total: up as i64,
            downlink_total: down as i64,
            // Auto's: the way it goes by now
            current_outbound: jiyu_net::auto::says(),
            current_profile: self.0.name.clone(),
            ..Default::default()
        }
    }
}

/// A direct connection: its program, what it had when it was first seen, and a second ago.
struct Direct {
    pid: u32,
    process: String,
    since: (u64, u64),
    last: (u64, u64),
}

/// The program behind each local port, from /proc: the sockets' inodes, then the processes holding them.
#[cfg(unix)]
fn programs(wanted: &[(u8, u16)], exact: Option<(std::net::SocketAddr, std::net::SocketAddr)>) -> HashMap<(u8, u16), (u32, std::path::PathBuf)> {
    let mut inodes: HashMap<u64, (u8, u16)> = HashMap::new();
    for (file, protocol) in [("tcp", 6u8), ("tcp6", 6), ("udp", 17), ("udp6", 17)] {
        let Ok(table) = std::fs::read_to_string(format!("/proc/net/{file}")) else { continue };
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (Some(local), Some(inode)) = (fields.get(1), fields.get(9)) else { continue };
            let Some(port) = local.rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok()) else { continue };
            if wanted.contains(&(protocol, port))
                && exact.is_none_or(|(src, dst)| {
                    let local = proc_socket(local);
                    let remote = fields.get(2).and_then(|v| proc_socket(v));
                    local.is_some_and(|a| a.ip() == src.ip() || (protocol == 17 && a.ip().is_unspecified()))
                        && remote.is_some_and(|a| a == dst || (protocol == 17 && a.port() == 0))
                })
                && let Ok(inode) = inode.parse::<u64>()
                && inode != 0
            {
                inodes.insert(inode, (protocol, port));
            }
        }
    }
    let mut found = HashMap::new();
    if inodes.is_empty() {
        return found;
    }
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let target = target.to_string_lossy();
            let Some(inode) = target.strip_prefix("socket:[").and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse::<u64>().ok()) else { continue };
            if let Some(&key) = inodes.get(&inode) {
                let name = std::fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .or_else(|| std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|c| c.trim().into()))
                    .unwrap_or_default();
                found.insert(key, (pid, name));
            }
        }
    }
    found
}

#[cfg(unix)]
fn proc_socket(text: &str) -> Option<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let (ip, port) = text.split_once(':')?;
    let word = |s| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match ip.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(ip)?)),
        32 => {
            let mut bytes = [0; 16];
            for (i, dst) in bytes.chunks_exact_mut(4).enumerate() {
                dst.copy_from_slice(&word(ip.get(8 * i..8 * i + 8)?)?);
            }
            IpAddr::from(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

pub(super) async fn owner(tcp: bool, src: std::net::SocketAddr, dst: std::net::SocketAddr) -> Option<std::path::PathBuf> {
    let key = (if tcp { 6 } else { 17 }, src.port());
    tokio::task::spawn_blocking(move || programs(&[key], Some((src, dst))).remove(&key).map(|(_, path)| path))
        .await.ok().flatten()
}

#[tonic::async_trait]
impl Core for Api {
    async fn core_info_listener(&self, _: Request<Empty>) -> Result<Response<BoxStream<CoreInfoResponse>>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let mut ended = self.0.ended.clone();
        tokio::spawn(async move {
            let state = |s: CoreStates| Ok(CoreInfoResponse { core_state: s as i32, ..Default::default() });
            if tx.send(state(CoreStates::Started)).await.is_err() {
                return;
            }
            let _ = ended.wait_for(|e| *e).await;
            let _ = tx.send(state(CoreStates::Stopped)).await;
        });
        Ok(stream(rx))
    }

    async fn get_system_info(&self, _: Request<Empty>) -> Result<Response<SystemInfo>, Status> {
        let mut last = self.total();
        Ok(Response::new(self.info(&mut last)))
    }

    async fn get_system_info_stream(&self, _: Request<Empty>) -> Result<Response<BoxStream<SystemInfo>>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let api = Api(self.0.clone());
        tokio::spawn(async move {
            let mut last = api.total();
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.tick().await;
            while !*api.0.ended.borrow() {
                tick.tick().await;
                if tx.send(Ok(api.info(&mut last))).await.is_err() {
                    return;
                }
            }
        });
        Ok(stream(rx))
    }

    async fn connections_info(&self, _: Request<Empty>) -> Result<Response<BoxStream<ConnectionList>>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let running = self.0.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            // the direct ones that were here a second ago; None: before the first look
            let mut past: Option<HashMap<_, Direct>> = None;
            while !*running.ended.borrow() {
                tick.tick().await;
                let stats = &running.stats;
                // the programs of the connections not looked up yet, outside the lock
                let went_direct = direct::connections().unwrap_or_default();
                let mut wanted: Vec<(u8, u16)> = stats.flows.lock().unwrap().iter().filter(|(_, s)| s.pid.is_none()).map(|(f, _)| (f.protocol, f.src_port)).collect();
                let known = |flow| past.as_ref().is_some_and(|p| p.contains_key(flow));
                wanted.extend(went_direct.iter().filter(|c| !known(&c.flow)).map(|c| (c.flow.protocol, c.flow.src_port)));
                let found = if wanted.is_empty() { HashMap::new() } else { tokio::task::spawn_blocking(move || programs(&wanted, None).into_iter().map(|(key, (pid, path))| {
                    let name = path.file_name().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                    (key, (pid, name))
                }).collect::<HashMap<_, _>>()).await.unwrap_or_default() };
                let names = stats.names.lock().unwrap().clone();
                let mut items = Vec::new();
                for (flow, s) in stats.flows.lock().unwrap().iter_mut() {
                    if s.pid.is_none() {
                        let (pid, process) = found.get(&(flow.protocol, flow.src_port)).cloned().unwrap_or((0, String::new()));
                        s.pid = Some(pid);
                        s.process = process;
                    }
                    // its last bytes are told once more
                    if s.ended && (s.up, s.down) == (s.last_up, s.last_down) {
                        continue;
                    }
                    items.push(ConnectionInfo {
                        process: s.process.clone(),
                        host: names.get(&flow.dst).cloned().unwrap_or_else(|| flow.dst.to_string()),
                        kind: if s.direct { "direct" } else { "proxy" }.into(),
                        upload: s.up as i64,
                        download: s.down as i64,
                        upload_speed: (s.up - s.last_up) as i64,
                        download_speed: (s.down - s.last_down) as i64,
                        pid: s.pid.unwrap_or(0),
                    });
                    (s.last_up, s.last_down) = (s.up, s.down);
                }
                let (first, mut before) = (past.is_none(), past.take().unwrap_or_default());
                past = Some(went_direct.into_iter().map(|c| {
                    // a new one of the same ports counts from nothing again
                    let mut seen = before.remove(&c.flow).filter(|s| s.last.0 <= c.up && s.last.1 <= c.down).unwrap_or_else(|| {
                        let (pid, process) = found.get(&(c.flow.protocol, c.flow.src_port)).cloned().unwrap_or_default();
                        // what one had before the first look may be of long before the VPN
                        let since = if first { (c.up, c.down) } else { (0, 0) };
                        Direct { pid, process, since, last: since }
                    });
                    if !c.ended || (c.up, c.down) != seen.last {
                        items.push(ConnectionInfo {
                            process: seen.process.clone(),
                            host: names.get(&c.flow.dst).cloned().unwrap_or_else(|| c.flow.dst.to_string()),
                            kind: "direct".into(),
                            upload: (c.up - seen.since.0) as i64,
                            download: (c.down - seen.since.1) as i64,
                            upload_speed: (c.up - seen.last.0) as i64,
                            download_speed: (c.down - seen.last.1) as i64,
                            pid: seen.pid,
                        });
                    }
                    seen.last = (c.up, c.down);
                    (c.flow, seen)
                }).collect());
                for (name, _) in stats.blocked.lock().unwrap().iter() {
                    items.push(ConnectionInfo { host: name.clone(), kind: "block".into(), ..Default::default() });
                }
                if tx.send(Ok(ConnectionList { items })).await.is_err() {
                    return;
                }
            }
        });
        Ok(stream(rx))
    }

    async fn log_listener(&self, request: Request<LogRequest>) -> Result<Response<BoxStream<LogMessage>>, Status> {
        let level = request.into_inner().level;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut log = self.0.early.lock().unwrap().take().unwrap_or_else(|| self.0.log.subscribe());
        let mut ended = self.0.ended.clone();
        tokio::spawn(async move {
            loop {
                let line = tokio::select! {
                    _ = ended.wait_for(|e| *e) => return,
                    line = log.recv() => line,
                };
                match line {
                    Ok(line) if line.level >= level => {
                        let message = LogMessage { level: line.level, message: line.text, ..Default::default() };
                        if tx.send(Ok(message)).await.is_err() {
                            return;
                        }
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return,
                }
            }
        });
        Ok(stream(rx))
    }
}
