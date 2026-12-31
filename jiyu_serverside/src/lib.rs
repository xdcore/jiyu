//! What the servers share: their settings in one JSON file, their users and the links these are given, the system's service, and
//! taking connections.

pub mod vmess;

use jiyu_net::serve::Tls;
use jiyu_net::site::Site;
use serde_json::{Value, json};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

/// Connections at once at most
const MOST: usize = 4096;

/// One of the servers.
pub struct Kind {
    pub name: &'static str,
    /// a new server's settings
    pub new: fn() -> Value,
    /// a new user's, beside those there are
    pub user: fn(&Value) -> Result<Value, String>,
    /// how the user gets to the server, by each way it has
    pub links: fn(&Value, &Value) -> Vec<String>,
    pub run: fn(Value) -> Result<(), String>,
}

const USAGE: &str = "add NAME [HOST]   a new user, and the links for it; HOST: this server's address, when it is not found by itself
links             every user's links
install           as a service of the system's (systemd), started now and at each boot
run               run here";

pub fn main(kind: Kind) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["add", name] => kind.add(name, None),
        ["add", name, host] => kind.add(name, Some(host)),
        ["links"] => kind.read().map(|s| users(&s).iter().for_each(|user| kind.say(&s, user))),
        ["install"] => kind.install(),
        ["run"] => kind.read().and_then(kind.run),
        _ => {
            println!("{USAGE}\n\nSettings: {}", kind.path().display());
            Ok(())
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}: {e}", kind.name);
            ExitCode::FAILURE
        }
    }
}

pub fn users(settings: &Value) -> &[Value] {
    settings["users"].as_array().map(Vec::as_slice).unwrap_or_default()
}

pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("").trim()
}

/// The settings' port.
pub fn port(settings: &Value) -> Result<u16, String> {
    settings["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0).ok_or("the settings' port is none".into())
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system's random numbers");
    bytes
}

/// `text` where a link may have it.
pub fn escaped(text: &str) -> String {
    percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Where the settings of the server `name` are; JIYU_SERVERS: another folder, for tests.
fn file(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("JIYU_SERVERS").unwrap_or("/etc".into())).join(format!("{name}.json"))
}

/// The settings of the server `name`; None where it was never set up.
pub fn settings(name: &str) -> Result<Option<Value>, String> {
    let path = file(name);
    let said = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    match std::fs::read(&path) {
        Ok(text) => serde_json::from_slice(&text).map(Some).map_err(|e| said(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(said(&e)),
    }
}

/// The server that takes every other's connections on its own TLS port, where they have that port too.
pub const HOST: &str = "jiyu-stealth";

impl Kind {
    fn path(&self) -> PathBuf {
        file(self.name)
    }

    fn read(&self) -> Result<Value, String> {
        settings(self.name)?.ok_or_else(|| format!("{}: there is none yet, \"add\" a user first", self.path().display()))
    }

    /// The service that serves it.
    fn service(&self, own: &Value) -> Result<&'static str, String> {
        let shared = settings(HOST)?.is_some_and(|host| host["tls_port"] == own["port"]);
        Ok(if shared { HOST } else { self.name })
    }

    /// The keys are in it: its owner's alone, and never half written.
    fn save(&self, settings: &Value) -> Result<(), String> {
        let (path, tmp) = (self.path(), self.path().with_extension("tmp"));
        let written = jiyu_net::own_file().create(true).truncate(true).open(&tmp)
            .and_then(|mut file| file.write_all(format!("{settings:#}\n").as_bytes()))
            .and_then(|()| std::fs::rename(&tmp, &path));
        written.map_err(|e| format!("{}: {e}", path.display()))
    }

    fn add(&self, name: &str, host: Option<&str>) -> Result<(), String> {
        let mut settings = settings(self.name)?.unwrap_or_else(self.new);
        if users(&settings).iter().any(|user| user["name"] == name) {
            return Err(format!("there is a user {name} already"));
        }
        if let Some(host) = host {
            settings["host"] = json!(host);
        } else if text(&settings, "host").is_empty() {
            settings["host"] = json!(here().filter(|ip| jiyu_net::serve::public(*ip)).ok_or("this server's own address is not the internet's: give it after the name")?.to_string());
        }
        let mut user = (self.user)(&settings)?;
        user["name"] = json!(name);
        settings["users"].as_array_mut().ok_or("the settings' users are no list")?.push(user.clone());
        self.save(&settings)?;
        self.say(&settings, &user);
        println!("\nA server that runs already knows them once it starts again: systemctl restart {}", self.service(&settings)?);
        Ok(())
    }

    fn say(&self, settings: &Value, user: &Value) {
        println!("{}", text(user, "name"));
        (self.links)(settings, user).iter().for_each(|link| println!("{link}"));
    }

    fn install(&self) -> Result<(), String> {
        let service = self.service(&self.read()?)?;
        if service != self.name {
            return Err(format!("{service} serves this one too, as they have one port: systemctl restart {service}"));
        }
        let program = format!("/usr/local/bin/{}", self.name);
        let from = std::env::current_exe().map_err(|e| e.to_string())?;
        if from != Path::new(&program) {
            // in the place of one that runs: written beside it, then given its name
            let new = format!("{program}.new");
            std::fs::copy(&from, &new).and_then(|_| std::fs::rename(&new, &program)).map_err(|e| format!("{program}: {e}"))?;
        }
        let unit = format!("[Unit]\nDescription=Jiyu's server {0}\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart={program} run\nExecReload=/bin/kill -HUP $MAINPID\nRestart=always\nRestartSec=2\n\
            LimitNOFILE=1048576\nNoNewPrivileges=yes\nProtectSystem=full\nProtectHome=read-only\nPrivateTmp=yes\n\n[Install]\nWantedBy=multi-user.target\n", self.name);
        let path = format!("/etc/systemd/system/{}.service", self.name);
        std::fs::write(&path, unit).map_err(|e| format!("{path}: {e}"))?;
        for args in [&["daemon-reload"][..], &["enable", self.name], &["restart", self.name]] {
            if !Command::new("systemctl").args(args).status().map_err(|e| format!("systemctl: {e}"))?.success() {
                return Err(format!("systemctl {}: it failed", args.join(" ")));
            }
        }
        // systemd calls it started before it has its port
        std::thread::sleep(Duration::from_millis(1500));
        if !Command::new("systemctl").args(["is-active", "--quiet", self.name]).status().is_ok_and(|s| s.success()) {
            return Err(format!("it is installed, but does not stay up. Why: journalctl -u {} -n 20", self.name));
        }
        println!("It runs. What it says: journalctl -u {}", self.name);
        Ok(())
    }
}

/// What everybody sees of a server: its certificate and its site. Both are read again each hour, as a certificate is renewed, and at a
/// `systemctl reload`; no connection ends by it, and what cannot be read leaves the old ones.
pub struct Front {
    read: Box<dyn Fn() -> Result<(Tls, Arc<Site>), String> + Send + Sync>,
    now: RwLock<(Tls, Arc<Site>)>,
}

impl Front {
    /// `files`: the certificate's, else it makes its own for the settings' `domain`.
    pub fn new(files: Option<(&str, &str)>, settings: &Value, alpn: &'static [u8]) -> Result<Arc<Front>, String> {
        let files = files.map(|(certificate, key)| (certificate.to_string(), key.to_string()));
        let (domain, site) = (text(settings, "domain").to_string(), text(settings, "site").to_string());
        let read = move || {
            let files = files.as_ref().map(|(certificate, key)| (certificate.as_str(), key.as_str()));
            Ok::<_, String>((Tls::new(files, &domain, alpn)?, Arc::new(Site::read(&site)?)))
        };
        Ok(Arc::new(Front { now: RwLock::new(read()?), read: Box::new(read) }))
    }

    pub fn now(&self) -> (Tls, Arc<Site>) {
        self.now.read().unwrap().clone()
    }

    /// Keeps them new, for good.
    pub async fn keep(self: Arc<Front>) {
        let Ok(mut told) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else { return };
        loop {
            let asked = tokio::select! { _ = told.recv() => true, () = tokio::time::sleep(Duration::from_secs(3600)) => false };
            match (self.read)() {
                Ok(new) => {
                    *self.now.write().unwrap() = new;
                    if asked {
                        eprintln!("the certificate and the site are read again");
                    }
                }
                Err(e) => eprintln!("{e}: the old ones stay"),
            }
        }
    }
}

/// The certificate's files, when the settings have them.
pub fn files(settings: &Value) -> Option<(&str, &str)> {
    Some((text(settings, "certificate"), text(settings, "key"))).filter(|(certificate, _)| !certificate.is_empty())
}

/// The address this server goes to the internet from.
fn here() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // nothing is sent: the kernel says which it would be
    socket.connect(("1.1.1.1", 53)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Takes connections on `port` for good, `each` in a task of its own. A client that is gone without a word is found out in two minutes.
pub async fn listen<F>(port: u16, each: impl Fn(TcpStream) -> F) -> Result<(), String>
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let bind = |ip: IpAddr| TcpListener::bind(SocketAddr::new(ip, port));
    // both families on one socket, where the server has IPv6
    let listener = match bind(std::net::Ipv6Addr::UNSPECIFIED.into()).await {
        Ok(listener) => listener,
        Err(_) => bind(Ipv4Addr::UNSPECIFIED.into()).await.map_err(|e| format!("TCP port {port}: {e}"))?,
    };
    let room = Arc::new(tokio::sync::Semaphore::new(MOST));
    loop {
        let place = room.clone().acquire_owned().await.map_err(|e| e.to_string())?;
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            // too many files open, or a connection gone already
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        tune(&tcp);
        let work = each(tcp);
        tokio::spawn(async move {
            // whoever knocks without a key is no news: what each says is for whom looks for it
            if let Err(e) = work.await && std::env::var_os("JIYU_SERVER_TELL").is_some() {
                eprintln!("a connection: {e}");
            }
            drop(place);
        });
    }
}

/// Whether a connection begins with TLS's hello.
pub async fn in_tls(tcp: &TcpStream) -> std::io::Result<bool> {
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), tcp.peek(&mut first)).await??;
    Ok(first[0] == 22)
}

fn tune(tcp: &TcpStream) {
    use std::os::fd::AsRawFd;
    let _ = tcp.set_nodelay(true);
    jiyu_net::congestion::choose(tcp);
    let set = |level, name, value: libc::c_int| {
        // SAFETY: setsockopt with an int
        unsafe { libc::setsockopt(tcp.as_raw_fd(), level, name, (&raw const value).cast(), 4) };
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
    // little waits in the kernel, where nothing can go before it any more
    set(libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, 64 << 10);
}
