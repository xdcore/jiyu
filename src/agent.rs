//! `jiyu open`: a tunnel of any protocol, MHR only with a server of the user's, for a program's own tests (an AI agent's), as a proxy on the loopback, beside the
//! connection there is and past it. Three processes: the command, which prints what it is told, a JSON object on a line; the app,
//! found by its socket, which knows the profiles and the keys and tells neither; and the tunnel's own, a child of the app's, so the
//! kill switch lets it by (it goes by the app's cgroup) and nothing it does can end the app or the VPN service.
//! It lasts as long as the command runs, `--minutes` at most. The user lets a program in by a password (Settings > Inbound): kept in
//! memory alone, good for an hour from its first use, then gone, so who knows it cannot begin another hour.

use crate::{AppWindow, ArgoState, ProtonState, Target, argo, configs, core::Core, core::hcore::LogMessage, logs, proton, psiphon, ready, store, tunnels};
use jiyu_net::chain::{Chain, Hop};
use jiyu_net::inbound::{Datagrams, DatagramDial, Dial, Listener};
use jiyu_net::url_test;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use slint::Weak;
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

/// The tunnel's own process
pub const ARG: &str = "--test-tunnel";
const MINUTES: u64 = 10;
const MOST: u64 = 60;
/// How long the password is good for, from its first use
const HOUR: Duration = Duration::from_secs(60 * 60);
const LEAST_PASSWORD: usize = 8;
const USAGE: &str = "\
A tunnel for tests: a SOCKS5 and HTTP proxy on 127.0.0.1, beside Jiyu's own connection and past it.

  jiyu list                                     what can be opened: name, protocols
  jiyu open [NAME [PROTOCOL]] [--minutes N]     NAME: a built-in profile, or a config's number or name in the list;
                                                without one, what Home has picked, with its chain

The user sets a password in Settings > Inbound; give it in the environment as JIYU_PASSWORD. It is good for an hour from its first use.
It stays open while the command runs, 10 minutes, or N up to 60. Each line it prints is a JSON object:
  opened   the proxy's address (`socks`, `http`), how long it took to open, the process (for ss -tinp)
  second   each second with a connection open: bytes up and down
  tcp udp  a connection that ended: where to, its bytes, ms to the first one that came, what went wrong
  log      what the protocol says; error, closed: how it ended";

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Request {
    list: bool,
    password: String,
    name: String,
    protocol: String,
    minutes: u64,
}

/// What the app gives the tunnel's process on its stdin, which stays open for as long as the tunnel is wanted.
#[derive(Serialize, Deserialize)]
struct Plan {
    name: String,
    settings: Value,
    config: String,
    folder: PathBuf,
    seconds: u64,
}

fn request(args: &[String]) -> Result<Request, String> {
    let mut asked = Request { minutes: MINUTES, ..Default::default() };
    let mut names = Vec::new();
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--minutes" => asked.minutes = rest.next().and_then(|n| n.parse().ok()).filter(|n| (1..=MOST).contains(n)).ok_or(format!("--minutes: 1 to {MOST}"))?,
            a if a.starts_with("--") => return Err(format!("{a}?\n\n{USAGE}")),
            a => names.push(a.to_string()),
        }
    }
    let mut names = names.into_iter();
    asked.list = args[0] == "list";
    (asked.name, asked.protocol) = (names.next().unwrap_or_default(), names.next().unwrap_or_default());
    if names.next().is_some() || asked.list && !asked.name.is_empty() { Err(USAGE.into()) } else { Ok(asked) }
}

/// The command, when `args` are one: its exit code.
pub fn command(args: &[String], socket: &Path) -> Option<i32> {
    match args.first().map(String::as_str) {
        #[cfg(windows)]
        Some("open" | "list") => crate::windows::talk_to_console(),
        #[cfg(unix)]
        Some("open" | "list") => {}
        Some("help" | "--help" | "-h") => {
            #[cfg(windows)]
            crate::windows::talk_to_console();
            println!("{USAGE}");
            return Some(0);
        }
        _ => return None,
    }
    let run = || -> Result<bool, String> {
        // not an argument: every program sees those
        let asked = Request { password: std::env::var("JIYU_PASSWORD").unwrap_or_default(), ..request(args)? };
        let asked = serde_json::to_string(&asked).unwrap();
        #[cfg(unix)]
        let app = std::os::unix::net::UnixStream::connect(socket);
        #[cfg(windows)]
        let app = crate::windows::knock(socket);
        let mut app = app.map_err(|_| "Jiyu does not run: open the app first")?;
        writeln!(app, "{asked}").map_err(|e| e.to_string())?;
        let mut fine = true;
        for line in std::io::BufReader::new(app).lines() {
            let line = line.map_err(|e| e.to_string())?;
            fine &= serde_json::from_str::<Value>(&line).map_or(true, |v| v["event"] != "error");
            if writeln!(io::stdout(), "{line}").is_err() {
                break; // nobody reads any more
            }
        }
        Ok(fine)
    };
    Some(match run() {
        Ok(fine) => i32::from(!fine),
        Err(e) => {
            eprintln!("{e}");
            1
        }
    })
}

/// The app's side.
pub struct App {
    pub window: Weak<AppWindow>,
    pub settings: Arc<Mutex<store::Settings>>,
    pub profiles: Arc<Mutex<store::Profiles>>,
    pub argo: ArgoState,
    pub proton: ProtonState,
    pub logs: logs::Shared,
    /// one at a time: they share a folder, with WARP's device and Tor's directory in it
    pub one: tokio::sync::Mutex<()>,
    pub over: Notify,
    /// the keys of the connection there is, while there is one
    pub used: Mutex<HashSet<String>>,
    pub access: Mutex<Access>,
    /// one try of a password after another
    pub tries: tokio::sync::Mutex<()>,
}

/// Whom the user lets in.
#[derive(Default)]
pub struct Access {
    password: String,
    /// from its first use on
    until: Option<Instant>,
    /// what is open now
    open: String,
}

impl Access {
    /// Until when `password` opens tunnels, and whether this was its first use.
    fn allows(&mut self, password: &str) -> Result<(Instant, bool), String> {
        if self.password.is_empty() {
            return Err("nobody is let in now: ask the user for a password, which they set in Jiyu, Settings > Inbound > Tests by a program".into());
        }
        if self.password != password {
            return Err("wrong password (JIYU_PASSWORD): the user has it in Jiyu, Settings > Inbound > Tests by a program".into());
        }
        let first = self.until.is_none();
        Ok((*self.until.get_or_insert_with(|| Instant::now() + HOUR), first))
    }

    /// What the page says of it; "" when nobody is in, or no more.
    fn left(&self) -> String {
        let Some(left) = self.until.and_then(|u| u.checked_duration_since(Instant::now())).filter(|l| !l.is_zero()) else { return String::new() };
        let open = if self.open.is_empty() { "nothing is open".into() } else { format!("{} is open", self.open) };
        format!("{} min left, {open}", left.as_secs().div_ceil(60).max(1))
    }
}

/// The device keys in a config or the settings: two tunnels with one of them take the server's answers from each other.
fn keys(v: &Value, found: &mut HashSet<String>) {
    match v {
        Value::Array(all) => all.iter().for_each(|v| keys(v, found)),
        Value::Object(o) if o.get("type").is_none_or(|t| t != "ssh") => {
            for (name, v) in o {
                match v {
                    Value::String(key) if matches!(name.as_str(), "private_key" | "private-key" | "client_key") && !key.is_empty() => drop(found.insert(key.clone())),
                    v => keys(v, found),
                }
            }
        }
        _ => {}
    }
}

fn keys_of(target: &Target) -> Result<HashSet<String>, String> {
    let mut found = HashSet::new();
    for json in [target.settings.core_json(false), Core::parsed(&target.content)?] {
        keys(&serde_json::from_str(&json).map_err(|e| e.to_string())?, &mut found);
    }
    // a Config hop's is JSON in the JSON
    if let Ok(hop) = serde_json::from_str(&target.settings.chain_profile) {
        keys(&hop, &mut found);
    }
    Ok(found)
}

/// The protocols a built-in profile has: their keys and names.
fn protocols(profile: &str) -> Vec<(&'static str, &'static str)> {
    match profile {
        "proton" => proton::PROTOCOLS.to_vec(),
        "warp" => vec![("warp", "WireGuard"), ("warp_masque", "MASQUE")],
        "argo" => vec![("A", "WebSocket"), ("B", "gRPC")],
        "tor" => jiyu_net::tor::CHOICES.to_vec(),
        "psiphon" => psiphon::PROTOCOLS.map(|p| (p, p)).to_vec(),
        "dnstt" => jiyu_net::tunnel_links::PROTOCOLS.to_vec(),
        _ => vec![],
    }
}

/// Every config under Mine, in the order `jiyu list` numbers them from 1: its profile's place, itself, its name.
fn mine(p: &store::Profiles) -> Vec<(usize, configs::Entry, String)> {
    let all = p.items.iter().enumerate();
    all.flat_map(|(i, item)| configs::entries(&item.parsed).into_iter().map(move |e| (i, e, configs::name(configs::get(&item.parsed, e))))).collect()
}

fn list(p: &store::Profiles) -> Vec<String> {
    let builtins = argo::BUILTINS.iter().filter(|b| b.0 != "mhr").map(|(key, _)| {
        let protocols: Vec<&str> = protocols(key).iter().map(|p| p.1).collect();
        format!("{key}\t{}", protocols.join(", "))
    });
    let mine = mine(p).into_iter().enumerate().map(|(n, (i, e, name))| format!("{}\t{name}\t{}", n + 1, configs::get(&p.items[i].parsed, e)["type"].as_str().unwrap_or("?")));
    builtins.chain(mine).collect()
}

/// What a connect of `name` would run, with no chain; without a name, of what Home has picked, with its chain.
fn target(mut p: store::Profiles, mut s: store::Settings, tests: &argo::Tests, name: &str, protocol: &str) -> Result<Target, String> {
    const MHR: &str = "MHR carries web requests alone without a server of yours (Settings > MHR): it is not for tests";
    let web_alone = s.mhr.server.is_empty();
    if name.is_empty() {
        return if p.builtin == "mhr" && web_alone { Err(MHR.into()) } else { crate::target(&p, s, tests, None) };
    }
    s.chain.status = "off".into();
    let Some((key, _)) = argo::BUILTINS.iter().find(|b| b.0.eq_ignore_ascii_case(name)) else {
        let all = mine(&p);
        let named: Vec<usize> = match name.parse::<usize>() {
            Ok(n) if (1..=all.len()).contains(&n) => vec![n - 1],
            _ => (0..all.len()).filter(|&n| all[n].2 == name).collect(),
        };
        let &[n] = named.as_slice() else {
            let numbers: Vec<String> = named.iter().map(|n| (n + 1).to_string()).collect();
            return Err(if named.is_empty() { format!("no config is called {name}: see jiyu list") } else { format!("{name} is the name of {}: give a number", numbers.join(", ")) });
        };
        if !protocol.is_empty() {
            return Err("a config has its own protocol".into());
        }
        let content = configs::single(&p.items[all[n].0].parsed, all[n].1).to_string();
        (p.builtin, p.selected) = (String::new(), all[n].0);
        let mut target = crate::target(&p, s, tests, Some(content))?;
        target.name = all[n].2.clone();
        return Ok(target);
    };
    if *key == "mhr" && web_alone {
        return Err(MHR.into());
    }
    if !protocol.is_empty() {
        let all = protocols(key);
        let names: Vec<&str> = all.iter().map(|p| p.1).collect();
        let &(picked, _) = all.iter().find(|p| p.0.eq_ignore_ascii_case(protocol) || p.1.eq_ignore_ascii_case(protocol)).ok_or(format!("{key} has no protocol {protocol}: {}", names.join(", ")))?;
        match *key {
            "proton" => s.proton.protocol = picked.into(),
            "warp" => s.warp.tunnel = picked.into(),
            "argo" => s.argo.protocol = picked.into(),
            "tor" => s.tor.bridge = picked.into(),
            "psiphon" => s.psiphon.protocol = picked.into(),
            _ => {
                let (name, content) = tunnels::of(&store::data_dir(), picked)?;
                return Ok(Target { name, content, settings: psiphon::with_list(s), hop_config: None });
            }
        }
    }
    p.builtin = key.to_string();
    crate::target(&p, s, tests, None)
}

impl App {
    /// The connection is being made with this target: its keys are not for a test now.
    pub fn runs(&self, target: &Target) {
        *self.used.lock().unwrap() = keys_of(target).unwrap_or_default();
    }

    fn note(&self, message: String) {
        let seconds = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        self.logs.lock().unwrap().push("test", LogMessage { level: 2, message, time: Some(prost_types::Timestamp { seconds, nanos: 0 }), ..Default::default() });
    }

    /// The keys of the connection there is now.
    async fn taken(&self) -> Result<HashSet<String>, String> {
        let (tell, told) = tokio::sync::oneshot::channel();
        let _ = self.window.upgrade_in_event_loop(move |ui| drop(tell.send(ui.get_state().to_string())));
        match told.await.unwrap_or_default().as_str() {
            "on" => Ok(self.used.lock().unwrap().clone()),
            "off" => Ok(HashSet::new()),
            _ => Err("Jiyu is connecting or disconnecting: try again after".into()),
        }
    }

    /// The password field's text; one too short lets nobody in.
    pub fn password(&self, text: &str) {
        let good = text.chars().count() >= LEAST_PASSWORD;
        *self.access.lock().unwrap() = Access { password: if good { text.into() } else { String::new() }, ..Default::default() };
    }

    /// Nobody is let in any more, and what is open closes.
    pub fn revoke(&self) {
        *self.access.lock().unwrap() = Access::default();
        self.over.notify_waiters();
        let _ = self.window.upgrade_in_event_loop(|ui| {
            ui.set_test_password("".into());
            ui.set_test_left("".into());
        });
    }

    /// Until when who gives this password is let in: the first time an hour begins, which the page counts down.
    async fn allowed(self: &Arc<Self>, password: &str) -> Result<Instant, String> {
        let _turn = self.tries.lock().await;
        let allowed = self.access.lock().unwrap().allows(password);
        let (until, first) = match allowed {
            Ok(allowed) => allowed,
            Err(e) => {
                tokio::time::sleep(Duration::from_secs(1)).await; // nobody guesses it
                return Err(e);
            }
        };
        if first {
            self.note("A program gave the password for tests: it is let in for an hour".into());
            let app = self.clone();
            tokio::spawn(async move {
                loop {
                    let left = {
                        let access = app.access.lock().unwrap();
                        if access.until != Some(until) {
                            return; // revoked
                        }
                        access.left()
                    };
                    if left.is_empty() {
                        app.note("The hour of a program's tests is over".into());
                        return app.revoke();
                    }
                    let _ = app.window.upgrade_in_event_loop(move |ui| ui.set_test_left(left.into()));
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        }
        Ok(until)
    }

    /// One who came to the app's socket: a second start of the app, which says nothing, or a command.
    pub async fn serve(self: Arc<Self>, stream: impl AsyncRead + AsyncWrite) {
        let (read, mut write) = tokio::io::split(stream);
        let mut read = BufReader::new(read);
        let mut line = String::new();
        if (&mut read).take(4096).read_line(&mut line).await.is_err() || line.is_empty() {
            let _ = self.window.upgrade_in_event_loop(|ui| drop(slint::ComponentHandle::show(&ui)));
            return;
        }
        let done = match serde_json::from_str::<Request>(&line) {
            Err(e) => Err(e.to_string()),
            Ok(r) if r.list => match self.allowed(&r.password).await {
                Err(e) => Err(e),
                Ok(_) => {
                    let lines = list(&self.profiles.lock().unwrap()).join("\n") + "\n";
                    let _ = write.write_all(lines.as_bytes()).await;
                    return;
                }
            },
            Ok(r) if !(1..=MOST).contains(&r.minutes) => Err(format!("1 to {MOST} minutes")),
            Ok(r) => self.open(&r, &mut read, &mut write).await,
        };
        if let Err(e) = done {
            let _ = write.write_all(format!("{}\n", json!({"event": "error", "message": e})).as_bytes()).await;
        }
    }

    async fn open(self: &Arc<Self>, r: &Request, read: &mut (impl AsyncRead + Unpin), write: &mut (impl AsyncWrite + Unpin)) -> Result<(), String> {
        // before the password and the state are looked at: a Revoke or a connect from now on ends this
        let over = self.over.notified();
        tokio::pin!(over);
        over.as_mut().enable();
        let until = self.allowed(&r.password).await?;
        // one ended just now takes a moment to close
        let _one = tokio::time::timeout(Duration::from_secs(10), self.one.lock()).await.map_err(|_| "a test's tunnel is open already: end that one first")?;
        let mut byte = [0];
        let ended = async {
            tokio::select! { _ = over => {}, _ = read.read(&mut byte) => {} }
        };
        tokio::pin!(ended);
        let (name, plan) = tokio::select! {
            plan = self.plan(r, until) => plan?,
            () = &mut ended => return Ok(()),
        };
        // this very program, though a newer package may have taken its place since: Windows lets none while it runs
        #[cfg(unix)]
        let mut program = tokio::process::Command::new("/proc/self/exe");
        #[cfg(unix)]
        program.arg0("jiyu");
        #[cfg(windows)]
        let mut program = tokio::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        let mut child = program
            .arg(ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("the tunnel's process: {e}"))?;
        let (mut stdin, mut stdout) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));
        self.note(format!("Opening {name} for a program's tests, {} minutes at most", r.minutes));
        self.access.lock().unwrap().open = name.clone();
        let told = tokio::io::copy(&mut stdout, write);
        tokio::pin!(told);
        // it ends by itself; should it hang, here
        let last = until.min(Instant::now() + Duration::from_secs(r.minutes * 60) + jiyu_net::tor::FIRST + Duration::from_secs(60));
        let wanted = async {
            let _ = stdin.write_all(plan.as_bytes()).await;
            tokio::select! { () = &mut ended => {}, _ = tokio::time::sleep_until(last.into()) => {} }
        };
        let finished = tokio::select! { _ = &mut told => true, () = wanted => false };
        drop(stdin); // it closes the tunnel at this
        if !finished {
            let _ = tokio::time::timeout(Duration::from_secs(6), &mut told).await;
        }
        let status = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
        let _ = child.kill().await;
        self.access.lock().unwrap().open.clear();
        self.note(format!("{name} for a program's tests: closed"));
        match status {
            // 1: it said why itself
            Ok(Ok(s)) if !matches!(s.code(), Some(0 | 1)) => Err(format!("the tunnel's process ended: {s}")),
            _ => Ok(()),
        }
    }

    /// The name of what was asked for, and the line its process gets.
    async fn plan(&self, r: &Request, until: Instant) -> Result<(String, String), String> {
        const TAKEN: &str = "Jiyu's own connection has this very account or key, and would lose it: test another one, or disconnect first";
        let taken = self.taken().await?;
        let mut target = {
            let (p, s) = (self.profiles.lock().unwrap().clone(), self.settings.lock().unwrap().clone());
            target(p, s, &self.argo.lock().unwrap().tests, &r.name, &r.protocol)?
        };
        // before its certificate is renewed
        if (target.settings.builtin_profile == "proton" || target.settings.chain_hop() == Some("proton")) && taken.contains(&self.proton.lock().unwrap().account.wireguard_key) {
            return Err(TAKEN.into());
        }
        ready(&mut target, &self.proton).await?;
        if !keys_of(&target)?.is_disjoint(&taken) {
            return Err(TAKEN.into());
        }
        let plan = Plan {
            settings: serde_json::from_str(&target.settings.core_json(false)).map_err(|e| e.to_string())?,
            config: Core::parsed(&target.content)?,
            folder: store::data_dir().join("test-tunnel"),
            seconds: (r.minutes * 60).min(until.saturating_duration_since(Instant::now()).as_secs()),
            name: target.name.clone(),
        };
        Ok((target.name, serde_json::to_string(&plan).unwrap() + "\n"))
    }
}

type Say = Arc<dyn Fn(&str, Value) + Send + Sync>;

/// One JSON object on a line of the output, with its event and the time in ms.
fn say(event: &str, mut v: Value) {
    v["event"] = event.into();
    v["time"] = now().into();
    if writeln!(io::stdout(), "{v}").is_err() {
        std::process::exit(0); // the app is gone
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The tunnel's process.
pub fn tunnel() -> i32 {
    // short of memory, the system ends this one before the app and the VPN
    #[cfg(unix)]
    let _ = std::fs::write("/proc/self/oom_score_adj", "1000");
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio runtime");
    let ended = rt.block_on(async {
        let mut stdin = BufReader::new(tokio::io::stdin());
        let mut line = String::new();
        stdin.read_line(&mut line).await.map_err(|e| e.to_string())?;
        let plan: Plan = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        jiyu_net::dns::set(&plan.settings);
        jiyu_net::congestion::set(&plan.settings);
        jiyu_net::tls::set(&plan.settings);
        let mut byte = [0];
        let unwanted = stdin.read(&mut byte);
        tokio::pin!(unwanted);
        let (chain, settings, seconds) = tokio::select! {
            open = open(plan) => open?,
            _ = &mut unwanted => return Ok(()),
        };
        let why = tokio::select! {
            _ = &mut unwanted => "ended",
            _ = tokio::time::sleep(Duration::from_secs(seconds)) => "its time is over",
        };
        let (up, down) = settings.close().await;
        let _ = tokio::time::timeout(Duration::from_secs(4), chain.goodbye()).await;
        say("closed", json!({"why": why, "up": up, "down": down}));
        Ok::<_, String>(())
    });
    // not a return: stdin's thread still reads
    match ended {
        Ok(()) => 0,
        Err(e) => {
            say("error", json!({"message": e}));
            1
        }
    }
}

async fn open(plan: Plan) -> Result<(Arc<Chain>, Proxy, u64), String> {
    #[cfg(windows)]
    let device = jiyu_net::windows::interface(std::net::Ipv4Addr::new(1, 1, 1, 1).into()).ok_or("no network: no default route")?;
    #[cfg(unix)]
    let device = jiyu_net::argo::default_interface().ok_or("no network: no default route")?;
    // each socket is bound to it, and one that cannot be would go through the VPN there is
    #[cfg(unix)]
    tokio::net::UdpSocket::bind("0.0.0.0:0").await.and_then(|s| s.bind_device(Some(device.as_bytes()))).map_err(|e| format!("past the VPN by {device}: {e}"))?;
    let chain = url_test::plan(&plan.settings, &plan.config)?.ok_or("MHR with no server of yours is no tunnel")?;
    std::fs::create_dir_all(&plan.folder).map_err(|e| format!("{}: {e}", plan.folder.display()))?;
    let log = Arc::new(|level: i32, message: String| {
        let level = ["trace", "debug", "info", "warn", "error"].get(level as usize).unwrap_or(&"info");
        say("log", json!({"level": level, "message": message}));
    });
    let (began, within) = (Instant::now(), chain.within());
    let opening = Chain::open(&chain, jiyu_net::argo::past_tunnel(), &plan.folder, log);
    let opened = tokio::time::timeout(within, opening).await.map_err(|_| format!("no tunnel in {} s", within.as_secs()))??;
    let open_ms = began.elapsed().as_millis() as u64;
    let password = crate::new_key()?;
    let (proxy, at) = Proxy::start(opened.exit.clone(), plan.settings, password.clone(), Arc::new(say)).await?;
    say("opened", json!({
        "name": plan.name, "through": chain.first, "then": chain.last, "open_ms": open_ms, "device": device, "udp": !opened.exit.tcp_only(),
        "socks": format!("socks5h://hiddify:{password}@{at}"), "http": format!("http://hiddify:{password}@{at}"),
        "process": std::process::id(), "seconds": plan.seconds,
    }));
    Ok((opened, proxy, plan.seconds))
}

/// Every connection's bytes together, and how many are open.
#[derive(Default)]
struct All {
    up: AtomicU64,
    down: AtomicU64,
    open: AtomicU64,
}

/// A connection, told of when it ends.
struct Record {
    kind: &'static str,
    to: String,
    began: Instant,
    up: AtomicU64,
    down: AtomicU64,
    /// reads each way; UDP's are its packets
    sent: AtomicU64,
    came: AtomicU64,
    first: OnceLock<u64>,
    error: Mutex<Option<String>>,
    all: Arc<All>,
    say: Say,
}

impl Record {
    fn new(kind: &'static str, host: &str, port: u16, all: &Arc<All>, say: &Say) -> Arc<Record> {
        all.open.fetch_add(1, Relaxed);
        let to = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        Arc::new(Record {
            kind, to, began: Instant::now(), up: Default::default(), down: Default::default(), sent: Default::default(), came: Default::default(),
            first: OnceLock::new(), error: Mutex::default(), all: all.clone(), say: say.clone(),
        })
    }

    fn up(&self, n: usize) {
        self.sent.fetch_add(1, Relaxed);
        for count in [&self.up, &self.all.up] {
            count.fetch_add(n as u64, Relaxed);
        }
    }

    fn down(&self, n: usize) {
        self.first.get_or_init(|| self.began.elapsed().as_millis() as u64);
        self.came.fetch_add(1, Relaxed);
        for count in [&self.down, &self.all.down] {
            count.fetch_add(n as u64, Relaxed);
        }
    }

    /// `e`, kept for its line.
    fn failed(&self, e: impl ToString) -> io::Error {
        let e = e.to_string();
        *self.error.lock().unwrap() = Some(e.clone());
        io::Error::other(e)
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.all.open.fetch_sub(1, Relaxed);
        let mut v = json!({
            "to": self.to, "up": self.up.load(Relaxed), "down": self.down.load(Relaxed), "ms": self.began.elapsed().as_millis() as u64,
            "first_byte_ms": self.first.get(), "error": self.error.lock().unwrap().take(),
        });
        if self.kind == "udp" {
            (v["packets_up"], v["packets_down"]) = (self.sent.load(Relaxed).into(), self.came.load(Relaxed).into());
        }
        (self.say)(self.kind, v);
    }
}

async fn pump(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, count: impl Fn(usize)) -> io::Result<()> {
    let mut buf = vec![0; 64 << 10];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buf[..n]).await?;
        count(n);
    }
}

/// UDP through the hop, its packets counted.
struct Counted(Hop, Arc<Record>);

impl jiyu_net::dns::Tunnel for Counted {
    fn stream(&self, to: SocketAddr) -> tokio::io::DuplexStream {
        self.0.stream(to)
    }

    fn datagrams(&self, to: SocketAddr, socket: tokio::net::UdpSocket) -> tokio::task::JoinHandle<()> {
        let (hop, record) = (self.0.clone(), self.1.clone());
        tokio::spawn(async move {
            let carry = async {
                let (upstream, peer) = hop.socket(to)?;
                upstream.connect(peer).await?;
                let (mut up, mut down) = (vec![0; 65535], vec![0; 65535]);
                loop {
                    tokio::select! {
                        n = socket.recv(&mut up) => {
                            let n = n?;
                            upstream.send(&up[..n]).await?;
                            record.up(n);
                        }
                        n = upstream.recv(&mut down) => {
                            let n = n?;
                            record.down(n);
                            socket.send(&down[..n]).await?;
                        }
                    }
                }
            };
            let end: io::Result<()> = carry.await;
            if let Err(e) = end {
                record.failed(e);
            }
        })
    }
}

/// The proxy on the loopback, and what tells of each second.
struct Proxy {
    tasks: [tokio::task::JoinHandle<()>; 2],
    all: Arc<All>,
}

impl Proxy {
    async fn start(exit: Hop, settings: Value, password: String, say: Say) -> Result<(Proxy, SocketAddr), String> {
        let spec = Listener { address: ([127, 0, 0, 1], 0).into(), password: Some(password) };
        let listener = spec.bind().await.map_err(|e| e.to_string())?;
        let at = listener.local_addr().map_err(|e| e.to_string())?;
        let (settings, all) = (Arc::new(settings), Arc::<All>::default());
        let dial: Dial = {
            let (exit, settings, all, say) = (exit.clone(), settings.clone(), all.clone(), say.clone());
            Arc::new(move |host, port| {
                let (exit, settings, record) = (exit.clone(), settings.clone(), Record::new("tcp", &host, port, &all, &say));
                Box::pin(async move {
                    let to = exit.target(&settings, &host, port).await.map_err(|e| record.failed(e))?;
                    let (app, ours) = tokio::io::duplex(64 << 10);
                    tokio::spawn(async move {
                        let (from, back) = tokio::io::split(ours);
                        let carried = exit.ask(&to, |io| async {
                            let (read, write) = tokio::io::split(io);
                            tokio::try_join!(pump(from, write, |n| record.up(n)), pump(read, back, |n| record.down(n))).map_err(|e| e.to_string())
                        });
                        if let Err(e) = carried.await {
                            record.failed(e);
                        }
                    });
                    Ok(Box::new(app) as _)
                })
            })
        };
        let udp: DatagramDial = {
            let (all, say) = (all.clone(), say.clone());
            Arc::new(move |host, port| {
                let (exit, settings, record) = (exit.clone(), settings.clone(), Record::new("udp", &host, port, &all, &say));
                Box::pin(async move {
                    if exit.tcp_only() || !exit.takes_udp(port) {
                        return Err(record.failed(format!("it carries no UDP to port {port}")));
                    }
                    let ip = match host.parse() {
                        Ok(ip) => ip,
                        Err(_) => exit.resolve(&settings, &host).await.map_err(|e| record.failed(e))?,
                    };
                    Datagrams::through(&Counted(exit, record), SocketAddr::new(ip, port)).await
                })
            })
        };
        let seconds = {
            let all = all.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                let mut last = (0, 0);
                loop {
                    tick.tick().await;
                    let (now, open) = ((all.up.load(Relaxed), all.down.load(Relaxed)), all.open.load(Relaxed));
                    if open > 0 || now != last {
                        say("second", json!({"up": now.0 - last.0, "down": now.1 - last.1, "open": open}));
                    }
                    last = now;
                }
            })
        };
        Ok((Proxy { tasks: [spec.serve(listener, dial, udp, Arc::default()), seconds], all }, at))
    }

    /// Closes it and what is open through it, whose lines come now: the bytes up and down in all.
    async fn close(self) -> (u64, u64) {
        self.tasks.iter().for_each(|t| t.abort());
        for _ in 0..20 {
            if self.all.open.load(Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (self.all.up.load(Relaxed), self.all.down.load(Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(all: &[&str]) -> Vec<String> {
        all.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn a_command_is_read() {
        let r = request(&args(&["open", "proton", "stealth", "--minutes", "5"])).unwrap();
        assert_eq!((r.name.as_str(), r.protocol.as_str(), r.minutes, r.list), ("proton", "stealth", 5, false));
        assert_eq!(request(&args(&["open"])).unwrap().minutes, MINUTES);
        assert!(request(&args(&["list"])).unwrap().list);
        for bad in [&["open", "--minutes", "61"][..], &["open", "--minutes"], &["open", "--minutes", "0"], &["open", "a", "b", "c"], &["open", "--forever"], &["list", "a"]] {
            assert!(request(&args(bad)).is_err(), "{bad:?}");
        }
        // a start of the app is none
        assert_eq!(command(&args(&[]), Path::new("/")), None);
        assert_eq!(command(&args(&["--gapplication-service"]), Path::new("/")), None);
    }

    #[test]
    fn a_password_is_good_for_an_hour() {
        let mut none = Access::default();
        assert!(none.allows("").is_err() && none.allows("anything").is_err(), "off until the user sets one");
        let mut access = Access { password: "correct horse".into(), ..Default::default() };
        assert!(access.allows("").is_err() && access.allows("correct hors").is_err());
        assert!(access.until.is_none() && access.left().is_empty(), "a wrong one begins nothing");
        let (until, first) = access.allows("correct horse").unwrap();
        assert!(first && until > Instant::now() + HOUR - Duration::from_secs(5));
        assert_eq!(access.allows("correct horse").unwrap(), (until, false), "the hour is not begun again");
        assert_eq!(access.left(), "60 min left, nothing is open");
        (access.until, access.open) = (Some(Instant::now() + Duration::from_secs(90)), "Argo".into());
        assert_eq!(access.left(), "2 min left, Argo is open");
        access.until = Some(Instant::now());
        assert_eq!(access.left(), "");
    }

    #[test]
    fn device_keys_are_found_and_no_ssh_ones() {
        let mut found = HashSet::new();
        keys(&json!({"proton": {"private-key": "a", "servers": [{"public-key": "x"}]}, "endpoints": [{"type": "wireguard", "private_key": "b"}],
            "outbounds": [{"type": "ssh", "private_key": "c"}, {"type": "openvpn-client", "tls": {"client_key": "d"}}, {"private_key": ""}]}), &mut found);
        assert_eq!(found, ["a", "b", "d"].map(String::from).into());
    }

    #[test]
    fn a_name_finds_what_a_connect_would_run() {
        let parsed = json!({"outbounds": [
            {"type": "vless", "tag": "one", "server": "192.0.2.1", "server_port": 443, "uuid": "u"},
            {"type": "trojan", "tag": "two § 1", "server": "192.0.2.1", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "two § 2", "server": "192.0.2.2", "server_port": 443, "password": "p"}]});
        let p = store::Profiles { items: vec![store::Profile { parsed, ..Default::default() }], builtin: "mhr".into(), ..Default::default() };
        let mut s = store::Settings::default();
        s.chain.status = "unblocker".into();
        let of = |name: &str, protocol: &str| target(p.clone(), s.clone(), &Default::default(), name, protocol);
        for (name, protocol, runs) in [("argo", "", "argo"), ("Argo", "grpc", "argo"), ("warp", "", "warp"), ("warp", "masque", "warp_masque"), ("proton", "tcp", "proton"), ("tor", "Snowflake", "tor"), ("fragment", "", "fragment")] {
            let t = of(name, protocol).unwrap_or_else(|e| panic!("{name} {protocol}: {e}"));
            assert_eq!((t.settings.builtin_profile.as_str(), t.settings.chain.status.as_str()), (runs, "off"), "{name} {protocol}");
        }
        assert_eq!(of("argo", "gRPC").unwrap().settings.argo.protocol, "B");
        assert_eq!(of("proton", "Stealth").unwrap().settings.proton.protocol, "wireguard-tls");
        for name in ["1", "one"] {
            let t = of(name, "").unwrap();
            assert!(t.content.contains("vless") && !t.content.contains("trojan") && t.settings.builtin_profile.is_empty(), "{}", t.content);
        }
        assert!(of("3", "").unwrap().content.contains("192.0.2.2"));
        for (name, protocol, why) in [("two", "", "2, 3"), ("4", "", "jiyu list"), ("mhr", "", "MHR"), ("", "", "MHR"), ("proton", "quic", "Stealth"), ("one", "udp", "its own")] {
            let e = of(name, protocol).err().unwrap();
            assert!(e.contains(why), "{name} {protocol}: {e}");
        }
        let listed = list(&p);
        assert!(listed.iter().any(|l| l == "proton\tAuto, UDP, TCP, Stealth") && listed.iter().any(|l| l == "2\ttwo\ttrojan"), "{listed:?}");
        assert!(!listed.iter().any(|l| l.starts_with("mhr") || l.contains("192.0.2")), "{listed:?}");
    }

    /// Through the proxy to a server that says all back, over TCP and UDP: what comes, and what is told of it.
    #[tokio::test]
    async fn what_goes_through_is_told() {
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        let say: Say = Arc::new(move |event, v| drop(tell.send((event.to_string(), v))));
        let (proxy, at) = Proxy::start(Hop::direct(jiyu_net::dns::Ways::plain()), json!({}), "secret".into(), say).await.unwrap();
        assert!(at.ip().is_loopback());

        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tcp, echo) = (site.local_addr().unwrap(), tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut io, _) = site.accept().await.unwrap();
            let (mut read, mut write) = io.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        tokio::spawn(async move {
            let mut buf = [0; 2000];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        // the password is asked for
        let mut io = tokio::net::TcpStream::connect(at).await.unwrap();
        io.write_all(&[5, 1, 0]).await.unwrap();
        let mut no = [0; 2];
        io.read_exact(&mut no).await.unwrap();
        assert_eq!(no, [5, 255]);

        let dial = jiyu_net::fetch::local_proxy(at.port(), Some("secret")).unwrap();
        let mut io = dial(tcp.ip().to_string(), tcp.port()).await.unwrap();
        io.write_all(b"hello").await.unwrap();
        io.shutdown().await.unwrap();
        let mut back = Vec::new();
        io.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"hello");

        let mut control = tokio::net::TcpStream::connect(at).await.unwrap();
        control.write_all(b"\x05\x01\x02\x01\x07hiddify\x06secret\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00").await.unwrap();
        let mut answer = [0; 14];
        control.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer[..6], [5, 2, 1, 0, 5, 0]);
        let app = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend(udp.port().to_be_bytes());
        packet.extend([7; 1200]);
        app.send_to(&packet, ("127.0.0.1", u16::from_be_bytes([answer[12], answer[13]]))).await.unwrap();
        let mut buf = [0; 2000];
        assert_eq!(app.recv(&mut buf).await.unwrap(), packet.len());

        assert_eq!(proxy.close().await, (1205, 1205));
        let mut ends = std::collections::HashMap::new();
        while let Ok((event, v)) = told.try_recv() {
            ends.insert(event, v);
        }
        assert_eq!((&ends["tcp"]["to"], &ends["tcp"]["up"], &ends["tcp"]["down"], &ends["tcp"]["error"]), (&json!(tcp.to_string()), &json!(5), &json!(5), &Value::Null));
        assert!(ends["tcp"]["first_byte_ms"].is_u64());
        assert_eq!((&ends["udp"]["packets_up"], &ends["udp"]["packets_down"], &ends["udp"]["down"]), (&json!(1), &json!(1), &json!(1200)));
        assert!(tokio::net::TcpStream::connect(at).await.is_err(), "nothing listens after it");
    }
}
