//! Desktop proxy settings belong to the desktop user, outside the VPN service.
#[cfg(windows)]
pub(crate) use on_windows::SystemProxy;

#[cfg(windows)]
mod on_windows {
    /// Windows' own settings (src/windows.rs)
    pub(crate) struct SystemProxy(#[allow(dead_code)] crate::windows::SystemProxy);

    impl SystemProxy {
        pub fn enable(address: &str, _socks: bool) -> Result<Self, String> {
            crate::windows::SystemProxy::enable(address).map(Self)
        }
    }
}

#[cfg(unix)]
pub(crate) use on_linux::SystemProxy;

#[cfg(unix)]
mod on_linux {
use std::{net::SocketAddr, process::Command};

struct Setting {
    set: String,
    args: Vec<String>,
    previous: String,
}

pub(crate) struct SystemProxy(Vec<Setting>);

fn command(program: &str, args: &[String]) -> Result<String, String> {
    let output = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim_end().to_owned())
}

impl SystemProxy {
    pub fn enable(address: &str, socks: bool) -> Result<Self, String> {
        let address: SocketAddr = address.parse().map_err(|_| "Invalid system proxy address")?;
        let mut settings = Self(Vec::new());
        let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_ascii_lowercase();
        let kde = ["6", "5"].into_iter().find(|version| {
            command(&format!("kreadconfig{version}"), &["--version".into()]).is_ok()
                && command(&format!("kwriteconfig{version}"), &["--version".into()]).is_ok()
        });
        let gnome = || command("gsettings", &["get".into(), "org.gnome.system.proxy".into(), "mode".into()]).is_ok();
        if let Some(version) = kde.filter(|_| desktop.contains("kde") || desktop.contains("plasma") || !gnome()) {
            let set = format!("kwriteconfig{version}");
            let get = format!("kreadconfig{version}");
            let proxy = format!("http://{} {}", address.ip(), address.port());
            let mut keys = vec![("httpProxy", proxy.clone()), ("httpsProxy", proxy), ("Authmode", "0".into())];
            if socks {
                keys.push(("socksProxy", format!("socks://{} {}", address.ip(), address.port())));
            }
            keys.push(("ProxyType", "1".into()));
            for (key, value) in keys {
                let args: Vec<String> = ["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key].map(str::to_owned).into();
                let mut read = args.clone();
                read.extend(["--default".into(), "JIYU_KEY_MISSING".into()]);
                let previous = command(&get, &read)?;
                settings.apply(set.clone(), args, previous, value)?;
            }
            notify_kde();
        } else if gnome() {
            for protocol in if socks { &["http", "https", "socks"][..] } else { &["http", "https"][..] } {
                let schema = format!("org.gnome.system.proxy.{protocol}");
                settings.gnome(&schema, "host", format!("'{}'", address.ip()))?;
                settings.gnome(&schema, "port", address.port().to_string())?;
            }
            settings.gnome("org.gnome.system.proxy.http", "enabled", "true".into())?;
            settings.gnome("org.gnome.system.proxy", "use-same-proxy", "false".into())?;
            settings.gnome("org.gnome.system.proxy", "mode", "'manual'".into())?;
        } else {
            return Err("System Proxy needs a desktop with GNOME proxy settings or KDE KIO".into());
        }
        Ok(settings)
    }

    fn gnome(&mut self, schema: &str, key: &str, value: String) -> Result<(), String> {
        let previous = command("gsettings", &["get".into(), schema.into(), key.into()])?;
        self.apply("gsettings".into(), vec!["set".into(), schema.into(), key.into()], previous, value)
    }

    fn apply(&mut self, set: String, args: Vec<String>, previous: String, value: String) -> Result<(), String> {
        let mut write = args.clone();
        write.push(value);
        command(&set, &write)?;
        self.0.push(Setting { set, args, previous });
        Ok(())
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        let mut kde = false;
        for Setting { set, mut args, previous } in self.0.drain(..).rev() {
            kde |= set.starts_with("kwriteconfig");
            if previous == "JIYU_KEY_MISSING" { args.push("--delete".into()); }
            else { args.push(previous); }
            if let Err(error) = command(&set, &args) {
                eprintln!("System Proxy: {error}");
            }
        }
        if kde { notify_kde() }
    }
}

fn notify_kde() {
    let _ = command("dbus-send", &["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"].map(str::to_owned));
}
}
