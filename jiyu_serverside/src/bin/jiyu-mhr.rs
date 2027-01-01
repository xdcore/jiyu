//! What MHR carries everything by: behind the user's Apps Script, on a port of its own, with no TLS, as what goes through is VMess's.

use jiyu_net::serve;
use jiyu_serverside::{Front, Kind, listen, port, random, text, vmess};
use serde_json::{Value, json};

fn main() -> std::process::ExitCode {
    jiyu_serverside::main(kind())
}

fn kind() -> Kind {
    Kind { name: "jiyu-mhr", new, user: vmess::user, links: |s, u| vec![line(s, u)], run }
}

/// `site`: a folder, shown to whoever is no user
fn new() -> Value {
    let path: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
    json!({"host": "", "port": 8000, "path": format!("/{path}"), "site": "", "dns": "1.1.1.1", "users": []})
}

/// What goes in Settings > MHR.
fn line(s: &Value, user: &Value) -> String {
    let host = text(s, "host");
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    format!("http://{}@{host}:{}{}", text(user, "id"), s["port"], text(s, "path"))
}

fn run(settings: Value) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let path = text(&settings, "path").to_string();
        if path.len() < 2 || !path.starts_with('/') {
            return Err("the settings' path is none".into());
        }
        let front = Front::new(None, &settings, b"")?;
        let server = vmess::Server::at(&settings, String::new(), "MHR's server")?;
        let sessions = serve::sessions(move |io| server.spawn(io));
        tokio::spawn(front.clone().keep());
        listen(port(&settings)?, |tcp| {
            let ((_, site), sessions, path) = (front.now(), sessions.clone(), path.clone());
            async move { serve::pieces(Box::new(tcp), &path, &sessions, &site).await }
        }).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Jiyu itself takes the line as it is printed.
    #[test]
    fn a_line_is_read_back() {
        for host in ["192.0.2.1", "2001:db8::1", "a.test"] {
            let mut settings = new();
            settings["host"] = json!(host);
            let line = line(&settings, &vmess::user(&settings).unwrap());
            assert!(jiyu_net::mhr::pieces::Own::from_settings(&json!({"mhr": {"server": line}})).unwrap().is_some(), "{line}");
        }
    }
}
