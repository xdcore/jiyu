//! The Tor page of both apps: which bridge it goes by, the user's own, those of Tor's service, and the exit's country.

use jiyu_net::tor::{self, CHOICES, EXITS};
use serde_json::{Value, json};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::path::{Path, PathBuf};

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;

/// What the page says, as the settings' `unblocker.tor` has it.
pub fn read(ui: &AppWindow) -> Value {
    json!({"bridge": CHOICES.get(ui.get_tor_bridge().max(0) as usize).unwrap_or(&CHOICES[0]).0, "lines": ui.get_tor_lines().trim(),
        "exit": EXITS.get(ui.get_tor_exit().max(0) as usize).unwrap_or(&EXITS[0]).0})
}

/// The page with what the settings have.
pub fn show(ui: &AppWindow, own: &Value, folder: &Path) {
    let names = |all: &[(&str, &str)]| ModelRc::new(VecModel::from(all.iter().map(|c| SharedString::from(c.1)).collect::<Vec<_>>()));
    ui.set_tor_bridge_labels(names(&CHOICES));
    ui.set_tor_exit_labels(names(&EXITS));
    ui.set_tor_exit(EXITS.iter().position(|e| own["exit"] == e.0).unwrap_or(0) as i32);
    ui.set_tor_bridge(CHOICES.iter().position(|c| own["bridge"] == c.0).unwrap_or(0) as i32);
    ui.set_tor_lines(own["lines"].as_str().unwrap_or_default().into());
    judge(ui, folder);
}

/// What is wrong with it, and the bridges there are.
fn judge(ui: &AppWindow, folder: &Path) {
    let (own, (_, kinds)) = (read(ui), tor::fetched(folder));
    ui.set_tor_wrong(if own["lines"] == "" { "".into() } else { tor::check(&own).err().unwrap_or_default().into() });
    ui.set_tor_fetched(if kinds.is_empty() { "None yet: Tor asks for them by itself when it needs one.".into() } else { kinds.into() });
}

/// `settings`: those of now; `changed`: keeps what the page says.
pub fn bind(ui: &AppWindow, folder: PathBuf, settings: impl Fn() -> Value + 'static, changed: impl Fn() + 'static) {
    ui.on_tor_changed({
        let (weak, folder) = (ui.as_weak(), folder.clone());
        move || {
            judge(&weak.unwrap(), &folder);
            changed();
        }
    });
    let weak = ui.as_weak();
    ui.on_tor_get(move || {
        weak.unwrap().set_tor_busy(true);
        let (weak, folder, settings) = (weak.clone(), folder.clone(), settings());
        std::thread::spawn(move || {
            let got = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string()).and_then(|rt| rt.block_on(tor::fetch(&settings, &folder)));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_tor_busy(false);
                ui.set_tor_error(got.err().unwrap_or_default().into());
                judge(&ui, &folder);
            });
        });
    });
}
