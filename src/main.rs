mod core;
mod store;

use crate::core::hcommon::Empty;
use crate::core::hcore::CoreStates;
use crate::core::{Core, ServiceClient};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;
use tokio::task::JoinHandle;

slint::include_modules!();

/// The core's UDP noise levels (hiddify-core v2/config/wireguard_noise.go).
const NOISE_LEVELS: [&str; 16] = [
    "off", "light", "balanced", "high", "sip", "stun", "stun-lite", "stun-classic", "turn", "sip-options",
    "sip-register", "discord", "dht", "tftp", "ssdp", "custom",
];

type CoreCell = Arc<OnceCell<Result<Core, String>>>;

async fn core(cell: &CoreCell) -> Result<&Core, String> {
    cell.get_or_init(Core::start).await.as_ref().map_err(Clone::clone)
}

fn main() -> Result<(), slint::PlatformError> {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let _rt = rt.enter();
    let ui = AppWindow::new()?;

    let settings = Arc::new(Mutex::new(store::load_settings()));
    let profiles = Arc::new(Mutex::new(store::load_profiles()));
    let core_cell: CoreCell = Arc::new(OnceCell::new());
    // the status streams of the running connection, ended at disconnect
    let watchers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();

    show_settings(&ui, &settings.lock().unwrap());
    show_profiles(&ui, &profiles.lock().unwrap());

    // the core starts with the window, so the first connect does not wait for it
    {
        let (cell, weak) = (core_cell.clone(), ui.as_weak());
        tokio::spawn(async move {
            if let Err(e) = core(&cell).await {
                set_message(&weak, e);
            }
        });
    }

    ui.on_settings_changed({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move || {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            let was_on_login = s.start_on_login;
            read_settings(&ui, &mut s);
            let mut err = store::save_settings(&s).err().map(|e| format!("Could not save settings: {e}"));
            if s.start_on_login != was_on_login {
                if let Err(e) = store::set_start_on_login(s.start_on_login) {
                    err = Some(format!("Could not change start on login: {e}"));
                }
            }
            if let Some(e) = err {
                ui.set_message(e.into());
            }
        }
    });

    ui.on_select_profile({
        let profiles = profiles.clone();
        move |i| {
            let mut p = profiles.lock().unwrap();
            p.selected = i.max(0) as usize;
            let _ = store::save_profiles(&p);
        }
    });

    ui.on_add_profile({
        let (weak, profiles, cell) = (ui.as_weak(), profiles.clone(), core_cell.clone());
        move |name, content| {
            let ui = weak.unwrap();
            let (name, content) = (name.trim().to_string(), content.trim().to_string());
            if name.is_empty() {
                return ui.set_add_error("Give it a name.".into());
            }
            if !store::is_wireguard(&content) {
                return ui.set_add_error("Only WireGuard profiles for now: a config file or a wg:// link.".into());
            }
            ui.set_add_error("Checking…".into());
            let (weak, profiles, cell) = (weak.clone(), profiles.clone(), cell.clone());
            tokio::spawn(async move {
                // the core's parser decides: what it cannot run is not saved
                let checked = match core(&cell).await {
                    Ok(core) => core.parse(&content).await.map(|_| ()),
                    Err(e) => Err(e),
                };
                let _ = weak.upgrade_in_event_loop(move |ui| match checked {
                    Err(e) => ui.set_add_error(format!("Not a profile the core can run: {e}").into()),
                    Ok(()) => {
                        let mut p = profiles.lock().unwrap();
                        p.items.push(store::Profile { name, content });
                        p.selected = p.items.len() - 1;
                        if let Err(e) = store::save_profiles(&p) {
                            return ui.set_add_error(format!("Could not save: {e}").into());
                        }
                        show_profiles(&ui, &p);
                        ui.set_add_error("".into());
                        ui.set_adding(false);
                    }
                });
            });
        }
    });

    ui.on_delete_profile({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move || {
            let ui = weak.unwrap();
            let mut p = profiles.lock().unwrap();
            let i = p.selected;
            if i < p.items.len() {
                p.items.remove(i);
                p.selected = p.selected.min(p.items.len().saturating_sub(1));
                let _ = store::save_profiles(&p);
                show_profiles(&ui, &p);
            }
        }
    });

    ui.on_toggle_connection({
        let (weak, profiles, settings, cell, watchers) =
            (ui.as_weak(), profiles.clone(), settings.clone(), core_cell.clone(), watchers.clone());
        move || {
            let ui = weak.unwrap();
            let state = ui.get_state();
            ui.set_message("".into());
            if state == "on" {
                set_state(&ui, "stopping", "Disconnecting…");
                stop_watching(&watchers);
                let (weak, cell) = (weak.clone(), cell.clone());
                tokio::spawn(async move {
                    if let Ok(core) = core(&cell).await {
                        core.disconnect().await;
                    }
                    let _ = weak.upgrade_in_event_loop(|ui| set_state(&ui, "off", "Disconnected"));
                });
                return;
            }
            if state != "off" {
                return;
            }
            let profile = {
                let p = profiles.lock().unwrap();
                p.items.get(p.selected).cloned()
            };
            let Some(profile) = profile else {
                return ui.set_message("Add a WireGuard profile first.".into());
            };
            let settings = settings.lock().unwrap().clone();
            set_state(&ui, "connecting", "Connecting…");
            let (weak, cell, watchers) = (weak.clone(), cell.clone(), watchers.clone());
            tokio::spawn(async move {
                let result = match core(&cell).await {
                    Ok(core) => {
                        let r = core.connect(&profile.name, &profile.content, &settings).await;
                        if r.is_err() {
                            // a half-made start must not stay up in the service
                            core.disconnect().await;
                        }
                        r
                    }
                    Err(e) => Err(e),
                };
                match result {
                    Ok(client) => {
                        let _ = weak.upgrade_in_event_loop(|ui| set_state(&ui, "on", "Connected"));
                        *watchers.lock().unwrap() = watch(client, weak);
                    }
                    Err(e) => {
                        let _ = weak.upgrade_in_event_loop(move |ui| {
                            set_state(&ui, "off", "Disconnected");
                            ui.set_message(e.into());
                        });
                    }
                }
            });
        }
    });

    ui.run()?;

    // the tunnel does not outlive the app
    stop_watching(&watchers);
    if let Some(Ok(core)) = core_cell.get() {
        rt.block_on(core.disconnect());
    }
    Ok(())
}

fn set_state(ui: &AppWindow, state: &str, text: &str) {
    ui.set_state(state.into());
    ui.set_status_text(text.into());
}

fn set_message(weak: &Weak<AppWindow>, message: String) {
    let _ = weak.upgrade_in_event_loop(move |ui| ui.set_message(message.into()));
}

fn stop_watching(watchers: &Mutex<Vec<JoinHandle<()>>>) {
    for w in watchers.lock().unwrap().drain(..) {
        w.abort();
    }
}

/// Follows the running tunnel: its state, and its traffic each second.
fn watch(client: ServiceClient, weak: Weak<AppWindow>) -> Vec<JoinHandle<()>> {
    let status = {
        let (mut client, weak) = (client.clone(), weak.clone());
        tokio::spawn(async move {
            if let Ok(res) = client.core_info_listener(Empty {}).await {
                let mut stream = res.into_inner();
                while let Ok(Some(info)) = stream.message().await {
                    if CoreStates::try_from(info.core_state) == Ok(CoreStates::Stopped) {
                        break;
                    }
                }
            }
            // the stream ends with the tunnel: stopped, or the service gone (a disconnect aborts this first)
            let _ = weak.upgrade_in_event_loop(|ui| {
                set_state(&ui, "off", "Disconnected");
                ui.set_message("The VPN stopped.".into());
            });
        })
    };
    let traffic = {
        let mut client = client;
        tokio::spawn(async move {
            let Ok(res) = client.get_system_info_stream(Empty {}).await else { return };
            let mut stream = res.into_inner();
            while let Ok(Some(info)) = stream.message().await {
                let (up, down) = (speed(info.uplink), speed(info.downlink));
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_up(up.into());
                    ui.set_down(down.into());
                });
            }
        })
    };
    vec![status, traffic]
}

fn speed(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    match b {
        b if b >= 1e6 => format!("{:.1} MB/s", b / 1e6),
        b if b >= 1e3 => format!("{:.0} KB/s", b / 1e3),
        b => format!("{b:.0} B/s"),
    }
}

fn show_profiles(ui: &AppWindow, p: &store::Profiles) {
    let names: Vec<SharedString> = p.items.iter().map(|x| x.name.as_str().into()).collect();
    ui.set_profiles(ModelRc::new(VecModel::from(names)));
    ui.set_profile_index(p.selected.min(p.items.len().saturating_sub(1)) as i32);
}

fn show_settings(ui: &AppWindow, s: &store::Settings) {
    ui.set_dark(s.dark);
    ui.set_start_on_login(s.start_on_login);
    ui.set_url_test(s.url_test.as_str().into());
    ui.set_remote_dns(s.remote_dns.as_str().into());
    ui.set_direct_dns(s.direct_dns.as_str().into());
    ui.set_fake_dns(s.fake_dns);
    let levels: Vec<SharedString> = NOISE_LEVELS.iter().map(|&l| l.into()).collect();
    ui.set_noise_levels(ModelRc::new(VecModel::from(levels)));
    ui.set_noise_index(NOISE_LEVELS.iter().position(|&l| l == s.noise_level).unwrap_or(0) as i32);
    ui.set_noise_count(s.noise_count.as_str().into());
    ui.set_noise_size(s.noise_size.as_str().into());
    ui.set_noise_delay(s.noise_delay.as_str().into());
}

fn read_settings(ui: &AppWindow, s: &mut store::Settings) {
    s.dark = ui.get_dark();
    s.start_on_login = ui.get_start_on_login();
    s.url_test = ui.get_url_test().trim().to_string();
    s.remote_dns = ui.get_remote_dns().trim().to_string();
    s.direct_dns = ui.get_direct_dns().trim().to_string();
    s.fake_dns = ui.get_fake_dns();
    s.noise_level = NOISE_LEVELS.get(ui.get_noise_index() as usize).unwrap_or(&"off").to_string();
    s.noise_count = ui.get_noise_count().trim().to_string();
    s.noise_size = ui.get_noise_size().trim().to_string();
    s.noise_delay = ui.get_noise_delay().trim().to_string();
}
