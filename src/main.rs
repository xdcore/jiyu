mod configs;
mod core;
mod profile;
mod rules;
mod store;

use crate::core::hcommon::Empty;
use crate::core::hcore::CoreStates;
use crate::core::{Core, ServiceClient};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;
use tokio::task::JoinHandle;

slint::include_modules!();

/// The core's UDP noise levels (hiddify-core v2/config/wireguard_noise.go).
const NOISE_LEVELS: [&str; 16] = [
    "off", "light", "balanced", "high", "sip", "stun", "stun-lite", "stun-classic", "turn", "sip-options",
    "sip-register", "discord", "dht", "tftp", "ssdp", "custom",
];

/// The current app's URL test addresses (config_option_repository.dart), then Custom.
const URL_PRESETS: [&str; 11] = [
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "https://redirector.googlevideo.com/generate_204",
    "http://cp.cloudflare.com",
    "http://kernel.org",
    "http://detectportal.firefox.com",
    "http://captive.apple.com/hotspot-detect.html",
    "https://1.1.1.1",
    "http://1.1.1.1",
    "Custom",
];

/// (core value, label, note)
const IPV6_MODES: [(&str, &str, &str); 3] = [
    ("ipv4_only", "Off (IPv4 only)", "Apps use IPv4 only. IPv6 is refused at once."),
    ("prefer_ipv4", "On, IPv4 first", "IPv4 first. IPv6 only through a proxy verified to carry it."),
    ("prefer_ipv6", "On, IPv6 first", "IPv6 first, only through a proxy verified to carry it."),
];

/// Why the last download of each rule-set failed, by URL, until the next download.
type Failures = Arc<Mutex<HashMap<String, String>>>;

type CoreCell = Arc<OnceCell<Result<Core, String>>>;

async fn core(cell: &CoreCell) -> Result<&Core, String> {
    cell.get_or_init(Core::start).await.as_ref().map_err(Clone::clone)
}

fn main() -> Result<(), slint::PlatformError> {
    // two workers are plenty for a few gRPC streams and a download, not one per CPU
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio runtime");
    let _rt = rt.enter();
    let ui = AppWindow::new()?;

    let settings = Arc::new(Mutex::new(store::load_settings()));
    let profiles = Arc::new(Mutex::new(store::load_profiles()));
    let core_cell: CoreCell = Arc::new(OnceCell::new());
    // the status streams of the running connection, ended at disconnect
    let watchers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();

    let failures: Failures = Arc::default();
    // the rule the rule page shows, by its place in the list
    let current: Arc<Mutex<usize>> = Arc::default();
    show_settings(&ui, &settings.lock().unwrap());
    ui.set_route_labels(ModelRc::new(VecModel::from(profile::ROUTES.iter().map(|r| SharedString::from(r.1)).collect::<Vec<_>>())));
    show_profiles(&ui, &profiles.lock().unwrap());

    // the core starts with the window, so the first connect does not wait for it
    {
        let (cell, weak) = (core_cell.clone(), ui.as_weak());
        let profiles = profiles.clone();
        tokio::spawn(async move {
            let core = match core(&cell).await {
                Ok(core) => core,
                Err(e) => return set_message(&weak, e),
            };
            // profiles saved before they kept their configs: parsed once now
            let old: Vec<(usize, String)> = {
                let p = profiles.lock().unwrap();
                p.items.iter().enumerate().filter(|(_, x)| x.parsed.is_null()).map(|(i, x)| (i, x.content.clone())).collect()
            };
            for (i, content) in old {
                let Ok(parsed) = core.parse(&content).await else { continue };
                let Ok(parsed) = serde_json::from_str(&parsed) else { continue };
                let mut p = profiles.lock().unwrap();
                if let Some(item) = p.items.get_mut(i).filter(|x| x.content == content) {
                    item.parsed = parsed;
                }
                let _ = store::save_profiles(&p);
                let snapshot = p.clone();
                let _ = weak.upgrade_in_event_loop(move |ui| show_profiles(&ui, &snapshot));
            }
        });
    }

    ui.on_download_rule_sets({
        let (weak, settings, failures, current) = (ui.as_weak(), settings.clone(), failures.clone(), current.clone());
        move || {
            let ui = weak.unwrap();
            let rule = *current.lock().unwrap();
            let urls = rule_set_urls(&settings.lock().unwrap().rules, rule);
            failures.lock().unwrap().clear();
            ui.set_downloading(true);
            // shown only while the page still shows this rule
            let show = {
                let current = current.clone();
                move |ui: &AppWindow, urls: &[String], active: Option<(&str, Option<f32>)>, failures: &Failures| {
                    if *current.lock().unwrap() == rule {
                        show_rule_sets(ui, urls, active, &failures.lock().unwrap());
                    }
                }
            };
            let (weak, failures) = (weak.clone(), failures.clone());
            tokio::spawn(async move {
                // one after another, as the current app does
                for url in &urls {
                    let mut shown = None;
                    let progress = |part: Option<f32>| {
                        // the UI moves by whole percents, not by every chunk
                        let percent = part.map(|p| (p * 100.0) as i32);
                        if shown == Some(percent) {
                            return;
                        }
                        shown = Some(percent);
                        let (urls, url, failures, show) = (urls.clone(), url.clone(), failures.clone(), show.clone());
                        let _ = weak.upgrade_in_event_loop(move |ui| show(&ui, &urls, Some((&url, part)), &failures));
                    };
                    if let Err(e) = rules::download(url, progress).await {
                        failures.lock().unwrap().insert(url.clone(), e);
                    }
                }
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_downloading(false);
                    show(&ui, &urls, None, &failures);
                });
            });
        }
    });

    rule_callbacks(&ui, &settings, &current, &failures);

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
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move |i| {
            let mut p = profiles.lock().unwrap();
            p.selected = i.max(0) as usize;
            let _ = store::save_profiles(&p);
            show_profiles(&weak.unwrap(), &p);
        }
    });

    ui.on_add_profile({
        let (weak, profiles, cell, settings) = (ui.as_weak(), profiles.clone(), core_cell.clone(), settings.clone());
        move |name, input| {
            let ui = weak.unwrap();
            // the dialog adds, or replaces the profile it edits
            let editing = usize::try_from(ui.get_editing()).ok();
            let user_agent = ui.get_dialog_user_agent().to_string();
            let route = profile::ROUTES.get(ui.get_dialog_route() as usize).map_or("", |r| r.0).to_string();
            ui.set_add_error(if route.is_empty() { "Checking…".into() } else { "Checking… (a tunnel's route takes a while to come up)".into() });
            let settings = settings.lock().unwrap().clone();
            let (weak, profiles, cell) = (weak.clone(), profiles.clone(), cell.clone());
            tokio::spawn(async move {
                // the core's parser decides: what it cannot run is not saved
                let resolved = match core(&cell).await {
                    Ok(core) => match core.apply(&settings).await {
                        Ok(()) => profile::resolve(core, &name, &input, &user_agent, &route).await,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                let _ = weak.upgrade_in_event_loop(move |ui| match resolved {
                    Err(e) => ui.set_add_error(e.into()),
                    Ok(new) => {
                        let mut p = profiles.lock().unwrap();
                        match editing.filter(|&i| i < p.items.len()) {
                            Some(i) => {
                                // the same config stays picked, as far as there is one
                                let picked = p.items[i].picked;
                                p.items[i] = store::Profile { picked, ..new };
                                p.selected = i;
                            }
                            None => {
                                p.items.push(new);
                                p.selected = p.items.len() - 1;
                            }
                        }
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

    ui.on_edit_profile({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move || {
            let ui = weak.unwrap();
            let p = profiles.lock().unwrap();
            let Some(item) = p.items.get(p.selected) else { return };
            ui.set_editing(p.selected as i32);
            ui.set_dialog_name(item.name.as_str().into());
            // a subscription is edited as its link
            ui.set_dialog_content(if item.url.is_empty() { item.content.as_str() } else { item.url.as_str() }.into());
            ui.set_dialog_user_agent(item.user_agent.as_str().into());
            ui.set_dialog_route(profile::ROUTES.iter().position(|r| r.0 == item.route).unwrap_or(0) as i32);
            ui.set_add_error("".into());
        }
    });

    ui.on_update_profile({
        let (weak, profiles, cell, settings) = (ui.as_weak(), profiles.clone(), core_cell.clone(), settings.clone());
        move || {
            let settings = settings.lock().unwrap().clone();
            let (i, item) = {
                let p = profiles.lock().unwrap();
                match p.items.get(p.selected) {
                    Some(item) if !item.url.is_empty() => (p.selected, item.clone()),
                    _ => return,
                }
            };
            set_message(&weak, format!("Updating {}…", item.name));
            let (weak, profiles, cell) = (weak.clone(), profiles.clone(), cell.clone());
            tokio::spawn(async move {
                // the same link and the user's name for it; the content is the server's answer now
                let resolved = match core(&cell).await {
                    Ok(core) => match core.apply(&settings).await {
                        Ok(()) => profile::resolve(core, &item.name, &item.url, &item.user_agent, &item.route).await,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                let _ = weak.upgrade_in_event_loop(move |ui| match resolved {
                    Err(e) => ui.set_message(format!("Could not update {}: {e}", item.name).into()),
                    Ok(new) => {
                        let mut p = profiles.lock().unwrap();
                        if p.items.get(i).is_some_and(|x| x.url == item.url) {
                            p.items[i] = store::Profile { picked: item.picked, ..new };
                        }
                        show_profiles(&ui, &p);
                        let saved = store::save_profiles(&p);
                        ui.set_message(match saved {
                            Ok(()) => format!("Updated {}.", item.name),
                            Err(e) => format!("Could not save: {e}"),
                        }.into());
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

    ui.on_pick_config({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move |i| {
            let mut p = profiles.lock().unwrap();
            let s = p.selected;
            if let Some(item) = p.items.get_mut(s) {
                item.picked = i.max(0) as usize;
            }
            let _ = store::save_profiles(&p);
            show_profiles(&weak.unwrap(), &p);
        }
    });
    // the config the page shows, by its place among the selected profile's configs
    let editing_config: Arc<Mutex<usize>> = Arc::default();
    ui.on_edit_config({
        let (weak, profiles, editing_config) = (ui.as_weak(), profiles.clone(), editing_config.clone());
        move |i| {
            *editing_config.lock().unwrap() = i.max(0) as usize;
            show_config(&weak.unwrap(), &profiles.lock().unwrap(), i.max(0) as usize);
        }
    });
    ui.on_config_field_edited({
        let (weak, profiles, editing_config) = (ui.as_weak(), profiles.clone(), editing_config.clone());
        move |field, text| {
            let ui = weak.unwrap();
            let mut p = profiles.lock().unwrap();
            let s = p.selected;
            let Some(item) = p.items.get_mut(s) else { return };
            let Some(&e) = configs::entries(&item.parsed).get(*editing_config.lock().unwrap()) else { return };
            let config = &mut item.parsed[e.list][e.index];
            let Some(f) = configs::fields(config).get(field.max(0) as usize).cloned() else { return };
            // a number that does not read as one waits, shown, until it does
            match configs::set(config, &f, &text) {
                Ok(()) => {
                    ui.set_config_error("".into());
                    if let Err(e) = store::save_profiles(&p) {
                        ui.set_config_error(format!("Could not save: {e}").into());
                    }
                    show_configs(&ui, p.items.get(s));
                }
                Err(e) => ui.set_config_error(e.into()),
            }
        }
    });
    ui.on_mhr_new_key({
        let weak = ui.as_weak();
        move || {
            let ui = weak.unwrap();
            match new_key() {
                Ok(key) => {
                    ui.set_mhr_key(key.into());
                    ui.set_mhr_note("A new key: save Code.gs (and worker.js) again and deploy them.".into());
                    ui.invoke_settings_changed();
                }
                Err(e) => ui.set_mhr_note(format!("Could not make a key: {e}").into()),
            }
        }
    });
    ui.on_mhr_save_script({
        let weak = ui.as_weak();
        move |name| {
            let ui = weak.unwrap();
            let (key, worker) = (ui.get_mhr_key().trim().to_string(), ui.get_mhr_worker().trim().to_string());
            if key.is_empty() {
                return ui.set_mhr_note("Make a key first (New key), or write your own.".into());
            }
            let quote = |v: &str| serde_json::to_string(v).unwrap();
            let script = if name == "Code.gs" {
                include_str!("../assets/mhr/Code.gs").replacen("\"__AUTH_KEY__\"", &quote(&key), 1).replacen("\"__WORKER_URL__\"", &quote(&worker), 1)
            } else {
                include_str!("../assets/mhr/worker.js").replacen("\"__AUTH_KEY__\"", &quote(&key), 1)
            };
            let path = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default().join(name.as_str());
            ui.set_mhr_note(match std::fs::write(&path, script) {
                Ok(()) => format!("Saved to {}. It holds your key: keep it to yourself.", path.display()),
                Err(e) => format!("Could not save {name}: {e}"),
            }.into());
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
                return ui.set_message("Add a profile first.".into());
            };
            let settings = settings.lock().unwrap().clone();
            set_state(&ui, "connecting", "Connecting…");
            let (weak, cell, watchers) = (weak.clone(), cell.clone(), watchers.clone());
            tokio::spawn(async move {
                let result = match core(&cell).await {
                    Ok(core) => {
                        // only the picked config runs, with what it goes through, as v2rayNG connects
                        let content = picked_content(&profile);
                        let r = core.connect(&profile.name, &content, &settings).await;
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
    ui.set_profile_remote(p.items.get(p.selected).is_some_and(|x| !x.url.is_empty()));
    let names: Vec<SharedString> = p.items.iter().map(|x| x.name.as_str().into()).collect();
    ui.set_profiles(ModelRc::new(VecModel::from(names)));
    ui.set_profile_index(p.selected.min(p.items.len().saturating_sub(1)) as i32);
    let item = p.items.get(p.selected);
    ui.set_profile_usage(item.and_then(|x| x.usage).map(usage_text).unwrap_or_default().into());
    show_configs(ui, item);
}

/// What a subscription says is left: 12.3 GB of 50 GB left · 23 days left.
fn usage_text(u: store::Usage) -> String {
    let gb = |b: u64| format!("{:.1} GB", b as f64 / 1e9);
    let used = u.upload + u.download;
    // as the current app: no total, or one of 10 TB or more (what panels send for unlimited), is no limit
    let traffic = if u.total == 0 || u.total >= 10 << 40 {
        format!("{} used of ∞", gb(used))
    } else {
        format!("{} of {} left", gb(u.total.saturating_sub(used)), gb(u.total))
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match u.expire {
        0 => traffic,
        end if end <= now => format!("{traffic}  ·  expired"),
        end => format!("{traffic}  ·  {} days left", (end - now).div_ceil(86_400)),
    }
}

/// The selected profile's configs, for the bar and the list over Home.
fn show_configs(ui: &AppWindow, item: Option<&store::Profile>) {
    let parsed = item.map(|x| &x.parsed).filter(|p| !p.is_null());
    let entries = parsed.map(configs::entries).unwrap_or_default();
    let rows: Vec<ConfigItem> = entries
        .iter()
        .map(|&e| {
            let c = configs::get(parsed.unwrap(), e);
            ConfigItem { name: configs::name(c).into(), summary: configs::summary(c).into() }
        })
        .collect();
    let picked = item.map_or(0, |x| x.picked.min(entries.len().saturating_sub(1)));
    ui.set_picked(picked as i32);
    ui.set_picked_name(rows.get(picked).map(|r| r.name.clone()).unwrap_or_default());
    ui.set_picked_summary(rows.get(picked).map(|r| r.summary.clone()).unwrap_or_default());
    ui.set_configs(ModelRc::new(VecModel::from(rows)));
}

/// The profile as the core connects it: the picked config alone, or the whole profile when it has no
/// configs of its own (saved before them).
fn picked_content(p: &store::Profile) -> String {
    let entries = configs::entries(&p.parsed);
    match entries.get(p.picked.min(entries.len().saturating_sub(1))) {
        Some(&e) if !p.parsed.is_null() => configs::single(&p.parsed, e).to_string(),
        _ => p.content.clone(),
    }
}

/// Fills the config page with config i of the selected profile.
fn show_config(ui: &AppWindow, p: &store::Profiles, i: usize) {
    let Some(item) = p.items.get(p.selected) else { return };
    let Some(&e) = configs::entries(&item.parsed).get(i) else { return };
    let c = configs::get(&item.parsed, e);
    ui.set_config_title(configs::name(c).into());
    ui.set_config_summary(configs::summary(c).into());
    ui.set_config_error("".into());
    let fields: Vec<ConfigFieldItem> = configs::fields(c)
        .into_iter()
        .map(|f| ConfigFieldItem { path: f.path.into(), text: f.text.into(), kind: f.kind.into() })
        .collect();
    ui.set_config_fields(ModelRc::new(VecModel::from(fields)));
}

/// The rule-set files the routing page lists, with the one being downloaded and its part done.
fn show_rule_sets(ui: &AppWindow, urls: &[String], active: Option<(&str, Option<f32>)>, failures: &HashMap<String, String>) {
    let rows: Vec<RuleSetRow> = urls
        .iter()
        .map(|url| {
            let downloading = active.filter(|(u, _)| u == url).map(|(_, part)| part);
            let at = rules::downloaded_at(url);
            let status = match (downloading, failures.get(url), at) {
                (Some(Some(part)), _, _) => format!("Downloading… {}%", (part * 100.0).round()),
                (Some(None), _, _) => "Downloading…".into(),
                (None, Some(e), _) => format!("Could not download: {e}"),
                (None, None, Some(at)) => format!("Updated {}", rules::date(at)),
                _ => "Not downloaded: the engine fetches it itself once connected".into(),
            };
            RuleSetRow {
                name: rules::short_name(url).into(),
                status: status.into(),
                done: at.is_some(),
                active: downloading.is_some(),
                progress: downloading.flatten().unwrap_or(-1.0),
            }
        })
        .collect();
    ui.set_rule_sets(ModelRc::new(VecModel::from(rows)));
}

fn labels(items: &[(&str, &str, &str)], column: usize) -> ModelRc<SharedString> {
    let v: Vec<SharedString> = items.iter().map(|i| [i.0, i.1, i.2][column].into()).collect();
    ModelRc::new(VecModel::from(v))
}

fn index_of(items: &[(&str, &str, &str)], value: &str) -> i32 {
    items.iter().position(|i| i.0 == value).unwrap_or(0) as i32
}

fn show_settings(ui: &AppWindow, s: &store::Settings) {
    ui.set_dark(s.dark);
    ui.set_start_on_login(s.start_on_login);
    ui.set_url_test(s.url_test.as_str().into());
    let presets: Vec<SharedString> = URL_PRESETS.iter().map(|&u| u.into()).collect();
    ui.set_url_presets(ModelRc::new(VecModel::from(presets)));
    let custom = URL_PRESETS.len() - 1;
    ui.set_url_test_index(URL_PRESETS[..custom].iter().position(|&u| u == s.url_test).unwrap_or(custom) as i32);
    ui.set_ipv6_modes(labels(&IPV6_MODES, 1));
    ui.set_ipv6_notes(labels(&IPV6_MODES, 2));
    ui.set_ipv6_index(index_of(&IPV6_MODES, &s.ipv6_mode));
    let labels = |items: &[(&str, &str)]| -> ModelRc<SharedString> {
        ModelRc::new(VecModel::from(items.iter().map(|i| SharedString::from(i.1)).collect::<Vec<_>>()))
    };
    ui.set_outbound_labels(labels(&rules::OUTBOUNDS));
    ui.set_network_labels(labels(&rules::NETWORKS));
    show_rules(&ui, &s.rules);
    ui.set_mhr_ids(s.mhr.deployment_ids.join("\n").into());
    ui.set_mhr_key(s.mhr.auth_key.as_str().into());
    ui.set_mhr_worker(s.mhr.worker_url.as_str().into());
    ui.set_mhr_front(s.mhr.front.as_str().into());
    ui.set_mhr_names(s.mhr.server_names.join("\n").into());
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
    let lines = |t: SharedString| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect::<Vec<_>>();
    s.mhr.deployment_ids = lines(ui.get_mhr_ids());
    s.mhr.auth_key = ui.get_mhr_key().trim().to_string();
    s.mhr.worker_url = ui.get_mhr_worker().trim().to_string();
    s.mhr.front = ui.get_mhr_front().trim().to_string();
    s.mhr.server_names = lines(ui.get_mhr_names());
    s.dark = ui.get_dark();
    s.start_on_login = ui.get_start_on_login();
    // a preset is the address itself; Custom is the field, which starts from the preset before it
    if let Some(&preset) = URL_PRESETS[..URL_PRESETS.len() - 1].get(ui.get_url_test_index() as usize) {
        ui.set_url_test(preset.into());
    }
    s.url_test = ui.get_url_test().trim().to_string();
    s.ipv6_mode = IPV6_MODES[(ui.get_ipv6_index() as usize).min(2)].0.into();

    s.remote_dns = ui.get_remote_dns().trim().to_string();
    s.direct_dns = ui.get_direct_dns().trim().to_string();
    s.fake_dns = ui.get_fake_dns();
    s.noise_level = NOISE_LEVELS.get(ui.get_noise_index() as usize).unwrap_or(&"off").to_string();
    s.noise_count = ui.get_noise_count().trim().to_string();
    s.noise_size = ui.get_noise_size().trim().to_string();
    s.noise_delay = ui.get_noise_delay().trim().to_string();
}

fn rule_set_urls(rules: &[rules::Rule], i: usize) -> Vec<String> {
    rules.get(i).and_then(|r| r.lists.get("rule_set")).cloned().unwrap_or_default()
}

fn label_of(items: &[(&str, &str)], key: &str) -> String {
    items.iter().find(|i| i.0 == key).map_or(key, |i| i.1).to_string()
}

/// The rule list of the routing page.
fn show_rules(ui: &AppWindow, list: &[rules::Rule]) {
    let items: Vec<RuleItem> = list
        .iter()
        .map(|r| {
            // what it matches, briefly: network, protocols, then how many of each list
            let mut parts: Vec<String> = vec![];
            if r.network != "all" && !r.network.is_empty() {
                parts.push(label_of(&rules::NETWORKS, &r.network));
            }
            parts.extend(r.protocol.iter().map(|p| label_of(&rules::PROTOCOLS, p)));
            for (key, label, _) in rules::FIELDS {
                let n = r.lists.get(key).map_or(0, Vec::len);
                if n > 0 {
                    parts.push(format!("{label}: {n}"));
                }
            }
            RuleItem {
                name: r.name.as_str().into(),
                outbound: label_of(&rules::OUTBOUNDS, &r.outbound).to_uppercase().into(),
                kind: r.outbound.as_str().into(),
                summary: parts.join(" · ").into(),
                enabled: r.enabled,
                builtin: !r.builtin.is_empty(),
            }
        })
        .collect();
    ui.set_rules(ModelRc::new(VecModel::from(items)));
}

/// Fills the rule page with rule i.
fn show_rule(ui: &AppWindow, list: &[rules::Rule], i: usize, failures: &HashMap<String, String>) {
    let Some(r) = list.get(i) else { return };
    let index = |items: &[(&str, &str)], key: &str| items.iter().position(|x| x.0 == key).unwrap_or(0) as i32;
    ui.set_rule_builtin(!r.builtin.is_empty());
    ui.set_rule_name(r.name.as_str().into());
    ui.set_rule_enabled(r.enabled);
    ui.set_rule_outbound(index(&rules::OUTBOUNDS, &r.outbound));
    ui.set_rule_network(index(&rules::NETWORKS, &r.network));
    let protocols: Vec<Choice> = rules::PROTOCOLS
        .iter()
        .map(|(key, label)| Choice { label: (*label).into(), on: r.protocol.iter().any(|p| p == key) })
        .collect();
    ui.set_rule_protocols(ModelRc::new(VecModel::from(protocols)));
    let fields: Vec<RuleField> = rules::FIELDS
        .iter()
        .map(|(key, label, hint)| {
            let items = r.lists.get(*key).cloned().unwrap_or_default();
            RuleField { label: (*label).into(), hint: (*hint).into(), text: items.join("\n").into(), lines: items.len() as i32 }
        })
        .collect();
    ui.set_rule_fields(ModelRc::new(VecModel::from(fields)));
    if !ui.get_downloading() {
        show_rule_sets(ui, &rule_set_urls(list, i), None, failures);
    }
}

/// The routing page's rules: open, add, switch, edit, move, copy and delete them. Every change is
/// saved at once; a built-in rule only switches and moves.
fn rule_callbacks(ui: &AppWindow, settings: &Arc<Mutex<store::Settings>>, current: &Arc<Mutex<usize>>, failures: &Failures) {
    // runs f on the rule the page shows, saves, and refreshes the list
    let edit = {
        let (weak, settings, current) = (ui.as_weak(), settings.clone(), current.clone());
        move |f: &dyn Fn(&AppWindow, &mut rules::Rule)| {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            let i = *current.lock().unwrap();
            if let Some(rule) = s.rules.get_mut(i) {
                f(&ui, rule);
            }
            if let Err(e) = store::save_settings(&s) {
                ui.set_message(format!("Could not save settings: {e}").into());
            }
            show_rules(&ui, &s.rules);
        }
    };
    // changes the list itself and opens rule `open` of it
    let change_list = {
        let (weak, settings, current, failures) = (ui.as_weak(), settings.clone(), current.clone(), failures.clone());
        move |f: &dyn Fn(&mut Vec<rules::Rule>, usize) -> usize| {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            let mut i = current.lock().unwrap();
            *i = f(&mut s.rules, *i).min(s.rules.len().saturating_sub(1));
            if let Err(e) = store::save_settings(&s) {
                ui.set_message(format!("Could not save settings: {e}").into());
            }
            show_rules(&ui, &s.rules);
            show_rule(&ui, &s.rules, *i, &failures.lock().unwrap());
        }
    };

    ui.on_open_rule({
        let change_list = change_list.clone();
        move |i| change_list(&|_, _| i.max(0) as usize)
    });
    ui.on_add_rule({
        let change_list = change_list.clone();
        move || {
            // a new rule goes first, so it is checked before every other rule
            change_list(&|list, _| {
                let rule = rules::Rule {
                    name: "New rule".into(),
                    enabled: true,
                    outbound: "proxy".into(),
                    network: "all".into(),
                    ..Default::default()
                };
                list.insert(0, rule);
                0
            })
        }
    });
    ui.on_move_rule_by({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move |from, places| {
            // dropped where it was let go: as many places as it was dragged, within the list
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            let from = from.max(0) as usize;
            if from >= s.rules.len() {
                return;
            }
            let to = (from as f32 + places.round()).clamp(0.0, (s.rules.len() - 1) as f32) as usize;
            if to != from {
                let rule = s.rules.remove(from);
                s.rules.insert(to, rule);
                if let Err(e) = store::save_settings(&s) {
                    ui.set_message(format!("Could not save settings: {e}").into());
                }
            }
            show_rules(&ui, &s.rules);
        }
    });
    ui.on_duplicate_rule({
        let change_list = change_list.clone();
        move || {
            // the way to tailor a built-in rule: a copy of the user's own, off until they switch it on
            change_list(&|list, i| {
                let Some(source) = list.get(i).cloned() else { return i };
                let copy = rules::Rule { name: format!("{} (copy)", source.name), builtin: String::new(), enabled: false, ..source };
                list.insert(i + 1, copy);
                i + 1
            })
        }
    });
    ui.on_delete_rule({
        let change_list = change_list.clone();
        move || {
            change_list(&|list, i| {
                // a built-in rule stays
                if list.get(i).is_some_and(|r| r.builtin.is_empty()) {
                    list.remove(i);
                }
                0
            })
        }
    });
    ui.on_rule_toggled({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move |i, on| {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            if let Some(rule) = s.rules.get_mut(i as usize) {
                rule.enabled = on;
            }
            let _ = store::save_settings(&s);
            show_rules(&ui, &s.rules);
        }
    });
    ui.on_rule_edited({
        let edit = edit.clone();
        move || {
            edit(&|ui, rule| {
                rule.enabled = ui.get_rule_enabled();
                if rule.builtin.is_empty() {
                    rule.name = ui.get_rule_name().trim().to_string();
                    rule.outbound = rules::OUTBOUNDS[(ui.get_rule_outbound() as usize).min(2)].0.into();
                    rule.network = rules::NETWORKS[(ui.get_rule_network() as usize).min(2)].0.into();
                }
            })
        }
    });
    ui.on_rule_protocol_toggled({
        let edit = edit.clone();
        move |i, on| {
            edit(&|_, rule| {
                let Some((key, _)) = rules::PROTOCOLS.get(i as usize) else { return };
                if !rule.builtin.is_empty() {
                    return;
                }
                rule.protocol.retain(|p| p != key);
                if on {
                    rule.protocol.push(key.to_string());
                }
            })
        }
    });
    ui.on_rule_field_edited({
        let (weak, edit, failures, settings, current) =
            (ui.as_weak(), edit.clone(), failures.clone(), settings.clone(), current.clone());
        move |i, text| {
            let Some((key, _, _)) = rules::FIELDS.get(i as usize) else { return };
            edit(&|_, rule| {
                if !rule.builtin.is_empty() {
                    return;
                }
                let items: Vec<String> = text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
                rule.lists.insert(key.to_string(), items);
            });
            // its rule-set files follow its URLs
            let ui = weak.unwrap();
            if *key == "rule_set" && !ui.get_downloading() {
                let urls = rule_set_urls(&settings.lock().unwrap().rules, *current.lock().unwrap());
                show_rule_sets(&ui, &urls, None, &failures.lock().unwrap());
            }
        }
    });
}

/// A new key for Code.gs, as the current app makes one: 32 random bytes, URL-safe base64.
fn new_key() -> Result<String, String> {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}
