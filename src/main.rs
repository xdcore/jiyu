// a program with windows: no console opens beside it
#![cfg_attr(windows, windows_subsystem = "windows")]

mod agent;
mod agents;
mod argo;
mod captcha;
mod cdn;
mod configs;
mod core;
mod countries;
mod edges;
mod fetch;
mod fonts;
mod form;
mod hosts;
mod logs;
mod look;
mod mhr_ca;
mod pings;
mod profile;
mod proton;
mod proton_api;
mod psiphon;
mod tools;
mod tor;
mod resolvers;
mod rules;
mod rule_ui;
use rule_ui::show_rules;
mod system_proxy;
mod store;
mod tricks;
mod traffic_format;
mod tunnels;
mod url_test;
mod utls;
#[cfg(windows)]
mod windows;

use traffic_format::{size, speed};
use crate::core::hcommon::Empty;
use crate::core::hcore::{ConnectionInfo, CoreStates, LogRequest};
use crate::core::{Core, ServiceClient};
#[cfg(unix)]
use futures_util::StreamExt;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

slint::include_modules!();

use jiyu_net::fragment::METHODS;
use jiyu_net::noise::LEVELS as NOISE_LEVELS;

/// Hiddify's URL test addresses (config_option_repository.dart), then Custom.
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

/// (core value, label)
const INBOUND_MODES: [(&str, &str); 4] = [
    ("proxy", "Proxy service only"),
    ("system-proxy", "Set system proxy"),
    ("vpn", "VPN"),
    ("router", "Router (whole network)"),
];
/// Argo's networks, in the page's order
const ARGO_NETWORKS: [&str; 3] = ["public", "bridge", "falcon"];
/// The core's regions Jiyu offers: Argo's public servers are Iran's for ir, the global ones otherwise.
const REGIONS: [(&str, &str); 2] = [("ir", "Iran"), ("other", "Elsewhere")];

/// Why the last download of each rule-set failed, by URL, until the next download.
type Failures = Arc<Mutex<HashMap<String, String>>>;

type ArgoState = Arc<Mutex<argo::State>>;
type PsiphonState = Arc<Mutex<psiphon::State>>;
type ProtonState = proton::Shared;

fn main() -> Result<(), slint::PlatformError> {
    // Jiyu's own process for Proton's CAPTCHA window (crate::captcha), before anything of the app starts
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(captcha::ARG) {
        std::process::exit(captcha::run(args.get(2).map_or("", String::as_str)));
    }
    // the tunnel of a program's tests, and the command that asks for one (crate::agent)
    if args.get(1).map(String::as_str) == Some(agent::ARG) {
        std::process::exit(agent::tunnel());
    }
    #[cfg(unix)]
    let socket = dirs::runtime_dir().unwrap_or_else(std::env::temp_dir).join("jiyu.sock");
    #[cfg(windows)]
    let socket = windows::pipe();
    if let Some(code) = agent::command(&args[1..], &socket) {
        std::process::exit(code);
    }
    jiyu_net::pool::rests();
    // two workers are plenty for a few gRPC streams and a download, not one per CPU
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio runtime");
    let _rt = rt.enter();
    // one Jiyu per user: a second start shows the first one's window and quits
    let Some(listener) = alone(&socket) else { return Ok(()) };
    tokio::spawn(async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            jiyu_net::pool::give_back(2 << 20);
        }
    });
    fonts::own()?;
    let ui = AppWindow::new()?;
    ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    ui.set_windows_ui(cfg!(windows));
    ui.set_inbound_bbr_kernel(jiyu_net::congestion::kernel_has_bbr());
    // the desktop entry's name: the dock groups the window under its icon (Wayland app id, X11 class);
    // it needs the platform AppWindow::new made, and is read when the window is shown
    slint::set_xdg_app_id("jiyu")?;
    // closing the window only hides it: the tray keeps the event loop, and the tunnel, running until Quit. Slint gives up on a
    // tray that no panel takes, and at login the panel may come after Jiyu
    tokio::spawn({
        let weak = ui.as_weak();
        async move {
            match panel().await {
                Ok(()) => {
                    let _ = weak.upgrade_in_event_loop(|ui| {
                        if let Err(e) = tray(&ui) {
                            eprintln!("tray: {e}");
                        }
                    });
                }
                Err(e) => eprintln!("tray: {e}"),
            }
        }
    });

    let (mut settings, mut profiles) = (store::load_settings(), store::load_profiles());
    if settings.renew() {
        profiles.builtin = "auto".into();
        let _ = store::save_profiles(&profiles).and_then(|()| store::save_settings(&settings));
    }
    let settings = Arc::new(Mutex::new(settings));
    here(&settings.lock().unwrap());
    let profiles = Arc::new(Mutex::new(profiles));
    let core = Arc::new(Core::default());
    let logs: logs::Shared = Arc::default();
    if let Err(e) = logs.lock().unwrap().set_disk(settings.lock().unwrap().log_to_disk) {
        ui.set_message(format!("Could not write the log: {e}").into());
    }
    logs_callbacks(&ui, &logs);
    // the status streams of the running connection, ended at disconnect
    let watchers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();

    let failures: Failures = Arc::default();
    // Argo's public servers on its page: the list, and what is being done with it
    let argo_state: ArgoState = Arc::default();
    let psiphon_state: PsiphonState = Arc::default();
    let proton_state: ProtonState = Arc::new(Mutex::new(proton::State::new()));
    let agent = Arc::new(agent::App {
        window: ui.as_weak(),
        settings: settings.clone(),
        profiles: profiles.clone(),
        argo: argo_state.clone(),
        proton: proton_state.clone(),
        logs: logs.clone(),
        one: Default::default(),
        over: Default::default(),
        used: Default::default(),
        access: Default::default(),
        tries: Default::default(),
    });
    ui.on_test_password_edited({
        let agent = agent.clone();
        move |text| agent.password(&text)
    });
    ui.on_test_generate({
        let (agent, weak) = (agent.clone(), ui.as_weak());
        move || {
            let new = store::new_secret();
            agent.password(&new);
            weak.unwrap().set_test_password(new.into());
        }
    });
    ui.on_test_revoke({
        let agent = agent.clone();
        move || agent.revoke()
    });
    #[cfg(unix)]
    let listener = listener.and_then(|l| l.set_nonblocking(true).and_then(|()| tokio::net::UnixListener::from_std(l)));
    if let Ok(listener) = listener {
        let agent = agent.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    // out of descriptors, say: a moment, not a spin
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                };
                let agent = agent.clone();
                tokio::spawn(async move { agent.serve(stream).await });
            }
        });
    }
    // the rule the rule page shows, by its place in the list
    let current: Arc<Mutex<usize>> = Arc::default();
    show_settings(&ui, &settings.lock().unwrap());
    ui.on_look_changed({
        let weak = ui.as_weak();
        move || look::changed(&weak.unwrap())
    });
    tokio::spawn({
        let weak = ui.as_weak();
        async move {
            if let Err(e) = look::follow(weak.clone()).await {
                eprintln!("the system's theme: {e}");
                let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_look());
            }
        }
    });
    // debug builds: JIYU_OPEN=page[:section] (as app.slint numbers them) opens there, to screenshot a
    // page without clicking to it
    if cfg!(debug_assertions) {
        let (page, section) = open_at(&std::env::var("JIYU_OPEN").unwrap_or_default());
        page.map(|p| ui.set_page(p));
        section.map(|s| ui.set_section(s));
    }
    agents::bind(&ui);
    ui.set_route_labels(ModelRc::new(VecModel::from(profile::ROUTES.iter().map(|r| SharedString::from(r.1)).collect::<Vec<_>>())));
    show_profiles(&ui, &profiles.lock().unwrap());

    {
        let (profiles, weak) = (profiles.clone(), ui.as_weak());
        tokio::spawn(async move {
            // profiles saved before they kept their configs: parsed once now
            let old: Vec<(usize, String)> = {
                let p = profiles.lock().unwrap();
                p.items.iter().enumerate().filter(|(_, x)| x.parsed.is_null()).map(|(i, x)| (i, x.content.clone())).collect()
            };
            for (i, content) in old {
                let Ok(parsed) = jiyu_net::import::parse(&content) else { continue };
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
                // one after another, as Hiddify does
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
                    if let Err(e) = rules::download(url, &rules::folder(), progress).await {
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
    argo_callbacks(&ui, &settings, &argo_state);
    psiphon_callbacks(&ui, &settings, &psiphon_state);
    proton_callbacks(&ui, &settings, &proton_state);
    refresh_proton(&ui, &proton_state, &settings);
    url_test::callbacks(&ui, &settings, &profiles, &argo_state, &proton_state);
    tor::bind(&ui, store::data_dir(), {
        let settings = settings.clone();
        move || serde_json::from_str(&settings.lock().unwrap().core_json(false)).unwrap_or_default()
    }, {
        let weak = ui.as_weak();
        move || weak.unwrap().invoke_settings_changed()
    });
    resolvers::bind(&ui, &store::data_dir());
    edges::bind(&ui, {
        let settings = settings.clone();
        move || serde_json::from_str(&psiphon::with_list(settings.lock().unwrap().clone()).core_json(false)).unwrap_or_default()
    });
    tunnels::bind(&ui, &store::data_dir());
    ui.on_dnstt_export({
        let weak = ui.as_weak();
        move || {
            let folder = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default();
            // never over one that is there: it may have been written in
            let names = std::iter::once(resolvers::EXPORT.to_string()).chain((2..).map(|n| resolvers::EXPORT.replace('.', &format!("-{n}."))));
            let path = names.map(|n| folder.join(n)).find(|p| !p.exists()).expect("no end of names");
            let saved = std::fs::write(&path, resolvers::exported(&store::data_dir()));
            let ui = weak.unwrap();
            ui.set_dnstt_failed(saved.is_err());
            ui.set_dnstt_note(match saved {
                Ok(()) => format!("Saved to {}", path.display()),
                Err(e) => format!("Could not save it: {e}"),
            }.into());
        }
    });
    ui.on_dnstt_pick_file({
        let weak = ui.as_weak();
        move || {
            let weak = weak.clone();
            std::thread::spawn(move || {
                let picked = pick_file();
                let _ = weak.upgrade_in_event_loop(move |ui| match picked {
                    Some(Some(file)) => ui.set_dnstt_file(file.into()),
                    Some(None) => {}
                    None => ui.set_dnstt_note("No file dialog here (zenity or kdialog): write the file's path.".into()),
                });
            });
        }
    });

    ui.on_settings_changed({
        let (weak, settings, core, argo_state, psiphon_state, proton_state, logs) =
            (ui.as_weak(), settings.clone(), core.clone(), argo_state.clone(), psiphon_state.clone(), proton_state.clone(), logs.clone());
        move || {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            let was_psiphon = (s.psiphon.region.clone(), s.psiphon.protocol.clone());
            let was_proton = s.proton.clone();
            let was_chain = s.chain.clone();
            let was_region = s.region.clone();
            let was_on_login = s.start_on_login;
            let was_kill_switch = s.inbound.kill_switch;
            let was_logged = s.log_to_disk;
            read_settings(&ui, &mut s);
            here(&s);
            if s.log_to_disk != was_logged {
                if let Err(e) = logs.lock().unwrap().set_disk(s.log_to_disk) {
                    ui.set_message(format!("Could not write the log: {e}").into());
                }
            }
            // turned off, the block it holds is lifted at once
            if was_kill_switch && !s.inbound.kill_switch {
                let (core, s) = (core.clone(), s.clone());
                tokio::spawn(async move { core.apply_kill_switch(&s).await });
            }
            let mut err = store::save_settings(&s).err().map(|e| format!("Could not save settings: {e}"));
            if s.start_on_login != was_on_login {
                if let Err(e) = store::set_start_on_login(s.start_on_login) {
                    err = Some(format!("Could not change start on login: {e}"));
                }
            }
            if let Some(e) = err {
                ui.set_message(e.into());
            }
            // each region has its Argo servers
            let region_changed = s.region != was_region;
            let psiphon_changed = (s.psiphon.region.clone(), s.psiphon.protocol.clone()) != was_psiphon;
            let proton_changed = s.proton != was_proton;
            // another hop has its own modes
            if s.chain != was_chain {
                show_chain(&ui, &s);
            }
            drop(s);
            // Proton's protocol has its ports and servers
            if proton_changed {
                refresh_proton(&ui, &proton_state, &settings);
            }
            // Psiphon's region filters its servers, its protocol which ones it can reach
            if psiphon_changed {
                let (protocol, port) = { let s = settings.lock().unwrap(); (s.psiphon.protocol.clone(), s.psiphon.port) };
                edges::show_choices(&ui, &protocol, port);
                refresh_psiphon(&ui, &psiphon_state, &settings);
            }
            if region_changed {
                {
                    // a test under way is of the old region's servers: it ends
                    let mut st = argo_state.lock().unwrap();
                    let run = st.run + 1;
                    *st = argo::State { run, ..Default::default() };
                }
                argo_load(&weak, &settings, &argo_state, false);
            }
        }
    });

    ui.on_generate_secret({
        let weak = ui.as_weak();
        move || {
            let ui = weak.unwrap();
            ui.set_inbound_secret(store::new_secret().into());
            ui.invoke_settings_changed();
        }
    });

    ui.on_trick_ok(|text, kind| tricks::check(&text, &kind).is_some());

    ui.on_spoof_domain_ok(|domain| domain.trim().is_empty() || jiyu_net::spoof::is_domain(&domain));
    ui.on_ttl_ok(|ttl| ttl.trim().is_empty() || ttl.trim().parse::<u8>().is_ok_and(|t| (1..=64).contains(&t)));
    ui.on_ipv4_ok(|ip| ip.trim().is_empty() || ip.trim().parse::<std::net::Ipv4Addr>().is_ok());
    ui.on_spoof_test({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move || {
            let ui = weak.unwrap();
            ui.set_spoof_testing(true);
            let settings = settings.lock().unwrap().core_json(false);
            let weak = weak.clone();
            tokio::spawn(async move {
                let result = async {
                    let core = serde_json::from_str(&settings).map_err(|e| e.to_string())?;
                    jiyu_net::spoof::test(&core, &jiyu_net::argo::Reach::past_tunnel(&core)?).await
                }.await;
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_spoof_testing(false);
                    ui.set_spoof_failed(result.is_err());
                    ui.set_spoof_result(match result {
                        Ok((ttl, says)) => {
                            ui.set_spoof_ttl(ttl.to_string().into());
                            ui.invoke_settings_changed();
                            says
                        }
                        Err(e) => e,
                    }.into());
                });
            });
        }
    });

    ui.on_tricks_preset({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move |i| {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            // what is typed first, so it is not lost
            read_settings(&ui, &mut s);
            tricks::preset(&mut s.tls_tricks, i.max(0) as usize);
            if let Err(e) = store::save_settings(&s) {
                ui.set_message(format!("Could not save settings: {e}").into());
            }
            show_settings(&ui, &s);
        }
    });

    ui.on_utls_select({
        let (weak, settings) = (ui.as_weak(), settings.clone());
        move |value| {
            let ui = weak.unwrap();
            let mut s = settings.lock().unwrap();
            s.tls_fingerprint = value.to_string();
            here(&s);
            if let Err(e) = store::save_settings(&s) {
                ui.set_message(format!("Could not save settings: {e}").into());
            }
            utls::show(&ui, &s.tls_fingerprint);
        }
    });

    ui.on_utls_open_family({
        let weak = ui.as_weak();
        move |i| utls::open_family(&weak.unwrap(), i.max(0) as usize)
    });

    ui.on_select_profile({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move |i| {
            let mut p = profiles.lock().unwrap();
            // the list is the built-in profiles while that tab is open
            if p.builtin.is_empty() {
                p.selected = i.max(0) as usize;
            } else if let Some(b) = argo::BUILTINS.get(i.max(0) as usize) {
                p.builtin = b.0.into();
            }
            let _ = store::save_profiles(&p);
            show_profiles(&weak.unwrap(), &p);
        }
    });

    // the profile tabs: the user's own, or the built-in ones, whose first then connects
    ui.on_profile_tab({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        // the one the tab was left with
        let last = RefCell::new(argo::BUILTINS[0].0.to_string());
        move |builtin| {
            let mut p = profiles.lock().unwrap();
            if builtin != p.builtin.is_empty() {
                return;
            }
            p.builtin = if builtin { last.borrow().clone() } else { last.replace(std::mem::take(&mut p.builtin)); String::new() };
            let _ = store::save_profiles(&p);
            show_profiles(&weak.unwrap(), &p);
        }
    });

    ui.on_add_profile({
        let (weak, profiles, settings) = (ui.as_weak(), profiles.clone(), settings.clone());
        move |name, input| {
            let ui = weak.unwrap();
            // the dialog adds, or replaces the profile it edits
            let editing = usize::try_from(ui.get_editing()).ok();
            let user_agent = agents::read(&ui);
            let route = profile::ROUTES.get(ui.get_dialog_route() as usize).map_or("", |r| r.0).to_string();
            ui.set_add_error(if route.is_empty() { "Checking…".into() } else { "Checking… (a tunnel's route takes a while to come up)".into() });
            let settings = settings.lock().unwrap().clone();
            let (weak, profiles) = (weak.clone(), profiles.clone());
            tokio::spawn(async move {
                let resolved = profile::resolve(&settings, &name, &input, &user_agent, &settings.fetch_mode(&route), None).await;
                let _ = weak.upgrade_in_event_loop(move |ui| match resolved {
                    Err(e) => ui.set_add_error(e.into()),
                    Ok(new) => {
                        let mut p = profiles.lock().unwrap();
                        let name = new.name.clone();
                        let at = match editing.filter(|&i| i < p.items.len()) {
                            Some(i) => {
                                // the same config stays picked, as far as there is one
                                let picked = p.items[i].picked;
                                p.items[i] = store::Profile { picked, ..new };
                                i
                            }
                            None => {
                                p.items.push(new);
                                p.items.len() - 1
                            }
                        };
                        // the profile added or edited is the one that connects; beside a connection its own stays picked
                        if ui.get_state() == "off" {
                            p.selected = at;
                            p.builtin.clear();
                        } else if at != p.selected || !p.builtin.is_empty() {
                            ui.set_message(format!("Added {name}: disconnect to pick it.").into());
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

    shortcuts_of_every_layout(&ui);
    ui.on_shared_config({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move |i| {
            let p = profiles.lock().unwrap();
            let Some(item) = p.items.get(p.selected).filter(|_| p.builtin.is_empty()) else { return "".into() };
            let entries = configs::entries(&item.parsed);
            let Some(&e) = entries.get((i.max(0) as usize).min(entries.len().saturating_sub(1))) else { return item.content.as_str().into() };
            let (copy, said) = configs::shared(&item.content, &item.parsed, e);
            weak.unwrap().set_message(said.into());
            copy.into()
        }
    });

    hosts::bind(&ui);
    cdn::bind(&ui, {
        let settings = settings.clone();
        move || serde_json::from_str(&settings.lock().unwrap().core_json(false)).map_err(|e| e.to_string())
    });
    tools::bind(&ui, {
        let settings = settings.clone();
        move |_| {
            let s = settings.lock().unwrap();
            Ok((serde_json::from_str(&s.core_json(false)).map_err(|e| e.to_string())?, s.inbound.vpn(), store::data_dir()))
        }
    });

    ui.on_edit_profile({
        let (weak, profiles) = (ui.as_weak(), profiles.clone());
        move || {
            let ui = weak.unwrap();
            let p = profiles.lock().unwrap();
            // a built-in profile is edited on its settings page
            if !p.builtin.is_empty() {
                return;
            }
            let Some(item) = p.items.get(p.selected) else { return };
            ui.set_editing(p.selected as i32);
            ui.set_dialog_name(item.name.as_str().into());
            // a subscription is edited as its link
            ui.set_dialog_content(if item.url.is_empty() { item.content.as_str() } else { item.url.as_str() }.into());
            agents::show(&ui, &item.user_agent);
            ui.set_dialog_route(profile::ROUTES.iter().position(|r| r.0 == item.route).unwrap_or(0) as i32);
            ui.set_add_error("".into());
        }
    });

    ui.on_update_profile({
        let (weak, profiles, settings) = (ui.as_weak(), profiles.clone(), settings.clone());
        move || {
            let settings = settings.lock().unwrap().clone();
            let (i, item) = {
                let p = profiles.lock().unwrap();
                match p.items.get(p.selected) {
                    Some(item) if !item.url.is_empty() && p.builtin.is_empty() => (p.selected, item.clone()),
                    _ => return,
                }
            };
            set_message(&weak, format!("Updating {}…", item.name));
            let (weak, profiles) = (weak.clone(), profiles.clone());
            tokio::spawn(async move {
                // the same link and the user's name for it; the content is the server's answer now
                let resolved = profile::resolve(&settings, &item.name, &item.url, &item.user_agent, &settings.fetch_mode(&item.route), Some(&item)).await;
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
            // the built-in profiles are locked: shown, the user's own is not the one deleted
            if i < p.items.len() && p.builtin.is_empty() {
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
    // the config the page shows: its profile, and its place there
    let editing_config: Rc<Cell<(usize, usize)>> = Rc::default();
    ui.on_edit_config({
        let (weak, profiles, editing_config) = (ui.as_weak(), profiles.clone(), editing_config.clone());
        move |i| {
            let p = profiles.lock().unwrap();
            let (at, i) = (p.selected, i.max(0) as usize);
            let Some(item) = p.items.get(at) else { return };
            let Some(&e) = configs::entries(&item.parsed).get(i) else { return };
            editing_config.set((at, i));
            form::open(&weak.unwrap(), configs::get(&item.parsed, e));
        }
    });
    form::bind(&ui, {
        let profiles = profiles.clone();
        move |ui, was, config| {
            let mut p = profiles.lock().unwrap();
            let (at, i) = editing_config.get();
            let item = p.items.get_mut(at).ok_or("The profile is gone.")?;
            let e = *configs::entries(&item.parsed).get(i).filter(|e| configs::get(&item.parsed, **e) == was).ok_or(form::GONE)?;
            let mut parsed = item.parsed.clone();
            configs::replace(&mut parsed, e, config);
            jiyu_net::chain::supported(&configs::single(&parsed, e).to_string(), &serde_json::Value::Null)?;
            item.parsed = parsed;
            store::save_profiles(&p).map_err(|e| format!("Could not save: {e}"))?;
            show_configs(ui, p.items.get(at));
            if ui.get_state() == "on" {
                ui.set_message("Saved. Connect again to use it.".into());
            }
            Ok(())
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
    // MHR's CA: whether the system trusts it, put in or taken out (pkexec waits for the password)
    let show_ca = |weak: &slint::Weak<AppWindow>, note: Option<String>| {
        let state = mhr_ca::state();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_mhr_ca(match state {
                mhr_ca::State::Missing => 0,
                mhr_ca::State::Untrusted => 1,
                mhr_ca::State::Trusted => 2,
            });
            if let Some(note) = note {
                ui.set_mhr_ca_note(note.into());
            }
        });
    };
    ui.on_mhr_ca_open({
        let weak = ui.as_weak();
        move || {
            let weak = weak.clone();
            std::thread::spawn(move || show_ca(&weak, Some(String::new())));
        }
    });
    ui.on_mhr_ca_install({
        let weak = ui.as_weak();
        move || {
            let weak = weak.clone();
            std::thread::spawn(move || {
                let note = match mhr_ca::install() {
                    Ok((_, note)) => note.map(str::to_string),
                    Err(e) => Some(format!("Could not install it: {e}")),
                };
                show_ca(&weak, note);
            });
        }
    });
    ui.on_mhr_ca_remove({
        let weak = ui.as_weak();
        move || {
            let weak = weak.clone();
            std::thread::spawn(move || {
                let note = mhr_ca::remove().err().map(|e| format!("Could not remove it: {e}"));
                show_ca(&weak, note);
            });
        }
    });
    ui.on_mhr_ca_save({
        let weak = ui.as_weak();
        move || {
            weak.unwrap().set_mhr_ca_note(match mhr_ca::save() {
                Ok(to) => format!("Saved to {}.", to.display()),
                Err(e) => format!("Could not save it: {e}"),
            }.into());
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

    // the Traffic page's data while connected
    let traffic: Arc<Mutex<Traffic>> = Arc::default();
    ui.on_traffic_sort_changed({
        let (weak, traffic) = (ui.as_weak(), traffic.clone());
        move || {
            let ui = weak.unwrap();
            // disconnected, the page stays empty
            if ui.get_state() == "on" {
                show_traffic(&ui, &traffic.lock().unwrap());
            }
        }
    });

    ui.on_toggle_connection({
        let (agent, weak, profiles, settings, core, watchers, argo_state, traffic, proton_state, logs) = (
            agent.clone(),
            ui.as_weak(),
            profiles.clone(),
            settings.clone(),
            core.clone(),
            watchers.clone(),
            argo_state.clone(),
            traffic.clone(),
            proton_state.clone(),
            logs.clone(),
        );
        // the connect under way, which a tap gives up
        let connecting: RefCell<Option<tokio::task::AbortHandle>> = RefCell::default();
        move || {
            let ui = weak.unwrap();
            let state = ui.get_state();
            ui.set_message("".into());
            if state == "on" || state == "connecting" {
                if let Some(task) = connecting.borrow_mut().take() {
                    task.abort();
                }
                set_state(&ui, "stopping", "Disconnecting…");
                stop_watching(&watchers);
                let (weak, core) = (weak.clone(), core.clone());
                tokio::spawn(async move {
                    core.disconnect().await;
                    let _ = weak.upgrade_in_event_loop(|ui| set_state(&ui, "off", "Disconnected"));
                });
                return;
            }
            if state != "off" {
                return;
            }
            let found = target(&profiles.lock().unwrap(), settings.lock().unwrap().clone(), &argo_state.lock().unwrap().tests, None);
            let mut target = match found {
                Ok(target) => target,
                Err(e) => return ui.set_message(e.into()),
            };
            // a test's tunnel may be of the same account, or key, as the connection's
            ui.invoke_ping_stop();
            ui.invoke_psiphon_scan_stop();
            agent.over.notify_waiters();
            set_state(&ui, "connecting", "Connecting…");
            let (agent, weak, core, watchers, traffic, proton_state, logs) =
                (agent.clone(), weak.clone(), core.clone(), watchers.clone(), traffic.clone(), proton_state.clone(), logs.clone());
            let task = tokio::spawn(async move {
                let waiting = || {
                    let _ = weak.upgrade_in_event_loop(|ui| ui.set_status_text("Installing the VPN service: enter your password".into()));
                };
                let result = async {
                    ready(&mut target, &proton_state).await?;
                    agent.runs(&target);
                    // Auto says what it tries, which may take a while
                    let says = async {
                        loop {
                            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                            let says = core::says().await;
                            if !says.is_empty() {
                                let _ = weak.upgrade_in_event_loop(move |ui| if ui.get_state() == "connecting" { ui.set_status_text(says.into()) });
                            }
                        }
                    };
                    tokio::select! {
                        made = core.connect(&target.name, &target.content, &target.settings, waiting) => made,
                        _ = says, if target.settings.builtin_profile == "auto" => unreachable!(),
                    }
                }
                .await;
                if result.is_err() {
                    // a half-made start must not stay up in the service
                    core.disconnect().await;
                }
                match result {
                    Ok(client) => {
                        let live = target.settings.inbound.dial().ok();
                        let _ = weak.upgrade_in_event_loop(|ui| {
                            set_state(&ui, "on", "Connected");
                            jiyu_net::fetch::set_live(live);
                        });
                        *watchers.lock().unwrap() = watch(client, weak, traffic, logs);
                    }
                    Err(e) => {
                        let _ = weak.upgrade_in_event_loop(move |ui| {
                            set_state(&ui, "off", "Disconnected");
                            ui.set_message(e.into());
                        });
                    }
                }
            });
            *connecting.borrow_mut() = Some(task.abort_handle());
        }
    });

    tokio::spawn(rules::keep_new(store::data_dir(), rules::folder(), {
        let settings = settings.clone();
        move || {
            let s = settings.lock().unwrap();
            if s.rule_update { rules::rule_sets(&s.rules) } else { vec![] }
        }
    }));
    if settings.lock().unwrap().connect_on_start {
        tokio::spawn(connect_at_start(ui.as_weak()));
    }

    ui.run()?;

    // the tunnel does not outlive the app
    stop_watching(&watchers);
    rt.block_on(core.disconnect());
    Ok(())
}

/// A tap on the power button as Jiyu starts, which at a login may be before the network is there: again where it fails, but not once
/// the user has taken over.
async fn connect_at_start(weak: Weak<AppWindow>) {
    const TRIES: usize = 10;
    let state = async |tap: bool| {
        let (tell, told) = tokio::sync::oneshot::channel();
        let asked = weak.upgrade_in_event_loop(move |ui| {
            if tap && ui.get_state() == "off" {
                ui.invoke_toggle_connection();
            }
            // a connect that failed says why, one the user gave up says nothing
            let _ = tell.send((ui.get_state(), !ui.get_message().is_empty()));
        });
        asked.ok()?;
        told.await.ok()
    };
    // sends nothing: whether there is a way out
    let network = || std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("1.1.1.1:443")).is_ok();
    for _ in 0..TRIES {
        while !network() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        let mut now = state(true).await;
        while now.as_ref().is_some_and(|(state, _)| state == "connecting") {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            now = state(false).await;
        }
        if !now.is_some_and(|(state, failed)| state == "off" && failed) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

/// The socket by which the next Jiyu finds this one; None: there is one already, which shows its window now.
#[cfg(unix)]
fn alone(socket: &Path) -> Option<std::io::Result<UnixListener>> {
    // two may start at once: until this returns, the other waits
    let _turn = std::fs::File::create(socket.with_extension("lock")).and_then(|f| f.lock().map(|()| f));
    if UnixStream::connect(socket).is_ok() {
        return None;
    }
    let _ = std::fs::remove_file(socket); // left by a Jiyu that crashed
    Some(UnixListener::bind(socket))
}

#[cfg(windows)]
use windows::alone;

/// The taskbar, which is there before any program of the user's.
#[cfg(windows)]
async fn panel() -> std::io::Result<()> {
    Ok(())
}

/// Once there is a panel that takes tray icons.
#[cfg(unix)]
async fn panel() -> zbus::Result<()> {
    const PANEL: &str = "org.kde.StatusNotifierWatcher";
    let bus = zbus::Connection::session().await?;
    let names = zbus::fdo::DBusProxy::new(&bus).await?;
    let mut changes = names.receive_name_owner_changed_with_args(&[(0, PANEL)]).await?;
    if !names.name_has_owner(PANEL.try_into()?).await? {
        changes.next().await;
    }
    Ok(())
}

/// The icon in the panel, for as long as `ui` lives.
fn tray(ui: &AppWindow) -> Result<(), slint::PlatformError> {
    let tray = Tray::new()?;
    tray.set_state(ui.get_state());
    look::in_panel(&tray, ui);
    tray.on_dashboard({
        let weak = ui.as_weak();
        move || {
            let _ = weak.unwrap().show();
        }
    });
    tray.on_toggle({
        let weak = ui.as_weak();
        move || weak.unwrap().invoke_toggle_connection()
    });
    tray.on_quit(|| {
        let _ = slint::quit_event_loop();
    });
    tray.show()?;
    ui.on_state_changed(move |state| tray.set_state(state));
    Ok(())
}

/// What a connect runs: a profile's name, its config, the settings, and the config of a Config hop.
struct Target {
    name: String,
    content: String,
    settings: store::Settings,
    hop_config: Option<String>,
}

/// The target of the profile picked, with `content` in place of its picked config when there is one.
fn target(p: &store::Profiles, settings: store::Settings, tests: &argo::Tests, content: Option<String>) -> Result<Target, String> {
    let hop = settings.chain_hop().map(str::to_string);
    // DNSTT's is a config as those under Mine are
    if p.builtin == "dnstt" {
        if hop.as_deref() == Some("profile") {
            return Err("The Config hop does not go with DNSTT: pick another hop.".into());
        }
        let (name, content) = tunnels::picked(&store::data_dir())?;
        return Ok(Target { name, content, settings: psiphon::with_list(if hop.as_deref() == Some("argo") { argo::with_list(settings, tests) } else { settings }), hop_config: None });
    }
    // a Config hop runs the config picked last under Mine, around a built-in profile
    let hop_config = match hop.as_deref() {
        Some("profile") if p.builtin.is_empty() => return Err("The Config hop runs the config you picked last: connect with a built-in profile, or pick another hop.".into()),
        Some("profile") => Some(p.items.get(p.selected).map(picked_content).ok_or("The Config hop runs the config you picked last: add one under Mine first.")?),
        _ => None,
    };
    let settings = if hop.as_deref() == Some("argo") { argo::with_list(settings, tests) } else { settings };
    let (name, content, settings) = if p.builtin.is_empty() {
        // only the picked config runs, with what it goes through, as v2rayNG connects
        p.items.get(p.selected).map(|x| (x.name.clone(), content.unwrap_or_else(|| picked_content(x)), settings))
    } else {
        argo::connection(&p.builtin, settings, tests)
    }
    .ok_or("Add a profile first.")?;
    let settings = if p.builtin == "auto" { store::Settings { auto_configs: auto_configs(p), ..settings } } else { settings };
    // any Psiphon it runs starts from the list the app got
    Ok(Target { name, content, settings: psiphon::with_list(settings), hop_config })
}

/// What Auto tries of the user's own: the config picked in each profile, then the others, and the DNS tunnel, which is slow.
fn auto_configs(p: &store::Profiles) -> Vec<serde_json::Value> {
    let entries = |item: &store::Profile| configs::entries(&item.parsed).into_iter().enumerate().map(|(n, e)| (n != item.picked, e)).collect::<Vec<_>>();
    let mut all: Vec<_> = p.items.iter().flat_map(|item| entries(item).into_iter().map(move |(other, e)| (other, &item.parsed, e))).collect();
    all.sort_by_key(|(other, ..)| *other);
    let own = all.into_iter().take(jiyu_net::auto::CONFIGS).map(|(_, parsed, e)| {
        serde_json::json!({ "name": configs::name(configs::get(parsed, e)), "config": configs::single(parsed, e).to_string() })
    });
    let tunnel = tunnels::picked(&store::data_dir()).ok().map(|(name, config)| serde_json::json!({ "name": name, "config": config, "late": true }));
    own.chain(tunnel).collect()
}

/// Gives the target what takes a while: Proton's servers and key, its certificate renewed when due, for its
/// profile or hop; and a Config hop's config parsed.
async fn ready(target: &mut Target, proton_state: &ProtonState) -> Result<(), String> {
    let settings = &mut target.settings;
    if settings.builtin_profile == "proton" || settings.chain_hop() == Some("proton") {
        settings.proton_options = Some(proton::connection_options(proton_state, settings).await?);
    }
    if let Some(config) = &target.hop_config {
        settings.chain_profile = Core::parsed(config)?;
    }
    Ok(())
}

fn set_state(ui: &AppWindow, state: &str, text: &str) {
    ui.set_state(state.into());
    ui.set_status_text(text.into());
    // a connect says anew what it made
    jiyu_net::fetch::set_live(None);
    ui.set_auto_way("".into());
    if state == "off" {
        ui.set_traffic(ModelRc::default());
        // the next connection does not open with this one's numbers
        ui.set_up("0 B/s".into());
        ui.set_down("0 B/s".into());
        ui.set_up_total("0 B".into());
        ui.set_down_total("0 B".into());
    }
}

/// What this process's own sockets, lookups and requests go by.
fn here(s: &store::Settings) {
    let settings = serde_json::from_str(&s.core_json(false)).unwrap_or_default();
    jiyu_net::dns::set(&settings);
    jiyu_net::congestion::set(&settings);
    jiyu_net::tls::set(&settings);
}

/// A shortcut is Slint's by its letter, which a Persian layout has none of: with Ctrl, a key is what it is on a Latin one.
fn shortcuts_of_every_layout(ui: &AppWindow) {
    use slint::platform::WindowEvent as Slint;
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
    use winit::{event::WindowEvent, keyboard::{Key, ModifiersState, PhysicalKey}};
    let mut held = ModifiersState::empty();
    ui.window().on_winit_window_event(move |window, event| {
        if let WindowEvent::ModifiersChanged(now) = event {
            held = now.state();
        }
        let WindowEvent::KeyboardInput { event: key, is_synthetic: false, .. } = event else { return EventResult::Propagate };
        let (Key::Character(text), PhysicalKey::Code(code)) = (&key.logical_key, key.physical_key) else { return EventResult::Propagate };
        // KeyA to KeyZ, by where they are
        let code = format!("{code:?}");
        let Some(letter) = code.strip_prefix("Key").filter(|_| held.control_key() && !held.alt_key() && !text.is_ascii()) else { return EventResult::Propagate };
        let text = letter.to_lowercase().into();
        window.dispatch_event(if !key.state.is_pressed() { Slint::KeyReleased { text } } else if key.repeat { Slint::KeyPressRepeated { text } } else { Slint::KeyPressed { text } });
        EventResult::PreventDefault
    });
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
fn watch(client: ServiceClient, weak: Weak<AppWindow>, traffic: Arc<Mutex<Traffic>>, logs: logs::Shared) -> Vec<JoinHandle<()>> {
    // a new connection's programs start from nothing
    *traffic.lock().unwrap() = Traffic::default();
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
    let connections = {
        let (mut client, weak) = (client.clone(), weak.clone());
        tokio::spawn(async move {
            let res = match client.connections_info(Empty {}).await {
                Ok(res) => res,
                // an older core has no ConnectionsInfo: said, not an empty page
                Err(e) => return set_message(&weak, format!("Traffic: {}", e.message())),
            };
            let mut stream = res.into_inner();
            let mut first = true;
            while let Ok(Some(list)) = stream.message().await {
                traffic.lock().unwrap().add(list.items, first);
                first = false;
                let traffic = traffic.clone();
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    if ui.get_page() == 3 && ui.window().is_visible() {
                        show_traffic(&ui, &traffic.lock().unwrap());
                    }
                });
            }
        })
    };
    let log = {
        let mut client = client.clone();
        tokio::spawn(async move { logs::follow(client.log_listener(LogRequest::default()).await, "tunnel", logs).await })
    };
    let traffic = {
        let mut client = client;
        tokio::spawn(async move {
            let Ok(res) = client.get_system_info_stream(Empty {}).await else { return };
            let mut stream = res.into_inner();
            while let Ok(Some(info)) = stream.message().await {
                let (up, down) = (speed(info.uplink), speed(info.downlink));
                let (up_total, down_total, by) = (size(info.uplink_total), size(info.downlink_total), info.current_outbound);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_up(up.into());
                    ui.set_down(down.into());
                    ui.set_up_total(up_total.into());
                    ui.set_down_total(down_total.into());
                    ui.set_auto_way(by.into());
                });
            }
        })
    };
    vec![status, connections, log, traffic]
}

/// The Traffic page's data while connected: the connections the core listed last, and each
/// program's bytes sent and received since the connect, its closed connections' too.
#[derive(Default)]
struct Traffic {
    connections: Vec<ConnectionInfo>,
    // by program and process id
    programs: HashMap<(String, u32), (i64, i64)>,
}

impl Traffic {
    /// Takes the core's list of this second: each program's bytes grow by its connections' speeds,
    /// the bytes of their last second (the first list has none: its bytes so far).
    fn add(&mut self, list: Vec<ConnectionInfo>, first: bool) {
        for c in &list {
            let (up, down) = if first { (c.upload, c.download) } else { (c.upload_speed, c.download_speed) };
            let bytes = self.programs.entry((c.process.clone(), c.pid)).or_default();
            bytes.0 += up;
            bytes.1 += down;
        }
        self.connections = list;
    }

    /// A row a program: its connections' speeds added up, its bytes since the connect, how many
    /// connections it has now, and their rule when they all have the same.
    fn program_rows(&self) -> Vec<TrafficRow> {
        let mut live: HashMap<(&str, u32), (i64, i64, usize, &str)> = HashMap::new();
        for c in &self.connections {
            let p = live.entry((&c.process, c.pid)).or_insert((0, 0, 0, &c.kind));
            p.0 += c.upload_speed;
            p.1 += c.download_speed;
            p.2 += 1;
            if p.3 != c.kind {
                p.3 = "";
            }
        }
        self.programs
            .iter()
            .map(|((process, pid), &(up_total, down_total))| {
                let (up, down, n, kind) = live.get(&(process.as_str(), *pid)).copied().unwrap_or((0, 0, 0, ""));
                TrafficRow {
                    process: if process.is_empty() { "—".into() } else { process.into() },
                    pid: *pid as i32,
                    host: format!("{n} connection{}", if n == 1 { "" } else { "s" }).into(),
                    kind: kind.into(),
                    up: speed(up).into(),
                    down: speed(down).into(),
                    up_total: size(up_total).into(),
                    down_total: size(down_total).into(),
                    speed: (up + down) as f32,
                    total: (up_total + down_total) as f32,
                }
            })
            .collect()
    }
}

fn traffic_row(c: ConnectionInfo) -> TrafficRow {
    TrafficRow {
        process: if c.process.is_empty() { "—".into() } else { c.process.into() },
        pid: c.pid as i32,
        host: c.host.into(),
        kind: c.kind.into(),
        up: speed(c.upload_speed).into(),
        down: speed(c.download_speed).into(),
        up_total: size(c.upload).into(),
        down_total: size(c.download).into(),
        speed: (c.upload_speed + c.download_speed) as f32,
        total: (c.upload + c.download) as f32,
    }
}

/// Shows the Traffic page's rows, by program or by connection, as its chips sort them; ties by host,
/// so rows do not jump each second.
fn show_traffic(ui: &AppWindow, traffic: &Traffic) {
    let mut rows = if ui.get_traffic_programs() {
        traffic.program_rows()
    } else {
        traffic.connections.iter().cloned().map(traffic_row).collect()
    };
    let desc = ui.get_traffic_desc();
    let sort = ui.get_traffic_sort();
    rows.sort_by(|a, b| {
        let order = match sort {
            0 => a.speed.total_cmp(&b.speed),
            1 => a.total.total_cmp(&b.total),
            2 => a.process.cmp(&b.process),
            3 => a.host.cmp(&b.host),
            _ => a.kind.cmp(&b.kind),
        };
        let order = if desc { order.reverse() } else { order };
        order.then_with(|| a.host.cmp(&b.host)).then_with(|| a.process.cmp(&b.process)).then_with(|| a.pid.cmp(&b.pid))
    });
    // the same model refilled: a new one each second would scroll the list back to the top
    match ui.get_traffic().as_any().downcast_ref::<VecModel<TrafficRow>>() {
        Some(model) => model.set_vec(rows),
        None => ui.set_traffic(ModelRc::new(VecModel::from(rows))),
    }
}

fn show_profiles(ui: &AppWindow, p: &store::Profiles) {
    let builtin = argo::BUILTINS.iter().position(|b| b.0 == p.builtin);
    ui.set_profile_builtin(builtin.is_some());
    ui.set_profile_builtin_key(p.builtin.as_str().into());
    if let Some(i) = builtin {
        let names: Vec<SharedString> = argo::BUILTINS.iter().map(|b| b.1.into()).collect();
        ui.set_profiles(ModelRc::new(VecModel::from(names)));
        ui.set_profile_index(i as i32);
        ui.set_profile_remote(false);
        ui.set_profile_usage("".into());
        // one config the core builds: nothing to pick
        return show_configs(ui, None);
    }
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
    // as Hiddify: no total, or one of 10 TB or more (what panels send for unlimited), is no limit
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
    let mut keys = vec![];
    let rows: Vec<ConfigItem> = entries
        .iter()
        .map(|&e| {
            let c = configs::get(parsed.unwrap(), e);
            let key = configs::key(parsed.unwrap(), e);
            let (ping_state, ping) = pings::shared().row(&key);
            keys.push(key);
            ConfigItem { name: configs::name(c).into(), summary: configs::summary(c).into(), ping_state, ping }
        })
        .collect();
    let picked = item.map_or(0, |x| x.picked.min(entries.len().saturating_sub(1)));
    ui.set_picked(picked as i32);
    ui.set_picked_name(rows.get(picked).map(|r| r.name.clone()).unwrap_or_default());
    ui.set_picked_summary(rows.get(picked).map(|r| r.summary.clone()).unwrap_or_default());
    ui.set_configs(ModelRc::new(VecModel::from(rows)));
    let picked = match (item, keys.get(picked)) {
        (None, _) => ui.get_profile_builtin_key().to_string(),
        (Some(item), None) => item.content.clone(),
        (_, Some(key)) => key.clone(),
    };
    pings::show(ui, keys, picked);
}

/// What the URL test of Home's pick is kept by, as show_configs has it.
fn picked_key(p: &store::Profiles) -> String {
    if !p.builtin.is_empty() {
        return p.builtin.clone();
    }
    let Some(item) = p.items.get(p.selected) else { return String::new() };
    let entries = configs::entries(&item.parsed);
    entries.get(item.picked.min(entries.len().saturating_sub(1))).map_or_else(|| item.content.clone(), |&e| configs::key(&item.parsed, e))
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
    ui.set_log_levels(labels(&logs::LEVELS, 1));
    ui.set_log_level_index(index_of(&logs::LEVELS, &s.log_level));
    ui.set_log_to_disk(s.log_to_disk);
    ui.set_log_path(logs::path().to_string_lossy().as_ref().into());
    show_warp_psiphon(ui, s);
    show_chain(ui, s);
    ui.set_proton_protocol_labels(ModelRc::new(VecModel::from(proton::PROTOCOLS.iter().map(|p| SharedString::from(p.1)).collect::<Vec<_>>())));
    ui.set_proton_protocol(proton::PROTOCOLS.iter().position(|p| p.0 == proton::shown_protocol(&s.proton.protocol)).unwrap_or(0) as i32);
    ui.set_proton_server_name(s.proton.server_name.as_str().into());
    ui.set_proton_route(profile::ROUTES.iter().position(|r| r.0 == s.proton.fetch_route).unwrap_or(0) as i32);
    ui.set_argo_network(ARGO_NETWORKS.iter().position(|&n| n == s.argo.network).unwrap_or(0) as i32);
    ui.set_argo_protocol(if s.argo.protocol == "B" { 1 } else { 0 });
    ui.set_argo_bridge(s.argo.bridge.as_str().into());
    ui.set_argo_domain(s.argo.domain.as_str().into());
    ui.set_argo_ip(s.argo.ip.as_str().into());
    ui.set_dnstt_mode(s.dnstt.mode);
    ui.set_dnstt_count(s.dnstt.count.as_str().into());
    ui.set_dnstt_most(s.dnstt.most.as_str().into());
    ui.set_dnstt_domain(s.dnstt.domain.as_str().into());
    resolvers::tick(ui, &s.dnstt.records);
    ui.set_spoof_on(s.spoof.on);
    ui.set_spoof_mode(jiyu_net::spoof::MODES.iter().position(|&m| m == s.spoof.mode).unwrap_or(0) as i32);
    ui.set_spoof_domain(s.spoof.domain.as_str().into());
    ui.set_spoof_content(s.spoof.http as i32);
    ui.set_spoof_less((s.spoof.less != 1) as i32);
    ui.set_spoof_ttl(s.spoof.ttl.as_str().into());
    ui.set_argo_route(profile::ROUTES.iter().position(|r| r.0 == s.argo.fetch_route).unwrap_or(0) as i32);
    ui.set_region_labels(ModelRc::new(VecModel::from(REGIONS.iter().map(|r| SharedString::from(r.1)).collect::<Vec<_>>())));
    ui.set_argo_region(REGIONS.iter().position(|r| r.0 == s.region).unwrap_or(0) as i32);
    look::show(ui, if s.theme.is_empty() && !s.dark { "light" } else { &s.theme }, &s.colour);
    ui.set_start_on_login(s.start_on_login);
    ui.set_connect_on_start(s.connect_on_start);
    ui.set_rule_update(s.rule_update);
    ui.set_url_test(s.url_test.as_str().into());
    let presets: Vec<SharedString> = URL_PRESETS.iter().map(|&u| u.into()).collect();
    ui.set_url_presets(ModelRc::new(VecModel::from(presets)));
    let custom = URL_PRESETS.len() - 1;
    ui.set_url_test_index(URL_PRESETS[..custom].iter().position(|&u| u == s.url_test).unwrap_or(custom) as i32);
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
    ui.set_mhr_server(s.mhr.server.as_str().into());
    ui.set_mhr_names(s.mhr.server_names.join("\n").into());
    ui.set_remote_dns(s.remote_dns.as_str().into());
    ui.set_direct_dns(s.direct_dns.as_str().into());
    ui.set_fake_dns(s.fake_dns);
    ui.set_remote_only(s.remote_dns_only);
    let levels: Vec<SharedString> = NOISE_LEVELS.iter().map(|&l| l.into()).collect();
    ui.set_noise_levels(ModelRc::new(VecModel::from(levels)));
    hosts::show(ui, s.hosts.clone());
    ui.set_noise_index(NOISE_LEVELS.iter().position(|&l| l == s.noise_level).unwrap_or(0) as i32);
    ui.set_noise_count(s.noise_count.as_str().into());
    ui.set_noise_size(s.noise_size.as_str().into());
    ui.set_noise_delay(s.noise_delay.as_str().into());

    let i = &s.inbound;
    ui.set_inbound_modes(labels(&INBOUND_MODES));
    ui.set_inbound_mode_index(INBOUND_MODES.iter().position(|m| m.0 == i.mode).unwrap_or(2) as i32);
    ui.set_inbound_strict(i.strict_route);
    ui.set_inbound_terminate(i.terminate_tcp);
    ui.set_inbound_kill(i.kill_switch);
    ui.set_inbound_mtu(if i.wireguard_mtu == 0 { "".into() } else { i.wireguard_mtu.to_string().into() });
    ui.set_inbound_mixed_port(i.mixed_port.to_string().into());
    ui.set_inbound_mixed_on(i.mixed_on);
    ui.set_inbound_local_in_vpn(i.local_proxy_in_vpn);
    ui.set_inbound_bbr(i.bbr);
    ui.set_inbound_fewer_acks(i.fewer_acks);
    ui.set_inbound_smooth_upload(i.smooth_upload);
    ui.set_inbound_local_auth(i.local_proxy_auth);
    ui.set_inbound_secret(i.secret.as_str().into());
    ui.set_inbound_lan(i.lan_sharing);
    ui.set_inbound_lan_port(i.lan_port.to_string().into());
    ui.set_inbound_tproxy_port(i.tproxy_port.to_string().into());
    ui.set_inbound_tproxy_on(i.tproxy_on);
    ui.set_inbound_redirect_port(i.redirect_port.to_string().into());
    ui.set_inbound_redirect_on(i.redirect_on);
    ui.set_inbound_direct_port(i.direct_port.to_string().into());
    ui.set_inbound_direct_on(i.direct_on);

    let t = &s.tls_tricks;
    let presets: Vec<SharedString> = tricks::PRESETS.iter().map(|&p| p.into()).collect();
    ui.set_tricks_presets(ModelRc::new(VecModel::from(presets)));
    ui.set_trick_hello(t.hello);
    ui.set_trick_ech(t.ech);
    ui.set_trick_ech_labels(ModelRc::new(VecModel::from_iter(jiyu_net::ech::WITH.iter().map(|w| SharedString::from(w.1)))));
    ui.set_trick_ech_with(jiyu_net::ech::WITH.iter().position(|w| w.0 == t.ech_with).unwrap_or(0) as i32);
    ui.set_trick_method_index(METHODS.iter().position(|m| *m == t.method).unwrap_or(0) as i32);
    ui.set_trick_size(t.size.as_str().into());
    ui.set_trick_sleep(t.sleep.as_str().into());
    ui.set_trick_max_split(t.max_split.as_str().into());
    ui.set_trick_segments(t.segments);
    ui.set_trick_segment_packets(t.segment_packets.as_str().into());
    ui.set_trick_segment_size(t.segment_size.as_str().into());
    ui.set_trick_segment_sleep(t.segment_sleep.as_str().into());
    ui.set_trick_segment_max_split(t.segment_max_split.as_str().into());

    utls::show_page(ui, &s.tls_fingerprint, &s.user_agent);
}

fn read_settings(ui: &AppWindow, s: &mut store::Settings) {
    s.user_agent = utls::agent(ui);
    s.log_level = logs::LEVELS.get(ui.get_log_level_index() as usize).map_or("warn", |l| l.0).into();
    s.log_to_disk = ui.get_log_to_disk();
    read_warp_psiphon(ui, s);
    read_proton(ui, s);
    read_chain(ui, s);
    s.argo.network = ARGO_NETWORKS.get(ui.get_argo_network() as usize).unwrap_or(&"public").to_string();
    s.argo.protocol = if ui.get_argo_protocol() == 1 { "B" } else { "A" }.into();
    s.argo.bridge = ui.get_argo_bridge().to_string();
    s.argo.domain = ui.get_argo_domain().trim().to_string();
    s.argo.ip = ui.get_argo_ip().trim().to_string();
    s.dnstt = store::Dnstt {
        mode: ui.get_dnstt_mode(),
        count: ui.get_dnstt_count().into(),
        most: ui.get_dnstt_most().into(),
        domain: ui.get_dnstt_domain().into(),
        records: resolvers::ticked(ui),
    };
    s.spoof = store::Spoof {
        on: ui.get_spoof_on(),
        mode: jiyu_net::spoof::MODES.get(ui.get_spoof_mode() as usize).unwrap_or(&"seq").to_string(),
        domain: ui.get_spoof_domain().trim().to_string(),
        http: ui.get_spoof_content() == 1,
        ttl: ui.get_spoof_ttl().trim().to_string(),
        less: ui.get_spoof_less() as u8 + 1,
    };
    s.argo.fetch_route = profile::ROUTES.get(ui.get_argo_route() as usize).map_or("", |r| r.0).into();
    s.region = REGIONS.get(ui.get_argo_region() as usize).map_or("ir", |r| r.0).into();
    let lines = |t: SharedString| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect::<Vec<_>>();
    s.mhr.deployment_ids = lines(ui.get_mhr_ids());
    s.mhr.auth_key = ui.get_mhr_key().trim().to_string();
    s.mhr.worker_url = ui.get_mhr_worker().trim().to_string();
    s.mhr.front = ui.get_mhr_front().trim().to_string();
    s.mhr.server = ui.get_mhr_server().trim().to_string();
    s.mhr.server_names = lines(ui.get_mhr_names());
    let (theme, colour) = look::read(ui);
    (s.theme, s.colour) = (theme.into(), colour.into());
    s.start_on_login = ui.get_start_on_login();
    s.connect_on_start = ui.get_connect_on_start();
    s.rule_update = ui.get_rule_update();
    // a preset is the address itself; Custom is the field, which starts from the preset before it
    if let Some(&preset) = URL_PRESETS[..URL_PRESETS.len() - 1].get(ui.get_url_test_index() as usize) {
        ui.set_url_test(preset.into());
    }
    s.url_test = ui.get_url_test().trim().to_string();

    s.remote_dns = ui.get_remote_dns().trim().to_string();
    s.direct_dns = ui.get_direct_dns().trim().to_string();
    s.fake_dns = ui.get_fake_dns();
    s.remote_dns_only = ui.get_remote_only();
    s.hosts = hosts::read(ui);
    s.noise_level = NOISE_LEVELS.get(ui.get_noise_index() as usize).unwrap_or(&"off").to_string();
    s.noise_count = ui.get_noise_count().trim().to_string();
    s.noise_size = ui.get_noise_size().trim().to_string();
    s.noise_delay = ui.get_noise_delay().trim().to_string();

    // what the page's notes call invalid is not taken: the old value stays
    let i = &mut s.inbound;
    if let Some(m) = INBOUND_MODES.get(ui.get_inbound_mode_index() as usize) {
        i.mode = m.0.into();
    }
    i.strict_route = ui.get_inbound_strict();
    i.terminate_tcp = ui.get_inbound_terminate();
    i.kill_switch = ui.get_inbound_kill();
    let mtu = ui.get_inbound_mtu();
    match mtu.trim().parse::<u32>() {
        _ if mtu.trim().is_empty() => i.wireguard_mtu = 0,
        Ok(m) if (1000..=1500).contains(&m) => i.wireguard_mtu = m,
        _ => {}
    }
    let port = |t: SharedString, old: u16| t.trim().parse::<u16>().ok().filter(|&p| p != 0).unwrap_or(old);
    let (mixed, lan) = (port(ui.get_inbound_mixed_port(), i.mixed_port), port(ui.get_inbound_lan_port(), i.lan_port));
    if mixed != lan {
        (i.mixed_port, i.lan_port) = (mixed, lan);
    }
    i.mixed_on = ui.get_inbound_mixed_on();
    i.local_proxy_in_vpn = ui.get_inbound_local_in_vpn();
    i.bbr = ui.get_inbound_bbr();
    i.fewer_acks = ui.get_inbound_fewer_acks();
    i.smooth_upload = ui.get_inbound_smooth_upload();
    i.local_proxy_auth = ui.get_inbound_local_auth();
    let secret = ui.get_inbound_secret();
    if secret.trim().is_empty() || secret.trim().chars().count() >= 4 {
        i.secret = secret.trim().to_string();
    }
    i.lan_sharing = ui.get_inbound_lan();
    i.tproxy_port = port(ui.get_inbound_tproxy_port(), i.tproxy_port);
    i.tproxy_on = ui.get_inbound_tproxy_on();
    i.redirect_port = port(ui.get_inbound_redirect_port(), i.redirect_port);
    i.redirect_on = ui.get_inbound_redirect_on();
    i.direct_port = port(ui.get_inbound_direct_port(), i.direct_port);
    i.direct_on = ui.get_inbound_direct_on();

    // an invalid field keeps its old value; the SNI cut sets its own sleep, which the page then shows
    let t = &mut s.tls_tricks;
    t.hello = ui.get_trick_hello();
    t.ech = ui.get_trick_ech();
    t.ech_with = jiyu_net::ech::WITH.get(ui.get_trick_ech_with() as usize).map_or("", |w| w.0).into();
    let sleep = t.sleep.clone();
    tricks::set_method(t, METHODS.get(ui.get_trick_method_index() as usize).unwrap_or(&""));
    if t.sleep != sleep {
        ui.set_trick_sleep(t.sleep.as_str().into());
    } else {
        tricks::take(&mut t.sleep, &ui.get_trick_sleep(), "range");
    }
    tricks::take(&mut t.size, &ui.get_trick_size(), "range");
    tricks::take(&mut t.max_split, &ui.get_trick_max_split(), "split");
    t.segments = ui.get_trick_segments();
    tricks::take(&mut t.segment_packets, &ui.get_trick_segment_packets(), "packets");
    tricks::take(&mut t.segment_size, &ui.get_trick_segment_size(), "range");
    tricks::take(&mut t.segment_sleep, &ui.get_trick_segment_sleep(), "range");
    tricks::take(&mut t.segment_max_split, &ui.get_trick_segment_max_split(), "split");
}

/// The Argo page's servers: got, tested and picked (argo.rs).
fn argo_callbacks(ui: &AppWindow, settings: &Arc<Mutex<store::Settings>>, state: &ArgoState) {
    let all = || (ui.as_weak(), settings.clone(), state.clone());
    ui.on_argo_open({
        let (weak, settings, state) = all();
        move || {
            // the list there is, or a new one when there is none
            let idle = { let s = state.lock().unwrap(); s.servers.is_empty() && !s.busy() };
            if idle {
                argo_load(&weak, &settings, &state, false);
            }
        }
    });
    ui.on_argo_get_list({
        let (weak, settings, state) = all();
        move || {
            if !state.lock().unwrap().busy() {
                argo_load(&weak, &settings, &state, true);
            }
        }
    });
    ui.on_argo_test_all({
        let (weak, settings, state) = all();
        move || argo_test(&weak, &settings, &state, None)
    });
    ui.on_argo_test({
        let (weak, settings, state) = all();
        move |name| argo_test(&weak, &settings, &state, Some(vec![name.to_string()]))
    });
    ui.on_argo_stop({
        let (weak, settings, state) = all();
        move || {
            state.lock().unwrap().stop();
            refresh_argo(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_argo_pick({
        let (weak, settings, state) = all();
        move |name| {
            let ui = weak.unwrap();
            {
                let mut s = settings.lock().unwrap();
                s.argo.server = name.to_string();
                if let Err(e) = store::save_settings(&s) {
                    ui.set_message(format!("Could not save settings: {e}").into());
                }
            }
            refresh_argo(&ui, &state, &settings);
        }
    });
    ui.on_argo_filter({
        let (weak, settings, state) = all();
        move || refresh_argo(&weak.unwrap(), &state, &settings)
    });
    ui.on_open_url(|url| open_url(&url));
}

const WARP_TUNNELS: [&str; 2] = ["warp", "warp_masque"];
const WARP_ENDPOINTS: [&str; 3] = ["profile", "scan", "custom"];
const MASQUE_HTTP: [&str; 3] = ["auto", "h3", "h2"];

/// A number field: "" for 0, the default.
fn num_text(n: impl Into<u64>) -> SharedString {
    match n.into() {
        0 => "".into(),
        n => n.to_string().into(),
    }
}

/// A number field's value: 0, the default, when empty or not a number.
fn num<T: std::str::FromStr + Default>(t: SharedString) -> T {
    t.trim().parse().unwrap_or_default()
}

fn show_warp_psiphon(ui: &AppWindow, s: &store::Settings) {
    let (w, sc, m, p) = (&s.warp, &s.warp.scanner, &s.warp.masque, &s.psiphon);
    let pos = |items: &[&str], v: &str| items.iter().position(|&x| x == v).unwrap_or(0) as i32;
    ui.set_warp_tunnel(pos(&WARP_TUNNELS, &w.tunnel));
    ui.set_warp_license(w.license_key.as_str().into());
    ui.set_warp_endpoint(pos(&WARP_ENDPOINTS, &w.endpoint));
    ui.set_warp_ip(w.clean_ip.as_str().into());
    ui.set_warp_port(num_text(w.clean_port));
    ui.set_warp_mtu(num_text(w.mtu));
    ui.set_warp_scan_rtt(num_text(sc.max_rtt));
    ui.set_warp_scan_timeout(num_text(sc.timeout));
    ui.set_warp_scan_count(num_text(sc.count));
    ui.set_warp_scan_concurrency(num_text(sc.concurrency));
    ui.set_warp_scan_ports(sc.ports.as_str().into());
    ui.set_warp_scan_cidrs(sc.cidrs.as_str().into());
    ui.set_masque_http(pos(&MASQUE_HTTP, &m.vhttp));
    ui.set_masque_sni(m.server_name.as_str().into());
    ui.set_masque_ech(m.ech);
    ui.set_masque_ech_config(m.ech_config.as_str().into());
    ui.set_masque_ech_query(m.ech_query_server_name.as_str().into());
    ui.set_masque_ipv6(m.use_ipv6);
    ui.set_masque_keepalive(num_text(m.keepalive));
    ui.set_masque_packet_size(num_text(m.packet_size));
    ui.set_masque_reconnect(num_text(m.reconnect_delay));
    ui.set_masque_insecure(m.tls_insecure);

    let strings = |v: Vec<String>| ModelRc::new(VecModel::from(v.into_iter().map(SharedString::from).collect::<Vec<_>>()));
    ui.set_psiphon_region_labels(strings(psiphon::REGIONS.iter().map(|r| r.1.to_string()).collect()));
    ui.set_psiphon_region(psiphon::REGIONS.iter().position(|r| r.0 == p.region).unwrap_or(0) as i32);
    ui.set_psiphon_protocol_labels(strings(std::iter::once("Auto").chain(psiphon::PROTOCOLS).map(psiphon::called).collect()));
    ui.set_psiphon_protocol(psiphon::PROTOCOLS.iter().position(|&x| x == p.protocol).map_or(0, |i| i as i32 + 1));
    edges::show_choices(ui, &p.protocol, p.port);
    ui.set_psiphon_route(profile::ROUTES.iter().position(|r| r.0 == p.fetch_route).unwrap_or(0) as i32);
    tor::show(ui, &serde_json::to_value(&s.tor).unwrap_or_default(), &store::data_dir());
    edges::show_cdn(ui, &p.cdn);
    ui.set_psiphon_edges(p.edges.as_str().into());
    ui.set_psiphon_names(p.server_names.as_str().into());
}

fn read_warp_psiphon(ui: &AppWindow, s: &mut store::Settings) {
    let pick = |items: &[&'static str], i: i32| items.get(i as usize).copied().unwrap_or(items[0]).to_string();
    let w = &mut s.warp;
    w.tunnel = pick(&WARP_TUNNELS, ui.get_warp_tunnel());
    w.license_key = ui.get_warp_license().trim().to_string();
    w.endpoint = pick(&WARP_ENDPOINTS, ui.get_warp_endpoint());
    w.clean_ip = ui.get_warp_ip().trim().to_string();
    w.clean_port = num(ui.get_warp_port());
    w.mtu = num(ui.get_warp_mtu());
    let sc = &mut w.scanner;
    sc.max_rtt = num(ui.get_warp_scan_rtt());
    sc.timeout = num(ui.get_warp_scan_timeout());
    sc.count = num(ui.get_warp_scan_count());
    sc.concurrency = num(ui.get_warp_scan_concurrency());
    sc.ports = ui.get_warp_scan_ports().trim().to_string();
    sc.cidrs = ui.get_warp_scan_cidrs().trim().to_string();
    let m = &mut w.masque;
    m.vhttp = pick(&MASQUE_HTTP, ui.get_masque_http());
    m.server_name = ui.get_masque_sni().trim().to_string();
    m.ech = ui.get_masque_ech();
    m.ech_config = ui.get_masque_ech_config().trim().to_string();
    m.ech_query_server_name = ui.get_masque_ech_query().trim().to_string();
    m.use_ipv6 = ui.get_masque_ipv6();
    m.keepalive = num(ui.get_masque_keepalive());
    m.packet_size = num(ui.get_masque_packet_size());
    m.reconnect_delay = num(ui.get_masque_reconnect());
    m.tls_insecure = ui.get_masque_insecure();

    let p = &mut s.psiphon;
    p.region = psiphon::REGIONS.get(ui.get_psiphon_region() as usize).map_or("AUTO", |r| r.0).into();
    p.protocol = usize::try_from(ui.get_psiphon_protocol() - 1).ok().and_then(|i| psiphon::PROTOCOLS.get(i)).map_or("", |x| x).into();
    p.port = edges::port(ui, &p.protocol);
    p.fetch_route = profile::ROUTES.get(ui.get_psiphon_route() as usize).map_or("", |r| r.0).into();
    p.cdn = edges::cdn(ui).into();
    p.edges = ui.get_psiphon_edges().trim().to_string();
    p.server_names = ui.get_psiphon_names().trim().to_string();
    s.tor = serde_json::from_value(tor::read(ui)).unwrap_or_default();
}

/// The Psiphon page's servers: the list the app got, tested and pinned (psiphon.rs).
fn psiphon_callbacks(ui: &AppWindow, settings: &Arc<Mutex<store::Settings>>, state: &PsiphonState) {
    let all = || (ui.as_weak(), settings.clone(), state.clone());
    ui.on_psiphon_open({
        let (weak, settings, state) = all();
        move || {
            let idle = { let s = state.lock().unwrap(); s.servers.is_empty() && !s.list.busy() };
            if idle {
                psiphon_read(&weak, &settings, &state);
            }
        }
    });
    ui.on_psiphon_get_list({
        let (weak, settings, state) = all();
        move || {
            if state.lock().unwrap().list.busy() {
                return;
            }
            {
                let mut s = state.lock().unwrap();
                s.list.loading = true;
                s.list.error.clear();
            }
            refresh_psiphon_later(&weak, &state, &settings);
            let now = settings.lock().unwrap().clone();
            let (weak, settings, state) = (weak.clone(), settings.clone(), state.clone());
            tokio::spawn(async move {
                let got = psiphon::get_list(&now).await;
                {
                    let mut s = state.lock().unwrap();
                    s.list.loading = false;
                    if let Err(e) = got {
                        s.list.error = format!("Could not get the list: {e}");
                    }
                }
                psiphon_read(&weak, &settings, &state);
            });
        }
    });
    ui.on_psiphon_test({
        let (weak, settings, state) = all();
        move |of| psiphon_test(&weak, &settings, &state, &of)
    });
    ui.on_psiphon_toggle({
        let (weak, settings, state) = all();
        move |country| {
            {
                let toggled = &mut state.lock().unwrap().toggled;
                if !toggled.remove(country.as_str()) {
                    toggled.insert(country.into());
                }
            }
            refresh_psiphon(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_psiphon_stop({
        let (weak, settings, state) = all();
        move || {
            state.lock().unwrap().list.stop();
            refresh_psiphon(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_psiphon_clear({
        let (weak, settings, state) = all();
        move || {
            state.lock().unwrap().clear();
            refresh_psiphon(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_psiphon_pin({
        let (weak, settings, state) = all();
        move |ip| {
            let ui = weak.unwrap();
            {
                let mut s = settings.lock().unwrap();
                s.psiphon.server = ip.to_string();
                // its country is open by itself now
                let mut st = state.lock().unwrap();
                if let Some(code) = st.servers.get(ip.as_str()).map(|s| s.region.clone()) {
                    st.toggled.remove(&code);
                }
                if let Err(e) = store::save_settings(&s) {
                    ui.set_message(format!("Could not save settings: {e}").into());
                }
            }
            refresh_psiphon(&ui, &state, &settings);
        }
    });
    ui.on_psiphon_filter({
        let (weak, settings, state) = all();
        move || refresh_psiphon(&weak.unwrap(), &state, &settings)
    });
}

/// Reads the list file the app got, off the UI thread.
fn psiphon_read(weak: &Weak<AppWindow>, settings: &Arc<Mutex<store::Settings>>, state: &PsiphonState) {
    let (weak, settings, state) = (weak.clone(), settings.clone(), state.clone());
    tokio::task::spawn_blocking(move || {
        let read = psiphon::read_list();
        {
            let mut s = state.lock().unwrap();
            match read {
                Ok(Some((servers, got_at))) => s.set_servers(servers, Some(got_at)),
                Ok(None) => s.set_servers(psiphon::built_in(), None),
                Err(e) => {
                    s.set_servers(psiphon::built_in(), None);
                    s.list.error = format!("Could not read the list: {e}");
                }
            }
        }
        refresh_psiphon_later(&weak, &state, &settings);
    });
}

/// Tests the servers the page lists that run the protocol set; `of`: the one at that address, or that country's, "" all.
fn psiphon_test(weak: &Weak<AppWindow>, settings: &Arc<Mutex<store::Settings>>, state: &PsiphonState, of: &str) {
    let now = settings.lock().unwrap().clone();
    let (run, servers) = {
        let mut st = state.lock().unwrap();
        if st.list.busy() {
            return;
        }
        let hide_failed = weak.upgrade().is_some_and(|ui| ui.get_psiphon_hide_failed());
        let shown = shown_servers(&now.psiphon, false);
        let servers: Vec<psiphon::Server> = st
            .servers
            .values()
            .filter(|s| shown.takes(s) && [&s.ip, &s.region].iter().any(|x| of.is_empty() || *x == of))
            .filter(|s| !(hide_failed && of.is_empty() && matches!(st.test(&s.ip), countries::Test::Failed(_))))
            .cloned()
            .collect();
        if servers.is_empty() {
            return;
        }
        (st.start_test(servers.iter().map(|s| s.ip.clone()).collect()), servers)
    };
    refresh_psiphon_later(weak, state, settings);
    let (weak, settings, state) = (weak.clone(), settings.clone(), state.clone());
    tokio::spawn(async move {
        let tested: Arc<serde_json::Value> = Arc::new(serde_json::from_str(&psiphon::with_list(now.clone()).core_json(false)).unwrap_or_default());
        let tunnel = move |ip: String| {
            let settings = tested.clone();
            async move { psiphon::delay(&settings, &ip).await }
        };
        let done = {
            let (weak, state, settings) = (weak.clone(), state.clone(), settings.clone());
            move || refresh_psiphon_later(&weak, &state, &settings)
        };
        psiphon::test(state.clone(), run, servers, now.psiphon.protocol.clone(), tunnel, done).await;
        refresh_psiphon_later(&weak, &state, &settings);
    });
}

fn refresh_psiphon_later(weak: &Weak<AppWindow>, state: &PsiphonState, settings: &Arc<Mutex<store::Settings>>) {
    let (state, settings) = (state.clone(), settings.clone());
    let _ = weak.upgrade_in_event_loop(move |ui| refresh_psiphon(&ui, &state, &settings));
}

fn shown_servers(p: &store::Psiphon, hide_failed: bool) -> countries::Shown<'_> {
    countries::Shown { region: &p.region, protocol: &p.protocol, pinned: &p.server, hide_failed }
}

/// Shows the Psiphon page's servers as they are now.
fn refresh_psiphon(ui: &AppWindow, state: &PsiphonState, settings: &Arc<Mutex<store::Settings>>) {
    let p = settings.lock().unwrap().psiphon.clone();
    let st = state.lock().unwrap();
    let (rows, shown) = shown_servers(&p, ui.get_psiphon_hide_failed()).rows(st.servers.values(), &st.toggled, |ip| st.test(ip));
    ui.set_psiphon_servers(ModelRc::new(VecModel::from(rows)));
    ui.set_psiphon_pinned(p.server.as_str().into());
    let listed = st.servers.contains_key(&p.server);
    ui.set_psiphon_auto(p.server.is_empty());
    ui.set_psiphon_pin_note(if p.server.is_empty() || listed || st.servers.is_empty() {
        "".into()
    } else {
        format!("{} is not in the list: Psiphon may not find it.", p.server).into()
    });
    let region = psiphon::REGIONS.iter().find(|r| r.0 == p.region).map_or("Auto", |r| r.1);
    ui.set_psiphon_count(if st.servers.is_empty() { "".into() } else { format!("{shown} of {} servers · {region}", st.servers.len()).into() });
    ui.set_psiphon_list_status(
        match st.list.got_at {
            _ if st.list.loading => "Getting the list…".to_string(),
            Some(t) => argo::got_text(t, std::time::SystemTime::now()),
            None => "Not got yet: Psiphon starts from the list built into Jiyu.".to_string(),
        }
        .into(),
    );
    ui.set_psiphon_error(st.list.error.as_str().into());
    ui.set_psiphon_busy(st.list.busy());
    ui.set_psiphon_testing(!st.list.testing.is_empty());
    let done = st.list.total - st.list.testing.len().min(st.list.total);
    ui.set_psiphon_progress(if st.list.testing.is_empty() { "".into() } else { format!("{done}/{}", st.list.total).into() });
    ui.set_psiphon_tested(!st.list.tests.is_empty());
}

/// Shows the Argo page's servers as they are now.
fn refresh_argo(ui: &AppWindow, state: &ArgoState, settings: &Arc<Mutex<store::Settings>>) {
    let picked = settings.lock().unwrap().argo.server.clone();
    let st = state.lock().unwrap();
    let rows: Vec<ArgoServerRow> = st
        .rows(&ui.get_argo_query(), ui.get_argo_hide_failed(), &picked)
        .into_iter()
        .map(|name| {
            let state = match st.tests.get(&name) {
                _ if st.testing.contains(&name) => "testing",
                Some(&ms) if ms >= 0 => "ok",
                Some(_) => "fail",
                None => "",
            };
            ArgoServerRow { name: name.into(), state: state.into() }
        })
        .collect();
    ui.set_argo_servers(ModelRc::new(VecModel::from(rows)));
    ui.set_argo_picked(picked.as_str().into());
    // a server no longer in the list connects as Auto, as the core does
    ui.set_argo_auto(picked.is_empty() || !st.servers.contains(&picked));
    ui.set_argo_list_status(
        match st.got_at {
            _ if st.loading => "Getting the list…".to_string(),
            Some(t) => argo::got_text(t, std::time::SystemTime::now()),
            None => "Jiyu gets it at the first connect. If that does not work, get it here.".to_string(),
        }
        .into(),
    );
    ui.set_argo_error(st.error.as_str().into());
    ui.set_argo_busy(st.busy());
    ui.set_argo_testing(!st.testing.is_empty());
    let done = st.total - st.testing.len().min(st.total);
    ui.set_argo_progress(if st.testing.is_empty() { "".into() } else { format!("{done}/{}", st.total).into() });
    ui.set_argo_total(st.servers.len() as i32);
}

fn refresh_argo_later(weak: &Weak<AppWindow>, state: &ArgoState, settings: &Arc<Mutex<store::Settings>>) {
    let (state, settings) = (state.clone(), settings.clone());
    let _ = weak.upgrade_in_event_loop(move |ui| refresh_argo(&ui, &state, &settings));
}

/// Lists the servers of the list file for the region; with download, or with no file, gets the list
/// from Argo first.
fn argo_load(weak: &Weak<AppWindow>, settings: &Arc<Mutex<store::Settings>>, state: &ArgoState, download: bool) {
    {
        let mut s = state.lock().unwrap();
        s.loading = true;
        s.error.clear();
    }
    refresh_argo_later(weak, state, settings);
    let now = settings.lock().unwrap().clone();
    let (weak, settings, state) = (weak.clone(), settings.clone(), state.clone());
    tokio::spawn(async move {
        let result = async {
            if download || !argo::list_file().exists() {
                argo::get_list(&now).await?;
            }
            argo::read_list(&now.region)
        }
        .await;
        {
            let mut s = state.lock().unwrap();
            s.loading = false;
            match result {
                Ok(Some((servers, got_at))) => (s.servers, s.got_at) = (servers, Some(got_at)),
                Ok(None) => {}
                Err(e) => s.error = e,
            }
        }
        refresh_argo_later(&weak, &state, &settings);
    });
}

/// Tests only those servers, or all of them anew: each signs in and sends requests through a tunnel of
/// its own; results show as they come, six at a time.
fn argo_test(weak: &Weak<AppWindow>, settings: &Arc<Mutex<store::Settings>>, state: &ArgoState, only: Option<Vec<String>>) {
    let (run, servers) = {
        let mut s = state.lock().unwrap();
        if s.busy() || s.servers.is_empty() {
            return;
        }
        s.start_test(only)
    };
    refresh_argo_later(weak, state, settings);
    let now = settings.lock().unwrap().clone();
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(servers)));
    let (weak, settings, state) = (weak.clone(), settings.clone(), state.clone());
    tokio::spawn(async move {
        let tester = match argo::Tester::new(&now) {
            Ok(tester) => Arc::new(tester),
            Err(e) => {
                let mut s = state.lock().unwrap();
                if s.run == run {
                    s.stop();
                    s.error = e;
                }
                drop(s);
                return refresh_argo_later(&weak, &state, &settings);
            }
        };
        // with more at once a filtered network fails servers that work
        let workers: Vec<_> = (0..6)
            .map(|_| {
                let (weak, settings, state, queue, tester) = (weak.clone(), settings.clone(), state.clone(), queue.clone(), tester.clone());
                tokio::spawn(async move {
                    loop {
                        if state.lock().unwrap().run != run {
                            return;
                        }
                        let Some(server) = queue.lock().unwrap().pop_front() else { return };
                        let (ms, error) = tester.test(&server).await;
                        state.lock().unwrap().result(run, &server, &[(server.clone(), ms)], &error);
                        refresh_argo_later(&weak, &state, &settings);
                    }
                })
            })
            .collect();
        for w in workers {
            let _ = w.await;
        }
    });
}

/// The file the user picks in the desktop's own dialog, None inside when they pick none; None without a dialog.
fn pick_file() -> Option<Option<String>> {
    #[cfg(windows)]
    return Some(windows::pick_file("Resolvers to scan"));
    #[cfg(unix)]
    pick_file_by_desktop()
}

#[cfg(unix)]
fn pick_file_by_desktop() -> Option<Option<String>> {
    let dialogs: [(&str, &[&str]); 2] = [("zenity", &["--file-selection", "--title=Resolvers to scan"]), ("kdialog", &["--getopenfilename"])];
    let out = dialogs.iter().find_map(|(name, args)| std::process::Command::new(name).args(*args).output().ok())?;
    let file = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
    Some(Some(file).filter(|f| !f.is_empty()))
}

/// Opens a page in the user's browser: the app's own links only.
fn open_url(url: &str) {
    if !url.starts_with("https://") {
        return;
    }
    #[cfg(windows)]
    windows::open_url(url);
    #[cfg(unix)]
    if let Ok(mut child) = std::process::Command::new("xdg-open").arg(url).spawn() {
        // waited for, so it does not linger as a zombie
        std::thread::spawn(move || child.wait());
    }
}

fn rule_set_urls(rules: &[rules::Rule], i: usize) -> Vec<String> {
    rules.get(i).and_then(|r| r.lists.get("rule_set")).cloned().unwrap_or_default()
}

fn show_rule(ui: &AppWindow, list: &[rules::Rule], i: usize, failures: &HashMap<String, String>) {
    let Some(rule) = list.get(i) else { return };
    rule_ui::show_rule(ui, rule);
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

/// A new key for Code.gs, as Hiddify makes one: 32 random bytes, URL-safe base64.
fn new_key() -> Result<String, String> {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn open_at(v: &str) -> (Option<i32>, Option<i32>) {
    let mut n = v.split(':').map(|n| n.trim().parse::<i32>().ok());
    (n.next().flatten(), n.next().flatten())
}

/// The Logs page (app.slint's page 4): its rows refreshed a few times a second, only while it shows,
/// so a core at the trace level costs nothing off the page.
fn logs_callbacks(ui: &AppWindow, logs: &logs::Shared) {
    ui.on_logs_clear({
        let (weak, logs) = (ui.as_weak(), logs.clone());
        move || {
            logs.lock().unwrap().clear();
            show_logs(&weak.unwrap(), &logs);
        }
    });
    let (weak, logs) = (ui.as_weak(), logs.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(400));
        loop {
            tick.tick().await;
            let logs = logs.clone();
            let shown = weak.upgrade_in_event_loop(move |ui| {
                if ui.get_page() == 4 && logs.lock().unwrap().changed {
                    show_logs(&ui, &logs);
                }
            });
            if shown.is_err() {
                break;
            }
        }
    });
}

fn show_logs(ui: &AppWindow, logs: &logs::Shared) {
    let mut logs = logs.lock().unwrap();
    logs.changed = false;
    let rows = logs.rows();
    // the same model refilled: a new one would scroll the list back to the top
    match ui.get_logs().as_any().downcast_ref::<VecModel<LogRow>>() {
        Some(model) => model.set_vec(rows),
        None => ui.set_logs(ModelRc::new(VecModel::from(rows))),
    }
}

/// Settings > Chain: its hop, the hop's modes, and what it does.
fn show_chain(ui: &AppWindow, s: &store::Settings) {
    let labels = |l: &[(&str, &str)]| ModelRc::new(VecModel::from(l.iter().map(|x| SharedString::from(x.1)).collect::<Vec<_>>()));
    ui.set_chain_cut(s.chain.cut);
    ui.set_chain_status_labels(labels(&store::CHAIN_STATUSES));
    ui.set_chain_status(store::CHAIN_STATUSES.iter().position(|x| x.0 == s.chain.status).unwrap_or(0) as i32);
    let modes = store::chain_modes(&s.chain.status);
    ui.set_chain_mode_labels(labels(modes));
    let mode = s.chain_hop().unwrap_or("");
    let i = modes.iter().position(|m| m.0 == mode).unwrap_or(0);
    ui.set_chain_mode(i as i32);
    let (key, name) = modes.get(i).copied().unwrap_or(("", ""));
    // the settings page of the hop's mode, as Home's Edit of a built-in opens it
    ui.set_chain_edit_section(match key {
        "warp" => 10,
        "psiphon" => 11,
        "tor" => 15,
        "proton" => 12,
        "argo" => 9,
        "mhr" => 5,
        "fragment" => 7,
        _ => -1,
    });
    let name = if key == "profile" { "The config you picked last" } else { name };
    ui.set_chain_note(
        match s.chain.status.as_str() {
            "extra_security" => format!("{name} goes after the profile: the internet sees its IP, and the profile's server cannot see your traffic. Good for public proxies; a bit slower."),
            "unblocker" => format!("{name} goes before the profile, to reach its server past filtering. For a personal proxy; a bit slower."),
            _ => "Straight through the profile.".into(),
        }
        .into(),
    );
}

fn read_chain(ui: &AppWindow, s: &mut store::Settings) {
    let status = store::CHAIN_STATUSES.get(ui.get_chain_status() as usize).map_or("off", |x| x.0);
    // the modes shown are the old hop's until the page shows the new one's
    if status == s.chain.status {
        if let Some(m) = store::chain_modes(status).get(ui.get_chain_mode() as usize) {
            match status {
                "extra_security" => s.chain.extra_security = m.0.into(),
                "unblocker" => s.chain.unblocker = m.0.into(),
                _ => {}
            }
        }
    }
    s.chain.status = status.into();
    s.chain.cut = ui.get_chain_cut();
}

/// Settings > Proton's protocol, port, Stealth SNI and route.
fn read_proton(ui: &AppWindow, s: &mut store::Settings) {
    let protocol = proton::PROTOCOLS.get(ui.get_proton_protocol() as usize).map_or(proton::AUTO, |p| p.0);
    // the port list shown is the old protocol's until the page shows the new one's
    if protocol == proton::shown_protocol(&s.proton.protocol) {
        let port = ui.get_proton_port_labels().row_data(ui.get_proton_port() as usize).and_then(|l| l.parse().ok()).unwrap_or(0);
        match protocol {
            "wireguard-udp" => s.proton.udp_port = port,
            "wireguard-tcp" => s.proton.tcp_port = port,
            "wireguard-tls" => s.proton.tls_port = port,
            _ => {}
        }
    }
    s.proton.protocol = protocol.into();
    s.proton.server_name = ui.get_proton_server_name().trim().to_lowercase();
    s.proton.fetch_route = profile::ROUTES.get(ui.get_proton_route() as usize).map_or("", |r| r.0).into();
}

fn proton_callbacks(ui: &AppWindow, settings: &Arc<Mutex<store::Settings>>, state: &ProtonState) {
    let all = || (ui.as_weak(), settings.clone(), state.clone());
    // a signed-in account with no list yet, or one without the servers' loads: fetched when the page opens
    ui.on_proton_open({
        let (weak, settings, state) = all();
        move || {
            let want = { let st = state.lock().unwrap(); st.account.signed_in() && (st.servers.is_empty() || !st.loads_known) && !st.busy };
            if want {
                proton_spawn(&weak, &state, &settings, |st, s| Box::pin(proton::load_servers(st, s)));
            }
        }
    });
    ui.on_proton_login({
        let (weak, settings, state) = all();
        move |username, password| {
            if state.lock().unwrap().busy || username.trim().is_empty() || password.is_empty() {
                return;
            }
            proton::begin_login(&state, &username, &password);
            proton_spawn(&weak, &state, &settings, |st, s| Box::pin(proton::login(st, s)));
        }
    });
    ui.on_proton_send_code({
        let (weak, settings, state) = all();
        move |code| {
            if state.lock().unwrap().busy || code.trim().is_empty() {
                return;
            }
            let code = code.to_string();
            proton_spawn(&weak, &state, &settings, move |st, s| Box::pin(async move { proton::two_factor(st, s, &code).await }));
        }
    });
    ui.on_proton_refresh({
        let (weak, settings, state) = all();
        move || proton_spawn(&weak, &state, &settings, |st, s| Box::pin(proton::load_servers(st, s)))
    });
    ui.on_proton_logout({
        let (weak, settings, state) = all();
        move || {
            if !state.lock().unwrap().busy {
                proton_spawn(&weak, &state, &settings, |st, s| Box::pin(proton::logout(st, s)));
            }
        }
    });
    ui.on_proton_pick_auto({
        let (weak, settings, state) = all();
        move || {
            state.lock().unwrap().select_auto();
            refresh_proton(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_proton_pick({
        let (weak, settings, state) = all();
        move |server, physical| {
            let protocol = settings.lock().unwrap().proton.protocol.clone();
            state.lock().unwrap().select(&server, &physical, &protocol);
            refresh_proton(&weak.unwrap(), &state, &settings);
        }
    });
    let test = |only: Option<Vec<String>>, weak: &Weak<AppWindow>, settings: &Arc<Mutex<store::Settings>>, state: &ProtonState| {
        if state.lock().unwrap().test_running {
            return;
        }
        proton_spawn(weak, state, settings, move |st, s| Box::pin(proton::test(st, s, only)));
    };
    ui.on_proton_test_all({
        let (weak, settings, state) = all();
        move || test(None, &weak, &settings, &state)
    });
    ui.on_proton_test_country({
        let (weak, settings, state) = all();
        move |country| {
            let ids = state.lock().unwrap().servers.iter().filter(|s| s.exit_country == country.as_str()).map(|s| s.id.clone()).collect();
            test(Some(ids), &weak, &settings, &state)
        }
    });
    ui.on_proton_test_server({
        let (weak, settings, state) = all();
        move |id| test(Some(vec![id.to_string()]), &weak, &settings, &state)
    });
    ui.on_proton_toggle({
        let (weak, settings, state) = all();
        move |kind, id| {
            {
                let key = format!("{kind}:{id}");
                let mut st = state.lock().unwrap();
                if !st.toggled.remove(&key) {
                    st.toggled.insert(key);
                }
            }
            refresh_proton(&weak.unwrap(), &state, &settings);
        }
    });
    ui.on_proton_filter({
        let (weak, settings, state) = all();
        move || refresh_proton(&weak.unwrap(), &state, &settings)
    });
}

/// Keep the Proton page updated during network requests and CAPTCHA.
fn proton_spawn<F>(weak: &Weak<AppWindow>, state: &ProtonState, settings: &Arc<Mutex<store::Settings>>, op: F)
where
    F: for<'a> FnOnce(&'a ProtonState, &'a store::Settings) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> + Send + 'static,
{
    let (weak, state, settings) = (weak.clone(), state.clone(), settings.clone());
    tokio::spawn(async move {
        let now = settings.lock().unwrap().clone();
        let ticker = {
            let (weak, state, settings) = (weak.clone(), state.clone(), settings.clone());
            tokio::spawn(async move {
                // redrawn only on a change: rows made anew under the pointer would lose its click
                let mut shown = None;
                loop {
                    let now = Some(state.lock().unwrap().snapshot());
                    if now != shown {
                        refresh_proton_later(&weak, &state, &settings);
                        shown = now;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
            })
        };
        op(&state, &now).await;
        ticker.abort();
        refresh_proton_later(&weak, &state, &settings);
    });
}

fn refresh_proton_later(weak: &Weak<AppWindow>, state: &ProtonState, settings: &Arc<Mutex<store::Settings>>) {
    let (state, settings) = (state.clone(), settings.clone());
    let _ = weak.upgrade_in_event_loop(move |ui| refresh_proton(&ui, &state, &settings));
}

/// Shows Settings > Proton as it is now: the account, the protocol's ports, the server list.
fn refresh_proton(ui: &AppWindow, state: &ProtonState, settings: &Arc<Mutex<store::Settings>>) {
    let p = settings.lock().unwrap().proton.clone();
    let st = state.lock().unwrap();
    let protocol = proton::shown_protocol(&p.protocol);
    ui.set_proton_signed_in(st.account.signed_in());
    ui.set_proton_busy(st.busy);
    ui.set_proton_captcha(st.captcha);
    ui.set_proton_two_factor(st.need_two_factor);
    ui.set_proton_error(st.error.as_str().into());
    let saved = st.saved_at.map(|t| format!("Proton could not be reached: this is the list kept from before ({}).", argo::got_text(t, std::time::SystemTime::now()).to_lowercase()));
    ui.set_proton_saved_note(saved.unwrap_or_default().into());
    ui.set_proton_account(if st.account.username.is_empty() { "Guest".into() } else { st.account.username.as_str().into() });
    ui.set_proton_plan(if st.plan.is_empty() { SharedString::new() } else { format!("Plan: {}", st.plan).into() });
    ui.set_proton_protocol_note(
        match protocol {
            "wireguard-udp" => "WireGuard over UDP, with noise and MTU.",
            "wireguard-tcp" => "WireGuard in TCP, for networks that block UDP.",
            "wireguard-tls" => "WireGuard in TLS, looks like HTTPS.",
            _ => "UDP, then TCP, then Stealth: the first that answers.",
        }
        .into(),
    );
    // UDP 443 is not offered: a stored one shows as Auto
    let port = match protocol {
        "wireguard-udp" => p.udp_port,
        "wireguard-tcp" => p.tcp_port,
        "wireguard-tls" => p.tls_port,
        _ => 0,
    };
    let mut ports = st.account.ports(protocol);
    if port != 0 && !ports.contains(&port) {
        ports.push(port);
    }
    ports.retain(|&p| !(protocol == "wireguard-udp" && p == 443));
    let shown = ports.iter().position(|&x| x == port).map_or(0, |i| i + 1);
    let labels: Vec<SharedString> = std::iter::once("Auto".into()).chain(ports.iter().map(|p| p.to_string().into())).collect();
    ui.set_proton_port_labels(ModelRc::new(VecModel::from(labels)));
    ui.set_proton_port(shown as i32);
    ui.set_proton_port_note(if shown == 0 { "Every port tested, the first that answers." } else { "Always this port." }.into());
    ui.set_proton_route_note(
        match p.fetch_route.as_str() {
            "fragment" => "Splits the TLS ClientHello, no tunnel.",
            "warp" => "A WARP tunnel for Proton's fetches only.",
            "proxy" => "Through Jiyu's own connection, so only while it is on.",
            "tor" => "Tor for Proton's fetches only, by its own page's settings.",
            "dnstt" => "The DNS tunnel picked on DNSTT's page, for Proton's fetches only.",
            "mhr" => "Through MHR's Google front.",
            _ => "Straight to Proton's API.",
        }
        .into(),
    );
    ui.set_proton_auto(st.account.server == proton::AUTO);
    ui.set_proton_testing(st.test_running);
    ui.set_proton_has_servers(!st.servers.is_empty());
    let rows: Vec<ServerRow> = st
        .rows(protocol, &ui.get_proton_query(), ui.get_proton_hide_failed())
        .into_iter()
        .map(|r| ServerRow {
            kind: r.kind.into(),
            id: r.id.into(),
            server: r.server.into(),
            title: r.title.into(),
            detail: r.detail.into(),
            load: r.load,
            state: r.state.into(),
            result: r.result.into(),
            error: "".into(),
            picked: r.picked,
            expandable: r.expandable,
            expanded: r.expanded,
        })
        .collect();
    ui.set_proton_rows(ModelRc::new(VecModel::from(rows)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_at_page_and_section() {
        assert_eq!(open_at("1:8"), (Some(1), Some(8)));
        assert_eq!(open_at("3"), (Some(3), None));
        assert_eq!(open_at(""), (None, None));
        assert_eq!(open_at("x:2"), (None, Some(2)));
    }

    #[test]
    fn of_many_started_at_once_one_stays() {
        let folder = if cfg!(windows) { r"\\.\pipe".into() } else { std::env::temp_dir() };
        let mut socket = folder.join(format!("jiyu-alone-{}.sock", std::process::id()));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        // from the second round on, beside a socket whose Jiyu is gone; a pipe goes with its program, and nobody answers these for a second
        for round in 0..if cfg!(windows) { 3 } else { 100 } {
            if cfg!(windows) {
                socket.set_extension(round.to_string());
            }
            let started: Vec<_> = std::thread::scope(|s| {
                let all: Vec<_> = (0..8).map(|_| s.spawn(|| { let _in = runtime.enter(); alone(&socket) })).collect();
                all.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert_eq!(started.iter().flatten().filter(|l| l.is_ok()).count(), 1);
        }
        let _ = (std::fs::remove_file(&socket), std::fs::remove_file(socket.with_extension("lock")));
    }

    fn conn(process: &str, pid: u32, kind: &str, total: (i64, i64), speed: (i64, i64)) -> ConnectionInfo {
        ConnectionInfo {
            process: process.into(),
            pid,
            host: "example.com".into(),
            kind: kind.into(),
            upload: total.0,
            download: total.1,
            upload_speed: speed.0,
            download_speed: speed.1,
        }
    }

    #[test]
    fn a_program_keeps_its_bytes_after_its_connections_close() {
        let mut t = Traffic::default();
        // the first list: bytes so far, no speeds
        t.add(vec![conn("firefox", 10, "proxy", (100, 1000), (0, 0)), conn("firefox", 10, "direct", (5, 50), (0, 0))], true);
        t.add(vec![conn("firefox", 10, "proxy", (130, 1300), (30, 300)), conn("curl", 22, "proxy", (7, 70), (7, 70))], false);
        // curl's connection closed
        t.add(vec![conn("firefox", 10, "proxy", (130, 1300), (0, 0))], false);

        let mut rows = t.program_rows();
        rows.sort_by(|a, b| a.process.cmp(&b.process));
        let (curl, firefox) = (&rows[0], &rows[1]);
        assert_eq!((curl.process.as_str(), curl.pid, curl.host.as_str(), curl.total), ("curl", 22, "0 connections", 77.0));
        assert_eq!((firefox.pid, firefox.host.as_str(), firefox.kind.as_str()), (10, "1 connection", "proxy"));
        assert_eq!(firefox.total, (105 + 1050 + 30 + 300) as f32);
        assert_eq!(firefox.speed, 0.0);
    }

    #[test]
    fn mixed_rules_show_none() {
        let mut t = Traffic::default();
        t.add(vec![conn("firefox", 10, "proxy", (1, 1), (0, 0)), conn("firefox", 10, "direct", (1, 1), (0, 0))], true);
        let rows = t.program_rows();
        assert_eq!((rows.len(), rows[0].kind.as_str(), rows[0].host.as_str()), (1, "", "2 connections"));
    }
}
