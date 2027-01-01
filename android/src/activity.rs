use crate::{agents, builtin, edges, form, look, mhr, pings, profiles, proton, resolvers, servers, settings, tunnels};
use crate::{traffic, traffic_format::{size, speed}};
use slint::Model;
use jni::{JavaVM, JValue, jni_sig, jni_str, objects::{JObject, JString}};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use slint::{ComponentHandle, VecModel, android::AndroidApp};
use std::{cell::RefCell, collections::HashMap, fs, path::PathBuf, rc::Rc, sync::mpsc, time::Duration};

slint::include_modules!();

pub(crate) fn android(app: &AndroidApp, command: &str, data: &str) -> jni::errors::Result<String> {
    // SAFETY: NativeActivity keeps both the VM and its global Activity reference
    // alive throughout android_main. We never take ownership of that reference.
    let vm = JavaVM::singleton().unwrap_or_else(|_| unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) });
    vm.attach_current_thread(|env| -> jni::errors::Result<String> {
        let ptr = app.activity_as_ptr().cast();
        let activity = unsafe { env.as_cast_raw::<jni::refs::Global<JObject>>(&ptr)? };
        let a = env.new_string(command)?;
        let b = env.new_string(data)?;
        let result = env.call_method(activity, jni_str!("invoke"),
            jni_sig!((command: JString, data: JString) -> JString),
            &[JValue::Object(&a), JValue::Object(&b)])?.l()?;
        Ok(JString::cast_local(env, result)?.to_string())
    })
}

#[derive(Default, Serialize, Deserialize)]
struct Library {
    entries: Vec<(String, Value)>,
    /// the user's names of subscriptions, by their link
    #[serde(default)]
    names: HashMap<String, String>,
    /// and the fetch routes they are downloaded by, but for Direct
    #[serde(default)]
    routes: HashMap<String, String>,
    /// and who they are asked for as, but for Jiyu
    #[serde(default)]
    agents: HashMap<String, String>,
    selected: usize,
    #[serde(default)]
    show_builtins: bool,
    #[serde(default)]
    builtin_index: Option<usize>,
    #[serde(default)]
    builtin_key: String,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    groups: Vec<Vec<usize>>,
}

impl Library {
    fn save(&self, ui: &AppWindow) {
        let temp = self.path.with_extension("tmp");
        let result = fs::write(&temp, serde_json::to_vec(self).unwrap())
            .and_then(|_| fs::rename(&temp, &self.path));
        if result.is_err() { ui.set_message("Could not save profiles.".into()); }
    }

    fn show(&mut self, ui: &AppWindow) {
        self.groups.clear();
        let mut subscriptions = HashMap::new();
        for (index, (source, _)) in self.entries.iter().enumerate() {
            if !source.is_empty() {
                let group = subscriptions.entry(source).or_insert(self.groups.len());
                if let Some(group) = self.groups.get_mut(*group) {
                    group.push(index);
                    continue;
                }
            }
            self.groups.push(vec![index]);
        }
        self.selected = self.selected.min(self.entries.len().saturating_sub(1));
        self.show_tab(ui);
    }

    fn show_tab(&self, ui: &AppWindow) {
        ui.set_profile_builtin(self.show_builtins);
        if self.show_builtins {
            let names: Vec<_> = builtin::PROFILES.iter().map(|&(_, name)| name.into()).collect();
            ui.set_profiles(Rc::new(VecModel::from(names)).into());
            ui.set_configs(Default::default());
            ui.set_profile_remote(false);
            self.show_builtin(ui);
        } else {
            let names: Vec<_> = self.groups.iter().map(|group| {
                let (source, item) = &self.entries[group[0]];
                self.names.get(source).map_or_else(|| profile_row(item).name, |name| name.into())
            }).collect();
            ui.set_profiles(Rc::new(VecModel::from(names)).into());
            self.show_selection(ui);
        }
    }

    fn current_builtin(&self) -> usize {
        let key = if self.builtin_key.is_empty() {
            ["warp", "psiphon", "proton", "mhr", "fragment", "argo"]
                .get(self.builtin_index.unwrap_or(5)).copied().unwrap_or("argo")
        } else {
            &self.builtin_key
        };
        builtin::PROFILES.iter().position(|&(id, _)| id == key).unwrap_or(builtin::ARGO)
    }

    /// What is connected with it, as the notification names it.
    fn title(&self) -> String {
        if self.show_builtins {
            builtin::PROFILES[self.current_builtin()].1.into()
        } else {
            self.entries.get(self.selected).map_or_else(String::new, |(_, item)| profile_row(item).name.into())
        }
    }

    /// What the URL test of the profile picked is kept by.
    fn ping_key(&self) -> String {
        if self.show_builtins {
            builtin::PROFILES[self.current_builtin()].0.into()
        } else {
            self.entries.get(self.selected).map_or_else(String::new, |(_, item)| item.to_string())
        }
    }

    fn show_builtin(&self, ui: &AppWindow) {
        pings::show(ui, vec![], self.ping_key());
        let index = self.current_builtin();
        let (key, _) = builtin::PROFILES[index];
        ui.set_profile_index(index as i32);
        ui.set_profile_builtin_key(key.into());
        ui.set_android_builtin_ready(true);
        ui.set_android_builtin_note(if key == "warp" {
            if ui.get_warp_tunnel() == 1 { "MASQUE".into() } else { "WireGuard".into() }
        } else { "".into() });
    }

    fn show_selection(&self, ui: &AppWindow) {
        let Some((profile, group)) = self.groups.iter().enumerate()
            .find(|(_, group)| group.contains(&self.selected))
        else {
            ui.set_profile_index(0);
            ui.set_profile_remote(false);
            ui.set_configs(Default::default());
            pings::show(ui, vec![], String::new());
            return;
        };
        let (source, item) = &self.entries[self.selected];
        let row = profile_row(item);
        let configs: Vec<_> = group.iter().map(|&index| profile_row(&self.entries[index].1)).collect();
        ui.set_profile_index(profile as i32);
        ui.set_profile_remote(!source.is_empty());
        ui.set_configs(Rc::new(VecModel::from(configs)).into());
        ui.set_picked(group.iter().position(|&index| index == self.selected).unwrap_or_default() as i32);
        ui.set_picked_name(row.name);
        ui.set_picked_summary(row.summary);
        pings::show(ui, group.iter().map(|&index| self.entries[index].1.to_string()).collect(), self.ping_key());
    }

    fn select(&mut self, ui: &AppWindow, index: usize) {
        self.selected = index;
        self.show_selection(ui);
        ui.set_message("".into());
        self.save(ui);
    }

    fn remove(&mut self, ui: &AppWindow) {
        let Some((source, _)) = self.entries.get(self.selected) else { return };
        let source = source.clone();
        if source.is_empty() {
            self.entries.remove(self.selected);
        } else {
            self.entries.retain(|(s, _)| *s != source);
            self.names.remove(&source);
            self.routes.remove(&source);
            self.agents.remove(&source);
        }
        ui.set_message("".into());
        self.show(ui);
        self.save(ui);
    }

    /// The entry the page shows: the i-th of the profile picked.
    fn entry(&self, ui: &AppWindow, i: i32) -> Option<usize> {
        self.groups.get(ui.get_profile_index() as usize)?.get(i as usize).copied()
    }

    /// How the subscription is downloaded: its route, and who it is asked for as.
    fn take_way(&mut self, source: &str, (route, agent): (&str, &str)) {
        for (all, own) in [(&mut self.routes, route), (&mut self.agents, agent)] {
            if own.is_empty() { all.remove(source) } else { all.insert(source.into(), own.into()) };
        }
    }

    fn way(&self, source: &str) -> (String, String) {
        let of = |all: &HashMap<String, String>| all.get(source).cloned().unwrap_or_default();
        (of(&self.routes), of(&self.agents))
    }

    /// Gives the subscription at `old` its name, and what `new` had when it is another link.
    fn rename(&mut self, ui: &AppWindow, old: &str, new: &str, name: &str) {
        self.names.remove(old);
        self.routes.remove(old);
        self.agents.remove(old);
        if !name.trim().is_empty() {
            self.names.insert(new.into(), name.trim().into());
        }
        if old != new {
            self.entries.retain(|(s, _)| s != old);
        }
        self.show(ui);
        self.save(ui);
    }

    /// `beside`: what is picked is connected, and stays so.
    fn update(&mut self, ui: &AppWindow, source: String, way: (&str, &str), list: Vec<Value>, beside: bool) {
        let picked = self.entries.get(self.selected).cloned();
        if !source.is_empty() {
            self.entries.retain(|(s, _)| *s != source);
            self.take_way(&source, way);
        }
        let old = picked.as_ref().filter(|(s, _)| *s == source).map(|(_, v)| &v["tag"]);
        self.selected = self.entries.len() + list.iter().position(|v| Some(&v["tag"]) == old).unwrap_or(0);
        if beside && (self.show_builtins || source.is_empty() || old.is_none()) {
            self.selected = self.entries.iter().position(|e| Some(e) == picked.as_ref()).unwrap_or(self.selected);
            ui.set_message("Added: disconnect to pick it.".into());
        }
        self.entries.extend(list.into_iter().map(|item| (source.clone(), item)));
        self.show(ui);
        self.save(ui);
    }
}

fn profile_row(item: &Value) -> ConfigItem {
    let tag = item["tag"].as_str().unwrap_or("");
    let name = tag.rsplit_once(" § ").map_or(tag, |(name, _)| name);
    let host = item["server"].as_str().or_else(|| item["peers"][0]["address"].as_str()).unwrap_or("");
    let kind = if item["stealth"].is_object() { "JIYU".into() } else { item["type"].as_str().unwrap_or("").to_uppercase() };
    let transport = &item["transport"];
    let network = match transport["type"].as_str() {
        Some("xhttp") => format!("XHTTP {}", transport["mode"].as_str().unwrap_or("auto")),
        Some(other) => other.to_uppercase(),
        None if item["tls"]["reality"]["enabled"] == true => "REALITY".into(),
        None if item["type"] == "wireguard" && !matches!(item["stealth"]["way"].as_str(), Some("tcp" | "worker")) => "UDP".into(),
        None => "TCP".into(),
    };
    let (ping_state, ping) = pings::shared().row(&item.to_string());
    ConfigItem {
        ping_state, ping,
        name: if name.is_empty() { host } else { name }.into(),
        summary: format!("{kind} · {network} · {host}").into(),
    }
}

fn import_message(ui: &AppWindow, message: &str) {
    if ui.get_adding() {
        ui.set_add_error(message.into());
    } else {
        ui.set_message(message.into());
    }
}

#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    crate::fonts::own().unwrap();
    slint::android::init(app.clone()).unwrap();
    let ui = AppWindow::new().unwrap();
    ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    ui.set_android_ui(true);
    if let Ok(ip) = android(&app, "network-dns", "") {
        jiyu_net::dns::set_network_dns(&ip);
    }
    if let Ok(dns) = android(&app, "get-dns", "") {
        ui.set_android_dns(dns.into());
    }
    let Some(data) = app.internal_data_path() else { return };
    ui.set_android_psiphon_ready(true);
    ui.set_android_mhr_ca_install_ready(true);
    let mut saved = settings::load(&data);
    let renewed = settings::renew(&data, &mut saved);
    settings::show(&ui, &saved);
    ui.on_look_changed({
        let (weak, app) = (ui.as_weak(), app.clone());
        move || if let Some(ui) = weak.upgrade() {
            look::controls(&ui);
            let _ = android(&app, "set-theme", if ui.get_dark() { "dark" } else { "light" });
        }
    });
    if let Ok(now) = android(&app, "look", "") { take_look(&ui, &now) }
    let here = |settings: &Value| {
        jiyu_net::dns::set(settings);
        jiyu_net::congestion::set(settings);
        jiyu_net::tls::set(settings);
    };
    here(&saved);
    crate::hosts::bind(&ui);
    agents::bind(&ui);
    crate::cdn::bind(&ui, {
        let weak = ui.as_weak();
        move || Ok(settings::snapshot(&weak.unwrap()))
    });
    crate::tools::bind(&ui, {
        let data = data.clone();
        move |ui| Ok((settings::snapshot(ui), false, data.clone()))
    });
    crate::tor::show(&ui, &saved["unblocker"]["tor"], &data);
    let rules = crate::routing_editor::bind(&ui, &data, &saved);
    let (lists, _server_events) = servers::bind(&ui, &data);
    let (proton, _proton_events) = proton::bind(&ui, &app, &data);
    let path = data.join("profiles.json");
    // a new install connects by itself, with nothing to pick
    let new = Library { show_builtins: !path.exists(), builtin_key: "auto".into(), ..Default::default() };
    let mut store: Library = fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(new);
    store.path = path;
    if renewed {
        (store.show_builtins, store.builtin_key) = (true, "auto".into());
        store.save(&ui);
    }
    store.show(&ui);
    let library = Rc::new(RefCell::new(store));
    let (tx, rx) = mpsc::channel();
    // `edits`: the link of the subscription it takes the place of, and its name
    let folder = data.clone();
    let import = move |ui: &AppWindow, input: String, (route, agent): (String, String), edits: Option<(String, String)>| {
        if ui.get_profile_busy() { return }
        if input.trim().is_empty() {
            import_message(ui, "Paste a subscription link, share links or a config.");
            return;
        }
        if let Some(why) = settings::fetch_refused(ui, &route).filter(|_| profiles::is_link(&input)) { return import_message(ui, why) }
        let mut settings = settings::snapshot(ui);
        let mode = settings::fetch_mode(&settings, &route);
        if let Err(e) = tunnels::for_route(&mut settings, &mode, &folder) { return import_message(ui, &e) }
        ui.set_profile_busy(true);
        import_message(ui, if route.is_empty() { "Loading profiles…" } else { "Loading profiles… (a tunnel's route takes a while to come up)" });
        let (tx, folder) = (tx.clone(), folder.clone());
        std::thread::spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread().enable_all().build()
                .map_err(|_| "Cannot start download.".to_owned())
                .and_then(|rt| rt.block_on(profiles::import(input, &agent, &mode, settings, &folder)));
            let _ = tx.send((edits, (route, agent), result));
        });
    };
    ui.on_select_profile({
        let (weak, library) = (ui.as_weak(), library.clone());
        move |i| if let Some(ui) = weak.upgrade() {
            let mut store = library.borrow_mut();
            if store.show_builtins && (0..builtin::PROFILES.len() as i32).contains(&i) {
                store.builtin_key = builtin::PROFILES[i as usize].0.into();
                store.show_builtin(&ui);
                ui.set_message("".into());
                store.save(&ui);
            } else if !store.show_builtins && let Some(&index) = store.groups.get(i as usize).and_then(|group| group.first()) {
                store.select(&ui, index);
            }
        }
    });
    ui.on_profile_tab({
        let (weak, library) = (ui.as_weak(), library.clone());
        move |built_in| if let Some(ui) = weak.upgrade() {
            let mut store = library.borrow_mut();
            store.show_builtins = built_in;
            store.show_tab(&ui);
            ui.set_message("".into());
            store.save(&ui);
        }
    });
    ui.on_pick_config({
        let (weak, library) = (ui.as_weak(), library.clone());
        move |i| if let Some(ui) = weak.upgrade() {
            let mut store = library.borrow_mut();
            if let Some(index) = store.entry(&ui, i) {
                store.select(&ui, index);
            }
        }
    });
    // the config the page shows, by its place in the library
    let editing_config: Rc<std::cell::Cell<usize>> = Rc::default();
    ui.on_edit_config({
        let (weak, library, editing_config) = (ui.as_weak(), library.clone(), editing_config.clone());
        move |i| if let Some(ui) = weak.upgrade() {
            let store = library.borrow();
            let Some(index) = store.entry(&ui, i) else { return };
            editing_config.set(index);
            form::open(&ui, &store.entries[index].1);
        }
    });
    ui.on_shared_config({
        let (weak, library) = (ui.as_weak(), library.clone());
        move |i| {
            let (Some(ui), store) = (weak.upgrade(), library.borrow()) else { return "".into() };
            let Some((copy, said)) = store.entry(&ui, i).and_then(|index| profiles::shared(&store.entries[index].1)) else { return "".into() };
            ui.set_message(said.into());
            copy.into()
        }
    });
    form::bind(&ui, {
        let library = library.clone();
        move |ui, was, config| {
            let mut store = library.borrow_mut();
            let entry = store.entries.get_mut(editing_config.get()).filter(|entry| entry.1 == *was).ok_or(form::GONE)?;
            entry.1 = profiles::edited(config, &entry.1)?;
            store.show(ui);
            store.save(ui);
            Ok(())
        }
    });
    ui.on_edit_profile({
        let (weak, library) = (ui.as_weak(), library.clone());
        move || if let Some(ui) = weak.upgrade() {
            let store = library.borrow();
            let Some((source, _)) = store.entries.get(store.selected).filter(|(source, _)| !source.is_empty()) else { return };
            ui.set_editing(store.selected as i32);
            ui.set_dialog_name(store.names.get(source).cloned().unwrap_or_default().into());
            ui.set_dialog_content(source.into());
            let (route, agent) = store.way(source);
            ui.set_dialog_route(settings::route_index(&route));
            agents::show(&ui, &agent);
            ui.set_add_error("".into());
        }
    });
    ui.on_update_profile({
        let (weak, library, import) = (ui.as_weak(), library.clone(), import.clone());
        move || if let Some(ui) = weak.upgrade() {
            let store = library.borrow();
            if let Some((url, _)) = store.entries.get(store.selected).filter(|(url, _)| !url.is_empty()) {
                import(&ui, url.clone(), store.way(url), None);
            }
        }
    });
    ui.on_add_profile({
        let (weak, library, import) = (ui.as_weak(), library.clone(), import.clone());
        move |name, content| if let Some(ui) = weak.upgrade() {
            let store = library.borrow();
            let edited = usize::try_from(ui.get_editing()).ok().and_then(|i| store.entries.get(i)).map(|e| e.0.clone()).filter(|s| !s.is_empty());
            let (route, agent) = (settings::route_key(ui.get_dialog_route()), agents::read(&ui));
            let same_agent = edited.as_ref().is_some_and(|old| store.way(old).1 == agent);
            drop(store);
            match edited {
                // its name or its route alone is another
                Some(old) if old == content.trim() && same_agent => {
                    let mut store = library.borrow_mut();
                    store.rename(&ui, &old, &old, &name);
                    store.take_way(&old, (route, &agent));
                    store.save(&ui);
                    ui.set_adding(false);
                }
                old => import(&ui, content.into(), (route.into(), agent), old.map(|old| (old, name.into()))),
            }
        }
    });
    ui.on_delete_profile({
        let (weak, library) = (ui.as_weak(), library.clone());
        move || if let Some(ui) = weak.upgrade() {
            library.borrow_mut().remove(&ui);
        }
    });
    ui.on_generate_secret({
        let weak = ui.as_weak();
        move || if let Some(ui) = weak.upgrade() {
            ui.set_inbound_secret(settings::new_proxy_secret().into());
            ui.invoke_settings_changed();
        }
    });
    ui.on_settings_changed({
        let (weak, app, data, library, lists, proton) = (ui.as_weak(), app.clone(), data.clone(), library.clone(), lists.clone(), proton.clone());
        move || if let Some(ui) = weak.upgrade() {
            let _ = android(&app, "connect-on-start", if ui.get_connect_on_start() { "yes" } else { "" });
            settings::show_chain(&ui, &settings::load(&data));
            let now = settings::snapshot(&ui);
            here(&now);
            let p = &now["unblocker"]["psiphon"];
            crate::edges::show_choices(&ui, p["protocol"].as_str().unwrap_or_default(), p["port"].as_u64().unwrap_or_default() as u16);
            if settings::save(&data, &ui).is_err() {
                ui.set_message("Could not save built-in settings.".into());
            }
            let store = library.borrow();
            if store.show_builtins { store.show_builtin(&ui); }
            lists.show(&ui);
            proton.show(&ui);
        }
    });
    ui.on_android_back_key({
        let app = app.clone();
        move || { let _ = android(&app, "queue-back", ""); }
    });
    ui.on_trick_ok(|value, kind| settings::valid_range(&value, &kind));
    ui.on_utls_select({
        let weak = ui.as_weak();
        move |value| if let Some(ui) = weak.upgrade() {
            crate::utls::show(&ui, &value);
            ui.invoke_settings_changed();
        }
    });
    ui.on_utls_open_family({
        let weak = ui.as_weak();
        move |i| if let Some(ui) = weak.upgrade() { crate::utls::open_family(&ui, i.max(0) as usize); }
    });
    ui.on_spoof_domain_ok(|domain| domain.trim().is_empty() || jiyu_net::spoof::is_domain(&domain));
    ui.on_ipv4_ok(|ip| ip.trim().is_empty() || ip.trim().parse::<std::net::Ipv4Addr>().is_ok());
    ui.on_ttl_ok(|ttl| ttl.trim().is_empty() || ttl.trim().parse::<u8>().is_ok_and(|t| (1..=64).contains(&t)));
    ui.on_spoof_test({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_spoof_testing(true);
            let (weak, settings) = (weak.clone(), settings::snapshot(&ui));
            std::thread::spawn(move || {
                let test = async { jiyu_net::spoof::test(&settings, &crate::builtin::argo_reach(&settings)?).await };
                let result = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string()).and_then(|r| r.block_on(test));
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
        let weak = ui.as_weak();
        move |index| if let Some(ui) = weak.upgrade() {
            settings::preset(&ui, index);
            ui.invoke_settings_changed();
        }
    });
    ui.on_open_url({
        let app = app.clone();
        move |url| { let _ = android(&app, "open-url", &url); }
    });
    bind_mhr(&ui, &app, &data);
    crate::tor::bind(&ui, data.to_path_buf(), {
        let weak = ui.as_weak();
        move || weak.upgrade().map(|ui| settings::snapshot(&ui)).unwrap_or_default()
    }, {
        let weak = ui.as_weak();
        move || if let Some(ui) = weak.upgrade() { ui.invoke_settings_changed() }
    });
    resolvers::bind(&ui, &data);
    edges::bind(&ui, {
        let (weak, data) = (ui.as_weak(), data.to_path_buf());
        move || {
            let mut settings = weak.upgrade().map(|ui| settings::snapshot(&ui)).unwrap_or_default();
            crate::psiphon::with_list(&mut settings, &data);
            settings
        }
    });
    tunnels::bind(&ui, &data);
    ui.on_dnstt_pick_file({
        let app = app.clone();
        move || { let _ = android(&app, "import", ""); }
    });
    ui.on_dnstt_export({
        let (weak, app, data) = (ui.as_weak(), app.clone(), data.clone());
        move || if android(&app, "export", &format!("{}\n{}", resolvers::EXPORT, resolvers::exported(&data))).is_err() && let Some(ui) = weak.upgrade() {
            ui.set_dnstt_note("Could not open Android's file picker.".into());
        }
    });
    ui.on_save_android_dns({
        let (weak, data) = (ui.as_weak(), data.clone());
        move || if let Some(ui) = weak.upgrade() {
            let values = settings::snapshot(&ui);
            match crate::routing::dns_addresses(&values).and_then(|_| {
                settings::save(&data, &ui).map_err(|_| "Could not save DNS settings.".into())
            }) {
                Ok(()) => {
                    ui.set_android_dns_error("".into());
                    ui.set_section(-1);
                },
                Err(error) => ui.set_android_dns_error(error.into()),
            }
        }
    });
    // what a connect runs, for the connect and the URL tests alike: the profile picked, or a config in its place
    let request: Request = {
        let (library, data) = (library.clone(), data.clone());
        Rc::new(move |ui, content| {
            let store = library.borrow();
            if !store.show_builtins && store.entries.is_empty() {
                return Err("Add or select a profile to connect.".into());
            }
            let mut request = settings::snapshot(ui);
            request["route-rule"] = rules.snapshot();
            request["argo"]["preferred"] = serde_json::json!(lists.preferred());
            // the service may have to get Argo's list itself
            if request["argo"]["route"] == "dnstt" { let _ = tunnels::for_route(&mut request, "dnstt", &data); }
            let field = match request["chain-status"].as_str() {
                Some("extra_security") => "extra-security",
                Some("unblocker") => "unblocker",
                _ => "",
            };
            let selected = store.entries.get(store.selected).map(|(_, item)| profiles::single(item));
            if store.show_builtins {
                let key = builtin::PROFILES[store.current_builtin()].0;
                if key == "dnstt" {
                    // a config as those under Mine are
                    if request[field]["mode"] == "profile" { return Err("The Config hop does not go with DNSTT: pick another hop.".into()); }
                    request["selected-config"] = tunnels::picked(&data)?.1.into();
                } else {
                    request["builtin-profile"] = if key == "warp" { request["warp-mode"].clone() } else { key.into() };
                }
                if key == "auto" {
                    // each way it tries is one alone: the user's own too, the one picked first, and the DNS tunnel, which is slow
                    request["chain-status"] = "off".into();
                    let (picked, others): (Vec<_>, Vec<_>) = store.entries.iter().enumerate().partition(|(i, _)| *i == store.selected);
                    let own = picked.into_iter().chain(others).take(jiyu_net::auto::CONFIGS).map(|(_, (_, item))| {
                        serde_json::json!({ "name": profile_row(item).name.as_str(), "config": profiles::single(item) })
                    });
                    let tunnel = tunnels::picked(&data).ok().map(|(name, config)| serde_json::json!({ "name": name, "config": config, "late": true }));
                    request["auto"] = serde_json::json!({ "configs": own.chain(tunnel).collect::<Vec<_>>() });
                    return Ok(request);
                }
            } else {
                let content = content.or_else(|| selected.clone()).unwrap_or_default();
                jiyu_net::chain::supported(&content, &request)?;
                request["selected-config"] = content.into();
            }
            if request[field]["mode"] == "profile" {
                let content = selected.filter(|_| store.show_builtins).ok_or("Select a config under Mine, then connect with a built-in profile.")?;
                request[field]["profile"] = serde_json::json!({"config": content});
            }
            if request[field]["mode"] == "warp" { request[field]["mode"] = request["warp-mode"].clone(); }
            Ok(request)
        })
    };
    let results = bind_pings(&ui, &data, &library, &request, &proton);
    ui.on_toggle_connection({
        let (weak, app, library, request) = (ui.as_weak(), app.clone(), library.clone(), request.clone());
        move || if let Some(ui) = weak.upgrade() {
            ui.set_message("".into());
            if ui.get_state() == "off" && (ui.get_argo_busy() || ui.get_psiphon_busy() || ui.get_proton_testing()) {
                ui.set_message("Wait for the server list or stop the server test before connecting.".into());
                return;
            }
            let result = if ui.get_state() != "off" {
                android(&app, "stop", "")
            } else {
                let request = match request(&ui, None) {
                    Ok(request) => request,
                    Err(e) => return ui.set_message(e.into()),
                };
                // a test's tunnel may be of the same account, or key, as the connection's
                ui.invoke_ping_stop();
            ui.invoke_psiphon_scan_stop();
                let connect = {
                    let (app, title, key) = (app.clone(), library.borrow().title(), key(&request));
                    move |settings: Value| android(&app, "start", &started(&settings, &title, &key))
                };
                if uses_proton(&request) {
                    return proton.prepare(&ui, request, Rc::new(move |ui, settings| {
                        if connect(settings).is_err() { ui.set_message("Could not start Proton VPN.".into()); }
                    }));
                }
                connect(request)
            };
            if result.is_err() { ui.set_message("VPN service unavailable.".into()); }
        }
    });
    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    let (mut last_sample, mut last_work, mut last_look) = (None, String::new(), String::new());
    TICK.set(Box::new(move || {
        let Some(ui) = weak.upgrade() else { return };
        let says = android(&app, "tick", "").unwrap_or_default();
        let mut says = says.splitn(7, '\n');
        let [back, left, notified, look, import, status, error] = std::array::from_fn(|_| says.next().unwrap_or(""));
        while let Ok((run, result)) = results.try_recv() {
            match result {
                Some((key, outcome)) => pings::took(&ui, run, &key, outcome),
                None => pings::over(&ui, run),
            }
        }
        if let Ok((edits, (route, agent), result)) = rx.try_recv() {
            ui.set_profile_busy(false);
            match result {
                Ok((url, list)) => {
                    import_message(&ui, "");
                    ui.set_adding(false);
                    let mut store = library.borrow_mut();
                    let beside = edits.is_none() && ui.get_state() != "off";
                    if let Some((old, name)) = edits {
                        store.rename(&ui, &old, &url, &name);
                    }
                    store.update(&ui, url, (&route, &agent), list, beside);
                }
                Err(e) => import_message(&ui, &e),
            }
        }
        if back == "yes" && !ui.invoke_navigate_back() {
            let _ = android(&app, "move-to-background", "");
        }
        if !import.is_empty() {
            ui.set_dnstt_file(import.into());
        }
        // the tile connects what is picked now, with no app open
        if left == "yes" {
            let picked = request(&ui, None).ok().map(|settings| (key(&settings), settings));
            let key = picked.as_ref().map_or("", |p| &p.0);
            if android(&app, "last-key", "").is_ok_and(|last| last != key) {
                // Proton's needs a certificate first, which only a connect here gets
                let config = picked.as_ref().filter(|(_, settings)| !uses_proton(settings));
                let config = config.map_or_else(String::new, |(_, settings)| started(settings, &library.borrow().title(), key));
                let _ = android(&app, "remember", &format!("{key}\n{config}"));
            }
        }
        // back from Android's settings, or on the page as it opens
        if (ui.get_page(), ui.get_section()) == (1, 6) {
            ui.set_inbound_locked(android(&app, "kill-switch", "").is_ok_and(|value| value == "yes"));
        }
        // empty: Android said nothing, so all is as it was
        if !status.is_empty() {
            let (state, text) = match status {
                "Connected" => ("on", "Connected"),
                "Connecting" => ("connecting", "Connecting…"),
                "Stopping" => ("stopping", "Disconnecting…"),
                _ => ("off", "Disconnected"),
            };
            // the service is of this process
            let auto = jiyu_net::auto::says();
            ui.set_state(state.into());
            ui.set_status_text(if state == "connecting" && !auto.is_empty() { auto.as_str() } else { text }.into());
            ui.set_auto_way(auto.into());
            if !error.is_empty() {
                ui.set_message(error.into());
            }
        }
        if !look.is_empty() && look != last_look {
            take_look(&ui, look);
            last_look = look.into();
        }
        // what is to go on with the screen off
        let work = working(&ui);
        if work != last_work {
            let _ = android(&app, "work", &work);
            last_work = work;
        }
        if ui.get_state() == "on" {
            let sample = traffic::latest();
            if last_sample != Some(sample) {
                ui.set_up(speed(sample.up).into());
                ui.set_down(speed(sample.down).into());
                ui.set_up_total(size(sample.up_total).into());
                ui.set_down_total(size(sample.down_total).into());
                last_sample = Some(sample);
            }
        } else {
            last_sample = None;
        }
        if notified == "yes"
            && ui.get_state() == "off"
        {
            ui.set_page(0);
            ui.set_section(-1);
            ui.set_menu_open(false);
            ui.invoke_toggle_connection();
        }
    }));
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(300), tick);
    let _ = ui.run();
    TICK.set(Box::new(|| ()));
}

// what the window looks at: a few times a second, and at once when Java asks for it
thread_local!(static TICK: RefCell<Box<dyn FnMut()>> = RefCell::new(Box::new(|| ())));

fn tick() {
    TICK.with(|tick| if let Ok(mut tick) = tick.try_borrow_mut() { tick() });
}

/// From any thread: Back is not to wait for the next turn.
pub(crate) fn wake() {
    let _ = slint::invoke_from_event_loop(tick);
}

/// Android's look, as `MainActivity` says it: dark or light, and its colour in hex, 0 for none (before Android 12).
fn take_look(ui: &AppWindow, says: &str) {
    let (theme, colour) = says.split_once(' ').unwrap_or((says, ""));
    ui.set_system_dark(theme == "dark");
    ui.set_system_accent(slint::Color::from_argb_encoded(u32::from_str_radix(colour, 16).unwrap_or(0)));
    ui.invoke_look();
}

/// The scan or test that runs, in words; none: empty.
fn working(ui: &AppWindow) -> String {
    let test = |what: &str, progress: slint::SharedString| format!("Testing {what} {progress}").trim_end().to_string();
    if ui.get_dnstt_scanning() {
        ui.get_dnstt_note().into()
    } else if ui.get_cdn_scanning() {
        format!("Scanning CDNs: {}", ui.get_cdn_note())
    } else if ui.get_psiphon_scanning() {
        format!("Scanning a CDN: {}", ui.get_psiphon_scan_note())
    } else if ui.get_argo_testing() {
        test("Argo's servers", ui.get_argo_progress())
    } else if ui.get_psiphon_testing() {
        test("Psiphon's servers", ui.get_psiphon_progress())
    } else if ui.get_proton_testing() {
        test("Proton's servers", "".into())
    } else if ui.get_ping_running() {
        test("the configs", ui.get_ping_progress())
    } else {
        String::new()
    }
}

type Request = Rc<dyn Fn(&AppWindow, Option<String>) -> Result<Value, String>>;

/// What the service is started with.
fn started(settings: &Value, title: &str, key: &str) -> String {
    let proton = &settings["proton"];
    let title = [title, proton["name"].as_str().filter(|_| title == "Proton").unwrap_or("")].join(" ");
    serde_json::json!({ "settings": settings, "title": title.trim(), "key": key, "until": proton["until"] }).to_string()
}

/// Tells one request from another.
fn key(settings: &Value) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(settings.to_string()).iter().map(|b| format!("{b:02x}")).collect()
}

fn uses_proton(request: &Value) -> bool {
    let hop = match request["chain-status"].as_str() {
        Some("extra_security") => &request["extra-security"]["mode"],
        Some("unblocker") => &request["unblocker"]["mode"],
        _ => &Value::Null,
    };
    request["builtin-profile"] == "proton" || hop == "proton"
}

type Tested = (u64, Option<(String, pings::Outcome)>);

/// The URL tests, of the profile picked (the connection itself while there is one) and of the configs of the
/// list: their results, None at the end of a run.
fn bind_pings(ui: &AppWindow, data: &std::path::Path, library: &Rc<RefCell<Library>>, request: &Request, proton: &proton::Proton) -> mpsc::Receiver<Tested> {
    const AT_ONCE: usize = 6;
    let (tell, results) = mpsc::channel::<Tested>();
    let stop: Rc<RefCell<Option<tokio::sync::oneshot::Sender<()>>>> = Rc::default();
    // each of `targets`, a key and its config, with these settings
    let run = {
        let (stop, data) = (stop.clone(), data.to_owned());
        Rc::new(move |ui: &AppWindow, mut settings: Value, targets: Vec<(String, String)>| {
            crate::psiphon::with_list(&mut settings, &data);
            let live = ui.get_state() == "on";
            let keys: Vec<_> = targets.iter().map(|t| t.0.clone()).collect();
            let run = pings::begin(ui, &keys);
            let jobs = targets.into_iter().map(|(key, content)| {
                let (settings, data) = (settings.clone(), data.clone());
                (key, async move {
                    let delay = if live {
                        crate::engine::test_live(settings).await
                    } else {
                        jiyu_net::url_test::delay(&settings, &content, &data).await
                    };
                    delay.map(|d| (d.as_millis() as u64).max(1))
                })
            }).collect();
            let (sender, stopped) = tokio::sync::oneshot::channel();
            // the run before ends with its sender
            *stop.borrow_mut() = Some(sender);
            let tell = tell.clone();
            std::thread::spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
                runtime.block_on(async {
                    let all = pings::all(jobs, AT_ONCE, |key, outcome| { let _ = tell.send((run, Some((key, outcome)))); });
                    tokio::select! { _ = stopped => {}, _ = all => {} }
                });
                let _ = tell.send((run, None));
                runtime.shutdown_timeout(Duration::from_secs(3));
            });
        })
    };
    let start = {
        let (weak, library, request, proton) = (ui.as_weak(), library.clone(), request.clone(), proton.clone());
        Rc::new(move |places: Option<Vec<usize>>| {
            let Some(ui) = weak.upgrade() else { return };
            let targets: Vec<_> = {
                let store = library.borrow();
                match &places {
                    None => vec![(store.ping_key(), store.entries.get(store.selected).map(|(_, item)| profiles::single(item)).unwrap_or_default())],
                    Some(places) => {
                        let group = store.groups.get(ui.get_profile_index() as usize).cloned().unwrap_or_default();
                        let mut keys = std::collections::HashSet::new();
                        places.iter().filter_map(|&i| store.entries.get(*group.get(i)?)).map(|(_, item)| (item.to_string(), profiles::single(item)))
                            .filter(|(key, _)| keys.insert(key.clone())).collect()
                    }
                }
            };
            let Some(first) = targets.first() else { return };
            // the settings are the same for all: each puts its own config in, where one is tested
            let settings = match request(&ui, Some(first.1.clone())) {
                Ok(settings) => settings,
                Err(e) => return ui.set_message(e.into()),
            };
            if uses_proton(&settings) && ui.get_state() == "off" {
                let run = run.clone();
                proton.prepare(&ui, settings, Rc::new(move |ui, settings| run(ui, settings, targets.clone())));
            } else {
                run(&ui, settings, targets);
            }
        })
    };
    ui.on_ping_selected({ let start = start.clone(); move || start(None) });
    ui.on_ping_config({ let start = start.clone(); move |i| start(Some(vec![i.max(0) as usize])) });
    ui.on_ping_all({
        let weak = ui.as_weak();
        move || if let Some(ui) = weak.upgrade() { start(Some((0..ui.get_configs().row_count()).collect())) }
    });
    ui.on_ping_stop({
        let weak = ui.as_weak();
        move || {
            stop.borrow_mut().take();
            if let Some(ui) = weak.upgrade() { pings::stop(&ui); }
        }
    });
    results
}

fn bind_mhr(ui: &AppWindow, app: &AndroidApp, data: &std::path::Path) {
    ui.on_mhr_ca_open({
        let (weak, data) = (ui.as_weak(), data.to_owned());
        move || if let Some(ui) = weak.upgrade() {
            match mhr::authority(&data) {
                Ok(_) => {
                    ui.set_mhr_ca(1);
                    ui.set_mhr_ca_note("".into());
                }
                Err(error) => ui.set_mhr_ca_note(error.into()),
            }
        }
    });
    ui.on_mhr_ca_save({
        let (weak, app, data) = (ui.as_weak(), app.clone(), data.to_owned());
        move || if let Some(ui) = weak.upgrade() {
            match mhr::authority(&data) {
                Ok(ca) => {
                    let pem = String::from_utf8_lossy(&ca.pem()).into_owned();
                    if android(&app, "export", &format!("Jiyu-MHR-CA.crt\n{pem}")).is_err() {
                        ui.set_mhr_ca_note("Could not open Android's file picker.".into());
                    }
                }
                Err(error) => ui.set_mhr_ca_note(error.into()),
            }
        }
    });
    ui.on_kill_switch_settings({
        let app = app.clone();
        move || { let _ = android(&app, "vpn-settings", ""); }
    });
    ui.on_mhr_ca_install({
        let app = app.clone();
        move || { let _ = android(&app, "security-settings", ""); }
    });
    ui.on_mhr_new_key({
        let (weak, app) = (ui.as_weak(), app.clone());
        move || if let Some(ui) = weak.upgrade() {
            if let Ok(key) = android(&app, "new-key", "") {
                ui.set_mhr_key(key.into());
                ui.set_mhr_note("Save and redeploy the scripts with the new key.".into());
                ui.invoke_settings_changed();
            }
        }
    });
    ui.on_mhr_save_script({
        let (weak, app) = (ui.as_weak(), app.clone());
        move |name| if let Some(ui) = weak.upgrade() {
            let key = ui.get_mhr_key();
            if key.trim().is_empty() {
                ui.set_mhr_note("Make a key first or enter your existing key.".into());
                return;
            }
            let quote = |text: &str| serde_json::to_string(text).unwrap();
            let key = quote(key.trim());
            let script = match name.as_str() {
                "Code.gs" => include_str!("../../assets/mhr/Code.gs")
                    .replacen("\"__AUTH_KEY__\"", &key, 1)
                    .replacen("\"__WORKER_URL__\"", &quote(ui.get_mhr_worker().trim()), 1),
                "worker.js" => include_str!("../../assets/mhr/worker.js")
                    .replacen("\"__AUTH_KEY__\"", &key, 1),
                _ => return,
            };
            if android(&app, "export", &format!("{name}\n{script}")).is_err() {
                ui.set_mhr_note("Could not open Android's file picker.".into());
            }
        }
    });
}
