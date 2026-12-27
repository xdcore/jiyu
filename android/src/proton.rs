use crate::{proton_cache, activity::{AppWindow, ServerRow, android}, proton_api::ApiRoute, settings};
use serde_json::{Value, json};
use slint::{ComponentHandle, ModelRc, VecModel, android::AndroidApp};
use std::{
    cell::RefCell, collections::{BTreeMap, HashMap}, path::{Path, PathBuf},
    rc::Rc, sync::mpsc, time::Duration,
};

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn error(value: &Value) -> Option<String> {
    let message = text(value, "error");
    if message.is_empty() { None } else { Some(message.into()) }
}

struct Login {
    username: String,
    password: String,
    frame: String,
    session: Value,
    route: ApiRoute,
}

impl Login {
    fn input(&self, token: &str) -> Value {
        json!({
            "username": self.username,
            "password": self.password,
            "device_frame": self.frame,
            "session": self.session,
            "captcha_token": token,
        })
    }
}

#[derive(Default)]
struct State {
    account: Value,
    servers: Value,
    cached: bool,
    login: Option<Login>,
    results: HashMap<String, Option<u32>>,
    testing: std::collections::HashSet<String>,
    expanded: std::collections::HashSet<String>,
}

enum Event {
    Login(Result<Value, String>),
    Servers(Result<Value, String>, Option<Value>),
    Certificate(Result<Value, String>, Next),
    Tested(String, Option<u32>),
    Finished(Result<(), String>),
    Logout(Result<Value, String>),
}

enum Next {
    Connect(Value),
    Test { settings: Value, ids: Vec<String> },
}

#[derive(Clone)]
pub(crate) struct Proton {
    app: AndroidApp,
    data: PathBuf,
    state: Rc<RefCell<State>>,
    events: mpsc::Sender<Event>,
    /// what waits for the certificate: a connect, or a URL test
    then: Rc<RefCell<Option<Then>>>,
}

/// Takes the settings with Proton's server and key in them.
pub(crate) type Then = Rc<dyn Fn(&AppWindow, Value)>;

const PROTOCOLS: [&str; 4] = ["auto", "wireguard-udp", "wireguard-tcp", "wireguard-tls"];

impl Proton {
    fn work(&self, task: impl FnOnce() -> Event + Send + 'static) {
        let events = self.events.clone();
        std::thread::spawn(move || { let _ = events.send(task()); });
    }

    fn route(&self, ui: &AppWindow) -> ApiRoute {
        let settings = settings::snapshot(ui);
        let mode = match text(&settings["proton-fetch"], "mode") {
            "auto" => match android(&self.app, "proton-active-profile", "").as_deref() {
                Ok("warp") => "warp",
                Ok("warp_masque") => "warp_masque",
                Ok("fragment") => "fragment",
                Ok("tor") => "tor",
                Ok("mhr") => "mhr",
                _ => "direct",
            },
            "warp" => text(&settings, "warp-mode"),
            mode => mode,
        }.to_owned();
        ApiRoute { mode, settings, data: self.data.clone() }
    }

    fn save(&self, ui: &AppWindow) {
        let state = self.state.borrow();
        let payload = if state.account.is_null() { String::new() } else { state.account.to_string() };
        match android(&self.app, "proton-account-save", &payload) {
            Ok(message) if message.is_empty() => {}
            Ok(message) => ui.set_proton_error(message.into()),
            Err(_) => ui.set_proton_error("Could not save the Proton session.".into()),
        }
    }

    fn begin(&self, ui: &AppWindow, username: String, password: String) {
        if ui.get_proton_busy() || ui.get_proton_captcha() || ui.get_proton_signed_in() { return }
        let device = android(&self.app, "proton-device", "").ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok());
        let Some(device) = device.filter(|device| !text(device, "device").is_empty() && !text(device, "frame").is_empty()) else {
            ui.set_proton_error("Could not read the phone information for Proton.".into());
            return;
        };
        let login = Login {
            username, password, frame: text(&device, "frame").into(),
            session: json!({"android_device": device["device"], "android_model": device["model"]}),
            route: self.route(ui),
        };
        let input = login.input("");
        let route = login.route.clone();
        self.state.borrow_mut().login = Some(login);
        self.login(ui, input, route);
    }

    fn login(&self, ui: &AppWindow, data: Value, route: ApiRoute) {
        ui.set_proton_error("".into());
        ui.set_proton_busy(true);
        self.work(move || Event::Login(route.request("login", data)));
    }

    fn refresh(&self, ui: &AppWindow) {
        self.request_servers(ui, None);
    }

    fn request_servers(&self, ui: &AppWindow, connect: Option<Value>) {
        let session = self.state.borrow().account["session"].clone();
        if ui.get_proton_busy() || session.is_null() { return }
        ui.set_proton_busy(true);
        ui.set_proton_error("".into());
        let route = self.route(ui);
        self.work(move || Event::Servers(route.request("servers", json!({"session": session})), connect));
    }

    /// The settings with the server picked and a certificate for it, to `then`.
    pub(crate) fn prepare(&self, ui: &AppWindow, settings: Value, then: Then) {
        if ui.get_proton_busy() || ui.get_proton_testing() { return }
        if !ui.get_proton_signed_in() {
            ui.set_page(1);
            ui.set_section(12);
            ui.set_argo_back_home(true);
            return;
        }
        ui.set_profile_busy(true);
        *self.then.borrow_mut() = Some(then);
        if ui.get_proton_has_servers() {
            self.certificate(ui, Next::Connect(settings));
        } else {
            self.request_servers(ui, Some(settings));
        }
    }

    fn certificate(&self, ui: &AppWindow, next: Next) {
        let input = {
            let state = self.state.borrow();
            json!({"session": state.account["session"], "key": state.account["key"]})
        };
        ui.set_proton_busy(true);
        ui.set_proton_error("".into());
        let route = self.route(ui);
        self.work(move || Event::Certificate(route.request("certificate", input), next));
    }

    pub(crate) fn show(&self, ui: &AppWindow) {
        let state = self.state.borrow();
        let signed_in = !state.account["session"].is_null();
        ui.set_proton_signed_in(signed_in);
        ui.set_proton_account(text(&state.account, "name").into());
        let plan = text(&state.servers, "plan_name");
        ui.set_proton_plan(if plan.is_empty() { "".into() } else { format!("Plan: {plan}").into() });
        let ports = ports(&state.servers, ui.get_proton_protocol());
        ui.set_proton_port_labels(ModelRc::new(VecModel::from(
            std::iter::once("Auto".into()).chain(ports.iter().map(|p| p.to_string().into())).collect::<Vec<_>>()
        )));
        let picked = text(&state.account, "picked");
        let physical = text(&state.account, "physical");
        let query = ui.get_proton_query().trim().to_lowercase();
        let all = servers(&state.servers);
        ui.set_proton_has_servers(!all.is_empty());
        ui.set_proton_auto(picked.is_empty());
        let mut countries = BTreeMap::<&str, Vec<&Value>>::new();
        for server in all {
            let id = text(server, "id");
            let name = text(server, "name");
            let city = text(server, "city");
            let country = text(server, "exit_country");
            if !format!("{name} {city} {country}").to_lowercase().contains(&query) { continue }
            let result = state.results.get(id);
            if ui.get_proton_hide_failed() && id != picked && result.is_some_and(Option::is_none) && !state.testing.contains(id) { continue }
            countries.entry(country).or_default().push(server);
        }
        let mut rows = Vec::new();
        for (country, mut group) in countries {
            let selected = group.iter().any(|s| text(s, "id") == picked);
            let expanded = !query.is_empty() || (selected ^ state.expanded.contains(&format!("country:{country}")));
            rows.push(ServerRow {
                kind: "country".into(), id: country.into(), server: "".into(),
                title: format!("{country}  ({})", group.len()).into(), detail: "".into(), load: -1,
                state: "".into(), result: "".into(), error: "".into(), picked: false, expandable: true, expanded,
            });
            if !expanded { continue }
            group.sort_by_key(|s| text(s, "name"));
            for server in group {
                rows.extend(server_rows(&state, server, picked, physical));
            }
        }
        ui.set_proton_rows(ModelRc::new(VecModel::from(rows)));
    }

    fn test(&self, ui: &AppWindow, ids: Vec<String>) {
        if ui.get_state() != "off" {
            ui.set_proton_error("Disconnect before testing Proton servers.".into());
            return;
        }
        if ui.get_proton_busy() || ui.get_proton_testing() || ids.is_empty() { return }
        let settings = settings::snapshot(ui);
        self.certificate(ui, Next::Test { settings, ids });
    }

    fn response(&self, ui: &AppWindow, event: Event) {
        ui.set_proton_busy(false);
        match event {
            Event::Login(reply) => self.complete_login(ui, reply),
            Event::Servers(reply, connect) => match reply.and_then(|v| error(&v).map_or(Ok(v), Err)) {
                Ok(reply) => {
                    let mut state = self.state.borrow_mut();
                    if !reply["session"].is_null() { state.account["session"] = reply["session"].clone(); }
                    if servers(&reply).is_empty() {
                        ui.set_proton_error("Proton returned no available servers.".into());
                    } else {
                        let selected = self.picked_port_from(ui, &state);
                        state.servers = reply;
                        state.cached = false;
                        if selected != 0 {
                            let port = ports(&state.servers, ui.get_proton_protocol()).iter()
                                .position(|&p| p == selected).map_or(0, |i| i as i32 + 1);
                            ui.set_proton_port(port);
                            if settings::save(&self.data, ui).is_err() {
                                ui.set_proton_error("Could not save the updated Proton port.".into());
                            }
                        }
                        if proton_cache::save(&self.data, &state.servers).is_ok() {
                            state.account["server_cache"] = true.into();
                        } else {
                            ui.set_proton_error("Could not save the Proton server list.".into());
                        }
                    }
                    drop(state);
                    self.save(ui);
                    if let Some(settings) = connect {
                        if servers(&self.state.borrow().servers).is_empty() {
                            ui.set_profile_busy(false);
                            ui.set_message("Proton returned no available servers.".into());
                        } else {
                            self.certificate(ui, Next::Connect(settings));
                        }
                    }
                }
                Err(error) => {
                    if connect.is_some() {
                        ui.set_profile_busy(false);
                        ui.set_message(error.as_str().into());
                    }
                    ui.set_proton_error(error.into());
                }
            },
            Event::Certificate(reply, next) => {
                if matches!(&next, Next::Connect(_)) { ui.set_profile_busy(false); }
                let reply = match reply.and_then(|v| error(&v).map_or(Ok(v), Err)) {
                    Ok(v) if !text(&v, "wireguard_private_key").is_empty() => v,
                    Ok(_) => { ui.set_proton_error("Proton did not issue a VPN certificate.".into()); return }
                    Err(e) => { ui.set_proton_error(e.clone().into()); ui.set_message(e.into()); return }
                };
                let mut state = self.state.borrow_mut();
                if !reply["session"].is_null() { state.account["session"] = reply["session"].clone(); }
                state.account["key"] = reply["key"].clone();
                let options = |entries: &[Value], id: &str, physical: &str| proton_options(
                    &state.servers, entries, id, physical, text(&reply, "wireguard_private_key"), ui.get_proton_protocol(),
                    self.picked_port_from(ui, &state), &ui.get_proton_server_name(), ui.get_proton_fewer_acks());
                match next {
                    Next::Connect(mut settings) => {
                        let picked = text(&state.account, "picked");
                        let mut proton = options(servers(&state.servers), picked, text(&state.account, "physical"));
                        // for the notification, and for a connect without the app while the certificate lasts
                        proton["name"] = servers(&state.servers).iter().find(|s| text(s, "id") == picked).map_or(Value::Null, |s| s["name"].clone());
                        proton["until"] = reply["expiration_time"].clone();
                        drop(state);
                        self.save(ui);
                        settings["proton"] = proton;
                        let then = self.then.borrow_mut().take();
                        if let Some(then) = then { then(ui, settings); }
                    }
                    Next::Test { settings, ids } => {
                        let by_id: HashMap<_, _> = servers(&state.servers).iter()
                            .map(|s| (text(s, "id"), std::slice::from_ref(s))).collect();
                        let queue: Vec<_> = ids.into_iter().map(|name| {
                            let (id, physical) = name.split_once('\n').unwrap_or((&name, ""));
                            let proton = options(by_id.get(id).copied().unwrap_or_default(), id, physical);
                            (name, proton)
                        }).collect();
                        state.testing = queue.iter().map(|(id, _)| id.clone()).collect();
                        drop(state);
                        self.save(ui);
                        ui.set_proton_testing(true);
                        let events = self.events.clone();
                        self.work(move || Event::Finished(crate::proton_test::run(settings, queue, |id, ms| {
                            let _ = events.send(Event::Tested(id.to_owned(), ms));
                        })));
                    }
                }
            }
            Event::Tested(id, ms) => {
                let mut state = self.state.borrow_mut();
                state.testing.remove(&id);
                state.results.insert(id, ms);
                return;
            }
            Event::Finished(result) => {
                ui.set_proton_testing(false);
                self.state.borrow_mut().testing.clear();
                if let Err(error) = result { ui.set_proton_error(error.into()); }
            }
            Event::Logout(reply) => {
                let failed = reply.is_err() || reply.as_ref().is_ok_and(|v| {
                    v["code"].as_i64().unwrap_or_default() != 0 || error(v).is_some()
                });
                proton_cache::clear(&self.data);
                *self.state.borrow_mut() = State::default();
                if failed {
                    ui.set_proton_error("Local sign-out complete. Proton did not confirm remote sign-out.".into());
                }
                self.save(ui);
            }
        }
        self.show(ui);
    }

    fn picked_port_from(&self, ui: &AppWindow, state: &State) -> u16 {
        ports(&state.servers, ui.get_proton_protocol()).get(ui.get_proton_port().saturating_sub(1) as usize)
            .copied().filter(|_| ui.get_proton_port() > 0).unwrap_or(0)
    }

    fn complete_login(&self, ui: &AppWindow, response: Result<Value, String>) {
        let reply = match response {
            Ok(v) => v,
            Err(e) => { ui.set_proton_error(e.into()); return }
        };
        let mut state = self.state.borrow_mut();
        let Some(login) = &mut state.login else { return };
        if !reply["session"].is_null() { login.session = reply["session"].clone(); }
        match reply["state"].as_i64().unwrap_or_default() {
            1 => {
                let name = if login.username.is_empty() { "Guest" } else { &login.username };
                state.account = json!({"name":name, "session": login.session});
                state.login = None;
                ui.set_proton_two_factor(false);
                drop(state);
                self.save(ui);
                self.refresh(ui);
            }
            2 => {
                ui.set_proton_captcha(true);
                if android(&self.app, "proton-captcha", text(&reply, "captcha_url")).is_err() {
                    ui.set_proton_captcha(false);
                    state.login = None;
                    ui.set_proton_error("Could not open Proton verification.".into());
                }
            }
            3 => {
                login.password.clear();
                ui.set_proton_two_factor(true);
            }
            _ => {
                if !ui.get_proton_two_factor() { state.login = None; }
                ui.set_proton_error(error(&reply).unwrap_or_else(|| "Proton sign-in failed.".into()).into());
            }
        }
    }

    fn captcha(&self, ui: &AppWindow, result: &str) {
        if result.is_empty() || !ui.get_proton_captcha() { return }
        ui.set_proton_captcha(false);
        if let Some(token) = result.strip_prefix("token\n") {
            let pending = self.state.borrow().login.as_ref().map(|login| (login.input(token), login.route.clone()));
            if let Some((input, route)) = pending { self.login(ui, input, route); }
        } else {
            self.state.borrow_mut().login = None;
            ui.set_proton_error(result.strip_prefix("error\n").unwrap_or("Proton verification was cancelled.").into());
        }
    }
}

fn server_rows(state: &State, server: &Value, picked: &str, physical: &str) -> Vec<ServerRow> {
    let id = text(server, "id");
    let name = text(server, "name");
    let city = text(server, "city");
    let country = text(server, "exit_country");
    let mut rows = Vec::new();
    let expanded = state.expanded.contains(id);
    let status = match state.results.get(id) {
        _ if state.testing.contains(id) => "testing",
        Some(Some(_)) => "ok",
        Some(None) => "failed",
        None => "",
    };
    let physicals = server["physical_servers"].as_array().map_or(&[][..], Vec::as_slice);
    rows.push(ServerRow {
        kind: "server".into(), id: id.into(), server: "".into(), title: name.into(),
        detail: if city.is_empty() { country.into() } else { format!("{city} · {country}").into() },
        load: if state.servers["loads_known"] == true && server["status"] != 0 { server["load"].as_i64().unwrap_or(-1) as i32 } else { -1 },
        state: status.into(), result: "".into(), error: "".into(), picked: id == picked && physical.is_empty(),
        expandable: !physicals.is_empty(), expanded,
    });
    if expanded {
        for entry in physicals {
            let target = text(entry, "id");
            rows.push(ServerRow {
                kind: "physical".into(), id: target.into(), server: id.into(),
                title: text(entry, "domain").into(), detail: text(entry, "entry_ip").into(), load: -1,
                state: "".into(), result: "".into(), error: "".into(), picked: id == picked && physical == target,
                expandable: false, expanded: false,
            });
        }
    }
    rows
}

fn ports(data: &Value, protocol: i32) -> Vec<u16> {
    let key = match protocol {
        1 => "wireguard_udp_ports",
        2 => "wireguard_tcp_ports",
        3 => "wireguard_tls_ports",
        _ => return Vec::new(),
    };
    data[key].as_array().into_iter().flatten().filter_map(|v| u16::try_from(v.as_u64()?).ok()).collect()
}

fn servers(data: &Value) -> &[Value] {
    data["servers"].as_array().map_or(&[], Vec::as_slice)
}

fn proton_options(data: &Value, entries: &[Value], picked: &str, physical: &str, key: &str, protocol: i32, port: u16, sni: &str, fewer_acks: bool) -> Value {
    let mut available: Vec<_> = entries.iter()
        .filter(|s| picked.is_empty() || text(s, "id") == picked)
        .filter(|s| !picked.is_empty() || (s["features"].as_u64().unwrap_or_default() & 3 == 0
            && (data["loads_known"] != true || s["status"].as_i64() == Some(1)))).collect();
    available.sort_by(|a, b| {
        a["score"].as_f64().unwrap_or(f64::MAX).total_cmp(&b["score"].as_f64().unwrap_or(f64::MAX))
    });
    let protocol_name = *PROTOCOLS.get(protocol as usize).unwrap_or(&PROTOCOLS[0]);
    let mut seen = std::collections::HashSet::new();
    let servers: Vec<_> = available.into_iter().flat_map(|server| {
        server["physical_servers"].as_array().into_iter().flatten()
    }).filter(|s| physical.is_empty() || text(s, "id") == physical)
        .filter(|s| jiyu_net::proton::key(text(s, "x25519_public_key")).is_ok())
        .filter(|s| {
            let udp = text(s, "entry_ip");
            let tcp = text(s, "wireguard_tcp_ip");
            let tls = text(s, "wireguard_tls_ip");
            let usable = match protocol_name {
                "wireguard-udp" => !udp.is_empty(),
                "wireguard-tcp" => !tcp.is_empty() || !udp.is_empty(),
                "wireguard-tls" => !tls.is_empty() || !udp.is_empty(),
                _ => [udp, tcp, tls].iter().any(|ip| !ip.is_empty()),
            };
            usable && seen.insert((text(s, "x25519_public_key"), udp, tcp, tls))
        })
        .take(if picked.is_empty() { 4 } else { 16 })
        .map(|s| json!({
            "public-key": s["x25519_public_key"], "udp-ip": s["entry_ip"],
            "tcp-ip": s["wireguard_tcp_ip"], "tls-ip": s["wireguard_tls_ip"],
        })).collect();
    json!({
        "private-key": key, "protocol": protocol_name,
        "server-name": sni.trim(), "servers": servers, "fewer-acks": fewer_acks,
        "udp-ports": ports(data, 1), "tcp-ports": ports(data, 2), "tls-ports": ports(data, 3),
        "udp-port": if protocol == 1 { port } else { 0 },
        "tcp-port": if protocol == 2 { port } else { 0 },
        "tls-port": if protocol == 3 { port } else { 0 },
    })
}

pub(crate) fn bind(ui: &AppWindow, app: &AndroidApp, data: &Path) -> (Proton, slint::Timer) {
    let (events, incoming) = mpsc::channel();
    let account = match android(app, "proton-account-load", "") {
        Ok(value) if value == "ERROR" => {
            ui.set_proton_error("Could not read the saved Proton session. Sign in again.".into());
            Value::Null
        }
        Ok(value) => serde_json::from_str(&value).unwrap_or_default(),
        Err(_) => Value::Null,
    };
    let saved_list = proton_cache::load(data, &account);
    let cached = !saved_list.is_null();
    let proton = Proton { app: app.clone(), data: data.to_owned(), events, then: Rc::default(), state: Rc::new(RefCell::new(State { account, servers: saved_list, cached, ..State::default() })) };
    ui.set_android_proton_ready(true);
    ui.set_proton_route_note("Auto uses the connected built-in Fragment, WARP, Tor or MHR profile when available.".into());
    ui.set_proton_protocol_labels(settings::labels(["Auto", "UDP", "TCP", "Stealth"]));
    ui.set_proton_protocol_note("Auto tries UDP, then TCP, then Stealth.".into());

    macro_rules! bind {
        ($callback:ident, |$ui:ident, $proton:ident $(, $arg:ident)*| $body:block) => {{
            let weak = ui.as_weak();
            let $proton = proton.clone();
            ui.$callback(move |$($arg),*| if let Some($ui) = weak.upgrade() $body);
        }};
    }
    bind!(on_proton_open, |ui, p| {
        if !ui.get_proton_has_servers() || p.state.borrow().cached { p.refresh(&ui); }
    });
    bind!(on_proton_login, |ui, p, user, password| {
        let user = user.trim().to_owned();
        if !user.is_empty() && !password.is_empty() { p.begin(&ui, user, password.to_string()); }
    });
    bind!(on_proton_guest, |ui, p| { p.begin(&ui, String::new(), String::new()); });
    bind!(on_proton_send_code, |ui, p, code| {
        if ui.get_proton_busy() { return }
        let pending = p.state.borrow().login.as_ref().map(|login| (login.session.clone(), login.route.clone()));
        if let Some((session, route)) = pending {
            ui.set_proton_busy(true);
            ui.set_proton_error("".into());
            let data = json!({"session":session, "code":code.trim()});
            p.work(move || Event::Login(route.request("2fa", data)));
        }
    });
    bind!(on_proton_refresh, |ui, p| { p.refresh(&ui); });
    bind!(on_proton_logout, |ui, p| {
        if ui.get_proton_busy() || ui.get_proton_testing() { return }
        let session = p.state.borrow().account["session"].clone();
        ui.set_proton_busy(true);
        ui.set_proton_error("".into());
        let route = p.route(&ui);
        p.work(move || Event::Logout(route.request("logout", json!({"session":session}))));
    });
    bind!(on_proton_pick_auto, |ui, p| {
        let mut state = p.state.borrow_mut();
        state.account["picked"] = "".into();
        state.account["physical"] = "".into();
        drop(state);
        p.save(&ui);
        p.show(&ui);
    });
    bind!(on_proton_pick, |ui, p, id, physical| {
        let mut state = p.state.borrow_mut();
        state.account["picked"] = id.as_str().into();
        state.account["physical"] = physical.as_str().into();
        drop(state);
        p.save(&ui);
        p.show(&ui);
    });
    bind!(on_proton_toggle, |ui, p, kind, id| {
        let id = match kind.as_str() {
            "server" => id.to_string(),
            "country" => {
                if !ui.get_proton_query().trim().is_empty() { return }
                format!("country:{id}")
            },
            _ => return,
        };
        let mut state = p.state.borrow_mut();
        if !state.expanded.remove(&id) { state.expanded.insert(id); }
        drop(state);
        p.show(&ui);
    });
    bind!(on_proton_filter, |ui, p| { p.show(&ui); });
    bind!(on_proton_test_server, |ui, p, id| {
        let id = id.to_string();
        let state = p.state.borrow();
        let id = servers(&state.servers).iter().find_map(|server| {
            server["physical_servers"].as_array().into_iter().flatten()
                .any(|physical| text(physical, "id") == id)
                .then(|| format!("{}\n{id}", text(server, "id")))
        }).unwrap_or(id);
        drop(state);
        p.test(&ui, vec![id]);
    });
    bind!(on_proton_test_country, |ui, p, country| {
        let state = p.state.borrow();
        let ids = servers(&state.servers).iter().filter(|s| text(s, "exit_country") == country.as_str())
            .filter(|s| state.servers["loads_known"] != true || s["status"].as_i64() == Some(1))
            .map(|s| text(s, "id").to_owned()).collect();
        drop(state);
        p.test(&ui, ids);
    });
    bind!(on_proton_test_all, |ui, p| {
        let state = p.state.borrow();
        let ids = servers(&state.servers).iter()
            .filter(|s| state.servers["loads_known"] != true || s["status"].as_i64() == Some(1))
            .map(|server| text(server, "id").to_owned()).collect();
        drop(state);
        p.test(&ui, ids);
    });
    let timer = slint::Timer::default();
    let (weak, poll) = (ui.as_weak(), proton.clone());
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let Some(ui) = weak.upgrade() else { return };
        let mut redraw = false;
        while let Ok(event) = incoming.try_recv() {
            redraw = matches!(event, Event::Tested(..));
            poll.response(&ui, event);
        }
        if redraw { poll.show(&ui); }
        if ui.get_proton_captcha() {
            if let Ok(answer) = android(&poll.app, "proton-captcha-poll", "") { poll.captcha(&ui, &answer); }
        }
    });
    proton.show(ui);
    (proton, timer)
}
