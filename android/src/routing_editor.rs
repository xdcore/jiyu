use crate::{
    activity::{AppWindow, RuleSetRow},
    rule_ui, rules::{self, Rule}, settings,
};
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{
    cell::RefCell, collections::HashMap, fs, net::IpAddr, path::{Path, PathBuf},
    rc::Rc, time::Duration,
};

struct Editor {
    rules: Vec<Rule>,
    current: usize,
    data: PathBuf,
    statuses: HashMap<String, String>,
}

pub(crate) struct Rules(Rc<RefCell<Editor>>);

impl Clone for Rules {
    fn clone(&self) -> Self { Self(self.0.clone()) }
}

fn load(data: &Path, settings: &Value) -> Vec<Rule> {
    if let Some(saved) = fs::read(data.join("routing.json")).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    {
        return rules::with_builtins(saved);
    }
    let mut rules = rules::default_rules();
    let mut legacy = Rule { name: "Direct rules".into(), enabled: true, outbound: "direct".into(),
        network: "all".into(), ..Default::default() };
    for item in settings["android-direct-rules"].as_str().unwrap_or_default().lines().map(str::trim).filter(|s| !s.is_empty()) {
        let field = if item.parse::<IpAddr>().is_ok() || item.contains('/') { "ip_cidr" } else { "domain_suffix" };
        legacy.lists.entry(field.into()).or_default().push(item.trim_matches('.').to_ascii_lowercase());
    }
    if !legacy.lists.is_empty() {
        rules.insert(0, legacy);
    }
    rules
}

impl Rules {
    pub(crate) fn snapshot(&self) -> Value {
        rules::route_rule(&self.0.borrow().rules)
    }
}

impl Editor {
    fn urls(&self, ui: &AppWindow) -> Vec<String> {
        self.rules.get(self.current).and_then(|r| r.lists.get("rule_set"))
            .into_iter().flatten().filter_map(|url| {
                if !url.contains("{region}") { return Some(url.clone()) }
                (ui.get_argo_region() == 0).then(|| url.replace("{region}", "ir"))
            }).collect()
    }

    fn files(&self, ui: &AppWindow, active: Option<(&str, Option<f32>)>) {
        let rows = self.urls(ui).into_iter().map(|url| {
            let at = rules::file_date(&self.data.join("rule-sets").join(rules::file_name(&url)));
            let downloading = active.filter(|(active, _)| *active == url).map(|(_, part)| part);
            let status = if let Some(part) = downloading {
                    part.map_or_else(|| "Downloading…".to_owned(), |p| format!("Downloading… {}%", (p * 100.0).round()))
                }
                else if let Some(error) = self.statuses.get(&url) { format!("Could not download: {error}") }
                else { at.map_or_else(|| "Not downloaded".to_owned(), |at| format!("Updated {}", rules::date(at))) };
            RuleSetRow { name: rules::short_name(&url).into(), status: status.into(),
                done: at.is_some(), active: downloading.is_some(), progress: downloading.flatten().unwrap_or(-1.0) }
        }).collect::<Vec<_>>();
        ui.set_rule_sets(ModelRc::new(VecModel::from(rows)));
    }

    fn open(&self, ui: &AppWindow) {
        if let Some(rule) = self.rules.get(self.current) {
            rule_ui::show_rule(ui, rule);
            self.files(ui, None);
        }
    }

    fn save(&self, ui: &AppWindow) {
        let part = self.data.join("routing.tmp");
        let result = fs::write(&part, serde_json::to_vec(&self.rules).unwrap())
            .and_then(|_| fs::rename(part, self.data.join("routing.json")));
        if let Err(error) = result {
            ui.set_message(format!("Could not save routing rules: {error}").into());
        }
        rule_ui::show_rules(ui, &self.rules);
    }
}

pub(crate) fn bind(ui: &AppWindow, data: &Path, saved: &Value) -> Rules {
    let editor = Rc::new(RefCell::new(Editor {
        rules: load(data, saved), current: 0, data: data.into(), statuses: HashMap::new(),
    }));
    rule_ui::show_rules(ui, &editor.borrow().rules);
    ui.set_outbound_labels(settings::labels(rules::OUTBOUNDS.map(|(_, label)| label)));
    ui.set_network_labels(settings::labels(rules::NETWORKS.map(|(_, label)| label)));

    let weak = ui.as_weak();
    let state = editor.clone();
    let change = move |edit: &dyn Fn(&AppWindow, &mut Editor), save: bool, open: bool| {
        if let Some(ui) = weak.upgrade() {
            let mut state = state.borrow_mut();
            edit(&ui, &mut state);
            if save { state.save(&ui); }
            if open { state.open(&ui); }
        }
    };
    ui.on_open_rule({
        let change = change.clone();
        move |index| change(&|_, s| s.current = index.max(0) as usize, false, true)
    });
    ui.on_add_rule({
        let change = change.clone();
        move || change(&|_, s| {
            s.rules.insert(0, Rule { name: "New rule".into(), enabled: true, outbound: "proxy".into(),
                network: "all".into(), ..Default::default() });
            s.current = 0;
        }, true, true)
    });
    ui.on_duplicate_rule({
        let change = change.clone();
        move || change(&|_, s| {
            if let Some(rule) = s.rules.get(s.current).cloned() {
                s.current += 1;
                s.rules.insert(s.current, Rule { name: format!("{} (copy)", rule.name), builtin: String::new(),
                    enabled: false, ..rule });
            }
        }, true, true)
    });
    ui.on_delete_rule({
        let change = change.clone();
        move || change(&|_, s| {
            if s.rules.get(s.current).is_some_and(|r| r.builtin.is_empty()) {
                s.rules.remove(s.current);
            }
            s.current = 0;
        }, true, false)
    });
    ui.on_move_rule_by({
        let change = change.clone();
        move |from, places| change(&|_, s| {
            let from = from.max(0) as usize;
            if from < s.rules.len() {
                let to = (from as f32 + places.round()).clamp(0.0, (s.rules.len() - 1) as f32) as usize;
                let rule = s.rules.remove(from);
                s.rules.insert(to, rule);
            }
        }, true, false)
    });
    ui.on_rule_toggled({
        let change = change.clone();
        move |index, enabled| change(&|_, s| {
            if let Some(rule) = s.rules.get_mut(index as usize) { rule.enabled = enabled; }
        }, true, false)
    });
    ui.on_rule_edited({
        let change = change.clone();
        move || change(&|ui, s| {
            if let Some(rule) = s.rules.get_mut(s.current) {
                rule.enabled = ui.get_rule_enabled();
                if rule.builtin.is_empty() {
                    rule.name = ui.get_rule_name().trim().to_owned();
                    rule.outbound = rules::OUTBOUNDS[ui.get_rule_outbound().clamp(0, 2) as usize].0.into();
                    rule.network = rules::NETWORKS[ui.get_rule_network().clamp(0, 2) as usize].0.into();
                }
            }
        }, true, false)
    });
    ui.on_rule_protocol_toggled({
        let change = change.clone();
        move |index, on| change(&|_, s| {
            if let Some((key, _)) = rules::PROTOCOLS.get(index as usize)
                && let Some(rule) = s.rules.get_mut(s.current).filter(|r| r.builtin.is_empty())
            {
                rule.protocol.retain(|p| p != key);
                if on { rule.protocol.push((*key).into()); }
            }
        }, true, false)
    });
    ui.on_rule_field_edited({
        let change = change.clone();
        move |index, text| change(&|ui, s| {
            if let Some((key, _, _)) = rules::FIELDS.get(index as usize)
                && let Some(rule) = s.rules.get_mut(s.current).filter(|r| r.builtin.is_empty())
            {
                rule.lists.insert((*key).into(), text.lines().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect());
                if *key == "rule_set" && !ui.get_downloading() { s.files(ui, None); }
            }
        }, true, false)
    });
    bind_downloads(ui, &editor);
    Rules(editor)
}

enum Download {
    Active(String, Option<f32>),
    Result(String, Result<(), String>),
    Finished,
}

fn bind_downloads(ui: &AppWindow, editor: &Rc<RefCell<Editor>>) {
    let weak = ui.as_weak();
    let editor = editor.clone();
    let timer = Rc::new(slint::Timer::default());
    ui.on_download_rule_sets(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_downloading() { return }
        let (urls, dir) = {
            let mut state = editor.borrow_mut();
            state.statuses.clear();
            (state.urls(&ui), state.data.join("rule-sets"))
        };
        if urls.is_empty() { return }
        ui.set_downloading(true);
        let (updates, inbox) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(async {
                    for url in urls {
                        if updates.send(Download::Active(url.clone(), None)).is_err() { return }
                        let mut last = None;
                        let mut progress = |part: Option<f32>| {
                            let percent = part.map(|p| (p * 100.0).round() as u32);
                            if percent != last {
                                last = percent;
                                let _ = updates.send(Download::Active(url.clone(), part));
                            }
                        };
                        let result = download(&url, &dir, &mut progress).await;
                        if updates.send(Download::Result(url, result)).is_err() { return }
                    }
                }),
                Err(error) => for url in urls {
                    let _ = updates.send(Download::Result(url, Err(error.to_string())));
                },
            }
            let _ = updates.send(Download::Finished);
        });
        let (weak, editor, stop) = (ui.as_weak(), editor.clone(), Rc::downgrade(&timer));
        timer.start(slint::TimerMode::Repeated, Duration::from_millis(120), move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut state = editor.borrow_mut();
            for update in inbox.try_iter() {
                match update {
                    Download::Active(url, part) => state.files(&ui, Some((&url, part))),
                    Download::Result(url, result) => {
                        if let Err(error) = result { state.statuses.insert(url, error); }
                        state.files(&ui, None);
                    }
                    Download::Finished => {
                        ui.set_downloading(false);
                        if let Some(timer) = stop.upgrade() { timer.stop(); }
                    }
                }
            }
        });
    });
}

async fn download(url: &str, dir: &Path, progress: &mut (dyn FnMut(Option<f32>) + Send)) -> Result<(), String> {
    use jiyu_net::{fetch, tls};
    let way = fetch::Way::Direct { hello: tls::hello(""), tricks: &Default::default() };
    let (status, _, bytes) = fetch::get_progress(&way, url, &[], Duration::from_secs(35), Some(progress)).await?;
    if !(200..300).contains(&status) { return Err(format!("HTTP {status}")); }
    rules::check(url, &bytes)?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(rules::file_name(url));
    let part = path.with_extension("part");
    let result = fs::write(&part, bytes).and_then(|_| fs::rename(&part, path));
    if result.is_err() { let _ = fs::remove_file(part); }
    result.map_err(|e| e.to_string())
}
