use crate::{
    activity::{AppWindow, ArgoServerRow},
    builtin, countries::{Shown, Test}, pings, psiphon, settings,
};
use jiyu_net::{argo::{self, Options, Remote}, psiphon::Server};
use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::{
    cell::RefCell, collections::{HashMap, HashSet}, future::Future,
    path::{Path, PathBuf}, rc::Rc, sync::Arc, time::Duration,
};

#[derive(Default)]
struct Page {
    loading: bool,
    testing: HashSet<String>,
    total: usize,
    tests: HashMap<String, Result<u64, String>>,
    error: String,
    running: bool,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Page {
    fn busy(&self) -> bool { self.loading || self.running }

    fn state(&self, id: &str) -> &'static str {
        if self.testing.contains(id) { return "testing" }
        match self.tests.get(id) {
            Some(Ok(_)) => "ok",
            Some(Err(_)) => "fail",
            None => "",
        }
    }

    fn rank(&self, id: &str) -> (u8, u64) {
        match self.tests.get(id) {
            Some(Ok(ms)) => (0, *ms),
            None => (1, 0),
            Some(Err(_)) => (2, 0),
        }
    }

    fn progress(&self) -> String {
        if self.running {
            format!("{}/{}", self.total.saturating_sub(self.testing.len()), self.total)
        } else { String::new() }
    }
}

#[derive(Default)]
struct Servers {
    a: Page,
    p: Page,
    argo: Option<ArgoList>,
    argo_rows: Rc<VecModel<ArgoServerRow>>,
    psiphon: Vec<Server>,
    /// Psiphon's countries opened or closed against their default
    toggled: HashSet<String>,
}

struct ArgoList {
    remote: Arc<Remote>,
    ids: [Vec<String>; 2],
}

impl ArgoList {
    fn new(remote: Remote) -> Self {
        let ids = ["ir", "other"].map(|region| {
            remote.servers(region).into_iter().map(|conn| conn.server).collect()
        });
        Self { remote: Arc::new(remote), ids }
    }
}

impl Servers {
    fn argo_ids(&self, ui: &AppWindow) -> &[String] {
        let region = usize::from(ui.get_argo_region() != 0);
        self.argo.as_ref().map_or(&[], |list| &list.ids[region])
    }

    fn rank_argo(&mut self) {
        if let Some(list) = &mut self.argo {
            for ids in &mut list.ids {
                ids.sort_by(|a, b| self.a.rank(a).cmp(&self.a.rank(b)).then_with(|| a.cmp(b)));
            }
        }
    }

    fn show_argo(&self, ui: &AppWindow) {
        let ids = self.argo_ids(ui);
        let picked = ui.get_argo_picked();
        let query = ui.get_argo_query().to_lowercase();
        let hide_failed = ui.get_argo_hide_failed();
        ui.set_argo_auto(!ids.iter().any(|s| s == picked.as_str()));
        ui.set_argo_total(ids.len() as i32);
        let rows: Vec<_> = ids.iter().filter_map(|id| {
            let state = self.a.state(id);
            let visible = (query.is_empty() || id.to_lowercase().contains(&query))
                && (!hide_failed || id == picked.as_str() || state != "fail");
            visible.then(|| ArgoServerRow { name: id.as_str().into(), state: state.into() })
        }).collect();
        if self.argo_rows.row_count() == rows.len() {
            for (index, row) in rows.into_iter().enumerate() {
                if self.argo_rows.row_data(index).is_some_and(|prev| prev.name != row.name || prev.state != row.state) {
                    self.argo_rows.set_row_data(index, row);
                }
            }
        } else {
            self.argo_rows.set_vec(rows);
        }
        self.show_argo_progress(ui);
    }

    fn update_argo_results(&self, ui: &AppWindow, tested: &[String]) {
        let picked = ui.get_argo_picked();
        let hide_failed = ui.get_argo_hide_failed();
        // Keep rows in place while a test runs, including when a failed row is hidden.
        for index in (0..self.argo_rows.row_count()).rev() {
            let Some(mut row) = self.argo_rows.row_data(index) else { continue };
            if tested.iter().any(|id| id == row.name.as_str()) {
                let state = self.a.state(&row.name);
                if hide_failed && state == "fail" && row.name != picked {
                    self.argo_rows.remove(index);
                } else if row.state != state {
                    row.state = state.into();
                    self.argo_rows.set_row_data(index, row);
                }
            }
        }
        self.show_argo_progress(ui);
    }

    fn show_argo_progress(&self, ui: &AppWindow) {
        ui.set_argo_list_status(if self.a.loading { "Getting the list…" }
            else if self.argo.is_some() { "Signed server list ready" }
            else { "Jiyu also gets the list at the first connect." }.into());
        ui.set_argo_busy(self.a.busy());
        ui.set_argo_error(self.a.error.as_str().into());
        ui.set_argo_testing(self.a.running);
        ui.set_argo_progress(self.a.progress().into());
    }

    fn show_psiphon(&self, ui: &AppWindow) {
        let pinned = ui.get_psiphon_pinned();
        let (region, protocol) = psiphon_filters(ui);
        let shown = Shown { region, protocol, pinned: &pinned, hide_failed: ui.get_psiphon_hide_failed() };
        let (rows, count) = shown.rows(&self.psiphon, &self.toggled, |ip| match self.p.tests.get(ip) {
            _ if self.p.testing.contains(ip) => Test::Running,
            Some(Ok(ms)) => Test::Ok(*ms),
            Some(Err(why)) => Test::Failed(why.clone()),
            None => Test::None,
        });
        ui.set_psiphon_count(if self.psiphon.is_empty() { "".into() } else { format!("{count} of {} servers", self.psiphon.len()).into() });
        ui.set_psiphon_servers(ModelRc::new(VecModel::from(rows)));
        ui.set_psiphon_auto(pinned.is_empty());
        ui.set_psiphon_list_status(if self.p.loading { "Getting the list…" } else { "Signed server list" }.into());
        ui.set_psiphon_busy(self.p.busy());
        ui.set_psiphon_error(self.p.error.as_str().into());
        ui.set_psiphon_testing(self.p.running);
        ui.set_psiphon_tested(!self.p.tests.is_empty());
        ui.set_psiphon_progress(self.p.progress().into());
    }
}

fn psiphon_filters(ui: &AppWindow) -> (&'static str, &'static str) {
    use jiyu_net::psiphon::{PROTOCOLS, REGIONS};
    let region = REGIONS.get(ui.get_psiphon_region() as usize).map_or("AUTO", |item| item.0);
    let protocol = PROTOCOLS.get(ui.get_psiphon_protocol().saturating_sub(1) as usize)
        .copied().filter(|_| ui.get_psiphon_protocol() > 0).unwrap_or_default();
    (region, protocol)
}

#[derive(Clone, Copy)]
enum Kind { Argo, Psiphon }

impl Kind {
    fn page(self, state: &mut Servers) -> &mut Page {
        match self { Self::Argo => &mut state.a, Self::Psiphon => &mut state.p }
    }

    fn show(self, state: &Servers, ui: &AppWindow) {
        match self { Self::Argo => state.show_argo(ui), Self::Psiphon => state.show_psiphon(ui) }
    }
}

enum Event {
    Argo(Result<ArgoList, String>),
    Psiphon(Result<Vec<Server>, String>),
    Tested(Kind, String, Result<u64, String>),
    End(Kind),
}

#[derive(Clone)]
pub(crate) struct Lists {
    data: PathBuf,
    state: Rc<RefCell<Servers>>,
    updates: std::sync::mpsc::Sender<Event>,
}

impl Lists {
    fn launch(&self, task: impl Future<Output = ()> + Send + 'static) {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
                .expect("start server list runtime");
            runtime.block_on(task);
            runtime.shutdown_timeout(Duration::from_millis(100));
        });
    }

    fn load(&self, ui: &AppWindow, kind: Kind, refresh: bool) {
        let mut state = self.state.borrow_mut();
        let page = kind.page(&mut state);
        if page.busy() { return }
        let route = match kind { Kind::Argo => ui.get_argo_route(), Kind::Psiphon => ui.get_psiphon_route() };
        let refused = settings::fetch_refused(ui, settings::route_key(route)).filter(|_| refresh);
        page.error = refused.unwrap_or_default().into();
        if refused.is_some() { return kind.show(&state, ui) }
        page.loading = true;
        kind.show(&state, ui);
        let (mut settings, data, updates) = (settings::snapshot(ui), self.data.clone(), self.updates.clone());
        set_dns(&mut settings, ui);
        self.launch(async move {
            let event = match kind {
                Kind::Argo => Event::Argo(load_argo(settings, &data, refresh).await.map(ArgoList::new)),
                Kind::Psiphon => Event::Psiphon(psiphon::servers(&settings, &data, refresh).await),
            };
            let _ = updates.send(event);
        });
    }

    /// `one`: a server alone, or a country's of Psiphon's.
    fn test(&self, ui: &AppWindow, kind: Kind, one: Option<String>) {
        let mut state = self.state.borrow_mut();
        let (a, p) = (&state.a, &state.p);
        if a.busy() || p.busy() || ui.get_state() != "off" { return }
        let remote = state.argo.as_ref().map(|list| list.remote.clone());
        let ids = match kind {
            Kind::Argo => {
                let mut ids: Vec<_> = state.argo_ids(ui).iter()
                    .filter(|id| one.as_ref().is_none_or(|one| one == *id)).cloned().collect();
                ids.sort_unstable();
                ids
            }
            Kind::Psiphon => {
                let (region, protocol) = psiphon_filters(ui);
                let shown = Shown { region, protocol, pinned: "", hide_failed: false };
                state.psiphon.iter().filter(|s| shown.takes(s) && one.as_ref().is_none_or(|one| [&s.ip, &s.region].contains(&one)))
                    .filter(|s| s.ip.parse::<std::net::IpAddr>().is_ok()).map(|s| s.ip.clone()).collect()
            }
        };
        if ids.is_empty() { return }
        let (sender, stop) = tokio::sync::oneshot::channel();
        let page = kind.page(&mut state);
        page.total = ids.len();
        page.testing = ids.iter().cloned().collect();
        if one.is_none() { page.tests.clear(); }
        page.cancel = Some(sender);
        page.running = true;
        page.error.clear();
        if matches!(kind, Kind::Argo) && one.is_some() {
            state.update_argo_results(ui, &ids);
        } else {
            kind.show(&state, ui);
        }
        let mut settings = settings::snapshot(ui);
        psiphon::with_list(&mut settings, &self.data);
        let (settings, updates) = (Arc::new(settings), self.updates.clone());
        self.launch(async move {
            let tests = ids.into_iter().map(|id| {
                let (settings, remote) = (settings.clone(), remote.clone());
                (id.clone(), async move {
                    match kind {
                        Kind::Argo => argo_test(&settings, remote.as_deref(), &id).await,
                        Kind::Psiphon => jiyu_net::url_test::psiphon_server(&settings, &id).await.map(|d| d.as_millis() as u64),
                    }
                })
            }).collect();
            let at_once = match kind { Kind::Argo => 1, Kind::Psiphon => 8 };
            let test = pings::all(tests, at_once, |id, result| { let _ = updates.send(Event::Tested(kind, id, result)); });
            tokio::select! { _ = stop => {}, _ = test => {} }
            let _ = updates.send(Event::End(kind));
        });
    }

    fn stop(&self, kind: Kind) {
        let mut state = self.state.borrow_mut();
        let page = kind.page(&mut state);
        if let Some(cancel) = page.cancel.take() {
            let _ = cancel.send(());
        }
    }

    pub(crate) fn show(&self, ui: &AppWindow) {
        let state = self.state.borrow();
        state.show_argo(ui);
        state.show_psiphon(ui);
    }

    pub(crate) fn preferred(&self) -> Vec<String> {
        let state = self.state.borrow();
        let mut passed: Vec<_> = state.a.tests.iter().filter_map(|(id, result)| result.as_ref().ok().map(|ms| (*ms, id))).collect();
        passed.sort_unstable();
        passed.into_iter().map(|(_, id)| id.clone()).collect()
    }
}

fn set_dns(settings: &mut Value, ui: &AppWindow) {
    settings["direct-dns-address"] = ui.get_android_domestic_dns().to_string().into();
    settings["remote-dns-address"] = ui.get_android_dns().to_string().into();
}

async fn load_argo(mut settings: Value, data: &Path, refresh: bool) -> Result<Remote, String> {
    let files = builtin::argo_files(data);
    let current = std::fs::read_to_string(&files.list).ok().and_then(|body| Remote::parse(&body).ok());
    if !refresh && let Some(current) = current { return Ok(current) }
    let route = settings["argo"]["fetch"]["mode"].as_str().unwrap_or_default().to_owned();
    crate::tunnels::for_route(&mut settings, &route, data)?;
    argo::fetch(&settings, &route, &files.warp, 1, &files.list).await
}

async fn argo_test(settings: &Value, remote: Option<&Remote>, id: &str) -> Result<u64, String> {
    let remote = remote.ok_or("Get the Argo server list first.")?;
    let options = Options::from_settings(settings)?;
    argo::delay(&options, &builtin::argo_reach(settings)?, remote, id, settings::test_url(settings)?)
        .await.map(|d| d.as_millis() as u64)
}

pub(crate) fn bind(ui: &AppWindow, data: &Path) -> (Lists, slint::Timer) {
    let (updates, rx) = std::sync::mpsc::channel();
    let lists = Lists { data: data.to_owned(), state: Rc::default(), updates };
    ui.set_argo_servers(ModelRc::from(lists.state.borrow().argo_rows.clone()));
    ui.set_android_argo_servers_ready(true);
    ui.on_argo_open({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.load(&ui, Kind::Argo, false); }
    }});
    ui.on_argo_get_list({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.load(&ui, Kind::Argo, true); }
    }});
    ui.on_psiphon_open({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.load(&ui, Kind::Psiphon, false); }
    }});
    ui.on_psiphon_get_list({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.load(&ui, Kind::Psiphon, true); }
    }});
    ui.on_argo_test({ let (weak, lists) = (ui.as_weak(), lists.clone()); move |id| {
        if let Some(ui) = weak.upgrade() { lists.test(&ui, Kind::Argo, Some(id.into())); }
    }});
    ui.on_argo_test_all({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.test(&ui, Kind::Argo, None); }
    }});
    ui.on_psiphon_test({ let (weak, lists) = (ui.as_weak(), lists.clone()); move |of| {
        if let Some(ui) = weak.upgrade() { lists.test(&ui, Kind::Psiphon, Some(of.into()).filter(|of: &String| !of.is_empty())); }
    }});
    ui.on_psiphon_toggle({ let (weak, lists) = (ui.as_weak(), lists.clone()); move |country| {
        let mut state = lists.state.borrow_mut();
        if !state.toggled.remove(country.as_str()) { state.toggled.insert(country.into()); }
        if let Some(ui) = weak.upgrade() { state.show_psiphon(&ui); }
    }});
    ui.on_argo_stop({ let lists = lists.clone(); move || lists.stop(Kind::Argo) });
    ui.on_psiphon_stop({ let lists = lists.clone(); move || lists.stop(Kind::Psiphon) });
    ui.on_argo_filter({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.state.borrow().show_argo(&ui); }
    }});
    ui.on_psiphon_filter({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        if let Some(ui) = weak.upgrade() { lists.state.borrow().show_psiphon(&ui); }
    }});
    ui.on_argo_pick({ let weak = ui.as_weak(); move |id| {
        if let Some(ui) = weak.upgrade() { ui.set_argo_picked(id); ui.invoke_settings_changed(); }
    }});
    ui.on_psiphon_pin({ let (weak, lists) = (ui.as_weak(), lists.clone()); move |id| {
        {
            // its country is open by itself now
            let state = &mut *lists.state.borrow_mut();
            if let Some(server) = state.psiphon.iter().find(|s| s.ip == id.as_str()) { state.toggled.remove(&server.region); }
        }
        if let Some(ui) = weak.upgrade() { ui.set_psiphon_pinned(id); ui.invoke_settings_changed(); }
    }});
    ui.on_psiphon_clear({ let (weak, lists) = (ui.as_weak(), lists.clone()); move || {
        let mut state = lists.state.borrow_mut();
        state.p.tests.clear();
        if let Some(ui) = weak.upgrade() { state.show_psiphon(&ui); }
    }});
    let timer = slint::Timer::default();
    let (weak, state) = (ui.as_weak(), lists.state.clone());
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(300), move || {
        let Some(ui) = weak.upgrade() else { return };
        let mut show_argo = false;
        let mut show_psiphon = false;
        let mut tested_argo = Vec::new();
        let mut state = state.borrow_mut();
        while let Ok(event) = rx.try_recv() {
            match event {
                Event::Argo(result) => {
                    show_argo = true;
                    state.a.loading = false;
                    match result { Ok(list) => state.argo = Some(list), Err(e) => state.a.error = e }
                }
                Event::Psiphon(result) => {
                    show_psiphon = true;
                    state.p.loading = false;
                    match result { Ok(servers) => state.psiphon = servers, Err(e) => state.p.error = e }
                }
                Event::Tested(kind, id, result) => {
                    match kind {
                        Kind::Argo => tested_argo.push(id.clone()),
                        Kind::Psiphon => show_psiphon = true,
                    }
                    let page = kind.page(&mut state);
                    page.testing.remove(&id);
                    page.tests.insert(id, result);
                }
                Event::End(kind) => {
                    match kind {
                        Kind::Argo => show_argo = true,
                        Kind::Psiphon => show_psiphon = true,
                    }
                    let page = kind.page(&mut state);
                    page.cancel = None;
                    page.running = false;
                    page.testing.clear();
                }
            }
        }
        if show_argo {
            state.rank_argo();
            state.show_argo(&ui);
        } else if !tested_argo.is_empty() {
            state.update_argo_results(&ui, &tested_argo);
        }
        if show_psiphon { state.show_psiphon(&ui); }
    });
    lists.show(ui);
    (lists, timer)
}
