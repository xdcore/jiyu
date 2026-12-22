//! Home's URL test: what the profile picked, or each config of the list, would connect with, opened for the
//! test alone by this process (jiyu_net::url_test), or the connection itself while there is one.

use crate::pings::{self, Outcome};
use crate::{AppWindow, ArgoState, ProtonState, Target, configs, core, ready, store, target};
use jiyu_net::{go, url_test};
use serde_json::Value;
use slint::ComponentHandle;
use std::sync::{Arc, Mutex};
use tokio::task::AbortHandle;

/// Tests at once
const AT_ONCE: usize = 8;
/// The delay in ms of what the target connects with.
async fn delay(mut target: Target, proton: ProtonState) -> Outcome {
    ready(&mut target, &proton).await?;
    let settings: Value = serde_json::from_str(&target.settings.core_json(false)).map_err(|e| e.to_string())?;
    let config = core::Core::parsed(&target.content)?;
    if url_test::is_argo(&settings) && jiyu_net::argo::Options::from_settings(&settings)?.wants_root() {
        return core::service_delay(&settings, &config, "").await;
    }
    let data = store::data_dir();
    let module = go::Module { program: core::psiphon_path(), data: data.join("working"), past: None };
    std::fs::create_dir_all(&module.data).map_err(|e| format!("{}: {e}", module.data.display()))?;
    url_test::delay(&settings, &config, &data, Some(module.psiphon(&settings))).await.map(ms)
}

fn ms(delay: std::time::Duration) -> u64 {
    (delay.as_millis() as u64).max(1)
}

/// The delay of the connection there is.
async fn connected(target: Target) -> Outcome {
    let settings: Value = serde_json::from_str(&target.settings.core_json(false)).map_err(|e| e.to_string())?;
    let i = &target.settings.inbound;
    if i.vpn() {
        return url_test::direct(&settings).await.map(ms);
    }
    let password = (i.local_proxy_auth && i.mode != "system-proxy").then_some(i.secret.as_str());
    url_test::local(&settings, i.mixed_port, password).await.map(ms)
}

pub fn callbacks(ui: &AppWindow, settings: &Arc<Mutex<store::Settings>>, profiles: &Arc<Mutex<store::Profiles>>, argo: &ArgoState, proton: &ProtonState) {
    let under_way: Arc<Mutex<Option<AbortHandle>>> = Arc::default();
    // the configs of the list with these places, or what Home has picked
    let start = {
        let (weak, settings, profiles, argo, proton, under_way) = (ui.as_weak(), settings.clone(), profiles.clone(), argo.clone(), proton.clone(), under_way.clone());
        Arc::new(move |of: Option<Vec<usize>>| {
            let ui = weak.unwrap();
            let live = ui.get_state() == "on";
            let (p, s) = (profiles.lock().unwrap(), settings.lock().unwrap().clone());
            let tests = argo.lock().unwrap().tests.clone();
            let targets: Result<Vec<(String, Target)>, String> = match &of {
                None => target(&p, s, &tests, None).map(|t| vec![(crate::picked_key(&p), t)]),
                Some(places) => p.items.get(p.selected).map_or(Ok(vec![]), |item| {
                    let entries = configs::entries(&item.parsed);
                    let mut keys = std::collections::HashSet::new();
                    places.iter().filter_map(|&i| entries.get(i)).filter(|&&e| keys.insert(configs::key(&item.parsed, e))).map(|&e| {
                        let content = configs::single(&item.parsed, e).to_string();
                        Ok((configs::key(&item.parsed, e), target(&p, s.clone(), &tests, Some(content))?))
                    }).collect()
                }),
            };
            drop(p);
            let targets = match targets {
                Ok(targets) => targets,
                Err(e) => return ui.set_message(e.into()),
            };
            let keys: Vec<String> = targets.iter().map(|t| t.0.clone()).collect();
            let run = pings::begin(&ui, &keys);
            let jobs = targets.into_iter().map(|(key, t)| {
                let proton = proton.clone();
                (key, async move { if live { connected(t).await } else { delay(t, proton).await } })
            }).collect();
            let weak = weak.clone();
            let task = tokio::spawn(async move {
                pings::all(jobs, AT_ONCE, |key, outcome| {
                    let _ = weak.upgrade_in_event_loop(move |ui| pings::took(&ui, run, &key, outcome));
                })
                .await;
                let _ = weak.upgrade_in_event_loop(move |ui| pings::over(&ui, run));
            });
            if let Some(before) = under_way.lock().unwrap().replace(task.abort_handle()) {
                before.abort();
            }
        })
    };
    ui.on_ping_selected({
        let start = start.clone();
        move || start(None)
    });
    ui.on_ping_config({
        let start = start.clone();
        move |i| start(Some(vec![i.max(0) as usize]))
    });
    ui.on_ping_all({
        let weak = ui.as_weak();
        move || {
            use slint::Model;
            start(Some((0..weak.unwrap().get_configs().row_count()).collect()))
        }
    });
    ui.on_ping_stop({
        let weak = ui.as_weak();
        move || {
            if let Some(task) = under_way.lock().unwrap().take() {
                task.abort();
            }
            pings::stop(&weak.unwrap());
        }
    });
}
