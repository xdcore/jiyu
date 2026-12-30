//! The scan for a CDN's edges that Psiphon gets through, on the page of both apps: under the SNI that is set there, into the
//! list of IPs to connect through. And what else the page has for the protocol picked.

use jiyu_net::{argo, psiphon};
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;

/// Plenty for a connect, so the scan ends there.
const ENOUGH: usize = 20;

/// `settings`: the core's, with the server list the app got.
pub fn bind(ui: &AppWindow, settings: impl Fn() -> Value + 'static) {
    // dropped, the scan ends
    let running: Rc<RefCell<Option<oneshot::Sender<()>>>> = Default::default();
    ui.on_psiphon_scan({
        let (weak, running) = (ui.as_weak(), running.clone());
        move || {
            let ui = weak.unwrap();
            // a connect looks for addresses at a pace of its own: both at once are too many for a home router
            if ui.get_state() == "connecting" {
                return note(&ui, "Wait until the connect is over.", true);
            }
            let (stop, stopped) = oneshot::channel();
            *running.borrow_mut() = Some(stop);
            ui.set_psiphon_scanning(true);
            note(&ui, "Scanning…", false);
            let (weak, settings, cdn, before) = (weak.clone(), settings(), (ui.get_psiphon_cdn() - 1).max(0) as usize, ui.get_psiphon_edges().to_string());
            std::thread::spawn(move || run(&settings, cdn, &before, stopped, &weak));
        }
    });
    ui.on_psiphon_scan_stop(move || drop(running.borrow_mut().take()));
}

/// The CDNs, after Auto, with `name` the one.
pub fn show_cdn(ui: &AppWindow, name: &str) {
    ui.set_psiphon_cdn_labels(ModelRc::new(VecModel::from_iter(std::iter::once("Auto").chain(psiphon::CDNS.iter().map(|c| c.name)).map(SharedString::from))));
    ui.set_psiphon_cdn(psiphon::CDNS.iter().position(|c| c.name == name).map_or(0, |i| i as i32 + 1));
}

/// The one picked there; "" is Auto.
pub fn cdn(ui: &AppWindow) -> &'static str {
    usize::try_from(ui.get_psiphon_cdn() - 1).ok().and_then(|i| psiphon::CDNS.get(i)).map_or("", |c| c.name)
}

/// What the protocol picked has to choose: its ports, after Auto, with `port` the one, and whether a name.
pub fn show_choices(ui: &AppWindow, protocol: &str, port: u16) {
    let ports = psiphon::ports(protocol);
    let labels = ports.iter().map(|(port, n)| format!("{port}  ({n} server{})", if *n == 1 { "" } else { "s" }).into());
    ui.set_psiphon_port_labels(ModelRc::new(VecModel::from_iter(std::iter::once(SharedString::from("Auto")).chain(labels))));
    ui.set_psiphon_takes_name(psiphon::takes_name(protocol));
    ui.set_psiphon_port(ports.iter().position(|p| p.0 == port).map_or(0, |i| i as i32 + 1));
}

/// The port picked there; 0 is Auto.
pub fn port(ui: &AppWindow, protocol: &str) -> u16 {
    usize::try_from(ui.get_psiphon_port() - 1).ok().and_then(|i| psiphon::ports(protocol).get(i)).map_or(0, |p| p.0)
}

fn note(ui: &AppWindow, text: &str, failed: bool) {
    ui.set_psiphon_scan_note(text.into());
    ui.set_psiphon_scan_failed(failed);
}

/// The list with what was found on top, the fastest first, and nothing of it twice.
fn merged(before: &str, found: &[(IpAddr, Duration)]) -> String {
    let mut found = found.to_vec();
    found.sort_by_key(|f| f.1);
    let new = found.iter().map(|(ip, took)| format!("{ip}  # {} ms", took.as_millis()));
    let is_new = |line: &str| found.iter().any(|(ip, _)| Some(ip.to_string().as_str()) == line.split('#').next().map(str::trim));
    new.chain(before.lines().filter(|l| !l.trim().is_empty() && !is_new(l)).map(String::from)).collect::<Vec<_>>().join("\n")
}

/// Scans until enough are found or the stop, on this thread: each that is found is in the list, and saved, at once.
fn run(settings: &Value, cdn: usize, before: &str, stopped: oneshot::Receiver<()>, weak: &slint::Weak<AppWindow>) {
    let (state, enough) = (RefCell::new((0, Vec::new(), Instant::now())), Notify::new());
    let said = |looked: usize, found: usize| format!("{looked} tried · {found} working");
    let told = |ip, took: Option<Duration>| {
        let (looked, found, last) = &mut *state.borrow_mut();
        match took {
            // the ranges overlap: one may come up again
            Some(took) if found.iter().all(|f: &(IpAddr, Duration)| f.0 != ip) => {
                found.push((ip, took));
                let list = merged(before, found);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_psiphon_edges(list.into());
                    ui.invoke_settings_changed();
                });
                if found.len() >= ENOUGH {
                    enough.notify_one();
                }
            }
            Some(_) => {}
            None => *looked += 1,
        }
        if took.is_some() || last.elapsed() > Duration::from_secs(1) {
            *last = Instant::now();
            let text = said(*looked, found.len());
            let _ = weak.upgrade_in_event_loop(move |ui| note(&ui, &text, false));
        }
    };
    let ways = argo::past_tunnel();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let end = runtime.map_err(|e| e.to_string()).and_then(|r| {
        r.block_on(async {
            tokio::select! {
                end = psiphon::scan(settings, cdn, ways, told) => end.map(|()| "Done"),
                () = enough.notified() => Ok("Done"),
                _ = stopped => Ok("Stopped"),
            }
        })
    });
    let (looked, found) = (state.borrow().0, state.borrow().1.len());
    let (text, failed) = end.map_or_else(|e| (format!("{e}."), true), |how| (format!("{how}. {}.", said(looked, found)), false));
    let _ = weak.upgrade_in_event_loop(move |ui| {
        ui.set_psiphon_scanning(false);
        note(&ui, &text, failed);
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_is_found_comes_first_and_once() {
        let found = [("2.16.0.9".parse().unwrap(), super::Duration::from_millis(900)), ("2.16.0.1".parse().unwrap(), super::Duration::from_millis(400))];
        let list = super::merged("23.1.0.0/24, 23.2.0.0/24\n\n2.16.0.9  # 700 ms\n", &found);
        assert_eq!(list, "2.16.0.1  # 400 ms\n2.16.0.9  # 900 ms\n23.1.0.0/24, 23.2.0.0/24");
        assert_eq!(super::merged("", &[]), "");
    }
}
