//! Settings > Net tools > CDN scanner, of both apps: where the sites behind a CDN are reached (jiyu_net::cdn).

use crate::resolvers::time;
use jiyu_net::cdn::{CDNS, Event, Found, Outcome, PORTS, addresses, names, scan};
use jiyu_net::dns::Client;
use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, CdnRow, PortTick};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, CdnRow, PortTick};

/// `settings`: the engine's, for the DNS servers and the fingerprint.
pub fn bind(ui: &AppWindow, settings: impl Fn() -> Result<Value, String> + 'static) {
    ui.set_cdn_labels(ModelRc::new(VecModel::from_iter(std::iter::once("All").chain(CDNS.iter().map(|c| c.0)).map(SharedString::from))));
    let ports = Rc::new(VecModel::from_iter(PORTS.iter().map(|p| PortTick { label: p.to_string().into(), on: true })));
    ui.set_cdn_ports(ports.clone().into());
    ui.set_cdn_found(ModelRc::new(VecModel::default()));
    ui.on_cdn_port_toggled({
        let ports = ports.clone();
        move |i, on| {
            if let Some(port) = ports.row_data(i as usize) {
                ports.set_row_data(i as usize, PortTick { on, ..port });
            }
        }
    });
    // dropped, the scan ends
    let running: Rc<RefCell<Option<oneshot::Sender<()>>>> = Default::default();
    let force = Arc::<Notify>::default();
    ui.on_cdn_scan({
        let (weak, running, force) = (ui.as_weak(), running.clone(), force.clone());
        move || {
            let ui = weak.unwrap();
            let ticked: Vec<u16> = PORTS.iter().zip(ports.iter()).filter(|p| p.1.on).map(|p| *p.0).collect();
            if ticked.is_empty() {
                return note(&ui, "Tick a port to try.", true);
            }
            let settings = match settings() {
                Ok(settings) => settings,
                Err(e) => return note(&ui, &e, true),
            };
            let (stop, stopped) = oneshot::channel();
            *running.borrow_mut() = Some(stop);
            ui.set_cdn_scanning(true);
            ui.set_cdn_progress(0.0);
            show(&ui, &[]);
            note(&ui, "Scanning…", false);
            let (weak, force, cdn) = (weak.clone(), force.clone(), usize::try_from(ui.get_cdn_index() - 1).ok());
            std::thread::spawn(move || run(&settings, &names(cdn), &ticked, &force, stopped, &weak));
        }
    });
    // who waits hears it, and nobody later
    ui.on_cdn_go_on(move || force.notify_waiters());
    ui.on_cdn_stop(move || drop(running.borrow_mut().take()));
    ui.on_cdn_list({
        let weak = ui.as_weak();
        move || weak.unwrap().get_cdn_found().iter().map(|r| format!("{}  {}  {}  {}\n", r.name, r.ip, r.ports, r.took)).collect::<String>().into()
    });
}

fn note(ui: &AppWindow, text: &str, failed: bool) {
    ui.set_cdn_note(text.into());
    ui.set_cdn_failed(failed);
}

/// The same model refilled: a new one would scroll the list back to the top.
fn show(ui: &AppWindow, found: &[Found]) {
    let rows: Vec<_> = found.iter().map(|f| CdnRow {
        name: f.name.as_str().into(),
        ip: f.ip.to_string().into(),
        ports: f.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(" ").into(),
        took: format!("{} ms", f.took.as_millis()).into(),
    }).collect();
    if let Some(model) = ui.get_cdn_found().as_any().downcast_ref::<VecModel<CdnRow>>() {
        model.set_vec(rows);
    }
}

/// What came of the sites looked at so far.
#[derive(Default)]
struct Count {
    found: Vec<Found>,
    reached: usize,
    cut: usize,
    silent: usize,
    nameless: usize,
}

impl Count {
    fn add(&mut self, one: Outcome) {
        match one {
            Outcome::Reached(found) => {
                self.reached += 1;
                self.found.extend(found);
            }
            Outcome::Cut => self.cut += 1,
            Outcome::Silent => self.silent += 1,
            Outcome::NoAddress => self.nameless += 1,
        }
    }

    fn looked(&self) -> usize {
        self.reached + self.cut + self.silent + self.nameless
    }

    /// The end, in words.
    fn says(&self) -> String {
        let others = [(self.cut, "cut off in the TLS handshake"), (self.silent, "silent"), (self.nameless, "with no address by DNS")];
        let others: String = others.iter().filter(|o| o.0 > 0).map(|(n, what)| format!(", {n} {what}")).collect();
        format!("{} sites reached{others}.", self.reached)
    }
}

/// Scans until the end or the stop, on this thread: the page has what is found each second.
fn run(settings: &Value, names: &[(usize, &str)], ports: &[u16], force: &Notify, stopped: oneshot::Receiver<()>, weak: &slint::Weak<AppWindow>) {
    let (state, began) = (RefCell::new((Count::default(), Instant::now())), Instant::now());
    let tell = |event| {
        let (count, told) = &mut *state.borrow_mut();
        match event {
            Event::Site(one) => count.add(one),
            Event::Waiting(waits) => {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_cdn_waiting(waits);
                    note(&ui, if waits { "Your line seems to take no new connections: waiting until it does, then slower…" } else { "Scanning…" }, false);
                });
                return;
            }
        }
        if told.elapsed() < Duration::from_secs(1) {
            return;
        }
        *told = Instant::now();
        count.found.sort_by_key(|f| f.took);
        let (looked, found) = (count.looked(), count.found.clone());
        let left = began.elapsed().as_secs_f64() / looked as f64 * (names.len() - looked) as f64;
        // the first to end say little of the rest
        let left = if looked < 50 { String::new() } else { format!(" · {} left", time(left as u64)) };
        let text = format!("{looked} of {} sites · {} reached{left}", names.len(), count.reached);
        let part = looked as f32 / names.len() as f32;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_cdn_progress(part);
            // why nothing moves stays there till it does
            if !ui.get_cdn_waiting() {
                note(&ui, &text, false);
            }
            show(&ui, &found);
        });
    };
    let scanned = || {
        let ways = jiyu_net::argo::past_tunnel();
        let servers = Client::both(settings, &ways)?;
        let hello = jiyu_net::tls::hello(settings["tls-fingerprint"].as_str().unwrap_or(""));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        runtime.block_on(async {
            tokio::select! {
                () = scan(names, ports, |name| addresses(servers.clone(), name), &ways.tcp, hello, force, tell) => Ok("Done"),
                _ = stopped => Ok("Stopped"),
            }
        })
    };
    let end: Result<&str, String> = scanned();
    let (mut count, _) = state.into_inner();
    count.found.sort_by_key(|f| f.took);
    let failed = end.is_err();
    let text = end.map_or_else(|e| e, |how| format!("{how}. {}", count.says()));
    let _ = weak.upgrade_in_event_loop(move |ui| {
        ui.set_cdn_scanning(false);
        ui.set_cdn_waiting(false);
        note(&ui, &text, failed);
        show(&ui, &count.found);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_end_says() {
        let mut count = Count::default();
        let found = |ip: &str| Found { name: "a.test".into(), ip: ip.parse().unwrap(), ports: vec![443], took: Duration::ZERO };
        [Outcome::Reached(vec![found("5.5.5.5"), found("5.5.5.6")]), Outcome::Cut, Outcome::Cut, Outcome::NoAddress].map(|one| count.add(one));
        assert_eq!((count.says().as_str(), count.looked(), count.found.len()), ("1 sites reached, 2 cut off in the TLS handshake, 1 with no address by DNS.", 4, 2));
    }
}
