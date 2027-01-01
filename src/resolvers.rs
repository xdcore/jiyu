//! DNSTT's resolver bank and the scan that fills it, on the page of both apps.

use jiyu_net::resolvers::{Bank, DOMAIN, Event, FASTEST, RECORDS, Scan, Targets};
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::cell::RefCell;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, ResolverRow};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, ResolverRow};

type Shared = Arc<Mutex<Bank>>;

fn locked(bank: &Shared) -> MutexGuard<'_, Bank> {
    bank.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn bind(ui: &AppWindow, folder: &Path) {
    let bank: Shared = Arc::new(Mutex::new(Bank::load(folder)));
    show(ui, &locked(&bank));
    // dropped, the scan ends
    let running: std::rc::Rc<RefCell<Option<tokio::sync::oneshot::Sender<()>>>> = Default::default();
    ui.on_dnstt_scan({
        let (weak, bank, running) = (ui.as_weak(), bank.clone(), running.clone());
        move || {
            let ui = weak.unwrap();
            match planned(&ui, &locked(&bank)) {
                Ok(scan) => {
                    let (stop, stopped) = tokio::sync::oneshot::channel();
                    *running.borrow_mut() = Some(stop);
                    ui.set_dnstt_scanning(true);
                    ui.set_dnstt_progress(0.0);
                    note(&ui, "Checking the network…", false);
                    let (weak, bank) = (weak.clone(), bank.clone());
                    std::thread::spawn(move || run(scan, stopped, &weak, &bank));
                }
                Err(e) => note(&ui, &e, true),
            }
        }
    });
    ui.on_dnstt_stop(move || drop(running.borrow_mut().take()));
    ui.on_dnstt_remove({
        let (weak, bank) = (ui.as_weak(), bank.clone());
        move |ip| {
            let mut bank = locked(&bank);
            if let Ok(ip) = ip.parse() {
                bank.found.remove(&ip);
            }
            saved(&weak.unwrap(), &bank);
        }
    });
    ui.on_dnstt_clear({
        let weak = ui.as_weak();
        move || {
            let mut bank = locked(&bank);
            bank.found.clear();
            saved(&weak.unwrap(), &bank);
        }
    });
}

/// The records ticked on the page, in the order of `RECORDS`.
fn wanted(ui: &AppWindow) -> [bool; RECORDS.len()] {
    [ui.get_dnstt_txt(), ui.get_dnstt_a(), ui.get_dnstt_cname(), ui.get_dnstt_aaaa()]
}

/// The same for the settings, by name; "" is all of them.
pub fn ticked(ui: &AppWindow) -> String {
    let names: Vec<_> = RECORDS.iter().zip(wanted(ui)).filter(|r| r.1).map(|r| r.0.0).collect();
    match names.len() { 0 => "none".into(), n if n == RECORDS.len() => String::new(), _ => names.join(",") }
}

/// Ticks them as the settings have it.
pub fn tick(ui: &AppWindow, records: &str) {
    let on = |name: &str| records.is_empty() || records.split(',').any(|r| r == name);
    ui.set_dnstt_txt(on("txt"));
    ui.set_dnstt_a(on("a"));
    ui.set_dnstt_cname(on("cname"));
    ui.set_dnstt_aaaa(on("aaaa"));
}

/// The file the bank is saved in for other apps.
pub const EXPORT: &str = "jiyu-resolvers.txt";

/// The bank as every such app reads it: an address a line, the best first.
pub fn exported(folder: &Path) -> String {
    Bank::load(folder).sorted().iter().map(|r| format!("{}\n", r.ip)).collect()
}

fn note(ui: &AppWindow, text: &str, failed: bool) {
    ui.set_dnstt_note(text.into());
    ui.set_dnstt_failed(failed);
}

fn saved(ui: &AppWindow, bank: &Bank) {
    show(ui, bank);
    if let Err(e) = bank.save() {
        note(ui, &e, true);
    }
}

fn show(ui: &AppWindow, bank: &Bank) {
    let rows: Vec<_> = bank.sorted().iter().map(|r| ResolverRow {
        ip: r.ip.to_string().into(),
        detail: format!("{} ms · {}{}", r.ms, r.records().map(|r| r.0.to_uppercase()).collect::<Vec<_>>().join(" "), if r.large || !r.passes[0] { "" } else { " · small answers" }).into(),
    }).collect();
    // the same model refilled: a new one would scroll the list back to the top
    match ui.get_dnstt_bank().as_any().downcast_ref::<VecModel<ResolverRow>>() {
        Some(model) => model.set_vec(rows),
        None => ui.set_dnstt_bank(ModelRc::new(VecModel::from(rows))),
    }
}

/// The scan the page asks for.
fn planned(ui: &AppWindow, bank: &Bank) -> Result<Scan, String> {
    let number = |text: slint::SharedString, none: u64, what: &str| {
        let digits = text.replace([',', '_', ' '], "");
        if digits.is_empty() { Ok(none) } else { digits.parse().ok().filter(|&n| n > 0).ok_or(format!("{what}: write a number.")) }
    };
    let (targets, count, passes) = match ui.get_dnstt_mode() {
        0 => (Targets::iran(), number(ui.get_dnstt_count(), 1_000_000, "How many addresses")?, 1),
        1 => {
            let file = ui.get_dnstt_file();
            let text = std::fs::read(file.trim()).map_err(|e| if file.is_empty() { "Choose a file first.".into() } else { format!("{file}: {e}") })?;
            (Targets::parse(&String::from_utf8_lossy(&text)), u64::MAX, 2)
        }
        3 => (Targets::resolvers(), u64::MAX, 1),
        // a list is asked twice: one of its own lost on the way would be missed
        _ => (Targets::parse(&ui.get_dnstt_addresses()), u64::MAX, 2),
    };
    if targets.total == 0 {
        return Err("No IPv4 address in it.".into());
    }
    let records = wanted(ui);
    if !records.contains(&true) {
        return Err("Tick a record to look for.".into());
    }
    let domain = ui.get_dnstt_domain();
    Ok(Scan {
        records,
        targets,
        count,
        passes,
        most: number(ui.get_dnstt_most(), FASTEST.into(), "Speed limit")?.min(FASTEST.into()) as u32,
        domain: if domain.trim().is_empty() { DOMAIN.into() } else { domain.trim().into() },
        known: bank.sorted().iter().map(|r| r.ip).collect(),
    })
}

/// Scans until the end or the stop, on this thread: what it finds is in the bank, and saved, as it comes.
fn run(scan: Scan, stopped: tokio::sync::oneshot::Receiver<()>, weak: &slint::Weak<AppWindow>, bank: &Shared) {
    let (total, skipped, wanted) = (scan.total(), scan.targets.skipped, scan.records);
    let (mut asked, mut found, mut new, mut told) = (0, 0, false, Instant::now());
    let tell = |event| {
        let speed = match event {
            Event::Found(r) => {
                locked(bank).add(r, wanted);
                (found, new) = (found + 1, true);
                return;
            }
            Event::Asked(n, speed) => {
                asked = n;
                speed
            }
        };
        if told.elapsed() < Duration::from_secs(1) {
            return;
        }
        told = Instant::now();
        let text = format!("{asked} of {total} asked · {found} working · {speed} a second · {} left", time((total - asked) / u64::from(speed.max(1))));
        let (part, bank) = (asked as f32 / total as f32, std::mem::take(&mut new).then(|| bank.clone()));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_dnstt_progress(part);
            note(&ui, &text, false);
            if let Some(bank) = bank {
                saved(&ui, &locked(&bank));
            }
        });
    };
    let udp = jiyu_net::argo::past_tunnel().udp;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let end = runtime.map_err(|e| e.to_string()).and_then(|r| {
        r.block_on(async {
            tokio::select! {
                end = scan.run(&udp, tell) => end.map(|_| "Done"),
                _ = stopped => Ok("Stopped"),
            }
        })
    });
    let mut text = format!("{}. {asked} of {total} asked, {found} working.", end.as_ref().map_or_else(String::as_str, |s| s));
    if skipped > 0 {
        text += &format!(" Left out, no IPv4 address: {skipped}.");
    }
    let (failed, bank) = (end.is_err(), bank.clone());
    let _ = weak.upgrade_in_event_loop(move |ui| {
        ui.set_dnstt_scanning(false);
        note(&ui, &text, failed);
        saved(&ui, &locked(&bank));
    });
}

pub fn time(seconds: u64) -> String {
    match seconds {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_bank_for_other_apps() {
        let folder = std::env::temp_dir().join(format!("jiyu-export-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("resolver_bank.txt"), "5.1.1.1 90 small\n5.2.2.2 200 large txt,a\n5.3.3.3 60 large\n5.4.4.4 9 small a,cname\n").unwrap();
        assert_eq!(super::exported(&folder), "5.3.3.3\n5.2.2.2\n5.1.1.1\n5.4.4.4\n");
        std::fs::remove_dir_all(folder).unwrap();
    }
}
