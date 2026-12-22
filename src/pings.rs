//! The URL tests on Home and in the config list, of both apps: what is under test and what came of it. A
//! result is kept by what was tested (a config's text, a built-in profile's key), so it outlives the list.

use slint::{Model, SharedString};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;

pub type Outcome = Result<u64, String>;

#[derive(Default)]
pub struct Pings {
    /// None while under test
    results: HashMap<String, Option<Outcome>>,
    /// what the config list shows, in its order, and what Home has picked
    rows: Vec<String>,
    picked: String,
    /// the run the results are taken of, how many it has and how many are done
    run: u64,
    total: usize,
    done: usize,
}

static PINGS: LazyLock<Mutex<Pings>> = LazyLock::new(Mutex::default);

pub fn shared() -> MutexGuard<'static, Pings> {
    PINGS.lock().unwrap_or_else(|e| e.into_inner())
}

impl Pings {
    /// Whether it is under test, worked or failed, for the row, and the row's text.
    pub fn row(&self, key: &str) -> (SharedString, SharedString) {
        match self.results.get(key) {
            None => ("".into(), "".into()),
            Some(None) => ("testing".into(), "…".into()),
            Some(Some(Ok(ms))) => ("ok".into(), format!("{ms} ms").into()),
            Some(Some(Err(_))) => ("fail".into(), "✗".into()),
        }
    }

    fn running(&self) -> bool {
        self.done < self.total
    }

    /// A new run of these: its number.
    fn begin(&mut self, keys: &[String]) -> u64 {
        self.end();
        (self.total, self.done) = (keys.len(), 0);
        self.results.extend(keys.iter().map(|k| (k.clone(), None)));
        self.run
    }

    /// The run is over, what it has not tested yet is as if it never was.
    fn end(&mut self) {
        self.run += 1;
        (self.total, self.done) = (0, 0);
        self.results.retain(|_, r| r.is_some());
    }

    /// Whether the result is one of the run there is.
    fn take(&mut self, run: u64, key: &str, outcome: Outcome) -> bool {
        let taken = run == self.run && self.running();
        if taken {
            self.results.insert(key.into(), Some(outcome));
            self.done += 1;
        }
        taken
    }
}

/// Home shows `picked` now, the config list `rows`.
pub fn show(ui: &AppWindow, rows: Vec<String>, picked: String) {
    let mut p = shared();
    (p.rows, p.picked) = (rows, picked);
    home(ui, &p);
}

fn home(ui: &AppWindow, p: &Pings) {
    let (state, text) = p.row(&p.picked);
    let text = match p.results.get(&p.picked) {
        Some(None) => "Testing…".into(),
        Some(Some(Ok(_))) => format!("URL test: {text}").into(),
        Some(Some(Err(e))) => format!("URL test failed: {e}").into(),
        None => text,
    };
    ui.set_ping_state(state);
    ui.set_ping_text(text);
    ui.set_ping_running(p.running());
    ui.set_ping_progress(if p.running() { format!("{}/{}", p.done, p.total) } else { String::new() }.into());
}

fn refresh(ui: &AppWindow, p: &Pings, keys: &[String]) {
    let model = ui.get_configs();
    for (i, key) in p.rows.iter().enumerate().filter(|(_, k)| keys.contains(k)) {
        if let Some(mut row) = model.row_data(i) {
            (row.ping_state, row.ping) = p.row(key);
            model.set_row_data(i, row);
        }
    }
    home(ui, p);
}

/// Starts a run of `keys`, shown as under test: its number, for `took`.
pub fn begin(ui: &AppWindow, keys: &[String]) -> u64 {
    let mut p = shared();
    let run = p.begin(keys);
    refresh(ui, &p, keys);
    run
}

/// A result of a run, shown when the run still is.
pub fn took(ui: &AppWindow, run: u64, key: &str, outcome: Outcome) {
    let mut p = shared();
    if p.take(run, key, outcome) {
        refresh(ui, &p, &[key.to_string()]);
    }
}

/// The run is done, a test of it that panicked too.
pub fn over(ui: &AppWindow, run: u64) {
    if shared().run == run {
        stop(ui);
    }
}

/// Ends the run there is.
pub fn stop(ui: &AppWindow) {
    let mut p = shared();
    let untested: Vec<String> = p.results.iter().filter(|r| r.1.is_none()).map(|r| r.0.clone()).collect();
    p.end();
    refresh(ui, &p, &untested);
}

/// Runs the tests, `at_once` at a time, telling each result; dropped, those under way end.
pub async fn all<T>(tests: Vec<(String, T)>, at_once: usize, told: impl Fn(String, Outcome))
where
    T: Future<Output = Outcome> + Send + 'static,
{
    let (mut tests, mut running) = (tests.into_iter(), tokio::task::JoinSet::new());
    loop {
        while running.len() < at_once && let Some((key, test)) = tests.next() {
            running.spawn(async move { (key, test.await) });
        }
        match running.join_next().await {
            Some(Ok((key, outcome))) => told(key, outcome),
            // a test that panicked has no result; the run goes on
            Some(Err(_)) => {}
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_is_shown_and_an_ended_one_is_not() {
        let mut p = Pings::default();
        let first = p.begin(&["a".into(), "b".into()]);
        assert_eq!(p.row("a").0, "testing");
        assert!(p.take(first, "a", Ok(42)) && p.running());
        assert_eq!((p.row("a").0.as_str(), p.row("a").1.as_str()), ("ok", "42 ms"));
        // stopped: what was not tested has no mark, what was keeps its own, and a late result is no one's
        p.end();
        assert_eq!((p.row("b").0.as_str(), p.row("a").0.as_str(), p.running()), ("", "ok", false));
        assert!(!p.take(first, "b", Ok(1)));
        let second = p.begin(&["b".into()]);
        assert!(p.take(second, "b", Err("no".into())) && !p.running());
        assert_eq!(p.row("b").0, "fail");
    }

    #[tokio::test]
    async fn no_more_than_asked_for_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NOW: AtomicUsize = AtomicUsize::new(0);
        let tests = (0..9).map(|i| {
            (i.to_string(), async move {
                assert!(NOW.fetch_add(1, Ordering::SeqCst) < 3);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                NOW.fetch_sub(1, Ordering::SeqCst);
                Ok(i)
            })
        });
        let got = Mutex::new(0);
        all(tests.collect(), 3, |key, outcome| {
            assert_eq!(key, outcome.unwrap().to_string());
            *got.lock().unwrap() += 1;
        })
        .await;
        assert_eq!(got.into_inner().unwrap(), 9);
    }
}
