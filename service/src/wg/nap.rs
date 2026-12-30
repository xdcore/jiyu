//! A thread that wakes for each packet of a steady stream naps a little before it waits for the next, as a
//! network card holds its interrupts: what comes meanwhile is taken together, for much less CPU time.

use std::cell::Cell;
use std::time::{Duration, Instant};

/// Waits that follow each other sooner than this are a stream's: at some Mbit/s or more
const WITHIN: Duration = Duration::from_micros(500);
/// How many of them before the first nap: a page's few packets never wait
const STREAK: u32 = 32;
/// A nap: nothing beside the internet's own delays
const NAP: Duration = Duration::from_micros(150);
/// Work of this long had much to do at once already: a nap after it would only cost speed
const MUCH: Duration = Duration::from_micros(80);

thread_local! {
    static WOKE: Cell<Option<Instant>> = const { Cell::new(None) };
    static LAST: Cell<(Option<Instant>, u32)> = const { Cell::new((None, 0)) };
}

/// The streak a wait makes, `since` the last one and after `work`.
fn streak(since: Option<Duration>, work: Option<Duration>, before: u32) -> u32 {
    if since.is_some_and(|s| s < WITHIN) && work.is_some_and(|w| w < MUCH) { before.saturating_add(1) } else { 0 }
}

/// Called by a runtime's thread just before it waits.
pub fn before_wait() {
    let now = Instant::now();
    let (last, before) = LAST.get();
    let count = streak(last.map(|l| now - l), WOKE.get().map(|w| now - w), before);
    LAST.set((Some(now), count));
    // Windows sleeps no less than half a millisecond, which is a wait
    if count >= STREAK && cfg!(unix) {
        std::thread::sleep(NAP);
    }
}

/// Called by it just after.
pub fn after_wait() {
    WOKE.set(Some(Instant::now()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_stream_of_little_work_naps() {
        let us = |n| Some(Duration::from_micros(n));
        assert_eq!(streak(us(80), us(20), 5), 6);
        assert_eq!(streak(us(800), us(20), 50), 0, "a page now and then");
        assert_eq!(streak(us(200), us(150), 50), 0, "busy");
        assert_eq!(streak(None, None, 0), 0);
    }
}
