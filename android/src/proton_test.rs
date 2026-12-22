//! Test physical peers together so logical locations sharing a WireGuard key
//! cannot invalidate one another's handshakes.
use serde_json::Value;

#[derive(Default)]
struct Location {
    id: String,
    remaining: usize,
    best: Option<u32>,
}

impl Location {
    // A peer can report several successes, but only one final failure.
    fn update(&mut self, ms: Option<u32>) -> bool {
        if let Some(ms) = ms {
            if self.best.is_some_and(|best| best <= ms) {
                return false;
            }
            self.best = Some(ms);
            true
        } else {
            self.remaining -= 1;
            self.remaining == 0 && self.best.is_none()
        }
    }
}

pub(crate) fn run(
    mut settings: Value,
    queue: Vec<(String, Value)>,
    mut report: impl FnMut(&str, Option<u32>),
) -> Result<(), String> {
    // Testing a location measures that server itself, independently of the active chain selection.
    settings["chain-status"] = "off".into();
    let mut peers = Vec::new();
    let mut owners = Vec::new();
    let mut locations = Vec::new();
    for (id, mut options) in queue {
        let entries = options["servers"].take();
        let Some(entries) = entries.as_array().filter(|v| !v.is_empty()) else {
            report(&id, None);
            continue;
        };
        if peers.is_empty() {
            settings["proton"] = options;
        }
        owners.extend(std::iter::repeat_n(locations.len(), entries.len()));
        locations.push(Location { id, remaining: entries.len(), best: None });
        peers.extend_from_slice(entries);
    }
    if peers.is_empty() {
        return Err("No Proton server has an entry for this protocol.".into());
    }
    settings["proton"]["servers"] = Value::Array(peers);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|e| format!("Could not start the Proton test: {e}"))?;
    let (_, error) = runtime.block_on(jiyu_net::proton::test_progress(&settings, |index, tested| {
        let location = &mut locations[owners[index]];
        if location.update(tested.latency_ms) {
            report(&location.id, location.best);
        }
    }))?;
    if error.is_empty() { Ok(()) } else { Err(format!("Proton test: {error}")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_entries_are_reported_by_location_without_a_url_request() {
        use serde_json::json;
        let settings = json!({"connection-test-url": "bad URL", "remote-dns-address": "not an IP"});
        let mut results = Vec::new();
        let err = run(settings, vec![("empty".into(), json!({"servers": []}))], |id, ms| {
            results.push((id.to_owned(), ms));
        }).unwrap_err();
        assert!(err.contains("protocol"));
        assert_eq!(results, [("empty".into(), None)]);
    }

    #[test]
    fn first_success_wins_and_failures_wait_for_all_peers() {
        let mut location = Location { remaining: 3, ..Default::default() };
        assert!(!location.update(None));
        assert!(location.update(Some(80)));
        assert!(!location.update(None));
        assert!(!location.update(Some(90)));
        assert!(location.update(Some(35)));
        assert_eq!(location.best, Some(35));
        let mut down = Location { remaining: 2, ..Default::default() };
        assert!(!down.update(None));
        assert!(down.update(None));
        assert_eq!(down.best, None);
    }
}
