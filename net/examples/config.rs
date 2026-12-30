//! What a connect does with a config, by hand: one of any format on stdin, read as an import reads it, and each entry
//! opened as a connect opens it and asked for a page three times, or every 10 s for FOR= seconds. PAST_TUNNEL=1: past a VPN
//! that runs; SETTINGS: the app's, in JSON; READ=1: read alone, and what was read.

use jiyu_net::{argo, chain, config, dns, https, import, tls};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const SITE: &str = "https://one.one.one.one/cdn-cgi/trace";

/// `content`: the entry, with what it goes through.
async fn open(settings: &Value, entry: &Value, content: String) -> Result<String, String> {
    chain::supported(&content, settings)?;
    if std::env::var_os("READ").is_some() {
        return Ok(entry.to_string());
    }
    let ways = match std::env::var_os("PAST_TUNNEL") {
        Some(_) => argo::past_tunnel(),
        None => dns::Ways::plain(),
    };
    let began = Instant::now();
    let log: chain::Log = std::sync::Arc::new(|_, says| eprintln!("{says}"));
    let plan = chain::Plan::single(settings, &content);
    let opening = chain::Chain::open(&plan, ways, std::path::Path::new(""), log);
    let chain = tokio::time::timeout(Duration::from_secs(60), opening).await.map_err(|_| "it does not open in 60 s")??;
    let mut says = format!("open in {} ms, requests", began.elapsed().as_millis());
    let times = std::env::var("FOR").ok().and_then(|s| s.parse::<u64>().ok()).map(|s| s / 10);
    for i in 0..times.unwrap_or(3) {
        if i > 0 && times.is_some() {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        let (began, (ours, theirs)) = (Instant::now(), tokio::io::duplex(64 << 10));
        let carried = chain.exit.tcp(theirs, "1.1.1.1:443".parse().unwrap());
        let (ten, once) = (Duration::from_secs(10), Default::default());
        let asked = https::delay_on(ours, SITE, tls::hello("chrome"), (ten, ten), &once);
        let answered = async { tokio::select! { biased; Err(e) = carried => Err(e.to_string()), r = asked => r } };
        match tokio::time::timeout(2 * ten, answered).await {
            Ok(Ok(delay)) => says += &format!(" {} ms (with its handshakes {}),", delay.as_millis(), began.elapsed().as_millis()),
            Ok(Err(e)) => says += &format!(" failed ({e}),"),
            Err(_) => says += " unanswered,",
        }
    }
    Ok(says.trim_end_matches(',').into())
}

#[tokio::main]
async fn main() {
    let input = std::io::read_to_string(std::io::stdin()).unwrap();
    let settings = std::env::var("SETTINGS").map_or_else(|_| json!({}), |s| serde_json::from_str(&s).expect("SETTINGS"));
    let read = import::parse(&input).unwrap_or_else(|e| panic!("not read: {e}"));
    for list in ["outbounds", "endpoints"] {
        for entry in read[list].as_array().into_iter().flatten() {
            let said = open(&settings, entry, config::single(&read, list, entry).to_string()).await.unwrap_or_else(|e| format!("no: {e}"));
            println!("{} {}: {said}", entry["type"].as_str().unwrap_or("?"), entry["tag"].as_str().unwrap_or("?"));
        }
    }
}
