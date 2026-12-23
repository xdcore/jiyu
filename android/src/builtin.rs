use crate::engine::{self, Carrier};
use crate::traffic::Tun;
use jiyu_net::argo::{self, Files, Options, Reach, Refused, Session};
use serde_json::Value;
use std::{cell::RefCell, future::Future, path::Path, sync::Arc, time::Duration};

#[cfg(target_os = "android")]
pub(crate) const PROFILES: [(&str, &str); 8] = [
    ("warp", "WARP"),
    ("psiphon", "Psiphon"),
    ("tor", "Tor"),
    ("proton", "Proton"),
    ("mhr", "MHR"),
    ("fragment", "Fragment"),
    ("dnstt", "DNSTT"),
    ("argo", "Argo"),
];
#[cfg(target_os = "android")]
pub(crate) const ARGO: usize = PROFILES.len() - 1;

const MINUTE: Duration = Duration::from_secs(60);
const KEEPALIVE: Duration = Duration::from_secs(15 * 60);

pub(crate) async fn argo<Ready: FnOnce()>(
    open_tun: impl FnOnce() -> Result<(Tun, Ready), String>,
    mtu: u16,
    data: &Path,
    settings: &Value,
    routing: Option<Arc<crate::routing::Routing>>,
    cancel: impl Future<Output = ()>,
) -> Result<(), String> {
    let options = Options::from_settings(settings)?;
    // VpnService keeps the app's bootstrap and upstream sockets outside its own TUN.
    let reach = argo_reach(settings)?;
    let files = argo_files(data);
    let mut cancel = std::pin::pin!(cancel);
    let session = tokio::select! {
        biased;
        _ = &mut cancel => return Ok(()),
        session = argo::connect(&options, &reach, &files) => session?,
    };
    let session = RefCell::new(session);
    let run = async {
        let (tun, ready) = open_tun()?;
        engine::run(tun, mtu, || Carrier::Argo(session.borrow().clone()), routing, ready).await
    };
    let result = tokio::select! {
        biased;
        _ = &mut cancel => Ok(()),
        result = run => result,
        result = maintain(&session, &options, &reach, &files) => result,
    };
    let _ = session.into_inner().say("disconnect", Duration::from_secs(3)).await;
    result
}

pub(crate) fn argo_reach(settings: &Value) -> Result<Reach, String> {
    let [direct, remote] = crate::routing::dns_addresses(settings)?;
    let servers = [remote, direct];
    Ok(Reach {
        dial: jiyu_net::mhr::plain_dial(),
        lookup: Arc::new(move |name| {
            let servers = servers.clone();
            Box::pin(async move { jiyu_net::dns::lookup(&servers, &name).await })
        }),
    })
}

pub(crate) fn argo_files(data: &Path) -> Files {
    Files { list: data.join("argo_server_list"), warp: data.join("warp.json") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    #[tokio::test]
    async fn cancelled_start_does_not_open_argo_or_report_connected() {
        let open_tun = || -> Result<(Tun, fn()), String> {
            panic!("cancelled Argo startup opened the VPN interface")
        };
        let result = argo(open_tun, 1500, Path::new(""), &Value::Null, None, ready(())).await;
        assert!(result.is_ok());
    }
}

async fn maintain(
    active: &RefCell<Arc<Session>>,
    options: &Options,
    reach: &Reach,
    files: &Files,
) -> Result<(), String> {
    let mut wait = MINUTE;
    let mut failures = 0;
    loop {
        tokio::time::sleep(wait).await;
        let session = active.borrow().clone();
        match session.say("keepalive", MINUTE).await {
            Ok(()) => {
                failures = 0;
                wait = KEEPALIVE;
            }
            Err(error) => {
                failures += 1;
                wait = MINUTE;
                if error == Refused::Session || failures >= 3 {
                    let next = argo::connect(options, reach, files).await?;
                    *active.borrow_mut() = next;
                    failures = 0;
                }
            }
        }
    }
}
