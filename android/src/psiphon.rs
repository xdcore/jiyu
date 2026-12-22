use jiyu_net::tun::UdpFlow;
use serde_json::{Value, json};
use base64::Engine;
use jiyu_net::psiphon_options::{self, Server};
use std::{ffi::{CStr, CString, c_char, c_int, c_void}, net::SocketAddr, os::fd::AsRawFd, path::Path, sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UnixStream};

#[link(name = "jiyu_psiphon")]
unsafe extern "C" {
    fn jiyu_psiphon_list(data: *const u8, size: c_int) -> *mut c_char;
    fn jiyu_psiphon_start(config: *const c_char, handle: *mut i64) -> *mut c_char;
    fn jiyu_psiphon_status(handle: i64) -> c_int;
    fn jiyu_psiphon_dial(handle: i64, address: *const c_char, fd: c_int) -> c_int;
    fn jiyu_psiphon_stop(handle: i64);
    fn free(ptr: *mut c_void);
}

/// Its handle, and what it asks for names.
pub(crate) struct Psiphon(i64, #[allow(dead_code)] Option<jiyu_net::dns::Forwarder>);

impl Psiphon {
    pub(crate) async fn open(settings: &Value, data: &Path) -> Result<Arc<Self>, String> {
        let [direct, _] = crate::routing::dns_addresses(settings)?;
        let (dns, names) = direct.over_udp_alone().await?;
        let p = &settings["psiphon"];
        let mut out = json!({
            "type": "psiphon",
            "tag": "psiphon",
            "config": "hiddify",
            "data_directory": data.join("psiphon"),
            "client_platform": "Android",
            "dns_servers": [dns],
            "egress_region": p["egress_region"].as_str().unwrap_or_default(),
            "inproxy_personal_compartment_id": p["inproxy_personal_compartment_id"].as_str().unwrap_or_default(),
            "target_server": p["target_server"].as_str().unwrap_or_default(),
            "limit_tunnel_protocols": p["limit_tunnel_protocols"].as_array().cloned().unwrap_or_default(),
            "scanner": p["scanner"].as_object().cloned().unwrap_or_default(),
            "tls_fragment": psiphon_options::tls_fragment(settings),
        });
        if let Some(url) = settings["chain-upstream"].as_str() {
            out["upstream_proxy_url"] = url.into();
            out.as_object_mut().unwrap().remove("scanner");
        }
        if let Ok(list) = std::fs::read(data.join("psiphon_server_list")) {
            out["server_list"] = Value::from(base64::engine::general_purpose::STANDARD.encode(list));
        }
        let config = json!({
            "log": {"disabled": true},
            "outbounds": [out],
            "route": {"final": "psiphon"},
        });
        let config = CString::new(config.to_string()).map_err(|_| "Psiphon: invalid settings.")?;
        let mut handle = 0;
        // The call copies the C string; its error, if any, is allocated with C.CString.
        let error = unsafe { jiyu_psiphon_start(config.as_ptr(), &mut handle) };
        if !error.is_null() {
            let message = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
            unsafe { free(error.cast()) };
            return Err(format!("Psiphon: {message}"));
        }
        let session = Arc::new(Self(handle, names));
        tokio::time::timeout(Duration::from_secs(210), async {
            loop {
                // The Go instance remains alive while the session is held.
                match unsafe { jiyu_psiphon_status(handle) } {
                    1 => return Ok(session),
                    -1 => return Err("Psiphon: no tunnel could be established.".into()),
                    _ => tokio::time::sleep(Duration::from_millis(300)).await,
                }
            }
        }).await.map_err(|_| "Psiphon: no tunnel within 210 seconds.")?
    }

    pub(crate) async fn dial(&self, dst: SocketAddr) -> Result<UnixStream, String> {
        self.dial_name(&dst.to_string()).await
    }

    pub(crate) async fn dial_name(&self, dst: &str) -> Result<UnixStream, String> {
        let (mut us, peer) = UnixStream::pair().map_err(|e| e.to_string())?;
        let address = CString::new(dst).map_err(|_| "Psiphon: invalid destination.")?;
        // Go duplicates the peer fd synchronously and owns the duplicate.
        if unsafe { jiyu_psiphon_dial(self.0, address.as_ptr(), peer.as_raw_fd()) } != 0 {
            return Err("Psiphon: could not open a proxy stream.".into());
        }
        drop(peer);
        match tokio::time::timeout(Duration::from_secs(30), us.read_u8()).await {
            Ok(Ok(1)) => Ok(us),
            _ => Err("Psiphon: upstream connection failed.".into()),
        }
    }

    pub(crate) async fn udp(&self, mut flow: UdpFlow) {
        // The existing desktop outbound carries TCP. Send DNS over TCP on that same tunnel.
        if flow.dst.port() != 53 { return }
        let Ok(mut tcp) = self.dial(flow.dst).await else { return };
        while let Ok(Some(query)) = tokio::time::timeout(Duration::from_secs(60), flow.datagrams.recv()).await {
            let exchange = async {
                tcp.write_u16(query.len() as u16).await?;
                tcp.write_all(&query).await?;
                let mut reply = vec![0; tcp.read_u16().await?.into()];
                tcp.read_exact(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_secs(10), exchange).await else { return };
            if !flow.send(&reply) { return }
        }
    }
}

fn list_bytes(bytes: &[u8]) -> Result<Vec<Server>, String> {
    let size = c_int::try_from(bytes.len()).map_err(|_| "Psiphon: list is too large.")?;
    // The bridge copies the input and returns only verified entries.
    let data = unsafe { jiyu_psiphon_list(bytes.as_ptr(), size) };
    if data.is_null() {
        return Err("Psiphon: could not verify the server list.".into());
    }
    let entries = psiphon_options::server_entries(&unsafe { CStr::from_ptr(data) }.to_string_lossy());
    unsafe { free(data.cast()) };
    Ok(entries)
}

pub(crate) async fn servers(settings: &Value, data: &Path, refresh: bool) -> Result<Vec<Server>, String> {
    let file = data.join("psiphon_server_list");
    if !refresh {
        return list_bytes(&std::fs::read(file).unwrap_or_default());
    }
    let route = settings["psiphon"]["fetch-mode"].as_str().unwrap_or_default();
    let route = jiyu_net::fetch::Route::open(settings, route, &data.join("warp.json")).await?;
    let (status, _, bytes) = route.get(psiphon_options::LIST_URL, &[], Duration::from_secs(30)).await?;
    if status != 200 {
        return Err(format!("Psiphon: server list returned HTTP {status}."));
    }
    if bytes.is_empty() {
        return Err("Psiphon: the downloaded server list is empty.".into());
    }
    let servers = list_bytes(&bytes)?;
    let temporary = file.with_extension("tmp");
    std::fs::write(&temporary, bytes).and_then(|_| std::fs::rename(temporary, file))
        .map_err(|_| "Psiphon: could not save the server list.")?;
    Ok(servers)
}

impl Drop for Psiphon {
    fn drop(&mut self) {
        // All per-flow handles are Arc clones. Closing this one releases the Go engine once.
        unsafe { jiyu_psiphon_stop(self.0) };
    }
}

pub(crate) fn factory(settings: &Value, data: &Path) -> jiyu_net::chain::External {
    let (settings, data) = (settings.clone(), data.to_owned());
    Arc::new(move |upstream, region| {
        let (mut settings, data) = (settings.clone(), data.clone());
        Box::pin(async move {
            settings["chain-upstream"] = upstream.into();
            if let Some(region) = region {
                settings["psiphon"]["egress_region"] = region.into();
            }
            let psiphon = Psiphon::open(&settings, &data).await?;
            let dial: jiyu_net::mhr::Dial = Arc::new(move |dst| {
                let psiphon = psiphon.clone();
                Box::pin(async move {
                    let mut remote = psiphon.dial(dst).await.map_err(std::io::Error::other)?;
                    let (local, mut peer) = jiyu_net::chain::tcp_pair().await?;
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut peer, &mut remote).await;
                    });
                    Ok(local)
                })
            });
            Ok(dial)
        })
    })
}
