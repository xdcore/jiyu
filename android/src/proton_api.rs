use jiyu_net::{dns, fetch::{ROUTES, Route}, tls};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use crate::proton_client as api;
pub(crate) struct Mobile {
    pub route: Route,
    pub dns: Option<Arc<dns::Client>>,
    pub device: Option<String>,
}
pub(crate) mod messages {
    use serde::{Deserialize, Serialize};
    pub enum ProtonLoginState {
        ProtonLoginDone = 1,
        ProtonLoginCaptcha = 2,
        ProtonLoginTwoFactor = 3,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonSession {
        pub uid: String,
        pub access_token: String,
        pub refresh_token: String,
        pub android_device: String,
        pub android_model: String,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonLoginResponse {
        pub state: i32,
        pub session: Option<ProtonSession>,
        pub captcha_url: String,
        pub error_code: i32,
        pub error: String,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonPhysicalServer {
        pub id: String,
        pub entry_ip: String,
        pub domain: String,
        pub label: String,
        pub x25519_public_key: String,
        pub wireguard_tcp_ip: String,
        pub wireguard_tls_ip: String,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonServer {
        pub id: String,
        pub name: String,
        pub city: String,
        pub entry_country: String,
        pub exit_country: String,
        pub tier: i32,
        pub features: u64,
        pub physical_servers: Vec<ProtonPhysicalServer>,
        pub load: i32,
        pub score: f32,
        pub status: i32,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonServersResponse {
        pub session: Option<ProtonSession>,
        pub plan_name: String,
        pub max_tier: i32,
        pub servers: Vec<ProtonServer>,
        pub error_code: i32,
        pub error: String,
        pub wireguard_udp_ports: Vec<i32>,
        pub wireguard_tcp_ports: Vec<i32>,
        pub wireguard_tls_ports: Vec<i32>,
        pub loads_known: bool,
    }
    #[derive(Serialize, Deserialize, Clone, Default)]
    #[serde(default)]
    pub struct ProtonCertificateResponse {
        pub session: Option<ProtonSession>,
        pub key: String,
        pub wireguard_private_key: String,
        pub refresh_time: i64,
        pub expiration_time: i64,
        pub error_code: i32,
        pub error: String,
    }
}
#[derive(Clone)]
pub(crate) struct ApiRoute {
    pub mode: String,
    pub settings: Value,
    pub data: PathBuf,
}
impl ApiRoute {
    pub fn request(&self, action: &str, data: Value) -> Result<Value, String> {
        self.send(action, data).map_err(|e| format!("{}: {e}", self.label()))
    }
    fn label(&self) -> &'static str {
        match self.mode.as_str() {
            "warp" => "WARP WireGuard",
            "warp_masque" => "WARP MASQUE",
            mode => ROUTES.iter().find(|r| r.0 == mode).map_or("Direct", |r| r.1),
        }
    }
    fn send(&self, action: &str, data: Value) -> Result<Value, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let device = self.data.join("proton-api-warp.json");
        let mut settings = self.settings.clone();
        crate::tunnels::for_route(&mut settings, &self.mode, &self.data)?;
        let route = runtime.block_on(Route::open(&settings, &self.mode, &device))?;
        let dns = if matches!(route, Route::Direct(_)) {
            let [_, remote] = dns::Client::both(&self.settings, &dns::Ways::plain())?;
            Some(remote)
        } else {
            None
        };
        let text = |key: &str| data[key].as_str().unwrap_or_default();
        let session: Option<messages::ProtonSession> = serde_json::from_value(
                data["session"].clone(),
            )
            .map_err(|e| e.to_string())?;
        let device = if action == "login"
            && session.as_ref().is_some_and(|s| !s.android_device.is_empty())
        {
            let frame: Value = serde_json::from_str(text("device_frame"))
                .map_err(|_| "Invalid Android device frame.")?;
            Some(
                json!({ "Payload" : { "vpn-android-v4-challenge-0" : frame } })
                    .to_string(),
            )
        } else {
            None
        };
        let way = api::Way {
            hello: tls::hello(
                self.settings["tls-fingerprint"].as_str().unwrap_or("chrome"),
            ),
            mobile: Mobile { route, dns, device },
        };
        let session = session.as_ref();
        runtime
            .block_on(async {
                Ok(
                    match action {
                        "login" => {
                            json!(
                                api::login(text("username"), text("password"), session,
                                text("captcha_token"), way). await
                            )
                        }
                        "2fa" => {
                            json!(api::two_factor(session, text("code"), way). await)
                        }
                        "servers" => json!(api::servers(session, way). await),
                        "certificate" => {
                            json!(api::certificate(session, text("key"), way). await)
                        }
                        "logout" => {
                            api::logout(session, way).await?;
                            json!({})
                        }
                        _ => return Err("Unknown Proton request".into()),
                    },
                )
            })
    }
}
