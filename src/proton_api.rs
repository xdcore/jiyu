//! Proton VPN API client shared by the desktop and Android apps. It uses
//! the session's platform identity and the API route selected in settings.

#[cfg(not(target_os = "android"))]
use crate::core::hcore::{
    ProtonCertificateResponse, ProtonLoginResponse, ProtonLoginState, ProtonPhysicalServer, ProtonServer, ProtonServersResponse, ProtonSession,
};
#[cfg(not(target_os = "android"))]
use crate::store::Settings;
#[cfg(target_os = "android")]
use crate::proton_api::messages::*;
#[cfg(not(target_os = "android"))]
use jiyu_net::fragment::Tricks;
use jiyu_net::tls::Hello;
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

const API: &str = "https://vpn-api.proton.me/";
const CLIENT_VERSION: &str = "5.1.10";
// shortcut: a fixed Windows 11 build, as the core sends; read a real one if Proton starts to check it
const USER_AGENT: &str = "ProtonVPN/5.1.10 (Microsoft Windows NT 10.0.26100.0; X64)";
const LOGICALS_PATH: &str = "vpn/v2/logicals?SignServer=Server.EntryIP,Server.Label&SecureCoreFilter=all&WithState=true\
&WithEntriesForProtocols=WireGuardUDP,WireGuardTCP,WireGuardTLS,OpenVPNUDP,OpenVPNTCP";
const REFRESH_PATH: &str = "auth/v4/refresh";
const CAPTCHA_URL: &str = "https://vpn-api.proton.me/core/v4/captcha?ForceWebMessaging=1&Token=";
const CODE_WRONG_PASSWORD: i32 = 8002;
/// not Proton's: the session is over and the user signs in again
const CODE_SESSION_OVER: i32 = 401;
const CODE_KEY_IN_USE: i32 = 2500;
const UDP_PORTS: [i32; 5] = [88, 1224, 51820, 500, 4500];
/// a filtered API answers nothing: each request gives up soon
const REQUEST_TIME: Duration = Duration::from_secs(20);
const MHR_TIME: Duration = Duration::from_secs(60);

/// How this module reaches Proton's API: the TLS's browser, and the TLS tricks' fragments on a direct
/// TCP, or WARP: a tunnel of the app's own (jiyu_net::warp_link) for the core's settings, over MASQUE
/// when the bool says so, or MHR: each call relayed by the user's Apps Script (its options, or why
/// MHR is not set up).
pub struct Way {
    #[cfg(target_os = "android")]
    pub mobile: crate::proton_api::Mobile,
    pub hello: &'static Hello,
    #[cfg(not(target_os = "android"))]
    pub tricks: Tricks,
    #[cfg(not(target_os = "android"))]
    pub warp: Option<(Value, bool)>,
    #[cfg(not(target_os = "android"))]
    pub mhr: Option<jiyu_net::mhr::Options>,
}

/// Select the Proton API transport from the app's settings. Session identity
/// comes from the saved session when the client sends the request.
#[cfg(not(target_os = "android"))]
pub fn way(settings: &Settings) -> Result<Way, String> {
    let fingerprint = if settings.tls_fingerprint.is_empty() { "chrome" } else { settings.tls_fingerprint.as_str() };
    let hello = jiyu_net::tls::hello(fingerprint);
    let config = || serde_json::from_str::<Value>(&settings.core_json(false)).map_err(|e| e.to_string());
    let route = settings.fetch_mode(&settings.proton.fetch_route);
    let (tricks, warp, mhr) = match route.as_str() {
        "" | "direct" => (Tricks::default(), None, None),
        "fragment" => (Tricks::from_settings(&config()?, true)?, None, None),
        "warp" | "warp_masque" => (Tricks::default(), Some((config()?, route == "warp_masque")), None),
        "mhr" => (Tricks::default(), None, Some(jiyu_net::mhr::Options::from_settings(&config()?)?)),
        _ => return Err(format!("Proton: unsupported API route {route:?}")),
    };
    Ok(Way { hello, tricks, warp, mhr })
}

enum Error {
    Proton { code: i32, message: String, captcha: Option<String> },
    Other(String),
}

impl Error {
    fn session_over() -> Self {
        Error::Proton { code: CODE_SESSION_OVER, message: "the session is over, sign in again".into(), captcha: None }
    }

    /// The code and message the app shows (the core's protonErrorOf).
    fn shown(&self) -> (i32, String) {
        match self {
            Error::Proton { code, message, .. } if message.is_empty() => (*code, format!("proton: code {code}")),
            Error::Proton { code, message, .. } => (*code, message.clone()),
            Error::Other(e) => (0, e.clone()),
        }
    }
}

/// A field by its name in any case, as Go's JSON reads it.
fn field<'a>(v: &'a Value, name: &str) -> &'a Value {
    v.get(name).or_else(|| v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)).unwrap_or(&Value::Null)
}

fn text(v: &Value, name: &str) -> String {
    field(v, name).as_str().unwrap_or("").to_string()
}

fn int(v: &Value, name: &str) -> i64 {
    field(v, name).as_i64().unwrap_or(0)
}

struct Client {
    way: Way,
    /// WARP's tunnel, opened at the first request that goes over it, for the client's calls
    #[cfg(not(target_os = "android"))]
    stack: tokio::sync::OnceCell<jiyu_net::stack::Stack>,
    /// MHR's relay, the same way
    #[cfg(not(target_os = "android"))]
    relay: tokio::sync::OnceCell<std::sync::Arc<jiyu_net::mhr::Relay>>,
    device: String,
    model: String,
    uid: String,
    access: String,
    refresh: String,
    /// a solved CAPTCHA, sent with each request while set
    human: String,
}

impl Client {
    fn new(session: Option<&ProtonSession>, way: Way) -> Self {
        let s = session.cloned().unwrap_or_default();
        Client { way,
            #[cfg(not(target_os = "android"))]
            stack: Default::default(),
            #[cfg(not(target_os = "android"))]
            relay: Default::default(),
            device: s.android_device, model: s.android_model, uid: s.uid, access: s.access_token, refresh: s.refresh_token, human: String::new() }
    }

    fn session(&self) -> ProtonSession {
        ProtonSession { android_device: self.device.clone(), android_model: self.model.clone(), uid: self.uid.clone(), access_token: self.access.clone(), refresh_token: self.refresh.clone(), ..Default::default() }
    }

    fn take_tokens(&mut self, v: &Value) {
        let uid = text(v, "UID");
        if !uid.is_empty() {
            self.uid = uid;
        }
        self.access = text(v, "AccessToken");
        self.refresh = text(v, "RefreshToken");
    }

    /// One request with BaseApiClient.GetUnauthorizedRequest's headers and the session's.
    async fn send(&self, method: &str, path: &str, payload: Option<&[u8]>, extra: &[(&str, String)]) -> Result<(u16, Vec<u8>), Error> {
        let mut headers: Vec<(&str, String)> = vec![
            ("x-pm-apiversion", "3".into()),
            ("x-pm-appversion", format!("windows-vpn@{CLIENT_VERSION}+X64")),
            ("x-pm-locale", "en-US".into()),
            ("user-agent", USER_AGENT.into()),
        ];
        if !self.device.is_empty() {
            headers = vec![
                ("x-pm-appversion", "android-vpn@5.22.3.0+apk".into()),
                ("x-pm-locale", "en".into()),
                ("user-agent", format!("ProtonVPN/5.22.3.0 ({})", self.device)),
                ("accept", "application/vnd.protonmail.v1+json".into()),
            ];
        }
        if !self.uid.is_empty() {
            headers.push(("x-pm-uid", self.uid.clone()));
            headers.push(("authorization", format!("Bearer {}", self.access)));
        }
        if !self.human.is_empty() {
            headers.push(("x-pm-human-verification-token-type", "captcha".into()));
            headers.push(("x-pm-human-verification-token", self.human.clone()));
        }
        if payload.is_some() {
            headers.push(("content-type", "application/json; charset=utf-8".into()));
        }
        headers.extend(extra.iter().cloned());
        let (url, body) = (format!("{API}{path}"), payload.map(<[u8]>::to_vec));
        #[cfg(target_os = "android")]
        {
            let request = jiyu_net::mhr::Request {
                url, method: method.into(), body: body.unwrap_or_default(),
                content_type: headers.iter().find(|(k,_)| *k == "content-type").map(|(_,v)|v.clone()).unwrap_or_default(),
                headers: headers.into_iter().map(|(k,v)|(k.to_owned(),v)).collect(),
            };
            let mobile = &self.way.mobile;
            let timeout = if matches!(mobile.route, jiyu_net::fetch::Route::Mhr(_)) { MHR_TIME } else { REQUEST_TIME };
            return mobile.route.https_request(request, self.way.hello, mobile.dns.as_deref(), timeout).await
                .map(|(code,_,body)|(code,body)).map_err(Error::Other);
        }
        #[cfg(not(target_os = "android"))]
        {
        if let Some(options) = &self.way.mhr {
            let relay = self.relay.get_or_init(|| async { jiyu_net::mhr::Relay::new(options.clone(), jiyu_net::mhr::plain_dial()) }).await;
            let content_type = headers.iter().find(|(n, _)| *n == "content-type").map_or(String::new(), |(_, v)| v.clone());
            let request = jiyu_net::mhr::Request {
                method: method.into(),
                url,
                headers: headers.iter().map(|(n, v)| (n.to_string(), v.clone())).collect(),
                body: body.unwrap_or_default(),
                content_type,
            };
            // a script run, and the front's scan before the first
            let answer = tokio::time::timeout(MHR_TIME, relay.fetch(request)).await.map_err(|_| Error::Other("proton: MHR: no answer in 60 s".into()))?;
            return answer.map(|a| (if a.status == 0 { 200 } else { a.status }, a.body)).map_err(|e| Error::Other(format!("proton: {e}")));
        }
        match &self.way.warp {
            None => jiyu_net::https::request(method, &url, &headers, body, REQUEST_TIME, self.way.hello, &self.way.tricks).await,
            Some((settings, masque)) => {
                let stack = self.stack.get_or_try_init(|| open_warp(settings, *masque)).await.map_err(|e| Error::Other(format!("proton: {e}")))?;
                jiyu_net::https::request_over(stack, method, &url, &headers, body, REQUEST_TIME, self.way.hello).await
            }
        }
        .map_err(|e| Error::Other(format!("proton: {e}")))
        }
    }

    /// One call: its answer's JSON (or a file's bytes: raw), an access token the API refuses refreshed
    /// once and the call sent again (UnauthorizedResponseHandler).
    async fn call_raw(&mut self, method: &str, path: &str, body: Option<String>, extra: &[(&str, String)], raw: bool) -> Result<Vec<u8>, Error> {
        let payload = body.map(String::into_bytes);
        let (mut status, mut data) = self.send(method, path, payload.as_deref(), extra).await?;
        if status == 401 && path != REFRESH_PATH && !self.refresh.is_empty() {
            Box::pin(self.refresh_tokens()).await?;
            (status, data) = self.send(method, path, payload.as_deref(), extra).await?;
        }
        if status == 401 {
            return Err(Error::session_over());
        }
        if raw && status == 200 {
            return Ok(data);
        }
        // the API says what went wrong in the body, whatever the HTTP status
        let base: Value = serde_json::from_slice(&data)
            .map_err(|_| Error::Other(format!("proton: HTTP {status}: {}", String::from_utf8_lossy(&data[..data.len().min(200)]))))?;
        let code = int(&base, "Code") as i32;
        if code != 1000 && code != 1001 {
            let details = field(&base, "Details");
            let token = text(details, "HumanVerificationToken");
            let methods = field(details, "HumanVerificationMethods").as_array().cloned().unwrap_or_default();
            let captcha = (!token.is_empty() && methods.iter().any(|m| m == "captcha")).then_some(token);
            return Err(Error::Proton { code, message: text(&base, "Error"), captcha });
        }
        Ok(data)
    }

    async fn call(&mut self, method: &str, path: &str, body: Option<String>, extra: &[(&str, String)]) -> Result<Value, Error> {
        let data = self.call_raw(method, path, body, extra, false).await?;
        Ok(serde_json::from_slice(&data).unwrap_or_default())
    }

    /// Renews the session's tokens (TokenClient.RefreshTokenAsync).
    async fn refresh_tokens(&mut self) -> Result<(), Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Refresh<'a> {
            refresh_token: &'a str,
            response_type: &'a str,
            grant_type: &'a str,
            #[serde(rename = "RedirectURI")]
            redirect_uri: &'a str,
        }
        let body = json(&Refresh { refresh_token: &self.refresh, response_type: "token", grant_type: "refresh_token", redirect_uri: "https://vpn-api.proton.me" });
        let body = if self.device.is_empty() { body } else {
            serde_json::json!({"UID":self.uid, "RefreshToken":self.refresh,"ResponseType":"token",
                "GrantType":"refresh_token","RedirectURI":"http://protonmail.ch"}).to_string()
        };
        match self.call("POST", REFRESH_PATH, Some(body), &[]).await {
            Ok(fresh) => {
                self.take_tokens(&fresh);
                Ok(())
            }
            // Proton refused the refresh token, as opposed to an unreachable network
            Err(Error::Proton { .. }) => Err(Error::session_over()),
            Err(e) => Err(e),
        }
    }

    /// Signs in as SrpAuthenticator.LoginUserAsync does: whether a second factor is wanted. A solved
    /// CAPTCHA goes with the one request that asked for it (HumanVerificationHandler).
    async fn login(&mut self, username: &str, password: &str, solved: &str) -> Result<bool, Error> {
        let mut solved = solved.to_string();
        #[cfg(target_os = "android")]
        let device = self.way.mobile.device.clone();
        #[cfg(not(target_os = "android"))]
        let device: Option<String> = None;
        if self.uid.is_empty() {
            // UnauthSessionManager.CreateIfDoesNotExistAsync
            let unauth = self.before("auth/v4/sessions", device.clone(), &mut solved).await?;
            self.take_tokens(&unauth);
        }
        if username.is_empty() && device.is_some() {
            self.human = solved;
            let guest = self.call("POST", "auth/v4/credentialless", device, &[]).await?;
            self.take_tokens(&guest);
            return Ok(false);
        }
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Info<'a> {
            username: &'a str,
            intent: &'a str,
        }
        let info = self.before("auth/v4/info", Some(json(&Info { username, intent: "Proton" })), &mut solved).await?;
        if text(&info, "Salt").is_empty() {
            return Err(Error::Proton { code: CODE_WRONG_PASSWORD, message: "incorrect login credentials".into(), captcha: None });
        }
        let proofs = jiyu_net::srp::proofs(int(&info, "Version"), password.as_bytes(), &text(&info, "Salt"), &text(&info, "Modulus"), &text(&info, "ServerEphemeral"))
            .map_err(|e| Error::Other(format!("proton: {e}")))?;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Auth<'a> {
            client_ephemeral: String,
            client_proof: String,
            #[serde(rename = "SRPSession")]
            srp_session: String,
            username: &'a str,
            #[serde(rename = "SSOResponseToken")]
            sso_response_token: Option<String>,
        }
        let body = json(&Auth {
            client_ephemeral: b64(&proofs.client_ephemeral),
            client_proof: b64(&proofs.client_proof),
            srp_session: text(&info, "SRPSession"),
            username,
            sso_response_token: None,
        });
        let body = if let Some(device) = device {
            let mut auth: Value = serde_json::from_str(&body).map_err(|e| Error::Other(e.to_string()))?;
            auth.as_object_mut().unwrap().remove("SSOResponseToken");
            auth["Payload"] = serde_json::from_str::<Value>(&device).map_err(|e| Error::Other(e.to_string()))?["Payload"].clone();
            auth.to_string()
        } else { body };
        self.human = solved;
        let answer = self.call("POST", "auth/v4", Some(body), &[]).await;
        self.human.clear();
        let answer = answer?;
        if text(&answer, "ServerProof") != b64(&proofs.expected_server_proof) {
            return Err(Error::Other("proton: the server's SRP proof is wrong".into()));
        }
        self.take_tokens(&answer);
        let enabled = int(field(&answer, "2FA"), "Enabled");
        match enabled {
            0 => Ok(false),
            // TYPE_2FA_TOTP
            e if e & 1 == 0 => Err(Error::Other("proton: the account's second factor is a security key only, which this app cannot use".into())),
            _ => Ok(true),
        }
    }

    /// A login call before the login itself: sent again with the solved CAPTCHA when it is the one
    /// that asks for it, which then goes with no other.
    async fn before(&mut self, path: &str, body: Option<String>, solved: &mut String) -> Result<Value, Error> {
        match self.call("POST", path, body.clone(), &[]).await {
            Err(Error::Proton { captcha: Some(_), .. }) if !solved.is_empty() => {
                self.human = std::mem::take(solved);
                let r = self.call("POST", path, body, &[]).await;
                self.human.clear();
                r
            }
            r => r,
        }
    }

    /// What the Windows app fetches once signed in, in its order, then the server list.
    async fn servers(&mut self) -> Result<ProtonServersResponse, Error> {
        let location = self.call("GET", "vpn/v1/location", None, &[]).await?;
        if self.device.is_empty() { self.call("GET", "core/v4/users", None, &[]).await?; }
        let vpn = self.call("GET", "vpn/v2", None, &[]).await?;
        if self.device.is_empty() { self.call("GET", "feature/v2/frontend", None, &[]).await?; }
        let mut header: Vec<(&str, String)> = Vec::new();
        for (name, key) in [("x-pm-country", "Country"), ("x-pm-netzone", "IP")] {
            let value = text(&location, key);
            if !value.is_empty() {
                header.push((name, value));
            }
        }
        let config = self.call("GET", "vpn/v2/clientconfig", None, &header).await?;
        header.push(("x-pm-response-truncation-permitted", "true".into()));
        let logicals_path = if self.device.is_empty() { LOGICALS_PATH } else {
            "vpn/v2/logicals?WithEntriesForProtocols=WireGuardUDP%2CWireGuardTCP%2CWireGuardTLS&WithState=true"
        };
        let list = self.call("GET", logicals_path, None, &header).await?;
        let (plan, max_tier) = (text(field(&vpn, "VPN"), "PlanName"), int(field(&vpn, "VPN"), "MaxTier"));
        let mut logicals: Vec<Value> = field(&list, "LogicalServers").as_array().cloned().unwrap_or_default();
        let mut loads_known = logicals.iter().any(|s| int(s, "Load") > 0);
        let status_id = text(&list, "StatusID");
        if !loads_known && !status_id.is_empty() {
            // ServerLoadsUpdater: the loads come in a file of their own
            if let Ok(file) = self.call_raw("GET", &format!("vpn/v2/status/{status_id}/binary"), None, &[], true).await {
                loads_known = apply_status(&mut logicals, &file);
            }
        }
        let wireguard = field(field(&config, "DefaultPorts"), "WireGuard");
        let ports = |name: &str| -> Vec<i32> { field(wireguard, name).as_array().into_iter().flatten().filter_map(|p| p.as_i64().map(|p| p as i32)).collect() };
        let mut response = ProtonServersResponse {
            plan_name: plan,
            max_tier: max_tier as i32,
            // never UDP 443, even when the account lists it
            wireguard_udp_ports: once_each([ports("UDP"), UDP_PORTS.to_vec()].concat()).into_iter().filter(|&p| p != 443).collect(),
            wireguard_tcp_ports: once_each([ports("TCP"), vec![443]].concat()),
            wireguard_tls_ports: once_each([ports("TLS"), vec![443]].concat()),
            loads_known,
            ..Default::default()
        };
        for s in logicals.iter().filter(|s| int(s, "Tier") <= max_tier) {
            let entry = |p: &Value, protocol: &str| text(field(field(p, "EntryPerProtocol"), protocol), "IPv4");
            response.servers.push(ProtonServer {
                id: text(s, "ID"),
                name: text(s, "Name"),
                city: text(s, "City"),
                entry_country: text(s, "EntryCountry"),
                exit_country: text(s, "ExitCountry"),
                tier: int(s, "Tier") as i32,
                features: field(s, "Features").as_u64().unwrap_or(0),
                load: int(s, "Load") as i32,
                score: field(s, "Score").as_f64().unwrap_or(0.0) as f32,
                status: int(s, "Status") as i32,
                physical_servers: field(s, "Servers")
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| ProtonPhysicalServer {
                        id: text(p, "ID"),
                        entry_ip: text(p, "EntryIP"),
                        domain: text(p, "Domain"),
                        label: text(p, "Label"),
                        x25519_public_key: text(p, "X25519PublicKey"),
                        wireguard_tcp_ip: entry(p, "WireGuardTCP"),
                        wireguard_tls_ip: entry(p, "WireGuardTLS"),
                    })
                    .collect(),
            });
        }
        Ok(response)
    }

    /// Has Proton certify the device's Ed25519 key (ConnectionCertificateManager), a new one when there is
    /// none, or when Proton refuses it as in use: refresh and expiration time, and the key's seed.
    async fn certificate(&mut self, seed: Option<[u8; 32]>) -> Result<(i64, i64, [u8; 32]), Error> {
        let mut seed = seed;
        for attempt in 0.. {
            let key = seed.unwrap_or_else(|| {
                let mut s = [0u8; 32];
                let _ = getrandom::fill(&mut s);
                s
            });
            let (mut public, mut private) = ([0u8; 32], [0u8; 64]);
            unsafe { btls_sys::ED25519_keypair_from_seed(public.as_mut_ptr(), private.as_mut_ptr(), key.as_ptr()) };
            // the PEM of PublicKey.Pem: CRLF, the base64 of its SubjectPublicKeyInfo on one line
            let der = [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &public].concat();
            let pem = format!("-----BEGIN PUBLIC KEY-----\r\n{}\r\n-----END PUBLIC KEY-----", base64::engine::general_purpose::STANDARD.encode(der));
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct Request<'a> {
                client_public_key: &'a str,
                client_public_key_mode: &'a str,
                device_name: &'a str,
                duration: Option<String>,
                mode: &'a str,
                features: [u8; 0],
            }
            let body = json(&Request { client_public_key: &pem, client_public_key_mode: "EC", device_name: &self.model, duration: None, mode: "session", features: [] });
            match self.call("POST", "vpn/v1/certificate", Some(body), &[]).await {
                Err(Error::Proton { code: CODE_KEY_IN_USE, .. }) if attempt == 0 => seed = None,
                Err(e) => return Err(e),
                Ok(answer) => return Ok((int(&answer, "RefreshTime"), int(&answer, "ExpirationTime"), key)),
            }
        }
        unreachable!()
    }
}

/// A body as Newtonsoft writes it: declared order, nulls, <>& as they are.
/// WARP for this app's own calls: its device kept in the app's folder; a scan for a peer included, within a minute.
#[cfg(not(target_os = "android"))]
async fn open_warp(settings: &Value, masque: bool) -> Result<jiyu_net::stack::Stack, String> {
    let mut store = jiyu_net::warp_link::Store::open(crate::store::data_dir().join("warp.json"));
    tokio::time::timeout(Duration::from_secs(60), jiyu_net::warp_link::open(settings, masque, &mut store))
        .await
        .map_err(|_| "WARP: no tunnel in 60 s".to_string())?
}

fn json(body: &impl Serialize) -> String {
    serde_json::to_string(body).unwrap_or_default()
}

/// Ports once each, without 53, which the Windows app leaves out (the core's protonPorts).
fn once_each(ports: Vec<i32>) -> Vec<i32> {
    let mut once = Vec::new();
    for p in ports {
        if p != 53 && !once.contains(&p) {
            once.push(p);
        }
    }
    once
}

/// Each server's status, load and score from the binary status file (the core's protonApplyStatus): a
/// 4-byte header, then 6 bytes a server at its StatusReference.Index. A file that does not fit changes nothing.
fn apply_status(servers: &mut [Value], file: &[u8]) -> bool {
    if file.len() < 4 || (file.len() - 4) % 6 != 0 || servers.is_empty() {
        return false;
    }
    let records = (file.len() - 4) / 6;
    let record = |s: &Value| -> Option<[u8; 6]> {
        let i = field(field(s, "StatusReference"), "Index").as_u64()? as usize;
        (i < records).then(|| file[4 + 6 * i..10 + 6 * i].try_into().unwrap())
    };
    if !servers.iter().all(|s| record(s).is_some_and(|r| r[0] <= 1 && r[1] <= 100)) {
        return false;
    }
    for s in servers.iter_mut() {
        let r = record(s).unwrap();
        s["Status"] = r[0].into();
        s["Load"] = r[1].into();
        s["Score"] = f64::from(f32::from_le_bytes(r[2..6].try_into().unwrap())).into();
    }
    true
}

/// The X25519 key of an Ed25519 seed (X25519KeyGenerator.FromEd25519SecretKey).
fn wireguard_key(seed: &[u8; 32]) -> [u8; 32] {
    use sha2::Digest;
    let sum = sha2::Sha512::digest(seed);
    let mut key: [u8; 32] = sum[..32].try_into().unwrap();
    key[0] &= 0xf8;
    key[31] = key[31] & 0x7f | 0x40;
    key
}

pub async fn login(username: &str, password: &str, session: Option<&ProtonSession>, captcha_token: &str, way: Way) -> ProtonLoginResponse {
    let mut client = Client::new(session, way);
    let result = client.login(username, password, captcha_token).await;
    let mut response = ProtonLoginResponse { session: Some(client.session()), ..Default::default() };
    match result {
        Err(Error::Proton { captcha: Some(token), .. }) => {
            response.state = ProtonLoginState::ProtonLoginCaptcha as i32;
            response.captcha_url = format!("{CAPTCHA_URL}{token}");
        }
        Err(e) => (response.error_code, response.error) = e.shown(),
        Ok(true) => response.state = ProtonLoginState::ProtonLoginTwoFactor as i32,
        Ok(false) => response.state = ProtonLoginState::ProtonLoginDone as i32,
    }
    response
}

/// Sends the authenticator app's code (SrpAuthenticator.SendTwoFactorCodeAsync).
pub async fn two_factor(session: Option<&ProtonSession>, code: &str, way: Way) -> ProtonLoginResponse {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct TwoFactor<'a> {
        two_factor_code: &'a str,
        #[serde(rename = "FIDO2")]
        fido2: Option<()>,
    }
    let mut client = Client::new(session, way);
    let result = client.call("POST", "auth/v4/2fa", Some(json(&TwoFactor { two_factor_code: code, fido2: None })), &[]).await;
    let mut response = ProtonLoginResponse { session: Some(client.session()), ..Default::default() };
    match result {
        Err(e) => (response.error_code, response.error) = e.shown(),
        Ok(_) => response.state = ProtonLoginState::ProtonLoginDone as i32,
    }
    response
}

pub async fn servers(session: Option<&ProtonSession>, way: Way) -> ProtonServersResponse {
    let mut client = Client::new(session, way);
    // the whole sequence, whatever each request does
    let result = tokio::time::timeout(Duration::from_secs(120), client.servers()).await.unwrap_or_else(|_| Err(Error::Other("proton: no server list in 2 minutes".into())));
    let mut response = result.unwrap_or_else(|e| {
        let (error_code, error) = e.shown();
        ProtonServersResponse { error_code, error, ..Default::default() }
    });
    response.session = Some(client.session());
    response
}

pub async fn certificate(session: Option<&ProtonSession>, key: &str, way: Way) -> ProtonCertificateResponse {
    let mut client = Client::new(session, way);
    let seed = base64::engine::general_purpose::STANDARD.decode(key).ok().and_then(|k| <[u8; 32]>::try_from(k).ok());
    let result = client.certificate(seed).await;
    let mut response = ProtonCertificateResponse { session: Some(client.session()), ..Default::default() };
    match result {
        Err(e) => (response.error_code, response.error) = e.shown(),
        Ok((refresh, expiration, seed)) => {
            let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
            response.key = b64(&seed);
            response.wireguard_private_key = b64(&wireguard_key(&seed));
            (response.refresh_time, response.expiration_time) = (refresh, expiration);
        }
    }
    response
}

/// Signs out at Proton (ApiClient.GetLogoutResponse).
pub async fn logout(session: Option<&ProtonSession>, way: Way) -> Result<(), String> {
    Client::new(session, way).call("DELETE", "auth/v4", None, &[]).await.map(|_| ()).map_err(|e| e.shown().1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "android"))]
    #[test]
    fn desktop_api_routes_resolve_in_rust_or_report_configuration_errors() {
        let mut settings = Settings::default();
        for route in ["", "direct", "fragment", "warp", "warp_masque"] {
            settings.proton.fetch_route = route.into();
            assert!(way(&settings).is_ok(), "{route}");
        }
        settings.proton.fetch_route = "invalid".into();
        assert!(way(&settings).err().unwrap().contains("unsupported API route"));
        settings.proton.fetch_route = "mhr".into();
        settings.mhr.deployment_ids.clear();
        assert!(way(&settings).err().unwrap().contains("deployment ID"));
    }

    #[test]
    fn bodies_are_in_declared_order_with_nulls() {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct TwoFactor<'a> {
            two_factor_code: &'a str,
            #[serde(rename = "FIDO2")]
            fido2: Option<()>,
        }
        assert_eq!(json(&TwoFactor { two_factor_code: "<1&2>", fido2: None }), r#"{"TwoFactorCode":"<1&2>","FIDO2":null}"#);
    }

    /// as hcore TestProtonWireGuardKey: the WireGuard key belongs to the certified Ed25519 key
    #[test]
    fn the_wireguard_key_is_the_ed25519_keys() {
        for _ in 0..20 {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap();
            let (mut public, mut private) = ([0u8; 32], [0u8; 64]);
            unsafe { btls_sys::ED25519_keypair_from_seed(public.as_mut_ptr(), private.as_mut_ptr(), seed.as_ptr()) };
            let montgomery = curve25519_dalek::edwards::CompressedEdwardsY(public).decompress().unwrap().to_montgomery();
            assert_eq!(curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(wireguard_key(&seed)), montgomery);
        }
    }

    #[test]
    fn the_status_file_sets_loads_or_nothing() {
        let mut servers = vec![serde_json::json!({"StatusReference": {"Index": 1}}), serde_json::json!({"StatusReference": {"Index": 0}})];
        let mut file = vec![0u8; 4];
        file.extend([1, 40, 0, 0, 0x80, 0x3f]); // index 0: online, 40%, score 1.0
        file.extend([0, 7, 0, 0, 0, 0x40]); // index 1: maintenance, 7%, score 2.0
        assert!(apply_status(&mut servers, &file));
        assert_eq!((int(&servers[0], "Status"), int(&servers[0], "Load"), servers[0]["Score"].as_f64()), (0, 7, Some(2.0)));
        assert_eq!((int(&servers[1], "Status"), int(&servers[1], "Load")), (1, 40));
        file[5] = 101;
        assert!(!apply_status(&mut servers.clone(), &file), "a load above 100: not this file");
    }

    /// `cargo test -p jiyu -- --ignored`: Proton's real modulus and signature through the SRP, for a
    /// name with no account (Proton answers for any); no login is sent
    #[tokio::test]
    #[ignore]
    async fn proton_signs_the_modulus_srp_reads() {
        let mut client = Client::new(None, Way { hello: jiyu_net::tls::hello("chrome"), tricks: Tricks::default(), warp: None, mhr: None });
        let unauth = client.call("POST", "auth/v4/sessions", None, &[]).await.unwrap_or_else(|e| panic!("{:?}", e.shown()));
        client.take_tokens(&unauth);
        let info = client.call("POST", "auth/v4/info", Some(r#"{"Username":"jiyu-srp-check","Intent":"Proton"}"#.into()), &[]).await;
        let info = info.unwrap_or_else(|e| panic!("{:?}", e.shown()));
        let proofs = jiyu_net::srp::proofs(int(&info, "Version"), b"x", &text(&info, "Salt"), &text(&info, "Modulus"), &text(&info, "ServerEphemeral"));
        assert!(proofs.is_ok(), "{:?}", proofs.err());
    }

    #[test]
    fn ports_once_each_never_53() {
        assert_eq!(once_each(vec![443, 53, 51820, 443, 88]), vec![443, 51820, 88]);
    }
}
