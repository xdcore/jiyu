//! VMess in TLS, over a WebSocket or gRPC: two programs, alike but for that.

use crate::{Front, Kind, escaped, files, in_tls, listen, port, random, text, users};
use base64::Engine as _;
use jiyu_net::serve::{self, Out};
use jiyu_net::v2ray::Stream;
use jiyu_net::vmess::Users;
use serde_json::{Value, json};
use std::sync::Arc;

pub fn kind(over_grpc: bool) -> Kind {
    if over_grpc {
        Kind { name: "jiyu-vmess-grpc", new: || new("service", ""), user, links: |s, u| vec![link(s, u, true)], run: |s| run(s, true) }
    } else {
        Kind { name: "jiyu-vmess-ws", new: || new("path", "/"), user, links: |s, u| vec![link(s, u, false)], run: |s| run(s, false) }
    }
}

/// `domain`: the name in the certificate, and behind a CDN the one there. With no certificate the server makes one of its own.
/// `site`: a folder, shown to whoever is no user
fn new(place: &str, before: &str) -> Value {
    let name: String = random::<6>().iter().map(|b| format!("{b:02x}")).collect();
    json!({"host": "", "port": 443, "domain": "", "certificate": "", "key": "", "site": "", place: format!("{before}{name}"), "dns": "1.1.1.1", "users": []})
}

pub fn user(_: &Value) -> Result<Value, String> {
    let mut id = random::<16>();
    // a random UUID, by its version and variant
    (id[6], id[8]) = (id[6] & 0x0f | 0x40, id[8] & 0x3f | 0x80);
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({"id": format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])}))
}

/// v2rayN's link, which every client reads.
fn link(s: &Value, user: &Value, over_grpc: bool) -> String {
    let (network, header, place) = if over_grpc { ("grpc", "gun", "service") } else { ("ws", "none", "path") };
    let mut fields = json!({"v": "2", "ps": user["name"], "add": s["host"], "port": s["port"].to_string(), "id": user["id"], "aid": "0", "scy": "auto",
        "net": network, "type": header, "host": s["domain"], "path": s[place], "tls": "tls", "sni": s["domain"]});
    if files(s).is_none() {
        fields["allowInsecure"] = json!("1");
    }
    format!("vmess://{}#{}", base64::engine::general_purpose::STANDARD.encode(fields.to_string()), escaped(text(user, "name")))
}

fn run(settings: Value, over_grpc: bool) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(serve(settings, over_grpc))
}

/// What serves them, whoever takes their connections.
pub struct Server {
    /// the WebSocket's path, or gRPC's service
    pub place: String,
    users: Users,
    out: Out,
}

impl Server {
    pub fn new(settings: &Value, over_grpc: bool) -> Result<Arc<Server>, String> {
        let (place, what) = if over_grpc { ("service", "VMess over gRPC") } else { ("path", "VMess over WebSocket") };
        Server::at(settings, text(settings, place).into(), what)
    }

    /// `what`: its name in the journal.
    pub fn at(settings: &Value, place: String, what: &str) -> Result<Arc<Server>, String> {
        let mut out = Out::new(text(settings, "dns"))?;
        // for the tests, whose sites are on this very computer
        out.private = std::env::var_os("JIYU_SERVER_PRIVATE").is_some();
        let known = Users::new(users(settings).iter().map(|user| text(user, "id")))?;
        eprintln!("{what} on port {}, {} users", settings["port"], users(settings).len());
        Ok(Arc::new(Server { place, users: known, out }))
    }

    /// A connection of a user's, out of its WebSocket or gRPC.
    pub async fn one(&self, io: Stream) -> std::io::Result<()> {
        serve::vmess(io, &self.users, &self.out).await
    }

    /// The same, by itself: one of the many of a gRPC connection.
    pub fn spawn(self: &Arc<Self>, io: Stream) {
        let server = self.clone();
        tokio::spawn(async move { server.one(io).await });
    }
}

async fn serve(settings: Value, over_grpc: bool) -> Result<(), String> {
    let front = Front::new(files(&settings), &settings, if over_grpc { b"\x02h2" } else { b"\x08http/1.1" })?;
    let server = Server::new(&settings, over_grpc)?;
    tokio::spawn(front.clone().keep());
    listen(port(&settings)?, |tcp| {
        let ((tls, site), server) = (front.now(), server.clone());
        async move {
            if !in_tls(&tcp).await? {
                return serve::refuse(Box::new(tcp)).await;
            }
            let (head, io) = serve::first(tls.accept(tcp).await?).await?;
            let place = [server.place.as_str()];
            let (paths, service) = if over_grpc { (&[][..], Some(place[0])) } else { (&place[..], None) };
            match serve::http(head, io, paths, service, &site, |io| server.spawn(io)).await? {
                Some((_, io)) => server.one(io).await,
                None => Ok(()),
            }
        }
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link says to Jiyu itself all that the server has.
    #[test]
    fn a_link_is_read_back() {
        for over_grpc in [false, true] {
            let kind = kind(over_grpc);
            let mut settings = (kind.new)();
            (settings["host"], settings["domain"]) = (json!("192.0.2.1"), json!("a.test"));
            let mut user = (kind.user)(&settings).unwrap();
            user["name"] = json!("a friend");
            let read = jiyu_net::import::parse(&(kind.links)(&settings, &user)[0]).unwrap();
            let one = &read["outbounds"][0];
            assert_eq!((&one["server"], &one["server_port"], &one["uuid"]), (&json!("192.0.2.1"), &settings["port"], &user["id"]));
            assert_eq!((&one["tls"]["server_name"], &one["tls"]["insecure"]), (&json!("a.test"), &json!(true)));
            let (kind, place, ours) = if over_grpc { ("grpc", "service_name", "service") } else { ("ws", "path", "path") };
            assert_eq!((&one["transport"]["type"], &one["transport"][place]), (&json!(kind), &settings[ours]));
            jiyu_net::chain::supported(&json!({"outbounds": [one]}).to_string(), &Value::Null).unwrap();
        }
    }
}
