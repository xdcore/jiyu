//! Tor's bridges: their lines, the way to each, and where Tor's own service gives new ones.

use crate::front::{Http, Net};
use crate::v2ray::Stream;
use serde_json::{Value, json};
use std::fmt;
use std::io;
use std::time::Duration;
use tor_linkspec::PtTarget;

/// Those Tor Browser has built in
const BUILT_IN: &str = include_str!("built_in");
/// Tor's service that gives bridges, and meek to it, as Tor Browser asks where the site itself is blocked
const SERVICE: &str = "bridges.torproject.org";
const REFLECTOR: &str = "meek_lite 192.0.2.20:80 url=https://1723079976.rsc.cdn77.org fronts=www.phpmyadmin.net,cdn.zk.mk,app.datapacket.com,www.datapacket.com,www.cdn77.com";
const ASK: Duration = Duration::from_secs(20);
/// A blocked address says nothing at all: two more tries of the first packet are enough
const CONNECT: Duration = Duration::from_secs(5);

/// The bridges built in, of this way.
pub fn built_in(way: Way) -> Vec<Line> {
    BUILT_IN.lines().filter_map(|l| l.parse().ok()).filter(|l: &Line| l.way == way).collect()
}

/// Snowflake whose broker is asked through Google's AMP cache.
pub fn by_amp() -> Line {
    let mut line = built_in(Way::Snowflake).swap_remove(0);
    line.args.retain(|(key, _)| !["url", "fronts", "front"].contains(&key.as_str()));
    let args = [("url", "https://snowflake-broker.torproject.net/"), ("ampcache", "https://cdn.ampproject.org/"), ("fronts", "www.google.com")];
    line.args.extend(args.map(|(key, value)| (key.into(), value.into())));
    line
}

/// Bridges of every kind there is now, for this country (two letters, or not known), from Tor's own service: straight, or by meek,
/// whichever gets there first.
pub async fn official(net: &Net, country: &str) -> Result<Vec<Line>, String> {
    let meek: Line = REFLECTOR.parse().expect("a line");
    let straight = async {
        let site = crate::front::Site::parse(&format!("https://{SERVICE}"), "").expect("a site");
        let http = site.connect(net).await?;
        ask(&http, country).await
    };
    let by_meek = async {
        let io = super::web::meek(&meek, net).await?;
        let tls = crate::tls::connect_alpn(super::arti::Whole(io), SERVICE, net.hello, false, None, None).await?;
        let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
        ask(&Http::new(Box::new(tls), h2).await?, country).await
    };
    tokio::pin!(straight, by_meek);
    match futures_util::future::select(straight, by_meek).await {
        futures_util::future::Either::Left((Ok(all), _)) | futures_util::future::Either::Right((Ok(all), _)) => Ok(all),
        futures_util::future::Either::Left((Err(e), other)) => other.await.map_err(|f| format!("{SERVICE}: {e}; by meek: {f}")),
        futures_util::future::Either::Right((Err(e), other)) => other.await.map_err(|f| format!("{SERVICE}: {f}; by meek: {e}")),
    }
}

async fn ask(http: &Http, country: &str) -> io::Result<Vec<Line>> {
    let said = async |what: &str, ask: Value| match http.ask("POST", SERVICE, &format!("/moat/circumvention/{what}"), &[("content-type", "application/vnd.api+json")], ask.to_string().into_bytes(), ASK).await? {
        (200, answer) => serde_json::from_slice::<Value>(&answer).map_err(io::Error::other),
        (status, _) => Err(io::Error::other(format!("HTTP {status}"))),
    };
    // those for the country first, then those for anybody, and those of the site's own page
    let transports = json!(["webtunnel", "obfs4", "snowflake", "meek_lite", "conjure"]);
    let mut all = vec![];
    if country.len() == 2 && let Ok(those) = said("settings", json!({"country": country, "transports": transports})).await {
        all.extend(lines_of(&those));
    }
    all.extend(lines_of(&said("defaults", json!({"transports": transports})).await?));
    for kind in ["obfs4", "webtunnel", "vanilla"] {
        if let Ok((200, page)) = http.ask("GET", SERVICE, &format!("/bridges?transport={kind}"), &[], vec![], ASK).await {
            all.extend(lines_in(&String::from_utf8_lossy(&page)));
        }
    }
    let mut one: Vec<Line> = vec![];
    all.into_iter().for_each(|line| if !one.contains(&line) { one.push(line) });
    if one.is_empty() { Err(io::Error::other("no bridge")) } else { Ok(one) }
}

/// The lines in an answer of the service.
fn lines_of(answer: &Value) -> Vec<Line> {
    answer["settings"].as_array().into_iter().flatten().filter_map(|s| s["bridges"]["bridge_strings"].as_array()).flatten().filter_map(|l| l.as_str()?.parse().ok()).collect()
}

/// The lines in its page.
fn lines_in(page: &str) -> Vec<Line> {
    let Some(part) = page.split_once("id=\"bridgelines\"").and_then(|(_, rest)| rest.split_once('>')) else { return vec![] };
    let part = part.1.split("</div>").next().unwrap_or_default().replace("<br/>", "\n").replace("<br />", "\n").replace("<br>", "\n");
    part.replace("&#43;", "+").replace("&#x2B;", "+").replace("&#61;", "=").replace("&amp;", "&").lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// A relay of Tor's own, as a bridge with nothing around it.
pub(super) fn relay(one: &(impl tor_linkspec::HasAddrs + tor_linkspec::HasRelayIds)) -> Option<Line> {
    let at = one.addrs().find(|a| a.is_ipv4())?;
    Some(Line { way: Way::Plain, at: at.to_string(), ids: vec![one.rsa_identity()?.to_string().trim_start_matches('$').to_uppercase()], args: vec![] })
}

/// How a bridge is reached
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Way {
    /// Tor's own TLS, as a relay is
    Plain,
    Obfs4,
    WebTunnel,
    Meek,
    Snowflake,
    Conjure,
}

impl Way {
    /// Those with a name in a bridge's line, and as they are called.
    pub const ALL: [(Way, &str, &str); 5] = [(Way::WebTunnel, "webtunnel", "WebTunnel"), (Way::Obfs4, "obfs4", "obfs4"), (Way::Snowflake, "snowflake", "Snowflake"), (Way::Meek, "meek_lite", "meek"), (Way::Conjure, "conjure", "Conjure")];

    /// How long one may take, from its first packet to Tor's own handshake.
    pub(super) fn within(self) -> Duration {
        Duration::from_secs(match self {
            Way::Plain => 10,
            Way::Obfs4 | Way::WebTunnel => 20,
            Way::Meek => 25,
            Way::Conjure => 40,
            Way::Snowflake => 50,
        })
    }
}

/// A bridge, as its line says.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub way: Way,
    /// where it is; of the ways that have no address of their own, one that means nothing
    pub at: String,
    /// its fingerprint, and what other keys the line has; Tor's own for meek has none
    pub ids: Vec<String>,
    pub args: Vec<(String, String)>,
}

fn is_fingerprint(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

impl std::str::FromStr for Line {
    type Err = String;
    fn from_str(text: &str) -> Result<Line, String> {
        let mut words = text.split_whitespace().peekable();
        words.next_if(|w| w.eq_ignore_ascii_case("bridge"));
        let first = *words.peek().ok_or("An empty line")?;
        let way = if first.parse::<std::net::SocketAddr>().is_ok() {
            Way::Plain
        } else {
            words.next();
            let name = if first.eq_ignore_ascii_case("meek") { "meek_lite" } else { first };
            Way::ALL.iter().find(|w| w.1.eq_ignore_ascii_case(name)).ok_or_else(|| format!("No such kind of bridge: {first}"))?.0
        };
        let at = words.next().filter(|a| a.parse::<std::net::SocketAddr>().is_ok()).ok_or_else(|| format!("A bridge without its address: {text}"))?.to_string();
        let (mut ids, mut args) = (vec![], vec![]);
        for word in words {
            match word.split_once('=') {
                Some((key, value)) => args.push((key.to_string(), value.to_string())),
                None => ids.push(word.trim_start_matches('$').to_string()),
            }
        }
        if let Some(bad) = ids.iter().find(|id| !is_fingerprint(id) && !id.starts_with("ed25519:")) {
            return Err(format!("Not a bridge's fingerprint: {bad}"));
        }
        Ok(Line { way, at, ids, args })
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.transport() {
            write!(f, "{name} ")?;
        }
        write!(f, "{}", self.at)?;
        self.ids.iter().try_for_each(|id| write!(f, " {id}"))?;
        self.args.iter().try_for_each(|(key, value)| write!(f, " {key}={value}"))
    }
}

impl Line {
    /// Its way, as Arti knows it.
    pub(super) fn arti(&self) -> io::Result<PtTarget> {
        let mut way = PtTarget::new(self.transport().unwrap_or("plain").parse().map_err(io::Error::other)?, self.at.parse().map_err(io::Error::other)?);
        self.args.iter().try_for_each(|(key, value)| way.push_setting(key, value)).map_err(io::Error::other)?;
        Ok(way)
    }

    /// As Arti hands it back, without its keys.
    pub(super) fn of(way: &PtTarget) -> Line {
        let name = way.transport().to_string();
        let kind = Way::ALL.iter().find(|w| w.1 == name).map_or(Way::Plain, |w| w.0);
        Line { way: kind, at: way.addr().to_string(), ids: vec![], args: way.settings().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    /// The name of its way, if it has one of its own.
    fn transport(&self) -> Option<&'static str> {
        Way::ALL.iter().find(|w| w.0 == self.way).map(|w| w.1)
    }

    /// Its way and address, which is all that Arti has of it when it asks for a channel.
    pub(super) fn key(&self) -> String {
        Line { ids: vec![], ..self.clone() }.to_string()
    }

    /// Whether they are one bridge; a line may lack its fingerprint.
    pub(super) fn is(&self, other: &Line) -> bool {
        (&self.way, &self.at, &self.args) == (&other.way, &other.at, &other.args) && (self.ids == other.ids || self.ids.is_empty() || other.ids.is_empty())
    }

    /// For the log: its kind, and where it goes.
    pub fn name(&self) -> String {
        let kind = Way::ALL.iter().find(|w| w.0 == self.way).map_or("the relay", |w| w.2);
        let host = self.arg("url").and_then(|url| url.split("//").nth(1)?.split('/').next());
        format!("{kind} {}", host.unwrap_or(&self.at))
    }

    pub(super) fn arg(&self, name: &str) -> Option<&str> {
        self.args.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    /// A stream to the bridge, for Tor's TLS.
    pub(super) async fn open(&self, net: &Net) -> io::Result<Stream> {
        // the ways that go to the bridge's own address
        let there = async || {
            let dialled = tokio::time::timeout(CONNECT, (net.hop.dial())(self.at.parse().map_err(io::Error::other)?)).await;
            Ok::<_, io::Error>(crate::roam::Roaming::new(dialled??))
        };
        match self.way {
            Way::Plain => Ok(Box::new(net.tricks.begin(there().await?, net.hello).await?)),
            Way::Obfs4 => super::obfs4::dial(Box::new(there().await?), self.arg("cert").unwrap_or_default(), self.arg("iat-mode").unwrap_or_default()).await,
            Way::WebTunnel => super::web::webtunnel(self, net).await,
            Way::Meek => super::web::meek(self, net).await,
            Way::Snowflake => super::snowflake::dial(self, net).await,
            Way::Conjure => {
                // Tor's own registrar, by the line's fronts
                let site = self.arg("url").and_then(|url| crate::front::Site::parse(url, self.arg("fronts").or(self.arg("front")).unwrap_or_default()));
                crate::conjure::dial(net, &site.unwrap_or_else(crate::conjure::registrar), &self.at).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_as_they_are_shared() {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        let read = |text: &str| text.parse::<Line>();
        // as a torrc has it, and as it is printed
        let line = read(&format!("  Bridge obfs4 192.0.2.1:443 {fp} cert=AbC/+= iat-mode=1 ")).unwrap();
        assert_eq!((line.way, line.arg("cert"), line.arg("iat-mode")), (Way::Obfs4, Some("AbC/+="), Some("1")));
        assert_eq!(line.to_string(), format!("obfs4 192.0.2.1:443 {fp} cert=AbC/+= iat-mode=1"));
        assert_eq!(read(&line.to_string()), Ok(line.clone()));
        assert_eq!(read(&format!("192.0.2.1:9001 ${fp}")).unwrap().to_string(), format!("192.0.2.1:9001 {fp}"));
        assert_eq!(read(&format!("webtunnel [2001:db8::1]:443 {fp} url=https://a.test/x?y=z")).unwrap().arg("url"), Some("https://a.test/x?y=z"));
        assert!(read("meek_lite 192.0.2.20:80 url=https://a.test front=b.test").unwrap().ids.is_empty());
        for bad in ["", "obfs3 192.0.2.1:1", "obfs4 a.test:443", "obfs4 192.0.2.1:443 nothing", "obfs4"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_is_built_in() {
        assert!(!built_in(Way::Obfs4).is_empty() && !built_in(Way::Snowflake).is_empty() && !built_in(Way::Meek).is_empty() && !built_in(Way::Conjure).is_empty());
        assert_eq!(BUILT_IN.lines().filter(|l| !l.is_empty()).count(), BUILT_IN.lines().filter_map(|l| l.parse::<Line>().ok()).count());
    }

    #[test]
    fn what_the_service_says() {
        let fp = "A".repeat(40);
        let page = format!("<h1>Here</h1>\n<div id=\"bridgelines\" class=\"p-4\">\n  \n obfs4 192.0.2.1:1 {fp} cert=a&#43;b iat-mode=0<br/>\n  obfs4 192.0.2.2:2 {fp} cert=c iat-mode=0\n</div><p>obfs4 192.0.2.3:3 {fp}</p>");
        let lines = lines_in(&page);
        assert_eq!(lines.iter().map(|l| l.arg("cert").unwrap()).collect::<Vec<_>>(), ["a+b", "c"]);
        let said = json!({"settings": [{"bridges": {"type": "obfs4", "bridge_strings": [format!("obfs4 192.0.2.1:1 {fp} cert=x")]}}, {"bridges": {"type": "snowflake"}}]});
        assert_eq!(lines_of(&said).len(), 1);
        assert!(lines_of(&json!({"errors": []})).is_empty() && lines_in("<html>").is_empty());
    }
}
