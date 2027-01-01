//! The network code both Jiyu's UI and its VPN service run.

/// A socket as the system numbers it
#[cfg(unix)]
pub use std::os::fd;
#[cfg(windows)]
pub use windows as fd;
#[cfg(windows)]
pub mod windows;

/// A file that is the user's only, to be written; on Windows its folder, the user's own, says so.
pub fn own_file() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.write(true);
    options
}

pub mod acks;
mod anytls;
pub mod argo;
pub mod auto;
pub mod awg;
mod blake3;
mod cbor;
mod conjure;
pub mod dns;
pub mod dnstt;
mod slipstream;
mod soar;
pub mod dns_message;
pub mod ech;
pub mod fetch;
pub mod fragment;
pub mod front;
pub mod h3;
pub mod http_proxy;
pub mod https;
mod kcp;
pub mod masque;
pub mod mux;
mod erasure;
mod masterdns;
pub mod mhr;
mod naive;
pub mod noise;
pub mod offload;
pub mod openvpn;
pub mod packet;
pub mod ping;
pub mod pool;
pub mod proton;
pub mod psiphon;
pub mod proxy;
pub mod quic;
pub mod relay;
pub mod resolvers;
pub mod rules;
pub mod flow_rules;
pub mod roam;
pub mod reality;
pub mod sealed;
mod shadowsocks;
mod shadowtls;
pub mod shape;
mod sip003;
pub mod socks;
pub mod serve;
pub mod site;
pub mod spoof;
pub mod srp;
pub mod stealth;
mod ssh;
mod ssh_keys;
pub mod stack;
pub mod tools;
pub mod tor;
pub mod tls;
pub mod trojan;
mod tuic;
pub mod tun;
pub mod tunnel_links;
pub mod tunsafe;
pub mod turn;
pub mod v2ray;
pub mod url_test;
pub mod vless;
pub mod vmess;
pub mod warp;
pub mod warp_link;
mod webrtc;
pub mod xhttp;

pub mod cdn;
pub mod chain;
pub mod config;
pub mod congestion;
mod framing;
mod hysteria;
mod quic_way;

pub mod inbound;
pub mod fake_dns;

pub mod import;

#[cfg(test)]
mod against;
