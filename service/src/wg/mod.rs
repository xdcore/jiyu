//! The Rust engine: WireGuard (and Proton's WireGuard over TCP), WARP, MHR, VMess and Argo run in the
//! service itself, with no Go module, for the profiles plan::plan takes; everything else runs on the Go engine module.

pub mod api;
pub mod dns;
mod lanes;
mod nap;
pub mod net;
pub mod plan;
pub mod proxy;
mod redirect;
pub mod rules;
pub mod terminate;
pub mod tun;
pub mod tunnel;
mod udp;
pub mod warp;
