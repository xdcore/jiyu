//! The Rust engine: WireGuard (and Proton's WireGuard over TCP) run in the service itself, with no Go
//! module, for the profiles plan::plan takes; everything else runs on the Go engine module.

pub mod api;
pub mod dns;
pub mod net;
pub mod noise;
pub mod packet;
pub mod plan;
pub mod rules;
pub mod tun;
pub mod tunnel;
