//! The engine. Every connect runs on it, as plan::plan says.

pub mod api;
#[cfg_attr(windows, path = "windows/direct.rs")]
mod direct;
pub mod dns;
mod lanes;
mod nap;
#[cfg_attr(windows, path = "windows/net.rs")]
pub mod net;
pub mod plan;
pub mod proxy;
#[cfg(windows)]
#[path = "windows/programs.rs"]
mod programs;
#[cfg_attr(windows, path = "windows/redirect.rs")]
mod redirect;
pub mod rules;
#[cfg_attr(windows, path = "windows/terminate.rs")]
pub mod terminate;
#[cfg_attr(windows, path = "windows/tun.rs")]
pub mod tun;
pub mod tunnel;
#[cfg_attr(windows, path = "windows/udp.rs")]
mod udp;
pub mod warp;

#[cfg(windows)]
pub use programs::path as program;
