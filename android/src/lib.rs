//! Jiyu on Android. The activity and the foreground service share one native library.
#[cfg(any(test, target_os = "android"))]
mod engine;
#[cfg(any(test, target_os = "android"))]
mod profiles;
#[cfg(any(test, target_os = "android"))]
mod routing;
#[cfg(target_os = "android")]
mod activity;
#[cfg(any(test, target_os = "android"))]
mod builtin;
#[cfg(any(test, target_os = "android"))]
mod mhr;
#[cfg(target_os = "android")]
mod psiphon;
#[cfg(target_os = "android")]
mod proton;
#[cfg(any(test, target_os = "android"))]
mod proton_test;
#[cfg(any(test, target_os = "android"))]
mod proton_cache;
#[cfg(target_os = "android")]
mod proton_api;
#[cfg(any(test, target_os = "android"))]
mod warp;
#[cfg(target_os = "android")]
mod service;
#[cfg(target_os = "android")]
mod settings;
#[cfg(target_os = "android")]
mod servers;

#[cfg(target_os = "android")]
#[path = "../../src/rules.rs"]
mod rules;
#[cfg(target_os = "android")]
#[path = "../../src/rule_ui.rs"]
mod rule_ui;
#[cfg(target_os = "android")]
mod routing_editor;
#[cfg(any(test, target_os = "android"))]
mod traffic;
#[cfg(target_os = "android")]
#[path = "../../src/pings.rs"]
mod pings;
#[cfg(any(test, target_os = "android"))]
#[path = "../../src/configs.rs"]
// where a config is in a profile is the Linux app's
#[allow(dead_code)]
mod configs;
#[cfg(target_os = "android")]
#[path = "../../src/form.rs"]
mod form;
#[cfg(target_os = "android")]
#[path = "../../src/utls.rs"]
mod utls;
#[cfg(target_os = "android")]
#[path = "../../src/fonts.rs"]
mod fonts;
#[cfg(target_os = "android")]
#[path = "../../src/look.rs"]
mod look;
#[cfg(target_os = "android")]
#[path = "../../src/agents.rs"]
mod agents;
#[cfg(target_os = "android")]
#[path = "../../src/hosts.rs"]
mod hosts;
#[cfg(target_os = "android")]
#[path = "../../src/tools.rs"]
mod tools;
#[cfg(target_os = "android")]
#[path = "../../src/cdn.rs"]
mod cdn;
#[cfg(target_os = "android")]
#[path = "../../src/tor.rs"]
mod tor;
#[cfg(target_os = "android")]
#[path = "../../src/resolvers.rs"]
mod resolvers;
#[cfg(target_os = "android")]
#[path = "../../src/edges.rs"]
mod edges;
#[cfg(target_os = "android")]
#[path = "../../src/countries.rs"]
mod countries;
#[cfg(target_os = "android")]
#[path = "../../src/tunnels.rs"]
mod tunnels;
#[cfg(target_os = "android")]
#[path = "../../src/traffic_format.rs"]
mod traffic_format;

#[cfg(target_os="android")]
#[path="../../src/proton_api.rs"]
mod proton_client;
