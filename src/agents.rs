//! Who a subscription is asked for as, on the page of both apps that adds or edits it: one of `fetch::AGENTS`, or the user's own.

use jiyu_net::fetch::AGENTS;
use slint::{ModelRc, SharedString, VecModel};

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;

pub fn bind(ui: &AppWindow) {
    let names = AGENTS.iter().map(|a| a.0).chain(["Other…"]).map(SharedString::from).collect::<Vec<_>>();
    ui.set_agent_labels(ModelRc::new(VecModel::from(names)));
}

/// The page with what a profile keeps.
pub fn show(ui: &AppWindow, kept: &str) {
    let listed = if kept.is_empty() { Some(0) } else { AGENTS.iter().position(|a| a.0 == kept) };
    ui.set_dialog_agent(listed.unwrap_or(AGENTS.len()) as i32);
    ui.set_dialog_user_agent(if listed.is_none() { kept } else { "" }.into());
}

/// What a profile keeps of the page.
pub fn read(ui: &AppWindow) -> String {
    match ui.get_dialog_agent().max(0) as usize {
        0 => String::new(),
        i => AGENTS.get(i).map_or_else(|| ui.get_dialog_user_agent().trim().to_string(), |a| a.0.into()),
    }
}
