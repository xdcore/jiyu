//! Settings > Net tools, of both apps: one test at a time (jiyu_net::tools).

use jiyu_net::tools::{TOOLS, run};
use serde_json::Value;
use slint::ComponentHandle;
use std::path::PathBuf;

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;

/// `with`: the settings, whether the connection there is takes this process's own packets, and the app's folder.
pub fn bind(ui: &AppWindow, with: impl Fn(&AppWindow) -> Result<(Value, bool, PathBuf), String> + 'static) {
    let weak = ui.as_weak();
    ui.on_tool_run(move || {
        let ui = weak.unwrap();
        if ui.get_tool_busy() {
            return;
        }
        let tool = TOOLS[(ui.get_tool_kind().max(0) as usize).min(TOOLS.len() - 1)];
        let (target, server, proxy) = (ui.get_tool_target(), ui.get_tool_server(), ui.get_tool_way() == 1);
        let asked = with(&ui);
        ui.set_tool_busy(true);
        let weak = weak.clone();
        std::thread::spawn(move || {
            let said = asked.and_then(|(settings, tun, data)| {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
                runtime.block_on(run(tool, &target, &server, proxy, tun, &settings, &data))
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_tool_busy(false);
                ui.set_tool_failed(said.is_err());
                ui.set_tool_result(said.unwrap_or_else(|e| e).into());
            });
        });
    });
}
