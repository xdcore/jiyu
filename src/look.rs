//! How both apps look: as the system does, dark or light and in its colour, and black and white where it has none; or as the user
//! picks it. The logo goes with it: in the window, in the panel and in the dock.

#[cfg(target_os = "android")]
use crate::activity::AppWindow;
#[cfg(not(target_os = "android"))]
use crate::AppWindow;
use slint::{Color, ComponentHandle, ModelRc, SharedString, VecModel};

/// (as the settings have it, its name)
const THEMES: [(&str, &str); 3] = [("system", "System"), ("dark", "Dark"), ("light", "Light")];

/// (as the settings have it, its name, the colour itself): the system's own, none at all, GNOME's, and Jiyu's until 1.0.2
const COLOURS: [(&str, &str, u32); 11] = [
    ("system", "System", 0),
    ("none", "Black and white", 0),
    ("red", "Red", 0xffe62d42),
    ("orange", "Orange", 0xffed5b00),
    ("yellow", "Yellow", 0xffc88800),
    ("green", "Green", 0xff3a944a),
    ("teal", "Teal", 0xff2190a4),
    ("cyan", "Cyan", 0xff22d3ee),
    ("blue", "Blue", 0xff3584e4),
    ("purple", "Purple", 0xff9141ac),
    ("pink", "Pink", 0xffd56199),
];

/// The page with what the settings have, which may be none of these yet.
pub fn show(ui: &AppWindow, theme: &str, colour: &str) {
    ui.set_theme_labels(ModelRc::new(VecModel::from(THEMES.map(|t| SharedString::from(t.1)).to_vec())));
    ui.set_theme(THEMES.iter().position(|t| t.0 == theme).unwrap_or(0) as i32);
    ui.set_colour_labels(ModelRc::new(VecModel::from(COLOURS.map(|c| SharedString::from(c.1)).to_vec())));
    ui.set_colours(ModelRc::new(VecModel::from(COLOURS.map(|c| Color::from_argb_encoded(c.2)).to_vec())));
    ui.set_colour(COLOURS.iter().position(|c| c.0 == colour).unwrap_or(0) as i32);
}

/// What the page says: the theme and the colour.
pub fn read(ui: &AppWindow) -> (&'static str, &'static str) {
    (THEMES.get(ui.get_theme().max(0) as usize).unwrap_or(&THEMES[0]).0, COLOURS.get(ui.get_colour().max(0) as usize).unwrap_or(&COLOURS[0]).0)
}

/// Slint's own controls in the window's colour, which they know the system's by alone.
pub fn controls(ui: &AppWindow) {
    let set = |ui: &AppWindow| slint::private_unstable_api::re_exports::WindowInner::from_pub(ui.window()).context().set_accent_color(ui.get_accent());
    set(ui);
    // Slint hears of the system's too, before this or after
    let weak = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(500), move || if let Some(ui) = weak.upgrade() { set(&ui) });
}

#[cfg(not(target_os = "android"))]
pub use desktop::{changed, follow, in_panel};

#[cfg(not(target_os = "android"))]
mod desktop {
    use super::*;
    use crate::Tray;
    #[cfg(unix)]
    use base64::Engine;
    use std::cell::RefCell;
    #[cfg(unix)]
    use std::collections::HashMap;
    #[cfg(unix)]
    use zbus::zvariant::OwnedValue;

    #[cfg(unix)]
    const APPEARANCE: &str = "org.freedesktop.appearance";
    /// The logo, white, on a square twice its height
    #[cfg(unix)]
    const MARK: &[u8] = include_bytes!("../assets/mark.png");

    thread_local! {
        static TRAY: RefCell<Option<slint::Weak<Tray>>> = const { RefCell::new(None) };
    }

    /// Whether the system is dark, and its colour; a portal that has no word on the first is a light one.
    #[cfg(unix)]
    fn told(all: &HashMap<String, HashMap<String, OwnedValue>>) -> Option<(bool, Color)> {
        let own = all.get(APPEARANCE)?;
        let dark = own.get("color-scheme")?.downcast_ref::<u32>().ok()? == 1;
        let colour = own.get("accent-color").and_then(|c| c.downcast_ref::<(f64, f64, f64)>().ok());
        // out of its range: there is none
        let colour = colour.filter(|(r, g, b)| [r, g, b].iter().all(|part| (0.0..=1.0).contains(*part)));
        Some((dark, colour.map_or_else(Color::default, |(r, g, b)| Color::from_argb_f32(1.0, r as f32, g as f32, b as f32))))
    }

    /// Tells `weak` of the system's look, now and at every change.
    #[cfg(windows)]
    pub async fn follow(weak: slint::Weak<AppWindow>) -> std::io::Result<()> {
        let tell = move || {
            let (dark, colour) = crate::windows::look();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_system_dark(dark);
                ui.set_system_accent(colour.map_or_else(Color::default, |(r, g, b)| Color::from_rgb_u8(r, g, b)));
                ui.invoke_look();
            });
        };
        tell();
        crate::windows::watch_look(tell);
        Ok(())
    }

    /// Tells `weak` of the system's look, now and at every change.
    #[cfg(unix)]
    pub async fn follow(weak: slint::Weak<AppWindow>) -> zbus::Result<()> {
        use futures_util::StreamExt;
        let bus = zbus::Connection::session().await?;
        let portal = zbus::Proxy::new(&bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.Settings").await?;
        let mut changes = portal.receive_signal("SettingChanged").await?;
        loop {
            if let Some((dark, colour)) = told(&portal.call("ReadAll", &(&[APPEARANCE][..],)).await?) {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_system_dark(dark);
                    ui.set_system_accent(colour);
                    ui.invoke_look();
                });
            }
            if changes.next().await.is_none() {
                return Ok(());
            }
        }
    }

    /// The window has another look: so do the controls in it, the icon in the panel and the one in the dock.
    pub fn changed(ui: &AppWindow) {
        controls(ui);
        TRAY.with_borrow(|tray| if let Some(tray) = tray.as_ref().and_then(slint::Weak::upgrade) { paint(&tray, ui) });
        // Windows has the program's own icon on its taskbar, as it was built
        #[cfg(unix)]
        if let Some(folder) = dirs::data_dir()
            && let Err(e) = put_icon(&folder.join("icons/hicolor"), &icon(ui.get_dark(), ui.get_accent()))
        {
            eprintln!("the icon: {e}");
        }
    }

    pub fn in_panel(tray: &Tray, ui: &AppWindow) {
        paint(tray, ui);
        TRAY.set(Some(tray.as_weak()));
    }

    /// The panel's icon in the window's colour; panels are dark, so black is white there. Windows' may be light.
    fn paint(tray: &Tray, ui: &AppWindow) {
        #[cfg(windows)]
        let light = crate::windows::taskbar_is_light();
        #[cfg(unix)]
        let light = false;
        // the one that would not be seen there, and the other
        let (unseen, seen) = if light { (255, 0) } else { (0, 255) };
        let colour = Some(ui.get_accent()).filter(|c| (c.red(), c.green(), c.blue()) != (unseen, unseen, unseen)).unwrap_or(Color::from_rgb_u8(seen, seen, seen));
        let Some(mut pixels) = tray.get_mark().to_rgba8() else { return };
        for p in pixels.make_mut_slice() {
            (p.r, p.g, p.b) = (colour.red(), colour.green(), colour.blue());
        }
        tray.set_mark(slint::Image::from_rgba8(pixels));
    }

    /// The app's icon in these colours.
    #[cfg(unix)]
    fn icon(dark: bool, colour: Color) -> String {
        let back = if dark { "#000" } else { "#fff" };
        let mark = base64::engine::general_purpose::STANDARD.encode(MARK);
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><filter id="c"><feFlood flood-color="#{:02x}{:02x}{:02x}"/><feComposite in2="SourceAlpha" operator="in"/></filter><rect width="256" height="256" rx="56" fill="{back}"/><image href="data:image/png;base64,{mark}" x="-43" y="-43" width="342" height="342" filter="url(#c)"/></svg>
"##,
            colour.red(), colour.green(), colour.blue()
        )
    }

    /// Into the user's own icons, which go before the package's. A desktop looks there again once `theme` itself has changed.
    #[cfg(unix)]
    fn put_icon(theme: &std::path::Path, icon: &str) -> std::io::Result<()> {
        let (folder, new) = (theme.join("scalable/apps"), theme.join(".jiyu.svg"));
        if std::fs::read_to_string(folder.join("jiyu.svg")).is_ok_and(|old| old == icon) {
            return Ok(());
        }
        std::fs::create_dir_all(&folder)?;
        std::fs::write(&new, icon)?;
        std::fs::rename(new, folder.join("jiyu.svg"))
    }

    #[cfg(all(test, unix))]
    mod tests {
        use super::*;
        use zbus::zvariant::Value;

        #[test]
        fn what_a_portal_says() {
            let says = |scheme: u32, colour: (f64, f64, f64)| {
                let own = [("color-scheme", Value::from(scheme)), ("accent-color", Value::from(colour))];
                let own = own.map(|(k, v)| (k.to_string(), OwnedValue::try_from(v).unwrap()));
                told(&[(APPEARANCE.to_string(), HashMap::from(own))].into())
            };
            assert_eq!(says(1, (0.902, 0.176, 0.259)), Some((true, Color::from_rgb_u8(230, 45, 66))));
            assert_eq!(says(0, (-1.0, -1.0, -1.0)), Some((false, Color::default())), "light, of no colour");
            assert_eq!(told(&HashMap::new()), None);
        }

        #[test]
        fn the_icon_is_put_once() {
            let theme = std::env::temp_dir().join(format!("jiyu-icon-{}", std::process::id()));
            let red = icon(true, Color::from_rgb_u8(230, 45, 66));
            assert!(red.contains("#e62d42") && red.contains(r##"fill="#000""##));
            put_icon(&theme, &red).unwrap();
            let at = theme.join("scalable/apps/jiyu.svg");
            let first = std::fs::metadata(&at).unwrap().modified().unwrap();
            put_icon(&theme, &red).unwrap();
            assert_eq!((std::fs::read_to_string(&at).unwrap(), std::fs::metadata(&at).unwrap().modified().unwrap()), (red, first));
            let _ = std::fs::remove_dir_all(theme);
        }
    }
}
