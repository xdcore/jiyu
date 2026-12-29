//! The fonts of both apps, the same on every system: a system's own have no colour for some emoji, and letters in the place of flags.
//! What none of these has, as Chinese, is the system's. Emoji.ttf is Twemoji with the lion and sun on Iran's flag (`assets/fonts/make.py`).

use slint::fontique_012::fontique::{Blob, Collection, CollectionOptions, GenericFamily};
use std::sync::Arc;

/// Looked in one after another: Latin, Greek and Cyrillic; Persian and Arabic; emoji; the page's signs, as ↑ and ✓.
const FONTS: [&[u8]; 6] = [
    include_bytes!("../assets/fonts/NotoSans-Regular.ttf"),
    include_bytes!("../assets/fonts/NotoSans-Bold.ttf"),
    include_bytes!("../assets/fonts/NotoSansArabic-Regular.ttf"),
    include_bytes!("../assets/fonts/NotoSansArabic-Bold.ttf"),
    include_bytes!("../assets/fonts/Emoji.ttf"),
    include_bytes!("../assets/fonts/DejaVuSans.ttf"),
];

fn collection() -> Collection {
    let mut all = Collection::new(CollectionOptions { shared: true, system_fonts: true });
    let mut families = vec![];
    for font in FONTS {
        for (family, _) in all.register_fonts(Blob::new(Arc::new(font)), None) {
            if !families.contains(&family) {
                families.push(family);
            }
        }
    }
    for kind in [GenericFamily::SystemUi, GenericFamily::SansSerif, GenericFamily::Emoji] {
        all.set_generic_families(kind, families.iter().copied());
    }
    all
}

/// Before the first window.
pub fn own() -> Result<(), slint::PlatformError> {
    slint::fontique_012::set_shared_collection(collection())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every sign that the pages and their messages have is in a font of ours, so that it looks the same everywhere.
    #[test]
    fn the_pages_need_no_other_font() {
        use slint::fontique_012::fontique::{QueryStatus, SourceCache};
        let mut all = Collection::new(CollectionOptions { shared: false, system_fonts: false });
        let families: Vec<_> = FONTS.iter().flat_map(|font| all.register_fonts(Blob::new(Arc::new(*font)), None)).map(|(family, _)| family).collect();
        let mut cache = SourceCache::default();
        let mut has = |c: char| {
            let mut query = all.query(&mut cache);
            query.set_families(families.iter().copied());
            let mut found = false;
            query.matches_with(|font| {
                found = font.charmap().is_some_and(|map| map.map(c).is_some_and(|glyph| glyph != 0));
                if found { QueryStatus::Stop } else { QueryStatus::Continue }
            });
            found
        };
        let missing: String = include_str!("../ui/app.slint").chars().chain("سلام پچژگ ۱۲۳ 🇩🇪🇮🇷🚀🔥✅❤⚡".chars()).filter(|c| !c.is_control() && !has(*c)).collect();
        assert_eq!(missing, "");
    }
}
