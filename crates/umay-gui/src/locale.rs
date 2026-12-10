//! Tray menu labels. They come from the same JSON catalogues as the frontend
//! (`ui/src/locales/{en,tr}.json`), so there is one source of translations and
//! Rust never builds user-facing sentences of its own.

use std::collections::BTreeMap;

use serde::Deserialize;

const EN: &str = include_str!("../ui/src/locales/en.json");
const TR: &str = include_str!("../ui/src/locales/tr.json");

/// A UI language, `"en"` or `"tr"` on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    /// English.
    En,
    /// Turkish.
    Tr,
}

/// The tray menu and tooltip texts in one language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayLabels {
    /// Menu entry that shows the window.
    pub show: String,
    /// Menu entry that locks all vaults.
    pub lock: String,
    /// Menu entry that quits the app.
    pub quit: String,
    /// Tray tooltip while no vault is unlocked.
    pub tooltip_locked: String,
    /// Tray tooltip while a vault is unlocked.
    pub tooltip_unlocked: String,
}

/// The file dialog filter names in one language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogLabels {
    /// Filter for Umay vault files.
    pub vault: String,
    /// Filter for any file.
    pub all: String,
}

/// The dialog filter names for `lang`, with the same fallback as
/// [`tray_labels`].
#[must_use]
pub fn dialog_labels(lang: Lang) -> DialogLabels {
    let source = match lang {
        Lang::En => EN,
        Lang::Tr => TR,
    };
    let catalogue: BTreeMap<String, String> = serde_json::from_str(source).unwrap_or_default();
    let get = |key: &str| catalogue.get(key).cloned().unwrap_or_else(|| key.to_owned());
    DialogLabels { vault: get("dialog.filter.vault"), all: get("dialog.filter.all") }
}

/// The tray texts for `lang`. A missing key or an unreadable catalogue yields
/// the key itself rather than a panic; `tests/config.rs` and the unit test keep
/// both from happening.
#[must_use]
pub fn tray_labels(lang: Lang) -> TrayLabels {
    let source = match lang {
        Lang::En => EN,
        Lang::Tr => TR,
    };
    let catalogue: BTreeMap<String, String> = serde_json::from_str(source).unwrap_or_default();
    let get = |key: &str| catalogue.get(key).cloned().unwrap_or_else(|| key.to_owned());
    TrayLabels {
        show: get("tray.show"),
        lock: get("tray.lock"),
        quit: get("tray.quit"),
        tooltip_locked: get("tray.tooltip.locked"),
        tooltip_unlocked: get("tray.tooltip.unlocked"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_labels_exist_in_both_languages() {
        for lang in [Lang::En, Lang::Tr] {
            let l = tray_labels(lang);
            for text in [&l.show, &l.lock, &l.quit, &l.tooltip_locked, &l.tooltip_unlocked] {
                assert!(!text.is_empty(), "{lang:?}: empty label");
                assert!(!text.starts_with("tray."), "{lang:?}: missing key {text}");
            }
        }
        assert_eq!(tray_labels(Lang::En).quit, "Quit");
        assert_eq!(tray_labels(Lang::Tr).quit, "Çık");
    }

    #[test]
    fn dialog_filter_labels_translated() {
        let en = dialog_labels(Lang::En);
        let tr = dialog_labels(Lang::Tr);
        assert_eq!((en.vault.as_str(), en.all.as_str()), ("Umay vault", "All files"));
        assert_eq!((tr.vault.as_str(), tr.all.as_str()), ("Umay kasası", "Tüm dosyalar"));
    }

    #[test]
    fn lang_from_the_frontend() {
        assert_eq!(serde_json::from_str::<Lang>("\"en\"").ok(), Some(Lang::En));
        assert_eq!(serde_json::from_str::<Lang>("\"tr\"").ok(), Some(Lang::Tr));
        for bad in ["\"EN\"", "\"de\"", "\"\"", "1", "null"] {
            assert!(serde_json::from_str::<Lang>(bad).is_err(), "{bad}");
        }
    }
}
