//! Umay desktop app (Tauri 2). The web view is untrusted (`THREAT_MODEL.md` TB7,
//! D1): it gets a strict CSP, the isolation pattern, no global Tauri object,
//! no plugins and a capability that names only the app's own commands. The
//! configuration is checked by `tests/config.rs`.
//!
//! Desktop only in v1: on Android and iOS this crate is an empty stub (the
//! mobile shells come in v2).
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

// A release build without `custom-protocol` would load the Vite dev server URL
// instead of the embedded frontend. `cargo tauri build` enables only
// `tauri/custom-protocol`, so it is run with `--features custom-protocol`.
#[cfg(all(
    not(debug_assertions),
    not(feature = "custom-protocol"),
    not(any(target_os = "android", target_os = "ios"))
))]
compile_error!(
    "release builds of umay-gui need the `custom-protocol` feature: build with \
     `cargo tauri build --features custom-protocol` \
     (or `cargo build --release -p umay-gui --features custom-protocol`)"
);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod core;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod dialogs;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod dto;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod edit;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod error;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod locale;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod urls;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod view;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod watch;

/// The compiled-in Tauri context: configuration, frontend assets, isolation
/// key and resolved capabilities.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[must_use]
pub fn context() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}

/// Whether the web view may navigate to `url`: only the app's own origin
/// (`tauri://localhost` on macOS/Linux, `http(s)://tauri.localhost` on
/// Windows), plus the Vite dev server in debug builds. No user info, no other
/// port, no other scheme.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[must_use]
pub fn is_app_url(url: &tauri::Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let origin = (url.scheme(), url.host_str(), url.port());
    let app = matches!(origin, ("tauri", Some("localhost"), None) | ("http" | "https", Some("tauri.localhost"), None));
    app || (cfg!(debug_assertions) && origin == ("http", Some("localhost"), Some(5173)))
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn url(s: &str) -> tauri::Url {
        tauri::Url::parse(s).unwrap()
    }

    #[test]
    fn is_app_url_rejects_remote() {
        for ok in [
            "tauri://localhost",
            "tauri://localhost/index.html",
            "http://tauri.localhost/",
            "https://tauri.localhost/a?b#c",
        ] {
            assert!(is_app_url(&url(ok)), "{ok}");
        }
        for bad in [
            "https://example.com",
            "file:///etc/passwd",
            "tauri://evil",
            "tauri://localhost.evil.com",
            "http://tauri.localhost.evil.com/",
            "https://tauri.localhost:8443/",
            "http://user@tauri.localhost/",
            "http://localhost/",
            "http://localhost:5174/",
            "https://localhost:5173/",
            "ipc://localhost/unlock",
            "data:text/html,hi",
            "about:blank",
            "javascript:alert(1)",
        ] {
            assert!(!is_app_url(&url(bad)), "{bad}");
        }
        // The Vite dev server, in debug builds only.
        assert_eq!(is_app_url(&url("http://localhost:5173/")), cfg!(debug_assertions));
    }
}
