//! Build script: checks that the frontend was built, then runs `tauri-build`
//! (config validation, capability/ACL resolution, Windows resources).

// A build script reports failure by panicking; there is no caller to return to.
#![allow(clippy::panic)]

use std::path::Path;

/// The app's own Tauri commands. `tauri-build` turns each into an
/// `allow-<name>` permission; `capabilities/main.json` grants exactly these
/// and nothing else (`THREAT_MODEL.md` D1).
const COMMANDS: &[&str] = &[
    "app_status",
    "unlock",
    "lock",
    "stop_other_agent",
    "set_ui_language",
    "select_vault",
    "list_items",
    "search_items",
    "item_view",
    "reveal_field",
    "copy_field",
    "totp_code",
    "open_item_url",
    "create_item",
    "update_item",
    "change_item_state",
    "generate_password",
    "password_strength",
    "copy_generated",
    "keep_alive",
    "audit",
    "breach_item",
    "breach_all",
    "change_password",
    "get_settings",
    "set_vault_settings",
    "set_device_settings",
    "set_vault_look",
    "pick_new_vault_path",
    "pick_existing_vault_path",
    "secret_store_status",
    "create_vault",
    "enroll_device",
    "add_vault",
    "forget_vault",
    "remove_profile",
    "show_recovery_kit",
    "save_recovery_kit_text",
    "confirm_recovery_kit",
    "pick_import_file",
    "preview_import",
    "import_items",
    "pick_export_file",
    "export_backup",
    "export_plaintext",
    "pending_pairing",
    "confirm_pairing",
    "reject_pairing",
    "paired_browsers",
    "remove_paired_browser",
    "browser_support",
    "install_browser_support",
    "uninstall_browser_support",
];

fn main() {
    // Mobile targets get an empty stub crate (no Tauri, see Cargo.toml).
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "android" || target_os == "ios" {
        return;
    }
    println!("cargo:rerun-if-changed=ui/dist");
    assert!(
        Path::new("ui/dist/index.html").is_file(),
        "build the frontend first: npm --prefix crates/umay-gui/ui ci && npm --prefix crates/umay-gui/ui run build"
    );
    let attributes = tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    if let Err(e) = tauri_build::try_build(attributes) {
        panic!("tauri-build failed: {e:#}");
    }
}
