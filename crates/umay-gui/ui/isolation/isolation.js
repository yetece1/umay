// Tauri isolation hook. Every IPC message from the app frame
// passes through here, inside a sandboxed iframe, before Tauri encrypts it.
// Defence in depth on top of the Rust-side capability: only the app's own
// command names pass; anything else (plugin or core messages included) is
// dropped by throwing, so no message is ever forwarded to Rust. Kept equal
// to the capability's commands by `tests/config.rs`.
const ALLOWED_COMMANDS = [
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

window.__TAURI_ISOLATION_HOOK__ = (payload) => {
  const cmd = payload && payload.cmd;
  if (typeof cmd !== "string" || !ALLOWED_COMMANDS.includes(cmd)) {
    throw new Error("umay isolation: command not allowed");
  }
  return payload;
};
