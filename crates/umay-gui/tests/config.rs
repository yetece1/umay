//! Guards on the web view boundary (`THREAT_MODEL.md` D1): the Tauri
//! configuration and capability files are read as plain JSON and checked
//! against the locked-down values. A change that loosens any of them fails
//! here before it can ship.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use serde_json::Value;

/// The exact Content Security Policy. No `unsafe-inline`, no
/// `unsafe-eval`, no origin other than the app and Tauri's IPC.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; \
frame-ancestors 'none'";

/// The only permissions the main window holds: the app's own commands.
const ALLOWED_PERMISSIONS: [&str; 53] = [
    "allow-app-status",
    "allow-unlock",
    "allow-lock",
    "allow-stop-other-agent",
    "allow-set-ui-language",
    "allow-select-vault",
    "allow-list-items",
    "allow-search-items",
    "allow-item-view",
    "allow-reveal-field",
    "allow-copy-field",
    "allow-totp-code",
    "allow-open-item-url",
    "allow-create-item",
    "allow-update-item",
    "allow-change-item-state",
    "allow-generate-password",
    "allow-password-strength",
    "allow-copy-generated",
    "allow-keep-alive",
    "allow-audit",
    "allow-breach-item",
    "allow-breach-all",
    "allow-change-password",
    "allow-get-settings",
    "allow-set-vault-settings",
    "allow-set-device-settings",
    "allow-set-vault-look",
    "allow-pick-new-vault-path",
    "allow-pick-existing-vault-path",
    "allow-secret-store-status",
    "allow-create-vault",
    "allow-enroll-device",
    "allow-add-vault",
    "allow-forget-vault",
    "allow-remove-profile",
    "allow-show-recovery-kit",
    "allow-save-recovery-kit-text",
    "allow-confirm-recovery-kit",
    "allow-pick-import-file",
    "allow-preview-import",
    "allow-import-items",
    "allow-pick-export-file",
    "allow-export-backup",
    "allow-export-plaintext",
    "allow-pending-pairing",
    "allow-confirm-pairing",
    "allow-reject-pairing",
    "allow-paired-browsers",
    "allow-remove-paired-browser",
    "allow-browser-support",
    "allow-install-browser-support",
    "allow-uninstall-browser-support",
];

/// The only `http(s)://` or `ws(s)://` URLs allowed in any configuration file: the Vite dev
/// server (debug builds only) and Tauri's IPC origin on Windows/Linux.
const ALLOWED_URLS: [&str; 2] = ["http://localhost:5173", "http://ipc.localhost"];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn tauri_conf() -> Value {
    read_json(&crate_dir().join("tauri.conf.json"))
}

fn capability_files() -> Vec<PathBuf> {
    let dir = crate_dir().join("capabilities");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("capability dir entry").path())
        .collect();
    files.sort();
    files
}

/// Every string value (and object key) anywhere in `v`.
fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                strings(x, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The `http(s)://` and `ws(s)://` URLs inside `s` (case-insensitive scheme), each
/// up to the next whitespace, quote or `;`.
fn urls_in(s: &str) -> Vec<String> {
    let lower = s.to_ascii_lowercase();
    let mut found = Vec::new();
    for scheme in ["http://", "https://", "ws://", "wss://"] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(scheme) {
            let start = from + pos;
            let end = lower[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ','))
                .map_or(lower.len(), |e| start + e);
            found.push(lower[start..end].to_owned());
            from = end;
        }
    }
    found
}

#[test]
fn csp_is_exact() {
    let conf = tauri_conf();
    assert_eq!(conf["app"]["security"]["csp"], Value::String(CSP.to_owned()));
    // A separate dev CSP would loosen the policy in debug builds.
    assert!(conf["app"]["security"].get("devCsp").is_none(), "devCsp must not be set");
    assert!(
        conf["app"]["security"].get("dangerousDisableAssetCspModification").is_none(),
        "Tauri's CSP hashing/nonces must stay on"
    );
}

#[test]
fn isolation_pattern_on() {
    let conf = tauri_conf();
    let pattern = &conf["app"]["security"]["pattern"];
    assert_eq!(pattern["use"], "isolation");
    assert_eq!(pattern["options"]["dir"], "ui/isolation");
    assert!(crate_dir().join("ui/isolation/index.html").is_file(), "isolation page missing");
}

#[test]
fn no_global_tauri_and_prototype_frozen() {
    let conf = tauri_conf();
    assert_eq!(conf["app"]["withGlobalTauri"], Value::Bool(false));
    assert_eq!(conf["app"]["security"]["freezePrototype"], Value::Bool(true));
}

fn keys_of(v: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = v.as_object().expect("object").keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

#[test]
fn config_key_sets_are_closed() {
    // A new key (a loosened setting, a new window, a plugin) must be a
    // deliberate change to this test.
    let conf = tauri_conf();
    assert_eq!(keys_of(&conf), ["app", "build", "bundle", "identifier", "productName"]);
    assert_eq!(keys_of(&conf["app"]), ["security", "windows", "withGlobalTauri"]);
    assert_eq!(keys_of(&conf["app"]["security"]), ["csp", "freezePrototype", "pattern"]);
}

#[test]
fn no_remote_urls() {
    let mut files = vec![crate_dir().join("tauri.conf.json")];
    files.extend(capability_files());
    for file in files {
        let mut all = Vec::new();
        strings(&read_json(&file), &mut all);
        for s in &all {
            for url in urls_in(s) {
                assert!(ALLOWED_URLS.contains(&url.as_str()), "{}: URL not allowed: {url}", file.display());
            }
        }
    }
    // The dev server URL is only the devUrl, never a window or remote list.
    let conf = tauri_conf();
    assert_eq!(conf["build"]["devUrl"], "http://localhost:5173");
    assert_eq!(conf["build"]["frontendDist"], "ui/dist");
}

#[test]
fn url_scan_finds_urls() {
    // The scanner itself must see URLs, or `no_remote_urls` proves nothing.
    assert_eq!(urls_in("a HTTPS://evil.example/x; b"), vec!["https://evil.example/x"]);
    assert_eq!(urls_in("connect-src ipc: http://ipc.localhost;"), vec!["http://ipc.localhost"]);
    assert_eq!(urls_in("x ws://a.example/y wss://b.example"), vec!["ws://a.example/y", "wss://b.example"]);
    assert!(urls_in("no urls here").is_empty());
}

#[test]
fn capabilities_allowlist_exact() {
    let files = capability_files();
    assert_eq!(files.len(), 1, "exactly one capability file: {files:?}");
    let cap = read_json(&files[0]);
    assert_eq!(cap["windows"], serde_json::json!(["main"]));
    assert!(cap.get("webviews").is_none(), "no per-webview grants");
    assert!(cap.get("remote").is_none(), "no remote capability");
    assert!(cap.get("platforms").is_none(), "same capability on every platform");
    let perms: Vec<&str> = cap["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .map(|p| p.as_str().expect("permission is a plain identifier, not a scoped object"))
        .collect();
    let mut got = perms.clone();
    got.sort_unstable();
    let mut want = ALLOWED_PERMISSIONS.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    assert!(perms.iter().all(|p| !p.contains(':')), "no plugin or core permission: {perms:?}");

    // The capability must be the file Tauri reads, not one inlined in the config.
    assert!(tauri_conf()["app"]["security"].get("capabilities").is_none());
}

/// The quoted names in the `ALLOWED_COMMANDS` array of the isolation hook.
fn isolation_commands() -> Vec<String> {
    let path = crate_dir().join("ui/isolation/isolation.js");
    let js = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let start = js.find("const ALLOWED_COMMANDS = [").expect("ALLOWED_COMMANDS array");
    let body = &js[start..];
    let body = &body[..body.find("];").expect("end of ALLOWED_COMMANDS")];
    body.split('"').skip(1).step_by(2).map(str::to_owned).collect()
}

/// A command missing from the isolation hook is dropped in the web view and
/// its `invoke` never settles; an extra one would be a hole in the second
/// layer. The hook must list exactly the commands the capability allows.
#[test]
fn isolation_allowlist_matches_capability() {
    let mut got = isolation_commands();
    got.sort_unstable();
    let mut want: Vec<String> = ALLOWED_PERMISSIONS
        .iter()
        .map(|p| p.strip_prefix("allow-").expect("allow- permission").replace('-', "_"))
        .collect();
    want.sort_unstable();
    assert_eq!(got, want);
}

#[test]
fn no_plugins_configured() {
    let conf = tauri_conf();
    assert!(conf.get("plugins").is_none(), "no plugins section");
}

#[test]
fn bundle_inactive() {
    let conf = tauri_conf();
    assert_eq!(conf["bundle"]["active"], Value::Bool(false));
}

#[test]
fn no_windows_from_config() {
    // The window is built in Rust with the navigation guard attached.
    let conf = tauri_conf();
    assert_eq!(conf["app"]["windows"], serde_json::json!([]));
}

/// Flattened `key -> value` pairs of a locale file (a flat JSON object).
fn locale(name: &str) -> std::collections::BTreeMap<String, String> {
    let path = crate_dir().join("ui/src/locales").join(name);
    let value = read_json(&path);
    value
        .as_object()
        .unwrap_or_else(|| panic!("{} is not an object", path.display()))
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_else(|| panic!("{k}: not a string")).to_owned()))
        .collect()
}

#[test]
fn locales_have_same_keys() {
    let en = locale("en.json");
    let tr = locale("tr.json");
    let en_keys: Vec<&String> = en.keys().collect();
    let tr_keys: Vec<&String> = tr.keys().collect();
    assert_eq!(en_keys, tr_keys, "en.json and tr.json must have the same keys");
    for (name, map) in [("en", &en), ("tr", &tr)] {
        for (k, v) in map {
            assert!(!v.trim().is_empty(), "{name}: empty value for {k}");
        }
    }
    // Placeholders must match too, or one language would show a raw `{x}`.
    for (k, en_text) in &en {
        assert_eq!(placeholders(en_text), placeholders(&tr[k]), "placeholders differ for {k}");
    }
}

/// The sorted `{name}` placeholders in `s`.
fn placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else { break };
        out.push(rest[open + 1..open + close].to_owned());
        rest = &rest[open + close + 1..];
    }
    out.sort();
    out
}

#[test]
fn every_warning_code_has_both_translations() {
    for (name, map) in [("en", locale("en.json")), ("tr", locale("tr.json"))] {
        for code in umay_import::WarningKind::ALL_CODES {
            let key = format!("import.warning.{code}");
            assert!(map.contains_key(&key), "{name}: missing {key}");
        }
    }
}

/// The codes in the `CODES` set of `ui/src/lib/importWarning.ts`: the quoted
/// strings between `new Set([` and `]);`.
fn ui_warning_codes() -> std::collections::BTreeSet<String> {
    let path = crate_dir().join("ui/src/lib/importWarning.ts");
    let text = std::fs::read_to_string(&path).expect("read importWarning.ts");
    let start = text.find("new Set([").expect("CODES set not found") + "new Set([".len();
    let len = text[start..].find("]);").expect("CODES set not closed");
    text[start..start + len].split('"').skip(1).step_by(2).map(str::to_owned).collect()
}

#[test]
fn ui_known_warning_codes_match_the_rust_codes() {
    let ui = ui_warning_codes();
    let rust: std::collections::BTreeSet<String> =
        umay_import::WarningKind::ALL_CODES.iter().map(|c| (*c).to_owned()).collect();
    assert!(!ui.is_empty(), "no codes parsed from importWarning.ts");
    assert_eq!(ui, rust, "importWarning.ts CODES and WarningKind::ALL_CODES differ");
}
