//! `Core`'s tool and settings commands (audit, breach check, change password,
//! vault and device settings) against an in-process agent and a fake breach
//! transport. No network.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use serde_json::{Value as Json, json};
use umay_breach::{NetError, RangeResponse, Transport};
use umay_crypto::MasterPassword;
use umay_gui::core::{Core, TestHooks};
use umay_gui::dto::{
    AccentWire, AppearanceDto, Arg, AuditRowDto, BreachDto, ChangePasswordReq, DecorationWire, DeviceSettingsReq,
    LanguageWire, ListReq, NoticeDto, PasswordReq, ThemeWire, VaultColorWire, VaultIconWire, VaultLookReq, VaultReq,
    VaultSettingsReq,
};
use umay_gui::error::CmdError;
use umay_vault::model::{ItemKind, KindBody, Login};

/// The password the fake range body reports as breached, 42 times.
const BREACHED: &str = "pw-breached";
/// A strong password no fake body contains.
const STRONG: &str = "Vq9#mT2!xLp7@Rw4-zebra";
/// A strong new master password.
const NEW_MASTER: &str = "a whole new passphrase for umay tests";

/// What the fake transport answers.
#[derive(Clone)]
enum Answer {
    /// A range body with [`BREACHED`]'s suffix (count 42) and padding.
    Range,
    /// A transport failure.
    Fail,
    /// A body that is not a range response.
    Garbage,
}

/// A fake HIBP: records the prefixes it was asked for.
#[derive(Clone)]
struct Fake {
    answer: Answer,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn new(answer: Answer) -> Self {
        Self { answer, asked: Arc::new(Mutex::new(Vec::new())) }
    }
}

fn breached_suffix() -> String {
    umay_breach::split_hash(BREACHED).1.to_string()
}

impl Transport for Fake {
    fn range(&self, prefix: &str) -> Result<RangeResponse, NetError> {
        self.asked.lock().unwrap().push(prefix.to_owned());
        match self.answer {
            Answer::Range => Ok(RangeResponse {
                body: format!(
                    "0000000000000000000000000000000000A:3\r\n{}:42\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n",
                    breached_suffix()
                ),
                date: None,
            }),
            Answer::Fail => Err(NetError("could not connect (offline?)".into())),
            Answer::Garbage => Ok(RangeResponse { body: "<html>captive portal</html>".into(), date: None }),
        }
    }
}

fn with_fake(core: &mut Core, fake: &Fake) {
    core.set_test_hooks(TestHooks { breach: Some(Box::new(fake.clone())), ..TestHooks::default() }).unwrap();
}

fn login_pw(title: &str, password: &str) -> (ItemKind, umay_vault::model::ItemData) {
    let l = Login { username: text("alice"), password: text(password), ..Login::default() };
    (ItemKind::Login, data(title, KindBody::Login(l)))
}

fn vault_req(id: &str) -> VaultReq {
    serde_json::from_value(json!({ "vaultId": id })).unwrap()
}

fn password_req(f: &Fixture, password: &str) -> PasswordReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "password": password })).unwrap()
}

fn change_req(f: &Fixture, current: &str, new: &str) -> ChangePasswordReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "current": current, "new": new })).unwrap()
}

#[allow(clippy::needless_pass_by_value)] // called with `json!` temporaries
fn settings_req(f: &Fixture, password: &str, autolock: Json, clipboard: Json) -> VaultSettingsReq {
    let v = json!({ "vaultId": f.id(), "password": password, "autolock": autolock, "clipboard": clipboard });
    serde_json::from_value(v).unwrap()
}

fn device_req(v: Json) -> DeviceSettingsReq {
    serde_json::from_value(v).unwrap()
}

fn keep() -> Json {
    json!({ "op": "keep" })
}

fn set(v: u64) -> Json {
    json!({ "op": "set", "value": v })
}

fn list(core: &Core, f: &Fixture) -> Vec<String> {
    let r: ListReq = serde_json::from_value(json!({ "vaultId": f.id(), "trash": false })).unwrap();
    core.list_items(r).unwrap().into_iter().map(|s| s.id).collect()
}

fn state_file(f: &Fixture) -> Vec<u8> {
    std::fs::read(f.state.join("state.cbor")).unwrap()
}

fn row<'a>(rows: &'a [AuditRowDto], id: &str) -> &'a AuditRowDto {
    rows.iter().find(|r| r.item_id == id).unwrap()
}

#[test]
fn audit_lists_weak_and_reused() {
    let (f, _agent, core) = unlocked_fixture("audit");
    let ids = f.seed(vec![
        login_pw("Weak", "qwerty"),
        login_pw("Shared 1", "Lumen-orbit-cascade-91"),
        login_pw("Shared 2", "Lumen-orbit-cascade-91"),
        login_pw("Strong", STRONG),
        note("A note"),
    ]);
    let rows = core.audit(vault_req(&f.id())).unwrap();
    assert_eq!(rows.len(), 4, "the note has no password");
    let weak = row(&rows, &ids[0]);
    assert_eq!(weak.title, "Weak");
    assert!(weak.weak_score.is_some_and(|s| s < 3));
    assert_eq!(weak.reused_in, 1);
    assert_eq!(row(&rows, &ids[1]).reused_in, 2);
    assert_eq!(row(&rows, &ids[2]).reused_in, 2);
    let strong = row(&rows, &ids[3]);
    assert_eq!((strong.weak_score, strong.reused_in), (None, 1));
    // A locked vault is `Locked`.
    let (other, _) = f.add_vault("other");
    assert_eq!(core.audit(vault_req(&umay_vault::local::hex(&other))).unwrap_err(), CmdError::Locked);
}

#[test]
fn breach_item_reports_count() {
    let (f, _agent, mut core) = unlocked_fixture("breach-item");
    let fake = Fake::new(Answer::Range);
    with_fake(&mut core, &fake);
    let ids = f.seed(vec![login_pw("Leaked", BREACHED), login_pw("Fine", STRONG), note("Note"), login_pw("Empty", "")]);
    assert_eq!(core.breach_item(item_req(&f, &ids[0])).unwrap(), BreachDto::Breached { count: 42 });
    assert_eq!(core.breach_item(item_req(&f, &ids[1])).unwrap(), BreachDto::NotFound);
    assert_eq!(core.breach_item(item_req(&f, &ids[2])).unwrap_err(), CmdError::NoPassword);
    assert_eq!(core.breach_item(item_req(&f, &ids[3])).unwrap_err(), CmdError::NoPassword);
    // Only 5-character prefixes left, one per check that ran.
    let asked = fake.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|p| p.len() == 5));
}

#[test]
fn breach_all_needs_the_password() {
    let (f, _agent, mut core) = unlocked_fixture("breach-all");
    let fake = Fake::new(Answer::Range);
    with_fake(&mut core, &fake);
    let ids = f.seed(vec![login_pw("Leaked", BREACHED), login_pw("Fine", STRONG), note("Note")]);
    let before = f.file_bytes();
    assert_eq!(core.breach_all(password_req(&f, "not the password")).unwrap_err(), CmdError::WrongPassword);
    assert!(fake.asked.lock().unwrap().is_empty(), "nothing is sent before the password is right");
    let checked = core.breach_all(password_req(&f, PASSWORD)).unwrap();
    assert!(checked.notices.is_empty(), "{:?}", checked.notices);
    let rows = checked.rows;
    let audit = core.audit(vault_req(&f.id())).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.item_id.clone()).collect::<Vec<_>>(),
        audit.iter().map(|r| r.item_id.clone()).collect::<Vec<_>>(),
        "rows in audit order"
    );
    let by_id = |id: &str| rows.iter().find(|r| r.item_id == id).unwrap().breach;
    assert_eq!(by_id(&ids[0]), BreachDto::Breached { count: 42 });
    assert_eq!(by_id(&ids[1]), BreachDto::NotFound);
    assert_eq!(f.file_bytes(), before, "a breach check writes nothing");
    // The agent session was not used and still serves the vault.
    assert_eq!(list(&core, &f).len(), 3);
}

/// Writes a sync conflict copy of the vault next to it: the current file
/// plus one item created by another device. Returns the copy's path.
fn write_conflict_copy(f: &Fixture, title: &str) -> std::path::PathBuf {
    let password = pw();
    let unlock = umay_vault::Unlock::Vault { password: &password, secret_keys: std::slice::from_ref(&f.sk) };
    let base = f.file_bytes();
    let mut other = umay_vault::Vault::open(&base, unlock).unwrap();
    let wctx = umay_vault::WriteContext { device_id: [0xD2; 16], now: 250 };
    other.create_item(ItemKind::Login, login(title, "bob").1, wctx).unwrap();
    let copy = f.vault_path.with_file_name("work.sync-conflict-1.umay");
    other
        .save(&copy, &umay_vault::session::lock_dir(&f.state), umay_vault::WriteContext { now: 251, ..wctx }, None)
        .unwrap();
    copy
}

#[test]
fn breach_all_reports_a_merged_conflict_copy() {
    let (f, _agent, mut core) = unlocked_fixture("breach-conflict");
    let fake = Fake::new(Answer::Range);
    with_fake(&mut core, &fake);
    f.seed(vec![login_pw("Leaked", BREACHED)]);
    let copy = write_conflict_copy(&f, "From other");
    let checked = core.breach_all(password_req(&f, PASSWORD)).unwrap();
    assert!(
        checked.notices.iter().any(|n| matches!(n, NoticeDto::MergedConflictCopy { changed: 1, .. })),
        "{:?}",
        checked.notices
    );
    assert!(!copy.exists(), "the copy was merged and moved away");
    // The merged item is in the file, and the agent picks it up.
    assert_eq!(list(&core, &f).len(), 2);
}

#[test]
fn breach_failure_is_unknown_never_safe() {
    for answer in [Answer::Fail, Answer::Garbage] {
        let (f, _agent, mut core) = unlocked_fixture("breach-unknown");
        let fake = Fake::new(answer);
        with_fake(&mut core, &fake);
        let ids = f.seed(vec![login_pw("Leaked", BREACHED), login_pw("Fine", STRONG)]);
        let before = f.file_bytes();
        let rows = core.breach_all(password_req(&f, PASSWORD)).unwrap().rows;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.breach == BreachDto::Unknown), "never notFound on a failure");
        for id in &ids {
            assert_eq!(core.breach_item(item_req(&f, id)).unwrap(), BreachDto::Unknown);
        }
        assert_eq!(serde_json::to_value(BreachDto::Unknown).unwrap(), json!({ "status": "unknown" }));
        assert_eq!(f.file_bytes(), before);
    }
}

#[test]
fn change_password_keeps_agent_session() {
    let (f, _agent, core) = unlocked_fixture("passwd");
    let ids = f.seed(vec![login_pw("Site", STRONG)]);
    let saved = core.change_password(change_req(&f, PASSWORD, NEW_MASTER)).unwrap();
    assert!(saved.notices.is_empty(), "{:?}", saved.notices);
    // The agent re-opens the changed file with the Vault Key it holds.
    assert_eq!(core.item_view(item_req(&f, &ids[0])).unwrap().title, "Site");
    let ctx = umay_app::Context::new(Some(&f.state), true).unwrap();
    let known = ctx.state().unwrap().vault(&f.vault_id).cloned().unwrap();
    assert!(umay_app::direct::open(&ctx, &known, &MasterPassword::new(NEW_MASTER).unwrap()).is_ok());
    assert!(umay_app::direct::open(&ctx, &known, &pw()).is_err());
}

#[test]
fn change_password_refuses_weak() {
    let (f, _agent, core) = unlocked_fixture("passwd-weak");
    let before = f.file_bytes();
    for weak in ["qwerty12", "umay2026", "work1234"] {
        let e = core.change_password(change_req(&f, PASSWORD, weak)).unwrap_err();
        assert!(matches!(e, CmdError::TooWeak { score } if score < 3), "{weak}: {e:?}");
    }
    assert_eq!(f.file_bytes(), before);
}

#[test]
fn wrong_password_writes_nothing() {
    let (f, _agent, core) = unlocked_fixture("wrong-pw");
    f.seed(vec![login_pw("Site", STRONG)]);
    let before = f.file_bytes();
    assert_eq!(
        core.change_password(change_req(&f, "not the password", NEW_MASTER)).unwrap_err(),
        CmdError::WrongPassword
    );
    assert_eq!(
        core.set_vault_settings(settings_req(&f, "not the password", set(120), set(45))).unwrap_err(),
        CmdError::WrongPassword
    );
    assert_eq!(f.file_bytes(), before);
    // The agent still serves the vault.
    assert_eq!(list(&core, &f).len(), 1);
}

#[test]
fn vault_settings_round_trip() {
    let (f, _agent, core) = unlocked_fixture("settings");
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert_eq!((s.autolock_setting, s.clipboard_setting, s.idle_override), (None, None, false));
    let default_idle = s.effective_idle_secs;
    core.set_vault_settings(settings_req(&f, PASSWORD, set(120), set(45))).unwrap();
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert_eq!((s.autolock_setting, s.clipboard_setting), (Some(120), Some(45)));
    assert_eq!(s.effective_idle_secs, 120);
    // `keep` leaves a value alone.
    core.set_vault_settings(settings_req(&f, PASSWORD, keep(), set(30))).unwrap();
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert_eq!((s.autolock_setting, s.clipboard_setting), (Some(120), Some(30)));
    // `default` removes it.
    let d = json!({ "op": "default" });
    core.set_vault_settings(settings_req(&f, PASSWORD, d.clone(), d)).unwrap();
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert_eq!((s.autolock_setting, s.clipboard_setting), (None, None));
    assert_eq!(s.effective_idle_secs, default_idle);
    // The agent still serves the vault after every change.
    assert!(list(&core, &f).is_empty());
    // A vault the agent does not hold is `Locked`.
    let (other, _) = f.add_vault("other");
    assert_eq!(core.get_settings(vault_req(&umay_vault::local::hex(&other))).unwrap_err(), CmdError::Locked);
}

#[test]
fn hostile_settings_write_nothing() {
    let (f, _agent, core) = unlocked_fixture("hostile");
    let (vault, state) = (f.file_bytes(), state_file(&f));
    for (autolock, clipboard, field) in [
        (set(10), keep(), "autolock"),
        (set(1_000_000_000_000), keep(), "autolock"),
        (set(59), keep(), "autolock"),
        (keep(), set(0), "clipboard"),
        (keep(), set(3_601), "clipboard"),
    ] {
        // A wrong password too: the bounds are checked before the vault is opened.
        let e = core.set_vault_settings(settings_req(&f, "not the password", autolock, clipboard)).unwrap_err();
        assert_eq!(e, CmdError::InvalidValue { field });
    }
    let long = "x".repeat(5_000);
    assert_eq!(
        core.set_vault_settings(settings_req(&f, &long, set(120), keep())).unwrap_err(),
        CmdError::InvalidArgument { field: "password" }
    );
    assert_eq!(
        core.change_password(change_req(&f, &long, NEW_MASTER)).unwrap_err(),
        CmdError::InvalidArgument { field: "current" }
    );
    assert_eq!(
        core.change_password(change_req(&f, PASSWORD, &long)).unwrap_err(),
        CmdError::InvalidArgument { field: "new" }
    );
    assert_eq!(core.breach_all(password_req(&f, &long)).unwrap_err(), CmdError::InvalidArgument { field: "password" });
    // Unknown keys, missing keys and bad ops fail to parse.
    for v in [
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": set(120), "clipboard": keep(), "x": 1 }),
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": set(120) }),
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": { "op": "set" }, "clipboard": keep() }),
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": { "op": "keep", "value": 1 }, "clipboard": keep() }),
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": { "op": "set", "value": -1 }, "clipboard": keep() }),
        json!({ "vaultId": f.id(), "password": PASSWORD, "autolock": { "op": "drop" }, "clipboard": keep() }),
    ] {
        let arg: Arg<VaultSettingsReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    }
    let arg: Arg<DeviceSettingsReq> = serde_json::from_value(json!({ "keepInTray": true, "colour": "dark" })).unwrap();
    assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    // A default vault that is not registered, or not an id.
    let unknown = "00112233445566778899aabbccddeeff";
    let e = core.set_device_settings(device_req(json!({ "keepInTray": true, "defaultVault": unknown }))).unwrap_err();
    assert_eq!(e, CmdError::VaultNotFound);
    let e = core.set_device_settings(device_req(json!({ "defaultVault": "../work" }))).unwrap_err();
    assert_eq!(e, CmdError::InvalidArgument { field: "defaultVault" });
    assert_eq!(f.file_bytes(), vault, "the vault file is unchanged");
    assert_eq!(state_file(&f), state, "the local state is unchanged");
}

#[test]
fn device_settings_round_trip() {
    let (f, _agent, core) = unlocked_fixture("device");
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert!(s.capture_exclusion, "capture exclusion is on by default");
    assert!(!s.keep_in_tray);
    assert_eq!(s.capture_supported, cfg!(any(target_os = "windows", target_os = "macos")));
    assert_eq!(s.default_vault.as_deref(), Some(f.id().as_str()));
    let d = core.device_settings().unwrap();
    assert_eq!((d.capture_exclusion, d.keep_in_tray), (true, false), "readable without the agent, defaults applied");
    let (other, _) = f.add_vault("home");
    let other = umay_vault::local::hex(&other);
    let d = core
        .set_device_settings(device_req(
            json!({ "captureExclusion": false, "keepInTray": true, "defaultVault": other }),
        ))
        .unwrap();
    assert_eq!((d.capture_exclusion, d.keep_in_tray, d.default_vault.as_deref()), (false, true, Some(other.as_str())));
    let s = core.get_settings(vault_req(&f.id())).unwrap();
    assert_eq!((s.capture_exclusion, s.keep_in_tray, s.default_vault.as_deref()), (false, true, Some(other.as_str())));
    assert_eq!(core.device_settings().unwrap(), d);
    // Absent keys keep their values.
    let d = core.set_device_settings(device_req(json!({ "keepInTray": false }))).unwrap();
    assert_eq!((d.capture_exclusion, d.keep_in_tray, d.default_vault.as_deref()), (false, false, Some(other.as_str())));
    let st = umay_vault::local::LocalState::load(&f.state).unwrap().unwrap();
    assert_eq!(st.device_settings.capture_exclusion, Some(false));
    assert_eq!(st.device_settings.keep_in_tray, Some(false));
    // An unregistered id changes nothing.
    let before = state_file(&f);
    let e = core.set_device_settings(device_req(json!({ "defaultVault": "00112233445566778899aabbccddeeff" })));
    assert_eq!(e.unwrap_err(), CmdError::VaultNotFound);
    assert_eq!(state_file(&f), before);
}

#[test]
fn device_settings_req_rejects_unknown_wire_values() {
    for v in [
        json!({ "theme": "blue" }),
        json!({ "theme": "Dark" }),
        json!({ "accent": "clay" }),
        json!({ "decoration": "wild" }),
        json!({ "language": "de" }),
        json!({ "disclaimerAck": "1" }),
        json!({ "disclaimerAck": -1 }),
    ] {
        let arg: Arg<DeviceSettingsReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    }
    let arg: Arg<VaultLookReq> =
        serde_json::from_value(json!({ "vault": ID0, "color": "gold", "icon": "owl" })).unwrap();
    assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
}

const ID0: &str = "00112233445566778899aabbccddeeff";

#[test]
fn appearance_round_trip_and_defaults() {
    let (f, _agent, core) = unlocked_fixture("appearance");
    assert_eq!(core.app_status().unwrap().appearance, AppearanceDto::default());
    let d = core
        .set_device_settings(device_req(
            json!({ "theme": "dark", "accent": "sea", "decoration": "calm", "language": "tr" }),
        ))
        .unwrap();
    let want = AppearanceDto {
        theme: ThemeWire::Dark,
        accent: AccentWire::Sea,
        decoration: DecorationWire::Calm,
        language: LanguageWire::Tr,
        disclaimer_ack: 0,
    };
    assert_eq!(d.appearance, want);
    assert_eq!(core.app_status().unwrap().appearance, want);
    assert_eq!(core.device_settings().unwrap().appearance, want);
    // Absent keys keep their values.
    core.set_device_settings(device_req(json!({ "keepInTray": true }))).unwrap();
    assert_eq!(core.app_status().unwrap().appearance, want);
    let st = umay_vault::local::LocalState::load(&f.state).unwrap().unwrap();
    assert_eq!(st.device_settings.theme, Some(2));
}

#[test]
fn appearance_defaults_without_profile() {
    let tmp = TempDir::new("noprofile-look");
    let core = Core::new(Some(&tmp.0.join("state")), tmp.0.join("no-such-umay"), true).unwrap();
    let s = core.app_status().unwrap();
    assert!(!s.has_profile);
    assert_eq!(s.appearance, AppearanceDto::default());
    assert_eq!(serde_json::to_value(s.appearance).unwrap()["disclaimerAck"], 0);
    // Settable without a profile too.
    core.set_device_settings(device_req(json!({ "theme": "light", "disclaimerAck": 1 }))).unwrap();
    let a = core.app_status().unwrap().appearance;
    assert_eq!((a.theme, a.disclaimer_ack), (ThemeWire::Light, 1));
}

#[test]
fn disclaimer_ack_round_trip() {
    let (f, _agent, core) = unlocked_fixture("ack");
    assert_eq!(core.app_status().unwrap().appearance.disclaimer_ack, 0);
    core.set_device_settings(device_req(json!({ "disclaimerAck": 1 }))).unwrap();
    assert_eq!(core.app_status().unwrap().appearance.disclaimer_ack, 1);
    let before = state_file(&f);
    for bad in [0, 1001] {
        let e = core.set_device_settings(device_req(json!({ "disclaimerAck": bad, "keepInTray": true }))).unwrap_err();
        assert_eq!(e, CmdError::InvalidArgument { field: "disclaimerAck" });
    }
    assert_eq!(state_file(&f), before, "a rejected request writes nothing");
    core.set_device_settings(device_req(json!({ "disclaimerAck": 1000 }))).unwrap();
    assert_eq!(core.app_status().unwrap().appearance.disclaimer_ack, 1000);
}

#[test]
fn app_status_lists_vault_paths() {
    let f = Fixture::new("paths");
    let (other, other_path) = f.add_vault("home");
    let s = f.core().app_status().unwrap();
    let home = s.vaults.iter().find(|v| v.id == umay_vault::local::hex(&other)).unwrap();
    assert_eq!(home.path, other_path.to_string_lossy());
    assert!(std::path::Path::new(&home.path).is_absolute());
    assert_eq!((home.color, home.icon), (VaultColorWire::Gold, VaultIconWire::Wing));
    let work = s.vaults.iter().find(|v| v.name == "work").unwrap();
    assert_eq!(work.path, f.vault_path.to_string_lossy());
}

#[test]
fn set_vault_look_updates_only_that_vault() {
    let f = Fixture::new("look");
    let (other, _) = f.add_vault("home");
    let other = umay_vault::local::hex(&other);
    let core = f.core();
    let look = |vault: &str, color: &str, icon: &str| -> VaultLookReq {
        serde_json::from_value(json!({ "vault": vault, "color": color, "icon": icon })).unwrap()
    };
    let vault_file = f.file_bytes();
    let dto = core.set_vault_look(look(&other, "clay", "shield")).unwrap();
    assert_eq!((dto.id.as_str(), dto.color, dto.icon), (other.as_str(), VaultColorWire::Clay, VaultIconWire::Shield));
    assert_eq!(dto.name, "home");
    let s = core.app_status().unwrap();
    let work = s.vaults.iter().find(|v| v.id == f.id()).unwrap();
    assert_eq!((work.color, work.icon), (VaultColorWire::Gold, VaultIconWire::Wing), "the other vault is untouched");
    let home = s.vaults.iter().find(|v| v.id == other).unwrap();
    assert_eq!((home.color, home.icon), (VaultColorWire::Clay, VaultIconWire::Shield));
    assert_eq!(f.file_bytes(), vault_file, "the vault file is untouched");
    // Unknown and malformed ids.
    let before = state_file(&f);
    assert_eq!(core.set_vault_look(look(ID0, "rose", "key")).unwrap_err(), CmdError::VaultNotFound);
    assert_eq!(
        core.set_vault_look(look("../work", "rose", "key")).unwrap_err(),
        CmdError::InvalidArgument { field: "vault" }
    );
    assert_eq!(state_file(&f), before);
}

#[test]
fn rollback_suspected_is_refused() {
    let (f, _agent, mut core) = unlocked_fixture("rollback");
    let fake = Fake::new(Answer::Range);
    with_fake(&mut core, &fake);
    f.seed(vec![login_pw("Site", STRONG)]);
    f.roll_back();
    let old = f.file_bytes();
    assert_eq!(core.breach_all(password_req(&f, PASSWORD)).unwrap_err(), CmdError::RollbackSuspected);
    assert_eq!(core.change_password(change_req(&f, PASSWORD, NEW_MASTER)).unwrap_err(), CmdError::RollbackSuspected);
    assert_eq!(
        core.set_vault_settings(settings_req(&f, PASSWORD, set(120), keep())).unwrap_err(),
        CmdError::RollbackSuspected
    );
    assert!(fake.asked.lock().unwrap().is_empty());
    assert_eq!(f.file_bytes(), old, "nothing was accepted or written");
}

#[test]
fn tool_errors_contain_no_secret() {
    const MARK_PW: &str = "MARKER-PW-1-wrong";
    const MARK_NEW: &str = "MARKER-NEW-2 strong enough passphrase";
    const MARK_WEAK: &str = "marker12";
    let (f, _agent, mut core) = unlocked_fixture("tools-nosecret");
    let fake = Fake::new(Answer::Range);
    with_fake(&mut core, &fake);
    let ids = f.seed(vec![login_pw("Leaked", BREACHED), note("Note")]);
    let long = MARK_PW.repeat(400);
    let mut errors = vec![
        core.breach_all(password_req(&f, MARK_PW)).unwrap_err(),
        core.breach_all(password_req(&f, &long)).unwrap_err(),
        core.change_password(change_req(&f, MARK_PW, MARK_NEW)).unwrap_err(),
        core.change_password(change_req(&f, PASSWORD, MARK_WEAK)).unwrap_err(),
        core.set_vault_settings(settings_req(&f, MARK_PW, set(120), keep())).unwrap_err(),
        core.set_vault_settings(settings_req(&f, MARK_PW, set(5), keep())).unwrap_err(),
        core.breach_item(item_req(&f, &ids[1])).unwrap_err(),
    ];
    for v in [
        json!({ "vaultId": f.id(), "password": MARK_PW, "x": MARK_PW }),
        json!({ "vaultId": f.id(), "password": 7, "y": MARK_PW }),
    ] {
        errors.push(serde_json::from_value::<Arg<PasswordReq>>(v).unwrap().parse("req").unwrap_err());
    }
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["WrongPassword", "TooWeak", "InvalidValue", "InvalidArgument", "NoPassword"] {
        assert!(codes.contains(&code), "{code} not exercised");
    }
    let suffix = breached_suffix();
    let mut shown: Vec<String> =
        errors.iter().map(|e| format!("{e:?} {e} {}", serde_json::to_string(e).unwrap())).collect();
    // Results carry no password or hash suffix either.
    shown.push(serde_json::to_string(&core.breach_item(item_req(&f, &ids[0])).unwrap()).unwrap());
    shown.push(serde_json::to_string(&core.breach_all(password_req(&f, PASSWORD)).unwrap()).unwrap());
    shown.push(format!("{:?}", core.audit(vault_req(&f.id())).unwrap()));
    // The requests' `Debug` hides the passwords.
    shown.push(format!("{:?}", password_req(&f, MARK_PW)));
    shown.push(format!("{:?}", change_req(&f, MARK_PW, MARK_NEW)));
    shown.push(format!("{:?}", settings_req(&f, MARK_PW, set(120), keep())));
    for s in &shown {
        for m in [MARK_PW, MARK_NEW, MARK_WEAK, BREACHED, PASSWORD, suffix.as_str()] {
            assert!(!s.contains(m), "a result or error shows a secret: {m}");
        }
        assert!(!s.to_uppercase().contains(&suffix), "the hash suffix is shown");
    }
}

#[test]
fn get_settings_does_not_renew_the_idle_lock() {
    let f = Fixture::new("settings-idle");
    let _agent = Agent::start_with_idle(&f.state, f.build(), std::time::Duration::from_secs(4));
    let core = f.core();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(umay_gui::dto::UnlockOutcome::Unlocked { .. })));
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    assert_eq!(core.get_settings(vault_req(&f.id())).unwrap().effective_idle_secs, 4);
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    match core.get_settings(vault_req(&f.id())) {
        Ok(s) => assert_eq!(s.effective_idle_secs, 4),
        // On a slow runner the idle lock ran out before this call: not
        // renewed by the first `get_settings`, which is what is tested.
        Err(CmdError::Locked) => return,
        Err(e) => panic!("{e:?}"),
    }
    let mut c = umay_agent::client::Client::connect(&f.state, &f.build()).unwrap();
    let umay_agent::proto::Response::Status(s) = c.call(&umay_agent::proto::Request::Status).unwrap() else {
        panic!("unexpected reply to Status")
    };
    // Three seconds or more after the unlock: renewed by `get_settings` it
    // would be about 4 (none left once the idle lock has run out).
    assert!(s.idle_remaining_secs.is_none_or(|r| r <= 1), "{:?}", s.idle_remaining_secs);
}
