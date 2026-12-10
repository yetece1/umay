//! `Core`'s edit commands (create, update, trash, restore, delete) against an
//! in-process agent, with the CLI simulated by writes straight to the agent.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::time::Duration;

use common::*;
use serde_json::{Value as Json, json};
use umay_agent::proto::{Response, WriteOp};
use umay_gui::core::{Core, TestHooks};
use umay_gui::dto::{
    BodyView, CopyGeneratedReq, CreateReq, FieldReq, GenerateReq, ListReq, StateReq, StrengthReq, UpdateReq, VaultReq,
};
use umay_gui::error::CmdError;
use umay_vault::cbor::Value;
use umay_vault::local::hex;
use umay_vault::model::{
    AppEntry, AppPlatform, CustomField, Extra, FieldType, Item, ItemData, ItemKind, KindBody, Login, SecretText,
    UrlEntry, UrlMatch,
};
use umay_vault::{Unlock, Vault, WriteContext};

/// Values that must never appear in an error.
const MARKERS: [&str; 3] = ["MARKER-PW-1", "MARKER-CUSTOM-2", "MARKER-NAME-3"];

fn create_req(f: &Fixture, kind: &str, patch: Json) -> CreateReq {
    let mut v = json!({ "vaultId": f.id(), "kind": kind });
    v["patch"] = patch;
    serde_json::from_value(v).unwrap()
}

fn update_req(f: &Fixture, id: &str, base: u64, rebased_from: Option<&str>, patch: Json) -> UpdateReq {
    let mut v = json!({ "vaultId": f.id(), "itemId": id, "baseRevision": base, "rebasedFrom": rebased_from });
    v["patch"] = patch;
    serde_json::from_value(v).unwrap()
}

fn state_req(f: &Fixture, id: &str, revision: u64, op: &str) -> StateReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "itemId": id, "revision": revision, "op": op })).unwrap()
}

fn field_req(f: &Fixture, id: &str, revision: u64, field: Json) -> FieldReq {
    let mut v = json!({ "vaultId": f.id(), "itemId": id, "revision": revision });
    v["field"] = field;
    serde_json::from_value(v).unwrap()
}

fn list(core: &Core, f: &Fixture, trash: bool) -> Vec<String> {
    let r: ListReq = serde_json::from_value(json!({ "vaultId": f.id(), "trash": trash })).unwrap();
    core.list_items(r).unwrap().into_iter().map(|s| s.id).collect()
}

fn set(v: &str) -> Json {
    json!({ "op": "set", "value": v })
}

fn extra(k: i128, v: u64) -> Extra {
    BTreeMap::from([(k, Value::uint(v))])
}

fn st(s: &str) -> SecretText {
    SecretText::new(s)
}

fn login_of(item: &Item) -> &Login {
    match &item.data.body {
        Some(KindBody::Login(l)) => l,
        other => panic!("not a login: {other:?}"),
    }
}

fn custom(name: &str, value: &str) -> CustomField {
    CustomField { name: st(name), field_type: FieldType::Text, value: st(value), extra: Extra::new() }
}

/// A login with everything the form does not show.
fn rich_login() -> (ItemKind, umay_vault::model::ItemData) {
    let totp = umay_app::totp::parse("otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME&digits=8").unwrap();
    let l = Login {
        username: text("alice"),
        password: text("MARKER-PW-1"),
        urls: vec![
            UrlEntry { url: st("https://a.test"), match_mode: Some(UrlMatch::Host), extra: extra(9, 1) },
            UrlEntry { url: st("https://b.test"), match_mode: None, extra: Extra::new() },
        ],
        totp: Some(totp),
        notes: text("some notes"),
        password_history: vec![(10, st("old-1")), (5, st("old-2"))],
        apps: vec![AppEntry {
            platform: AppPlatform::Android,
            id: st("x.y"),
            cert_sha256: vec![[7; 32]],
            extra: Extra::new(),
        }],
        extra: extra(30, 3),
    };
    let mut d = data("Mail", KindBody::Login(l));
    d.custom_fields = vec![CustomField {
        name: st("pin"),
        field_type: FieldType::Hidden,
        value: st("MARKER-CUSTOM-2"),
        extra: extra(8, 2),
    }];
    d.tags = vec![st("work")];
    d.favourite = Some(true);
    (ItemKind::Login, d)
}

/// The item's state that no edit may touch.
fn fixed_part(i: &Item) -> (ItemKind, i64, umay_vault::model::ItemState, Option<umay_vault::model::ItemId>, Extra) {
    (i.kind, i.created_at, i.state, i.conflict_of, i.extra.clone())
}

#[test]
fn create_then_view() {
    let (f, _agent, core) = unlocked_fixture("create");
    let patch = json!({
        "title": "GitHub",
        "body": { "kind": "login", "username": set("octo"), "password": set("MARKER-PW-1") },
    });
    let created = core.create_item(create_req(&f, "login", patch)).unwrap();
    assert_eq!(created.item_id.len(), 32);
    let view = core.item_view(item_req(&f, &created.item_id)).unwrap();
    assert_eq!(view.title, "GitHub");
    match &view.body {
        BodyView::Login { username, has_password, .. } => {
            assert_eq!(username.as_deref(), Some("octo"));
            assert!(has_password);
        }
        other => panic!("not a login: {other:?}"),
    }
    let r = core.reveal_field(field_req(&f, &created.item_id, view.revision, json!({ "field": "password" }))).unwrap();
    assert_eq!(r.value.as_str(), "MARKER-PW-1");
    // The result carries the id and the write's notices only.
    assert_eq!(serde_json::to_value(&created).unwrap(), json!({ "itemId": created.item_id, "notices": [] }));
}

#[test]
fn create_refuses_bad_values() {
    let (f, _agent, core) = unlocked_fixture("create-bad");
    let no_title = json!({ "body": { "kind": "login", "username": set("u") } });
    assert_eq!(core.create_item(create_req(&f, "login", no_title)), Err(CmdError::InvalidValue { field: "title" }));
    let wrong_kind = json!({ "title": "t", "body": { "kind": "note", "body": set("x") } });
    assert_eq!(
        core.create_item(create_req(&f, "login", wrong_kind)),
        Err(CmdError::InvalidArgument { field: "patch" })
    );
    assert!(list(&core, &f, false).is_empty());
}

#[test]
fn edit_preserves_unshown_data() {
    let (f, _agent, core) = unlocked_fixture("preserve");
    let id = f.seed(vec![rich_login()]).remove(0);
    let (before, rev) = f.get(&id);
    let patch = json!({ "title": "Mail (work)", "body": { "kind": "login" } });
    core.update_item(update_req(&f, &id, rev, None, patch)).unwrap();
    let (after, new_rev) = f.get(&id);
    assert_eq!(new_rev, rev + 1);
    assert_eq!(after.data.title, Some(st("Mail (work)")));
    let mut expected = before.data.clone();
    expected.title = Some(st("Mail (work)"));
    assert_eq!(after.data, expected);
    assert_eq!(login_of(&after), login_of(&before));
    assert_eq!(login_of(&after).password_history.len(), 2);
    assert_eq!(fixed_part(&after), fixed_part(&before));
    // The previous revision is in the history.
    assert_eq!(after.history.first().map(|h| h.rev), Some(rev));
}

#[test]
fn password_change_adds_history() {
    let (f, _agent, core) = unlocked_fixture("pwhist");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let view = core.item_view(item_req(&f, &id)).unwrap();
    let count = |v: &umay_gui::dto::ItemView| match &v.body {
        BodyView::Login { history_count, .. } => *history_count,
        other => panic!("not a login: {other:?}"),
    };
    let before = count(&view);
    let patch = json!({ "body": { "kind": "login", "password": set("new-password") } });
    core.update_item(update_req(&f, &id, view.revision, None, patch)).unwrap();
    let view = core.item_view(item_req(&f, &id)).unwrap();
    assert_eq!(count(&view), before + 1);
    let r = core.reveal_field(field_req(&f, &id, view.revision, json!({ "field": "password" }))).unwrap();
    assert_eq!(r.value.as_str(), "new-password");
}

/// A CLI-style update of the stored item: `change` edits its data.
fn cli_update(f: &Fixture, id: &str, change: impl FnOnce(&mut umay_vault::model::ItemData)) -> u64 {
    let (item, rev) = f.get(id);
    let mut data = item.data.clone();
    change(&mut data);
    let op = WriteOp::Update { id: item_id(id), base_revision: rev, kind: item.kind, data };
    assert!(matches!(f.write(op).unwrap(), Response::Written(_)));
    f.get(id).1
}

#[test]
fn stale_base_is_conflict() {
    let (f, _agent, core) = unlocked_fixture("conflict");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let (_, old) = f.get(&id);
    let new = cli_update(&f, &id, |d| d.title = Some(st("Mail (cli)")));
    let (before, _) = f.get(&id);
    let patch = json!({ "title": "Mail (app)", "body": { "kind": "login" } });
    assert_eq!(core.update_item(update_req(&f, &id, old, None, patch)), Err(CmdError::Conflict));
    let (after, rev) = f.get(&id);
    assert_eq!((after, rev), (before, new));
}

#[test]
fn rebase_keeps_untouched_change() {
    let (f, _agent, core) = unlocked_fixture("rebase");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let (old_item, old) = f.get(&id);
    let old_tag = hex(&old_item.rev_id);
    let new = cli_update(&f, &id, |d| {
        if let Some(KindBody::Login(l)) = &mut d.body {
            l.username = text("bob");
        }
    });
    let patch = json!({ "body": { "kind": "login", "password": set("app-password") } });
    // The first attempt against the old revision conflicts, the rebased one
    // goes through.
    assert_eq!(core.update_item(update_req(&f, &id, old, None, patch.clone())), Err(CmdError::Conflict));
    core.update_item(update_req(&f, &id, new, Some(&old_tag), patch)).unwrap();
    let (after, _) = f.get(&id);
    let l = login_of(&after);
    assert_eq!(l.username, text("bob"));
    assert_eq!(l.password, text("app-password"));
}

#[test]
fn rebase_with_changed_custom_fields_is_refused() {
    let (f, _agent, core) = unlocked_fixture("rebase-custom");
    let (kind, mut d) = login("Mail", "alice");
    d.custom_fields = vec![custom("a", "1"), custom("b", "2")];
    let id = f.seed(vec![(kind, d)]).remove(0);
    let old = hex(&f.get(&id).0.rev_id);
    let new = cli_update(&f, &id, |d| d.custom_fields.swap(0, 1));
    let (before, _) = f.get(&id);
    let custom_patch = json!({
        "body": { "kind": "login" },
        "custom": [
            { "source": { "from": "stored", "index": 0 }, "name": "a", "fieldType": "text", "value": set("changed") },
            { "source": { "from": "stored", "index": 1 }, "name": "b", "fieldType": "text", "value": { "op": "keep" } },
        ],
    });
    assert_eq!(
        core.update_item(update_req(&f, &id, new, Some(&old), custom_patch.clone())),
        Err(CmdError::CustomFieldsChanged)
    );
    assert_eq!(f.get(&id), (before, new));
    // A revision no longer (or never) in the history is refused the same way.
    assert_eq!(
        core.update_item(update_req(&f, &id, new, Some(&"00".repeat(16)), custom_patch.clone())),
        Err(CmdError::CustomFieldsChanged)
    );
    // The current revision's own tag needs no check: a normal save.
    let current = hex(&f.get(&id).0.rev_id);
    let keep_custom = json!({
        "body": { "kind": "login" },
        "custom": [
            { "source": { "from": "stored", "index": 0 }, "name": "b", "fieldType": "text", "value": { "op": "keep" } },
            { "source": { "from": "stored", "index": 1 }, "name": "a", "fieldType": "text", "value": { "op": "keep" } },
        ],
    });
    core.update_item(update_req(&f, &id, new, Some(&current), keep_custom)).unwrap();
    let (_, new) = f.get(&id);
    // Without custom field changes the rebase goes through.
    let patch = json!({ "title": "Mail 2", "body": { "kind": "login" } });
    core.update_item(update_req(&f, &id, new, Some(&old), patch)).unwrap();
    let (after, _) = f.get(&id);
    assert_eq!(after.data.title, Some(st("Mail 2")));
    assert_eq!(after.data.custom_fields, vec![custom("b", "2"), custom("a", "1")]);
}

#[test]
fn rebase_with_unchanged_custom_fields_goes_through() {
    let (f, _agent, core) = unlocked_fixture("rebase-same");
    let (kind, mut d) = login("Mail", "alice");
    d.custom_fields = vec![custom("a", "1"), custom("b", "2")];
    let id = f.seed(vec![(kind, d)]).remove(0);
    let old = hex(&f.get(&id).0.rev_id);
    let new = cli_update(&f, &id, |d| d.title = Some(st("Mail (cli)")));
    let patch = json!({
        "body": { "kind": "login" },
        "custom": [
            { "source": { "from": "stored", "index": 1 }, "name": "b", "fieldType": "text", "value": set("changed") },
        ],
    });
    core.update_item(update_req(&f, &id, new, Some(&old), patch)).unwrap();
    let (after, _) = f.get(&id);
    assert_eq!(after.data.title, Some(st("Mail (cli)")));
    assert_eq!(after.data.custom_fields, vec![custom("b", "changed")]);
}

/// The vault file as another device saves it after applying `edits` to
/// item `id` of `file`, one revision each, an hour from now (so its
/// revisions are newer than this device's).
fn other_device_copy(f: &Fixture, file: &[u8], id: &str, edits: &[fn(&mut ItemData)]) -> Vec<u8> {
    let password = pw();
    let unlock = Unlock::Vault { password: &password, secret_keys: std::slice::from_ref(&f.sk) };
    let mut v = Vault::open(file, unlock).unwrap();
    let now = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
        .unwrap()
        + 3600;
    let mut ctx = WriteContext { device_id: [7; 16], now };
    for edit in edits {
        let mut data = v.get(item_id(id)).unwrap().data.clone();
        edit(&mut data);
        ctx.now += 1;
        v.update_item(item_id(id), data, ctx).unwrap();
    }
    v.seal(ctx, None).unwrap().bytes
}

/// A sync merge in which the other device wins gives the item that
/// device's history, whose revision numbers repeat this device's: the
/// rebase names the revision the form was built from by its id, so a
/// history entry with the same number but other custom fields is not taken
/// for it.
#[test]
fn rebase_after_sync_merge_checks_the_revision_id() {
    let (f, _agent, core) = unlocked_fixture("rebase-merge");
    let (kind, mut d) = login("Mail", "alice");
    d.custom_fields = vec![custom("a", "1"), custom("b", "2")];
    let id = f.seed(vec![(kind, d)]).remove(0);
    let shared = std::fs::read(&f.vault_path).unwrap();
    // Here: the title changes, and the form is built from that revision.
    cli_update(&f, &id, |d| d.title = Some(st("Mail (here)")));
    let (form_item, form_rev) = f.get(&id);
    // The other device swaps the custom fields, then changes the title.
    let edits: [fn(&mut ItemData); 2] =
        [|d| d.custom_fields.swap(0, 1), |d| d.title = Some(SecretText::new("Mail (there)"))];
    let copy = other_device_copy(&f, &shared, &id, &edits);
    std::fs::write(f.vault_path.with_file_name("work (other device).umay"), copy).unwrap();
    // The agent merges the copy on its next request; the other side wins.
    let (merged, rev) = f.get(&id);
    assert_eq!(merged.data.title, Some(st("Mail (there)")));
    assert_eq!(merged.data.custom_fields, vec![custom("b", "2"), custom("a", "1")]);
    let same_number = merged.history.iter().find(|h| h.rev == form_rev).expect("a history entry with the same number");
    assert_ne!(same_number.snapshot.rev_id, form_item.rev_id);
    assert_eq!(same_number.snapshot.data.custom_fields, merged.data.custom_fields);
    let patch = json!({
        "body": { "kind": "login" },
        "custom": [
            { "source": { "from": "stored", "index": 0 }, "name": "a", "fieldType": "text", "value": set("changed") },
            { "source": { "from": "stored", "index": 1 }, "name": "b", "fieldType": "text", "value": { "op": "keep" } },
        ],
    });
    let (before, _) = f.get(&id);
    assert_eq!(
        core.update_item(update_req(&f, &id, rev, Some(&hex(&form_item.rev_id)), patch)),
        Err(CmdError::CustomFieldsChanged)
    );
    assert_eq!(f.get(&id), (before, rev));
}

#[test]
fn state_changes() {
    let (f, _agent, core) = unlocked_fixture("state");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let (_, rev) = f.get(&id);
    core.change_item_state(state_req(&f, &id, rev, "trash")).unwrap();
    assert_eq!(list(&core, &f, true), std::slice::from_ref(&id));
    assert!(list(&core, &f, false).is_empty());
    // The revision the user saw is now stale.
    assert_eq!(core.change_item_state(state_req(&f, &id, rev, "restore")), Err(CmdError::ItemChanged));
    let (_, rev) = f.get(&id);
    core.change_item_state(state_req(&f, &id, rev, "restore")).unwrap();
    assert_eq!(list(&core, &f, false), std::slice::from_ref(&id));
    let (_, rev) = f.get(&id);
    assert_eq!(core.change_item_state(state_req(&f, &id, rev + 1, "delete")), Err(CmdError::ItemChanged));
    core.change_item_state(state_req(&f, &id, rev, "delete")).unwrap();
    assert_eq!(core.item_view(item_req(&f, &id)), Err(CmdError::ItemNotFound));
    assert_eq!(core.change_item_state(state_req(&f, &id, rev, "trash")), Err(CmdError::ItemNotFound));
    assert!(list(&core, &f, false).is_empty() && list(&core, &f, true).is_empty());
}

/// A write whose high-water mark cannot be recorded (the state directory is
/// read-only) still lands: every edit command passes the vault's notice on
/// instead of dropping it.
#[cfg(unix)]
#[test]
fn write_notices_reach_the_caller() {
    use std::os::unix::fs::PermissionsExt;
    use umay_gui::dto::NoticeDto;

    struct Restore<'a>(&'a std::path::Path, u32);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    let (f, _agent, core) = unlocked_fixture("notices");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let (_, rev) = f.get(&id);
    let mode = std::fs::metadata(&f.state).unwrap().permissions().mode();
    std::fs::set_permissions(&f.state, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _restore = Restore(&f.state, mode);
    if std::fs::write(f.state.join("probe"), b"").is_ok() {
        // Permissions are not enforced (e.g. running as root): nothing to see.
        let _ = std::fs::remove_file(f.state.join("probe"));
        return;
    }
    let not_recorded = |n: &[NoticeDto]| matches!(n, [NoticeDto::MarkNotRecorded { .. }]);
    let patch = json!({ "title": "New", "body": { "kind": "note", "body": set("b") } });
    let created = core.create_item(create_req(&f, "note", patch)).unwrap();
    assert!(not_recorded(&created.notices), "{:?}", created.notices);
    let patch = json!({ "title": "Mail 2", "body": { "kind": "login" } });
    let saved = core.update_item(update_req(&f, &id, rev, None, patch)).unwrap();
    assert!(not_recorded(&saved.notices), "{:?}", saved.notices);
    let (_, rev) = f.get(&id);
    let saved = core.change_item_state(state_req(&f, &id, rev, "trash")).unwrap();
    assert!(not_recorded(&saved.notices), "{:?}", saved.notices);
    assert_eq!(list(&core, &f, true), [id]);
}

#[test]
fn missing_items_and_locked_vault() {
    let (f, _agent, core) = unlocked_fixture("missing");
    let ghost = "00000000000000000000000000000001";
    let patch = json!({ "title": "x", "body": { "kind": "login" } });
    assert_eq!(core.update_item(update_req(&f, ghost, 1, None, patch.clone())), Err(CmdError::ItemNotFound));
    assert_eq!(core.change_item_state(state_req(&f, ghost, 1, "trash")), Err(CmdError::ItemNotFound));
    core.lock_all().unwrap();
    assert_eq!(core.create_item(create_req(&f, "login", patch)), Err(CmdError::Locked));
}

/// Review Focus 4: what a compromised web view could send.
fn hostile_patches() -> Vec<Json> {
    let stored = |index: u32, value: Json| json!({ "source": { "from": "stored", "index": index }, "name": "n", "fieldType": "text", "value": value });
    let new_keep = json!({ "source": { "from": "new" }, "name": "n", "fieldType": "text", "value": { "op": "keep" } });
    let many: Vec<Json> = (0..300)
        .map(|_| json!({ "source": { "from": "new" }, "name": "n", "fieldType": "text", "value": set("v") }))
        .collect();
    vec![
        // A login patch for a card.
        json!({ "body": { "kind": "login", "password": set("MARKER-PW-1") } }),
        json!({ "body": { "kind": "card" }, "custom": [stored(0, set("x")), stored(0, set("MARKER-CUSTOM-2"))] }),
        json!({ "body": { "kind": "card" }, "custom": [stored(5, set("MARKER-CUSTOM-2"))] }),
        json!({ "body": { "kind": "card" }, "custom": [stored(5000, set("x"))] }),
        json!({ "body": { "kind": "card" }, "custom": [new_keep] }),
        json!({ "body": { "kind": "card", "pin": set(&"9".repeat(70_000)) } }),
        json!({ "body": { "kind": "card" }, "custom": many }),
        json!({ "body": { "kind": "card", "cvv": set("12\n3") } }),
        json!({ "title": "MARKER-NAME-3\rx", "body": { "kind": "card" } }),
        json!({ "body": { "kind": "card", "expiry": { "op": "set", "month": 13, "year": 2030 } } }),
    ]
}

#[test]
fn hostile_patches_write_nothing() {
    let (f, _agent, core) = unlocked_fixture("hostile");
    let (kind, mut d) = card("Visa");
    d.custom_fields = vec![custom("a", "1")];
    let id = f.seed(vec![(kind, d)]).remove(0);
    let before = f.get(&id);
    for p in hostile_patches() {
        let e = core.update_item(update_req(&f, &id, before.1, None, p.clone())).unwrap_err();
        assert!(
            matches!(e, CmdError::InvalidArgument { .. } | CmdError::InvalidValue { .. }),
            "{p:?} gave {e:?}" // Test-only values.
        );
        assert_eq!(f.get(&id), before);
    }
    // A malformed request never reaches `Core`: it does not deserialize.
    let bad =
        json!({ "vaultId": f.id(), "itemId": id, "baseRevision": 1, "patch": { "body": { "kind": "card" } }, "x": 1 });
    assert!(serde_json::from_value::<UpdateReq>(bad).is_err());
}

fn huge_custom() -> Json {
    let fields: Vec<Json> = (0..20)
        .map(|i| {
            json!({
                "source": { "from": "new" },
                "name": format!("f{i}"),
                "fieldType": "hidden",
                "value": set(&"x".repeat(65_536)),
            })
        })
        .collect();
    Json::Array(fields)
}

#[test]
fn oversized_item_is_too_large() {
    let (f, _agent, core) = unlocked_fixture("toolarge");
    let id = f.seed(vec![login("Mail", "alice")]).remove(0);
    let before = f.get(&id);
    let patch = json!({ "body": { "kind": "login" }, "custom": huge_custom() });
    assert_eq!(core.update_item(update_req(&f, &id, before.1, None, patch)), Err(CmdError::TooLarge));
    assert_eq!(f.get(&id), before);
    let patch = json!({ "title": "Big", "body": { "kind": "login" }, "custom": huge_custom() });
    assert_eq!(core.create_item(create_req(&f, "login", patch)), Err(CmdError::TooLarge));
    assert_eq!(list(&core, &f, false), [id]);
}

#[test]
fn edit_errors_contain_no_secret() {
    let (f, _agent, core) = unlocked_fixture("nosecret");
    let (kind, mut d) = card("Visa");
    d.custom_fields = vec![custom("a", "1"), custom("b", "2")];
    let id = f.seed(vec![(kind, d)]).remove(0);
    let (old_item, old) = f.get(&id);
    let old_tag = hex(&old_item.rev_id);
    let mut errors = Vec::new();
    for p in hostile_patches() {
        errors.push(core.update_item(update_req(&f, &id, old, None, p)).unwrap_err());
    }
    let new = cli_update(&f, &id, |d| d.custom_fields.swap(0, 1));
    let secret_patch = json!({
        "title": "MARKER-NAME-3",
        "body": { "kind": "card", "pin": set("MARKER-PW-1") },
        "custom": [{ "source": { "from": "stored", "index": 0 }, "name": "MARKER-NAME-3", "fieldType": "hidden",
                     "value": set("MARKER-CUSTOM-2") }],
    });
    errors.push(core.update_item(update_req(&f, &id, old, None, secret_patch.clone())).unwrap_err());
    errors.push(core.update_item(update_req(&f, &id, new, Some(&old_tag), secret_patch)).unwrap_err());
    let big = json!({ "title": "MARKER-NAME-3", "body": { "kind": "login" }, "custom": huge_custom() });
    errors.push(core.create_item(create_req(&f, "login", big)).unwrap_err());
    errors.push(core.change_item_state(state_req(&f, &id, old, "delete")).unwrap_err());
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["Conflict", "CustomFieldsChanged", "TooLarge", "ItemChanged", "InvalidValue", "InvalidArgument"] {
        assert!(codes.contains(&code), "{code} not exercised");
    }
    for e in &errors {
        let shown = format!("{e:?} {e} {}", serde_json::to_string(e).unwrap());
        for m in MARKERS {
            assert!(!shown.contains(m), "an error shows a secret");
        }
    }
    // The requests' `Debug` hides the values too.
    let r = update_req(
        &f,
        &id,
        new,
        None,
        json!({ "title": "MARKER-NAME-3", "body": { "kind": "card", "pin": set("MARKER-PW-1") } }),
    );
    let shown = format!("{r:?}");
    for m in MARKERS {
        assert!(!shown.contains(m), "a request's Debug shows a secret");
    }
}

/// The vault adds the old password to the history when the password
/// changes; the size check must count it.
#[test]
fn password_history_growth_is_too_large() {
    let (f, _agent, core) = unlocked_fixture("toolarge-history");
    let (kind, mut d) = login("Mail", "alice");
    if let Some(KindBody::Login(l)) = &mut d.body {
        l.password = Some(st(&"p".repeat(60 * 1024)));
    }
    d.custom_fields = (0..14).map(|i| custom(&format!("f{i}"), &"x".repeat(65_536))).collect();
    // Fill the item to about 30 000 bytes below the limit.
    let len = |d: &umay_vault::model::ItemData| umay_vault::cbor::encode(&d.encode()).len();
    let fill = umay_vault::MAX_ITEM_BODY - 30_000 - len(&d);
    d.custom_fields.push(custom("fill", &"y".repeat(fill)));
    let id = f.seed(vec![(kind, d)]).remove(0);
    let before = f.get(&id);
    // The new data alone fits; with the old password in the history it does not.
    let patch = json!({ "body": { "kind": "login", "password": set(&"q".repeat(60 * 1024)) } });
    assert_eq!(core.update_item(update_req(&f, &id, before.1, None, patch)), Err(CmdError::TooLarge));
    // Nothing written and the vault still unlocked.
    assert_eq!(f.get(&id), before);
    assert_eq!(core.item_view(item_req(&f, &id)).unwrap().revision, before.1);
    // A small password change still fits.
    let patch = json!({ "body": { "kind": "login", "password": set("short") } });
    core.update_item(update_req(&f, &id, before.1, None, patch)).unwrap();
}

fn gen_req(v: Json) -> GenerateReq {
    serde_json::from_value(v).unwrap()
}

/// `classes` holds any of `l`, `u`, `d`, `s`.
fn password_opts(length: u64, classes: &str) -> GenerateReq {
    let on = |c| classes.contains(c);
    gen_req(json!({
        "mode": "password", "length": length, "lower": on('l'), "upper": on('u'), "digits": on('d'),
        "symbols": on('s'), "avoidAmbiguous": false,
    }))
}

fn passphrase_opts(words: u64, separator: &str) -> GenerateReq {
    gen_req(
        json!({ "mode": "passphrase", "words": words, "separator": separator, "capitalize": false, "number": false }),
    )
}

fn strength_req(password: &str, hints: &[&str]) -> StrengthReq {
    serde_json::from_value(json!({ "password": password, "hints": hints })).unwrap()
}

fn copy_req(value: &str, vault_id: Option<&str>) -> CopyGeneratedReq {
    serde_json::from_value(json!({ "value": value, "vaultId": vault_id })).unwrap()
}

fn invalid_value(field: &'static str) -> CmdError {
    CmdError::InvalidValue { field }
}

#[test]
fn generate_respects_options() {
    // No agent is needed.
    let core = Fixture::new("gen").core();
    let g = core.generate_password(password_opts(32, "lud")).unwrap();
    assert_eq!(g.value.chars().count(), 32);
    assert!(g.value.chars().all(|c| c.is_ascii_alphanumeric()), "no symbol expected");
    assert!(g.entropy_bits > 100.0);
    let g = core.generate_password(passphrase_opts(5, ".")).unwrap();
    assert_eq!(g.value.split('.').count(), 5);
    assert!(g.entropy_bits > 50.0);
    // Capitalize and number are passed on.
    let g = core
        .generate_password(gen_req(
            json!({ "mode": "passphrase", "words": 3, "separator": "-", "capitalize": true, "number": true }),
        ))
        .unwrap();
    assert!(g.value.split('-').all(|w| w.chars().next().is_some_and(char::is_uppercase)), "{:?}", g.value.len());
    assert!(g.value.chars().any(|c| c.is_ascii_digit()));

    assert_eq!(core.generate_password(password_opts(3, "luds")).unwrap_err(), invalid_value("length"));
    assert_eq!(core.generate_password(password_opts(129, "luds")).unwrap_err(), invalid_value("length"));
    assert_eq!(core.generate_password(password_opts(20, "")).unwrap_err(), invalid_value("classes"));
    assert_eq!(core.generate_password(passphrase_opts(2, "-")).unwrap_err(), invalid_value("words"));
    assert_eq!(core.generate_password(passphrase_opts(21, "-")).unwrap_err(), invalid_value("words"));
    assert_eq!(core.generate_password(passphrase_opts(4, &"-".repeat(17))).unwrap_err(), invalid_value("separator"));
    assert!(core.generate_password(passphrase_opts(4, &"-".repeat(16))).is_ok());
}

#[test]
fn strength_reports_codes() {
    // Works with no agent running.
    let core = Fixture::new("strength").core();
    let s = core.password_strength(strength_req("ertyui", &[])).unwrap();
    assert!(s.score <= 1, "{}", s.score);
    assert_eq!(s.warning.as_deref(), Some("StraightRowsOfKeysAreEasyToGuess"));
    assert!(!s.truncated);
    assert!(s.guesses_log10 > 0.0);
    // A long password is cut for evaluation.
    assert!(core.password_strength(strength_req(&"a1B!".repeat(40), &[])).unwrap().truncated);
    // Hints are accepted.
    core.password_strength(strength_req("alice1234", &["alice", "example.com"])).unwrap();
    let invalid = |field| Err(CmdError::InvalidArgument { field });
    let r = |res: Result<_, CmdError>| res.map(|_: umay_gui::dto::StrengthDto| ());
    assert_eq!(r(core.password_strength(strength_req(&"x".repeat(65_537), &[]))), invalid("password"));
    assert!(core.password_strength(strength_req(&"x".repeat(65_536), &[])).is_ok());
    assert_eq!(r(core.password_strength(strength_req("x", &["a", "b", "c", "d", "e"]))), invalid("hints"));
    assert_eq!(r(core.password_strength(strength_req("x", &[&"h".repeat(257)]))), invalid("hints"));
    assert!(core.password_strength(strength_req("x", &[&"h".repeat(256), "b", "c", "d"])).is_ok());
}

/// A fixture whose launcher path is the real `umay`, with the clipboard
/// helper writing to the returned sink file instead of the clipboard.
fn clipboard_fixture(tag: &str) -> (Fixture, Core, std::path::PathBuf) {
    let mut f = Fixture::new(tag);
    f.exe = real_umay();
    let sink = f.tmp.0.join("clipboard.txt");
    let mut core = f.core();
    core.set_test_hooks(TestHooks {
        child_env: vec![
            (OsString::from("UMAY_INSECURE_TEST_KDF"), OsString::from("1")),
            (OsString::from("UMAY_TEST_CLIPBOARD_SINK"), sink.clone().into_os_string()),
        ],
        ..TestHooks::default()
    })
    .unwrap();
    (f, core, sink)
}

#[test]
fn copy_generated_only_accepts_generated() {
    let (_f, core, sink) = clipboard_fixture("copygen");
    let g = core.generate_password(password_opts(24, "luds")).unwrap();
    let copied = core.copy_generated(copy_req(&g.value, None)).unwrap();
    assert_eq!(copied.clear_after_secs, 30);
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), g.value.as_str());

    // Anything else is refused and never reaches the clipboard.
    assert_eq!(core.copy_generated(copy_req("hunter2", None)), Err(CmdError::Refused));
    assert_eq!(core.copy_generated(copy_req("", None)), Err(CmdError::Refused));
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), g.value.as_str());

    // Only the last 16 generated values are remembered.
    let (_f2, core, sink) = clipboard_fixture("copygen16");
    let values: Vec<_> = (0..17).map(|_| core.generate_password(passphrase_opts(4, "-")).unwrap().value).collect();
    assert_eq!(core.copy_generated(copy_req(&values[0], None)), Err(CmdError::Refused));
    assert!(!sink.exists());
    core.copy_generated(copy_req(&values[1], None)).unwrap();
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), values[1].as_str());
    // The helper's test sink is a new file each time.
    std::fs::remove_file(&sink).unwrap();
    core.copy_generated(copy_req(&values[16], None)).unwrap();

    // A malformed vault id is a shape problem.
    let g = core.generate_password(password_opts(20, "luds")).unwrap();
    assert_eq!(
        core.copy_generated(copy_req(&g.value, Some("nope"))),
        Err(CmdError::InvalidArgument { field: "vaultId" })
    );
}

#[test]
fn copy_generated_uses_the_vault_delay_when_unlocked() {
    let mut f = Fixture::new("copygen-vault");
    f.exe = real_umay();
    let _agent = Agent::start(&f.state, f.build());
    let sink = f.tmp.0.join("clipboard.txt");
    let mut core = f.core();
    core.set_test_hooks(TestHooks {
        child_env: vec![
            (OsString::from("UMAY_INSECURE_TEST_KDF"), OsString::from("1")),
            (OsString::from("UMAY_TEST_CLIPBOARD_SINK"), sink.clone().into_os_string()),
        ],
        ..TestHooks::default()
    })
    .unwrap();
    // Locked vault: the default delay.
    let g = core.generate_password(password_opts(20, "luds")).unwrap();
    assert_eq!(core.copy_generated(copy_req(&g.value, Some(&f.id()))).unwrap().clear_after_secs, 30);
    std::fs::remove_file(&sink).unwrap();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(umay_gui::dto::UnlockOutcome::Unlocked { .. })));
    let secs = core.copy_generated(copy_req(&g.value, Some(&f.id()))).unwrap().clear_after_secs;
    assert_eq!(secs, 30, "the vault's default setting");
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), g.value.as_str());
}

#[test]
fn keep_alive_renews_idle() {
    let f = Fixture::new("keepalive");
    let _agent = Agent::start_with_idle(&f.state, f.build(), Duration::from_secs(2));
    let core = f.core();
    let vault = || -> VaultReq { serde_json::from_value(json!({ "vaultId": f.id() })).unwrap() };
    // Locked: nothing to keep alive.
    assert_eq!(core.keep_alive(vault()), Err(CmdError::Locked));
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(umay_gui::dto::UnlockOutcome::Unlocked { .. })));
    // Twice the idle time with a keep-alive every half second.
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(500));
        core.keep_alive(vault()).unwrap();
        assert_eq!(core.current_unlocked(), Ok(Some(true)));
    }
    // Without it the idle lock comes (the agent checks every 500 ms).
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(core.current_unlocked(), Ok(Some(false)));
    assert_eq!(core.keep_alive(vault()), Err(CmdError::Locked));
}
