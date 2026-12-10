//! Shared vault operations (direct mode and agent).

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{card, fixture, login, open};
use umay_agent::ops::{self, OpsError};
use umay_agent::proto::{CopyField, WriteOp};
use umay_vault::model::{ItemId, ItemKind, ItemState};

fn create(kind: ItemKind, data: umay_vault::model::ItemData) -> WriteOp {
    WriteOp::Create { kind, data, skip_duplicate: false }
}

fn ids(o: &mut umay_vault::session::OpenVault, f: &common::Fixture, ops_: Vec<WriteOp>) -> Vec<ItemId> {
    ops::write(o, &f.state, ops_, 300).unwrap().ids
}

#[test]
fn resolve_by_id_prefix_and_title() {
    let f = fixture("resolve");
    let mut o = open(&f);
    let [a, _] = ids(
        &mut o,
        &f,
        vec![create(ItemKind::Login, login("Bank", "p1")), create(ItemKind::Login, login("Mail", "p2"))],
    )[..] else {
        panic!()
    };
    let prefix = umay_vault::local::hex(&a.0)[..6].to_owned();
    assert_eq!(ops::resolve(&o, &prefix, false).unwrap(), a);
    assert_eq!(ops::resolve(&o, "bANK", false).unwrap(), a);
    assert!(matches!(ops::resolve(&o, "nothing", false), Err(OpsError::NotFound)));
}

#[test]
fn resolve_ambiguous_lists_at_most_ten() {
    let f = fixture("ambig");
    let mut o = open(&f);
    let many: Vec<WriteOp> = (0..12).map(|i| create(ItemKind::Login, login("Same", &format!("p{i}")))).collect();
    ids(&mut o, &f, many);
    match ops::resolve(&o, "same", false) {
        Err(OpsError::Ambiguous(list)) => {
            assert_eq!(list.len(), 10);
            assert!(list.iter().all(|(_, t)| t.as_str() == "Same"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn resolve_ignores_trash_unless_asked() {
    let f = fixture("trash");
    let mut o = open(&f);
    let a = ids(&mut o, &f, vec![create(ItemKind::Login, login("Old", "p"))])[0];
    ids(&mut o, &f, vec![WriteOp::Trash { id: a }]);
    assert!(matches!(ops::resolve(&o, "old", false), Err(OpsError::NotFound)));
    assert_eq!(ops::resolve(&o, "old", true).unwrap(), a);
}

#[test]
fn list_summary_has_no_secrets() {
    let f = fixture("summary");
    let mut o = open(&f);
    ids(
        &mut o,
        &f,
        vec![
            create(ItemKind::Login, login("Bank", "pw-secret")),
            create(ItemKind::Card, card("Visa", "4111111111111111")),
        ],
    );
    let list = ops::list(&o, ItemState::Active, None);
    assert_eq!(list.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(), ["Bank", "Visa"]);
    for s in &list {
        assert!(!s.title.contains("pw-secret") && !s.subtitle.contains("pw-secret"));
        assert!(!s.subtitle.contains("4111111111111111"));
    }
    assert_eq!(list[0].subtitle.as_str(), "alice  https://bank.example");
    assert_eq!(list[1].subtitle.as_str(), "•••• 1111");
    assert_eq!(ops::list(&o, ItemState::Active, Some(ItemKind::Card)).len(), 1);
    assert_eq!(ops::search(&o, "ALICE").len(), 1);
}

#[test]
fn write_is_all_or_nothing() {
    let f = fixture("atomic");
    let mut o = open(&f);
    let before = std::fs::read(&f.vault_path).unwrap();
    let r = ops::write(
        &mut o,
        &f.state,
        vec![create(ItemKind::Login, login("A", "p")), WriteOp::Trash { id: ItemId([0xEE; 16]) }],
        300,
    );
    assert!(matches!(r, Err(OpsError::NotFound)), "{r:?}");
    assert_eq!(std::fs::read(&f.vault_path).unwrap(), before, "nothing written");
    assert!(ops::list(&o, ItemState::Active, None).is_empty(), "in-memory change discarded");
}

#[test]
fn write_stale_revision_conflicts() {
    let f = fixture("stale");
    let mut o = open(&f);
    let a = ids(&mut o, &f, vec![create(ItemKind::Login, login("A", "p"))])[0];
    let (_, rev) = ops::get(&o, a).unwrap();
    let upd = |t: &str| WriteOp::Update { id: a, base_revision: rev, kind: ItemKind::Login, data: login(t, "p") };
    ops::write(&mut o, &f.state, vec![upd("B")], 301).unwrap();
    assert!(matches!(ops::write(&mut o, &f.state, vec![upd("C")], 302), Err(OpsError::Conflict)));
    assert_eq!(ops::get(&o, a).unwrap().0.data.title.unwrap().expose(), "B");
}

#[test]
fn write_skips_duplicates() {
    let f = fixture("dup");
    let mut o = open(&f);
    let dup = || WriteOp::Create { kind: ItemKind::Login, data: login("A", "p"), skip_duplicate: true };
    let r = ops::write(&mut o, &f.state, vec![dup(), dup()], 300).unwrap();
    assert_eq!((r.ids.len(), r.skipped_duplicates), (1, 1));
    let r = ops::write(&mut o, &f.state, vec![dup()], 301).unwrap();
    assert_eq!((r.ids.len(), r.skipped_duplicates), (0, 1));
    let items = vec![(ItemKind::Login, login("A", "p")), (ItemKind::Login, login("B", "p"))];
    assert_eq!(ops::count_new(&o, &items), (1, 1));
}

#[test]
fn audit_reports_weak_and_reused() {
    let f = fixture("audit");
    let mut o = open(&f);
    let strong = "vX9#qL2!mZ7@tR4$wK8%";
    let [weak, r1, r2] = ids(
        &mut o,
        &f,
        vec![
            create(ItemKind::Login, login("Weak", "password1")),
            create(ItemKind::Login, login("R1", strong)),
            create(ItemKind::Login, login("R2", strong)),
        ],
    )[..] else {
        panic!()
    };
    let a = ops::audit(&o);
    let by = |id| a.iter().find(|e| e.id == id).unwrap();
    assert!(by(weak).weak_score.is_some_and(|s| s < 3));
    assert_eq!(by(weak).reused_in, 1);
    assert_eq!((by(r1).reused_in, by(r2).reused_in), (2, 2));
    assert_eq!(by(r1).weak_score, None);
}

#[test]
fn info_reports_alias_and_clipboard_delay() {
    let f = fixture("info");
    let o = open(&f);
    let i = ops::info(&o);
    assert_eq!(i.alias.as_deref(), Some("work"));
    assert_eq!(i.clipboard_clear_secs, 30);
    assert!(i.latest_change >= 100);
}

#[cfg(unix)]
#[test]
fn failed_save_leaves_no_unsaved_changes() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture("failsave");
    let mut o = open(&f);
    let dir = f.vault_path.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = ops::write(&mut o, &f.state, vec![create(ItemKind::Login, login("Failed write", "p"))], 300);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err());
    assert!(ops::list(&o, ItemState::Active, None).is_empty(), "failed write still in memory");
    ids(&mut o, &f, vec![create(ItemKind::Login, login("Later write", "p"))]);
    let titles: Vec<String> =
        ops::list(&open(&f), ItemState::Active, None).into_iter().map(|s| s.title.to_string()).collect();
    assert_eq!(titles, ["Later write"]);
}

#[test]
fn write_of_only_duplicates_does_not_touch_the_file() {
    let f = fixture("noopdup");
    let mut o = open(&f);
    let dup = || WriteOp::Create { kind: ItemKind::Login, data: login("A", "p"), skip_duplicate: true };
    ops::write(&mut o, &f.state, vec![dup()], 300).unwrap();
    let before = std::fs::read(&f.vault_path).unwrap();
    let r = ops::write(&mut o, &f.state, vec![dup()], 301).unwrap();
    assert_eq!(r.skipped_duplicates, 1);
    assert_eq!(std::fs::read(&f.vault_path).unwrap(), before);
}

#[test]
fn oversized_item_is_a_vault_error_not_a_session_error() {
    let f = fixture("oversize");
    let mut o = open(&f);
    let data = oversized_login();
    let r = ops::write(&mut o, &f.state, vec![create(ItemKind::Login, data)], 300);
    assert!(
        matches!(r, Err(OpsError::Vault(umay_vault::VaultError::ItemTooLarge))),
        "expected Vault(ItemTooLarge), got {r:?}"
    );
    assert!(ops::list(&o, ItemState::Active, None).is_empty(), "refused item still in memory");
    ids(&mut o, &f, vec![create(ItemKind::Login, login("Later", "p"))]);
}

/// Over `MAX_ITEM_BODY` in total, while each string stays under the CBOR
/// string limit (one oversized string is refused earlier, as malformed).
fn oversized_login() -> umay_vault::model::ItemData {
    let half = "x".repeat(umay_vault::MAX_ITEM_BODY / 2 + 1);
    let mut data = login("Big", &half);
    if let Some(umay_vault::model::KindBody::Login(l)) = &mut data.body {
        l.username = Some(half.as_str().into());
    }
    data
}

// --- Browser extension operations ---

fn page(url: &str) -> umay_agent::urlmatch::PageUrl {
    umay_agent::urlmatch::parse_page(url).unwrap()
}

#[test]
fn ext_matches_filters() {
    let f = fixture("extmatch");
    let items = common::add_ext_items(&f);
    let o = open(&f);
    let list = ops::ext_matches(&o, "work", &page("https://github.com/login"));
    assert_eq!(list.len(), 1, "the trashed login and the card are not offered");
    let m = &list[0];
    assert_eq!((m.vault_id, m.item_id), (f.vault_id, items.github));
    assert_eq!((m.vault_name.as_str(), m.title.as_str()), ("work", "GitHub"));
    assert_eq!(m.username.as_deref().map(String::as_str), Some("octo"));
    assert!(m.has_totp && !m.downgrade);
    let exact = ops::ext_matches(&o, "work", &page("https://x.com/a?q=1"));
    assert_eq!(exact.len(), 1);
    assert_eq!(
        (exact[0].item_id, exact[0].strength, exact[0].has_totp),
        (items.exact, umay_agent::urlmatch::Strength::Exact, false)
    );
    assert!(ops::ext_matches(&o, "work", &page("https://x.com/b")).is_empty());
    assert!(ops::ext_matches(&o, "work", &page("https://evil.com")).is_empty());
    // A downgrade is listed, marked.
    let down = ops::ext_matches(&o, "work", &page("http://github.com"));
    assert_eq!(down.len(), 1);
    assert!(down[0].downgrade);
}

#[test]
fn ext_credential_rechecks_url() {
    let f = fixture("extcred");
    let items = common::add_ext_items(&f);
    let o = open(&f);
    let (u, p) = ops::ext_credential(&o, items.github, &page("https://github.com"), false).unwrap();
    assert_eq!((u.unwrap().as_str(), p.unwrap().as_str()), ("octo", "gh-pass"));
    for (id, url) in [
        (items.github, "https://evil.com"),
        (items.github, "https://github.com.evil.com"),
        (items.trashed, "https://github.com"),
        (items.card, "https://github.com"),
        (ItemId([0x77; 16]), "https://github.com"),
    ] {
        assert!(matches!(ops::ext_credential(&o, id, &page(url), true), Err(OpsError::NotFound)), "{url}");
    }
}

#[test]
fn ext_credential_downgrade_needs_consent() {
    let f = fixture("extdown");
    let items = common::add_ext_items(&f);
    let o = open(&f);
    let http = page("http://github.com");
    assert!(matches!(ops::ext_credential(&o, items.github, &http, false), Err(OpsError::NotFound)));
    let (_, p) = ops::ext_credential(&o, items.github, &http, true).unwrap();
    assert_eq!(p.unwrap().as_str(), "gh-pass");
    // An http-only login on its http page is no downgrade.
    let (_, p) = ops::ext_credential(&o, items.old, &page("http://old.example"), false).unwrap();
    assert_eq!(p.unwrap().as_str(), "old-pass");
    // The same rule for copy.
    let copy = |allow| ops::ext_value(&o, items.github, &http, allow, CopyField::Password, 0);
    assert!(matches!(copy(false), Err(OpsError::NotFound)));
    assert_eq!(copy(true).unwrap().0.as_str(), "gh-pass");
}

#[test]
fn ext_value_totp_rfc6238() {
    let f = fixture("exttotp");
    let items = common::add_ext_items(&f);
    let o = open(&f);
    let gh = page("https://github.com");
    let (code, clear) = ops::ext_value(&o, items.github, &gh, false, CopyField::Totp, 59).unwrap();
    assert_eq!(code.as_str(), "287082");
    assert_eq!(clear, 30, "the vault's clipboard clear delay (default)");
    let (user, _) = ops::ext_value(&o, items.github, &gh, false, CopyField::Username, 59).unwrap();
    assert_eq!(user.as_str(), "octo");
    // The URL is checked for copy too.
    let evil = page("https://evil.com");
    assert!(matches!(ops::ext_value(&o, items.github, &evil, true, CopyField::Totp, 59), Err(OpsError::NotFound)));
}

#[test]
fn ext_value_missing_field_not_found() {
    let f = fixture("extmiss");
    let items = common::add_ext_items(&f);
    let o = open(&f);
    let old = page("http://old.example");
    assert!(matches!(ops::ext_value(&o, items.old, &old, false, CopyField::Totp, 59), Err(OpsError::NotFound)));
    assert!(matches!(
        ops::ext_value(&o, items.card, &page("https://github.com"), true, CopyField::Password, 59),
        Err(OpsError::NotFound)
    ));
    assert!(matches!(
        ops::ext_value(&o, items.trashed, &page("https://github.com"), true, CopyField::Password, 59),
        Err(OpsError::NotFound)
    ));
}

#[test]
fn ext_credential_without_username_or_password_not_found() {
    let f = fixture("extempty");
    let mut o = open(&f);
    let mut empty =
        common::web_login("Empty", "", "", "https://empty.example", umay_vault::model::UrlMatch::Etld1, false);
    let mut none = common::web_login("None", "", "", "https://none.example", umay_vault::model::UrlMatch::Etld1, false);
    if let Some(umay_vault::model::KindBody::Login(l)) = &mut none.body {
        l.username = None;
        l.password = None;
    }
    if let Some(umay_vault::model::KindBody::Login(l)) = &mut empty.body {
        l.password = Some("only-pass".into());
        l.username = None;
    }
    let ids = ids(&mut o, &f, vec![create(ItemKind::Login, none), create(ItemKind::Login, empty)]);
    let r = ops::ext_credential(&o, ids[0], &page("https://none.example"), false);
    assert!(matches!(r, Err(OpsError::NotFound)));
    // One of the two is enough.
    let (user, pass) = ops::ext_credential(&o, ids[1], &page("https://empty.example"), false).unwrap();
    assert!(user.is_none());
    assert_eq!(pass.unwrap().as_str(), "only-pass");
}

#[test]
fn ext_credential_with_empty_fields_not_found() {
    let f = fixture("extblank");
    let mut o = open(&f);
    let blank = common::web_login("Blank", "", "", "https://blank.example", umay_vault::model::UrlMatch::Etld1, false);
    let id = ids(&mut o, &f, vec![create(ItemKind::Login, blank)])[0];
    let r = ops::ext_credential(&o, id, &page("https://blank.example"), false);
    assert!(matches!(r, Err(OpsError::NotFound)));
}
