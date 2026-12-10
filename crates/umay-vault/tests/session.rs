//! `umay_vault::session`: open with rollback policy, conflict copies, refresh, save.

// Every test builds its fixture with `Vault::save`, which fsyncs a directory;
// Miri does not support that (`fsync` on a directory descriptor).
#![cfg(not(miri))]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};

use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::local::{KnownVault, LocalState};
use umay_vault::model::{ItemData, ItemKind, KindBody, Login, SecretText, VaultMeta};
use umay_vault::session::{Credentials, Notice, OpenVault, RollbackPolicy, SessionError};
use umay_vault::{Vault, WriteContext};

const PASSWORD: &str = "correct horse battery staple";
const DEVICE: [u8; 16] = [0xD1; 16];

struct Fixture {
    _tmp: TempDir,
    state: PathBuf,
    vault_path: PathBuf,
    vault_id: [u8; 16],
}

/// Minimal self-cleaning temp dir (no extra dev-dependency).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n: [u8; 8] = umay_crypto::rng::array().unwrap();
        let p = std::env::temp_dir().join(format!("umay-session-{tag}-{}", umay_vault::local::hex(&n)));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pw() -> MasterPassword {
    MasterPassword::new(PASSWORD).unwrap()
}

fn sk() -> SecretKey {
    SecretKey::insecure_from_bytes(&[1; 16])
}

fn login(title: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login { password: Some("pw-secret".into()), ..Login::default() })),
        ..ItemData::default()
    }
}

fn wctx(now: i64) -> WriteContext {
    WriteContext { device_id: DEVICE, now }
}

/// A saved vault with one item, registered in a fresh local state.
fn fixture(tag: &str) -> Fixture {
    let tmp = TempDir::new(tag);
    let state = tmp.0.join("state");
    let sync = tmp.0.join("sync");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&sync).unwrap();
    let vault_path = sync.join("vault.umay");
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    let mut v = Vault::create(&pw(), &sk(), params, VaultMeta::default(), wctx(100)).unwrap();
    v.create_item(ItemKind::Login, login("Bank"), wctx(101)).unwrap();
    v.save(&vault_path, &state.join("locks"), wctx(102), None).unwrap();
    let vault_id = v.vault_id();
    LocalState::update(&state, |st| {
        st.device_id = DEVICE;
        st.register_vault(vault_id, vault_path.clone(), None)
    })
    .unwrap();
    Fixture { _tmp: tmp, state, vault_path, vault_id }
}

fn known(f: &Fixture) -> KnownVault {
    LocalState::load(&f.state).unwrap().unwrap().vault(&f.vault_id).cloned().unwrap()
}

fn open(f: &Fixture, policy: RollbackPolicy) -> Result<(OpenVault, umay_vault::session::Notices), SessionError> {
    let (password, secret_key) = (pw(), sk());
    OpenVault::open(
        &f.state,
        known(f),
        DEVICE,
        Credentials::Password { password: &password, secret_key: &secret_key },
        policy,
        200,
    )
}

fn titles(o: &OpenVault) -> Vec<String> {
    let mut t: Vec<String> =
        o.vault.items().filter_map(|(_, i)| i.data.title.as_ref().map(|s| s.expose().to_owned())).collect();
    t.sort();
    t
}

fn add_and_save(o: &mut OpenVault, state: &Path, title: &str, now: i64) {
    o.vault.create_item(ItemKind::Login, login(title), o.write_ctx(now)).unwrap();
    o.save(state, now).unwrap();
}

#[test]
fn open_records_high_water() {
    let f = fixture("hw");
    assert!(known(&f).high_water.is_none());
    let (o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let mark = known(&f).high_water.unwrap();
    assert_eq!(mark.revision, o.vault.manifest().vault_revision);
}

#[test]
fn open_refuses_older_file_under_refuse() {
    let f = fixture("rb");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut o, &f.state, "New", 300);
    drop(o);
    std::fs::write(&f.vault_path, &old).unwrap();
    match open(&f, RollbackPolicy::Refuse) {
        Err(SessionError::SuspectedRollback(info)) => assert!(info.found < info.seen, "{info:?}"),
        other => panic!("expected SuspectedRollback, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn open_accepts_older_file_under_accept_and_resets_mark() {
    let f = fixture("rba");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut o, &f.state, "New", 300);
    let seen = known(&f).high_water.unwrap().revision;
    drop(o);
    std::fs::write(&f.vault_path, &old).unwrap();
    let (o, _) = open(&f, RollbackPolicy::Accept).unwrap();
    let mark = known(&f).high_water.unwrap();
    assert!(mark.revision < seen);
    assert_eq!(mark.revision, o.vault.manifest().vault_revision);
}

#[test]
fn open_rejects_different_vault_id() {
    let f = fixture("diff");
    let g = fixture("diff2");
    std::fs::copy(&g.vault_path, &f.vault_path).unwrap();
    // Same password and Secret Key, so the file opens; the id differs.
    assert!(matches!(open(&f, RollbackPolicy::Refuse), Err(SessionError::DifferentVault(_))));
}

#[test]
fn conflict_copy_is_merged_and_moved() {
    let f = fixture("cc");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let base = std::fs::read(&f.vault_path).unwrap();
    // Another device edits the same base and its sync client writes a conflict copy.
    let mut other = a.vault.reopen(&base).unwrap();
    other.create_item(ItemKind::Login, login("From other"), WriteContext { device_id: [0xD2; 16], now: 250 }).unwrap();
    let conflict = f.vault_path.with_file_name("vault.sync-conflict-1.umay");
    other.save(&conflict, &f.state.join("locks"), WriteContext { device_id: [0xD2; 16], now: 251 }, None).unwrap();
    add_and_save(&mut a, &f.state, "Local", 260);
    drop(a);

    let (o, notices) = open(&f, RollbackPolicy::Refuse).unwrap();
    assert_eq!(titles(&o), ["Bank", "From other", "Local"]);
    assert!(!conflict.exists());
    assert!(f.vault_path.with_file_name(".umay-conflicts").join("vault.sync-conflict-1.umay").exists());
    assert!(notices.0.iter().any(|n| matches!(n, Notice::MergedConflictCopy { .. })), "{notices:?}");
}

#[test]
fn refresh_without_change_is_noop() {
    let f = fixture("noop");
    let (mut o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let rev = o.vault.manifest().vault_revision;
    let n = o.refresh(&f.state, 300).unwrap();
    assert!(n.0.is_empty(), "{n:?}");
    assert_eq!(o.vault.manifest().vault_revision, rev);
}

#[test]
fn refresh_sees_newer_file() {
    let f = fixture("newer");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let (mut b, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut b, &f.state, "Written by b", 300);
    a.refresh(&f.state, 301).unwrap();
    assert_eq!(titles(&a), ["Bank", "Written by b"]);
}

#[test]
fn refresh_detects_rollback() {
    let f = fixture("refrb");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut a, &f.state, "New", 300);
    std::fs::write(&f.vault_path, &old).unwrap();
    assert!(matches!(a.refresh(&f.state, 301), Err(SessionError::SuspectedRollback(_))));
}

#[test]
fn refresh_fails_after_rekey() {
    let f = fixture("rekey");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let (mut b, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    b.vault.rekey(&pw(), &sk(), KdfParams::default_for(SlotType::PasswordAndSecretKey)).unwrap();
    b.save(&f.state, 300).unwrap();
    assert!(matches!(a.refresh(&f.state, 301), Err(SessionError::Open(_))));
}

#[test]
fn save_merges_concurrent_write() {
    let f = fixture("conc");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let (mut b, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut b, &f.state, "B", 300);
    a.vault.create_item(ItemKind::Login, login("A"), a.write_ctx(301)).unwrap();
    let n = a.save(&f.state, 302).unwrap();
    assert!(n.0.iter().any(|n| matches!(n, Notice::MergedConcurrentWrite { .. })), "{n:?}");
    assert_eq!(titles(&a), ["A", "B", "Bank"]);
}

#[test]
fn errors_and_notices_carry_no_secrets() {
    let f = fixture("g9");
    let (o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let rendered = format!("{o:?}");
    assert!(!rendered.contains("pw-secret") && !rendered.contains(PASSWORD), "{rendered}");
    let _ = SecretText::new("x");
}

#[test]
fn refresh_detects_rollback_to_bytes_held_in_memory() {
    let f = fixture("heldrb");
    let held = std::fs::read(&f.vault_path).unwrap();
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    // Another process writes a newer revision and records its mark...
    let (mut b, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut b, &f.state, "From direct mode", 300);
    // ...then the old bytes (identical to what `a` holds) are put back.
    std::fs::write(&f.vault_path, &held).unwrap();
    assert!(matches!(a.refresh(&f.state, 301), Err(SessionError::SuspectedRollback(_))));
}

#[test]
fn refresh_keeps_previous_contents_when_rollback_detected() {
    let f = fixture("keep");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut a, &f.state, "New", 300);
    std::fs::write(&f.vault_path, &old).unwrap();
    assert!(a.refresh(&f.state, 301).is_err());
    assert_eq!(titles(&a), ["Bank", "New"], "rolled-back contents must not be installed");
}

#[test]
fn refresh_fails_when_vault_forgotten() {
    let f = fixture("forgot");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    LocalState::update(&f.state, |st| {
        st.forget_vault(&f.vault_id);
        Ok::<(), umay_vault::local::LocalStateError>(())
    })
    .unwrap();
    assert!(matches!(a.refresh(&f.state, 300), Err(SessionError::NotRegistered)));
}

#[test]
fn refresh_fails_when_vault_moved() {
    let f = fixture("moved");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let new_path = f.vault_path.parent().unwrap().parent().unwrap().join("sync2.umay");
    std::fs::copy(&f.vault_path, &new_path).unwrap();
    LocalState::update(&f.state, |st| st.register_vault(f.vault_id, new_path.clone(), None)).unwrap();
    assert_eq!(known(&f).path, new_path, "fixture: registration moved");
    match a.refresh(&f.state, 300) {
        Err(SessionError::Moved(p)) => assert_eq!(p, new_path),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn unlock_then_finish_reports_rollback_without_side_effects() {
    let f = fixture("rbu");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut o, &f.state, "New", 300);
    drop(o);
    std::fs::write(&f.vault_path, &old).unwrap();
    let mark_before = known(&f).high_water;
    let (password, secret_key) = (pw(), sk());
    let creds = Credentials::Password { password: &password, secret_key: &secret_key };
    let unchecked = OpenVault::unlock_bytes(known(&f), DEVICE, &old, creds).unwrap();
    let info = unchecked.suspected_rollback().unwrap();
    assert!(info.found < info.seen, "{info:?}");
    // Asking records nothing.
    assert_eq!(known(&f).high_water, mark_before);
    // Accepting reuses the derived keys (no second credentials needed).
    let (o, _) = unchecked.finish(&f.state, RollbackPolicy::Accept, 400).unwrap();
    assert_eq!(titles(&o), vec!["Bank"]);
    assert_eq!(known(&f).high_water.unwrap().revision, o.vault.manifest().vault_revision);
}

#[test]
fn unlock_then_finish_refuses_rollback_under_refuse() {
    let f = fixture("rbr");
    let old = std::fs::read(&f.vault_path).unwrap();
    let (mut o, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    add_and_save(&mut o, &f.state, "New", 300);
    drop(o);
    std::fs::write(&f.vault_path, &old).unwrap();
    let (password, secret_key) = (pw(), sk());
    let creds = Credentials::Password { password: &password, secret_key: &secret_key };
    let unchecked = OpenVault::unlock_bytes(known(&f), DEVICE, &old, creds).unwrap();
    assert!(matches!(unchecked.finish(&f.state, RollbackPolicy::Refuse, 400), Err(SessionError::SuspectedRollback(_))));
}

#[test]
fn unmergeable_conflict_copy_is_reported_once_until_it_changes() {
    let f = fixture("left");
    // Same vault id (header intact), damaged body: parses, but cannot merge.
    let mut bad = std::fs::read(&f.vault_path).unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let copy = f.vault_path.with_file_name("vault.sync-conflict-2.umay");
    std::fs::write(&copy, &bad).unwrap();
    let left =
        |n: &umay_vault::session::Notices| n.0.iter().filter(|x| matches!(x, Notice::LeftConflictCopy { .. })).count();
    let (mut o, n) = open(&f, RollbackPolicy::Refuse).unwrap();
    assert_eq!(left(&n), 1);
    assert_eq!(left(&o.refresh(&f.state, 210).unwrap()), 0);
    assert_eq!(left(&o.refresh(&f.state, 220).unwrap()), 0);
    // A changed file is looked at again.
    bad[last - 1] ^= 1;
    std::fs::write(&copy, &bad).unwrap();
    let later = std::fs::metadata(&copy).unwrap().modified().unwrap() + std::time::Duration::from_secs(5);
    std::fs::File::options().write(true).open(&copy).unwrap().set_modified(later).unwrap();
    assert_eq!(left(&o.refresh(&f.state, 230).unwrap()), 1);
    assert!(copy.exists(), "an unmergeable copy is left in place");
}

#[test]
fn conflict_copy_refused_for_our_header_is_retried_after_our_header_changes() {
    let f = fixture("hdr");
    let (mut a, _) = open(&f, RollbackPolicy::Refuse).unwrap();
    let base = std::fs::read(&f.vault_path).unwrap();
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    // Another device changed the password from the same base.
    let mut other = a.vault.reopen(&base).unwrap();
    other.change_password(&MasterPassword::new("other device password").unwrap(), &sk(), params).unwrap();
    other.create_item(ItemKind::Login, login("From other"), WriteContext { device_id: [0xD2; 16], now: 250 }).unwrap();
    let conflict = f.vault_path.with_file_name("vault.sync-conflict-3.umay");
    other.save(&conflict, &f.state.join("locks"), WriteContext { device_id: [0xD2; 16], now: 251 }, None).unwrap();
    // So did we: same header generation, a header conflict.
    a.vault.change_password(&MasterPassword::new("this device password").unwrap(), &sk(), params).unwrap();
    let kinds = |n: &umay_vault::session::Notices| {
        (
            n.0.iter().filter(|x| matches!(x, Notice::LeftConflictCopy { .. })).count(),
            n.0.iter().filter(|x| matches!(x, Notice::MergedConflictCopy { .. })).count(),
        )
    };
    assert_eq!(kinds(&a.refresh(&f.state, 300).unwrap()), (1, 0));
    assert_eq!(kinds(&a.refresh(&f.state, 310).unwrap()), (0, 0), "not reported twice");
    // Resolved on our side (newer header generation): the copy now merges.
    a.vault.change_password(&MasterPassword::new("final password").unwrap(), &sk(), params).unwrap();
    assert_eq!(kinds(&a.refresh(&f.state, 320).unwrap()), (0, 1));
    assert!(titles(&a).contains(&"From other".to_owned()));
}
