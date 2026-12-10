//! Security property tests for the vault format (`THREAT_MODEL.md` §11).
//!
//! Built with `umay-crypto/insecure-test-kdf` (dev-dependency), so Argon2id runs
//! with tiny parameters and the exhaustive tamper tests finish quickly.

// Test helpers may panic on setup failure; that is a test failure, not a bug.
#![allow(clippy::unwrap_used, clippy::panic, clippy::many_single_char_names)]

use std::path::PathBuf;

use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::format::{self, FileKind};
use umay_vault::model::{
    AUTOLOCK_DESKTOP_SECS, CLIPBOARD_CLEAR_SECS, CustomField, Extra, FieldType, Item, ItemData, ItemId, ItemKind,
    ItemState, KindBody, Login, Note, SecretText, SettingsChange, VaultMeta,
};
use umay_vault::rollback::RollbackStatus;
use umay_vault::{OPEN_FAILED_MESSAGE, OpenError, Unlock, Vault, VaultError, WriteContext};

const PASSWORD: &str = "correct horse battery staple";
const SECRET_PASSWORD_IN_ITEM: &str = "item-password-7f3a9c";

fn ctx(now: i64) -> WriteContext {
    WriteContext { device_id: [0xD1; 16], now }
}

fn ctx2(now: i64) -> WriteContext {
    WriteContext { device_id: [0xD2; 16], now }
}

fn pw(s: &str) -> MasterPassword {
    MasterPassword::new(s).unwrap()
}

fn sk(b: u8) -> SecretKey {
    SecretKey::insecure_from_bytes(&[b; 16])
}

fn params() -> KdfParams {
    KdfParams::default_for(SlotType::PasswordAndSecretKey)
}

fn login(title: &str, password: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login {
            username: Some("alice@example.com".into()),
            password: Some(password.into()),
            ..Login::default()
        })),
        custom_fields: vec![CustomField {
            name: "recovery".into(),
            field_type: FieldType::Hidden,
            value: "recovery-code-55d1".into(),
            extra: Extra::new(),
        }],
        tags: vec!["work".into()],
        favourite: None,
    }
}

fn note(title: &str, body: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Note(Note { body: body.into(), extra: Extra::new() })),
        ..ItemData::default()
    }
}

/// A vault with two items, sealed. Returns the vault, its bytes and the item ids.
fn sample() -> (Vault, Vec<u8>, ItemId, ItemId) {
    let mut v = Vault::create(&pw(PASSWORD), &sk(1), params(), VaultMeta::default(), ctx(100)).unwrap();
    let a = v.create_item(ItemKind::Login, login("Bank", SECRET_PASSWORD_IN_ITEM), ctx(101)).unwrap();
    let b = v.create_item(ItemKind::Note, note("Diary", "dear diary"), ctx(102)).unwrap();
    let w = v.seal(ctx(103), None).unwrap();
    let bytes = w.bytes.clone();
    v.commit(w);
    (v, bytes, a, b)
}

fn open(bytes: &[u8]) -> Result<Vault, OpenError> {
    let keys = [sk(1)];
    Vault::open(bytes, Unlock::Vault { password: &pw(PASSWORD), secret_keys: &keys })
}

fn is_rejection(e: &OpenError) -> bool {
    matches!(
        e,
        OpenError::WrongCredentialsOrCorrupted
            | OpenError::Corrupted(_)
            | OpenError::NotAVault
            | OpenError::UnsupportedVersion
            | OpenError::WrongFileKind
    )
}

#[test]
fn create_open_roundtrip() {
    let (v, bytes, a, b) = sample();
    let back = open(&bytes).unwrap();
    assert_eq!(back.vault_id(), v.vault_id());
    assert_eq!(back.get(a), v.get(a));
    assert_eq!(back.get(b), v.get(b));
    assert_eq!(back.manifest().vault_revision, 1);
    assert_eq!(back.search("bank"), vec![a]);
    assert_eq!(back.search("ALICE@"), vec![a]);
    assert!(back.search("dear").is_empty(), "note bodies are not indexed");
    assert!(back.matches_disk(&bytes));
}

#[test]
fn wrong_credentials_fail_with_one_message() {
    let (_, bytes, _, _) = sample();
    let keys = [sk(1)];
    let e = Vault::open(&bytes, Unlock::Vault { password: &pw("wrong"), secret_keys: &keys }).unwrap_err();
    assert_eq!(e, OpenError::WrongCredentialsOrCorrupted);
    assert_eq!(e.to_string(), OPEN_FAILED_MESSAGE);
    let wrong_sk = [sk(2)];
    let e = Vault::open(&bytes, Unlock::Vault { password: &pw(PASSWORD), secret_keys: &wrong_sk }).unwrap_err();
    assert_eq!(e, OpenError::WrongCredentialsOrCorrupted);
    // Several candidate Secret Keys: the right one is found.
    let several = [sk(7), sk(1)];
    assert!(Vault::open(&bytes, Unlock::Vault { password: &pw(PASSWORD), secret_keys: &several }).is_ok());
    assert_eq!(Vault::open(&bytes, Unlock::Backup { password: &pw(PASSWORD) }).unwrap_err(), OpenError::WrongFileKind);
}

/// G4: every single bit flip is detected, never a panic, never a wrong open.
#[test]
#[cfg_attr(miri, ignore = "thousands of opens; covered natively and by fuzzing")]
fn every_bit_flip_is_rejected() {
    let (_, bytes, _, _) = sample();
    for i in 0..bytes.len() * 8 {
        let mut b = bytes.clone();
        b[i / 8] ^= 1 << (i % 8);
        match open(&b) {
            Ok(_) => panic!("bit {i} flipped and the vault still opened"),
            Err(e) => assert!(is_rejection(&e), "bit {i}: {e:?}"),
        }
    }
}

/// G4: truncation at every length and appended bytes.
#[test]
#[cfg_attr(miri, ignore = "thousands of opens; covered natively and by fuzzing")]
fn truncation_and_appending_rejected() {
    let (_, bytes, _, _) = sample();
    for len in 0..bytes.len() {
        assert!(open(&bytes[..len]).is_err(), "truncated to {len}");
    }
    for extra in [&[0u8][..], &[0; 28], &[0xff; 300]] {
        let mut b = bytes.clone();
        b.extend_from_slice(extra);
        assert!(open(&b).is_err());
    }
}

fn reassemble(file: &[u8], f: impl FnOnce(&mut format::Container)) -> Vec<u8> {
    let mut c = format::parse_container(file).unwrap();
    f(&mut c);
    let (_, header_end) = format::parse_header(file).unwrap();
    format::encode_container(&file[..header_end], &c.manifest, &c.items)
}

/// G5: swapping two item records is detected.
#[test]
fn item_swap_within_vault_rejected() {
    let (_, bytes, _, _) = sample();
    let swapped = reassemble(&bytes, |c| c.items.swap(0, 1));
    assert!(matches!(open(&swapped), Err(OpenError::Corrupted(_))));
}

/// G5: a record copied from another vault is detected, even with the same keys
/// would-be (different vault id means different AAD and record hash).
#[test]
fn item_from_other_vault_rejected() {
    let (_, a_bytes, _, _) = sample();
    let (_, b_bytes, _, _) = sample();
    let foreign = format::parse_container(&b_bytes).unwrap().items[0].clone();
    let mixed = reassemble(&a_bytes, |c| c.items[0] = foreign);
    assert!(matches!(open(&mixed), Err(OpenError::Corrupted(_))));
}

/// G5: replaying an old revision of an item record is detected.
#[test]
fn old_item_revision_replay_rejected() {
    let (mut v, v1, a, _) = sample();
    v.update_item(a, login("Bank", "new-password"), ctx(200)).unwrap();
    let w = v.seal(ctx(201), None).unwrap();
    let v2 = w.bytes.clone();
    v.commit(w);
    let ids: Vec<ItemId> = v.items().map(|(id, _)| id).collect();
    let pos = ids.iter().position(|id| *id == a).unwrap();
    let old = format::parse_container(&v1).unwrap().items[pos].clone();
    let replayed = reassemble(&v2, |c| c.items[pos] = old);
    assert!(matches!(open(&replayed), Err(OpenError::Corrupted(_))));
    // Whole-file replay opens (it is internally consistent) but the rollback
    // check catches it on this device (G6).
    let hwm = v.high_water_mark().unwrap();
    let old_file = open(&v1).unwrap();
    assert!(matches!(old_file.check_rollback(&hwm), RollbackStatus::SuspectedRollback { seen: 2, found: 1, .. }));
    assert_eq!(open(&v2).unwrap().check_rollback(&hwm), RollbackStatus::Ok);
}

#[test]
fn rollback_mark_tamper_and_divergence() {
    let (v, _, _, _) = sample();
    let mut hwm = v.high_water_mark().unwrap();
    assert_eq!(v.check_rollback(&hwm), RollbackStatus::Ok);
    let bytes = hwm.to_bytes();
    assert_eq!(umay_vault::rollback::HighWaterMark::from_bytes(&bytes), hwm);
    // A lowered revision without a valid MAC is flagged, not trusted.
    hwm.revision = 0;
    assert_eq!(v.check_rollback(&hwm), RollbackStatus::InvalidMark);
    // Same revision, different manifest.
    let (mut other, _, _, _) = sample();
    let _ = &mut other;
    let mut mark = v.high_water_mark().unwrap();
    mark.manifest_hash[0] ^= 1;
    assert_eq!(v.check_rollback(&mark), RollbackStatus::InvalidMark);
}

/// G7: KDF parameters, key epoch and file kind are authenticated.
#[test]
fn header_downgrade_rejected() {
    let (_, bytes, _, _) = sample();
    let (mut header, end) = format::parse_header(&bytes).unwrap();
    let rest = &bytes[end..];
    let rebuild = |h: &format::Header| {
        let mut b = h.encode();
        b.extend_from_slice(rest);
        b
    };
    let mut h = header.clone();
    h.slots[0].params.t_cost += 1;
    assert_eq!(open(&rebuild(&h)).unwrap_err(), OpenError::WrongCredentialsOrCorrupted);
    let mut h = header.clone();
    h.key_epoch += 1;
    assert_eq!(open(&rebuild(&h)).unwrap_err(), OpenError::WrongCredentialsOrCorrupted);
    // Adding a second slot (copy of the first, new id) changes H: manifest fails.
    let mut extra = header.slots[0];
    extra.slot_id[0] ^= 1;
    header.slots.push(extra);
    assert!(matches!(open(&rebuild(&header)), Err(OpenError::Corrupted("manifest"))));
}

/// G8: a password change re-wraps the Vault Key only.
#[test]
fn password_change_keeps_item_records() {
    let (mut v, before, _, _) = sample();
    v.change_password(&pw("new password"), &sk(1), params()).unwrap();
    let w = v.seal(ctx(300), None).unwrap();
    let after = w.bytes.clone();
    v.commit(w);
    let (a, b) = (format::parse_container(&before).unwrap(), format::parse_container(&after).unwrap());
    assert_eq!(a.items, b.items, "item records must be byte-identical");
    assert_ne!(a.header, b.header);
    assert_eq!(b.header.slots[0].slot_id, a.header.slots[0].slot_id);
    assert_ne!(b.header.slots[0].salt, a.header.slots[0].salt);
    assert!(open(&after).is_err());
    let keys = [sk(1)];
    let reopened = Vault::open(&after, Unlock::Vault { password: &pw("new password"), secret_keys: &keys }).unwrap();
    assert_eq!(reopened.manifest().header_generation, 2);
}

#[test]
fn rekey_reencrypts_everything() {
    let (mut v, before, a, _) = sample();
    v.rekey(&pw(PASSWORD), &sk(1), params()).unwrap();
    let w = v.seal(ctx(400), None).unwrap();
    let after = w.bytes.clone();
    v.commit(w);
    let (x, y) = (format::parse_container(&before).unwrap(), format::parse_container(&after).unwrap());
    assert_eq!(y.header.key_epoch, 2);
    for (r1, r2) in x.items.iter().zip(&y.items) {
        assert_ne!(r1, r2);
    }
    let reopened = open(&after).unwrap();
    assert_eq!(reopened.get(a), v.get(a));
}

#[test]
fn backup_export_and_open() {
    let (v, _, a, _) = sample();
    let bp = KdfParams::default_for(SlotType::PasswordOnly);
    let backup = v.export_backup(&pw("backup password"), bp, ctx(500)).unwrap();
    let h = format::parse_header(&backup).unwrap().0;
    assert_eq!(h.file_kind, FileKind::Backup);
    assert_ne!(h.vault_id, v.vault_id());
    let keys = [sk(1)];
    assert_eq!(
        Vault::open(&backup, Unlock::Vault { password: &pw("backup password"), secret_keys: &keys }).unwrap_err(),
        OpenError::WrongFileKind
    );
    let b = Vault::open(&backup, Unlock::Backup { password: &pw("backup password") }).unwrap();
    assert_eq!(b.get(a).unwrap().data, v.get(a).unwrap().data);
    assert!(Vault::open(&backup, Unlock::Backup { password: &pw("nope") }).is_err());
}

#[test]
fn edit_history_trash_delete() {
    let (mut v, _, a, b) = sample();
    let first_rev_id = v.get(a).unwrap().rev_id;
    v.update_item(a, login("Bank", "second"), ctx(600)).unwrap();
    let item = v.get(a).unwrap();
    assert_eq!(v.revision(a), Some(2));
    assert_eq!(item.ancestors, vec![first_rev_id]);
    assert_eq!(item.history.len(), 1);
    assert_eq!(item.history[0].rev, 1);
    let Some(KindBody::Login(l)) = &item.data.body else { panic!() };
    assert_eq!(l.password_history[0].1.expose(), SECRET_PASSWORD_IN_ITEM);
    assert!(matches!(v.update_item(a, note("x", "y"), ctx(601)), Err(VaultError::InvalidItem(_))));

    v.trash_item(b, ctx(700)).unwrap();
    assert_eq!(v.get(b).unwrap().state, ItemState::Trashed);
    v.restore_item(b, ctx(701)).unwrap();
    assert_eq!(v.get(b).unwrap().state, ItemState::Active);

    v.delete_item(a, ctx(800)).unwrap();
    let t = v.get(a).unwrap();
    assert_eq!(t.state, ItemState::Tombstone);
    assert_eq!(t.data, ItemData::default());
    assert!(t.history.is_empty());
    assert!(matches!(v.update_item(a, login("x", "y"), ctx(801)), Err(VaultError::ItemDeleted)));

    // The tombstone's record contains no secrets: reopen and check every field.
    let w = v.seal(ctx(900), None).unwrap();
    let reopened = open(&w.bytes).unwrap();
    assert_eq!(reopened.get(a).unwrap().data, ItemData::default());
    assert!(reopened.get(a).unwrap().history.is_empty());
}

#[test]
fn history_limit_and_retention() {
    let (mut v, _, a, b) = sample();
    v.meta_mut().settings.history_limit = Some(3);
    for i in 0..10 {
        v.update_item(a, login("Bank", &format!("pw{i}")), ctx(1000 + i)).unwrap();
    }
    assert_eq!(v.get(a).unwrap().history.len(), 3);
    assert_eq!(v.get(a).unwrap().ancestors.len(), 10);

    let day = 86_400;
    v.trash_item(b, ctx(2000)).unwrap();
    assert_eq!(v.apply_retention(ctx(2000 + 29 * day)).unwrap(), (0, 0));
    assert_eq!(v.apply_retention(ctx(2000 + 30 * day)).unwrap(), (1, 0));
    assert_eq!(v.get(b).unwrap().state, ItemState::Tombstone);
    assert_eq!(v.apply_retention(ctx(2000 + 30 * day + 365 * day)).unwrap(), (0, 1));
    assert!(v.get(b).is_none());
}

#[test]
fn unknown_manifest_and_item_keys_survive_rewrite() {
    let (mut v, _, a, _) = sample();
    v.meta_mut().extra.insert(77, umay_vault::cbor::Value::text("from a newer version"));
    let w = v.seal(ctx(1), None).unwrap();
    let reopened = open(&w.bytes).unwrap();
    assert_eq!(reopened.manifest().meta.extra.len(), 1);
    assert!(reopened.get(a).is_some());
}

#[test]
fn concurrent_edits_merge_with_conflict_copy() {
    let (base, bytes, a, b) = sample();
    drop(base);
    let mut left = open(&bytes).unwrap();
    let mut right = open(&bytes).unwrap();
    left.update_item(a, login("Bank", "left-pw"), ctx(5000)).unwrap();
    right.update_item(a, login("Bank", "right-pw"), ctx2(5001)).unwrap();
    // Edit vs. delete: the edit wins and no copy of the tombstone is made.
    left.update_item(b, note("Diary", "edited"), ctx(5002)).unwrap();
    right.delete_item(b, ctx2(4000)).unwrap();
    let new_right = right.create_item(ItemKind::Note, note("Only right", "r"), ctx2(5003)).unwrap();
    let rw = right.seal(ctx2(5004), None).unwrap();

    let report = left.merge_file(&rw.bytes, ctx(5005)).unwrap();
    assert_eq!(report.merged, 2);
    assert_eq!(report.taken_from_other, 1);
    assert_eq!(report.conflict_copies.len(), 1);

    let winner = left.get(a).unwrap();
    let Some(KindBody::Login(l)) = &winner.data.body else { panic!() };
    assert_eq!(l.password.as_ref().unwrap().expose(), "right-pw", "later modified_at wins");
    assert_eq!(left.revision(a), Some(3));
    let copy = left.get(report.conflict_copies[0]).unwrap();
    assert_eq!(copy.conflict_of, Some(a));
    assert_eq!(copy.data.title.as_ref().unwrap().expose(), "Bank (conflict)");
    let Some(KindBody::Login(cl)) = &copy.data.body else { panic!() };
    assert_eq!(cl.password.as_ref().unwrap().expose(), "left-pw");
    assert_eq!(left.get(b).unwrap().state, ItemState::Active);
    assert!(left.get(new_right).is_some());

    // The merged vault saves and the result supersedes both sides.
    let w = left.seal(ctx(5006), None).unwrap();
    let merged = open(&w.bytes).unwrap();
    let mut right2 = open(&rw.bytes).unwrap();
    let r2 = right2.merge_file(&w.bytes, ctx2(5007)).unwrap();
    assert_eq!(r2.conflict_copies.len(), 0, "merging the merge back creates nothing new");
    assert_eq!(right2.get(a), merged.get(a));
}

#[test]
fn merge_rejects_foreign_and_tampered_files() {
    let (mut v, bytes, _, _) = sample();
    let (_, other, _, _) = sample();
    assert!(matches!(v.merge_file(&other, ctx(1)), Err(VaultError::Open(OpenError::DifferentVault))));
    let mut bad = bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(matches!(v.merge_file(&bad, ctx(1)), Err(VaultError::Open(OpenError::Corrupted(_)))));
}

fn temp_dir(name: &str) -> PathBuf {
    let r: [u8; 8] = umay_crypto::rng::array().unwrap();
    let d = std::env::temp_dir().join(format!("umay-test-{name}-{}", u64::from_le_bytes(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
#[cfg_attr(miri, ignore = "file locking and fsync are not supported under Miri isolation")]
fn save_to_disk_merges_concurrent_writer() {
    let dir = temp_dir("save");
    let path = dir.join("personal.umay");
    let locks = dir.join("locks");
    let (mut v, _, a, _) = sample();
    let r = v.save(&path, &locks, ctx(10), None).unwrap();
    assert!(r.merged.is_none());
    let on_disk = std::fs::read(&path).unwrap();
    assert!(open(&on_disk).is_ok());

    // A second instance writes in between.
    let mut other = open(&on_disk).unwrap();
    let x = other.create_item(ItemKind::Note, note("from other", "o"), ctx2(11)).unwrap();
    other.save(&path, &locks, ctx2(12), None).unwrap();

    v.update_item(a, login("Bank", "after"), ctx(13)).unwrap();
    let r = v.save(&path, &locks, ctx(14), Some(r.high_water_mark.revision)).unwrap();
    assert_eq!(r.merged.unwrap().taken_from_other, 1);
    let final_vault = open(&std::fs::read(&path).unwrap()).unwrap();
    assert!(final_vault.get(x).is_some());
    assert_eq!(final_vault.get(a), v.get(a));
    assert_eq!(final_vault.manifest().vault_revision, 4);
    assert_eq!(r.high_water_mark.revision, 4);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // No temporary files left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "file locking and fsync are not supported under Miri isolation")]
fn failed_verification_keeps_old_file() {
    let dir = temp_dir("verify");
    let path = dir.join("v.umay");
    std::fs::write(&path, b"old contents").unwrap();
    let err = umay_vault::store::write_atomic(&path, b"new contents", |_| false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(std::fs::read(&path).unwrap(), b"old contents");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// G9: no secret appears in Debug or Display output.
#[test]
fn no_secrets_in_debug_or_errors() {
    let (v, bytes, a, _) = sample();
    let mut rendered = vec![format!("{v:?}"), format!("{:?}", v.get(a)), format!("{:?}", open(&bytes))];
    for e in [OpenError::WrongCredentialsOrCorrupted, OpenError::Corrupted("x"), OpenError::NotAVault] {
        rendered.push(format!("{e} {e:?}"));
    }
    for r in &rendered {
        for secret in
            [PASSWORD, SECRET_PASSWORD_IN_ITEM, "alice@example.com", "recovery-code-55d1", "Bank", "dear diary"]
        {
            assert!(!r.contains(secret), "{secret} leaked in {r}");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "encodes megabytes repeatedly; too slow under Miri")]
fn item_body_limit_drops_history_first() {
    let (mut v, _, a, _) = sample();
    let big = "x".repeat(200_000);
    for i in 0..8 {
        v.update_item(a, login("Bank", &format!("{big}{i}")), ctx(100 + i)).unwrap();
    }
    // 8 revisions × 200 kB of password plus password history exceed 1 MiB;
    // sealing trims history instead of failing.
    let w = v.seal(ctx(200), None).unwrap();
    let reopened = open(&w.bytes).unwrap();
    assert!(reopened.get(a).unwrap().history.len() < 8);
    let huge = "y".repeat(1_100_000);
    v.update_item(a, login("Bank", &huge), ctx(300)).unwrap();
    assert!(matches!(v.seal(ctx(301), None), Err(VaultError::ItemTooLarge)));
}

#[allow(dead_code)]
fn _type_check(i: &Item) -> &SecretText {
    i.data.title.as_ref().unwrap()
}

/// Isolates the AAD defense (G5) from the manifest's record hashes: an
/// attacker who could even re-encrypt the manifest (which needs `K_manifest`)
/// and so make every record hash consistent is still stopped by `AAD_item`.
mod aad_binding {
    use super::*;
    use umay_vault::cbor;
    use umay_vault::model::Manifest;
    use umay_vault::padding;

    /// Rewrites the manifest with `edit`, recomputing record hashes from the
    /// records actually in the file, and re-encrypts it.
    fn forge(
        v: &Vault,
        file: &[u8],
        edit_records: impl FnOnce(&mut Vec<format::RawRecord>),
        edit: impl FnOnce(&mut Manifest),
    ) -> Vec<u8> {
        let mut c = format::parse_container(file).unwrap();
        edit_records(&mut c.items);
        let aad = c.header.manifest_aad(&c.header_hash);
        let pt = v.subkeys().manifest.open(&c.manifest.nonce, &c.manifest.ciphertext, &aad).unwrap();
        let mut m = Manifest::decode(cbor::decode(padding::unframe(&pt).unwrap()).unwrap()).unwrap();
        edit(&mut m);
        for (e, r) in m.entries.iter_mut().zip(&c.items) {
            e.record_hash = r.hash();
        }
        let body = cbor::encode(&m.encode());
        let sealed = v.subkeys().manifest.seal(&padding::frame(&body).unwrap(), &aad).unwrap();
        let mrec = format::RawRecord { nonce: sealed.nonce, ciphertext: sealed.ciphertext };
        let (_, end) = format::parse_header(file).unwrap();
        format::encode_container(&file[..end], &mrec, &c.items)
    }

    #[test]
    fn control_forging_without_changes_still_opens() {
        let (v, bytes, _, _) = sample();
        assert!(open(&forge(&v, &bytes, |_| {}, |_| {})).is_ok(), "the forging helper itself must be sound");
    }

    #[test]
    fn swapped_records_fail_on_aad_even_with_consistent_hashes() {
        let (v, bytes, _, _) = sample();
        let forged = forge(&v, &bytes, |items| items.swap(0, 1), |_| {});
        assert_eq!(open(&forged).unwrap_err(), OpenError::Corrupted("item"));
    }

    #[test]
    fn old_revision_fails_on_aad_even_with_consistent_hashes() {
        let (mut v, v1, a, _) = sample();
        v.update_item(a, login("Bank", "rev2"), ctx(10)).unwrap();
        let w = v.seal(ctx(11), None).unwrap();
        let v2 = w.bytes.clone();
        v.commit(w);
        let pos = v.items().position(|(id, _)| id == a).unwrap();
        let old = format::parse_container(&v1).unwrap().items[pos].clone();
        // Old record (encrypted with rev 1 in its AAD) under a manifest that says rev 2.
        let forged = forge(&v, &v2, |items| items[pos] = old.clone(), |_| {});
        assert_eq!(open(&forged).unwrap_err(), OpenError::Corrupted("item"));
        // And claiming rev 1 for it is a downgrade the manifest records; the
        // rollback check (not AAD) is what flags that whole-state rewind.
        let forged = forge(&v, &v2, |items| items[pos] = old, |m| m.entries[pos].rev = 1);
        assert!(open(&forged).is_ok());
    }

    #[test]
    fn record_from_other_vault_fails_on_aad() {
        let (v, bytes, _, _) = sample();
        let (_, other, _, _) = sample();
        let foreign = format::parse_container(&other).unwrap().items[0].clone();
        let forged = forge(&v, &bytes, |items| items[0] = foreign, |_| {});
        assert_eq!(open(&forged).unwrap_err(), OpenError::Corrupted("item"));
    }
}

#[test]
fn reopen_with_held_key_reads_newer_file() {
    let (v, _, a, _) = sample();
    let mut other = open(&v_bytes(&v)).unwrap();
    other.update_item(a, note_free_login("Bank 2"), ctx2(200)).unwrap();
    let w = other.seal(ctx2(201), None).unwrap();
    let newer = w.bytes.clone();
    let back = v.reopen(&newer).unwrap();
    assert_eq!(back.get(a).and_then(|i| i.data.title.as_ref()).map(SecretText::expose), Some("Bank 2"));
    assert!(back.matches_disk(&newer));
}

#[test]
fn reopen_fails_after_rekey() {
    let (v, bytes, _, _) = sample();
    let mut other = open(&bytes).unwrap();
    other.rekey(&pw(PASSWORD), &sk(1), params()).unwrap();
    let w = other.seal(ctx2(300), None).unwrap();
    assert!(v.reopen(&w.bytes).is_err());
}

fn v_bytes(v: &Vault) -> Vec<u8> {
    v.seal(ctx(150), None).unwrap().bytes
}

fn note_free_login(title: &str) -> ItemData {
    login(title, SECRET_PASSWORD_IN_ITEM)
}

#[test]
fn item_data_round_trips_alone() {
    let d = login("Bank", SECRET_PASSWORD_IN_ITEM);
    let back = ItemData::decode(ItemKind::Login, d.encode()).unwrap();
    assert_eq!(back, d);
    // A body whose structure does not fit the kind is rejected (TOTP needs a params map).
    assert!(ItemData::decode(ItemKind::Totp, d.encode()).is_err());

    // Keys outside the item-data range are rejected, not kept.
    let umay_vault::cbor::Value::Map(mut m) = d.encode() else { panic!() };
    m.push((1, umay_vault::cbor::Value::uint(1)));
    assert!(ItemData::decode(ItemKind::Login, umay_vault::cbor::Value::Map(m)).is_err());
    assert_eq!(ItemKind::from_code(ItemKind::Totp.code()).unwrap(), ItemKind::Totp);
    assert_eq!(ItemState::from_code(ItemState::Trashed.code()).unwrap(), ItemState::Trashed);
}

// ----- vault meta stamps and settings (VAULT_FORMAT.md §6.4, §10.2) -----

fn idle(secs: u64) -> SettingsChange {
    SettingsChange { autolock_desktop_secs: Some(Some(secs)), ..SettingsChange::default() }
}

fn save(v: &mut Vault, c: WriteContext) -> Vec<u8> {
    let w = v.seal(c, None).unwrap();
    let bytes = w.bytes.clone();
    v.commit(w);
    bytes
}

/// Merges each side's file into a fresh copy of the other, both directions.
fn merge_both_ways(a_bytes: &[u8], b_bytes: &[u8]) -> (Vault, Vault) {
    let mut a = open(a_bytes).unwrap();
    a.merge_file(b_bytes, ctx(9000)).unwrap();
    let mut b = open(b_bytes).unwrap();
    b.merge_file(a_bytes, ctx2(9001)).unwrap();
    (a, b)
}

#[test]
fn meta_change_survives_merge_with_more_revisions() {
    let (_, bytes, _, _) = sample();
    let mut a = open(&bytes).unwrap();
    let mut b = open(&bytes).unwrap();
    assert!(a.change_settings(&idle(120), ctx(200)).unwrap());
    let a_bytes = save(&mut a, ctx(201));
    let mut b_bytes = Vec::new();
    for i in 0..3 {
        b.create_item(ItemKind::Note, note("B", "b"), ctx2(300 + i)).unwrap();
        b_bytes = save(&mut b, ctx2(300 + i));
    }
    assert!(b.manifest().vault_revision > a.manifest().vault_revision);

    let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
    for v in [&a2, &b2] {
        assert_eq!(v.manifest().meta.settings.autolock_desktop_secs, Some(120));
        assert_eq!(v.manifest().meta.changed_at, Some(200));
        assert_eq!(v.manifest().meta.changed_by, Some([0xD1; 16]));
        assert_eq!(v.items().count(), 5, "items merge as before");
    }
}

#[test]
fn later_meta_change_wins() {
    let (_, bytes, _, _) = sample();
    let mut a = open(&bytes).unwrap();
    let mut b = open(&bytes).unwrap();
    a.change_settings(&idle(120), ctx(100)).unwrap();
    b.change_settings(&idle(300), ctx2(200)).unwrap();
    // A writes more revisions; the later change still wins.
    let a_bytes = {
        save(&mut a, ctx(101));
        save(&mut a, ctx(102))
    };
    let b_bytes = save(&mut b, ctx2(201));
    let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
    for v in [&a2, &b2] {
        assert_eq!(v.manifest().meta.settings.autolock_desktop_secs, Some(300));
    }

    // Equal times: the greater device id (B, 0xD2) wins, in both directions.
    for (a_val, b_val) in [(120, 300), (300, 120)] {
        let mut a = open(&bytes).unwrap();
        let mut b = open(&bytes).unwrap();
        a.change_settings(&idle(a_val), ctx(500)).unwrap();
        b.change_settings(&idle(b_val), ctx2(500)).unwrap();
        let a_bytes = save(&mut a, ctx(501));
        let b_bytes = save(&mut b, ctx2(501));
        let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
        for v in [&a2, &b2] {
            assert_eq!(v.manifest().meta.settings.autolock_desktop_secs, Some(b_val));
            assert_eq!(v.manifest().meta.changed_by, Some([0xD2; 16]));
        }
    }
}

#[test]
fn change_after_future_stamp_moves_past_it() {
    let (_, bytes, _, _) = sample();
    // A's clock is far ahead.
    let mut a = open(&bytes).unwrap();
    a.change_settings(&idle(120), ctx(9_000)).unwrap();
    let a_bytes = save(&mut a, ctx(9_000));
    // B sees A's change, then changes the setting with a correct clock.
    let mut b = open(&a_bytes).unwrap();
    assert!(b.change_settings(&idle(300), ctx2(500)).unwrap());
    assert_eq!(b.manifest().meta.changed_at, Some(9_001), "previous stamp + 1, not B's clock");
    let b_bytes = save(&mut b, ctx2(501));
    let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
    for v in [&a2, &b2] {
        assert_eq!(v.manifest().meta.settings.autolock_desktop_secs, Some(300), "the newer change wins");
        assert_eq!(v.manifest().meta.changed_by, Some([0xD2; 16]));
    }
    // With an earlier stamp, the stamp is the writer's time.
    let mut c = open(&a_bytes).unwrap();
    c.change_settings(&idle(600), ctx2(10_000)).unwrap();
    assert_eq!(c.manifest().meta.changed_at, Some(10_000));
}

#[test]
fn meta_without_stamps_uses_revision_rule() {
    let (_, bytes, _, _) = sample();
    let mut a = open(&bytes).unwrap();
    let mut b = open(&bytes).unwrap();
    a.meta_mut().name = Some("from A".into());
    let a_bytes = save(&mut a, ctx(100));
    b.meta_mut().name = Some("from B".into());
    save(&mut b, ctx2(100));
    let b_bytes = save(&mut b, ctx2(101));
    let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
    for v in [&a2, &b2] {
        assert_eq!(v.manifest().meta.name.as_ref().unwrap().expose(), "from B", "higher revision wins");
        assert_eq!(v.manifest().meta.changed_at, None, "meta_mut does not stamp");
    }
}

#[test]
fn stamped_beats_unstamped() {
    let (_, bytes, _, _) = sample();
    let mut a = open(&bytes).unwrap();
    let mut b = open(&bytes).unwrap();
    // A stamped change at an early time, one save.
    a.change_settings(&SettingsChange { clipboard_clear_secs: Some(Some(10)), ..SettingsChange::default() }, ctx(1))
        .unwrap();
    let a_bytes = save(&mut a, ctx(1));
    // B edits the meta without a stamp, later and with more revisions.
    b.meta_mut().settings.clipboard_clear_secs = Some(99);
    save(&mut b, ctx2(8000));
    let b_bytes = save(&mut b, ctx2(8001));
    let (a2, b2) = merge_both_ways(&a_bytes, &b_bytes);
    for v in [&a2, &b2] {
        assert_eq!(v.manifest().meta.settings.clipboard_clear_secs, Some(10));
        assert_eq!(v.manifest().meta.changed_at, Some(1));
    }
}

#[test]
fn settings_out_of_range_refused() {
    let (mut v, _, _, _) = sample();
    let before = v.manifest().meta.clone();
    let clip = |s| SettingsChange { clipboard_clear_secs: Some(Some(s)), ..SettingsChange::default() };
    for (change, name) in [
        (idle(59), "autolock_desktop_secs"),
        (idle(86_401), "autolock_desktop_secs"),
        (clip(0), "clipboard_clear_secs"),
        (clip(3_601), "clipboard_clear_secs"),
        // One valid and one invalid value: nothing is applied.
        (
            SettingsChange { autolock_desktop_secs: Some(Some(120)), clipboard_clear_secs: Some(Some(0)) },
            "clipboard_clear_secs",
        ),
    ] {
        match v.change_settings(&change, ctx(50)) {
            Err(VaultError::InvalidSetting(n)) => assert_eq!(n, name),
            other => panic!("expected InvalidSetting, got {other:?}"),
        }
        assert_eq!(v.manifest().meta, before, "nothing changed");
    }
    let msg = VaultError::InvalidSetting("autolock_desktop_secs").to_string();
    assert!(msg.contains("autolock_desktop_secs") && msg.contains("60") && msg.contains("86400"), "{msg}");
    let msg = VaultError::InvalidSetting("clipboard_clear_secs").to_string();
    assert!(msg.contains("clipboard_clear_secs") && msg.contains('1') && msg.contains("3600"), "{msg}");

    // All-keep and "default when already default" change nothing and do not stamp.
    assert!(!v.change_settings(&SettingsChange::default(), ctx(51)).unwrap());
    let to_default = SettingsChange { autolock_desktop_secs: Some(None), clipboard_clear_secs: Some(None) };
    assert!(!v.change_settings(&to_default, ctx(52)).unwrap());
    assert_eq!(v.manifest().meta, before);

    // Bounds are inclusive.
    for change in [idle(60), idle(86_400), clip(1), clip(3_600)] {
        v.change_settings(&change, ctx(53)).unwrap();
    }
    assert_eq!(AUTOLOCK_DESKTOP_SECS, 60..=86_400);
    assert_eq!(CLIPBOARD_CLEAR_SECS, 1..=3_600);
    // Setting the current value again is not a change.
    // The four changes at time 53 were stamped 53 to 56: each moves past the
    // stamp before it.
    assert!(!v.change_settings(&clip(3_600), ctx(54)).unwrap());
    assert_eq!(v.manifest().meta.changed_at, Some(56));
    // Back to the default is a change, stamped past 56.
    assert!(v.change_settings(&to_default, ctx(55)).unwrap());
    assert_eq!(v.manifest().meta.settings.autolock_desktop_secs, None);
    assert_eq!(v.manifest().meta.changed_at, Some(57));
    // A later time is used as it is.
    assert!(v.change_settings(&idle(120), ctx(100)).unwrap());
    assert_eq!(v.manifest().meta.changed_at, Some(100));
}

#[test]
fn meta_stamps_round_trip() {
    let (mut v, _, _, _) = sample();
    v.change_settings(&idle(900), ctx2(4242)).unwrap();
    v.meta_mut().extra.insert(77, umay_vault::cbor::Value::text("from a newer version"));
    let bytes = save(&mut v, ctx(4243));
    let back = open(&bytes).unwrap();
    let meta = &back.manifest().meta;
    assert_eq!(meta.changed_at, Some(4242));
    assert_eq!(meta.changed_by, Some([0xD2; 16]));
    assert_eq!(meta.settings.autolock_desktop_secs, Some(900));
    assert_eq!(meta.extra.len(), 1);
    assert!(meta.extra.contains_key(&77));
    assert_eq!(meta, &v.manifest().meta);
}
