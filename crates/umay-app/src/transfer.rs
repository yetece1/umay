//! Import and export (`THREAT_MODEL.md` §8.10), without prompts or output.
//!
//! - Import reads Bitwarden JSON/CSV, KeePass XML, KeePassXC CSV, Chrome
//!   CSV, Firefox CSV and Umay encrypted backups. Items already in the vault
//!   are skipped; the whole import is one atomic write.
//! - Export writes an encrypted backup, or a plaintext Bitwarden file that is
//!   never written into a vault's folder or a recognised sync folder. Neither
//!   replaces an existing file.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use umay_agent::ops::OpsError;
use umay_agent::proto::WriteOp;
use umay_crypto::{MasterPassword, SlotType, calibrate};
use umay_import::{Format, ImportError, Imported, NewItem, Warning};
use umay_vault::format::FileKind;
use umay_vault::local::LocalState;
use umay_vault::model::{Item, ItemData, ItemId, ItemKind, ItemState, SecretText};
use umay_vault::session::{Notices, OpenVault};
use umay_vault::{OpenError, Unlock, Vault, VaultError, store};
use zeroize::Zeroizing;

use crate::AppError;

/// Parser warnings a front end shows before "... and N more".
pub const MAX_SHOWN_WARNINGS: usize = 30;

/// The most bytes read from an import source: the larger of the import
/// parsers' limit and the vault format's (an Umay backup is a vault file).
pub const MAX_SOURCE: usize = if umay_import::MAX_FILE > umay_vault::format::MAX_FILE_LEN {
    umay_import::MAX_FILE
} else {
    umay_vault::format::MAX_FILE_LEN
};

/// What an import source is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    /// An Umay encrypted backup (`umay export backup`).
    Backup,
    /// A file another password manager or browser wrote.
    File(Format),
}

/// Reads an import source, at most [`MAX_SOURCE`] bytes.
///
/// # Errors
/// [`AppError::Io`] (opening or reading); as [`read_opened_source`].
pub fn read_source(path: &Path) -> Result<Zeroizing<Vec<u8>>, AppError> {
    read_opened_source(std::fs::File::open(path)?)
}

/// Reads an import source already opened, at most [`MAX_SOURCE`] bytes: a
/// front end that reports a failure to open apart from one while reading
/// opens the file itself.
///
/// # Errors
/// [`AppError::Io`] (reading); `AppError::Import(ImportError::TooLarge)`
/// past the limit (at most one byte more is read).
pub fn read_opened_source(source: impl Read) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let mut buf = Zeroizing::new(Vec::new());
    source.take(u64::try_from(MAX_SOURCE).unwrap_or(u64::MAX).saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_SOURCE {
        return Err(AppError::Import(ImportError::TooLarge));
    }
    Ok(buf)
}

/// SHA-256 of an import source, to notice a file that changed between a
/// preview and the import.
#[must_use]
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn is_backup(bytes: &[u8]) -> bool {
    umay_vault::format::parse_container(bytes).is_ok_and(|c| c.header.file_kind == FileKind::Backup)
}

/// The format to read `bytes` as: `requested` if given, else an Umay backup
/// by its header, else the import format the content looks like.
///
/// # Errors
/// `AppError::Import(ImportError::UnknownFormat)`.
pub fn resolve_format(bytes: &[u8], requested: Option<SourceFormat>) -> Result<SourceFormat, AppError> {
    match requested {
        Some(f) => Ok(f),
        None if is_backup(bytes) => Ok(SourceFormat::Backup),
        None => umay_import::detect(bytes).map(SourceFormat::File).ok_or(AppError::Import(ImportError::UnknownFormat)),
    }
}

/// Parses an import file.
///
/// # Errors
/// [`AppError::Import`].
pub fn parse(bytes: &[u8], f: Format) -> Result<Imported, AppError> {
    Ok(umay_import::import(bytes, f)?)
}

/// Items per kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KindCounts {
    /// Logins.
    pub login: usize,
    /// Secure notes.
    pub note: usize,
    /// Payment cards.
    pub card: usize,
    /// Identities.
    pub identity: usize,
    /// Stand-alone TOTP items.
    pub totp: usize,
}

/// Counts `items` per kind.
#[must_use]
pub fn count_kinds(items: &[NewItem]) -> KindCounts {
    let mut c = KindCounts::default();
    for i in items {
        let n = match i.kind {
            ItemKind::Login => &mut c.login,
            ItemKind::Note => &mut c.note,
            ItemKind::Card => &mut c.card,
            ItemKind::Identity => &mut c.identity,
            ItemKind::Totp => &mut c.totp,
        };
        *n += 1;
    }
    c
}

/// The active items of an Umay backup (the trash is left out).
///
/// # Errors
/// [`AppError::BackupOpen`] for a wrong backup password or a damaged backup
/// (the two cannot be told apart); [`AppError::Open`] for anything else
/// (not an Umay file, a vault instead of a backup, a newer version, a
/// cryptographic failure other than authentication).
pub fn backup_items(bytes: &[u8], password: &MasterPassword) -> Result<Vec<NewItem>, AppError> {
    let backup = Vault::open(bytes, Unlock::Backup { password }).map_err(|e| match e {
        OpenError::WrongCredentialsOrCorrupted | OpenError::Corrupted(_) => AppError::BackupOpen,
        other => AppError::Open(other),
    })?;
    Ok(backup
        .items()
        .filter(|(_, i)| i.state == ItemState::Active)
        .map(|(_, i)| NewItem { kind: i.kind, data: i.data.clone() })
        .collect())
}

/// What an import did (or, for a dry run, would do).
#[derive(Debug)]
pub struct ImportOutcome {
    /// Items added.
    pub added: usize,
    /// Items skipped because the vault already holds them.
    pub duplicates: usize,
    /// Notices from saving the vault (none for a dry run).
    pub notices: Notices,
}

/// Adds `items` to the vault, with `tag` added to each item that does not
/// already carry it. Items already in the vault are skipped. One atomic
/// write: an import lands completely or not at all. A dry run only counts.
///
/// # Errors
/// [`AppError::Vault`] (an item the vault refuses), [`AppError::Session`]
/// (saving; the in-memory vault is re-read from the file).
pub fn import_items(
    s: &mut OpenVault,
    state_dir: &Path,
    items: Vec<NewItem>,
    tag: Option<&str>,
    dry_run: bool,
    now: i64,
) -> Result<ImportOutcome, AppError> {
    let items: Vec<(ItemKind, ItemData)> = items
        .into_iter()
        .map(|mut it| {
            if let Some(tag) = tag
                && !it.data.tags.iter().any(|t| t.expose() == tag)
            {
                it.data.tags.push(SecretText::new(tag));
            }
            (it.kind, it.data)
        })
        .collect();
    if dry_run {
        let (added, duplicates) = umay_agent::ops::count_new(s, &items);
        return Ok(ImportOutcome { added, duplicates, notices: Notices::default() });
    }
    let ops: Vec<WriteOp> =
        items.into_iter().map(|(kind, data)| WriteOp::Create { kind, data, skip_duplicate: true }).collect();
    let r = umay_agent::ops::write(s, state_dir, ops, now).map_err(|e| match e {
        OpsError::Session(e) => AppError::Session(e),
        OpsError::Vault(e) => AppError::Vault(e),
        // Not produced by `Create` ops.
        other => AppError::Io(std::io::Error::other(other.to_string())),
    })?;
    Ok(ImportOutcome {
        added: r.ids.len(),
        duplicates: usize::try_from(r.skipped_duplicates).unwrap_or(usize::MAX),
        notices: Notices(r.notices),
    })
}

/// `p` made absolute, if nothing exists there yet.
///
/// # Errors
/// [`AppError::FileExists`], [`AppError::Io`].
pub fn new_file_path(p: &Path) -> Result<PathBuf, AppError> {
    let p = std::path::absolute(p)?;
    if p.exists() {
        return Err(AppError::FileExists(p));
    }
    Ok(p)
}

/// Refuses plaintext export targets that look synced: inside the folder of
/// any known vault, or under a folder that a sync client marks as its own
/// ([`crate::paths::check_not_synced`]). Best effort: a sync folder without
/// markers is not recognised.
///
/// # Errors
/// [`AppError::InvalidPath`] (no parent), [`AppError::DirectoryMissing`]
/// (the parent cannot be resolved), [`AppError::PathRefused`].
pub fn check_plaintext_target(state: &LocalState, target: &Path) -> Result<(), AppError> {
    let dir = target.parent().ok_or(AppError::InvalidPath)?;
    std::fs::canonicalize(dir).map_err(|_| AppError::DirectoryMissing(dir.to_path_buf()))?;
    crate::paths::check_not_synced(state, target)
}

/// Writes a new file atomically and owner-only, never replacing anything.
///
/// # Errors
/// [`AppError::FileExists`] if `path` exists now (also when it appears while
/// writing), [`AppError::Io`].
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    // Fast refusal before any work.
    if path.symlink_metadata().is_ok() {
        return Err(AppError::FileExists(path.to_path_buf()));
    }
    store::write_new(path, bytes).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists { AppError::FileExists(path.to_path_buf()) } else { e.into() }
    })
}

/// Writes an encrypted backup of the vault to `out`, a new file. The backup
/// opens with `password` alone, without the Secret Key; the caller checks it
/// with [`crate::password::check_new_backup_password`] first. Calibrates the
/// key derivation for this device (about a second).
///
/// Returns the number of active items (the backup also carries the trash).
///
/// # Errors
/// [`AppError::Vault`] (calibration, export), [`AppError::FileExists`],
/// [`AppError::Io`] (writing).
pub fn export_backup(s: &OpenVault, out: &Path, password: &MasterPassword, now: i64) -> Result<usize, AppError> {
    let params = calibrate(SlotType::PasswordOnly, Duration::from_secs(1)).map_err(VaultError::Crypto)?;
    let bytes = s.vault.export_backup(password, params, s.write_ctx(now))?;
    write_new(out, &bytes)?;
    Ok(s.vault.items().filter(|(_, i)| i.state == ItemState::Active).count())
}

/// A plaintext export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainKind {
    /// Bitwarden unencrypted JSON.
    BitwardenJson,
    /// Bitwarden CSV.
    BitwardenCsv,
}

/// What a plaintext export left out or should warn about.
#[derive(Debug)]
pub struct PlainExported {
    /// What was left out.
    pub warnings: Vec<Warning>,
    /// CSV cells a spreadsheet may run as formulas (zero for JSON).
    pub formula_like_cells: usize,
}

/// Writes every item in clear text to `out`, a new file. The caller has the
/// user's confirmation and has checked `out` with
/// [`check_plaintext_target`].
///
/// # Errors
/// [`AppError::FileExists`], [`AppError::Io`] (building or writing).
pub fn export_plaintext(s: &OpenVault, kind: PlainKind, out: &Path) -> Result<PlainExported, AppError> {
    let items: Vec<(ItemId, &Item)> = s.vault.items().collect();
    let e = match kind {
        PlainKind::BitwardenJson => umay_import::export_bitwarden_json(&items).map_err(std::io::Error::other)?,
        PlainKind::BitwardenCsv => umay_import::export_bitwarden_csv(&items).map_err(std::io::Error::other)?,
    };
    write_new(out, &e.bytes)?;
    Ok(PlainExported { warnings: e.warnings, formula_like_cells: e.csv_risk.formula_like_cells })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testutil::{Fixture, PASSWORD, TempDir, fixture, open, pw};
    use umay_import::Format;
    use umay_vault::MAX_ITEM_BODY;
    use umay_vault::model::{ItemData, ItemKind, KindBody, Note, SecretText};

    const BACKUP_PW: &str = "a long backup passphrase nobody guesses";
    const CHROME: &str = "name,url,username,password,note\nGitHub,https://github.com,alice,gh-pass-1,\n\
                          ,https://example.com/login,bob,ex-pass-2,hello\n";

    /// The fixture's temporary directory (the vault is in `<root>/sync`).
    fn root(f: &Fixture) -> PathBuf {
        f.vault_path.parent().and_then(Path::parent).unwrap().to_path_buf()
    }

    fn chrome_items() -> Vec<NewItem> {
        parse(CHROME.as_bytes(), Format::ChromeCsv).unwrap().items
    }

    fn logins(s: &OpenVault) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = s
            .vault
            .items()
            .filter_map(|(_, i)| match &i.data.body {
                Some(KindBody::Login(l)) => Some((
                    i.data.title.as_ref().map_or(String::new(), |t| t.expose().to_owned()),
                    l.password.as_ref().map_or(String::new(), |p| p.expose().to_owned()),
                )),
                _ => None,
            })
            .collect();
        v.sort();
        v
    }

    fn note_item(body: &str) -> NewItem {
        NewItem {
            kind: ItemKind::Note,
            data: ItemData {
                title: Some("Big".into()),
                body: Some(KindBody::Note(Note { body: SecretText::new(body), ..Note::default() })),
                ..ItemData::default()
            },
        }
    }

    #[test]
    fn resolve_detects_backup_and_formats() {
        let f = fixture("tr-resolve", &[("Site", "pw-1")]);
        let s = open(&f, PASSWORD);
        let out = root(&f).join("b.umay");
        export_backup(&s, &out, &pw(BACKUP_PW), 200).unwrap();
        let backup = read_source(&out).unwrap();
        assert_eq!(resolve_format(&backup, None).unwrap(), SourceFormat::Backup);
        assert_eq!(resolve_format(CHROME.as_bytes(), None).unwrap(), SourceFormat::File(Format::ChromeCsv));
        let forced = SourceFormat::File(Format::FirefoxCsv);
        assert_eq!(resolve_format(CHROME.as_bytes(), Some(forced)).unwrap(), forced);
        let e = resolve_format(b"hello world", None).unwrap_err();
        assert!(matches!(e, AppError::Import(ImportError::UnknownFormat)), "{e:?}");
    }

    #[test]
    fn read_source_refuses_over_limit() {
        let tmp = TempDir::new("tr-large");
        let p = tmp.0.join("big.csv");
        let file = std::fs::File::create(&p).unwrap();
        file.set_len(u64::try_from(MAX_SOURCE).unwrap() + 1).unwrap();
        drop(file);
        let e = read_source(&p).unwrap_err();
        assert!(matches!(e, AppError::Import(ImportError::TooLarge)), "{e:?}");
        assert_eq!(digest(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    }

    #[test]
    fn count_kinds_counts_each_kind() {
        let mut items = chrome_items();
        items.push(note_item("n"));
        items.push(NewItem { kind: ItemKind::Card, data: ItemData::default() });
        items.push(NewItem { kind: ItemKind::Identity, data: ItemData::default() });
        items.push(NewItem { kind: ItemKind::Identity, data: ItemData::default() });
        items.push(NewItem { kind: ItemKind::Totp, data: ItemData::default() });
        assert_eq!(count_kinds(&items), KindCounts { login: 2, note: 1, card: 1, identity: 2, totp: 1 });
    }

    #[test]
    fn import_adds_then_skips_duplicates() {
        let f = fixture("tr-dup", &[]);
        let mut s = open(&f, PASSWORD);
        let dir = f.ctx.dir.clone();
        let dry = import_items(&mut s, &dir, chrome_items(), None, true, 200).unwrap();
        assert_eq!((dry.added, dry.duplicates), (2, 0));
        assert_eq!(s.vault.items().count(), 0, "dry run adds nothing");
        let r = import_items(&mut s, &dir, chrome_items(), None, false, 200).unwrap();
        assert_eq!((r.added, r.duplicates), (2, 0));
        let written = f.file();
        let again = import_items(&mut s, &dir, chrome_items(), None, false, 300).unwrap();
        assert_eq!((again.added, again.duplicates), (0, 2));
        assert_eq!(f.file(), written, "no new revision");
        assert_eq!(
            logins(&open(&f, PASSWORD)),
            vec![("GitHub".into(), "gh-pass-1".into()), ("example.com".into(), "ex-pass-2".into())]
        );
    }

    #[test]
    fn import_tag_added_once() {
        let f = fixture("tr-tag", &[]);
        let mut s = open(&f, PASSWORD);
        let mut items = chrome_items();
        items[0].data.tags.push(SecretText::new("chrome"));
        import_items(&mut s, &f.ctx.dir.clone(), items, Some("chrome"), false, 200).unwrap();
        let s = open(&f, PASSWORD);
        assert_eq!(s.vault.items().count(), 2);
        for (_, i) in s.vault.items() {
            assert_eq!(i.data.tags.iter().filter(|t| t.expose() == "chrome").count(), 1);
        }
    }

    #[test]
    fn import_is_all_or_nothing() {
        let f = fixture("tr-atomic", &[("Site", "pw-1")]);
        let mut s = open(&f, PASSWORD);
        let before = f.file();
        let mut items = chrome_items();
        items.push(note_item(&"x".repeat(MAX_ITEM_BODY + 1)));
        let e = import_items(&mut s, &f.ctx.dir.clone(), items, None, false, 200).unwrap_err();
        assert!(matches!(e, AppError::Vault(_)), "{e:?}");
        assert_eq!(s.vault.items().count(), 1, "in-memory changes discarded");
        assert_eq!(f.file(), before, "nothing written");
    }

    #[test]
    fn backup_round_trip() {
        let f = fixture("tr-backup", &[("Bank", "bank-pw"), ("Old", "old-pw")]);
        let mut s = open(&f, PASSWORD);
        let old = s.vault.items().find(|(_, i)| i.data.title.as_ref().is_some_and(|t| t.expose() == "Old")).unwrap().0;
        let wctx = s.write_ctx(150);
        s.vault.trash_item(old, wctx).unwrap();
        let out = root(&f).join("b.umay");
        assert_eq!(export_backup(&s, &out, &pw(BACKUP_PW), 200).unwrap(), 1);
        let bytes = read_source(&out).unwrap();
        let items = backup_items(&bytes, &pw(BACKUP_PW)).unwrap();
        assert_eq!(items.len(), 1, "trash excluded");
        assert_eq!(items[0].data.title.as_ref().unwrap().expose(), "Bank");
        let e = backup_items(&bytes, &pw("wrong backup password")).unwrap_err();
        assert!(matches!(e, AppError::BackupOpen), "{e:?}");
        let mut damaged = bytes.to_vec();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let e = backup_items(&damaged, &pw(BACKUP_PW)).unwrap_err();
        assert!(matches!(e, AppError::BackupOpen), "damaged: {e:?}");
        let e = export_backup(&s, &out, &pw(BACKUP_PW), 200).unwrap_err();
        assert!(matches!(e, AppError::FileExists(_)), "{e:?}");
    }

    #[test]
    fn backup_items_keeps_other_open_errors() {
        // Only a wrong password or a damaged backup is `BackupOpen`; a file
        // no backup password opens keeps its own error. (Slot KDF parameters
        // out of range are refused by the container parser, as `Corrupted`.)
        let f = fixture("tr-notbackup", &[("Site", "pw-1")]);
        let e = backup_items(&f.file(), &pw(BACKUP_PW)).unwrap_err();
        assert!(matches!(e, AppError::Open(OpenError::WrongFileKind)), "{e:?}");
        let e = backup_items(CHROME.as_bytes(), &pw(BACKUP_PW)).unwrap_err();
        assert!(matches!(e, AppError::Open(OpenError::NotAVault)), "{e:?}");
    }

    #[test]
    fn write_new_refuses_existing() {
        let tmp = TempDir::new("tr-new");
        let p = tmp.0.join("x.json");
        std::fs::write(&p, b"keep").unwrap();
        assert!(matches!(new_file_path(&p).unwrap_err(), AppError::FileExists(_)));
        assert!(matches!(write_new(&p, b"new").unwrap_err(), AppError::FileExists(_)));
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
        let q = tmp.0.join("y.json");
        assert!(new_file_path(&q).unwrap().is_absolute());
        write_new(&q, b"new").unwrap();
        assert_eq!(std::fs::read(&q).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&q).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn write_new_maps_a_late_existing_file_to_file_exists() {
        // The store refuses even when the early check saw nothing.
        let tmp = TempDir::new("tr-late");
        let p = tmp.0.join("late.json");
        assert!(new_file_path(&p).is_ok());
        std::fs::write(&p, b"keep").unwrap();
        let e = store::write_new(&p, b"new").map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists { AppError::FileExists(p.clone()) } else { e.into() }
        });
        assert!(matches!(e.unwrap_err(), AppError::FileExists(_)));
        assert!(matches!(write_new(&p, b"new").unwrap_err(), AppError::FileExists(_)));
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
    }

    #[test]
    fn plaintext_target_refused_in_vault_folder_and_sync_folder() {
        let f = fixture("tr-target", &[]);
        let state = f.ctx.state().unwrap();
        let e = check_plaintext_target(&state, &f.vault_path.with_file_name("out.json")).unwrap_err();
        assert!(matches!(e, AppError::PathRefused { vault: true, .. }), "{e:?}");
        let synced = root(&f).join("synced");
        std::fs::create_dir_all(synced.join(".stfolder")).unwrap();
        let e = check_plaintext_target(&state, &synced.join("out.json")).unwrap_err();
        assert!(matches!(e, AppError::PathRefused { vault: false, .. }), "{e:?}");
        let e = check_plaintext_target(&state, &root(&f).join("missing").join("out.json")).unwrap_err();
        assert!(matches!(e, AppError::DirectoryMissing(_)), "{e:?}");
        let plain = root(&f).join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        check_plaintext_target(&state, &plain.join("out.json")).unwrap();
    }

    #[test]
    fn plaintext_export_reads_back() {
        let f = fixture("tr-plain", &[("Site", "=cmd"), ("Mail", "mail-pw")]);
        let s = open(&f, PASSWORD);
        for (kind, name, format) in [
            (PlainKind::BitwardenJson, "out.json", Format::BitwardenJson),
            (PlainKind::BitwardenCsv, "out.csv", Format::BitwardenCsv),
        ] {
            let out = root(&f).join(name);
            let r = export_plaintext(&s, kind, &out).unwrap();
            let csv = kind == PlainKind::BitwardenCsv;
            assert_eq!(r.formula_like_cells > 0, csv, "{name}");
            let back = umay_import::import(&std::fs::read(&out).unwrap(), format).unwrap();
            let mut got: Vec<(String, String)> = back
                .items
                .iter()
                .filter_map(|i| match &i.data.body {
                    Some(KindBody::Login(l)) => Some((
                        i.data.title.as_ref().unwrap().expose().to_owned(),
                        l.password.as_ref().unwrap().expose().to_owned(),
                    )),
                    _ => None,
                })
                .collect();
            got.sort();
            assert_eq!(got, logins(&s), "{name}");
            let e = export_plaintext(&s, kind, &out).unwrap_err();
            assert!(matches!(e, AppError::FileExists(_)), "{e:?}");
        }
    }
}
