//! `Core`'s import and export commands: pick, preview without a
//! password, import in direct mode, the import stamp and what clears it;
//! export pick, encrypted backup and plaintext export. The dialogs
//! are a scripted fake and the agent is an in-process test-KDF agent. Every
//! secret value in `tests/fixtures` contains `FIXTURE-SECRET` (TOTP seeds,
//! which must be Base32, are `FIXTURESECRETAB2`), so the G9 test can scan
//! for it.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::{Value as Json, json};
use umay_agent::client::Client;
use umay_agent::proto::{Request, Response, WriteOp};
use umay_app::password::{MIN_BACKUP_SCORE, check_password_strength};
use umay_crypto::{KdfParams, MasterPassword, SlotType};
use umay_gui::core::{Core, TestHooks};
use umay_gui::dto::{
    Arg, ExportBackupReq, ExportPlainReq, ExportedDto, ImportReq, ImportedDto, KindCountsDto, PickExportReq, PickReq,
    PickedDto, PlainExportedDto, PreviewDto, PreviewReq,
};
use umay_gui::error::CmdError;
use umay_vault::model::{ItemKind, ItemState, Login, SecretText, VaultMeta};
use umay_vault::{Vault, WriteContext};

const BACKUP_PW: &str = "a long backup passphrase FOR-TESTS only";
const WRONG_PW: &str = "MARKER-WRONG-master";
const WRONG_BACKUP_PW: &str = "MARKER-WRONG-backup";
/// Markers no command output may contain.
const SECRET_MARKERS: [&str; 2] = ["FIXTURE-SECRET", "FIXTURESECRET"];

/// Every import fixture: file, wire format, counts (login, note, card,
/// identity, totp).
const FIXTURES: [(&str, &str, [u32; 5]); 6] = [
    ("bitwarden.json", "bitwarden_json", [1, 1, 1, 1, 0]),
    ("bitwarden.csv", "bitwarden_csv", [1, 1, 0, 0, 0]),
    ("chrome.csv", "chrome_csv", [2, 0, 0, 0, 0]),
    ("firefox.csv", "firefox_csv", [3, 0, 0, 0, 0]),
    ("keepass.xml", "keepass_xml", [2, 1, 0, 0, 0]),
    ("keepassxc.csv", "keepassxc_csv", [2, 0, 0, 0, 0]),
];

fn fixture_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}

fn counts([login, note, card, identity, totp]: [u32; 5]) -> KindCountsDto {
    KindCountsDto { login, note, card, identity, totp }
}

/// An unlocked fixture whose core answers dialogs from a script.
/// Fields drop in this order: the core, then the agent (stopped through its
/// state directory), then the fixture, whose drop deletes that directory.
/// Deleting it first leaves the agent unreachable: on macOS the socket name
/// follows the canonical state path (`/private/var/...`), which no longer
/// resolves once the directory is gone.
struct T {
    core: Core,
    dialogs: ScriptedDialogs,
    _agent: Agent,
    f: Fixture,
}

impl T {
    fn new(tag: &str) -> Self {
        let (f, agent, mut core) = unlocked_fixture(tag);
        let dialogs = ScriptedDialogs::default();
        core.set_test_hooks(TestHooks { dialogs: Some(Box::new(dialogs.clone())), ..TestHooks::default() }).unwrap();
        Self { core, dialogs, _agent: agent, f }
    }

    /// A copy of a fixture in this test's directory.
    fn copy(&self, name: &str) -> PathBuf {
        let to = self.f.tmp.0.join(name);
        std::fs::copy(fixture_file(name), &to).unwrap();
        to
    }

    fn pick(&self, path: &Path) {
        self.dialogs.push(Some(path.to_path_buf()));
        let got = self.core.pick_import_file(pick_req()).unwrap().unwrap();
        assert_eq!(got.display, path.display().to_string());
    }

    fn preview(&self, format: &str) -> Result<PreviewDto, CmdError> {
        self.core.preview_import(preview_req(format))
    }

    fn pick_preview(&self, path: &Path, format: &str) -> PreviewDto {
        self.pick(path);
        self.preview(format).unwrap()
    }

    fn import(
        &self,
        format: &str,
        tag: Option<&str>,
        password: &str,
        backup: Option<&str>,
    ) -> Result<ImportedDto, CmdError> {
        self.core.import_items(import_req(&self.f.id(), format, tag, password, backup))
    }

    /// Titles of the active items, as the agent lists them.
    fn titles(&self) -> Vec<String> {
        let mut c = Client::connect(&self.f.state, &self.f.build()).unwrap();
        let request = Request::List { vault_id: self.f.vault_id, state: ItemState::Active, kind: None };
        match c.call(&request).unwrap() {
            Response::Summaries(list) => {
                let mut v: Vec<String> = list.iter().map(|s| s.title.as_str().to_owned()).collect();
                v.sort();
                v
            }
            _ => panic!("unexpected reply to List"),
        }
    }

    /// Hex ids of the active items.
    fn ids(&self) -> Vec<String> {
        let mut c = Client::connect(&self.f.state, &self.f.build()).unwrap();
        let request = Request::List { vault_id: self.f.vault_id, state: ItemState::Active, kind: None };
        match c.call(&request).unwrap() {
            Response::Summaries(list) => list.iter().map(|s| umay_vault::local::hex(&s.id.0)).collect(),
            _ => panic!("unexpected reply to List"),
        }
    }
}

fn pick_req() -> PickReq {
    PickReq { title: "Choose a file".into(), name: None }
}

fn preview_req(format: &str) -> PreviewReq {
    serde_json::from_value(json!({ "format": format })).unwrap()
}

fn import_req(vault_id: &str, format: &str, tag: Option<&str>, password: &str, backup: Option<&str>) -> ImportReq {
    serde_json::from_value(json!({
        "vaultId": vault_id,
        "format": format,
        "tag": tag,
        "password": password,
        "backupPassword": backup,
    }))
    .unwrap()
}

/// Writes an Umay backup holding two logins (with `FIXTURE-SECRET`
/// passwords) that opens with [`BACKUP_PW`].
fn write_backup(f: &Fixture, path: &Path) {
    let wctx = WriteContext { device_id: [9; 16], now: 100 };
    let mut v =
        Vault::create(&pw(), &f.sk, KdfParams::default_for(SlotType::PasswordAndSecretKey), VaultMeta::default(), wctx)
            .unwrap();
    for (title, password) in [("Backup One", "FIXTURE-SECRET-backup-1"), ("Backup Two", "FIXTURE-SECRET-backup-2")] {
        let l = Login { username: text("ada"), password: text(password), ..Login::default() };
        v.create_item(ItemKind::Login, data(title, umay_vault::model::KindBody::Login(l)), wctx).unwrap();
    }
    let bpw = MasterPassword::new(BACKUP_PW).unwrap();
    let bytes = v.export_backup(&bpw, KdfParams::default_for(SlotType::PasswordOnly), wctx).unwrap();
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn preview_each_format() {
    let t = T::new("tr-preview");
    for (name, format, expected) in FIXTURES {
        let path = t.copy(name);
        let auto = t.pick_preview(&path, "auto");
        assert_eq!(auto.format, format, "{name}");
        assert!(!auto.backup, "{name}");
        assert_eq!(auto.counts, Some(counts(expected)), "{name}");
        assert_eq!(auto.display, path.display().to_string(), "{name}");
        let explicit = t.pick_preview(&path, format);
        assert_eq!(explicit, auto, "{name}: auto and explicit agree");
    }
    // The Bitwarden fixture has an item of an unknown type: one warning.
    let bw = t.pick_preview(&t.copy("bitwarden.json"), "auto");
    assert_eq!(bw.warnings.len(), 1, "{:?}", bw.warnings);
    assert_eq!(bw.more_warnings, 0);
}

#[test]
fn preview_backup_has_no_counts() {
    let t = T::new("tr-preview-backup");
    let path = t.f.tmp.0.join("b.umay");
    write_backup(&t.f, &path);
    for format in ["auto", "umay_backup"] {
        let p = t.pick_preview(&path, format);
        assert_eq!(p.format, "umay_backup");
        assert!(p.backup);
        assert_eq!(p.counts, None);
        assert!(p.warnings.is_empty());
        assert_eq!(p.more_warnings, 0);
    }
}

#[test]
fn preview_errors() {
    let t = T::new("tr-preview-err");
    let junk = t.f.tmp.0.join("junk.txt");
    std::fs::write(&junk, "hello, this is not an export\n").unwrap();
    t.pick(&junk);
    assert_eq!(t.preview("auto"), Err(CmdError::ImportFormatUnknown));
    // A refused preview keeps the pick: the format can be chosen by hand.
    assert_eq!(t.preview("chrome_csv").unwrap_err(), CmdError::ImportMalformed);
    t.pick(&t.copy("bitwarden-encrypted.json"));
    assert_eq!(t.preview("auto"), Err(CmdError::ImportEncrypted));
    t.pick(&t.copy("bitwarden.json"));
    assert_eq!(t.preview("keepass_xml"), Err(CmdError::ImportMalformed));
    // An explicit Umay backup that is not one fails in the preview.
    assert_eq!(t.preview("umay_backup"), Err(CmdError::ImportMalformed));
    // So does a vault file: it is not a backup.
    t.pick(&t.f.vault_path);
    assert_eq!(t.preview("umay_backup"), Err(CmdError::ImportMalformed));
    assert_eq!(t.preview("nonsense"), Err(CmdError::InvalidArgument { field: "format" }));
    // Nothing previewed: nothing to import.
    assert_eq!(t.import("bitwarden_json", None, PASSWORD, None), Err(CmdError::NoPathPicked));
    // No pick at all.
    let fresh = T::new("tr-preview-nopick");
    assert_eq!(fresh.preview("auto"), Err(CmdError::NoPathPicked));
}

#[test]
fn oversized_source_refused_early() {
    let t = T::new("tr-large");
    let path = t.f.tmp.0.join("disk.img");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(u64::try_from(umay_app::transfer::MAX_SOURCE).unwrap() + 1).unwrap();
    drop(file);
    t.pick(&path);
    let started = std::time::Instant::now();
    assert_eq!(t.preview("auto"), Err(CmdError::TooLarge));
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked));
}

#[test]
fn non_import_size_refused_before_reading() {
    let t = T::new("tr-large-import");
    let limit = u64::try_from(umay_import::MAX_FILE).unwrap();
    let path = t.f.tmp.0.join("big.csv");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(limit + 1).unwrap();
    drop(file);
    t.pick(&path);
    let started = std::time::Instant::now();
    assert_eq!(t.preview("auto"), Err(CmdError::TooLarge));
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    // A file that starts like an Umay backup or vault has the larger limit:
    // it is read and refused for what it is, not for its size.
    let vaultish = t.f.tmp.0.join("big.umay");
    let mut file = std::fs::File::create(&vaultish).unwrap();
    std::io::Write::write_all(&mut file, &umay_vault::format::MAGIC).unwrap();
    file.set_len(limit + 1).unwrap();
    drop(file);
    t.pick(&vaultish);
    let r = t.preview("auto");
    assert!(r.is_err() && r != Err(CmdError::TooLarge), "{r:?}");
}

#[test]
fn non_regular_source_refused() {
    let t = T::new("tr-not-file");
    let dir = t.f.tmp.0.join("a-directory");
    std::fs::create_dir(&dir).unwrap();
    t.pick(&dir);
    assert_eq!(t.preview("auto"), Err(CmdError::ImportMalformed));
}

/// A named pipe with no writer: reading it would block the worker forever.
#[cfg(unix)]
#[test]
fn fifo_source_refused_promptly() {
    let t = T::new("tr-fifo");
    let fifo = t.f.tmp.0.join("pipe.csv");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    t.pick(&fifo);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| tx.send(t.preview("auto")).unwrap());
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        if got.is_err() {
            // Release the blocked reader so the test ends.
            drop(std::fs::OpenOptions::new().write(true).open(&fifo));
        }
        assert_eq!(got, Ok(Err(CmdError::ImportMalformed)));
    });
}

#[test]
fn source_deleted_after_preview() {
    let t = T::new("tr-deleted");
    let path = t.copy("chrome.csv");
    t.pick_preview(&path, "auto");
    std::fs::remove_file(&path).unwrap();
    let before = t.f.file_bytes();
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::SourceChanged));
    assert_eq!(t.f.file_bytes(), before);
    assert!(t.titles().is_empty());
    // A directory where the file was is a change too.
    std::fs::create_dir(&path).unwrap();
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::SourceChanged));
    assert_eq!(t.f.file_bytes(), before);
}

#[test]
fn import_adds_items_to_agent_view() {
    let t = T::new("tr-import");
    assert!(t.titles().is_empty());
    let path = t.copy("keepass.xml");
    t.pick_preview(&path, "auto");
    let r = t.import("keepass_xml", None, PASSWORD, None).unwrap();
    assert_eq!((r.added, r.duplicates), (3, 0));
    assert!(r.plaintext_source);
    assert_eq!(r.display, path.display().to_string());
    assert_eq!(t.titles(), ["Fixture Git", "Fixture Server", "Fixture Wifi"]);
    // A successful import consumes the stamp.
    assert_eq!(t.import("keepass_xml", None, PASSWORD, None), Err(CmdError::NoPathPicked));
    // The Bitwarden JSON fixture's warning is counted in the result.
    t.pick_preview(&t.copy("bitwarden.json"), "auto");
    let r = t.import("bitwarden_json", None, PASSWORD, None).unwrap();
    assert_eq!((r.added, r.warnings), (4, 1));
}

#[test]
fn reimport_counts_duplicates_and_reminds() {
    let t = T::new("tr-reimport");
    let path = t.copy("chrome.csv");
    t.pick_preview(&path, "auto");
    let first = t.import("chrome_csv", None, PASSWORD, None).unwrap();
    assert_eq!((first.added, first.duplicates), (2, 0));
    let before = t.f.file_bytes();
    t.pick_preview(&path, "auto");
    let again = t.import("chrome_csv", None, PASSWORD, None).unwrap();
    assert_eq!((again.added, again.duplicates), (0, 2));
    // The plaintext file is still on disk: the reminder stays.
    assert!(again.plaintext_source);
    assert_eq!(t.f.file_bytes(), before, "nothing written");
    assert_eq!(t.titles().len(), 2);
}

#[test]
fn import_tag_applied() {
    let t = T::new("tr-tag");
    t.pick_preview(&t.copy("firefox.csv"), "auto");
    for bad in [String::new(), "   ".into(), "a\tb".into(), "x".repeat(129)] {
        assert_eq!(
            t.import("firefox_csv", Some(&bad), PASSWORD, None),
            Err(CmdError::InvalidValue { field: "tag" }),
            "{bad:?}"
        );
    }
    let r = t.import("firefox_csv", Some("  from firefox "), PASSWORD, None).unwrap();
    assert_eq!(r.added, 3);
    let ids = t.ids();
    assert_eq!(ids.len(), 3);
    for id in ids {
        let (item, _) = t.f.get(&id);
        let tags: Vec<&str> = item.data.tags.iter().map(umay_vault::model::SecretText::expose).collect();
        assert_eq!(tags, ["from firefox"]);
    }
}

#[test]
fn import_backup_needs_backup_password() {
    let t = T::new("tr-backup");
    let path = t.f.tmp.0.join("b.umay");
    write_backup(&t.f, &path);
    t.pick_preview(&path, "auto");
    assert_eq!(
        t.import("umay_backup", None, PASSWORD, None),
        Err(CmdError::InvalidArgument { field: "backupPassword" })
    );
    assert_eq!(t.import("umay_backup", None, PASSWORD, Some(WRONG_BACKUP_PW)), Err(CmdError::BackupNotOpened));
    assert!(t.titles().is_empty());
    let r = t.import("umay_backup", None, PASSWORD, Some(BACKUP_PW)).unwrap();
    assert_eq!((r.added, r.duplicates, r.warnings), (2, 0, 0));
    assert!(!r.plaintext_source, "a backup is encrypted: no reminder");
    assert_eq!(t.titles(), ["Backup One", "Backup Two"]);
    // A backup password for a plaintext source is refused.
    t.pick_preview(&t.copy("chrome.csv"), "auto");
    assert_eq!(
        t.import("chrome_csv", None, PASSWORD, Some(BACKUP_PW)),
        Err(CmdError::InvalidArgument { field: "backupPassword" })
    );
}

#[test]
fn wrong_master_password_keeps_stamp() {
    let t = T::new("tr-wrong");
    t.pick_preview(&t.copy("chrome.csv"), "auto");
    let before = t.f.file_bytes();
    assert_eq!(t.import("chrome_csv", None, WRONG_PW, None), Err(CmdError::WrongPassword));
    assert_eq!(t.f.file_bytes(), before);
    let r = t.import("chrome_csv", None, PASSWORD, None).unwrap();
    assert_eq!(r.added, 2);
}

#[test]
fn source_changed_after_preview() {
    let t = T::new("tr-changed");
    let path = t.copy("chrome.csv");
    t.pick_preview(&path, "auto");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("Fixture Extra,https://extra.example,ada,FIXTURE-SECRET-extra,\n");
    std::fs::write(&path, text).unwrap();
    let before = t.f.file_bytes();
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::SourceChanged));
    assert_eq!(t.f.file_bytes(), before);
    assert!(t.titles().is_empty());
}

#[test]
fn import_without_preview_or_with_other_format() {
    let t = T::new("tr-nopreview");
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked));
    let path = t.copy("chrome.csv");
    t.pick(&path);
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked), "picked, not previewed");
    t.preview("auto").unwrap();
    for other in ["firefox_csv", "auto", "umay_backup"] {
        let backup = (other == "umay_backup").then_some(BACKUP_PW);
        assert_eq!(
            t.import(other, None, PASSWORD, backup),
            Err(CmdError::InvalidArgument { field: "format" }),
            "{other}"
        );
    }
    assert_eq!(t.import("nonsense", None, PASSWORD, None), Err(CmdError::InvalidArgument { field: "format" }));
    // The stamp survives an argument the UI can fix.
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None).unwrap().added, 2);
    // A new pick drops the stamp.
    t.pick_preview(&path, "auto");
    t.pick(&path);
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked));
}

#[test]
fn lock_clears_import_stamp() {
    let t = T::new("tr-lock");
    t.pick_preview(&t.copy("chrome.csv"), "auto");
    t.core.lock_all().unwrap();
    let before = t.f.file_bytes();
    assert_eq!(t.import("chrome_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked));
    assert_eq!(t.f.file_bytes(), before);
    // So does `clear_holds` (window closed).
    t.pick_preview(&t.copy("firefox.csv"), "auto");
    t.core.clear_holds();
    assert_eq!(t.import("firefox_csv", None, PASSWORD, None), Err(CmdError::NoPathPicked));
}

#[test]
fn transfer_import_dtos_contain_no_secret() {
    let t = T::new("tr-nosecret");
    let mut shown: Vec<String> = Vec::new();
    let mut errors: Vec<CmdError> = Vec::new();
    for (name, format, _) in FIXTURES {
        let p = t.pick_preview(&t.copy(name), "auto");
        shown.push(format!("{p:?} {}", serde_json::to_string(&p).unwrap()));
        errors.push(t.import(format, None, WRONG_PW, None).unwrap_err());
        let r = t.import(format, Some("imported"), PASSWORD, None).unwrap();
        shown.push(format!("{r:?} {}", serde_json::to_string(&r).unwrap()));
    }
    t.pick(&t.copy("bitwarden-encrypted.json"));
    errors.push(t.preview("auto").unwrap_err());
    errors.push(t.preview("bitwarden_json").unwrap_err());
    t.pick(&t.copy("keepass.xml"));
    errors.push(t.preview("chrome_csv").unwrap_err());
    errors.push(t.preview("bitwarden_json").unwrap_err());
    errors.push(t.preview("bitwarden_csv").unwrap_err());
    errors.push(t.preview("firefox_csv").unwrap_err());
    errors.push(t.preview("keepassxc_csv").unwrap_err());
    let backup = t.f.tmp.0.join("b.umay");
    write_backup(&t.f, &backup);
    let p = t.pick_preview(&backup, "auto");
    shown.push(format!("{p:?} {}", serde_json::to_string(&p).unwrap()));
    errors.push(t.import("umay_backup", None, PASSWORD, Some(WRONG_BACKUP_PW)).unwrap_err());
    errors.push(t.import("umay_backup", None, PASSWORD, None).unwrap_err());
    let r = t.import("umay_backup", None, PASSWORD, Some(BACKUP_PW)).unwrap();
    shown.push(format!("{r:?} {}", serde_json::to_string(&r).unwrap()));
    for v in [
        json!({ "vaultId": t.f.id(), "format": "auto", "password": WRONG_PW, "x": WRONG_PW }),
        json!({ "vaultId": t.f.id(), "format": "auto", "password": 7, "backupPassword": WRONG_BACKUP_PW }),
    ] {
        errors.push(serde_json::from_value::<Arg<ImportReq>>(v).unwrap().parse("req").unwrap_err());
    }
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["WrongPassword", "ImportEncrypted", "ImportMalformed", "BackupNotOpened", "InvalidArgument"] {
        assert!(codes.contains(&code), "{code} not exercised: {codes:?}");
    }
    shown.extend(errors.iter().map(|e| format!("{e:?} {e} {}", serde_json::to_string(e).unwrap())));
    shown.push(format!("{:?}", import_req(&t.f.id(), "umay_backup", Some("t"), WRONG_PW, Some(WRONG_BACKUP_PW))));
    for s in &shown {
        for m in SECRET_MARKERS.iter().copied().chain([PASSWORD, BACKUP_PW, WRONG_PW, WRONG_BACKUP_PW]) {
            assert!(!s.contains(m), "a DTO, error or request shows a secret: {m} in {s}");
        }
    }
    // The preview really carried warnings and counts (not an empty scan).
    let joined: Json = serde_json::to_value(t.pick_preview(&t.copy("bitwarden.json"), "auto")).unwrap();
    assert_eq!(joined["counts"]["login"], 1);
}

// ----- export -----

/// A vault alias no dictionary holds: a password made of it is strong
/// unless the alias is a hint.
const RARE_ALIAS: &str = "qzvkexjwmtpd";

/// A backup password far below `MIN_BACKUP_SCORE`.
const WEAK_BACKUP_PW: &str = "qwerty12345";

/// Today's date as the core puts it in a backup's default name.
fn today() -> String {
    umay_app::time::format_date(umay_app::now())
}

fn pick_export_req(name: &str, kind: &str) -> PickExportReq {
    serde_json::from_value(json!({ "title": "Save as", "name": name, "kind": kind })).unwrap()
}

fn export_backup_req(vault_id: &str, password: &str, backup: &str) -> ExportBackupReq {
    serde_json::from_value(json!({ "vaultId": vault_id, "password": password, "backupPassword": backup })).unwrap()
}

fn export_plain_req(vault_id: &str, kind: &str, password: &str, confirmed: bool) -> ExportPlainReq {
    serde_json::from_value(json!({ "vaultId": vault_id, "kind": kind, "password": password, "confirmed": confirmed }))
        .unwrap()
}

impl T {
    /// Answers the next save dialog with `path` and picks it as `kind`.
    fn pick_export(&self, path: &Path, kind: &str) -> Result<Option<PickedDto>, CmdError> {
        self.dialogs.push(Some(path.to_path_buf()));
        self.core.pick_export_file(pick_export_req("Personal", kind))
    }

    fn export_backup(&self, password: &str, backup: &str) -> Result<ExportedDto, CmdError> {
        self.core.export_backup(export_backup_req(&self.f.id(), password, backup))
    }

    fn export_plain(&self, kind: &str, password: &str, confirmed: bool) -> Result<PlainExportedDto, CmdError> {
        self.core.export_plaintext(export_plain_req(&self.f.id(), kind, password, confirmed))
    }

    /// A path in the test's directory, outside the vault's folder.
    fn out(&self, name: &str) -> PathBuf {
        self.f.tmp.0.join(name)
    }
}

/// Seeds two logins (one titled `=1+1`, a spreadsheet formula) and a note
/// in the trash; every secret contains `FIXTURE-SECRET`.
fn seed_export(t: &T) {
    let l1 = Login { username: text("ada"), password: text("FIXTURE-SECRET-pw-1"), ..Login::default() };
    let l2 = Login { username: text("bob"), password: text("FIXTURE-SECRET-pw-2"), ..Login::default() };
    let ids = t.f.seed(vec![
        (ItemKind::Login, data("Fixture Site", umay_vault::model::KindBody::Login(l1))),
        (ItemKind::Login, data("=1+1", umay_vault::model::KindBody::Login(l2))),
        note("Fixture Trashed"),
    ]);
    t.f.write(WriteOp::Trash { id: item_id(&ids[2]) }).unwrap();
}

#[test]
fn default_export_names_are_sanitised() {
    let t = T::new("tr-ex-names");
    let before = today();
    for kind in ["backup", "bitwarden_json", "bitwarden_csv"] {
        t.dialogs.push(None);
        assert_eq!(t.core.pick_export_file(pick_export_req("a/b:c", kind)), Ok(None), "{kind}");
    }
    t.dialogs.push(None);
    t.core.pick_export_file(pick_export_req(" x*?\"<>|\\\u{7} ", "bitwarden_csv")).unwrap();
    let names: Vec<String> = t
        .dialogs
        .calls()
        .into_iter()
        .map(|c| match c {
            DialogCall::Save { default_name, .. } => default_name,
            DialogCall::Open { .. } => panic!("an export opens a save dialog"),
        })
        .collect();
    let after = today();
    // The date may change between the picks: either day is right.
    let backup_name = |day: &str| format!("a-b-c backup {day}.umay");
    assert!(names[0] == backup_name(&before) || names[0] == backup_name(&after), "{}", names[0]);
    assert_eq!(names[1..], ["a-b-c export.json", "a-b-c export.csv", "x-------- export.csv"]);
    for (name, kind, field) in [
        ("", "backup", "name"),
        ("   ", "backup", "name"),
        (&*"n".repeat(65), "backup", "name"),
        ("ok", "zip", "kind"),
        ("ok", "", "kind"),
    ] {
        assert_eq!(t.core.pick_export_file(pick_export_req(name, kind)), Err(CmdError::InvalidArgument { field }));
    }
    // 64 characters of a vault name, not bytes.
    t.dialogs.push(None);
    assert_eq!(t.core.pick_export_file(pick_export_req(&"ş".repeat(64), "backup")), Ok(None));
    assert_eq!(t.dialogs.calls().len(), 5, "no dialog for a refused request");
}

#[test]
fn pick_existing_target_refused() {
    let t = T::new("tr-ex-exists");
    for (kind, name) in [("backup", "old.umay"), ("bitwarden_json", "old.json"), ("bitwarden_csv", "old.csv")] {
        let path = t.out(name);
        std::fs::write(&path, b"keep me").unwrap();
        assert_eq!(t.pick_export(&path, kind), Err(CmdError::FileExists), "{kind}");
        assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
    }
    // The refused target is not kept.
    assert_eq!(t.export_plain("bitwarden_csv", PASSWORD, true), Err(CmdError::NoPathPicked));
    // A good pick, then a refused one: the refusal drops the earlier pick.
    let good = t.out("new.umay");
    assert_eq!(t.pick_export(&good, "backup").unwrap().unwrap().display, good.display().to_string());
    assert_eq!(t.pick_export(&t.out("old.umay"), "backup"), Err(CmdError::FileExists));
    assert_eq!(t.export_backup(PASSWORD, BACKUP_PW), Err(CmdError::NoPathPicked));
    assert!(!good.exists());
}

#[test]
fn pick_plaintext_in_sync_folder_refused() {
    let t = T::new("tr-ex-sync");
    let synced = t.out("Sync");
    std::fs::create_dir_all(synced.join("deep")).unwrap();
    std::fs::create_dir(synced.join(".stfolder")).unwrap();
    let vault_dir = t.f.vault_path.parent().unwrap().to_path_buf();
    for kind in ["bitwarden_json", "bitwarden_csv"] {
        for dir in [&synced, &synced.join("deep"), &vault_dir] {
            let path = dir.join("export.txt");
            assert_eq!(t.pick_export(&path, kind), Err(CmdError::PathRefused), "{kind} in {}", dir.display());
            assert_eq!(t.export_plain(kind, PASSWORD, true), Err(CmdError::NoPathPicked));
            assert!(!path.exists());
        }
        assert_eq!(t.pick_export(&t.out("missing").join("e.txt"), kind), Err(CmdError::DirectoryMissing));
    }
    // The encrypted backup may go to a synced folder.
    let backup = vault_dir.join("backup.umay");
    t.pick_export(&backup, "backup").unwrap().unwrap();
    assert_eq!(t.export_backup(PASSWORD, BACKUP_PW).unwrap().display, backup.display().to_string());
    assert!(backup.is_file());
}

#[test]
fn export_backup_round_trip() {
    let t = T::new("tr-ex-backup");
    seed_export(&t);
    let path = t.out("b.umay");
    t.pick_export(&path, "backup").unwrap().unwrap();
    let r = t.export_backup(PASSWORD, BACKUP_PW).unwrap();
    assert_eq!(r.display, path.display().to_string());
    assert_eq!(r.items, 2, "the active items");
    let bytes = std::fs::read(&path).unwrap();
    let items = umay_app::transfer::backup_items(&bytes, &MasterPassword::new(BACKUP_PW).unwrap()).unwrap();
    let mut titles: Vec<&str> = items.iter().filter_map(|i| i.data.title.as_ref().map(SecretText::expose)).collect();
    titles.sort_unstable();
    assert_eq!(titles, ["=1+1", "Fixture Site"]);
    // The master password does not open it (no Secret Key, other password).
    assert!(umay_app::transfer::backup_items(&bytes, &pw()).is_err());
    // A successful export consumes the pick.
    assert_eq!(t.export_backup(PASSWORD, BACKUP_PW), Err(CmdError::NoPathPicked));
}

#[test]
fn weak_backup_password_refused_before_kdf() {
    let t = T::new("tr-ex-weak");
    let path = t.out("b.umay");
    t.pick_export(&path, "backup").unwrap().unwrap();
    // Refused even with a wrong master password: the strength check comes
    // before the vault is opened.
    for master in [WRONG_PW, PASSWORD] {
        assert!(matches!(t.export_backup(master, WEAK_BACKUP_PW), Err(CmdError::TooWeak { score }) if score < 4));
    }
    // The vault's alias is a hint: a password strong on its own is weak
    // when it is mostly the alias. Checked both ways here, so the refusal
    // below can only come from the hint.
    let pw_alias = format!("{RARE_ALIAS}7");
    assert!(check_password_strength(&pw_alias, &[], MIN_BACKUP_SCORE).is_ok());
    assert!(check_password_strength(&pw_alias, &[RARE_ALIAS], MIN_BACKUP_SCORE).is_err());
    let (other, _) = t.f.add_vault(RARE_ALIAS);
    let other_req = export_backup_req(&umay_vault::local::hex(&other), PASSWORD, &pw_alias);
    assert!(matches!(t.core.export_backup(other_req), Err(CmdError::TooWeak { score }) if score < 4));
    // Without that alias the same password is accepted.
    t.export_backup(PASSWORD, &pw_alias).unwrap();
    assert!(path.is_file());
    std::fs::remove_file(&path).unwrap();
    t.pick_export(&path, "backup").unwrap().unwrap();
    // The pick was kept.
    assert_eq!(t.export_backup(PASSWORD, BACKUP_PW).unwrap().items, 0);
    assert!(path.is_file());
}

#[test]
fn export_wrong_password_writes_nothing() {
    let t = T::new("tr-ex-wrong");
    let backup = t.out("b.umay");
    t.pick_export(&backup, "backup").unwrap().unwrap();
    assert_eq!(t.export_backup(WRONG_PW, BACKUP_PW), Err(CmdError::WrongPassword));
    assert!(!backup.exists());
    t.export_backup(PASSWORD, BACKUP_PW).unwrap();
    let plain = t.out("e.json");
    t.pick_export(&plain, "bitwarden_json").unwrap().unwrap();
    assert_eq!(t.export_plain("bitwarden_json", WRONG_PW, true), Err(CmdError::WrongPassword));
    assert!(!plain.exists());
    t.export_plain("bitwarden_json", PASSWORD, true).unwrap();
    assert!(plain.is_file());
}

#[test]
fn target_created_after_pick_is_not_replaced() {
    let t = T::new("tr-ex-race");
    for (kind, name) in [("backup", "b.umay"), ("bitwarden_json", "e.json"), ("bitwarden_csv", "e.csv")] {
        let path = t.out(name);
        t.pick_export(&path, kind).unwrap().unwrap();
        std::fs::write(&path, b"appeared later").unwrap();
        let err = if kind == "backup" {
            t.export_backup(PASSWORD, BACKUP_PW).unwrap_err()
        } else {
            t.export_plain(kind, PASSWORD, true).unwrap_err()
        };
        assert_eq!(err, CmdError::FileExists, "{kind}");
        assert_eq!(std::fs::read(&path).unwrap(), b"appeared later", "{kind}");
    }
    // A sync marker that appears after the pick is caught before the write.
    let dir = t.out("later");
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("e.csv");
    t.pick_export(&path, "bitwarden_csv").unwrap().unwrap();
    std::fs::write(dir.join(".stfolder"), b"").unwrap();
    assert_eq!(t.export_plain("bitwarden_csv", PASSWORD, true), Err(CmdError::PathRefused));
    assert!(!path.exists());
}

#[test]
fn plaintext_needs_confirmation_and_matching_pick() {
    let t = T::new("tr-ex-confirm");
    let path = t.out("e.json");
    t.pick_export(&path, "bitwarden_json").unwrap().unwrap();
    assert_eq!(
        t.export_plain("bitwarden_json", PASSWORD, false),
        Err(CmdError::InvalidArgument { field: "confirmed" })
    );
    assert_eq!(t.export_plain("backup", PASSWORD, true), Err(CmdError::InvalidArgument { field: "kind" }));
    assert_eq!(t.export_plain("zip", PASSWORD, true), Err(CmdError::InvalidArgument { field: "kind" }));
    assert!(!path.exists());
    // The pick survived the refused arguments, but not a pick for another
    // kind: the flows do not mix.
    assert_eq!(t.export_plain("bitwarden_csv", PASSWORD, true), Err(CmdError::NoPathPicked));
    assert_eq!(t.export_plain("bitwarden_json", PASSWORD, true), Err(CmdError::NoPathPicked));
    assert!(!path.exists());
    // A plaintext pick is not a backup's and the other way round.
    t.pick_export(&path, "bitwarden_json").unwrap().unwrap();
    assert_eq!(t.export_backup(PASSWORD, BACKUP_PW), Err(CmdError::NoPathPicked));
    t.pick_export(&t.out("b.umay"), "backup").unwrap().unwrap();
    assert_eq!(t.export_plain("bitwarden_json", PASSWORD, true), Err(CmdError::NoPathPicked));
    // An import pick is not an export's.
    t.pick(&t.copy("chrome.csv"));
    assert_eq!(t.export_plain("bitwarden_csv", PASSWORD, true), Err(CmdError::NoPathPicked));
    // A lock drops an export pick.
    t.pick_export(&path, "bitwarden_json").unwrap().unwrap();
    t.core.clear_holds();
    assert_eq!(t.export_plain("bitwarden_json", PASSWORD, true), Err(CmdError::NoPathPicked));
    assert!(!path.exists());
}

#[test]
fn plaintext_export_writes_owner_only_file() {
    let t = T::new("tr-ex-plain");
    seed_export(&t);
    for (kind, name, format) in [
        ("bitwarden_csv", "e.csv", umay_import::Format::BitwardenCsv),
        ("bitwarden_json", "e.json", umay_import::Format::BitwardenJson),
    ] {
        let path = t.out(name);
        t.pick_export(&path, kind).unwrap().unwrap();
        let r = t.export_plain(kind, PASSWORD, true).unwrap();
        assert_eq!(r.display, path.display().to_string());
        if kind == "bitwarden_csv" {
            assert!(r.formula_like_cells >= 1, "{r:?}");
        } else {
            assert_eq!(r.formula_like_cells, 0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{kind}");
        }
        let back = umay_import::import(&std::fs::read(&path).unwrap(), format).unwrap();
        let mut titles: Vec<&str> =
            back.items.iter().filter_map(|i| i.data.title.as_ref().map(SecretText::expose)).collect();
        titles.sort_unstable();
        // The active items; the trash is left out with a warning.
        assert_eq!(titles, ["=1+1", "Fixture Site"], "{kind}");
        let codes: Vec<(&str, Option<u32>)> = r.warnings.iter().map(|w| (w.code.as_str(), w.count)).collect();
        assert_eq!(codes, [("trash_not_exported", Some(1))], "{kind}");
        assert_eq!(r.more_warnings, 0);
        assert_eq!(t.export_plain(kind, PASSWORD, true), Err(CmdError::NoPathPicked), "pick consumed");
    }
}

#[test]
fn transfer_export_dtos_contain_no_secret() {
    let t = T::new("tr-ex-nosecret");
    seed_export(&t);
    let mut shown: Vec<String> = Vec::new();
    let mut errors: Vec<CmdError> = Vec::new();
    let backup = t.out("b.umay");
    let p = t.pick_export(&backup, "backup").unwrap();
    shown.push(format!("{p:?} {}", serde_json::to_string(&p).unwrap()));
    errors.push(t.export_backup(WRONG_PW, BACKUP_PW).unwrap_err());
    errors.push(t.export_backup(WRONG_PW, WEAK_BACKUP_PW).unwrap_err());
    let r = t.export_backup(PASSWORD, BACKUP_PW).unwrap();
    shown.push(format!("{r:?} {}", serde_json::to_string(&r).unwrap()));
    for (kind, name) in [("bitwarden_json", "e.json"), ("bitwarden_csv", "e.csv")] {
        t.pick_export(&t.out(name), kind).unwrap();
        errors.push(t.export_plain(kind, WRONG_PW, true).unwrap_err());
        errors.push(t.export_plain(kind, WRONG_PW, false).unwrap_err());
        let r = t.export_plain(kind, PASSWORD, true).unwrap();
        shown.push(format!("{r:?} {}", serde_json::to_string(&r).unwrap()));
        errors.push(t.pick_export(&t.out(name), kind).unwrap_err());
    }
    errors.push(t.pick_export(&t.f.vault_path.with_file_name("x.csv"), "bitwarden_csv").unwrap_err());
    for v in [
        json!({ "vaultId": t.f.id(), "password": WRONG_PW, "backupPassword": BACKUP_PW, "x": WRONG_PW }),
        json!({ "vaultId": t.f.id(), "password": 7, "backupPassword": BACKUP_PW }),
    ] {
        errors.push(serde_json::from_value::<Arg<ExportBackupReq>>(v).unwrap().parse("req").unwrap_err());
    }
    let v = json!({ "vaultId": t.f.id(), "kind": "bitwarden_csv", "password": WRONG_PW, "confirmed": "yes" });
    errors.push(serde_json::from_value::<Arg<ExportPlainReq>>(v).unwrap().parse("req").unwrap_err());
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["WrongPassword", "TooWeak", "InvalidArgument", "FileExists", "PathRefused"] {
        assert!(codes.contains(&code), "{code} not exercised: {codes:?}");
    }
    shown.extend(errors.iter().map(|e| format!("{e:?} {e} {}", serde_json::to_string(e).unwrap())));
    shown.push(format!("{:?}", export_backup_req(&t.f.id(), WRONG_PW, BACKUP_PW)));
    shown.push(format!("{:?}", export_plain_req(&t.f.id(), "bitwarden_csv", WRONG_PW, true)));
    for s in &shown {
        for m in SECRET_MARKERS.iter().copied().chain([PASSWORD, BACKUP_PW, WRONG_PW, WEAK_BACKUP_PW]) {
            assert!(!s.contains(m), "a DTO, error or request shows a secret: {m} in {s}");
        }
    }
}
