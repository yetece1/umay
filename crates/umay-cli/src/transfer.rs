//! `umay import` and `umay export` (`THREAT_MODEL.md` §8.10).
//!
//! - Import reads Bitwarden JSON/CSV, KeePass XML, KeePassXC CSV, Chrome
//!   CSV, Firefox CSV and Umay
//!   encrypted backups. Items already in the vault are skipped.
//! - Export writes an encrypted backup by default. Plaintext needs
//!   `--plaintext` and a confirmation, and is never written into a sync folder.

use std::path::Path;

use umay_app::AppError;
use umay_app::password::MIN_BACKUP_SCORE;
use umay_app::transfer::{self, MAX_SHOWN_WARNINGS, MAX_SOURCE, PlainKind, SourceFormat};
use umay_import::{Format, Warning};

use crate::cli::{ExportCommand, ImportArgs, ImportFormat};
use crate::ctx::{Ctx, note};
use crate::error::{CliError, Result, exit};

fn show_warnings(ws: &[Warning]) {
    for w in ws.iter().take(MAX_SHOWN_WARNINGS) {
        note(&format!("warning: {w}"));
    }
    if ws.len() > MAX_SHOWN_WARNINGS {
        note(&format!("... and {} more warnings", ws.len() - MAX_SHOWN_WARNINGS));
    }
}

/// The CLI's texts for errors writing an export to `out`.
fn write_error(out: &Path, e: AppError) -> CliError {
    match e {
        AppError::Io(e) => CliError::new(format!("cannot write {}: {e}", out.display())),
        other => other.into(),
    }
}

/// `umay import`.
pub fn import(ctx: &mut Ctx, args: &ImportArgs) -> Result<()> {
    // Only a failure to open names the file; one while reading is the bare
    // system error (the CLI's texts).
    let file = std::fs::File::open(&args.file)
        .map_err(|e| CliError::new(format!("cannot read {}: {e}", args.file.display())))?;
    let bytes = transfer::read_opened_source(file).map_err(|e| match e {
        AppError::Import(umay_import::ImportError::TooLarge) => {
            CliError::new(format!("{} is larger than {} MiB", args.file.display(), MAX_SOURCE >> 20))
        }
        other => other.into(),
    })?;
    let requested = args.format.map(|f| match f {
        ImportFormat::UmayBackup => SourceFormat::Backup,
        ImportFormat::BitwardenJson => SourceFormat::File(Format::BitwardenJson),
        ImportFormat::BitwardenCsv => SourceFormat::File(Format::BitwardenCsv),
        ImportFormat::Chrome => SourceFormat::File(Format::ChromeCsv),
        ImportFormat::Firefox => SourceFormat::File(Format::FirefoxCsv),
        ImportFormat::KeepassXml => SourceFormat::File(Format::KeePassXml),
        ImportFormat::KeepassxcCsv => SourceFormat::File(Format::KeePassXcCsv),
    });
    let format = transfer::resolve_format(&bytes, requested)?;
    // Parse before unlocking, so a bad file costs no password prompt.
    let (mut items, warnings) = match format {
        SourceFormat::File(f) => {
            let r = transfer::parse(&bytes, f)?;
            note(&format!("read {} items from a {} file", r.items.len(), f.name()));
            (r.items, r.warnings)
        }
        SourceFormat::Backup => (Vec::new(), Vec::new()),
    };
    let mut s = ctx.unlock()?;
    if format == SourceFormat::Backup {
        let pw = ctx.ask_password("Backup password")?;
        items = transfer::backup_items(&bytes, &pw)?;
        note(&format!("read {} items from an Umay backup", items.len()));
    }
    drop(bytes);
    show_warnings(&warnings);

    let r = transfer::import_items(&mut s, &ctx.app.dir, items, args.tag.as_deref(), args.dry_run, crate::ctx::now())?;
    for n in &r.notices.0 {
        note(&n.to_string());
    }
    let (added, duplicates) = (r.added, r.duplicates);
    let verb = if args.dry_run { "would import" } else { "imported" };
    note(&format!("{verb} {added} items ({duplicates} already in the vault, {} warnings)", warnings.len()));
    if args.dry_run || added == 0 {
        return Ok(());
    }
    if format != SourceFormat::Backup {
        note(&format!(
            "{} is NOT encrypted. Delete it now; copies may remain in the trash, backups or filesystem snapshots.",
            args.file.display()
        ));
    }
    Ok(())
}

/// Refuses plaintext export targets that look synced
/// (`umay_app::transfer::check_plaintext_target`), with the CLI's texts.
fn check_not_synced(ctx: &Ctx, target: &Path) -> Result<()> {
    let dir = target.parent().ok_or_else(|| CliError::new("the export path has no directory"))?;
    std::fs::canonicalize(dir).map_err(|e| CliError::new(format!("cannot use {}: {e}", dir.display())))?;
    let state = ctx.state()?;
    match transfer::check_plaintext_target(&state, target) {
        Err(AppError::PathRefused { synced_folder, vault: true }) => Err(CliError::with_code(
            exit::REFUSED,
            format!(
                "refusing to write a plaintext export into the folder of vault {}, which is synced",
                synced_folder.display()
            ),
        )),
        Err(AppError::PathRefused { synced_folder, vault: false }) => Err(CliError::with_code(
            exit::REFUSED,
            format!(
                "refusing to write a plaintext export into {}, which looks like a synced folder",
                synced_folder.display()
            ),
        )),
        r => Ok(r?),
    }
}

/// `umay export ...`.
pub fn export(ctx: &mut Ctx, cmd: &ExportCommand) -> Result<()> {
    match cmd {
        ExportCommand::Backup { out } => {
            let out = transfer::new_file_path(out)?;
            let s = ctx.unlock()?;
            let alias = s.known.alias.clone();
            let hints: Vec<&str> = alias.as_deref().into_iter().collect();
            let pw = ctx.ask_strong_password("Backup password", &hints, MIN_BACKUP_SCORE, "backup password")?;
            note("calibrating key derivation for the backup...");
            let n = transfer::export_backup(&s, &out, &pw, crate::ctx::now()).map_err(|e| write_error(&out, e))?;
            note(&format!(
                "wrote encrypted backup {} ({n} items). It opens with the backup password alone, without the Secret Key.",
                out.display()
            ));
            Ok(())
        }
        ExportCommand::BitwardenJson { out, plaintext, yes } | ExportCommand::BitwardenCsv { out, plaintext, yes } => {
            let csv = matches!(cmd, ExportCommand::BitwardenCsv { .. });
            if !plaintext {
                return Err(CliError::with_code(
                    exit::REFUSED,
                    "this export is NOT encrypted; pass --plaintext to confirm (or use `umay export backup`)",
                ));
            }
            let out = transfer::new_file_path(out)?;
            check_not_synced(ctx, &out)?;
            let s = ctx.unlock()?;
            let ok = *yes
                || ctx.prompt.confirm(&format!(
                    "Write every password in CLEAR TEXT to {}? Anyone who can read that file can read your vault.",
                    out.display()
                ))?;
            if !ok {
                return Err(CliError::with_code(exit::REFUSED, "not exported; pass --yes to export without asking"));
            }
            let kind = if csv { PlainKind::BitwardenCsv } else { PlainKind::BitwardenJson };
            let e = transfer::export_plaintext(&s, kind, &out).map_err(|e| write_error(&out, e))?;
            show_warnings(&e.warnings);
            if e.formula_like_cells > 0 {
                note(&format!(
                    "warning: {} cells start with = + - or @; a spreadsheet may run them as formulas. Do not open this file in a spreadsheet.",
                    e.formula_like_cells
                ));
            }
            note(&format!("wrote PLAINTEXT export {}. Delete it as soon as you no longer need it.", out.display()));
            Ok(())
        }
    }
}
