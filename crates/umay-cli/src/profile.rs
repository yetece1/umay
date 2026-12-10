//! Profile, device and vault management: init, enroll, recovery kit,
//! password change, vault registry, status.

use std::io::Write;
use std::path::{Path, PathBuf};

use umay_app::AppError;
use umay_app::onboarding::{self, NewVault};
use umay_crypto::SecretKey;
use umay_sys::secret_store::Backend;
use umay_vault::local::{LocalState, Profile, hex};
use umay_vault::model::SettingsChange;
use umay_vault::store;

use crate::cli::{EnrollArgs, InitArgs, ProfileCommand, SettingArg, VaultCommand};
use crate::ctx::{Ctx, note, now, print_notices};
use crate::error::{CliError, Result, exit};
use crate::out::Out;
use crate::prompt::Prompter;

const CALIBRATING: &str = "calibrating key derivation for this device...";

fn absolute(p: &Path) -> Result<PathBuf> {
    let p = std::path::absolute(p)?;
    if p.to_str().is_none() {
        return Err(CliError::new("vault paths must be valid UTF-8"));
    }
    Ok(p)
}

/// Reports an unreadable vault file before the password is asked for.
fn check_readable(path: &Path) -> Result<()> {
    store::read_file(path).map(drop).map_err(|e| CliError::new(format!("cannot read {}: {e}", path.display())))
}

/// Asked when no system keyring is reachable; declining refuses the command.
fn keyring_consent(ctx: &mut Ctx) -> Result<()> {
    let ok = ctx.prompt.confirm(
        "No system keyring is available. Store the Secret Key in an owner-only file instead? \
         It is then only as safe as your user account.",
    )?;
    if ok { Ok(()) } else { Err(AppError::KeyringUnavailable.into()) }
}

/// Says where the Secret Key was stored.
fn note_stored(backend: Backend) {
    if backend.is_fallback() {
        note("the Secret Key is stored in an owner-only file; it is only as safe as your user account");
    }
    note(&format!("Secret Key stored in: {backend}"));
}

/// Writes the Recovery Kit (`VAULT_FORMAT.md` §12.2) to stdout.
fn print_recovery_kit(out: &mut Out, sk: &SecretKey, profile: &Profile) -> Result<()> {
    let kit = onboarding::kit_data(profile, sk)?;
    let art = kit.qr.to_dense_text()?;
    out.line("==================== UMAY RECOVERY KIT ====================")?;
    out.line(&format!("Profile created: {}", crate::time::format_date(kit.created_at)))?;
    out.line("")?;
    out.line(&format!("Secret Key:  {}", kit.secret_key.expose()))?;
    out.line("")?;
    out.line(&art)?;
    out.line("Master password: ______________________________________")?;
    out.line("")?;
    out.line("Keep this outside your sync folder and outside the cloud account")?;
    out.line("that stores your vault. Anyone with this kit and your master")?;
    out.line("password can open your vaults. Without it, a new device cannot")?;
    out.line("open them, and nobody can recover them for you.")?;
    out.line("===========================================================")?;
    Ok(())
}

/// `umay init <path>`.
pub fn init(ctx: &mut Ctx, out: &mut Out, args: &InitArgs) -> Result<()> {
    let path = onboarding::check_new_vault_path(&absolute(&args.path)?)?;
    // The master password is chosen and checked first: a refused password
    // must not leave a half-created profile behind.
    let hints: Vec<&str> = [args.alias.as_deref(), args.name.as_deref()].into_iter().flatten().collect();
    let password = ctx.ask_new_password("New master password", &hints)?;

    let state = ctx.state()?;
    if let Some(p) = &state.profile {
        // Reported before the calibration starts.
        ctx.load_secret_key(p)?;
    } else {
        // The Recovery Kit is shown before the vault is created; it counts as
        // unconfirmed until the user says it is saved.
        let created = match onboarding::create_profile(&ctx.app, false, true, now()) {
            Err(AppError::KeyringUnavailable) => {
                keyring_consent(ctx)?;
                onboarding::create_profile(&ctx.app, true, true, now())?
            }
            r => r?,
        };
        note_stored(created.backend);
        print_recovery_kit(out, &created.secret_key, &created.profile)?;
        out.flush()?;
        if ctx.prompt.interactive() {
            if ctx.prompt.confirm("Have you saved the Recovery Kit (printed or written down)?")? {
                onboarding::set_kit_pending(&ctx.app, false)?;
            } else {
                note("you can show it again later with `umay recovery-kit`; please save it before relying on Umay");
            }
        } else {
            note("save the Recovery Kit above; `umay recovery-kit` shows it again");
        }
    }

    note(CALIBRATING);
    let new = NewVault { path: &path, name: args.name.as_deref(), alias: args.alias.clone(), password: &password };
    let created = onboarding::create_vault(&ctx.app, &new, false, true, now())?;
    drop(password);
    note(&format!("created vault {} ({})", path.display(), &hex(&created.vault.vault.vault_id())[..8]));
    note("Umay is experimental and has not been independently audited; see README.");
    Ok(())
}

/// `umay enroll <path>`: a new device, an existing vault.
pub fn enroll(ctx: &mut Ctx, args: &EnrollArgs) -> Result<()> {
    let path = absolute(&args.path)?;
    if ctx.state()?.profile.is_some() {
        return Err(AppError::AlreadyEnrolled.into());
    }
    let typed = ctx.prompt.secret("Secret Key (from your Recovery Kit)")?;
    let parse = |t: &str| SecretKey::parse(t).map_err(|e| CliError::new(format!("Secret Key: {e}")));
    let sk = parse(&typed)?;
    check_readable(&path)?;
    let password = ctx.ask_password("Master password")?;
    let enrolled = match onboarding::enroll(&ctx.app, &path, sk, &password, args.alias.clone(), false, now()) {
        Err(AppError::KeyringUnavailable) => {
            keyring_consent(ctx)?;
            onboarding::enroll(&ctx.app, &path, parse(&typed)?, &password, args.alias.clone(), true, now())?
        }
        r => r?,
    };
    drop((typed, password));
    let (_, notices) = enrolled;
    let profile = Ctx::require_profile(&ctx.state()?)?;
    let (_, backend) = ctx.load_secret_key(&profile)?;
    note_stored(backend);
    print_notices(&notices);
    note(&format!("this device can now open {}", path.display()));
    Ok(())
}

/// `umay recovery-kit`.
pub fn recovery_kit(ctx: &mut Ctx, out: &mut Out) -> Result<()> {
    let state = ctx.state()?;
    let profile = Ctx::require_profile(&state)?;
    // Showing the Secret Key needs the master password again (THREAT_MODEL A-2).
    // It does not confirm the kit: there is no question to answer here.
    let session = ctx.unlock()?;
    drop(session);
    let (sk, _) = ctx.load_secret_key(&profile)?;
    print_recovery_kit(out, &sk, &profile)
}

/// `umay passwd`.
pub fn passwd(ctx: &mut Ctx) -> Result<()> {
    let state = ctx.state()?;
    let profile = Ctx::require_profile(&state)?;
    let mut session = ctx.unlock()?;
    // Reported before the new password is asked for, as before the move.
    ctx.load_secret_key(&profile)?;
    let alias = session.known.alias.clone();
    let hints: Vec<&str> = alias.as_deref().into_iter().collect();
    let new = ctx.ask_new_password("New master password", &hints)?;
    note(CALIBRATING);
    let notices = umay_app::password::change_password(&ctx.app, &mut session, &new, now())?;
    drop(new);
    print_notices(&notices);
    note("master password changed; other devices use the new password after their next sync");
    Ok(())
}

/// `umay profile ...`.
pub fn profile_cmd(ctx: &mut Ctx, cmd: &ProfileCommand) -> Result<()> {
    match cmd {
        ProfileCommand::Remove { yes } => {
            // The same refusals as the app, before anything is asked.
            let state = ctx.state()?;
            Ctx::require_profile(&state)?;
            if !state.vaults.is_empty() {
                return Err(AppError::VaultsRegistered.into());
            }
            if !yes {
                if !ctx.prompt.interactive() {
                    return Err(CliError::with_code(
                        exit::REFUSED,
                        "profile not removed; pass --yes to remove it without asking",
                    ));
                }
                let answer =
                    Prompter::line("Remove this device's profile and its Secret Key? Type \"remove\" to confirm:")?;
                if answer.trim() != "remove" {
                    return Err(CliError::with_code(exit::REFUSED, "profile not removed"));
                }
            }
            onboarding::remove_profile(&ctx.app)?;
            note("profile and Secret Key removed from this device; no vault file was touched");
            Ok(())
        }
    }
}

/// `umay vault ...`.
pub fn vault_cmd(ctx: &mut Ctx, out: &mut Out, cmd: &VaultCommand) -> Result<()> {
    match cmd {
        VaultCommand::List => {
            let state = ctx.state()?;
            for v in &state.vaults {
                let mark = if state.default_vault == Some(v.vault_id) { "*" } else { " " };
                let alias = v.alias.as_deref().unwrap_or("-");
                out.line(&format!("{mark} {}  {alias:<16} {}", &hex(&v.vault_id)[..8], v.path.display()))?;
            }
            Ok(())
        }
        VaultCommand::Add { path, alias } => {
            let path = absolute(path)?;
            let state = ctx.state()?;
            let profile = Ctx::require_profile(&state)?;
            // Reported before the password is asked for.
            ctx.load_secret_key(&profile)?;
            check_readable(&path)?;
            let password = ctx.ask_password("Master password")?;
            let (open, notices) = onboarding::add_vault(&ctx.app, &path, &password, alias.clone())?;
            drop(password);
            print_notices(&notices);
            note(&format!("registered {} ({})", path.display(), &hex(&open.vault.vault_id())[..8]));
            Ok(())
        }
        VaultCommand::Default { vault } => {
            let state = ctx.state()?;
            let v = ctx.select_vault(&state, Some(vault))?;
            ctx.update_state(|s| {
                s.default_vault = Some(v.vault_id);
                Ok(())
            })
        }
        VaultCommand::Forget { vault } => {
            let state = ctx.state()?;
            let v = ctx.select_vault(&state, Some(vault))?;
            onboarding::forget_vault(&ctx.app, &v.vault_id)?;
            note(&format!("forgot {} on this device; the file was not touched", v.path.display()));
            Ok(())
        }
        VaultCommand::Set { vault, idle, clipboard_clear } => {
            let change = SettingsChange {
                autolock_desktop_secs: idle.map(|a| a.value().map(|d| d.as_secs())),
                clipboard_clear_secs: clipboard_clear.map(SettingArg::value),
            };
            // The parsers checked the bounds already; this keeps the rule in
            // one place before the password is asked for.
            change.validate()?;
            // Direct mode, always: a settings change asks for the master
            // password even when the agent holds the vault.
            let mut session = ctx.unlock_vault(vault.as_deref())?;
            let before = session.vault.manifest().meta.settings.clone();
            let notices = umay_app::settings::change_vault_settings(&ctx.app, &mut session, &change, now())?;
            print_notices(&notices);
            if session.vault.manifest().meta.settings == before {
                note("vault settings unchanged");
            } else {
                note("vault settings saved");
                crate::agent::refresh_in_agent(ctx, session.vault.vault_id());
            }
            Ok(())
        }
    }
}

/// `umay status`.
pub fn status(ctx: &Ctx, out: &mut Out, hardening: umay_sys::HardeningReport) -> Result<()> {
    let state = LocalState::load(&ctx.app.dir)?;
    out.line(&format!("State directory: {}", ctx.app.dir.display()))?;
    let Some(state) = state else {
        out.line("Device: not set up (run `umay init <path>` or `umay enroll <path>`)")?;
        return Ok(());
    };
    out.line(&format!("Device id:       {}", hex(&state.device_id)))?;
    let vault = state.profile.as_ref().and_then(|_| ctx.select_vault(&state, None).ok()).map(|v| v.vault_id);
    let (agent, settings) = crate::agent::status_lines(ctx, vault);
    out.line(&format!("Agent:           {agent}"))?;
    if let Some(settings) = settings {
        out.line(&format!("Vault settings:  {settings}"))?;
    }
    match &state.profile {
        Some(p) => {
            out.line(&format!(
                "Profile:         {} (since {})",
                &hex(&p.id)[..8],
                crate::time::format_date(p.created_at)
            ))?;
            let where_ = match ctx.app.store.load(&p.secret_key_name()) {
                Ok(Some((_, b))) => b.to_string(),
                Ok(None) => "MISSING".to_owned(),
                Err(e) => format!("unavailable ({e})"),
            };
            out.line(&format!("Secret Key:      {where_}"))?;
        }
        None => out.line("Profile:         none")?,
    }
    out.line(&format!(
        "Hardening:       core dumps {:?}, non-dumpable {:?}",
        hardening.core_dumps, hardening.non_dumpable
    ))?;
    let clock = match umay_sys::clock::clock_sync() {
        umay_sys::clock::ClockSync::Synchronized => "synchronized",
        umay_sys::clock::ClockSync::Unsynchronized => "NOT synchronized (TOTP codes may be wrong)",
        umay_sys::clock::ClockSync::Unknown => "unknown on this platform",
    };
    out.line(&format!("System clock:    {clock}"))?;
    out.line("Vaults:")?;
    for v in &state.vaults {
        let mark = if state.default_vault == Some(v.vault_id) { "*" } else { " " };
        let exists = if v.path.is_file() { "" } else { "  (file missing)" };
        let rev = v.high_water.map_or_else(|| "-".to_owned(), |h| h.revision.to_string());
        let alias = v.alias.as_deref().unwrap_or("-");
        out.line(&format!(
            " {mark} {}  {alias:<16} rev {rev:<6} {}{exists}",
            &hex(&v.vault_id)[..8],
            v.path.display()
        ))?;
    }
    let _ = std::io::stderr().flush();
    Ok(())
}
