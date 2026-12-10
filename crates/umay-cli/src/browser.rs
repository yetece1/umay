//! `umay browser install|uninstall|pair|list|remove`: the native messaging
//! host manifests, confirming a browser that asked to pair, and managing the
//! paired ones.

use umay_agent::client::ClientError;
use umay_agent::proto::{ErrorCode, Request, Response, is_label_char_forbidden};
use umay_app::native::install::{self, InstallOutcome, UninstallOutcome};
use umay_app::native::manifest;
use umay_app::time::format_utc;
use umay_vault::local::hex;

use crate::agent::{client_error, connect};
use crate::cli::BrowserCommand;
use crate::ctx::{Ctx, note};
use crate::error::{CliError, Result, exit};
use crate::out::Out;
use crate::prompt::Prompter;

/// Shortest accepted id prefix of `remove`.
const MIN_PREFIX: usize = 4;

pub fn cmd(ctx: &mut Ctx, out: &mut Out, c: &BrowserCommand) -> Result<()> {
    match c {
        BrowserCommand::Install => install(ctx, out),
        BrowserCommand::Uninstall => uninstall(ctx, out),
        BrowserCommand::Pair => pair(ctx, out),
        BrowserCommand::List => list(ctx, out),
        BrowserCommand::Remove { id } => remove(ctx, out, id),
    }
}

/// Escapes control and invisible formatting characters (they could hide or
/// reorder text in a terminal) as `\u{..}`.
fn escape_label(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if is_label_char_forbidden(c) {
            o.extend(c.escape_unicode());
        } else {
            o.push(c);
        }
    }
    o
}

fn pair(ctx: &mut Ctx, out: &mut Out) -> Result<()> {
    let Some(mut client) = connect(ctx)? else {
        return Err(CliError::new(
            "The Umay agent is not running. Run `umay unlock` or open the Umay app, then start pairing in the browser \
             again.",
        ));
    };
    let reply = client.call(&Request::PairPending).map_err(client_error)?;
    let Response::PairPendingInfo(pending) = reply else {
        return Err(CliError::new("unexpected reply from the agent"));
    };
    let Some((code, label)) = pending else {
        return Err(CliError::new("No browser is waiting to connect."));
    };
    // The label is the browser's own claim, not something Umay verified.
    out.line(&format!("Browser (as it names itself): {}", escape_label(&label)))?;
    // Not being able to read an answer counts as an empty one: reject.
    let typed = Prompter::line("Type the 6-digit code shown in the browser:").ok();
    let typed: String =
        typed.as_deref().map_or_else(String::new, |t| t.chars().filter(|c| !c.is_whitespace()).collect());
    let same = umay_crypto::ct_eq(typed.as_bytes(), code.as_bytes());
    // The agent accepts only a 6-digit code, so a rejection always names the
    // pending code, not what was typed.
    let reply = client.call(&Request::PairConfirm { code, accept: same });
    match reply {
        Ok(Response::Ok) if same => out.line("Connected."),
        Ok(Response::Ok) => Err(CliError::new("The codes differ; the browser was not connected.")),
        // `Client::call` turns an error reply into `ClientError::Agent`.
        Err(ClientError::Agent { code: ErrorCode::Refused, .. }) => {
            // Refused covers a changed code and an expired or cleared request.
            let still_pending = matches!(client.call(&Request::PairPending), Ok(Response::PairPendingInfo(Some(_))));
            Err(CliError::new(refused_message(still_pending)))
        }
        Ok(_) => Err(CliError::new("unexpected reply from the agent")),
        Err(e) => Err(client_error(e)),
    }
}

/// The message after the agent refused a confirmation.
fn refused_message(still_pending: bool) -> &'static str {
    if still_pending {
        "The pending request changed in the meantime; nothing was connected. Start pairing in the browser again."
    } else {
        "The request timed out; nothing was connected. Start pairing in the browser again."
    }
}

fn list(ctx: &Ctx, out: &mut Out) -> Result<()> {
    let state = ctx.state()?;
    if state.paired_extensions.is_empty() {
        return out.line("No paired browsers.");
    }
    for p in &state.paired_extensions {
        out.line(&format!("{}  {}  paired {}", hex(&p.id), escape_label(&p.label), format_utc(p.paired_at)))?;
    }
    Ok(())
}

fn remove(ctx: &Ctx, out: &mut Out, prefix: &str) -> Result<()> {
    let prefix = prefix.to_ascii_lowercase();
    if prefix.len() < MIN_PREFIX || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::with_code(
            exit::FAILURE,
            format!("give at least {MIN_PREFIX} hex characters of the id from `umay browser list`"),
        ));
    }
    let label = ctx.update_state(|s| {
        let mut hits = s.paired_extensions.iter().filter(|p| hex(&p.id).starts_with(&prefix));
        let (Some(found), None) = (hits.next(), hits.next()) else {
            let n = s.paired_extensions.iter().filter(|p| hex(&p.id).starts_with(&prefix)).count();
            return Err(CliError::new(if n == 0 {
                "no paired browser has an id starting with that".to_owned()
            } else {
                "that id prefix matches more than one paired browser; give more characters".to_owned()
            }));
        };
        let (id, label) = (found.id, found.label.clone());
        s.unpair_extension(&id);
        Ok(label)
    })?;
    out.line(&format!("Removed {}.", escape_label(&label)))
}

// ----- install | uninstall -----

fn manifest_env(ctx: &Ctx) -> Result<manifest::Env> {
    manifest::Env::from_process(ctx.app.dir.clone()).ok_or_else(|| {
        CliError::new(format!(
            "cannot find your home directory ({} is not set to an absolute path)",
            manifest::HOME_VAR
        ))
    })
}

/// The absolute path of this `umay`, as browsers will start it.
fn exe_path() -> Result<String> {
    let exe = std::env::current_exe().map_err(|e| CliError::new(format!("cannot find the umay executable: {e}")))?;
    install::exe_path_string(&exe).map_err(CliError::new)
}

fn install(ctx: &Ctx, out: &mut Out) -> Result<()> {
    let env = manifest_env(ctx)?;
    let exe = exe_path()?;
    let report = install::install(&env, &exe);
    let mut failed = false;
    for row in &report.rows {
        let name = row.browser;
        match &row.outcome {
            InstallOutcome::Installed => out.line(&format!("installed for {name}"))?,
            InstallOutcome::NotFound => out.line(&format!("skipped {name} (not found)"))?,
            InstallOutcome::Failed(e) => {
                note(&format!("could not install for {name}: {e}"));
                failed = true;
            }
        }
    }
    if !report.sandboxed.is_empty() {
        out.line("Flatpak and Snap browsers are not supported yet. Found:")?;
        for d in &report.sandboxed {
            out.line(&format!("  {}", d.display()))?;
        }
    }
    if failed {
        return Err(CliError::new("browser support was not installed for every browser"));
    }
    Ok(())
}

fn uninstall(ctx: &Ctx, out: &mut Out) -> Result<()> {
    let env = manifest_env(ctx)?;
    let mut removed = false;
    let mut failed = false;
    for row in install::uninstall(&env) {
        let name = row.browser;
        match row.outcome {
            UninstallOutcome::Removed => {
                out.line(&format!("removed for {name}"))?;
                removed = true;
            }
            UninstallOutcome::NotInstalled => {}
            UninstallOutcome::Failed(e) => {
                note(&format!("could not remove for {name}: {e}"));
                failed = true;
            }
        }
    }
    if failed {
        return Err(CliError::new("browser support was not removed for every browser"));
    }
    if !removed {
        out.line("Browser support was not installed.")?;
    }
    Ok(())
}
