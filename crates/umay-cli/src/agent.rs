//! `umay unlock`, `umay lock`, `umay agent status|stop`, and the agent
//! process itself (`umay __agent`, started by `umay unlock`).

use std::io::Write;
use std::time::Duration;

use umay_agent::client::{Client, ClientError};
use umay_agent::proto::{Request, Response, TriggerState, VaultId};
use umay_agent::server::{self, Config};
use umay_app::agent::{AgentFailure, AgentLauncher};
use umay_vault::local::{KnownVault, hex};
use umay_vault::model::{AUTOLOCK_DESKTOP_SECS, CLIPBOARD_CLEAR_SECS, Settings};
use umay_vault::session::RollbackInfo;

use crate::cli::{AgentCommand, SettingArg, StoreChoice};
use crate::ctx::{Ctx, note, warn_rollback};
use crate::error::{CliError, Result, exit};
use crate::out::Out;

/// `--idle` range.
const MIN_IDLE: Duration = Duration::from_secs(60);
const MAX_IDLE: Duration = server::MAX_IDLE;

/// The launcher for this executable. An unreadable path yields the bare
/// version as build id.
pub fn launcher(ctx: &Ctx) -> AgentLauncher {
    launcher_for(ctx.global.secret_store == StoreChoice::File)
}

/// The launcher for this executable without a [`Ctx`] (the native messaging
/// host). Its [`AgentLauncher::build`] is the build id every client of this
/// executable presents to the agent.
pub fn launcher_for(file_store: bool) -> AgentLauncher {
    AgentLauncher { exe: std::env::current_exe().unwrap_or_default(), file_store }
}

const IDLE_RANGE_MSG: &str = "the idle time must be between 1 minute and 24 hours";

/// Parses `--idle`: `<n>s`, `<n>m` or `<n>h`, 1 minute to 24 hours.
///
/// # Errors
/// A message for clap (exit status 2).
pub fn parse_idle(s: &str) -> core::result::Result<Duration, String> {
    let d = parse_duration(s)?;
    // Tests use short idle times; only the insecure test build allows them.
    let min = if umay_app::insecure_test_build() { Duration::from_secs(1) } else { MIN_IDLE };
    if d < min || d > MAX_IDLE {
        return Err(IDLE_RANGE_MSG.into());
    }
    Ok(d)
}

/// Parses `umay vault set --idle`: a duration as for `--idle` within the
/// vault setting's bounds ([`AUTOLOCK_DESKTOP_SECS`], in every build), or
/// `default`.
///
/// # Errors
/// A message for clap (exit status 2).
pub fn parse_idle_setting(s: &str) -> core::result::Result<SettingArg<Duration>, String> {
    if s == "default" {
        return Ok(SettingArg::Default);
    }
    let d = parse_duration(s)?;
    if !AUTOLOCK_DESKTOP_SECS.contains(&d.as_secs()) {
        return Err(IDLE_RANGE_MSG.into());
    }
    Ok(SettingArg::Value(d))
}

/// Parses `umay vault set --clipboard-clear`: seconds within
/// [`CLIPBOARD_CLEAR_SECS`], or `default`.
///
/// # Errors
/// A message for clap (exit status 2).
pub fn parse_clipboard_setting(s: &str) -> core::result::Result<SettingArg<u64>, String> {
    if s == "default" {
        return Ok(SettingArg::Default);
    }
    match s.parse::<u64>() {
        Ok(n) if CLIPBOARD_CLEAR_SECS.contains(&n) => Ok(SettingArg::Value(n)),
        _ => Err(format!(
            "the clipboard delay must be {} to {} seconds, or `default`",
            CLIPBOARD_CLEAR_SECS.start(),
            CLIPBOARD_CLEAR_SECS.end()
        )),
    }
}

/// `<n>s`, `<n>m` or `<n>h`, without range check.
fn parse_duration(s: &str) -> core::result::Result<Duration, String> {
    let bad = || format!("\"{s}\" is not a duration like 90s, 10m or 2h");
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?);
    let n: u64 = num.parse().map_err(|_| bad())?;
    let secs = match unit {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        _ => None,
    }
    .ok_or_else(bad)?;
    Ok(Duration::from_secs(secs))
}

/// A user-facing error for a failed agent call.
pub fn client_error(e: ClientError) -> CliError {
    AgentFailure::from(e).into()
}

/// Connects to a running agent of this build; `Ok(None)` if none runs.
pub fn connect(ctx: &Ctx) -> Result<Option<Client>> {
    Ok(launcher(ctx).connect(&ctx.app.dir)?)
}

/// Asks for the master password and unlocks `known` in the agent.
pub fn unlock_in_agent(ctx: &mut Ctx, client: &mut Client, known: &KnownVault, idle: Option<Duration>) -> Result<()> {
    // As in direct mode: a missing or unreadable vault file is reported
    // before asking for a password that could not help.
    umay_vault::session::read_vault_file(known)?;
    let password = ctx.prompt.secret("Master password")?;
    let idle_secs = idle.map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
    let mut accept = ctx.global.accept_rollback;
    loop {
        let req = Request::Unlock {
            vault_id: known.vault_id,
            password: password.clone(),
            accept_rollback: accept,
            idle_secs,
        };
        match client.call(&req).map_err(client_error)? {
            Response::Unlocked { notices } => {
                for n in &notices {
                    note(&n.to_string());
                }
                return Ok(());
            }
            Response::RollbackSuspected { seen, found, written_by, written_at } if !accept => {
                warn_rollback(&RollbackInfo { seen, found, written_by, written_at });
                if !ctx.prompt.confirm("Open this older version anyway and accept it as current?")? {
                    return Err(CliError::with_code(
                        exit::REFUSED,
                        "refusing to open an older vault; pass --accept-rollback if this is intended",
                    ));
                }
                accept = true;
            }
            _ => return Err(CliError::new("unexpected reply from the agent")),
        }
    }
}

/// `umay unlock`.
pub fn unlock(ctx: &mut Ctx, idle: Option<Duration>) -> Result<()> {
    if ctx.global.no_agent {
        return Err(CliError::with_code(exit::USAGE, "`umay unlock` needs the agent; drop --no-agent"));
    }
    let state = ctx.state()?;
    Ctx::require_profile(&state)?;
    let known = ctx.select_vault(&state, None)?;
    let mut client = launcher(ctx).connect_or_start(&ctx.app.dir)?;
    unlock_in_agent(ctx, &mut client, &known, idle)?;
    // What the agent now uses: --idle, else the vault settings.
    let mut idle_secs = idle.unwrap_or(server::DEFAULT_IDLE).as_secs();
    if let Ok(Response::Status(st)) = client.call(&Request::Status) {
        idle_secs = st.idle_secs;
        if !st.memory_locked {
            note(
                "warning: the agent could not lock its keys in memory (RLIMIT_MEMLOCK / working-set limit); \
                 they may reach swap",
            );
        }
        for (trigger, state) in &st.triggers {
            if let (n @ ("screen-lock" | "sleep"), TriggerState::Unavailable(why)) = (trigger.as_str(), state) {
                note(&format!(
                    "warning: the agent cannot detect {} here ({why}); it locks after the idle time and with `umay lock`",
                    if n == "sleep" { "sleep" } else { "screen locks" }
                ));
            }
        }
    }
    let name = known.alias.clone().unwrap_or_else(|| hex(&known.vault_id)[..8].to_owned());
    let idle = idle_secs;
    note(&format!(
        "unlocked \"{name}\" in the agent; it locks after {} without use, or with `umay lock`",
        if idle.is_multiple_of(60) { format!("{} min", idle / 60) } else { format!("{idle} s") }
    ));
    Ok(())
}

/// `umay lock`.
pub fn lock(ctx: &Ctx, all: bool) -> Result<()> {
    let Some(mut client) = connect(ctx)? else {
        note("the agent is not running; nothing is unlocked");
        return Ok(());
    };
    let vault_id = if all { None } else { Some(ctx.select_vault(&ctx.state()?, None)?.vault_id) };
    client.call(&Request::Lock { vault_id }).map_err(client_error)?;
    note(if all { "locked all vaults" } else { "locked" });
    Ok(())
}

/// The agent line of `umay status` and, when `vault` is given, its vault
/// settings line.
///
/// Both come from one `Status` request, which never renews the idle lock
/// (a shell prompt polling `umay status` must not keep a vault open).
pub fn status_lines(ctx: &Ctx, vault: Option<VaultId>) -> (String, Option<String>) {
    const LOCKED: &str = "unlock to see them";
    let mut client = match Client::connect(&ctx.app.dir, &launcher(ctx).build()) {
        Ok(c) => c,
        Err(e) => {
            let agent = match e {
                ClientError::NotRunning => "not running".into(),
                ClientError::VersionMismatch { .. } => "running another Umay build; run `umay agent stop`".into(),
                e => format!("unavailable ({e})"),
            };
            return (agent, vault.map(|_| LOCKED.into()));
        }
    };
    let Ok(Response::Status(s)) = client.call(&Request::Status) else {
        return ("running".into(), vault.map(|_| LOCKED.into()));
    };
    let settings = vault.map(|id| {
        s.vault_settings
            .iter()
            .find(|(v, _, _)| *v == id)
            .map_or_else(|| LOCKED.into(), |(_, autolock, clipboard)| settings_line(*autolock, *clipboard))
    });
    let agent = if s.unlocked.is_empty() {
        "running, 0 vault(s) unlocked".into()
    } else {
        format!(
            "running, {} vault(s) unlocked, idle lock {}{}",
            s.unlocked.len(),
            short_duration(s.idle_secs),
            if s.idle_override { " (--idle)" } else { "" }
        )
    };
    (agent, settings)
}

/// `idle lock 10m (default), clipboard clear 30s (default)`: the stored
/// values, and the defaults where none is stored.
fn settings_line(autolock: Option<u64>, clipboard: Option<u64>) -> String {
    let default = |stored: Option<u64>| if stored.is_none() { " (default)" } else { "" };
    let clipboard_secs = Settings { clipboard_clear_secs: clipboard, ..Settings::default() }.clipboard_clear_secs();
    format!(
        "idle lock {}{}, clipboard clear {clipboard_secs}s{}",
        short_duration(autolock.unwrap_or(server::DEFAULT_IDLE.as_secs())),
        default(autolock),
        default(clipboard),
    )
}

/// Asks a running agent for `vault_id`'s info, so it re-reads the file and
/// applies changed settings (the idle lock) now rather than at its next
/// request. Best effort: without an agent, or if it does not hold the
/// vault, nothing happens.
pub fn refresh_in_agent(ctx: &Ctx, vault_id: VaultId) {
    if ctx.global.no_agent {
        return;
    }
    if let Ok(Some(mut client)) = connect(ctx) {
        let _ = client.call(&Request::Info { vault_id });
    }
}

/// `90s`, `10m` or `2h`, the `--idle` syntax.
fn short_duration(secs: u64) -> String {
    if secs > 0 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs > 0 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// `umay agent ...`.
pub fn agent_cmd(ctx: &Ctx, out: &mut Out, cmd: &AgentCommand) -> Result<()> {
    match cmd {
        AgentCommand::Status => {
            let mut client = match Client::connect(&ctx.app.dir, &launcher(ctx).build()) {
                Ok(c) => c,
                Err(ClientError::NotRunning) => return out.line("Agent: not running"),
                Err(e) => return Err(client_error(e)),
            };
            let Response::Status(s) = client.call(&Request::Status).map_err(client_error)? else {
                return Err(CliError::new("unexpected reply from the agent"));
            };
            let state = ctx.state()?;
            out.line("Agent: running")?;
            if s.unlocked.is_empty() {
                out.line("Unlocked: nothing")?;
            }
            for id in &s.unlocked {
                let alias = state.vault(id).and_then(|v| v.alias.clone()).unwrap_or_else(|| "-".into());
                out.line(&format!("Unlocked: {alias} ({})", &hex(id)[..8]))?;
            }
            if let Some(secs) = s.idle_remaining_secs {
                out.line(&format!("Idle lock in: {secs} s"))?;
            }
            for (name, t) in &s.triggers {
                let state = match t {
                    TriggerState::Active => "active".to_owned(),
                    TriggerState::Unavailable(why) => format!("unavailable ({why})"),
                };
                out.line(&format!("Lock trigger {name}: {state}"))?;
            }
            out.line(&format!("Keys in locked memory: {}", if s.memory_locked { "yes" } else { "no" }))?;
            if s.rejected_peers > 0 {
                out.line(&format!("Rejected connections from other users: {}", s.rejected_peers))?;
            }
            Ok(())
        }
        AgentCommand::Stop => {
            if !umay_app::agent::stop_and_wait(&ctx.app.dir)? {
                note("the agent is not running");
                return Ok(());
            }
            note("the agent stopped; everything is locked");
            Ok(())
        }
    }
}

/// `umay __agent`: runs until stopped. Prints `ready` or `error: <why>` once.
pub fn run_agent(ctx: &Ctx, idle_secs: Option<u64>) -> Result<()> {
    // Best effort: if it fails, closing the terminal may stop the agent,
    // which only locks earlier.
    let _ = umay_sys::detach();
    // Do not keep the caller's working directory busy (a USB stick, a share).
    std::env::set_current_dir(&ctx.app.dir)?;
    let mut build = launcher(ctx).build();
    let mut cfg_die = false;
    let mut cfg_die_after = false;
    if umay_app::insecure_test_build() {
        if let Ok(b) = std::env::var("UMAY_TEST_AGENT_BUILD") {
            build = b;
        }
        let die = std::env::var_os("UMAY_TEST_AGENT_DIE_ON_WRITE");
        cfg_die = die.as_ref().is_some_and(|v| v == "1");
        cfg_die_after = die.as_ref().is_some_and(|v| v == "after");
    }
    let mut cfg = Config::new(ctx.app.dir.clone(), ctx.global.secret_store == StoreChoice::File, build);
    if let Some(secs) = idle_secs {
        cfg.idle = Duration::from_secs(secs.clamp(1, MAX_IDLE.as_secs()));
    }
    cfg.die_on_write = cfg_die;
    cfg.die_after_write = cfg_die_after;
    server::run(cfg, |r| {
        let mut o = std::io::stdout();
        let _ = match r {
            Ok(()) => writeln!(o, "ready"),
            Err(why) => writeln!(o, "error: {why}"),
        };
        let _ = o.flush();
    })
    .map_err(|e| CliError::new(e.to_string()))
}
