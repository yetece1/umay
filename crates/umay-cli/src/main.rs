//! `umay`: command-line interface for the Umay password manager.
//!
//! Item commands use the local agent when it holds the vault (`umay unlock`);
//! otherwise they open the vault in this process and ask for the master password.
//!
//! **Umay has not been independently audited.**

mod agent;
mod breach;
mod browser;
mod cli;
mod clipboard;
mod ctx;
mod error;
mod generator;
mod items;
mod native_host;
mod out;
mod profile;
mod prompt;
mod session;
use umay_app::time;
mod totp;
mod transfer;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};

use crate::cli::{Cli, Command};
use crate::ctx::{Ctx, note};
use crate::error::{CliError, Result, exit};
use crate::items::StateOp;
use crate::out::Out;

fn guard_test_kdf() -> Result<()> {
    if umay_app::insecure_test_build() && std::env::var_os("UMAY_INSECURE_TEST_KDF").is_none_or(|v| v != "1") {
        return Err(CliError::new(
            "this build uses the insecure test key-derivation floor and must not be used for real vaults",
        ));
    }
    Ok(())
}

fn run(cli: Cli, hardening: umay_sys::HardeningReport) -> Result<()> {
    if let Err(e) = guard_test_kdf() {
        if matches!(cli.command, Command::AgentProcess { .. }) {
            // The launcher reads only the agent's first stdout line
            // (`ready` or `error: <why>`); stderr is not captured.
            let mut o = std::io::stdout();
            let _ = writeln!(o, "error: {}", e.message);
            let _ = o.flush();
        }
        return Err(e);
    }
    let mut ctx = Ctx::new(cli.global)?;
    let mut out = Out::new();
    match &cli.command {
        Command::Init(a) => profile::init(&mut ctx, &mut out, a),
        Command::Enroll(a) => profile::enroll(&mut ctx, a),
        Command::RecoveryKit => profile::recovery_kit(&mut ctx, &mut out),
        Command::Passwd => profile::passwd(&mut ctx),
        Command::Vault(c) => profile::vault_cmd(&mut ctx, &mut out, c),
        Command::Profile(c) => profile::profile_cmd(&mut ctx, c),
        Command::Status => profile::status(&ctx, &mut out, hardening),
        Command::Unlock { idle } => agent::unlock(&mut ctx, *idle),
        Command::Lock { all } => agent::lock(&ctx, *all),
        Command::Agent(c) => agent::agent_cmd(&ctx, &mut out, c),
        Command::AgentProcess { idle_secs } => agent::run_agent(&ctx, *idle_secs),
        Command::Generate(a) => generator::generate(&mut out, a),
        Command::Strength => generator::strength(&mut ctx, &mut out),
        Command::Add(a) => items::add(&mut ctx, &mut out, a),
        Command::List(a) => items::list(&mut ctx, &mut out, a),
        Command::Search { query } => items::search(&mut ctx, &mut out, query),
        Command::Show { item, reveal } => items::show(&mut ctx, &mut out, item, *reveal),
        Command::Get { item, field, copy } => items::get(&mut ctx, &mut out, item, field.as_deref(), *copy),
        Command::Edit(a) => items::edit(&mut ctx, a),
        Command::Trash { item } => items::change_state(&mut ctx, item, StateOp::Trash, false),
        Command::Restore { item } => items::change_state(&mut ctx, item, StateOp::Restore, false),
        Command::Rm { item, yes } => items::change_state(&mut ctx, item, StateOp::Delete, *yes),
        Command::Totp { item, window, copy } => totp::cmd(&mut ctx, &mut out, item, *window, *copy),
        Command::ClipboardHold { secs } => clipboard::hold(*secs),
        Command::Breach { item } => breach::breach(&mut ctx, &mut out, item.as_deref()),
        Command::Audit { breach } => breach::audit(&mut ctx, &mut out, *breach),
        Command::Clock(c) => breach::clock(&mut out, c),
        Command::Import(a) => transfer::import(&mut ctx, a),
        Command::Export(c) => transfer::export(&mut ctx, c),
        Command::Browser(c) => browser::cmd(&mut ctx, &mut out, c),
        Command::Merge { file } => items::merge(&mut ctx, file),
        // Unreachable: `main` dispatches it first (its test-KDF refusal is a frame).
        Command::NativeHost { .. } => Err(CliError::new("internal error: browser host dispatch")),
    }?;
    out.flush()
}

/// A panic message can quote data (e.g. a string slice that failed), so the
/// hook prints only where the panic happened, never its payload.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        let _ = writeln!(std::io::stderr(), "umay: internal error{at}; please report it (no secrets are shown)");
    }));
}

/// `--version` also names the public suffix list the browser matching uses.
fn long_version() -> &'static str {
    // One small string, leaked once per process: clap keeps `&'static str`.
    Box::leak(
        format!(
            "{} (experimental)\npublic suffix list: psl {}",
            env!("CARGO_PKG_VERSION"),
            umay_agent::urlmatch::PSL_VERSION
        )
        .into_boxed_str(),
    )
}

fn parse_cli() -> core::result::Result<Cli, clap::Error> {
    let matches = Cli::command().long_version(long_version()).try_get_matches()?;
    Cli::from_arg_matches(&matches)
}

fn main() -> ExitCode {
    // First thing, before any secret is read (THREAT_MODEL §9.1).
    let hardening = umay_sys::harden_process();
    install_panic_hook();
    for (what, st) in [
        ("disable core dumps", hardening.core_dumps),
        ("mark the process non-dumpable", hardening.non_dumpable),
        ("exclude Umay from crash reports", hardening.crash_reports),
        ("apply process mitigation policies", hardening.mitigations),
        ("keep standard handles from child processes", hardening.std_handles),
    ] {
        if let umay_sys::Status::Failed(code) = st {
            note(&format!("warning: could not {what} (OS error {code})"));
        }
    }

    // A browser starts the native messaging host with its own arguments
    // (an extension origin or a manifest path and add-on id), not a command.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(caller) = umay_app::native::ids::caller_from_args(&args) {
        let state_dir = std::env::var_os("UMAY_STATE_DIR").filter(|v| !v.is_empty()).map(PathBuf::from);
        return native_host::run(caller, state_dir);
    }

    let cli = match parse_cli() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { exit::USAGE } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    if let Command::NativeHost { args } = &cli.command {
        return native_host::run_subcommand(args, cli.global.state_dir.clone());
    }
    match run(cli, hardening) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.message.is_empty() {
                let _ = writeln!(std::io::stderr(), "umay: {}", e.message);
            }
            ExitCode::from(e.code)
        }
    }
}
