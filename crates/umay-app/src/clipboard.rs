//! The client side of copying a secret (`THREAT_MODEL.md` C1, C2, §9.3).
//!
//! Both front ends copy by starting the CLI's hidden helper
//! (`umay __clipboard-hold <secs>`) and passing the secret through its stdin,
//! never through arguments or the environment. The helper puts the value on
//! the clipboard with the platform's "sensitive" hints, reports `ok` or
//! `error: <reason>` on its first stdout line, then holds and clears it. See
//! `umay-cli`'s `clipboard` module for the helper itself.
//!
//! The helper runs in its own process group (Unix) or without a console
//! window (Windows), so the caller exiting or Ctrl-C in a terminal does not
//! stop the clear. A caller inside a job object that is killed as a whole
//! (the browser host on Windows) asks for [`CopyOptions::break_away_from_job`].

use core::fmt;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

/// Name of the hidden helper subcommand.
pub const HOLD_COMMAND: &str = "__clipboard-hold";
/// Default delay before the clipboard is cleared (`clipboard_clear_secs`).
pub const DEFAULT_CLEAR_SECS: u64 = 30;
/// Accepted range for the delay.
pub const CLEAR_SECS: core::ops::RangeInclusive<u64> = 1..=3600;
/// Longest helper report line read.
const MAX_REPORT: u64 = 1024;
/// Reason used when the helper gives none.
const HELPER_FAILED: &str = "the clipboard helper failed";

/// Why a copy failed. Never carries the secret.
#[derive(Debug)]
pub enum ClipboardError {
    /// The delay is outside [`CLEAR_SECS`].
    BadDelay,
    /// The helper could not be started.
    Spawn(io::Error),
    /// The helper reported a failure; holds its `error:` reason, or a
    /// generic one if it stopped without a report.
    Helper(String),
    /// Windows: the caller's job object does not allow the helper to break
    /// away, so it would be killed with the caller before it clears.
    JobForbidsBreakaway,
}

impl fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadDelay => f.write_str("the clipboard clear delay must be 1 to 3600 seconds"),
            Self::Spawn(e) => write!(f, "cannot start the clipboard helper: {e}"),
            Self::Helper(why) => write!(f, "could not copy to the clipboard: {why}"),
            Self::JobForbidsBreakaway => f.write_str(
                "the clipboard helper may not outlive this process here, so it could not clear the clipboard",
            ),
        }
    }
}

impl std::error::Error for ClipboardError {}

/// The delay to use: `secs` (the user's choice or the vault setting) or
/// [`DEFAULT_CLEAR_SECS`], clamped to [`CLEAR_SECS`].
#[must_use]
pub fn clamp_delay(secs: Option<u64>) -> u64 {
    secs.unwrap_or(DEFAULT_CLEAR_SECS).clamp(*CLEAR_SECS.start(), *CLEAR_SECS.end())
}

/// How the helper is started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyOptions {
    /// Windows: start the helper outside the caller's job object
    /// (`CREATE_BREAKAWAY_FROM_JOB`), so a caller that a job kills (a
    /// browser's native messaging host) does not take the pending clear with
    /// it. Ignored elsewhere: on Unix the helper is always in its own process
    /// group.
    pub break_away_from_job: bool,
}

/// Copies `secret` by starting `exe __clipboard-hold <clear_secs>` with
/// `extra_env` added to the inherited environment. Returns once the helper
/// confirms the clipboard holds the value; the helper then clears it after
/// `clear_secs` on its own. Same as [`copy_with`] with default options.
///
/// # Errors
///
/// As [`copy_with`].
pub fn copy(
    exe: &Path,
    extra_env: &[(OsString, OsString)],
    secret: &str,
    clear_secs: u64,
) -> Result<(), ClipboardError> {
    copy_with(exe, extra_env, secret, clear_secs, CopyOptions::default())
}

/// [`copy`] with [`CopyOptions`].
///
/// # Errors
///
/// [`ClipboardError::BadDelay`] if `clear_secs` is outside [`CLEAR_SECS`],
/// [`ClipboardError::JobForbidsBreakaway`] if a breakaway was asked for and
/// the job forbids it (Windows), [`ClipboardError::Spawn`] if the helper
/// cannot be started otherwise and [`ClipboardError::Helper`] if it reports
/// a failure or stops without a report.
pub fn copy_with(
    exe: &Path,
    extra_env: &[(OsString, OsString)],
    secret: &str,
    clear_secs: u64,
    opts: CopyOptions,
) -> Result<(), ClipboardError> {
    if !CLEAR_SECS.contains(&clear_secs) {
        return Err(ClipboardError::BadDelay);
    }
    let mut cmd = command(exe, extra_env, clear_secs, opts);
    let mut child = cmd.spawn().map_err(|e| spawn_error(e, opts.break_away_from_job))?;
    let line = exchange(&mut child, secret);
    if line.as_deref().map(str::trim_end) == Some("ok") {
        // The helper keeps running until it clears; reap it then, so a
        // long-lived caller (the desktop app) does not collect zombies. If no
        // thread can be started the copy still succeeded; the helper is then
        // reaped when the caller exits.
        let _ = std::thread::Builder::new().name("umay-clipboard-reaper".into()).spawn(move || {
            let _ = child.wait();
        });
        return Ok(());
    }
    let _ = child.wait();
    let why = line
        .as_deref()
        .and_then(|l| l.trim_end().strip_prefix("error: "))
        .filter(|why| !why.is_empty())
        .unwrap_or(HELPER_FAILED);
    Err(ClipboardError::Helper(why.to_owned()))
}

/// The helper command: detached from the caller's terminal and process group.
fn command(exe: &Path, extra_env: &[(OsString, OsString)], clear_secs: u64, opts: CopyOptions) -> Command {
    let mut cmd = Command::new(exe);
    cmd.arg(HOLD_COMMAND)
        .arg(clear_secs.to_string())
        .envs(extra_env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let _ = opts;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(creation_flags(opts));
    }
    cmd
}

/// Windows process creation flags of the helper: never a console window,
/// and outside the caller's job only when asked.
#[cfg(any(windows, test))]
fn creation_flags(opts: CopyOptions) -> u32 {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let breakaway = if opts.break_away_from_job { CREATE_BREAKAWAY_FROM_JOB } else { 0 };
    CREATE_NO_WINDOW | breakaway
}

/// A failed spawn. With a breakaway asked for, `ERROR_ACCESS_DENIED` means
/// the job does not allow it (Windows).
///
/// Windows does not say why a spawn was denied, so *any*
/// `ERROR_ACCESS_DENIED` with a breakaway requested is reported as
/// [`ClipboardError::JobForbidsBreakaway`], including one with another cause
/// (an unreadable executable, say); without a breakaway it stays
/// [`ClipboardError::Spawn`].
fn spawn_error(e: io::Error, break_away_requested: bool) -> ClipboardError {
    const ERROR_ACCESS_DENIED: i32 = 5;
    if cfg!(windows) && break_away_requested && e.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        ClipboardError::JobForbidsBreakaway
    } else {
        ClipboardError::Spawn(e)
    }
}

/// Sends the secret and reads the helper's report line. `None` if the pipes
/// fail (the helper died early).
fn exchange(child: &mut Child, secret: &str) -> Option<String> {
    {
        let mut stdin = child.stdin.take()?;
        stdin.write_all(secret.as_bytes()).ok()?;
        // Dropping closes the pipe: the helper reads to end of input.
    }
    let stdout = child.stdout.take()?;
    let mut line = String::new();
    BufReader::new(stdout).take(MAX_REPORT).read_line(&mut line).ok()?;
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_delay_bounds() {
        assert_eq!(clamp_delay(None), 30);
        assert_eq!(clamp_delay(Some(0)), 1);
        assert_eq!(clamp_delay(Some(99_999)), 3600);
        assert_eq!(clamp_delay(Some(45)), 45);
    }

    #[test]
    fn copy_with_default_is_copy() {
        let exe = std::env::temp_dir().join("umay-no-such-helper-binary");
        assert_eq!(CopyOptions::default(), CopyOptions { break_away_from_job: false });
        for secs in [0, 3601] {
            assert!(matches!(copy(&exe, &[], "x", secs), Err(ClipboardError::BadDelay)));
            assert!(matches!(copy_with(&exe, &[], "x", secs, CopyOptions::default()), Err(ClipboardError::BadDelay)));
        }
        let r = copy_with(&exe, &[], "x", 30, CopyOptions { break_away_from_job: true });
        // Inside a job without BREAKAWAY_OK (cargo runs tests in one), Windows
        // refuses the breakaway before it looks for the program.
        let refused = cfg!(windows) && matches!(r, Err(ClipboardError::JobForbidsBreakaway));
        assert!(matches!(r, Err(ClipboardError::Spawn(_))) || refused, "{r:?}");
        let plain = command(&exe, &[], 30, CopyOptions::default());
        let away = command(&exe, &[], 30, CopyOptions { break_away_from_job: true });
        for cmd in [&plain, &away] {
            let args: Vec<_> = cmd.get_args().collect();
            assert_eq!(args, [HOLD_COMMAND, "30"]);
        }
    }

    #[test]
    fn creation_flags_break_away_only_when_asked() {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        assert_eq!(creation_flags(CopyOptions { break_away_from_job: false }), CREATE_NO_WINDOW);
        assert_eq!(
            creation_flags(CopyOptions { break_away_from_job: true }),
            CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB
        );
    }

    #[test]
    fn access_denied_with_breakaway_is_job_forbids_breakaway_on_windows() {
        let denied = || io::Error::from_raw_os_error(5);
        let r = spawn_error(denied(), true);
        if cfg!(windows) {
            assert!(matches!(r, ClipboardError::JobForbidsBreakaway), "{r:?}");
        } else {
            assert!(matches!(r, ClipboardError::Spawn(_)), "{r:?}");
        }
        assert!(matches!(spawn_error(denied(), false), ClipboardError::Spawn(_)));
        assert!(!ClipboardError::JobForbidsBreakaway.to_string().is_empty());
    }

    #[test]
    fn copy_with_missing_exe_is_spawn_error() {
        let exe = std::env::temp_dir().join("umay-no-such-helper-binary");
        let r = copy(&exe, &[], "not-a-real-secret", 30);
        assert!(matches!(r, Err(ClipboardError::Spawn(_))), "{r:?}");
    }
}
