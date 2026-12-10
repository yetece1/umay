//! Copying secrets to the clipboard (`THREAT_MODEL.md` C1, C2, §9.3).
//!
//! `umay ... --copy` starts a detached helper (`umay __clipboard-hold`) through
//! [`umay_app::clipboard::copy`] (shared with the desktop app) and passes the
//! secret through its stdin, never through arguments or the environment. The
//! helper:
//!
//! 1. puts the value on the clipboard with the platform's "sensitive" hints,
//! 2. keeps it for the clear delay (on X11 the owning process must stay alive
//!    to serve it),
//! 3. then clears the clipboard, but only if it still holds our value
//!    (constant-time comparison), so something the user copied since is kept.
//!
//! | Platform | Hints |
//! |---|---|
//! | Windows | `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0` |
//! | macOS | `org.nspasteboard.ConcealedType` (clipboard library) and `org.nspasteboard.TransientType` (`umay_sys::pasteboard`) |
//! | Linux | `x-kde-passwordManagerHint: secret`, via X11 (`XWayland` on Wayland desktops); other clipboard managers may ignore it |
//!
//! The helper is in its own process group, so Ctrl-C in the terminal or
//! closing it does not stop the clear.
//!
//! Test hook: in an insecure test build only (`umay_app::insecure_test_build`),
//! when `UMAY_TEST_CLIPBOARD_SINK` names a path, the helper writes the value to
//! that new file (owner-only on Unix) instead and never touches the clipboard. A normal
//! build ignores the variable.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use umay_app::clipboard::CLEAR_SECS;
use zeroize::Zeroizing;

use crate::ctx::note;
use crate::error::{CliError, Result};

/// Test hook (insecure test builds only): write the value to this file
/// instead of the clipboard.
const SINK_ENV: &str = "UMAY_TEST_CLIPBOARD_SINK";
const MAX_SECRET: u64 = 64 * 1024;

/// Copies `secret` and arranges for it to be cleared after `clear_secs`.
/// Returns once the helper confirms the clipboard holds the value.
pub fn copy(secret: &str, clear_secs: u64) -> Result<()> {
    let exe = std::env::current_exe()?;
    umay_app::clipboard::copy(&exe, &[], secret, clear_secs).map_err(|e| CliError::new(e.to_string()))?;
    note(&format!("copied to the clipboard; it will be cleared in {clear_secs} s"));
    Ok(())
}

/// The helper process (`umay __clipboard-hold <secs>`). Reports `ok` or
/// `error: <reason>` on stdout, then holds and clears.
pub fn hold(clear_secs: u64) -> Result<()> {
    let mut secret = Zeroizing::new(Vec::new());
    std::io::stdin().take(MAX_SECRET + 1).read_to_end(&mut secret)?;
    let mut out = std::io::stdout();
    let report = |out: &mut std::io::Stdout, msg: &str| {
        let _ = writeln!(out, "{msg}");
        let _ = out.flush();
    };
    if secret.len() as u64 > MAX_SECRET || !CLEAR_SECS.contains(&clear_secs) {
        report(&mut out, "error: invalid input");
        return Ok(());
    }
    let Ok(text) = core::str::from_utf8(&secret) else {
        report(&mut out, "error: the value is not text");
        return Ok(());
    };
    if umay_app::insecure_test_build()
        && let Some(path) = std::env::var_os(SINK_ENV)
    {
        let msg = if write_sink(path.as_ref(), text).is_ok() { "ok" } else { "error: cannot write the test sink" };
        report(&mut out, msg);
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(clear_secs);
    let mut cb = match arboard::Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            report(&mut out, &format!("error: no clipboard available ({e})"));
            return Ok(());
        }
    };
    if let Err(e) = platform::set(&mut cb, text) {
        report(&mut out, &format!("error: {e}"));
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if let Err(e) = umay_sys::pasteboard::mark_transient() {
        // The value is on the clipboard without the hint: take it back off.
        clear_if_ours(&mut cb, text);
        report(&mut out, &format!("error: {e}"));
        return Ok(());
    }
    report(&mut out, "ok");
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    clear_if_ours(&mut cb, text);
    Ok(())
}

/// Test hook: writes `text` to a new file at `path` (owner-only on Unix).
fn write_sink(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// Clears the clipboard only if it still holds `ours`.
fn clear_if_ours(cb: &mut arboard::Clipboard, ours: &str) {
    if let Ok(current) = cb.get_text() {
        let current = Zeroizing::new(current);
        if umay_crypto::ct_eq(current.as_bytes(), ours.as_bytes()) {
            let _ = cb.clear();
        }
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
mod platform {
    use arboard::SetExtLinux;

    /// X11: arboard serves the selection from a background thread for as long
    /// as the `Clipboard` lives, so the helper only has to stay alive.
    pub(super) fn set(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
        cb.set().exclude_from_history().text(text)
    }
}

#[cfg(windows)]
mod platform {
    use arboard::SetExtWindows;

    pub(super) fn set(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
        cb.set().exclude_from_monitoring().exclude_from_history().exclude_from_cloud().text(text)
    }
}

#[cfg(target_vendor = "apple")]
mod platform {
    use arboard::SetExtApple;

    pub(super) fn set(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
        cb.set().exclude_from_history().text(text)
    }
}

/// Prints `value` (with a newline) or, with `--copy`, copies it.
/// `default_secs` is the vault's `clipboard_clear_secs`, if a vault is open.
pub fn emit(
    out: &mut crate::out::Out,
    value: &str,
    args: crate::cli::CopyArgs,
    default_secs: Option<u64>,
) -> Result<()> {
    if args.copy {
        return copy(value, umay_app::clipboard::clamp_delay(args.clear_after.or(default_secs)));
    }
    out.raw(value.as_bytes())?;
    out.raw(b"\n")?;
    out.flush()
}
