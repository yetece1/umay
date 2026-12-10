//! Opening a URL in the user's default browser.
//!
//! The desktop app's web view never navigates to a stored URL: it asks the
//! backend, which validates the URL and calls [`open_url`]. Nothing here goes
//! through a shell, so the URL is never interpreted as shell syntax.

use std::io;

/// Opens `url` in the default browser and returns once the request has been
/// handed to the OS (not when the browser has loaded it).
///
/// The caller passes a validated `http`/`https` URL; anything else is refused
/// with [`io::ErrorKind::InvalidInput`] as a second line of defense (so the
/// URL can never be read as a command-line option or a local path).
///
/// - Linux and other Unix: `xdg-open <url>`; macOS: `/usr/bin/open <url>`.
///   Standard streams are null and a detached thread reaps the child.
/// - Windows: `ShellExecuteExW` (verb `open`, `SEE_MASK_NOASYNC |
///   SEE_MASK_FLAG_NO_UI`) on a short-lived thread with its own COM
///   apartment, so the caller's thread is left as it was.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a URL that is not `http(s)://`, or the
/// error from starting the opener (Unix) or from `ShellExecuteExW` (Windows,
/// the thread's last OS error).
pub fn open_url(url: &str) -> io::Result<()> {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) || url.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an http(s) URL"));
    }
    imp::open(url)
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::process::{Command, Stdio};

    #[cfg(target_os = "macos")]
    const OPENER: &str = "/usr/bin/open";
    // Resolved through `PATH` on purpose: `xdg-open` lives in different
    // places across distributions. Whoever controls this process's `PATH`
    // is already a same-user attacker (OUT1 in `THREAT_MODEL.md`), who could
    // equally replace the browser. The agent spawn is different: it never
    // uses `PATH` (D7), because the agent it starts holds the unlocked vault.
    #[cfg(not(target_os = "macos"))]
    const OPENER: &str = "xdg-open";

    pub(super) fn open(url: &str) -> io::Result<()> {
        let mut child =
            Command::new(OPENER).arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        // `xdg-open` can stay alive as long as the browser it started, so the
        // child is reaped on its own thread. If that thread cannot be started
        // the child stays a zombie until the app exits; the URL was still
        // handed over, so this is not an error.
        let _reaper = std::thread::Builder::new().name("umay-open-reap".into()).spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use std::io;

    use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub(super) fn open(url: &str) -> io::Result<()> {
        let url = wide(url);
        std::thread::Builder::new()
            .name("umay-open".into())
            .spawn(move || shell_open(&url))?
            .join()
            .map_err(|_| io::Error::other("the URL opener thread panicked"))?
    }

    /// `url` is NUL-terminated UTF-16.
    fn shell_open(url: &[u16]) -> io::Result<()> {
        // `ShellExecuteEx` may use COM; Microsoft asks callers to initialize
        // it as STA with OLE1 DDE off.
        // SAFETY: the reserved argument is null as required; the flags are
        // valid COINIT values.
        let hr =
            unsafe { CoInitializeEx(core::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) };
        // S_OK and S_FALSE must be balanced by CoUninitialize; with
        // RPC_E_CHANGED_MODE COM is already usable in another mode.
        let initialized = hr >= 0;
        if !initialized && hr != RPC_E_CHANGED_MODE {
            return Err(io::Error::other(format!("CoInitializeEx failed ({hr:#010x})")));
        }
        let verb = wide("open");
        let mut info = SHELLEXECUTEINFOW {
            // The struct is about 100 bytes; the conversion cannot fail.
            cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(u32::MAX),
            // NOASYNC: this thread ends (and leaves COM) right after the
            // call, so the shell must finish the request before returning.
            // FLAG_NO_UI: no error dialog; the failure is returned instead.
            fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: verb.as_ptr(),
            lpFile: url.as_ptr(),
            nShow: SW_SHOWNORMAL,
            // Null window, parameters, directory, class and handles.
            ..SHELLEXECUTEINFOW::default()
        };
        // SAFETY: `info` is a valid SHELLEXECUTEINFOW with `cbSize` set; its
        // `lpVerb` and `lpFile` point to NUL-terminated UTF-16 strings
        // (`verb`, `url`) that outlive the call; every other pointer is null,
        // which the fMask flags used allow.
        let ok = unsafe { ShellExecuteExW(&raw mut info) };
        // Read before CoUninitialize can change the thread's last error.
        let err = (ok == 0).then(io::Error::last_os_error);
        if initialized {
            // SAFETY: balances the successful CoInitializeEx above, on the
            // same thread.
            unsafe { CoUninitialize() };
        }
        // The OS error text never contains the URL.
        err.map_or(Ok(()), Err)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;

    pub(super) fn open(_url: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "opening URLs is not supported on this platform"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only refusals are tested: a valid URL would launch a browser.
    #[test]
    fn refuses_non_http_urls() {
        for bad in
            ["", "file:///etc/passwd", "javascript:alert(1)", "-v", "--help", "ftp://x", "http:/x", "https://x\0y"]
        {
            let err = open_url(bad).expect_err(bad);
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
    }
}
