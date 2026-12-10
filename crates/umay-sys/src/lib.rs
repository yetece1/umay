//! Platform code for Umay. **This is the only crate allowed to use `unsafe`.**
//!
//! - Process hardening and locked memory (this module, [`LockedBuf`]).
//! - Atomic file replace, no-replace rename, owner-only new files and the
//!   state directory ([`fs`]).
//! - Clock synchronization status ([`clock`]).
//! - The local agent's owner-only endpoint ([`ipc`]) and lock triggers ([`events`]).
//! - Device-local secret storage ([`secret_store`], `THREAT_MODEL.md` §9.2).
//! - Opening a validated URL in the default browser ([`open`]).
//! - Windows: the per-user registry values naming browser host manifests (`registry`).
//! - Windows: starting the agent with mitigation policies from creation (`process`).
//! - Windows, tests only (feature `test-util`): entering a job object (`job`).
//! - macOS: the `TransientType` clipboard hint (`pasteboard`, `THREAT_MODEL.md` §9.3).
//!
//! Hardening implements the desktop rows of `THREAT_MODEL.md` §9.1:
//!
//! | Platform | Done here |
//! |---|---|
//! | Linux | `setrlimit(RLIMIT_CORE, 0)`, `prctl(PR_SET_DUMPABLE, 0)`, `mlock`, `madvise(MADV_DONTDUMP)` |
//! | macOS | `setrlimit(RLIMIT_CORE, 0)`, `mlock` (debugger attach is blocked by Hardened Runtime at signing time) |
//! | Windows | `WerAddExcludedApplication` (no Windows Error Reporting dumps of `umay.exe`), process mitigation policies (no extension-point DLLs, no remote or low-integrity images; set at run time by every process, and from creation for the agent through `process::spawn_hardened`), `VirtualLock`, standard handles not inheritable |
//!
//! Every function is best effort and reports what it achieved. Nothing here
//! fails silently: callers decide whether to warn the user.
//!
//! **Umay has not been independently audited.**

pub mod clock;
pub mod events;
pub mod fs;
pub mod ipc;
#[cfg(all(windows, feature = "test-util"))]
pub mod job;
mod locked;
pub mod open;
#[cfg(target_os = "macos")]
pub mod pasteboard;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod registry;
pub mod secret_store;
#[cfg(windows)]
mod win;

pub use crate::locked::LockedBuf;

/// Whether this process runs under Wine (Windows only; tests use it to skip
/// checks that Wine does not implement faithfully).
#[cfg(windows)]
#[doc(hidden)]
#[must_use]
pub fn running_under_wine() -> bool {
    win::running_under_wine()
}

/// Outcome of one hardening measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The measure is in effect.
    Applied,
    /// The OS refused; carries `errno` (or the Windows error code).
    Failed(i32),
    /// Not available on this platform.
    Unsupported,
}

impl Status {
    /// `true` if the measure is in effect.
    #[must_use]
    pub fn is_applied(self) -> bool {
        self == Self::Applied
    }
}

/// What [`harden_process`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    /// Core dumps disabled (`RLIMIT_CORE = 0`).
    pub core_dumps: Status,
    /// Process marked non-dumpable (Linux `PR_SET_DUMPABLE = 0`): no core
    /// files, no `/proc/<pid>/mem` access and no ptrace attach by same-uid
    /// processes without `CAP_SYS_PTRACE`.
    pub non_dumpable: Status,
    /// Windows: crash reports (and their memory dumps) are not collected for
    /// this executable (`WerAddExcludedApplication`, per user).
    pub crash_reports: Status,
    /// Windows: extension-point DLLs and images from remote or low-integrity
    /// locations may not load from now on. Set at run time, so DLLs loaded
    /// before `main` (e.g. `AppInit_DLLs` with user32) are not kept out;
    /// the agent gets the same policies from creation (`process`).
    pub mitigations: Status,
    /// Windows: this process's standard input, output and error handles are
    /// no longer inheritable. `std::process::Command` lets every child inherit
    /// every inheritable handle, so without this a long-lived child (the
    /// agent, the clipboard helper) would hold the caller's pipes open and a
    /// caller reading them to the end would wait for that child to exit.
    /// Unix: `Unsupported`; a child's 0, 1 and 2 are always replaced there.
    pub std_handles: Status,
}

/// Disables core dumps and, on Linux, marks the process non-dumpable; on
/// Windows, excludes the executable from crash reports, applies process
/// mitigation policies and stops children inheriting the standard handles.
///
/// Call once, as early as possible in `main`, before any secret is read.
#[must_use]
pub fn harden_process() -> HardeningReport {
    HardeningReport {
        core_dumps: imp::disable_core_dumps(),
        non_dumpable: imp::set_non_dumpable(),
        crash_reports: imp::exclude_from_crash_reports(),
        mitigations: imp::apply_mitigations(),
        std_handles: imp::private_std_handles(),
    }
}

/// Detaches the current process from its terminal session (Unix `setsid`),
/// so closing the terminal does not signal it. Used by the local agent right
/// after it starts. On Windows the parent passes `DETACHED_PROCESS` instead
/// and this reports [`Status::Unsupported`].
#[must_use]
pub fn detach() -> Status {
    imp::detach()
}

#[cfg(unix)]
mod imp {
    use super::Status;

    pub(crate) fn detach() -> Status {
        // SAFETY: `setsid` takes no arguments and touches no memory of ours.
        let rc = unsafe { libc::setsid() };
        if rc == -1 { Status::Failed(errno()) } else { Status::Applied }
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    pub(crate) fn disable_core_dumps() -> Status {
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `setrlimit` reads a valid, initialized `rlimit` through the pointer
        // and has no other memory effects.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) };
        if rc == 0 { Status::Applied } else { Status::Failed(errno()) }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn set_non_dumpable() -> Status {
        // SAFETY: PR_SET_DUMPABLE takes an integer argument and touches no memory
        // of ours.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc == 0 { Status::Applied } else { Status::Failed(errno()) }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn set_non_dumpable() -> Status {
        Status::Unsupported
    }

    pub(crate) fn exclude_from_crash_reports() -> Status {
        Status::Unsupported
    }

    pub(crate) fn apply_mitigations() -> Status {
        Status::Unsupported
    }

    pub(crate) fn private_std_handles() -> Status {
        Status::Unsupported
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
    use windows_sys::Win32::System::SystemServices::{
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
    };
    use windows_sys::Win32::System::Threading::{
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
    };

    use super::Status;

    fn last_error() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    pub(crate) fn detach() -> Status {
        // The parent passes DETACHED_PROCESS.
        Status::Unsupported
    }

    pub(crate) fn disable_core_dumps() -> Status {
        Status::Unsupported
    }

    pub(crate) fn set_non_dumpable() -> Status {
        Status::Unsupported
    }

    pub(crate) fn exclude_from_crash_reports() -> Status {
        let Some(name) = std::env::current_exe().ok().and_then(|p| p.file_name().map(ToOwned::to_owned)) else {
            return Status::Failed(-1);
        };
        let wide: Vec<u16> = name.encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 file name that outlives the
        // call; FALSE = this user only.
        let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        if hr >= 0 { Status::Applied } else { Status::Failed(hr) }
    }

    pub(crate) fn apply_mitigations() -> Status {
        let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
        // DisableExtensionPoints (bit 0).
        ext.Anonymous.Flags = 1;
        let mut img = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
        // NoRemoteImages (bit 0) | NoLowMandatoryLabelImages (bit 1).
        img.Anonymous.Flags = 0b11;
        // Each policy is applied on its own; the first failure is reported.
        // SAFETY: `ext` is a valid policy struct of the size passed.
        let ext_ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                (&raw const ext).cast(),
                core::mem::size_of_val(&ext),
            )
        } != 0;
        let ext_err = if ext_ok { None } else { Some(last_error()) };
        // SAFETY: as above, for the image-load policy.
        let img_ok = unsafe {
            SetProcessMitigationPolicy(ProcessImageLoadPolicy, (&raw const img).cast(), core::mem::size_of_val(&img))
        } != 0;
        match (ext_err, img_ok) {
            (Some(e), _) => Status::Failed(e),
            (None, false) => Status::Failed(last_error()),
            (None, true) => Status::Applied,
        }
    }

    pub(crate) fn private_std_handles() -> Status {
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation};
        use windows_sys::Win32::System::Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        let mut failed = None;
        for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: `GetStdHandle` takes a constant id and only returns a
            // handle value.
            let h = unsafe { GetStdHandle(id) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                continue; // No such handle (e.g. a GUI app without a console).
            }
            // SAFETY: `h` is this process's own std handle, still open; only
            // its inherit flag changes, our own use of it is unaffected.
            if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } == 0 && failed.is_none() {
                failed = Some(last_error());
            }
        }
        failed.map_or(Status::Applied, Status::Failed)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::Status;

    pub(crate) fn detach() -> Status {
        Status::Unsupported
    }

    pub(crate) fn disable_core_dumps() -> Status {
        Status::Unsupported
    }

    pub(crate) fn set_non_dumpable() -> Status {
        Status::Unsupported
    }

    pub(crate) fn exclude_from_crash_reports() -> Status {
        Status::Unsupported
    }

    pub(crate) fn apply_mitigations() -> Status {
        Status::Unsupported
    }

    pub(crate) fn private_std_handles() -> Status {
        Status::Unsupported
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn hardening_takes_effect_on_linux() {
        let r = harden_process();
        assert_eq!(r.core_dumps, Status::Applied);
        assert_eq!(r.non_dumpable, Status::Applied);

        let mut lim = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        // SAFETY: valid out-pointer to an initialized `rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut lim) };
        assert_eq!(rc, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));

        // SAFETY: PR_GET_DUMPABLE takes no pointer arguments.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0);
    }
}
