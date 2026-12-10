//! Windows process hardening and locked memory (`THREAT_MODEL.md` §9.1).

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use umay_sys::{LockedBuf, Status, harden_process};
use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

#[test]
fn hardening_takes_effect_on_windows() {
    let r = harden_process();
    assert_eq!(r.crash_reports, Status::Applied, "{r:?}");
    assert_eq!(r.mitigations, Status::Applied, "{r:?}");
    assert_eq!(r.std_handles, Status::Applied, "{r:?}");
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: constant id; returns a handle value.
        let h = unsafe { GetStdHandle(id) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut flags = 0u32;
        // SAFETY: `h` is our own open std handle; `flags` is a valid out-pointer.
        assert_ne!(unsafe { GetHandleInformation(h, &raw mut flags) }, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0, "std handle {id} is still inheritable");
    }
}

#[test]
fn locked_buf_locks_on_windows() {
    let b = LockedBuf::new(64).unwrap();
    assert_eq!(b.lock_status(), Status::Applied, "{b:?}");
}
