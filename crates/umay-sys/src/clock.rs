//! Whether the operating system considers its clock synchronized.
//!
//! TOTP codes are only as right as the clock. Umay does not contact time
//! servers itself (`THREAT_MODEL.md` G12); it asks the OS and warns.
//!
//! | Platform | Source |
//! |---|---|
//! | Linux | `adjtimex(2)` with `modes = 0` (read-only, no privileges): `TIME_ERROR` or `STA_UNSYNC` means unsynchronized |
//! | others | no reliable unprivileged API: [`ClockSync::Unknown`] |

/// What the OS says about its clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSync {
    /// The kernel reports the clock as synchronized (NTP or similar).
    Synchronized,
    /// The kernel reports the clock as not synchronized.
    Unsynchronized,
    /// The platform does not tell us, or the query failed.
    Unknown,
}

/// Queries the OS clock synchronization state. Cheap; no side effects.
#[must_use]
pub fn clock_sync() -> ClockSync {
    imp::clock_sync()
}

#[cfg(target_os = "linux")]
mod imp {
    use super::ClockSync;

    pub(crate) fn clock_sync() -> ClockSync {
        // SAFETY: `timex` is a plain C struct of integers; all-zero is a valid
        // value and, with `modes = 0`, asks the kernel to change nothing.
        let mut tx: libc::timex = unsafe { core::mem::zeroed() };
        // SAFETY: `tx` is a valid, writable `timex` that outlives the call.
        let state = unsafe { libc::adjtimex(&raw mut tx) };
        if state < 0 {
            ClockSync::Unknown
        } else if state == libc::TIME_ERROR || tx.status & libc::STA_UNSYNC != 0 {
            ClockSync::Unsynchronized
        } else {
            ClockSync::Synchronized
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::ClockSync;

    pub(crate) fn clock_sync() -> ClockSync {
        ClockSync::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_does_not_fail_on_linux() {
        let s = clock_sync();
        if cfg!(target_os = "linux") {
            assert_ne!(s, ClockSync::Unknown);
        } else {
            assert_eq!(s, ClockSync::Unknown);
        }
    }
}
