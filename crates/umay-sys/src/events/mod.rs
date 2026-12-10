//! Sources of the local agent's lock triggers (`THREAT_MODEL.md` A-4, §9.5).
//!
//! | Trigger | Linux | macOS | Windows |
//! |---|---|---|---|
//! | Sleep / hibernate | logind `PrepareForSleep`, and `CLOCK_BOOTTIME` − `CLOCK_MONOTONIC` grows | `CLOCK_MONOTONIC_RAW` − `CLOCK_UPTIME_RAW` grows | `PBT_APMSUSPEND`, and `GetTickCount64` − `QueryUnbiasedInterruptTime` grows |
//! | Screen lock | logind `Session.Lock`, `LockedHint` | `com.apple.screenIsLocked` | `WTS_SESSION_LOCK` |
//! | User switch | logind `Active = false` | only when it locks the screen | `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT` |
//! | Termination | `SIGTERM`, `SIGINT`, `SIGHUP` (self-pipe; another one 3 s or more after the first exits at once) | same | console control handler, `WM_ENDSESSION` |
//!
//! Sleep is detected by a clock gap: a checker samples a clock that counts
//! suspended time and one that does not, every [`SLEEP_CHECK`]; when the
//! first advanced more than [`SLEEP_THRESHOLD`] beyond the second, the
//! machine slept. This needs no event loop and works the same everywhere.
//! The lock happens on wake, before any request is served.
//!
//! Every source reports whether it works ([`Trigger`]), live: a source whose
//! thread or OS connection dies marks itself unavailable and sends
//! [`LockEvent::TriggerFailed`], so the agent fails closed. Nothing fails
//! silently.
//!
//! Sources that must lock *before* something happens (sleep) use
//! [`send_and_wait`]: the agent calls [`lock_done`] after acting on each
//! event.

use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often the sleep checker samples the clocks.
pub const SLEEP_CHECK: Duration = Duration::from_secs(2);
/// A clock gap above this means the machine slept.
pub const SLEEP_THRESHOLD: Duration = Duration::from_secs(5);

/// Something that must lock the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockEvent {
    /// The screen was locked.
    ScreenLocked,
    /// The login session became inactive (user switch, remote disconnect).
    SessionInactive,
    /// The machine slept or hibernated.
    Sleep,
    /// The process was asked to stop (signal, logoff).
    Terminate,
    /// A trigger source stopped working: lock rather than stay unlocked
    /// without it.
    TriggerFailed,
}

/// Whether a trigger source works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerStatus {
    /// Registered and working.
    Active,
    /// Not available, with a reason for the user.
    Unavailable(String),
}

/// A trigger's current status, shared between the source and the agent.
#[derive(Debug, Clone)]
pub struct TriggerHandle(Arc<Mutex<TriggerStatus>>);

impl TriggerHandle {
    /// A handle with an initial status.
    #[must_use]
    pub fn new(s: TriggerStatus) -> Self {
        Self(Arc::new(Mutex::new(s)))
    }

    /// The current status.
    #[must_use]
    pub fn get(&self) -> TriggerStatus {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Updates the status.
    pub fn set(&self, s: TriggerStatus) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = s;
    }
}

/// Marks a source as stopped and asks the agent to lock (fail closed).
pub fn fail(h: &TriggerHandle, tx: &Sender<LockEvent>, why: &str) {
    h.set(TriggerStatus::Unavailable(format!("stopped: {why}")));
    let _ = tx.send(LockEvent::TriggerFailed);
}

/// One trigger source and its live status.
#[derive(Debug, Clone)]
pub struct Trigger {
    /// Short name (`sleep`, `signals`, `screen-lock`, ...).
    pub name: &'static str,
    /// Shared status.
    pub status: TriggerHandle,
}

impl Trigger {
    /// A trigger with its own status handle.
    #[must_use]
    pub fn new(name: &'static str, s: TriggerStatus) -> Self {
        Self { name, status: TriggerHandle::new(s) }
    }

    /// The current status.
    #[must_use]
    pub fn state(&self) -> TriggerStatus {
        self.status.get()
    }
}

/// Count of locks the agent has carried out, for [`send_and_wait`].
static LOCKS: (Mutex<u64>, Condvar) = (Mutex::new(0), Condvar::new());

/// Called by the agent after it has acted on a lock event.
pub fn lock_done() {
    let mut n = LOCKS.0.lock().unwrap_or_else(PoisonError::into_inner);
    *n = n.wrapping_add(1);
    LOCKS.1.notify_all();
}

/// Sends `e` and waits until the agent reports a lock ([`lock_done`]), at
/// most `timeout`. Returns whether it did. Used before the OS suspends.
pub fn send_and_wait(tx: &Sender<LockEvent>, e: LockEvent, timeout: Duration) -> bool {
    let before = *LOCKS.0.lock().unwrap_or_else(PoisonError::into_inner);
    if tx.send(e).is_err() {
        return false;
    }
    let deadline = Instant::now() + timeout;
    let mut n = LOCKS.0.lock().unwrap_or_else(PoisonError::into_inner);
    while *n == before {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        n = LOCKS.1.wait_timeout(n, left).unwrap_or_else(PoisonError::into_inner).0;
    }
    true
}

/// Two clocks read together: one that stops while the machine is suspended
/// and one that keeps counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// Time the machine was awake.
    pub awake: Duration,
    /// Time including suspend; use it for idle timers so sleep counts as idle.
    pub total: Duration,
}

/// Reads both clocks.
#[must_use]
pub fn sample() -> Sample {
    imp::sample()
}

/// The suspended time between two samples, if above `threshold`. Samples that
/// go backwards (which the OS should never produce) yield `None`.
#[must_use]
pub fn sleep_gap(prev: Sample, now: Sample, threshold: Duration) -> Option<Duration> {
    let total = now.total.checked_sub(prev.total)?;
    let awake = now.awake.checked_sub(prev.awake)?;
    let gap = total.checked_sub(awake)?;
    (gap > threshold).then_some(gap)
}

/// Starts every trigger source available on this platform; events go to
/// `tx`. Call once per process (signal handlers are process-wide).
#[must_use]
pub fn start(tx: &Sender<LockEvent>) -> Vec<Trigger> {
    let mut triggers = vec![start_sleep_checker(tx.clone())];
    #[cfg(unix)]
    {
        let t = Trigger::new("signals", TriggerStatus::Active);
        t.status.set(imp::install_signals(tx.clone(), t.status.clone()));
        triggers.push(t);
    }
    #[cfg(target_os = "linux")]
    triggers.extend(linux::start(tx.clone()));
    #[cfg(target_os = "macos")]
    triggers.extend(macos::start(tx.clone()));
    #[cfg(windows)]
    triggers.extend(windows::start(tx.clone()));
    triggers
}

fn start_sleep_checker(tx: Sender<LockEvent>) -> Trigger {
    let spawned = std::thread::Builder::new().name("umay-sleep-check".into()).spawn(move || {
        let mut prev = sample();
        loop {
            std::thread::sleep(SLEEP_CHECK);
            let now = sample();
            if sleep_gap(prev, now, SLEEP_THRESHOLD).is_some() && tx.send(LockEvent::Sleep).is_err() {
                return;
            }
            prev = now;
        }
    });
    let state = match spawned {
        Ok(_) => TriggerStatus::Active,
        Err(e) => TriggerStatus::Unavailable(format!("cannot start the checker: {e}")),
    };
    Trigger::new("sleep", state)
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
    use std::sync::mpsc::Sender;
    use std::time::Duration;

    use super::{LockEvent, Sample, TriggerHandle, TriggerStatus, fail};

    fn clock(id: libc::clockid_t) -> Duration {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid, writable timespec.
        let rc = unsafe { libc::clock_gettime(id, &raw mut ts) };
        if rc != 0 {
            return Duration::ZERO;
        }
        Duration::new(u64::try_from(ts.tv_sec).unwrap_or(0), u32::try_from(ts.tv_nsec).unwrap_or(0))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn sample() -> Sample {
        Sample { awake: clock(libc::CLOCK_MONOTONIC), total: clock(libc::CLOCK_BOOTTIME) }
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn sample() -> Sample {
        Sample { awake: clock(libc::CLOCK_UPTIME_RAW), total: clock(libc::CLOCK_MONOTONIC_RAW) }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    pub(crate) fn sample() -> Sample {
        let t = clock(libc::CLOCK_MONOTONIC);
        Sample { awake: t, total: t }
    }

    /// Write end of the self-pipe; -1 until installed.
    static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);
    /// `CLOCK_MONOTONIC` nanoseconds (+1, so 0 means none) of the first
    /// termination signal.
    static FIRST_SIGNAL_NS: AtomicU64 = AtomicU64::new(0);
    /// A later termination signal at least this long after the first means the
    /// clean shutdown is stuck. Shorter gaps are normal: systemd stops a
    /// session with SIGTERM immediately followed by SIGHUP.
    const FORCE_AFTER_NS: u64 = 3_000_000_000;

    /// This thread's `errno`.
    fn errno_location() -> *mut libc::c_int {
        #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
        // SAFETY: returns a pointer to the calling thread's errno; no arguments.
        unsafe {
            libc::__errno_location()
        }
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        // SAFETY: as above.
        unsafe {
            libc::__error()
        }
        #[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
        // SAFETY: as above.
        unsafe {
            libc::__errno()
        }
    }

    /// Monotonic nanoseconds + 1 (never 0). `clock_gettime` is
    /// async-signal-safe.
    fn monotonic_ns_plus_one() -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid, writable timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
        let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
        let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
        secs.saturating_mul(1_000_000_000).saturating_add(nanos).saturating_add(1)
    }

    extern "C" fn on_signal(_sig: libc::c_int) {
        // errno is restored before returning: clock_gettime and write may set it.
        let errno = errno_location();
        // SAFETY: `errno` points to this thread's errno, valid for the
        // thread's lifetime.
        let saved = unsafe { *errno };
        let now = monotonic_ns_plus_one();
        match FIRST_SIGNAL_NS.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
            // A later signal well after the first: the clean shutdown is
            // stuck, leave now. The kernel frees all memory.
            Err(first) if now.saturating_sub(first) >= FORCE_AFTER_NS => {
                // SAFETY: _exit(2) is async-signal-safe and does not return.
                unsafe { libc::_exit(130) };
            }
            _ => {}
        }
        let fd = SIGNAL_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let b = 1u8;
            // SAFETY: write(2) is async-signal-safe; `b` is a valid one-byte
            // buffer. The fd is non-blocking, so a full pipe cannot hang us.
            unsafe { libc::write(fd, (&raw const b).cast(), 1) };
        }
        // SAFETY: as above.
        unsafe { *errno = saved };
    }

    fn errno_text() -> String {
        std::io::Error::last_os_error().to_string()
    }

    pub(crate) fn install_signals(tx: Sender<LockEvent>, handle: TriggerHandle) -> TriggerStatus {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors pipe(2) writes.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return TriggerStatus::Unavailable(errno_text());
        }
        let [read_fd, write_fd] = fds;
        // SAFETY: plain fcntl on a descriptor we own.
        unsafe { libc::fcntl(write_fd, libc::F_SETFL, libc::O_NONBLOCK) };
        for fd in fds {
            // SAFETY: plain fcntl on a descriptor we own.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        SIGNAL_FD.store(write_fd, Ordering::Relaxed);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            // SAFETY: an all-zero sigaction is a valid starting value.
            let mut sa: libc::sigaction = unsafe { core::mem::zeroed() };
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            // SAFETY: `sa.sa_mask` is a valid, writable sigset_t.
            unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
            // SAFETY: `sa` is fully initialized; the handler only does
            // async-signal-safe work; the old action is not requested.
            if unsafe { libc::sigaction(sig, &raw const sa, core::ptr::null_mut()) } != 0 {
                return TriggerStatus::Unavailable(errno_text());
            }
        }
        // SAFETY: `read_fd` is an open descriptor owned only by this File.
        let mut reader = unsafe { File::from_raw_fd(read_fd) };
        let spawned = std::thread::Builder::new().name("umay-signals".into()).spawn(move || {
            let mut b = [0u8; 1];
            loop {
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.send(LockEvent::Terminate).is_err() {
                            // The agent is gone; nothing left to protect.
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            fail(&handle, &tx, "the signal pipe closed");
        });
        match spawned {
            Ok(_) => TriggerStatus::Active,
            Err(e) => TriggerStatus::Unavailable(format!("cannot start the signal thread: {e}")),
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

    use super::Sample;

    pub(crate) fn sample() -> Sample {
        let mut unbiased = 0u64;
        // SAFETY: `unbiased` is a valid, writable u64.
        unsafe { QueryUnbiasedInterruptTime(&raw mut unbiased) };
        // SAFETY: no arguments.
        let ticks = unsafe { GetTickCount64() };
        // Unbiased interrupt time is in 100 ns units and excludes sleep;
        // the tick count is in milliseconds and includes it.
        Sample { awake: Duration::from_nanos(unbiased.saturating_mul(100)), total: Duration::from_millis(ticks) }
    }
}
