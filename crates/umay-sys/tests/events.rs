//! Lock-trigger sources: the suspend-aware clock and sleep detection.

#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::time::Duration;

use umay_sys::events::{Sample, sample, sleep_gap};

const S: fn(u64) -> Duration = Duration::from_secs;

#[test]
fn sleep_gap_detects_suspend() {
    let prev = Sample { awake: S(10), total: S(10) };
    let now = Sample { awake: S(12), total: S(20) };
    assert_eq!(sleep_gap(prev, now, S(5)), Some(S(8)));
}

#[test]
fn sleep_gap_ignores_jitter() {
    let prev = Sample { awake: S(10), total: S(10) };
    let now = Sample { awake: S(12), total: S(13) };
    assert_eq!(sleep_gap(prev, now, S(5)), None);
}

#[test]
fn sleep_gap_saturates_on_bogus_samples() {
    let prev = Sample { awake: S(10), total: S(30) };
    let now = Sample { awake: S(20), total: S(10) };
    assert_eq!(sleep_gap(prev, now, S(5)), None);
    let max = Sample { awake: Duration::MAX, total: Duration::MAX };
    assert_eq!(sleep_gap(max, Sample { awake: S(0), total: S(0) }, S(5)), None);
}

#[test]
fn sample_never_goes_backwards() {
    let a = sample();
    std::thread::sleep(Duration::from_millis(20));
    let b = sample();
    assert!(b.awake >= a.awake && b.total >= a.total, "{a:?} {b:?}");
    assert!(b.total.saturating_sub(a.total) >= Duration::from_millis(15), "{a:?} {b:?}");
}

#[test]
fn start_reports_every_trigger_without_hanging() {
    let (tx, _rx) = std::sync::mpsc::channel();
    let t0 = std::time::Instant::now();
    let triggers = umay_sys::events::start(&tx);
    assert!(t0.elapsed() < Duration::from_secs(10));
    let names: Vec<&str> = triggers.iter().map(|t| t.name).collect();
    assert!(names.contains(&"sleep"), "{names:?}");
    #[cfg(any(target_os = "linux", windows))]
    assert!(names.contains(&"screen-lock") && names.contains(&"user-switch"), "{names:?}");
    #[cfg(any(unix, windows))]
    assert!(names.contains(&"signals"), "{names:?}");
    for t in &triggers {
        eprintln!("{}: {:?}", t.name, t.state());
    }
}

#[test]
fn a_dead_trigger_reports_and_locks() {
    use umay_sys::events::{LockEvent, TriggerHandle, TriggerStatus, fail};
    let (tx, rx) = std::sync::mpsc::channel();
    let h = TriggerHandle::new(TriggerStatus::Active);
    let shared = h.clone();
    fail(&h, &tx, "lost the bus");
    assert_eq!(shared.get(), TriggerStatus::Unavailable("stopped: lost the bus".into()));
    assert_eq!(rx.try_recv().unwrap(), LockEvent::TriggerFailed);
}

#[test]
fn send_and_wait_returns_once_the_agent_locked() {
    use umay_sys::events::{LockEvent, lock_done, send_and_wait};
    let (tx, rx) = std::sync::mpsc::channel();
    let agent = std::thread::spawn(move || {
        let e = rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        lock_done();
        e
    });
    let t = std::time::Instant::now();
    assert!(send_and_wait(&tx, LockEvent::Sleep, Duration::from_secs(5)));
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(agent.join().unwrap(), LockEvent::Sleep);
    // Nobody acknowledges: gives up after the timeout.
    let (tx2, _rx2) = std::sync::mpsc::channel();
    assert!(!send_and_wait(&tx2, LockEvent::Sleep, Duration::from_millis(100)));
}
