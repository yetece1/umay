//! `copy_with` inside a Windows job object that forbids breakaway, as a
//! browser may start the native messaging host: the refused spawn must be
//! reported as `ClipboardError::JobForbidsBreakaway` (the host's
//! `copy_unavailable`), and only when a breakaway was asked for.
//!
//! The job is entered in a child (this test binary started again with
//! `UMAY_TEST_JOB_ROLE`), since a process cannot leave a job.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};

use umay_app::clipboard::{ClipboardError, CopyOptions, copy_with};
use umay_sys::job::{JobLimits, enter_new_job};

const ROLE: &str = "UMAY_TEST_JOB_ROLE";

/// Child exit statuses.
const OK: i32 = 0;
const NOT_FORBIDDEN: i32 = 2;
const PLAIN_REFUSED: i32 = 3;

/// Not a test of its own: the body of the child process.
#[test]
fn child_entry() {
    if std::env::var_os(ROLE).is_none() {
        return;
    }
    // The refusal depends on BREAKAWAY_OK alone; without KILL_ON_JOB_CLOSE
    // this also runs under Wine (which kills the test runner too when a kill-on-close job closes).
    let _job = enter_new_job(JobLimits { kill_on_close: false, breakaway_ok: false }).unwrap();
    // Any executable: the spawn is refused before it runs. Without a
    // breakaway it does run (this test binary, which is no clipboard
    // helper, so the copy then fails as a helper error).
    let exe = std::env::current_exe().unwrap();
    let away = copy_with(&exe, &[], "not-a-real-secret", 30, CopyOptions { break_away_from_job: true });
    if !matches!(away, Err(ClipboardError::JobForbidsBreakaway)) {
        std::process::exit(NOT_FORBIDDEN);
    }
    let plain = copy_with(&exe, &[], "not-a-real-secret", 30, CopyOptions::default());
    if matches!(plain, Err(ClipboardError::Spawn(_) | ClipboardError::JobForbidsBreakaway)) {
        std::process::exit(PLAIN_REFUSED);
    }
    std::process::exit(OK);
}

#[test]
fn breakaway_refused_by_the_job_is_job_forbids_breakaway() {
    let st = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(ROLE, "forbid")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let why = match st.code() {
        Some(NOT_FORBIDDEN) => "a breakaway spawn in a job without BREAKAWAY_OK was not JobForbidsBreakaway",
        Some(PLAIN_REFUSED) => "a plain spawn in the job was refused",
        _ => "",
    };
    assert_eq!(st.code(), Some(OK), "{why} ({st})");
}
