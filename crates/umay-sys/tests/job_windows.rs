//! Windows job objects and `CREATE_BREAKAWAY_FROM_JOB`, as the browser
//! host's clipboard helper meets them (a browser starts the host in a job).
//!
//! A process cannot leave a job, so each case runs in a child: this test
//! binary started again with `UMAY_TEST_JOB_ROLE` set, which enters a new
//! job and reports through its exit status.

#![cfg(all(windows, feature = "test-util"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stderr)]

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use umay_sys::job::{JobLimits, enter_new_job};

const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
const ERROR_ACCESS_DENIED: i32 = 5;
const ROLE: &str = "UMAY_TEST_JOB_ROLE";
const MARK: &str = "UMAY_TEST_JOB_MARK";
/// How long a "mark" child waits before writing its file.
const MARK_DELAY: Duration = Duration::from_secs(3);

/// Child exit statuses.
const OK: i32 = 0;
const UNEXPECTED: i32 = 1;
const OUTER_FORBIDS: i32 = 3;

/// This test binary, running only `child_entry` with `role`.
fn child(role: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(ROLE, role)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn mark_child(path: &Path) -> Command {
    let mut cmd = child("mark");
    cmd.env(MARK, path);
    cmd
}

/// Not a test of its own: the body of every child process.
#[test]
fn child_entry() {
    let Ok(role) = std::env::var(ROLE) else { return };
    let code = match role.as_str() {
        "noop" => OK,
        "mark" => {
            std::thread::sleep(MARK_DELAY);
            std::fs::write(std::env::var_os(MARK).unwrap(), b"alive").unwrap();
            OK
        }
        "forbid" => forbid(),
        "allow" => allow(),
        _ => UNEXPECTED,
    };
    std::process::exit(code);
}

/// In a job without `BREAKAWAY_OK`, a breakaway spawn is refused with
/// `ERROR_ACCESS_DENIED` (what `umay-app` maps to `JobForbidsBreakaway`),
/// while a plain spawn works.
fn forbid() -> i32 {
    // The refusal depends on BREAKAWAY_OK alone. Without KILL_ON_JOB_CLOSE
    // this case also runs under Wine, which on closing such a job kills the
    // test runner too.
    let _job = enter_new_job(JobLimits { kill_on_close: false, breakaway_ok: false }).unwrap();
    let denied = match child("noop").creation_flags(CREATE_BREAKAWAY_FROM_JOB).spawn() {
        Ok(mut c) => {
            let _ = c.wait();
            false
        }
        Err(e) => e.raw_os_error() == Some(ERROR_ACCESS_DENIED),
    };
    let plain = child("noop").status().is_ok_and(|s| s.success());
    if denied && plain { OK } else { UNEXPECTED }
}

/// In a job with `KILL_ON_JOB_CLOSE` and `BREAKAWAY_OK`, starts one mark
/// child that breaks away and one that does not, then exits: closing the
/// job kills the second only.
fn allow() -> i32 {
    let _job = enter_new_job(JobLimits { kill_on_close: true, breakaway_ok: true }).unwrap();
    let away = PathBuf::from(std::env::var_os("UMAY_TEST_JOB_AWAY").unwrap());
    let inside = PathBuf::from(std::env::var_os("UMAY_TEST_JOB_INSIDE").unwrap());
    match mark_child(&away).creation_flags(CREATE_BREAKAWAY_FROM_JOB).spawn() {
        Ok(_) => {}
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => return OUTER_FORBIDS,
        Err(_) => return UNEXPECTED,
    }
    if mark_child(&inside).spawn().is_err() {
        return UNEXPECTED;
    }
    // Exiting closes the last handle to the job.
    OK
}

fn run(cmd: &mut Command) -> ExitStatus {
    cmd.status().unwrap()
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("umay-job-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn job_without_breakaway_ok_refuses_a_breakaway_child() {
    let st = run(&mut child("forbid"));
    assert_eq!(st.code(), Some(OK), "breakaway was not refused with ERROR_ACCESS_DENIED, or a plain spawn failed");
}

/// Windows only: Wine, on closing the kill-on-close job, also ends this
/// runner (with status 0), so a Wine run proves nothing here.
#[test]
fn breakaway_child_survives_closing_a_kill_on_close_job() {
    let dir = temp("allow");
    let (away, inside) = (dir.join("away"), dir.join("inside"));
    let st = run(child("allow").env("UMAY_TEST_JOB_AWAY", &away).env("UMAY_TEST_JOB_INSIDE", &inside));
    if st.code() == Some(OUTER_FORBIDS) {
        // Refused although the new job allows it: a job this runner is in
        // (cargo's, say) does not. Then the runner itself must be refused
        // too; anything else is a failure.
        let probe = child("noop").creation_flags(CREATE_BREAKAWAY_FROM_JOB).spawn();
        let e = probe.expect_err("the inner job refused breakaway though the runner may break away");
        assert_eq!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED), "{e}");
        eprintln!("skipped: the test runner's own job forbids breakaway, so survival cannot be shown here");
        return;
    }
    assert_eq!(st.code(), Some(OK), "{st}");
    let deadline = Instant::now() + MARK_DELAY + Duration::from_secs(20);
    while !away.exists() {
        assert!(Instant::now() < deadline, "the breakaway child did not survive closing the job");
        std::thread::sleep(Duration::from_millis(100));
    }
    // The other child was started at the same time with the same delay.
    std::thread::sleep(Duration::from_secs(1));
    assert!(!inside.exists(), "the child inside the job outlived it: KILL_ON_JOB_CLOSE had no effect");
    let _ = std::fs::remove_dir_all(&dir);
}
