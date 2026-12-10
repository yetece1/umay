//! `process::spawn_hardened`: the Windows agent is created with mitigation
//! policies already in effect, and its arguments arrive exactly.
//!
//! Each case starts this test binary again through `spawn_hardened`. A
//! `mode=...` argument after `--` (a libtest filter that matches no test)
//! names what the child prints on stdout, the only handle it inherits. An
//! argument rather than an environment variable: the child inherits the
//! environment, and tests run in parallel threads of one process.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout, clippy::print_stderr)]

use std::ffi::{OsStr, OsString};
use std::io::Read;

use umay_sys::process::spawn_hardened;
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
};

const PRINT_MITIGATIONS: &str = "mode=mitigations";
const PRINT_ARGS: &str = "mode=args";

/// Arguments that make libtest run only `child_entry` in the child.
const CHILD_FILTER: [&str; 4] = ["--exact", "child_entry", "--nocapture", "--test-threads=1"];

/// Runs this test binary as a hardened child and returns all of its stdout.
fn run_child(extra: &[&OsStr]) -> String {
    let exe = std::env::current_exe().unwrap();
    let mut args: Vec<&OsStr> = CHILD_FILTER.iter().map(OsStr::new).collect();
    args.extend_from_slice(extra);
    let mut child = spawn_hardened(&exe, &args).unwrap();
    assert_ne!(child.pid, 0);
    let mut out = String::new();
    child.stdout.read_to_string(&mut out).unwrap();
    out
}

/// Not a test of its own: the body of every child process.
#[test]
fn child_entry() {
    let mode = std::env::args().find(|a| a.starts_with("mode="));
    if mode.as_deref() == Some(PRINT_MITIGATIONS) {
        let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
        let mut img = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
        // SAFETY: returns a pseudo handle that needs no closing; no arguments.
        let me = unsafe { GetCurrentProcess() };
        // SAFETY: `me` is the current-process pseudo handle; `ext` is a
        // writable policy struct of the size passed.
        let ok_ext = unsafe {
            GetProcessMitigationPolicy(
                me,
                ProcessExtensionPointDisablePolicy,
                (&raw mut ext).cast(),
                core::mem::size_of_val(&ext),
            )
        };
        // SAFETY: as above, for the image-load policy.
        let ok_img = unsafe {
            GetProcessMitigationPolicy(me, ProcessImageLoadPolicy, (&raw mut img).cast(), core::mem::size_of_val(&img))
        };
        assert!(ok_ext != 0 && ok_img != 0, "GetProcessMitigationPolicy: {}", std::io::Error::last_os_error());
        // SAFETY: the union is a plain u32 flag word.
        let e = unsafe { ext.Anonymous.Flags };
        // SAFETY: as above.
        let i = unsafe { img.Anonymous.Flags };
        // Own line: libtest has already printed `test child_entry ... `.
        println!("\next={e} img={i}");
    } else if mode.as_deref() == Some(PRINT_ARGS) {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        println!("\nargs:{args:?}");
    }
}

#[test]
fn spawned_child_has_the_mitigation_policies() {
    let out = run_child(&[OsStr::new("--"), OsStr::new(PRINT_MITIGATIONS)]);
    let line = out.lines().find(|l| l.starts_with("ext=")).unwrap_or_else(|| panic!("no policy line in {out:?}"));
    let (ext, img) = line.strip_prefix("ext=").and_then(|r| r.split_once(" img=")).unwrap();
    let (ext, img): (u32, u32) = (ext.parse().unwrap(), img.trim().parse().unwrap());
    if umay_sys::running_under_wine() && ext == 0 && img == 0 {
        eprintln!(
            "skipping the policy check: Wine does not apply creation-time mitigation policies (checked in Windows CI)"
        );
        return;
    }
    assert_eq!(ext & 1, 1, "DisableExtensionPoints not set: {line}");
    assert_eq!(img & 0b11, 0b11, "NoRemoteImages/NoLowMandatoryLabelImages not set: {line}");
}

#[test]
fn spawned_child_gets_its_arguments_exactly() {
    let payload = ["a b", "x\"y", "c:\\dir\\", "", "tab\there", "\\\\server\\\"q\\"];
    let mut extra: Vec<&OsStr> = vec![OsStr::new("--"), OsStr::new(PRINT_ARGS)];
    extra.extend(payload.iter().map(OsStr::new));
    let out = run_child(&extra);
    let mut expected: Vec<OsString> = CHILD_FILTER.iter().map(OsString::from).collect();
    expected.extend(extra.iter().map(|s| s.to_os_string()));
    let want = format!("args:{expected:?}");
    assert!(out.lines().any(|l| l == want), "want {want}\nin {out}");
}
