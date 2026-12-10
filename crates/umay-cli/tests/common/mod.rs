//! Helpers shared by the end-to-end tests: a temporary device state, the
//! `umay` binary run with the test KDF and the file secret store, and the agent.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const PW: &str = "correct horse battery staple";

pub struct Env {
    pub root: PathBuf,
}

impl Env {
    pub fn new(tag: &str) -> Self {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("umay-cli-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(root.join("sync")).unwrap();
        Self { root }
    }

    pub fn vault(&self) -> PathBuf {
        self.root.join("sync").join("personal.umay")
    }

    /// Runs `umay` as device `dev` with `stdin` lines.
    pub fn run(&self, dev: &str, args: &[&str], stdin: &[&str]) -> Output {
        run_with(&self.root.join(format!("state-{dev}")), args, stdin, &[], &[])
    }

    pub fn ok(&self, dev: &str, args: &[&str], stdin: &[&str]) -> String {
        let o = self.run(dev, args, stdin);
        assert!(o.status.success(), "umay {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    /// `init` on device A; returns the printed Secret Key.
    pub fn init(&self) -> String {
        let v = self.vault();
        let out = self.ok("a", &["--password-stdin", "init", v.to_str().unwrap(), "--alias", "personal"], &[PW]);
        out.lines()
            .find_map(|l| l.strip_prefix("Secret Key:"))
            .map(|s| s.trim().to_owned())
            .expect("recovery kit printed")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn run_with(state: &Path, args: &[&str], stdin: &[&str], remove_env: &[&str], set_env: &[(&str, &str)]) -> Output {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_umay"));
    cmd.args(args)
        .env("UMAY_STATE_DIR", state)
        .env("UMAY_SECRET_STORE", "file")
        .env("UMAY_INSECURE_TEST_KDF", "1")
        .env_remove("UMAY_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in remove_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut input = String::new();
    for l in stdin {
        input.push_str(l);
        input.push('\n');
    }
    // The child may exit before reading everything (e.g. on an error).
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

pub fn add_login(e: &Env, dev: &str, title: &str, password: &str) -> String {
    e.ok(
        dev,
        &["--password-stdin", "add", "login", "-t", title, "-u", "me", "--url", "https://example.com", "-p"],
        &[PW, password],
    )
    .trim()
    .to_owned()
}

/// Stops device `dev`'s agent when the test ends, whatever happened.
pub struct AgentGuard<'a>(pub &'a Env, pub &'static str);

impl Drop for AgentGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(self.1, &["agent", "stop"], &[]);
    }
}

pub fn unlocked(e: &Env) -> AgentGuard<'_> {
    let g = AgentGuard(e, "a");
    e.ok("a", &["--password-stdin", "unlock"], &[PW]);
    g
}
