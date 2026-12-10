//! The app and the CLI share one agent session: a vault the CLI
//! unlocked is unlocked for the app, the app's lock locks it for the CLI, and
//! the reverse; and the app copies through the CLI's clipboard helper. Uses
//! whatever `umay` binary is in this target directory, which
//! `cargo test --workspace` builds with the test KDF. `cargo test -p umay-gui`
//! alone does not rebuild it: run the workspace tests, or build the `umay-cli`
//! tests (`cargo test -p umay-cli --no-run`), first.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use umay_agent::client::Client;
use umay_agent::proto::{Request, Response, WriteOp};
use umay_gui::core::{Core, TestHooks};
use umay_gui::dto::{AgentState, AppStatus, FieldReq};
use umay_vault::local::hex;
use umay_vault::model::{ItemData, ItemKind, KindBody, Login, SecretText};

const PW: &str = "correct horse battery staple";

/// `target/<profile>/umay`. The test binary lives under
/// `target/<profile>/deps` or, with cargo's newer build-dir layout,
/// `target/<profile>/build/<package>/<hash>/out`: take the nearest ancestor
/// that holds `umay`.
fn umay_exe() -> PathBuf {
    let test_exe = std::env::current_exe().unwrap();
    let name = format!("umay{}", std::env::consts::EXE_SUFFIX);
    let found = test_exe.ancestors().skip(1).map(|dir| dir.join(&name)).find(|p| p.is_file());
    found.unwrap_or_else(|| {
        panic!(
            "no {name} above {}: run `cargo build -p umay-cli --tests` or `cargo test --workspace`",
            test_exe.display()
        )
    })
}

/// A temporary state directory and vault; stops the agent and removes
/// everything on drop.
struct Env {
    root: PathBuf,
    umay: PathBuf,
}

impl Env {
    fn new() -> Self {
        let n: [u8; 8] = umay_crypto::rng::array().unwrap();
        let root = std::env::temp_dir().join(format!("umay-gui-shared-{}", hex(&n)));
        std::fs::create_dir_all(root.join("sync")).unwrap();
        Self { root, umay: umay_exe() }
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Runs `umay` with `stdin` lines; returns stdout, failing on a non-zero exit.
    fn umay(&self, args: &[&str], stdin: &[&str]) -> String {
        let mut child = Command::new(&self.umay)
            .args(args)
            .env("UMAY_STATE_DIR", self.state())
            .env("UMAY_SECRET_STORE", "file")
            .env("UMAY_INSECURE_TEST_KDF", "1")
            .env_remove("UMAY_VAULT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = String::new();
        for l in stdin {
            input.push_str(l);
            input.push('\n');
        }
        // The child may exit before reading everything.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success(), "umay {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new(&self.umay)
            .args(["agent", "stop"])
            .env("UMAY_STATE_DIR", self.state())
            .env("UMAY_INSECURE_TEST_KDF", "1")
            .output();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn unlocked(status: &AppStatus) -> Vec<String> {
    match &status.agent {
        AgentState::Running { unlocked } => unlocked.clone(),
        other => panic!("agent not running: {other:?}"),
    }
}

#[test]
fn app_and_cli_share_the_agent() {
    let e = Env::new();
    let vault = e.root.join("sync").join("personal.umay");
    e.umay(&["--password-stdin", "init", vault.to_str().unwrap(), "--alias", "personal"], &[PW]);
    e.umay(&["--password-stdin", "unlock"], &[PW]);

    // The CLI's unlock is visible to the app.
    let core = Core::new(Some(&e.state()), e.umay.clone(), true).unwrap();
    let status = core.app_status().unwrap();
    assert_eq!(status.vaults.len(), 1);
    assert_eq!(unlocked(&status), [status.vaults[0].id.clone()]);

    // The app's lock locks the CLI's session.
    core.lock_all().unwrap();
    assert!(e.umay(&["status"], &[]).contains("running, 0 vault(s) unlocked"));
    assert!(e.umay(&["agent", "status"], &[]).contains("Unlocked: nothing"));
    assert!(unlocked(&core.app_status().unwrap()).is_empty());

    // And the reverse: `umay unlock` then `umay lock`, seen by the app.
    e.umay(&["--password-stdin", "unlock"], &[PW]);
    assert_eq!(unlocked(&core.app_status().unwrap()).len(), 1);
    e.umay(&["lock"], &[]);
    assert!(unlocked(&core.app_status().unwrap()).is_empty());
}

/// 16 bytes from 32 hex characters.
fn unhex(s: &str) -> [u8; 16] {
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    id
}

#[test]
fn copy_reaches_the_helper() {
    let e = Env::new();
    let vault = e.root.join("sync").join("personal.umay");
    e.umay(&["--password-stdin", "init", vault.to_str().unwrap(), "--alias", "personal"], &[PW]);
    e.umay(&["--password-stdin", "unlock"], &[PW]);
    let vault_id =
        Core::new(Some(&e.state()), e.umay.clone(), true).unwrap().app_status().unwrap().vaults[0].id.clone();

    // A login, written through the CLI's agent.
    let login = Login { password: Some(SecretText::new("SECRET-COPY-PW")), ..Login::default() };
    let data =
        ItemData { title: Some(SecretText::new("Site")), body: Some(KindBody::Login(login)), ..ItemData::default() };
    let op = WriteOp::Create { kind: ItemKind::Login, data, skip_duplicate: false };
    let mut client = Client::connect(&e.state(), &umay_agent::build::build_id(&e.umay)).unwrap();
    let item_id = match client.call(&Request::Write { vault_id: unhex(&vault_id), ops: vec![op] }).unwrap() {
        Response::Written(w) => hex(&w.ids[0].0),
        _ => panic!("unexpected reply to Write"),
    };

    // The test-build helper writes the value to the sink file instead of the
    // clipboard; it refuses to run without the test-KDF opt-in.
    let sink = e.root.join("clipboard.txt");
    let mut core = Core::new(Some(&e.state()), e.umay.clone(), true).unwrap();
    core.set_test_hooks(TestHooks {
        child_env: vec![
            (OsString::from("UMAY_INSECURE_TEST_KDF"), OsString::from("1")),
            (OsString::from("UMAY_TEST_CLIPBOARD_SINK"), sink.clone().into_os_string()),
        ],
        ..TestHooks::default()
    })
    .unwrap();
    let req: FieldReq = serde_json::from_value(serde_json::json!({
        "vaultId": vault_id, "itemId": item_id, "revision": 1, "field": { "field": "password" },
    }))
    .unwrap();
    let copied = core.copy_field(req).unwrap();
    assert_eq!(serde_json::to_value(copied).unwrap(), serde_json::json!({ "clearAfterSecs": 30 }));
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), "SECRET-COPY-PW");
}
