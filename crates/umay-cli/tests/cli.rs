//! End-to-end tests of the `umay` binary: real files, real processes, the
//! test KDF floor (dev-dependency feature) and the file secret store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;

use common::{AgentGuard, Env, PW, add_login, code, run_with, stderr, unlocked};

#[test]
fn test_kdf_build_refuses_to_run_without_opt_in() {
    let e = Env::new("guard");
    let o = Command::new(env!("CARGO_BIN_EXE_umay"))
        .args(["status"])
        .env("UMAY_STATE_DIR", e.root.join("state"))
        .env_remove("UMAY_INSECURE_TEST_KDF")
        .output()
        .unwrap();
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("insecure test key-derivation floor"));
}

#[test]
fn test_kdf_agent_refusal_is_its_stdout_error_line() {
    // `umay __agent` reports start failures as one `error: <why>` stdout line,
    // the only output the launcher reads; the refusal must use it too.
    let e = Env::new("guardagent");
    let o = Command::new(env!("CARGO_BIN_EXE_umay"))
        .args(["--secret-store", "file", "__agent", "--idle-secs", "60"])
        .env("UMAY_STATE_DIR", e.root.join("state"))
        .env_remove("UMAY_INSECURE_TEST_KDF")
        .output()
        .unwrap();
    assert_eq!(code(&o), 1);
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "error: this build uses the insecure test key-derivation floor and must not be used for real vaults\n"
    );
    assert!(stderr(&o).contains("insecure test key-derivation floor"));
    // Other commands keep stdout empty.
    let o = Command::new(env!("CARGO_BIN_EXE_umay"))
        .args(["status"])
        .env("UMAY_STATE_DIR", e.root.join("state"))
        .env_remove("UMAY_INSECURE_TEST_KDF")
        .output()
        .unwrap();
    assert!(o.stdout.is_empty());
}

#[test]
fn items_round_trip_and_secrets_stay_masked() {
    let e = Env::new("items");
    let sk = e.init();
    assert!(sk.starts_with("U1-"));
    let id = add_login(&e, "a", "GitHub", "s3cret-value-123");
    assert_eq!(id.len(), 8);
    e.ok("a", &["--password-stdin", "add", "note", "-t", "Wifi"], &[PW, "router pass"]);

    let list = e.ok("a", &["--password-stdin", "list"], &[PW]);
    assert!(list.contains("GitHub") && list.contains("Wifi"), "{list}");
    assert!(!list.contains("s3cret-value-123"));

    let o = e.run("a", &["--password-stdin", "show", "github"], &[PW]);
    let shown = String::from_utf8_lossy(&o.stdout);
    assert!(shown.contains("********") && !shown.contains("s3cret-value-123"), "{shown}");
    assert!(!stderr(&o).contains("s3cret-value-123"));
    let revealed = e.ok("a", &["--password-stdin", "show", &id, "--reveal"], &[PW]);
    assert!(revealed.contains("s3cret-value-123"));

    assert_eq!(e.ok("a", &["--password-stdin", "get", "GitHub"], &[PW]), "s3cret-value-123\n");
    assert_eq!(e.ok("a", &["--password-stdin", "get", "github", "username"], &[PW]), "me\n");
    assert_eq!(e.ok("a", &["--password-stdin", "get", "wifi"], &[PW]), "router pass\n");

    // Edit: password change goes to history; title change is visible.
    e.ok("a", &["--password-stdin", "edit", "github", "-p", "-t", "GitHub (work)"], &[PW, "new-pass-456"]);
    assert_eq!(e.ok("a", &["--password-stdin", "get", &id], &[PW]), "new-pass-456\n");
    let shown = e.ok("a", &["--password-stdin", "show", &id], &[PW]);
    assert!(shown.contains("GitHub (work)") && shown.contains("1 earlier passwords"), "{shown}");

    let found = e.ok("a", &["--password-stdin", "search", "EXAMPLE.com"], &[PW]);
    assert!(found.contains(&id));
}

#[test]
fn wrong_password_is_an_auth_error_without_echo() {
    let e = Env::new("wrongpw");
    e.init();
    let o = e.run("a", &["--password-stdin", "list"], &["not-the-password-xyz"]);
    assert_eq!(code(&o), 3);
    let err = stderr(&o);
    assert!(err.contains("wrong master password or Secret Key"), "{err}");
    assert!(!err.contains("not-the-password-xyz"));
}

#[test]
fn trash_restore_and_delete() {
    let e = Env::new("trash");
    e.init();
    let id = add_login(&e, "a", "Old", "pw-old-1");
    e.ok("a", &["--password-stdin", "trash", &id], &[PW]);
    assert!(!e.ok("a", &["--password-stdin", "list"], &[PW]).contains(&id));
    assert!(e.ok("a", &["--password-stdin", "list", "--trash"], &[PW]).contains(&id));
    e.ok("a", &["--password-stdin", "restore", &id], &[PW]);
    assert!(e.ok("a", &["--password-stdin", "list"], &[PW]).contains(&id));

    // Permanent deletion needs --yes when nobody can confirm.
    let o = e.run("a", &["--password-stdin", "rm", &id], &[PW]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    e.ok("a", &["--password-stdin", "rm", &id, "--yes"], &[PW]);
    let o = e.run("a", &["--password-stdin", "get", &id], &[PW]);
    assert_eq!(code(&o), 5);
}

#[test]
fn rollback_is_refused_unless_accepted() {
    let e = Env::new("rollback");
    e.init();
    add_login(&e, "a", "First", "pw-1");
    let old = std::fs::read(e.vault()).unwrap();
    add_login(&e, "a", "Second", "pw-2");
    // An attacker (or a stale sync) puts the older file back.
    std::fs::write(e.vault(), &old).unwrap();

    let o = e.run("a", &["--password-stdin", "list"], &[PW]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("OLDER"), "{}", stderr(&o));

    let list = e.ok("a", &["--password-stdin", "--accept-rollback", "list"], &[PW]);
    assert!(list.contains("First") && !list.contains("Second"));
    // Accepted once: the old state is now the reference.
    e.ok("a", &["--password-stdin", "list"], &[PW]);
}

#[test]
fn second_device_enrolls_and_conflict_copies_merge() {
    let e = Env::new("devices");
    let sk = e.init();
    add_login(&e, "a", "Shared", "pw-shared");

    // Device B enrolls with the Secret Key from the Recovery Kit.
    let v = e.vault();
    e.ok("b", &["--password-stdin", "enroll", v.to_str().unwrap()], &[&sk, PW]);
    assert!(e.ok("b", &["--password-stdin", "list"], &[PW]).contains("Shared"));

    // A wrong Secret Key is rejected and nothing is stored.
    let o =
        e.run("c", &["--password-stdin", "enroll", v.to_str().unwrap()], &["U1-AAAAAA-AAAAA-AAAAA-AAAAA-AAAAA-00", PW]);
    assert_ne!(code(&o), 0);
    assert!(!e.root.join("state-c").join("state.cbor").exists());

    // Simulate a sync conflict: B's write lands in a conflict copy while A
    // writes the main file.
    let copy = e.root.join("sync").join("personal.sync-conflict-20261124-ABCDEF.umay");
    std::fs::copy(&v, &copy).unwrap();
    e.ok("b", &["--password-stdin", "vault", "add", copy.to_str().unwrap(), "--alias", "copy"], &[PW]);
    e.ok("b", &["--password-stdin", "--vault", "copy", "add", "note", "-t", "From B"], &[PW, "b body"]);
    // A's next unlock (here: adding an item) finds the copy, merges it and
    // moves it aside before writing.
    let o = e.run("a", &["--password-stdin", "add", "login", "-t", "From A"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("merged sync conflict copy"), "{}", stderr(&o));
    assert!(!copy.exists());
    let list = e.ok("a", &["--password-stdin", "list"], &[PW]);
    assert!(list.contains("From A") && list.contains("From B") && list.contains("Shared"), "{list}");
    assert!(e.root.join("sync").join(".umay-conflicts").join(copy.file_name().unwrap()).exists());
}

#[test]
fn password_change() {
    let e = Env::new("passwd");
    e.init();
    add_login(&e, "a", "Item", "pw");
    e.ok("a", &["--password-stdin", "passwd"], &[PW, "a whole new passphrase"]);
    assert_eq!(code(&e.run("a", &["--password-stdin", "list"], &[PW])), 3);
    assert!(e.ok("a", &["--password-stdin", "list"], &["a whole new passphrase"]).contains("Item"));
}

#[test]
fn recovery_kit_needs_the_password() {
    let e = Env::new("kit");
    let sk = e.init();
    assert_eq!(code(&e.run("a", &["--password-stdin", "recovery-kit"], &["wrong one here"])), 3);
    let kit = e.ok("a", &["--password-stdin", "recovery-kit"], &[PW]);
    assert!(kit.contains(&sk));
}

#[test]
fn init_refuses_to_overwrite() {
    let e = Env::new("overwrite");
    e.init();
    let v = e.vault();
    let o = e.run("a", &["--password-stdin", "init", v.to_str().unwrap()], &[PW]);
    assert_eq!(code(&o), 4);
}

#[test]
fn version_says_experimental() {
    let e = Env::new("version");
    let want = format!("umay {} (experimental)", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let out = e.ok("a", &[flag], &[]);
        assert_eq!(out.lines().next().unwrap(), want, "{flag}");
    }
}

#[test]
fn init_prints_experimental_notice() {
    let e = Env::new("notice");
    let v = e.vault();
    let o = e.run("a", &["--password-stdin", "init", v.to_str().unwrap()], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Umay is experimental and has not been independently audited; see README."),
        "{}",
        stderr(&o)
    );
}

#[test]
fn profile_remove_refuses_with_vaults() {
    let e = Env::new("profrefuse");
    e.init();
    let o = e.run("a", &["profile", "remove", "--yes"], &[]);
    assert_ne!(code(&o), 0);
    assert!(stderr(&o).contains("forget the registered vaults"), "{}", stderr(&o));
    // Nothing was removed.
    assert!(e.ok("a", &["--password-stdin", "recovery-kit"], &[PW]).contains("Secret Key:"));
}

#[test]
fn profile_remove_without_yes_needs_a_terminal() {
    let e = Env::new("profnoyes");
    e.init();
    e.ok("a", &["vault", "forget", "personal"], &[]);
    let o = e.run("a", &["profile", "remove"], &[]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("--yes"), "{}", stderr(&o));
    assert!(umay_vault::local::LocalState::load(&e.root.join("state-a")).unwrap().unwrap().profile.is_some());
}

#[test]
fn profile_remove_with_yes_removes_profile_and_key() {
    let e = Env::new("profremove");
    e.init();
    // No profile to remove on a device that never had one.
    assert_ne!(code(&e.run("b", &["profile", "remove", "--yes"], &[])), 0);
    e.ok("a", &["vault", "forget", "personal"], &[]);
    let o = e.run("a", &["profile", "remove", "--yes"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let state = umay_vault::local::LocalState::load(&e.root.join("state-a")).unwrap().unwrap();
    assert!(state.profile.is_none());
    // The key is gone too: a new init makes a fresh profile and key.
    let v = e.root.join("sync").join("again.umay");
    let out = e.ok("a", &["--password-stdin", "init", v.to_str().unwrap()], &[PW]);
    assert!(out.contains("Secret Key:"));
}

fn kit_pending(state: &Path) -> bool {
    umay_vault::local::LocalState::load(state).unwrap().unwrap().profile.unwrap().kit_pending
}

#[test]
fn init_answer_no_sets_kit_pending() {
    // Nobody can answer (stdin mode) counts as "not saved".
    let e = Env::new("kitno");
    e.init();
    assert!(kit_pending(&e.root.join("state-a")));
    // `recovery-kit` shows the kit but does not change the flag.
    e.ok("a", &["--password-stdin", "recovery-kit"], &[PW]);
    assert!(kit_pending(&e.root.join("state-a")));
    // A second vault on the same profile leaves it alone too.
    let v = e.root.join("sync").join("second.umay");
    e.ok("a", &["--password-stdin", "init", v.to_str().unwrap()], &[PW]);
    assert!(kit_pending(&e.root.join("state-a")));
    #[cfg(target_os = "linux")]
    {
        let e = Env::new("kitnotty");
        let v = e.vault();
        let o = run_in_pty(&e.root.join("state-a"), &["init", v.to_str().unwrap()], &[PW, PW, "n"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
        assert!(kit_pending(&e.root.join("state-a")));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn init_answer_yes_clears_kit_pending() {
    let e = Env::new("kityes");
    let v = e.vault();
    let o = run_in_pty(&e.root.join("state-a"), &["init", v.to_str().unwrap()], &[PW, PW, "y"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("Have you saved the Recovery Kit"), "{out}");
    assert!(!kit_pending(&e.root.join("state-a")));
    assert!(v.is_file());
}

/// Runs `umay` on a pseudo-terminal (util-linux `script`), so prompts are
/// interactive; `input` lines are typed ahead. Returns what the terminal
/// showed as stdout.
#[cfg(target_os = "linux")]
fn run_in_pty(state: &Path, args: &[&str], input: &[&str]) -> Output {
    use std::io::Write;
    let mut cmdline = String::from(env!("CARGO_BIN_EXE_umay"));
    for a in args {
        assert!(a.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)), "unquoted argument {a}");
        cmdline.push(' ');
        cmdline.push_str(a);
    }
    let mut child = Command::new("script")
        .args(["-q", "-e", "-c", &cmdline, "/dev/null"])
        .env("UMAY_STATE_DIR", state)
        .env("UMAY_SECRET_STORE", "file")
        .env("UMAY_INSECURE_TEST_KDF", "1")
        .env_remove("UMAY_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("util-linux `script` is needed for the terminal tests");
    let mut stdin = child.stdin.take().unwrap();
    for l in input {
        stdin.write_all(format!("{l}\n").as_bytes()).unwrap();
    }
    stdin.flush().unwrap();
    // Keep stdin open until the command has finished: an early end of input
    // would reach the terminal as an end-of-file character.
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut { stdout }, &mut buf).unwrap();
        buf
    });
    let status = child.wait().unwrap();
    drop(stdin);
    let stdout = reader.join().unwrap();
    Output { status, stdout, stderr: Vec::new() }
}

#[cfg(target_os = "linux")]
#[test]
fn no_keyring_and_no_consent_is_refused() {
    let e = Env::new("nokeyring");
    let v = e.vault();
    let state = e.root.join("state-x");
    let o = run_with(
        &state,
        &["--secret-store", "auto", "--password-stdin", "init", v.to_str().unwrap()],
        &[PW],
        &["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"],
        &[],
    );
    // `--secret-store auto` on the command line wins over UMAY_SECRET_STORE=file.
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("no system keyring"));
    assert!(!v.exists());
}

/// Codes for the current and neighbouring time steps (a test may straddle a
/// period boundary).
fn plausible_codes(uri: &str) -> Vec<String> {
    let g = umay_totp::Totp::from_uri(uri).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let step = g.step(now);
    (step.saturating_sub(1)..=step + 1).map(|s| g.code_for_step(s).to_string()).collect()
}

#[test]
fn totp_items_and_login_totp() {
    let e = Env::new("totp");
    e.init();
    let uri = "otpauth://totp/ACME%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&digits=8";
    // Title defaults to the issuer.
    let id = e.ok("a", &["--password-stdin", "add", "totp"], &[PW, uri]).trim().to_owned();
    let list = e.ok("a", &["--password-stdin", "list"], &[PW]);
    assert!(list.contains("ACME Co") && list.contains("totp"), "{list}");

    let o = e.run("a", &["--password-stdin", "totp", &id], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    let item_code = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    assert_eq!(item_code.len(), 8);
    assert!(plausible_codes(uri).contains(&item_code), "{item_code}");
    assert!(stderr(&o).contains("valid for"));

    let shown = e.ok("a", &["--password-stdin", "show", &id], &[PW]);
    assert!(shown.contains("SHA1, 8 digits, 30 s") && shown.contains("alice@example.com"), "{shown}");
    assert!(!shown.contains("TOTP code") && !shown.contains("JBSWY3DP"), "{shown}");
    assert!(e.ok("a", &["--password-stdin", "show", &id, "--reveal"], &[PW]).contains("TOTP code"));

    // A login with a plain Base32 secret (default parameters).
    e.ok(
        "a",
        &["--password-stdin", "add", "login", "-t", "GitLab", "-u", "al", "--totp"],
        &[PW, "jbsw y3dp ehpk 3pxp"],
    );
    let login_code = e.ok("a", &["--password-stdin", "get", "gitlab", "totp"], &[PW]).trim().to_owned();
    assert!(plausible_codes("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").contains(&login_code), "{login_code}");
    e.ok("a", &["--password-stdin", "edit", "gitlab", "--clear-totp"], &[PW]);
    assert_eq!(code(&e.run("a", &["--password-stdin", "totp", "gitlab"], &[PW])), 5);
}

#[test]
fn bad_totp_input_changes_nothing() {
    let e = Env::new("badtotp");
    e.init();
    let before = std::fs::read(e.vault()).unwrap();
    for bad in
        ["not base32!", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4"]
    {
        let o = e.run("a", &["--password-stdin", "add", "totp", "-t", "X"], &[PW, bad]);
        assert_eq!(code(&o), 2, "{bad}: {}", stderr(&o));
        assert!(!stderr(&o).contains("JBSWY3DP"));
    }
    assert_eq!(std::fs::read(e.vault()).unwrap(), before);
    // TOTP options do not apply to notes.
    assert_eq!(code(&e.run("a", &["--password-stdin", "add", "note", "-t", "N", "--totp"], &[PW])), 2);
}

#[test]
fn totp_window_shows_neighbouring_codes() {
    let e = Env::new("window");
    e.init();
    let uri = "otpauth://totp/Svc:me?secret=JBSWY3DPEHPK3PXP&issuer=Svc";
    e.ok("a", &["--password-stdin", "add", "totp"], &[PW, uri]);
    let out = e.ok("a", &["--password-stdin", "totp", "svc", "--window"], &[PW]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].ends_with("previous") && lines[1].ends_with("current") && lines[2].ends_with("next"));
    let g = umay_totp::Totp::from_uri(uri).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let codes: Vec<&str> = lines.iter().map(|l| l.split_whitespace().next().unwrap()).collect();
    // The three printed codes are consecutive steps around now.
    let ok = (g.step(now).saturating_sub(2)..=g.step(now) + 1).any(|s| {
        codes == [g.code_for_step(s).as_str(), g.code_for_step(s + 1).as_str(), g.code_for_step(s + 2).as_str()]
    });
    assert!(ok, "{out}");
}

#[test]
fn clock_behind_the_vault_is_reported() {
    use umay_vault::model::{ItemData, ItemKind, KindBody, Note, SecretText};
    let e = Env::new("clockbehind");
    let sk = e.init();
    e.ok("a", &["--password-stdin", "add", "totp", "-t", "Svc"], &[PW, "JBSWY3DPEHPK3PXP"]);
    let quiet = e.run("a", &["--password-stdin", "totp", "svc"], &[PW]);
    assert!(!stderr(&quiet).contains("behind"), "{}", stderr(&quiet));

    // Another device whose clock is two hours ahead writes to the vault.
    let path = e.vault();
    let pw = umay_crypto::MasterPassword::new(PW).unwrap();
    let key = umay_crypto::SecretKey::parse(&sk).unwrap();
    let file = std::fs::read(&path).unwrap();
    let mut v = umay_vault::Vault::open(
        &file,
        umay_vault::Unlock::Vault { password: &pw, secret_keys: core::slice::from_ref(&key) },
    )
    .unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let ctx = umay_vault::WriteContext { device_id: [9; 16], now: i64::try_from(now).unwrap() + 7200 };
    let body = KindBody::Note(Note { body: SecretText::new("x"), ..Note::default() });
    v.create_item(
        ItemKind::Note,
        ItemData { title: Some(SecretText::new("Later")), body: Some(body), ..ItemData::default() },
        ctx,
    )
    .unwrap();
    v.save(&path, &e.root.join("other-locks"), ctx, None).unwrap();

    let o = e.run("a", &["--password-stdin", "totp", "svc"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("clock seems about 120 minutes behind") || err.contains("about 119 minutes"), "{err}");
}

#[test]
fn weak_master_passwords_are_refused() {
    let e = Env::new("weakmaster");
    let v = e.vault();
    for weak in ["password123", "umay2026", "personal1"] {
        let o = e.run("a", &["--password-stdin", "init", v.to_str().unwrap(), "--alias", "personal"], &[weak]);
        assert_eq!(code(&o), 4, "{weak}: {}", stderr(&o));
        assert!(stderr(&o).contains("too easy to guess"), "{}", stderr(&o));
        assert!(!stderr(&o).contains(weak));
        assert!(!v.exists());
    }
    e.init();
    let o = e.run("a", &["--password-stdin", "passwd"], &[PW, "qwerty12"]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    // The old password still works.
    e.ok("a", &["--password-stdin", "list"], &[PW]);
}

#[test]
fn generate_passwords_and_passphrases() {
    let e = Env::new("generate");
    let pw = e.ok("a", &["generate"], &[]);
    assert_eq!(pw.trim_end_matches('\n').chars().count(), 20);
    let o = e.run("a", &["generate", "--length", "32", "--no-symbols", "--avoid-ambiguous"], &[]);
    let v = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    assert_eq!(v.len(), 32);
    assert!(v.chars().all(|c| c.is_ascii_alphanumeric() && !"Il1O0o".contains(c)), "{v}");
    assert!(stderr(&o).contains("bits of entropy"));
    let words = e.ok("a", &["generate", "--words", "5", "--separator", " "], &[]);
    assert_eq!(words.split_whitespace().count(), 5, "{words}");
    // Two runs differ.
    assert_ne!(e.ok("a", &["gen"], &[]), e.ok("a", &["gen"], &[]));
    assert_eq!(code(&e.run("a", &["generate", "--length", "3"], &[])), 2);
    assert_eq!(code(&e.run("a", &["generate", "--words", "50"], &[])), 2);
    assert_eq!(code(&e.run("a", &["generate", "--capitalize"], &[])), 2);
}

#[test]
fn items_can_get_generated_passwords_and_weak_ones_warn() {
    let e = Env::new("itemgen");
    e.init();
    let o = e.run("a", &["--password-stdin", "add", "login", "-t", "Site", "-g"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    let pw = e.ok("a", &["--password-stdin", "get", "site"], &[PW]);
    assert_eq!(pw.trim_end().chars().count(), 20);
    assert!(!stderr(&o).contains(pw.trim_end()));
    assert_eq!(code(&e.run("a", &["--password-stdin", "add", "login", "-t", "X", "-g", "-p"], &[PW])), 2);

    let o = e.run("a", &["--password-stdin", "add", "login", "-t", "Weak", "-u", "bob", "-p"], &[PW, "bob123"]);
    assert!(o.status.success());
    assert!(stderr(&o).contains("easy to guess"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("bob123"));

    e.ok("a", &["--password-stdin", "edit", "site", "-g"], &[PW]);
    assert_ne!(e.ok("a", &["--password-stdin", "get", "site"], &[PW]), pw);
}

#[test]
fn strength_command() {
    let e = Env::new("strength");
    let weak = e.ok("a", &["--password-stdin", "strength"], &["password1"]);
    assert!(weak.contains("Strength:      0/4") || weak.contains("Strength:      1/4"), "{weak}");
    assert!(!weak.contains("password1"));
    let strong = e.ok("a", &["--password-stdin", "strength"], &["vestibule-quarry-ointment-brisket-ladle"]);
    assert!(strong.contains("Strength:      4/4"), "{strong}");
}

#[cfg(target_os = "linux")]
#[test]
fn copy_without_a_display_fails_cleanly() {
    let e = Env::new("nodisplay");
    e.init();
    e.ok("a", &["--password-stdin", "add", "login", "-t", "Site", "-p"], &[PW, "copy-me-secret-1"]);
    let o = run_with(
        &e.root.join("state-a"),
        &["--password-stdin", "get", "site", "--copy"],
        &[PW],
        &["DISPLAY", "WAYLAND_DISPLAY"],
        &[],
    );
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("could not copy to the clipboard"), "{}", stderr(&o));
    let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
    assert!(!all.contains("copy-me-secret-1"));
    assert_eq!(code(&e.run("a", &["get", "site", "--clear-after", "5"], &[])), 2, "--clear-after needs --copy");
}

#[test]
fn clipboard_sink_receives_value() {
    let e = Env::new("clipsink");
    e.init();
    e.ok("a", &["--password-stdin", "add", "login", "-t", "Site", "-p"], &[PW, "sink-secret-C3"]);
    let sink = e.root.join("sink");
    let o = run_with(
        &e.root.join("state-a"),
        &["--password-stdin", "get", "site", "--copy"],
        &[PW],
        &[],
        &[("UMAY_TEST_CLIPBOARD_SINK", sink.to_str().unwrap())],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(o.stdout.is_empty(), "nothing is printed with --copy");
    assert!(stderr(&o).contains("copied to the clipboard; it will be cleared in 30 s"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("sink-secret-C3"));
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), "sink-secret-C3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

/// Uses the real clipboard (overwrites it). Run with
/// `UMAY_TEST_CLIPBOARD=1 cargo test -p umay-cli --test cli clipboard -- --ignored --test-threads=1`.
fn clipboard_test_enabled() -> bool {
    std::env::var_os("UMAY_TEST_CLIPBOARD").is_some_and(|v| v == "1")
}

fn clipboard_holds(value: &str) -> bool {
    arboard::Clipboard::new().ok().and_then(|mut c| c.get_text().ok()).is_some_and(|t| t == value)
}

#[test]
#[ignore = "uses the real clipboard"]
fn clipboard_copy_is_cleared_after_the_delay() {
    if !clipboard_test_enabled() {
        return;
    }
    let e = Env::new("clipclear");
    e.init();
    e.ok("a", &["--password-stdin", "add", "login", "-t", "Site", "-p"], &[PW, "clip-secret-A1"]);
    let o = e.run("a", &["--password-stdin", "get", "site", "--copy", "--clear-after", "2"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(o.stdout.is_empty(), "nothing is printed with --copy");
    assert!(stderr(&o).contains("cleared in 2 s"));
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(clipboard_holds("clip-secret-A1"), "value should be on the clipboard");
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!clipboard_holds("clip-secret-A1"), "value should have been cleared");
}

#[test]
#[ignore = "uses the real clipboard"]
fn clipboard_clear_keeps_what_the_user_copied_since() {
    if !clipboard_test_enabled() {
        return;
    }
    let e = Env::new("clipkeep");
    e.init();
    e.ok("a", &["--password-stdin", "add", "login", "-t", "Site", "-p"], &[PW, "clip-secret-B2"]);
    let o = e.run("a", &["--password-stdin", "get", "site", "--copy", "--clear-after", "2"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    std::thread::sleep(std::time::Duration::from_millis(500));
    // The user copies something else; keep it served while we wait.
    let mut mine = arboard::Clipboard::new().unwrap();
    mine.set_text("something-the-user-copied").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(clipboard_holds("something-the-user-copied"), "the user's copy must survive");
    let _ = mine.clear();
}

const BACKUP_PW: &str = "vestibule-quarry-ointment-brisket-ladle";

fn write(e: &Env, name: &str, content: &str) -> PathBuf {
    let p = e.root.join(name);
    std::fs::write(&p, content).unwrap();
    p
}

fn list_of(e: &Env, dev: &str) -> String {
    e.ok(dev, &["--password-stdin", "list"], &[PW])
}

#[test]
fn import_chrome_with_dry_run_tag_and_duplicates() {
    let e = Env::new("impchrome");
    e.init();
    let csv = write(
        &e,
        "chrome.csv",
        "name,url,username,password,note\nGitHub,https://github.com,alice,gh-pass-1,\n,https://example.com/login,bob,ex-pass-2,hello\n",
    );
    let before = std::fs::read(e.vault()).unwrap();
    let o = e.run("a", &["--password-stdin", "import", csv.to_str().unwrap(), "--dry-run"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("would import 2 items"), "{}", stderr(&o));
    assert_eq!(std::fs::read(e.vault()).unwrap(), before, "dry run writes nothing");

    let o = e.run("a", &["--password-stdin", "import", csv.to_str().unwrap(), "--tag", "chrome"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("imported 2 items") && stderr(&o).contains("NOT encrypted"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("gh-pass-1"));
    let list = list_of(&e, "a");
    assert!(list.contains("GitHub") && list.contains("example.com"), "{list}");
    assert_eq!(e.ok("a", &["--password-stdin", "get", "example.com"], &[PW]), "ex-pass-2\n");
    assert!(e.ok("a", &["--password-stdin", "show", "github"], &[PW]).contains("chrome"));

    // Importing again adds nothing.
    let o = e.run("a", &["--password-stdin", "import", csv.to_str().unwrap(), "--tag", "chrome"], &[PW]);
    assert!(stderr(&o).contains("imported 0 items (2 already in the vault"), "{}", stderr(&o));
}

#[test]
fn import_bitwarden_json_and_reject_encrypted_or_unknown() {
    let e = Env::new("impbw");
    e.init();
    let json = write(
        &e,
        "bw.json",
        r#"{"encrypted":false,"folders":[{"id":"f","name":"Work"}],"items":[
          {"type":1,"name":"Mail","folderId":"f","login":{"username":"me","password":"mail-pw","uris":[{"uri":"https://mail.example"}],
           "totp":"otpauth://totp/Mail:me?secret=JBSWY3DPEHPK3PXP"}},
          {"type":2,"name":"Recovery codes","notes":"1111 2222","secureNote":{"type":0}},
          {"type":3,"name":"Visa","card":{"number":"4111111111111111","expMonth":"7","expYear":"2030","code":"123"}}]}"#,
    );
    e.ok("a", &["--password-stdin", "import", json.to_str().unwrap()], &[PW]);
    let list = list_of(&e, "a");
    assert!(list.contains("Mail") && list.contains("Recovery codes") && list.contains("Visa"), "{list}");
    assert_eq!(e.ok("a", &["--password-stdin", "get", "mail", "totp"], &[PW]).trim().len(), 6);
    assert_eq!(e.ok("a", &["--password-stdin", "get", "visa", "cvv"], &[PW]), "123\n");

    let enc = write(&e, "enc.json", r#"{"encrypted":true,"passwordProtected":true,"data":"x"}"#);
    // Rejected before any password prompt: empty stdin is fine.
    let o = e.run("a", &["import", enc.to_str().unwrap()], &[]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("encrypted"), "{}", stderr(&o));
    let junk = write(&e, "junk.txt", "hello world");
    assert_eq!(code(&e.run("a", &["import", junk.to_str().unwrap()], &[])), 2);
}

#[test]
fn encrypted_backup_round_trip() {
    let e = Env::new("backup");
    e.init();
    add_login(&e, "a", "Bank", "bank-pw-9");
    let out = e.root.join("backup.umay");
    let o = e.run("a", &["--password-stdin", "export", "backup", out.to_str().unwrap()], &[PW, "weakbackup1"]);
    assert_eq!(code(&o), 4, "weak backup password: {}", stderr(&o));
    assert!(!out.exists());
    let o = e.run("a", &["--password-stdin", "export", "backup", out.to_str().unwrap()], &[PW, BACKUP_PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let raw = std::fs::read(&out).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"bank-pw-9"), "backup is encrypted");
    assert_eq!(
        code(&e.run("a", &["--password-stdin", "export", "backup", out.to_str().unwrap()], &[PW, BACKUP_PW])),
        4
    );

    // A different profile (device b, own Secret Key) restores it with the backup password alone.
    let v2 = e.root.join("sync").join("other.umay");
    e.ok("b", &["--password-stdin", "init", v2.to_str().unwrap()], &[PW]);
    e.ok("b", &["--password-stdin", "import", out.to_str().unwrap()], &[PW, BACKUP_PW]);
    assert_eq!(e.ok("b", &["--password-stdin", "get", "bank"], &[PW]), "bank-pw-9\n");
    let o = e.run("b", &["--password-stdin", "import", out.to_str().unwrap()], &[PW, "wrong backup password"]);
    assert_eq!(code(&o), 3);
}

/// The texts `umay import` has always printed when the source cannot be
/// read: "cannot read <path>: ..." only when opening fails; a failure while
/// reading (a directory on Unix) is the bare system error.
#[test]
fn import_unreadable_source_texts() {
    use std::io::Read;
    let e = Env::new("impread");
    e.init();
    let dir = e.root.join("a-directory");
    std::fs::create_dir(&dir).unwrap();
    let missing = e.root.join("missing.csv");
    for path in [&dir, &missing] {
        let expected = match std::fs::File::open(path) {
            Err(err) => format!("umay: cannot read {}: {err}\n", path.display()),
            Ok(mut f) => format!("umay: {}\n", f.read_to_end(&mut Vec::new()).unwrap_err()),
        };
        let o = e.run("a", &["import", path.to_str().unwrap()], &[]);
        assert_eq!(code(&o), 1, "{}", stderr(&o));
        assert_eq!(stderr(&o), expected);
    }
    #[cfg(target_os = "linux")]
    assert_eq!(stderr(&e.run("a", &["import", dir.to_str().unwrap()], &[])), "umay: Is a directory (os error 21)\n");
}

#[test]
fn import_forced_backup_format_on_a_vault_says_what_the_file_is() {
    let e = Env::new("notbackup");
    e.init();
    let vault = e.vault();
    let o = e.run(
        "a",
        &["--password-stdin", "import", vault.to_str().unwrap(), "--format", "umay-backup"],
        &[PW, BACKUP_PW],
    );
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("this file is a backup, not a vault"), "{}", stderr(&o));
}

#[test]
fn plaintext_export_guards_and_round_trip() {
    let e = Env::new("plainexp");
    e.init();
    add_login(&e, "a", "Site", "=cmd|' /C calc'!A0");
    e.ok("a", &["--password-stdin", "add", "note", "-t", "Memo"], &[PW, "note body"]);
    let out = e.root.join("export.json");
    let o = e.run("a", &["--password-stdin", "export", "bitwarden-json", out.to_str().unwrap()], &[PW]);
    assert_eq!(code(&o), 4, "needs --plaintext");
    let o = e.run("a", &["--password-stdin", "export", "bitwarden-json", out.to_str().unwrap(), "--plaintext"], &[PW]);
    assert_eq!(code(&o), 4, "needs confirmation");
    assert!(!out.exists());

    // Never into the vault's (synced) folder or a folder a sync client owns.
    let synced = e.root.join("sync").join("leak.json");
    let o = e.run(
        "a",
        &["--password-stdin", "export", "bitwarden-json", synced.to_str().unwrap(), "--plaintext", "--yes"],
        &[PW],
    );
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    std::fs::create_dir_all(e.root.join("st").join("deep")).unwrap();
    std::fs::write(e.root.join("st").join(".stfolder"), "").unwrap();
    let st = e.root.join("st").join("deep").join("leak.json");
    let o = e.run(
        "a",
        &["--password-stdin", "export", "bitwarden-json", st.to_str().unwrap(), "--plaintext", "--yes"],
        &[PW],
    );
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(!synced.exists() && !st.exists());

    e.ok("a", &["--password-stdin", "export", "bitwarden-json", out.to_str().unwrap(), "--plaintext", "--yes"], &[PW]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let csv = e.root.join("export.csv");
    let o = e.run(
        "a",
        &["--password-stdin", "export", "bitwarden-csv", csv.to_str().unwrap(), "--plaintext", "--yes"],
        &[PW],
    );
    assert!(o.status.success());
    assert!(stderr(&o).contains("1 cells start with"), "{}", stderr(&o));

    // Both import into a fresh vault with the same contents.
    for (dev, file) in [("j", &out), ("c", &csv)] {
        let v = e.root.join("sync").join(format!("{dev}.umay"));
        e.ok(dev, &["--password-stdin", "init", v.to_str().unwrap()], &[PW]);
        e.ok(dev, &["--password-stdin", "import", file.to_str().unwrap()], &[PW]);
        assert_eq!(e.ok(dev, &["--password-stdin", "get", "site"], &[PW]), "=cmd|' /C calc'!A0\n");
        assert_eq!(e.ok(dev, &["--password-stdin", "get", "memo"], &[PW]), "note body\n");
    }
}

#[test]
fn offline_audit_finds_weak_and_reused() {
    let e = Env::new("audit");
    e.init();
    add_login(&e, "a", "Shop", "letmein1");
    add_login(&e, "a", "Forum", "letmein1");
    add_login(&e, "a", "Bank", "vestibule-quarry-ointment-brisket-ladle");
    let o = e.run("a", &["--password-stdin", "audit"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    let report = String::from_utf8_lossy(&o.stdout);
    assert!(report.contains("Shop: weak") && report.contains("reused in 2 items"), "{report}");
    assert!(!report.contains("Bank"), "{report}");
    assert!(!report.contains("letmein1"));
    assert!(stderr(&o).contains("3 passwords checked: 2 weak, 2 reused"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("Have I Been Pwned;"), "no network without --breach");
}

fn network_enabled() -> bool {
    std::env::var_os("UMAY_TEST_NETWORK").is_some_and(|v| v == "1")
}

#[test]
#[ignore = "uses the network"]
fn breach_audit_and_clock_against_the_real_service() {
    if !network_enabled() {
        return;
    }
    let e = Env::new("breachlive");
    let o = e.run("a", &["--password-stdin", "breach"], &["password"]);
    assert_eq!(code(&o), 6, "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("found in breaches"));
    assert!(!stderr(&o).contains("password\n"));

    e.init();
    add_login(&e, "a", "Old", "password");
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    add_login(&e, "a", "New", &format!("umay-selftest-{n:x}-not-breached"));
    let o = e.run("a", &["--password-stdin", "audit", "--breach"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    let report = String::from_utf8_lossy(&o.stdout);
    assert!(report.contains("Old:") && report.contains("found in breaches"), "{report}");
    assert!(!report.contains("New:"), "{report}");
    assert_eq!(code(&e.run("a", &["--password-stdin", "breach", "new"], &[PW])), 0);

    let o = e.run("a", &["clock", "check"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("the server"));
}

#[test]
fn import_keepass_xml_and_keepassxc_csv() {
    let e = Env::new("keepass");
    e.init();
    let xml = write(
        &e,
        "kp.xml",
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID></Meta><Root>
  <Group><Name>Database</Name>
    <Group><Name>Work</Name>
      <Entry>
        <String><Key>Title</Key><Value>Server</Value></String>
        <String><Key>UserName</Key><Value>admin</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">s&amp;cret</Value></String>
        <String><Key>URL</Key><Value>ssh://srv.example</Value></String>
        <String><Key>otp</Key><Value>otpauth://totp/S:admin?secret=JBSWY3DPEHPK3PXP</Value></String>
      </Entry>
    </Group>
  </Group>
</Root></KeePassFile>"#,
    );
    let o = e.run("a", &["--password-stdin", "import", xml.to_str().unwrap()], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("KeePass XML"), "{}", stderr(&o));
    assert_eq!(e.ok("a", &["--password-stdin", "get", "server"], &[PW]), "s&cret\n");
    assert_eq!(e.ok("a", &["--password-stdin", "get", "server", "totp"], &[PW]).trim().len(), 6);
    assert!(e.ok("a", &["--password-stdin", "show", "server"], &[PW]).contains("Work"));

    let csv = write(
        &e,
        "kpxc.csv",
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
         \"Root\",\"Router\",\"admin\",\"r0uter\",\"http://192.168.1.1\",\"\",\"\",\"0\",\"\",\"\"\n",
    );
    e.ok("a", &["--password-stdin", "import", csv.to_str().unwrap()], &[PW]);
    assert_eq!(e.ok("a", &["--password-stdin", "get", "router"], &[PW]), "r0uter\n");

    // A DOCTYPE is refused before any password prompt.
    let evil = write(
        &e,
        "evil.xml",
        r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><KeePassFile><Root>&e;</Root></KeePassFile>"#,
    );
    let o = e.run("a", &["import", evil.to_str().unwrap(), "--format", "keepass-xml"], &[]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("DOCTYPE"), "{}", stderr(&o));
}

// ----- local agent -----

#[test]
fn agent_unlock_then_get_needs_no_password() {
    let e = Env::new("ag-get");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    // No --password-stdin and no terminal: a password prompt would fail.
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
    assert!(e.ok("a", &["list"], &[]).contains("Site"));
}

#[test]
fn agent_lock_then_prompts_again() {
    let e = Env::new("ag-lock");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    e.ok("a", &["lock"], &[]);
    assert_ne!(code(&e.run("a", &["get", "site"], &[])), 0);
}

#[test]
fn agent_locked_unlocks_through_agent() {
    let e = Env::new("ag-relock");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    e.ok("a", &["lock"], &[]);
    // The password typed for this command unlocks the agent...
    assert_eq!(e.ok("a", &["--password-stdin", "get", "site"], &[PW]).trim(), "pw-1");
    // ...so the next command needs none.
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
}

#[test]
fn agent_not_running_means_direct_mode() {
    let e = Env::new("ag-none");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    e.ok("a", &["--password-stdin", "get", "site"], &[PW]);
    assert!(e.ok("a", &["agent", "status"], &[]).contains("not running"));
}

#[test]
fn agent_no_agent_flag_forces_direct() {
    let e = Env::new("ag-noagent");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    assert_ne!(code(&e.run("a", &["--no-agent", "get", "site"], &[])), 0);
    assert_eq!(e.ok("a", &["--no-agent", "--password-stdin", "get", "site"], &[PW]).trim(), "pw-1");
}

#[test]
fn unlock_output_ends_while_the_agent_runs() {
    // The agent `umay unlock` starts must not hold the CLI's own stdout or
    // stderr open: a caller reading them to the end would wait for the agent
    // to exit (Windows: inheritable std handles leak into every child).
    let e = Env::new("ag-stdio");
    e.init();
    let _g = AgentGuard(&e, "a");
    let state = e.root.join("state-a");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(run_with(&state, &["--password-stdin", "unlock"], &[PW], &[], &[]));
    });
    let o = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("`umay unlock` output did not end while the agent runs: the agent holds the CLI's stdio");
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn agent_and_direct_writes_both_survive() {
    let e = Env::new("ag-both");
    e.init();
    let _g = unlocked(&e);
    for i in 0..5 {
        e.ok("a", &["add", "login", "-t", &format!("Agent {i}"), "-u", "me"], &[]);
        e.ok("a", &["--no-agent", "--password-stdin", "add", "login", "-t", &format!("Direct {i}"), "-u", "me"], &[PW]);
    }
    let list = e.ok("a", &["list"], &[]);
    assert_eq!(list.lines().count(), 10, "{list}");
}

#[test]
fn write_outcome_unknown_when_agent_dies() {
    let e = Env::new("ag-die");
    e.init();
    let _g = AgentGuard(&e, "a");
    let o = run_with(
        &e.root.join("state-a"),
        &["--password-stdin", "unlock"],
        &[PW],
        &[],
        &[("UMAY_TEST_AGENT_DIE_ON_WRITE", "1")],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let o = e.run("a", &["add", "login", "-t", "X", "-u", "me"], &[]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("umay list"), "{}", stderr(&o));
}

#[test]
fn write_applied_but_unacknowledged_is_unknown() {
    let e = Env::new("ag-die-after");
    e.init();
    let _g = AgentGuard(&e, "a");
    let o = run_with(
        &e.root.join("state-a"),
        &["--password-stdin", "unlock"],
        &[PW],
        &[],
        &[("UMAY_TEST_AGENT_DIE_ON_WRITE", "after")],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let o = e.run("a", &["add", "login", "-t", "Saved", "-u", "me"], &[]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("umay list"), "{}", stderr(&o));
    // The write did land: the advice to check before retrying is right.
    assert!(e.ok("a", &["--no-agent", "--password-stdin", "list"], &[PW]).contains("Saved"));
}

#[test]
fn concurrent_unlocks_share_one_agent() {
    let e = Env::new("ag-race");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = AgentGuard(&e, "a");
    let state = e.root.join("state-a");
    let outs: Vec<Output> = std::thread::scope(|sc| {
        let h: Vec<_> =
            (0..2).map(|_| sc.spawn(|| run_with(&state, &["--password-stdin", "unlock"], &[PW], &[], &[]))).collect();
        h.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for o in &outs {
        assert!(o.status.success(), "{}", stderr(o));
    }
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
}

#[test]
fn unlock_reports_the_running_agents_idle_time() {
    let e = Env::new("ag-idle-msg");
    e.init();
    let _g = AgentGuard(&e, "a");
    let o = e.run("a", &["--password-stdin", "unlock", "--idle", "2m"], &[PW]);
    assert!(stderr(&o).contains("after 2 min"), "{}", stderr(&o));
    e.ok("a", &["lock"], &[]);
    // No --idle: the override ended with the lock; the message
    // reports the idle time the agent now uses.
    let o = e.run("a", &["--password-stdin", "unlock"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("after 10 min"), "{}", stderr(&o));
}

#[test]
fn agent_status_shows_idle_override() {
    let e = Env::new("ag-idle-ovr");
    e.init();
    let _g = AgentGuard(&e, "a");
    e.ok("a", &["--password-stdin", "unlock", "--idle", "2m"], &[PW]);
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("running, 1 vault(s) unlocked, idle lock 2m (--idle)"), "{s}");
    // The override belongs to that unlock session.
    e.ok("a", &["lock"], &[]);
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("running, 0 vault(s) unlocked\n"), "{s}");
    e.ok("a", &["--password-stdin", "unlock"], &[PW]);
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("running, 1 vault(s) unlocked, idle lock 10m\n"), "{s}");
}

#[test]
fn missing_vault_file_is_reported_before_the_agent_asks_for_a_password() {
    let e = Env::new("ag-gone");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    e.ok("a", &["lock"], &[]);
    let moved = e.vault().with_extension("away");
    std::fs::rename(e.vault(), &moved).unwrap();
    // No stdin: a password prompt would fail with a different message.
    let o = e.run("a", &["get", "site"], &[]);
    assert_ne!(code(&o), 0);
    assert!(stderr(&o).contains("cannot read"), "{}", stderr(&o));
    std::fs::rename(&moved, e.vault()).unwrap();
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn client_without_runtime_dir_finds_the_agent() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new("ag-xdg");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = AgentGuard(&e, "a");
    let state = e.root.join("state-a");
    let xdg = e.root.join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
    let o =
        run_with(&state, &["--password-stdin", "unlock"], &[PW], &[], &[("XDG_RUNTIME_DIR", xdg.to_str().unwrap())]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(xdg.join("umay").read_dir().unwrap().next().is_some(), "socket in the runtime dir");
    // `su`, cron, some SSH sessions: no XDG_RUNTIME_DIR.
    let o = run_with(&state, &["get", "site"], &[], &["XDG_RUNTIME_DIR"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "pw-1");
    let o = run_with(&state, &["agent", "stop"], &[], &["XDG_RUNTIME_DIR"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn version_mismatch_is_reported() {
    let e = Env::new("ag-ver");
    e.init();
    let _g = AgentGuard(&e, "a");
    let o = run_with(
        &e.root.join("state-a"),
        &["--password-stdin", "unlock"],
        &[PW],
        &[],
        &[("UMAY_TEST_AGENT_BUILD", "other")],
    );
    assert_ne!(code(&o), 0);
    assert!(stderr(&o).contains("umay agent stop"), "{}", stderr(&o));
    // `agent stop` works across builds.
    e.ok("a", &["agent", "stop"], &[]);
    assert!(e.ok("a", &["agent", "status"], &[]).contains("not running"));
}

#[test]
fn agent_status_shows_unlocked_vault() {
    let e = Env::new("ag-status");
    e.init();
    let _g = unlocked(&e);
    let s = e.ok("a", &["agent", "status"], &[]);
    assert!(s.contains("running") && s.contains("personal"), "{s}");
    assert!(e.ok("a", &["status"], &[]).contains("Agent:"));
}

#[test]
fn agent_stop_ends_process() {
    let e = Env::new("ag-stop");
    e.init();
    let _g = unlocked(&e);
    e.ok("a", &["agent", "stop"], &[]);
    assert!(e.ok("a", &["agent", "status"], &[]).contains("not running"));
}

#[test]
fn direct_only_commands_ask_password_even_when_unlocked() {
    let e = Env::new("ag-direct");
    e.init();
    let _g = unlocked(&e);
    assert_ne!(code(&e.run("a", &["recovery-kit"], &[])), 0);
    assert!(e.ok("a", &["--password-stdin", "recovery-kit"], &[PW]).contains("Secret Key"));
}

#[test]
fn agent_idle_timeout_locks() {
    let e = Env::new("ag-idle");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = AgentGuard(&e, "a");
    e.ok("a", &["--password-stdin", "unlock", "--idle", "1s"], &[PW]);
    std::thread::sleep(std::time::Duration::from_millis(2500));
    assert_ne!(code(&e.run("a", &["get", "site"], &[])), 0);
}

#[test]
fn idle_out_of_range_is_refused() {
    let e = Env::new("ag-range");
    e.init();
    let _g = AgentGuard(&e, "a");
    assert_eq!(code(&e.run("a", &["--password-stdin", "unlock", "--idle", "25h"], &[PW])), 2);
    assert_eq!(code(&e.run("a", &["--password-stdin", "unlock", "--idle", "ten"], &[PW])), 2);
}

#[test]
fn agent_locks_a_vault_registered_elsewhere() {
    let e = Env::new("ag-moved");
    e.init();
    let _g = unlocked(&e);
    let moved = e.root.join("sync2").join("personal.umay");
    std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
    std::fs::copy(e.vault(), &moved).unwrap();
    e.ok("a", &["--password-stdin", "vault", "add", moved.to_str().unwrap()], &[PW]);
    let old = std::fs::read(e.vault()).unwrap();
    // The agent must not keep writing to the old file.
    let o = e.run("a", &["add", "login", "-t", "After move", "-u", "me"], &[]);
    assert_ne!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains("registered at"), "{}", stderr(&o));
    assert_eq!(std::fs::read(e.vault()).unwrap(), old, "old file untouched");
    // Unlocking again uses the new registration.
    e.ok("a", &["--password-stdin", "add", "login", "-t", "After move", "-u", "me"], &[PW]);
    assert!(e.ok("a", &["--no-agent", "--password-stdin", "list"], &[PW]).contains("After move"));
}

/// The pid of the agent started for `state`, from /proc.
#[cfg(target_os = "linux")]
fn agent_pid(state: &Path) -> u32 {
    let needle = state.to_str().unwrap();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(cmd) = std::fs::read(entry.path().join("cmdline")) else { continue };
        let args: Vec<String> = cmd.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        if args.iter().any(|a| a == "__agent") && args.iter().any(|a| a == needle) {
            return pid;
        }
    }
    panic!("no agent process found");
}

#[cfg(target_os = "linux")]
#[test]
fn agent_runs_in_its_own_session_and_is_not_inspectable() {
    let e = Env::new("ag-detach");
    e.init();
    let _g = unlocked(&e);
    let state = e.root.join("state-a");
    let pid = agent_pid(&state);
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // Fields after the command name: state, ppid, pgrp, session, ...
    let rest: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
    let session: u32 = rest[3].parse().unwrap();
    assert_eq!(session, pid, "the agent leads its own session (setsid)");
    // The agent is non-dumpable (PR_SET_DUMPABLE 0): even this user cannot
    // look into it through /proc, so its working directory (set to the state
    // directory) cannot be checked from here either.
    let e = std::fs::read_link(format!("/proc/{pid}/cwd")).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(target_os = "linux")]
#[test]
fn agent_sigterm_locks_and_exits() {
    let e = Env::new("ag-term");
    e.init();
    let _g = unlocked(&e);
    let pid = agent_pid(&e.root.join("state-a"));
    let socket = umay_sys::ipc::Endpoint::for_state_dir(&e.root.join("state-a")).unwrap().display();
    assert!(std::path::Path::new(&socket).exists());
    let status = Command::new("kill").args(["-TERM", &pid.to_string()]).status().unwrap();
    assert!(status.success());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(std::time::Instant::now() < deadline, "agent still running after SIGTERM");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // A clean shutdown (lock, then remove the endpoint), not the default
    // action of SIGTERM, which would leave the socket behind.
    assert!(!std::path::Path::new(&socket).exists(), "socket left behind: not a clean shutdown");
    assert!(e.ok("a", &["agent", "status"], &[]).contains("not running"));
}

#[cfg(target_os = "linux")]
#[test]
fn agent_killed_with_sigkill_leaves_an_endpoint_the_next_unlock_replaces() {
    let e = Env::new("ag-kill");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    let state = e.root.join("state-a");
    let pid = agent_pid(&state);
    let socket = umay_sys::ipc::Endpoint::for_state_dir(&state).unwrap().display();
    assert!(Command::new("kill").args(["-KILL", &pid.to_string()]).status().unwrap().success());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(std::time::Instant::now() < deadline, "agent survived SIGKILL");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(std::path::Path::new(&socket).exists(), "SIGKILL leaves the socket file");
    // A stale socket means "not running": direct mode, then a fresh agent.
    assert!(e.ok("a", &["agent", "status"], &[]).contains("not running"));
    e.ok("a", &["--password-stdin", "unlock"], &[PW]);
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
}

#[cfg(target_os = "linux")]
#[test]
fn agent_shuts_down_cleanly_on_sigterm_then_sighup() {
    // What systemd sends when it stops a session scope (logout, shutdown).
    let e = Env::new("ag-term2");
    e.init();
    let _g = unlocked(&e);
    let pid = agent_pid(&e.root.join("state-a"));
    let socket = umay_sys::ipc::Endpoint::for_state_dir(&e.root.join("state-a")).unwrap().display();
    let status = Command::new("sh").args(["-c", &format!("kill -TERM {pid}; kill -HUP {pid}")]).status().unwrap();
    assert!(status.success());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(std::time::Instant::now() < deadline, "agent still running");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!std::path::Path::new(&socket).exists(), "socket left behind: forced, not clean, exit");
}

#[test]
fn agent_status_lists_sleep_trigger() {
    let e = Env::new("ag-trig");
    e.init();
    let _g = unlocked(&e);
    let s = e.ok("a", &["agent", "status"], &[]);
    assert!(s.contains("Lock trigger sleep: active"), "{s}");
}

#[cfg(target_os = "linux")]
#[test]
fn agent_status_lists_logind_triggers() {
    let e = Env::new("ag-logind");
    e.init();
    let _g = unlocked(&e);
    let s = e.ok("a", &["agent", "status"], &[]);
    assert!(s.contains("Lock trigger screen-lock:") && s.contains("Lock trigger user-switch:"), "{s}");
}

#[cfg(target_os = "linux")]
#[test]
fn agent_keys_are_in_locked_memory() {
    let e = Env::new("ag-mlock");
    e.init();
    let _g = unlocked(&e);
    let s = e.ok("a", &["agent", "status"], &[]);
    assert!(s.contains("Keys in locked memory: yes"), "{s}");
}

#[cfg(target_os = "linux")]
#[test]
fn agent_status_shows_the_pre_sleep_lock() {
    let e = Env::new("ag-presleep");
    e.init();
    let _g = unlocked(&e);
    let s = e.ok("a", &["agent", "status"], &[]);
    assert!(s.contains("Lock trigger pre-sleep-lock:"), "{s}");
}

#[cfg(target_os = "linux")]
#[test]
fn unlock_warns_when_keys_cannot_be_locked() {
    use std::io::Write;
    let e = Env::new("ag-nomlock");
    e.init();
    let _g = AgentGuard(&e, "a");
    // No locked memory allowed: the agent (spawned from here) inherits it.
    let mut child = Command::new("sh")
        .args(["-c", "ulimit -l 0 && exec \"$@\"", "sh", env!("CARGO_BIN_EXE_umay"), "--password-stdin", "unlock"])
        .env("UMAY_STATE_DIR", e.root.join("state-a"))
        .env("UMAY_SECRET_STORE", "file")
        .env("UMAY_INSECURE_TEST_KDF", "1")
        .env_remove("UMAY_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("could not lock its keys"), "{}", stderr(&o));
}

// Windows limits a command line to 32 767 characters, so the CLI cannot
// build an item over the vault's limit there; the refusal itself is not
// platform code (umay-agent tests/ops.rs
// oversized_item_is_a_vault_error_not_a_session_error covers it everywhere).
#[cfg(not(windows))]
#[test]
fn agent_refuses_an_oversized_item_and_stays_unlocked() {
    fn field_args(fs: &[String]) -> Vec<&str> {
        fs.iter().flat_map(|f| ["--field", f.as_str()]).collect()
    }
    let e = Env::new("ag-big");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    // Nine 120 000-byte identity fields: together over the vault's per-item
    // limit. They go in two commands, since macOS caps all arguments of one
    // command at 1 MiB.
    let names = ["given", "family", "full", "email", "phone", "address", "city", "postal", "region"];
    let fields: Vec<String> = names.iter().map(|n| format!("{n}={}", "x".repeat(120_000))).collect();
    let mut args = vec!["add", "identity", "-t", "Big"];
    args.extend(field_args(&fields[..4]));
    e.ok("a", &args, &[]);
    let before = std::fs::read(e.vault()).unwrap();
    let mut args = vec!["edit", "Big"];
    args.extend(field_args(&fields[4..]));
    let o = e.run("a", &args, &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_ne!(code(&o), 0);
    assert!(err.contains("too large") && !err.contains("locked"), "{err}");
    assert_eq!(std::fs::read(e.vault()).unwrap(), before);
    // Still unlocked: no password needed.
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
}

#[test]
fn vault_set_asks_password_even_with_agent() {
    let e = Env::new("vset-agent");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    // No --password-stdin and no terminal: the password prompt fails.
    let o = e.run("a", &["vault", "set", "--idle", "2m"], &[]);
    assert_ne!(code(&o), 0, "{}", stderr(&o));
    let o = e.run("a", &["--password-stdin", "vault", "set", "--idle", "2m"], &[PW]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("vault settings saved"), "{}", stderr(&o));
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("running, 1 vault(s) unlocked, idle lock 2m\n"), "{s}");
    assert!(s.contains("Vault settings:  idle lock 2m, clipboard clear 30s (default)\n"), "{s}");
    // The same value again is no change.
    let o = e.run("a", &["--password-stdin", "vault", "set", "--idle", "120s"], &[PW]);
    assert!(stderr(&o).contains("vault settings unchanged"), "{}", stderr(&o));
    // The agent session went on.
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
}

#[test]
fn vault_set_wrong_password_changes_nothing() {
    let e = Env::new("vset-wrong");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    let before = std::fs::read(e.vault()).unwrap();
    let o = e.run("a", &["--password-stdin", "vault", "set", "--idle", "2m"], &["not the password"]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(!stderr(&o).contains("not the password"));
    assert_eq!(std::fs::read(e.vault()).unwrap(), before);
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("idle lock 10m\n"), "{s}");
}

#[test]
fn vault_set_bounds() {
    let e = Env::new("vset-bounds");
    e.init();
    let before = std::fs::read(e.vault()).unwrap();
    // Refused by the argument check, before any password prompt (no stdin).
    for args in [
        &["--idle", "30s"][..],
        &["--idle", "25h"],
        &["--idle", "ten"],
        &["--clipboard-clear", "0"],
        &["--clipboard-clear", "3601"],
        &["--clipboard-clear", "soon"],
        &[],
    ] {
        let mut all = vec!["vault", "set"];
        all.extend_from_slice(args);
        let o = e.run("a", &all, &[]);
        assert_eq!(code(&o), 2, "{args:?}: {}", stderr(&o));
    }
    assert_eq!(std::fs::read(e.vault()).unwrap(), before);

    // Without the agent: no settings line beyond "unlock to see them".
    assert!(e.ok("a", &["status"], &[]).contains("Vault settings:  unlock to see them\n"));
    e.ok("a", &["--password-stdin", "vault", "set", "--idle", "2m", "--clipboard-clear", "45"], &[PW]);
    let _g = unlocked(&e);
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("idle lock 2m\n"), "{s}");
    assert!(s.contains("Vault settings:  idle lock 2m, clipboard clear 45s\n"), "{s}");
    // The vault named as an argument; `default` returns to the default.
    e.ok("a", &["--password-stdin", "vault", "set", "personal", "--idle", "default"], &[PW]);
    let s = e.ok("a", &["status"], &[]);
    assert!(s.contains("running, 1 vault(s) unlocked, idle lock 10m\n"), "{s}");
    assert!(s.contains("Vault settings:  idle lock 10m (default), clipboard clear 45s\n"), "{s}");
    e.ok("a", &["--password-stdin", "vault", "set", "--clipboard-clear", "default"], &[PW]);
    assert!(e.ok("a", &["status"], &[]).contains("clipboard clear 30s (default)\n"));
}

#[test]
fn status_without_vault_has_no_settings_line() {
    let e = Env::new("vset-none");
    assert!(!e.ok("a", &["status"], &[]).contains("Vault settings"));
}

#[test]
fn passwd_keeps_agent_session() {
    let e = Env::new("passwd-agent");
    e.init();
    add_login(&e, "a", "Site", "pw-1");
    let _g = unlocked(&e);
    // Direct mode even with the agent: no stdin means no password.
    assert_ne!(code(&e.run("a", &["passwd"], &[])), 0);
    e.ok("a", &["--password-stdin", "passwd"], &[PW, "a whole new passphrase"]);
    assert_eq!(e.ok("a", &["get", "site"], &[]).trim(), "pw-1");
    let new = e.ok("a", &["--no-agent", "--password-stdin", "get", "site"], &["a whole new passphrase"]);
    assert_eq!(new.trim(), "pw-1");
    assert_eq!(code(&e.run("a", &["--no-agent", "--password-stdin", "get", "site"], &[PW])), 3);
}

// ----- umay browser pair | list | remove -----

/// A stand-in for the browser extension: a P-256 key that asks the agent of
/// device "a" to pair.
struct FakeBrowser {
    client: umay_agent::client::Client,
    public_key: Vec<u8>,
}

impl FakeBrowser {
    fn new(e: &Env, seed: u8) -> Self {
        use umay_agent::client::Client;
        let key = p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap();
        let public_key = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let launcher =
            umay_app::agent::AgentLauncher { exe: PathBuf::from(env!("CARGO_BIN_EXE_umay")), file_store: true };
        let client = Client::connect(&e.root.join("state-a"), &launcher.build()).unwrap();
        Self { client, public_key }
    }

    /// Asks to pair; returns the code the browser shows.
    fn request(&mut self, label: &str) -> String {
        use umay_agent::proto::{Request, Response};
        let r = self.client.call(&Request::PairRequest { public_key: self.public_key.clone(), label: label.into() });
        match r.unwrap() {
            Response::PairCode { code } => code,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn poll(&mut self) -> umay_agent::proto::PairState {
        use umay_agent::proto::{Request, Response};
        match self.client.call(&Request::PairPoll { public_key: self.public_key.clone() }).unwrap() {
            Response::PairState(s) => s,
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn browser_pair_with_matching_code() {
    let e = Env::new("br-pair");
    e.init();
    let _g = unlocked(&e);
    let mut b = FakeBrowser::new(&e, 7);
    let pin = b.request("Firefox on laptop");
    let typed = format!("{} {}", &pin[..3], &pin[3..]);
    let o = e.run("a", &["browser", "pair"], &[&typed]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("Browser (as it names itself): Firefox on laptop"), "{out}");
    assert!(out.contains("Connected."), "{out}");
    assert!(matches!(b.poll(), umay_agent::proto::PairState::Paired { .. }));
    let list = e.ok("a", &["browser", "list"], &[]);
    assert!(list.contains("Firefox on laptop"), "{list}");
    // 32 hex id, then the label, then a UTC date.
    let line = list.lines().next().unwrap();
    let id = line.split_whitespace().next().unwrap();
    assert!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()), "{line}");
    assert!(line.contains("UTC"), "{line}");
}

#[test]
fn browser_pair_wrong_code_rejects() {
    let e = Env::new("br-wrong");
    e.init();
    let _g = unlocked(&e);
    let mut b = FakeBrowser::new(&e, 8);
    let pin = b.request("Chrome");
    let wrong = if pin == "000000" { "111111" } else { "000000" };
    let o = e.run("a", &["browser", "pair"], &[wrong]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("The codes differ; the browser was not connected."), "{}", stderr(&o));
    assert_eq!(b.poll(), umay_agent::proto::PairState::Rejected);
    assert!(e.ok("a", &["browser", "list"], &[]).contains("No paired browsers."));
}

#[test]
fn browser_pair_non_digits_or_empty_rejects_the_pending_request() {
    for (tag, typed) in [("br-junk", "abc"), ("br-empty", "")] {
        let e = Env::new(tag);
        e.init();
        let _g = unlocked(&e);
        let mut b = FakeBrowser::new(&e, 9);
        b.request("Edge");
        let o = e.run("a", &["browser", "pair"], &[typed]);
        assert_eq!(code(&o), 1, "{tag}");
        assert_eq!(b.poll(), umay_agent::proto::PairState::Rejected, "{tag}");
    }
}

#[test]
fn browser_pair_nothing_pending() {
    let e = Env::new("br-none");
    e.init();
    let _g = unlocked(&e);
    let o = e.run("a", &["browser", "pair"], &["123456"]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("No browser is waiting to connect."), "{}", stderr(&o));
}

#[test]
fn browser_pair_without_agent() {
    let e = Env::new("br-noagent");
    e.init();
    let o = e.run("a", &["browser", "pair"], &["123456"]);
    assert_eq!(code(&o), 1);
    assert!(
        stderr(&o).contains(
            "The Umay agent is not running. Run `umay unlock` or open the Umay app, then start pairing in the browser again."
        ),
        "{}",
        stderr(&o)
    );
}

#[test]
fn browser_list_and_remove_by_prefix() {
    let e = Env::new("br-rm");
    e.init();
    let _g = unlocked(&e);
    let mut b = FakeBrowser::new(&e, 10);
    let pin = b.request("Brave");
    e.ok("a", &["browser", "pair"], &[&pin]);
    let list = e.ok("a", &["browser", "list"], &[]);
    let id = list.split_whitespace().next().unwrap().to_owned();
    // Too short a prefix is refused and removes nothing.
    let o = e.run("a", &["browser", "remove", &id[..3]], &[]);
    assert_eq!(code(&o), 1);
    assert!(e.ok("a", &["browser", "list"], &[]).contains("Brave"));
    let out = e.ok("a", &["browser", "remove", &id[..6].to_uppercase()], &[]);
    assert!(out.contains("Removed"), "{out}");
    assert!(e.ok("a", &["browser", "list"], &[]).contains("No paired browsers."));
}

#[test]
fn browser_remove_unknown() {
    let e = Env::new("br-rm-unknown");
    e.init();
    let o = e.run("a", &["browser", "remove", "deadbeef"], &[]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("no paired browser"), "{}", stderr(&o));
}

#[test]
fn browser_list_escapes_label_controls() {
    let e = Env::new("br-esc");
    e.init();
    // Written straight into the local state, as a lenient vault layer allows.
    let state = e.root.join("state-a");
    umay_vault::local::LocalState::update(&state, |s| {
        s.pair_extension(vec![4; 65], "a\u{1b}[31mb\u{202e}c".into(), 1_700_000_000).map(|_| ())
    })
    .unwrap();
    let list = e.ok("a", &["browser", "list"], &[]);
    assert!(!list.contains('\u{1b}') && !list.contains('\u{202e}'), "{list:?}");
    assert!(list.contains("\\u{1b}"), "{list}");
}

#[test]
fn version_shows_psl() {
    let o = Command::new(env!("CARGO_BIN_EXE_umay")).arg("--version").output().unwrap();
    assert!(o.status.success());
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains(&format!("public suffix list: psl {}", umay_agent::urlmatch::PSL_VERSION)), "{out}");
    assert!(out.starts_with("umay "), "{out}");
    let o = Command::new(env!("CARGO_BIN_EXE_umay")).arg("-V").output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("umay "));
}

#[test]
fn browser_pair_reports_a_replaced_request() {
    use std::io::{BufRead, Write};
    let e = Env::new("br-race");
    e.init();
    let _g = unlocked(&e);
    let mut first = FakeBrowser::new(&e, 11);
    let old_pin = first.request("First");
    let mut child = Command::new(env!("CARGO_BIN_EXE_umay"))
        .args(["browser", "pair"])
        .env("UMAY_STATE_DIR", e.root.join("state-a"))
        .env("UMAY_SECRET_STORE", "file")
        .env("UMAY_INSECURE_TEST_KDF", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // `pair` has read PairPending once it prints the label.
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert!(line.contains("First"), "{line}");
    let mut second = FakeBrowser::new(&e, 12);
    let new_pin = second.request("Second");
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{old_pin}").unwrap();
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 1);
    let err = stderr(&o);
    if old_pin == new_pin {
        // Same code by chance: the confirm names the second request.
        return;
    }
    assert!(err.contains("The pending request changed"), "{err}");
    assert_eq!(second.poll(), umay_agent::proto::PairState::Pending);
    assert!(e.ok("a", &["browser", "list"], &[]).contains("No paired browsers."));
}

#[test]
fn browser_pair_reports_a_timed_out_request() {
    use std::io::{BufRead, Write};
    let e = Env::new("br-timeout");
    e.init();
    let _g = unlocked(&e);
    let mut browser = FakeBrowser::new(&e, 13);
    let pin = browser.request("Slow");
    let mut child = Command::new(env!("CARGO_BIN_EXE_umay"))
        .args(["browser", "pair"])
        .env("UMAY_STATE_DIR", e.root.join("state-a"))
        .env("UMAY_SECRET_STORE", "file")
        .env("UMAY_INSECURE_TEST_KDF", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert!(line.contains("Slow"), "{line}");
    // Another client rejects the request while the user is still typing:
    // nothing is pending any more, as after the agent's time-to-live.
    let r = browser.client.call(&umay_agent::proto::Request::PairConfirm { code: pin.clone(), accept: false });
    assert!(matches!(r, Ok(umay_agent::proto::Response::Ok)), "{r:?}");
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{pin}").unwrap();
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("The request timed out"), "{}", stderr(&o));
}

#[test]
fn browser_remove_ambiguous_and_non_hex_prefix_change_nothing() {
    let e = Env::new("br-rm-amb");
    e.init();
    let state = e.root.join("state-a");
    // Two ids sharing the first 4 hex digits ("abcd").
    umay_vault::local::LocalState::update(&state, |s| {
        for (n, last) in [(1u8, 1u8), (2, 2)] {
            let mut id = [0u8; 16];
            id[0] = 0xab;
            id[1] = 0xcd;
            id[15] = last;
            s.paired_extensions.push(umay_vault::local::PairedExtension {
                id,
                public_key: vec![3 + n; 65],
                label: format!("Browser {n}"),
                paired_at: 1_700_000_000,
                extra: std::collections::BTreeMap::default(),
            });
        }
        Ok::<(), umay_vault::local::LocalStateError>(())
    })
    .unwrap();
    let before = e.ok("a", &["browser", "list"], &[]);
    assert_eq!(before.lines().count(), 2);
    for bad in ["zzzz", "12g4", "0000-"] {
        let o = e.run("a", &["browser", "remove", bad], &[]);
        assert_eq!(code(&o), 1, "{bad}");
    }
    let o = e.run("a", &["browser", "remove", "abcd"], &[]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("more than one"), "{}", stderr(&o));
    assert_eq!(e.ok("a", &["browser", "list"], &[]), before);
}

// ----- umay browser install | uninstall -----
//
// Unix only: on Windows `install` writes real `HKEY_CURRENT_USER` keys (the
// registry code has its own tests in `umay-sys`, run under Wine and in CI).

/// A temporary home for `umay browser install|uninstall`.
#[cfg(unix)]
struct BrowserHome {
    e: Env,
    home: PathBuf,
}

#[cfg(unix)]
impl BrowserHome {
    fn new(tag: &str) -> Self {
        let e = Env::new(tag);
        let home = e.root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        Self { e, home }
    }

    fn manifest_env(&self) -> umay_app::native::manifest::Env {
        umay_app::native::manifest::Env {
            home: self.home.clone(),
            xdg_config_home: None,
            local_app_data: None,
            app_data: None,
            state_dir: self.e.root.join("state-a"),
        }
    }

    fn placements(&self) -> Vec<umay_app::native::manifest::Placement> {
        umay_app::native::manifest::placements(&self.manifest_env())
    }

    fn placement(&self, t: umay_app::native::manifest::Target) -> umay_app::native::manifest::Placement {
        self.placements().into_iter().find(|p| p.target == t).unwrap()
    }

    /// Runs `exe browser <args>` with this home and no `XDG_CONFIG_HOME`.
    fn run_exe(&self, exe: &Path, args: &[&str]) -> Output {
        // A freshly copied binary can fail with ETXTBSY for a moment: another
        // test thread's fork may still hold the copy's write descriptor
        // until its exec. Retry briefly instead of failing.
        let mut tries = 0;
        loop {
            let run = Command::new(exe)
                .arg("browser")
                .args(args)
                .env("HOME", &self.home)
                .env_remove("XDG_CONFIG_HOME")
                .env("UMAY_STATE_DIR", self.e.root.join("state-a"))
                .env("UMAY_SECRET_STORE", "file")
                .env("UMAY_INSECURE_TEST_KDF", "1")
                .stdin(Stdio::null())
                .output();
            match run {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => return other.unwrap(),
            }
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run_exe(Path::new(env!("CARGO_BIN_EXE_umay")), args);
        assert!(o.status.success(), "umay browser {args:?} failed: {}", stderr(&o));
        String::from_utf8(o.stdout).unwrap()
    }
}

#[cfg(unix)]
fn manifest_at(p: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[cfg(unix)]
fn test_exe() -> PathBuf {
    std::fs::canonicalize(env!("CARGO_BIN_EXE_umay")).unwrap()
}

#[cfg(unix)]
#[test]
fn install_writes_for_found_browsers() {
    use umay_app::native::manifest::Target;
    let h = BrowserHome::new("binstall");
    for t in [Target::Chromium, Target::Firefox] {
        std::fs::create_dir_all(h.placement(t).browser_dir).unwrap();
    }
    let out = h.ok(&["install"]);
    assert_eq!(
        out,
        "skipped Chrome (not found)\ninstalled for Chromium\nskipped Edge (not found)\nskipped Brave (not found)\n\
         installed for Firefox\n"
    );
    let exe = test_exe();
    let chromium = manifest_at(&h.placement(Target::Chromium).manifest_path);
    assert_eq!(chromium["name"], "app.umay.host");
    assert_eq!(chromium["path"], exe.to_str().unwrap());
    assert_eq!(chromium["type"], "stdio");
    // Release id first, then the dev id (this is a debug build).
    assert_eq!(chromium["allowed_origins"][0], "chrome-extension://jnmklgpnhaljblibafclkinjpahlcopf/");
    assert_eq!(chromium["allowed_origins"][1], "chrome-extension://aljpbahmalfagloehhkmmemiiheimkmo/");
    let firefox = manifest_at(&h.placement(Target::Firefox).manifest_path);
    assert_eq!(firefox["path"], exe.to_str().unwrap());
    assert_eq!(firefox["allowed_extensions"][0], "{00a20166-701a-4a32-8558-067bea4cf43a}");
    for t in [Target::Chrome, Target::Edge, Target::Brave] {
        assert!(!h.placement(t).browser_dir.exists(), "{t:?} must not be created");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn install_writes_linux_paths() {
    let h = BrowserHome::new("binstalllinux");
    std::fs::create_dir_all(h.home.join(".config/chromium")).unwrap();
    std::fs::create_dir_all(h.home.join(".mozilla")).unwrap();
    h.ok(&["install"]);
    assert!(h.home.join(".config/chromium/NativeMessagingHosts/app.umay.host.json").is_file());
    assert!(h.home.join(".mozilla/native-messaging-hosts/app.umay.host.json").is_file());
}

/// Firefox with only the XDG layout (`~/.config/mozilla`, as recent Firefox
/// creates it) is found; both manifest locations are written and removed,
/// each reported once.
#[cfg(target_os = "linux")]
#[test]
fn install_finds_xdg_only_firefox() {
    let h = BrowserHome::new("bxdgff");
    std::fs::create_dir_all(h.home.join(".config/mozilla/firefox")).unwrap();
    let out = h.ok(&["install"]);
    assert_eq!(out.matches("installed for Firefox").count(), 1, "{out}");
    assert!(!out.contains("skipped Firefox"), "{out}");
    let legacy = h.home.join(".mozilla/native-messaging-hosts/app.umay.host.json");
    let xdg = h.home.join(".config/mozilla/native-messaging-hosts/app.umay.host.json");
    for m in [&legacy, &xdg] {
        assert_eq!(manifest_at(m)["allowed_extensions"][0], "{00a20166-701a-4a32-8558-067bea4cf43a}", "{m:?}");
        assert_eq!(manifest_at(m)["path"], test_exe().to_str().unwrap());
    }
    assert_eq!(h.ok(&["uninstall"]), "removed for Firefox\n");
    assert!(!legacy.exists() && !xdg.exists());
    // The profile directory stays.
    assert!(h.home.join(".config/mozilla/firefox").is_dir());
}

#[cfg(unix)]
#[test]
fn install_is_idempotent() {
    use umay_app::native::manifest::Target;
    let h = BrowserHome::new("bidem");
    std::fs::create_dir_all(h.placement(Target::Chrome).browser_dir).unwrap();
    let first = h.ok(&["install"]);
    let path = h.placement(Target::Chrome).manifest_path;
    let bytes = std::fs::read(&path).unwrap();
    let second = h.ok(&["install"]);
    assert_eq!(first, second);
    assert!(second.contains("installed for Chrome"), "{second}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // No temporary files left next to the manifest.
    let names: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["app.umay.host.json"]);
}

#[cfg(unix)]
#[test]
fn install_from_other_binary_repoints() {
    use umay_app::native::manifest::Target;
    let h = BrowserHome::new("brepoint");
    std::fs::create_dir_all(h.placement(Target::Brave).browser_dir).unwrap();
    h.ok(&["install"]);
    let path = h.placement(Target::Brave).manifest_path;
    assert_eq!(manifest_at(&path)["path"], test_exe().to_str().unwrap());
    let other_dir = h.e.root.join("other place ü");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other = other_dir.join("umay");
    std::fs::copy(env!("CARGO_BIN_EXE_umay"), &other).unwrap();
    let o = h.run_exe(&other, &["install"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let other = std::fs::canonicalize(&other).unwrap();
    assert_eq!(manifest_at(&path)["path"], other.to_str().unwrap());
}

#[cfg(unix)]
#[test]
fn install_skips_missing_browsers() {
    let h = BrowserHome::new("bnone");
    let out = h.ok(&["install"]);
    assert_eq!(
        out,
        "skipped Chrome (not found)\nskipped Chromium (not found)\nskipped Edge (not found)\nskipped Brave (not \
         found)\nskipped Firefox (not found)\n"
    );
    for p in h.placements() {
        assert!(!p.manifest_path.exists());
        assert!(!p.browser_dir.exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn install_notes_flatpak() {
    let h = BrowserHome::new("bflatpak");
    let out = h.ok(&["install"]);
    assert!(!out.contains("Flatpak"), "{out}");
    for d in [".var/app/org.mozilla.firefox", ".var/app/com.google.Chrome", "snap/firefox"] {
        let h = BrowserHome::new("bflatpak1");
        std::fs::create_dir_all(h.home.join(d)).unwrap();
        let out = h.ok(&["install"]);
        assert!(out.contains("Flatpak and Snap browsers are not supported yet."), "{d}: {out}");
        assert!(out.contains(h.home.join(d).to_str().unwrap()), "{d}: {out}");
    }
}

#[cfg(unix)]
#[test]
fn uninstall_removes_only_ours() {
    use umay_app::native::manifest::Target;
    let h = BrowserHome::new("buninst");
    for t in [Target::Chrome, Target::Firefox] {
        std::fs::create_dir_all(h.placement(t).browser_dir).unwrap();
    }
    h.ok(&["install"]);
    let chrome = h.placement(Target::Chrome).manifest_path;
    let foreign = chrome.with_file_name("other.host.json");
    std::fs::write(&foreign, "{}").unwrap();
    let out = h.ok(&["uninstall"]);
    assert_eq!(out, "removed for Chrome\nremoved for Firefox\n");
    assert!(!chrome.exists());
    assert!(!h.placement(Target::Firefox).manifest_path.exists());
    assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "{}");
    // Browser directories stay.
    assert!(h.placement(Target::Chrome).browser_dir.is_dir());
    assert_eq!(h.ok(&["uninstall"]), "Browser support was not installed.\n");
}

#[cfg(unix)]
#[test]
fn uninstall_when_not_installed() {
    let h = BrowserHome::new("bunnone");
    let o = h.run_exe(Path::new(env!("CARGO_BIN_EXE_umay")), &["uninstall"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "Browser support was not installed.\n");
}

#[cfg(unix)]
#[test]
fn install_failure_for_one_browser_still_installs_the_others() {
    use umay_app::native::manifest::Target;
    let h = BrowserHome::new("bfail");
    for t in [Target::Chrome, Target::Firefox] {
        std::fs::create_dir_all(h.placement(t).browser_dir).unwrap();
    }
    // A file where Chrome's manifest directory should be.
    std::fs::write(h.placement(Target::Chrome).manifest_path.parent().unwrap(), "x").unwrap();
    let o = h.run_exe(Path::new(env!("CARGO_BIN_EXE_umay")), &["install"]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("could not install for Chrome"), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("installed for Firefox"));
    assert!(h.placement(Target::Firefox).manifest_path.is_file());
}
