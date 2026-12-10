//! End-to-end tests of the native messaging host: `umay` started the way a
//! browser starts it, talking length-prefixed JSON on stdin/stdout to a real
//! agent (test KDF build, file secret store).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use umay_agent::client::Client;
use umay_agent::proto::{ExtOp, Request, Response};
use umay_app::native::frame::{MAX_IN, MAX_OUT};
use umay_app::native::ids::{CHROMIUM_DEV_ID, FIREFOX_IDS};
use umay_app::native::msg::{b64_decode, b64_encode};
use umay_vault::model::ItemId;

mod common;

use common::{AgentGuard, Env, PW, add_login, run_with, unlocked};

/// Exit statuses of `umay` (`crates/umay-cli/src/error.rs`).
mod exit {
    pub const USAGE: i32 = 2;
    pub const REFUSED: i32 = 4;
}

const WAIT: Duration = Duration::from_secs(30);
const BREAKAWAY_TEXT: &str =
    "This browser does not allow Umay to clear the clipboard later, so copying is turned off here.";
const VERSION_MISMATCH_TEXT: &str =
    "Umay was updated or installed twice: run Install browser support again from the Umay app";

fn chromium_origin() -> String {
    format!("chrome-extension://{CHROMIUM_DEV_ID}/")
}

/// A running host process and a reader thread for its frames.
struct Host {
    child: Child,
    stdin: Option<ChildStdin>,
    /// `Some(frame body)` per frame, `None` once stdout ends.
    frames: mpsc::Receiver<Option<Vec<u8>>>,
    stderr: mpsc::Receiver<Vec<u8>>,
}

impl Host {
    fn spawn(state: &Path, argv: &[&str], remove_env: &[&str], set_env: &[(&str, &Path)]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_umay"));
        cmd.args(argv)
            .env("UMAY_STATE_DIR", state)
            .env("UMAY_INSECURE_TEST_KDF", "1")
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
        let mut out = child.stdout.take().unwrap();
        let (tx, frames) = mpsc::channel();
        std::thread::spawn(move || {
            loop {
                let mut len = [0u8; 4];
                if out.read_exact(&mut len).is_err() {
                    let _ = tx.send(None);
                    return;
                }
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                if out.read_exact(&mut body).is_err() {
                    let _ = tx.send(None);
                    return;
                }
                if tx.send(Some(body)).is_err() {
                    return;
                }
            }
        });
        let mut err = child.stderr.take().unwrap();
        let (etx, stderr) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            let _ = etx.send(buf);
        });
        let stdin = child.stdin.take();
        Self { child, stdin, frames, stderr }
    }

    /// The host for device "a" of `e`, launched like Chromium does.
    fn chromium(e: &Env) -> Self {
        Self::spawn(&e.root.join("state-a"), &[&chromium_origin()], &[], &[])
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        // The host may already have exited (tests of refusals).
        let _ = self.stdin.as_mut().unwrap().write_all(bytes);
        let _ = self.stdin.as_mut().unwrap().flush();
    }

    fn send(&mut self, v: &Value) {
        let body = serde_json::to_vec(v).unwrap();
        let mut f = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        f.extend_from_slice(&body);
        self.send_raw(&f);
    }

    /// The next frame body, or `None` if stdout ended.
    fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.frames.recv_timeout(WAIT).expect("the host neither answered nor exited")
    }

    fn recv(&mut self) -> Value {
        let body = self.recv_raw().expect("the host exited instead of answering");
        serde_json::from_slice(&body).unwrap()
    }

    fn ask(&mut self, v: &Value) -> Value {
        self.send(v);
        self.recv()
    }

    /// Closes stdin and waits for the exit status (and stderr).
    fn finish(mut self) -> (ExitStatus, String) {
        drop(self.stdin.take());
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                let err = self.stderr.recv_timeout(WAIT).unwrap_or_default();
                return (st, String::from_utf8_lossy(&err).into_owned());
            }
            assert!(Instant::now() < deadline, "the host did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn error_code(v: &Value) -> &str {
    assert_eq!(v["type"], "error", "{v}");
    v["code"].as_str().unwrap()
}

/// The extension's key.
fn ext_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

fn public_b64(sk: &SigningKey) -> String {
    b64_encode(sk.verifying_key().to_sec1_point(false).as_bytes())
}

fn agent_client(e: &Env) -> Client {
    let launcher = umay_app::agent::AgentLauncher { exe: PathBuf::from(env!("CARGO_BIN_EXE_umay")), file_store: true };
    Client::connect(&e.root.join("state-a"), &launcher.build()).unwrap()
}

/// Pairs `sk` through the host, confirming as the app would; returns the key id.
fn pair(h: &mut Host, e: &Env, sk: &SigningKey) -> String {
    let r = h.ask(&json!({"type": "pair_request", "public_key": public_b64(sk), "label": "Test browser"}));
    assert_eq!(r["type"], "pair_code", "{r}");
    let code = r["code"].as_str().unwrap().to_owned();
    let r = h.ask(&json!({"type": "pair_poll", "public_key": public_b64(sk)}));
    assert_eq!((r["type"].as_str(), r["state"].as_str()), (Some("pair_state"), Some("pending")), "{r}");
    assert!(agent_client(e).call(&Request::PairConfirm { code, accept: true }).is_ok());
    let r = h.ask(&json!({"type": "pair_poll", "public_key": public_b64(sk)}));
    assert_eq!(r["state"], "paired", "{r}");
    let key_id = r["key_id"].as_str().unwrap().to_owned();
    assert!(key_id.len() == 32 && key_id.bytes().all(|b| b.is_ascii_hexdigit()), "{key_id}");
    key_id
}

fn challenge(h: &mut Host) -> [u8; 32] {
    let r = h.ask(&json!({"type": "challenge"}));
    assert_eq!(r["type"], "challenge", "{r}");
    b64_decode(r["nonce"].as_str().unwrap()).unwrap().try_into().unwrap()
}

fn sign(sk: &SigningKey, nonce: &[u8; 32], origin: &str, op: &ExtOp) -> String {
    use p256::ecdsa::signature::Signer;
    let sig: p256::ecdsa::Signature = sk.sign(&umay_agent::extsig::signed_message(nonce, origin, op));
    b64_encode(&sig.to_bytes())
}

fn unhex16(s: &str) -> [u8; 16] {
    let v: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    v.try_into().unwrap()
}

fn matches_msg(sk: &SigningKey, nonce: &[u8; 32], origin: &str, key_id: &str, url: &str) -> Value {
    let sig = sign(sk, nonce, origin, &ExtOp::Matches { url: url.into() });
    json!({"type": "matches", "key_id": key_id, "signature": sig, "url": url})
}

/// Challenge, then a signed `matches` for `url` over `origin`.
fn signed_matches(h: &mut Host, sk: &SigningKey, origin: &str, key_id: &str, url: &str) -> Value {
    let nonce = challenge(h);
    h.ask(&matches_msg(sk, &nonce, origin, key_id, url))
}

/// Device "a" with a vault, one login for example.com and the agent unlocked.
fn ready(e: &Env) -> AgentGuard<'_> {
    e.init();
    add_login(e, "a", "Site", "pw-secret-1");
    unlocked(e)
}

#[test]
fn host_refuses_unknown_caller() {
    let e = Env::new("nh-unknown");
    let _g = ready(&e);
    let state = e.root.join("state-a");
    // A pairing request from a valid host is waiting for the user.
    let mut valid = Host::chromium(&e);
    let r = valid.ask(&json!({"type": "pair_request", "public_key": public_b64(&ext_key(7)), "label": "Test browser"}));
    let code = r["code"].as_str().unwrap().to_owned();
    let other = format!("chrome-extension://{}/", "a".repeat(32));
    for (argv, want) in [
        (vec![other.as_str()], exit::USAGE),
        (vec!["/x/app.umay.host.json", "{11111111-1111-1111-1111-111111111111}"], exit::USAGE),
        (vec!["__native-host", other.as_str()], exit::REFUSED),
    ] {
        let mut h = Host::spawn(&state, &argv, &[], &[]);
        // Relayed, this would replace the pending request.
        h.send(&json!({"type": "pair_request", "public_key": public_b64(&ext_key(8)), "label": "evil"}));
        assert_eq!(h.recv_raw(), None, "{argv:?}: no frame");
        let (st, _) = h.finish();
        assert_eq!(st.code(), Some(want), "{argv:?}");
    }
    let Ok(Response::PairPendingInfo(Some((pending, label)))) = agent_client(&e).call(&Request::PairPending) else {
        panic!()
    };
    assert_eq!((pending, label.as_str()), (code, "Test browser"));
}

#[test]
fn host_test_kdf_guard() {
    let e = Env::new("nh-guard");
    let mut h = Host::spawn(&e.root.join("state-a"), &[&chromium_origin()], &["UMAY_INSECURE_TEST_KDF"], &[]);
    let r = h.recv();
    assert_eq!(error_code(&r), "internal");
    assert!(r["message"].as_str().unwrap().contains("insecure test key-derivation floor"), "{r}");
    assert_eq!(h.recv_raw(), None);
    let (st, _) = h.finish();
    assert!(!st.success());
}

#[test]
fn pair_through_host() {
    let e = Env::new("nh-pair");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    pair(&mut h, &e, &ext_key(7));
    let (st, _) = h.finish();
    assert!(st.success());
}

#[test]
fn signed_matches_through_host() {
    let e = Env::new("nh-match");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://example.com/login");
    assert_eq!((r["type"].as_str(), r["truncated"].as_bool()), (Some("matches"), Some(false)), "{r}");
    let m = r["matches"].as_array().unwrap();
    assert_eq!(m.len(), 1, "{r}");
    assert_eq!((m[0]["title"].as_str(), m[0]["username"].as_str()), (Some("Site"), Some("me")));
    assert_eq!((m[0]["vault_name"].as_str(), m[0]["has_totp"].as_bool()), (Some("personal"), Some(false)));
    assert!(matches!(m[0]["strength"].as_str(), Some("exact" | "host" | "domain")), "{r}");
    // Another page: nothing.
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://other.org/");
    assert_eq!(r["matches"].as_array().unwrap().len(), 0, "{r}");
}

#[test]
fn signed_fill_through_host() {
    let e = Env::new("nh-fill");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://example.com/login");
    let (vault_id, item_id) = (
        r["matches"][0]["vault_id"].as_str().unwrap().to_owned(),
        r["matches"][0]["item_id"].as_str().unwrap().to_owned(),
    );
    let url = "https://example.com/login";
    let op = ExtOp::Fill {
        vault_id: unhex16(&vault_id),
        item_id: ItemId(unhex16(&item_id)),
        url: url.into(),
        allow_http: false,
    };
    let nonce = challenge(&mut h);
    let r = h.ask(&json!({
        "type": "fill", "key_id": key_id, "signature": sign(&sk, &nonce, &chromium_origin(), &op),
        "vault_id": vault_id, "item_id": item_id, "url": url, "allow_http": false,
    }));
    assert_eq!(r["type"], "credential", "{}", r["type"]);
    assert_eq!((r["username"].as_str(), r["password"].as_str()), (Some("me"), Some("pw-secret-1")));
    // An unknown item: not_found, and the host goes on.
    let other = "00".repeat(16);
    let op = ExtOp::Fill { vault_id: unhex16(&vault_id), item_id: ItemId([0; 16]), url: url.into(), allow_http: false };
    let nonce = challenge(&mut h);
    let r = h.ask(&json!({
        "type": "fill", "key_id": key_id, "signature": sign(&sk, &nonce, &chromium_origin(), &op),
        "vault_id": vault_id, "item_id": other, "url": url, "allow_http": false,
    }));
    assert_eq!(error_code(&r), "not_found");
    let (st, stderr) = h.finish();
    assert!(st.success());
    assert!(!stderr.contains("pw-secret-1"), "{stderr}");
}

#[test]
fn firefox_caller_signs_its_own_id() {
    let e = Env::new("nh-firefox");
    let _g = ready(&e);
    let manifest = e.root.join("app.umay.host.json");
    let mut h = Host::spawn(&e.root.join("state-a"), &[manifest.to_str().unwrap(), FIREFOX_IDS[0]], &[], &[]);
    let sk = ext_key(9);
    let key_id = pair(&mut h, &e, &sk);
    let r = signed_matches(&mut h, &sk, FIREFOX_IDS[0], &key_id, "https://example.com/");
    assert_eq!(r["matches"].as_array().unwrap().len(), 1, "{r}");
    // Signed for the Chromium id: the host signs as Firefox, so it fails.
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://example.com/");
    assert_eq!(error_code(&r), "not_paired");
    // The host goes on.
    let r = signed_matches(&mut h, &sk, FIREFOX_IDS[0], &key_id, "https://example.com/");
    assert_eq!(r["type"], "matches", "{r}");
}

#[test]
fn hidden_subcommand_runs_the_host() {
    let e = Env::new("nh-sub");
    let _g = ready(&e);
    let mut h = Host::spawn(&e.root.join("state-a"), &["__native-host", &chromium_origin()], &[], &[]);
    let sk = ext_key(3);
    let key_id = pair(&mut h, &e, &sk);
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://example.com/");
    assert_eq!(r["matches"].as_array().unwrap().len(), 1, "{r}");
}

#[test]
fn matches_without_challenge_not_paired() {
    let e = Env::new("nh-nochal");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let r = h.ask(&matches_msg(&sk, &[0; 32], &chromium_origin(), &key_id, "https://example.com/"));
    assert_eq!(error_code(&r), "not_paired");
    // A used challenge is gone too.
    let nonce = challenge(&mut h);
    let msg = matches_msg(&sk, &nonce, &chromium_origin(), &key_id, "https://example.com/");
    assert_eq!(h.ask(&msg)["type"], "matches");
    assert_eq!(error_code(&h.ask(&msg)), "not_paired");
}

#[test]
fn challenge_dropped_by_other_message() {
    let e = Env::new("nh-drop");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let nonce = challenge(&mut h);
    let r = h.ask(&json!({"type": "pair_poll", "public_key": public_b64(&sk)}));
    assert_eq!(r["state"], "paired");
    let r = h.ask(&matches_msg(&sk, &nonce, &chromium_origin(), &key_id, "https://example.com/"));
    assert_eq!(error_code(&r), "not_paired");
}

#[test]
fn locked_when_agent_down() {
    let e = Env::new("nh-down");
    e.init();
    // Stops an agent should the host wrongly start one.
    let _g = AgentGuard(&e, "a");
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    assert_eq!(error_code(&h.ask(&json!({"type": "challenge"}))), "locked");
    let r = h.ask(&json!({"type": "pair_request", "public_key": public_b64(&sk), "label": "x"}));
    assert_eq!(error_code(&r), "locked");
    assert_eq!(error_code(&h.ask(&json!({"type": "pair_poll", "public_key": public_b64(&sk)}))), "locked");
    let (st, _) = h.finish();
    assert!(st.success());
    // The host never starts the agent.
    let status = e.ok("a", &["agent", "status"], &[]);
    assert!(status.contains("not running"), "{status}");
}

#[test]
fn locked_when_nothing_unlocked() {
    let e = Env::new("nh-nothing");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    e.ok("a", &["lock"], &[]);
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, "https://example.com/");
    assert_eq!(error_code(&r), "locked");
}

#[test]
fn agent_restart_between_messages() {
    let e = Env::new("nh-restart");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let url = "https://example.com/";
    assert_eq!(signed_matches(&mut h, &sk, &chromium_origin(), &key_id, url)["type"], "matches");
    // A challenge held while the agent stops.
    let nonce = challenge(&mut h);
    e.ok("a", &["agent", "stop"], &[]);
    let r = h.ask(&matches_msg(&sk, &nonce, &chromium_origin(), &key_id, url));
    assert_eq!(error_code(&r), "locked");
    assert_eq!(error_code(&h.ask(&json!({"type": "challenge"}))), "locked");
    e.ok("a", &["--password-stdin", "unlock"], &[PW]);
    let r = signed_matches(&mut h, &sk, &chromium_origin(), &key_id, url);
    assert_eq!(r["matches"].as_array().unwrap().len(), 1, "{r}");
}

#[test]
fn version_mismatch_reported() {
    let e = Env::new("nh-ver");
    e.init();
    let _g = AgentGuard(&e, "a");
    let state = e.root.join("state-a");
    // Starts an agent of another build; the unlock itself fails.
    let o = run_with(&state, &["--password-stdin", "unlock"], &[PW], &[], &[("UMAY_TEST_AGENT_BUILD", "other")]);
    assert!(!o.status.success());
    let mut h = Host::chromium(&e);
    let r = h.ask(&json!({"type": "challenge"}));
    assert_eq!(error_code(&r), "version_mismatch");
    assert_eq!(r["message"], VERSION_MISMATCH_TEXT);
    let r = h.ask(&json!({"type": "pair_poll", "public_key": public_b64(&ext_key(1))}));
    assert_eq!(error_code(&r), "version_mismatch");
    let (st, _) = h.finish();
    assert!(st.success());
    // The host never stops the agent.
    assert!(e.ok("a", &["status"], &[]).contains("another Umay build"));
}

#[test]
fn oversized_frame_ends_host() {
    let e = Env::new("nh-big");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let n = u32::try_from(MAX_IN + 1).unwrap();
    let mut f = n.to_le_bytes().to_vec();
    f.extend(std::iter::repeat_n(b' ', MAX_IN + 1));
    h.send_raw(&f);
    assert_eq!(h.recv_raw(), None);
    let (st, _) = h.finish();
    assert!(!st.success());
}

#[test]
fn malformed_frames_end_host() {
    let e = Env::new("nh-junk");
    let _g = ready(&e);
    for body in [
        &b"not json"[..],
        br#"["challenge"]"#,
        br#"{"type":"challenge"} {"type":"challenge"}"#,
        br#"{"type":"challenge","origin":"chrome-extension://x/"}"#,
        br#"{"type":"matches","key_id":"xyz","signature":"AA==","url":"https://example.com"}"#,
        b"\xff\xfe",
    ] {
        let mut h = Host::chromium(&e);
        let mut f = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        f.extend_from_slice(body);
        h.send_raw(&f);
        assert_eq!(h.recv_raw(), None, "{}", String::from_utf8_lossy(body));
        let (st, _) = h.finish();
        assert!(!st.success());
    }
}

#[test]
fn forbidden_types_end_host() {
    let e = Env::new("nh-forbid");
    let _g = ready(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let r = h.ask(&json!({"type": "pair_request", "public_key": public_b64(&sk), "label": "evil"}));
    let code = r["code"].as_str().unwrap().to_owned();
    for msg in [
        json!({"type": "pair_confirm", "code": code, "accept": true}),
        json!({"type": "pair_pending"}),
        json!({"type": "unlock", "password": "x"}),
        json!({"type": "stop"}),
    ] {
        let mut h2 = Host::chromium(&e);
        h2.send(&msg);
        assert_eq!(h2.recv_raw(), None, "{msg}");
        assert!(!h2.finish().0.success());
    }
    h.send(&json!({"type": "pair_confirm", "code": code, "accept": true}));
    assert_eq!(h.recv_raw(), None);
    assert!(!h.finish().0.success());
    // The pairing request is still waiting for the user; nothing was paired.
    let mut client = agent_client(&e);
    let Ok(Response::PairPendingInfo(Some((pending, label)))) = client.call(&Request::PairPending) else { panic!() };
    assert_eq!((pending, label.as_str()), (code, "evil"));
    let Ok(Response::PairedList(list)) = client.call(&Request::PairList) else { panic!() };
    assert!(list.is_empty());
    assert!(e.ok("a", &["status"], &[]).contains("running"));
}

#[test]
fn matches_reply_fits_frame_limit() {
    use std::fmt::Write as _;
    let e = Env::new("nh-limit");
    e.init();
    // 50 logins for the page, each with a 30 KiB title: about 1.5 MiB of
    // matches, more than one frame may carry.
    let mut csv = String::from("name,url,username,password,note\n");
    for i in 0..50 {
        writeln!(csv, "{i:02}{},https://example.com,user{i},pw{i},", "t".repeat(30 * 1024)).unwrap();
    }
    let path = e.root.join("many.csv");
    std::fs::write(&path, csv).unwrap();
    e.ok("a", &["--password-stdin", "import", path.to_str().unwrap()], &[PW]);
    let _g = unlocked(&e);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let nonce = challenge(&mut h);
    h.send(&matches_msg(&sk, &nonce, &chromium_origin(), &key_id, "https://example.com/"));
    let body = h.recv_raw().unwrap();
    assert!(body.len() <= MAX_OUT, "{}", body.len());
    let r: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((r["type"].as_str(), r["truncated"].as_bool()), (Some("matches"), Some(true)));
    let n = r["matches"].as_array().unwrap().len();
    assert!(n > 0 && n < 50, "{n}");
    // The host goes on after a truncated reply.
    assert_eq!(challenge(&mut h).len(), 32);
}

/// A signed `copy` of `field` for the matched login.
fn copy_msg(h: &mut Host, sk: &SigningKey, key_id: &str, field: &str, nonce: Option<[u8; 32]>) -> Value {
    let url = "https://example.com/login";
    let r = signed_matches(h, sk, &chromium_origin(), key_id, url);
    let vault_id = r["matches"][0]["vault_id"].as_str().unwrap().to_owned();
    let item_id = r["matches"][0]["item_id"].as_str().unwrap().to_owned();
    let copy_field = match field {
        "username" => umay_agent::proto::CopyField::Username,
        "password" => umay_agent::proto::CopyField::Password,
        "totp" => umay_agent::proto::CopyField::Totp,
        _ => unreachable!("unknown copy field {field}"),
    };
    let op = ExtOp::Copy {
        vault_id: unhex16(&vault_id),
        item_id: ItemId(unhex16(&item_id)),
        url: url.into(),
        allow_http: false,
        field: copy_field,
    };
    let nonce = nonce.unwrap_or_else(|| challenge(h));
    json!({
        "type": "copy", "key_id": key_id, "signature": sign(sk, &nonce, &chromium_origin(), &op),
        "vault_id": vault_id, "item_id": item_id, "url": url, "allow_http": false, "field": field,
    })
}

#[test]
fn copy_reply_has_no_value() {
    let e = Env::new("nh-copy");
    let _g = ready(&e);
    e.ok("a", &["--password-stdin", "vault", "set", "--clipboard-clear", "45"], &[PW]);
    let sink = e.root.join("sink");
    let mut h =
        Host::spawn(&e.root.join("state-a"), &[&chromium_origin()], &[], &[("UMAY_TEST_CLIPBOARD_SINK", &sink)]);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let msg = copy_msg(&mut h, &sk, &key_id, "password", None);
    h.send(&msg);
    let body = h.recv_raw().unwrap();
    let text = String::from_utf8(body).unwrap();
    for part in ["pw-secret-1", "pw-secret", "secret-1"] {
        assert!(!text.contains(part), "{text}");
    }
    let r: Value = serde_json::from_str(&text).unwrap();
    if cfg!(windows) && r["type"] == "error" {
        // cargo runs tests in a job object without BREAKAWAY_OK, so the
        // helper may not break away: the host must say so and copy nothing.
        assert_eq!(r, json!({"type": "error", "code": "copy_unavailable", "message": BREAKAWAY_TEXT}));
        assert!(!sink.exists(), "nothing was copied");
    } else {
        assert_eq!(r, json!({"type": "copied", "clear_secs": 45}));
        // The helper got exactly the value.
        assert_eq!(std::fs::read_to_string(&sink).unwrap(), "pw-secret-1");
    }
    // The challenge was spent; the host goes on.
    assert_eq!(error_code(&h.ask(&msg)), "not_paired");
    let (st, stderr) = h.finish();
    assert!(st.success());
    assert!(!stderr.contains("pw-secret"), "{stderr}");
}

#[test]
fn copy_without_challenge_not_paired() {
    let e = Env::new("nh-copy-nochal");
    let _g = ready(&e);
    let sink = e.root.join("sink");
    let mut h =
        Host::spawn(&e.root.join("state-a"), &[&chromium_origin()], &[], &[("UMAY_TEST_CLIPBOARD_SINK", &sink)]);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    // Signed over a nonce never issued; no challenge is held.
    let msg = copy_msg(&mut h, &sk, &key_id, "password", Some([0; 32]));
    assert_eq!(error_code(&h.ask(&msg)), "not_paired");
    assert!(!sink.exists(), "nothing was copied");
}

/// Uses the real clipboard (overwrites it). Run with
/// `UMAY_TEST_CLIPBOARD=1 cargo test -p umay-cli --test native_host copy_survives -- --ignored --test-threads=1`.
#[test]
#[ignore = "uses the real clipboard"]
fn copy_survives_host_exit() {
    if std::env::var_os("UMAY_TEST_CLIPBOARD").is_none_or(|v| v != "1") {
        return;
    }
    let holds = |v: &str| arboard::Clipboard::new().ok().and_then(|mut c| c.get_text().ok()).is_some_and(|t| t == v);
    let e = Env::new("nh-copy-real");
    let _g = ready(&e);
    e.ok("a", &["--password-stdin", "vault", "set", "--clipboard-clear", "3"], &[PW]);
    let mut h = Host::chromium(&e);
    let sk = ext_key(7);
    let key_id = pair(&mut h, &e, &sk);
    let msg = copy_msg(&mut h, &sk, &key_id, "password", None);
    let r = h.ask(&msg);
    assert_eq!(r, json!({"type": "copied", "clear_secs": 3}));
    let (st, _) = h.finish();
    assert!(st.success());
    std::thread::sleep(Duration::from_millis(500));
    assert!(holds("pw-secret-1"), "the value should be on the clipboard after the host exited");
    std::thread::sleep(Duration::from_secs(4));
    assert!(!holds("pw-secret-1"), "the value should have been cleared");
}
