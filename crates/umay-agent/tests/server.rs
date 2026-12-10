//! The agent server end to end over a real socket / pipe.

#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use common::{PASSWORD, agent_fixture, login, open, pw, sk};
use umay_agent::client::{Client, ClientError};
use umay_agent::frame;
use umay_agent::proto::{CopyField, ErrorCode, ExtOp, PROTOCOL, PairState, PairedInfo, Request, Response, WriteOp};
use umay_agent::server::{Config, run, run_with_events};
use umay_sys::events::{LockEvent, Trigger, TriggerStatus};
use umay_vault::model::{ItemKind, ItemState, UrlMatch};
use zeroize::Zeroizing;

const BUILD: &str = "test-build";

struct Agent {
    handle: Option<JoinHandle<Result<(), umay_agent::server::AgentError>>>,
    state: std::path::PathBuf,
    events: mpsc::Sender<LockEvent>,
}

impl Agent {
    fn start(state: &Path, cfg: impl FnOnce(&mut Config)) -> Self {
        let mut c = Config::new(state.to_path_buf(), true, BUILD.into());
        cfg(&mut c);
        let (tx, rx) = mpsc::channel();
        let (events, event_rx) = mpsc::channel();
        let triggers = vec![Trigger::new("test", TriggerStatus::Active)];
        let handle = std::thread::spawn(move || run_with_events(c, move |r| tx.send(r).unwrap(), event_rx, triggers));
        rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        Self { handle: Some(handle), state: state.to_path_buf(), events }
    }

    fn client(&self) -> Client {
        Client::connect(&self.state, BUILD).unwrap()
    }

    fn join(mut self) {
        let h = self.handle.take().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !h.is_finished() {
            assert!(std::time::Instant::now() < deadline, "agent did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
        h.join().unwrap().unwrap();
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if self.handle.is_some() {
            if let Ok(mut c) = Client::connect(&self.state, BUILD) {
                let _ = c.call(&Request::Stop);
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

fn unlock(c: &mut Client, vault_id: [u8; 16], password: &str, accept: bool) -> Result<Response, ClientError> {
    c.call(&Request::Unlock {
        vault_id,
        password: Zeroizing::new(password.into()),
        accept_rollback: accept,
        idle_secs: None,
    })
}

fn titles(c: &mut Client, vault_id: [u8; 16]) -> Vec<String> {
    match c.call(&Request::List { vault_id, state: ItemState::Active, kind: None }).unwrap() {
        Response::Summaries(s) => s.into_iter().map(|s| s.title.to_string()).collect(),
        other => panic!("{other:?}"),
    }
}

fn add(c: &mut Client, vault_id: [u8; 16], title: &str, password: &str) {
    let ops = vec![WriteOp::Create { kind: ItemKind::Login, data: login(title, password), skip_duplicate: false }];
    assert!(matches!(c.call(&Request::Write { vault_id, ops }).unwrap(), Response::Written(_)));
}

fn agent_code(r: Result<Response, ClientError>) -> ErrorCode {
    match r {
        Err(ClientError::Agent { code, .. }) => code,
        other => panic!("expected an agent error, got {other:?}"),
    }
}

#[test]
fn hello_version_mismatch() {
    let f = agent_fixture("ver");
    let _a = Agent::start(&f.state, |_| {});
    match Client::connect(&f.state, "other-build") {
        Err(ClientError::VersionMismatch { agent }) => assert_eq!(agent, BUILD),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn unlock_then_get_without_password() {
    let f = agent_fixture("get");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    assert!(matches!(unlock(&mut c, f.vault_id, PASSWORD, false).unwrap(), Response::Unlocked { .. }));
    add(&mut c, f.vault_id, "Bank", "pw-secret");
    let Response::Resolved(id) = c
        .call(&Request::Resolve { vault_id: f.vault_id, selector: "bank".to_owned().into(), include_trash: false })
        .unwrap()
    else {
        panic!()
    };
    match c.call(&Request::GetItem { vault_id: f.vault_id, id }).unwrap() {
        Response::Item { item, .. } => assert_eq!(item.data.title.unwrap().expose(), "Bank"),
        other => panic!("{other:?}"),
    }
    // A second client (another CLI invocation) needs no password either.
    assert_eq!(titles(&mut a.client(), f.vault_id), ["Bank"]);
    // The write reached the file.
    assert_eq!(umay_agent::ops::list(&open(&f), ItemState::Active, None).len(), 1);
}

#[test]
fn wrong_password_is_auth_error() {
    let f = agent_fixture("auth");
    let a = Agent::start(&f.state, |_| {});
    assert_eq!(agent_code(unlock(&mut a.client(), f.vault_id, "wrong password here", false)), ErrorCode::Auth);
    assert_eq!(agent_code(a.client().call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn unknown_vault_is_not_found() {
    let f = agent_fixture("unk");
    let a = Agent::start(&f.state, |_| {});
    assert_eq!(agent_code(unlock(&mut a.client(), [0xEE; 16], PASSWORD, false)), ErrorCode::NotFound);
}

#[test]
fn rollback_suspected_then_accept() {
    let f = agent_fixture("rb");
    let old = std::fs::read(&f.vault_path).unwrap();
    let mut o = open(&f);
    o.vault.create_item(ItemKind::Login, login("New", "p"), o.write_ctx(300)).unwrap();
    o.save(&f.state, 300).unwrap();
    std::fs::write(&f.vault_path, &old).unwrap();
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    assert!(matches!(unlock(&mut c, f.vault_id, PASSWORD, false).unwrap(), Response::RollbackSuspected { .. }));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
    assert!(matches!(unlock(&mut c, f.vault_id, PASSWORD, true).unwrap(), Response::Unlocked { .. }));
    assert!(titles(&mut c, f.vault_id).is_empty());
}

#[test]
fn lock_drops_sessions() {
    let f = agent_fixture("lock");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    assert!(matches!(c.call(&Request::Lock { vault_id: None }).unwrap(), Response::Ok));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
    match c.call(&Request::Status).unwrap() {
        Response::Status(s) => assert!(s.unlocked.is_empty() && s.build == BUILD),
        other => panic!("{other:?}"),
    }
}

fn raw(state: &Path) -> umay_sys::ipc::Stream {
    let ep = umay_sys::ipc::Endpoint::for_state_dir(state).unwrap();
    umay_sys::ipc::Stream::connect(&ep).unwrap()
}

fn hello(s: &mut umay_sys::ipc::Stream) {
    frame::write_request(s, &Request::Hello { protocol: PROTOCOL, build: BUILD.into() }).unwrap();
    assert!(matches!(frame::read_response(s).unwrap(), Response::Hello { .. }));
}

#[test]
fn ninth_connection_is_busy() {
    let f = agent_fixture("busy");
    let a = Agent::start(&f.state, |_| {});
    let held: Vec<_> = (0..8)
        .map(|_| {
            let mut s = raw(&f.state);
            hello(&mut s);
            s
        })
        .collect();
    let mut ninth = raw(&f.state);
    match frame::read_response(&mut ninth).unwrap() {
        Response::Error { code, .. } => assert_eq!(code, ErrorCode::Busy),
        other => panic!("{other:?}"),
    }
    drop(held);
    // Slots free up again.
    std::thread::sleep(Duration::from_millis(200));
    assert!(matches!(a.client().call(&Request::Status).unwrap(), Response::Status(_)));
}

#[test]
fn non_hello_first_frame_closes() {
    let f = agent_fixture("nohello");
    let _a = Agent::start(&f.state, |_| {});
    let mut s = raw(&f.state);
    frame::write_request(&mut s, &Request::Status).unwrap();
    assert!(matches!(frame::read_response(&mut s).unwrap(), Response::Error { code: ErrorCode::Malformed, .. }));
    assert!(matches!(frame::read_response(&mut s), Err(frame::FrameError::Closed)));
}

#[test]
fn garbage_frame_closes_without_crashing() {
    let f = agent_fixture("garbage");
    let a = Agent::start(&f.state, |_| {});
    let mut s = raw(&f.state);
    hello(&mut s);
    std::io::Write::write_all(&mut s, &[0, 0, 0, 2, 0xff, 0xff]).unwrap();
    let _ = frame::read_response(&mut s);
    assert!(matches!(a.client().call(&Request::Status).unwrap(), Response::Status(_)));
}

#[test]
fn refresh_sees_direct_write() {
    let f = agent_fixture("direct");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let mut o = open(&f);
    o.vault.create_item(ItemKind::Login, login("Direct", "p"), o.write_ctx(300)).unwrap();
    o.save(&f.state, 300).unwrap();
    assert_eq!(titles(&mut c, f.vault_id), ["Direct"]);
}

#[test]
fn refresh_rollback_locks_vault() {
    let f = agent_fixture("refrb");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let old = std::fs::read(&f.vault_path).unwrap();
    add(&mut c, f.vault_id, "New", "p");
    std::fs::write(&f.vault_path, &old).unwrap();
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::Locked);
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn refresh_after_rekey_locks_vault() {
    let f = agent_fixture("rekey");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let mut o = open(&f);
    o.vault
        .rekey(&pw(), &sk(), umay_crypto::KdfParams::default_for(umay_crypto::SlotType::PasswordAndSecretKey))
        .unwrap();
    o.save(&f.state, 300).unwrap();
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::Locked);
}

#[test]
fn stop_exits_run() {
    let f = agent_fixture("stop");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    assert!(matches!(c.call(&Request::Stop).unwrap(), Response::Ok));
    a.join();
    assert!(matches!(Client::connect(&f.state, BUILD), Err(ClientError::NotRunning)));
}

#[test]
fn exits_after_locked_timeout() {
    let f = agent_fixture("exit");
    let a = Agent::start(&f.state, |c| c.exit_after_locked = Duration::from_millis(200));
    a.join();
}

#[test]
fn connecting_client_postpones_exit_while_nothing_is_unlocked() {
    // A user typing the master password has connected (Hello) but not yet
    // sent Unlock: the agent must not exit under them.
    let f = agent_fixture("exit-wait");
    let a = Agent::start(&f.state, |c| {
        c.exit_after_locked = Duration::from_millis(600);
        c.timer_tick = Some(Duration::from_millis(20));
    });
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(200));
        drop(a.client());
    }
    let mut c = a.client();
    assert!(matches!(unlock(&mut c, f.vault_id, PASSWORD, false).unwrap(), Response::Unlocked { .. }));
    assert!(matches!(c.call(&Request::Lock { vault_id: None }).unwrap(), Response::Ok));
    // Without clients it exits after the timeout.
    a.join();
}

#[test]
fn unlock_tells_missing_unreadable_and_corrupt_secret_key_apart() {
    let f = agent_fixture("sk-errors");
    let secrets = f.state.join("secrets");
    let file = std::fs::read_dir(&secrets).unwrap().next().unwrap().unwrap().path();
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let message = |c: &mut Client| match unlock(c, f.vault_id, PASSWORD, false) {
        Err(ClientError::Agent { code: ErrorCode::Refused, message }) => message,
        other => panic!("expected Refused, got {:?}", other.map(|_| ())),
    };
    std::fs::write(&file, b"not a secret key").unwrap();
    let corrupt = message(&mut c);
    assert!(corrupt.contains("could not be read") && corrupt.contains("umay enroll"), "{corrupt}");
    // A store that cannot be read: re-enrolling is the wrong advice.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let unreadable = message(&mut c);
    assert!(unreadable.starts_with("cannot read the Secret Key") && !unreadable.contains("enroll"), "{unreadable}");
    std::fs::remove_dir(&file).unwrap();
    let missing = message(&mut c);
    assert!(missing.contains("missing") && missing.contains("umay enroll"), "{missing}");
}

#[cfg(unix)]
#[test]
fn removed_socket_file_locks_and_stops_the_agent() {
    // Logout removes $XDG_RUNTIME_DIR: an agent nobody can reach must not
    // keep vaults unlocked.
    let f = agent_fixture("sock-gone");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let ep = umay_sys::ipc::Endpoint::for_state_dir(&f.state).unwrap();
    std::fs::remove_file(ep.display()).unwrap();
    a.join();
    // The instance lock is free again: a new agent starts.
    let _b = Agent::start(&f.state, |_| {});
}

#[test]
fn second_agent_is_refused() {
    let f = agent_fixture("second");
    let _a = Agent::start(&f.state, |_| {});
    let (tx, rx) = mpsc::channel();
    let c = Config::new(f.state.clone(), true, BUILD.into());
    let r = run(c, move |r| tx.send(r).unwrap());
    assert!(r.is_err());
    assert!(rx.recv().unwrap().unwrap_err().contains("already running"));
}

#[test]
fn errors_carry_no_secrets() {
    let f = agent_fixture("g9");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let mut messages = Vec::new();
    if let Err(ClientError::Agent { message, .. }) = unlock(&mut c, f.vault_id, "hunter2-wrong-secret", false) {
        messages.push(message);
    }
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    add(&mut c, f.vault_id, "Bank", "pw-secret");
    let bad = WriteOp::Update {
        id: umay_vault::model::ItemId([1; 16]),
        base_revision: 1,
        kind: ItemKind::Login,
        data: login("x", "pw-secret"),
    };
    if let Err(ClientError::Agent { message, .. }) = c.call(&Request::Write { vault_id: f.vault_id, ops: vec![bad] }) {
        messages.push(message);
    }
    assert_eq!(messages.len(), 2);
    for m in messages {
        for needle in ["hunter2", "pw-secret", PASSWORD] {
            assert!(!m.contains(needle), "{m}");
        }
    }
}

#[test]
fn mismatched_build_may_only_stop() {
    let f = agent_fixture("anystop");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    // Another build cannot read anything...
    let mut s = raw(&f.state);
    frame::write_request(&mut s, &Request::Hello { protocol: PROTOCOL, build: "other".into() }).unwrap();
    assert!(matches!(frame::read_response(&mut s).unwrap(), Response::Error { code: ErrorCode::VersionMismatch, .. }));
    frame::write_request(&mut s, &Request::Status).unwrap();
    assert!(matches!(frame::read_response(&mut s).unwrap(), Response::Error { code: ErrorCode::VersionMismatch, .. }));
    // ...but it can stop the agent (after an upgrade).
    assert!(Client::stop_any(&f.state).unwrap());
    a.join();
    assert!(!Client::stop_any(&f.state).unwrap(), "nothing left to stop");
}

#[test]
fn lock_and_status_do_not_wait_for_vault_io() {
    let f = agent_fixture("stuck");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    // Someone else holds the vault write lock (a suspended writer, a hung mount).
    let held = umay_vault::store::WriteLock::acquire(&umay_vault::session::lock_dir(&f.state), &f.vault_id).unwrap();
    let state = f.state.clone();
    let vid = f.vault_id;
    let writer = std::thread::spawn(move || {
        let mut c = Client::connect(&state, BUILD).unwrap();
        let ops = vec![WriteOp::Create { kind: ItemKind::Login, data: login("Stuck", "p"), skip_duplicate: false }];
        c.call(&Request::Write { vault_id: vid, ops })
    });
    std::thread::sleep(Duration::from_millis(300));
    let t = std::time::Instant::now();
    assert!(matches!(a.client().call(&Request::Status).unwrap(), Response::Status(_)));
    assert!(matches!(a.client().call(&Request::Lock { vault_id: None }).unwrap(), Response::Ok));
    assert!(t.elapsed() < Duration::from_secs(1), "lock waited {:?}", t.elapsed());
    assert_eq!(agent_code(a.client().call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
    drop(held);
    let _ = writer.join().unwrap();
}

#[test]
fn stop_works_after_a_hello_of_another_protocol() {
    let f = agent_fixture("proto");
    let a = Agent::start(&f.state, |_| {});
    let mut s = raw(&f.state);
    frame::write_request(&mut s, &Request::Hello { protocol: PROTOCOL + 1, build: "future".into() }).unwrap();
    assert!(matches!(frame::read_response(&mut s).unwrap(), Response::Error { code: ErrorCode::VersionMismatch, .. }));
    frame::write_request(&mut s, &Request::Stop).unwrap();
    assert!(matches!(frame::read_response(&mut s).unwrap(), Response::Ok));
    a.join();
}

#[test]
fn idle_timeout_locks() {
    let f = agent_fixture("idle");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_millis(200));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn status_does_not_reset_idle() {
    let f = agent_fixture("idlestat");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_millis(500));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    for _ in 0..10 {
        assert!(matches!(c.call(&Request::Status).unwrap(), Response::Status(_)));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn lock_event_locks_all() {
    let f = agent_fixture("event");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    a.events.send(LockEvent::ScreenLocked).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
    match c.call(&Request::Status).unwrap() {
        Response::Status(s) => {
            let names: Vec<&str> = s.triggers.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["idle", "test"]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn terminate_event_stops_the_agent() {
    let f = agent_fixture("term");
    let a = Agent::start(&f.state, |_| {});
    unlock(&mut a.client(), f.vault_id, PASSWORD, false).unwrap();
    a.events.send(LockEvent::Terminate).unwrap();
    a.join();
}

#[test]
fn idle_expiry_is_enforced_on_the_request_path() {
    let f = agent_fixture("idlereq");
    // The timer never runs here: only the request itself can notice expiry.
    let a = Agent::start(&f.state, |c| {
        c.idle = Duration::from_millis(200);
        c.timer_tick = Some(Duration::from_secs(3600));
    });
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn trigger_status_is_live_and_failure_locks() {
    let f = agent_fixture("live");
    let handle = umay_sys::events::TriggerHandle::new(TriggerStatus::Active);
    let mut c0 = Config::new(f.state.clone(), true, BUILD.into());
    c0.exit_after_locked = Duration::from_secs(3600);
    let (tx, rx) = mpsc::channel();
    let (events, event_rx) = mpsc::channel();
    let triggers = vec![Trigger { name: "probe", status: handle.clone() }];
    std::thread::spawn(move || run_with_events(c0, move |r| tx.send(r).unwrap(), event_rx, triggers));
    rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    let mut c = Client::connect(&f.state, BUILD).unwrap();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    // The source dies: its status changes and the agent locks.
    umay_sys::events::fail(&handle, &events, "gone");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
    match c.call(&Request::Status).unwrap() {
        Response::Status(s) => {
            let probe = s.triggers.iter().find(|(n, _)| n == "probe").unwrap();
            assert_eq!(probe.1, umay_agent::proto::TriggerState::Unavailable("stopped: gone".into()));
        }
        other => panic!("{other:?}"),
    }
    let _ = c.call(&Request::Stop);
}

#[test]
fn oversized_item_is_refused_and_vault_stays_unlocked() {
    let f = agent_fixture("oversize");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    add(&mut c, f.vault_id, "Small", "p");
    let before = std::fs::read(&f.vault_path).unwrap();
    let data = oversized_login();
    let ops = vec![WriteOp::Create { kind: ItemKind::Login, data, skip_duplicate: false }];
    match c.call(&Request::Write { vault_id: f.vault_id, ops }) {
        Err(ClientError::Agent { code: ErrorCode::Refused, message }) => {
            assert!(message.contains("too large"), "{message}");
        }
        other => panic!("expected Refused, got {:?}", other.map(|_| ())),
    }
    // Nothing written, the refused item is not kept in memory, and the vault
    // is still unlocked for the next request.
    assert_eq!(std::fs::read(&f.vault_path).unwrap(), before);
    assert_eq!(titles(&mut c, f.vault_id), ["Small"]);
    add(&mut c, f.vault_id, "Later", "p");
    assert_eq!(titles(&mut c, f.vault_id).len(), 2);
}

/// Over `MAX_ITEM_BODY` in total, while each string stays under the CBOR
/// string limit (one oversized string is refused earlier, as malformed).
fn oversized_login() -> umay_vault::model::ItemData {
    let half = "x".repeat(umay_vault::MAX_ITEM_BODY / 2 + 1);
    let mut data = login("Big", &half);
    if let Some(umay_vault::model::KindBody::Login(l)) = &mut data.body {
        l.username = Some(half.as_str().into());
    }
    data
}

fn status(c: &mut Client) -> umay_agent::proto::AgentStatus {
    match c.call(&Request::Status).unwrap() {
        Response::Status(s) => s,
        other => panic!("{other:?}"),
    }
}

fn info(c: &mut Client, vault_id: [u8; 16]) -> umay_agent::proto::VaultInfo {
    match c.call(&Request::Info { vault_id }).unwrap() {
        Response::Info(i) => i,
        other => panic!("{other:?}"),
    }
}

/// Writes `autolock` into the vault file as another device would (a direct
/// open, not through the agent).
fn set_autolock_directly(f: &common::Fixture, autolock: Option<u64>) {
    let mut o = open(f);
    let change =
        umay_vault::model::SettingsChange { autolock_desktop_secs: Some(autolock), clipboard_clear_secs: None };
    o.vault.change_settings(&change, umay_vault::WriteContext { device_id: common::DEVICE, now: 300 }).unwrap();
    o.save(&f.state, 300).unwrap();
}

/// Writes a stored autolock without the range check, as a hostile or newer
/// file could carry.
fn set_raw_autolock(f: &common::Fixture, autolock: u64) {
    let mut o = open(f);
    o.vault.meta_mut().settings.autolock_desktop_secs = Some(autolock);
    o.save(&f.state, 300).unwrap();
}

#[test]
fn idle_follows_vault_setting() {
    let f = agent_fixture("idleset");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (600, false));
    // Another device (or a direct open) changes the setting; the next vault
    // request refreshes it.
    set_autolock_directly(&f, Some(120));
    assert_eq!(info(&mut c, f.vault_id).autolock_setting, Some(120));
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (120, false));
    assert!(s.idle_remaining_secs.unwrap() <= 120);
    // Back to the default: the agent's own idle applies again.
    set_autolock_directly(&f, None);
    assert_eq!(info(&mut c, f.vault_id).autolock_setting, None);
    assert_eq!(status(&mut c).idle_secs, 600);
}

#[test]
fn idle_setting_read_at_unlock() {
    let f = agent_fixture("idleunl");
    set_autolock_directly(&f, Some(900));
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    assert_eq!(status(&mut c).idle_secs, 900);
}

#[test]
fn stored_idle_out_of_range_is_clamped() {
    for (stored, effective) in [(5, 60), (u64::MAX, 86_400)] {
        let f = agent_fixture("idleclamp");
        set_raw_autolock(&f, stored);
        let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
        let mut c = a.client();
        unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
        assert_eq!(status(&mut c).idle_secs, effective, "stored {stored}");
        // Reported as stored: the UI shows what the file says.
        assert_eq!(info(&mut c, f.vault_id).autolock_setting, Some(stored));
        assert_eq!(status(&mut c).idle_secs, effective, "stored {stored}, after a refresh");
    }
}

#[test]
fn idle_override_ends_when_last_vault_locks() {
    let f = agent_fixture("idleovr");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = a.client();
    // Yesterday: `umay unlock --idle 8h`.
    let reply = c.call(&Request::Unlock {
        vault_id: f.vault_id,
        password: Zeroizing::new(PASSWORD.into()),
        accept_rollback: false,
        idle_secs: Some(28_800),
    });
    assert!(matches!(reply.unwrap(), Response::Unlocked { .. }));
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (28_800, true));
    // A vault setting does not beat the override while it lasts.
    set_autolock_directly(&f, Some(120));
    info(&mut c, f.vault_id);
    assert_eq!(status(&mut c).idle_secs, 28_800);
    c.call(&Request::Lock { vault_id: None }).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (600, false), "nothing unlocked: the agent's own idle");
    // Today: the app unlocks without an idle time.
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (120, false));
}

#[test]
fn idle_override_ends_when_the_vault_is_locked_by_id() {
    let f = agent_fixture("idleovr1");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = a.client();
    let reply = c.call(&Request::Unlock {
        vault_id: f.vault_id,
        password: Zeroizing::new(PASSWORD.into()),
        accept_rollback: false,
        idle_secs: Some(7_200),
    });
    assert!(matches!(reply.unwrap(), Response::Unlocked { .. }));
    assert!(status(&mut c).idle_override);
    c.call(&Request::Lock { vault_id: Some(f.vault_id) }).unwrap();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (600, false));
}

#[test]
fn info_reports_settings() {
    let f = agent_fixture("infoset");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let i = info(&mut c, f.vault_id);
    assert_eq!((i.autolock_setting, i.clipboard_setting, i.clipboard_clear_secs), (None, None, 30));
}

#[test]
fn status_reports_settings_without_renewing_the_idle_lock() {
    let f = agent_fixture("statusset");
    let mut direct = open(&f);
    let change = umay_vault::model::SettingsChange {
        autolock_desktop_secs: Some(Some(120)),
        clipboard_clear_secs: Some(Some(45)),
    };
    direct.vault.change_settings(&change, umay_vault::WriteContext { device_id: common::DEVICE, now: 300 }).unwrap();
    direct.save(&f.state, 300).unwrap();
    drop(direct);
    let agent = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = agent.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let first = status(&mut c);
    assert_eq!(first.vault_settings, vec![(f.vault_id, Some(120), Some(45))]);
    // Polling Status (as `umay status` in a shell prompt would) does not
    // renew the idle lock: the time left keeps going down.
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(105));
        status(&mut c);
    }
    let later = status(&mut c);
    assert!(
        later.idle_remaining_secs.unwrap() < first.idle_remaining_secs.unwrap(),
        "{:?} then {:?}",
        first.idle_remaining_secs,
        later.idle_remaining_secs
    );
    // Status reports what Info reports, also after a change on disk.
    set_autolock_directly(&f, None);
    let i = info(&mut c, f.vault_id);
    assert_eq!(status(&mut c).vault_settings, vec![(f.vault_id, i.autolock_setting, i.clipboard_setting)]);
    assert_eq!((i.autolock_setting, i.clipboard_setting), (None, Some(45)));
    c.call(&Request::Lock { vault_id: Some(f.vault_id) }).unwrap();
    assert!(status(&mut c).vault_settings.is_empty());
}

/// Registers a second vault (same password and Secret Key) with `autolock`.
fn second_vault(f: &common::Fixture, autolock: u64) -> [u8; 16] {
    use umay_crypto::{KdfParams, SlotType};
    let path = f.vault_path.with_file_name("personal.umay");
    let ctx = umay_vault::WriteContext { device_id: common::DEVICE, now: 100 };
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    let mut v = umay_vault::Vault::create(&pw(), &sk(), params, umay_vault::model::VaultMeta::default(), ctx).unwrap();
    let change =
        umay_vault::model::SettingsChange { autolock_desktop_secs: Some(Some(autolock)), clipboard_clear_secs: None };
    v.change_settings(&change, ctx).unwrap();
    v.save(&path, &f.state.join("locks"), ctx, None).unwrap();
    let id = v.vault_id();
    umay_vault::local::LocalState::update(&f.state, |st| st.register_vault(id, path.clone(), Some("personal".into())))
        .unwrap();
    id
}

#[test]
fn idle_is_the_shortest_over_unlocked_vaults_and_override_lasts_until_the_last_lock() {
    let f = agent_fixture("idlemin");
    set_autolock_directly(&f, Some(900));
    let other = second_vault(&f, 300);
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_secs(600));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    assert_eq!(status(&mut c).idle_secs, 900);
    unlock(&mut c, other, PASSWORD, false).unwrap();
    assert_eq!(status(&mut c).idle_secs, 300, "the shortest unlocked vault wins");
    c.call(&Request::Lock { vault_id: Some(other) }).unwrap();
    assert_eq!(status(&mut c).idle_secs, 900, "a locked vault no longer counts");
    // An override set while another vault stays unlocked lasts until the last lock.
    let reply = c.call(&Request::Unlock {
        vault_id: other,
        password: Zeroizing::new(PASSWORD.into()),
        accept_rollback: false,
        idle_secs: Some(7_200),
    });
    assert!(matches!(reply.unwrap(), Response::Unlocked { .. }));
    c.call(&Request::Lock { vault_id: Some(other) }).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (7_200, true), "one vault is still unlocked");
    c.call(&Request::Lock { vault_id: Some(f.vault_id) }).unwrap();
    let s = status(&mut c);
    assert_eq!((s.idle_secs, s.idle_override), (600, false));
}

// --- Browser pairing ---

fn ext_key(seed: u8) -> Vec<u8> {
    let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

fn pair_request(c: &mut Client, public_key: &[u8], label: &str) -> String {
    match c.call(&Request::PairRequest { public_key: public_key.to_vec(), label: label.into() }).unwrap() {
        Response::PairCode { code } => code,
        other => panic!("{other:?}"),
    }
}

fn pair_poll(c: &mut Client, public_key: &[u8]) -> PairState {
    match c.call(&Request::PairPoll { public_key: public_key.to_vec() }).unwrap() {
        Response::PairState(s) => s,
        other => panic!("{other:?}"),
    }
}

fn pair_pending(c: &mut Client) -> Option<(String, String)> {
    match c.call(&Request::PairPending).unwrap() {
        Response::PairPendingInfo(p) => p,
        other => panic!("{other:?}"),
    }
}

fn pair_list(c: &mut Client) -> Vec<PairedInfo> {
    match c.call(&Request::PairList).unwrap() {
        Response::PairedList(l) => l,
        other => panic!("{other:?}"),
    }
}

fn confirm(c: &mut Client, code: &str, accept: bool) -> Result<Response, ClientError> {
    c.call(&Request::PairConfirm { code: code.into(), accept })
}

#[test]
fn pair_flow_accept() {
    let f = agent_fixture("pairok");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let pk = ext_key(7);
    assert!(!status(&mut c).pairing_pending);
    assert_eq!(pair_poll(&mut c, &pk), PairState::Expired);
    let code = pair_request(&mut c, &pk, "Firefox on laptop");
    assert_eq!(code.len(), 6);
    assert!(status(&mut c).pairing_pending);
    assert_eq!(pair_poll(&mut c, &pk), PairState::Pending);
    assert_eq!(pair_pending(&mut c), Some((code.clone(), "Firefox on laptop".into())));
    assert!(matches!(confirm(&mut c, &code, true).unwrap(), Response::Ok));
    let PairState::Paired { id } = pair_poll(&mut c, &pk) else { panic!("not paired") };
    assert!(!status(&mut c).pairing_pending);
    assert_eq!(pair_pending(&mut c), None);
    let list = pair_list(&mut c);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].id, list[0].label.as_str()), (id, "Firefox on laptop"));
    // Stored on disk with the key.
    let st = umay_vault::local::LocalState::load(&f.state).unwrap().unwrap();
    let stored = st.paired_extension(&id).unwrap();
    assert_eq!(stored.public_key, pk);
    assert_eq!(stored.label, "Firefox on laptop");
    // The code is used up.
    assert_eq!(agent_code(confirm(&mut c, &code, true)), ErrorCode::Refused);
}

#[test]
fn pair_flow_reject() {
    let f = agent_fixture("pairno");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let pk = ext_key(8);
    let code = pair_request(&mut c, &pk, "Chrome");
    assert!(matches!(confirm(&mut c, &code, false).unwrap(), Response::Ok));
    assert_eq!(pair_poll(&mut c, &pk), PairState::Rejected);
    assert!(!status(&mut c).pairing_pending);
    assert!(pair_list(&mut c).is_empty());
    let st = umay_vault::local::LocalState::load(&f.state).unwrap().unwrap();
    assert!(st.paired_extensions.is_empty());
}

#[test]
fn pair_request_rejects_bad_key() {
    let f = agent_fixture("pairbad");
    let a = Agent::start(&f.state, |_| {});
    // 65 bytes, uncompressed prefix, not a point on the curve.
    let mut off_curve = vec![4u8];
    off_curve.extend_from_slice(&[1u8; 64]);
    assert!(!umay_agent::extsig::valid_public_key(&off_curve));
    let mut c = a.client();
    let r = c.call(&Request::PairRequest { public_key: off_curve, label: "x".into() });
    assert_eq!(agent_code(r), ErrorCode::Malformed);
    // Wrong length: refused when decoding.
    let mut c = a.client();
    let r = c.call(&Request::PairRequest { public_key: vec![4u8; 64], label: "x".into() });
    assert_eq!(agent_code(r), ErrorCode::Malformed);
    let mut c = a.client();
    assert!(!status(&mut c).pairing_pending);
}

#[test]
fn pair_confirm_stale_code_refused() {
    let f = agent_fixture("pairstale");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    assert_eq!(agent_code(confirm(&mut c, "123456", true)), ErrorCode::Refused);
    let (first, second) = (ext_key(1), ext_key(2));
    let old = pair_request(&mut c, &first, "mine");
    // A rogue extension replaces the request after the user read the code.
    let new = pair_request(&mut c, &second, "rogue");
    assert_ne!(old, new);
    assert_eq!(agent_code(confirm(&mut c, &old, true)), ErrorCode::Refused);
    assert_eq!(pair_poll(&mut c, &first), PairState::Expired);
    assert_eq!(pair_poll(&mut c, &second), PairState::Pending);
    assert!(pair_list(&mut c).is_empty());
}

#[test]
fn pair_remove() {
    let f = agent_fixture("pairrm");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let mut ids = Vec::new();
    for (seed, label) in [(1, "one"), (2, "two")] {
        let pk = ext_key(seed);
        let code = pair_request(&mut c, &pk, label);
        confirm(&mut c, &code, true).unwrap();
        let PairState::Paired { id } = pair_poll(&mut c, &pk) else { panic!() };
        ids.push(id);
    }
    assert_eq!(pair_list(&mut c).len(), 2);
    assert!(matches!(c.call(&Request::PairRemove { id: ids[0] }).unwrap(), Response::Ok));
    let list = pair_list(&mut c);
    assert_eq!(list.iter().map(|p| p.id).collect::<Vec<_>>(), [ids[1]]);
    assert_eq!(agent_code(c.call(&Request::PairRemove { id: ids[0] })), ErrorCode::NotFound);
    let st = umay_vault::local::LocalState::load(&f.state).unwrap().unwrap();
    assert!(st.paired_extension(&ids[0]).is_none() && st.paired_extension(&ids[1]).is_some());
}

#[test]
fn pair_refused_when_too_many() {
    let f = agent_fixture("pairmax");
    umay_vault::local::LocalState::update(&f.state, |st| {
        for i in 0..32u8 {
            st.pair_extension(vec![i; 65], format!("ext {i}"), 1)?;
        }
        Ok::<(), umay_vault::local::LocalStateError>(())
    })
    .unwrap();
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    let pk = ext_key(3);
    let code = pair_request(&mut c, &pk, "one too many");
    match confirm(&mut c, &code, true) {
        Err(ClientError::Agent { code, message }) => {
            assert_eq!(code, ErrorCode::Refused);
            assert_eq!(message, "too many paired browsers; remove one first");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(pair_poll(&mut c, &pk), PairState::Rejected);
    assert!(!status(&mut c).pairing_pending);
    assert_eq!(pair_list(&mut c).len(), 32);
}

#[test]
fn pairing_does_not_renew_idle() {
    let f = agent_fixture("pairidle");
    let a = Agent::start(&f.state, |c| c.idle = Duration::from_millis(500));
    let mut c = a.client();
    unlock(&mut c, f.vault_id, PASSWORD, false).unwrap();
    let pk = ext_key(5);
    for i in 0..10u8 {
        let code = pair_request(&mut c, &pk, "idle");
        assert_eq!(pair_poll(&mut c, &pk), PairState::Pending);
        assert!(pair_pending(&mut c).is_some());
        if i == 5 {
            confirm(&mut c, &code, true).unwrap();
            let PairState::Paired { id } = pair_poll(&mut c, &pk) else { panic!() };
            assert_eq!(pair_list(&mut c).len(), 1);
            c.call(&Request::PairRemove { id }).unwrap();
        } else {
            let wrong = if code == "000000" { "000001" } else { "000000" };
            let _ = confirm(&mut c, wrong, false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn pair_works_with_nothing_unlocked() {
    let f = agent_fixture("pairlocked");
    let a = Agent::start(&f.state, |_| {});
    let mut c = a.client();
    assert!(status(&mut c).unlocked.is_empty());
    let pk = ext_key(6);
    let code = pair_request(&mut c, &pk, "locked");
    confirm(&mut c, &code, true).unwrap();
    assert!(matches!(pair_poll(&mut c, &pk), PairState::Paired { .. }));
    assert_eq!(pair_list(&mut c).len(), 1);
    assert!(status(&mut c).unlocked.is_empty());
}

// --- Signed extension requests ---

const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

/// One persistent agent connection (`Client` opens a new one per call, but a
/// challenge is bound to its connection).
struct Conn(umay_sys::ipc::Stream);

impl Conn {
    fn open(a: &Agent) -> Self {
        let mut s = raw(&a.state);
        hello(&mut s);
        Self(s)
    }

    fn call(&mut self, r: &Request) -> Result<Response, ClientError> {
        frame::write_request(&mut self.0, r).map_err(ClientError::Io)?;
        match frame::read_response(&mut self.0) {
            Ok(Response::Error { code, message }) => Err(ClientError::Agent { code, message }),
            Ok(resp) => Ok(resp),
            Err(_) => Err(ClientError::Lost),
        }
    }
}

/// A key paired through the confirmed-code flow.
fn paired_signer(a: &Agent) -> (p256::ecdsa::SigningKey, [u8; 16]) {
    let sk = p256::ecdsa::SigningKey::from_slice(&[0x5A; 32]).unwrap();
    let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let mut c = a.client();
    let code = pair_request(&mut c, &pk, "test browser");
    confirm(&mut c, &code, true).unwrap();
    let PairState::Paired { id } = pair_poll(&mut c, &pk) else { panic!("not paired") };
    (sk, id)
}

fn challenge(c: &mut Conn) -> [u8; 32] {
    match c.call(&Request::ExtChallenge).unwrap() {
        Response::Challenge { nonce } => nonce,
        other => panic!("{other:?}"),
    }
}

fn ext_request(sk: &p256::ecdsa::SigningKey, key_id: [u8; 16], nonce: &[u8; 32], op: ExtOp) -> Request {
    use p256::ecdsa::signature::Signer;
    let sig: p256::ecdsa::Signature = sk.sign(&umay_agent::extsig::signed_message(nonce, ORIGIN, &op));
    Request::Ext { key_id, origin: ORIGIN.into(), signature: sig.to_bytes().to_vec(), op }
}

/// `ExtChallenge`, sign, `Ext` on one connection.
fn signed(c: &mut Conn, sk: &p256::ecdsa::SigningKey, key_id: [u8; 16], op: ExtOp) -> Result<Response, ClientError> {
    let nonce = challenge(c);
    c.call(&ext_request(sk, key_id, &nonce, op))
}

fn matches_op(url: &str) -> ExtOp {
    ExtOp::Matches { url: url.into() }
}

fn fill_op(f: &common::Fixture, item_id: umay_vault::model::ItemId, url: &str) -> ExtOp {
    ExtOp::Fill { vault_id: f.vault_id, item_id, url: url.into(), allow_http: false }
}

/// The connection was closed by the agent.
fn assert_closed(c: &mut Conn) {
    assert!(matches!(c.call(&Request::Status), Err(ClientError::Io(_) | ClientError::Lost)), "still open");
}

fn assert_refused_and_closed(c: &mut Conn, r: Result<Response, ClientError>) {
    match r {
        Err(ClientError::Agent { code, message }) => {
            assert_eq!((code, message.as_str()), (ErrorCode::Refused, "not paired"));
        }
        other => panic!("expected Refused, got {other:?}"),
    }
    assert_closed(c);
}

/// Agent with the extension items, the vault unlocked and a paired key.
fn ext_agent(
    tag: &str,
    cfg: impl FnOnce(&mut Config),
) -> (common::Fixture, common::ExtItems, Agent, p256::ecdsa::SigningKey, [u8; 16]) {
    let f = agent_fixture(tag);
    let items = common::add_ext_items(&f);
    let a = Agent::start(&f.state, cfg);
    assert!(matches!(unlock(&mut a.client(), f.vault_id, PASSWORD, false).unwrap(), Response::Unlocked { .. }));
    let (sk, id) = paired_signer(&a);
    (f, items, a, sk, id)
}

#[test]
fn ext_matches_end_to_end() {
    let (f, items, a, sk, id) = ext_agent("extm", |_| {});
    let mut c = Conn::open(&a);
    let Response::ExtMatches(m) = signed(&mut c, &sk, id, matches_op("https://github.com/login")).unwrap() else {
        panic!()
    };
    assert_eq!(m.len(), 1);
    assert_eq!((m[0].vault_id, m[0].item_id, m[0].vault_name.as_str()), (f.vault_id, items.github, "work"));
    assert!(m[0].has_totp);
    // The same connection may ask again with a fresh challenge.
    let Response::ExtMatches(m) = signed(&mut c, &sk, id, matches_op("https://x.com/a")).unwrap() else { panic!() };
    assert_eq!(m.iter().map(|m| m.item_id).collect::<Vec<_>>(), [items.exact]);
    // Not a web page: an empty list, not an error.
    let Response::ExtMatches(m) = signed(&mut c, &sk, id, matches_op("chrome://settings")).unwrap() else { panic!() };
    assert!(m.is_empty());
}

#[test]
fn ext_matches_sorted_and_named_over_vaults() {
    let f = agent_fixture("extsort");
    let mut vault = open(&f);
    let new_login = |t: &str, url: &str, mode| WriteOp::Create {
        kind: ItemKind::Login,
        data: common::web_login(t, "u", "p", url, mode, false),
        skip_duplicate: false,
    };
    let ops = vec![
        new_login("beta", "https://example.com", UrlMatch::Etld1),
        new_login("Alpha", "https://www.example.com", UrlMatch::Etld1),
        new_login("zeta", "https://www.example.com/a", UrlMatch::Exact),
        new_login("gamma", "https://www.example.com", UrlMatch::Host),
    ];
    umay_agent::ops::write(&mut vault, &f.state, ops, 300).unwrap();
    drop(vault);
    // A second vault without an alias.
    let second = second_vault(&f, 600);
    umay_vault::local::LocalState::update(&f.state, |st| {
        st.vaults.iter_mut().filter(|v| v.vault_id == second).for_each(|v| v.alias = None);
        Ok::<(), umay_vault::local::LocalStateError>(())
    })
    .unwrap();
    let a = Agent::start(&f.state, |_| {});
    let mut c = Conn::open(&a);
    unlock(&mut a.client(), f.vault_id, PASSWORD, false).unwrap();
    unlock(&mut a.client(), second, PASSWORD, false).unwrap();
    let ops = vec![WriteOp::Create {
        kind: ItemKind::Login,
        data: common::web_login("delta", "u", "p", "https://example.com", UrlMatch::Etld1, false),
        skip_duplicate: false,
    }];
    assert!(matches!(c.call(&Request::Write { vault_id: second, ops }).unwrap(), Response::Written(_)));
    let (sk, id) = paired_signer(&a);
    let Response::ExtMatches(found) = signed(&mut c, &sk, id, matches_op("https://www.example.com/a")).unwrap() else {
        panic!()
    };
    let got: Vec<(&str, &str)> = found.iter().map(|m| (m.title.as_str(), m.vault_name.as_str())).collect();
    let short = umay_vault::local::hex(&second)[..8].to_owned();
    assert_eq!(
        got,
        [("zeta", "work"), ("gamma", "work"), ("Alpha", "work"), ("beta", "work"), ("delta", short.as_str())]
    );
}

#[test]
fn ext_matches_truncated_to_max() {
    let f = agent_fixture("extmax");
    let mut vault = open(&f);
    let ops = (0..60)
        .map(|i| WriteOp::Create {
            kind: ItemKind::Login,
            data: common::web_login(&format!("site {i:02}"), "u", "p", "https://many.example", UrlMatch::Etld1, false),
            skip_duplicate: false,
        })
        .collect();
    umay_agent::ops::write(&mut vault, &f.state, ops, 300).unwrap();
    drop(vault);
    let a = Agent::start(&f.state, |_| {});
    unlock(&mut a.client(), f.vault_id, PASSWORD, false).unwrap();
    let mut c = Conn::open(&a);
    let (sk, id) = paired_signer(&a);
    let Response::ExtMatches(found) = signed(&mut c, &sk, id, matches_op("https://many.example")).unwrap() else {
        panic!()
    };
    assert_eq!(found.len(), umay_agent::proto::MAX_EXT_MATCHES);
    assert_eq!(found[0].title.as_str(), "site 00");
    assert_eq!(found[49].title.as_str(), "site 49");
}

#[test]
fn ext_fill_end_to_end() {
    let (f, items, a, sk, id) = ext_agent("extf", |_| {});
    let mut c = Conn::open(&a);
    match signed(&mut c, &sk, id, fill_op(&f, items.github, "https://github.com/login")).unwrap() {
        Response::Credential { username, password } => {
            assert_eq!(username.as_deref().map(String::as_str), Some("octo"));
            assert_eq!(password.as_deref().map(String::as_str), Some("gh-pass"));
        }
        other => panic!("{other:?}"),
    }
    // Another page: not found, and the connection stays usable.
    assert_eq!(agent_code(signed(&mut c, &sk, id, fill_op(&f, items.github, "https://evil.com"))), ErrorCode::NotFound);
    assert_eq!(agent_code(signed(&mut c, &sk, id, fill_op(&f, items.github, "not a url"))), ErrorCode::NotFound);
    // Downgrade without consent.
    assert_eq!(
        agent_code(signed(&mut c, &sk, id, fill_op(&f, items.github, "http://github.com"))),
        ErrorCode::NotFound
    );
    let op =
        ExtOp::Fill { vault_id: f.vault_id, item_id: items.github, url: "http://github.com".into(), allow_http: true };
    assert!(matches!(signed(&mut c, &sk, id, op).unwrap(), Response::Credential { .. }));
}

#[test]
fn ext_copy_totp_end_to_end() {
    let (f, items, a, sk, id) = ext_agent("extc", |_| {});
    let mut c = Conn::open(&a);
    let op = ExtOp::Copy {
        vault_id: f.vault_id,
        item_id: items.github,
        url: "https://github.com".into(),
        allow_http: false,
        field: CopyField::Totp,
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let Response::CopyValue { value, clear_secs } = signed(&mut c, &sk, id, op).unwrap() else { panic!() };
    let totp = umay_totp::Totp::new(common::RFC6238_SECRET, umay_totp::Algorithm::Sha1, 6, 30).unwrap();
    // Allow for a step boundary between the request and here.
    assert!([totp.generate(now), totp.generate(now + 1)].iter().any(|c| c.as_str() == value.as_str()));
    assert_eq!(clear_secs, 30);
    let op = ExtOp::Copy {
        vault_id: f.vault_id,
        item_id: items.github,
        url: "https://github.com".into(),
        allow_http: false,
        field: CopyField::Password,
    };
    let Response::CopyValue { value, .. } = signed(&mut c, &sk, id, op).unwrap() else { panic!() };
    assert_eq!(value.as_str(), "gh-pass");
}

#[test]
fn ext_without_challenge_refused_and_closed() {
    let (f, items, a, sk, id) = ext_agent("extnoch", |_| {});
    let mut c = Conn::open(&a);
    // Signed over a nonce the agent never issued.
    let r = c.call(&ext_request(&sk, id, &[0; 32], fill_op(&f, items.github, "https://github.com")));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn challenge_is_single_use() {
    let (f, items, a, sk, id) = ext_agent("extonce", |_| {});
    let mut c = Conn::open(&a);
    let nonce = challenge(&mut c);
    let req = ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com"));
    assert!(matches!(c.call(&req).unwrap(), Response::Credential { .. }));
    let r = c.call(&req);
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn challenge_is_consumed_by_a_failed_request() {
    let (f, items, a, sk, id) = ext_agent("extcons", |_| {});
    let mut c = Conn::open(&a);
    let nonce = challenge(&mut c);
    let r = c.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://evil.com")));
    assert_eq!(agent_code(r), ErrorCode::NotFound);
    let r = c.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com")));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn new_challenge_replaces_the_old() {
    let (f, items, a, sk, id) = ext_agent("extrepl", |_| {});
    let mut c = Conn::open(&a);
    let old = challenge(&mut c);
    let _new = challenge(&mut c);
    let r = c.call(&ext_request(&sk, id, &old, fill_op(&f, items.github, "https://github.com")));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn challenge_expires() {
    let (f, items, a, sk, id) = ext_agent("extttl", |c| c.challenge_ttl = Duration::from_millis(200));
    let mut c = Conn::open(&a);
    // Within the time: accepted.
    assert!(matches!(
        signed(&mut c, &sk, id, fill_op(&f, items.github, "https://github.com")).unwrap(),
        Response::Credential { .. }
    ));
    let nonce = challenge(&mut c);
    std::thread::sleep(Duration::from_millis(400));
    let r = c.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com")));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn challenge_ttl_defaults_to_30_seconds() {
    let c = Config::new("/tmp/x".into(), true, BUILD.into());
    assert_eq!(c.challenge_ttl, Duration::from_secs(30));
}

#[test]
fn challenge_bound_to_connection() {
    let (f, items, a, sk, id) = ext_agent("extconn", |_| {});
    let mut first = Conn::open(&a);
    let nonce = challenge(&mut first);
    let mut second = Conn::open(&a);
    let r = second.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com")));
    assert_refused_and_closed(&mut second, r);
    // The first connection's challenge is still good.
    let r = first.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com")));
    assert!(matches!(r.unwrap(), Response::Credential { .. }));
}

#[test]
fn bad_signature_refused() {
    let (f, items, a, sk, id) = ext_agent("extsig", |_| {});
    // Signed for another operation than the one sent.
    let mut c = Conn::open(&a);
    let nonce = challenge(&mut c);
    let Request::Ext { signature, .. } = ext_request(&sk, id, &nonce, fill_op(&f, items.exact, "https://x.com/a"))
    else {
        panic!()
    };
    let op = fill_op(&f, items.github, "https://github.com");
    let r = c.call(&Request::Ext { key_id: id, origin: ORIGIN.into(), signature, op });
    assert_refused_and_closed(&mut c, r);
    // Signed by an unpaired key.
    let mut c = Conn::open(&a);
    let other = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let r = signed(&mut c, &other, id, matches_op("https://github.com"));
    assert_refused_and_closed(&mut c, r);
    // Another origin than the signed one.
    let mut c = Conn::open(&a);
    let nonce = challenge(&mut c);
    let Request::Ext { signature, op, .. } = ext_request(&sk, id, &nonce, matches_op("https://github.com")) else {
        panic!()
    };
    let r = c.call(&Request::Ext { key_id: id, origin: "moz-extension://other".into(), signature, op });
    assert_refused_and_closed(&mut c, r);
    // An unknown key id.
    let mut c = Conn::open(&a);
    let r = signed(&mut c, &sk, [0x42; 16], matches_op("https://github.com"));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn removed_key_is_refused() {
    let (_f, _items, a, sk, id) = ext_agent("extrm", |_| {});
    let mut c = Conn::open(&a);
    assert!(matches!(signed(&mut c, &sk, id, matches_op("https://github.com")).unwrap(), Response::ExtMatches(_)));
    assert!(matches!(a.client().call(&Request::PairRemove { id }).unwrap(), Response::Ok));
    let r = signed(&mut c, &sk, id, matches_op("https://github.com"));
    assert_refused_and_closed(&mut c, r);
}

#[test]
fn matches_when_nothing_unlocked() {
    let f = agent_fixture("extlocked");
    common::add_ext_items(&f);
    let a = Agent::start(&f.state, |_| {});
    let (sk, id) = paired_signer(&a);
    let mut c = Conn::open(&a);
    assert_eq!(agent_code(signed(&mut c, &sk, id, matches_op("https://github.com"))), ErrorCode::NotUnlocked);
    // Not a refusal: the connection stays open.
    assert!(matches!(c.call(&Request::Status).unwrap(), Response::Status(_)));
}

#[test]
fn matches_non_web_url_when_nothing_unlocked() {
    let f = agent_fixture("extlocked2");
    common::add_ext_items(&f);
    let a = Agent::start(&f.state, |_| {});
    let (sk, id) = paired_signer(&a);
    let mut c = Conn::open(&a);
    assert_eq!(agent_code(signed(&mut c, &sk, id, matches_op("about:blank"))), ErrorCode::NotUnlocked);
}

#[test]
fn fill_after_lock_is_not_unlocked() {
    let (f, items, a, sk, id) = ext_agent("extlock", |_| {});
    let mut c = Conn::open(&a);
    assert!(matches!(signed(&mut c, &sk, id, matches_op("https://github.com")).unwrap(), Response::ExtMatches(_)));
    assert!(matches!(c.call(&Request::Lock { vault_id: None }).unwrap(), Response::Ok));
    let r = signed(&mut c, &sk, id, fill_op(&f, items.github, "https://github.com"));
    assert_eq!(agent_code(r), ErrorCode::NotUnlocked);
}

#[test]
fn ext_renews_idle() {
    let (f, items, a, sk, id) = ext_agent("extidle", |c| c.idle = Duration::from_millis(600));
    let mut c = Conn::open(&a);
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(150));
        assert!(matches!(
            signed(&mut c, &sk, id, fill_op(&f, items.github, "https://github.com")).unwrap(),
            Response::Credential { .. }
        ));
    }
    // Challenges alone and refused requests do not.
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(100));
        let mut r = Conn::open(&a);
        challenge(&mut r);
        let _ = r.call(&ext_request(&sk, id, &[0; 32], matches_op("https://github.com")));
    }
    assert_eq!(agent_code(c.call(&Request::Info { vault_id: f.vault_id })), ErrorCode::NotUnlocked);
}

#[test]
fn unreadable_local_state_is_refused() {
    let (f, items, a, sk, id) = ext_agent("extbadstate", |_| {});
    let path = f.state.join(umay_vault::local::STATE_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    for b in &mut bytes {
        *b ^= 0xA5;
    }
    std::fs::write(&path, bytes).unwrap();
    let mut c = Conn::open(&a);
    let r = signed(&mut c, &sk, id, fill_op(&f, items.github, "https://github.com"));
    assert_refused_and_closed(&mut c, r);
    // Missing altogether: the same.
    std::fs::remove_file(&path).unwrap();
    let mut c = Conn::open(&a);
    let r = signed(&mut c, &sk, id, matches_op("https://github.com"));
    assert_refused_and_closed(&mut c, r);
}

// --- Client sessions (one held connection) ---

#[test]
fn session_carries_a_challenge_to_its_ext_request() {
    let (f, items, a, sk, id) = ext_agent("sessok", |_| {});
    let mut s = a.client().session().unwrap();
    let Response::Challenge { nonce } = s.call(&Request::ExtChallenge).unwrap() else { panic!() };
    let r = s.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://github.com/login"))).unwrap();
    assert!(matches!(r, Response::Credential { .. }));
    // An agent error reply is mapped like `Client::call`, connection still open.
    let Response::Challenge { nonce } = s.call(&Request::ExtChallenge).unwrap() else { panic!() };
    let r = s.call(&ext_request(&sk, id, &nonce, fill_op(&f, items.github, "https://evil.com")));
    assert_eq!(agent_code(r), ErrorCode::NotFound);
    assert!(format!("{s:?}").starts_with("Session"));
}

#[test]
fn session_after_refused_errors_without_hanging() {
    let (f, items, a, sk, id) = ext_agent("sessref", |_| {});
    let mut s = a.client().session().unwrap();
    let req = ext_request(&sk, id, &[0; 32], fill_op(&f, items.github, "https://github.com"));
    assert_eq!(agent_code(s.call(&req)), ErrorCode::Refused);
    let started = std::time::Instant::now();
    assert!(matches!(s.call(&req), Err(ClientError::Lost | ClientError::Io(_))));
    assert!(started.elapsed() < Duration::from_secs(5), "second call hung");
}

#[test]
fn session_of_a_client_whose_agent_stopped_is_not_running() {
    let f = agent_fixture("sessstop");
    let a = Agent::start(&f.state, |_| {});
    let c = a.client();
    a.client().call(&Request::Stop).unwrap();
    a.join();
    assert!(matches!(c.session(), Err(ClientError::NotRunning)));
}
