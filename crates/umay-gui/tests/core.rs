//! `Core` against an in-process agent: unlock, lock, rollback, other builds,
//! hostile arguments and the lock watcher, without a web view.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;
use umay_agent::client::Client;
use umay_agent::proto::{Request, Response, WriteOp};
mod common;

use common::*;
use umay_gui::core::{Core, TestHooks, cli_exe_path};
use umay_gui::dto::{
    AgentState, AppStatus, AppearanceDto, Arg, FieldReq, ItemReq, ListReq, SearchReq, SummaryDto, UnlockOutcome,
    UnlockReq, UrlReq, VaultReq,
};
use umay_gui::error::{CmdError, StartFailure};
use umay_gui::watch::spawn_lock_watch;
use umay_sys::ipc::{Endpoint, Listener, Stream};
use umay_vault::local::hex;
use umay_vault::model::{
    Card, CustomField, Extra, FieldType, Identity, IdentityField, ItemKind, KindBody, Login, SecretText, TotpItem,
    UrlEntry,
};

fn unlocked(status: &AppStatus) -> Vec<String> {
    match &status.agent {
        AgentState::Running { unlocked } => unlocked.clone(),
        other => panic!("agent not running: {other:?}"),
    }
}

fn not_running(state: &Path) -> bool {
    matches!(Client::stop_any(state), Ok(false))
}

#[test]
fn status_without_profile() {
    let tmp = TempDir::new("noprof");
    let core = Core::new(Some(&tmp.0.join("state")), tmp.0.join("no-such-umay"), true).unwrap();
    let s = core.app_status().unwrap();
    assert_eq!(
        s,
        AppStatus {
            has_profile: false,
            kit_pending: false,
            vaults: vec![],
            agent: AgentState::NotRunning,
            current: None,
            appearance: AppearanceDto::default(),
        }
    );
    assert_eq!(core.current_unlocked().unwrap(), None);
}

#[test]
fn status_lists_vaults() {
    let f = Fixture::new("list");
    let (second, _) = f.add_vault("home");
    let s = f.core().app_status().unwrap();
    assert!(s.has_profile);
    assert_eq!(s.agent, AgentState::NotRunning);
    let vaults: Vec<_> = s.vaults.iter().map(|v| (v.id.clone(), v.name.as_str(), v.is_default)).collect();
    assert_eq!(vaults, [(f.id(), "work", true), (hex(&second), "home", false)]);
}

#[test]
fn unlock_wrong_then_right() {
    let f = Fixture::new("unlock");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    assert_eq!(core.unlock(req(&f.id(), "wrong password here", false)), Err(CmdError::WrongPassword));
    assert_eq!(core.current_unlocked().unwrap(), None);
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    let s = core.app_status().unwrap();
    assert_eq!(unlocked(&s), [f.id()]);
    assert_eq!(s.current, Some(f.id()));
    assert_eq!(core.current_unlocked().unwrap(), Some(true));
}

#[test]
fn unknown_vault_is_not_found() {
    let f = Fixture::new("unknown");
    let core = f.core();
    let other = "ee".repeat(16);
    assert_eq!(core.unlock(req(&other, PASSWORD, false)), Err(CmdError::VaultNotFound));
}

#[test]
fn missing_vault_file_is_reported_before_the_agent() {
    let f = Fixture::new("nofile");
    std::fs::remove_file(&f.vault_path).unwrap();
    assert_eq!(f.core().unlock(req(&f.id(), PASSWORD, false)), Err(CmdError::VaultFileMissing));
    assert!(not_running(&f.state));
}

#[test]
fn rollback_declined_keeps_locked() {
    let f = Fixture::new("rbno");
    f.roll_back();
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    match core.unlock(req(&f.id(), PASSWORD, false)) {
        Ok(UnlockOutcome::RollbackSuspected { seen, found, written_by, .. }) => {
            assert!(seen > found, "{seen} {found}");
            assert_eq!(written_by.len(), 8);
        }
        other => panic!("{other:?}"),
    }
    let s = core.app_status().unwrap();
    assert!(unlocked(&s).is_empty());
    assert_eq!(s.current, None);
    assert_eq!(core.current_unlocked().unwrap(), None);
}

#[test]
fn rollback_accept_requires_password_again() {
    let f = Fixture::new("rbyes");
    f.roll_back();
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::RollbackSuspected { .. })));
    // The request cannot leave the password out.
    let no_password = json!({ "vaultId": f.id(), "acceptRollback": true });
    assert!(serde_json::from_value::<UnlockReq>(no_password).is_err());
    assert_eq!(core.unlock(req(&f.id(), "wrong password here", true)), Err(CmdError::WrongPassword));
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, true)), Ok(UnlockOutcome::Unlocked { .. })));
    assert_eq!(unlocked(&core.app_status().unwrap()), [f.id()]);
}

#[test]
fn lock_all_locks_everything() {
    let f = Fixture::new("lockall");
    let (second, _) = f.add_vault("home");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    for id in [f.id(), hex(&second)] {
        assert!(matches!(core.unlock(req(&id, PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    }
    assert_eq!(unlocked(&core.app_status().unwrap()).len(), 2);
    core.lock_all().unwrap();
    assert!(unlocked(&core.app_status().unwrap()).is_empty());
    assert_eq!(core.current_unlocked().unwrap(), Some(false));
}

#[test]
fn lock_all_without_agent_is_ok() {
    let f = Fixture::new("locknone");
    let core = f.core();
    core.lock_all().unwrap();
    assert_eq!(core.app_status().unwrap().agent, AgentState::NotRunning);
}

#[test]
fn agent_gone_means_not_unlocked() {
    let f = Fixture::new("gone");
    let agent = Agent::start(&f.state, f.build());
    let core = f.core();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Stop).unwrap();
    agent.join();
    assert_eq!(core.current_unlocked().unwrap(), Some(false));
}

#[test]
fn other_build_is_reported_and_stoppable() {
    let f = Fixture::new("other");
    let agent = Agent::start(&f.state, "other-build".into());
    let core = f.core();
    assert_eq!(core.app_status().unwrap().agent, AgentState::OtherBuild);
    assert_eq!(core.unlock(req(&f.id(), PASSWORD, false)), Err(CmdError::AgentOtherBuild));
    core.stop_other_agent().unwrap();
    agent.join();
    assert_eq!(core.app_status().unwrap().agent, AgentState::NotRunning);
    // Nothing left to stop.
    core.stop_other_agent().unwrap();
}

#[test]
fn missing_cli_binary_is_a_typed_error() {
    let f = Fixture::new("nocli");
    let core = f.core();
    assert_eq!(
        core.unlock(req(&f.id(), PASSWORD, false)),
        Err(CmdError::AgentStartFailed { reason: StartFailure::CliMissing })
    );
    assert!(not_running(&f.state));
}

#[test]
#[allow(clippy::print_stderr)] // Says why the test is skipped.
fn refusing_test_build_agent_is_test_build() {
    // The real `umay` of this target directory, built with the test KDF by
    // `cargo test --workspace`. Without the opt-in it refuses to run as agent.
    if std::env::var_os("UMAY_INSECURE_TEST_KDF").is_some() {
        eprintln!("skipped: UMAY_INSECURE_TEST_KDF is set, so the test-build agent would not refuse");
        return;
    }
    let umay = common::real_umay();
    let f = Fixture::new("testbuild");
    let core = Core::new(Some(&f.state), umay, true).unwrap();
    let result = core.unlock(req(&f.id(), PASSWORD, false));
    if !matches!(result, Err(CmdError::AgentStartFailed { .. })) {
        // Not a test build: an agent may have started. Stop it before failing.
        let _ = core.stop_other_agent();
    }
    assert_eq!(
        result.map(|_| ()),
        Err(CmdError::AgentStartFailed { reason: StartFailure::TestBuild }),
        "the umay binary must be the test-KDF build: run `cargo test --workspace`"
    );
    assert!(not_running(&f.state));
}

#[test]
fn cli_path_without_override_is_next_to_the_app() {
    // The test binary lives in target/*/deps, where no `umay` executable is.
    if std::env::var_os("UMAY_CLI_PATH").is_some() {
        return;
    }
    assert_eq!(cli_exe_path(), Err(CmdError::AgentStartFailed { reason: StartFailure::CliMissing }));
}

#[test]
fn hostile_arguments_are_rejected() {
    let f = Fixture::new("hostile");
    let core = f.core();
    let extra = json!({ "vaultId": f.id(), "password": PASSWORD, "acceptRollback": false, "idleSecs": 1 });
    assert!(serde_json::from_value::<UnlockReq>(extra).is_err());
    let invalid = |field| Err(CmdError::InvalidArgument { field });
    assert_eq!(core.unlock(req(&f.id(), &"x".repeat(1025), false)), invalid("password"));
    // 1025 bytes of two-byte characters.
    assert_eq!(core.unlock(req(&f.id(), &format!("{}x", "ä".repeat(512)), false)), invalid("password"));
    assert_eq!(core.unlock(req(&f.id(), "", false)), invalid("password"));
    for id in ["not-hex", &f.id().to_uppercase(), &f.id()[..30], &format!("{}00", f.id()), "../../etc/passwd"] {
        assert_eq!(core.unlock(req(id, PASSWORD, false)), invalid("vaultId"), "{id}");
    }
    // Rejected before any agent was asked: none was started (the launcher's
    // executable is missing, so a start attempt would have failed with
    // `AgentStartFailed`, and none is listening now).
    assert!(not_running(&f.state));
    // At the limit the request passes validation and reaches the launcher.
    assert_eq!(
        core.unlock(req(&f.id(), &"x".repeat(1024), false)),
        Err(CmdError::AgentStartFailed { reason: StartFailure::CliMissing })
    );
}

#[test]
fn errors_and_debug_contain_no_secret() {
    const SECRET: &str = "s3cret-Marker-7f1e";
    let f = Fixture::new("leak");
    let mut errors = Vec::new();
    {
        let _agent = Agent::start(&f.state, f.build());
        let core = f.core();
        errors.push(core.unlock(req(&f.id(), SECRET, false)).unwrap_err());
        errors.push(core.unlock(req(&f.id(), &SECRET.repeat(100), false)).unwrap_err());
        errors.push(core.unlock(req(SECRET, SECRET, false)).unwrap_err());
        assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
        let l = Login {
            password: text(SECRET),
            urls: vec![UrlEntry {
                url: SecretText::new(format!("javascript:{SECRET}")),
                match_mode: None,
                extra: Extra::new(),
            }],
            ..Login::default()
        };
        let id = &f.seed(vec![(ItemKind::Login, data(SECRET, KindBody::Login(l)))])[0];
        let password = json!({ "field": "password" });
        errors.push(core.reveal_field(field_req(&f, id, 7, password.clone())).unwrap_err());
        errors.push(core.reveal_field(field_req(&f, id, 1, json!({ "field": "cvv" }))).unwrap_err());
        errors.push(core.totp_code(item_req(&f, id)).unwrap_err());
        errors.push(core.copy_field(field_req(&f, id, 1, password.clone())).unwrap_err());
        errors.push(core.open_item_url(url_req(&f, id, 1, 0)).unwrap_err());
        let r = core.reveal_field(field_req(&f, id, 1, password.clone())).unwrap();
        assert_eq!(r.value.as_str(), SECRET);
        let dbg = format!("{r:?}");
        assert!(!dbg.contains(SECRET), "{dbg}");
        let dbg = format!("{:?}", field_req(&f, id, 1, password));
        assert!(!dbg.contains(SECRET), "{dbg}");
    }
    errors.push(f.core().unlock(req(&f.id(), SECRET, false)).unwrap_err());
    let agent = Agent::start(&f.state, "other-build".into());
    errors.push(f.core().unlock(req(&f.id(), SECRET, true)).unwrap_err());
    drop(agent);
    assert_eq!(
        errors,
        [
            CmdError::WrongPassword,
            CmdError::InvalidArgument { field: "password" },
            CmdError::InvalidArgument { field: "vaultId" },
            CmdError::ItemChanged,
            CmdError::NoSuchField,
            CmdError::NoTotp,
            CmdError::ClipboardFailed,
            CmdError::UrlNotOpenable,
            CmdError::AgentStartFailed { reason: StartFailure::CliMissing },
            CmdError::AgentOtherBuild,
        ]
    );
    errors.push(CmdError::OpenFailed);
    for e in &errors {
        for text in [e.to_string(), format!("{e:?}"), serde_json::to_string(e).unwrap()] {
            assert!(!text.contains(SECRET), "{text}");
        }
    }
    let dbg = format!("{:?}", req(&f.id(), SECRET, true));
    assert!(!dbg.contains(SECRET), "{dbg}");
}

/// Poll interval of the watcher in these tests (production: 2 s).
const POLL: Duration = Duration::from_millis(200);

/// An `on_locked` callback that counts its calls.
fn counter() -> (Arc<AtomicUsize>, impl Fn() + Send + 'static) {
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    (count, move || {
        c.fetch_add(1, Ordering::SeqCst);
    })
}

/// Waits until `count` reaches 1; returns how long it took, or `None` after
/// `within`.
fn first_call(count: &AtomicUsize, within: Duration) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < within {
        if count.load(Ordering::SeqCst) > 0 {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[test]
fn watch_fires_on_cli_lock() {
    let f = Fixture::new("wlock");
    let _agent = Agent::start(&f.state, f.build());
    let core = Arc::new(f.core());
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    let (count, on_locked) = counter();
    let watch = spawn_lock_watch(Arc::clone(&core), POLL, on_locked);
    std::thread::sleep(POLL * 3);
    assert_eq!(count.load(Ordering::SeqCst), 0, "fired while unlocked");
    // A separate client, as `umay lock` would be.
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Lock { vault_id: None }).unwrap();
    assert!(first_call(&count, Duration::from_secs(3)).is_some(), "not called within 3 s");
    std::thread::sleep(POLL * 5);
    assert_eq!(count.load(Ordering::SeqCst), 1, "called more than once");
    watch.stop();
}

#[test]
fn watch_fires_when_agent_dies() {
    let f = Fixture::new("wdie");
    let agent = Agent::start(&f.state, f.build());
    let core = Arc::new(f.core());
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    let (count, on_locked) = counter();
    let watch = spawn_lock_watch(Arc::clone(&core), POLL, on_locked);
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Stop).unwrap();
    agent.join();
    assert!(first_call(&count, Duration::from_secs(3)).is_some(), "not called within 3 s");
    std::thread::sleep(POLL * 3);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    watch.stop();
}

#[test]
fn watch_silent_while_locked() {
    let f = Fixture::new("wsilent");
    let _agent = Agent::start(&f.state, f.build());
    let core = Arc::new(f.core());
    // A failed unlock selects nothing.
    assert_eq!(core.unlock(req(&f.id(), "wrong password here", false)), Err(CmdError::WrongPassword));
    let (count, on_locked) = counter();
    let watch = spawn_lock_watch(Arc::clone(&core), POLL, on_locked);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(count.load(Ordering::SeqCst), 0);
    watch.stop();
}

/// Listens on the agent endpoint of `state` and answers every connection with
/// a frame header announcing more than the frame limit: the client sees an
/// I/O error, as with an agent that runs but cannot be talked to.
struct BrokenAgent {
    ep: Endpoint,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl BrokenAgent {
    fn start(state: &Path) -> Self {
        let ep = Endpoint::for_state_dir(state).unwrap();
        let listener = Listener::bind(&ep, &umay_vault::session::lock_dir(state)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let _ = s.write_all(&[0xff; 4]);
            }
        });
        Self { ep, stop, handle: Some(handle) }
    }
}

impl Drop for BrokenAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocked `accept`.
        drop(Stream::connect(&self.ep));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn watch_fires_when_agent_unreachable() {
    // `current_unlocked` failing (an agent that runs but cannot be talked to)
    // counts as locked: fail closed.
    let f = Fixture::new("wunreach");
    let agent = Agent::start(&f.state, f.build());
    let core = Arc::new(f.core());
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    let (count, on_locked) = counter();
    // `spawn_lock_watch` reads the starting state (unlocked) before it
    // returns; its next poll is 1.5 s later, long after the swap below. So
    // the only state it sees after "unlocked" is the error, not "no agent".
    let watch = spawn_lock_watch(Arc::clone(&core), Duration::from_millis(1500), on_locked);
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Stop).unwrap();
    agent.join();
    let _broken = BrokenAgent::start(&f.state);
    assert!(core.current_unlocked().is_err(), "the broken agent must make the status check fail");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(first_call(&count, Duration::from_secs(3)).is_some(), "not called within 3 s");
    watch.stop();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

// ----- browse -----

fn list_req(f: &Fixture, trash: bool, kind: Option<&str>) -> ListReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "trash": trash, "kind": kind })).unwrap()
}

fn search_req(f: &Fixture, query: &str) -> SearchReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "query": query })).unwrap()
}

fn vault_req(id: &str) -> VaultReq {
    serde_json::from_value(json!({ "vaultId": id })).unwrap()
}

fn titles(list: &[SummaryDto]) -> Vec<&str> {
    list.iter().map(|s| s.title.as_str()).collect()
}

#[test]
fn list_by_kind_and_trash() {
    let (f, _agent, core) = unlocked_fixture("blist");
    let ids = f.seed(vec![login("GitHub", "octo"), note("Diary"), card("Visa")]);
    let mut c = Client::connect(&f.state, &f.build()).unwrap();
    let trash = WriteOp::Trash { id: item_id(&ids[1]) };
    assert!(matches!(c.call(&Request::Write { vault_id: f.vault_id, ops: vec![trash] }), Ok(Response::Written(_))));

    let active = core.list_items(list_req(&f, false, None)).unwrap();
    assert_eq!(titles(&active), ["GitHub", "Visa"]);
    assert_eq!(active[0].id, ids[0]);
    assert_eq!(serde_json::to_value(&active[1]).unwrap()["kind"], json!("card"));
    assert_eq!(active[1].subtitle, "•••• 1111");

    let cards = core.list_items(list_req(&f, false, Some("card"))).unwrap();
    assert_eq!(titles(&cards), ["Visa"]);
    let trashed = core.list_items(list_req(&f, true, None)).unwrap();
    assert_eq!(titles(&trashed), ["Diary"]);
    assert_eq!(trashed[0].id, ids[1]);
    assert!(core.list_items(list_req(&f, true, Some("login"))).unwrap().is_empty());
}

#[test]
fn search_matches_title_and_username() {
    let (f, _agent, core) = unlocked_fixture("bsearch");
    f.seed(vec![login("GitHub", "octo"), login("Bank", "alice@bank.test"), note("Diary")]);
    assert_eq!(titles(&core.search_items(search_req(&f, "git")).unwrap()), ["GitHub"]);
    assert_eq!(titles(&core.search_items(search_req(&f, "ALICE")).unwrap()), ["Bank"]);
    assert!(core.search_items(search_req(&f, "zzz")).unwrap().is_empty());
    // An empty query is the active list.
    assert_eq!(titles(&core.search_items(search_req(&f, "")).unwrap()), ["Bank", "Diary", "GitHub"]);
    // Secrets are not searched.
    assert!(core.search_items(search_req(&f, "SECRET-PW")).unwrap().is_empty());
}

#[test]
fn select_locked_vault_returns_false() {
    let f = Fixture::new("bselect");
    let (second, _) = f.add_vault("home");
    let second = hex(&second);
    let core = f.core();
    // No agent: nothing is unlocked.
    assert_eq!(core.select_vault(vault_req(&f.id())), Ok(false));
    let _agent = Agent::start(&f.state, f.build());
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    assert_eq!(core.select_vault(vault_req(&second)), Ok(false));
    assert_eq!(core.app_status().unwrap().current, Some(f.id()));
    assert_eq!(core.select_vault(vault_req(&f.id())), Ok(true));
    assert!(matches!(core.unlock(req(&second, PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    assert_eq!(core.app_status().unwrap().current, Some(second.clone()));
    assert_eq!(core.select_vault(vault_req(&f.id())), Ok(true));
    assert_eq!(core.app_status().unwrap().current, Some(f.id()));
    // Unregistered: not unlocked either.
    assert_eq!(core.select_vault(vault_req(&"ee".repeat(16))), Ok(false));
    assert_eq!(core.app_status().unwrap().current, Some(f.id()));
    // The locked vault's items cannot be listed.
    core.lock_all().unwrap();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    let other: ListReq = serde_json::from_value(json!({ "vaultId": second, "trash": false })).unwrap();
    assert_eq!(core.list_items(other), Err(CmdError::Locked));
}

/// One item of every kind, with marker values in every secret field: a
/// login (password, earlier password, hidden custom field, TOTP), a note, a
/// card, an identity and a TOTP item.
fn seed_every_kind(f: &Fixture) -> Vec<String> {
    let mut l = Login {
        username: text("alice"),
        password: text("SECRET-PW"),
        urls: vec![UrlEntry {
            url: SecretText::new("https://xn--pple-43d.com/login"),
            match_mode: None,
            extra: Extra::new(),
        }],
        totp: Some(totp_params()),
        notes: text("login notes"),
        ..Login::default()
    };
    l.password_history.push((50, SecretText::new("SECRET-OLD-PW")));
    let mut login_data = data("Login", KindBody::Login(l));
    login_data.custom_fields = vec![
        CustomField {
            name: SecretText::new("Recovery"),
            field_type: FieldType::Hidden,
            value: SecretText::new("SECRET-HIDDEN"),
            extra: Extra::new(),
        },
        CustomField {
            name: SecretText::new("Memo"),
            field_type: FieldType::Text,
            value: SecretText::new("plain memo"),
            extra: Extra::new(),
        },
    ];
    login_data.tags = vec![SecretText::new("work")];
    login_data.favourite = Some(true);
    let mut ident = Identity::default();
    ident.set(IdentityField::Email, text("alice@example.test"));
    ident.set(IdentityField::GivenName, text("Alice"));
    ident.set(IdentityField::Notes, text("identity notes"));
    let totp = TotpItem { params: totp_params(), notes: None, extra: Extra::new() };
    f.seed(vec![
        (ItemKind::Login, login_data),
        note("Diary"),
        card("Visa"),
        (ItemKind::Identity, data("Me", KindBody::Identity(ident))),
        (ItemKind::Totp, data("2FA", KindBody::Totp(totp))),
    ])
}

#[test]
fn item_view_contains_no_secret() {
    const SECRETS: [&str; 8] = [
        "SECRET-PW",
        "SECRET-OLD-PW",
        "SECRET-CVV",
        "SECRET-PIN",
        "4111111111111111",
        "SECRET-HIDDEN",
        "JBSWY3DPEHPK3PXP",
        // The TOTP secret bytes as hex and as a JSON byte array.
        "48656c6c6f21deadbeef",
    ];
    let (f, _agent, core) = unlocked_fixture("bsecret");
    let ids = seed_every_kind(&f);
    let mut views = Vec::new();
    for id in &ids {
        let v = core.item_view(item_req(&f, id)).unwrap();
        let json = serde_json::to_string(&v).unwrap();
        for secret in SECRETS {
            assert!(!json.contains(secret), "{secret} in {json}");
            assert!(!format!("{v:?}").contains(secret));
        }
        assert!(!json.contains("[72,101,108"), "{json}");
        assert_eq!(v.id, *id);
        views.push(serde_json::to_value(&v).unwrap());
    }
    let [login, note, card, ident, totp] = views.try_into().unwrap();
    assert_eq!(login["body"]["hasPassword"], json!(true));
    assert_eq!(login["body"]["username"], json!("alice"));
    assert_eq!(login["body"]["historyCount"], json!(1));
    assert_eq!(login["body"]["notes"], json!("login notes"));
    assert_eq!(login["body"]["urls"][0]["punycode"], json!(true));
    assert_eq!(
        login["body"]["totp"],
        json!({ "issuer": "ACME", "account": "alice@acme.test", "algorithm": "SHA1", "digits": 6, "period": 30 })
    );
    assert_eq!(
        login["custom"],
        json!([
            { "index": 0, "name": "Recovery", "fieldType": "hidden" },
            { "index": 1, "name": "Memo", "fieldType": "text", "value": "plain memo" },
        ])
    );
    assert_eq!((login["kind"].clone(), login["favourite"].clone()), (json!("login"), json!(true)));
    assert_eq!(login["tags"], json!(["work"]));
    assert_eq!(login["revision"], json!(1));
    assert_eq!(login["trashed"], json!(false));
    assert_eq!(login["conflictOf"], json!(null));
    assert_eq!(note["body"], json!({ "kind": "note", "body": "note body" }));
    assert_eq!(
        card["body"],
        json!({
            "kind": "card", "cardholder": "Alice Example", "hasNumber": true, "numberLast4": "1111",
            "expiry": { "month": 4, "year": 2030 }, "hasCvv": true, "hasPin": true,
        })
    );
    let card_json = card.to_string();
    assert!(card_json.contains(r#""numberLast4":"1111""#), "{card_json}");
    assert_eq!(
        ident["body"],
        json!({
            "kind": "identity",
            "fields": [{ "name": "given", "value": "Alice" }, { "name": "email", "value": "alice@example.test" }],
            "notes": "identity notes",
        })
    );
    assert_eq!(totp["body"]["kind"], json!("totp"));
    assert_eq!(totp["body"]["totp"]["issuer"], json!("ACME"));
    assert!(totp["body"].get("notes").is_none());
}

#[test]
fn short_card_number_and_empty_identity_fields() {
    let (f, _agent, core) = unlocked_fixture("bshort");
    let c = Card { number: text("1234"), ..Card::default() };
    let mut ident = Identity::default();
    ident.set(IdentityField::Email, text(""));
    ident.set(IdentityField::City, text("Ankara"));
    let ids = f.seed(vec![
        (ItemKind::Card, data("Short", KindBody::Card(c))),
        (ItemKind::Identity, data("Me", KindBody::Identity(ident))),
    ]);
    let card = serde_json::to_value(core.item_view(item_req(&f, &ids[0])).unwrap()).unwrap();
    assert_eq!(card["body"]["hasNumber"], json!(true));
    assert!(card["body"].get("numberLast4").is_none(), "{card}");
    assert!(!card.to_string().contains("1234"), "{card}");
    let r = core.reveal_field(field_req(&f, &ids[0], 1, json!({ "field": "cardNumber" }))).unwrap();
    assert_eq!(r.value.as_str(), "1234");
    // The empty email has no row; the city row can be revealed.
    let ident = serde_json::to_value(core.item_view(item_req(&f, &ids[1])).unwrap()).unwrap();
    assert_eq!(ident["body"]["fields"], json!([{ "name": "city", "value": "Ankara" }]));
    let email = json!({ "field": "identity", "name": "email" });
    assert_eq!(core.reveal_field(field_req(&f, &ids[1], 1, email)).unwrap_err(), CmdError::NoSuchField);
    let city = json!({ "field": "identity", "name": "city" });
    assert_eq!(core.reveal_field(field_req(&f, &ids[1], 1, city)).unwrap().value.as_str(), "Ankara");
}

#[test]
fn item_view_of_trashed_and_missing_items() {
    let (f, _agent, core) = unlocked_fixture("bmissing");
    let ids = f.seed(vec![note("Diary")]);
    let mut c = Client::connect(&f.state, &f.build()).unwrap();
    let trash = WriteOp::Trash { id: item_id(&ids[0]) };
    assert!(matches!(c.call(&Request::Write { vault_id: f.vault_id, ops: vec![trash] }), Ok(Response::Written(_))));
    let v = core.item_view(item_req(&f, &ids[0])).unwrap();
    assert!(v.trashed);
    assert_eq!(v.revision, 2);
    assert_eq!(core.item_view(item_req(&f, &"ab".repeat(16))), Err(CmdError::ItemNotFound));
}

#[test]
fn browse_after_cli_lock_is_locked() {
    let (f, _agent, core) = unlocked_fixture("block");
    let ids = f.seed(vec![note("Diary")]);
    assert_eq!(core.list_items(list_req(&f, false, None)).unwrap().len(), 1);
    // A separate client, as `umay lock` would be.
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Lock { vault_id: None }).unwrap();
    assert_eq!(core.list_items(list_req(&f, false, None)), Err(CmdError::Locked));
    assert_eq!(core.search_items(search_req(&f, "d")), Err(CmdError::Locked));
    assert_eq!(core.item_view(item_req(&f, &ids[0])).map(|_| ()), Err(CmdError::Locked));
    assert_eq!(core.select_vault(vault_req(&f.id())), Ok(false));
}

#[test]
fn browse_without_agent_is_locked_and_starts_none() {
    let f = Fixture::new("bnoagent");
    let core = f.core();
    assert_eq!(core.list_items(list_req(&f, false, None)), Err(CmdError::Locked));
    assert_eq!(core.search_items(search_req(&f, "x")), Err(CmdError::Locked));
    assert_eq!(core.item_view(item_req(&f, &"ab".repeat(16))).map(|_| ()), Err(CmdError::Locked));
    assert!(not_running(&f.state));
}

fn invalid<T>(field: &'static str) -> Result<T, CmdError> {
    Err(CmdError::InvalidArgument { field })
}

#[test]
fn hostile_browse_arguments() {
    let f = Fixture::new("bhostile");
    let core = f.core();
    let item = "ab".repeat(16);
    for id in ["not-hex", &f.id().to_uppercase(), &f.id()[..30], &format!("{}00", f.id()), "../../etc/passwd"] {
        assert_eq!(core.select_vault(vault_req(id)), invalid("vaultId"), "{id}");
        let list: ListReq = serde_json::from_value(json!({ "vaultId": id, "trash": false })).unwrap();
        assert_eq!(core.list_items(list), invalid("vaultId"));
        let search: SearchReq = serde_json::from_value(json!({ "vaultId": id, "query": "x" })).unwrap();
        assert_eq!(core.search_items(search), invalid("vaultId"));
        let view: ItemReq = serde_json::from_value(json!({ "vaultId": id, "itemId": item })).unwrap();
        assert_eq!(core.item_view(view).map(|_| ()), invalid("vaultId"));
        assert_eq!(core.item_view(item_req(&f, id)).map(|_| ()), invalid("itemId"));
    }
    assert_eq!(core.search_items(search_req(&f, &"q".repeat(257))), invalid("query"));
    // 257 bytes of two-byte characters and one ASCII byte.
    assert_eq!(core.search_items(search_req(&f, &format!("{}x", "ä".repeat(128)))), invalid("query"));
    // Unknown keys, wrong types and missing keys fail as a fixed argument error.
    let bad = [
        json!({ "vaultId": f.id(), "trash": false, "state": 2 }),
        json!({ "vaultId": f.id(), "trash": "yes" }),
        json!({ "vaultId": f.id(), "trash": false, "kind": "password" }),
        json!({ "vaultId": f.id() }),
    ];
    for v in bad {
        let arg: Arg<ListReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").map(|_| ()), invalid("req"));
    }
    let arg: Arg<SearchReq> = serde_json::from_value(json!({ "vaultId": f.id(), "query": "x", "all": true })).unwrap();
    assert_eq!(arg.parse("req").map(|_| ()), invalid("req"));
    let arg: Arg<ItemReq> =
        serde_json::from_value(json!({ "vaultId": f.id(), "itemId": item, "reveal": "password" })).unwrap();
    assert_eq!(arg.parse("req").map(|_| ()), invalid("req"));
    let arg: Arg<VaultReq> = serde_json::from_value(json!({ "vaultId": f.id(), "unlock": true })).unwrap();
    assert_eq!(arg.parse("req").map(|_| ()), invalid("req"));
    // Valid arguments get as far as the agent: none runs, so `Locked`, and
    // none was started.
    assert_eq!(core.search_items(search_req(&f, &"q".repeat(256))), Err(CmdError::Locked));
    assert!(not_running(&f.state));
}

// ----- reveal, copy, TOTP, open -----

// Callers build `field` with `json!` in place.
#[allow(clippy::needless_pass_by_value)]
fn field_req(f: &Fixture, item_id: &str, revision: u64, field: serde_json::Value) -> FieldReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "itemId": item_id, "revision": revision, "field": field }))
        .unwrap()
}

fn url_req(f: &Fixture, item_id: &str, revision: u64, index: u32) -> UrlReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "itemId": item_id, "revision": revision, "index": index }))
        .unwrap()
}

fn reveal(core: &Core, f: &Fixture, item_id: &str, field: serde_json::Value) -> Result<String, CmdError> {
    core.reveal_field(field_req(f, item_id, 1, field)).map(|r| r.value.as_str().to_owned())
}

/// Makes `open_item_url` of `core` write to `sink` instead of the browser.
fn open_into(core: &mut Core, sink: &Path) {
    core.set_test_hooks(TestHooks { open_sink: Some(sink.to_path_buf()), ..TestHooks::default() }).unwrap();
}

#[test]
fn reveal_one_field_each_kind() {
    let (f, _agent, core) = unlocked_fixture("rkinds");
    let ids = seed_every_kind(&f);
    let (login, note, card, ident) = (&ids[0], &ids[1], &ids[2], &ids[3]);
    let cases = [
        (login, json!({ "field": "password" }), "SECRET-PW"),
        (login, json!({ "field": "username" }), "alice"),
        (login, json!({ "field": "notes" }), "login notes"),
        (login, json!({ "field": "url", "index": 0 }), "https://xn--pple-43d.com/login"),
        (login, json!({ "field": "custom", "index": 0 }), "SECRET-HIDDEN"),
        (login, json!({ "field": "custom", "index": 1 }), "plain memo"),
        (note, json!({ "field": "noteBody" }), "note body"),
        (card, json!({ "field": "cvv" }), "SECRET-CVV"),
        (card, json!({ "field": "pin" }), "SECRET-PIN"),
        (card, json!({ "field": "cardNumber" }), "4111111111111111"),
        (card, json!({ "field": "cardholder" }), "Alice Example"),
        (ident, json!({ "field": "identity", "name": "email" }), "alice@example.test"),
        (ident, json!({ "field": "identity", "name": "given" }), "Alice"),
        (ident, json!({ "field": "notes" }), "identity notes"),
    ];
    for (id, field, expected) in cases {
        assert_eq!(reveal(&core, &f, id, field.clone()).as_deref(), Ok(expected), "{field}");
    }
    let r = core.reveal_field(field_req(&f, login, 1, json!({ "field": "password" }))).unwrap();
    assert_eq!(serde_json::to_value(&r).unwrap(), json!({ "value": "SECRET-PW" }));
    assert!(!format!("{r:?}").contains("SECRET-PW"));
}

#[test]
fn reveal_totp_is_invalid() {
    let (f, _agent, core) = unlocked_fixture("rtotp");
    let ids = seed_every_kind(&f);
    for id in [&ids[0], &ids[4]] {
        assert_eq!(reveal(&core, &f, id, json!({ "field": "totp" })), invalid("field"));
    }
}

#[test]
fn stale_revision_is_item_changed() {
    let (f, _agent, mut core) = unlocked_fixture("rstale");
    let tmp = TempDir::new("rstale-sink");
    let sink = tmp.0.join("open.txt");
    open_into(&mut core, &sink);
    let l = Login {
        password: text("SECRET-PW"),
        urls: vec![UrlEntry { url: SecretText::new("example.com"), match_mode: None, extra: Extra::new() }],
        ..Login::default()
    };
    let ids = f.seed(vec![(ItemKind::Login, data("Site", KindBody::Login(l.clone())))]);
    let old = core.item_view(item_req(&f, &ids[0])).unwrap().revision;
    let update = WriteOp::Update {
        id: item_id(&ids[0]),
        base_revision: old,
        kind: ItemKind::Login,
        data: data("Site renamed", KindBody::Login(l)),
    };
    let mut c = Client::connect(&f.state, &f.build()).unwrap();
    assert!(matches!(c.call(&Request::Write { vault_id: f.vault_id, ops: vec![update] }), Ok(Response::Written(_))));
    let password = json!({ "field": "password" });
    assert_eq!(
        core.reveal_field(field_req(&f, &ids[0], old, password.clone())).map(|_| ()),
        Err(CmdError::ItemChanged)
    );
    assert_eq!(core.copy_field(field_req(&f, &ids[0], old, password.clone())), Err(CmdError::ItemChanged));
    assert_eq!(core.open_item_url(url_req(&f, &ids[0], old, 0)), Err(CmdError::ItemChanged));
    assert!(!sink.exists());
    // The new revision works.
    let new = core.item_view(item_req(&f, &ids[0])).unwrap().revision;
    assert_eq!(core.reveal_field(field_req(&f, &ids[0], new, password)).unwrap().value.as_str(), "SECRET-PW");
}

#[test]
fn missing_field_is_no_such_field() {
    let (f, _agent, mut core) = unlocked_fixture("rmissing");
    let tmp = TempDir::new("rmissing-sink");
    let sink = tmp.0.join("open.txt");
    open_into(&mut core, &sink);
    let ids = seed_every_kind(&f);
    let (login, note) = (&ids[0], &ids[1]);
    for field in [
        json!({ "field": "custom", "index": 5 }),
        json!({ "field": "url", "index": 3 }),
        json!({ "field": "cvv" }),
        json!({ "field": "noteBody" }),
        json!({ "field": "identity", "name": "email" }),
    ] {
        assert_eq!(reveal(&core, &f, login, field.clone()), Err(CmdError::NoSuchField), "{field}");
        assert_eq!(core.copy_field(field_req(&f, login, 1, field.clone())), Err(CmdError::NoSuchField), "{field}");
    }
    assert_eq!(reveal(&core, &f, note, json!({ "field": "password" })), Err(CmdError::NoSuchField));
    assert_eq!(core.copy_field(field_req(&f, note, 1, json!({ "field": "totp" }))), Err(CmdError::NoSuchField));
    assert_eq!(core.open_item_url(url_req(&f, login, 1, 3)), Err(CmdError::NoSuchField));
    assert_eq!(core.open_item_url(url_req(&f, note, 1, 0)), Err(CmdError::NoSuchField));
    assert!(!sink.exists());
}

#[test]
fn totp_code_matches_generator() {
    let (f, _agent, core) = unlocked_fixture("rtotpcode");
    let ids = seed_every_kind(&f);
    let g = umay_totp::Totp::new(TOTP_SECRET, umay_totp::Algorithm::Sha1, 6, 30).unwrap();
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for id in [&ids[0], &ids[4]] {
        let before = g.generate(now());
        let dto = core.totp_code(item_req(&f, id)).unwrap();
        let after = g.generate(now());
        // A step boundary may pass during the call.
        assert!(dto.code.as_str() == before.as_str() || dto.code.as_str() == after.as_str());
        assert_eq!(dto.code.len(), 6);
        assert_eq!(dto.period, 30);
        assert!((1..=30).contains(&dto.seconds_left), "{}", dto.seconds_left);
        let json = serde_json::to_value(&dto).unwrap();
        assert_eq!(json["code"], json!(dto.code.as_str()));
        assert!(json["clock"].is_array());
        assert!(!format!("{dto:?}").contains(dto.code.as_str()));
    }
}

#[test]
fn totp_on_note_is_no_totp() {
    let (f, _agent, core) = unlocked_fixture("rnototp");
    let ids = seed_every_kind(&f);
    for id in [&ids[1], &ids[2], &ids[3]] {
        assert_eq!(core.totp_code(item_req(&f, id)).map(|_| ()), Err(CmdError::NoTotp));
    }
    // A login without TOTP parameters.
    let ids = f.seed(vec![login("Plain", "bob")]);
    assert_eq!(core.totp_code(item_req(&f, &ids[0])).map(|_| ()), Err(CmdError::NoTotp));
}

#[test]
fn open_url_rejects_non_http() {
    let (f, _agent, mut core) = unlocked_fixture("ropen");
    let tmp = TempDir::new("ropen-sink");
    let sink = tmp.0.join("open.txt");
    open_into(&mut core, &sink);
    let url = |u: &str| UrlEntry { url: SecretText::new(u), match_mode: None, extra: Extra::new() };
    let l =
        Login { urls: vec![url("javascript:x"), url("file:///etc/passwd"), url("example.com")], ..Login::default() };
    let ids = f.seed(vec![(ItemKind::Login, data("Site", KindBody::Login(l)))]);
    assert_eq!(core.open_item_url(url_req(&f, &ids[0], 1, 0)), Err(CmdError::UrlNotOpenable));
    assert_eq!(core.open_item_url(url_req(&f, &ids[0], 1, 1)), Err(CmdError::UrlNotOpenable));
    assert!(!sink.exists());
    core.open_item_url(url_req(&f, &ids[0], 1, 2)).unwrap();
    assert_eq!(std::fs::read_to_string(&sink).unwrap(), "https://example.com/\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn copy_without_helper_is_clipboard_failed() {
    // The fixture's `umay` path does not exist: the helper cannot start.
    let (f, _agent, core) = unlocked_fixture("rnohelper");
    let ids = seed_every_kind(&f);
    let e = core.copy_field(field_req(&f, &ids[0], 1, json!({ "field": "password" }))).unwrap_err();
    assert_eq!(e, CmdError::ClipboardFailed);
    for text in [e.to_string(), format!("{e:?}"), serde_json::to_string(&e).unwrap()] {
        assert!(!text.contains("SECRET-PW"), "{text}");
    }
}

#[test]
fn test_hooks_need_a_test_build() {
    // This test binary is a test build, so the hooks are accepted.
    assert!(umay_app::insecure_test_build());
    let f = Fixture::new("rhooks");
    let mut core = f.core();
    assert_eq!(core.set_test_hooks(TestHooks::default()), Ok(()));
}

#[test]
fn hostile_field_arguments() {
    let f = Fixture::new("rhostile");
    let core = f.core();
    let item = "ab".repeat(16);
    for field in [
        json!({ "field": "custom", "index": 1024 }),
        json!({ "field": "url", "index": 1024 }),
        json!({ "field": "identity", "name": "notes" }),
        json!({ "field": "identity", "name": "Email" }),
        json!({ "field": "identity", "name": "x".repeat(5000) }),
    ] {
        assert_eq!(core.reveal_field(field_req(&f, &item, 1, field.clone())).map(|_| ()), invalid("field"), "{field}");
        assert_eq!(core.copy_field(field_req(&f, &item, 1, field)), invalid("field"));
    }
    assert_eq!(core.open_item_url(url_req(&f, &item, 1, 1024)), invalid("index"));
    let bad_vault: FieldReq = serde_json::from_value(
        json!({ "vaultId": "x", "itemId": item, "revision": 1, "field": { "field": "password" } }),
    )
    .unwrap();
    assert_eq!(core.reveal_field(bad_vault).map(|_| ()), invalid("vaultId"));
    for v in [
        json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "field": { "field": "password", "index": 0 } }),
        json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "field": { "field": "secret" } }),
        json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "field": "password" }),
        json!({ "vaultId": f.id(), "itemId": item, "field": { "field": "password" } }),
        json!({ "vaultId": f.id(), "itemId": item, "revision": -1, "field": { "field": "password" } }),
        json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "field": { "field": "url" } }),
        json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "field": { "field": "password" }, "all": true }),
    ] {
        let arg: Arg<FieldReq> = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(arg.parse("req").map(|_| ()), invalid("req"), "{v}");
    }
    let arg: Arg<UrlReq> =
        serde_json::from_value(json!({ "vaultId": f.id(), "itemId": item, "revision": 1, "index": 0, "x": 1 }))
            .unwrap();
    assert_eq!(arg.parse("req").map(|_| ()), invalid("req"));
    // Valid arguments reach the agent: none runs, so `Locked`, and none started.
    assert_eq!(
        core.reveal_field(field_req(&f, &item, 1, json!({ "field": "pin" }))).map(|_| ()),
        Err(CmdError::Locked)
    );
    assert_eq!(core.copy_field(field_req(&f, &item, 1, json!({ "field": "totp" }))), Err(CmdError::Locked));
    assert_eq!(core.totp_code(item_req(&f, &item)).map(|_| ()), Err(CmdError::Locked));
    assert_eq!(core.open_item_url(url_req(&f, &item, 1, 0)), Err(CmdError::Locked));
    assert!(not_running(&f.state));
}

#[test]
fn watch_clears_holds_on_lock() {
    use umay_gui::core::{PickPurpose, TestHooks};
    use umay_gui::dto::PickReq;

    let f = Fixture::new("wholds");
    let _agent = Agent::start(&f.state, f.build());
    let mut core = f.core();
    let dialogs = ScriptedDialogs::new([Some(f.tmp.0.join("sync").join("a.umay"))]);
    core.set_test_hooks(TestHooks { dialogs: Some(Box::new(dialogs)), ..TestHooks::default() }).unwrap();
    let core = Arc::new(core);
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    core.pick_new_vault_path(PickReq { title: "t".into(), name: None }).unwrap();
    let (count, on_locked) = counter();
    let watch = spawn_lock_watch(Arc::clone(&core), POLL, on_locked);
    Client::connect(&f.state, &f.build()).unwrap().call(&Request::Lock { vault_id: None }).unwrap();
    assert!(first_call(&count, Duration::from_secs(3)).is_some(), "not called within 3 s");
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
    watch.stop();
}
