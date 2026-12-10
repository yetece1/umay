//! `Core`'s browser side against an in-process agent: confirming a pairing
//! request the way an extension makes it, the paired browsers and the
//! browser support (native messaging host manifests).

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use p256::ecdsa::SigningKey;
use umay_agent::client::{Client, ClientError};
use umay_agent::proto::{ErrorCode, ExtOp, PairState, Request, Response};
use umay_gui::core::Core;
#[cfg(unix)]
use umay_gui::dto::BrowserSupportState;
use umay_gui::dto::{PairOutcomeDto, PendingPairingDto};
use umay_gui::error::CmdError;
use umay_vault::local::hex;

const LABEL: &str = "<img src=x onerror=alert(1)>";
const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

/// The extension's key.
fn ext_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

fn public_key(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

fn client(f: &Fixture) -> Client {
    Client::connect(&f.state, &f.build()).unwrap()
}

/// Asks to pair as an extension would; returns the code it shows.
fn request_pairing(f: &Fixture, sk: &SigningKey, label: &str) -> String {
    match client(f).call(&Request::PairRequest { public_key: public_key(sk), label: label.to_owned() }).unwrap() {
        Response::PairCode { code } => code,
        other => panic!("unexpected reply to PairRequest: {other:?}"),
    }
}

fn poll(f: &Fixture, sk: &SigningKey) -> PairState {
    match client(f).call(&Request::PairPoll { public_key: public_key(sk) }).unwrap() {
        Response::PairState(s) => s,
        other => panic!("unexpected reply to PairPoll: {other:?}"),
    }
}

/// Another 6-digit code than `shown`.
fn other_code(shown: &str) -> String {
    let n: u32 = shown.parse().unwrap();
    format!("{:06}", (n + 1) % 1_000_000)
}

fn pending(core: &Core) -> PendingPairingDto {
    core.pending_pairing().unwrap().expect("a pending pairing")
}

/// A signed `Matches` on one connection, after a challenge, as the native
/// host sends it.
fn signed_matches(f: &Fixture, sk: &SigningKey, key_id: [u8; 16]) -> Result<Response, ClientError> {
    use p256::ecdsa::signature::Signer;
    let mut s = client(f).session().unwrap();
    let nonce = match s.call(&Request::ExtChallenge).unwrap() {
        Response::Challenge { nonce } => nonce,
        other => panic!("unexpected reply to ExtChallenge: {other:?}"),
    };
    let op = ExtOp::Matches { url: "https://example.com/".to_owned() };
    let sig: p256::ecdsa::Signature = sk.sign(&umay_agent::extsig::signed_message(&nonce, ORIGIN, &op));
    s.call(&Request::Ext { key_id, origin: ORIGIN.to_owned(), signature: sig.to_bytes().to_vec(), op })
}

#[test]
fn pending_without_agent_is_none() {
    let f = Fixture::new("pair-noagent");
    let core = f.core();
    assert_eq!(core.pending_pairing(), Ok(None));
    let token = "00112233445566778899aabbccddeeff";
    assert_eq!(core.confirm_pairing(token, "123456"), Ok(PairOutcomeDto::Gone));
    assert_eq!(core.reject_pairing(token), Ok(()));
}

#[test]
fn pending_shows_label_not_code() {
    let f = Fixture::new("pair-label");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let shown = request_pairing(&f, &ext_key(1), LABEL);
    let dto = pending(&core);
    assert_eq!(dto.label, LABEL);
    assert_eq!(dto.token.len(), 32);
    assert!(dto.token.bytes().all(|b| b.is_ascii_hexdigit()));
    let json = serde_json::to_string(&dto).unwrap();
    assert!(!json.contains(&shown), "{json}");
    assert!(!format!("{dto:?}").contains(&shown));
}

#[test]
fn same_pending_keeps_its_token() {
    let f = Fixture::new("pair-token");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    request_pairing(&f, &ext_key(1), "first");
    let first = pending(&core);
    assert_eq!(pending(&core), first);
    // A new request is a new pending code: a new token.
    request_pairing(&f, &ext_key(2), "second");
    let second = pending(&core);
    assert_eq!(second.label, "second");
    assert_ne!(second.token, first.token);
}

#[test]
fn wrong_code_rejects() {
    let f = Fixture::new("pair-wrong");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let sk = ext_key(1);
    let shown = request_pairing(&f, &sk, "Firefox");
    let token = pending(&core).token;
    assert_eq!(core.confirm_pairing(&token, &other_code(&shown)), Ok(PairOutcomeDto::CodesDiffer));
    assert_eq!(poll(&f, &sk), PairState::Rejected);
    assert_eq!(core.pending_pairing(), Ok(None));
    assert_eq!(core.paired_browsers(), Ok(vec![]));
}

#[test]
fn right_code_connects() {
    let f = Fixture::new("pair-right");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let sk = ext_key(1);
    let shown = request_pairing(&f, &sk, LABEL);
    let token = pending(&core).token;
    // Typed with spaces, as people do.
    let typed = format!(" {} {} ", &shown[..3], &shown[3..]);
    assert_eq!(core.confirm_pairing(&token, &typed), Ok(PairOutcomeDto::Connected));
    let PairState::Paired { id } = poll(&f, &sk) else { panic!("not paired") };
    let list = core.paired_browsers().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].id.as_str(), list[0].label.as_str()), (hex(&id).as_str(), LABEL));
    assert!((umay_app::now() - list[0].paired_at).abs() < 60, "{}", list[0].paired_at);
    // The request is used up.
    assert_eq!(core.pending_pairing(), Ok(None));
    assert_eq!(core.confirm_pairing(&token, &shown), Ok(PairOutcomeDto::Gone));
}

#[test]
fn confirm_after_replacement_is_refused() {
    let f = Fixture::new("pair-replace");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let (a, b) = (ext_key(1), ext_key(2));
    let code_a = request_pairing(&f, &a, "A");
    let token_a = pending(&core).token;
    // B replaces A while the dialog shows A.
    request_pairing(&f, &b, "B");
    assert_eq!(core.confirm_pairing(&token_a, &code_a), Ok(PairOutcomeDto::Gone));
    // Nothing was decided: B still waits, under a new token.
    assert_eq!(poll(&f, &b), PairState::Pending);
    let now = pending(&core);
    assert_eq!(now.label, "B");
    assert_ne!(now.token, token_a);
    assert_eq!(core.paired_browsers(), Ok(vec![]));
}

#[test]
fn reject_rejects() {
    let f = Fixture::new("pair-reject");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let sk = ext_key(1);
    request_pairing(&f, &sk, "Chromium");
    let token = pending(&core).token;
    assert_eq!(core.reject_pairing(&token), Ok(()));
    assert_eq!(poll(&f, &sk), PairState::Rejected);
    assert_eq!(core.pending_pairing(), Ok(None));
    assert_eq!(core.paired_browsers(), Ok(vec![]));
}

#[test]
fn reject_with_stale_token_keeps_newer_request() {
    let f = Fixture::new("pair-reject-stale");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let (a, b) = (ext_key(1), ext_key(2));
    request_pairing(&f, &a, "A");
    let token_a = pending(&core).token;
    request_pairing(&f, &b, "B");
    assert_eq!(core.reject_pairing(&token_a), Ok(()));
    assert_eq!(poll(&f, &b), PairState::Pending);
}

#[test]
fn malformed_token_is_invalid() {
    let f = Fixture::new("pair-badtoken");
    let core = f.core();
    let field = CmdError::InvalidArgument { field: "token" };
    for bad in ["", "xyz", "00112233445566778899AABBCCDDEEFF", "00112233445566778899aabbccddeeff00"] {
        assert_eq!(core.confirm_pairing(bad, "123456"), Err(field), "{bad:?}");
        assert_eq!(core.reject_pairing(bad), Err(field), "{bad:?}");
    }
}

#[test]
fn removed_browser_is_refused() {
    let f = Fixture::new("pair-remove");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    let sk = ext_key(1);
    let shown = request_pairing(&f, &sk, "Chrome");
    assert_eq!(core.confirm_pairing(&pending(&core).token, &shown), Ok(PairOutcomeDto::Connected));
    let PairState::Paired { id } = poll(&f, &sk) else { panic!("not paired") };
    // Paired: the signature is accepted (nothing is unlocked, so no matches).
    assert!(
        matches!(signed_matches(&f, &sk, id), Err(ClientError::Agent { code: ErrorCode::NotUnlocked, .. })),
        "a paired browser must get past the signature check"
    );
    assert_eq!(core.remove_paired_browser(&hex(&id)), Ok(()));
    assert_eq!(core.paired_browsers(), Ok(vec![]));
    assert!(matches!(signed_matches(&f, &sk, id), Err(ClientError::Agent { code: ErrorCode::Refused, .. })));
}

#[test]
fn remove_unknown_id_is_already_removed() {
    let f = Fixture::new("pair-unknown");
    let core = f.core();
    let field = CmdError::InvalidArgument { field: "id" };
    // Well formed but not paired (for example removed by another process).
    assert_eq!(core.remove_paired_browser("00112233445566778899aabbccddeeff"), Ok(()));
    assert_eq!(core.paired_browsers(), Ok(vec![]));
    assert_eq!(core.remove_paired_browser("0011"), Err(field));
    assert_eq!(core.remove_paired_browser("not hex at all, not hex at all!!"), Err(field));
}

// Installing on Windows writes the real HKCU registry, so this runs elsewhere.
#[cfg(unix)]
#[test]
fn browser_support_roundtrip() {
    use umay_app::native::install::exe_path_string;
    use umay_app::native::manifest::{self, Env, Target};

    let f = Fixture::new("support");
    let env = Env {
        home: f.tmp.0.join("home"),
        xdg_config_home: None,
        local_app_data: None,
        app_data: None,
        state_dir: f.state.clone(),
    };
    let chromium = manifest::placements(&env).into_iter().find(|p| p.target == Target::Chromium).unwrap();
    std::fs::create_dir_all(&chromium.browser_dir).unwrap();
    let umay = real_umay();
    let core = Core::new(Some(&f.state), umay.clone(), true).unwrap().with_browser_env(env);

    let state_of = |dto: &umay_gui::dto::BrowserSupportDto, name: &str| {
        let row = dto.rows.iter().find(|r| r.browser == name).unwrap();
        (row.state, row.error.clone())
    };
    let chromium_name = Target::Chromium.name();
    let chrome_name = Target::Chrome.name();

    let before = core.browser_support().unwrap();
    assert_eq!(before.rows.len(), Target::ALL.len());
    assert_eq!(state_of(&before, chromium_name), (BrowserSupportState::NotInstalled, None));
    assert_eq!(state_of(&before, chrome_name), (BrowserSupportState::NotFound, None));

    let installed = core.install_browser_support().unwrap();
    assert_eq!(state_of(&installed, chromium_name), (BrowserSupportState::Installed, None));
    assert_eq!(state_of(&installed, chrome_name), (BrowserSupportState::NotFound, None));
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&chromium.manifest_path).unwrap()).unwrap();
    assert_eq!(json["path"], exe_path_string(&umay).unwrap());
    assert_eq!(state_of(&core.browser_support().unwrap(), chromium_name), (BrowserSupportState::Installed, None));

    let removed = core.uninstall_browser_support().unwrap();
    assert_eq!(state_of(&removed, chromium_name), (BrowserSupportState::Removed, None));
    assert_eq!(state_of(&removed, chrome_name), (BrowserSupportState::NotInstalled, None));
    assert!(!chromium.manifest_path.exists());
    assert_eq!(state_of(&core.browser_support().unwrap(), chromium_name), (BrowserSupportState::NotInstalled, None));
}

#[test]
fn too_many_paired_is_reported() {
    use umay_agent::proto::MAX_PAIRED;
    use umay_vault::local::LocalState;

    let f = Fixture::new("pair-toomany");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    // Filled the way the agent stores a confirmed pairing.
    for seed in 1..=u8::try_from(MAX_PAIRED).unwrap() {
        LocalState::update(&f.state, |st| st.pair_extension(public_key(&ext_key(seed)), format!("b{seed}"), 100))
            .unwrap();
    }
    let sk = ext_key(200);
    let shown = request_pairing(&f, &sk, "one too many");
    let token = pending(&core).token;
    assert_eq!(core.confirm_pairing(&token, &shown), Ok(PairOutcomeDto::TooMany));
    assert_eq!(poll(&f, &sk), PairState::Rejected);
    let list = core.paired_browsers().unwrap();
    assert_eq!(list.len(), MAX_PAIRED);
    assert!(list.iter().all(|b| b.label != "one too many"));
}

#[test]
fn install_without_cli_says_cli_missing() {
    use umay_app::native::manifest::Env;

    let f = Fixture::new("support-nocli");
    let env = Env {
        home: f.tmp.0.join("home"),
        xdg_config_home: None,
        local_app_data: None,
        app_data: None,
        state_dir: f.state.clone(),
    };
    let core = f.core().with_browser_env(env);
    assert_eq!(core.install_browser_support(), Err(CmdError::CliMissing));
}

/// Set in the child process of `home_unknown_is_reported`.
const HOME_UNKNOWN_CHILD: &str = "UMAY_TEST_HOME_UNKNOWN_CHILD";

/// Browser support without a home directory. The variable is removed in a
/// child process running only this test, never in the shared test process.
#[test]
fn home_unknown_is_reported() {
    use umay_app::native::manifest::HOME_VAR;

    if std::env::var_os(HOME_UNKNOWN_CHILD).is_some() {
        let f = Fixture::new("support-nohome");
        let core = Core::new(Some(&f.state), real_umay(), true).unwrap();
        assert_eq!(core.browser_support(), Err(CmdError::HomeUnknown));
        assert_eq!(core.install_browser_support(), Err(CmdError::HomeUnknown));
        assert_eq!(core.uninstall_browser_support(), Err(CmdError::HomeUnknown));
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "home_unknown_is_reported", "--test-threads=1"])
        .env(HOME_UNKNOWN_CHILD, "1")
        .env_remove(HOME_VAR)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("1 passed"), "{stdout}");
}
