//! `Core`'s onboarding: the Rust-side file dialogs, the picked path and
//! what clears it, and the commands that create, enroll, add and forget
//! vaults and remove an unused profile. The dialogs are a scripted fake, the
//! Secret Key lives in the owner-only file (never the real keyring) and the
//! agent is an in-process test-KDF agent.

#![cfg(not(any(target_os = "android", target_os = "ios")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use common::*;
use secrecy::ExposeSecret;
use serde_json::{Value as Json, json};
use umay_agent::client::Client;
use umay_agent::proto::{Request, Response};
use umay_app::{Context, onboarding};
use umay_crypto::SecretKey;
use umay_gui::core::{Core, PickPurpose, TestHooks};
use umay_gui::dto::{
    AddVaultReq, Arg, CreateVaultReq, CreatedDto, EnrollReq, KitPasswordReq, OpenedDto, PickReq, PickedDto, SaveKitReq,
    SavedKitDto, UnlockOutcome, VaultReq,
};
use umay_gui::error::CmdError;
use umay_sys::secret_store::SecretStore;
use umay_vault::local::{LocalState, hex};

fn req(title: &str, name: Option<&str>) -> PickReq {
    PickReq { title: title.to_owned(), name: name.map(str::to_owned) }
}

/// A core whose dialogs answer from `answers`, plus the shared fake.
fn core_with(f: &Fixture, answers: Vec<Option<PathBuf>>) -> (Core, ScriptedDialogs) {
    let dialogs = ScriptedDialogs::new(answers);
    let mut core = f.core();
    core.set_test_hooks(TestHooks { dialogs: Some(Box::new(dialogs.clone())), ..TestHooks::default() }).unwrap();
    (core, dialogs)
}

#[test]
fn pick_keeps_path_in_core_and_shows_text() {
    let f = Fixture::new("pick-ok");
    let path = f.tmp.0.join("sync").join("new.umay");
    let (core, dialogs) = core_with(&f, vec![Some(path.clone())]);
    let got = core.pick_new_vault_path(req("Choose", Some("Family"))).unwrap();
    assert_eq!(got, Some(PickedDto { display: path.display().to_string() }));
    assert_eq!(
        dialogs.calls(),
        vec![DialogCall::Save { title: "Choose".into(), default_dir: None, default_name: "Family.umay".into() }]
    );
    assert_eq!(core.take_picked(PickPurpose::NewVault), Some(path));
    // Consumed.
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
}

#[test]
fn pick_existing_asks_for_the_umay_filter() {
    let f = Fixture::new("pick-existing");
    let path = f.vault_path.clone();
    let (core, dialogs) = core_with(&f, vec![Some(path.clone())]);
    assert!(core.pick_existing_vault_path(req("Open", None)).unwrap().is_some());
    assert_eq!(dialogs.calls(), vec![DialogCall::Open { title: "Open".into(), umay_filter: true }]);
    // Picked for another purpose: not handed out, and dropped.
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
    assert_eq!(core.take_picked(PickPurpose::ExistingVault), None);
}

#[test]
fn proposed_name_is_a_plain_file_name() {
    let f = Fixture::new("pick-name");
    let (core, dialogs) = core_with(&f, vec![]);
    for name in [Some("../../etc/passwd"), Some("a\nb"), None] {
        assert_eq!(core.pick_new_vault_path(req("t", name)).unwrap(), None);
    }
    let names: Vec<String> = dialogs
        .calls()
        .into_iter()
        .map(|c| match c {
            DialogCall::Save { default_name, .. } => default_name,
            DialogCall::Open { .. } => panic!("unexpected open"),
        })
        .collect();
    assert_eq!(names, [".._.._etc_passwd.umay", "a_b.umay", "vault.umay"]);
}

#[test]
fn cancelled_pick_keeps_nothing() {
    let f = Fixture::new("pick-cancel");
    let first = f.tmp.0.join("sync").join("a.umay");
    let (core, _) = core_with(&f, vec![Some(first), None]);
    assert!(core.pick_new_vault_path(req("t", None)).unwrap().is_some());
    // The user cancels the next dialog: the earlier pick is gone as well.
    assert_eq!(core.pick_new_vault_path(req("t", None)).unwrap(), None);
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
    // An exhausted script cancels too.
    assert_eq!(core.pick_existing_vault_path(req("t", None)).unwrap(), None);
    assert_eq!(core.take_picked(PickPurpose::ExistingVault), None);
}

#[test]
fn later_pick_replaces_earlier() {
    let f = Fixture::new("pick-replace");
    let a = f.tmp.0.join("sync").join("a.umay");
    let b = f.tmp.0.join("sync").join("b.umay");
    let (core, _) = core_with(&f, vec![Some(a), Some(b.clone())]);
    core.pick_new_vault_path(req("t", None)).unwrap();
    core.pick_new_vault_path(req("t", None)).unwrap();
    assert_eq!(core.take_picked(PickPurpose::NewVault), Some(b));
}

#[test]
fn lock_all_clears_pick() {
    let f = Fixture::new("pick-lock");
    let (core, _) = core_with(&f, vec![Some(f.tmp.0.join("sync").join("a.umay"))]);
    core.pick_new_vault_path(req("t", None)).unwrap();
    // No agent runs: locking is still a success and still forgets the pick.
    core.lock_all().unwrap();
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
}

#[test]
fn clear_holds_clears_pick() {
    let f = Fixture::new("pick-clear");
    let (core, _) = core_with(&f, vec![Some(f.tmp.0.join("sync").join("a.umay"))]);
    core.pick_new_vault_path(req("t", None)).unwrap();
    core.clear_holds();
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
}

#[test]
fn pick_title_bounds() {
    let f = Fixture::new("pick-bounds");
    let (core, dialogs) = core_with(&f, vec![Some(f.tmp.0.join("x.umay"))]);
    for bad in [req("", None), req(&"t".repeat(201), None), req("t", Some("")), req("t", Some(&"n".repeat(65)))] {
        assert!(matches!(core.pick_new_vault_path(req_clone(&bad)), Err(CmdError::InvalidArgument { .. })));
        assert!(matches!(core.pick_existing_vault_path(bad), Err(CmdError::InvalidArgument { .. })));
    }
    assert!(core.pick_new_vault_path(req(&"t".repeat(200), Some(&"n".repeat(64)))).unwrap().is_some());
    // The invalid requests never opened a dialog.
    assert_eq!(dialogs.calls().len(), 1);
    assert_eq!(core.pick_new_vault_path(req("", None)), Err(CmdError::InvalidArgument { field: "title" }));
}

fn req_clone(r: &PickReq) -> PickReq {
    PickReq { title: r.title.clone(), name: r.name.clone() }
}

#[test]
fn wire_shape_rejects_a_path() {
    let ok: PickReq = serde_json::from_str(r#"{"title":"t","name":"n"}"#).unwrap();
    assert_eq!(ok.name.as_deref(), Some("n"));
    assert!(serde_json::from_str::<PickReq>(r#"{"title":"t"}"#).is_ok());
    assert!(serde_json::from_str::<PickReq>(r#"{"title":"t","path":"/etc/passwd"}"#).is_err());
    assert_eq!(serde_json::to_string(&PickedDto { display: "/x".into() }).unwrap(), r#"{"display":"/x"}"#);
}

// ----- create, enroll, add, forget, remove -----

/// A master password the strength rule accepts.
const MASTER: &str = "a whole new passphrase for umay tests";

/// A device with no profile yet: a state directory, a sync folder, a
/// scripted dialog queue and the (missing) `umay` path the agent's build id
/// comes from.
struct Blank {
    tmp: TempDir,
    state: PathBuf,
    exe: PathBuf,
    dialogs: ScriptedDialogs,
}

impl Blank {
    fn new(tag: &str) -> Self {
        let tmp = TempDir::new(tag);
        let state = tmp.0.join("state");
        std::fs::create_dir_all(tmp.0.join("sync")).unwrap();
        let exe = tmp.0.join("no-such-umay");
        Self { tmp, state, exe, dialogs: ScriptedDialogs::default() }
    }

    fn sync(&self, name: &str) -> PathBuf {
        self.tmp.0.join("sync").join(name)
    }

    fn core(&self) -> Core {
        self.core_with(TestHooks::default())
    }

    fn core_with(&self, hooks: TestHooks) -> Core {
        let mut core = Core::new(Some(&self.state), self.exe.clone(), true).unwrap();
        core.set_test_hooks(TestHooks { dialogs: Some(Box::new(self.dialogs.clone())), ..hooks }).unwrap();
        core
    }

    fn build(&self) -> String {
        umay_agent::build::build_id(&self.exe)
    }

    /// Call after [`Blank::core`] (which creates the state directory).
    fn agent(&self) -> Agent {
        Agent::start(&self.state, self.build())
    }

    fn state(&self) -> LocalState {
        Context::new(Some(&self.state), true).unwrap().state().unwrap()
    }

    fn unlocked(&self) -> Vec<[u8; 16]> {
        unlocked_in(&self.state, &self.build())
    }

    /// Picks `path` for a new vault and creates it.
    fn create(&self, core: &Core, path: &Path, name: &str) -> Result<CreatedDto, CmdError> {
        self.dialogs.push(Some(path.to_path_buf()));
        core.pick_new_vault_path(pick_req("Choose", Some(name))).unwrap();
        core.create_vault(create_req(name, MASTER, false))
    }
}

fn pick_req(title: &str, name: Option<&str>) -> PickReq {
    PickReq { title: title.to_owned(), name: name.map(str::to_owned) }
}

fn create_req(name: &str, password: &str, allow_file_store: bool) -> CreateVaultReq {
    serde_json::from_value(json!({ "name": name, "password": password, "allowFileStore": allow_file_store })).unwrap()
}

fn enroll_req(secret_key: &str, password: &str, allow_file_store: bool) -> EnrollReq {
    serde_json::from_value(json!({ "secretKey": secret_key, "password": password, "allowFileStore": allow_file_store }))
        .unwrap()
}

fn add_req(password: &str) -> AddVaultReq {
    serde_json::from_value(json!({ "password": password })).unwrap()
}

fn vault_req(id: &str) -> VaultReq {
    serde_json::from_value(json!({ "vaultId": id })).unwrap()
}

/// The vaults the agent of `state` has unlocked (none without an agent).
fn unlocked_in(state: &Path, build: &str) -> Vec<[u8; 16]> {
    let Ok(mut c) = Client::connect(state, build) else { return Vec::new() };
    match c.call(&Request::Status).unwrap() {
        Response::Status(s) => s.unlocked,
        _ => panic!("unexpected reply to Status"),
    }
}

fn key_files(state: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(state.join("secrets")).map_or_else(|_| Vec::new(), |d| d.map(|e| e.unwrap().path()).collect())
}

fn parse_hex(s: &str) -> [u8; 16] {
    item_id(s).0
}

/// A core for `f` whose dialogs answer from `dialogs`.
fn hooked(f: &Fixture, dialogs: &ScriptedDialogs) -> Core {
    let mut core = f.core();
    core.set_test_hooks(TestHooks { dialogs: Some(Box::new(dialogs.clone())), ..TestHooks::default() }).unwrap();
    core
}

/// A copy of `display` (a Secret Key in its display form) with one key
/// character changed: what a typo in a Recovery Kit looks like.
fn with_typo(display: &str) -> String {
    let mut chars: Vec<char> = display.chars().collect();
    // "U1-" then the key's first group: the third key character.
    let i = 5;
    chars[i] = if chars[i] == '7' { '8' } else { '7' };
    chars.into_iter().collect()
}

#[test]
fn first_create_unlocks_and_returns_kit() {
    let b = Blank::new("ob-first");
    let core = b.core();
    let _agent = b.agent();
    let path = b.sync("personal.umay");
    let c = b.create(&core, &path, "Personal").unwrap();
    assert!(path.is_file());
    let st = b.state();
    let profile = st.profile.clone().unwrap();
    assert!(profile.kit_pending);
    let id = parse_hex(&c.vault_id);
    assert_eq!(st.default_vault, Some(id));
    let known = st.vault(&id).unwrap();
    assert_eq!(known.alias.as_deref(), Some("Personal"));
    assert_eq!(known.path, path);
    // One key file, owner-only.
    let keys = key_files(&b.state);
    assert_eq!(keys.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&keys[0]).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Unlocked in the agent with the password just typed.
    assert_eq!(b.unlocked(), vec![id]);
    let status = core.app_status().unwrap();
    assert!(status.kit_pending);
    assert_eq!(status.current.as_deref(), Some(c.vault_id.as_str()));
    // The kit shows the stored Secret Key.
    let kit = c.kit.as_ref().expect("a new profile ends on the kit");
    let shown = SecretKey::parse(kit.secret_key.as_str()).unwrap();
    let (stored, _) = Context::new(Some(&b.state), true).unwrap().load_secret_key(&profile).unwrap();
    assert_eq!(shown.to_display_string().expose_secret(), stored.to_display_string().expose_secret());
    assert_eq!(kit.created_at, profile.created_at);
    assert_eq!(kit.handle.len(), 32);
    assert!(kit.handle.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert!(kit.qr_svg_data_url.starts_with("data:image/svg+xml,%3Csvg "), "{}", &kit.qr_svg_data_url[..40]);
    for dbg in [format!("{kit:?}"), format!("{c:?}")] {
        assert!(!dbg.contains(kit.secret_key.as_str()), "{dbg}");
        assert!(!dbg.contains("data:image"), "{dbg}");
    }
    // The wire shape.
    let v: Json = serde_json::to_value(&c).unwrap();
    assert_eq!(v["vaultId"], json!(c.vault_id));
    assert_eq!(v["kit"]["secretKey"], json!(kit.secret_key.as_str()));
    assert_eq!(v["kit"]["createdAt"], json!(profile.created_at));
    assert!(v["notices"].is_array());
    // The pick was used up.
    assert_eq!(core.take_picked(PickPurpose::NewVault), None);
}

#[test]
fn second_create_reuses_profile_without_kit() {
    let b = Blank::new("ob-second");
    let core = b.core();
    let _agent = b.agent();
    let first = b.create(&core, &b.sync("a.umay"), "Personal").unwrap();
    let profile = b.state().profile.unwrap();
    // The user confirmed the first kit.
    onboarding::set_kit_pending(&Context::new(Some(&b.state), true).unwrap(), false).unwrap();
    assert!(!core.app_status().unwrap().kit_pending);
    let second = b.create(&core, &b.sync("b.umay"), "Work").unwrap();
    assert!(second.kit.is_none());
    let st = b.state();
    assert_eq!(st.profile.as_ref().unwrap().id, profile.id);
    assert!(!st.profile.unwrap().kit_pending);
    assert_eq!(st.vaults.len(), 2);
    // The default stays on the first vault; both are unlocked.
    assert_eq!(st.default_vault, Some(parse_hex(&first.vault_id)));
    let mut unlocked = b.unlocked();
    unlocked.sort_unstable();
    let mut both = vec![parse_hex(&first.vault_id), parse_hex(&second.vault_id)];
    both.sort_unstable();
    assert_eq!(unlocked, both);
    assert_eq!(key_files(&b.state).len(), 1);
    // A second vault with a taken name gets no alias (and does not fail).
    let third = b.create(&core, &b.sync("c.umay"), "Work").unwrap();
    assert_eq!(b.state().vault(&parse_hex(&third.vault_id)).unwrap().alias, None);
}

#[cfg(unix)]
#[test]
fn create_after_failed_write_reuses_profile() {
    use std::os::unix::fs::PermissionsExt;
    let b = Blank::new("ob-failed-write");
    let core = b.core();
    let _agent = b.agent();
    let ro = b.sync("read-only");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    let failed = b.create(&core, &ro.join("v.umay"), "Personal");
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(failed.is_err(), "{failed:?}");
    // The profile and its key stay; no vault was registered.
    let st = b.state();
    let profile = st.profile.clone().unwrap();
    assert!(profile.kit_pending);
    assert!(st.vaults.is_empty());
    assert_eq!(key_files(&b.state).len(), 1);
    let status = core.app_status().unwrap();
    assert!(status.has_profile && status.kit_pending && status.vaults.is_empty());
    // The next create into a writable folder reuses the profile and still
    // ends on the kit.
    let c = b.create(&core, &b.sync("v.umay"), "Personal").unwrap();
    let kit = c.kit.expect("kit still pending");
    let st = b.state();
    assert_eq!(st.profile.unwrap().id, profile.id);
    assert_eq!(key_files(&b.state).len(), 1);
    let (stored, _) = Context::new(Some(&b.state), true).unwrap().load_secret_key(&profile).unwrap();
    assert_eq!(kit.secret_key.as_str(), stored.to_display_string().expose_secret());
    assert_eq!(b.unlocked(), vec![parse_hex(&c.vault_id)]);
}

#[test]
fn create_weak_password_writes_nothing() {
    let b = Blank::new("ob-weak");
    let core = b.core();
    let path = b.sync("personal.umay");
    b.dialogs.push(Some(path.clone()));
    core.pick_new_vault_path(pick_req("Choose", Some("Personal"))).unwrap();
    for weak in ["qwerty12", "Personal2026", "umay2026"] {
        assert!(matches!(core.create_vault(create_req("Personal", weak, false)), Err(CmdError::TooWeak { .. })));
    }
    assert!(LocalState::load(&b.state).unwrap().is_none_or(|s| s.profile.is_none() && s.vaults.is_empty()));
    assert!(key_files(&b.state).is_empty());
    assert!(!path.exists());
    // The pick is kept, so a stronger password can be tried at once.
    let _agent = b.agent();
    core.create_vault(create_req("Personal", MASTER, false)).unwrap();
    assert!(path.is_file());
}

#[test]
fn keyring_unavailable_needs_consent() {
    let b = Blank::new("ob-nokeyring");
    std::fs::create_dir_all(&b.state).unwrap();
    let store = SecretStore::simulate_unavailable_platform(std::path::absolute(&b.state).unwrap());
    let core = b.core_with(TestHooks { secret_store: Some(store), ..TestHooks::default() });
    let _agent = b.agent();
    let st = core.secret_store_status().unwrap();
    assert!(!st.platform && !st.file_store, "consent is needed");
    let path = b.sync("personal.umay");
    b.dialogs.push(Some(path.clone()));
    core.pick_new_vault_path(pick_req("Choose", Some("Personal"))).unwrap();
    assert_eq!(core.create_vault(create_req("Personal", MASTER, false)).unwrap_err(), CmdError::KeyringUnavailable);
    assert!(LocalState::load(&b.state).unwrap().is_none_or(|s| s.profile.is_none()));
    assert!(key_files(&b.state).is_empty());
    assert!(!path.exists());
    // With consent the key goes to the owner-only file.
    let c = core.create_vault(create_req("Personal", MASTER, true)).unwrap();
    assert!(c.kit.is_some());
    assert_eq!(key_files(&b.state).len(), 1);
    assert_eq!(b.unlocked(), vec![parse_hex(&c.vault_id)]);
}

#[test]
fn file_store_reports_no_platform() {
    let b = Blank::new("ob-store-status");
    let core = b.core();
    let v = serde_json::to_value(core.secret_store_status().unwrap()).unwrap();
    // An explicit file store: no keyring, and no consent to ask for.
    assert_eq!(v, json!({ "platform": false, "fileStore": true }));
}

/// A device with one created vault; returns the device, the vault file and
/// the Secret Key the kit showed.
fn source_vault(tag: &str) -> (Blank, PathBuf, String, String) {
    let a = Blank::new(tag);
    let core = a.core();
    let _agent = a.agent();
    let path = a.sync("personal.umay");
    let c = a.create(&core, &path, "Personal").unwrap();
    let key = c.kit.unwrap().secret_key.as_str().to_owned();
    (a, path, key, c.vault_id)
}

#[test]
fn enroll_registers_and_unlocks() {
    let (_a, path, key, vault_id) = source_vault("ob-enroll-src");
    let b = Blank::new("ob-enroll");
    let core = b.core();
    let _agent = b.agent();
    b.dialogs.push(Some(path.clone()));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    // Typed in lower case with spaces: parsed leniently.
    let typed = key.to_lowercase().replace('-', " ");
    let o = core.enroll_device(enroll_req(&typed, MASTER, false)).unwrap();
    assert_eq!(o.vault_id, vault_id);
    assert!(!o.updated);
    let st = b.state();
    let profile = st.profile.clone().unwrap();
    assert!(!profile.kit_pending, "the key was typed from a kit");
    let id = parse_hex(&vault_id);
    assert_eq!(st.default_vault, Some(id));
    assert_eq!(st.vault(&id).unwrap().path, path);
    assert_eq!(key_files(&b.state).len(), 1);
    let (stored, _) = Context::new(Some(&b.state), true).unwrap().load_secret_key(&profile).unwrap();
    assert_eq!(stored.to_display_string().expose_secret(), key);
    assert_eq!(b.unlocked(), vec![id]);
    let status = core.app_status().unwrap();
    assert!(!status.kit_pending);
    assert_eq!(status.current.as_deref(), Some(vault_id.as_str()));
    let v: Json = serde_json::to_value(&o).unwrap();
    assert_eq!(v, json!({ "vaultId": vault_id, "updated": false, "notices": [] }));
}

#[test]
fn enroll_bad_keys_write_nothing() {
    let (_a, path, key, _) = source_vault("ob-badkey-src");
    let b = Blank::new("ob-badkey");
    let core = b.core();
    let _agent = b.agent();
    let not_vault = b.sync("notes.txt");
    std::fs::write(&not_vault, b"just some text").unwrap();
    let other = SecretKey::generate().unwrap().to_display_string().expose_secret().to_owned();
    let nothing_written = |b: &Blank| {
        assert!(LocalState::load(&b.state).unwrap().is_none_or(|s| s.profile.is_none() && s.vaults.is_empty()));
        assert!(key_files(&b.state).is_empty());
        assert!(b.unlocked().is_empty());
    };
    b.dialogs.push(Some(path.clone()));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    assert_eq!(core.enroll_device(enroll_req(&with_typo(&key), MASTER, false)).unwrap_err(), CmdError::SecretKeyTypo);
    nothing_written(&b);
    assert_eq!(core.enroll_device(enroll_req(&other, MASTER, false)).unwrap_err(), CmdError::WrongPassword);
    nothing_written(&b);
    assert_eq!(core.enroll_device(enroll_req(&key, "not the password", false)).unwrap_err(), CmdError::WrongPassword);
    nothing_written(&b);
    for malformed in ["U1-ABC", "U1-!!!!", "😀"] {
        assert_eq!(core.enroll_device(enroll_req(malformed, MASTER, false)).unwrap_err(), CmdError::SecretKeyMalformed);
    }
    nothing_written(&b);
    // Not a vault file: the same answer as a wrong password.
    b.dialogs.push(Some(not_vault));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    assert_eq!(core.enroll_device(enroll_req(&key, MASTER, false)).unwrap_err(), CmdError::WrongPassword);
    nothing_written(&b);
}

#[test]
fn enroll_refused_when_enrolled() {
    let f = Fixture::new("ob-enrolled");
    let dialogs = ScriptedDialogs::new([Some(f.vault_path.clone())]);
    let core = hooked(&f, &dialogs);
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    let before = umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap();
    let key = f.sk.to_display_string().expose_secret().to_owned();
    assert_eq!(core.enroll_device(enroll_req(&key, PASSWORD, false)).unwrap_err(), CmdError::AlreadyEnrolled);
    assert_eq!(umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap(), before);
    assert_eq!(key_files(&f.state).len(), 1);
}

#[test]
fn add_vault_registers_and_unlocks() {
    let f = Fixture::new("ob-add");
    let _agent = Agent::start(&f.state, f.build());
    let (other_id, other_path) = f.add_vault("other");
    let ctx = umay_app::Context::new(Some(&f.state), true).unwrap();
    assert!(onboarding::forget_vault(&ctx, &other_id).unwrap());
    let dialogs = ScriptedDialogs::default();
    let core = hooked(&f, &dialogs);
    // A wrong password registers nothing.
    dialogs.push(Some(other_path.clone()));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    let before = ctx.state().unwrap();
    assert_eq!(core.add_vault(add_req("not the password")).unwrap_err(), CmdError::WrongPassword);
    assert_eq!(ctx.state().unwrap(), before);
    let o: OpenedDto = core.add_vault(add_req(PASSWORD)).unwrap();
    assert_eq!(o.vault_id, hex(&other_id));
    assert!(!o.updated);
    let st = ctx.state().unwrap();
    assert_eq!(st.vault(&other_id).unwrap().path, other_path);
    // The default is unchanged.
    assert_eq!(st.default_vault, Some(f.vault_id));
    assert_eq!(unlocked_in(&f.state, &f.build()), vec![other_id]);
    assert_eq!(core.app_status().unwrap().current, Some(hex(&other_id)));
}

#[test]
fn add_known_vault_updates_path() {
    let f = Fixture::new("ob-add-known");
    let _agent = Agent::start(&f.state, f.build());
    let moved = f.vault_path.with_file_name("moved.umay");
    std::fs::rename(&f.vault_path, &moved).unwrap();
    let dialogs = ScriptedDialogs::new([Some(moved.clone())]);
    let core = hooked(&f, &dialogs);
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    let o = core.add_vault(add_req(PASSWORD)).unwrap();
    assert_eq!(o.vault_id, f.id());
    assert!(o.updated);
    let st = umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap();
    assert_eq!(st.vaults.len(), 1);
    let known = st.vault(&f.vault_id).unwrap();
    assert_eq!(known.path, moved);
    assert_eq!(known.alias.as_deref(), Some("work"));
    assert_eq!(unlocked_in(&f.state, &f.build()), vec![f.vault_id]);
}

#[test]
fn forget_vault_locks_and_moves_default() {
    let (f, _agent, core) = unlocked_fixture("ob-forget");
    let (other_id, _) = f.add_vault("other");
    assert!(matches!(core.unlock(common::req(&hex(&other_id), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    // Back to the default vault as the current one.
    assert!(core.select_vault(vault_req(&f.id())).unwrap());
    core.forget_vault(vault_req(&f.id())).unwrap();
    // Locked in the agent, forgotten, the other vault is now the default.
    assert_eq!(unlocked_in(&f.state, &f.build()), vec![other_id]);
    let st = umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap();
    assert!(st.vault(&f.vault_id).is_none());
    assert_eq!(st.default_vault, Some(other_id));
    assert!(f.vault_path.is_file(), "the file is not touched");
    let status = core.app_status().unwrap();
    assert_eq!(status.current, None);
    assert_eq!(status.vaults.len(), 1);
    // Forgetting it again: not registered any more.
    assert_eq!(core.forget_vault(vault_req(&f.id())).unwrap_err(), CmdError::VaultNotFound);
    assert!(matches!(core.forget_vault(vault_req("nope")), Err(CmdError::InvalidArgument { field: "vaultId" })));
}

#[test]
fn forget_last_vault_keeps_profile() {
    // No agent runs: nothing to lock, which is fine.
    let f = Fixture::new("ob-forget-last");
    let core = f.core();
    core.forget_vault(vault_req(&f.id())).unwrap();
    let status = core.app_status().unwrap();
    assert!(status.has_profile);
    assert!(status.vaults.is_empty());
    assert!(!status.kit_pending);
    assert_eq!(key_files(&f.state).len(), 1);
    assert!(f.vault_path.is_file());
}

#[test]
fn remove_profile_then_enroll_works() {
    let f = Fixture::new("ob-remove");
    let _agent = Agent::start(&f.state, f.build());
    let dialogs = ScriptedDialogs::default();
    let core = hooked(&f, &dialogs);
    core.forget_vault(vault_req(&f.id())).unwrap();
    core.remove_profile().unwrap();
    let status = core.app_status().unwrap();
    assert!(!status.has_profile && status.vaults.is_empty() && !status.kit_pending);
    assert!(key_files(&f.state).is_empty());
    assert!(f.vault_path.is_file(), "no vault file is touched");
    assert_eq!(core.remove_profile().unwrap_err(), CmdError::NoProfile);
    // The device can now enroll into the vault again.
    dialogs.push(Some(f.vault_path.clone()));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    let key = f.sk.to_display_string().expose_secret().to_owned();
    let o = core.enroll_device(enroll_req(&key, PASSWORD, false)).unwrap();
    assert_eq!(o.vault_id, f.id());
    assert_eq!(unlocked_in(&f.state, &f.build()), vec![f.vault_id]);
    assert!(core.app_status().unwrap().has_profile);
}

#[test]
fn hostile_onboarding_writes_nothing() {
    let b = Blank::new("ob-hostile");
    let core = b.core();
    let key = SecretKey::generate().unwrap().to_display_string().expose_secret().to_owned();
    // No pick at all.
    assert_eq!(core.create_vault(create_req("Personal", MASTER, false)).unwrap_err(), CmdError::NoPathPicked);
    assert_eq!(core.enroll_device(enroll_req(&key, MASTER, false)).unwrap_err(), CmdError::NoPathPicked);
    // A pick for the other flow does not count.
    b.dialogs.push(Some(b.sync("x.umay")));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    assert_eq!(core.create_vault(create_req("Personal", MASTER, false)).unwrap_err(), CmdError::NoPathPicked);
    b.dialogs.push(Some(b.sync("y.umay")));
    core.pick_new_vault_path(pick_req("Choose", None)).unwrap();
    assert_eq!(core.enroll_device(enroll_req(&key, MASTER, false)).unwrap_err(), CmdError::NoPathPicked);
    // Bounds, before anything else.
    b.dialogs.push(Some(b.sync("z.umay")));
    core.pick_new_vault_path(pick_req("Choose", None)).unwrap();
    let long_key = "A".repeat(5_000);
    assert_eq!(
        core.enroll_device(enroll_req(&long_key, MASTER, false)).unwrap_err(),
        CmdError::InvalidArgument { field: "secretKey" }
    );
    for name in ["n".repeat(65), String::new(), "a\nb".into()] {
        assert_eq!(
            core.create_vault(create_req(&name, MASTER, false)).unwrap_err(),
            CmdError::InvalidArgument { field: "name" }
        );
    }
    let long_pw = "p".repeat(1_025);
    assert_eq!(
        core.create_vault(create_req("Personal", &long_pw, false)).unwrap_err(),
        CmdError::InvalidArgument { field: "password" }
    );
    assert_eq!(
        core.enroll_device(enroll_req(&key, "", false)).unwrap_err(),
        CmdError::InvalidArgument { field: "password" }
    );
    // Unknown or missing keys: the fixed argument error.
    for v in [
        json!({ "name": "P", "password": MASTER, "allowFileStore": false, "path": "/etc/passwd" }),
        json!({ "name": "P", "password": MASTER }),
    ] {
        let arg: Arg<CreateVaultReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    }
    for v in [
        json!({ "secretKey": key, "password": MASTER, "allowFileStore": false, "vaultId": "00" }),
        json!({ "password": MASTER, "allowFileStore": true }),
    ] {
        let arg: Arg<EnrollReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    }
    let arg: Arg<AddVaultReq> = serde_json::from_value(json!({ "password": MASTER, "path": "/x" })).unwrap();
    assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    // Without a profile there is nothing to add to or remove.
    assert_eq!(core.add_vault(add_req(MASTER)).unwrap_err(), CmdError::NoProfile);
    assert_eq!(core.remove_profile().unwrap_err(), CmdError::NoProfile);
    // Nothing was written.
    assert!(LocalState::load(&b.state).unwrap().is_none_or(|s| s.profile.is_none() && s.vaults.is_empty()));
    assert!(key_files(&b.state).is_empty());
    assert_eq!(std::fs::read_dir(b.tmp.0.join("sync")).unwrap().count(), 0);

    // A device with a vault: no pick, and no profile removal.
    let f = Fixture::new("ob-hostile-f");
    let core = hooked(&f, &ScriptedDialogs::default());
    let before = umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap();
    assert_eq!(core.add_vault(add_req(PASSWORD)).unwrap_err(), CmdError::NoPathPicked);
    assert_eq!(core.remove_profile().unwrap_err(), CmdError::VaultsRegistered);
    assert_eq!(umay_app::Context::new(Some(&f.state), true).unwrap().state().unwrap(), before);
    assert_eq!(key_files(&f.state).len(), 1);
}

#[test]
fn onboarding_errors_contain_no_secret() {
    const MARK_PW: &str = "MARKER-PW-1-wrong";
    const MARK_WEAK: &str = "marker12";
    const MARK_NEW: &str = "MARKER-NEW-2 strong enough passphrase";
    let (_a, path, key, _) = source_vault("ob-nosecret-src");
    let typo = with_typo(&key);
    let b = Blank::new("ob-nosecret");
    let core = b.core();
    let _agent = b.agent();
    b.dialogs.push(Some(path));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    let mut errors = vec![
        core.enroll_device(enroll_req(&key, MARK_PW, false)).unwrap_err(),
        core.enroll_device(enroll_req(&typo, MARK_PW, false)).unwrap_err(),
        core.enroll_device(enroll_req("U1-MARKER-KEY!", MARK_PW, false)).unwrap_err(),
        core.enroll_device(enroll_req(&key.repeat(40), MARK_PW, false)).unwrap_err(),
        core.create_vault(create_req("Personal", MARK_WEAK, false)).unwrap_err(),
        // The pick was for enrolling: refused before anything is written.
        core.create_vault(create_req("Personal", MARK_NEW, false)).unwrap_err(),
    ];
    for v in [
        json!({ "secretKey": key, "password": MARK_PW, "allowFileStore": false, "x": MARK_PW }),
        json!({ "secretKey": key, "password": 7, "allowFileStore": false }),
    ] {
        errors.push(serde_json::from_value::<Arg<EnrollReq>>(v).unwrap().parse("req").unwrap_err());
    }
    errors.push(
        serde_json::from_value::<Arg<CreateVaultReq>>(json!({ "name": "P", "password": MARK_PW, "allowFileStore": 1 }))
            .unwrap()
            .parse("req")
            .unwrap_err(),
    );
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["WrongPassword", "SecretKeyTypo", "SecretKeyMalformed", "InvalidArgument", "TooWeak", "NoPathPicked"] {
        assert!(codes.contains(&code), "{code} not exercised: {codes:?}");
    }
    let mut shown: Vec<String> =
        errors.iter().map(|e| format!("{e:?} {e} {}", serde_json::to_string(e).unwrap())).collect();
    // The requests' `Debug` hides the password and the Secret Key.
    shown.push(format!("{:?}", enroll_req(&key, MARK_PW, true)));
    shown.push(format!("{:?}", create_req("Personal", MARK_NEW, true)));
    shown.push(format!("{:?}", add_req(MARK_PW)));
    for s in &shown {
        for m in [MARK_PW, MARK_WEAK, MARK_NEW, key.as_str(), typo.as_str(), "MARKER-KEY", MASTER] {
            assert!(!s.contains(m), "an error or request shows a secret: {m} in {s}");
        }
    }
}

// ----- Recovery Kit: show, save as text, confirm -----

/// A kit text template as the web view sends it.
const TEMPLATE: &str =
    "Umay Recovery Kit\nProfile set up on this device: {date}\nSecret Key: {secretKey}\nMaster password: ____\n";
/// The proposed file name of a saved kit.
const KIT_FILE: &str = "Umay Recovery Kit.txt";

fn kit_req(vault_id: &str, password: &str, unlock: bool) -> KitPasswordReq {
    serde_json::from_value(json!({ "vaultId": vault_id, "password": password, "unlock": unlock })).unwrap()
}

fn save_req(handle: &str, template: &str) -> SaveKitReq {
    serde_json::from_value(json!({ "handle": handle, "title": "Save the Recovery Kit", "template": template })).unwrap()
}

/// A Fixture core whose holds live `ttl` (the default without one).
fn kit_core(f: &Fixture, dialogs: &ScriptedDialogs, ttl: Option<std::time::Duration>) -> Core {
    let mut core = f.core();
    core.set_test_hooks(TestHooks {
        dialogs: Some(Box::new(dialogs.clone())),
        kit_hold_ttl: ttl,
        ..TestHooks::default()
    })
    .unwrap();
    core
}

fn docs_dir(f: &Fixture) -> PathBuf {
    let d = f.tmp.0.join("docs");
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn kit_pending_survives_restart() {
    let b = Blank::new("kit-restart");
    let core = b.core();
    let agent = b.agent();
    let c = b.create(&core, &b.sync("personal.umay"), "Personal").unwrap();
    let shown = c.kit.unwrap().secret_key.as_str().to_owned();
    // The user closes the app on the kit screen: the window close locks.
    core.lock_all().unwrap();
    drop(core);
    drop(agent);
    let core = b.core();
    let _agent = b.agent();
    let status = core.app_status().unwrap();
    assert!(status.kit_pending && status.has_profile);
    assert_eq!(status.vaults.len(), 1);
    assert!(b.unlocked().is_empty());
    // The kit gate: the password shows the kit and unlocks the vault.
    let got = core.show_recovery_kit(kit_req(&c.vault_id, MASTER, true)).unwrap();
    assert!(got.unlocked);
    assert_eq!(got.kit.secret_key.as_str(), shown);
    assert_eq!(got.kit.created_at, b.state().profile.unwrap().created_at);
    assert_eq!(b.unlocked(), vec![parse_hex(&c.vault_id)]);
    assert_eq!(core.app_status().unwrap().current.as_deref(), Some(c.vault_id.as_str()));
    // Still pending until confirmed.
    assert!(core.app_status().unwrap().kit_pending);
    let v: Json = serde_json::to_value(&got).unwrap();
    assert_eq!(v["unlocked"], json!(true));
    assert_eq!(v["kit"]["secretKey"], json!(shown));
}

#[test]
fn show_kit_without_unlock_and_when_unlock_fails() {
    // No agent and no `umay` to start one: the unlock fails after the
    // password was proved, and the kit is still shown.
    let f = Fixture::new("kit-unlock-fails");
    let core = kit_core(&f, &ScriptedDialogs::default(), None);
    let got = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, true)).unwrap();
    assert!(!got.unlocked);
    assert_eq!(got.kit.secret_key.as_str(), f.sk.to_display_string().expose_secret());
    // `unlock: false` never touches the agent.
    let f = Fixture::new("kit-no-unlock");
    let _agent = Agent::start(&f.state, f.build());
    let core = kit_core(&f, &ScriptedDialogs::default(), None);
    let got = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap();
    assert!(!got.unlocked);
    assert!(unlocked_in(&f.state, &f.build()).is_empty());
    assert_eq!(got.kit.handle.len(), 32);
    // A new show replaces the hold: the old handle no longer saves.
    let again = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap();
    assert_ne!(again.kit.handle, got.kit.handle);
    assert_eq!(core.save_recovery_kit_text(save_req(&got.kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
}

#[test]
fn show_kit_wrong_password_gives_nothing() {
    let f = Fixture::new("kit-wrong");
    let _agent = Agent::start(&f.state, f.build());
    let dialogs = ScriptedDialogs::default();
    let core = kit_core(&f, &dialogs, None);
    assert_eq!(
        core.show_recovery_kit(kit_req(&f.id(), "not the password", true)).unwrap_err(),
        CmdError::WrongPassword
    );
    assert!(unlocked_in(&f.state, &f.build()).is_empty());
    // Nothing is held: a guessed handle saves nothing.
    assert_eq!(core.save_recovery_kit_text(save_req(&"0".repeat(32), TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    assert!(dialogs.calls().is_empty());
    // Unknown vault, bad arguments.
    assert_eq!(
        core.show_recovery_kit(kit_req(&"ab".repeat(16), PASSWORD, false)).unwrap_err(),
        CmdError::VaultNotFound
    );
    assert_eq!(
        core.show_recovery_kit(kit_req(&f.id(), "", false)).unwrap_err(),
        CmdError::InvalidArgument { field: "password" }
    );
    assert_eq!(
        core.show_recovery_kit(kit_req("xyz", PASSWORD, false)).unwrap_err(),
        CmdError::InvalidArgument { field: "vaultId" }
    );
}

#[test]
fn saved_kit_contains_qr_block() {
    let f = Fixture::new("kit-qr");
    let target = docs_dir(&f).join(KIT_FILE);
    let dialogs = ScriptedDialogs::new([Some(target.clone())]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    let template = format!("{TEMPLATE}{{qr}}\nend\n");
    core.save_recovery_kit_text(save_req(&kit.handle, &template)).unwrap();
    let art = umay_app::onboarding::kit_data(&umay_vault::local::Profile::new([1; 16], 100), &f.sk)
        .unwrap()
        .qr
        .to_dense_text()
        .unwrap();
    let key = f.sk.to_display_string().expose_secret().to_owned();
    let expected = template.replace("{date}", "1970-01-01").replace("{secretKey}", &key).replace("{qr}", &art);
    let got = std::fs::read_to_string(&target).unwrap();
    assert_eq!(got, expected);
    assert!(got.contains(art.lines().nth(2).unwrap()));
}

#[test]
fn save_kit_text_writes_owner_only_file() {
    let f = Fixture::new("kit-save");
    let target = docs_dir(&f).join(KIT_FILE);
    let dialogs = ScriptedDialogs::new([Some(target.clone()), None]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    let saved = core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap();
    assert_eq!(saved, SavedKitDto { saved: true });
    assert_eq!(serde_json::to_value(saved).unwrap(), json!({ "saved": true }));
    assert_eq!(
        dialogs.calls(),
        vec![DialogCall::Save {
            title: "Save the Recovery Kit".into(),
            default_dir: None,
            default_name: KIT_FILE.into()
        }]
    );
    // The Fixture's profile was created at unix second 100.
    let key = f.sk.to_display_string().expose_secret().to_owned();
    let expected = TEMPLATE.replace("{date}", "1970-01-01").replace("{secretKey}", &key);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), expected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // No temporary file is left next to it.
    assert_eq!(std::fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
    // The hold stays for another save; a cancelled dialog saves nothing.
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap(), SavedKitDto { saved: false });
}

#[test]
fn save_recovery_kit_text_refuses_an_existing_file() {
    let f = Fixture::new("kit-exists");
    let target = docs_dir(&f).join(KIT_FILE);
    std::fs::write(&target, b"precious").unwrap();
    let dialogs = ScriptedDialogs::new([Some(target.clone())]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::FileExists);
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    assert_eq!(std::fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn save_kit_text_refused_in_vault_and_sync_folders() {
    let f = Fixture::new("kit-refused");
    let in_vault_dir = f.vault_path.parent().unwrap().join(KIT_FILE);
    let st = f.tmp.0.join("st");
    std::fs::create_dir_all(st.join("deep")).unwrap();
    std::fs::write(st.join(".stfolder"), "").unwrap();
    let in_sync = st.join("deep").join(KIT_FILE);
    let dialogs = ScriptedDialogs::new([Some(in_vault_dir.clone()), Some(in_sync.clone())]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    for target in [&in_vault_dir, &in_sync] {
        assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::PathRefused);
        assert!(!target.exists());
    }
    assert_eq!(std::fs::read_dir(st.join("deep")).unwrap().count(), 0);
}

#[test]
fn kit_hold_expires() {
    let f = Fixture::new("kit-expire");
    let target = docs_dir(&f).join(KIT_FILE);
    let dialogs = ScriptedDialogs::new([Some(target.clone())]);
    let core = kit_core(&f, &dialogs, Some(std::time::Duration::ZERO));
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    assert!(dialogs.calls().is_empty());
    assert!(!target.exists());
}

#[test]
fn kit_hold_cleared_on_lock() {
    let f = Fixture::new("kit-lock");
    let dialogs = ScriptedDialogs::default();
    let core = kit_core(&f, &dialogs, None);
    // `lock_all` (lock button, lock event via the watcher, window close).
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    core.lock_all().unwrap();
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    // `clear_holds` (the exit path).
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    core.clear_holds();
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    assert!(dialogs.calls().is_empty());
}

/// Dialogs that lock the core while the save dialog is open: the user
/// locked (or the screen locked) before answering.
struct LockingDialogs {
    core: Arc<OnceLock<Weak<Core>>>,
    answer: PathBuf,
}

impl umay_gui::dialogs::FileDialogs for LockingDialogs {
    fn save(&self, _title: &str, _dir: Option<&Path>, _name: &str) -> Option<PathBuf> {
        if let Some(core) = self.core.get().and_then(Weak::upgrade) {
            core.clear_holds();
        }
        Some(self.answer.clone())
    }

    fn open(&self, _title: &str, _umay_filter: bool) -> Option<PathBuf> {
        None
    }
}

#[test]
fn lock_while_save_dialog_open_writes_nothing() {
    let f = Fixture::new("kit-lock-dialog");
    let target = docs_dir(&f).join(KIT_FILE);
    let slot = Arc::new(OnceLock::new());
    let mut core = f.core();
    let dialogs = LockingDialogs { core: Arc::clone(&slot), answer: target.clone() };
    core.set_test_hooks(TestHooks { dialogs: Some(Box::new(dialogs)), ..TestHooks::default() }).unwrap();
    let core = Arc::new(core);
    slot.set(Arc::downgrade(&core)).unwrap();
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    assert!(!target.exists());
}

#[test]
fn confirm_clears_pending_and_hold() {
    let b = Blank::new("kit-confirm");
    let core = b.core();
    let _agent = b.agent();
    let c = b.create(&core, &b.sync("personal.umay"), "Personal").unwrap();
    let kit = c.kit.unwrap();
    assert!(core.app_status().unwrap().kit_pending);
    core.confirm_recovery_kit().unwrap();
    assert!(!core.app_status().unwrap().kit_pending);
    assert!(!b.state().profile.unwrap().kit_pending);
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    // The next create shows no kit.
    assert!(b.create(&core, &b.sync("work.umay"), "Work").unwrap().kit.is_none());
    // Confirming again, with no hold (shown, expired, then confirmed): fine.
    core.confirm_recovery_kit().unwrap();
    // Without a profile there is nothing to confirm.
    let blank = Blank::new("kit-confirm-blank");
    assert_eq!(blank.core().confirm_recovery_kit().unwrap_err(), CmdError::NoProfile);
}

#[test]
fn hostile_kit_requests_write_nothing() {
    let f = Fixture::new("kit-hostile");
    let docs = docs_dir(&f);
    let dialogs = ScriptedDialogs::new([Some(docs.join(KIT_FILE))]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    let h = kit.handle.as_str();
    // An unknown handle, of the right form or not.
    assert_eq!(core.save_recovery_kit_text(save_req(&"f".repeat(32), TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    for bad in ["", "xyz", &"F".repeat(32), &"a".repeat(33)] {
        assert_eq!(
            core.save_recovery_kit_text(save_req(bad, TEMPLATE)).unwrap_err(),
            CmdError::InvalidArgument { field: "handle" }
        );
    }
    // Template rules.
    let big = format!("{{date}} {{secretKey}} {}", "x".repeat(4_097 - "{date} {secretKey} ".len()));
    assert_eq!(big.len(), 4_097);
    for bad in [
        "Date {date}, no key",
        "{date} {secretKey} {secretKey}",
        "{date} {date} {secretKey}",
        "{date} {secretKey} {other}",
        "{date} {secretKey} {",
        "{date} {secretKey} {Date}",
        "{secretKey}",
        big.as_str(),
    ] {
        assert_eq!(
            core.save_recovery_kit_text(save_req(h, bad)).unwrap_err(),
            CmdError::InvalidArgument { field: "template" },
            "{bad:?}"
        );
    }
    // Title bounds.
    for title in [String::new(), "t".repeat(201)] {
        let r: SaveKitReq =
            serde_json::from_value(json!({ "handle": h, "title": title, "template": TEMPLATE })).unwrap();
        assert_eq!(core.save_recovery_kit_text(r).unwrap_err(), CmdError::InvalidArgument { field: "title" });
    }
    // A path or an unknown key: the fixed argument error.
    for v in [
        json!({ "handle": h, "title": "t", "template": TEMPLATE, "path": "/tmp/x.txt" }),
        json!({ "handle": h, "template": TEMPLATE }),
    ] {
        let arg: Arg<SaveKitReq> = serde_json::from_value(v).unwrap();
        assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    }
    let arg: Arg<KitPasswordReq> =
        serde_json::from_value(json!({ "vaultId": f.id(), "password": PASSWORD, "unlock": "yes" })).unwrap();
    assert_eq!(arg.parse("req").unwrap_err(), CmdError::InvalidArgument { field: "req" });
    // No dialog opened, nothing written; the hold still saves exactly 4 096 bytes.
    assert!(dialogs.calls().is_empty());
    assert_eq!(std::fs::read_dir(&docs).unwrap().count(), 0);
    let max = &big[..4_096];
    assert_eq!(core.save_recovery_kit_text(save_req(h, max)).unwrap(), SavedKitDto { saved: true });
}

#[test]
fn kit_errors_contain_no_secret() {
    const MARK_PW: &str = "MARKER-PW-3-wrong";
    const MARK_T: &str = "MARKER-TEMPLATE-4";
    let f = Fixture::new("kit-nosecret");
    let key = f.sk.to_display_string().expose_secret().to_owned();
    let st = f.tmp.0.join("st");
    std::fs::create_dir_all(&st).unwrap();
    std::fs::write(st.join(".stfolder"), "").unwrap();
    let dialogs = ScriptedDialogs::new([Some(st.join(KIT_FILE))]);
    let core = kit_core(&f, &dialogs, None);
    let shown = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap();
    let h = shown.kit.handle.clone();
    let tpl = format!("{MARK_T} {{date}} {{secretKey}}");
    let errors = [
        core.show_recovery_kit(kit_req(&f.id(), MARK_PW, true)).unwrap_err(),
        core.save_recovery_kit_text(save_req(&h, &format!("{MARK_T} {{secretKey}}"))).unwrap_err(),
        core.save_recovery_kit_text(save_req(&h, &format!("{{{MARK_T}}} {{date}} {{secretKey}}"))).unwrap_err(),
        core.save_recovery_kit_text(save_req(&h, &tpl)).unwrap_err(),
        core.save_recovery_kit_text(save_req(&"0".repeat(32), &tpl)).unwrap_err(),
        serde_json::from_value::<Arg<KitPasswordReq>>(json!({ "vaultId": f.id(), "password": MARK_PW, "unlock": 1 }))
            .unwrap()
            .parse("req")
            .unwrap_err(),
    ];
    let codes: Vec<&str> = errors.iter().map(CmdError::code).collect();
    for code in ["WrongPassword", "InvalidArgument", "PathRefused", "KitHoldExpired"] {
        assert!(codes.contains(&code), "{code} not exercised: {codes:?}");
    }
    let mut shown_text: Vec<String> =
        errors.iter().map(|e| format!("{e:?} {e} {}", serde_json::to_string(e).unwrap())).collect();
    shown_text.push(format!("{:?}", kit_req(&f.id(), MARK_PW, true)));
    shown_text.push(format!("{:?}", save_req(&h, &tpl)));
    shown_text.push(format!("{shown:?}"));
    for s in &shown_text {
        for m in [MARK_PW, MARK_T, key.as_str(), PASSWORD, "data:image"] {
            assert!(!s.contains(m), "an error or request shows a secret: {m} in {s}");
        }
    }
}

// ----- final review fixes -----

/// The owner-only file holding the fixture's Secret Key, removed: what a
/// device whose stored key went missing looks like.
fn drop_key_file(f: &Fixture) {
    for p in key_files(&f.state) {
        std::fs::remove_file(p).unwrap();
    }
}

#[test]
fn unlock_without_secret_key_says_so() {
    let f = Fixture::new("fix-unlock-nokey");
    let _agent = Agent::start(&f.state, f.build());
    drop_key_file(&f);
    let core = f.core();
    // The agent only refuses; the core tells why.
    assert_eq!(core.unlock(common::req(&f.id(), PASSWORD, false)).unwrap_err(), CmdError::SecretKeyMissing);
    // The kit gate opens the vault directly: the same answer.
    assert_eq!(core.show_recovery_kit(kit_req(&f.id(), PASSWORD, true)).unwrap_err(), CmdError::SecretKeyMissing);
    // With the keyring unreachable the key may be there: that is the answer.
    let mut core = f.core();
    let store = SecretStore::simulate_unavailable_platform(std::path::absolute(&f.state).unwrap());
    core.set_test_hooks(TestHooks { secret_store: Some(store), ..TestHooks::default() }).unwrap();
    assert_eq!(core.unlock(common::req(&f.id(), PASSWORD, false)).unwrap_err(), CmdError::KeyringUnavailable);
    assert_eq!(core.show_recovery_kit(kit_req(&f.id(), PASSWORD, true)).unwrap_err(), CmdError::KeyringUnavailable);
    // Forgetting the vault needs no password and leaves the file.
    core.forget_vault(vault_req(&f.id())).unwrap();
    assert!(f.vault_path.is_file());
    assert!(core.app_status().unwrap().vaults.is_empty());
}

#[test]
fn unlock_with_key_present_stays_refused_only_when_refused() {
    // A present key and a wrong password: still the agent's answer.
    let f = Fixture::new("fix-unlock-key");
    let _agent = Agent::start(&f.state, f.build());
    let core = f.core();
    assert_eq!(core.unlock(common::req(&f.id(), "not the password", false)).unwrap_err(), CmdError::WrongPassword);
}

#[test]
fn remove_profile_keyring_unreachable_keeps_profile() {
    let f = Fixture::new("fix-rm-nokeyring");
    let ctx = Context::new(Some(&f.state), true).unwrap();
    assert!(onboarding::forget_vault(&ctx, &f.vault_id).unwrap());
    drop_key_file(&f);
    let mut core = f.core();
    let store = SecretStore::simulate_unavailable_platform(std::path::absolute(&f.state).unwrap());
    core.set_test_hooks(TestHooks { secret_store: Some(store), ..TestHooks::default() }).unwrap();
    assert_eq!(core.remove_profile().unwrap_err(), CmdError::KeyringUnavailable);
    assert!(core.app_status().unwrap().has_profile);
}

#[test]
fn remove_profile_locks_the_agent_first() {
    // A vault unlocked in the agent and then forgotten elsewhere (the CLI's
    // `vault forget` does not lock): removing the profile locks it.
    let (f, _agent, core) = unlocked_fixture("fix-rm-locks");
    let ctx = Context::new(Some(&f.state), true).unwrap();
    assert!(onboarding::forget_vault(&ctx, &f.vault_id).unwrap());
    assert_eq!(unlocked_in(&f.state, &f.build()), vec![f.vault_id]);
    core.remove_profile().unwrap();
    assert!(unlocked_in(&f.state, &f.build()).is_empty());
}

#[test]
fn enrolled_vault_shows_its_name() {
    let (_a, path, key, vault_id) = source_vault("fix-enroll-name-src");
    let b = Blank::new("fix-enroll-name");
    let core = b.core();
    let _agent = b.agent();
    b.dialogs.push(Some(path));
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    core.enroll_device(enroll_req(&key, MASTER, false)).unwrap();
    let status = core.app_status().unwrap();
    assert_eq!(status.vaults.len(), 1);
    assert_eq!(status.vaults[0].id, vault_id);
    assert_eq!(status.vaults[0].name, "Personal");
}

#[test]
fn clear_kit_hold_keeps_the_pick() {
    let f = Fixture::new("fix-hide");
    let dialogs = ScriptedDialogs::new([Some(f.vault_path.clone())]);
    let core = kit_core(&f, &dialogs, None);
    let kit = core.show_recovery_kit(kit_req(&f.id(), PASSWORD, false)).unwrap().kit;
    core.pick_existing_vault_path(pick_req("Open", None)).unwrap();
    // Hiding the window to the tray drops the held kit, not the pick.
    core.clear_kit_hold();
    assert_eq!(core.save_recovery_kit_text(save_req(&kit.handle, TEMPLATE)).unwrap_err(), CmdError::KitHoldExpired);
    assert_eq!(core.take_picked(PickPurpose::ExistingVault), Some(f.vault_path.clone()));
}
