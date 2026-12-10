//! Shared fixture of the `umay-gui` integration tests: a profile on disk, an
//! in-process agent and helpers to build items.

#![allow(dead_code)] // Each test binary uses a different subset.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use secrecy::ExposeSecret;
use serde_json::json;
use umay_agent::client::Client;
use umay_agent::proto::{Request, Response, WriteOp};
use umay_agent::server::{AgentError, Config, run_with_events};
use umay_app::agent::AgentFailure;
use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_gui::core::Core;
use umay_gui::dialogs::FileDialogs;
use umay_gui::dto::{ItemReq, UnlockOutcome, UnlockReq};
use umay_sys::events::{LockEvent, Trigger, TriggerStatus};
use umay_vault::local::{Profile, hex};
use umay_vault::model::{
    Card, Extra, Item, ItemData, ItemId, ItemKind, KindBody, Login, Note, SecretBytes, SecretText, TotpParams,
    VaultMeta,
};
use umay_vault::session::{Credentials, OpenVault, RollbackPolicy};
use umay_vault::{Vault, WriteContext};

pub const PASSWORD: &str = "correct horse battery staple";

/// Self-cleaning temporary directory, unique per test.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n: [u8; 8] = umay_crypto::rng::array().unwrap();
        let p = std::env::temp_dir().join(format!("umay-gui-{tag}-{}", hex(&n)));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A profile with its Secret Key in the file store and one registered vault,
/// created the way `umay init` does it.
pub struct Fixture {
    pub tmp: TempDir,
    pub state: PathBuf,
    pub sk: SecretKey,
    pub vault_path: PathBuf,
    pub vault_id: [u8; 16],
    /// The `umay` path given to the launcher. It does not exist: any attempt
    /// to spawn an agent fails with `CliMissing`.
    pub exe: PathBuf,
}

impl Fixture {
    pub fn new(tag: &str) -> Self {
        let tmp = TempDir::new(tag);
        let state = tmp.0.join("state");
        std::fs::create_dir_all(tmp.0.join("sync")).unwrap();
        let ctx = umay_app::Context::new(Some(&state), true).unwrap();
        let profile = Profile::new(umay_crypto::rng::array().unwrap(), 100);
        let sk = SecretKey::generate().unwrap();
        ctx.store.save_file(&profile.secret_key_name(), sk.to_display_string().expose_secret().as_bytes()).unwrap();
        ctx.update_state(|s| {
            s.profile = Some(profile);
            Ok(())
        })
        .unwrap();
        let exe = tmp.0.join("no-such-umay");
        let mut f = Self { tmp, state, sk, vault_path: PathBuf::new(), vault_id: [0; 16], exe };
        (f.vault_id, f.vault_path) = f.add_vault("work");
        f
    }

    /// Creates and registers another vault with the same credentials.
    pub fn add_vault(&self, alias: &str) -> ([u8; 16], PathBuf) {
        let ctx = umay_app::Context::new(Some(&self.state), true).unwrap();
        let path = self.tmp.0.join("sync").join(format!("{alias}.umay"));
        let wctx = WriteContext { device_id: ctx.state().unwrap().device_id, now: 100 };
        let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
        let mut v = Vault::create(&pw(), &self.sk, params, VaultMeta::default(), wctx).unwrap();
        let report = v.save(&path, &ctx.lock_dir(), wctx, None).unwrap();
        let id = v.vault_id();
        let p = path.clone();
        ctx.update_state(move |s| {
            s.register_vault(id, p, Some(alias.to_owned()))?;
            s.record_high_water(report.high_water_mark);
            Ok(())
        })
        .unwrap();
        (id, path)
    }

    pub fn core(&self) -> Core {
        Core::new(Some(&self.state), self.exe.clone(), true).unwrap()
    }

    pub fn build(&self) -> String {
        umay_agent::build::build_id(&self.exe)
    }

    pub fn id(&self) -> String {
        hex(&self.vault_id)
    }

    /// Creates `items` in the (unlocked) default vault through the running
    /// agent; returns their hex ids in order.
    pub fn seed(&self, items: Vec<(ItemKind, ItemData)>) -> Vec<String> {
        let ops = items.into_iter().map(|(kind, data)| WriteOp::Create { kind, data, skip_duplicate: false }).collect();
        let mut c = Client::connect(&self.state, &self.build()).unwrap();
        match c.call(&Request::Write { vault_id: self.vault_id, ops }).unwrap() {
            Response::Written(w) => w.ids.iter().map(|id| hex(&id.0)).collect(),
            _ => panic!("unexpected reply to Write"),
        }
    }

    /// Fetches one item and its revision straight from the agent.
    pub fn get(&self, hex_id: &str) -> (Item, u64) {
        let mut c = Client::connect(&self.state, &self.build()).unwrap();
        match c.call(&Request::GetItem { vault_id: self.vault_id, id: item_id(hex_id) }).unwrap() {
            Response::Item { item, revision } => (*item, revision),
            _ => panic!("unexpected reply to GetItem"),
        }
    }

    /// Sends one write op straight to the agent, the way the CLI would.
    pub fn write(&self, op: WriteOp) -> Result<Response, AgentFailure> {
        let mut c = Client::connect(&self.state, &self.build())?;
        Ok(c.call(&Request::Write { vault_id: self.vault_id, ops: vec![op] })?)
    }

    /// The vault file's bytes.
    pub fn file_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.vault_path).unwrap()
    }

    /// Saves a newer revision (recording the mark), then puts the old file
    /// back: the next unlock sees a rollback.
    pub fn roll_back(&self) {
        let old = std::fs::read(&self.vault_path).unwrap();
        let st = umay_vault::local::LocalState::load(&self.state).unwrap().unwrap();
        let known = st.vault(&self.vault_id).cloned().unwrap();
        let password = pw();
        let creds = Credentials::Password { password: &password, secret_key: &self.sk };
        let mut o = OpenVault::open(&self.state, known, st.device_id, creds, RollbackPolicy::Refuse, 200).unwrap().0;
        let data = ItemData { title: Some("New".into()), ..ItemData::default() };
        o.vault.create_item(ItemKind::Login, data, o.write_ctx(300)).unwrap();
        o.save(&self.state, 300).unwrap();
        std::fs::write(&self.vault_path, &old).unwrap();
    }
}

pub fn pw() -> MasterPassword {
    MasterPassword::new(PASSWORD).unwrap()
}

pub fn req(vault_id: &str, password: &str, accept_rollback: bool) -> UnlockReq {
    serde_json::from_value(json!({ "vaultId": vault_id, "password": password, "acceptRollback": accept_rollback }))
        .unwrap()
}

/// An agent served on a thread of this process. Stopped on drop.
pub struct Agent {
    handle: Option<JoinHandle<Result<(), AgentError>>>,
    state: PathBuf,
    build: String,
    _events: mpsc::Sender<LockEvent>,
}

impl Agent {
    pub fn start(state: &Path, build: String) -> Self {
        Self::start_with(Config::new(state.to_path_buf(), true, build))
    }

    /// An agent whose vaults lock after `idle` without a request that
    /// renews it.
    pub fn start_with_idle(state: &Path, build: String, idle: Duration) -> Self {
        let mut cfg = Config::new(state.to_path_buf(), true, build);
        cfg.idle = idle;
        Self::start_with(cfg)
    }

    fn start_with(cfg: Config) -> Self {
        let (state, build) = (cfg.state_dir.clone(), cfg.build.clone());
        let (tx, rx) = mpsc::channel();
        let (events, event_rx) = mpsc::channel();
        let triggers = vec![Trigger::new("test", TriggerStatus::Active)];
        let handle = std::thread::spawn(move || run_with_events(cfg, move |r| tx.send(r).unwrap(), event_rx, triggers));
        rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        Self { handle: Some(handle), state, build, _events: events }
    }

    /// Waits until the agent thread ended (after a stop from elsewhere).
    pub fn join(mut self) {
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
        if let Some(h) = self.handle.take() {
            if let Ok(mut c) = Client::connect(&self.state, &self.build) {
                let _ = c.call(&Request::Stop);
            }
            // Bounded: an agent that cannot be reached (its state directory
            // already deleted) must not hang the test binary.
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !h.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if h.is_finished() {
                let _ = h.join();
            } else {
                #[allow(clippy::print_stderr)] // Says why a test thread is left behind.
                {
                    eprintln!("test agent did not stop within 10 s; left running");
                }
            }
        }
    }
}

/// A fixture with a running agent and its default vault unlocked through
/// `Core`.
pub fn unlocked_fixture(tag: &str) -> (Fixture, Agent, Core) {
    let f = Fixture::new(tag);
    let agent = Agent::start(&f.state, f.build());
    let core = f.core();
    assert!(matches!(core.unlock(req(&f.id(), PASSWORD, false)), Ok(UnlockOutcome::Unlocked { .. })));
    (f, agent, core)
}

/// Model fields are optional, hence the `Some`.
#[allow(clippy::unnecessary_wraps)]
pub fn text(s: &str) -> Option<SecretText> {
    Some(SecretText::new(s))
}

pub fn data(title: &str, body: KindBody) -> ItemData {
    ItemData { title: text(title), body: Some(body), ..ItemData::default() }
}

pub fn login(title: &str, username: &str) -> (ItemKind, ItemData) {
    let l = Login { username: text(username), password: text("SECRET-PW"), ..Login::default() };
    (ItemKind::Login, data(title, KindBody::Login(l)))
}

pub fn note(title: &str) -> (ItemKind, ItemData) {
    (ItemKind::Note, data(title, KindBody::Note(Note { body: SecretText::new("note body"), extra: Extra::new() })))
}

pub fn card(title: &str) -> (ItemKind, ItemData) {
    let c = Card {
        cardholder: text("Alice Example"),
        number: text("4111111111111111"),
        expiry_month: Some(4),
        expiry_year: Some(2030),
        cvv: text("SECRET-CVV"),
        pin: text("SECRET-PIN"),
        ..Card::default()
    };
    (ItemKind::Card, data(title, KindBody::Card(c)))
}

/// `JBSWY3DPEHPK3PXP` decoded.
pub const TOTP_SECRET: &[u8] = b"Hello!\xde\xad\xbe\xef";

pub fn totp_params() -> TotpParams {
    TotpParams {
        secret: SecretBytes::new(TOTP_SECRET),
        algorithm: None,
        digits: None,
        period: None,
        issuer: text("ACME"),
        account: text("alice@acme.test"),
        extra: Extra::new(),
    }
}

pub fn item_req(f: &Fixture, item_id: &str) -> ItemReq {
    serde_json::from_value(json!({ "vaultId": f.id(), "itemId": item_id })).unwrap()
}

pub fn item_id(hex_id: &str) -> ItemId {
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex_id[2 * i..2 * i + 2], 16).unwrap();
    }
    ItemId(id)
}

/// `target/<profile>/umay`, built by `cargo test --workspace` (or
/// `cargo test -p umay-cli --no-run`) with the test KDF. The test binary
/// lives under `target/<profile>/deps` or, with cargo's newer build-dir
/// layout, `target/<profile>/build/<package>/<hash>/out`: take the nearest
/// ancestor that holds `umay`.
pub fn real_umay() -> PathBuf {
    let test_exe = std::env::current_exe().unwrap();
    let name = format!("umay{}", std::env::consts::EXE_SUFFIX);
    let found = test_exe.ancestors().skip(1).map(|dir| dir.join(&name)).find(|p| p.is_file());
    found.unwrap_or_else(|| {
        panic!("no {name} above {}: run `cargo test -p umay-cli --no-run` first", test_exe.display())
    })
}

/// One dialog call a [`ScriptedDialogs`] answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogCall {
    Save { title: String, default_dir: Option<PathBuf>, default_name: String },
    Open { title: String, umay_filter: bool },
}

/// A fake for the native dialogs: a queue of answers (`None` = cancelled)
/// consumed in order; an empty queue answers `None`. Clones share the queue
/// and the call log, so a test keeps one and hands the other to the core.
#[derive(Clone, Default)]
pub struct ScriptedDialogs {
    answers: Arc<Mutex<VecDeque<Option<PathBuf>>>>,
    calls: Arc<Mutex<Vec<DialogCall>>>,
}

impl ScriptedDialogs {
    pub fn new(answers: impl IntoIterator<Item = Option<PathBuf>>) -> Self {
        Self { answers: Arc::new(Mutex::new(answers.into_iter().collect())), calls: Arc::default() }
    }

    pub fn push(&self, answer: Option<PathBuf>) {
        self.answers.lock().unwrap().push_back(answer);
    }

    pub fn calls(&self) -> Vec<DialogCall> {
        self.calls.lock().unwrap().clone()
    }

    fn next(&self, call: DialogCall) -> Option<PathBuf> {
        self.calls.lock().unwrap().push(call);
        self.answers.lock().unwrap().pop_front().flatten()
    }
}

impl FileDialogs for ScriptedDialogs {
    fn save(&self, title: &str, default_dir: Option<&Path>, default_name: &str) -> Option<PathBuf> {
        self.next(DialogCall::Save {
            title: title.to_owned(),
            default_dir: default_dir.map(Path::to_path_buf),
            default_name: default_name.to_owned(),
        })
    }

    fn open(&self, title: &str, umay_filter: bool) -> Option<PathBuf> {
        self.next(DialogCall::Open { title: title.to_owned(), umay_filter })
    }
}
