//! The agent process: listens on the owner-only endpoint, keeps unlocked
//! vaults, serves requests, and locks on idle (`THREAT_MODEL.md` §8.4).
//!
//! - One thread accepts; each connection gets its own thread, at most
//!   [`MAX_CONNECTIONS`] at once. Connections from another user are dropped
//!   without a reply and counted.
//! - The first frame must be `Hello` with the same protocol and build.
//! - Every vault request first refreshes the vault from disk; a refresh that
//!   fails (rollback, rekey, damaged file) locks that vault.
//! - Argon2id (`Unlock`) runs outside the session lock.
//! - A paired browser extension signs each `Ext` request over a challenge
//!   issued on the same connection (single use, [`CHALLENGE_TTL`]); a missing
//!   or stale challenge, an unknown key or a bad signature is refused and the
//!   connection closed. Fill and copy check the item against the page again.
//! - The agent opens no network sockets and spawns nothing.

use core::fmt;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use umay_crypto::{MasterPassword, SecretKey};
use umay_sys::events::{LockEvent, Trigger, TriggerStatus};
use umay_sys::ipc::{BindError, BoundMark, Endpoint, Listener, PeerCheck, Stream};
use umay_sys::secret_store::SecretStore;
use umay_vault::local::{LocalState, LocalStateError, hex};
use umay_vault::model::AUTOLOCK_DESKTOP_SECS;
use umay_vault::session::{self, Credentials, OpenVault, RollbackPolicy, SessionError};
use zeroize::Zeroizing;

use crate::frame::{self, FrameError};
use crate::ops::{self, OpsError};
use crate::pairing::{ConfirmError, Pairing};
use crate::proto::{
    AgentStatus, ErrorCode, ExtOp, MAX_EXT_MATCHES, PROTOCOL, PairState, PairedInfo, Request, Response, TriggerState,
    VaultId,
};
use crate::urlmatch::parse_page;

/// Most connections served at once.
pub const MAX_CONNECTIONS: usize = 8;
/// A connection that sends nothing for this long is closed.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the accept loop looks at the stop flag when no client comes.
const ACCEPT_POLL: Duration = Duration::from_secs(1);
/// An extension challenge is valid this long, on its connection, once.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(30);
/// Default idle lock.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(600);
/// Longest idle lock a client may ask for.
pub const MAX_IDLE: Duration = Duration::from_secs(86_400);
/// The agent exits after nothing has been unlocked for this long.
pub const DEFAULT_EXIT_AFTER_LOCKED: Duration = Duration::from_secs(3_600);

/// How the agent runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Device-local state directory (absolute).
    pub state_dir: PathBuf,
    /// Secret Key only in the owner-only file (`--secret-store file`).
    pub file_store: bool,
    /// Build id; clients must send the same.
    pub build: String,
    /// Idle lock for an unlocked vault without its own `autolock_desktop_secs`
    /// setting, and while nothing is unlocked.
    pub idle: Duration,
    /// Exit after nothing has been unlocked for this long.
    pub exit_after_locked: Duration,
    /// Tests only: exit the process when a `Write` arrives, before applying
    /// it (the CLI must then report an unknown outcome). Only the CLI's
    /// insecure-test-KDF build sets this.
    #[doc(hidden)]
    pub die_on_write: bool,
    /// Tests only: exit right after a `Write` was saved, before answering
    /// (applied but unacknowledged). Same restriction as `die_on_write`.
    #[doc(hidden)]
    pub die_after_write: bool,
    /// Tests only: how often the timer checks idle and exit deadlines
    /// (default: derived from the idle time).
    #[doc(hidden)]
    pub timer_tick: Option<Duration>,
    /// How long an extension challenge stays valid on its connection
    /// ([`CHALLENGE_TTL`]). Tests only shorten it; the CLI never sets it.
    #[doc(hidden)]
    pub challenge_ttl: Duration,
}

impl Config {
    /// Defaults for `state_dir`.
    #[must_use]
    pub fn new(state_dir: PathBuf, file_store: bool, build: String) -> Self {
        Self {
            state_dir,
            file_store,
            build,
            idle: DEFAULT_IDLE,
            exit_after_locked: DEFAULT_EXIT_AFTER_LOCKED,
            die_on_write: false,
            die_after_write: false,
            timer_tick: None,
            challenge_ttl: CHALLENGE_TTL,
        }
    }
}

/// Why the agent could not run.
#[derive(Debug)]
pub enum AgentError {
    /// The endpoint could not be created.
    Bind(BindError),
    /// Other I/O.
    Io(std::io::Error),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AgentError {}

/// One unlocked vault. Its own lock is held during file I/O; the table lock
/// never is, so locking, status and stop never wait for a slow disk or a
/// stuck writer.
type Slot = Arc<Mutex<OpenVault>>;

struct Sessions {
    open: BTreeMap<VaultId, Slot>,
    /// Times are [`clock`] readings, which count suspended time: a machine
    /// that slept through the idle time is locked on wake.
    last_activity: Duration,
    /// Set by `Unlock { idle_secs }` (`umay unlock --idle`); beats the vault
    /// settings until the last vault locks.
    idle_override: Option<Duration>,
    /// Each unlocked vault's idle lock: its `autolock_desktop_secs` setting
    /// (clamped to [`AUTOLOCK_DESKTOP_SECS`]) or [`Config::idle`]. Refreshed
    /// after the unlock and after every vault request.
    vault_idle: BTreeMap<VaultId, Duration>,
    /// Each unlocked vault's stored settings as the file has them
    /// (`autolock_desktop_secs`, `clipboard_clear_secs`; `None` = default),
    /// for `Status`, which reports them without renewing the idle lock.
    /// Kept in step with `vault_idle`.
    vault_settings: BTreeMap<VaultId, StoredSettings>,
    /// When the last vault was locked, the agent started, or (with nothing
    /// unlocked) a client last connected: the exit timer counts from here,
    /// so the agent does not exit while a user types a password.
    empty_since: Duration,
    /// Bumped by every lock; an unlock that started before a lock must not
    /// install its vault afterwards.
    generation: u64,
}

impl Sessions {
    fn touch(&mut self) {
        self.last_activity = clock();
    }

    /// The idle lock in effect: the override, else the shortest of the
    /// unlocked vaults' idle times, else `fallback`.
    fn effective_idle(&self, fallback: Duration) -> Duration {
        self.idle_override.or_else(|| self.vault_idle.values().min().copied()).unwrap_or(fallback)
    }

    /// The last vault was locked: the unlock session, and its `--idle`
    /// override, ended.
    fn emptied(&mut self) {
        self.idle_override = None;
        self.vault_idle.clear();
        self.vault_settings.clear();
        self.empty_since = clock();
    }

    /// A client of this build connected. Does not renew the idle lock.
    fn client_seen(&mut self) {
        if self.open.is_empty() {
            self.empty_since = clock();
        }
    }

    /// Locks one vault. Its keys are zeroized when the last in-flight request
    /// using it finishes (immediately when none is running).
    fn remove(&mut self, id: &VaultId) {
        self.generation = self.generation.wrapping_add(1);
        self.vault_idle.remove(id);
        self.vault_settings.remove(id);
        if self.open.remove(id).is_some() && self.open.is_empty() {
            self.emptied();
        }
    }

    /// Locks `id` only if it is still the session `slot` (not a newer unlock).
    fn remove_slot(&mut self, id: &VaultId, slot: &Slot) {
        if self.open.get(id).is_some_and(|s| Arc::ptr_eq(s, slot)) {
            self.remove(id);
        }
    }

    fn lock_all(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if !self.open.is_empty() {
            self.open.clear();
            self.emptied();
        }
    }
}

struct Shared {
    cfg: Config,
    ep: Endpoint,
    /// The socket file this agent listens on (Unix).
    mark: BoundMark,
    triggers: Vec<Trigger>,
    /// Last clock sample seen on the request path, for [`Shared::enforce_deadlines`].
    last_sample: Mutex<umay_sys::events::Sample>,
    sessions: Mutex<Sessions>,
    /// Browser pairing. Never locked together with `sessions`.
    pairing: Mutex<Pairing>,
    stop: AtomicBool,
    stop_signal: (Mutex<()>, Condvar),
    rejected: AtomicU64,
    live: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in another thread must not keep vaults unlocked or wedge the
    // agent; the data stays consistent (every update is a single step).
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Monotonic time that includes suspend.
fn clock() -> Duration {
    umay_sys::events::sample().total
}

fn since(t: Duration) -> Duration {
    clock().saturating_sub(t)
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A vault's stored (`autolock_desktop_secs`, `clipboard_clear_secs`).
type StoredSettings = (Option<u64>, Option<u64>);

fn stored_settings(open: &OpenVault) -> StoredSettings {
    let st = &open.vault.manifest().meta.settings;
    (st.autolock_desktop_secs, st.clipboard_clear_secs)
}

/// A vault's idle lock: its stored `autolock_desktop_secs`, clamped to
/// [`AUTOLOCK_DESKTOP_SECS`] (the file is not range-checked on decode, so a
/// hostile or newer one must not set a 1 s or endless idle), else `fallback`.
fn vault_idle(open: &OpenVault, fallback: Duration) -> Duration {
    open.vault.manifest().meta.settings.autolock_desktop_secs.map_or(fallback, |secs| {
        Duration::from_secs(secs.clamp(*AUTOLOCK_DESKTOP_SECS.start(), *AUTOLOCK_DESKTOP_SECS.end()))
    })
}

fn err(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error { code, message: message.into() }
}

/// Why a pairing change to the local state failed.
enum PairStoreError {
    State(LocalStateError),
    NotFound,
}

impl From<LocalStateError> for PairStoreError {
    fn from(e: LocalStateError) -> Self {
        Self::State(e)
    }
}

/// Outcome of checking a signed extension request.
enum ExtAuth {
    /// Signed by a paired key over this connection's live challenge; the
    /// local state it was checked against.
    Verified(Box<LocalState>),
    /// Refuse and close the connection (also when the local state cannot be
    /// read: fail closed).
    Refused,
}

impl Shared {
    /// Locks now if a deadline passed that the polling threads have not acted
    /// on yet (idle expiry, or a sleep seen through the clock gap), so no
    /// request is ever served past them.
    fn enforce_deadlines(&self) {
        let now = umay_sys::events::sample();
        let slept = {
            let mut prev = lock(&self.last_sample);
            let gap = umay_sys::events::sleep_gap(*prev, now, umay_sys::events::SLEEP_THRESHOLD).is_some();
            *prev = now;
            gap
        };
        let mut s = lock(&self.sessions);
        if !s.open.is_empty() && (slept || since(s.last_activity) >= s.effective_idle(self.cfg.idle)) {
            s.lock_all();
        }
    }

    fn request_stop(&self) {
        lock(&self.sessions).lock_all();
        self.stop.store(true, Ordering::SeqCst);
        self.stop_signal.1.notify_all();
        // Wake the accept loop.
        drop(Stream::connect(&self.ep));
    }

    fn status(&self) -> AgentStatus {
        let pairing_pending = lock(&self.pairing).pending(clock()).is_some();
        let s = lock(&self.sessions);
        let idle = s.effective_idle(self.cfg.idle);
        AgentStatus {
            unlocked: s.open.keys().copied().collect(),
            idle_remaining_secs: (!s.open.is_empty()).then(|| idle.saturating_sub(since(s.last_activity)).as_secs()),
            triggers: core::iter::once(("idle".into(), TriggerState::Active))
                .chain(self.triggers.iter().map(|t| {
                    let state = match t.state() {
                        TriggerStatus::Active => TriggerState::Active,
                        TriggerStatus::Unavailable(why) => TriggerState::Unavailable(why),
                    };
                    (t.name.to_owned(), state)
                }))
                .collect(),
            memory_locked: umay_crypto::memory_locked(),
            rejected_peers: self.rejected.load(Ordering::Relaxed),
            build: self.cfg.build.clone(),
            idle_secs: idle.as_secs(),
            idle_override: s.idle_override.is_some(),
            pairing_pending,
            vault_settings: s.vault_settings.iter().map(|(id, (a, c))| (*id, *a, *c)).collect(),
        }
    }

    fn unlock(&self, vault_id: VaultId, password: &Zeroizing<String>, accept: bool, idle: Option<u32>) -> Response {
        // Another vault's expired idle time must not be renewed by this unlock.
        self.enforce_deadlines();
        let dir = &self.cfg.state_dir;
        let state = match LocalState::load(dir) {
            Ok(Some(s)) => s,
            Ok(None) => return err(ErrorCode::NotFound, "this device has no Umay profile yet"),
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        let Some(profile) = state.profile.clone() else {
            return err(ErrorCode::NotFound, "this device has no Umay profile yet");
        };
        let Some(known) = state.vault(&vault_id).cloned() else {
            return err(ErrorCode::NotFound, "this vault is not registered on this device");
        };
        let store = SecretStore::new(dir.clone(), !self.cfg.file_store);
        let sk = match store.load(&profile.secret_key_name()) {
            Ok(Some((bytes, _))) => core::str::from_utf8(&bytes).ok().and_then(|t| SecretKey::parse(t).ok()),
            Ok(None) => {
                return err(
                    ErrorCode::Refused,
                    "the Secret Key for this profile is missing from secure storage; run `umay enroll` with your Recovery Kit",
                );
            }
            // A locked or unreachable keyring: enrolling again would not help.
            Err(e) => return err(ErrorCode::Refused, format!("cannot read the Secret Key: {e}")),
        };
        let Some(sk) = sk else {
            return err(
                ErrorCode::Refused,
                "the stored Secret Key could not be read; run `umay enroll` with your Recovery Kit",
            );
        };
        let password = match MasterPassword::new(password) {
            Ok(p) => p,
            Err(e) => return err(ErrorCode::Auth, format!("master password: {e}")),
        };
        let policy = if accept { RollbackPolicy::Accept } else { RollbackPolicy::Refuse };
        let creds = Credentials::Password { password: &password, secret_key: &sk };
        let generation = lock(&self.sessions).generation;
        // Argon2id runs here, without holding the session lock.
        match OpenVault::open(dir, known, state.device_id, creds, policy, now()) {
            Ok((open, notices)) => {
                let idle_of_vault = vault_idle(&open, self.cfg.idle);
                let settings = stored_settings(&open);
                let mut s = lock(&self.sessions);
                if s.generation != generation {
                    // Locked (by the user or a trigger) while we derived keys.
                    return err(ErrorCode::Locked, "the agent was locked during the unlock; run `umay unlock` again");
                }
                s.open.insert(vault_id, Arc::new(Mutex::new(open)));
                s.vault_idle.insert(vault_id, idle_of_vault);
                s.vault_settings.insert(vault_id, settings);
                if let Some(secs) = idle {
                    s.idle_override = Some(Duration::from_secs(u64::from(secs.max(1))).min(MAX_IDLE));
                }
                s.touch();
                Response::Unlocked { notices: notices.0 }
            }
            Err(SessionError::SuspectedRollback(i)) => Response::RollbackSuspected {
                seen: i.seen,
                found: i.found,
                written_by: i.written_by,
                written_at: i.written_at,
            },
            Err(SessionError::Open(e)) => err(ErrorCode::Auth, e.to_string()),
            Err(e) => err(ErrorCode::Internal, e.to_string()),
        }
    }

    /// Runs `f` on the unlocked vault `vault_id` after refreshing it from
    /// disk. Holds only that vault's lock while `f` runs. Renews the idle
    /// lock unless the vault turned out to be locked or untrustworthy.
    ///
    /// The caller runs [`Shared::enforce_deadlines`] first.
    // The error is the reply itself, returned straight to the connection.
    #[allow(clippy::result_large_err)]
    fn with_vault<T>(
        &self,
        vault_id: VaultId,
        f: impl FnOnce(&mut OpenVault) -> Result<T, OpsError>,
    ) -> Result<T, Response> {
        let dir = &self.cfg.state_dir;
        let not_unlocked = || err(ErrorCode::NotUnlocked, "the vault is locked; run `umay unlock`");
        let Some(slot) = lock(&self.sessions).open.get(&vault_id).map(Arc::clone) else {
            return Err(not_unlocked());
        };
        let mut guard = lock(&slot);
        let open = &mut *guard;
        // Locked while this request waited for the vault: do not touch it.
        if !lock(&self.sessions).open.get(&vault_id).is_some_and(|s| Arc::ptr_eq(s, &slot)) {
            return Err(not_unlocked());
        }
        if let Err(e) = open.refresh(dir, now()) {
            lock(&self.sessions).remove_slot(&vault_id, &slot);
            return Err(err(ErrorCode::Locked, format!("the vault was locked: {e}")));
        }
        let r = f(open);
        // The refresh or a write may have changed the setting.
        let idle_of_vault = vault_idle(open, self.cfg.idle);
        let settings = stored_settings(open);
        drop(guard);
        let result = match r {
            Ok(v) => Ok(v),
            Err(OpsError::NotFound) => Err(err(ErrorCode::NotFound, "no such item")),
            Err(OpsError::Ambiguous(list)) => Err(Response::Ambiguous(list)),
            Err(OpsError::Conflict) => Err(err(ErrorCode::Conflict, OpsError::Conflict.to_string())),
            Err(OpsError::Vault(e)) => Err(err(ErrorCode::Refused, e.to_string())),
            Err(OpsError::Session(e)) => {
                // The in-memory vault can no longer be trusted.
                lock(&self.sessions).remove_slot(&vault_id, &slot);
                return Err(err(ErrorCode::Locked, format!("the vault was locked: {e}")));
            }
        };
        let mut s = lock(&self.sessions);
        // Not if the vault was locked meanwhile: the entry would outlive it.
        if s.open.get(&vault_id).is_some_and(|x| Arc::ptr_eq(x, &slot)) {
            s.vault_idle.insert(vault_id, idle_of_vault);
            s.vault_settings.insert(vault_id, settings);
        }
        s.touch();
        result
    }

    fn vault_request(&self, vault_id: VaultId, req: Request) -> Response {
        self.enforce_deadlines();
        let dir = &self.cfg.state_dir;
        self.with_vault(vault_id, |open| match req {
            Request::Info { .. } => Ok(Response::Info(ops::info(open))),
            Request::List { state, kind, .. } => Ok(Response::Summaries(ops::list(open, state, kind))),
            Request::Search { query, .. } => Ok(Response::Summaries(ops::search(open, &query))),
            Request::Resolve { selector, include_trash, .. } => {
                ops::resolve(open, &selector, include_trash).map(Response::Resolved)
            }
            Request::GetItem { id, .. } => {
                ops::get(open, id).map(|(item, revision)| Response::Item { item: Box::new(item), revision })
            }
            Request::Write { .. } if self.cfg.die_on_write => std::process::exit(70),
            Request::Write { ops: list, .. } => {
                let r = ops::write(open, dir, list, now()).map(Response::Written);
                if self.cfg.die_after_write {
                    std::process::exit(70);
                }
                r
            }
            Request::Audit { .. } => Ok(Response::Audit(ops::audit(open))),
            _ => Ok(err(ErrorCode::Malformed, "not a vault request")),
        })
        .unwrap_or_else(|e| e)
    }

    /// A fresh challenge for this connection, replacing any earlier one.
    fn ext_challenge(challenge: &mut Option<([u8; 32], Duration)>) -> Response {
        *challenge = None;
        match umay_crypto::rng::array::<32>() {
            Ok(nonce) => {
                *challenge = Some((nonce, clock()));
                Response::Challenge { nonce }
            }
            Err(_) => err(ErrorCode::Internal, "random number generator failed"),
        }
    }

    /// Checks a signed extension request against this connection's challenge
    /// (already taken: single use) and the paired keys as stored now (a
    /// removed pairing takes effect at once).
    fn ext_verify(
        &self,
        challenge: Option<([u8; 32], Duration)>,
        key_id: &[u8; 16],
        origin: &str,
        signature: &[u8],
        op: &ExtOp,
    ) -> ExtAuth {
        let Some((nonce, issued)) = challenge else {
            return ExtAuth::Refused;
        };
        if since(issued) > self.cfg.challenge_ttl {
            return ExtAuth::Refused;
        }
        // Missing, unreadable or damaged: no paired key can be trusted.
        let Ok(Some(state)) = LocalState::load(&self.cfg.state_dir) else {
            return ExtAuth::Refused;
        };
        let Some(paired) = state.paired_extension(key_id) else {
            return ExtAuth::Refused;
        };
        let message = crate::extsig::signed_message(&nonce, origin, op);
        if !crate::extsig::verify(&paired.public_key, &message, signature) {
            return ExtAuth::Refused;
        }
        ExtAuth::Verified(Box::new(state))
    }

    /// A verified extension operation.
    fn ext_op(&self, state: &LocalState, op: ExtOp) -> Response {
        self.enforce_deadlines();
        match op {
            ExtOp::Matches { url } => {
                let ids: Vec<VaultId> = lock(&self.sessions).open.keys().copied().collect();
                if ids.is_empty() {
                    return err(ErrorCode::NotUnlocked, "nothing is unlocked; unlock a vault in Umay");
                }
                // Not a web page (or not parseable): nothing to offer.
                let Ok(page) = parse_page(&url) else {
                    return Response::ExtMatches(Vec::new());
                };
                let mut list = Vec::new();
                let mut answered = false;
                for id in ids {
                    let name = state
                        .vault(&id)
                        .and_then(|k| k.alias.clone())
                        .unwrap_or_else(|| hex(&id).chars().take(8).collect());
                    // A vault locked meanwhile, or failing its refresh, is skipped.
                    if let Ok(found) = self.with_vault(id, |open| Ok(ops::ext_matches(open, &name, &page))) {
                        answered = true;
                        list.extend(found);
                    }
                }
                if !answered {
                    return err(ErrorCode::NotUnlocked, "nothing is unlocked; unlock a vault in Umay");
                }
                ops::sort_matches(&mut list);
                list.truncate(MAX_EXT_MATCHES);
                Response::ExtMatches(list)
            }
            ExtOp::Fill { vault_id, item_id, url, allow_http } => {
                let Ok(page) = parse_page(&url) else {
                    return err(ErrorCode::NotFound, "no such item");
                };
                self.with_vault(vault_id, |open| {
                    let (username, password) = ops::ext_credential(open, item_id, &page, allow_http)?;
                    Ok(Response::Credential { username, password })
                })
                .unwrap_or_else(|e| e)
            }
            ExtOp::Copy { vault_id, item_id, url, allow_http, field } => {
                let Ok(page) = parse_page(&url) else {
                    return err(ErrorCode::NotFound, "no such item");
                };
                let unix_now = u64::try_from(now()).unwrap_or(0);
                self.with_vault(vault_id, |open| {
                    let (value, clear_secs) = ops::ext_value(open, item_id, &page, allow_http, field, unix_now)?;
                    Ok(Response::CopyValue { value, clear_secs })
                })
                .unwrap_or_else(|e| e)
            }
        }
    }

    /// Pairing and pairing management. Needs no unlocked vault and does not
    /// renew the idle lock: none of this is the user working in a vault.
    fn pairing_request(&self, req: Request) -> Response {
        let dir = &self.cfg.state_dir;
        match req {
            Request::PairRequest { public_key, label } => {
                if !crate::extsig::valid_public_key(&public_key) {
                    return err(ErrorCode::Malformed, "the public key is not a P-256 point");
                }
                let Ok(nonce) = umay_crypto::rng::array::<16>() else {
                    return err(ErrorCode::Internal, "random number generator failed");
                };
                let code = lock(&self.pairing).request(public_key, label, nonce, clock());
                Response::PairCode { code }
            }
            Request::PairPoll { public_key } => Response::PairState(lock(&self.pairing).poll(&public_key, clock())),
            Request::PairPending => Response::PairPendingInfo(lock(&self.pairing).pending(clock())),
            Request::PairConfirm { code, accept } => {
                let confirmed = lock(&self.pairing).confirm(&code, accept, clock());
                let (public_key, label) = match confirmed {
                    Ok(Some(accepted)) => accepted,
                    Ok(None) => return Response::Ok,
                    Err(ConfirmError::NothingPending) => {
                        return err(ErrorCode::Refused, "no pairing request is waiting (it may have timed out)");
                    }
                    Err(ConfirmError::CodeChanged) => {
                        return err(
                            ErrorCode::Refused,
                            "the pairing code changed: another request replaced the one shown; compare the codes again",
                        );
                    }
                };
                // The pairing lock is not held over the file write; the
                // extension sees `Pending` until `finish`.
                let stored = LocalState::update(dir, |st| st.pair_extension(public_key.clone(), label, now()));
                let (state, response) = match stored {
                    Ok(id) => (PairState::Paired { id }, Response::Ok),
                    Err(LocalStateError::TooManyExtensions) => {
                        (PairState::Rejected, err(ErrorCode::Refused, "too many paired browsers; remove one first"))
                    }
                    Err(e) => (PairState::Rejected, err(ErrorCode::Internal, e.to_string())),
                };
                lock(&self.pairing).finish(public_key, state, clock());
                response
            }
            Request::PairList => match LocalState::load(dir) {
                Ok(state) => Response::PairedList(
                    state
                        .map(|s| s.paired_extensions)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|p| PairedInfo { id: p.id, label: p.label, paired_at: p.paired_at })
                        .collect(),
                ),
                Err(e) => err(ErrorCode::Internal, e.to_string()),
            },
            Request::PairRemove { id } => {
                let removed = LocalState::update(dir, |st| {
                    if st.unpair_extension(&id) { Ok(()) } else { Err(PairStoreError::NotFound) }
                });
                match removed {
                    Ok(()) => Response::Ok,
                    Err(PairStoreError::NotFound) => err(ErrorCode::NotFound, "no such paired browser"),
                    Err(PairStoreError::State(e)) => err(ErrorCode::Internal, e.to_string()),
                }
            }
            _ => err(ErrorCode::Malformed, "not a pairing request"),
        }
    }

    fn dispatch(&self, req: Request) -> Response {
        match req {
            Request::Hello { .. } => err(ErrorCode::Malformed, "unexpected Hello"),
            Request::Status => Response::Status(self.status()),
            Request::Unlock { vault_id, password, accept_rollback, idle_secs } => {
                self.unlock(vault_id, &password, accept_rollback, idle_secs)
            }
            Request::Lock { vault_id: Some(id) } => {
                lock(&self.sessions).remove(&id);
                Response::Ok
            }
            Request::Lock { vault_id: None } => {
                lock(&self.sessions).lock_all();
                Response::Ok
            }
            Request::Stop => Response::Ok,
            Request::Info { vault_id }
            | Request::List { vault_id, .. }
            | Request::Search { vault_id, .. }
            | Request::Resolve { vault_id, .. }
            | Request::GetItem { vault_id, .. }
            | Request::Write { vault_id, .. }
            | Request::Audit { vault_id } => self.vault_request(vault_id, req),
            Request::PairRequest { .. }
            | Request::PairPoll { .. }
            | Request::PairPending
            | Request::PairConfirm { .. }
            | Request::PairList
            | Request::PairRemove { .. } => self.pairing_request(req),
            // Bound to their connection: answered in `serve`, never here.
            Request::ExtChallenge | Request::Ext { .. } => err(ErrorCode::Malformed, "unexpected extension request"),
        }
    }

    fn serve(&self, mut s: Stream) {
        let _ = s.set_read_timeout(Some(READ_TIMEOUT));
        let _ = s.set_write_timeout(Some(READ_TIMEOUT));
        match frame::read_request(&mut s) {
            Ok(Request::Hello { protocol, build }) if protocol == PROTOCOL && build == self.cfg.build => {
                lock(&self.sessions).client_seen();
                if frame::write_response(&mut s, &Response::Hello { build }).is_err() {
                    return;
                }
            }
            Ok(Request::Hello { .. }) => {
                // Another build or protocol (an upgrade while the old agent
                // still runs) may only stop the agent. `Hello` and `Stop` keep
                // their encoding in every protocol version for this reason.
                let mismatch = || err(ErrorCode::VersionMismatch, self.cfg.build.clone());
                if frame::write_response(&mut s, &mismatch()).is_err() {
                    return;
                }
                while let Ok(req) = frame::read_request(&mut s) {
                    if matches!(req, Request::Stop) {
                        let _ = frame::write_response(&mut s, &Response::Ok);
                        s.shutdown();
                        self.request_stop();
                        return;
                    }
                    if frame::write_response(&mut s, &mismatch()).is_err() {
                        return;
                    }
                }
                return;
            }
            Ok(_) => {
                let _ = frame::write_response(&mut s, &err(ErrorCode::Malformed, "the first message must be Hello"));
                s.shutdown();
                return;
            }
            Err(_) => return,
        }
        // This connection's extension challenge: (nonce, issued at).
        let mut challenge: Option<([u8; 32], Duration)> = None;
        loop {
            let req = match frame::read_request(&mut s) {
                Ok(r) => r,
                Err(FrameError::TooLarge) => {
                    let _ = frame::write_response(&mut s, &err(ErrorCode::TooLarge, "agent message too large"));
                    return;
                }
                Err(FrameError::Cbor(_) | FrameError::Proto(_)) => {
                    let _ = frame::write_response(&mut s, &err(ErrorCode::Malformed, "malformed agent message"));
                    return;
                }
                Err(_) => return,
            };
            let stop = matches!(req, Request::Stop);
            let response = match req {
                Request::ExtChallenge => Self::ext_challenge(&mut challenge),
                Request::Ext { key_id, origin, signature, op } => {
                    // Consumed whatever happens.
                    match self.ext_verify(challenge.take(), &key_id, &origin, &signature, &op) {
                        ExtAuth::Verified(state) => self.ext_op(&state, op),
                        ExtAuth::Refused => {
                            let _ = frame::write_response(&mut s, &err(ErrorCode::Refused, "not paired"));
                            s.shutdown();
                            return;
                        }
                    }
                }
                req => self.dispatch(req),
            };
            let sent = frame::write_response(&mut s, &response);
            if stop {
                s.shutdown();
                self.request_stop();
                return;
            }
            if sent.is_err() {
                return;
            }
        }
    }

    /// Idle lock and exit-when-unused, until stopped.
    fn timer(&self) {
        loop {
            let tick = {
                let mut s = lock(&self.sessions);
                let idle = s.effective_idle(self.cfg.idle);
                if !s.open.is_empty() && since(s.last_activity) >= idle {
                    s.lock_all();
                }
                // The socket file was removed (logout cleans the runtime
                // directory): no client can reach us, so lock and exit.
                if !self.mark.present() || (s.open.is_empty() && since(s.empty_since) >= self.cfg.exit_after_locked) {
                    drop(s);
                    self.request_stop();
                    return;
                }
                self.cfg.timer_tick.unwrap_or_else(|| {
                    (idle.min(self.cfg.exit_after_locked) / 4).clamp(Duration::from_millis(20), Duration::from_secs(1))
                })
            };
            let g = lock(&self.stop_signal.0);
            let _ = self.stop_signal.1.wait_timeout(g, tick);
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
        }
    }
}

/// Decrements the live connection count when a connection thread ends.
struct LiveGuard(Arc<Shared>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn bind(cfg: &Config, ready: impl FnOnce(Result<(), String>)) -> Result<(Endpoint, Listener), AgentError> {
    let ep = match Endpoint::for_state_dir(&cfg.state_dir) {
        Ok(ep) => ep,
        Err(e) => {
            ready(Err(e.to_string()));
            return Err(AgentError::Io(e));
        }
    };
    match Listener::bind(&ep, &session::lock_dir(&cfg.state_dir)) {
        Ok(l) => Ok((ep, l)),
        Err(e) => {
            ready(Err(e.to_string()));
            Err(AgentError::Bind(e))
        }
    }
}

/// Runs the agent until `Stop`, a termination signal, or until nothing has
/// been unlocked for [`Config::exit_after_locked`]. Starts this platform's
/// lock triggers (`umay_sys::events`) once listening. `ready` is called once:
/// `Ok` when listening, or `Err` with a secret-free message.
///
/// # Errors
/// [`AgentError`] if the endpoint cannot be created (also passed to `ready`).
pub fn run(cfg: Config, ready: impl FnOnce(Result<(), String>)) -> Result<(), AgentError> {
    let mut ready = Some(ready);
    let (ep, listener) = bind(&cfg, |r| {
        if let Some(f) = ready.take() {
            f(r);
        }
    })?;
    let (tx, rx) = mpsc::channel();
    let triggers = umay_sys::events::start(&tx);
    serve_on(cfg, ep, &listener, rx, triggers, ready.take())
}

/// As [`run`], with lock events and trigger states supplied by the caller
/// (tests, or a host that watches the OS itself).
///
/// # Errors
/// As [`run`].
pub fn run_with_events(
    cfg: Config,
    ready: impl FnOnce(Result<(), String>),
    events: Receiver<LockEvent>,
    triggers: Vec<Trigger>,
) -> Result<(), AgentError> {
    let mut ready = Some(ready);
    let (ep, listener) = bind(&cfg, |r| {
        if let Some(f) = ready.take() {
            f(r);
        }
    })?;
    serve_on(cfg, ep, &listener, events, triggers, ready.take())
}

fn serve_on(
    cfg: Config,
    ep: Endpoint,
    listener: &Listener,
    events: Receiver<LockEvent>,
    triggers: Vec<Trigger>,
    ready: Option<impl FnOnce(Result<(), String>)>,
) -> Result<(), AgentError> {
    let shared = Arc::new(Shared {
        cfg,
        ep,
        mark: listener.mark(),
        sessions: Mutex::new(Sessions {
            open: BTreeMap::new(),
            last_activity: clock(),
            idle_override: None,
            vault_idle: BTreeMap::new(),
            vault_settings: BTreeMap::new(),
            empty_since: clock(),
            generation: 0,
        }),
        pairing: Mutex::new(Pairing::default()),
        triggers,
        last_sample: Mutex::new(umay_sys::events::sample()),
        stop: AtomicBool::new(false),
        stop_signal: (Mutex::new(()), Condvar::new()),
        rejected: AtomicU64::new(0),
        live: AtomicUsize::new(0),
    });
    let timer = {
        let sh = Arc::clone(&shared);
        std::thread::Builder::new().name("umay-agent-timer".into()).spawn(move || sh.timer()).map_err(AgentError::Io)?
    };
    {
        // Not joined: it may wait on the OS for an event that never comes;
        // it ends with the process.
        let sh = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("umay-agent-events".into())
            .spawn(move || {
                while let Ok(e) = events.recv() {
                    if e == LockEvent::Terminate {
                        sh.request_stop();
                        umay_sys::events::lock_done();
                        return;
                    }
                    // Screen lock, user switch, sleep, or a trigger that died.
                    lock(&sh.sessions).lock_all();
                    umay_sys::events::lock_done();
                }
            })
            .map_err(AgentError::Io)?;
    }
    if let Some(f) = ready {
        f(Ok(()));
    }
    while !shared.stop.load(Ordering::SeqCst) {
        let (mut stream, peer) = match listener.accept_timeout(ACCEPT_POLL) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        if peer != PeerCheck::SameUser {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if shared.live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            shared.live.fetch_sub(1, Ordering::SeqCst);
            let _ = frame::write_response(&mut stream, &err(ErrorCode::Busy, "the agent is busy; try again"));
            stream.shutdown();
            continue;
        }
        let guard = LiveGuard(Arc::clone(&shared));
        let spawned = std::thread::Builder::new().name("umay-agent-conn".into()).spawn(move || {
            let g = guard;
            g.0.serve(stream);
        });
        if spawned.is_err() {
            // The guard went with the failed closure and was dropped.
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    lock(&shared.sessions).lock_all();
    shared.stop.store(true, Ordering::SeqCst);
    shared.stop_signal.1.notify_all();
    let _ = timer.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sessions() -> Sessions {
        Sessions {
            open: BTreeMap::new(),
            last_activity: clock(),
            idle_override: None,
            vault_idle: BTreeMap::new(),
            vault_settings: BTreeMap::new(),
            empty_since: clock(),
            generation: 0,
        }
    }

    /// An unlock records the generation before Argon2 and installs only if it
    /// is unchanged, so every kind of lock must move it, even with nothing
    /// unlocked yet (the vault being unlocked is not in the table).
    #[test]
    fn every_lock_moves_the_generation() {
        let mut s = sessions();
        let g = s.generation;
        s.lock_all();
        assert_ne!(s.generation, g, "lock --all");
        let g = s.generation;
        s.remove(&[1; 16]);
        assert_ne!(s.generation, g, "lock one vault");
    }

    /// Override, else the shortest vault idle, else the fallback.
    #[test]
    fn effective_idle_rule() {
        let fallback = Duration::from_secs(600);
        let mut s = sessions();
        assert_eq!(s.effective_idle(fallback), fallback, "nothing unlocked");
        s.vault_idle.insert([1; 16], Duration::from_secs(900));
        s.vault_idle.insert([2; 16], Duration::from_secs(120));
        assert_eq!(s.effective_idle(fallback), Duration::from_secs(120), "the shortest vault wins");
        s.idle_override = Some(Duration::from_secs(28_800));
        assert_eq!(s.effective_idle(fallback), Duration::from_secs(28_800), "the override wins");
        s.remove(&[2; 16]);
        s.idle_override = None;
        assert_eq!(s.effective_idle(fallback), Duration::from_secs(900), "a locked vault no longer counts");
    }
}
