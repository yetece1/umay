//! Agent protocol messages and their strict-CBOR mapping.
//!
//! Every message is one CBOR map. Key 0 holds the message tag; the other keys
//! are listed per variant below. Decoding is strict: unknown tags, unknown
//! keys, wrong types and wrong lengths are errors. Optional fields are absent,
//! never `null`.
//!
//! | Request | Tag | Keys |
//! |---|---|---|
//! | `Hello` | 1 | 1 protocol (uint), 2 build (text) |
//! | `Status` | 2 | — |
//! | `Unlock` | 3 | 1 vault id (16 bytes), 2 password (text), 3 accept rollback (bool), 4? idle seconds (uint) |
//! | `Lock` | 4 | 1? vault id |
//! | `Stop` | 5 | — |
//! | `Info` | 6 | 1 vault id |
//! | `List` | 7 | 1 vault id, 2 state (uint, §6.5), 3? kind (uint, §6.5) |
//! | `Search` | 8 | 1 vault id, 2 query (text) |
//! | `Resolve` | 9 | 1 vault id, 2 selector (text), 3 include trash (bool) |
//! | `GetItem` | 10 | 1 vault id, 2 item id (16 bytes) |
//! | `Write` | 11 | 1 vault id, 2 ops (array of write ops, at most [`MAX_WRITE_OPS`]) |
//! | `Audit` | 12 | 1 vault id |
//! | `PairRequest` | 13 | 1 public key (65 bytes), 2 label (1..=64 bytes, no control characters) |
//! | `PairPoll` | 14 | 1 public key (65 bytes) |
//! | `PairPending` | 15 | — |
//! | `PairConfirm` | 16 | 1 code (6 ASCII digits), 2 accept (bool) |
//! | `PairList` | 17 | — |
//! | `PairRemove` | 18 | 1 key id (16 bytes) |
//! | `ExtChallenge` | 19 | — |
//! | `Ext` | 20 | 1 key id (16 bytes), 2 origin (at most [`MAX_ORIGIN`] bytes), 3 signature (64 bytes), 4 op map |
//!
//! | Ext op | Tag | Keys |
//! |---|---|---|
//! | `Matches` | 1 | 1 url (at most `MAX_PAGE_URL` bytes) |
//! | `Fill` | 2 | 1 vault id, 2 item id, 3 url, 4 allow http (bool) |
//! | `Copy` | 3 | 1 vault id, 2 item id, 3 url, 4 allow http (bool), 5 field (1 username, 2 password, 3 TOTP) |
//!
//! | Write op | Tag | Keys |
//! |---|---|---|
//! | `Create` | 1 | 1 kind, 2 item data (§6.5 keys 8–12), 3 skip duplicate (bool) |
//! | `Update` | 2 | 1 item id, 2 base revision (uint), 3 kind, 4 item data |
//! | `Trash` / `Restore` / `Delete` | 3 / 4 / 5 | 1 item id |
//!
//! | Response | Tag | Keys |
//! |---|---|---|
//! | `Hello` | 1 | 1 build |
//! | `Ok` | 2 | — |
//! | `Unlocked` | 3 | 1 notices (array of notice maps, at most [`MAX_NOTICES`]) |
//! | `RollbackSuspected` | 4 | 1 seen, 2 found (uint), 3 written by (16 bytes), 4 written at (int) |
//! | `Status` | 5 | 1 status map: 9 pairing pending (bool), 0 unlocked ids, 1? idle remaining, 2 triggers `[name, 0 \| 1, reason?]`, 3 memory locked, 4 rejected peers, 5 build, 6 idle lock seconds (in effect), 7 idle override (bool), 8 vault settings: array of maps `{0 vault id, 1? stored desktop auto-lock seconds, 2? stored clipboard clear seconds}`, one per unlocked vault at most |
//! | `Info` | 6 | 1 clipboard clear seconds, 2 latest change (int), 3? alias, 4? stored desktop auto-lock seconds, 5? stored clipboard clear seconds |
//! | `Summaries` | 7 | 1 array of maps: 0 id, 1 kind, 2 state, 3 title, 4 subtitle, 5 favourite |
//! | `Resolved` | 8 | 1 item id |
//! | `Ambiguous` | 9 | 1 array of `[id, title]` |
//! | `Item` | 10 | 1 item (§6.5, full), 2 revision |
//! | `Written` | 11 | 1 ids, 2 skipped duplicates, 3 notices |
//! | `Audit` | 12 | 1 array of maps: 0 id, 1 title, 2? weak score, 3 reused in |
//! | `Error` | 13 | 1 code (uint), 2 message (text) |
//! | `PairCode` | 14 | 1 code (6 ASCII digits) |
//! | `PairState` | 15 | 1 state (1 pending, 2 paired, 3 rejected, 4 expired), 2 key id (paired only) |
//! | `PairPendingInfo` | 16 | 1? code, 2? label (both or neither) |
//! | `PairedList` | 17 | 1 array of maps: 0 id, 1 label, 2 paired at (int) |
//! | `Challenge` | 18 | 1 nonce (32 bytes) |
//! | `ExtMatches` | 19 | 1 array (at most [`MAX_EXT_MATCHES`]) of maps: 0 vault id, 1 vault name, 2 item id, 3 title, 4? username, 5 has TOTP, 6 strength (1 domain, 2 host, 3 exact), 7 downgrade |
//! | `Credential` | 20 | 1? username, 2? password |
//! | `CopyValue` | 21 | 1 value, 2 clear seconds |
//!
//! | Notice | Tag (key 0) | Keys |
//! |---|---|---|
//! | `Divergence` | 1 | — |
//! | `InvalidMarkReplaced` | 2 | — |
//! | `MergedConflictCopy` | 3 | 1 name (text), 2 changed (uint), 3 conflicts (uint) |
//! | `LeftConflictCopy` | 4 | 1 name, 2 reason (text) |
//! | `MergedConcurrentWrite` | 5 | 1 items (uint) |
//! | `MarkNotRecorded` | 6 | 1 reason (text) |
//! | `MoveFailed` | 7 | 1 from, 2 to (paths as lossy UTF-8 text), 3 reason (text) |
//!
//! Notice text fields are at most [`MAX_NOTICE_TEXT`] bytes.
//!
//! `Debug` for requests and responses prints the variant and non-secret
//! numbers only: no passwords, titles, usernames, URLs or item contents.

use core::fmt;

use umay_vault::cbor::Value;
use umay_vault::local::MAX_EXTENSION_LABEL;
use umay_vault::model::{Item, ItemData, ItemId, ItemKind, ItemState};
use umay_vault::session::Notice;
use zeroize::Zeroizing;

use crate::urlmatch::{MAX_PAGE_URL, Strength};

/// Protocol version; client and agent must agree exactly.
pub const PROTOCOL: u32 = 3;
/// Largest frame accepted, in bytes.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Most operations in one `Write` request.
pub const MAX_WRITE_OPS: usize = 64;
/// Most notices in one reply.
pub const MAX_NOTICES: usize = 64;
/// Longest text field in a notice, in bytes.
pub const MAX_NOTICE_TEXT: usize = 4096;
/// Most paired extensions listed in one reply.
pub const MAX_PAIRED: usize = umay_vault::local::MAX_PAIRED_EXTENSIONS;
/// Most matches in one `ExtMatches` reply.
pub const MAX_EXT_MATCHES: usize = 50;
/// Longest request origin, in bytes.
pub const MAX_ORIGIN: usize = 128;
/// Size of an uncompressed SEC1 P-256 public key.
pub use crate::extsig::PUBLIC_KEY_LEN;
/// Size of a raw `r || s` P-256 signature.
pub use crate::extsig::SIGNATURE_LEN;
/// Digits in a pairing code.
pub const PAIR_CODE_LEN: usize = 6;

/// A vault id.
pub type VaultId = [u8; 16];

/// A client request.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// First message on every connection.
    Hello {
        /// [`PROTOCOL`].
        protocol: u32,
        /// The client's build id; must equal the agent's.
        build: String,
    },
    /// Agent state; never resets the idle timer.
    Status,
    /// Unlocks a registered vault in the agent.
    Unlock {
        /// Which vault.
        vault_id: VaultId,
        /// Master password.
        password: Zeroizing<String>,
        /// Accept a suspected rollback (the user confirmed).
        accept_rollback: bool,
        /// Idle timeout, seconds, overriding the vault settings until the
        /// last vault locks (`umay unlock --idle`).
        idle_secs: Option<u32>,
    },
    /// Locks one vault, or all.
    Lock {
        /// `None` locks every vault.
        vault_id: Option<VaultId>,
    },
    /// Locks everything and exits.
    Stop,
    /// Vault settings the CLI needs.
    Info {
        /// Which vault.
        vault_id: VaultId,
    },
    /// Item summaries in one state, optionally of one kind.
    List {
        /// Which vault.
        vault_id: VaultId,
        /// Active or trashed.
        state: ItemState,
        /// Only this kind.
        kind: Option<ItemKind>,
    },
    /// Item summaries matching a query.
    Search {
        /// Which vault.
        vault_id: VaultId,
        /// Query text.
        query: Zeroizing<String>,
    },
    /// Finds one item by id prefix or exact title.
    Resolve {
        /// Which vault.
        vault_id: VaultId,
        /// Id prefix or title.
        selector: Zeroizing<String>,
        /// Also consider trashed items.
        include_trash: bool,
    },
    /// One item with its secrets.
    GetItem {
        /// Which vault.
        vault_id: VaultId,
        /// Which item.
        id: ItemId,
    },
    /// Changes applied together and saved once.
    Write {
        /// Which vault.
        vault_id: VaultId,
        /// At most [`MAX_WRITE_OPS`].
        ops: Vec<WriteOp>,
    },
    /// Weak and reused passwords (no passwords in the reply).
    Audit {
        /// Which vault.
        vault_id: VaultId,
    },
    /// A browser extension asks to be paired (answered with a code to confirm
    /// in the desktop app or the CLI).
    PairRequest {
        /// Uncompressed SEC1 P-256 public key (65 bytes).
        public_key: Vec<u8>,
        /// Label shown to the user (1..=64 bytes, no control characters).
        label: String,
    },
    /// The extension asks how its pairing request ended.
    PairPoll {
        /// The key it asked to pair.
        public_key: Vec<u8>,
    },
    /// The user's side: the pairing request waiting for confirmation.
    PairPending,
    /// The user's side: accept or reject the pending request.
    PairConfirm {
        /// The code shown to the extension (6 ASCII digits).
        code: String,
        /// Accept (`true`) or reject.
        accept: bool,
    },
    /// The user's side: paired extensions.
    PairList,
    /// The user's side: forget one paired extension.
    PairRemove {
        /// Its key id.
        id: [u8; 16],
    },
    /// An extension asks for a fresh challenge on this connection.
    ExtChallenge,
    /// A signed extension request.
    Ext {
        /// The paired key's id.
        key_id: [u8; 16],
        /// The extension's identity as the browser passes it to the native host
        /// (Chromium `chrome-extension://<id>/`, Firefox the add-on id); never a
        /// page origin. Signed (`extsig`).
        origin: String,
        /// Raw `r || s` P-256 signature (64 bytes).
        signature: Vec<u8>,
        /// What is asked.
        op: ExtOp,
    },
}

/// What a signed extension request asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum ExtOp {
    /// Logins matching a page URL.
    Matches {
        /// The page URL.
        url: String,
    },
    /// The credentials of one login for a page.
    Fill {
        /// Which vault.
        vault_id: VaultId,
        /// Which item.
        item_id: ItemId,
        /// The page URL.
        url: String,
        /// The user accepted filling over plain `http`.
        allow_http: bool,
    },
    /// Return one field's value for the clipboard. The agent spawns nothing:
    /// the value goes back to the native host, which hands it to
    /// `umay __clipboard-hold`; the extension never sees it.
    Copy {
        /// Which vault.
        vault_id: VaultId,
        /// Which item.
        item_id: ItemId,
        /// The page URL.
        url: String,
        /// The user accepted filling over plain `http`.
        allow_http: bool,
        /// Which field.
        field: CopyField,
    },
}

/// A login field the extension can have copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    /// The user name.
    Username = 1,
    /// The password.
    Password = 2,
    /// The current TOTP code.
    Totp = 3,
}

/// One change inside a `Write` request.
#[derive(Clone, PartialEq, Eq)]
pub enum WriteOp {
    /// A new item.
    Create {
        /// Kind.
        kind: ItemKind,
        /// Contents.
        data: ItemData,
        /// Skip it if an identical item exists (import).
        skip_duplicate: bool,
    },
    /// New contents for an item, only if it is still at `base_revision`.
    Update {
        /// Which item.
        id: ItemId,
        /// The revision the client read.
        base_revision: u64,
        /// The item's kind (needed to decode `data`).
        kind: ItemKind,
        /// New contents.
        data: ItemData,
    },
    /// Move to the trash.
    Trash {
        /// Which item.
        id: ItemId,
    },
    /// Restore from the trash.
    Restore {
        /// Which item.
        id: ItemId,
    },
    /// Delete for good (tombstone).
    Delete {
        /// Which item.
        id: ItemId,
    },
}

/// An agent reply.
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// Reply to `Hello`.
    Hello {
        /// The agent's build id.
        build: String,
    },
    /// Done.
    Ok,
    /// The vault is unlocked.
    Unlocked {
        /// Messages for the user (conflict copies merged, ...).
        notices: Vec<Notice>,
    },
    /// The file is older than what this device has seen; ask the user.
    RollbackSuspected {
        /// Revision seen before.
        seen: u64,
        /// Revision on disk.
        found: u64,
        /// Device that wrote the file on disk.
        written_by: [u8; 16],
        /// When (unix seconds).
        written_at: i64,
    },
    /// Agent state.
    Status(AgentStatus),
    /// Vault settings.
    Info(VaultInfo),
    /// Item summaries.
    Summaries(Vec<Summary>),
    /// The one matching item.
    Resolved(ItemId),
    /// Several items match; at most ten, `(id, title)`.
    Ambiguous(Vec<(ItemId, Zeroizing<String>)>),
    /// One item and its revision.
    Item {
        /// The item.
        item: Box<Item>,
        /// Its revision, for a later `Update`.
        revision: u64,
    },
    /// Result of a `Write`.
    Written(WriteResult),
    /// Result of an `Audit`.
    Audit(Vec<AuditEntry>),
    /// The pairing code to show the user.
    PairCode {
        /// 6 ASCII digits.
        code: String,
    },
    /// How a pairing request stands.
    PairState(PairState),
    /// The pending pairing request: `(code, label)`.
    PairPendingInfo(Option<(String, String)>),
    /// Paired extensions (no keys).
    PairedList(Vec<PairedInfo>),
    /// A challenge to sign.
    Challenge {
        /// Random nonce.
        nonce: [u8; 32],
    },
    /// Logins matching a page, at most [`MAX_EXT_MATCHES`].
    ExtMatches(Vec<ExtMatch>),
    /// The credentials for a fill.
    Credential {
        /// User name, if the login has one.
        username: Option<Zeroizing<String>>,
        /// Password, if the login has one.
        password: Option<Zeroizing<String>>,
    },
    /// A value for the native host to put on the clipboard (via `umay
    /// __clipboard-hold`; the extension never sees it) and the delay after
    /// which it is cleared.
    CopyValue {
        /// The copied value.
        value: Zeroizing<String>,
        /// Seconds until the clipboard is cleared.
        clear_secs: u64,
    },
    /// The request failed.
    Error {
        /// What kind of failure.
        code: ErrorCode,
        /// Fixed, secret-free text for the user.
        message: String,
    },
}

/// How a pairing request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairState {
    /// Waiting for the user.
    Pending,
    /// Accepted; the key id to sign with.
    Paired {
        /// The new key id.
        id: [u8; 16],
    },
    /// The user said no.
    Rejected,
    /// Nobody answered in time (or there is no such request).
    Expired,
}

/// A paired extension as the user sees it (never its key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedInfo {
    /// Key id.
    pub id: [u8; 16],
    /// Label.
    pub label: String,
    /// When it was paired (unix seconds).
    pub paired_at: i64,
}

/// One login matching a page.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtMatch {
    /// Vault the login lives in.
    pub vault_id: VaultId,
    /// The vault's display name.
    pub vault_name: String,
    /// The login.
    pub item_id: ItemId,
    /// Title.
    pub title: Zeroizing<String>,
    /// User name.
    pub username: Option<Zeroizing<String>>,
    /// The login has a TOTP secret.
    pub has_totp: bool,
    /// How closely the stored URL matched.
    pub strength: Strength,
    /// The page is `http` but the stored URL is `https`.
    pub downgrade: bool,
}

/// What `umay list` shows for an item. Never a password, card number, TOTP
/// secret or note body.
#[derive(Clone, PartialEq, Eq)]
pub struct Summary {
    /// Item id.
    pub id: ItemId,
    /// Kind.
    pub kind: ItemKind,
    /// State.
    pub state: ItemState,
    /// Title.
    pub title: Zeroizing<String>,
    /// Username and first URL, masked card number, or identity name/email.
    pub subtitle: Zeroizing<String>,
    /// Marked as favourite.
    pub favourite: bool,
}

/// Vault settings the CLI needs.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultInfo {
    /// Clipboard clear delay.
    pub clipboard_clear_secs: u64,
    /// Newest timestamp in the vault (clock check for TOTP).
    pub latest_change: i64,
    /// Local alias.
    pub alias: Option<String>,
    /// The vault's stored desktop auto-lock, seconds, as the file has it
    /// (not range-checked); `None` = the default.
    pub autolock_setting: Option<u64>,
    /// The vault's stored clipboard clear delay, seconds, as the file has it;
    /// `None` = the default.
    pub clipboard_setting: Option<u64>,
}

/// Result of a `Write`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResult {
    /// Ids of created items, in op order (skipped duplicates excluded).
    pub ids: Vec<ItemId>,
    /// `Create` ops skipped as duplicates.
    pub skipped_duplicates: u32,
    /// Typed messages for the user.
    pub notices: Vec<Notice>,
}

/// One login with a weak or reused password.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Item id.
    pub id: ItemId,
    /// Title.
    pub title: Zeroizing<String>,
    /// Strength score (0..=4) when below the threshold.
    pub weak_score: Option<u8>,
    /// Number of active logins sharing this password (1 = not reused).
    pub reused_in: u32,
}

/// Agent state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    /// Unlocked vaults.
    pub unlocked: Vec<VaultId>,
    /// Seconds until the idle lock, when something is unlocked.
    pub idle_remaining_secs: Option<u64>,
    /// The idle lock time in effect, in seconds.
    pub idle_secs: u64,
    /// `idle_secs` comes from an `Unlock { idle_secs }` (`umay unlock --idle`)
    /// rather than the vault settings; it ends when the last vault locks.
    pub idle_override: bool,
    /// A pairing request waits for the user.
    pub pairing_pending: bool,
    /// Each unlocked vault's stored settings: (vault, desktop auto-lock
    /// seconds, clipboard clear seconds), `None` = the default, as the file
    /// has them (not range-checked). Reported here so reading them does not
    /// renew the idle lock, as `Info` would.
    pub vault_settings: Vec<(VaultId, Option<u64>, Option<u64>)>,
    /// Lock triggers and whether each works.
    pub triggers: Vec<(String, TriggerState)>,
    /// Keys are in locked memory.
    pub memory_locked: bool,
    /// Connections dropped because they came from another user.
    pub rejected_peers: u64,
    /// The agent's build id.
    pub build: String,
}

/// Whether a lock trigger works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerState {
    /// Registered and working.
    Active,
    /// Not available, with the reason.
    Unavailable(String),
}

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Client and agent are different builds.
    VersionMismatch,
    /// The vault was locked (trigger, rollback or rekey on refresh).
    Locked,
    /// The vault is not unlocked in the agent.
    NotUnlocked,
    /// No such item or vault.
    NotFound,
    /// The item changed since it was read.
    Conflict,
    /// Wrong master password or damaged vault.
    Auth,
    /// Refused for safety.
    Refused,
    /// Too many connections.
    Busy,
    /// The request could not be decoded.
    Malformed,
    /// The request exceeds a limit.
    TooLarge,
    /// Anything else.
    Internal,
}

impl ErrorCode {
    /// Every code, for exhaustive tests.
    pub const ALL: [Self; 11] = [
        Self::VersionMismatch,
        Self::Locked,
        Self::NotUnlocked,
        Self::NotFound,
        Self::Conflict,
        Self::Auth,
        Self::Refused,
        Self::Busy,
        Self::Malformed,
        Self::TooLarge,
        Self::Internal,
    ];

    fn to_u64(self) -> u64 {
        match self {
            Self::VersionMismatch => 1,
            Self::Locked => 2,
            Self::NotUnlocked => 3,
            Self::NotFound => 4,
            Self::Conflict => 5,
            Self::Auth => 6,
            Self::Refused => 7,
            Self::Busy => 8,
            Self::Malformed => 9,
            Self::TooLarge => 10,
            Self::Internal => 11,
        }
    }

    fn from_u64(v: u64) -> Result<Self> {
        Self::ALL.into_iter().find(|c| c.to_u64() == v).ok_or(ProtoError("error code"))
    }
}

/// A message did not match the protocol. Names the field, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoError(pub &'static str);

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed agent message ({})", self.0)
    }
}

impl std::error::Error for ProtoError {}

type Result<T> = core::result::Result<T, ProtoError>;

// ----- decoding helpers -----

/// A map being taken apart; [`Self::done`] rejects leftovers.
struct Rd(Vec<(i128, Value)>);

impl Rd {
    fn new(v: Value, what: &'static str) -> Result<Self> {
        match v {
            Value::Map(m) => Ok(Self(m)),
            _ => Err(ProtoError(what)),
        }
    }

    fn take(&mut self, k: i128) -> Option<Value> {
        let i = self.0.iter().position(|(key, _)| *key == k)?;
        Some(self.0.swap_remove(i).1)
    }

    fn req(&mut self, k: i128, what: &'static str) -> Result<Value> {
        self.take(k).ok_or(ProtoError(what))
    }

    fn done(self, what: &'static str) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(ProtoError(what)) }
    }
}

// Conversions take `Value` by value so they compose with `Rd::req`, as in `umay_vault::model`.
#[allow(clippy::needless_pass_by_value)]
fn uint(v: Value, what: &'static str) -> Result<u64> {
    match v {
        Value::Int(i) => u64::try_from(i).map_err(|_| ProtoError(what)),
        _ => Err(ProtoError(what)),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn int(v: Value, what: &'static str) -> Result<i64> {
    match v {
        Value::Int(i) => i64::try_from(i).map_err(|_| ProtoError(what)),
        _ => Err(ProtoError(what)),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn boolean(v: Value, what: &'static str) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err(ProtoError(what)),
    }
}

fn text(v: Value, what: &'static str) -> Result<String> {
    match v {
        Value::Text(t) => Ok(t.as_str().to_owned()),
        _ => Err(ProtoError(what)),
    }
}

fn secret_text(v: Value, what: &'static str) -> Result<Zeroizing<String>> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(ProtoError(what)),
    }
}

fn id16(v: Value, what: &'static str) -> Result<[u8; 16]> {
    match v {
        Value::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).map_err(|_| ProtoError(what)),
        _ => Err(ProtoError(what)),
    }
}

fn array(v: Value, what: &'static str) -> Result<Vec<Value>> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(ProtoError(what)),
    }
}

fn notice_text(v: Value) -> Result<String> {
    let t = text(v, "notice text")?;
    if t.len() > MAX_NOTICE_TEXT {
        return Err(ProtoError("notice text"));
    }
    Ok(t)
}

fn notice_count(v: Value, what: &'static str) -> Result<usize> {
    usize::try_from(uint(v, what)?).map_err(|_| ProtoError(what))
}

fn notice(v: Value) -> Result<Notice> {
    let mut m = Rd::new(v, "notice")?;
    let tag = uint(m.req(0, "notice tag")?, "notice tag")?;
    let n = match tag {
        1 => Notice::Divergence,
        2 => Notice::InvalidMarkReplaced,
        3 => Notice::MergedConflictCopy {
            name: notice_text(m.req(1, "notice name")?)?,
            changed: notice_count(m.req(2, "notice changed")?, "notice changed")?,
            conflicts: notice_count(m.req(3, "notice conflicts")?, "notice conflicts")?,
        },
        4 => Notice::LeftConflictCopy {
            name: notice_text(m.req(1, "notice name")?)?,
            reason: notice_text(m.req(2, "notice reason")?)?,
        },
        5 => Notice::MergedConcurrentWrite { items: notice_count(m.req(1, "notice items")?, "notice items")? },
        6 => Notice::MarkNotRecorded { reason: notice_text(m.req(1, "notice reason")?)? },
        7 => Notice::MoveFailed {
            from: notice_text(m.req(1, "notice from")?)?.into(),
            to: notice_text(m.req(2, "notice to")?)?.into(),
            reason: notice_text(m.req(3, "notice reason")?)?,
        },
        _ => return Err(ProtoError("notice tag")),
    };
    m.done("notice keys")?;
    Ok(n)
}

fn notices(v: Value) -> Result<Vec<Notice>> {
    let a = array(v, "notices")?;
    if a.len() > MAX_NOTICES {
        return Err(ProtoError("notices"));
    }
    a.into_iter().map(notice).collect()
}

fn bytes_of(v: Value, len: usize, what: &'static str) -> Result<Vec<u8>> {
    match v {
        Value::Bytes(b) if b.len() == len => Ok(b.to_vec()),
        _ => Err(ProtoError(what)),
    }
}

/// Whether `c` is a Unicode format character (general category Cf), as of
/// Unicode 15.1: bidi overrides, zero-width and invisible characters that
/// could disguise a label shown to the user.
fn is_format(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Whether `c` may not appear in an extension label: a control or Unicode
/// format character. Shared with the CLI, which escapes these when showing a
/// label.
#[must_use]
pub fn is_label_char_forbidden(c: char) -> bool {
    c.is_control() || is_format(c)
}

fn label(v: Value) -> Result<String> {
    let t = text(v, "label")?;
    if t.is_empty() || t.len() > MAX_EXTENSION_LABEL || t.chars().any(is_label_char_forbidden) {
        return Err(ProtoError("label"));
    }
    Ok(t)
}

fn pair_code(v: Value) -> Result<String> {
    let t = text(v, "code")?;
    if t.len() != PAIR_CODE_LEN || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError("code"));
    }
    Ok(t)
}

fn limited_text(v: Value, max: usize, what: &'static str) -> Result<String> {
    let t = text(v, what)?;
    if t.len() > max {
        return Err(ProtoError(what));
    }
    Ok(t)
}

fn kind(v: Value) -> Result<ItemKind> {
    ItemKind::from_code(uint(v, "kind")?).map_err(|_| ProtoError("kind"))
}

fn state(v: Value) -> Result<ItemState> {
    ItemState::from_code(uint(v, "state")?).map_err(|_| ProtoError("state"))
}

fn data(k: ItemKind, v: Value) -> Result<ItemData> {
    ItemData::decode(k, v).map_err(|_| ProtoError("item data"))
}

fn small(v: Value, what: &'static str) -> Result<u32> {
    u32::try_from(uint(v, what)?).map_err(|_| ProtoError(what))
}

// ----- encoding helpers -----

/// Builds a message map; key 0 is the tag.
struct Wr(Vec<(i128, Value)>);

impl Wr {
    fn tag(t: u64) -> Self {
        Self(vec![(0, Value::uint(t))])
    }

    fn map() -> Self {
        Self(Vec::new())
    }

    fn put(mut self, k: i128, v: Value) -> Self {
        self.0.push((k, v));
        self
    }

    fn opt(self, k: i128, v: Option<Value>) -> Self {
        match v {
            Some(v) => self.put(k, v),
            None => self,
        }
    }

    fn done(self) -> Value {
        Value::Map(self.0)
    }
}

fn count_value(n: usize) -> Value {
    Value::uint(u64::try_from(n).unwrap_or(u64::MAX))
}

/// Cuts `s` to at most [`MAX_NOTICE_TEXT`] bytes on a char boundary, so the
/// receiver's strict limit never rejects a reply for an already-completed action.
fn cap_text(s: &str) -> &str {
    if s.len() <= MAX_NOTICE_TEXT {
        return s;
    }
    let mut end = MAX_NOTICE_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn notice_value(n: &Notice) -> Value {
    let text = |s: &str| Value::text(cap_text(s));
    match n {
        Notice::Divergence => Wr::tag(1).done(),
        Notice::InvalidMarkReplaced => Wr::tag(2).done(),
        Notice::MergedConflictCopy { name, changed, conflicts } => {
            Wr::tag(3).put(1, text(name)).put(2, count_value(*changed)).put(3, count_value(*conflicts)).done()
        }
        Notice::LeftConflictCopy { name, reason } => Wr::tag(4).put(1, text(name)).put(2, text(reason)).done(),
        Notice::MergedConcurrentWrite { items } => Wr::tag(5).put(1, count_value(*items)).done(),
        Notice::MarkNotRecorded { reason } => Wr::tag(6).put(1, text(reason)).done(),
        Notice::MoveFailed { from, to, reason } => Wr::tag(7)
            .put(1, text(&from.to_string_lossy()))
            .put(2, text(&to.to_string_lossy()))
            .put(3, text(reason))
            .done(),
    }
}

fn notices_value(n: &[Notice]) -> Value {
    Value::Array(n.iter().take(MAX_NOTICES).map(notice_value).collect())
}

fn id_value(id: ItemId) -> Value {
    Value::bytes(&id.0)
}

// ----- requests -----

impl Request {
    /// Encodes the request.
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Self::Hello { protocol, build } => {
                Wr::tag(1).put(1, Value::uint(u64::from(*protocol))).put(2, Value::text(build)).done()
            }
            Self::Status => Wr::tag(2).done(),
            Self::Unlock { vault_id, password, accept_rollback, idle_secs } => Wr::tag(3)
                .put(1, Value::bytes(vault_id))
                .put(2, Value::text(password))
                .put(3, Value::Bool(*accept_rollback))
                .opt(4, idle_secs.map(|s| Value::uint(u64::from(s))))
                .done(),
            Self::Lock { vault_id } => Wr::tag(4).opt(1, vault_id.as_ref().map(|v| Value::bytes(v))).done(),
            Self::Stop => Wr::tag(5).done(),
            Self::Info { vault_id } => Wr::tag(6).put(1, Value::bytes(vault_id)).done(),
            Self::List { vault_id, state, kind } => Wr::tag(7)
                .put(1, Value::bytes(vault_id))
                .put(2, Value::uint(state.code()))
                .opt(3, kind.map(|k| Value::uint(k.code())))
                .done(),
            Self::Search { vault_id, query } => {
                Wr::tag(8).put(1, Value::bytes(vault_id)).put(2, Value::text(query)).done()
            }
            Self::Resolve { vault_id, selector, include_trash } => Wr::tag(9)
                .put(1, Value::bytes(vault_id))
                .put(2, Value::text(selector))
                .put(3, Value::Bool(*include_trash))
                .done(),
            Self::GetItem { vault_id, id } => Wr::tag(10).put(1, Value::bytes(vault_id)).put(2, id_value(*id)).done(),
            Self::Write { vault_id, ops } => Wr::tag(11)
                .put(1, Value::bytes(vault_id))
                .put(2, Value::Array(ops.iter().map(WriteOp::to_value).collect()))
                .done(),
            Self::Audit { vault_id } => Wr::tag(12).put(1, Value::bytes(vault_id)).done(),
            Self::PairRequest { public_key, label } => {
                Wr::tag(13).put(1, Value::bytes(public_key)).put(2, Value::text(label)).done()
            }
            Self::PairPoll { public_key } => Wr::tag(14).put(1, Value::bytes(public_key)).done(),
            Self::PairPending => Wr::tag(15).done(),
            Self::PairConfirm { code, accept } => {
                Wr::tag(16).put(1, Value::text(code)).put(2, Value::Bool(*accept)).done()
            }
            Self::PairList => Wr::tag(17).done(),
            Self::PairRemove { id } => Wr::tag(18).put(1, Value::bytes(id)).done(),
            Self::ExtChallenge => Wr::tag(19).done(),
            Self::Ext { key_id, origin, signature, op } => Wr::tag(20)
                .put(1, Value::bytes(key_id))
                .put(2, Value::text(origin))
                .put(3, Value::bytes(signature))
                .put(4, op.to_value())
                .done(),
        }
    }

    /// Decodes and validates a request.
    ///
    /// # Errors
    /// [`ProtoError`] for anything outside the protocol.
    pub fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "request")?;
        let tag = uint(m.req(0, "request tag")?, "request tag")?;
        let vid = |m: &mut Rd| -> Result<VaultId> { id16(m.req(1, "vault id")?, "vault id") };
        let r = match tag {
            1 => Self::Hello {
                protocol: small(m.req(1, "protocol")?, "protocol")?,
                build: text(m.req(2, "build")?, "build")?,
            },
            2 => Self::Status,
            3 => Self::Unlock {
                vault_id: vid(&mut m)?,
                password: secret_text(m.req(2, "password")?, "password")?,
                accept_rollback: boolean(m.req(3, "accept rollback")?, "accept rollback")?,
                idle_secs: m.take(4).map(|v| small(v, "idle")).transpose()?,
            },
            4 => Self::Lock { vault_id: m.take(1).map(|v| id16(v, "vault id")).transpose()? },
            5 => Self::Stop,
            6 => Self::Info { vault_id: vid(&mut m)? },
            7 => Self::List {
                vault_id: vid(&mut m)?,
                state: state(m.req(2, "state")?)?,
                kind: m.take(3).map(kind).transpose()?,
            },
            8 => Self::Search { vault_id: vid(&mut m)?, query: secret_text(m.req(2, "query")?, "query")? },
            9 => Self::Resolve {
                vault_id: vid(&mut m)?,
                selector: secret_text(m.req(2, "selector")?, "selector")?,
                include_trash: boolean(m.req(3, "include trash")?, "include trash")?,
            },
            10 => Self::GetItem { vault_id: vid(&mut m)?, id: ItemId(id16(m.req(2, "item id")?, "item id")?) },
            11 => {
                let vault_id = vid(&mut m)?;
                let raw = array(m.req(2, "ops")?, "ops")?;
                if raw.len() > MAX_WRITE_OPS {
                    return Err(ProtoError("too many write ops"));
                }
                Self::Write { vault_id, ops: raw.into_iter().map(WriteOp::from_value).collect::<Result<_>>()? }
            }
            12 => Self::Audit { vault_id: vid(&mut m)? },
            13 => Self::PairRequest {
                public_key: bytes_of(m.req(1, "public key")?, PUBLIC_KEY_LEN, "public key")?,
                label: label(m.req(2, "label")?)?,
            },
            14 => Self::PairPoll { public_key: bytes_of(m.req(1, "public key")?, PUBLIC_KEY_LEN, "public key")? },
            15 => Self::PairPending,
            16 => Self::PairConfirm {
                code: pair_code(m.req(1, "code")?)?,
                accept: boolean(m.req(2, "accept")?, "accept")?,
            },
            17 => Self::PairList,
            18 => Self::PairRemove { id: id16(m.req(1, "key id")?, "key id")? },
            19 => Self::ExtChallenge,
            20 => Self::Ext {
                key_id: id16(m.req(1, "key id")?, "key id")?,
                origin: limited_text(m.req(2, "origin")?, MAX_ORIGIN, "origin")?,
                signature: bytes_of(m.req(3, "signature")?, SIGNATURE_LEN, "signature")?,
                op: ExtOp::from_value(m.req(4, "op")?)?,
            },
            _ => return Err(ProtoError("request tag")),
        };
        m.done("request keys")?;
        Ok(r)
    }
}

impl CopyField {
    fn from_code(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::Username),
            2 => Ok(Self::Password),
            3 => Ok(Self::Totp),
            _ => Err(ProtoError("copy field")),
        }
    }
}

fn page_url(v: Value) -> Result<String> {
    limited_text(v, MAX_PAGE_URL, "url")
}

impl ExtOp {
    fn to_value(&self) -> Value {
        match self {
            Self::Matches { url } => Wr::tag(1).put(1, Value::text(url)).done(),
            Self::Fill { vault_id, item_id, url, allow_http } => Wr::tag(2)
                .put(1, Value::bytes(vault_id))
                .put(2, id_value(*item_id))
                .put(3, Value::text(url))
                .put(4, Value::Bool(*allow_http))
                .done(),
            Self::Copy { vault_id, item_id, url, allow_http, field } => Wr::tag(3)
                .put(1, Value::bytes(vault_id))
                .put(2, id_value(*item_id))
                .put(3, Value::text(url))
                .put(4, Value::Bool(*allow_http))
                .put(5, Value::uint(*field as u64))
                .done(),
        }
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "op")?;
        let tag = uint(m.req(0, "op tag")?, "op tag")?;
        let op = match tag {
            1 => Self::Matches { url: page_url(m.req(1, "url")?)? },
            2 | 3 => {
                let vault_id = id16(m.req(1, "vault id")?, "vault id")?;
                let item_id = ItemId(id16(m.req(2, "item id")?, "item id")?);
                let url = page_url(m.req(3, "url")?)?;
                let allow_http = boolean(m.req(4, "allow http")?, "allow http")?;
                if tag == 2 {
                    Self::Fill { vault_id, item_id, url, allow_http }
                } else {
                    let field = CopyField::from_code(uint(m.req(5, "field")?, "field")?)?;
                    Self::Copy { vault_id, item_id, url, allow_http, field }
                }
            }
            _ => return Err(ProtoError("op tag")),
        };
        m.done("op keys")?;
        Ok(op)
    }
}

fn opt_secret(v: Option<Value>, what: &'static str) -> Result<Option<Zeroizing<String>>> {
    v.map(|v| secret_text(v, what)).transpose()
}

impl ExtMatch {
    fn to_value(&self) -> Value {
        Wr::map()
            .put(0, Value::bytes(&self.vault_id))
            .put(1, Value::text(&self.vault_name))
            .put(2, id_value(self.item_id))
            .put(3, Value::text(&self.title))
            .opt(4, self.username.as_deref().map(|u| Value::text(u)))
            .put(5, Value::Bool(self.has_totp))
            .put(
                6,
                Value::uint(match self.strength {
                    Strength::Domain => 1,
                    Strength::Host => 2,
                    Strength::Exact => 3,
                }),
            )
            .put(7, Value::Bool(self.downgrade))
            .done()
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "match")?;
        let r = Self {
            vault_id: id16(m.req(0, "vault id")?, "vault id")?,
            vault_name: text(m.req(1, "vault name")?, "vault name")?,
            item_id: ItemId(id16(m.req(2, "item id")?, "item id")?),
            title: secret_text(m.req(3, "title")?, "title")?,
            username: opt_secret(m.take(4), "username")?,
            has_totp: boolean(m.req(5, "has totp")?, "has totp")?,
            strength: match uint(m.req(6, "strength")?, "strength")? {
                1 => Strength::Domain,
                2 => Strength::Host,
                3 => Strength::Exact,
                _ => return Err(ProtoError("strength")),
            },
            downgrade: boolean(m.req(7, "downgrade")?, "downgrade")?,
        };
        m.done("match keys")?;
        Ok(r)
    }
}

impl PairState {
    fn to_value(self) -> Value {
        match self {
            Self::Pending => Wr::map().put(1, Value::uint(1)).done(),
            Self::Paired { id } => Wr::map().put(1, Value::uint(2)).put(2, Value::bytes(&id)).done(),
            Self::Rejected => Wr::map().put(1, Value::uint(3)).done(),
            Self::Expired => Wr::map().put(1, Value::uint(4)).done(),
        }
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "pair state")?;
        let s = match uint(m.req(1, "pair state")?, "pair state")? {
            1 => Self::Pending,
            2 => Self::Paired { id: id16(m.req(2, "key id")?, "key id")? },
            3 => Self::Rejected,
            4 => Self::Expired,
            _ => return Err(ProtoError("pair state")),
        };
        m.done("pair state keys")?;
        Ok(s)
    }
}

impl PairedInfo {
    fn to_value(&self) -> Value {
        Wr::map()
            .put(0, Value::bytes(&self.id))
            .put(1, Value::text(&self.label))
            .put(2, Value::int(self.paired_at))
            .done()
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "paired")?;
        let r = Self {
            id: id16(m.req(0, "key id")?, "key id")?,
            label: limited_text(m.req(1, "label")?, MAX_EXTENSION_LABEL, "label")?,
            paired_at: int(m.req(2, "paired at")?, "paired at")?,
        };
        m.done("paired keys")?;
        Ok(r)
    }
}

impl WriteOp {
    fn to_value(&self) -> Value {
        match self {
            Self::Create { kind, data, skip_duplicate } => Wr::tag(1)
                .put(1, Value::uint(kind.code()))
                .put(2, data.encode())
                .put(3, Value::Bool(*skip_duplicate))
                .done(),
            Self::Update { id, base_revision, kind, data } => Wr::tag(2)
                .put(1, id_value(*id))
                .put(2, Value::uint(*base_revision))
                .put(3, Value::uint(kind.code()))
                .put(4, data.encode())
                .done(),
            Self::Trash { id } => Wr::tag(3).put(1, id_value(*id)).done(),
            Self::Restore { id } => Wr::tag(4).put(1, id_value(*id)).done(),
            Self::Delete { id } => Wr::tag(5).put(1, id_value(*id)).done(),
        }
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "write op")?;
        let tag = uint(m.req(0, "write op tag")?, "write op tag")?;
        let id = |m: &mut Rd| -> Result<ItemId> { Ok(ItemId(id16(m.req(1, "item id")?, "item id")?)) };
        let op = match tag {
            1 => {
                let k = kind(m.req(1, "kind")?)?;
                Self::Create {
                    kind: k,
                    data: data(k, m.req(2, "item data")?)?,
                    skip_duplicate: boolean(m.req(3, "skip duplicate")?, "skip duplicate")?,
                }
            }
            2 => {
                let id = id(&mut m)?;
                let base_revision = uint(m.req(2, "base revision")?, "base revision")?;
                let k = kind(m.req(3, "kind")?)?;
                Self::Update { id, base_revision, kind: k, data: data(k, m.req(4, "item data")?)? }
            }
            3 => Self::Trash { id: id(&mut m)? },
            4 => Self::Restore { id: id(&mut m)? },
            5 => Self::Delete { id: id(&mut m)? },
            _ => return Err(ProtoError("write op tag")),
        };
        m.done("write op keys")?;
        Ok(op)
    }
}

// ----- responses -----

impl Response {
    /// Encodes the response.
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Self::Hello { build } => Wr::tag(1).put(1, Value::text(build)).done(),
            Self::Ok => Wr::tag(2).done(),
            Self::Unlocked { notices } => Wr::tag(3).put(1, notices_value(notices)).done(),
            Self::RollbackSuspected { seen, found, written_by, written_at } => Wr::tag(4)
                .put(1, Value::uint(*seen))
                .put(2, Value::uint(*found))
                .put(3, Value::bytes(written_by))
                .put(4, Value::int(*written_at))
                .done(),
            Self::Status(s) => Wr::tag(5).put(1, s.to_value()).done(),
            Self::Info(i) => Wr::tag(6)
                .put(1, Value::uint(i.clipboard_clear_secs))
                .put(2, Value::int(i.latest_change))
                .opt(3, i.alias.as_deref().map(Value::text))
                .opt(4, i.autolock_setting.map(Value::uint))
                .opt(5, i.clipboard_setting.map(Value::uint))
                .done(),
            Self::Summaries(list) => {
                Wr::tag(7).put(1, Value::Array(list.iter().map(Summary::to_value).collect())).done()
            }
            Self::Resolved(id) => Wr::tag(8).put(1, id_value(*id)).done(),
            Self::Ambiguous(list) => Wr::tag(9)
                .put(
                    1,
                    Value::Array(
                        list.iter().map(|(id, t)| Value::Array(vec![id_value(*id), Value::text(t)])).collect(),
                    ),
                )
                .done(),
            Self::Item { item, revision } => Wr::tag(10).put(1, item.encode()).put(2, Value::uint(*revision)).done(),
            Self::Written(w) => Wr::tag(11)
                .put(1, Value::Array(w.ids.iter().map(|id| id_value(*id)).collect()))
                .put(2, Value::uint(u64::from(w.skipped_duplicates)))
                .put(3, notices_value(&w.notices))
                .done(),
            Self::Audit(list) => Wr::tag(12)
                .put(
                    1,
                    Value::Array(
                        list.iter()
                            .map(|e| {
                                Wr::map()
                                    .put(0, id_value(e.id))
                                    .put(1, Value::text(&e.title))
                                    .opt(2, e.weak_score.map(|s| Value::uint(u64::from(s))))
                                    .put(3, Value::uint(u64::from(e.reused_in)))
                                    .done()
                            })
                            .collect(),
                    ),
                )
                .done(),
            Self::Error { code, message } => {
                Wr::tag(13).put(1, Value::uint(code.to_u64())).put(2, Value::text(message)).done()
            }
            Self::PairCode { code } => Wr::tag(14).put(1, Value::text(code)).done(),
            Self::PairState(s) => Wr::tag(15).put(1, s.to_value()).done(),
            Self::PairPendingInfo(p) => Wr::tag(16)
                .opt(1, p.as_ref().map(|(c, _)| Value::text(c)))
                .opt(2, p.as_ref().map(|(_, l)| Value::text(l)))
                .done(),
            Self::PairedList(list) => {
                Wr::tag(17).put(1, Value::Array(list.iter().map(PairedInfo::to_value).collect())).done()
            }
            Self::Challenge { nonce } => Wr::tag(18).put(1, Value::bytes(nonce)).done(),
            Self::ExtMatches(list) => Wr::tag(19)
                .put(1, Value::Array(list.iter().take(MAX_EXT_MATCHES).map(ExtMatch::to_value).collect()))
                .done(),
            Self::Credential { username, password } => Wr::tag(20)
                .opt(1, username.as_deref().map(|u| Value::text(u)))
                .opt(2, password.as_deref().map(|p| Value::text(p)))
                .done(),
            Self::CopyValue { value, clear_secs } => {
                Wr::tag(21).put(1, Value::text(value)).put(2, Value::uint(*clear_secs)).done()
            }
        }
    }

    /// Decodes and validates a response.
    ///
    /// # Errors
    /// [`ProtoError`] for anything outside the protocol.
    pub fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "response")?;
        let tag = uint(m.req(0, "response tag")?, "response tag")?;
        let r = match tag {
            1 => Self::Hello { build: text(m.req(1, "build")?, "build")? },
            2 => Self::Ok,
            3 => Self::Unlocked { notices: notices(m.req(1, "notices")?)? },
            4 => Self::RollbackSuspected {
                seen: uint(m.req(1, "seen")?, "seen")?,
                found: uint(m.req(2, "found")?, "found")?,
                written_by: id16(m.req(3, "written by")?, "written by")?,
                written_at: int(m.req(4, "written at")?, "written at")?,
            },
            5 => Self::Status(AgentStatus::from_value(m.req(1, "status")?)?),
            6 => Self::Info(VaultInfo {
                clipboard_clear_secs: uint(m.req(1, "clipboard clear")?, "clipboard clear")?,
                latest_change: int(m.req(2, "latest change")?, "latest change")?,
                alias: m.take(3).map(|v| text(v, "alias")).transpose()?,
                autolock_setting: m.take(4).map(|v| uint(v, "autolock setting")).transpose()?,
                clipboard_setting: m.take(5).map(|v| uint(v, "clipboard setting")).transpose()?,
            }),
            7 => Self::Summaries(
                array(m.req(1, "summaries")?, "summaries")?
                    .into_iter()
                    .map(Summary::from_value)
                    .collect::<Result<_>>()?,
            ),
            8 => Self::Resolved(ItemId(id16(m.req(1, "item id")?, "item id")?)),
            9 => Self::Ambiguous(
                array(m.req(1, "matches")?, "matches")?
                    .into_iter()
                    .map(|pair| match <[Value; 2]>::try_from(array(pair, "match")?) {
                        Ok([id, t]) => Ok((ItemId(id16(id, "item id")?), secret_text(t, "title")?)),
                        Err(_) => Err(ProtoError("match")),
                    })
                    .collect::<Result<_>>()?,
            ),
            10 => Self::Item {
                item: Box::new(Item::decode(m.req(1, "item")?).map_err(|_| ProtoError("item"))?),
                revision: uint(m.req(2, "revision")?, "revision")?,
            },
            11 => Self::Written(WriteResult {
                ids: array(m.req(1, "ids")?, "ids")?
                    .into_iter()
                    .map(|v| id16(v, "item id").map(ItemId))
                    .collect::<Result<_>>()?,
                skipped_duplicates: small(m.req(2, "skipped")?, "skipped")?,
                notices: notices(m.req(3, "notices")?)?,
            }),
            12 => Self::Audit(
                array(m.req(1, "audit")?, "audit")?
                    .into_iter()
                    .map(|v| {
                        let mut e = Rd::new(v, "audit entry")?;
                        let a = AuditEntry {
                            id: ItemId(id16(e.req(0, "item id")?, "item id")?),
                            title: secret_text(e.req(1, "title")?, "title")?,
                            weak_score: e
                                .take(2)
                                .map(|v| u8::try_from(uint(v, "score")?).map_err(|_| ProtoError("score")))
                                .transpose()?,
                            reused_in: small(e.req(3, "reused")?, "reused")?,
                        };
                        e.done("audit entry keys")?;
                        Ok(a)
                    })
                    .collect::<Result<_>>()?,
            ),
            13 => Self::Error {
                code: ErrorCode::from_u64(uint(m.req(1, "error code")?, "error code")?)?,
                message: text(m.req(2, "message")?, "message")?,
            },
            14..=21 => Self::from_ext_value(tag, &mut m)?,
            _ => return Err(ProtoError("response tag")),
        };
        m.done("response keys")?;
        Ok(r)
    }
}

impl Response {
    /// Decodes the browser-extension replies (tags 14..=21).
    fn from_ext_value(tag: u64, m: &mut Rd) -> Result<Self> {
        Ok(match tag {
            14 => Self::PairCode { code: pair_code(m.req(1, "code")?)? },
            15 => Self::PairState(PairState::from_value(m.req(1, "pair state")?)?),
            16 => {
                let code = m.take(1).map(pair_code).transpose()?;
                let lab = m.take(2).map(|v| limited_text(v, MAX_EXTENSION_LABEL, "label")).transpose()?;
                match (code, lab) {
                    (Some(c), Some(l)) => Self::PairPendingInfo(Some((c, l))),
                    (None, None) => Self::PairPendingInfo(None),
                    _ => return Err(ProtoError("pending info")),
                }
            }
            17 => {
                let a = array(m.req(1, "paired")?, "paired")?;
                if a.len() > MAX_PAIRED {
                    return Err(ProtoError("paired"));
                }
                Self::PairedList(a.into_iter().map(PairedInfo::from_value).collect::<Result<_>>()?)
            }
            18 => Self::Challenge {
                nonce: <[u8; 32]>::try_from(bytes_of(m.req(1, "nonce")?, 32, "nonce")?.as_slice())
                    .map_err(|_| ProtoError("nonce"))?,
            },
            19 => {
                let a = array(m.req(1, "matches")?, "matches")?;
                if a.len() > MAX_EXT_MATCHES {
                    return Err(ProtoError("matches"));
                }
                Self::ExtMatches(a.into_iter().map(ExtMatch::from_value).collect::<Result<_>>()?)
            }
            20 => Self::Credential {
                username: opt_secret(m.take(1), "username")?,
                password: opt_secret(m.take(2), "password")?,
            },
            21 => Self::CopyValue {
                value: secret_text(m.req(1, "value")?, "value")?,
                clear_secs: uint(m.req(2, "clear secs")?, "clear secs")?,
            },
            _ => return Err(ProtoError("response tag")),
        })
    }
}

impl Summary {
    fn to_value(&self) -> Value {
        Wr::map()
            .put(0, id_value(self.id))
            .put(1, Value::uint(self.kind.code()))
            .put(2, Value::uint(self.state.code()))
            .put(3, Value::text(&self.title))
            .put(4, Value::text(&self.subtitle))
            .put(5, Value::Bool(self.favourite))
            .done()
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "summary")?;
        let s = Self {
            id: ItemId(id16(m.req(0, "item id")?, "item id")?),
            kind: kind(m.req(1, "kind")?)?,
            state: state(m.req(2, "state")?)?,
            title: secret_text(m.req(3, "title")?, "title")?,
            subtitle: secret_text(m.req(4, "subtitle")?, "subtitle")?,
            favourite: boolean(m.req(5, "favourite")?, "favourite")?,
        };
        m.done("summary keys")?;
        Ok(s)
    }
}

impl AgentStatus {
    fn to_value(&self) -> Value {
        let triggers = self
            .triggers
            .iter()
            .map(|(name, st)| {
                let mut t = vec![Value::text(name)];
                match st {
                    TriggerState::Active => t.push(Value::uint(0)),
                    TriggerState::Unavailable(why) => {
                        t.push(Value::uint(1));
                        t.push(Value::text(why));
                    }
                }
                Value::Array(t)
            })
            .collect();
        Wr::map()
            .put(0, Value::Array(self.unlocked.iter().map(|v| Value::bytes(v)).collect()))
            .opt(1, self.idle_remaining_secs.map(Value::uint))
            .put(2, Value::Array(triggers))
            .put(3, Value::Bool(self.memory_locked))
            .put(4, Value::uint(self.rejected_peers))
            .put(5, Value::text(&self.build))
            .put(6, Value::uint(self.idle_secs))
            .put(7, Value::Bool(self.idle_override))
            .put(9, Value::Bool(self.pairing_pending))
            .put(
                8,
                Value::Array(
                    self.vault_settings
                        .iter()
                        .map(|(id, autolock, clipboard)| {
                            Wr::map()
                                .put(0, Value::bytes(id))
                                .opt(1, autolock.map(Value::uint))
                                .opt(2, clipboard.map(Value::uint))
                                .done()
                        })
                        .collect(),
                ),
            )
            .done()
    }

    fn from_value(v: Value) -> Result<Self> {
        let mut m = Rd::new(v, "status")?;
        let mut s = Self {
            unlocked: array(m.req(0, "unlocked")?, "unlocked")?
                .into_iter()
                .map(|v| id16(v, "vault id"))
                .collect::<Result<_>>()?,
            idle_remaining_secs: m.take(1).map(|v| uint(v, "idle remaining")).transpose()?,
            triggers: array(m.req(2, "triggers")?, "triggers")?
                .into_iter()
                .map(|t| {
                    let mut it = array(t, "trigger")?.into_iter();
                    let name = text(it.next().ok_or(ProtoError("trigger"))?, "trigger name")?;
                    let st = match uint(it.next().ok_or(ProtoError("trigger"))?, "trigger state")? {
                        0 => TriggerState::Active,
                        1 => TriggerState::Unavailable(text(it.next().ok_or(ProtoError("trigger"))?, "reason")?),
                        _ => return Err(ProtoError("trigger state")),
                    };
                    if it.next().is_some() {
                        return Err(ProtoError("trigger"));
                    }
                    Ok((name, st))
                })
                .collect::<Result<_>>()?,
            memory_locked: boolean(m.req(3, "memory locked")?, "memory locked")?,
            rejected_peers: uint(m.req(4, "rejected peers")?, "rejected peers")?,
            build: text(m.req(5, "build")?, "build")?,
            idle_secs: uint(m.req(6, "idle")?, "idle")?,
            idle_override: boolean(m.req(7, "idle override")?, "idle override")?,
            pairing_pending: boolean(m.req(9, "pairing pending")?, "pairing pending")?,
            vault_settings: Vec::new(),
        };
        let entries = array(m.req(8, "vault settings")?, "vault settings")?;
        m.done("status keys")?;
        // One entry per unlocked vault at most, each for an unlocked vault.
        if entries.len() > s.unlocked.len() {
            return Err(ProtoError("vault settings"));
        }
        for e in entries {
            let mut m = Rd::new(e, "vault settings entry")?;
            let id = id16(m.req(0, "vault id")?, "vault id")?;
            let autolock = m.take(1).map(|v| uint(v, "autolock setting")).transpose()?;
            let clipboard = m.take(2).map(|v| uint(v, "clipboard setting")).transpose()?;
            m.done("vault settings keys")?;
            if !s.unlocked.contains(&id) || s.vault_settings.iter().any(|(x, _, _)| *x == id) {
                return Err(ProtoError("vault settings"));
            }
            s.vault_settings.push((id, autolock, clipboard));
        }
        Ok(s)
    }
}

// ----- Debug without secrets -----

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { protocol, .. } => write!(f, "Hello(protocol={protocol})"),
            Self::Status => f.write_str("Status"),
            Self::Unlock { accept_rollback, .. } => write!(f, "Unlock(accept_rollback={accept_rollback})"),
            Self::Lock { vault_id } => write!(f, "Lock(all={})", vault_id.is_none()),
            Self::Stop => f.write_str("Stop"),
            Self::Info { .. } => f.write_str("Info"),
            Self::List { state, kind, .. } => write!(f, "List({state:?}, {kind:?})"),
            Self::Search { .. } => f.write_str("Search"),
            Self::Resolve { include_trash, .. } => write!(f, "Resolve(include_trash={include_trash})"),
            Self::GetItem { .. } => f.write_str("GetItem"),
            Self::Write { ops, .. } => write!(f, "Write(ops={})", ops.len()),
            Self::Audit { .. } => f.write_str("Audit"),
            Self::PairRequest { .. } => f.write_str("PairRequest"),
            Self::PairPoll { .. } => f.write_str("PairPoll"),
            Self::PairPending => f.write_str("PairPending"),
            Self::PairConfirm { accept, .. } => write!(f, "PairConfirm(accept={accept})"),
            Self::PairList => f.write_str("PairList"),
            Self::PairRemove { .. } => f.write_str("PairRemove"),
            Self::ExtChallenge => f.write_str("ExtChallenge"),
            Self::Ext { op, .. } => write!(f, "Ext({op:?})"),
        }
    }
}

impl fmt::Debug for WriteOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Create { .. } => "Create",
            Self::Update { .. } => "Update",
            Self::Trash { .. } => "Trash",
            Self::Restore { .. } => "Restore",
            Self::Delete { .. } => "Delete",
        })
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { .. } => f.write_str("Hello"),
            Self::Ok => f.write_str("Ok"),
            Self::Unlocked { notices } => write!(f, "Unlocked(notices={})", notices.len()),
            Self::RollbackSuspected { seen, found, .. } => write!(f, "RollbackSuspected(seen={seen}, found={found})"),
            Self::Status(s) => write!(f, "Status(unlocked={})", s.unlocked.len()),
            Self::Info(_) => f.write_str("Info"),
            Self::Summaries(s) => write!(f, "Summaries(len={})", s.len()),
            Self::Resolved(_) => f.write_str("Resolved"),
            Self::Ambiguous(a) => write!(f, "Ambiguous(len={})", a.len()),
            Self::Item { revision, .. } => write!(f, "Item(revision={revision})"),
            Self::Written(w) => write!(f, "Written(ids={}, skipped={})", w.ids.len(), w.skipped_duplicates),
            Self::Audit(a) => write!(f, "Audit(len={})", a.len()),
            Self::Error { code, .. } => write!(f, "Error({code:?})"),
            Self::PairCode { .. } => f.write_str("PairCode"),
            Self::PairState(s) => write!(f, "PairState({s:?})"),
            Self::PairPendingInfo(p) => write!(f, "PairPendingInfo(some={})", p.is_some()),
            Self::PairedList(l) => write!(f, "PairedList(len={})", l.len()),
            Self::Challenge { .. } => f.write_str("Challenge"),
            Self::ExtMatches(m) => write!(f, "ExtMatches(len={})", m.len()),
            Self::Credential { username, password } => {
                write!(f, "Credential(username={}, password={})", username.is_some(), password.is_some())
            }
            Self::CopyValue { clear_secs, .. } => write!(f, "CopyValue(clear_secs={clear_secs})"),
        }
    }
}

impl fmt::Debug for ExtOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Matches { .. } => f.write_str("Matches"),
            Self::Fill { allow_http, .. } => write!(f, "Fill(allow_http={allow_http})"),
            Self::Copy { allow_http, field, .. } => write!(f, "Copy({field:?}, allow_http={allow_http})"),
        }
    }
}

impl fmt::Debug for ExtMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExtMatch({:?}, {:?}, downgrade={})", self.item_id, self.strength, self.downgrade)
    }
}

impl fmt::Debug for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Summary({:?}, {:?}, {:?})", self.id, self.kind, self.state)
    }
}

impl fmt::Debug for VaultInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultInfo(clipboard_clear_secs={})", self.clipboard_clear_secs)
    }
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuditEntry({:?}, weak={:?}, reused_in={})", self.id, self.weak_score, self.reused_in)
    }
}
