//! An open vault on this device: unlock, rollback check (`VAULT_FORMAT.md`
//! §10.3), sync conflict copies (§10.1), refresh and save (§9).
//!
//! Shared by the CLI's direct mode and the local agent, so both behave the
//! same. Nothing here prompts or prints: decisions the user must make come
//! back as [`SessionError::SuspectedRollback`], and everything worth telling
//! the user comes back as [`Notice`]s.

use core::fmt;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use umay_crypto::{CryptoError, MasterPassword, SecretKey, VaultKey};

use crate::local::{KnownVault, LocalState, LocalStateError};
use crate::model::DeviceId;
use crate::rollback::{HighWaterMark, RollbackStatus};
use crate::{OpenError, Unlock, Vault, VaultError, WriteContext, format, store};

/// Conflict copies are kept this long in `.umay-conflicts/` (§10.2).
pub const CONFLICT_RETENTION: Duration = Duration::from_secs(30 * 86_400);
/// Upper bound on directory entries inspected when looking for conflict copies.
pub const MAX_SCAN_ENTRIES: usize = 10_000;
/// Where merged conflict copies are moved, next to the vault file.
pub const CONFLICT_DIR: &str = ".umay-conflicts";

/// How to unlock.
pub enum Credentials<'a> {
    /// Master password and this device's Secret Key.
    Password {
        /// Master password.
        password: &'a MasterPassword,
        /// Secret Key.
        secret_key: &'a SecretKey,
    },
    /// An already unwrapped Vault Key.
    VaultKey(VaultKey),
}

/// What to do when the file is older than what this device has seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackPolicy {
    /// Fail with [`SessionError::SuspectedRollback`].
    Refuse,
    /// Accept the older file as current and reset the stored mark.
    Accept,
}

/// Details of a suspected rollback, for the warning shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackInfo {
    /// Revision this device has seen.
    pub seen: u64,
    /// Revision of the file now on disk.
    pub found: u64,
    /// Device that wrote the file on disk.
    pub written_by: DeviceId,
    /// When it was written (unix seconds).
    pub written_at: i64,
}

/// Something the user should be told. `Display` is the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Same revision as seen before, different contents.
    Divergence,
    /// The stored high-water mark did not verify and was replaced.
    InvalidMarkReplaced,
    /// A sync conflict copy was merged and moved away.
    MergedConflictCopy {
        /// File name.
        name: String,
        /// Items changed by the merge.
        changed: usize,
        /// Items kept as conflict copies.
        conflicts: usize,
    },
    /// A file that looked like a conflict copy could not be merged.
    LeftConflictCopy {
        /// File name.
        name: String,
        /// Why (no secrets: library error text).
        reason: String,
    },
    /// Another writer changed the file meanwhile; its changes were merged.
    MergedConcurrentWrite {
        /// Items taken over or merged.
        items: usize,
    },
    /// The vault was saved but this device's rollback marker was not updated.
    MarkNotRecorded {
        /// Error text.
        reason: String,
    },
    /// A merged conflict copy could not be moved to [`CONFLICT_DIR`].
    MoveFailed {
        /// Source.
        from: PathBuf,
        /// Target directory.
        to: PathBuf,
        /// I/O error text.
        reason: String,
    },
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Divergence => f.write_str(
                "warning: this vault has the same revision as one seen before but different contents; \
                 changes from another device may be missing. Look for sync conflict copies.",
            ),
            Self::InvalidMarkReplaced => {
                f.write_str("notice: the stored rollback marker for this vault did not verify and was replaced")
            }
            Self::MergedConflictCopy { name, changed, conflicts } => write!(
                f,
                "merged sync conflict copy \"{name}\" ({changed} changed, {conflicts} kept as conflict copies)"
            ),
            Self::LeftConflictCopy { name, reason } => write!(f, "left conflict copy \"{name}\" alone: {reason}"),
            Self::MergedConcurrentWrite { items } => {
                write!(f, "merged changes another process wrote meanwhile ({items} items)")
            }
            Self::MarkNotRecorded { reason } => write!(
                f,
                "warning: the vault was saved, but this device could not record its rollback marker ({reason})"
            ),
            Self::MoveFailed { from, to, reason } => {
                write!(f, "could not move {} to {}: {reason}", from.display(), to.display())
            }
        }
    }
}

/// Notices collected by one operation, in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Notices(pub Vec<Notice>);

/// Why a session operation failed. Carries no secrets.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionError {
    /// The vault file could not be read.
    Read {
        /// Vault path.
        path: PathBuf,
        /// I/O error.
        source: io::Error,
    },
    /// Wrong credentials, damaged file, or (on refresh) a rekeyed vault.
    Open(OpenError),
    /// The file holds a different vault than the one registered.
    DifferentVault(PathBuf),
    /// The file is older than what this device has seen.
    SuspectedRollback(RollbackInfo),
    /// The vault is no longer registered on this device (`umay vault forget`).
    NotRegistered,
    /// The vault is now registered at another path (`umay vault add`).
    Moved(PathBuf),
    /// Device-local state.
    State(LocalStateError),
    /// Vault operation.
    Vault(VaultError),
    /// Key derivation for the high-water mark.
    Crypto(CryptoError),
    /// Other I/O.
    Io(io::Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "cannot read {}: {source}", path.display()),
            Self::Open(e) => write!(f, "{e}"),
            Self::DifferentVault(p) => {
                write!(f, "{} now holds a different vault; register it with `umay vault add`", p.display())
            }
            Self::SuspectedRollback(_) => {
                f.write_str("refusing to open an older vault; pass --accept-rollback if this is intended")
            }
            Self::NotRegistered => f.write_str("this vault is no longer registered on this device"),
            Self::Moved(p) => write!(f, "this vault is now registered at {}; unlock it again", p.display()),
            Self::State(e) => write!(f, "{e}"),
            Self::Vault(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<LocalStateError> for SessionError {
    fn from(e: LocalStateError) -> Self {
        Self::State(e)
    }
}

impl From<VaultError> for SessionError {
    fn from(e: VaultError) -> Self {
        Self::Vault(e)
    }
}

impl From<CryptoError> for SessionError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// An unlocked vault and what this device knows about it.
#[derive(Debug)]
pub struct OpenVault {
    /// The vault.
    pub vault: Vault,
    /// This device's record of the vault (path, alias, high-water mark).
    pub known: KnownVault,
    /// This device's id.
    pub device_id: DeviceId,
    /// The high-water revision to build on when writing (None if no valid mark).
    hw_revision: Option<u64>,
    /// Files next to the vault already found not to be mergeable conflict
    /// copies (another vault, unparsable, or refused by the merge), keyed by
    /// path, length and modification time: skipped, and not reported again,
    /// until they change.
    not_candidates: BTreeSet<FileStamp>,
    /// Our header (and its generation) when `not_candidates` was built: a
    /// merge refusal can depend on it (`HeaderConflict`), so the set is
    /// dropped when it changes.
    not_candidates_for: [u8; 32],
}

/// Identifies one version of a file without reading it.
type FileStamp = (PathBuf, u64, Option<std::time::SystemTime>);

fn stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((path.to_path_buf(), m.len(), m.modified().ok()))
}

/// A vault opened with valid credentials but not yet checked for rollback
/// (§10.3). Nothing is recorded or merged until [`Self::finish`].
#[derive(Debug)]
pub struct UncheckedVault(OpenVault);

impl UncheckedVault {
    /// Details when the file is older than what this device has seen (what
    /// [`RollbackPolicy::Refuse`] would refuse). Has no side effects.
    #[must_use]
    pub fn suspected_rollback(&self) -> Option<RollbackInfo> {
        let s = &self.0;
        match s.known.high_water.map(|m| s.vault.check_rollback(&m)) {
            Some(RollbackStatus::SuspectedRollback { seen, found, written_by, written_at }) => {
                Some(RollbackInfo { seen, found, written_by, written_at })
            }
            _ => None,
        }
    }

    /// Runs the rollback check under `policy`, records the high-water mark
    /// and merges sync conflict copies (which may write the vault).
    ///
    /// # Errors
    /// [`SessionError`].
    pub fn finish(
        self,
        state_dir: &Path,
        policy: RollbackPolicy,
        now: i64,
    ) -> Result<(OpenVault, Notices), SessionError> {
        let mut s = self.0;
        let mut notices = Notices::default();
        s.check_rollback(state_dir, policy, None, &mut notices)?;
        s.merge_conflict_copies(state_dir, now, &mut notices)?;
        Ok((s, notices))
    }
}

/// The lock directory inside a state directory.
#[must_use]
pub fn lock_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("locks")
}

/// Reads the registered vault file.
///
/// # Errors
/// [`SessionError::Read`].
pub fn read_vault_file(known: &KnownVault) -> Result<Vec<u8>, SessionError> {
    store::read_file(&known.path).map_err(|source| SessionError::Read { path: known.path.clone(), source })
}

impl OpenVault {
    /// Reads and opens the vault, then checks for rollback and merges sync
    /// conflict copies (which may write the vault).
    ///
    /// # Errors
    /// [`SessionError`].
    pub fn open(
        state_dir: &Path,
        known: KnownVault,
        device_id: DeviceId,
        creds: Credentials<'_>,
        policy: RollbackPolicy,
        now: i64,
    ) -> Result<(Self, Notices), SessionError> {
        let file = read_vault_file(&known)?;
        Self::open_bytes(state_dir, known, device_id, &file, creds, policy, now)
    }

    /// As [`Self::open`], with the file already read by
    /// [`read_vault_file`] (so the caller can report a missing file before
    /// asking for the password).
    ///
    /// # Errors
    /// [`SessionError`].
    pub fn open_bytes(
        state_dir: &Path,
        known: KnownVault,
        device_id: DeviceId,
        file: &[u8],
        creds: Credentials<'_>,
        policy: RollbackPolicy,
        now: i64,
    ) -> Result<(Self, Notices), SessionError> {
        Self::unlock_bytes(known, device_id, file, creds)?.finish(state_dir, policy, now)
    }

    /// The first half of [`Self::open_bytes`]: derives the keys and opens the
    /// file, without the rollback check or conflict merging. Lets a caller ask
    /// the user about a suspected rollback (see
    /// [`UncheckedVault::suspected_rollback`]) without running the key
    /// derivation a second time.
    ///
    /// # Errors
    /// [`SessionError::Open`], [`SessionError::DifferentVault`].
    pub fn unlock_bytes(
        known: KnownVault,
        device_id: DeviceId,
        file: &[u8],
        creds: Credentials<'_>,
    ) -> Result<UncheckedVault, SessionError> {
        let vault = match creds {
            Credentials::Password { password, secret_key } => {
                Vault::open(file, Unlock::Vault { password, secret_keys: core::slice::from_ref(secret_key) })
            }
            Credentials::VaultKey(k) => Vault::open_with_vault_key(file, k),
        }
        .map_err(SessionError::Open)?;
        Self::from_vault(known, device_id, vault)
    }

    /// As [`Self::unlock_bytes`] for a vault this process already opened or
    /// just created and saved at `known.path`, so the keys are not derived a
    /// second time.
    ///
    /// # Errors
    /// [`SessionError::DifferentVault`] if `vault` is not `known`'s vault.
    pub fn from_vault(known: KnownVault, device_id: DeviceId, vault: Vault) -> Result<UncheckedVault, SessionError> {
        if vault.vault_id() != known.vault_id {
            return Err(SessionError::DifferentVault(known.path));
        }
        Ok(UncheckedVault(Self {
            vault,
            known,
            device_id,
            hw_revision: None,
            not_candidates: BTreeSet::new(),
            not_candidates_for: [0; 32],
        }))
    }

    /// The write context for `now`.
    #[must_use]
    pub fn write_ctx(&self, now: i64) -> WriteContext {
        WriteContext { device_id: self.device_id, now }
    }

    /// Picks up changes made by others: re-reads the vault file and, if it
    /// differs from what this session last read or wrote, re-opens it with the
    /// held Vault Key and checks it for rollback against the newest mark this
    /// device has stored. Then merges any sync conflict copies.
    ///
    /// On error the session must be treated as locked: the in-memory vault no
    /// longer matches a trusted file.
    ///
    /// # Errors
    /// [`SessionError::SuspectedRollback`] (never accepted here),
    /// [`SessionError::Open`] if the file no longer opens with the held key
    /// (rekeyed elsewhere, damaged, another vault), I/O errors.
    pub fn refresh(&mut self, state_dir: &Path, now: i64) -> Result<Notices, SessionError> {
        self.sync_from_disk(state_dir, now, false)
    }

    /// Discards unsaved in-memory changes by re-opening the file on disk,
    /// with the same checks as [`Self::refresh`].
    ///
    /// # Errors
    /// As [`Self::refresh`].
    pub fn reload(&mut self, state_dir: &Path, now: i64) -> Result<Notices, SessionError> {
        self.sync_from_disk(state_dir, now, true)
    }

    fn sync_from_disk(&mut self, state_dir: &Path, now: i64, force: bool) -> Result<Notices, SessionError> {
        let mut notices = Notices::default();
        // The registration may have changed since this session opened: never
        // keep reading or writing a file this device no longer uses for it.
        let state = LocalState::load(state_dir)?;
        let Some(current) = state.as_ref().and_then(|st| st.vault(&self.known.vault_id)) else {
            return Err(SessionError::NotRegistered);
        };
        if current.path != self.known.path {
            return Err(SessionError::Moved(current.path.clone()));
        }
        // The stored mark may be newer than ours (direct-mode writes).
        if let Some(stored) = current.high_water
            && self.known.high_water.is_none_or(|m| stored.revision > m.revision)
        {
            self.known.high_water = Some(stored);
        }
        let file = read_vault_file(&self.known)?;
        let fresh = if force || !self.vault.matches_disk(&file) {
            let fresh = self.vault.reopen(&file).map_err(SessionError::Open)?;
            if fresh.vault_id() != self.known.vault_id {
                return Err(SessionError::DifferentVault(self.known.path.clone()));
            }
            Some(fresh)
        } else {
            None
        };
        // Always checked, even when the bytes are the ones this session already
        // holds: the stored mark may have advanced past them (another writer
        // saved, then the old file was put back).
        self.check_rollback(state_dir, RollbackPolicy::Refuse, fresh, &mut notices)?;
        self.merge_conflict_copies(state_dir, now, &mut notices)?;
        Ok(notices)
    }

    /// Checks `candidate` (or, if `None`, the vault this session holds)
    /// against the stored mark. A candidate is installed only if it passes, so
    /// a refused rollback never replaces what the session holds.
    fn check_rollback(
        &mut self,
        state_dir: &Path,
        policy: RollbackPolicy,
        candidate: Option<Vault>,
        notices: &mut Notices,
    ) -> Result<(), SessionError> {
        let checked = candidate.as_ref().unwrap_or(&self.vault);
        let current = checked.high_water_mark()?;
        let stored = self.known.high_water;
        let mut hw_revision = self.hw_revision;
        let accept = match stored.map(|m| checked.check_rollback(&m)) {
            None => false,
            Some(RollbackStatus::Ok) => {
                hw_revision = stored.map(|m| m.revision);
                false
            }
            Some(RollbackStatus::Divergence) => {
                notices.0.push(Notice::Divergence);
                hw_revision = stored.map(|m| m.revision);
                false
            }
            Some(RollbackStatus::InvalidMark) => {
                notices.0.push(Notice::InvalidMarkReplaced);
                true
            }
            Some(RollbackStatus::SuspectedRollback { seen, found, written_by, written_at }) => match policy {
                RollbackPolicy::Accept => true,
                RollbackPolicy::Refuse => {
                    return Err(SessionError::SuspectedRollback(RollbackInfo { seen, found, written_by, written_at }));
                }
            },
        };
        if accept || stored != Some(current) {
            record_mark(state_dir, current, accept)?;
        }
        if let Some(v) = candidate {
            self.vault = v;
        }
        self.known.high_water = Some(current);
        self.hw_revision = Some(hw_revision.unwrap_or(0).max(current.revision));
        Ok(())
    }

    /// §10.1: every `*.umay` file next to the vault with the same vault id is
    /// a candidate. Candidates that authenticate are merged and moved to
    /// [`CONFLICT_DIR`]; others are reported and left alone.
    fn merge_conflict_copies(&mut self, state_dir: &Path, now: i64, notices: &mut Notices) -> Result<(), SessionError> {
        let Some(dir) = self.known.path.parent().map(Path::to_path_buf) else { return Ok(()) };
        expire_old_conflicts(&dir.join(CONFLICT_DIR));
        let Ok(entries) = std::fs::read_dir(&dir) else { return Ok(()) };
        let own = std::fs::canonicalize(&self.known.path).unwrap_or_else(|_| self.known.path.clone());
        let mut merged = Vec::new();
        let mut not_candidates = BTreeSet::new();
        let ours = self.header_context();
        if ours != self.not_candidates_for {
            self.not_candidates.clear();
            self.not_candidates_for = ours;
        }
        for entry in entries.flatten().take(MAX_SCAN_ENTRIES) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("umay") || !path.is_file() {
                continue;
            }
            if std::fs::canonicalize(&path).is_ok_and(|p| p == own) {
                continue;
            }
            let Some(st) = stamp(&path) else { continue };
            if self.not_candidates.contains(&st) {
                not_candidates.insert(st);
                continue;
            }
            let Ok(bytes) = store::read_file(&path) else { continue };
            let Ok(c) = format::parse_container(&bytes) else {
                not_candidates.insert(st);
                continue;
            };
            if c.header.vault_id != self.known.vault_id {
                not_candidates.insert(st);
                continue;
            }
            if self.vault.matches_disk(&bytes) {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            match self.vault.merge_file(&bytes, self.write_ctx(now)) {
                Ok(r) => {
                    notices.0.push(Notice::MergedConflictCopy {
                        name,
                        changed: r.taken_from_other + r.merged,
                        conflicts: r.conflict_copies.len(),
                    });
                    merged.push(path);
                }
                Err(e) => {
                    notices.0.push(Notice::LeftConflictCopy { name, reason: e.to_string() });
                    not_candidates.insert(st);
                }
            }
        }
        // Only files still present are remembered, so the set stays bounded.
        self.not_candidates = not_candidates;
        if merged.is_empty() {
            return Ok(());
        }
        notices.0.extend(self.save(state_dir, now)?.0);
        let target = dir.join(CONFLICT_DIR);
        std::fs::create_dir_all(&target)?;
        for p in merged {
            let Some(name) = p.file_name() else { continue };
            let mut dest = target.join(name);
            let mut n = 1;
            while dest.exists() {
                dest = target.join(format!("{}.{n}", name.to_string_lossy()));
                n += 1;
            }
            if let Err(e) = std::fs::rename(&p, &dest) {
                notices.0.push(Notice::MoveFailed { from: p.clone(), to: target.clone(), reason: e.to_string() });
            }
        }
        Ok(())
    }

    fn header_context(&self) -> [u8; 32] {
        let generation = self.vault.manifest().header_generation.to_le_bytes();
        umay_crypto::hash::labeled_sha256(b"umay/session/conflict-scan", &[self.vault.header_bytes(), &generation])
    }

    /// Writes the vault (§9) and records the new high-water mark.
    ///
    /// # Errors
    /// [`SessionError`]; on error the file on disk is unchanged.
    pub fn save(&mut self, state_dir: &Path, now: i64) -> Result<Notices, SessionError> {
        let ctx = self.write_ctx(now);
        self.vault.apply_retention(ctx)?;
        let report = self.vault.save(&self.known.path, &lock_dir(state_dir), ctx, self.hw_revision)?;
        let mut notices = Notices::default();
        if let Some(m) = &report.merged {
            notices.0.push(Notice::MergedConcurrentWrite { items: m.taken_from_other + m.merged });
        }
        let mark = report.high_water_mark;
        // The file is already durably written: report success either way, so
        // a client never retries (and duplicates) a change that landed.
        if let Err(e) = record_mark(state_dir, mark, false) {
            notices.0.push(Notice::MarkNotRecorded { reason: e.to_string() });
        }
        self.known.high_water = Some(mark);
        self.hw_revision = Some(mark.revision);
        Ok(notices)
    }
}

fn record_mark(state_dir: &Path, mark: HighWaterMark, reset: bool) -> Result<(), SessionError> {
    LocalState::update(state_dir, |st| {
        if reset {
            st.reset_high_water(mark);
        } else {
            st.record_high_water(mark);
        }
        Ok::<(), SessionError>(())
    })
}

fn expire_old_conflicts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten().take(MAX_SCAN_ENTRIES) {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if old.is_some_and(|age| age > CONFLICT_RETENTION) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}
