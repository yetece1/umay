//! The local agent's endpoint, reachable only by the same OS user
//! (`THREAT_MODEL.md` A-1).
//!
//! | Platform | Endpoint | Who may connect |
//! |---|---|---|
//! | Linux | unix socket in `$XDG_RUNTIME_DIR/umay/`, else `<state dir>/run/`, else `/tmp/umay-<uid>/`; the path is also written to `<state dir>/run/agent.endpoint` for clients with another environment | directory `0700` owned by us (a client accepts any mode others cannot write); peer uid checked with `SO_PEERCRED` on both sides |
//! | macOS | unix socket in `<state dir>/run/`, else `$TMPDIR/umay-<uid>/` (when the path would not fit `sun_path`) | as Linux, with `getpeereid` |
//! | Windows | named pipe `\\.\pipe\umay-<SID>-<name>` | protected DACL with only the user's SID, remote clients rejected; client and server process SIDs checked |
//!
//! The endpoint name is `agent-` plus the first 16 hex digits of SHA-256 of
//! the absolute state directory, so separate state directories (tests,
//! profiles) never share an agent. The lock file `locks/agent.lock` in the
//! state directory guarantees a single agent; a leftover socket is removed
//! only by the process holding that lock.
//!
//! [`Stream`] behaves the same on every platform: a read timeout reports
//! [`io::ErrorKind::TimedOut`], a closed peer reads as end of file (`Ok(0)`),
//! and `shutdown` after a write still delivers what was written.

use core::fmt;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{BoundMark, Endpoint, Listener, Stream};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{BoundMark, Endpoint, Listener, Stream};

/// Result of checking who is on the other end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCheck {
    /// The same OS user as this process.
    SameUser,
    /// Another user: drop the connection.
    OtherUser,
    /// The OS did not say: treat as another user.
    Unknown,
}

/// Compares a peer's user id with ours.
#[must_use]
pub fn peer_matches(peer_uid: Option<u32>, our_uid: u32) -> PeerCheck {
    match peer_uid {
        Some(u) if u == our_uid => PeerCheck::SameUser,
        Some(_) => PeerCheck::OtherUser,
        None => PeerCheck::Unknown,
    }
}

/// Why the agent could not start listening.
#[derive(Debug)]
pub enum BindError {
    /// Another agent holds the instance lock for this endpoint.
    AlreadyRunning,
    /// The endpoint name is taken by something that is not our agent.
    Squatted,
    /// The endpoint directory is a symlink, not ours, or not a directory.
    UnsafeDir(String),
    /// Other I/O error.
    Io(io::Error),
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("an agent is already running"),
            Self::Squatted => f.write_str("the agent endpoint is taken by another program"),
            Self::UnsafeDir(p) => write!(f, "refusing to use {p}: not an owner-only directory of this user"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BindError {}

impl From<io::Error> for BindError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Why a client could not reach the agent.
#[derive(Debug)]
pub enum ConnectError {
    /// No agent is listening.
    NotRunning,
    /// Something answered, but not a process of this user (or the endpoint
    /// directory is not ours). Never talk to it.
    WrongOwner,
    /// The endpoint directory is ours but writable by other users.
    UnsafeDir(String),
    /// Other I/O error.
    Io(io::Error),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("the agent is not running"),
            Self::WrongOwner => f.write_str("the agent endpoint is not owned by this user; refusing to use it"),
            Self::UnsafeDir(p) => {
                write!(f, "refusing to use {p}: other users can write to it; run `chmod 700` on it")
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// The instance lock file name inside the state directory's lock directory.
/// Fixed (not derived from the endpoint name), so two spellings of one state
/// directory can never run two agents for the same vaults.
const LOCK_FILE: &str = "agent.lock";

/// Takes the single-agent lock in `lock_dir`.
fn take_instance_lock(lock_dir: &Path) -> Result<std::fs::File, BindError> {
    std::fs::create_dir_all(lock_dir)?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(lock_dir.join(LOCK_FILE))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(std::fs::TryLockError::WouldBlock) => Err(BindError::AlreadyRunning),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// The state directory as the endpoint name is derived from: canonical when
/// it exists, so `/a/b`, `/a/b/` and `/a/./b` (or different case on Windows)
/// name the same agent. Client and agent both use this.
fn canonical_state_dir(state_dir: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf())
}

/// `agent-<16 hex>` for a state directory.
fn endpoint_name(state_dir: &Path) -> String {
    use fmt::Write as _;
    let digest = Sha256::digest(state_dir.as_os_str().as_encoded_bytes());
    let mut name = String::from("agent-");
    for b in digest.iter().take(8) {
        let _ = write!(name, "{b:02x}");
    }
    name
}
