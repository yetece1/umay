//! Errors of the application layer.
//!
//! Messages never contain secrets: they are our own text or `Display` impls of
//! library errors that are themselves secret-free.

use core::fmt;
use std::io;
use std::path::PathBuf;

use crate::agent::AgentFailure;
use umay_import::ImportError;
use umay_sys::secret_store::StoreError;
use umay_vault::local::LocalStateError;
use umay_vault::session::SessionError;
use umay_vault::{OpenError, VaultError};

/// What can go wrong in [`crate::Context`] and the operations built on it.
#[derive(Debug)]
pub enum AppError {
    /// No home directory and no state directory given.
    NoHome,
    /// This device has no profile yet.
    NoProfile,
    /// No vault is registered and none was named.
    NoVaultRegistered,
    /// The default vault id has no registered entry.
    DefaultVaultMissing,
    /// The selector matches no known vault.
    VaultNotFound(String),
    /// The selector matches several vaults.
    AmbiguousVault(String),
    /// The profile's Secret Key is not in secure storage.
    SecretKeyMissing,
    /// A vault error.
    Vault(VaultError),
    /// A vault could not be opened.
    Open(OpenError),
    /// A session error.
    Session(SessionError),
    /// A local state error.
    Local(LocalStateError),
    /// A secret storage error.
    Store(StoreError),
    /// The agent could not be reached, started or stopped.
    Agent(AgentFailure),
    /// Stored TOTP parameters are unusable (carries the `umay-totp` text).
    Totp(String),
    /// No platform keyring is reachable and the owner-only file fallback was
    /// not allowed. Nothing was written.
    KeyringUnavailable,
    /// The new vault file already exists.
    FileExists(PathBuf),
    /// The directory for the new vault file does not exist.
    DirectoryMissing(PathBuf),
    /// A path is not valid UTF-8 or has no parent directory.
    InvalidPath,
    /// This device already has a profile; register more vaults instead.
    AlreadyEnrolled,
    /// The profile cannot be removed while vaults are registered.
    VaultsRegistered,
    /// A file that must not be synced would land in a synced folder:
    /// `vault: true` means inside the folder of a registered vault, and
    /// `synced_folder` is then that vault file's path; otherwise it is the
    /// folder a sync client marks as its own.
    PathRefused {
        /// The vault file (`vault: true`) or the recognised sync folder.
        synced_folder: PathBuf,
        /// Whether a registered vault's folder was hit.
        vault: bool,
    },
    /// The Recovery Kit QR code could not be built.
    QrCode,
    /// An import file could not be used, or a plaintext export could not be
    /// built.
    Import(ImportError),
    /// An Umay backup could not be opened: wrong backup password or a
    /// damaged file (the two cannot be told apart).
    BackupOpen,
    /// An I/O error.
    Io(io::Error),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => f.write_str("cannot find the home directory; set UMAY_STATE_DIR or pass --state-dir"),
            Self::NoProfile => {
                f.write_str("this device has no Umay profile yet; run `umay init <path>` or `umay enroll <path>`")
            }
            Self::NoVaultRegistered => {
                f.write_str("no vault registered on this device; run `umay init <path>` or `umay enroll <path>`")
            }
            Self::DefaultVaultMissing => f.write_str("the default vault is not registered"),
            Self::VaultNotFound(sel) => write!(f, "no known vault \"{sel}\"; see `umay vault list`"),
            Self::AmbiguousVault(sel) => write!(f, "\"{sel}\" matches several vaults"),
            Self::SecretKeyMissing => f.write_str(
                "the Secret Key for this profile is missing from secure storage; run `umay enroll` with your Recovery Kit",
            ),
            Self::Vault(e) => e.fmt(f),
            Self::Open(e) => e.fmt(f),
            Self::Session(e) => e.fmt(f),
            Self::Local(e) => e.fmt(f),
            Self::Store(e) => e.fmt(f),
            Self::Agent(e) => e.fmt(f),
            Self::Totp(m) => f.write_str(m),
            Self::KeyringUnavailable => f.write_str(
                "no system keyring; start one (GNOME Keyring, KDE Wallet) or pass --secret-store file",
            ),
            Self::FileExists(p) => write!(f, "{} already exists", p.display()),
            Self::DirectoryMissing(p) => write!(f, "directory {} does not exist", p.display()),
            Self::InvalidPath => f.write_str("paths must be valid UTF-8 and name a file in a directory"),
            Self::AlreadyEnrolled => {
                f.write_str("this device is already enrolled; use `umay vault add <path>` for more vaults")
            }
            Self::VaultsRegistered => f.write_str("forget the registered vaults before removing the profile"),
            Self::PathRefused { synced_folder, vault: true } => write!(
                f,
                "refusing to write into the folder of vault {}, which is synced",
                synced_folder.display()
            ),
            Self::PathRefused { synced_folder, vault: false } => {
                write!(f, "refusing to write into {}, which looks like a synced folder", synced_folder.display())
            }
            Self::QrCode => f.write_str("could not render the QR code"),
            Self::Import(e) => e.fmt(f),
            Self::BackupOpen => f.write_str("wrong backup password or damaged backup"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Agent(e) => Some(e),
            _ => None,
        }
    }
}

macro_rules! from {
    ($($ty:ty => $variant:ident),* $(,)?) => {$(
        impl From<$ty> for AppError {
            fn from(e: $ty) -> Self {
                Self::$variant(e)
            }
        }
    )*};
}

from! {
    VaultError => Vault,
    OpenError => Open,
    SessionError => Session,
    LocalStateError => Local,
    StoreError => Store,
    AgentFailure => Agent,
    ImportError => Import,
    io::Error => Io,
}
