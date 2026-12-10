use core::fmt;

use umay_crypto::CryptoError;

use crate::format::FormatError;
use crate::model::{AUTOLOCK_DESKTOP_SECS, CLIPBOARD_CLEAR_SECS, ModelError};

/// The one message users see for any authentication or integrity failure
/// (`VAULT_FORMAT.md` §8).
pub const OPEN_FAILED_MESSAGE: &str = "wrong master password or Secret Key, or the vault file is damaged";

/// Why a vault could not be opened. Never carries secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// Not an Umay file.
    NotAVault,
    /// Unknown major version.
    UnsupportedVersion,
    /// Larger than the file size limit.
    TooLarge,
    /// No key slot could be unwrapped with the given credentials.
    WrongCredentialsOrCorrupted,
    /// Structure, authentication or contents invalid. The reason is for
    /// diagnostics; the user sees [`OPEN_FAILED_MESSAGE`].
    Corrupted(&'static str),
    /// The credentials do not fit the file kind (vault vs backup).
    WrongFileKind,
    /// The other file belongs to a different vault or key epoch.
    DifferentVault,
    /// A cryptographic operation failed for a reason other than authentication.
    Crypto(CryptoError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAVault => f.write_str("not an Umay vault file"),
            Self::UnsupportedVersion => f.write_str("this vault was written by a newer, incompatible version of Umay"),
            Self::TooLarge => f.write_str("vault file is too large"),
            Self::WrongCredentialsOrCorrupted | Self::Corrupted(_) => f.write_str(OPEN_FAILED_MESSAGE),
            Self::WrongFileKind => f.write_str("this file is a backup, not a vault (or the other way round)"),
            Self::DifferentVault => f.write_str("the file belongs to a different vault or key generation"),
            Self::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<FormatError> for OpenError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::NotAVault => Self::NotAVault,
            FormatError::UnsupportedVersion => Self::UnsupportedVersion,
            FormatError::TooLarge => Self::TooLarge,
            FormatError::Corrupted(why) => Self::Corrupted(why),
        }
    }
}

impl From<ModelError> for OpenError {
    fn from(e: ModelError) -> Self {
        Self::Corrupted(e.0)
    }
}

/// Errors from operations on an open vault.
#[derive(Debug)]
#[non_exhaustive]
pub enum VaultError {
    /// A cryptographic operation failed.
    Crypto(CryptoError),
    /// No item with that id.
    ItemNotFound,
    /// The item is a tombstone and cannot be edited.
    ItemDeleted,
    /// The item does not satisfy the schema (e.g. body kind mismatch).
    InvalidItem(ModelError),
    /// The encoded item exceeds 1 MiB even without history.
    ItemTooLarge,
    /// The vault would exceed 100 000 items.
    TooManyItems,
    /// The operation needs exactly one key slot of the right type.
    UnsupportedSlots,
    /// Reading back what was written did not verify.
    VerifyFailed,
    /// The vault on disk could not be merged.
    Open(OpenError),
    /// The two copies have different key slots with the same generation; the
    /// user must choose which credentials are current.
    HeaderConflict,
    /// A settings change has a value outside its allowed range. Names the
    /// setting (`"autolock_desktop_secs"` or `"clipboard_clear_secs"`).
    InvalidSetting(&'static str),
    /// Filesystem error. Paths are not secret; contents never appear here.
    Io(std::io::Error),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "{e}"),
            Self::ItemNotFound => f.write_str("item not found"),
            Self::ItemDeleted => f.write_str("item has been deleted"),
            Self::InvalidItem(e) => write!(f, "{e}"),
            Self::ItemTooLarge => f.write_str("item is too large"),
            Self::TooManyItems => f.write_str("vault has too many items"),
            Self::UnsupportedSlots => f.write_str("unsupported key slot configuration"),
            Self::VerifyFailed => f.write_str("the written vault did not verify; the previous file was kept"),
            Self::Open(e) => write!(f, "{e}"),
            Self::HeaderConflict => {
                f.write_str("another device changed the vault credentials at the same time; choose which are current")
            }
            Self::InvalidSetting(name) => {
                let range = match *name {
                    "autolock_desktop_secs" => Some(AUTOLOCK_DESKTOP_SECS),
                    "clipboard_clear_secs" => Some(CLIPBOARD_CLEAR_SECS),
                    _ => None,
                };
                match range {
                    Some(r) => write!(f, "{name} must be between {} and {} seconds", r.start(), r.end()),
                    None => write!(f, "{name} is out of range"),
                }
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<ModelError> for VaultError {
    fn from(e: ModelError) -> Self {
        Self::InvalidItem(e)
    }
}

impl From<OpenError> for VaultError {
    fn from(e: OpenError) -> Self {
        Self::Open(e)
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
