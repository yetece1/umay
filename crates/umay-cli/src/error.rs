//! CLI errors and exit statuses.
//!
//! Messages never contain secrets: they are built from our own text, from
//! library `Display` impls that are themselves secret-free, and from paths.

use core::fmt;

/// Exit statuses. Scripts may rely on these.
pub mod exit {
    /// Something went wrong (I/O, bad input, ...).
    pub const FAILURE: u8 = 1;
    /// Command-line usage error (clap uses 2 as well).
    pub const USAGE: u8 = 2;
    /// Wrong credentials or a damaged vault.
    pub const AUTH: u8 = 3;
    /// Refused for safety (suspected rollback, missing confirmation).
    pub const REFUSED: u8 = 4;
    /// Item not found or ambiguous.
    pub const NOT_FOUND: u8 = 5;
    /// `umay breach`: the password was found in breaches.
    pub const BREACHED: u8 = 6;
    /// The agent stopped before confirming a change: it may or may not have
    /// been saved. Check before retrying.
    pub const OUTCOME_UNKNOWN: u8 = 7;
    /// The reader of stdout went away (e.g. `umay list | head`).
    pub const BROKEN_PIPE: u8 = 141;
}

/// A user-facing error.
#[derive(Debug)]
pub struct CliError {
    /// Shown as `umay: <message>`; empty means "say nothing".
    pub message: String,
    /// Process exit status.
    pub code: u8,
}

impl CliError {
    /// A general failure.
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), code: exit::FAILURE }
    }

    /// A failure with a specific exit status.
    pub fn with_code(code: u8, message: impl Into<String>) -> Self {
        Self { message: message.into(), code }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Self { message: String::new(), code: exit::BROKEN_PIPE };
        }
        Self::new(e.to_string())
    }
}

impl From<umay_vault::VaultError> for CliError {
    fn from(e: umay_vault::VaultError) -> Self {
        match e {
            umay_vault::VaultError::Open(o) => o.into(),
            other => Self::new(other.to_string()),
        }
    }
}

impl From<umay_vault::OpenError> for CliError {
    fn from(e: umay_vault::OpenError) -> Self {
        use umay_vault::OpenError as O;
        let code = match e {
            O::WrongCredentialsOrCorrupted | O::Corrupted(_) => exit::AUTH,
            _ => exit::FAILURE,
        };
        Self::with_code(code, e.to_string())
    }
}

impl From<umay_vault::session::SessionError> for CliError {
    fn from(e: umay_vault::session::SessionError) -> Self {
        use umay_vault::session::SessionError as S;
        match e {
            S::Open(o) => o.into(),
            S::Vault(v) => v.into(),
            S::SuspectedRollback(_) => Self::with_code(exit::REFUSED, e.to_string()),
            other => Self::new(other.to_string()),
        }
    }
}

impl From<umay_vault::local::LocalStateError> for CliError {
    fn from(e: umay_vault::local::LocalStateError) -> Self {
        Self::new(e.to_string())
    }
}

impl From<umay_sys::secret_store::StoreError> for CliError {
    fn from(e: umay_sys::secret_store::StoreError) -> Self {
        Self::new(e.to_string())
    }
}

impl From<umay_crypto::CryptoError> for CliError {
    fn from(e: umay_crypto::CryptoError) -> Self {
        Self::new(e.to_string())
    }
}

impl From<umay_crypto::PasswordError> for CliError {
    fn from(e: umay_crypto::PasswordError) -> Self {
        Self::new(format!("master password: {e}"))
    }
}

impl From<umay_app::agent::AgentFailure> for CliError {
    fn from(e: umay_app::agent::AgentFailure) -> Self {
        use umay_agent::proto::ErrorCode;
        use umay_app::agent::AgentFailure as F;
        match e {
            F::Agent { code, message } => {
                let status = match code {
                    ErrorCode::Auth => exit::AUTH,
                    ErrorCode::Refused | ErrorCode::Locked => exit::REFUSED,
                    ErrorCode::NotFound => exit::NOT_FOUND,
                    _ => exit::FAILURE,
                };
                Self::with_code(status, message)
            }
            other => Self::new(other.to_string()),
        }
    }
}

impl From<umay_app::AppError> for CliError {
    fn from(e: umay_app::AppError) -> Self {
        use umay_app::AppError as A;
        match e {
            A::VaultNotFound(_) | A::AmbiguousVault(_) => Self::with_code(exit::NOT_FOUND, e.to_string()),
            A::FileExists(_)
            | A::AlreadyEnrolled
            | A::KeyringUnavailable
            | A::VaultsRegistered
            | A::PathRefused { .. } => Self::with_code(exit::REFUSED, e.to_string()),
            A::Vault(v) => v.into(),
            A::Open(o) => o.into(),
            A::Session(s) => s.into(),
            A::Agent(a) => a.into(),
            A::Io(io) => io.into(),
            A::Import(i) => {
                let code =
                    if matches!(i, umay_import::ImportError::UnknownFormat) { exit::USAGE } else { exit::FAILURE };
                Self::with_code(code, i.to_string())
            }
            // The CLI reports a wrong backup password as a wrong master password
            // (exit 3); the prompt last answered tells them apart.
            A::BackupOpen => umay_vault::OpenError::WrongCredentialsOrCorrupted.into(),
            other => Self::new(other.to_string()),
        }
    }
}

/// Shorthand.
pub type Result<T> = core::result::Result<T, CliError>;
