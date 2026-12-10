//! Typed command errors for the web view.
//!
//! The web view gets a code (and for two variants one fixed detail), never a
//! message: the frontend turns codes into sentences from its translation
//! catalogues. No variant carries text from a library error, a path or a
//! secret, so neither `Display`, `Debug` nor the serialized form can leak one.

use core::fmt;
use std::io;

use serde::Serialize;
use umay_agent::proto::ErrorCode;
use umay_app::AppError;
use umay_app::agent::AgentFailure;
use umay_import::ImportError;
use umay_sys::secret_store::StoreError;
use umay_vault::VaultError;
use umay_vault::session::SessionError;

/// Text the CLI prints when a test-KDF build refuses to run
/// (`umay-cli/src/main.rs`, `guard_test_kdf`).
const TEST_KDF_REFUSAL: &str = "insecure test key-derivation floor";

/// Why the agent could not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StartFailure {
    /// The `umay` executable next to the app is missing.
    CliMissing,
    /// The `umay` executable is a test-KDF build and refused to run.
    TestBuild,
    /// The agent did not listen in time.
    Timeout,
    /// Anything else.
    Other,
}

/// What a command returns to the web view on failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "code")]
pub enum CmdError {
    /// This device has no profile yet.
    NoProfile,
    /// No vault is registered.
    NoVault,
    /// The vault id is not registered on this device.
    VaultNotFound,
    /// The registered vault file is not on disk.
    VaultFileMissing,
    /// The profile's Secret Key is not in this device's secure storage.
    SecretKeyMissing,
    /// Wrong master password (or a damaged vault).
    WrongPassword,
    /// The agent refused the request for safety.
    Refused,
    /// The vault is locked.
    Locked,
    /// No such item in the vault (or it was deleted).
    ItemNotFound,
    /// The running agent is another Umay build.
    AgentOtherBuild,
    /// An agent runs but cannot be reached.
    AgentUnreachable,
    /// The agent could not be started.
    AgentStartFailed {
        /// Why.
        reason: StartFailure,
    },
    /// The connection broke after the request was sent.
    OutcomeUnknown,
    /// The agent is busy.
    Busy,
    /// The item changed since the view the request was made from.
    ItemChanged,
    /// The item has no such field (or it is empty).
    NoSuchField,
    /// The item has no TOTP secret.
    NoTotp,
    /// The value could not be put on the clipboard.
    ClipboardFailed,
    /// The stored URL is not one the app opens.
    UrlNotOpenable,
    /// The system could not open the URL.
    OpenFailed,
    /// A command argument failed validation.
    InvalidArgument {
        /// The argument's name as the web view sends it.
        field: &'static str,
    },
    /// A value the user entered cannot be stored (too long, a line break,
    /// a required field left empty, an unparsable TOTP secret, ...).
    InvalidValue {
        /// The form field: `title`, `username`, `password`, `notes`, `body`,
        /// `cardholder`, `number`, `cvv`, `pin`, `expiry`, `totp`, `url`,
        /// `tag`, `custom` or `identity`.
        field: &'static str,
    },
    /// The item changed since the revision the edit was made from.
    Conflict,
    /// The item's custom fields changed elsewhere, so the edit's references
    /// to them by position no longer hold.
    CustomFieldsChanged,
    /// The item would be larger than the vault allows.
    TooLarge,
    /// The item has no password to check.
    NoPassword,
    /// The new master password is too weak; the UI asks
    /// `password_strength` for the feedback.
    TooWeak {
        /// Its strength score (0..=4).
        score: u8,
    },
    /// The vault file is older than this device has seen. Direct-mode
    /// commands refuse it; the normal unlock offers the explicit accept.
    RollbackSuspected,
    /// No file was chosen for this step (or it was chosen for another one):
    /// the web view calls the matching pick command first.
    NoPathPicked,
    /// The file chosen for a new vault already exists.
    FileExists,
    /// The folder chosen for a new vault does not exist.
    DirectoryMissing,
    /// This device already has a profile; it adds vaults instead of
    /// enrolling.
    AlreadyEnrolled,
    /// The typed Secret Key is not a Secret Key (length, characters).
    SecretKeyMalformed,
    /// The typed Secret Key's check characters do not match: a typo. Which
    /// character is wrong is not known (and not told).
    SecretKeyTypo,
    /// No system keyring is reachable. In a create or enroll, storing the
    /// Secret Key in the owner-only file needs the user's consent (nothing
    /// was written); in an unlock or a profile removal, the key may be in
    /// that keyring, so nothing is done until it is reachable again.
    KeyringUnavailable,
    /// The system keyring refused access: its unlock prompt was dismissed,
    /// or it stayed locked.
    KeyringDenied,
    /// The profile cannot be removed while vaults are registered.
    VaultsRegistered,
    /// The chosen path is not allowed here (inside a registered vault's
    /// folder or a sync folder).
    PathRefused,
    /// The held Recovery Kit is gone (expired, confirmed, locked) or the
    /// handle does not name it.
    KitHoldExpired,
    /// The import file's format was not recognised: the user picks it by
    /// hand.
    ImportFormatUnknown,
    /// A Bitwarden export that is itself encrypted: export again choosing
    /// "JSON", not "JSON (Encrypted)".
    ImportEncrypted,
    /// The import file is not valid for its format (or is not an Umay
    /// backup).
    ImportMalformed,
    /// The import file has more items than an import takes.
    TooManyItems,
    /// The import file changed since the preview: preview it again.
    SourceChanged,
    /// The backup password is wrong or the backup is damaged (the two cannot
    /// be told apart). Not the master password: that is
    /// [`CmdError::WrongPassword`].
    BackupNotOpened,
    /// The home directory is not known (`HOME`, on Windows `USERPROFILE`,
    /// is unset or not an absolute path), so browsers cannot be found.
    HomeUnknown,
    /// Umay's command-line program (`umay`) was not found next to the app, so
    /// browser support cannot name it in the host manifests.
    CliMissing,
    /// Anything else.
    Internal,
}

impl CmdError {
    /// The variant name, as serialized in `code`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoProfile => "NoProfile",
            Self::NoVault => "NoVault",
            Self::VaultNotFound => "VaultNotFound",
            Self::VaultFileMissing => "VaultFileMissing",
            Self::SecretKeyMissing => "SecretKeyMissing",
            Self::WrongPassword => "WrongPassword",
            Self::Refused => "Refused",
            Self::Locked => "Locked",
            Self::ItemNotFound => "ItemNotFound",
            Self::AgentOtherBuild => "AgentOtherBuild",
            Self::AgentUnreachable => "AgentUnreachable",
            Self::AgentStartFailed { .. } => "AgentStartFailed",
            Self::OutcomeUnknown => "OutcomeUnknown",
            Self::Busy => "Busy",
            Self::ItemChanged => "ItemChanged",
            Self::NoSuchField => "NoSuchField",
            Self::NoTotp => "NoTotp",
            Self::ClipboardFailed => "ClipboardFailed",
            Self::UrlNotOpenable => "UrlNotOpenable",
            Self::OpenFailed => "OpenFailed",
            Self::InvalidArgument { .. } => "InvalidArgument",
            Self::InvalidValue { .. } => "InvalidValue",
            Self::Conflict => "Conflict",
            Self::CustomFieldsChanged => "CustomFieldsChanged",
            Self::TooLarge => "TooLarge",
            Self::NoPassword => "NoPassword",
            Self::TooWeak { .. } => "TooWeak",
            Self::RollbackSuspected => "RollbackSuspected",
            Self::NoPathPicked => "NoPathPicked",
            Self::FileExists => "FileExists",
            Self::DirectoryMissing => "DirectoryMissing",
            Self::AlreadyEnrolled => "AlreadyEnrolled",
            Self::SecretKeyMalformed => "SecretKeyMalformed",
            Self::SecretKeyTypo => "SecretKeyTypo",
            Self::KeyringUnavailable => "KeyringUnavailable",
            Self::KeyringDenied => "KeyringDenied",
            Self::VaultsRegistered => "VaultsRegistered",
            Self::PathRefused => "PathRefused",
            Self::KitHoldExpired => "KitHoldExpired",
            Self::ImportFormatUnknown => "ImportFormatUnknown",
            Self::ImportEncrypted => "ImportEncrypted",
            Self::ImportMalformed => "ImportMalformed",
            Self::TooManyItems => "TooManyItems",
            Self::SourceChanged => "SourceChanged",
            Self::BackupNotOpened => "BackupNotOpened",
            Self::HomeUnknown => "HomeUnknown",
            Self::CliMissing => "CliMissing",
            Self::Internal => "Internal",
        }
    }
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CmdError {}

impl From<ErrorCode> for CmdError {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::VersionMismatch => Self::AgentOtherBuild,
            ErrorCode::Locked | ErrorCode::NotUnlocked => Self::Locked,
            ErrorCode::NotFound => Self::VaultNotFound,
            ErrorCode::Auth => Self::WrongPassword,
            ErrorCode::Refused => Self::Refused,
            ErrorCode::Busy => Self::Busy,
            ErrorCode::Conflict => Self::Conflict,
            ErrorCode::TooLarge => Self::TooLarge,
            ErrorCode::Malformed | ErrorCode::Internal => Self::Internal,
        }
    }
}

impl From<AgentFailure> for CmdError {
    /// A missing executable is told apart by [`crate::core::Core`], which
    /// knows the path; here a start failure is a test build or `Other`.
    fn from(f: AgentFailure) -> Self {
        match f {
            AgentFailure::OtherBuild => Self::AgentOtherBuild,
            AgentFailure::NotRunning
            | AgentFailure::WrongOwner
            | AgentFailure::Unreachable(_)
            | AgentFailure::StopTimeout
            | AgentFailure::Io(_) => Self::AgentUnreachable,
            AgentFailure::StartFailed(why) => {
                let reason = if why.contains(TEST_KDF_REFUSAL) { StartFailure::TestBuild } else { StartFailure::Other };
                Self::AgentStartFailed { reason }
            }
            AgentFailure::StartTimeout => Self::AgentStartFailed { reason: StartFailure::Timeout },
            AgentFailure::Lost => Self::OutcomeUnknown,
            AgentFailure::Agent { code, .. } => code.into(),
        }
    }
}

impl From<umay_crypto::SecretKeyError> for CmdError {
    /// A wrong check character is most likely a typo; anything else is not a
    /// Secret Key at all. Neither says which character is wrong.
    fn from(e: umay_crypto::SecretKeyError) -> Self {
        match e {
            umay_crypto::SecretKeyError::Checksum => Self::SecretKeyTypo,
            _ => Self::SecretKeyMalformed,
        }
    }
}

impl From<AppError> for CmdError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::NoProfile => Self::NoProfile,
            AppError::NoVaultRegistered | AppError::DefaultVaultMissing => Self::NoVault,
            AppError::VaultNotFound(_) | AppError::AmbiguousVault(_) => Self::VaultNotFound,
            AppError::SecretKeyMissing => Self::SecretKeyMissing,
            AppError::Agent(f) => f.into(),
            // Wrong credentials or a damaged file, as the agent's `Auth`.
            AppError::Open(_) | AppError::Session(SessionError::Open(_)) => Self::WrongPassword,
            AppError::Session(SessionError::SuspectedRollback(_)) => Self::RollbackSuspected,
            AppError::Session(SessionError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Self::VaultFileMissing
            }
            // Larger than any vault (`store::read_file`): not a vault file,
            // which is the same answer as a wrong password (no oracle).
            AppError::Session(SessionError::Read { source, .. }) if source.kind() == io::ErrorKind::InvalidData => {
                Self::WrongPassword
            }
            AppError::Vault(e @ VaultError::InvalidSetting(_)) => crate::dto::setting_error(&e),
            // The paths stay in the core: the codes carry none.
            AppError::FileExists(_) => Self::FileExists,
            AppError::DirectoryMissing(_) => Self::DirectoryMissing,
            AppError::PathRefused { .. } => Self::PathRefused,
            AppError::AlreadyEnrolled => Self::AlreadyEnrolled,
            AppError::KeyringUnavailable => Self::KeyringUnavailable,
            AppError::Store(StoreError::Denied) => Self::KeyringDenied,
            AppError::VaultsRegistered => Self::VaultsRegistered,
            AppError::Import(e) => e.into(),
            // Only a wrong backup password or a damaged backup; any other
            // failure to open a backup is `AppError::Open`.
            AppError::BackupOpen => Self::BackupNotOpened,
            AppError::InvalidPath
            | AppError::QrCode
            | AppError::NoHome
            | AppError::Vault(_)
            | AppError::Session(_)
            | AppError::Local(_)
            | AppError::Store(_)
            | AppError::Totp(_)
            | AppError::Io(_) => Self::Internal,
        }
    }
}

impl From<ImportError> for CmdError {
    /// The reason of [`ImportError::Malformed`] is dropped: the web view gets
    /// the code only.
    fn from(e: ImportError) -> Self {
        match e {
            ImportError::TooLarge => Self::TooLarge,
            ImportError::TooManyItems => Self::TooManyItems,
            ImportError::UnknownFormat => Self::ImportFormatUnknown,
            ImportError::EncryptedExport => Self::ImportEncrypted,
            ImportError::Malformed(_) => Self::ImportMalformed,
            // `ImportError` is non-exhaustive; a new reason gets its own code.
            _ => Self::Internal,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    #[test]
    fn serialized_shapes_match_the_frontend() {
        assert_eq!(serde_json::to_value(CmdError::WrongPassword).unwrap(), json!({ "code": "WrongPassword" }));
        assert_eq!(
            serde_json::to_value(CmdError::AgentStartFailed { reason: StartFailure::CliMissing }).unwrap(),
            json!({ "code": "AgentStartFailed", "reason": "CliMissing" })
        );
        assert_eq!(
            serde_json::to_value(CmdError::InvalidArgument { field: "vaultId" }).unwrap(),
            json!({ "code": "InvalidArgument", "field": "vaultId" })
        );
        assert_eq!(
            serde_json::to_value(CmdError::InvalidValue { field: "title" }).unwrap(),
            json!({ "code": "InvalidValue", "field": "title" })
        );
        assert_eq!(
            serde_json::to_value(CmdError::TooWeak { score: 2 }).unwrap(),
            json!({ "code": "TooWeak", "score": 2 })
        );
        for (e, code) in [
            (CmdError::ItemChanged, "ItemChanged"),
            (CmdError::NoSuchField, "NoSuchField"),
            (CmdError::NoTotp, "NoTotp"),
            (CmdError::ClipboardFailed, "ClipboardFailed"),
            (CmdError::UrlNotOpenable, "UrlNotOpenable"),
            (CmdError::OpenFailed, "OpenFailed"),
            (CmdError::Conflict, "Conflict"),
            (CmdError::CustomFieldsChanged, "CustomFieldsChanged"),
            (CmdError::TooLarge, "TooLarge"),
            (CmdError::NoPassword, "NoPassword"),
            (CmdError::RollbackSuspected, "RollbackSuspected"),
            (CmdError::NoPathPicked, "NoPathPicked"),
            (CmdError::FileExists, "FileExists"),
            (CmdError::DirectoryMissing, "DirectoryMissing"),
            (CmdError::AlreadyEnrolled, "AlreadyEnrolled"),
            (CmdError::SecretKeyMalformed, "SecretKeyMalformed"),
            (CmdError::SecretKeyTypo, "SecretKeyTypo"),
            (CmdError::KeyringUnavailable, "KeyringUnavailable"),
            (CmdError::KeyringDenied, "KeyringDenied"),
            (CmdError::VaultsRegistered, "VaultsRegistered"),
            (CmdError::PathRefused, "PathRefused"),
            (CmdError::KitHoldExpired, "KitHoldExpired"),
            (CmdError::ImportFormatUnknown, "ImportFormatUnknown"),
            (CmdError::ImportEncrypted, "ImportEncrypted"),
            (CmdError::ImportMalformed, "ImportMalformed"),
            (CmdError::TooManyItems, "TooManyItems"),
            (CmdError::SourceChanged, "SourceChanged"),
            (CmdError::BackupNotOpened, "BackupNotOpened"),
            (CmdError::HomeUnknown, "HomeUnknown"),
            (CmdError::CliMissing, "CliMissing"),
        ] {
            assert_eq!(serde_json::to_value(e).unwrap(), json!({ "code": code }));
        }
    }

    #[test]
    fn display_is_the_code() {
        let all = [
            CmdError::NoProfile,
            CmdError::NoVault,
            CmdError::VaultNotFound,
            CmdError::VaultFileMissing,
            CmdError::SecretKeyMissing,
            CmdError::WrongPassword,
            CmdError::Refused,
            CmdError::Locked,
            CmdError::ItemNotFound,
            CmdError::AgentOtherBuild,
            CmdError::AgentUnreachable,
            CmdError::AgentStartFailed { reason: StartFailure::Other },
            CmdError::OutcomeUnknown,
            CmdError::Busy,
            CmdError::ItemChanged,
            CmdError::NoSuchField,
            CmdError::NoTotp,
            CmdError::ClipboardFailed,
            CmdError::UrlNotOpenable,
            CmdError::OpenFailed,
            CmdError::InvalidArgument { field: "password" },
            CmdError::InvalidValue { field: "title" },
            CmdError::Conflict,
            CmdError::CustomFieldsChanged,
            CmdError::TooLarge,
            CmdError::NoPassword,
            CmdError::TooWeak { score: 1 },
            CmdError::RollbackSuspected,
            CmdError::NoPathPicked,
            CmdError::FileExists,
            CmdError::DirectoryMissing,
            CmdError::AlreadyEnrolled,
            CmdError::SecretKeyMalformed,
            CmdError::SecretKeyTypo,
            CmdError::KeyringUnavailable,
            CmdError::KeyringDenied,
            CmdError::VaultsRegistered,
            CmdError::PathRefused,
            CmdError::KitHoldExpired,
            CmdError::ImportFormatUnknown,
            CmdError::ImportEncrypted,
            CmdError::ImportMalformed,
            CmdError::TooManyItems,
            CmdError::SourceChanged,
            CmdError::BackupNotOpened,
            CmdError::HomeUnknown,
            CmdError::CliMissing,
            CmdError::Internal,
        ];
        for e in all {
            assert_eq!(e.to_string(), serde_json::to_value(e).unwrap()["code"]);
        }
    }

    #[test]
    fn secret_key_missing_has_its_own_code() {
        let e = CmdError::from(AppError::SecretKeyMissing);
        assert_eq!(e, CmdError::SecretKeyMissing);
        assert_eq!(serde_json::to_value(e).unwrap(), json!({ "code": "SecretKeyMissing" }));
    }

    #[test]
    fn agent_codes_map_to_their_own_errors() {
        assert_eq!(CmdError::from(ErrorCode::Auth), CmdError::WrongPassword);
        assert_eq!(CmdError::from(ErrorCode::Conflict), CmdError::Conflict);
        assert_eq!(CmdError::from(ErrorCode::TooLarge), CmdError::TooLarge);
        assert_eq!(CmdError::from(ErrorCode::Malformed), CmdError::Internal);
        assert_eq!(CmdError::from(ErrorCode::Internal), CmdError::Internal);
    }

    #[test]
    fn test_kdf_refusal_is_test_build() {
        let f = AgentFailure::StartFailed(
            "the agent could not start: this build uses the insecure test key-derivation floor and must not be used \
             for real vaults"
                .into(),
        );
        assert_eq!(CmdError::from(f), CmdError::AgentStartFailed { reason: StartFailure::TestBuild });
        let f = AgentFailure::StartFailed("the agent could not start: it exited".into());
        assert_eq!(CmdError::from(f), CmdError::AgentStartFailed { reason: StartFailure::Other });
    }

    #[test]
    fn direct_mode_errors_map_to_their_codes() {
        let wrong = umay_vault::OpenError::WrongCredentialsOrCorrupted;
        assert_eq!(CmdError::from(AppError::Session(SessionError::Open(wrong))), CmdError::WrongPassword);
        let rollback = umay_vault::session::RollbackInfo { seen: 5, found: 3, written_by: [7; 16], written_at: 100 };
        assert_eq!(
            CmdError::from(AppError::Session(SessionError::SuspectedRollback(rollback))),
            CmdError::RollbackSuspected
        );
        let missing = io::Error::from(io::ErrorKind::NotFound);
        let read = SessionError::Read { path: "x.umay".into(), source: missing };
        assert_eq!(CmdError::from(AppError::Session(read)), CmdError::VaultFileMissing);
        assert_eq!(
            CmdError::from(AppError::Vault(VaultError::InvalidSetting("autolock_desktop_secs"))),
            CmdError::InvalidValue { field: "autolock" }
        );
        assert_eq!(
            CmdError::from(AppError::Vault(VaultError::InvalidSetting("clipboard_clear_secs"))),
            CmdError::InvalidValue { field: "clipboard" }
        );
        assert_eq!(CmdError::from(AppError::Vault(VaultError::InvalidSetting("other"))), CmdError::Internal);
    }

    #[test]
    fn onboarding_errors_map_to_their_codes() {
        use std::path::PathBuf;
        use umay_crypto::SecretKeyError as K;
        let p = || PathBuf::from("/secret/place/v.umay");
        assert_eq!(CmdError::from(AppError::FileExists(p())), CmdError::FileExists);
        assert_eq!(CmdError::from(AppError::DirectoryMissing(p())), CmdError::DirectoryMissing);
        assert_eq!(CmdError::from(AppError::PathRefused { synced_folder: p(), vault: true }), CmdError::PathRefused);
        assert_eq!(CmdError::from(AppError::AlreadyEnrolled), CmdError::AlreadyEnrolled);
        assert_eq!(CmdError::from(AppError::KeyringUnavailable), CmdError::KeyringUnavailable);
        assert_eq!(CmdError::from(AppError::VaultsRegistered), CmdError::VaultsRegistered);
        // Every "does not open" answer is one code: no oracle on which input was wrong.
        for e in [
            umay_vault::OpenError::NotAVault,
            umay_vault::OpenError::WrongCredentialsOrCorrupted,
            umay_vault::OpenError::Corrupted("x"),
            umay_vault::OpenError::UnsupportedVersion,
        ] {
            assert_eq!(CmdError::from(AppError::Open(e)), CmdError::WrongPassword);
        }
        let too_large = io::Error::new(io::ErrorKind::InvalidData, "vault file is too large");
        let read = SessionError::Read { path: p(), source: too_large };
        assert_eq!(CmdError::from(AppError::Session(read)), CmdError::WrongPassword);
        let denied = SessionError::Read { path: p(), source: io::Error::from(io::ErrorKind::PermissionDenied) };
        assert_eq!(CmdError::from(AppError::Session(denied)), CmdError::Internal);
        assert_eq!(CmdError::from(K::Checksum), CmdError::SecretKeyTypo);
        for e in [K::TooLong, K::InvalidCharacter, K::WrongLength, K::NonZeroPadding, K::BadPrefix] {
            assert_eq!(CmdError::from(e), CmdError::SecretKeyMalformed);
        }
    }

    #[test]
    fn import_errors_map_to_their_codes() {
        let import = |e| CmdError::from(AppError::Import(e));
        assert_eq!(import(ImportError::TooLarge), CmdError::TooLarge);
        assert_eq!(import(ImportError::TooManyItems), CmdError::TooManyItems);
        assert_eq!(import(ImportError::UnknownFormat), CmdError::ImportFormatUnknown);
        assert_eq!(import(ImportError::EncryptedExport), CmdError::ImportEncrypted);
        let malformed = import(ImportError::Malformed("row 3 has FIXTURE-SECRET".into()));
        assert_eq!(malformed, CmdError::ImportMalformed);
        assert_eq!(serde_json::to_value(malformed).unwrap(), json!({ "code": "ImportMalformed" }));
        assert_eq!(CmdError::from(AppError::BackupOpen), CmdError::BackupNotOpened);
    }

    #[test]
    fn keyring_denied_has_its_own_code() {
        // The user dismissed the keyring's prompt, or it stayed locked.
        let e = CmdError::from(AppError::Store(StoreError::Denied));
        assert_eq!(e, CmdError::KeyringDenied);
        assert_eq!(serde_json::to_value(e).unwrap(), json!({ "code": "KeyringDenied" }));
        assert_eq!(e.to_string(), "KeyringDenied");
        assert_eq!(CmdError::from(AppError::Store(StoreError::Corrupted)), CmdError::Internal);
    }
}
