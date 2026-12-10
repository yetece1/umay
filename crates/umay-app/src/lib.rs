//! Terminal-free application logic shared by the Umay CLI and the desktop
//! app: the device context (state directory, Secret Key storage, vault
//! selection) and the typed errors both front ends map to their own output.
//!
//! Nothing here prompts, prints or reads the environment beyond what the
//! state directory and home directory lookups need.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

pub mod agent;
pub mod audit;
pub mod clipboard;
pub mod context;
pub mod direct;
pub mod error;
pub mod identity;
pub mod native;
pub mod onboarding;
pub mod password;
pub mod paths;
pub mod settings;
pub mod time;
pub mod totp;
pub mod transfer;

#[cfg(test)]
mod testutil;

pub use context::Context;
pub use error::AppError;

/// `true` in a build with the lowered test KDF floor (`insecure-test-kdf`,
/// possible only in debug builds). Such a build would create weak vaults, so
/// front ends refuse to run it for real use.
#[must_use]
pub fn insecure_test_build() -> bool {
    umay_crypto::KdfLimits::for_slot(umay_crypto::SlotType::PasswordAndSecretKey).m_min < 65_536
}

/// Current time, unix seconds (0 before 1970, saturating far in the future).
#[must_use]
pub fn now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
