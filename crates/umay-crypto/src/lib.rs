//! Key hierarchy and cryptographic building blocks for Umay.
//!
//! This crate implements section 4 of `docs/VAULT_FORMAT.md`:
//!
//! ```text
//! master password + Secret Key -> Argon2id + HKDF-SHA256 -> KEK -> wraps -> Vault Key
//! Vault Key -> HKDF-SHA256 -> K_item, K_manifest, K_local
//! ```
//!
//! Only RustCrypto implementations are used; nothing here is a new primitive.
//!
//! Design rules enforced by the API:
//!
//! - Secret material lives in heap boxes that are zeroized on drop and is never
//!   printed: every `Debug` impl prints `[REDACTED]`, errors carry no data.
//! - AEAD nonces are always drawn from the OS CSPRNG inside [`AeadKey::seal`] and
//!   friends; callers cannot supply an encryption nonce.
//! - Argon2id parameters are checked against floor and ceiling before any memory
//!   is allocated.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

#[cfg(all(feature = "insecure-test-kdf", not(debug_assertions)))]
compile_error!("the `insecure-test-kdf` feature must never be enabled in release builds");

mod aead;
mod error;
pub mod hash;
mod kdf;
mod keys;
pub mod labels;
mod password;
pub mod rng;
mod secret_key;

#[cfg(test)]
mod kat;

pub use crate::aead::{NONCE_LEN, Sealed, TAG_LEN, WRAPPED_KEY_LEN, WrappedKey};
pub use crate::error::{CryptoError, PasswordError, SecretKeyError};
pub use crate::kdf::{KdfLimits, KdfParams, KekInput, SALT_LEN, SlotType, StretchedPassword, calibrate};
pub use crate::keys::{AeadKey, Kek, MacKey, QuickUnlockKey, Subkeys, VaultKey, memory_locked};
pub use crate::password::{MAX_PASSWORD_BYTES, MasterPassword};
pub use crate::secret_key::{SECRET_KEY_LEN, SecretKey};

/// Length of a vault id, slot id, item id or device id in bytes.
pub const ID_LEN: usize = 16;

/// Constant-time equality for byte slices of possibly different length.
///
/// The length itself is not treated as secret.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
