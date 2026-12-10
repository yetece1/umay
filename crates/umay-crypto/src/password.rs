//! The master password, normalized with RFC 8265 OpaqueString.

use core::fmt;
use std::borrow::Cow;

use precis_profiles::OpaqueString;
use precis_profiles::precis_core::Error as PrecisError;
use precis_profiles::precis_core::profile::Profile;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

use crate::PasswordError;

/// Maximum master password length in bytes, after normalization (§4.1).
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Input is rejected before normalization above this size, so a huge paste
/// cannot make normalization slow.
const MAX_INPUT_BYTES: usize = 4 * MAX_PASSWORD_BYTES;

/// A normalized master password (`P` in `VAULT_FORMAT.md` §4.1).
///
/// The same password typed on macOS (often NFD) and Windows (NFC) produces the
/// same bytes here.
///
/// Limitation: the PRECIS library allocates intermediate strings during
/// normalization that are not zeroized. The final value is.
pub struct MasterPassword(SecretBox<str>);

impl MasterPassword {
    /// Normalizes and validates a password.
    ///
    /// # Errors
    /// [`PasswordError`] if the password is empty, too long, or contains
    /// characters OpaqueString disallows.
    pub fn new(input: &str) -> Result<Self, PasswordError> {
        if input.is_empty() {
            return Err(PasswordError::Empty);
        }
        if input.len() > MAX_INPUT_BYTES {
            return Err(PasswordError::TooLong);
        }
        // The error is dropped: `BadCodepoint` carries the offending character.
        let normalized =
            OpaqueString::new().enforce(input).map_err(|_: PrecisError| PasswordError::DisallowedCharacter)?;
        let result = if normalized.is_empty() {
            Err(PasswordError::Empty)
        } else if normalized.len() > MAX_PASSWORD_BYTES {
            Err(PasswordError::TooLong)
        } else {
            Ok(Self(SecretBox::new(Box::from(&*normalized))))
        };
        if let Cow::Owned(mut s) = normalized {
            s.zeroize();
        }
        result
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }
}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterPassword([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfd_and_nfc_are_equal() {
        // "é" as U+00E9 vs "e" + U+0301.
        let a = MasterPassword::new("caf\u{e9} 1").unwrap();
        let b = MasterPassword::new("cafe\u{301} 1").unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn non_ascii_space_maps_to_ascii_space() {
        let a = MasterPassword::new("a\u{a0}b").unwrap();
        assert_eq!(a.as_bytes(), b"a b");
    }

    #[test]
    fn rejects_empty_and_control() {
        assert_eq!(MasterPassword::new("").unwrap_err(), PasswordError::Empty);
        assert_eq!(MasterPassword::new("a\u{7}b").unwrap_err(), PasswordError::DisallowedCharacter);
    }

    #[test]
    fn length_limit() {
        assert!(MasterPassword::new(&"a".repeat(MAX_PASSWORD_BYTES)).is_ok());
        assert_eq!(MasterPassword::new(&"a".repeat(MAX_PASSWORD_BYTES + 1)).unwrap_err(), PasswordError::TooLong);
        assert_eq!(MasterPassword::new(&"a".repeat(MAX_INPUT_BYTES + 1)).unwrap_err(), PasswordError::TooLong);
    }

    #[test]
    fn debug_is_redacted() {
        let p = MasterPassword::new("hunter2-secret").unwrap();
        assert_eq!(format!("{p:?}"), "MasterPassword([REDACTED])");
    }
}
