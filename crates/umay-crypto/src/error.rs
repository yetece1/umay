use core::fmt;

/// Errors from this crate.
///
/// Variants never carry secret data or input bytes, so formatting an error can
/// never leak a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The operating system random number generator failed.
    Rng,
    /// Argon2id parameters are below the floor or above the ceiling.
    KdfParamsOutOfRange,
    /// Argon2id rejected its inputs (should not happen after validation).
    Kdf,
    /// Memory for Argon2id or for a key could not be allocated.
    OutOfMemory,
    /// AEAD authentication failed: wrong key, or the data was modified.
    Authentication,
    /// Invalid master password.
    Password(PasswordError),
    /// Invalid Secret Key text.
    SecretKey(SecretKeyError),
}

/// Why a master password was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordError {
    /// The password is empty.
    Empty,
    /// The password is longer than allowed after normalization.
    TooLong,
    /// The password contains characters RFC 8265 OpaqueString disallows
    /// (for example control characters).
    DisallowedCharacter,
}

/// Why a Secret Key string was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretKeyError {
    /// Input is far longer than any valid Secret Key.
    TooLong,
    /// A character outside the Crockford Base32 alphabet.
    InvalidCharacter,
    /// Wrong number of characters.
    WrongLength,
    /// The two unused top bits are not zero.
    NonZeroPadding,
    /// The check characters do not match: most likely a typo.
    Checksum,
    /// The QR payload does not start with the expected prefix.
    BadPrefix,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("the system random number generator failed"),
            Self::KdfParamsOutOfRange => f.write_str("key derivation parameters are out of the allowed range"),
            Self::Kdf => f.write_str("key derivation failed"),
            Self::OutOfMemory => f.write_str("not enough memory for key derivation"),
            Self::Authentication => f.write_str("authentication failed"),
            Self::Password(e) => write!(f, "invalid master password: {e}"),
            Self::SecretKey(e) => write!(f, "invalid Secret Key: {e}"),
        }
    }
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "it is empty",
            Self::TooLong => "it is too long",
            Self::DisallowedCharacter => "it contains a character that is not allowed",
        })
    }
}

impl fmt::Display for SecretKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "input is too long",
            Self::InvalidCharacter => "it contains an invalid character",
            Self::WrongLength => "it has the wrong number of characters",
            Self::NonZeroPadding => "the first character is out of range",
            Self::Checksum => "the check characters do not match (typo?)",
            Self::BadPrefix => "unrecognized format",
        })
    }
}

impl std::error::Error for CryptoError {}
impl std::error::Error for PasswordError {}
impl std::error::Error for SecretKeyError {}

impl From<PasswordError> for CryptoError {
    fn from(e: PasswordError) -> Self {
        Self::Password(e)
    }
}

impl From<SecretKeyError> for CryptoError {
    fn from(e: SecretKeyError) -> Self {
        Self::SecretKey(e)
    }
}
