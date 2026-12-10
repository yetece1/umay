//! Password and passphrase generation, and password strength estimates.
//!
//! - Randomness comes only from the OS CSPRNG (`umay_crypto::rng`). Every
//!   choice is uniform: indices are drawn by rejection sampling, never with
//!   a biased `% n`.
//! - Generated values are zeroized on drop.
//! - Entropy figures for generated values are exact for the chosen settings;
//!   the strength estimate for user-chosen passwords is `zxcvbn`'s guess count.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

use core::fmt;

use zeroize::Zeroizing;

mod passphrase;
mod password;
mod strength;

pub use crate::passphrase::{MAX_WORDS, MIN_WORDS, PassphraseSpec, WORDLIST_LEN, generate_passphrase, wordlist};
pub use crate::password::{AMBIGUOUS, MAX_LENGTH, MIN_LENGTH, PasswordSpec, SYMBOLS, generate_password};
pub use crate::strength::{MAX_EVALUATED_CHARS, Strength, estimate};

/// Generation errors. Carry no secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenError {
    /// Length or word count outside the allowed range, or too short to hold
    /// one character of every required class.
    Length,
    /// No character class selected.
    NoClasses,
    /// The OS random number generator failed.
    Rng,
}

impl fmt::Display for GenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "length or word count out of range",
            Self::NoClasses => "select at least one character class",
            Self::Rng => "the system random number generator failed",
        })
    }
}

impl std::error::Error for GenError {}

/// A generated secret and the entropy of the process that produced it.
pub struct Generated {
    /// The password or passphrase.
    pub value: Zeroizing<String>,
    /// `log2` of the number of equally likely outputs for these settings.
    pub entropy_bits: f64,
}

impl fmt::Debug for Generated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generated").field("value", &"[REDACTED]").field("entropy_bits", &self.entropy_bits).finish()
    }
}

/// A uniform index in `0..n` (`n >= 1`) by rejection sampling over `u32`.
pub(crate) fn uniform(n: usize) -> Result<usize, GenError> {
    let n32 = u32::try_from(n).map_err(|_| GenError::Length)?;
    if n32 == 0 {
        return Err(GenError::Length);
    }
    // Largest multiple of n that fits in u32's range [0, 2^32): accept below it.
    let zone = u64::from(u32::MAX) + 1 - ((u64::from(u32::MAX) + 1) % u64::from(n32));
    loop {
        let r = u64::from(u32::from_le_bytes(umay_crypto::rng::array().map_err(|_| GenError::Rng)?));
        if r < zone {
            // r % n < n <= u32::MAX, so the conversion is exact.
            return usize::try_from(r % u64::from(n32)).map_err(|_| GenError::Length);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_covers_range_without_obvious_bias() {
        let mut counts = [0u32; 7];
        for _ in 0..70_000 {
            counts[uniform(7).unwrap()] += 1;
        }
        // Expected 10 000 each; 5 sigma is about 475.
        for c in counts {
            assert!((9_400..=10_600).contains(&c), "{counts:?}");
        }
        assert_eq!(uniform(1).unwrap(), 0);
        assert_eq!(uniform(0), Err(GenError::Length));
    }
}
