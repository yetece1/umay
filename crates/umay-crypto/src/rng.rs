//! Randomness from the operating system CSPRNG.
//!
//! Use these for public random values (ids, salts, nonces). Secret keys are
//! generated in place by their own constructors so they never sit on the stack.

use crate::CryptoError;

/// Fills `buf` from the OS CSPRNG.
///
/// # Errors
/// [`CryptoError::Rng`] if the OS generator is unavailable.
pub fn fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}

/// Returns `N` random bytes from the OS CSPRNG.
///
/// # Errors
/// [`CryptoError::Rng`] if the OS generator is unavailable.
pub fn array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}
