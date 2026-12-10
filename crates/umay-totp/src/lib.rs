//! One-time passwords for Umay: HOTP (RFC 4226) and TOTP (RFC 6238), plus the
//! `otpauth://` key URI format used by authenticator apps.
//!
//! Limits match the vault format (`VAULT_FORMAT.md` §6.5): secret 1..=128
//! bytes, 6..=10 digits, period 1..=3600 seconds, SHA-1 / SHA-256 / SHA-512.
//!
//! HMAC and hashes come from RustCrypto; nothing here is a new primitive.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

use core::fmt;

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

pub mod base32;
mod uri;

pub use crate::uri::UriError;

/// Shared secret length bounds in bytes.
pub const SECRET_LEN: core::ops::RangeInclusive<usize> = 1..=128;
/// Digit count bounds.
pub const DIGITS: core::ops::RangeInclusive<u8> = 6..=10;
/// Period bounds in seconds.
pub const PERIOD: core::ops::RangeInclusive<u32> = 1..=3600;
/// Default digits.
pub const DEFAULT_DIGITS: u8 = 6;
/// Default period in seconds.
pub const DEFAULT_PERIOD: u32 = 30;

/// HMAC hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default and by far the most common.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// Name as used in `otpauth://` URIs.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// Invalid parameters. Carries no secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpError {
    /// The secret is empty or longer than 128 bytes.
    SecretLength,
    /// Digits outside 6..=10.
    Digits,
    /// Period outside 1..=3600 seconds.
    Period,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SecretLength => "the TOTP secret must be 1 to 128 bytes",
            Self::Digits => "TOTP codes must have 6 to 10 digits",
            Self::Period => "the TOTP period must be 1 to 3600 seconds",
        })
    }
}

impl std::error::Error for TotpError {}

/// HOTP value (RFC 4226 §5.3): the truncated 31-bit value modulo `10^digits`.
fn hotp_value(secret: &[u8], counter: u64, algorithm: Algorithm, digits: u8) -> u64 {
    let msg = counter.to_be_bytes();
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail here.
    let mac: Zeroizing<Vec<u8>> = Zeroizing::new(match algorithm {
        Algorithm::Sha1 => mac::<Hmac<sha1::Sha1>>(secret, &msg),
        Algorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(secret, &msg),
        Algorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(secret, &msg),
    });
    // Dynamic truncation: offset = low nibble of the last byte (RFC 4226 §5.4).
    let offset = usize::from(mac.last().copied().unwrap_or(0) & 0x0f);
    let mut word = [0u8; 4];
    if let Some(s) = mac.get(offset..offset + 4) {
        word.copy_from_slice(s);
    }
    let bin = u64::from(u32::from_be_bytes(word) & 0x7fff_ffff);
    zeroize::Zeroize::zeroize(&mut word);
    bin % 10u64.pow(u32::from(digits))
}

fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    match <M as KeyInit>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

/// A TOTP generator.
#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u8,
    period: u32,
    /// Issuer (service name), from the URI or entered by the user.
    pub issuer: Option<String>,
    /// Account name.
    pub account: Option<String>,
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

impl Totp {
    /// Checks the parameters and builds a generator.
    ///
    /// # Errors
    /// [`TotpError`] if a parameter is out of range.
    pub fn new(secret: &[u8], algorithm: Algorithm, digits: u8, period: u32) -> Result<Self, TotpError> {
        if !SECRET_LEN.contains(&secret.len()) {
            return Err(TotpError::SecretLength);
        }
        if !DIGITS.contains(&digits) {
            return Err(TotpError::Digits);
        }
        if !PERIOD.contains(&period) {
            return Err(TotpError::Period);
        }
        Ok(Self { secret: Zeroizing::new(secret.to_vec()), algorithm, digits, period, issuer: None, account: None })
    }

    /// Builds a generator from a Base32 secret with default parameters
    /// (SHA-1, 6 digits, 30 s), as authenticator apps do for typed secrets.
    ///
    /// # Errors
    /// [`UriError::Secret`] for bad Base32 or a bad length.
    pub fn from_base32(secret: &str) -> Result<Self, UriError> {
        let raw = base32::decode(secret, *SECRET_LEN.end()).map_err(|_| UriError::Secret)?;
        Self::new(&raw, Algorithm::Sha1, DEFAULT_DIGITS, DEFAULT_PERIOD).map_err(|_| UriError::Secret)
    }

    /// Parses an `otpauth://totp/...` URI. Untrusted input: never panics.
    ///
    /// # Errors
    /// [`UriError`].
    pub fn from_uri(uri: &str) -> Result<Self, UriError> {
        uri::parse(uri)
    }

    /// The `otpauth://` URI for this generator (contains the secret).
    #[must_use]
    pub fn to_uri(&self) -> Zeroizing<String> {
        uri::format(self)
    }

    /// The raw shared secret.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Hash algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Number of digits.
    #[must_use]
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// Period in seconds.
    #[must_use]
    pub fn period(&self) -> u32 {
        self.period
    }

    /// The time step for `unix_time` (RFC 6238 §4.2, `T0 = 0`).
    #[must_use]
    pub fn step(&self, unix_time: u64) -> u64 {
        unix_time / u64::from(self.period)
    }

    /// The code for `unix_time`, zero-padded to [`Self::digits`].
    #[must_use]
    pub fn generate(&self, unix_time: u64) -> Zeroizing<String> {
        self.code_for_step(self.step(unix_time))
    }

    /// The code for a time step (also the HOTP code for that counter).
    #[must_use]
    pub fn code_for_step(&self, step: u64) -> Zeroizing<String> {
        let v = hotp_value(&self.secret, step, self.algorithm, self.digits);
        Zeroizing::new(format!("{v:0width$}", width = usize::from(self.digits)))
    }

    /// Seconds until the code for `unix_time` changes (1..=period).
    #[must_use]
    pub fn remaining(&self, unix_time: u64) -> u32 {
        let p = u64::from(self.period);
        // `p - t % p` is in 1..=p, and p fits in u32.
        u32::try_from(p - unix_time % p).unwrap_or(self.period)
    }
}

/// An HOTP code (RFC 4226) for `counter`.
///
/// # Errors
/// [`TotpError`] for out-of-range parameters.
pub fn hotp(secret: &[u8], counter: u64, algorithm: Algorithm, digits: u8) -> Result<Zeroizing<String>, TotpError> {
    Ok(Totp::new(secret, algorithm, digits, DEFAULT_PERIOD)?.code_for_step(counter))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4226 Appendix D.
    #[test]
    fn rfc4226_hotp_vectors() {
        let secret = b"12345678901234567890";
        let expected =
            ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(hotp(secret, counter as u64, Algorithm::Sha1, 6).unwrap().as_str(), *want);
        }
    }

    /// RFC 6238 Appendix B (8 digits, 30 s).
    #[test]
    fn rfc6238_totp_vectors() {
        let sha1 = b"12345678901234567890".as_slice();
        let sha256 = b"12345678901234567890123456789012".as_slice();
        let sha512 = b"1234567890123456789012345678901234567890123456789012345678901234".as_slice();
        let table: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        let g1 = Totp::new(sha1, Algorithm::Sha1, 8, 30).unwrap();
        let g256 = Totp::new(sha256, Algorithm::Sha256, 8, 30).unwrap();
        let g512 = Totp::new(sha512, Algorithm::Sha512, 8, 30).unwrap();
        for (t, a, b, c) in table {
            assert_eq!(g1.generate(t).as_str(), a, "SHA1 at {t}");
            assert_eq!(g256.generate(t).as_str(), b, "SHA256 at {t}");
            assert_eq!(g512.generate(t).as_str(), c, "SHA512 at {t}");
        }
    }

    #[test]
    fn ten_digits_and_padding() {
        let g = Totp::new(b"12345678901234567890", Algorithm::Sha1, 10, 30).unwrap();
        let c = g.generate(59);
        assert_eq!(c.len(), 10);
        // 31-bit value, so 10 digits is the full truncated number.
        assert_eq!(c.as_str(), "1094287082");
    }

    #[test]
    fn parameter_limits() {
        assert_eq!(Totp::new(b"", Algorithm::Sha1, 6, 30), Err(TotpError::SecretLength));
        assert_eq!(Totp::new(&[0; 129], Algorithm::Sha1, 6, 30), Err(TotpError::SecretLength));
        assert_eq!(Totp::new(b"k", Algorithm::Sha1, 5, 30), Err(TotpError::Digits));
        assert_eq!(Totp::new(b"k", Algorithm::Sha1, 11, 30), Err(TotpError::Digits));
        assert_eq!(Totp::new(b"k", Algorithm::Sha1, 6, 0), Err(TotpError::Period));
        assert_eq!(Totp::new(b"k", Algorithm::Sha1, 6, 3601), Err(TotpError::Period));
        assert!(Totp::new(&[0; 128], Algorithm::Sha512, 10, 3600).is_ok());
    }

    #[test]
    fn remaining_and_extreme_times() {
        let g = Totp::new(b"k", Algorithm::Sha1, 6, 30).unwrap();
        assert_eq!(g.remaining(0), 30);
        assert_eq!(g.remaining(29), 1);
        assert_eq!(g.remaining(30), 30);
        assert_eq!(g.generate(u64::MAX).len(), 6);
    }

    #[test]
    fn debug_hides_the_secret() {
        let g = Totp::new(b"supersecretvalue", Algorithm::Sha1, 6, 30).unwrap();
        let d = format!("{g:?}");
        assert!(d.contains("REDACTED") && !d.contains("supersecret"));
    }
}
