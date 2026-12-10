//! The 128-bit Secret Key and its text encoding, `VAULT_FORMAT.md` §12.2.
//!
//! ```text
//! U1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC
//! ```
//!
//! 26 Crockford Base32 characters encode the key as a 130-bit big-endian number
//! whose top 2 bits are zero, followed by 2 check characters (the first 10 bits
//! of `SHA-256("umay/v1/secret-key-check" || 0x00 || SK)`).

use core::fmt;

use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::{SecretKeyError, ct_eq, hash, labels, rng};

/// Secret Key length in bytes.
pub const SECRET_KEY_LEN: usize = 16;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const KEY_CHARS: usize = 26;
const CHECK_CHARS: usize = 2;
const PREFIX: &str = "U1";
const QR_PREFIX: &str = "umay-sk:1:";
/// Group sizes of the 26 key characters in the display form.
const GROUPS: [usize; 5] = [6, 5, 5, 5, 5];
/// No valid input is longer than this, even with generous spacing.
const MAX_INPUT_LEN: usize = 128;
/// `U1-` + 26 + 5 hyphens + 2 check characters.
const DISPLAY_LEN: usize = 3 + KEY_CHARS + GROUPS.len() + CHECK_CHARS;

/// The Secret Key (`SK`). Zeroized on drop, never printed.
pub struct SecretKey(SecretBox<[u8; SECRET_KEY_LEN]>);

impl SecretKey {
    /// Generates a new random Secret Key.
    ///
    /// # Errors
    /// [`crate::CryptoError::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self, crate::CryptoError> {
        let mut res = Ok(());
        let key = SecretBox::init_with_mut(|b: &mut [u8; SECRET_KEY_LEN]| res = rng::fill(b));
        res.map(|()| Self(key))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        self.0.expose_secret()
    }

    /// Display form for the Recovery Kit: `U1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC`.
    #[must_use]
    pub fn to_display_string(&self) -> SecretString {
        let symbols = Zeroizing::new(self.symbols());
        let mut s = String::with_capacity(DISPLAY_LEN);
        s.push_str(PREFIX);
        let mut start = 0;
        for g in GROUPS {
            s.push('-');
            for &sym in symbols.get(start..start + g).unwrap_or_default() {
                s.push(char::from(alphabet(sym)));
            }
            start += g;
        }
        s.push('-');
        for &sym in symbols.get(KEY_CHARS..).unwrap_or_default() {
            s.push(char::from(alphabet(sym)));
        }
        SecretString::from(s)
    }

    /// Enrolment QR payload: `umay-sk:1:<26 chars><2 check chars>`.
    #[must_use]
    pub fn to_qr_payload(&self) -> SecretString {
        let symbols = Zeroizing::new(self.symbols());
        let mut s = String::with_capacity(QR_PREFIX.len() + KEY_CHARS + CHECK_CHARS);
        s.push_str(QR_PREFIX);
        for &sym in symbols.iter() {
            s.push(char::from(alphabet(sym)));
        }
        SecretString::from(s)
    }

    /// Parses a typed Secret Key.
    ///
    /// Case-insensitive; hyphens and spaces are ignored; `I`/`L` read as `1` and
    /// `O` as `0`. The `U1` prefix is optional.
    ///
    /// # Errors
    /// [`SecretKeyError`] describing what is wrong. The error never contains
    /// any part of the input.
    pub fn parse(input: &str) -> Result<Self, SecretKeyError> {
        if input.len() > MAX_INPUT_LEN {
            return Err(SecretKeyError::TooLong);
        }
        let mut chars: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(MAX_INPUT_LEN));
        for c in input.bytes() {
            match c {
                b'-' | b' ' => {}
                b'i' | b'I' | b'l' | b'L' => chars.push(b'1'),
                b'o' | b'O' => chars.push(b'0'),
                c if c.is_ascii_alphanumeric() => chars.push(c.to_ascii_uppercase()),
                _ => return Err(SecretKeyError::InvalidCharacter),
            }
        }
        let body = chars.strip_prefix(PREFIX.as_bytes()).unwrap_or(&chars);
        Self::decode(body)
    }

    /// Parses an enrolment QR payload (strict: no spacing, upper case).
    ///
    /// # Errors
    /// [`SecretKeyError`] describing what is wrong.
    pub fn parse_qr_payload(payload: &str) -> Result<Self, SecretKeyError> {
        if payload.len() > MAX_INPUT_LEN {
            return Err(SecretKeyError::TooLong);
        }
        let body = payload.strip_prefix(QR_PREFIX).ok_or(SecretKeyError::BadPrefix)?;
        Self::decode(body.as_bytes())
    }

    /// Decodes exactly 28 upper-case alphabet characters.
    fn decode(body: &[u8]) -> Result<Self, SecretKeyError> {
        if body.len() != KEY_CHARS + CHECK_CHARS {
            return Err(SecretKeyError::WrongLength);
        }
        let mut symbols = Zeroizing::new([0u8; KEY_CHARS + CHECK_CHARS]);
        for (dst, &c) in symbols.iter_mut().zip(body) {
            *dst = symbol(c).ok_or(SecretKeyError::InvalidCharacter)?;
        }
        // 26 symbols = 130 bits; the top 2 bits (in the first symbol) must be zero.
        if symbols[0] >= 8 {
            return Err(SecretKeyError::NonZeroPadding);
        }
        let mut v: u128 = 0;
        for &s in symbols.iter().take(KEY_CHARS) {
            v = (v << 5) | u128::from(s);
        }
        let key = Self(SecretBox::new(Box::new(v.to_be_bytes())));
        v.zeroize();
        if !ct_eq(&key.check_symbols(), &symbols[KEY_CHARS..]) {
            return Err(SecretKeyError::Checksum);
        }
        Ok(key)
    }

    /// The 26 key symbols followed by the 2 check symbols (values 0..32).
    fn symbols(&self) -> [u8; KEY_CHARS + CHECK_CHARS] {
        let mut v = u128::from_be_bytes(*self.as_bytes());
        let mut out = [0u8; KEY_CHARS + CHECK_CHARS];
        for (i, dst) in out.iter_mut().take(KEY_CHARS).enumerate() {
            let shift = 5 * (KEY_CHARS - 1 - i);
            // Masked to 5 bits, so the cast is lossless.
            *dst = ((v >> shift) & 0x1f) as u8;
        }
        v.zeroize();
        let check = self.check_symbols();
        out[KEY_CHARS..].copy_from_slice(&check);
        out
    }

    fn check_symbols(&self) -> [u8; CHECK_CHARS] {
        let h = hash::labeled_sha256(labels::SECRET_KEY_CHECK, &[self.as_bytes()]);
        [h[0] >> 3, ((h[0] & 0x07) << 2) | (h[1] >> 6)]
    }
}

fn alphabet(sym: u8) -> u8 {
    ALPHABET.get(usize::from(sym & 0x1f)).copied().unwrap_or(b'0')
}

fn symbol(c: u8) -> Option<u8> {
    // Linear scan over 32 bytes; position is the symbol value.
    ALPHABET.iter().position(|&a| a == c).and_then(|p| u8::try_from(p).ok())
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Test-vector helpers, only with the `insecure-test-kdf` feature.
#[cfg(any(test, feature = "insecure-test-kdf"))]
impl SecretKey {
    /// A Secret Key with known bytes.
    #[doc(hidden)]
    #[must_use]
    pub fn insecure_from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Self {
        Self(SecretBox::new(Box::new(*bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key(bytes: [u8; 16]) -> SecretKey {
        SecretKey::insecure_from_bytes(&bytes)
    }

    #[test]
    fn display_shape() {
        let s = key([0xab; 16]).to_display_string();
        let s = s.expose_secret();
        assert_eq!(s.len(), DISPLAY_LEN);
        let parts: Vec<&str> = s.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), [2, 6, 5, 5, 5, 5, 2]);
        assert_eq!(parts[0], "U1");
    }

    #[test]
    fn all_zero_and_all_ones() {
        for b in [[0u8; 16], [0xff; 16]] {
            let k = key(b);
            let back = SecretKey::parse(k.to_display_string().expose_secret()).unwrap();
            assert_eq!(back.as_bytes(), &b);
        }
        // All ones: the first symbol holds 2 zero padding bits + 3 key bits = 0b00111 = '7'.
        assert!(key([0xff; 16]).to_display_string().expose_secret().starts_with("U1-7ZZZZZ"));
        assert!(key([0; 16]).to_display_string().expose_secret().starts_with("U1-000000"));
    }

    #[test]
    fn rejects_nonzero_padding() {
        let mut s = key([0; 16]).to_qr_payload().expose_secret().to_owned();
        s.replace_range(QR_PREFIX.len()..=QR_PREFIX.len(), "8");
        assert_eq!(SecretKey::parse_qr_payload(&s).unwrap_err(), SecretKeyError::NonZeroPadding);
    }

    #[test]
    fn detects_single_typo() {
        let k = key(*b"0123456789abcdef");
        let good = k.to_display_string().expose_secret().to_owned();
        // Change one key character (position 4 is inside the first group).
        let mut bad = good.clone().into_bytes();
        bad[4] = if bad[4] == b'A' { b'B' } else { b'A' };
        let bad = String::from_utf8(bad).unwrap();
        assert_eq!(SecretKey::parse(&bad).unwrap_err(), SecretKeyError::Checksum);
    }

    #[test]
    fn lenient_input() {
        let k = key(*b"0123456789abcdef");
        let good = k.to_display_string().expose_secret().to_owned();
        let sloppy = good.to_lowercase().replace('-', " ").replace('1', "l").replace('0', "o");
        assert_eq!(SecretKey::parse(&sloppy).unwrap().as_bytes(), k.as_bytes());
        let no_prefix = good.trim_start_matches("U1-");
        assert_eq!(SecretKey::parse(no_prefix).unwrap().as_bytes(), k.as_bytes());
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(SecretKey::parse("U1-ÜÜ").unwrap_err(), SecretKeyError::InvalidCharacter);
        assert_eq!(SecretKey::parse("U1-ABC").unwrap_err(), SecretKeyError::WrongLength);
        assert_eq!(SecretKey::parse(&"A".repeat(200)).unwrap_err(), SecretKeyError::TooLong);
        assert_eq!(SecretKey::parse_qr_payload("umay-sk:2:x").unwrap_err(), SecretKeyError::BadPrefix);
        // 'U' is not in the alphabet.
        assert_eq!(SecretKey::parse(&"U".repeat(28)).unwrap_err(), SecretKeyError::InvalidCharacter);
    }

    #[test]
    fn debug_redacted() {
        assert_eq!(format!("{:?}", key([7; 16])), "SecretKey([REDACTED])");
    }

    proptest! {
        #[test]
        fn roundtrip(bytes in any::<[u8; 16]>()) {
            let k = key(bytes);
            let d = SecretKey::parse(k.to_display_string().expose_secret()).unwrap();
            prop_assert_eq!(d.as_bytes(), &bytes);
            let q = SecretKey::parse_qr_payload(k.to_qr_payload().expose_secret()).unwrap();
            prop_assert_eq!(q.as_bytes(), &bytes);
        }

        #[test]
        fn parse_never_panics(s in ".{0,200}") {
            let _ = SecretKey::parse(&s);
            let _ = SecretKey::parse_qr_payload(&s);
        }
    }
}
