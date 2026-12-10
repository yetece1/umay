//! The `otpauth://` key URI format (as defined by Google Authenticator and
//! followed by most apps):
//!
//! ```text
//! otpauth://totp/[Issuer:]Account?secret=BASE32[&issuer=..][&algorithm=SHA1|SHA256|SHA512]
//!                                 [&digits=6..10][&period=1..3600]
//! ```
//!
//! Untrusted input (QR codes, pasted text, import files): bounded length, no
//! panics, strict percent-decoding into UTF-8 without control characters.
//! Unknown parameters are ignored, as apps do; a repeated known parameter is
//! an error, so two parsers cannot disagree about which one counts.
//! `hotp` URIs are rejected: the vault stores no counter.

use core::fmt;
use std::fmt::Write as _;

use zeroize::Zeroizing;

use crate::{Algorithm, DEFAULT_DIGITS, DEFAULT_PERIOD, SECRET_LEN, Totp, base32};

/// Longest accepted URI in bytes.
pub const MAX_URI: usize = 4096;
/// Longest issuer or account name in bytes after decoding.
pub const MAX_NAME: usize = 256;

/// Why a URI was rejected. Carries no input data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UriError {
    /// Longer than [`MAX_URI`].
    TooLong,
    /// Not an `otpauth://` URI.
    NotOtpauth,
    /// `otpauth://hotp` (counter-based codes are not supported).
    Hotp,
    /// Missing, invalid Base32, or a bad length.
    Secret,
    /// Bad `algorithm`, `digits` or `period`.
    Parameter(&'static str),
    /// Bad percent-encoding, invalid UTF-8, control characters, or a name too long.
    Encoding,
    /// A known parameter appears twice.
    Duplicate(&'static str),
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("the otpauth URI is too long"),
            Self::NotOtpauth => f.write_str("not an otpauth://totp/ URI"),
            Self::Hotp => f.write_str("counter-based (HOTP) codes are not supported"),
            Self::Secret => f.write_str("the TOTP secret is missing or not valid Base32 (1 to 128 bytes)"),
            Self::Parameter(p) => write!(f, "invalid TOTP parameter \"{p}\""),
            Self::Encoding => f.write_str("the otpauth URI is badly encoded"),
            Self::Duplicate(p) => write!(f, "the otpauth URI repeats \"{p}\""),
        }
    }
}

impl std::error::Error for UriError {}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `s`; in query values `+` means a space.
fn decode(s: &str, plus_is_space: bool) -> Result<Zeroizing<String>, UriError> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                let hi = b.get(i + 1).copied().and_then(hex_val).ok_or(UriError::Encoding)?;
                let lo = b.get(i + 2).copied().and_then(hex_val).ok_or(UriError::Encoding)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    let text = String::from_utf8(core::mem::take(&mut *out)).map_err(|_| UriError::Encoding)?;
    let text = Zeroizing::new(text);
    if text.chars().any(char::is_control) {
        return Err(UriError::Encoding);
    }
    Ok(text)
}

fn name(s: &str) -> Result<Option<String>, UriError> {
    let t = s.trim();
    if t.len() > MAX_NAME {
        return Err(UriError::Encoding);
    }
    Ok(if t.is_empty() { None } else { Some(t.to_owned()) })
}

fn set_once<T>(slot: &mut Option<T>, v: T, what: &'static str) -> Result<(), UriError> {
    if slot.is_some() {
        return Err(UriError::Duplicate(what));
    }
    *slot = Some(v);
    Ok(())
}

pub(crate) fn parse(uri: &str) -> Result<Totp, UriError> {
    if uri.len() > MAX_URI {
        return Err(UriError::TooLong);
    }
    let uri = uri.trim();
    let rest = uri
        .get(..10)
        .filter(|p| p.eq_ignore_ascii_case("otpauth://"))
        .and_then(|_| uri.get(10..))
        .ok_or(UriError::NotOtpauth)?;
    let (kind, rest) = rest.split_once('/').ok_or(UriError::NotOtpauth)?;
    if kind.eq_ignore_ascii_case("hotp") {
        return Err(UriError::Hotp);
    }
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(UriError::NotOtpauth);
    }
    // A fragment is not part of the key URI format; drop it.
    let rest = rest.split_once('#').map_or(rest, |(a, _)| a);
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));

    let label = decode(label, false)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (name(i)?, name(a)?),
        None => (None, name(&label)?),
    };

    let mut secret = None;
    let mut issuer = None;
    let mut algorithm = None;
    let mut digits = None;
    let mut period = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = k.to_ascii_lowercase();
        match k.as_str() {
            "secret" => {
                let v = decode(v, true)?;
                let raw = base32::decode(&v, *SECRET_LEN.end()).map_err(|_| UriError::Secret)?;
                set_once(&mut secret, raw, "secret")?;
            }
            "issuer" => set_once(&mut issuer, name(&decode(v, true)?)?, "issuer")?,
            "algorithm" => {
                let a = match decode(v, true)?.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(UriError::Parameter("algorithm")),
                };
                set_once(&mut algorithm, a, "algorithm")?;
            }
            "digits" => {
                let d: u8 = v.parse().map_err(|_| UriError::Parameter("digits"))?;
                set_once(&mut digits, d, "digits")?;
            }
            "period" => {
                let p: u32 = v.parse().map_err(|_| UriError::Parameter("period"))?;
                set_once(&mut period, p, "period")?;
            }
            _ => {}
        }
    }
    let secret = secret.ok_or(UriError::Secret)?;
    let mut t = Totp::new(
        &secret,
        algorithm.unwrap_or_default(),
        digits.unwrap_or(DEFAULT_DIGITS),
        period.unwrap_or(DEFAULT_PERIOD),
    )
    .map_err(|e| match e {
        crate::TotpError::Digits => UriError::Parameter("digits"),
        crate::TotpError::Period => UriError::Parameter("period"),
        _ => UriError::Secret,
    })?;
    // The `issuer` parameter wins over the label prefix (key URI format).
    t.issuer = issuer.flatten().or(label_issuer);
    t.account = account;
    Ok(t)
}

/// Percent-encodes everything but unreserved characters (RFC 3986 §2.3).
fn encode(s: &str, out: &mut String) {
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

pub(crate) fn format(t: &Totp) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::from("otpauth://totp/"));
    // The label is always `prefix:account`, so a colon inside the account
    // cannot be mistaken for the separator. An issuer that itself contains a
    // colon is carried only by the `issuer` parameter.
    if let Some(i) = t.issuer.as_deref().filter(|i| !i.contains(':')) {
        encode(i, &mut s);
    }
    s.push(':');
    if let Some(a) = &t.account {
        encode(a, &mut s);
    }
    s.push_str("?secret=");
    s.push_str(&base32::encode(t.secret()));
    if let Some(i) = &t.issuer {
        s.push_str("&issuer=");
        encode(i, &mut s);
    }
    let _ = write!(s, "&algorithm={}&digits={}&period={}", t.algorithm().name(), t.digits(), t.period());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_example() {
        let t =
            Totp::from_uri("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example").unwrap();
        assert_eq!(t.secret(), b"Hello!\xde\xad\xbe\xef");
        assert_eq!((t.algorithm(), t.digits(), t.period()), (Algorithm::Sha1, 6, 30));
        assert_eq!(t.issuer.as_deref(), Some("Example"));
        assert_eq!(t.account.as_deref(), Some("alice@google.com"));
    }

    #[test]
    fn encoded_labels_and_parameters() {
        let t = Totp::from_uri(
            "OTPAUTH://TOTP/ACME%20Co%3A%20john.doe%40email.com?secret=jbswy3dpehpk3pxp&issuer=ACME+Co\
             &algorithm=sha256&digits=8&period=60&image=https%3A%2F%2Fx",
        )
        .unwrap();
        assert_eq!(t.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(t.account.as_deref(), Some("john.doe@email.com"));
        assert_eq!((t.algorithm(), t.digits(), t.period()), (Algorithm::Sha256, 8, 60));
    }

    #[test]
    fn issuer_parameter_wins_and_label_alone_works() {
        let t = Totp::from_uri("otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New").unwrap();
        assert_eq!(t.issuer.as_deref(), Some("New"));
        let t = Totp::from_uri("otpauth://totp/me?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!((t.issuer.as_deref(), t.account.as_deref()), (None, Some("me")));
    }

    #[test]
    fn rejections() {
        let cases: [(&str, UriError); 12] = [
            ("https://totp/x?secret=JBSWY3DPEHPK3PXP", UriError::NotOtpauth),
            ("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1", UriError::Hotp),
            ("otpauth://totp/x", UriError::Secret),
            ("otpauth://totp/x?secret=", UriError::Secret),
            ("otpauth://totp/x?secret=111", UriError::Secret),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5", UriError::Parameter("digits")),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=abc", UriError::Parameter("digits")),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0", UriError::Parameter("period")),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", UriError::Parameter("algorithm")),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DP", UriError::Duplicate("secret")),
            ("otpauth://totp/a%ZZ?secret=JBSWY3DPEHPK3PXP", UriError::Encoding),
            ("otpauth://totp/a%0A?secret=JBSWY3DPEHPK3PXP", UriError::Encoding),
        ];
        for (u, e) in cases {
            assert_eq!(Totp::from_uri(u), Err(e), "{u}");
        }
        assert_eq!(Totp::from_uri(&"a".repeat(MAX_URI + 1)), Err(UriError::TooLong));
        assert_eq!(Totp::from_uri("otpauth://totp/%FF?secret=JBSWY3DPEHPK3PXP"), Err(UriError::Encoding));
    }

    #[test]
    fn format_round_trips() {
        let mut t = Totp::new(b"\x00\x01binary\xff", Algorithm::Sha512, 8, 45).unwrap();
        t.issuer = Some("Big Corp: Ünïcode & co".into());
        t.account = Some("user+tag@example.com".into());
        let back = Totp::from_uri(&t.to_uri()).unwrap();
        assert_eq!(back, t);
    }
}
