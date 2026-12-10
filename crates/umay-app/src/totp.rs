//! TOTP glue between the vault model and `umay-totp`, shared by the CLI and
//! the desktop app. Pure: the caller passes the time.

use core::fmt;

use umay_sys::clock::{ClockSync, clock_sync};
use umay_totp::{Algorithm, Totp};
use umay_vault::model::{Extra, Item, KindBody, SecretBytes, SecretText, TotpAlgorithm, TotpParams};
use zeroize::Zeroizing;

use crate::error::AppError;

/// A device clock this far behind the newest timestamp in the vault is
/// reported. Other devices' clocks can be off too, so this is only a warning.
const BEHIND_TOLERANCE_SECS: i64 = 300;

/// A code and its timing. `Debug` hides the code.
pub struct TotpCode {
    /// The code (zeroized on drop).
    pub code: Zeroizing<String>,
    /// Seconds the code stays valid.
    pub seconds_left: u32,
    /// The step length in seconds.
    pub period: u32,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"<redacted>")
            .field("seconds_left", &self.seconds_left)
            .field("period", &self.period)
            .finish()
    }
}

/// Why TOTP codes may be wrong because of the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockWarning {
    /// The OS says the clock is not synchronized.
    Unsynchronized,
    /// The clock is behind the newest vault timestamp by about this many minutes.
    Behind {
        /// Rounded minutes.
        minutes: i64,
    },
}

/// A generator for stored parameters. The model already enforces the same
/// limits, so this only fails on a vault written by a buggy client.
///
/// # Errors
/// [`AppError::Totp`] when `umay-totp` rejects the parameters.
pub fn generator(p: &TotpParams) -> Result<Totp, AppError> {
    let algorithm = match p.algorithm.unwrap_or_default() {
        TotpAlgorithm::Sha1 => Algorithm::Sha1,
        TotpAlgorithm::Sha256 => Algorithm::Sha256,
        TotpAlgorithm::Sha512 => Algorithm::Sha512,
    };
    let mut t = Totp::new(
        p.secret.expose(),
        algorithm,
        p.digits.unwrap_or(umay_totp::DEFAULT_DIGITS),
        p.period.unwrap_or(umay_totp::DEFAULT_PERIOD),
    )
    .map_err(|e| AppError::Totp(e.to_string()))?;
    t.issuer = p.issuer.as_ref().map(|s| s.expose().to_owned());
    t.account = p.account.as_ref().map(|s| s.expose().to_owned());
    Ok(t)
}

fn to_model(t: &Totp) -> TotpParams {
    let algorithm = match t.algorithm() {
        Algorithm::Sha1 => None,
        Algorithm::Sha256 => Some(TotpAlgorithm::Sha256),
        Algorithm::Sha512 => Some(TotpAlgorithm::Sha512),
    };
    TotpParams {
        secret: SecretBytes::new(t.secret().to_vec()),
        algorithm,
        digits: (t.digits() != umay_totp::DEFAULT_DIGITS).then_some(t.digits()),
        period: (t.period() != umay_totp::DEFAULT_PERIOD).then_some(t.period()),
        issuer: t.issuer.as_deref().map(SecretText::new),
        account: t.account.as_deref().map(SecretText::new),
        extra: Extra::new(),
    }
}

/// Parses a Base32 secret or an `otpauth://` URI (surrounding whitespace is
/// ignored; the scheme is case-insensitive).
///
/// # Errors
/// [`AppError::Totp`] with the `umay-totp` error text when the input is not
/// a valid secret or URI.
pub fn parse(input: &str) -> Result<TotpParams, AppError> {
    let input = input.trim();
    let t = if input.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
        Totp::from_uri(input)
    } else {
        Totp::from_base32(input)
    }
    .map_err(|e| AppError::Totp(e.to_string()))?;
    Ok(to_model(&t))
}

/// The TOTP parameters of a login or TOTP item.
#[must_use]
pub fn params_of(item: &Item) -> Option<&TotpParams> {
    match &item.data.body {
        Some(KindBody::Login(l)) => l.totp.as_ref(),
        Some(KindBody::Totp(t)) => Some(&t.params),
        _ => None,
    }
}

/// The code at Unix time `unix`.
///
/// # Errors
/// [`AppError::Totp`] when the stored parameters are unusable.
pub fn code_at(p: &TotpParams, unix: u64) -> Result<TotpCode, AppError> {
    let g = generator(p)?;
    Ok(TotpCode { code: g.generate(unix), seconds_left: g.remaining(unix), period: g.period() })
}

/// Seconds the local clock is behind `latest`, if more than the tolerance.
fn behind_by(now: i64, latest: i64) -> Option<i64> {
    let d = latest.saturating_sub(now);
    (d > BEHIND_TOLERANCE_SECS).then_some(d)
}

/// Reasons TOTP codes are likely wrong because of the clock: the OS says it is
/// not synchronized, or the vault holds timestamps from the future.
#[must_use]
pub fn clock_warnings(now: i64, latest_change: i64) -> Vec<ClockWarning> {
    let mut w = Vec::new();
    if clock_sync() == ClockSync::Unsynchronized {
        w.push(ClockWarning::Unsynchronized);
    }
    if let Some(d) = behind_by(now, latest_change) {
        w.push(ClockWarning::Behind { minutes: (d + 30) / 60 });
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use umay_vault::model::{ItemData, ItemKind, ItemState, Login, Note, TotpItem};

    fn params(digits: u8) -> TotpParams {
        TotpParams {
            secret: SecretBytes::new(b"12345678901234567890".to_vec()),
            algorithm: Some(TotpAlgorithm::Sha1),
            digits: Some(digits),
            period: None,
            issuer: None,
            account: None,
            extra: Extra::new(),
        }
    }

    #[test]
    fn parse_base32_and_uri() {
        let p = parse("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(p.secret.expose(), b"Hello!\xde\xad\xbe\xef");
        let p = parse("otpauth://totp/Ex:al?secret=JBSWY3DPEHPK3PXP&issuer=Ex&digits=8").unwrap();
        assert_eq!(p.issuer.as_ref().map(|s| s.expose().to_owned()).as_deref(), Some("Ex"));
        assert_eq!(p.digits, Some(8));
        assert!(parse("OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP").is_ok());
        assert!(parse("  JBSWY3DPEHPK3PXP\n").is_ok());
        assert!(matches!(parse("not base32!"), Err(AppError::Totp(_))));
    }

    #[test]
    fn behind_only_beyond_tolerance() {
        assert_eq!(behind_by(1000, 1000), None);
        assert_eq!(behind_by(1000, 1000 + BEHIND_TOLERANCE_SECS), None);
        assert_eq!(behind_by(1000, 1001 + BEHIND_TOLERANCE_SECS), Some(301));
        // A clock ahead of the vault is not detectable offline.
        assert_eq!(behind_by(10_000, 1000), None);
        assert_eq!(behind_by(i64::MIN, i64::MAX), Some(i64::MAX));
    }

    #[test]
    fn code_at_rfc6238_vector() {
        let c = code_at(&params(8), 59).unwrap();
        assert_eq!(c.code.as_str(), "94287082");
        assert_eq!((c.seconds_left, c.period), (1, 30));
        assert!(!format!("{c:?}").contains("94287082"));
    }

    #[test]
    fn behind_warning_rounds_minutes() {
        let w = clock_warnings(0, 301);
        assert!(w.contains(&ClockWarning::Behind { minutes: 5 }));
        assert!(!clock_warnings(0, 300).iter().any(|w| matches!(w, ClockWarning::Behind { .. })));
    }

    fn item(body: KindBody, kind: ItemKind) -> Item {
        Item {
            kind,
            rev_id: [0; 16],
            ancestors: Vec::new(),
            created_at: 0,
            modified_at: 0,
            state: ItemState::Active,
            trashed_at: None,
            data: ItemData { body: Some(body), ..ItemData::default() },
            history: Vec::new(),
            conflict_of: None,
            last_device: None,
            extra: Extra::new(),
        }
    }

    #[test]
    fn params_of_login_and_totp_only() {
        let login = Login { totp: Some(params(6)), ..Login::default() };
        assert!(params_of(&item(KindBody::Login(login), ItemKind::Login)).is_some());
        let bare = Login::default();
        assert!(params_of(&item(KindBody::Login(bare), ItemKind::Login)).is_none());
        let t = TotpItem { params: params(6), notes: None, extra: Extra::new() };
        assert!(params_of(&item(KindBody::Totp(t), ItemKind::Totp)).is_some());
        assert!(params_of(&item(KindBody::Note(Note::default()), ItemKind::Note)).is_none());
    }
}
