//! The master password: the strength rule for a new one, and changing it.

use std::time::Duration;

use umay_crypto::{MasterPassword, SlotType, calibrate};
use umay_gen::Strength;
use umay_vault::VaultError;
use umay_vault::session::{Notices, OpenVault};

use crate::{AppError, Context};

/// Minimum `zxcvbn` score (0..=4) for a new master password.
///
/// The Secret Key protects a stolen vault file on its own; the master
/// password is what stands between an attacker who also has the Secret Key
/// (a lost Recovery Kit, a compromised device) and the vault.
pub const MIN_MASTER_SCORE: u8 = 3;

/// Minimum `zxcvbn` score for an encrypted backup password: a backup has no
/// Secret Key, so the password alone protects it (`THREAT_MODEL.md` I3).
pub const MIN_BACKUP_SCORE: u8 = 4;

/// Key derivation time targeted when a password is set on this device.
pub const KDF_TARGET: Duration = Duration::from_secs(1);

/// Checks `password` against `min_score`, with "umay" and `hints` (vault
/// name, alias) as words an attacker tries first.
///
/// # Errors
/// The estimate when the score is too low, `None` when the estimator failed
/// (the password is then refused too).
#[allow(clippy::result_large_err)] // called once per typed password; the estimate is the error's content
pub fn check_password_strength(password: &str, hints: &[&str], min_score: u8) -> Result<(), Option<Strength>> {
    let mut words = vec!["umay"];
    words.extend_from_slice(hints);
    match umay_gen::estimate(password, &words) {
        Some(st) if st.score >= min_score => Ok(()),
        other => Err(other),
    }
}

/// The rule for a new master password: [`check_password_strength`] with
/// [`MIN_MASTER_SCORE`].
///
/// # Errors
/// The estimate when the password is too weak. When the estimator failed
/// the password is refused with score 0 and no feedback.
#[allow(clippy::result_large_err)] // called once per typed password; the estimate is the error's content
pub fn check_new_master_password(password: &str, hints: &[&str]) -> Result<(), Strength> {
    check_new(password, hints, MIN_MASTER_SCORE)
}

/// The rule for a new backup password: [`check_password_strength`] with
/// [`MIN_BACKUP_SCORE`].
///
/// # Errors
/// As [`check_new_master_password`].
#[allow(clippy::result_large_err)] // called once per typed password; the estimate is the error's content
pub fn check_new_backup_password(password: &str, hints: &[&str]) -> Result<(), Strength> {
    check_new(password, hints, MIN_BACKUP_SCORE)
}

#[allow(clippy::result_large_err)] // see `check_new_master_password`
fn check_new(password: &str, hints: &[&str], min_score: u8) -> Result<(), Strength> {
    check_password_strength(password, hints, min_score).map_err(|e| {
        e.unwrap_or_else(|| Strength {
            score: 0,
            guesses_log10: 0.0,
            offline_slow: String::new(),
            warning: None,
            suggestions: Vec::new(),
            warning_code: None,
            suggestion_codes: Vec::new(),
            truncated: false,
        })
    })
}

/// Changes the master password of an opened vault and saves it.
///
/// Calibrates the key derivation for this device ([`KDF_TARGET`]); only the
/// Vault Key is re-wrapped, items are not re-encrypted, so an agent that
/// holds the vault keeps its session. The caller checks the new password
/// with [`check_new_master_password`] first.
///
/// # Errors
/// [`AppError::NoProfile`], [`AppError::SecretKeyMissing`],
/// [`AppError::Vault`] (calibration, re-wrap), [`AppError::Session`] (save;
/// the file on disk is then unchanged).
pub fn change_password(
    ctx: &Context,
    open: &mut OpenVault,
    new: &MasterPassword,
    now: i64,
) -> Result<Notices, AppError> {
    let profile = Context::require_profile(&ctx.state()?)?;
    let (sk, _) = ctx.load_secret_key(&profile)?;
    let params = calibrate(SlotType::PasswordAndSecretKey, KDF_TARGET).map_err(VaultError::Crypto)?;
    open.vault.change_password(new, &sk, params)?;
    Ok(open.save(&ctx.dir, now)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PASSWORD, fixture, open, pw};
    use umay_vault::session::SessionError;

    #[test]
    fn rule_matches_cli() {
        let weak = check_new_master_password("qwerty12", &[]).unwrap_err();
        assert!(weak.score < MIN_MASTER_SCORE, "{}", weak.score);
        check_new_master_password("a whole new passphrase", &[]).unwrap();
        // "umay" and the hints are words an attacker tries first.
        assert!(check_new_master_password("umay2026", &[]).is_err());
        assert!(check_new_master_password("personal1", &["personal"]).is_err());
    }

    #[test]
    fn backup_rule_is_stricter_than_master() {
        let p = "kettle42brick";
        assert_eq!(umay_gen::estimate(p, &["umay"]).unwrap().score, 3);
        check_new_master_password(p, &[]).unwrap();
        let e = check_new_backup_password(p, &[]).unwrap_err();
        assert!(e.score < MIN_BACKUP_SCORE);
        check_new_backup_password("a long backup passphrase nobody guesses", &[]).unwrap();
    }

    #[test]
    fn strength_rule_takes_any_threshold() {
        assert!(check_password_strength("a whole new passphrase", &[], 3).is_ok());
        let e = check_password_strength("qwerty12", &[], 3).unwrap_err();
        assert!(e.is_some_and(|s| s.score < 3));
    }

    #[test]
    fn change_password_rewraps_and_keeps_items() {
        let f = fixture("passwd", &[("Site", "pw-1")]);
        let mut s = open(&f, PASSWORD);
        let ids: Vec<_> = s.vault.items().map(|(id, _)| id).collect();
        change_password(&f.ctx, &mut s, &pw("a whole new passphrase"), 300).unwrap();
        let e = crate::direct::open(&f.ctx, &f.known(), &pw(PASSWORD)).unwrap_err();
        assert!(matches!(e, AppError::Session(SessionError::Open(_))), "{e:?}");
        let s = open(&f, "a whole new passphrase");
        assert_eq!(s.vault.items().map(|(id, _)| id).collect::<Vec<_>>(), ids);
    }
}
