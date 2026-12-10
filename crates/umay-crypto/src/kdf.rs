//! Argon2id password stretching and KEK derivation, `VAULT_FORMAT.md` §4.2 and §5.

use core::fmt;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::keys::Kek;
use crate::{CryptoError, ID_LEN, MasterPassword, SecretKey};

/// Argon2id salt length.
pub const SALT_LEN: usize = 32;

/// Key slot type (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlotType {
    /// Password + Secret Key (vaults).
    PasswordAndSecretKey,
    /// Password only (encrypted backup files only).
    PasswordOnly,
}

impl SlotType {
    /// Wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::PasswordAndSecretKey => 1,
            Self::PasswordOnly => 2,
        }
    }

    /// Parses the wire value.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PasswordAndSecretKey),
            2 => Some(Self::PasswordOnly),
            _ => None,
        }
    }
}

/// Inclusive bounds for Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimits {
    /// Memory in KiB, minimum.
    pub m_min: u32,
    /// Memory in KiB, maximum.
    pub m_max: u32,
    /// Iterations, minimum.
    pub t_min: u32,
    /// Iterations, maximum.
    pub t_max: u32,
    /// Lanes, minimum.
    pub p_min: u32,
    /// Lanes, maximum.
    pub p_max: u32,
}

impl KdfLimits {
    /// Floor and ceiling for a slot type (§5). Lowered with `insecure-test-kdf`.
    #[must_use]
    pub const fn for_slot(slot: SlotType) -> Self {
        if cfg!(feature = "insecure-test-kdf") {
            return Self { m_min: 8, m_max: 4_194_304, t_min: 1, t_max: 64, p_min: 1, p_max: 16 };
        }
        match slot {
            SlotType::PasswordAndSecretKey => {
                Self { m_min: 65_536, m_max: 4_194_304, t_min: 3, t_max: 64, p_min: 1, p_max: 16 }
            }
            SlotType::PasswordOnly => {
                Self { m_min: 262_144, m_max: 4_194_304, t_min: 4, t_max: 64, p_min: 1, p_max: 16 }
            }
        }
    }
}

/// Argon2id cost parameters as stored in a key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// The portable default before calibration (§5): 256 MiB / 512 MiB,
    /// `p = 4`, and the lowest calibrated `t`.
    #[must_use]
    pub const fn default_for(slot: SlotType) -> Self {
        if cfg!(feature = "insecure-test-kdf") {
            return Self { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        }
        match slot {
            SlotType::PasswordAndSecretKey => Self { m_cost_kib: 262_144, t_cost: 3, p_cost: 4 },
            SlotType::PasswordOnly => Self { m_cost_kib: 524_288, t_cost: 4, p_cost: 4 },
        }
    }

    /// Checks floor and ceiling. Must be called (and is, by
    /// [`StretchedPassword::derive`]) before any memory is allocated.
    ///
    /// # Errors
    /// [`CryptoError::KdfParamsOutOfRange`].
    pub fn validate(&self, slot: SlotType) -> Result<(), CryptoError> {
        let l = KdfLimits::for_slot(slot);
        let ok = (l.m_min..=l.m_max).contains(&self.m_cost_kib)
            && (l.t_min..=l.t_max).contains(&self.t_cost)
            && (l.p_min..=l.p_max).contains(&self.p_cost)
            // Argon2 needs at least 8 KiB per lane.
            && u64::from(self.m_cost_kib) >= 8 * u64::from(self.p_cost);
        if ok { Ok(()) } else { Err(CryptoError::KdfParamsOutOfRange) }
    }
}

/// Calibrated `t` range per slot type (§5).
const fn calibration_range(slot: SlotType) -> (u32, u32) {
    if cfg!(feature = "insecure-test-kdf") {
        return (1, 2);
    }
    match slot {
        SlotType::PasswordAndSecretKey => (3, 8),
        SlotType::PasswordOnly => (4, 16),
    }
}

/// Calibrates `t` on this device so one derivation takes about `target`
/// (1 s is the spec default). Memory and lanes stay at the portable defaults.
///
/// Runs Argon2id once at the lowest `t` and scales linearly.
///
/// # Errors
/// [`CryptoError::OutOfMemory`] if the default memory cannot be allocated.
pub fn calibrate(slot: SlotType, target: Duration) -> Result<KdfParams, CryptoError> {
    let (t_lo, t_hi) = calibration_range(slot);
    let mut params = KdfParams::default_for(slot);
    params.t_cost = t_lo;
    let pw = MasterPassword::new("calibration").map_err(|_| CryptoError::Kdf)?;
    let start = Instant::now();
    StretchedPassword::derive(&pw, &[0u8; SALT_LEN], &params, slot)?;
    let per_pass = start.elapsed().as_secs_f64() / f64::from(t_lo);
    let wanted = if per_pass > 0.0 { (target.as_secs_f64() / per_pass).ceil() } else { f64::from(t_hi) };
    // Clamped to a small positive range, so the conversion is exact.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let wanted = wanted.clamp(f64::from(t_lo), f64::from(t_hi)) as u32;
    params.t_cost = wanted;
    Ok(params)
}

/// The Argon2id output `A` (§4.2). Zeroized on drop.
///
/// Kept separate from the KEK so one Argon2id run can be combined with several
/// candidate Secret Keys in the cheap HKDF step (§8 step 5).
pub struct StretchedPassword(SecretBox<[u8; 32]>);

/// Second input to the KEK derivation.
#[derive(Debug, Clone, Copy)]
pub enum KekInput<'a> {
    /// Slot type 1: `ikm = A || SK`.
    WithSecretKey(&'a SecretKey),
    /// Slot type 2 (backups): `ikm = A`.
    PasswordOnly,
}

impl KekInput<'_> {
    /// The slot type this input belongs to.
    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        match self {
            Self::WithSecretKey(_) => SlotType::PasswordAndSecretKey,
            Self::PasswordOnly => SlotType::PasswordOnly,
        }
    }
}

impl StretchedPassword {
    /// `A = Argon2id(P, salt, m, t, p, 32 bytes)`, after validating the
    /// parameters for `slot`.
    ///
    /// The Argon2 working memory is allocated and zeroized here: the library's
    /// own allocation is freed without zeroization.
    ///
    /// # Errors
    /// [`CryptoError::KdfParamsOutOfRange`] before anything is allocated,
    /// [`CryptoError::OutOfMemory`] if the memory cannot be reserved.
    pub fn derive(
        password: &MasterPassword,
        salt: &[u8; SALT_LEN],
        params: &KdfParams,
        slot: SlotType,
    ) -> Result<Self, CryptoError> {
        params.validate(slot)?;
        let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32)).map_err(|_| CryptoError::Kdf)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);

        let blocks = argon.params().block_count();
        let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
        memory.try_reserve_exact(blocks).map_err(|_| CryptoError::OutOfMemory)?;
        memory.resize(blocks, Block::default());

        let mut res = Ok(());
        let out = SecretBox::init_with_mut(|out: &mut [u8; 32]| {
            res = argon
                .hash_password_into_with_memory(password.as_bytes(), salt, out, memory.as_mut_slice())
                .map_err(|_| CryptoError::Kdf);
        });
        res.map(|()| Self(out))
    }

    /// `KEK = HKDF-SHA256(salt, ikm = A [|| SK], info = "umay/v1/kek" || 0x00 || vault_id || slot_id)`.
    ///
    /// # Errors
    /// Only on an internal HKDF failure.
    pub fn kek(
        &self,
        input: KekInput<'_>,
        salt: &[u8; SALT_LEN],
        vault_id: &[u8; ID_LEN],
        slot_id: &[u8; ID_LEN],
    ) -> Result<Kek, CryptoError> {
        let mut ikm = Zeroizing::new([0u8; 32 + crate::SECRET_KEY_LEN]);
        ikm[..32].copy_from_slice(self.0.expose_secret());
        let ikm: &[u8] = match input {
            KekInput::WithSecretKey(sk) => {
                ikm[32..].copy_from_slice(sk.as_bytes());
                &ikm[..]
            }
            KekInput::PasswordOnly => &ikm[..32],
        };
        Kek::derive(salt, ikm, vault_id, slot_id)
    }
}

impl fmt::Debug for StretchedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StretchedPassword([REDACTED])")
    }
}

#[cfg(any(test, feature = "insecure-test-kdf"))]
impl StretchedPassword {
    /// The raw Argon2id output, for test vectors.
    #[doc(hidden)]
    #[must_use]
    pub fn insecure_bytes(&self) -> [u8; 32] {
        *self.0.expose_secret()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_limits_match_spec() {
        // These are the numbers in VAULT_FORMAT.md §5; the test feature must not
        // be on for this check to mean anything.
        if cfg!(feature = "insecure-test-kdf") {
            return;
        }
        let v = KdfLimits::for_slot(SlotType::PasswordAndSecretKey);
        assert_eq!((v.m_min, v.m_max, v.t_min, v.t_max, v.p_min, v.p_max), (65_536, 4_194_304, 3, 64, 1, 16));
        let b = KdfLimits::for_slot(SlotType::PasswordOnly);
        assert_eq!((b.m_min, b.t_min), (262_144, 4));
        assert_eq!(
            KdfParams::default_for(SlotType::PasswordAndSecretKey),
            KdfParams { m_cost_kib: 262_144, t_cost: 3, p_cost: 4 }
        );
    }

    #[test]
    fn out_of_range_refused_before_allocation() {
        let pw = MasterPassword::new("pw").unwrap();
        let slot = SlotType::PasswordAndSecretKey;
        let lim = KdfLimits::for_slot(slot);
        let base = KdfParams { m_cost_kib: lim.m_min, t_cost: lim.t_min, p_cost: 1 };
        // A ceiling violation with m = u32::MAX would try to allocate 4 TiB if
        // the check came after allocation.
        for bad in [
            KdfParams { m_cost_kib: u32::MAX, ..base },
            KdfParams { m_cost_kib: lim.m_min - 1, ..base },
            KdfParams { t_cost: lim.t_max + 1, ..base },
            KdfParams { t_cost: lim.t_min - 1, ..base },
            KdfParams { p_cost: 0, ..base },
            KdfParams { p_cost: 17, ..base },
        ] {
            assert_eq!(
                StretchedPassword::derive(&pw, &[0; 32], &bad, slot).unwrap_err(),
                CryptoError::KdfParamsOutOfRange,
                "{bad:?}"
            );
        }
    }
}
