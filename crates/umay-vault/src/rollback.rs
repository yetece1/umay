//! Whole-file rollback detection, `VAULT_FORMAT.md` §10.3.
//!
//! Each device keeps, per vault, a high-water mark
//! `(vault_revision, H_manifest)` in device-local state, authenticated with `K_local`:
//!
//! ```text
//! mac = HMAC-SHA256(K_local, vault_id || vault_revision (u64 LE) || H_manifest)
//! ```
//!
//! `H_manifest` is the `record_hash` (§6.2) of the manifest record.

use umay_crypto::CryptoError;

use crate::model::DeviceId;
use crate::vault::Vault;

/// Serialized length of a [`HighWaterMark`].
pub const HIGH_WATER_MARK_LEN: usize = 16 + 8 + 32 + 32;

/// The newest state of a vault this device has seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWaterMark {
    /// Vault id.
    pub vault_id: [u8; 16],
    /// `vault_revision` seen.
    pub revision: u64,
    /// `record_hash` of the manifest seen.
    pub manifest_hash: [u8; 32],
    /// HMAC under `K_local`.
    pub mac: [u8; 32],
}

/// Result of comparing an opened vault against the stored high-water mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackStatus {
    /// Same or newer than what this device has seen. Update the mark.
    Ok,
    /// Older than what this device has seen. Interactive clients warn and ask
    /// for confirmation; the non-interactive CLI refuses without
    /// `--accept-rollback`.
    SuspectedRollback {
        /// Revision this device saw.
        seen: u64,
        /// Revision found in the file.
        found: u64,
        /// Device that wrote the file.
        written_by: DeviceId,
        /// When it was written (informational).
        written_at: i64,
    },
    /// Same revision but a different manifest: look for conflict copies and
    /// warn that changes may be missing.
    Divergence,
    /// The stored mark does not verify (tampered, or from another vault or key
    /// epoch). Treat as "no mark", but tell the user.
    InvalidMark,
}

fn mac_input(vault_id: &[u8; 16], revision: u64, manifest_hash: &[u8; 32]) -> [u8; 56] {
    let mut out = [0u8; 56];
    out[..16].copy_from_slice(vault_id);
    out[16..24].copy_from_slice(&revision.to_le_bytes());
    out[24..].copy_from_slice(manifest_hash);
    out
}

impl Vault {
    /// The high-water mark for the state last read or written.
    ///
    /// # Errors
    /// Only on an internal HMAC failure.
    pub fn high_water_mark(&self) -> Result<HighWaterMark, CryptoError> {
        let vault_id = self.vault_id();
        let revision = self.manifest().vault_revision;
        let manifest_hash = self.manifest_record_hash();
        let mac = self.subkeys().local.mac(&[&mac_input(&vault_id, revision, &manifest_hash)])?;
        Ok(HighWaterMark { vault_id, revision, manifest_hash, mac })
    }

    /// Compares this vault with a stored high-water mark.
    #[must_use]
    pub fn check_rollback(&self, mark: &HighWaterMark) -> RollbackStatus {
        let input = mac_input(&mark.vault_id, mark.revision, &mark.manifest_hash);
        if mark.vault_id != self.vault_id() || !self.subkeys().local.verify(&[&input], &mark.mac) {
            return RollbackStatus::InvalidMark;
        }
        let m = self.manifest();
        if m.vault_revision < mark.revision {
            RollbackStatus::SuspectedRollback {
                seen: mark.revision,
                found: m.vault_revision,
                written_by: m.written_by,
                written_at: m.written_at,
            }
        } else if m.vault_revision == mark.revision && self.manifest_record_hash() != mark.manifest_hash {
            RollbackStatus::Divergence
        } else {
            RollbackStatus::Ok
        }
    }
}

impl HighWaterMark {
    /// Fixed-size encoding for device-local state.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HIGH_WATER_MARK_LEN] {
        let mut out = [0u8; HIGH_WATER_MARK_LEN];
        out[..56].copy_from_slice(&mac_input(&self.vault_id, self.revision, &self.manifest_hash));
        out[56..].copy_from_slice(&self.mac);
        out
    }

    /// Parses [`Self::to_bytes`] output. The MAC is checked by
    /// [`Vault::check_rollback`], not here.
    #[must_use]
    pub fn from_bytes(b: &[u8; HIGH_WATER_MARK_LEN]) -> Self {
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(&b[..16]);
        let mut rev = [0u8; 8];
        rev.copy_from_slice(&b[16..24]);
        let mut manifest_hash = [0u8; 32];
        manifest_hash.copy_from_slice(&b[24..56]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&b[56..]);
        Self { vault_id, revision: u64::from_le_bytes(rev), manifest_hash, mac }
    }
}
