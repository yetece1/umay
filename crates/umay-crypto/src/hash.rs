//! Labeled SHA-256, used for the header hash and record hashes.

use sha2::{Digest, Sha256};

/// SHA-256 output length.
pub const HASH_LEN: usize = 32;

/// `SHA-256(label || 0x00 || parts[0] || parts[1] || ...)`.
#[must_use]
pub fn labeled_sha256(label: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Sha256::new();
    h.update(label);
    h.update([0u8]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
