//! Domain-separation labels, `VAULT_FORMAT.md` §4.5.
//!
//! Every label is written followed by a single `0x00` byte.

/// HKDF info, KEK.
pub const KEK: &[u8] = b"umay/v1/kek";
/// HKDF info, item encryption key.
pub const SUBKEY_ITEM: &[u8] = b"umay/v1/subkey/item";
/// HKDF info, manifest encryption key.
pub const SUBKEY_MANIFEST: &[u8] = b"umay/v1/subkey/manifest";
/// HKDF info, local state MAC key.
pub const SUBKEY_LOCAL: &[u8] = b"umay/v1/subkey/local";
/// AAD prefix, key slot.
pub const AAD_SLOT: &[u8] = b"umay/v1/aad/slot";
/// AAD prefix, manifest.
pub const AAD_MANIFEST: &[u8] = b"umay/v1/aad/manifest";
/// AAD prefix, item records.
pub const AAD_ITEM: &[u8] = b"umay/v1/aad/item";
/// Header hash prefix.
pub const HEADER_HASH: &[u8] = b"umay/v1/header-hash";
/// Record hash prefix.
pub const RECORD_HASH: &[u8] = b"umay/v1/record-hash";
/// Secret Key typo check characters.
pub const SECRET_KEY_CHECK: &[u8] = b"umay/v1/secret-key-check";
/// HKDF info, quick-unlock record key.
pub const QUICK_UNLOCK: &[u8] = b"umay/v1/quick-unlock";
/// AAD prefix, quick-unlock record.
pub const AAD_QUICK_UNLOCK: &[u8] = b"umay/v1/aad/quick-unlock";

/// Appends `label || 0x00` to `out`.
pub fn push_label(out: &mut Vec<u8>, label: &[u8]) {
    out.extend_from_slice(label);
    out.push(0);
}
