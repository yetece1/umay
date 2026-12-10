//! With `locked-memory`, key bytes live in `mlock`ed pages excluded from core
//! dumps (`THREAT_MODEL.md` L1/L2).

#![cfg(feature = "locked-memory")]
#![allow(clippy::unwrap_used)]

use umay_crypto::VaultKey;

#[test]
fn keys_live_in_locked_pages() {
    let vk = VaultKey::generate().unwrap();
    let subkeys = vk.subkeys(&[7; 16]).unwrap();
    let copy = vk.try_clone().unwrap();
    assert!(umay_crypto::memory_locked(), "every key so far is in locked memory");
    drop((vk, subkeys, copy));
}
