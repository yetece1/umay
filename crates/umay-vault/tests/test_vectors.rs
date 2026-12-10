//! The committed `docs/test-vectors/v1` must keep opening, byte for byte.
//! An independent check lives in `docs/test-vectors/v1/verify.py`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::many_single_char_names)]

use std::collections::HashMap;
use std::path::PathBuf;

use umay_crypto::{KdfParams, KekInput, MasterPassword, SecretKey, SlotType, StretchedPassword, VaultKey};
use umay_vault::{Unlock, Vault, cbor};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors/v1")
}

fn vectors() -> HashMap<String, String> {
    std::fs::read_to_string(dir().join("vectors.txt"))
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once(" = "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap()).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "reads files from disk")]
fn committed_vectors_reproduce() {
    let v = vectors();
    let file = std::fs::read(dir().join(&v["file"])).unwrap();
    let password = MasterPassword::new(core::str::from_utf8(&unhex(&v["password_utf8"])).unwrap()).unwrap();
    let sk = SecretKey::insecure_from_bytes(&arr(&v["secret_key"]));
    let salt: [u8; 32] = arr(&v["salt"]);
    let vault_id: [u8; 16] = arr(&v["vault_id"]);
    let slot_id: [u8; 16] = arr(&v["slot_id"]);
    let params = KdfParams {
        m_cost_kib: v["m_cost_kib"].parse().unwrap(),
        t_cost: v["t_cost"].parse().unwrap(),
        p_cost: v["p_cost"].parse().unwrap(),
    };

    let a = StretchedPassword::derive(&password, &salt, &params, SlotType::PasswordAndSecretKey).unwrap();
    assert_eq!(a.insecure_bytes(), arr(&v["argon2id_output_A"]));
    let kek = a.kek(KekInput::WithSecretKey(&sk), &salt, &vault_id, &slot_id).unwrap();
    assert_eq!(kek.insecure_bytes(), arr(&v["kek"]));
    let sub = VaultKey::insecure_from_bytes(&arr(&v["vault_key"])).subkeys(&vault_id).unwrap();
    assert_eq!(sub.item.insecure_bytes(), arr(&v["k_item"]));
    assert_eq!(sub.manifest.insecure_bytes(), arr(&v["k_manifest"]));
    assert_eq!(sub.local.insecure_bytes(), arr(&v["k_local"]));

    let keys = [sk];
    let vault = Vault::open(&file, Unlock::Vault { password: &password, secret_keys: &keys }).unwrap();
    assert_eq!(&cbor::encode(&vault.manifest().encode())[..], &unhex(&v["manifest_cbor"])[..]);
    let mut n = 0;
    for (i, (id, item)) in vault.items().enumerate() {
        assert_eq!(id.0, arr::<16>(&v[&format!("item{i}_id")]));
        assert_eq!(&cbor::encode(&item.encode())[..], &unhex(&v[&format!("item{i}_cbor")])[..]);
        n += 1;
    }
    assert_eq!(n, 2);
    // Re-sealing without changes keeps every item record byte-identical.
    let resealed = vault.seal(umay_vault::WriteContext { device_id: [0; 16], now: 0 }, None).unwrap();
    let (x, y) = (
        umay_vault::format::parse_container(&file).unwrap(),
        umay_vault::format::parse_container(&resealed.bytes).unwrap(),
    );
    assert_eq!(x.items, y.items);
}
