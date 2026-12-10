//! Known-answer tests.
//!
//! Two kinds of vectors:
//!
//! 1. Published vectors (RFC 9106, RFC 5869, RFC 4231, draft-arciszewski-xchacha)
//!    run against the underlying RustCrypto crates.
//! 2. Umay derivations (`VAULT_FORMAT.md` §4) whose expected values were computed
//!    with independent implementations: the Argon2 reference CLI (`argon2`,
//!    phc-winner-argon2), Python's `hmac`/`hashlib`, and libsodium via `PyNaCl`.
//!    The script is in `docs/test-vectors/v1/README.md`.

use hex_literal::hex;

use crate::hash::labeled_sha256;
use crate::{
    AeadKey, KdfParams, KekInput, MacKey, MasterPassword, QuickUnlockKey, SecretKey, SlotType, StretchedPassword,
    VaultKey, labels,
};

const PASSWORD: &str = "correct horse battery staple";
const SALT: &[u8; 32] = b"umay-test-salt-0123456789abcdef!";
const VAULT_ID: [u8; 16] = [0x11; 16];
const SLOT_ID: [u8; 16] = [0x22; 16];
const SK: [u8; 16] = hex!("000102030405060708090a0b0c0d0e0f");

/// m = 64 MiB is the production floor, so these run without the test feature.
const PARAMS_P1: KdfParams = KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 };
const PARAMS_P4: KdfParams = KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 4 };
/// `argon2 <salt> -id -t 3 -m 16 -p 1 -l 32 -r`
const A_P1: [u8; 32] = hex!("f696cccff518b1c53e84bfbfa0d7875e79710e660c78da5faddcd01bc02950f4");
/// Same with `-p 4`.
const A_P4: [u8; 32] = hex!("bee7f5340cb296bf24ad63c477b894ed4be59b55c769c12be3c045df2607d1b9");

// ---------- published vectors ----------

#[test]
fn argon2id_rfc9106_section_5_3() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let mut b = ParamsBuilder::new();
    b.m_cost(32).t_cost(3).p_cost(4).output_len(32);
    b.data(AssociatedData::new(&[0x04; 12]).unwrap());
    let params = b.build().unwrap();
    let a = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out).unwrap();
    assert_eq!(out, hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}

#[test]
fn hkdf_rfc5869_case_1() {
    let h = hkdf::Hkdf::<sha2::Sha256>::new(Some(&hex!("000102030405060708090a0b0c")), &[0x0b; 22]);
    let mut okm = [0u8; 42];
    h.expand(&hex!("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
    assert_eq!(okm, hex!("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

#[test]
fn hmac_sha256_rfc4231_case_2() {
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"Jefe").unwrap();
    m.update(b"what do ya want for nothing?");
    assert_eq!(m.finalize().into_bytes()[..], hex!("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
}

const X_KEY: [u8; 32] = hex!("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
const X_NONCE: [u8; 24] = hex!("404142434445464748494a4b4c4d4e4f5051525354555657");
const X_AAD: [u8; 12] = hex!("50515253c0c1c2c3c4c5c6c7");
const X_PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const X_CT: [u8; 130] = hex!(
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
    "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
    "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
    "21f9664c97637da9768812f615c68b13b52e"
    "c0875924c1c7987947deafd8780acf49"
);

#[test]
fn xchacha20poly1305_draft_a_3_1_through_umay_api() {
    let key = AeadKey::insecure_from_bytes(&X_KEY);
    let pt = key.open(&X_NONCE, &X_CT, &X_AAD).unwrap();
    assert_eq!(&pt[..], X_PT);
}

#[test]
fn xchacha20poly1305_draft_a_3_1_encrypt() {
    use chacha20poly1305::aead::AeadInOut;
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    let c = XChaCha20Poly1305::new((&X_KEY).into());
    let mut buf = X_PT.to_vec();
    c.encrypt_in_place(&XNonce::from(X_NONCE), &X_AAD, &mut buf).unwrap();
    assert_eq!(buf, X_CT);
}

#[test]
fn aead_rejects_every_single_bit_flip() {
    let key = AeadKey::insecure_from_bytes(&X_KEY);
    // Every bit natively; a sample under Miri, where each decryption is slow.
    let step = if cfg!(miri) { 97 } else { 1 };
    for i in (0..X_CT.len() * 8).step_by(step) {
        let mut ct = X_CT;
        ct[i / 8] ^= 1 << (i % 8);
        assert!(key.open(&X_NONCE, &ct, &X_AAD).is_err(), "bit {i}");
    }
    for i in (0..X_AAD.len() * 8).step_by(step) {
        let mut aad = X_AAD;
        aad[i / 8] ^= 1 << (i % 8);
        assert!(key.open(&X_NONCE, &X_CT, &aad).is_err(), "aad bit {i}");
    }
    for i in (0..X_NONCE.len() * 8).step_by(step) {
        let mut n = X_NONCE;
        n[i / 8] ^= 1 << (i % 8);
        assert!(key.open(&n, &X_CT, &X_AAD).is_err(), "nonce bit {i}");
    }
    assert!(key.open(&X_NONCE, &X_CT[..X_CT.len() - 1], &X_AAD).is_err());
    assert!(key.open(&X_NONCE, &[], &X_AAD).is_err());
}

#[test]
fn seal_uses_fresh_nonces_and_roundtrips() {
    let key = AeadKey::insecure_from_bytes(&X_KEY);
    let a = key.seal(b"same", b"aad").unwrap();
    let b = key.seal(b"same", b"aad").unwrap();
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_eq!(&key.open(&a.nonce, &a.ciphertext, b"aad").unwrap()[..], b"same");
    assert!(key.open(&a.nonce, &a.ciphertext, b"other").is_err());
}

// ---------- Umay derivations (independent implementations) ----------

fn stretch(params: &KdfParams) -> StretchedPassword {
    let pw = MasterPassword::new(PASSWORD).unwrap();
    StretchedPassword::derive(&pw, SALT, params, SlotType::PasswordAndSecretKey).unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id at 64 MiB is too slow under Miri")]
fn argon2id_matches_reference_cli() {
    assert_eq!(stretch(&PARAMS_P1).insecure_bytes(), A_P1);
    assert_eq!(stretch(&PARAMS_P4).insecure_bytes(), A_P4);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id at 64 MiB is too slow under Miri")]
fn kek_matches_python_hkdf() {
    let a = stretch(&PARAMS_P4);
    let sk = SecretKey::insecure_from_bytes(&SK);
    let kek = a.kek(KekInput::WithSecretKey(&sk), SALT, &VAULT_ID, &SLOT_ID).unwrap();
    assert_eq!(kek.insecure_bytes(), hex!("fb8eb70e8288fc1f75c26ec96f8b77631278b66f00e8e1a33d9f2f9f90797283"));
    let kek = a.kek(KekInput::PasswordOnly, SALT, &VAULT_ID, &SLOT_ID).unwrap();
    assert_eq!(kek.insecure_bytes(), hex!("899d93ad3367045559bdb6586e2e23a0d69238d4cfaaab96885a64b70c10d7bb"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id at 64 MiB is too slow under Miri")]
fn kek_depends_on_every_input() {
    let a = stretch(&PARAMS_P4);
    let sk = SecretKey::insecure_from_bytes(&SK);
    let base = a.kek(KekInput::WithSecretKey(&sk), SALT, &VAULT_ID, &SLOT_ID).unwrap().insecure_bytes();
    let mut sk2 = SK;
    sk2[15] ^= 1;
    let sk2 = SecretKey::insecure_from_bytes(&sk2);
    let mut other_id = VAULT_ID;
    other_id[0] ^= 1;
    let mut other_salt = *SALT;
    other_salt[0] ^= 1;
    for k in [
        a.kek(KekInput::WithSecretKey(&sk2), SALT, &VAULT_ID, &SLOT_ID),
        a.kek(KekInput::WithSecretKey(&sk), SALT, &other_id, &SLOT_ID),
        a.kek(KekInput::WithSecretKey(&sk), SALT, &VAULT_ID, &other_id),
        a.kek(KekInput::WithSecretKey(&sk), &other_salt, &VAULT_ID, &SLOT_ID),
    ] {
        assert_ne!(k.unwrap().insecure_bytes(), base);
    }
}

#[test]
fn subkeys_match_python_hkdf() {
    let vk = VaultKey::insecure_from_bytes(&[0x42; 32]);
    let s = vk.subkeys(&VAULT_ID).unwrap();
    assert_eq!(s.item.insecure_bytes(), hex!("51faf08047b9b7736ad22df644180fdcbf69b9e5f7183852c8d9741a1fb62085"));
    assert_eq!(s.manifest.insecure_bytes(), hex!("092e8b3bfb1538b542205fed229467373072c3def14237eba3051379450d4f8c"));
    assert_eq!(s.local.insecure_bytes(), hex!("47cd61b5810346fdb7d3306246d1e00e9bea3d72dcbaaee32dbe77b88465f4af"));
    let tag = s.local.mac(&[b"hello", b"world"]).unwrap();
    assert_eq!(tag, hex!("c6306b3de64a042b38d0819ba28ec7c5d92ca9c24e153762e3e84f0bfb3b9d05"));
    assert!(s.local.verify(&[b"helloworld"], &tag));
    let mut bad = tag;
    bad[31] ^= 1;
    assert!(!s.local.verify(&[b"helloworld"], &bad));
    assert!(!MacKey::insecure_from_bytes(&[0; 32]).verify(&[b"helloworld"], &tag));
}

#[test]
fn quick_unlock_key_matches_python_hkdf() {
    let k = QuickUnlockKey::derive(&[0x44; 32], &[0x33; 16]).unwrap();
    assert_eq!(k.insecure_bytes(), hex!("3dd09caea146b1b4a1d9e719399564804630d4f731093c26371c2da6277bc84c"));
}

#[test]
fn labeled_hash_matches_python() {
    assert_eq!(
        labeled_sha256(labels::HEADER_HASH, &[b"a", b"bc"]),
        hex!("333a33595bee74b0d49204729d263556635bd41e4c28b2a2e12e1e33d8de5322")
    );
}

#[test]
fn secret_key_display_matches_python() {
    use secrecy::ExposeSecret;
    let sk = SecretKey::insecure_from_bytes(&SK);
    assert_eq!(sk.to_display_string().expose_secret(), "U1-000410-61050-R3GG2-8A1C6-0T3GF-1Z");
}

#[test]
fn vault_key_wrap_roundtrip_and_aad_binding() {
    let kek = crate::Kek::insecure_from_bytes(&[7; 32]);
    let vk = VaultKey::generate().unwrap();
    let w = kek.wrap_vault_key(&vk, b"aad-slot").unwrap();
    let back = kek.unwrap_vault_key(&w, b"aad-slot").unwrap();
    assert_eq!(back.insecure_bytes(), vk.insecure_bytes());
    assert!(kek.unwrap_vault_key(&w, b"aad-slou").is_err());
    assert!(crate::Kek::insecure_from_bytes(&[8; 32]).unwrap_vault_key(&w, b"aad-slot").is_err());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id at 64 MiB is too slow under Miri")]
fn debug_output_never_contains_key_bytes() {
    let vk = VaultKey::insecure_from_bytes(&[0xAB; 32]);
    let subkeys = vk.subkeys(&VAULT_ID).unwrap();
    let rendered = [
        format!("{vk:?}"),
        format!("{subkeys:?}"),
        format!("{:?}", stretch(&PARAMS_P1)),
        format!("{:?}", SecretKey::insecure_from_bytes(&SK)),
        format!("{:?}", MasterPassword::new(PASSWORD).unwrap()),
    ];
    for r in rendered {
        assert!(r.contains("REDACTED"), "{r}");
        for needle in ["ab", "AB", "171", "correct", "horse", "U1-"] {
            assert!(!r.contains(needle), "{r} contains {needle}");
        }
    }
}

#[test]
fn vault_key_try_clone_is_the_same_key() {
    let vk = VaultKey::generate().unwrap();
    let copy = vk.try_clone().unwrap();
    assert_eq!(copy.insecure_bytes(), vk.insecure_bytes());
    let (a, b) = (vk.subkeys(&VAULT_ID).unwrap(), copy.subkeys(&VAULT_ID).unwrap());
    assert_eq!(a.item.insecure_bytes(), b.item.insecure_bytes());
}

#[cfg(not(feature = "locked-memory"))]
#[test]
fn memory_is_not_reported_locked_without_the_feature() {
    assert!(!crate::memory_locked());
}
