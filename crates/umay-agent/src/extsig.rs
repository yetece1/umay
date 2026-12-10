//! Signed browser-extension requests.
//!
//! A paired browser extension holds a non-extractable Web Crypto ECDSA P-256
//! key and signs every request; the agent verifies it against the public key
//! stored at pairing. This module defines the exact signed bytes and the
//! verification. The extension builds the same bytes; the shared
//! reference is `docs/test-vectors/v1/ext-signature.json`.
//!
//! Signed message (`lp(x)` = `x.len()` as `u32` big-endian, then `x`):
//!
//! ```text
//! DOMAIN || nonce[32] || lp(origin, UTF-8) || op_tag u8 || fields
//! Matches 0x01: lp(url)
//! Fill    0x02: vault_id[16] || item_id[16] || allow_http u8 (0|1) || lp(url)
//! Copy    0x03: vault_id[16] || item_id[16] || allow_http u8 || field u8 (1|2|3) || lp(url)
//! ```
//!
//! Signature: what `crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, ...)`
//! returns, i.e. raw IEEE P1363 `r || s` (64 bytes) over SHA-256 of the
//! message. Public key: `exportKey("raw")`, uncompressed SEC1 (65 bytes).
//!
//! `origin` is the extension's identity exactly as the browser passes it to
//! the native messaging host, never a page origin: Chromium
//! `chrome-extension://<32 chars a-p>/`, Firefox the add-on id (for example
//! `umay-extension@umay.app`). The page is identified only by the op's `url`.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};

use crate::proto::ExtOp;

/// Domain separation prefix of every signed extension message.
pub const DOMAIN: &[u8] = b"umay-ext-v1\0";

/// Length of an uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
pub const PUBLIC_KEY_LEN: usize = 65;

/// Length of a raw `r || s` P-256 signature.
pub const SIGNATURE_LEN: usize = 64;

const TAG_MATCHES: u8 = 0x01;
const TAG_FILL: u8 = 0x02;
const TAG_COPY: u8 = 0x03;

/// Appends `u32` big-endian length then the bytes.
///
/// Every string here is bounded long before it gets here (origin ≤ 128 bytes,
/// URL ≤ 8 KiB at decode, frames far below 4 GiB), so the length always fits.
/// Saturating keeps this panic-free regardless.
fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    debug_assert!(u32::try_from(bytes.len()).is_ok(), "length-prefixed field over 4 GiB");
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The bytes the extension signs for a request with `nonce` (the agent's
/// challenge), the extension identity `origin` (see the module docs) and the
/// operation `op`.
#[must_use]
pub fn signed_message(nonce: &[u8; 32], origin: &str, op: &ExtOp) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + 32 + 4 + origin.len() + 64 + 4 + 256);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(nonce);
    put_lp(&mut out, origin.as_bytes());
    match op {
        ExtOp::Matches { url } => {
            out.push(TAG_MATCHES);
            put_lp(&mut out, url.as_bytes());
        }
        ExtOp::Fill { vault_id, item_id, url, allow_http } => {
            out.push(TAG_FILL);
            out.extend_from_slice(vault_id);
            out.extend_from_slice(&item_id.0);
            out.push(u8::from(*allow_http));
            put_lp(&mut out, url.as_bytes());
        }
        ExtOp::Copy { vault_id, item_id, url, allow_http, field } => {
            out.push(TAG_COPY);
            out.extend_from_slice(vault_id);
            out.extend_from_slice(&item_id.0);
            out.push(u8::from(*allow_http));
            out.push(*field as u8);
            put_lp(&mut out, url.as_bytes());
        }
    }
    out
}

/// Parses an uncompressed SEC1 P-256 point: exactly 65 bytes, `0x04` prefix,
/// on the curve. Compressed, hybrid and identity encodings are refused.
fn parse_public_key(sec1: &[u8]) -> Option<VerifyingKey> {
    if sec1.len() != PUBLIC_KEY_LEN || sec1.first() != Some(&0x04) {
        return None;
    }
    // Checks that the coordinates are field elements and the point is on the curve.
    VerifyingKey::from_sec1_bytes(sec1).ok()
}

/// Whether `sec1` is a public key the agent accepts at pairing: 65-byte
/// uncompressed SEC1, a valid point on P-256.
#[must_use]
pub fn valid_public_key(sec1: &[u8]) -> bool {
    parse_public_key(sec1).is_some()
}

/// Verifies a Web Crypto ECDSA P-256 / SHA-256 signature (raw `r || s`) over
/// `message`. Any malformed input is `false`, never a panic.
///
/// High-S signatures are accepted on purpose: Web Crypto does not normalise
/// `s`, so about half of all genuine signatures have `s > n/2`. ECDSA
/// malleability does not matter here because a nonce is single use and the
/// signature is not used as an identifier. `p256` sets
/// `EcdsaCurve::NORMALIZE_S = false`, so its verifier accepts both forms
/// (`high_s_signature_verifies` pins this).
#[must_use]
pub fn verify(public_key_sec1: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(key) = parse_public_key(public_key_sec1) else {
        return false;
    };
    if signature.len() != SIGNATURE_LEN {
        return false;
    }
    // Refuses r or s equal to zero or not below the group order.
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    // `verify` hashes `message` with SHA-256, as Web Crypto's `sign` does.
    key.verify(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{CopyField, ExtOp};
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use p256::elliptic_curve::scalar::IsHigh;
    use umay_vault::model::ItemId;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 32]).unwrap()
    }

    fn public(sk: &SigningKey) -> Vec<u8> {
        sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn sign(sk: &SigningKey, msg: &[u8]) -> Vec<u8> {
        let sig: Signature = sk.sign(msg);
        sig.to_bytes().to_vec()
    }

    fn fill(allow_http: bool) -> ExtOp {
        ExtOp::Fill {
            vault_id: [0xaa; 16],
            item_id: ItemId([0xbb; 16]),
            url: "https://a.example/login".into(),
            allow_http,
        }
    }

    const NONCE: [u8; 32] = [0x11; 32];
    /// A Firefox add-on id, as Firefox reports it to the native host.
    const ORIGIN: &str = "umay-extension@umay.app";

    #[test]
    fn message_layout() {
        // Written out by hand from the layout in the module docs.
        let want = concat!(
            "756d61792d6578742d763100",                                         // "umay-ext-v1\0"
            "1111111111111111111111111111111111111111111111111111111111111111", // nonce
            "00000017",                                                         // origin length 23
            "756d61792d657874656e73696f6e40756d61792e617070",                   // "umay-extension@umay.app"
            "02",                                                               // Fill
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",                                 // vault id
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",                                 // item id
            "01",                                                               // allow_http
            "00000017",                                                         // url length 23
            "68747470733a2f2f612e6578616d706c652f6c6f67696e",                   // "https://a.example/login"
        );
        assert_eq!(hex(&signed_message(&NONCE, ORIGIN, &fill(true))), want);
        assert!(DOMAIN == b"umay-ext-v1\0");
    }

    #[test]
    fn matches_and_copy_layout() {
        let m = signed_message(&NONCE, "o", &ExtOp::Matches { url: "u".into() });
        assert_eq!(hex(&m), format!("756d61792d6578742d763100{}000000016f010000000175", "11".repeat(32)));
        let c = signed_message(
            &NONCE,
            "o",
            &ExtOp::Copy {
                vault_id: [0xaa; 16],
                item_id: ItemId([0xbb; 16]),
                url: "u".into(),
                allow_http: false,
                field: CopyField::Totp,
            },
        );
        assert_eq!(
            hex(&c),
            format!(
                "756d61792d6578742d763100{}000000016f03{}{}0003",
                "11".repeat(32),
                "aa".repeat(16),
                "bb".repeat(16)
            ) + "0000000175"
        );
    }

    #[test]
    fn round_trip_verifies() {
        let sk = key(7);
        let msg = signed_message(&NONCE, ORIGIN, &fill(false));
        let pk = public(&sk);
        assert!(valid_public_key(&pk));
        assert!(verify(&pk, &msg, &sign(&sk, &msg)));
    }

    #[test]
    fn wrong_key_message_nonce_origin_or_flag_fails() {
        let sk = key(7);
        let pk = public(&sk);
        let msg = signed_message(&NONCE, ORIGIN, &fill(false));
        let sig = sign(&sk, &msg);

        // Other key.
        assert!(!verify(&public(&key(8)), &msg, &sig));
        // Every single flipped message byte.
        for i in 0..msg.len() {
            let mut m = msg.clone();
            m[i] ^= 0x01;
            assert!(!verify(&pk, &m, &sig), "byte {i}");
        }
        // Other nonce, origin, allow_http.
        assert!(!verify(&pk, &signed_message(&[0x12; 32], ORIGIN, &fill(false)), &sig));
        assert!(!verify(&pk, &signed_message(&NONCE, "other-extension@umay.app", &fill(false)), &sig));
        assert!(!verify(&pk, &signed_message(&NONCE, ORIGIN, &fill(true)), &sig));
        // Flipped signature bytes.
        for i in 0..sig.len() {
            let mut s = sig.clone();
            s[i] ^= 0x80;
            assert!(!verify(&pk, &msg, &s), "sig byte {i}");
        }
    }

    #[test]
    fn copy_fields_are_bound() {
        let sk = key(7);
        let pk = public(&sk);
        let op = |field| ExtOp::Copy {
            vault_id: [1; 16],
            item_id: ItemId([2; 16]),
            url: "https://a.example/".into(),
            allow_http: false,
            field,
        };
        let msg = signed_message(&NONCE, ORIGIN, &op(CopyField::Username));
        let sig = sign(&sk, &msg);
        assert!(verify(&pk, &msg, &sig));
        assert!(!verify(&pk, &signed_message(&NONCE, ORIGIN, &op(CopyField::Password)), &sig));
        assert!(!verify(&pk, &signed_message(&NONCE, ORIGIN, &op(CopyField::Totp)), &sig));
    }

    #[test]
    fn length_prefixes_keep_fields_apart() {
        // Moving bytes between origin and url changes the message.
        let a = signed_message(&NONCE, "ab", &ExtOp::Matches { url: "c".into() });
        let b = signed_message(&NONCE, "a", &ExtOp::Matches { url: "bc".into() });
        assert_ne!(a, b);
    }

    #[test]
    fn high_s_signature_verifies() {
        // Web Crypto does not normalise `s`; both `s` and `n - s` must verify.
        let sk = key(7);
        let pk = public(&sk);
        let msg = signed_message(&NONCE, ORIGIN, &fill(false));
        let sig: Signature = sk.sign(&msg);
        let (r, s) = sig.split_scalars();
        let flipped = Signature::from_scalars(r, -s).unwrap();
        assert_ne!(bool::from(sig.s().is_high()), bool::from(flipped.s().is_high()));
        assert!(verify(&pk, &msg, &sig.to_bytes()));
        assert!(verify(&pk, &msg, &flipped.to_bytes()));
    }

    #[test]
    fn malformed_inputs_false() {
        let sk = key(7);
        let pk = public(&sk);
        let msg = signed_message(&NONCE, ORIGIN, &fill(false));
        let sig = sign(&sk, &msg);

        // Signature length and value.
        assert!(!verify(&pk, &msg, &sig[..63]));
        let mut long = sig.clone();
        long.push(0);
        assert!(!verify(&pk, &msg, &long));
        assert!(!verify(&pk, &msg, &[]));
        assert!(!verify(&pk, &msg, &[0; 64]));
        assert!(!verify(&pk, &msg, &[0xff; 64]));
        // r = 0 or s = 0.
        let mut r0 = sig.clone();
        r0[..32].fill(0);
        assert!(!verify(&pk, &msg, &r0));
        let mut s0 = sig.clone();
        s0[32..].fill(0);
        assert!(!verify(&pk, &msg, &s0));

        // Keys.
        let compressed = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        assert_eq!(compressed.len(), 33);
        let mut off_curve = pk.clone();
        off_curve[64] ^= 0x01;
        let mut hybrid = pk.clone();
        hybrid[0] = 0x06 | (pk[64] & 1);
        let bad: [&[u8]; 8] = [&pk[..64], &pk[1..], &compressed, &[0x00], &[], &off_curve, &[0x04; 65], &hybrid];
        for k in bad {
            assert!(!valid_public_key(k), "{}", hex(k));
            assert!(!verify(k, &msg, &sig), "{}", hex(k));
        }
        // All-zero coordinates (not a point; SEC1 identity is the single byte 0).
        let mut zero = [0u8; 65];
        zero[0] = 0x04;
        assert!(!valid_public_key(&zero));
        assert!(!verify(&zero, &msg, &sig));
    }

    #[test]
    fn vector_file_matches() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/test-vectors/v1/ext-signature.json");
        let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_owned();
        let id16 = |v: &serde_json::Value, k: &str| -> [u8; 16] { unhex(&s(v, k)).try_into().unwrap() };

        let sk = SigningKey::from_slice(&unhex(&s(&doc, "private_scalar_hex"))).unwrap();
        let pk = unhex(&s(&doc, "public_key_hex"));
        assert_eq!(pk, public(&sk));
        assert!(valid_public_key(&pk));
        assert_eq!(unhex(&s(&doc, "domain_hex")), DOMAIN);

        let vectors = doc["vectors"].as_array().unwrap();
        let mut tags = Vec::new();
        let mut high_s = false;
        for v in vectors {
            let nonce: [u8; 32] = unhex(&s(v, "nonce_hex")).try_into().unwrap();
            let o = &v["op"];
            let op = match s(o, "type").as_str() {
                "matches" => ExtOp::Matches { url: s(o, "url") },
                "fill" => ExtOp::Fill {
                    vault_id: id16(o, "vault_id_hex"),
                    item_id: ItemId(id16(o, "item_id_hex")),
                    url: s(o, "url"),
                    allow_http: o["allow_http"].as_bool().unwrap(),
                },
                "copy" => ExtOp::Copy {
                    vault_id: id16(o, "vault_id_hex"),
                    item_id: ItemId(id16(o, "item_id_hex")),
                    url: s(o, "url"),
                    allow_http: o["allow_http"].as_bool().unwrap(),
                    field: match s(o, "field").as_str() {
                        "username" => CopyField::Username,
                        "password" => CopyField::Password,
                        "totp" => CopyField::Totp,
                        other => panic!("field {other}"),
                    },
                },
                other => panic!("type {other}"),
            };
            let msg = signed_message(&nonce, &s(v, "origin"), &op);
            assert_eq!(hex(&msg), s(v, "message_hex"));
            let sig = unhex(&s(v, "signature_hex"));
            assert!(verify(&pk, &msg, &sig));
            // RFC 6979: the committed signature is reproducible.
            assert_eq!(sig, sign(&sk, &msg));
            high_s |= bool::from(Signature::from_slice(&sig).unwrap().s().is_high());
            tags.push(msg[DOMAIN.len() + 32 + 4 + s(v, "origin").len()]);
        }
        tags.sort_unstable();
        assert_eq!(tags, [1, 2, 3], "one vector per operation");
        assert!(high_s, "the file must exercise a high-S signature");
    }
}
