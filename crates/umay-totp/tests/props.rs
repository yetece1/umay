//! Property tests: Base32 and URI round trips, and the parser never panics.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use umay_totp::{Algorithm, Totp, base32};

fn algorithm() -> impl Strategy<Value = Algorithm> {
    prop_oneof![Just(Algorithm::Sha1), Just(Algorithm::Sha256), Just(Algorithm::Sha512)]
}

proptest! {
    #[test]
    fn base32_round_trip(data in proptest::collection::vec(any::<u8>(), 0..200)) {
        let enc = base32::encode(&data);
        prop_assert_eq!(base32::decode(&enc, 200).unwrap().to_vec(), data.clone());
        prop_assert_eq!(base32::decode(&enc.to_lowercase(), 200).unwrap().to_vec(), data);
    }

    #[test]
    fn uri_round_trip(
        secret in proptest::collection::vec(any::<u8>(), 1..=128),
        alg in algorithm(),
        digits in 6u8..=10,
        period in 1u32..=3600,
        issuer in proptest::option::of("[^\\p{Cc}]{1,40}"),
        account in proptest::option::of("[^\\p{Cc}]{1,40}"),
    ) {
        let mut t = Totp::new(&secret, alg, digits, period).unwrap();
        // Names are trimmed on parse; generate them already trimmed and non-empty.
        t.issuer = issuer.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        t.account = account.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let back = Totp::from_uri(&t.to_uri()).unwrap();
        prop_assert_eq!(back, t);
    }

    #[test]
    fn parser_never_panics(s in "\\PC{0,300}") {
        let _ = Totp::from_uri(&s);
        let _ = Totp::from_uri(&format!("otpauth://totp/{s}"));
        let _ = base32::decode(&s, 128);
    }

    #[test]
    fn codes_have_the_right_shape(t in any::<u64>(), digits in 6u8..=10, alg in algorithm()) {
        let g = Totp::new(b"12345678901234567890", alg, digits, 30).unwrap();
        let c = g.generate(t);
        prop_assert_eq!(c.len(), usize::from(digits));
        prop_assert!(c.bytes().all(|b| b.is_ascii_digit()));
        prop_assert!((1..=30).contains(&g.remaining(t)));
    }
}
