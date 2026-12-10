//! Property tests: generated values always match their settings.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use umay_gen::{AMBIGUOUS, PassphraseSpec, PasswordSpec, SYMBOLS, generate_passphrase, generate_password};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn passwords_match_their_spec(
        length in 4usize..=128,
        lower: bool, upper: bool, digits: bool, symbols: bool, avoid_ambiguous: bool,
    ) {
        prop_assume!(lower || upper || digits || symbols);
        let spec = PasswordSpec { length, lower, upper, digits, symbols, avoid_ambiguous };
        let g = generate_password(&spec).unwrap();
        let v = g.value.as_str();
        prop_assert_eq!(v.chars().count(), length);
        prop_assert_eq!(v.chars().any(|c| c.is_ascii_lowercase()), lower);
        prop_assert_eq!(v.chars().any(|c| c.is_ascii_uppercase()), upper);
        prop_assert_eq!(v.chars().any(|c| c.is_ascii_digit()), digits);
        prop_assert_eq!(v.chars().any(|c| SYMBOLS.contains(c)), symbols);
        if avoid_ambiguous {
            prop_assert!(!v.chars().any(|c| AMBIGUOUS.contains(c)));
        }
        prop_assert!(g.entropy_bits > 0.0 && g.entropy_bits <= 128.0 * 90f64.log2());
    }

    #[test]
    fn passphrases_match_their_spec(words in 3usize..=20, capitalize: bool, number: bool) {
        let spec = PassphraseSpec { words, separator: " ".into(), capitalize, number };
        let g = generate_passphrase(&spec).unwrap();
        prop_assert_eq!(g.value.split(' ').count(), words);
        prop_assert_eq!(g.value.chars().filter(char::is_ascii_digit).count(), usize::from(number));
    }
}
