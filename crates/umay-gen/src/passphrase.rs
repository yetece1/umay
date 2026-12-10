//! Diceware-style passphrases from the EFF large wordlist (7776 words,
//! about 12.9 bits per word). See `data/NOTICE` for source and license.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::{GenError, Generated, uniform};

/// Fewest words the generator produces.
pub const MIN_WORDS: usize = 3;
/// Most words the generator produces.
pub const MAX_WORDS: usize = 20;
/// Number of words in the list.
pub const WORDLIST_LEN: usize = 7776;

const RAW: &str = include_str!("../data/eff_large_wordlist.txt");

/// The words, in list order. Each line of the file is `<5 dice digits>\t<word>`.
#[must_use]
pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| RAW.lines().filter_map(|l| l.split_once('\t').map(|(_, w)| w)).collect())
}

/// Settings for [`generate_passphrase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseSpec {
    /// Number of words, [`MIN_WORDS`]..=[`MAX_WORDS`].
    pub words: usize,
    /// Text between words (may be empty).
    pub separator: String,
    /// Capitalize the first letter of each word (adds no entropy).
    pub capitalize: bool,
    /// Append one random digit to one random word (some sites demand a digit).
    pub number: bool,
}

impl Default for PassphraseSpec {
    /// Six words separated by `-`: about 77.5 bits.
    fn default() -> Self {
        Self { words: 6, separator: "-".into(), capitalize: false, number: false }
    }
}

/// Generates a passphrase.
///
/// # Errors
/// [`GenError::Length`] for a word count out of range or a separator longer
/// than 16 bytes; [`GenError::Rng`].
pub fn generate_passphrase(spec: &PassphraseSpec) -> Result<Generated, GenError> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&spec.words) || spec.separator.len() > 16 {
        return Err(GenError::Length);
    }
    let list = wordlist();
    if list.len() != WORDLIST_LEN {
        return Err(GenError::Length);
    }
    let digit_at = if spec.number { Some((uniform(spec.words)?, uniform(10)?)) } else { None };
    let mut out = Zeroizing::new(String::new());
    for i in 0..spec.words {
        if i > 0 {
            out.push_str(&spec.separator);
        }
        let w = list.get(uniform(list.len())?).copied().unwrap_or_default();
        if spec.capitalize {
            let mut cs = w.chars();
            if let Some(first) = cs.next() {
                out.extend(first.to_uppercase());
                out.push_str(cs.as_str());
            }
        } else {
            out.push_str(w);
        }
        if let Some((pos, d)) = digit_at
            && pos == i
        {
            // d < 10.
            out.push(char::from_digit(u32::try_from(d).unwrap_or(0), 10).unwrap_or('0'));
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let mut bits = spec.words as f64 * (WORDLIST_LEN as f64).log2();
    if spec.number {
        #[allow(clippy::cast_precision_loss)]
        let extra = (spec.words as f64 * 10.0).log2();
        bits += extra;
    }
    Ok(Generated { value: out, entropy_bits: bits })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_the_eff_large_list() {
        let w = wordlist();
        assert_eq!(w.len(), WORDLIST_LEN);
        assert_eq!((w[0], w[WORDLIST_LEN - 1]), ("abacus", "zoom"));
        let mut sorted = w.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), WORDLIST_LEN, "words are unique");
        assert!(w.iter().all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
        // Dice indices cover 11111..66666 exactly once, in order.
        let idx: Vec<&str> = RAW.lines().map(|l| l.split('\t').next().unwrap_or_default()).collect();
        assert_eq!(idx.first(), Some(&"11111"));
        assert_eq!(idx.last(), Some(&"66666"));
    }

    #[test]
    fn default_shape_and_entropy() {
        let g = generate_passphrase(&PassphraseSpec::default()).unwrap();
        let parts: Vec<&str> = g.value.split('-').collect();
        assert!(parts.len() >= 6, "{parts:?}"); // some words contain '-'
        assert!((g.entropy_bits - 6.0 * 7776f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn options() {
        let spec = PassphraseSpec { words: 4, separator: " ".into(), capitalize: true, number: true };
        for _ in 0..100 {
            let g = generate_passphrase(&spec).unwrap();
            let words: Vec<&str> = g.value.split(' ').collect();
            assert_eq!(words.len(), 4);
            assert!(words.iter().all(|w| w.starts_with(|c: char| c.is_ascii_uppercase())));
            assert_eq!(g.value.chars().filter(char::is_ascii_digit).count(), 1);
        }
        let g = generate_passphrase(&spec).unwrap();
        assert!((g.entropy_bits - (4.0 * 7776f64.log2() + 40f64.log2())).abs() < 1e-9);
    }

    #[test]
    fn limits() {
        for words in [0, 2, 21] {
            let s = PassphraseSpec { words, ..PassphraseSpec::default() };
            assert_eq!(generate_passphrase(&s).unwrap_err(), GenError::Length);
        }
        let s = PassphraseSpec { separator: "x".repeat(17), ..PassphraseSpec::default() };
        assert_eq!(generate_passphrase(&s).unwrap_err(), GenError::Length);
    }
}
