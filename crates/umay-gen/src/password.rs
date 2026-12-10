//! Random character passwords.

use zeroize::Zeroizing;

use crate::{GenError, Generated, uniform};

/// Shortest password the generator produces.
pub const MIN_LENGTH: usize = 4;
/// Longest password the generator produces.
pub const MAX_LENGTH: usize = 128;
/// Symbol set: printable ASCII punctuation without quotes, backslash,
/// backtick and space, which break shells, CSV files and some web forms.
pub const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Characters that are easy to confuse when read or typed.
pub const AMBIGUOUS: &str = "Il1|O0o";

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";

/// Settings for [`generate_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct PasswordSpec {
    /// Length in characters, [`MIN_LENGTH`]..=[`MAX_LENGTH`].
    pub length: usize,
    /// Include `a-z`.
    pub lower: bool,
    /// Include `A-Z`.
    pub upper: bool,
    /// Include `0-9`.
    pub digits: bool,
    /// Include [`SYMBOLS`].
    pub symbols: bool,
    /// Leave out [`AMBIGUOUS`].
    pub avoid_ambiguous: bool,
}

impl Default for PasswordSpec {
    /// 20 characters from all classes: about 129 bits.
    fn default() -> Self {
        Self { length: 20, lower: true, upper: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

impl PasswordSpec {
    fn classes(&self) -> Vec<Vec<char>> {
        [(self.lower, LOWER), (self.upper, UPPER), (self.digits, DIGITS), (self.symbols, SYMBOLS)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, set)| set.chars().filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect())
            .collect()
    }
}

/// `log2` of the number of length-`len` strings over the union of `sizes`
/// (disjoint classes) that contain at least one character of every class,
/// by inclusion-exclusion:
/// `total^len * sum over subsets S of (-1)^|S| * (1 - |S|/total)^len`.
fn constrained_entropy(sizes: &[usize], len: usize) -> f64 {
    let total: usize = sizes.iter().sum();
    #[allow(clippy::cast_precision_loss)] // small counts
    let t = total as f64;
    let k = sizes.len();
    let mut fraction = 0.0;
    for mask in 0u32..(1 << k) {
        let missing: usize = (0..k).filter(|i| mask & (1 << i) != 0).map(|i| sizes[i]).sum();
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let term = ((t - missing as f64) / t).powi(len as i32);
        if mask.count_ones() % 2 == 0 {
            fraction += term;
        } else {
            fraction -= term;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let bits = len as f64 * t.log2() + fraction.log2();
    bits
}

/// Generates a password. Every enabled class appears at least once; among
/// passwords with that property the output is uniform (whole passwords that
/// miss a class are rejected and drawn again).
///
/// # Errors
/// [`GenError`].
pub fn generate_password(spec: &PasswordSpec) -> Result<Generated, GenError> {
    let classes = spec.classes();
    if classes.is_empty() {
        return Err(GenError::NoClasses);
    }
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&spec.length) || spec.length < classes.len() {
        return Err(GenError::Length);
    }
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    let mut buf = Zeroizing::new(String::with_capacity(spec.length * 4));
    loop {
        buf.clear();
        for _ in 0..spec.length {
            let c = alphabet.get(uniform(alphabet.len())?).copied().ok_or(GenError::Length)?;
            buf.push(c);
        }
        if classes.iter().all(|cl| buf.chars().any(|c| cl.contains(&c))) {
            break;
        }
    }
    let sizes: Vec<usize> = classes.iter().map(Vec::len).collect();
    Ok(Generated { value: buf, entropy_bits: constrained_entropy(&sizes, spec.length) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_has_all_classes_and_length() {
        for _ in 0..200 {
            let g = generate_password(&PasswordSpec::default()).unwrap();
            let v = g.value.as_str();
            assert_eq!(v.chars().count(), 20);
            assert!(v.chars().any(|c| c.is_ascii_lowercase()));
            assert!(v.chars().any(|c| c.is_ascii_uppercase()));
            assert!(v.chars().any(|c| c.is_ascii_digit()));
            assert!(v.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!v.contains(['"', '\'', '\\', '`', ' ']));
        }
    }

    #[test]
    fn entropy_matches_counting() {
        // Unconstrained single class: exactly len * log2(n).
        let g = generate_password(&PasswordSpec {
            length: 10,
            lower: false,
            upper: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: false,
        })
        .unwrap();
        assert!((g.entropy_bits - 10.0 * 10f64.log2()).abs() < 1e-9);
        // Two classes of 2 and 1 symbols, length 2: strings with both = 2*2*1 = 4.
        assert!((constrained_entropy(&[2, 1], 2) - 4f64.log2()).abs() < 1e-9);
        // Default: a little under 20 * log2(90).
        let d = generate_password(&PasswordSpec::default()).unwrap().entropy_bits;
        assert!(d > 128.0 && d < 20.0 * 90f64.log2(), "{d}");
    }

    #[test]
    fn ambiguous_characters_can_be_avoided() {
        let spec = PasswordSpec { length: 128, avoid_ambiguous: true, ..PasswordSpec::default() };
        for _ in 0..50 {
            let g = generate_password(&spec).unwrap();
            assert!(!g.value.chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn limits() {
        let none =
            PasswordSpec { lower: false, upper: false, digits: false, symbols: false, ..PasswordSpec::default() };
        assert_eq!(generate_password(&none).unwrap_err(), GenError::NoClasses);
        for length in [0, 3, 129] {
            let s = PasswordSpec { length, ..PasswordSpec::default() };
            assert_eq!(generate_password(&s).unwrap_err(), GenError::Length);
        }
        let s = PasswordSpec { length: 4, ..PasswordSpec::default() };
        assert_eq!(generate_password(&s).unwrap().value.chars().count(), 4);
    }

    #[test]
    fn debug_is_redacted() {
        let g = generate_password(&PasswordSpec::default()).unwrap();
        let d = format!("{g:?}");
        assert!(d.contains("REDACTED") && !d.contains(g.value.as_str()));
    }
}
