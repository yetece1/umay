//! Strength estimate for passwords people chose, via `zxcvbn`.
//!
//! `zxcvbn` is a third-party estimator; this wrapper bounds what it sees:
//!
//! - Only the first [`MAX_EVALUATED_CHARS`] characters are evaluated. Its run
//!   time grows quickly with length, and characters beyond the cap can only
//!   add strength, so the estimate stays conservative.
//! - It runs under `catch_unwind`; a panic yields `None` ("could not
//!   estimate") instead of crashing the caller. Binaries must install a panic
//!   hook that never prints the payload, since a panic message from string
//!   slicing could quote the input (the CLI does).

use zeroize::Zeroizing;

/// Characters of a password passed to the estimator.
pub const MAX_EVALUATED_CHARS: usize = 100;

/// A strength estimate.
#[derive(Debug, Clone, PartialEq)]
pub struct Strength {
    /// 0 (guessed within 10^3 tries) to 4 (more than 10^10 tries).
    pub score: u8,
    /// `log10` of the estimated number of guesses.
    pub guesses_log10: f64,
    /// Estimated time for an offline attacker making 10^4 guesses per second
    /// (a slow hash), human readable.
    pub offline_slow: String,
    /// The main weakness found, if any.
    pub warning: Option<String>,
    /// How to improve it.
    pub suggestions: Vec<String>,
    /// Stable identifier of the warning: the variant name of the estimator's
    /// warning enum, for callers that translate the text.
    pub warning_code: Option<String>,
    /// Stable identifiers of the suggestions, in the order of `suggestions`.
    pub suggestion_codes: Vec<String>,
    /// Whether only the first [`MAX_EVALUATED_CHARS`] characters were evaluated.
    pub truncated: bool,
}

/// Estimates the strength of `password`. `user_inputs` are words the
/// attacker is likely to try first (user name, site, vault name).
///
/// Returns `None` if the estimator failed.
#[must_use]
pub fn estimate(password: &str, user_inputs: &[&str]) -> Option<Strength> {
    let n = password.chars().count();
    let truncated = n > MAX_EVALUATED_CHARS;
    let input: Zeroizing<String> = Zeroizing::new(password.chars().take(MAX_EVALUATED_CHARS).collect());
    let inputs: Vec<String> = user_inputs.iter().map(|s| s.chars().take(MAX_EVALUATED_CHARS).collect()).collect();
    let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let result = std::panic::catch_unwind(|| {
        let e = zxcvbn::zxcvbn(&input, &refs);
        let (warning, suggestions, warning_code, suggestion_codes) =
            e.feedback().map_or((None, Vec::new(), None, Vec::new()), |f| {
                (
                    f.warning().map(|w| w.to_string()),
                    f.suggestions().iter().map(ToString::to_string).collect(),
                    f.warning().map(|w| format!("{w:?}")),
                    f.suggestions().iter().map(|s| format!("{s:?}")).collect(),
                )
            });
        Strength {
            score: u8::from(e.score()),
            guesses_log10: e.guesses_log10(),
            offline_slow: e.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
            warning,
            suggestions,
            warning_code,
            suggestion_codes,
            truncated,
        }
    });
    result.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_and_strong() {
        let weak = estimate("password1", &[]).unwrap();
        assert!(weak.score <= 1, "{weak:?}");
        assert!(weak.warning.is_some() || !weak.suggestions.is_empty());
        let strong = estimate("vestibule-quarry-ointment-brisket-ladle", &[]).unwrap();
        assert_eq!(strong.score, 4, "{strong:?}");
    }

    #[test]
    fn codes_follow_feedback() {
        let s = estimate("ertyui", &[]).unwrap();
        assert_eq!(s.warning_code.as_deref(), Some("StraightRowsOfKeysAreEasyToGuess"));
        assert!(!s.suggestion_codes.is_empty());
        assert_eq!(s.suggestion_codes.len(), s.suggestions.len());
        assert_eq!(s.warning_code.is_some(), s.warning.is_some());
        let strong = estimate("vestibule-quarry-ointment-brisket-ladle", &[]).unwrap();
        assert_eq!(strong.warning_code, None);
        assert_eq!(strong.suggestion_codes.len(), strong.suggestions.len());
    }

    #[test]
    fn user_inputs_count_against_the_password() {
        let alone = estimate("yusufumay2026", &[]).unwrap();
        let known = estimate("yusufumay2026", &["yusuf", "umay"]).unwrap();
        assert!(known.guesses_log10 < alone.guesses_log10, "{alone:?} {known:?}");
    }

    #[test]
    fn long_and_odd_inputs_are_bounded() {
        let long = "ab".repeat(50_000);
        let t = std::time::Instant::now();
        let s = estimate(&long, &[]).unwrap();
        assert!(s.truncated);
        assert!(t.elapsed().as_secs() < 5);
        for odd in ["", "é", "🦀🦀🦀", "\u{0}\u{1}", "a\u{301}b\u{301}"] {
            let _ = estimate(odd, &["é"]);
        }
    }
}
