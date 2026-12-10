//! `umay generate`, `umay strength`, and strength warnings for item passwords.

use umay_gen::{PassphraseSpec, PasswordSpec, estimate, generate_passphrase, generate_password};

use crate::cli::GenerateArgs;
use crate::ctx::{Ctx, note};
use crate::error::{CliError, Result, exit};
use crate::out::Out;

/// `umay generate`.
pub fn generate(out: &mut Out, a: &GenerateArgs) -> Result<()> {
    let g = if let Some(words) = a.words {
        generate_passphrase(&PassphraseSpec {
            words,
            separator: a.separator.clone(),
            capitalize: a.capitalize,
            number: a.number,
        })
    } else {
        generate_password(&PasswordSpec {
            length: a.length,
            lower: !a.no_lower,
            upper: !a.no_upper,
            digits: !a.no_digits,
            symbols: !a.no_symbols,
            avoid_ambiguous: a.avoid_ambiguous,
        })
    }
    .map_err(|e| {
        let hint = match e {
            umay_gen::GenError::Length => " (length 4..=128, words 3..=20)",
            _ => "",
        };
        CliError::with_code(exit::USAGE, format!("{e}{hint}"))
    })?;
    crate::clipboard::emit(out, &g.value, a.copy, None)?;
    note(&format!("about {:.0} bits of entropy", g.entropy_bits));
    Ok(())
}

/// `umay strength`: reads a password (hidden) and reports the estimate.
pub fn strength(ctx: &mut Ctx, out: &mut Out) -> Result<()> {
    let pw = ctx.prompt.secret("Password to check")?;
    let s = estimate(&pw, &[]).ok_or_else(|| CliError::new("the strength could not be estimated"))?;
    let label = ["very weak", "weak", "fair", "strong", "very strong"].get(usize::from(s.score)).unwrap_or(&"?");
    out.line(&format!("Strength:      {}/4 ({label})", s.score))?;
    out.line(&format!("Guesses:       about 10^{:.0}", s.guesses_log10))?;
    out.line(&format!("Offline crack: {} at 10^4 guesses/s (slow hash)", s.offline_slow))?;
    if let Some(w) = &s.warning {
        out.line(&format!("Warning:       {w}"))?;
    }
    for sug in &s.suggestions {
        out.line(&format!("Suggestion:    {sug}"))?;
    }
    if s.truncated {
        out.line(&format!(
            "Note:          only the first {} characters were evaluated",
            umay_gen::MAX_EVALUATED_CHARS
        ))?;
    }
    Ok(())
}

/// Warns (stderr) when a password stored in an item is easy to guess.
pub fn warn_if_weak(pw: &str, username: Option<&str>) {
    let hints: Vec<&str> = username.into_iter().collect();
    if let Some(s) = estimate(pw, &hints)
        && s.score < 3
    {
        let why = s.warning.map(|w| format!(": {w}")).unwrap_or_default();
        note(&format!("warning: this password is easy to guess (strength {}/4){why}", s.score));
    }
}
