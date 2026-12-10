//! TOTP glue between the vault model and `umay-totp`.

use umay_app::AppError;
use umay_app::totp::{ClockWarning, clock_warnings};
use umay_vault::model::TotpParams;
use zeroize::Zeroizing;

use crate::ctx::{Ctx, note, now};
use crate::error::{CliError, Result, exit};
use crate::out::Out;

/// Parses a Base32 secret or an `otpauth://` URI.
pub fn parse(input: &str) -> Result<TotpParams> {
    umay_app::totp::parse(input).map_err(|e| match e {
        AppError::Totp(m) => CliError::with_code(exit::USAGE, m),
        other => other.into(),
    })
}

/// Prompts (hidden) for a TOTP secret or URI.
pub fn ask(ctx: &mut Ctx) -> Result<TotpParams> {
    let s = ctx.prompt.secret("TOTP secret (Base32) or otpauth:// URI")?;
    parse(&s)
}

pub use umay_app::totp::params_of;

/// The current code and the seconds it stays valid.
pub fn code_now(p: &TotpParams) -> Result<(Zeroizing<String>, u32)> {
    let c = umay_app::totp::code_at(p, unix_now()?)?;
    Ok((c.code, c.seconds_left))
}

fn unix_now() -> Result<u64> {
    u64::try_from(now()).map_err(|_| CliError::new("the system clock is before 1970"))
}

/// `show` lines for TOTP parameters.
pub fn show(out: &mut Out, p: &TotpParams, reveal: bool) -> Result<()> {
    let g = umay_app::totp::generator(p)?;
    let desc = format!("{}, {} digits, {} s", g.algorithm().name(), g.digits(), g.period());
    out.line(&format!("{:<14} {desc}", "TOTP"))?;
    if let Some(i) = &g.issuer {
        out.line(&format!("{:<14} {i}", "TOTP issuer"))?;
    }
    if let Some(a) = &g.account {
        out.line(&format!("{:<14} {a}", "TOTP account"))?;
    }
    if reveal {
        let (code, left) = code_now(p)?;
        out.line(&format!("{:<14} {} ({left} s left)", "TOTP code", code.as_str()))?;
    }
    Ok(())
}

/// Warns (stderr) when TOTP codes are likely wrong because of the clock:
/// the OS says it is not synchronized, or the vault holds timestamps from
/// the future.
pub fn warn_clock(latest_change: i64) {
    for w in clock_warnings(now(), latest_change) {
        match w {
            ClockWarning::Unsynchronized => note(
                "warning: the system clock is not synchronized (NTP is off or has not synced); TOTP codes may be wrong",
            ),
            ClockWarning::Behind { minutes } => note(&format!(
                "warning: this device's clock seems about {minutes} minutes behind (the vault has changes dated later); \
                 TOTP codes may be wrong"
            )),
        }
    }
}

/// `umay totp <item> [--window]`.
pub fn cmd(ctx: &mut Ctx, out: &mut Out, sel: &str, window: bool, copy: crate::cli::CopyArgs) -> Result<()> {
    let mut s = ctx.open_session()?;
    let id = s.resolve(sel, false)?;
    let (item, _) = s.get(id)?;
    let info = s.info()?;
    let p = params_of(&item).ok_or_else(|| CliError::with_code(exit::NOT_FOUND, "the item has no TOTP secret"))?;
    warn_clock(info.latest_change);
    if window {
        // Most servers accept one step either side; this helps with small drift.
        let g = umay_app::totp::generator(p)?;
        let t = unix_now()?;
        let step = g.step(t);
        for (label, st) in [("previous", step.checked_sub(1)), ("current", Some(step)), ("next", step.checked_add(1))] {
            if let Some(st) = st {
                out.line(&format!("{}  {label}", g.code_for_step(st).as_str()))?;
            }
        }
        out.flush()?;
        note(&format!("current code valid for {} more seconds", g.remaining(t)));
        return Ok(());
    }
    let (code, left) = code_now(p)?;
    crate::clipboard::emit(out, &code, copy, Some(info.clipboard_clear_secs))?;
    note(&format!("valid for {left} more seconds"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use umay_vault::model::{SecretText, TotpAlgorithm};

    #[test]
    fn base32_and_uri_input() {
        let p = parse(" JBSWY3DPEHPK3PXP ").unwrap();
        assert_eq!((p.digits, p.period, p.algorithm), (None, None, None));
        let p = parse("OTPAUTH://totp/I:a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8").unwrap();
        assert_eq!((p.digits, p.algorithm), (Some(8), Some(TotpAlgorithm::Sha512)));
        assert_eq!(p.issuer.as_ref().map(SecretText::expose), Some("I"));
        assert!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
    }
}
