//! `umay breach`, `umay audit` and `umay clock check`: the only commands that
//! use the network, and only because the user ran them (`THREAT_MODEL.md` G12).

use umay_breach::{Hibp, Status, Transport, check, check_many, parse_http_date};
use umay_vault::local::hex;
use umay_vault::model::{KindBody, SecretText};

use crate::cli::ClockCommand;
use crate::ctx::{Ctx, note, now};
use crate::error::{CliError, Result, exit};
use crate::out::Out;

const PRIVACY_NOTE: &str =
    "asking Have I Been Pwned; only the first 5 characters of each password's SHA-1 hash are sent";

fn describe(s: &Status) -> String {
    match s {
        Status::Breached { count } => format!("found in breaches {count} times"),
        Status::NotFound => "not found in known breaches".into(),
        Status::Unknown(why) => format!("unknown ({why}); this does NOT mean it is safe"),
    }
}

/// `umay breach [item]`.
pub fn breach(ctx: &mut Ctx, out: &mut Out, item: Option<&str>) -> Result<()> {
    let status = if let Some(sel) = item {
        let mut s = ctx.open_session()?;
        let id = s.resolve(sel, false)?;
        let (item, _) = s.get(id)?;
        let pw = match &item.data.body {
            Some(KindBody::Login(l)) => l.password.clone(),
            _ => None,
        }
        .ok_or_else(|| CliError::with_code(exit::NOT_FOUND, "the item has no password"))?;
        note(PRIVACY_NOTE);
        check(&Hibp::new(), pw.expose())
    } else {
        let pw = ctx.prompt.secret("Password to check")?;
        note(PRIVACY_NOTE);
        check(&Hibp::new(), &pw)
    };
    out.line(&describe(&status))?;
    match status {
        Status::Breached { .. } => {
            Err(CliError::with_code(exit::BREACHED, "change this password everywhere it is used"))
        }
        Status::NotFound => Ok(()),
        Status::Unknown(_) => Err(CliError::with_code(exit::FAILURE, "the breach check failed")),
    }
}

/// `umay audit [--breach]`: weak, reused and (optionally) breached passwords.
///
/// Without `--breach` this goes through the session (the agent, when it holds
/// the vault). With `--breach` every password is needed in this process, which
/// is a bulk read (`THREAT_MODEL.md` A-2), so the vault is opened directly and
/// the master password asked again.
pub fn audit(ctx: &mut Ctx, out: &mut Out, online: bool) -> Result<()> {
    let (entries, breached) = if online {
        let s = ctx.unlock()?;
        let (entries, passwords) = umay_app::audit::passwords_for_audit(&s);
        drop(s);
        note(PRIVACY_NOTE);
        let pws: Vec<&str> = passwords.iter().map(SecretText::expose).collect();
        let breached = check_many(&Hibp::new(), &pws);
        (entries, breached)
    } else {
        (ctx.open_session()?.audit()?, Vec::new())
    };

    let (mut weak, mut reused, mut found, mut unknown) = (0usize, 0usize, 0usize, 0usize);
    for (k, e) in entries.iter().enumerate() {
        let mut issues = Vec::new();
        if let Some(score) = e.weak_score {
            weak += 1;
            issues.push(format!("weak ({score}/4)"));
        }
        if e.reused_in > 1 {
            reused += 1;
            issues.push(format!("reused in {} items", e.reused_in));
        }
        match breached.get(k) {
            Some(Status::Breached { count }) => {
                found += 1;
                issues.push(format!("found in breaches {count} times"));
            }
            Some(Status::Unknown(_)) => unknown += 1,
            _ => {}
        }
        if !issues.is_empty() {
            out.line(&format!("{} {}: {}", &hex(&e.id.0)[..8], e.title.as_str(), issues.join(", ")))?;
        }
    }
    let breach_part = if online { format!(", {found} breached") } else { String::new() };
    note(&format!("{} passwords checked: {weak} weak, {reused} reused{breach_part}", entries.len()));
    if !online {
        note("run `umay audit --breach` to also check them against Have I Been Pwned");
    }
    if unknown > 0 {
        note(&format!("the breach check failed for {unknown} passwords; that does NOT mean they are safe"));
    }
    Ok(())
}

/// Offsets beyond this make TOTP codes unreliable.
const CLOCK_TOLERANCE_SECS: i64 = 30;

/// `umay clock check`.
pub fn clock(out: &mut Out, cmd: &ClockCommand) -> Result<()> {
    match cmd {
        ClockCommand::Check => {
            note("asking api.pwnedpasswords.com for the time (the request carries no data about you)");
            // A fixed, meaningless prefix: the reply's Date header is all we use.
            let r = Hibp::new().range("00000").map_err(|e| CliError::new(format!("clock check failed: {e}")))?;
            let server = r
                .date
                .as_deref()
                .and_then(parse_http_date)
                .ok_or_else(|| CliError::new("the server sent no usable Date header"))?;
            let offset = now() - server;
            let dir = if offset >= 0 { "ahead of" } else { "behind" };
            out.line(&format!("This device's clock is {} s {dir} the server (±1 s).", offset.abs()))?;
            if offset.abs() > CLOCK_TOLERANCE_SECS {
                note("warning: TOTP codes may be wrong; enable automatic time synchronisation (NTP)");
                return Err(CliError::with_code(exit::FAILURE, ""));
            }
            Ok(())
        }
    }
}
