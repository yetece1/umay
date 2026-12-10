//! The passwords behind an audit, for a whole-vault breach check.
//!
//! The check itself (`umay_breach::check_many`) stays in the front ends:
//! `umay-app` has no network code (`deny.toml`, `THREAT_MODEL.md` A-5).

use umay_agent::proto::AuditEntry;
use umay_vault::model::{KindBody, SecretText};
use umay_vault::session::OpenVault;

/// The audit rows of `open` (`umay_agent::ops::audit`) and, in the same
/// order, each row's password. Needs every password in this process: a bulk
/// read, so `open` comes from [`crate::direct::open`] with the master
/// password typed for it, never from the agent session.
#[must_use]
pub fn passwords_for_audit(open: &OpenVault) -> (Vec<AuditEntry>, Vec<SecretText>) {
    let entries = umay_agent::ops::audit(open);
    let passwords = entries
        .iter()
        .map(|e| match open.vault.get(e.id).and_then(|i| i.data.body.as_ref()) {
            Some(KindBody::Login(l)) => l.password.clone().unwrap_or_else(|| SecretText::new("")),
            _ => SecretText::new(""),
        })
        .collect();
    (entries, passwords)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PASSWORD, fixture, open};

    #[test]
    fn passwords_follow_the_audit_rows() {
        let f = fixture("audit", &[("A", "pw-a"), ("B", "shared"), ("C", "shared"), ("Empty", "")]);
        let s = open(&f, PASSWORD);
        let (entries, passwords) = passwords_for_audit(&s);
        assert_eq!(entries.len(), 3);
        assert_eq!(passwords.len(), entries.len());
        for (e, p) in entries.iter().zip(&passwords) {
            let want = match e.title.as_str() {
                "A" => "pw-a",
                "B" | "C" => "shared",
                other => panic!("unexpected row {other}"),
            };
            assert_eq!(p.expose(), want);
        }
    }
}
