//! Direct mode: opening a vault in this process with the master password,
//! without the agent.
//!
//! Used for what the agent session must not do on its own: bulk reads (the
//! whole-vault breach check) and credential or settings changes, each of
//! which asks for the master password again (`THREAT_MODEL.md` A-2).

use umay_crypto::MasterPassword;
use umay_vault::local::KnownVault;
use umay_vault::session::{self, Credentials, Notices, OpenVault, RollbackPolicy};

use crate::{AppError, Context};

/// Opens `known` with `password` and the profile's Secret Key, then merges
/// sync conflict copies (which may write the vault).
///
/// A suspected rollback is refused, never accepted: the caller sends the
/// user through the normal unlock, which offers the explicit accept.
///
/// # Errors
/// [`AppError::NoProfile`], [`AppError::SecretKeyMissing`],
/// [`AppError::Session`] (`Open` for a wrong password or damaged file,
/// `SuspectedRollback`, `Read`, ...).
pub fn open(ctx: &Context, known: &KnownVault, password: &MasterPassword) -> Result<(OpenVault, Notices), AppError> {
    let state = ctx.state()?;
    let profile = Context::require_profile(&state)?;
    // A missing file is reported before the key derivation.
    let file = session::read_vault_file(known)?;
    let (sk, _) = ctx.load_secret_key(&profile)?;
    let creds = Credentials::Password { password, secret_key: &sk };
    Ok(OpenVault::open_bytes(
        &ctx.dir,
        known.clone(),
        state.device_id,
        &file,
        creds,
        RollbackPolicy::Refuse,
        crate::now(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PASSWORD, fixture, pw};
    use umay_vault::session::SessionError;

    #[test]
    fn opens_with_the_right_password_only() {
        let f = fixture("direct-open", &[("Site", "pw-1")]);
        let (s, _) = open(&f.ctx, &f.known(), &pw(PASSWORD)).unwrap();
        assert_eq!(s.vault.vault_id(), f.vault_id);
        let e = open(&f.ctx, &f.known(), &pw("not the password")).unwrap_err();
        assert!(matches!(e, AppError::Session(SessionError::Open(_))), "{e:?}");
    }

    #[test]
    fn suspected_rollback_is_refused() {
        let f = fixture("direct-rollback", &[]);
        let old = f.file();
        let (mut s, _) = open(&f.ctx, &f.known(), &pw(PASSWORD)).unwrap();
        s.vault
            .create_item(umay_vault::model::ItemKind::Login, crate::testutil::login("New", "x"), s.write_ctx(200))
            .unwrap();
        s.save(&f.ctx.dir, 200).unwrap();
        std::fs::write(&f.vault_path, &old).unwrap();
        let e = open(&f.ctx, &f.known(), &pw(PASSWORD)).unwrap_err();
        assert!(matches!(e, AppError::Session(SessionError::SuspectedRollback(_))), "{e:?}");
        // Nothing was accepted: the file is still the old one.
        assert_eq!(f.file(), old);
    }

    #[test]
    fn without_profile_or_secret_key() {
        let f = fixture("direct-nosk", &[]);
        let name = f.ctx.state().unwrap().profile.unwrap().secret_key_name();
        f.ctx.store.delete(&name).unwrap();
        let e = open(&f.ctx, &f.known(), &pw(PASSWORD)).unwrap_err();
        assert!(matches!(e, AppError::SecretKeyMissing), "{e:?}");
    }
}
