//! Changing the user-editable vault settings in direct mode.

use umay_vault::model::SettingsChange;
use umay_vault::session::{Notices, OpenVault};

use crate::{AppError, Context};

/// Applies `change` to an opened vault and saves it, only if a stored value
/// changed (the meta is then stamped for the merge, `VAULT_FORMAT.md` §10.2).
///
/// # Errors
/// [`AppError::Vault`] with [`umay_vault::VaultError::InvalidSetting`] for a
/// value out of range (nothing changes), [`AppError::Session`] for the save
/// (the file on disk is then unchanged).
pub fn change_vault_settings(
    ctx: &Context,
    open: &mut OpenVault,
    change: &SettingsChange,
    now: i64,
) -> Result<Notices, AppError> {
    if !open.vault.change_settings(change, open.write_ctx(now))? {
        return Ok(Notices::default());
    }
    Ok(open.save(&ctx.dir, now)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PASSWORD, fixture, open};
    use umay_vault::VaultError;

    fn idle(v: Option<u64>) -> SettingsChange {
        SettingsChange { autolock_desktop_secs: Some(v), ..SettingsChange::default() }
    }

    #[test]
    fn change_is_saved_and_stamped() {
        let f = fixture("settings", &[]);
        let mut s = open(&f, PASSWORD);
        change_vault_settings(&f.ctx, &mut s, &idle(Some(120)), 300).unwrap();
        let s = open(&f, PASSWORD);
        let meta = &s.vault.manifest().meta;
        assert_eq!(meta.settings.autolock_desktop_secs, Some(120));
        assert_eq!(meta.changed_at, Some(300));
    }

    #[test]
    fn no_change_writes_nothing() {
        let f = fixture("settings-same", &[]);
        let before = f.file();
        let mut s = open(&f, PASSWORD);
        // The default when no value is stored is no change.
        change_vault_settings(&f.ctx, &mut s, &idle(None), 300).unwrap();
        change_vault_settings(&f.ctx, &mut s, &SettingsChange::default(), 300).unwrap();
        assert_eq!(f.file(), before);
    }

    #[test]
    fn out_of_range_writes_nothing() {
        let f = fixture("settings-range", &[]);
        let before = f.file();
        let mut s = open(&f, PASSWORD);
        for change in [
            idle(Some(59)),
            idle(Some(86_401)),
            SettingsChange { clipboard_clear_secs: Some(Some(0)), ..SettingsChange::default() },
            SettingsChange { clipboard_clear_secs: Some(Some(3_601)), ..SettingsChange::default() },
        ] {
            let e = change_vault_settings(&f.ctx, &mut s, &change, 300).unwrap_err();
            assert!(matches!(e, AppError::Vault(VaultError::InvalidSetting(_))), "{e:?}");
        }
        assert_eq!(f.file(), before);
    }
}
