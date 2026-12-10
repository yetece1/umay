//! The device context: state directory, Secret Key storage and vault
//! selection. No prompts and no output; front ends add those.

use std::path::{Path, PathBuf};

use umay_crypto::SecretKey;
use umay_sys::secret_store::{Backend, SecretStore, StoreError};
use umay_vault::local::{KnownVault, LocalState, Profile, hex};
use umay_vault::session;

use crate::error::AppError;

/// Everything a command needs that is not interactive.
pub struct Context {
    /// The device-local state directory.
    pub dir: PathBuf,
    /// Where the Secret Key lives.
    pub store: SecretStore,
}

impl Context {
    /// Opens the context for `state_dir` (made absolute), or the platform
    /// default, creating the private directory. With `file_store` the Secret
    /// Key lives only in the owner-only file, never in the platform keyring.
    ///
    /// # Errors
    /// [`AppError::NoHome`] without a home directory, [`AppError::Io`] if the
    /// directory cannot be created.
    pub fn new(state_dir: Option<&Path>, file_store: bool) -> Result<Self, AppError> {
        let dir = match state_dir {
            Some(d) => std::path::absolute(d)?,
            None => umay_sys::fs::state_dir().ok_or(AppError::NoHome)?,
        };
        umay_sys::fs::create_private_dir(&dir)?;
        let store = SecretStore::new(dir.clone(), !file_store);
        Ok(Self { dir, store })
    }

    /// The directory holding the vault-file lock files.
    #[must_use]
    pub fn lock_dir(&self) -> PathBuf {
        session::lock_dir(&self.dir)
    }

    /// Current local state without writing anything.
    ///
    /// # Errors
    /// [`AppError::Local`] if the state file is unreadable or damaged.
    pub fn state(&self) -> Result<LocalState, AppError> {
        Ok(match LocalState::load(&self.dir)? {
            Some(s) => s,
            None => LocalState::new()?,
        })
    }

    /// Read-modify-write of the local state under its lock.
    ///
    /// # Errors
    /// Whatever `f` returns, or [`AppError::Local`] for the lock and write.
    pub fn update_state<T>(&self, f: impl FnOnce(&mut LocalState) -> Result<T, AppError>) -> Result<T, AppError> {
        LocalState::update(&self.dir, f)
    }

    /// The device profile.
    ///
    /// # Errors
    /// [`AppError::NoProfile`].
    pub fn require_profile(state: &LocalState) -> Result<Profile, AppError> {
        state.profile.clone().ok_or(AppError::NoProfile)
    }

    /// Loads the profile's Secret Key from secure storage.
    ///
    /// # Errors
    /// [`AppError::SecretKeyMissing`], or [`AppError::Store`] if the stored
    /// value is damaged or the backend fails.
    pub fn load_secret_key(&self, profile: &Profile) -> Result<(SecretKey, Backend), AppError> {
        let Some((bytes, backend)) = self.store.load(&profile.secret_key_name())? else {
            return Err(AppError::SecretKeyMissing);
        };
        let text = core::str::from_utf8(&bytes).map_err(|_| StoreError::Corrupted)?;
        let sk = SecretKey::parse(text).map_err(|_| StoreError::Corrupted)?;
        Ok((sk, backend))
    }

    /// Selects a vault: `sel` as alias, absolute path, or a hex id prefix of
    /// at least four characters; without `sel`, the device default.
    ///
    /// # Errors
    /// [`AppError::NoVaultRegistered`], [`AppError::DefaultVaultMissing`],
    /// [`AppError::AmbiguousVault`], [`AppError::VaultNotFound`].
    pub fn select_vault(&self, state: &LocalState, sel: Option<&str>) -> Result<KnownVault, AppError> {
        select_vault(state, sel)
    }
}

fn select_vault(state: &LocalState, sel: Option<&str>) -> Result<KnownVault, AppError> {
    let Some(sel) = sel else {
        let id = state.default_vault.ok_or(AppError::NoVaultRegistered)?;
        return state.vault(&id).cloned().ok_or(AppError::DefaultVaultMissing);
    };
    if let Some(v) = state.vaults.iter().find(|v| v.alias.as_deref() == Some(sel)) {
        return Ok(v.clone());
    }
    if let Ok(p) = std::path::absolute(sel)
        && let Some(v) = state.vaults.iter().find(|v| v.path == p)
    {
        return Ok(v.clone());
    }
    let lower = sel.to_ascii_lowercase();
    if lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let hits: Vec<_> = state.vaults.iter().filter(|v| hex(&v.vault_id).starts_with(&lower)).collect();
        if let [one] = hits.as_slice() {
            return Ok((*one).clone());
        }
        if hits.len() > 1 {
            return Err(AppError::AmbiguousVault(sel.to_owned()));
        }
    }
    Err(AppError::VaultNotFound(sel.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on every OS.
    fn vault_path(name: &str) -> PathBuf {
        std::env::temp_dir().join("vaults").join(name)
    }

    fn state() -> LocalState {
        let mut s = LocalState::new().unwrap();
        let mut a = [0xab; 16];
        a[2] = 0x01;
        let mut b = [0xab; 16];
        b[2] = 0x02;
        s.register_vault(a, vault_path("a.umay"), Some("home".into())).unwrap();
        s.register_vault(b, vault_path("b.umay"), None).unwrap();
        s
    }

    fn id_of(v: &KnownVault) -> u8 {
        v.vault_id[2]
    }

    #[test]
    fn select_default() {
        assert_eq!(id_of(&select_vault(&state(), None).unwrap()), 1);
    }

    #[test]
    fn select_without_vaults_or_default() {
        let s = LocalState::new().unwrap();
        assert!(matches!(select_vault(&s, None), Err(AppError::NoVaultRegistered)));
        let mut s = state();
        s.default_vault = Some([0; 16]);
        assert!(matches!(select_vault(&s, None), Err(AppError::DefaultVaultMissing)));
    }

    #[test]
    fn select_by_alias() {
        assert_eq!(id_of(&select_vault(&state(), Some("home")).unwrap()), 1);
    }

    #[test]
    fn select_by_path() {
        assert_eq!(id_of(&select_vault(&state(), vault_path("b.umay").to_str()).unwrap()), 2);
    }

    #[test]
    fn select_by_hex_prefix() {
        assert_eq!(id_of(&select_vault(&state(), Some("abab02")).unwrap()), 2);
        assert_eq!(id_of(&select_vault(&state(), Some("ABAB01")).unwrap()), 1);
    }

    #[test]
    fn ambiguous_prefix_is_error() {
        let e = select_vault(&state(), Some("abab")).unwrap_err();
        assert!(matches!(e, AppError::AmbiguousVault(_)));
        assert_eq!(e.to_string(), "\"abab\" matches several vaults");
    }

    #[test]
    fn short_prefix_not_used() {
        let e = select_vault(&state(), Some("aba")).unwrap_err();
        assert!(matches!(e, AppError::VaultNotFound(_)));
        assert_eq!(e.to_string(), "no known vault \"aba\"; see `umay vault list`");
    }
}
