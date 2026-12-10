//! Setting up a device: creating a profile and vaults, enrolling a device
//! with a Recovery Kit, registering and forgetting vaults, removing an unused
//! profile, and the Recovery Kit's data.
//!
//! Nothing here asks the user anything: the front end asks first and passes
//! the answers in (the master password, already checked with
//! [`crate::password::check_new_master_password`]; whether the Secret Key may
//! go to the owner-only file when no keyring is reachable).
//!
//! Order rules: the Secret Key is stored before the profile that names it is
//! written, and deleted before that profile is removed. A failure can leave
//! a profile whose key is missing (reported, and the step can be retried),
//! never a profile written without its key; a key whose profile could not
//! be written is deleted again.

use core::fmt;
use core::fmt::Write as _;
use std::path::{Path, PathBuf};

use secrecy::ExposeSecret;
use umay_crypto::{MasterPassword, SecretKey, SlotType, calibrate};
use umay_sys::secret_store::{Backend, StoreError};
use umay_vault::local::{KnownVault, LocalState, LocalStateError, Profile};
use umay_vault::model::{DeviceId, SecretText, VaultMeta};
use umay_vault::rollback::{HighWaterMark, RollbackStatus};
use umay_vault::session::{Notices, OpenVault, RollbackInfo, RollbackPolicy, SessionError};
use umay_vault::{Unlock, Vault, VaultError, WriteContext, store};
use zeroize::{Zeroize, Zeroizing};

use crate::{AppError, Context};

/// Modules of light border around the QR code on each side (the QR
/// standard's quiet zone for regular codes).
pub const QR_QUIET_ZONE: usize = 4;

/// Stores the profile's Secret Key: in the platform keyring when this store
/// uses it, else (or when the keyring is unreachable and `allow_file` is set)
/// in the owner-only file. A store that does not use the platform (an
/// explicit file-store choice) writes the file regardless of `allow_file`.
///
/// # Errors
/// [`AppError::KeyringUnavailable`] when no keyring is reachable and
/// `allow_file` is false (nothing is written); [`AppError::Store`].
pub fn save_secret_key(
    ctx: &Context,
    profile: &Profile,
    sk: &SecretKey,
    allow_file: bool,
) -> Result<Backend, AppError> {
    let name = profile.secret_key_name();
    let text = sk.to_display_string();
    let bytes = text.expose_secret().as_bytes();
    if ctx.store.uses_platform() {
        match ctx.store.save_platform(&name, bytes) {
            Ok(b) => return Ok(b),
            Err(StoreError::Unavailable) if allow_file => {}
            Err(StoreError::Unavailable) => return Err(AppError::KeyringUnavailable),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(ctx.store.save_file(&name, bytes)?)
}

/// A profile just created by [`create_profile`].
#[derive(Debug)]
pub struct NewProfile {
    /// The profile as written to the local state.
    pub profile: Profile,
    /// Its new Secret Key.
    pub secret_key: SecretKey,
    /// Where the Secret Key was stored.
    pub backend: Backend,
}

/// Creates this device's profile: a random profile id and Secret Key, the
/// key stored (see [`save_secret_key`]), then the profile written with
/// `kit_pending` (the Recovery Kit not confirmed yet).
///
/// # Errors
/// [`AppError::AlreadyEnrolled`] if the device has a profile (checked again
/// under the state lock; a key stored meanwhile is deleted again),
/// [`AppError::KeyringUnavailable`], [`AppError::Store`],
/// [`AppError::Local`].
pub fn create_profile(ctx: &Context, allow_file: bool, kit_pending: bool, now: i64) -> Result<NewProfile, AppError> {
    if ctx.state()?.profile.is_some() {
        return Err(AppError::AlreadyEnrolled);
    }
    let mut profile = Profile::new(umay_crypto::rng::array().map_err(VaultError::Crypto)?, now);
    profile.kit_pending = kit_pending;
    let secret_key = SecretKey::generate().map_err(VaultError::Crypto)?;
    let backend = save_secret_key(ctx, &profile, &secret_key, allow_file)?;
    let p = profile.clone();
    write_profile_or_forget_key(ctx, &profile, move |s| {
        s.profile = Some(p);
        Ok(())
    })?;
    Ok(NewProfile { profile, secret_key, backend })
}

/// Writes a new profile with `f` under the state lock, refusing if one
/// appeared meanwhile. On any failure the just-stored Secret Key of
/// `profile` is deleted again, so no key is left without its profile.
fn write_profile_or_forget_key<T>(
    ctx: &Context,
    profile: &Profile,
    f: impl FnOnce(&mut LocalState) -> Result<T, AppError>,
) -> Result<T, AppError> {
    let r = ctx.update_state(|s| {
        if s.profile.is_some() {
            return Err(AppError::AlreadyEnrolled);
        }
        f(s)
    });
    if r.is_err() {
        // Best effort: the error being reported matters more.
        let _ = ctx.store.delete(&profile.secret_key_name());
    }
    r
}

/// Makes `path` absolute and checks that a new vault can be created there:
/// valid UTF-8, nothing at the path yet (not even a dangling link), and an
/// existing directory.
///
/// # Errors
/// [`AppError::InvalidPath`], [`AppError::FileExists`],
/// [`AppError::DirectoryMissing`], [`AppError::Io`].
pub fn check_new_vault_path(path: &Path) -> Result<PathBuf, AppError> {
    let p = vault_path(path)?;
    if p.exists() || p.symlink_metadata().is_ok() {
        return Err(AppError::FileExists(p));
    }
    let parent = p.parent().ok_or(AppError::InvalidPath)?;
    if !parent.is_dir() {
        return Err(AppError::DirectoryMissing(parent.to_path_buf()));
    }
    Ok(p)
}

/// `path` made absolute; vault paths must be valid UTF-8 (local state).
fn vault_path(path: &Path) -> Result<PathBuf, AppError> {
    let p = std::path::absolute(path)?;
    if p.to_str().is_none() {
        return Err(AppError::InvalidPath);
    }
    Ok(p)
}

/// Refuses what [`LocalState::register_vault`] would refuse for `vault_id`
/// at `path` with `alias`, before anything is written.
fn check_registration(
    state: &LocalState,
    vault_id: [u8; 16],
    path: &Path,
    alias: Option<&String>,
) -> Result<(), AppError> {
    let mut probe = state.clone();
    probe.register_vault(vault_id, path.to_path_buf(), alias.cloned())?;
    Ok(())
}

/// `name` as the local alias of `vault_id` at `path`, when
/// [`LocalState::register_vault`] would accept it (valid and not another
/// vault's alias); `None` otherwise, and for a vault registered already with
/// an alias (it keeps that one).
#[must_use]
pub fn name_alias(state: &LocalState, vault_id: [u8; 16], path: &Path, name: &str) -> Option<String> {
    if state.vault(&vault_id).is_some_and(|k| k.alias.is_some()) {
        return None;
    }
    let mut probe = state.clone();
    probe.register_vault(vault_id, path.to_path_buf(), Some(name.to_owned())).ok().map(|()| name.to_owned())
}

/// The name stored in an opened vault's meta data, if any.
fn vault_name(vault: &Vault) -> Option<String> {
    vault.manifest().meta.name.as_ref().map(|n| n.expose().to_owned())
}

/// Registers `vault_id` (alias, high-water mark; the default if there is
/// none) and returns the entry and this device's id. Without `alias`, the
/// vault's `name` becomes the alias when [`name_alias`] allows it (decided
/// under the state lock).
fn register(
    ctx: &Context,
    vault_id: [u8; 16],
    path: PathBuf,
    alias: Option<String>,
    name: Option<String>,
    mark: HighWaterMark,
) -> Result<(KnownVault, DeviceId), AppError> {
    ctx.update_state(move |s| register_in(s, vault_id, path, alias, name.as_deref(), mark))
}

fn register_in(
    s: &mut LocalState,
    vault_id: [u8; 16],
    path: PathBuf,
    alias: Option<String>,
    name: Option<&str>,
    mark: HighWaterMark,
) -> Result<(KnownVault, DeviceId), AppError> {
    let alias = alias.or_else(|| name.and_then(|n| name_alias(s, vault_id, &path, n)));
    s.register_vault(vault_id, path, alias)?;
    s.record_high_water(mark);
    let known = s.vault(&vault_id).cloned().ok_or(AppError::NoVaultRegistered)?;
    Ok((known, s.device_id))
}

/// Turns a vault opened (or created and saved) in this process into an open
/// session: the high-water mark is already recorded, and sync conflict
/// copies next to it are merged.
fn into_session(
    ctx: &Context,
    known: KnownVault,
    device_id: DeviceId,
    vault: Vault,
    now: i64,
) -> Result<(OpenVault, Notices), AppError> {
    Ok(OpenVault::from_vault(known, device_id, vault)?.finish(&ctx.dir, RollbackPolicy::Refuse, now)?)
}

/// Reads a vault file named by the user.
fn read_vault(path: &Path) -> Result<Vec<u8>, AppError> {
    store::read_file(path).map_err(|source| AppError::Session(SessionError::Read { path: path.to_path_buf(), source }))
}

/// What [`create_vault`] creates.
pub struct NewVault<'a> {
    /// Where the vault file goes (must not exist; its directory must).
    pub path: &'a Path,
    /// The vault's name, stored encrypted in its meta data.
    pub name: Option<&'a str>,
    /// The local alias to register it under.
    pub alias: Option<String>,
    /// The master password, already checked by the caller.
    pub password: &'a MasterPassword,
}

impl fmt::Debug for NewVault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewVault").field("path", &self.path).field("alias", &self.alias).finish_non_exhaustive()
    }
}

/// The result of [`create_vault`].
#[derive(Debug)]
pub struct Created {
    /// The new vault, open.
    pub vault: OpenVault,
    /// This device's profile (as written; `kit_pending` set for a new one
    /// when asked).
    pub profile: Profile,
    /// The profile's Secret Key.
    pub secret_key: SecretKey,
    /// Whether the profile was created by this call.
    pub new_profile: bool,
}

/// Creates a vault, and this device's profile first if it has none.
///
/// Order: the path checks and the alias check; the profile (an existing one
/// with its stored Secret Key, or [`create_profile`] with `allow_file` and
/// `kit_pending`); calibration; the vault created and saved; registered (with
/// its high-water mark; the default if there is none). A failure after the
/// profile step leaves the profile and its key in place, so the next attempt
/// reuses them.
///
/// # Errors
/// [`AppError::FileExists`], [`AppError::DirectoryMissing`],
/// [`AppError::InvalidPath`], [`AppError::Local`] (a refused alias),
/// [`AppError::KeyringUnavailable`], [`AppError::SecretKeyMissing`],
/// [`AppError::Store`], [`AppError::Vault`], [`AppError::Session`].
pub fn create_vault(
    ctx: &Context,
    new: &NewVault<'_>,
    allow_file: bool,
    kit_pending: bool,
    now: i64,
) -> Result<Created, AppError> {
    let path = check_new_vault_path(new.path)?;
    let state = ctx.state()?;
    // A random id stands for the new vault: only the alias and the count matter.
    let probe_id = umay_crypto::rng::array().map_err(VaultError::Crypto)?;
    check_registration(&state, probe_id, &path, new.alias.as_ref())?;
    let (profile, secret_key, new_profile) = if let Some(p) = &state.profile {
        let (sk, _) = ctx.load_secret_key(p)?;
        (p.clone(), sk, false)
    } else {
        let n = create_profile(ctx, allow_file, kit_pending, now)?;
        (n.profile, n.secret_key, true)
    };
    let params = calibrate(SlotType::PasswordAndSecretKey, crate::password::KDF_TARGET).map_err(VaultError::Crypto)?;
    let wctx = WriteContext { device_id: ctx.state()?.device_id, now };
    let meta = VaultMeta { name: new.name.map(SecretText::new), ..VaultMeta::default() };
    let mut vault = Vault::create(new.password, &secret_key, params, meta, wctx)?;
    let report = vault.save(&path, &ctx.lock_dir(), wctx, None)?;
    let (known, device_id) = register(ctx, vault.vault_id(), path, new.alias.clone(), None, report.high_water_mark)?;
    let (vault, _) = into_session(ctx, known, device_id, vault, now)?;
    Ok(Created { vault, profile, secret_key, new_profile })
}

/// Enrolls this device into an existing vault with a Secret Key from a
/// Recovery Kit: opens the vault with both first (nothing is written if they
/// do not fit), then stores the key, writes the profile (Recovery Kit
/// confirmed: the user typed the key from it) and registers the vault.
/// Without `alias`, the vault's name becomes its alias when free
/// ([`name_alias`]).
///
/// # Errors
/// [`AppError::AlreadyEnrolled`], [`AppError::InvalidPath`],
/// [`AppError::Session`] (`Read`), [`AppError::Open`] (wrong password or
/// Secret Key, not a vault), [`AppError::Local`] (a refused alias),
/// [`AppError::KeyringUnavailable`], [`AppError::Store`].
pub fn enroll(
    ctx: &Context,
    path: &Path,
    sk: SecretKey,
    password: &MasterPassword,
    alias: Option<String>,
    allow_file: bool,
    now: i64,
) -> Result<(OpenVault, Notices), AppError> {
    let state = ctx.state()?;
    if state.profile.is_some() {
        return Err(AppError::AlreadyEnrolled);
    }
    let path = vault_path(path)?;
    let file = read_vault(&path)?;
    let vault = Vault::open(&file, Unlock::Vault { password, secret_keys: core::slice::from_ref(&sk) })?;
    drop(file);
    let id = vault.vault_id();
    check_registration(&state, id, &path, alias.as_ref())?;
    let mark = vault.high_water_mark().map_err(VaultError::Crypto)?;
    let name = vault_name(&vault);
    let profile = Profile::new(umay_crypto::rng::array().map_err(VaultError::Crypto)?, now);
    save_secret_key(ctx, &profile, &sk, allow_file)?;
    drop(sk);
    let p = profile.clone();
    let (known, device_id) = write_profile_or_forget_key(ctx, &profile, move |s| {
        s.profile = Some(p);
        register_in(s, id, path, alias, name.as_deref(), mark)
    })?;
    into_session(ctx, known, device_id, vault, now)
}

/// Registers an existing vault of this profile (opened with the master
/// password and the stored Secret Key; another profile's vault fails as a
/// wrong password). An already registered vault gets the new path, and the
/// new alias when one is given; a file older than what this device has seen
/// of that vault is refused as a suspected rollback. Without `alias`, the
/// vault's name becomes its alias when free ([`name_alias`]).
///
/// # Errors
/// [`AppError::NoProfile`], [`AppError::SecretKeyMissing`],
/// [`AppError::InvalidPath`], [`AppError::Session`] (`Read`,
/// `SuspectedRollback`), [`AppError::Open`], [`AppError::Local`].
pub fn add_vault(
    ctx: &Context,
    path: &Path,
    password: &MasterPassword,
    alias: Option<String>,
) -> Result<(OpenVault, Notices), AppError> {
    let state = ctx.state()?;
    let profile = Context::require_profile(&state)?;
    let (sk, _) = ctx.load_secret_key(&profile)?;
    let path = vault_path(path)?;
    let file = read_vault(&path)?;
    let vault = Vault::open(&file, Unlock::Vault { password, secret_keys: core::slice::from_ref(&sk) })?;
    drop(file);
    let id = vault.vault_id();
    if let Some(seen) = state.vault(&id).and_then(|k| k.high_water)
        && let RollbackStatus::SuspectedRollback { seen, found, written_by, written_at } = vault.check_rollback(&seen)
    {
        return Err(SessionError::SuspectedRollback(RollbackInfo { seen, found, written_by, written_at }).into());
    }
    let mark = vault.high_water_mark().map_err(VaultError::Crypto)?;
    let (known, device_id) = register(ctx, id, path, alias, vault_name(&vault), mark)?;
    into_session(ctx, known, device_id, vault, crate::now())
}

/// Forgets a vault on this device (the file is not touched). If it was the
/// default, the first remaining vault becomes the default. Returns whether
/// it was registered.
///
/// # Errors
/// [`AppError::Local`].
pub fn forget_vault(ctx: &Context, vault_id: &[u8; 16]) -> Result<bool, AppError> {
    ctx.update_state(|s| Ok(s.forget_vault(vault_id)))
}

/// Removes this device's profile while no vault is registered: deletes the
/// Secret Key from every store (a missing entry is fine), then removes the
/// profile from the local state. No vault file is touched.
///
/// The vault check, the key deletion and the removal all happen under the
/// state lock, so a vault registered meanwhile (another window, the CLI)
/// stops the removal before the key is gone.
///
/// # Errors
/// [`AppError::NoProfile`], [`AppError::VaultsRegistered`],
/// [`AppError::KeyringUnavailable`] (the platform keyring is unreachable and
/// the key is not in the owner-only file: the profile is kept),
/// [`AppError::Store`] (the profile is then kept), [`AppError::Local`] (the
/// key may then be gone already: the removal can be retried).
pub fn remove_profile(ctx: &Context) -> Result<(), AppError> {
    ctx.update_state(|s| {
        let profile = s.profile.clone().ok_or(AppError::NoProfile)?;
        if !s.vaults.is_empty() {
            return Err(AppError::VaultsRegistered);
        }
        let name = profile.secret_key_name();
        // An unreachable keyring cannot delete its entry (`delete` skips it):
        // going on would leave a key there without its profile. Only a key
        // that lives in the owner-only file can be deleted then.
        if ctx.store.uses_platform()
            && !ctx.store.platform_available()
            && !matches!(ctx.store.load(&name)?, Some((_, Backend::File)))
        {
            return Err(AppError::KeyringUnavailable);
        }
        // Key first: a failure after this leaves a profile without its key
        // (reported, retried), never a stored key without its profile.
        ctx.store.delete(&name)?;
        s.remove_profile().map_err(|e| match e {
            LocalStateError::VaultsRegistered => AppError::VaultsRegistered,
            other => other.into(),
        })
    })
}

/// Records whether this profile's Recovery Kit is still unconfirmed.
///
/// # Errors
/// [`AppError::NoProfile`], [`AppError::Local`].
pub fn set_kit_pending(ctx: &Context, pending: bool) -> Result<(), AppError> {
    ctx.update_state(|s| {
        s.profile.as_mut().ok_or(AppError::NoProfile)?.kit_pending = pending;
        Ok(())
    })
}

/// A QR code's modules, row by row (`true` = dark), without the quiet zone.
/// Zeroed on drop: it encodes the Secret Key.
pub struct QrMatrix {
    /// Modules per row and column.
    pub width: usize,
    /// `width * width` modules.
    pub modules: Vec<bool>,
}

impl Drop for QrMatrix {
    fn drop(&mut self) {
        self.modules.zeroize();
    }
}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrMatrix").field("width", &self.width).finish_non_exhaustive()
    }
}

impl QrMatrix {
    /// The QR code as dense terminal art: two module rows per text line, the
    /// quiet zone included, as `qrcode` renders it. The text encodes the
    /// Secret Key, so it is zeroed on drop.
    ///
    /// # Errors
    /// [`AppError::QrCode`] if the matrix is not `width * width` modules.
    pub fn to_dense_text(&self) -> Result<Zeroizing<String>, AppError> {
        use qrcode::Color;
        use qrcode::render::{Renderer, unicode::Dense1x2};
        let quiet = u32::try_from(QR_QUIET_ZONE).map_err(|_| AppError::QrCode)?;
        if self.width.checked_mul(self.width) != Some(self.modules.len()) {
            return Err(AppError::QrCode);
        }
        let colors: Vec<Color> =
            self.modules.iter().map(|&dark| if dark { Color::Dark } else { Color::Light }).collect();
        Ok(Zeroizing::new(Renderer::<Dense1x2>::new(&colors, self.width, quiet).quiet_zone(true).build()))
    }
}

/// What a Recovery Kit shows (`VAULT_FORMAT.md` §12.2); front ends word it.
pub struct KitData {
    /// When the profile was created or enrolled on this device (unix seconds).
    pub created_at: i64,
    /// The Secret Key in its display form (groups and check character).
    pub secret_key: SecretText,
    /// The Secret Key's QR payload as a QR code (error correction level M).
    pub qr: QrMatrix,
}

impl fmt::Debug for KitData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitData")
            .field("created_at", &self.created_at)
            .field("secret_key", &self.secret_key)
            .field("qr", &self.qr)
            .finish()
    }
}

/// The Recovery Kit data for `profile` and its Secret Key.
///
/// # Errors
/// [`AppError::QrCode`] if the QR code cannot be built.
pub fn kit_data(profile: &Profile, sk: &SecretKey) -> Result<KitData, AppError> {
    Ok(KitData {
        created_at: profile.created_at,
        secret_key: SecretText::new(sk.to_display_string().expose_secret()),
        qr: qr_matrix(sk)?,
    })
}

/// The Secret Key's QR payload as a QR code (error correction level M).
///
/// # Errors
/// [`AppError::QrCode`] if the QR code cannot be built.
pub fn qr_matrix(sk: &SecretKey) -> Result<QrMatrix, AppError> {
    let payload = sk.to_qr_payload();
    let code = qrcode::QrCode::with_error_correction_level(payload.expose_secret().as_bytes(), qrcode::EcLevel::M)
        .map_err(|_| AppError::QrCode)?;
    let width = code.width();
    let modules = code.into_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();
    Ok(QrMatrix { width, modules })
}

/// The QR code as an SVG document: a white square with a quiet zone of
/// [`QR_QUIET_ZONE`] modules and one `<path>` of unit squares, one per dark
/// module. Zeroed on drop.
#[must_use]
pub fn qr_svg(qr: &QrMatrix) -> Zeroizing<String> {
    let side = qr.width + 2 * QR_QUIET_ZONE;
    let cells = qr.width.saturating_mul(qr.width).min(qr.modules.len());
    let dark = qr.modules[..cells].iter().filter(|m| **m).count();
    // Sized up front so the buffer never reallocates (and leaves no copy):
    // a square is at most "M" + 2 numbers of up to 20 digits + " " + 8.
    let mut s = Zeroizing::new(String::with_capacity(256 + dark * 50));
    let _ = write!(
        s,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {side} {side}\" shape-rendering=\"crispEdges\">\
         <rect width=\"{side}\" height=\"{side}\" fill=\"#fff\"/><path d=\""
    );
    for (i, _) in qr.modules[..cells].iter().enumerate().filter(|(_, m)| **m) {
        let _ = write!(s, "M{} {}h1v1h-1z", i % qr.width + QR_QUIET_ZONE, i / qr.width + QR_QUIET_ZONE);
    }
    s.push_str("\" fill=\"#000\"/></svg>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PASSWORD, TempDir, fixture, pw};
    use umay_sys::secret_store::SecretStore;

    /// A context on a fresh state directory with the file store, and a
    /// folder for vault files.
    fn fresh(tag: &str) -> (TempDir, Context, PathBuf) {
        let tmp = TempDir::new(tag);
        let ctx = Context::new(Some(&tmp.0.join("state")), true).unwrap();
        let sync = tmp.0.join("sync");
        std::fs::create_dir_all(&sync).unwrap();
        (tmp, ctx, sync)
    }

    fn key_file_count(ctx: &Context) -> usize {
        std::fs::read_dir(ctx.dir.join("secrets")).map_or(0, Iterator::count)
    }

    fn new_vault<'a>(path: &'a Path, password: &'a MasterPassword, alias: Option<&str>) -> NewVault<'a> {
        NewVault { path, name: Some("Personal"), alias: alias.map(str::to_owned), password }
    }

    fn copy(sk: &SecretKey) -> SecretKey {
        SecretKey::parse(sk.to_display_string().expose_secret()).unwrap()
    }

    #[test]
    fn create_new_profile_registers_and_defaults() {
        let (_t, ctx, sync) = fresh("ob-create");
        let path = sync.join("personal.umay");
        let password = pw(PASSWORD);
        let c = create_vault(&ctx, &new_vault(&path, &password, Some("personal")), false, true, 100).unwrap();
        assert!(c.new_profile);
        assert!(path.is_file());
        let st = ctx.state().unwrap();
        let profile = st.profile.clone().unwrap();
        assert_eq!(profile, c.profile);
        assert!(profile.kit_pending);
        let id = c.vault.vault.vault_id();
        assert_eq!(st.default_vault, Some(id));
        let known = st.vault(&id).unwrap();
        assert_eq!(known.alias.as_deref(), Some("personal"));
        assert_eq!(known.path, path);
        assert!(known.high_water.is_some());
        // The stored key is the returned key, and it opens the vault.
        let (stored, _) = ctx.load_secret_key(&profile).unwrap();
        assert_eq!(stored.to_display_string().expose_secret(), c.secret_key.to_display_string().expose_secret());
        crate::direct::open(&ctx, known, &password).unwrap();
        assert_eq!(c.vault.vault.manifest().meta.name.as_ref().map(SecretText::expose), Some("Personal"));
    }

    #[test]
    fn create_with_existing_profile_reuses_key() {
        let (_t, ctx, sync) = fresh("ob-create2");
        let password = pw(PASSWORD);
        let first = sync.join("a.umay");
        let a = create_vault(&ctx, &new_vault(&first, &password, None), false, false, 100).unwrap();
        assert!(!a.profile.kit_pending);
        let second = sync.join("b.umay");
        // `kit_pending` only applies to a new profile.
        let b = create_vault(&ctx, &new_vault(&second, &password, Some("b")), false, true, 200).unwrap();
        assert!(!b.new_profile);
        assert_eq!(a.profile.id, b.profile.id);
        assert_eq!(a.secret_key.to_display_string().expose_secret(), b.secret_key.to_display_string().expose_secret());
        let st = ctx.state().unwrap();
        assert!(!st.profile.unwrap().kit_pending);
        assert_eq!(st.vaults.len(), 2);
        // The default stays on the first vault.
        assert_eq!(st.default_vault, Some(a.vault.vault.vault_id()));
        assert_eq!(key_file_count(&ctx), 1);
    }

    #[test]
    fn create_refuses_existing_file_and_missing_dir() {
        let (_t, ctx, sync) = fresh("ob-refuse");
        let password = pw(PASSWORD);
        let existing = sync.join("taken.umay");
        std::fs::write(&existing, b"not a vault").unwrap();
        let e = create_vault(&ctx, &new_vault(&existing, &password, None), false, true, 100).unwrap_err();
        assert!(matches!(&e, AppError::FileExists(p) if *p == existing), "{e:?}");
        let missing = sync.join("nope").join("v.umay");
        let e = create_vault(&ctx, &new_vault(&missing, &password, None), false, true, 100).unwrap_err();
        assert!(matches!(&e, AppError::DirectoryMissing(p) if *p == sync.join("nope")), "{e:?}");
        // Nothing was written: no state, no key.
        assert!(LocalState::load(&ctx.dir).unwrap().is_none());
        assert_eq!(key_file_count(&ctx), 0);
        assert_eq!(std::fs::read(&existing).unwrap(), b"not a vault");
    }

    #[test]
    fn create_refuses_a_bad_alias_before_writing() {
        let f = fixture("ob-alias", &[]);
        let password = pw(PASSWORD);
        let path = f.vault_path.with_file_name("other.umay");
        // "work" is the fixture vault's alias.
        let e = create_vault(&f.ctx, &new_vault(&path, &password, Some("work")), false, true, 100).unwrap_err();
        assert!(matches!(e, AppError::Local(LocalStateError::BadAlias)), "{e:?}");
        assert!(!path.exists());
    }

    #[test]
    fn keyring_unavailable_without_consent_writes_nothing() {
        let (_t, ctx, sync) = fresh("ob-nokeyring");
        let ctx = Context { store: SecretStore::simulate_unavailable_platform(ctx.dir.clone()), dir: ctx.dir };
        let path = sync.join("v.umay");
        let password = pw(PASSWORD);
        let e = create_vault(&ctx, &new_vault(&path, &password, None), false, true, 100).unwrap_err();
        assert!(matches!(e, AppError::KeyringUnavailable), "{e:?}");
        assert!(ctx.state().unwrap().profile.is_none());
        assert_eq!(key_file_count(&ctx), 0);
        assert!(!path.exists());
        // With consent the key goes to the owner-only file.
        let c = create_vault(&ctx, &new_vault(&path, &password, None), true, true, 100).unwrap();
        let (_, backend) = ctx.load_secret_key(&c.profile).unwrap();
        assert_eq!(backend, Backend::File);
        assert_eq!(key_file_count(&ctx), 1);
    }

    #[test]
    fn save_secret_key_with_file_store_ignores_consent() {
        let (_t, ctx, _) = fresh("ob-filestore");
        let profile = Profile::new([3; 16], 1);
        let sk = SecretKey::generate().unwrap();
        assert_eq!(save_secret_key(&ctx, &profile, &sk, false).unwrap(), Backend::File);
        let (back, _) = ctx.load_secret_key(&profile).unwrap();
        assert_eq!(back.to_display_string().expose_secret(), sk.to_display_string().expose_secret());
    }

    #[test]
    fn enroll_opens_before_writing() {
        let f = fixture("ob-enroll-src", &[]);
        let (sk, _) = f.ctx.load_secret_key(&f.ctx.state().unwrap().profile.unwrap()).unwrap();
        let (_t, ctx, _) = fresh("ob-enroll");
        let e = enroll(&ctx, &f.vault_path, copy(&sk), &pw("not the password"), None, false, 100).unwrap_err();
        assert!(matches!(e, AppError::Open(_) | AppError::Session(SessionError::Open(_))), "{e:?}");
        let other = SecretKey::generate().unwrap();
        let e = enroll(&ctx, &f.vault_path, other, &pw(PASSWORD), None, false, 100).unwrap_err();
        assert!(matches!(e, AppError::Open(_) | AppError::Session(SessionError::Open(_))), "{e:?}");
        assert!(LocalState::load(&ctx.dir).unwrap().is_none_or(|s| s.profile.is_none() && s.vaults.is_empty()));
        assert_eq!(key_file_count(&ctx), 0);

        let (open, _) = enroll(&ctx, &f.vault_path, copy(&sk), &pw(PASSWORD), Some("mine".into()), false, 100).unwrap();
        assert_eq!(open.vault.vault_id(), f.vault_id);
        let st = ctx.state().unwrap();
        let profile = st.profile.clone().unwrap();
        assert!(!profile.kit_pending);
        assert_eq!(st.default_vault, Some(f.vault_id));
        assert_eq!(st.vault(&f.vault_id).unwrap().alias.as_deref(), Some("mine"));
        assert!(st.vault(&f.vault_id).unwrap().high_water.is_some());
        assert_eq!(open.device_id, st.device_id);
        let (stored, _) = ctx.load_secret_key(&profile).unwrap();
        assert_eq!(stored.to_display_string().expose_secret(), sk.to_display_string().expose_secret());
    }

    #[test]
    fn enroll_refused_when_profile_exists() {
        let f = fixture("ob-enroll-twice", &[]);
        let (sk, _) = f.ctx.load_secret_key(&f.ctx.state().unwrap().profile.unwrap()).unwrap();
        let before = f.ctx.state().unwrap();
        let e = enroll(&f.ctx, &f.vault_path, sk, &pw(PASSWORD), None, false, 100).unwrap_err();
        assert!(matches!(e, AppError::AlreadyEnrolled), "{e:?}");
        assert_eq!(f.ctx.state().unwrap(), before);
    }

    #[test]
    fn add_vault_known_id_updates_path() {
        let f = fixture("ob-add", &[]);
        let moved = f.vault_path.with_file_name("moved.umay");
        std::fs::rename(&f.vault_path, &moved).unwrap();
        let (open, _) = add_vault(&f.ctx, &moved, &pw(PASSWORD), None).unwrap();
        assert_eq!(open.vault.vault_id(), f.vault_id);
        let st = f.ctx.state().unwrap();
        assert_eq!(st.vaults.len(), 1);
        let known = st.vault(&f.vault_id).unwrap();
        assert_eq!(known.path, moved);
        // No alias given: the old one stays.
        assert_eq!(known.alias.as_deref(), Some("work"));
        // A wrong password registers nothing.
        let e = add_vault(&f.ctx, &moved, &pw("wrong"), Some("x".into())).unwrap_err();
        assert!(matches!(e, AppError::Open(_)), "{e:?}");
        assert_eq!(f.ctx.state().unwrap(), st);
    }

    #[test]
    fn add_vault_refuses_an_older_file() {
        let f = fixture("ob-add-old", &[]);
        let old = f.file();
        let mut s = crate::testutil::open(&f, PASSWORD);
        s.vault
            .create_item(umay_vault::model::ItemKind::Login, crate::testutil::login("New", "x"), s.write_ctx(200))
            .unwrap();
        s.save(&f.ctx.dir, 200).unwrap();
        let moved = f.vault_path.with_file_name("old-copy.umay");
        std::fs::write(&moved, &old).unwrap();
        let before = f.ctx.state().unwrap();
        let e = add_vault(&f.ctx, &moved, &pw(PASSWORD), None).unwrap_err();
        assert!(matches!(e, AppError::Session(SessionError::SuspectedRollback(_))), "{e:?}");
        assert_eq!(f.ctx.state().unwrap(), before);
    }

    #[test]
    fn add_vault_registers_a_new_vault() {
        let f = fixture("ob-add-new", &[]);
        let password = pw(PASSWORD);
        let other = f.vault_path.with_file_name("other.umay");
        let c = create_vault(&f.ctx, &new_vault(&other, &password, None), false, true, 100).unwrap();
        let id = c.vault.vault.vault_id();
        assert!(forget_vault(&f.ctx, &id).unwrap());
        assert!(f.ctx.state().unwrap().vault(&id).is_none());
        add_vault(&f.ctx, &other, &password, Some("other".into())).unwrap();
        let st = f.ctx.state().unwrap();
        assert_eq!(st.vault(&id).unwrap().alias.as_deref(), Some("other"));
        assert_eq!(st.default_vault, Some(f.vault_id));
    }

    #[test]
    fn forget_moves_the_default() {
        let f = fixture("ob-forget", &[]);
        let password = pw(PASSWORD);
        let other = f.vault_path.with_file_name("other.umay");
        let c = create_vault(&f.ctx, &new_vault(&other, &password, None), false, true, 100).unwrap();
        assert!(forget_vault(&f.ctx, &f.vault_id).unwrap());
        assert!(!forget_vault(&f.ctx, &f.vault_id).unwrap());
        let st = f.ctx.state().unwrap();
        assert_eq!(st.default_vault, Some(c.vault.vault.vault_id()));
        assert!(f.vault_path.is_file(), "the file is not touched");
    }

    #[test]
    fn remove_profile_refused_with_vaults() {
        let f = fixture("ob-rm-refused", &[]);
        let before = f.ctx.state().unwrap();
        let e = remove_profile(&f.ctx).unwrap_err();
        assert!(matches!(e, AppError::VaultsRegistered), "{e:?}");
        assert_eq!(f.ctx.state().unwrap(), before);
        assert_eq!(key_file_count(&f.ctx), 1);
    }

    #[test]
    fn remove_profile_deletes_key_then_profile() {
        let f = fixture("ob-rm", &[]);
        assert!(forget_vault(&f.ctx, &f.vault_id).unwrap());
        remove_profile(&f.ctx).unwrap();
        let st = f.ctx.state().unwrap();
        assert!(st.profile.is_none());
        assert!(st.default_vault.is_none());
        assert_eq!(key_file_count(&f.ctx), 0);
        assert!(f.vault_path.is_file(), "no vault file is touched");
        // The device can enroll again afterwards.
        let e = remove_profile(&f.ctx).unwrap_err();
        assert!(matches!(e, AppError::NoProfile), "{e:?}");
    }

    #[test]
    fn remove_profile_rechecks_under_lock() {
        // A vault registered after the device was seen without one (another
        // window, the CLI): the check that counts is the one under the state
        // lock, before the Secret Key is deleted.
        let f = fixture("ob-rm-race", &[]);
        assert!(forget_vault(&f.ctx, &f.vault_id).unwrap());
        assert!(f.ctx.state().unwrap().vaults.is_empty());
        f.ctx.update_state(|s| Ok(s.register_vault(f.vault_id, f.vault_path.clone(), None)?)).unwrap();
        let before = f.ctx.state().unwrap();
        let e = remove_profile(&f.ctx).unwrap_err();
        assert!(matches!(e, AppError::VaultsRegistered), "{e:?}");
        assert_eq!(f.ctx.state().unwrap(), before);
        assert_eq!(key_file_count(&f.ctx), 1, "the Secret Key is still stored");
        let profile = before.profile.unwrap();
        f.ctx.load_secret_key(&profile).unwrap();
    }

    #[test]
    fn remove_profile_with_missing_key_succeeds() {
        let f = fixture("ob-rm-nokey", &[]);
        forget_vault(&f.ctx, &f.vault_id).unwrap();
        let name = f.ctx.state().unwrap().profile.unwrap().secret_key_name();
        f.ctx.store.delete(&name).unwrap();
        remove_profile(&f.ctx).unwrap();
        assert!(f.ctx.state().unwrap().profile.is_none());
    }

    #[test]
    fn remove_profile_keyring_unreachable_needs_the_key_in_the_file() {
        let f = fixture("ob-rm-unreachable", &[]);
        forget_vault(&f.ctx, &f.vault_id).unwrap();
        let ctx =
            Context { store: SecretStore::simulate_unavailable_platform(f.ctx.dir.clone()), dir: f.ctx.dir.clone() };
        let name = ctx.state().unwrap().profile.unwrap().secret_key_name();
        // The key is not in the owner-only file, so it may be in the keyring
        // that cannot be reached: deleting nothing and calling that success
        // would leave a stored key without its profile.
        let saved = std::fs::read(ctx.dir.join("secrets").join(format!("{name}.secret"))).unwrap();
        ctx.store.delete(&name).unwrap();
        let before = ctx.state().unwrap();
        let e = remove_profile(&ctx).unwrap_err();
        assert!(matches!(e, AppError::KeyringUnavailable), "{e:?}");
        assert_eq!(ctx.state().unwrap(), before, "the profile is kept");
        // A key that lives in the owner-only file is deleted from there.
        ctx.store.save_file(&name, &saved).unwrap();
        remove_profile(&ctx).unwrap();
        assert!(ctx.state().unwrap().profile.is_none());
        assert_eq!(key_file_count(&ctx), 0);
    }

    #[test]
    fn enroll_uses_the_vault_name_as_alias() {
        let (_a, src, sync) = fresh("ob-enroll-name-src");
        let password = pw(PASSWORD);
        let path = sync.join("personal.umay");
        let c = create_vault(&src, &new_vault(&path, &password, None), false, true, 100).unwrap();
        let (_t, ctx, _) = fresh("ob-enroll-name");
        enroll(&ctx, &path, copy(&c.secret_key), &password, None, false, 100).unwrap();
        let id = c.vault.vault.vault_id();
        assert_eq!(ctx.state().unwrap().vault(&id).unwrap().alias.as_deref(), Some("Personal"));
    }

    #[test]
    fn add_vault_uses_the_vault_name_as_alias_when_free() {
        let f = fixture("ob-add-name", &[]);
        let password = pw(PASSWORD);
        // Two vaults named "Personal", registered without an alias.
        let one = f.vault_path.with_file_name("one.umay");
        let two = f.vault_path.with_file_name("two.umay");
        let a =
            create_vault(&f.ctx, &new_vault(&one, &password, None), false, true, 100).unwrap().vault.vault.vault_id();
        let b =
            create_vault(&f.ctx, &new_vault(&two, &password, None), false, true, 100).unwrap().vault.vault.vault_id();
        assert!(forget_vault(&f.ctx, &a).unwrap() && forget_vault(&f.ctx, &b).unwrap());
        add_vault(&f.ctx, &one, &password, None).unwrap();
        add_vault(&f.ctx, &two, &password, None).unwrap();
        let st = f.ctx.state().unwrap();
        assert_eq!(st.vault(&a).unwrap().alias.as_deref(), Some("Personal"));
        // The name is taken by then: no alias.
        assert_eq!(st.vault(&b).unwrap().alias, None);
        // An alias given wins; a registered vault keeps its alias.
        add_vault(&f.ctx, &two, &password, Some("second".into())).unwrap();
        add_vault(&f.ctx, &two, &password, None).unwrap();
        assert_eq!(f.ctx.state().unwrap().vault(&b).unwrap().alias.as_deref(), Some("second"));
    }

    #[test]
    fn set_kit_pending_round_trips() {
        let f = fixture("ob-kit", &[]);
        set_kit_pending(&f.ctx, true).unwrap();
        assert!(f.ctx.state().unwrap().profile.unwrap().kit_pending);
        set_kit_pending(&f.ctx, false).unwrap();
        assert!(!f.ctx.state().unwrap().profile.unwrap().kit_pending);
        let (_t, ctx, _) = fresh("ob-kit-none");
        assert!(matches!(set_kit_pending(&ctx, false), Err(AppError::NoProfile)));
    }

    #[test]
    fn kit_data_uses_display_form() {
        let profile = Profile::new([1; 16], 1_700_000_000);
        let sk = SecretKey::generate().unwrap();
        let kit = kit_data(&profile, &sk).unwrap();
        assert_eq!(kit.created_at, 1_700_000_000);
        assert_eq!(kit.secret_key.expose(), sk.to_display_string().expose_secret());
        assert_eq!(kit.qr.modules.len(), kit.qr.width * kit.qr.width);
        // The QR holds the QR payload form of the same key.
        let code = qrcode::QrCode::with_error_correction_level(
            sk.to_qr_payload().expose_secret().as_bytes(),
            qrcode::EcLevel::M,
        )
        .unwrap();
        let dark: Vec<bool> = code.to_colors().iter().map(|c| *c == qrcode::Color::Dark).collect();
        assert_eq!(kit.qr.modules, dark);
        assert_eq!(kit.qr.width, code.width());
        // Debug shows no key material.
        let dbg = format!("{kit:?}");
        assert!(!dbg.contains(sk.to_display_string().expose_secret()), "{dbg}");
    }

    #[test]
    fn qr_svg_matches_matrix() {
        let profile = Profile::new([1; 16], 1);
        let sk = SecretKey::generate().unwrap();
        let qr = kit_data(&profile, &sk).unwrap().qr;
        let svg = qr_svg(&qr);
        assert!(svg.starts_with("<svg "), "{}", &svg[..40]);
        let side = qr.width + 8;
        assert!(svg.contains(&format!("viewBox=\"0 0 {side} {side}\"")));
        assert_eq!(svg.matches("<path").count(), 1);
        let dark = qr.modules.iter().filter(|m| **m).count();
        assert_eq!(svg.matches('M').count(), dark);
        // Every dark module is a unit square at its position plus the quiet zone.
        for (i, m) in qr.modules.iter().enumerate() {
            let (x, y) = (i % qr.width + 4, i / qr.width + 4);
            assert_eq!(svg.contains(&format!("M{x} {y}h1v1h-1z")), *m, "module {x},{y}");
        }
        let tiny = QrMatrix { width: 2, modules: vec![true, false, false, true] };
        assert_eq!(svg_paths(&qr_svg(&tiny)), vec!["M4 4h1v1h-1zM5 5h1v1h-1z"]);
    }

    #[test]
    fn dense_text_matches_qrcode_rendering() {
        for _ in 0..4 {
            let sk = SecretKey::generate().unwrap();
            let kit = kit_data(&Profile::new([1; 16], 1), &sk).unwrap();
            let code = qrcode::QrCode::with_error_correction_level(
                sk.to_qr_payload().expose_secret().as_bytes(),
                qrcode::EcLevel::M,
            )
            .unwrap();
            let before = code.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build();
            assert_eq!(*kit.qr.to_dense_text().unwrap(), before);
        }
        let bad = QrMatrix { width: 3, modules: vec![true; 4] };
        assert!(matches!(bad.to_dense_text(), Err(AppError::QrCode)));
    }

    fn svg_paths(svg: &str) -> Vec<String> {
        svg.split("<path d=\"").skip(1).map(|s| s.split('"').next().unwrap().to_owned()).collect()
    }
}
