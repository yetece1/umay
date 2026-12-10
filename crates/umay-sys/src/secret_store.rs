//! Device-local secret storage, `THREAT_MODEL.md` §9.2.
//!
//! Holds the Secret Key (and later other device-only secrets) outside the
//! sync folder and outside any cloud keychain.
//!
//! | Platform | Backend | Notes |
//! |---|---|---|
//! | Linux | Secret Service over D-Bus (GNOME Keyring, KDE Wallet) | Plain session: the value crosses the user's own session bus unencrypted, which only same-user processes can observe (out of scope, `THREAT_MODEL.md` OUT1). |
//! | macOS | Keychain generic password, service `umay` | The file-based login keychain, which never syncs to iCloud. Once macOS builds are signed they can move to the data-protection keychain with `ThisDeviceOnly`. |
//! | Windows | DPAPI (user scope) blob in the state directory | The state directory is under `%LOCALAPPDATA%`, which does not roam. |
//! | any | Fallback: owner-only (`0600`) file in the state directory | Only as safe as the user account. Callers must warn and get consent before using it. |
//!
//! Values returned by the platform pass through buffers we do not control
//! (D-Bus messages, `CFData`); our own copies are zeroized.

use core::fmt;
use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Where a secret was stored or found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Freedesktop Secret Service (Linux).
    SecretService,
    /// Apple Keychain.
    Keychain,
    /// Windows DPAPI.
    Dpapi,
    /// Owner-only file fallback.
    File,
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SecretService => "Secret Service (system keyring)",
            Self::Keychain => "macOS Keychain",
            Self::Dpapi => "Windows DPAPI",
            Self::File => "owner-only file (fallback)",
        })
    }
}

impl Backend {
    /// `true` for the fallback file, which callers must warn about.
    #[must_use]
    pub fn is_fallback(self) -> bool {
        self == Self::File
    }
}

/// Secret storage errors. Never carry secret data.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// The name is not `[a-z0-9-]{1,64}`.
    InvalidName,
    /// No platform store is reachable (no Secret Service, unsupported OS, or
    /// the platform store is disabled for this [`SecretStore`]).
    Unavailable,
    /// The user dismissed an unlock prompt, or the store stayed locked.
    Denied,
    /// The stored value could not be decoded.
    Corrupted,
    /// The platform store reported an error.
    Platform(String),
    /// File I/O error.
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid secret name"),
            Self::Unavailable => f.write_str("no system keyring is available"),
            Self::Denied => f.write_str("access to the system keyring was denied or it stayed locked"),
            Self::Corrupted => f.write_str("the stored secret could not be read"),
            Self::Platform(m) => write!(f, "system keyring error: {m}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// A secret loaded from storage. Zeroized on drop.
pub type StoredSecret = Zeroizing<Vec<u8>>;

/// Access to device-local secret storage.
#[derive(Debug, Clone)]
pub struct SecretStore {
    dir: PathBuf,
    use_platform: bool,
    #[cfg(feature = "test-util")]
    simulate_unavailable: bool,
}

const SECRETS_SUBDIR: &str = "secrets";
const MAX_SECRET_FILE: u64 = 4096;

fn check_name(name: &str) -> Result<(), StoreError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok { Ok(()) } else { Err(StoreError::InvalidName) }
}

impl SecretStore {
    /// `dir` is the device-local state directory; file-based backends keep
    /// their files under `dir/secrets/`. With `use_platform = false` only the
    /// fallback file is used (tests, or an explicit user choice).
    #[must_use]
    pub fn new(dir: PathBuf, use_platform: bool) -> Self {
        Self {
            dir,
            use_platform,
            #[cfg(feature = "test-util")]
            simulate_unavailable: false,
        }
    }

    /// Test-only (feature `test-util`): the platform store is enabled
    /// ([`Self::uses_platform`] is true) but every platform call fails with
    /// [`StoreError::Unavailable`] and [`Self::platform_available`] is false.
    /// The file fallback works normally.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn simulate_unavailable_platform(dir: PathBuf) -> Self {
        Self { dir, use_platform: true, simulate_unavailable: true }
    }

    #[allow(clippy::unused_self)] // only the `test-util` build reads `self`
    fn platform_simulated_unavailable(&self) -> bool {
        #[cfg(feature = "test-util")]
        {
            self.simulate_unavailable
        }
        #[cfg(not(feature = "test-util"))]
        {
            false
        }
    }

    /// Whether the platform store looks usable, without writing anything: a
    /// `save_platform` would not fail with [`StoreError::Unavailable`]. False
    /// when the store does not use the platform. On Linux the Secret Service
    /// must answer and offer a collection (the default or any other, as `save`
    /// does); a locked collection still counts, since `save` prompts to unlock.
    /// On macOS and Windows this is always true.
    #[must_use]
    pub fn platform_available(&self) -> bool {
        self.use_platform && !self.platform_simulated_unavailable() && platform::available()
    }

    /// Whether this store tries the platform backend.
    #[must_use]
    pub fn uses_platform(&self) -> bool {
        self.use_platform
    }

    fn file_path(&self, name: &str, ext: &str) -> PathBuf {
        self.dir.join(SECRETS_SUBDIR).join(format!("{name}.{ext}"))
    }

    /// Stores `secret` under `name` in the platform store, replacing any old value.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if there is no platform store; the caller may
    /// then ask the user and fall back to [`Self::save_file`].
    pub fn save_platform(&self, name: &str, secret: &[u8]) -> Result<Backend, StoreError> {
        check_name(name)?;
        if !self.use_platform || self.platform_simulated_unavailable() {
            return Err(StoreError::Unavailable);
        }
        platform::save(self, name, secret)
    }

    /// Stores `secret` in the owner-only fallback file.
    ///
    /// # Errors
    /// I/O errors.
    pub fn save_file(&self, name: &str, secret: &[u8]) -> Result<Backend, StoreError> {
        check_name(name)?;
        write_private(&self.file_path(name, "secret"), secret)?;
        Ok(Backend::File)
    }

    /// Loads `name`, trying the platform store first, then the fallback file.
    /// An unreachable platform store is not an error here.
    ///
    /// # Errors
    /// [`StoreError`] for anything but "not found" and "unavailable".
    pub fn load(&self, name: &str) -> Result<Option<(StoredSecret, Backend)>, StoreError> {
        check_name(name)?;
        if self.use_platform && !self.platform_simulated_unavailable() {
            match platform::load(self, name) {
                Ok(Some(s)) => return Ok(Some(s)),
                Ok(None) | Err(StoreError::Unavailable) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(read_private(&self.file_path(name, "secret"))?.map(|s| (s, Backend::File)))
    }

    /// Removes `name` from every backend. Missing entries are not an error.
    ///
    /// # Errors
    /// [`StoreError`] if a backend that holds the entry fails to delete it.
    pub fn delete(&self, name: &str) -> Result<(), StoreError> {
        check_name(name)?;
        if self.use_platform && !self.platform_simulated_unavailable() {
            match platform::delete(self, name) {
                Ok(()) | Err(StoreError::Unavailable) => {}
                Err(e) => return Err(e),
            }
        }
        remove_if_exists(&self.file_path(name, "secret"))
    }
}

fn remove_if_exists(p: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Writes an owner-only file atomically: temporary file, `fsync`, replace.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
    crate::fs::create_private_dir(dir)?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = dir.join(format!(".tmp-{}-{nanos}", std::process::id()));
    let result = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        crate::fs::replace_file(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn read_private(path: &Path) -> io::Result<Option<StoredSecret>> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut buf = Zeroizing::new(Vec::new());
    f.take(MAX_SECRET_FILE + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SECRET_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "secret file is too large"));
    }
    Ok(Some(buf))
}

// ---------------------------------------------------------------------------
// Linux: Secret Service

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;

    use dbus_secret_service::{EncryptionType, Error, SecretService};
    use zeroize::Zeroizing;

    use super::{Backend, SecretStore, StoreError, StoredSecret};

    /// Seconds an unlock prompt may stay open before the operation is cancelled.
    const PROMPT_TIMEOUT_SECS: u64 = 120;

    fn map(e: Error) -> StoreError {
        match e {
            Error::Unavailable => StoreError::Unavailable,
            Error::Prompt | Error::Locked => StoreError::Denied,
            Error::Dbus(d) => {
                // No session bus, or nothing owns org.freedesktop.secrets.
                let name = d.name().unwrap_or_default();
                if name.ends_with("ServiceUnknown") || name.ends_with("NoServer") || name.ends_with("NotSupported") {
                    StoreError::Unavailable
                } else {
                    StoreError::Platform(name.to_owned())
                }
            }
            other => StoreError::Platform(other.to_string()),
        }
    }

    fn connect() -> Result<SecretService, StoreError> {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() && std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            return Err(StoreError::Unavailable);
        }
        SecretService::connect_with_max_prompt_timeout(EncryptionType::Plain, PROMPT_TIMEOUT_SECS).map_err(map)
    }

    fn attrs(name: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", "umay"), ("umay-name", name)])
    }

    pub(super) fn available() -> bool {
        let Ok(ss) = connect() else { return false };
        match ss.get_default_collection() {
            Ok(_) => true,
            Err(Error::NoResult) => ss.get_any_collection().is_ok(),
            Err(_) => false,
        }
    }

    pub(super) fn save(_s: &SecretStore, name: &str, secret: &[u8]) -> Result<Backend, StoreError> {
        let ss = connect()?;
        let collection = match ss.get_default_collection() {
            Ok(c) => c,
            Err(Error::NoResult) => ss.get_any_collection().map_err(map)?,
            Err(e) => return Err(map(e)),
        };
        collection.ensure_unlocked().map_err(map)?;
        let label = format!("Umay {name}");
        collection.create_item(&label, attrs(name), secret, true, "text/plain").map_err(map)?;
        Ok(Backend::SecretService)
    }

    pub(super) fn load(_s: &SecretStore, name: &str) -> Result<Option<(StoredSecret, Backend)>, StoreError> {
        let ss = connect()?;
        let found = ss.search_items(attrs(name)).map_err(map)?;
        let item = if let Some(i) = found.unlocked.into_iter().next() {
            i
        } else if let Some(i) = found.locked.into_iter().next() {
            ss.unlock_all(&[&i]).map_err(map)?;
            i
        } else {
            return Ok(None);
        };
        let secret = Zeroizing::new(item.get_secret().map_err(map)?);
        Ok(Some((secret, Backend::SecretService)))
    }

    pub(super) fn delete(_s: &SecretStore, name: &str) -> Result<(), StoreError> {
        let ss = connect()?;
        let found = ss.search_items(attrs(name)).map_err(map)?;
        for item in found.unlocked.iter().chain(&found.locked) {
            item.delete().map_err(map)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// macOS: Keychain

#[cfg(target_os = "macos")]
mod platform {
    use security_framework::passwords;
    use zeroize::Zeroizing;

    use super::{Backend, SecretStore, StoreError, StoredSecret};

    const SERVICE: &str = "umay";
    /// `errSecItemNotFound`.
    const NOT_FOUND: i32 = -25300;
    /// `errSecUserCanceled`, `errSecAuthFailed`, `errSecInteractionNotAllowed`.
    const DENIED: [i32; 3] = [-128, -25293, -25308];

    fn map(e: security_framework::base::Error) -> StoreError {
        let code = e.code();
        if DENIED.contains(&code) { StoreError::Denied } else { StoreError::Platform(format!("OSStatus {code}")) }
    }

    pub(super) fn available() -> bool {
        true
    }

    pub(super) fn save(_s: &SecretStore, name: &str, secret: &[u8]) -> Result<Backend, StoreError> {
        passwords::set_generic_password(SERVICE, name, secret).map_err(map)?;
        Ok(Backend::Keychain)
    }

    pub(super) fn load(_s: &SecretStore, name: &str) -> Result<Option<(StoredSecret, Backend)>, StoreError> {
        match passwords::get_generic_password(SERVICE, name) {
            Ok(v) => Ok(Some((Zeroizing::new(v), Backend::Keychain))),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(map(e)),
        }
    }

    pub(super) fn delete(_s: &SecretStore, name: &str) -> Result<(), StoreError> {
        match passwords::delete_generic_password(SERVICE, name) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(map(e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Windows: DPAPI

#[cfg(windows)]
mod platform {
    use core::ptr;

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{Backend, SecretStore, StoreError, StoredSecret, read_private, remove_if_exists, write_private};

    /// Extra entropy so other applications using DPAPI for this user cannot
    /// simply unprotect our blobs by calling `CryptUnprotectData` on them.
    const ENTROPY: &[u8] = b"umay/v1/dpapi";

    fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, StoreError> {
        let len = u32::try_from(data.len()).map_err(|_| StoreError::Corrupted)?;
        // DPAPI takes `*mut u8` but does not write through input blobs.
        Ok(CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr().cast_mut() })
    }

    /// Copies a DPAPI output blob, zeroizes and frees the original.
    fn take_output(out: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        let len = out.cbData as usize;
        let mut v = Zeroizing::new(Vec::with_capacity(len));
        if !out.pbData.is_null() {
            // SAFETY: on success DPAPI returns `cbData` initialized bytes at
            // `pbData`, allocated with LocalAlloc and owned by us until LocalFree.
            let s = unsafe { core::slice::from_raw_parts_mut(out.pbData, len) };
            v.extend_from_slice(s);
            s.zeroize();
            // SAFETY: `pbData` came from LocalAlloc inside DPAPI and is freed once.
            let _ = unsafe { LocalFree(out.pbData.cast::<core::ffi::c_void>() as HLOCAL) };
        }
        v
    }

    fn protect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let input = blob(data)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };
        // SAFETY: input and entropy point to live buffers of the stated length;
        // `out` is a valid out-pointer; description, reserved and prompt are null.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                ptr::null(),
                &raw const entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(StoreError::Platform(format!("CryptProtectData: {}", std::io::Error::last_os_error())));
        }
        Ok(take_output(&out))
    }

    fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let input = blob(data)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };
        // SAFETY: as in `protect`; the description out-pointer is null (not wanted).
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                ptr::null_mut(),
                &raw const entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(StoreError::Corrupted);
        }
        Ok(take_output(&out))
    }

    pub(super) fn available() -> bool {
        true
    }

    pub(super) fn save(s: &SecretStore, name: &str, secret: &[u8]) -> Result<Backend, StoreError> {
        let protected = protect(secret)?;
        write_private(&s.file_path(name, "dpapi"), &protected)?;
        Ok(Backend::Dpapi)
    }

    pub(super) fn load(s: &SecretStore, name: &str) -> Result<Option<(StoredSecret, Backend)>, StoreError> {
        let Some(blob) = read_private(&s.file_path(name, "dpapi"))? else { return Ok(None) };
        Ok(Some((unprotect(&blob)?, Backend::Dpapi)))
    }

    pub(super) fn delete(s: &SecretStore, name: &str) -> Result<(), StoreError> {
        remove_if_exists(&s.file_path(name, "dpapi"))
    }
}

// ---------------------------------------------------------------------------
// Everything else (BSDs, mobile targets before Phase v2): no platform store.

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::{Backend, SecretStore, StoreError, StoredSecret};

    pub(super) fn available() -> bool {
        false
    }

    pub(super) fn save(_s: &SecretStore, _name: &str, _secret: &[u8]) -> Result<Backend, StoreError> {
        Err(StoreError::Unavailable)
    }

    pub(super) fn load(_s: &SecretStore, _name: &str) -> Result<Option<(StoredSecret, Backend)>, StoreError> {
        Err(StoreError::Unavailable)
    }

    pub(super) fn delete(_s: &SecretStore, _name: &str) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("umay-store-{tag}-{}-{n}", std::process::id()))
    }

    #[test]
    fn names_are_restricted() {
        let s = SecretStore::new(temp("names"), false);
        for bad in ["", "A", "a/b", "../x", "a.b", &"a".repeat(65)] {
            assert!(matches!(s.save_file(bad, b"x"), Err(StoreError::InvalidName)), "{bad:?}");
            assert!(matches!(s.load(bad), Err(StoreError::InvalidName)), "{bad:?}");
        }
    }

    #[test]
    fn file_only_store_has_no_platform() {
        let s = SecretStore::new(temp("noplat"), false);
        assert!(!s.platform_available());
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn simulated_unavailable_platform() {
        let dir = temp("simunavail");
        let s = SecretStore::simulate_unavailable_platform(dir.clone());
        assert!(s.uses_platform());
        assert!(!s.platform_available());
        assert!(matches!(s.save_platform("umay-sim", b"x"), Err(StoreError::Unavailable)));
        assert!(s.load("umay-sim").unwrap().is_none());
        s.delete("umay-sim").unwrap();
        s.save_file("umay-sim", b"x").unwrap();
        let (v, b) = s.load("umay-sim").unwrap().unwrap();
        assert_eq!((v.as_slice(), b), (&b"x"[..], Backend::File));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_backend_round_trip() {
        let dir = temp("file");
        let s = SecretStore::new(dir.clone(), false);
        assert!(s.load("secret-key-test").unwrap().is_none());
        assert!(matches!(s.save_platform("secret-key-test", b"x"), Err(StoreError::Unavailable)));
        assert_eq!(s.save_file("secret-key-test", b"first").unwrap(), Backend::File);
        assert_eq!(s.save_file("secret-key-test", b"second").unwrap(), Backend::File);
        let (v, b) = s.load("secret-key-test").unwrap().unwrap();
        assert_eq!((v.as_slice(), b), (&b"second"[..], Backend::File));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f = dir.join(SECRETS_SUBDIR).join("secret-key-test.secret");
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(dir.join(SECRETS_SUBDIR)).unwrap().permissions().mode() & 0o777, 0o700);
        }
        s.delete("secret-key-test").unwrap();
        assert!(s.load("secret-key-test").unwrap().is_none());
        s.delete("secret-key-test").unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_file_is_refused() {
        let dir = temp("big");
        let s = SecretStore::new(dir.clone(), false);
        s.save_file("big", &vec![0u8; 5000]).unwrap();
        assert!(matches!(s.load("big"), Err(StoreError::Io(_))));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Talks to the real platform store. Run with
    /// `UMAY_TEST_PLATFORM_STORE=1 cargo test -p umay-sys -- --ignored`.
    #[test]
    #[ignore = "uses the real system keyring"]
    fn platform_round_trip() {
        if std::env::var_os("UMAY_TEST_PLATFORM_STORE").is_none() {
            return;
        }
        let dir = temp("platform");
        let s = SecretStore::new(dir.clone(), true);
        let name = "umay-selftest";
        let backend = s.save_platform(name, b"U1-TEST").unwrap();
        assert!(!backend.is_fallback());
        let (v, b) = s.load(name).unwrap().unwrap();
        assert_eq!((v.as_slice(), b), (&b"U1-TEST"[..], backend));
        s.save_platform(name, b"U1-TEST2").unwrap();
        assert_eq!(s.load(name).unwrap().unwrap().0.as_slice(), b"U1-TEST2");
        s.delete(name).unwrap();
        assert!(s.load(name).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The probe agrees with what `save` does. Run with
    /// `UMAY_TEST_PLATFORM_STORE=1 cargo test -p umay-sys -- --ignored`.
    #[test]
    #[ignore = "uses the real system keyring"]
    fn platform_probe_matches_save() {
        if std::env::var_os("UMAY_TEST_PLATFORM_STORE").is_none() {
            return;
        }
        let dir = temp("probe");
        let s = SecretStore::new(dir.clone(), true);
        let name = "umay-probe-selftest";
        let probe = s.platform_available();
        let saved = s.save_platform(name, b"U1-TEST");
        assert_eq!(probe, saved.is_ok());
        let _ = s.delete(name);
        let _ = std::fs::remove_dir_all(dir);
    }
}
