//! Locking and atomic, durable writes, `VAULT_FORMAT.md` §9.
//!
//! | Platform | Lock | Durable write | Atomic replace |
//! |---|---|---|---|
//! | Linux | `flock` (`File::lock`) | `fsync` | `rename`, then `fsync` of the directory |
//! | macOS | `flock` (`File::lock`) | `F_FULLFSYNC` (what `File::sync_all` does on Apple targets) | `rename` |
//! | Windows | `LockFileEx` (`File::lock`) | `FlushFileBuffers` (`sync_all`) | `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)`, retried on sharing violations (`umay_sys::fs::replace_file`) |
//!
//! iCloud/File Provider coordination and the Android SAF strategy are mobile work.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::format::MAX_FILE_LEN;
use crate::rollback::HighWaterMark;
use crate::vault::{Vault, WriteContext};

/// Reads a vault file, refusing files above the size limit without reading them whole.
///
/// # Errors
/// I/O errors; `InvalidData` if the file is too large.
pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let f = File::open(path)?;
    let limit = u64::try_from(MAX_FILE_LEN).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    f.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_FILE_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vault file is too large"));
    }
    Ok(buf)
}

/// Reads back a file we just wrote into one pre-sized wiped buffer, so no
/// freed intermediate buffer holds plaintext.
fn read_back(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let f = File::open(path)?;
    let limit = u64::try_from(MAX_FILE_LEN).unwrap_or(u64::MAX);
    if f.metadata()?.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file is too large"));
    }
    let len = usize::try_from(f.metadata()?.len()).unwrap_or(MAX_FILE_LEN);
    // One spare byte so the read reaches EOF without growing the buffer.
    let mut buf = Zeroizing::new(Vec::with_capacity(len.saturating_add(1)));
    f.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_FILE_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file is too large"));
    }
    Ok(buf)
}

/// An exclusive advisory lock, released on drop.
#[derive(Debug)]
pub struct WriteLock {
    _file: File,
}

impl WriteLock {
    /// Takes the exclusive write lock for `vault_id` in `lock_dir`, blocking
    /// until it is free. `lock_dir` must be device-local, never the sync folder.
    ///
    /// # Errors
    /// I/O errors.
    pub fn acquire(lock_dir: &Path, vault_id: &[u8; 16]) -> io::Result<Self> {
        fs::create_dir_all(lock_dir)?;
        let mut name = String::with_capacity(37);
        for b in vault_id {
            let _ = write!(name, "{b:02x}");
        }
        name.push_str(".lock");
        let file = OpenOptions::new().create(true).truncate(false).write(true).open(lock_dir.join(name))?;
        file.lock()?;
        Ok(Self { _file: file })
    }
}

fn temp_path(target: &Path) -> io::Result<PathBuf> {
    let dir = target.parent().unwrap_or(Path::new("."));
    let name = target.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let rand: [u8; 8] = umay_crypto::rng::array().map_err(|_| io::Error::other("random number generator failed"))?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(".tmp-");
    for b in rand {
        tmp.push(format!("{b:02x}"));
    }
    Ok(dir.join(tmp))
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

#[cfg(windows)]
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    umay_sys::fs::replace_file(from, to)
}

#[cfg(not(windows))]
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(all(unix, not(miri)))]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Windows has no directory handle to flush (`MoveFileExW` with
/// `MOVEFILE_WRITE_THROUGH` covers it); Miri cannot `fsync` a directory, so
/// tests under Miri skip only this durability step.
#[cfg(any(not(unix), miri))]
#[allow(clippy::unnecessary_wraps)]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Writes `bytes` to a temporary file next to `target`, makes it durable,
/// reads it back and checks it with `verify`, then atomically replaces
/// `target` and makes the replace durable (§9 steps 5–7).
///
/// On any failure the temporary file is removed and `target` is untouched,
/// except that an error after the rename (the directory sync) leaves the
/// finished file in place.
///
/// # Errors
/// I/O errors; `InvalidData` if verification fails.
pub fn write_atomic(target: &Path, bytes: &[u8], verify: impl FnOnce(&[u8]) -> bool) -> io::Result<()> {
    let tmp = temp_path(target)?;
    // Only a file this call created is ours to remove.
    let mut f = create_private(&tmp)?;
    let tmp_ref = &tmp;
    let result = (move || {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let back = read_back(tmp_ref)?;
        if back.as_slice() != bytes || !verify(back.as_slice()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "written vault did not verify"));
        }
        replace(tmp_ref, target)?;
        sync_dir(target.parent().unwrap_or(Path::new(".")))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Writes `bytes` to a new file `target` that must not exist: temporary
/// file next to it (owner-only), `fsync`, read-back check, then a no-replace
/// rename, so an existing file or symlink is never overwritten.
///
/// Where the platform or filesystem cannot rename without replacing, falls
/// back to checking that nothing is at `target` and then replacing; a file
/// created in that small window is overwritten. On any failure the temporary
/// file is removed; an error after the rename (the directory sync) leaves the
/// finished file in place.
///
/// # Errors
/// `AlreadyExists` if `target` exists (even as a dangling symlink); other
/// I/O errors; `InvalidData` if the read-back differs.
pub fn write_new(target: &Path, bytes: &[u8]) -> io::Result<()> {
    write_new_with(target, bytes, umay_sys::fs::rename_noreplace)
}

fn write_new_with(target: &Path, bytes: &[u8], rename: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    let tmp = temp_path(target)?;
    // Only a file this call created is ours to remove.
    let mut f = umay_sys::fs::create_new_private(&tmp)?;
    let tmp_ref = &tmp;
    let result = (move || {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let back = read_back(tmp_ref)?;
        if back.as_slice() != bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "written file did not verify"));
        }
        match rename(tmp_ref, target) {
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                if target.symlink_metadata().is_ok() {
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                replace(tmp_ref, target)?;
            }
            other => other?,
        }
        sync_dir(target.parent().unwrap_or(Path::new(".")))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// What [`Vault::save`] did.
#[derive(Debug)]
pub struct SaveReport {
    /// A newer file on disk was merged first.
    pub merged: Option<crate::merge::MergeReport>,
    /// The new high-water mark to store in device-local state (§9 step 8).
    pub high_water_mark: HighWaterMark,
}

impl Vault {
    /// The full write procedure of §9: lock, re-read and merge if the file
    /// changed, seal, write atomically with read-back verification, commit.
    ///
    /// `high_water_revision` is this device's stored mark, if any.
    ///
    /// # Errors
    /// [`VaultError`]; on error the file on disk is unchanged.
    pub fn save(
        &mut self,
        path: &Path,
        lock_dir: &Path,
        ctx: WriteContext,
        high_water_revision: Option<u64>,
    ) -> Result<SaveReport, VaultError> {
        let _lock = WriteLock::acquire(lock_dir, &self.vault_id())?;
        let merged = match read_file(path) {
            Ok(current) if !self.matches_disk(&current) => Some(self.merge_file(&current, ctx)?),
            Ok(_) => None,
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let pending = self.seal(ctx, high_water_revision)?;
        write_atomic(path, &pending.bytes, |b| self.verify(b)).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData { VaultError::VerifyFailed } else { VaultError::Io(e) }
        })?;
        self.commit(pending);
        Ok(SaveReport { merged, high_water_mark: self.high_water_mark()? })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let rand: [u8; 8] = umay_crypto::rng::array().unwrap();
            let mut p = std::env::temp_dir();
            p.push(format!("umay-store-{tag}-{}", rand.iter().fold(String::new(), |s, b| s + &format!("{b:02x}"))));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn names(&self) -> Vec<String> {
            let mut v: Vec<String> =
                fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            v.sort();
            v
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "FFI rename/open not supported by Miri")]
    fn write_new_creates_an_owner_only_file() {
        let d = TempDir::new("new");
        let t = d.0.join("out.bin");
        write_new(&t, b"hello").unwrap();
        assert_eq!(fs::read(&t).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&t).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(d.names(), ["out.bin"]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "FFI rename/open not supported by Miri")]
    fn write_new_refuses_an_existing_file() {
        let d = TempDir::new("exists");
        let t = d.0.join("out.bin");
        fs::write(&t, b"old").unwrap();
        let e = write_new(&t, b"new").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&t).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore = "FFI rename/open not supported by Miri")]
    fn write_new_refuses_a_dangling_symlink() {
        let d = TempDir::new("dangling");
        let t = d.0.join("out.bin");
        std::os::unix::fs::symlink(d.0.join("nowhere"), &t).unwrap();
        let e = write_new(&t, b"new").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(fs::symlink_metadata(&t).unwrap().file_type().is_symlink());
        assert!(!d.0.join("nowhere").exists());
    }

    #[test]
    #[cfg_attr(miri, ignore = "FFI rename/open not supported by Miri")]
    fn write_new_removes_the_temp_file_when_refused() {
        let d = TempDir::new("cleanup");
        let t = d.0.join("out.bin");
        fs::write(&t, b"old").unwrap();
        write_new(&t, b"new").unwrap_err();
        assert_eq!(d.names(), ["out.bin"]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "FFI rename/open not supported by Miri")]
    fn write_new_falls_back_when_noreplace_is_unsupported() {
        let unsupported = |_: &Path, _: &Path| Err(io::Error::from(io::ErrorKind::Unsupported));
        let d = TempDir::new("fallback");
        let t = d.0.join("out.bin");
        write_new_with(&t, b"new", unsupported).unwrap();
        assert_eq!(fs::read(&t).unwrap(), b"new");
        let e = write_new_with(&t, b"newer", unsupported).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&t).unwrap(), b"new");
        assert_eq!(d.names(), ["out.bin"]);
    }
}
