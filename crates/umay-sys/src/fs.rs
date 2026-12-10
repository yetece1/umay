//! Platform file operations: atomic replace, no-replace rename, owner-only new
//! files and the device-local state directory.
//!
//! | Platform | Atomic replace | No-replace rename | State directory (`VAULT_FORMAT.md` §12.3) |
//! |---|---|---|---|
//! | Linux, Android | `rename(2)` | `renameat2(RENAME_NOREPLACE)`; `Unsupported` where the kernel or filesystem lacks it | `$XDG_DATA_HOME/umay/`, else `~/.local/share/umay/` |
//! | macOS, iOS | `rename(2)` | `renamex_np(RENAME_EXCL)`; `Unsupported` where the filesystem lacks it | `~/Library/Application Support/Umay/` |
//! | Other Unix | `rename(2)` | `Unsupported` | `$XDG_DATA_HOME/umay/`, else `~/.local/share/umay/` |
//! | Windows | `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)`, retried on sharing violations | `MoveFileExW(MOVEFILE_WRITE_THROUGH)`, retried on sharing violations | `%LOCALAPPDATA%\Umay\` (never the roaming `%APPDATA%`) |
//!
//! Owner-only new files ([`create_new_private`]): mode `0600` on Unix; on
//! Windows a protected DACL with one full-access entry for the current user
//! (`O:<SID>D:P(A;;FA;;;<SID>)`), nothing inherited.
//!
//! Untrusted read paths ([`open_regular_nonblocking`]): Unix opens with
//! `O_NONBLOCK | O_NOCTTY | O_CLOEXEC` so a FIFO cannot hang the open; both
//! platforms then require the opened handle to be a regular file.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Atomically replaces `to` with `from`. Both must be on the same filesystem.
///
/// On Windows the move is write-through, and it is retried for up to about
/// two seconds while another process (an indexer, an antivirus scanner, a
/// sync client) holds `to` open without delete sharing.
///
/// # Errors
/// The OS error of the last attempt.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    imp::replace_file(from, to)
}

/// Atomically renames `from` to `to`, failing if anything (a file, a
/// directory, a symlink, even a dangling one) is already at `to`. Both must be
/// on the same filesystem. On Windows the move is write-through and retried
/// on sharing violations as in [`replace_file`].
///
/// # Errors
/// - [`io::ErrorKind::AlreadyExists`] if `to` exists; `from` is untouched.
/// - [`io::ErrorKind::Unsupported`] if the platform or filesystem cannot
///   rename without replacing; the caller decides how to fall back.
/// - Other I/O errors.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    imp::rename_noreplace(from, to)
}

/// Creates a new file at `path`, open for reading and writing, that only the
/// current user can access: mode `0600` on Unix, a protected DACL with a single
/// full-access entry for the current user on Windows.
///
/// # Errors
/// [`io::ErrorKind::AlreadyExists`] if anything is at `path` (a symlink is not
/// followed); other I/O errors.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    imp::create_new_private(path)
}

/// Opens `path` read-only and requires the opened handle to be a regular
/// file. On Unix the open uses `O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, so a
/// named pipe or device named by `path` cannot block the call (reads of
/// regular files ignore `O_NONBLOCK`). The check is on the handle, not the
/// path, so a swap between check and open is harmless.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] if the handle is not a regular file; other
/// I/O errors from the open.
pub fn open_regular_nonblocking(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(file)
}

/// Whether `path`'s DACL is protected (nothing inherited), and the SIDs of its
/// entries as text, denied ones prefixed `deny:` (diagnostics and tests).
///
/// # Errors
/// If the security information cannot be read.
#[cfg(windows)]
#[doc(hidden)]
pub fn file_dacl_sids(path: &Path) -> io::Result<(bool, Vec<String>)> {
    imp::file_dacl_sids(path)
}

/// The device-local state directory for this user, or `None` if the
/// environment does not say where the home directory is.
///
/// This only computes the path; [`create_private_dir`] creates it.
#[must_use]
pub fn state_dir() -> Option<PathBuf> {
    imp::state_dir()
}

/// Creates `dir` (and its parents) if needed and makes it owner-only
/// (`0700` on Unix). On Windows the per-user profile ACL already applies.
///
/// # Errors
/// I/O errors.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The environment variable `name` as a path, if set to an absolute one.
/// The single policy for directory variables (`HOME`, `XDG_*`,
/// `LOCALAPPDATA`, …): a relative or empty value counts as unset, and there
/// is no guessed fallback.
#[must_use]
pub fn absolute_env(name: &str) -> Option<PathBuf> {
    let v = std::env::var_os(name)?;
    let p = PathBuf::from(v);
    p.is_absolute().then_some(p)
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::absolute_env;

    pub(crate) fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    pub(crate) fn create_new_private(path: &Path) -> io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        // `create_new` is O_CREAT | O_EXCL: it never follows a symlink at `path`.
        std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn c_path(p: &Path) -> io::Result<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
    }

    /// The last OS error, with `unsupported` codes turned into
    /// [`io::ErrorKind::Unsupported`] (the original error kept as the source).
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn rename_error(unsupported: &[i32]) -> io::Error {
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if unsupported.contains(&code) => io::Error::new(io::ErrorKind::Unsupported, err),
            // EEXIST already maps to `AlreadyExists`.
            _ => err,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        // RENAME_NOREPLACE from <linux/fs.h>; `libc` types it `c_int` on
        // Android and `c_uint` elsewhere.
        const RENAME_NOREPLACE: libc::c_uint = 1;
        let from = c_path(from)?;
        let to = c_path(to)?;
        // SAFETY: both pointers are NUL-terminated C strings that live until
        // the call returns; renameat2 does not retain them.
        let rc =
            unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), RENAME_NOREPLACE) };
        if rc == 0 {
            return Ok(());
        }
        // EINVAL: the filesystem does not support the flag; ENOSYS: no
        // renameat2 in this kernel; EOPNOTSUPP (= ENOTSUP on Linux); EPERM:
        // older container seccomp profiles reject renameat2 that way.
        Err(rename_error(&[libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, libc::ENOTSUP, libc::EPERM]))
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        let from = c_path(from)?;
        let to = c_path(to)?;
        // SAFETY: both pointers are NUL-terminated C strings that live until
        // the call returns; renamex_np does not retain them.
        let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        Err(rename_error(&[libc::ENOTSUP, libc::EINVAL]))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    pub(crate) fn rename_noreplace(_from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no-replace rename is not available on this platform"))
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn state_dir() -> Option<PathBuf> {
        Some(absolute_env("HOME")?.join("Library").join("Application Support").join("Umay"))
    }

    #[cfg(not(target_vendor = "apple"))]
    pub(crate) fn state_dir() -> Option<PathBuf> {
        // XDG Base Directory: a relative value is invalid and must be ignored.
        let base =
            absolute_env("XDG_DATA_HOME").or_else(|| Some(absolute_env("HOME")?.join(".local").join("share")))?;
        Some(base.join("umay"))
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use std::fs::File;
    use std::os::windows::io::FromRawHandle;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    use super::absolute_env;
    use crate::win::{LocalBox, acl_sids, current_user_sid_string, security_attributes, security_descriptor};

    const ATTEMPTS: u32 = 20;

    fn wide(p: &Path) -> io::Result<Vec<u16>> {
        let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
        if w.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL character"));
        }
        w.push(0);
        Ok(w)
    }

    fn is_transient(e: &io::Error) -> bool {
        let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok());
        matches!(code, Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_ACCESS_DENIED))
    }

    pub(crate) fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
        move_file(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    }

    /// Without `MOVEFILE_REPLACE_EXISTING`, an existing `to` fails with
    /// `ERROR_ALREADY_EXISTS` / `ERROR_FILE_EXISTS`, which `std` maps to
    /// `AlreadyExists`. Neither is a transient error, so it is not retried.
    pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        move_file(from, to, MOVEFILE_WRITE_THROUGH)
    }

    fn move_file(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
        let from_w = wide(from)?;
        let to_w = wide(to)?;
        let mut attempt = 0;
        loop {
            // SAFETY: both pointers are to NUL-terminated UTF-16 buffers that
            // live until the call returns; MoveFileExW does not retain them.
            let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), flags) };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            attempt += 1;
            if attempt >= ATTEMPTS || !is_transient(&err) {
                return Err(err);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub(crate) fn state_dir() -> Option<PathBuf> {
        Some(absolute_env("LOCALAPPDATA")?.join("Umay"))
    }

    pub(crate) fn create_new_private(path: &Path) -> io::Result<File> {
        let path_w = wide(path)?;
        // Owner and the only ACE are this user, full access; `P` stops the
        // directory's inheritable entries from being added. As for the agent
        // pipe, the explicit owner also holds when running elevated.
        let sid = current_user_sid_string()?;
        let sd = security_descriptor(&format!("O:{sid}D:P(A;;FA;;;{sid})"))?;
        let sa = security_attributes(&sd);
        // SAFETY: `path_w` is NUL-terminated UTF-16 and `sa` (with the
        // descriptor it points to) outlives the call; the template is null.
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &raw const sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // ERROR_FILE_EXISTS maps to `AlreadyExists`.
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `h` is a valid file handle that nothing else owns; the File
        // closes it exactly once.
        Ok(unsafe { File::from_raw_handle(h) })
    }

    pub(crate) fn file_dacl_sids(path: &Path) -> io::Result<(bool, Vec<String>)> {
        let path_w = wide(path)?;
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `path_w` is NUL-terminated; out-pointers are writable or
        // null; `sd` receives a LocalAlloc'd buffer that `dacl` points into.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut dacl,
                core::ptr::null_mut(),
                &raw mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(-1)));
        }
        let sd = LocalBox(sd);
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: `sd.0` is a valid security descriptor; out-pointers are writable.
        if unsafe { GetSecurityDescriptorControl(sd.0, &raw mut control, &raw mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dacl` is null or points into `sd`, which outlives the call.
        let sids = unsafe { acl_sids(dacl) }?;
        Ok((control & SE_DACL_PROTECTED != 0, sids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_overwrites_and_removes_source() {
        let dir = std::env::temp_dir().join(format!("umay-sys-replace-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"new").unwrap();
        std::fs::write(&b, b"old").unwrap();
        replace_file(&a, &b).unwrap();
        assert_eq!(std::fs::read(&b).unwrap(), b"new");
        assert!(!a.exists());
        // Replacing onto a missing target also works.
        std::fs::write(&a, b"again").unwrap();
        std::fs::remove_file(&b).unwrap();
        replace_file(&a, &b).unwrap();
        assert_eq!(std::fs::read(&b).unwrap(), b"again");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn state_dir_is_absolute() {
        if let Some(d) = state_dir() {
            assert!(d.is_absolute());
        }
    }

    /// A fresh, empty directory under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("umay-sys-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rename_noreplace_moves_when_free() {
        let dir = scratch("rnr-free");
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"payload").unwrap();
        rename_noreplace(&a, &b).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read(&b).unwrap(), b"payload");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rename_noreplace_refuses_existing_file() {
        let dir = scratch("rnr-exists");
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"new").unwrap();
        std::fs::write(&b, b"old").unwrap();
        let err = rename_noreplace(&a, &b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&b).unwrap(), b"old");
        assert_eq!(std::fs::read(&a).unwrap(), b"new");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rename_noreplace_refuses_dangling_symlink() {
        let dir = scratch("rnr-link");
        let a = dir.join("a");
        let b = dir.join("b");
        let missing = dir.join("missing");
        std::fs::write(&a, b"new").unwrap();
        std::os::unix::fs::symlink(&missing, &b).unwrap();
        let err = rename_noreplace(&a, &b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_link(&b).unwrap(), missing);
        assert!(!missing.exists());
        assert_eq!(std::fs::read(&a).unwrap(), b"new");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn create_new_private_is_0600_and_refuses_existing() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("cnp");
        let p = dir.join("f");
        let mut f = create_new_private(&p).unwrap();
        f.write_all(b"x").unwrap();
        drop(f);
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let err = create_new_private(&p).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("umay-sys-private-{}", std::process::id())).join("nested");
        create_private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn open_regular_nonblocking_reads_a_regular_file() {
        use std::io::Read as _;
        let dir = scratch("orn-file");
        let p = dir.join("f");
        std::fs::write(&p, b"payload").unwrap();
        let mut buf = Vec::new();
        open_regular_nonblocking(&p).unwrap().read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"payload");
        let err = open_regular_nonblocking(&dir).err();
        // A directory is not a regular file (Windows may refuse the open itself).
        assert!(err.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nonblocking_refuses_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = scratch("orn-fifo");
        let p = dir.join("pipe");
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let q = p.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_regular_nonblocking(&q).map(|_| ()));
        });
        let res = rx.recv_timeout(std::time::Duration::from_secs(2)).expect("open blocked on a FIFO");
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
