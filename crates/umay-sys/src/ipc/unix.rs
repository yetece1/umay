//! Unix domain socket endpoint.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{BindError, ConnectError, PeerCheck, endpoint_name, peer_matches};

/// Longest socket path we use: `sun_path` is 104 bytes on macOS (108 on
/// Linux), including the terminating NUL.
const MAX_SOCKET_PATH: usize = 103;

/// File in `<state dir>/run/` where a listening agent records its socket
/// path, so a client whose environment differs (no `XDG_RUNTIME_DIR`: `su`,
/// `cron`, some SSH setups) still finds it.
const ADVERT_FILE: &str = "agent.endpoint";

/// Makes temporary file names unique within this process (tests bind many
/// endpoints at once).
static TMP_NAMES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Where the agent listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    dir: PathBuf,
    path: PathBuf,
    name: String,
    /// The advertisement file (`None` for an endpoint read from one).
    advert: Option<PathBuf>,
}

fn euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os(name)?);
    p.is_absolute().then_some(p)
}

impl Endpoint {
    /// The endpoint for `state_dir` (absolute), in the first candidate
    /// directory where the socket path fits `sun_path`.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if no candidate path is short enough.
    pub fn for_state_dir(state_dir: &Path) -> io::Result<Self> {
        let mut candidates = Vec::new();
        #[cfg(not(target_vendor = "apple"))]
        if let Some(rt) = absolute_env("XDG_RUNTIME_DIR") {
            candidates.push(rt.join("umay"));
        }
        candidates.push(state_dir.join("run"));
        let tmp = absolute_env("TMPDIR").unwrap_or_else(|| PathBuf::from("/tmp"));
        candidates.push(tmp.join(format!("umay-{}", euid())));
        candidates.push(PathBuf::from("/tmp").join(format!("umay-{}", euid())));
        let canonical = super::canonical_state_dir(state_dir);
        candidates
            .into_iter()
            .map(|dir| Self::in_dir(&dir, &canonical))
            .find(|e| e.path.as_os_str().len() <= MAX_SOCKET_PATH)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no short enough path for the agent socket"))
    }

    /// The socket path a running agent advertised, if it differs from ours
    /// and is a socket of the same name in an absolute directory.
    fn advertised(&self) -> Option<Self> {
        let advert = self.advert.as_ref()?;
        // A regular file only (a FIFO would block), read with a bound.
        if !std::fs::symlink_metadata(advert).ok()?.file_type().is_file() {
            return None;
        }
        let mut raw = Vec::new();
        File::open(advert).ok()?.take(MAX_SOCKET_PATH as u64 + 1).read_to_end(&mut raw).ok()?;
        if raw.len() > MAX_SOCKET_PATH {
            return None;
        }
        let path = PathBuf::from(std::ffi::OsString::from(String::from_utf8(raw).ok()?));
        if !path.is_absolute() || path == self.path || path.file_name() != self.path.file_name() {
            return None;
        }
        let dir = path.parent()?.to_path_buf();
        Some(Self { dir, path, name: self.name.clone(), advert: None })
    }

    /// The endpoint for `state_dir` with the socket in `dir`. The socket path
    /// is advertised in `<state_dir>/run/agent.endpoint`.
    #[must_use]
    pub fn in_dir(dir: &Path, state_dir: &Path) -> Self {
        let name = endpoint_name(state_dir);
        let advert = Some(state_dir.join("run").join(ADVERT_FILE));
        Self { dir: dir.to_path_buf(), path: dir.join(format!("{name}.sock")), name, advert }
    }

    /// The socket path, for messages.
    #[must_use]
    pub fn display(&self) -> String {
        self.path.display().to_string()
    }
}

/// Why a socket directory is refused.
#[derive(Debug, PartialEq, Eq)]
enum DirProblem {
    /// Not a real directory of this user.
    NotOurs,
    /// Ours, but others may create or replace files in it.
    Writable,
}

/// Checks that `dir` is a real directory owned by us. With `fix` (the agent),
/// tightens its mode to `0700`. Without (a client), only a mode that lets
/// others write is refused: a readable `0755` directory cannot be used to
/// plant a socket, and the peer check catches a foreign server anyway.
fn check_dir(dir: &Path, fix: bool) -> Result<(), DirProblem> {
    let m = std::fs::symlink_metadata(dir).map_err(|_| DirProblem::NotOurs)?;
    if !m.file_type().is_dir() || m.uid() != euid() {
        return Err(DirProblem::NotOurs);
    }
    if fix && m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| DirProblem::NotOurs)?;
    } else if m.mode() & 0o022 != 0 {
        return Err(DirProblem::Writable);
    }
    Ok(())
}

/// Identifies the socket file this agent created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundMark {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl BoundMark {
    /// Whether the socket file is still the one created at bind. It goes away
    /// when the runtime directory is removed at logout, or when someone
    /// deletes it; the agent is then unreachable and should stop.
    #[must_use]
    pub fn present(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.dev() == self.dev && m.ino() == self.ino)
    }
}

/// Writes `contents` to `path` through a temporary file and a rename, so a
/// reader never sees a partial path.
fn write_replace(path: &Path, contents: &[u8]) -> io::Result<()> {
    let n = TMP_NAMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}-{n}", std::process::id()));
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn peer_uid(fd: libc::c_int) -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = libc::socklen_t::try_from(core::mem::size_of::<libc::ucred>()).ok()?;
        // SAFETY: `fd` is an open socket owned by the caller; `cred` and `len`
        // are valid, writable and correctly sized for SO_PEERCRED.
        let rc =
            unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &raw mut len) };
        (rc == 0).then_some(cred.uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
        // SAFETY: `fd` is an open socket owned by the caller; both out-pointers
        // are valid and writable.
        let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
        (rc == 0).then_some(uid)
    }
}

/// A listening agent endpoint. Holds the instance lock; removes its socket
/// file on drop.
#[derive(Debug)]
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
    mark: BoundMark,
    advert: Option<PathBuf>,
    _lock: File,
}

impl Listener {
    /// Takes the instance lock and listens on `ep`.
    ///
    /// # Errors
    /// [`BindError::AlreadyRunning`] if another agent holds the lock,
    /// [`BindError::UnsafeDir`] if the socket directory is not ours.
    pub fn bind(ep: &Endpoint, lock_dir: &Path) -> Result<Self, BindError> {
        let lock = super::take_instance_lock(lock_dir)?;
        if std::fs::symlink_metadata(&ep.dir).is_err() {
            std::fs::create_dir_all(&ep.dir)?;
        }
        check_dir(&ep.dir, true).map_err(|_| BindError::UnsafeDir(ep.dir.display().to_string()))?;
        // We hold the lock, so a socket file here is a dead agent's.
        if let Ok(m) = std::fs::symlink_metadata(&ep.path) {
            if !m.file_type().is_socket() || m.uid() != euid() {
                return Err(BindError::Squatted);
            }
            std::fs::remove_file(&ep.path)?;
        }
        // Bound under a temporary name, restricted to 0600, then renamed: the
        // socket never appears at its real path with the umask's mode. (The
        // 0700 directory already keeps others out; this is defence in depth.)
        // The temporary name is shorter than the real one, so it fits too.
        sweep_temp_sockets(&ep.dir);
        let n = TMP_NAMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = ep.dir.join(format!(".b{}-{n}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let inner = UnixListener::bind(&tmp)?;
        let placed = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .and_then(|()| std::fs::rename(&tmp, &ep.path));
        if let Err(e) = placed {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        let m = std::fs::symlink_metadata(&ep.path)?;
        let mark = BoundMark { path: ep.path.clone(), dev: m.dev(), ino: m.ino() };
        // Best effort: without it, only clients with the same environment
        // find this agent.
        let advert = ep.advert.as_ref().filter(|a| advertise(a, &ep.path)).cloned();
        Ok(Self { inner, path: ep.path.clone(), mark, advert, _lock: lock })
    }

    /// Identifies the socket file, for [`BoundMark::present`].
    #[must_use]
    pub fn mark(&self) -> BoundMark {
        self.mark.clone()
    }

    /// Waits for a client. The caller must drop connections whose
    /// [`PeerCheck`] is not [`PeerCheck::SameUser`].
    ///
    /// # Errors
    /// I/O errors from `accept`.
    pub fn accept(&self) -> io::Result<(Stream, PeerCheck)> {
        let (s, _) = self.inner.accept()?;
        let peer = peer_matches(peer_uid(s.as_raw_fd()), euid());
        Ok((Stream { inner: s }, peer))
    }
}

/// Removes temporary sockets (`.b<pid>-<n>`) that a crash between bind and
/// rename left behind. The run directory may be shared by agents of other
/// state directories, so only names whose process no longer exists are
/// removed.
fn sweep_temp_sockets(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten().take(256) {
        let name = e.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(".b"))
            .and_then(|n| n.split_once('-'))
            .and_then(|(p, _)| p.parse::<libc::pid_t>().ok())
            .filter(|p| *p > 0)
        else {
            continue;
        };
        // SAFETY: signal 0 only checks that the process exists.
        let gone = unsafe { libc::kill(pid, 0) } != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if gone && e.path().symlink_metadata().is_ok_and(|m| m.file_type().is_socket() && m.uid() == euid()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn advertise(advert: &Path, socket: &Path) -> bool {
    let Some(dir) = advert.parent() else { return false };
    if std::fs::symlink_metadata(dir).is_err() && std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    check_dir(dir, true).is_ok() && write_replace(advert, socket.as_os_str().as_encoded_bytes()).is_ok()
}

impl Listener {
    /// As [`Self::accept`], but gives up after `timeout` with `Ok(None)`, so
    /// the caller can notice a stop request without a wake-up connection
    /// (impossible once the socket file is gone).
    ///
    /// # Errors
    /// I/O errors from `poll` or `accept`.
    pub fn accept_timeout(&self, timeout: Duration) -> io::Result<Option<(Stream, PeerCheck)>> {
        let mut pfd = libc::pollfd { fd: self.inner.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: `pfd` is one valid, writable pollfd for an open socket owned
        // by `self`; nfds is 1.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted { Ok(None) } else { Err(e) };
        }
        if rc == 0 {
            return Ok(None);
        }
        self.accept().map(Some)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Only our own socket: a newer agent may already listen here.
        if self.mark.present() {
            let _ = std::fs::remove_file(&self.path);
        }
        if let Some(a) = &self.advert
            && std::fs::read(a).is_ok_and(|c| c == self.path.as_os_str().as_encoded_bytes())
        {
            let _ = std::fs::remove_file(a);
        }
    }
}

/// One connection.
#[derive(Debug)]
pub struct Stream {
    inner: UnixStream,
}

impl Stream {
    /// Connects to the agent and checks that it runs as this user.
    ///
    /// # Errors
    /// [`ConnectError`].
    pub fn connect(ep: &Endpoint) -> Result<Self, ConnectError> {
        // The advertised path first: the agent may have been started with
        // another environment.
        // A stale advertisement (the agent was killed) may point into a
        // directory that is now someone else's: then our own endpoint decides,
        // and the advertised path's problem is reported only if that is not
        // running either.
        let via_advert = match ep.advertised().map(|adv| Self::connect_at(&adv)) {
            None | Some(Err(ConnectError::NotRunning)) => None,
            Some(Ok(s)) => return Ok(s),
            Some(Err(e)) => Some(e),
        };
        match (Self::connect_at(ep), via_advert) {
            (Err(ConnectError::NotRunning), Some(e)) => Err(e),
            (r, _) => r,
        }
    }

    fn connect_at(ep: &Endpoint) -> Result<Self, ConnectError> {
        match std::fs::symlink_metadata(&ep.dir) {
            Err(_) => return Err(ConnectError::NotRunning),
            Ok(_) => check_dir(&ep.dir, false).map_err(|p| match p {
                DirProblem::NotOurs => ConnectError::WrongOwner,
                DirProblem::Writable => ConnectError::UnsafeDir(ep.dir.display().to_string()),
            })?,
        }
        let s = UnixStream::connect(&ep.path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ConnectError::NotRunning,
            _ => ConnectError::Io(e),
        })?;
        if peer_matches(peer_uid(s.as_raw_fd()), euid()) != PeerCheck::SameUser {
            return Err(ConnectError::WrongOwner);
        }
        Ok(Self { inner: s })
    }

    /// Read timeout; `None` blocks forever.
    ///
    /// # Errors
    /// I/O errors.
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(t)
    }

    /// Write timeout; `None` blocks forever.
    ///
    /// # Errors
    /// I/O errors.
    pub fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(t)
    }

    /// Closes both directions now (wakes a blocked reader on the other side).
    pub fn shutdown(&self) {
        let _ = self.inner.shutdown(std::net::Shutdown::Both);
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.read(buf) {
            // SO_RCVTIMEO reports EAGAIN; the cross-platform contract is TimedOut.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            other => other,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
