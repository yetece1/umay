//! Windows named pipe endpoint.
//!
//! - Pipe name `\\.\pipe\umay-<user SID>-agent-<16 hex>`.
//! - Every instance is owned by the current user and gets a protected DACL
//!   with a single read/write ACE for that user's SID (`O:<SID>D:P(A;;GRGW;;;<SID>)`): no Everyone, no Administrators, no
//!   inherited entries. Only this user can connect or create more instances.
//! - `PIPE_REJECT_REMOTE_CLIENTS`; the first instance uses
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe someone else created first
//!   makes the agent fail ([`BindError::Squatted`]) instead of sharing a name.
//! - The server checks the client process's token user SID; the client checks
//!   the pipe object's owner SID and the server process's token user SID, and opens the pipe with `SECURITY_IDENTIFICATION` so the
//!   server cannot impersonate it beyond identification.
//! - Read timeouts poll `PeekNamedPipe` (synchronous pipe handles have no
//!   timeout). Write timeouts are not supported: a client that never reads
//!   can block one server thread, which only the same user can do (OUT1).

use core::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetLengthSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::win::{
    Handle, LocalBox, acl_sids, current_user_sid, security_attributes, security_descriptor, sid_string, token_user_sid,
    wide,
};

use super::{BindError, ConnectError, PeerCheck, endpoint_name};

const PIPE_BUFFER: u32 = 64 * 1024;
const CONNECT_WAIT_MS: u32 = 2_000;

fn last_code() -> u32 {
    io::Error::last_os_error().raw_os_error().and_then(|c| u32::try_from(c).ok()).unwrap_or(0)
}

fn process_user_sid(pid: u32) -> Option<Vec<u8>> {
    // SAFETY: plain call; a null return is handled.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: `process` is a valid handle with query rights; `token` is writable.
    let ok = unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return None;
    }
    token_user_sid(&Handle(token))
}

/// The owner SID (binary form) of a kernel object handle.
fn owner_of(h: HANDLE) -> io::Result<Vec<u8>> {
    let mut owner: *mut c_void = core::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: `h` is a valid handle with READ_CONTROL; out-pointers are
    // writable; `sd` receives a LocalAlloc'd buffer that `owner` points into.
    let rc = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(-1)));
    }
    let _sd = LocalBox(sd);
    if owner.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    // SAFETY: `owner` points to a valid SID inside `_sd`.
    let len =
        usize::try_from(unsafe { GetLengthSid(owner) }).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: the SID occupies `len` readable bytes inside `_sd`, which
    // outlives this borrow.
    let bytes = unsafe { core::slice::from_raw_parts(owner.cast::<u8>(), len) };
    Ok(bytes.to_vec())
}

/// How long `bind` waits for a dead agent's pipe name to go away.
const STALE_PIPE_WAIT: core::time::Duration = core::time::Duration::from_secs(2);

/// Whether a pipe with this name exists (opening it succeeds or it is busy).
/// Opened with `SECURITY_IDENTIFICATION` and closed at once.
fn pipe_exists(pipe: &[u16]) -> bool {
    // SAFETY: `pipe` is NUL-terminated; other pointers are null where allowed.
    let h = unsafe {
        CreateFileW(
            pipe.as_ptr(),
            GENERIC_READ,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            core::ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE {
        drop(Handle(h));
        return true;
    }
    last_code() != ERROR_FILE_NOT_FOUND
}

fn peer_check(pid: Option<u32>, ours: &[u8]) -> PeerCheck {
    match pid.and_then(process_user_sid) {
        Some(sid) if sid == ours => PeerCheck::SameUser,
        Some(_) => PeerCheck::OtherUser,
        None => PeerCheck::Unknown,
    }
}

/// Where the agent listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pipe: String,
    name: String,
    sid: Vec<u8>,
    sid_text: String,
}

impl Endpoint {
    /// The endpoint for `state_dir` (absolute) and the current user.
    ///
    /// # Errors
    /// If the current user's SID cannot be read.
    pub fn for_state_dir(state_dir: &Path) -> io::Result<Self> {
        let mut sid = current_user_sid()?;
        let sid_text = sid_string(sid.as_mut_ptr().cast())?;
        let name = endpoint_name(&super::canonical_state_dir(state_dir));
        Ok(Self { pipe: format!(r"\\.\pipe\umay-{sid_text}-{name}"), name, sid, sid_text })
    }

    /// The pipe name, for messages.
    #[must_use]
    pub fn display(&self) -> String {
        self.pipe.clone()
    }
}

/// Identifies the endpoint this agent created. A named pipe cannot be removed
/// from under its server, so it is always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundMark;

impl BoundMark {
    /// Always `true` on Windows.
    #[must_use]
    pub fn present(&self) -> bool {
        true
    }
}

/// A listening agent endpoint. Holds the instance lock and always keeps one
/// unconnected pipe instance of its own.
#[derive(Debug)]
pub struct Listener {
    pipe: Vec<u16>,
    sd: LocalBox,
    sid: Vec<u8>,
    next: Mutex<Handle>,
    _lock: File,
}

impl Listener {
    /// As [`Self::accept`]; the timeout is not needed on Windows (a stop
    /// request always wakes the pipe with a connection) and is ignored.
    ///
    /// # Errors
    /// As [`Self::accept`].
    pub fn accept_timeout(&self, _timeout: core::time::Duration) -> io::Result<Option<(Stream, PeerCheck)>> {
        self.accept().map(Some)
    }

    /// Identifies the endpoint, for [`BoundMark::present`].
    #[must_use]
    pub fn mark(&self) -> BoundMark {
        BoundMark
    }

    fn create_instance(pipe: &[u16], sd: &LocalBox, first: bool) -> io::Result<Handle> {
        let sa = security_attributes(sd);
        let open_mode = if first { PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE } else { PIPE_ACCESS_DUPLEX };
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        // SAFETY: `pipe` is NUL-terminated UTF-16 and `sa` (with the security
        // descriptor it points to) outlives the call.
        let h = unsafe {
            CreateNamedPipeW(
                pipe.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &raw const sa,
            )
        };
        if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Handle(h)) }
    }

    /// Takes the instance lock and creates the first pipe instance.
    ///
    /// # Errors
    /// [`BindError::AlreadyRunning`], [`BindError::Squatted`], I/O errors.
    pub fn bind(ep: &Endpoint, lock_dir: &Path) -> Result<Self, BindError> {
        let lock = super::take_instance_lock(lock_dir)?;
        // Owner and the only ACE are this user: read/write (which includes
        // creating instances) for nobody else. The explicit owner also holds
        // when the agent runs elevated (default owner: Administrators), and the
        // client checks it.
        let sd = security_descriptor(&format!("O:{sid}D:P(A;;GRGW;;;{sid})", sid = ep.sid_text))?;
        let pipe = wide(&ep.pipe);
        // We hold the lock, so any existing pipe of this name is not ours.
        // Checked explicitly as well as through FILE_FLAG_FIRST_PIPE_INSTANCE
        // (not every implementation, e.g. Wine, enforces the flag).
        // A client of an agent that just died may still hold the old
        // instance for a moment, which keeps the name alive: wait for it.
        let deadline = std::time::Instant::now() + STALE_PIPE_WAIT;
        while pipe_exists(&pipe) {
            if std::time::Instant::now() >= deadline {
                return Err(BindError::Squatted);
            }
            std::thread::sleep(core::time::Duration::from_millis(50));
        }
        let first = Self::create_instance(&pipe, &sd, true).map_err(|e| {
            let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok());
            // We hold the lock, so an existing pipe of this name is not ours.
            if matches!(code, Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)) { BindError::Squatted } else { e.into() }
        })?;
        Ok(Self { pipe, sd, sid: ep.sid.clone(), next: Mutex::new(first), _lock: lock })
    }

    /// Waits for a client. The caller must drop connections whose
    /// [`PeerCheck`] is not [`PeerCheck::SameUser`].
    ///
    /// # Errors
    /// I/O errors.
    pub fn accept(&self) -> io::Result<(Stream, PeerCheck)> {
        let mut next = self.next.lock().map_err(|_| io::Error::other("listener poisoned"))?;
        loop {
            // SAFETY: `next.0` is a valid pipe instance; synchronous mode.
            let ok = unsafe { ConnectNamedPipe(next.0, core::ptr::null_mut()) };
            let code = if ok == 0 { last_code() } else { 0 };
            if ok != 0 || code == ERROR_PIPE_CONNECTED {
                break;
            }
            // The instance is unusable as it is (typically ERROR_NO_DATA: a
            // client connected and left before we got here). Reset it so the
            // listener never keeps a dead instance.
            // SAFETY: `next.0` is a valid server pipe instance.
            unsafe { DisconnectNamedPipe(next.0) };
            if code != ERROR_NO_DATA {
                return Err(io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(-1)));
            }
        }
        let fresh = match Self::create_instance(&self.pipe, &self.sd, false) {
            Ok(h) => h,
            Err(e) => {
                // Keep the existing instance for the next accept; drop this client.
                // SAFETY: `next.0` is a valid, connected server pipe instance.
                unsafe { DisconnectNamedPipe(next.0) };
                return Err(e);
            }
        };
        let connected = core::mem::replace(&mut *next, fresh);
        drop(next);
        let mut pid = 0u32;
        // SAFETY: `connected.0` is a connected pipe; `pid` is writable.
        let ok = unsafe { GetNamedPipeClientProcessId(connected.0, &raw mut pid) };
        let peer = peer_check((ok != 0).then_some(pid), &self.sid);
        Ok((Stream::from_handle(connected, true), peer))
    }

    /// The pipe's owner SID as text (diagnostics and tests).
    ///
    /// # Errors
    /// If the security information cannot be read.
    #[doc(hidden)]
    pub fn owner_sid(&self) -> io::Result<String> {
        let next = self.next.lock().map_err(|_| io::Error::other("listener poisoned"))?;
        let mut owner = owner_of(next.0)?;
        sid_string(owner.as_mut_ptr().cast())
    }

    /// SIDs of the ACEs in the pipe's DACL (diagnostics and tests).
    ///
    /// # Errors
    /// If the security information cannot be read.
    #[doc(hidden)]
    pub fn dacl_sids(&self) -> io::Result<Vec<String>> {
        let next = self.next.lock().map_err(|_| io::Error::other("listener poisoned"))?;
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `next.0` is a valid pipe handle; out-pointers are writable;
        // `sd` receives a LocalAlloc'd buffer that `dacl` points into.
        let rc = unsafe {
            GetSecurityInfo(
                next.0,
                SE_KERNEL_OBJECT,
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
        let _sd = LocalBox(sd);
        // SAFETY: `dacl` is null or points into `_sd`, which outlives the call.
        unsafe { acl_sids(dacl) }
    }
}

/// One connection.
#[derive(Debug)]
pub struct Stream {
    file: File,
    server: bool,
    /// Read timeout in milliseconds; 0 = none.
    timeout_ms: AtomicU64,
}

impl Stream {
    fn from_handle(h: Handle, server: bool) -> Self {
        let raw = h.0;
        core::mem::forget(h);
        // SAFETY: `raw` is a valid handle whose ownership moves into the File
        // (the `Handle` was forgotten, so it is closed exactly once).
        let file = unsafe { File::from_raw_handle(raw) };
        Self { file, server, timeout_ms: AtomicU64::new(0) }
    }

    /// Connects to the agent and checks that it runs as this user.
    ///
    /// # Errors
    /// [`ConnectError`].
    pub fn connect(ep: &Endpoint) -> Result<Self, ConnectError> {
        let pipe = wide(&ep.pipe);
        let mut waited = false;
        let h = loop {
            // SAFETY: `pipe` is NUL-terminated; other pointers are null where allowed.
            let h = unsafe {
                CreateFileW(
                    pipe.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    core::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                break Handle(h);
            }
            match last_code() {
                ERROR_ACCESS_DENIED => return Err(ConnectError::WrongOwner),
                ERROR_PIPE_BUSY if !waited => {
                    waited = true;
                    // SAFETY: `pipe` is NUL-terminated.
                    unsafe { WaitNamedPipeW(pipe.as_ptr(), CONNECT_WAIT_MS) };
                }
                // No such pipe, or one that stays busy: our agent always keeps a
                // free instance, so a busy name has no listener behind it (a dead
                // agent's instance that a client still holds open).
                ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY => return Err(ConnectError::NotRunning),
                _ => return Err(ConnectError::Io(io::Error::last_os_error())),
            }
        };
        // The pipe object's owner is the primary check: a non-admin cannot
        // make another user's SID the owner. The server process id (which can
        // be reused) is a second layer.
        if owner_of(h.0).ok().as_deref() != Some(ep.sid.as_slice()) {
            return Err(ConnectError::WrongOwner);
        }
        let mut pid = 0u32;
        // SAFETY: `h.0` is a connected pipe client handle; `pid` is writable.
        let ok = unsafe { GetNamedPipeServerProcessId(h.0, &raw mut pid) };
        if peer_check((ok != 0).then_some(pid), &ep.sid) != PeerCheck::SameUser {
            return Err(ConnectError::WrongOwner);
        }
        Ok(Self::from_handle(h, false))
    }

    /// Read timeout; `None` blocks forever.
    ///
    /// # Errors
    /// Never on Windows; the signature matches the Unix one.
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        let ms = t.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1));
        self.timeout_ms.store(ms, Ordering::Relaxed);
        Ok(())
    }

    /// Not supported for synchronous pipes; accepted and ignored.
    ///
    /// # Errors
    /// Never.
    pub fn set_write_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    /// Server side: waits until the client has read everything written, then
    /// disconnects (which would otherwise discard unread data), waking the
    /// client. Client side: nothing; dropping the stream closes it.
    pub fn shutdown(&self) {
        if self.server {
            // SAFETY: the handle is a valid server pipe instance owned by `file`.
            unsafe { FlushFileBuffers(self.file.as_raw_handle()) };
            // SAFETY: as above.
            unsafe { DisconnectNamedPipe(self.file.as_raw_handle()) };
        }
    }

    /// Waits until data is available, the pipe broke, or the timeout passed.
    fn wait_readable(&self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut nap = Duration::from_millis(1);
        loop {
            let mut avail = 0u32;
            // SAFETY: valid pipe handle; null buffer with size 0 only queries;
            // `avail` is writable.
            let ok = unsafe {
                PeekNamedPipe(
                    self.file.as_raw_handle(),
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &raw mut avail,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 || avail > 0 {
                // Data, or a broken pipe that the read will report.
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(nap);
            nap = (nap * 2).min(Duration::from_millis(10));
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ms = self.timeout_ms.load(Ordering::Relaxed);
        if ms > 0 {
            self.wait_readable(Duration::from_millis(ms))?;
        }
        match self.file.read(buf) {
            // The peer closed or disconnected: end of file, as on Unix.
            Err(e)
                if matches!(
                    e.raw_os_error().and_then(|c| u32::try_from(c).ok()),
                    Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
                ) =>
            {
                Ok(0)
            }
            other => other,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
