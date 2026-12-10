//! Windows: starting the local agent with process mitigation policies in
//! effect from creation (`THREAT_MODEL.md` §9.1).
//!
//! [`crate::harden_process`] sets the same policies at run time, which cannot
//! keep out DLLs loaded before `main`. Passing them to `CreateProcessW` in
//! `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` applies them before the child's
//! first instruction. `std::process::Command` cannot pass process attributes
//! on stable Rust, hence the own `CreateProcessW` call.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
};

/// `PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON`
/// (`winnt.h`; not defined by `windows-sys`): no `AppInit_DLLs`, legacy IMEs
/// or other extension-point DLLs.
const EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1 << 32;
/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON`
/// (`winnt.h`): no images from remote (UNC/WebDAV) locations.
const IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1 << 52;
/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON`
/// (`winnt.h`): no images with a low mandatory label.
const IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1 << 56;

/// The policies the agent is created with; the same ones
/// [`crate::harden_process`] sets at run time.
const MITIGATIONS: u64 =
    EXTENSION_POINT_DISABLE_ALWAYS_ON | IMAGE_LOAD_NO_REMOTE_ALWAYS_ON | IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;

/// A child started by [`spawn_hardened`]. Its process and thread handles are
/// already closed: the child is detached and not waited on.
#[derive(Debug)]
pub struct HardenedChild {
    /// The read end of the child's stdout.
    pub stdout: File,
    /// The child's process ID.
    pub pid: u32,
}

/// Starts `exe` with `args`, detached (`DETACHED_PROCESS`, new process group,
/// no window), with the extension-point and image-load mitigation policies
/// in effect from creation. stdin and stderr are null handles; stdout is a
/// pipe whose write end is the only handle the child inherits. The
/// environment and working directory are inherited.
///
/// If Windows rejects a mitigation policy attribute, the spawn fails (it
/// fails closed); there is no fallback without the policies.
///
/// # Errors
/// An argument contains NUL or `exe` contains `"`, or the OS error of the
/// failing call.
pub fn spawn_hardened(exe: &Path, args: &[&OsStr]) -> io::Result<HardenedChild> {
    let app = nul_terminated(exe.as_os_str())?;
    let mut cmdline = command_line(exe.as_os_str(), args)?;

    let (read, write) = pipe()?;
    // Inheritable only now, and only the write end. The handle list below
    // keeps it out of this child's other handles; a `Command` spawned by
    // another thread in this window could still inherit it, which at worst
    // delays EOF on the pipe, never the `ready` line.
    // SAFETY: `write` is a valid pipe handle owned by this function.
    if unsafe { SetHandleInformation(write.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }

    // Read by `CreateProcessW` through pointers stored in the attribute
    // list: both must outlive the call, and do (dropped at function end).
    let inherit: [HANDLE; 1] = [write.as_raw_handle()];
    let policy: u64 = MITIGATIONS;
    let mut attrs = AttributeList::new(2)?;
    attrs.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit.as_ptr().cast(), size_of_val(&inherit))?;
    attrs.update(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, (&raw const policy).cast(), size_of_val(&policy))?;

    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).map_err(|_| io::Error::other("size"))?;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = ptr::null_mut();
    si.StartupInfo.hStdOutput = write.as_raw_handle();
    si.StartupInfo.hStdError = ptr::null_mut();
    si.lpAttributeList = attrs.as_ptr();

    let flags = DETACHED_PROCESS
        | CREATE_NEW_PROCESS_GROUP
        | CREATE_NO_WINDOW
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT;
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `app` is NUL-terminated and `cmdline` a writable NUL-terminated
    // buffer, both alive for the call; null security attributes, environment
    // (inherited) and directory (inherited) are allowed; `si` is a
    // STARTUPINFOEXW with `cb` set and a list initialised by `attrs`, whose
    // attribute values (`inherit`, `policy`) are still alive; `pi` is writable.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            flags,
            ptr::null(),
            ptr::null(),
            (&raw const si).cast::<STARTUPINFOW>(),
            &raw mut pi,
        )
    };
    let err = (ok == 0).then(io::Error::last_os_error);
    drop(attrs);
    // The child has its own copy; ours must go, or EOF never comes.
    drop(write);
    if let Some(e) = err {
        return Err(e);
    }
    // SAFETY: CreateProcessW succeeded, so both are valid handles owned by
    // us; each is wrapped once and closed on drop, right here.
    drop(unsafe { OwnedHandle::from_raw_handle(pi.hProcess) });
    // SAFETY: as above, for the thread handle.
    drop(unsafe { OwnedHandle::from_raw_handle(pi.hThread) });
    Ok(HardenedChild { stdout: File::from(read), pid: pi.dwProcessId })
}

/// An anonymous pipe `(read, write)`; neither end inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = ptr::null_mut();
    let mut write: HANDLE = ptr::null_mut();
    // SAFETY: both out-pointers are writable; null attributes = not
    // inheritable, default security; 0 = default buffer size.
    if unsafe { CreatePipe(&raw mut read, &raw mut write, ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreatePipe succeeded: two valid handles, each wrapped once.
    let read = unsafe { OwnedHandle::from_raw_handle(read) };
    // SAFETY: as above.
    let write = unsafe { OwnedHandle::from_raw_handle(write) };
    Ok((read, write))
}

/// An initialised `PROC_THREAD_ATTRIBUTE_LIST`, deleted on drop.
struct AttributeList {
    /// `u64` storage keeps the opaque list pointer-aligned.
    buf: Vec<u64>,
}

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a size query: null list, `size` writable. It fails with
        // ERROR_INSUFFICIENT_BUFFER by design; only `size` matters.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; size.div_ceil(8)];
        // SAFETY: `buf` holds at least `size` writable bytes, aligned to 8.
        if unsafe { InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &raw mut size) } == 0 {
            // Not initialised: nothing to delete, `buf` is freed normally.
            return Err(io::Error::last_os_error());
        }
        Ok(Self { buf })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    /// Adds one attribute. The list stores `value` by pointer: it must stay
    /// alive until the list is no longer used.
    fn update(&mut self, attribute: u32, value: *const core::ffi::c_void, size: usize) -> io::Result<()> {
        let attribute = usize::try_from(attribute).map_err(|_| io::Error::other("attribute"))?;
        let list = self.as_ptr();
        // SAFETY: `list` was initialised for enough entries; `value` points
        // to `size` readable bytes kept alive by the caller; no previous value
        // or return size is requested.
        let ok = unsafe { UpdateProcThreadAttribute(list, 0, attribute, value, size, ptr::null_mut(), ptr::null()) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        let list = self.as_ptr();
        // SAFETY: `list` was initialised in `new` and is deleted exactly once.
        unsafe { DeleteProcThreadAttributeList(list) };
    }
}

/// `s` as NUL-terminated UTF-16; an embedded NUL is refused.
fn nul_terminated(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut w: Vec<u16> = s.encode_wide().collect();
    if w.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "argument contains NUL"));
    }
    w.push(0);
    Ok(w)
}

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// The NUL-terminated command line `"exe" "arg"...`, every argument quoted
/// so that `CommandLineToArgvW` and the Rust and MSVC runtimes give back
/// exactly `args`.
fn command_line(exe: &OsStr, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    let exe: Vec<u16> = exe.encode_wide().collect();
    // argv[0] is read up to the next quote, without escapes; a path cannot
    // contain `"` on Windows anyway.
    if exe.contains(&QUOTE) || exe.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "program path contains a quote or NUL"));
    }
    let mut out = Vec::with_capacity(exe.len() + 2);
    out.push(QUOTE);
    out.extend_from_slice(&exe);
    out.push(QUOTE);
    for arg in args {
        out.push(SPACE);
        append_quoted(&mut out, arg)?;
    }
    out.push(0);
    Ok(out)
}

/// Appends `arg` in quotes: backslashes before a quote and before the
/// closing quote are doubled, and each quote is escaped.
fn append_quoted(out: &mut Vec<u16>, arg: &OsStr) -> io::Result<()> {
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for unit in arg.encode_wide() {
        match unit {
            0 => return Err(io::Error::new(io::ErrorKind::InvalidInput, "argument contains NUL")),
            BACKSLASH => backslashes += 1,
            QUOTE => {
                // n backslashes + quote -> 2n + 1 backslashes + quote.
                out.extend(core::iter::repeat_n(BACKSLASH, backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        out.push(unit);
    }
    // n trailing backslashes -> 2n, so the closing quote is not escaped.
    out.extend(core::iter::repeat_n(BACKSLASH, backslashes));
    out.push(QUOTE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> String {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let w = command_line(OsStr::new("C:\\p\\umay.exe"), &args).unwrap_or_default();
        String::from_utf16_lossy(&w[..w.len().saturating_sub(1)])
    }

    #[test]
    fn arguments_are_quoted_by_the_windows_rules() {
        assert_eq!(line(&[]), r#""C:\p\umay.exe""#);
        assert_eq!(line(&["a b", ""]), r#""C:\p\umay.exe" "a b" """#);
        assert_eq!(line(&[r#"x"y"#]), r#""C:\p\umay.exe" "x\"y""#);
        assert_eq!(line(&[r"c:\dir\"]), r#""C:\p\umay.exe" "c:\dir\\""#);
        assert_eq!(line(&[r#"a\\"b"#]), r#""C:\p\umay.exe" "a\\\\\"b""#);
    }

    #[test]
    fn nul_and_quoted_program_are_refused() {
        assert!(command_line(OsStr::new("a\"b"), &[]).is_err());
        assert!(command_line(OsStr::new("a"), &[OsStr::new("x\0y")]).is_err());
    }
}
