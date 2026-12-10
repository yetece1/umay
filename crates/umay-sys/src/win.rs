//! Windows helpers shared by the named pipe endpoint ([`crate::ipc`]) and the
//! owner-only files of [`crate::fs`]: owned handles and `LocalAlloc` buffers,
//! the current user's SID, owner-only security descriptors from SDDL, and
//! reading a DACL back for tests.

use core::ffi::c_void;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetLengthSid, GetTokenInformation, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// An owned kernel handle, closed on drop.
#[derive(Debug)]
pub(crate) struct Handle(pub(crate) HANDLE);

// SAFETY: kernel handles are process-wide and may be used and closed from any
// thread; `Handle` is the only owner.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid handle owned exclusively by this value.
        unsafe { CloseHandle(self.0) };
    }
}

/// Memory returned by an API that must be freed with `LocalFree`.
#[derive(Debug)]
pub(crate) struct LocalBox(pub(crate) *mut c_void);

// SAFETY: the buffer is owned exclusively and only read after creation.
unsafe impl Send for LocalBox {}
// SAFETY: as above; shared access only reads.
unsafe impl Sync for LocalBox {}

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by the system with LocalAlloc and
            // is freed exactly once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// `s` as NUL-terminated UTF-16.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// The user SID (binary form) of a token.
pub(crate) fn token_user_sid(token: &Handle) -> Option<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: a size query: null buffer with length 0, `len` is writable.
    unsafe { GetTokenInformation(token.0, TokenUser, core::ptr::null_mut(), 0, &raw mut len) };
    // u64 storage keeps TOKEN_USER suitably aligned.
    let mut buf = vec![0u64; usize::try_from(len).ok()?.div_ceil(8)];
    let cap = u32::try_from(buf.len() * 8).ok()?;
    // SAFETY: `buf` holds at least `cap` writable bytes; `len` is writable.
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), cap, &raw mut len) };
    if ok == 0 {
        return None;
    }
    let user: *const TOKEN_USER = buf.as_ptr().cast();
    // SAFETY: GetTokenInformation succeeded, so `buf` starts with a TOKEN_USER.
    let sid = unsafe { (*user).User.Sid };
    // SAFETY: `sid` points into `buf`, at a valid SID written by the call above.
    let sid_len = usize::try_from(unsafe { GetLengthSid(sid) }).ok()?;
    // SAFETY: the SID occupies `sid_len` readable bytes inside `buf`, which
    // outlives this borrow.
    let bytes = unsafe { core::slice::from_raw_parts(sid.cast::<u8>(), sid_len) };
    Some(bytes.to_vec())
}

/// The current process's token user SID (binary form).
pub(crate) fn current_user_sid() -> io::Result<Vec<u8>> {
    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: returns a pseudo handle that needs no closing; no arguments.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: `me` is the current-process pseudo handle; `token` is writable.
    let ok = unsafe { OpenProcessToken(me, TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    token_user_sid(&Handle(token)).ok_or_else(io::Error::last_os_error)
}

/// `S-1-5-21-...` for a binary SID. `sid` must point to a valid SID.
pub(crate) fn sid_string(sid: *mut c_void) -> io::Result<String> {
    let mut out: *mut u16 = core::ptr::null_mut();
    // SAFETY: `sid` points to a valid SID; `out` is writable and receives a
    // LocalAlloc'd string that we free below.
    let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut out) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = LocalBox(out.cast());
    let mut n = 0usize;
    loop {
        // SAFETY: `out` is NUL-terminated and we stop at the first NUL, so
        // `out + n` stays inside the string.
        let p = unsafe { out.add(n) };
        // SAFETY: `p` points at a readable unit of the same string.
        if unsafe { *p } == 0 {
            break;
        }
        n += 1;
    }
    // SAFETY: `n` UTF-16 units before the NUL are readable while `owned` lives.
    let units = unsafe { core::slice::from_raw_parts(out, n) };
    let s = String::from_utf16(units).map_err(|_| io::Error::from(io::ErrorKind::InvalidData));
    drop(owned);
    s
}

/// The current user's SID as text.
pub(crate) fn current_user_sid_string() -> io::Result<String> {
    let mut sid = current_user_sid()?;
    sid_string(sid.as_mut_ptr().cast())
}

/// A self-relative security descriptor parsed from `sddl`.
pub(crate) fn security_descriptor(sddl: &str) -> io::Result<LocalBox> {
    let sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `sd` is writable and receives a
    // LocalAlloc'd descriptor owned by the `LocalBox` below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalBox(sd))
}

/// `SECURITY_ATTRIBUTES` pointing at `sd` (not inheritable). The result must
/// not outlive `sd`.
pub(crate) fn security_attributes(sd: &LocalBox) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    }
}

/// `AceType` values from `winnt.h` (not exported by the enabled
/// `windows-sys` features).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// The SIDs of the ACEs in `dacl` as text, denied ones prefixed `deny:`.
/// A null DACL yields no entries.
///
/// # Safety
/// `dacl` is null or points to a valid ACL that stays alive for the call.
pub(crate) unsafe fn acl_sids(dacl: *mut ACL) -> io::Result<Vec<String>> {
    if dacl.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: `dacl` points to a valid ACL (caller contract).
    let count = unsafe { (*dacl).AceCount };
    let mut out = Vec::new();
    for i in 0..u32::from(count) {
        let mut ace: *mut c_void = core::ptr::null_mut();
        // SAFETY: `i` < AceCount; `ace` is writable.
        if unsafe { GetAce(dacl, i, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE starts with an ACE_HEADER.
        let kind = unsafe { (*ace.cast::<ACE_HEADER>()).AceType };
        // Allowed and denied ACEs share one layout (header, mask, SID);
        // any other type (object, callback, audit) is not expected here.
        let prefix = match kind {
            ACCESS_ALLOWED_ACE_TYPE => "",
            ACCESS_DENIED_ACE_TYPE => "deny:",
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected ACE type {kind}"))),
        };
        let ace: *mut ACCESS_ALLOWED_ACE = ace.cast();
        // SAFETY: an allowed or denied ACE, whose SID starts at `SidStart`.
        let sid = unsafe { (&raw mut (*ace).SidStart).cast::<c_void>() };
        out.push(format!("{prefix}{}", sid_string(sid)?));
    }
    Ok(out)
}

/// Whether this process runs under Wine: `ntdll.dll` exports
/// `wine_get_version` only there.
pub(crate) fn running_under_wine() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let ntdll = wide("ntdll.dll");
    // SAFETY: `ntdll` is NUL-terminated UTF-16 that outlives the call; the
    // returned module handle is not reference-counted and needs no closing.
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    if module.is_null() {
        return false;
    }
    // SAFETY: `module` is a loaded module handle and the name is a
    // NUL-terminated ASCII string literal; the address is only tested, never called.
    unsafe { GetProcAddress(module, c"wine_get_version".as_ptr().cast()) }.is_some()
}
