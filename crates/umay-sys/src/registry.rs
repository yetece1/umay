//! Windows: the per-user registry values that tell browsers where Umay's
//! native messaging host manifest is (`HKEY_CURRENT_USER\Software\<vendor>\
//! NativeMessagingHosts\app.umay.host`, default value = manifest path).
//!
//! Only `HKEY_CURRENT_USER` is touched: no elevation, no other user.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteKeyW, RegSetValueExW,
};

/// NUL-terminated UTF-16; refuses an embedded NUL.
fn wide(s: &str) -> io::Result<Vec<u16>> {
    if s.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "registry string contains a NUL character"));
    }
    Ok(std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn check(rc: WIN32_ERROR) -> io::Result<()> {
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        // Win32 error codes fit in i32 (they are below 0x8000_0000).
        Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(-1)))
    }
}

/// Closes the key when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open key handle from RegCreateKeyExW, closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Creates `HKEY_CURRENT_USER\<subkey>` if needed and sets its default value
/// to the string `value` (`REG_SZ`).
///
/// # Errors
/// The registry error, or `InvalidInput` for a NUL character or an overlong
/// value.
pub fn set_hkcu_default(subkey: &str, value: &str) -> io::Result<()> {
    let subkey = wide(subkey)?;
    let data = wide(value)?;
    let len = u32::try_from(data.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "registry value too long"))?;
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey` is a NUL-terminated UTF-16 buffer alive for the call;
    // class, security attributes and disposition are null (not wanted);
    // `hkey` is a valid out-pointer.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &raw mut hkey,
            ptr::null_mut(),
        )
    };
    check(rc)?;
    let key = Key(hkey);
    // SAFETY: `key.0` is open with KEY_SET_VALUE; a null name is the default
    // value; `data` holds `len` bytes of NUL-terminated UTF-16, as REG_SZ needs.
    let rc = unsafe { RegSetValueExW(key.0, ptr::null(), 0, REG_SZ, data.as_ptr().cast::<u8>(), len) };
    check(rc)
}

/// Deletes `HKEY_CURRENT_USER\<subkey>` (which must have no subkeys).
/// Returns `false` if it did not exist.
///
/// # Errors
/// The registry error, or `InvalidInput` for a NUL character.
pub fn delete_hkcu_key(subkey: &str) -> io::Result<bool> {
    let subkey = wide(subkey)?;
    // SAFETY: `subkey` is a NUL-terminated UTF-16 buffer alive for the call.
    let rc = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey.as_ptr()) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check(rc).map(|()| true)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegGetValueW};

    use super::*;

    fn read_default(subkey: &str) -> io::Result<String> {
        let subkey = wide(subkey)?;
        let mut buf = [0u16; 512];
        let mut len = u32::try_from(core::mem::size_of_val(&buf)).unwrap();
        // SAFETY: `subkey` is NUL-terminated; `buf` has `len` writable bytes;
        // the type out-pointer is null (RRF_RT_REG_SZ already restricts it).
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                ptr::null(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        check(rc)?;
        let chars = (len as usize / 2).saturating_sub(1);
        Ok(String::from_utf16_lossy(&buf[..chars]))
    }

    #[test]
    fn set_read_and_delete_default_value() {
        let key = format!(r"Software\UmayTest-{}\NativeMessagingHosts\app.umay.host", std::process::id());
        let value = r"C:\Users\Ümit Şen\AppData\Local\Umay\native-messaging\app.umay.host.chromium.json";
        assert!(!delete_hkcu_key(&key).unwrap());
        set_hkcu_default(&key, "first").unwrap();
        set_hkcu_default(&key, value).unwrap();
        assert_eq!(read_default(&key).unwrap(), value);
        assert!(delete_hkcu_key(&key).unwrap());
        assert!(read_default(&key).is_err());
        assert!(!delete_hkcu_key(&key).unwrap());
        // Remove the empty parents the test created.
        let parent = format!(r"Software\UmayTest-{}", std::process::id());
        delete_hkcu_key(&format!(r"{parent}\NativeMessagingHosts")).unwrap();
        delete_hkcu_key(&parent).unwrap();
    }

    #[test]
    fn nul_is_refused() {
        assert_eq!(set_hkcu_default("Software\\a\0b", "x").unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(delete_hkcu_key("a\0").unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
