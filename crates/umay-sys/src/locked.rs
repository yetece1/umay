//! Page-aligned buffers that are locked in RAM and excluded from core dumps.
//!
//! Each [`LockedBuf`] owns whole pages that no other allocation shares, so
//! `munlock` on drop can never unlock memory that belongs to someone else
//! (`mlock` works per page, without reference counting).

use core::fmt;
use core::ptr::NonNull;
use std::alloc::{Layout, alloc_zeroed, dealloc};

use zeroize::Zeroize;

use crate::Status;

/// A fixed-size, zero-initialized byte buffer on dedicated pages.
///
/// - Locked in RAM with `mlock` where the OS allows it (see [`Self::lock_status`];
///   `RLIMIT_MEMLOCK` is often small).
/// - Excluded from core dumps with `MADV_DONTDUMP` on Linux.
/// - Zeroized, unlocked and freed on drop.
pub struct LockedBuf {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
    lock: Status,
    dontdump: Status,
}

// SAFETY: `LockedBuf` exclusively owns its allocation, like `Box<[u8]>`; the raw
// pointer is never shared, so moving it to or sharing `&LockedBuf` across threads
// is as safe as for `Box<[u8]>`.
unsafe impl Send for LockedBuf {}
// SAFETY: see above; `&LockedBuf` only gives `&[u8]` access.
unsafe impl Sync for LockedBuf {}

impl LockedBuf {
    /// Allocates `len` zeroed bytes (at least one page) and tries to lock them.
    ///
    /// Returns `None` only if the allocation itself fails. Lock failures are
    /// reported through [`Self::lock_status`], never hidden.
    #[must_use]
    pub fn new(len: usize) -> Option<Self> {
        let page = imp::page_size();
        let size = len.max(1).checked_next_multiple_of(page)?;
        let layout = Layout::from_size_align(size, page).ok()?;
        // SAFETY: `layout` has a non-zero size.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)?;
        let lock = imp::lock(ptr, size);
        let dontdump = imp::dont_dump(ptr, size);
        Some(Self { ptr, len, layout, lock, dontdump })
    }

    /// Whether `mlock` succeeded.
    #[must_use]
    pub fn lock_status(&self) -> Status {
        self.lock
    }

    /// Whether the pages are excluded from core dumps.
    #[must_use]
    pub fn dont_dump_status(&self) -> Status {
        self.dontdump
    }

    /// The buffer contents.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` points to an allocation of `layout.size() >= len` bytes that
        // were zero-initialized and are owned by `self`; the borrow ties the slice to
        // `&self`.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// The buffer contents, mutable.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`; `&mut self` guarantees exclusive access.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Length requested at construction.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if the length is zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        let size = self.layout.size();
        // SAFETY: the whole allocation is owned by `self` and initialized.
        let all = unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), size) };
        all.zeroize();
        if self.lock.is_applied() {
            imp::unlock(self.ptr, size);
        }
        // SAFETY: `ptr` came from `alloc_zeroed(self.layout)` and is freed once.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

impl fmt::Debug for LockedBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBuf")
            .field("len", &self.len)
            .field("lock", &self.lock)
            .field("dontdump", &self.dontdump)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
mod imp {
    use core::ptr::NonNull;

    use crate::Status;

    pub(crate) fn page_size() -> usize {
        // SAFETY: `sysconf` has no memory effects.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(p).ok().filter(|p| p.is_power_of_two()).unwrap_or(4096)
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    pub(crate) fn lock(ptr: NonNull<u8>, size: usize) -> Status {
        // SAFETY: `ptr..ptr+size` is a live allocation owned by the caller.
        let rc = unsafe { libc::mlock(ptr.as_ptr().cast(), size) };
        if rc == 0 { Status::Applied } else { Status::Failed(errno()) }
    }

    pub(crate) fn unlock(ptr: NonNull<u8>, size: usize) {
        // SAFETY: same range that was locked; failure only leaves it locked until free.
        let _ = unsafe { libc::munlock(ptr.as_ptr().cast(), size) };
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn dont_dump(ptr: NonNull<u8>, size: usize) -> Status {
        // SAFETY: page-aligned range of a live allocation; MADV_DONTDUMP only changes
        // dump behavior, not contents.
        let rc = unsafe { libc::madvise(ptr.as_ptr().cast(), size, libc::MADV_DONTDUMP) };
        if rc == 0 { Status::Applied } else { Status::Failed(errno()) }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn dont_dump(_ptr: NonNull<u8>, _size: usize) -> Status {
        Status::Unsupported
    }
}

#[cfg(windows)]
mod imp {
    use core::ptr::NonNull;

    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    use crate::Status;

    pub(crate) fn page_size() -> usize {
        // SAFETY: an all-zero SYSTEM_INFO is a valid out-buffer.
        let mut si: SYSTEM_INFO = unsafe { core::mem::zeroed() };
        // SAFETY: `si` is valid and writable.
        unsafe { GetSystemInfo(&raw mut si) };
        usize::try_from(si.dwPageSize).ok().filter(|p| p.is_power_of_two()).unwrap_or(4096)
    }

    pub(crate) fn lock(ptr: NonNull<u8>, size: usize) -> Status {
        // SAFETY: `ptr..ptr+size` is a live allocation owned by the caller.
        let ok = unsafe { VirtualLock(ptr.as_ptr().cast(), size) };
        if ok != 0 {
            Status::Applied
        } else {
            Status::Failed(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
        }
    }

    pub(crate) fn unlock(ptr: NonNull<u8>, size: usize) {
        // SAFETY: the range was locked by `lock` and is still owned.
        unsafe { VirtualUnlock(ptr.as_ptr().cast(), size) };
    }

    pub(crate) fn dont_dump(_ptr: NonNull<u8>, _size: usize) -> Status {
        // Per-page dump exclusion does not exist; WER exclusion is process-wide.
        Status::Unsupported
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use core::ptr::NonNull;

    use crate::Status;

    pub(crate) fn page_size() -> usize {
        4096
    }

    pub(crate) fn lock(_ptr: NonNull<u8>, _size: usize) -> Status {
        Status::Unsupported
    }

    pub(crate) fn unlock(_ptr: NonNull<u8>, _size: usize) {}

    pub(crate) fn dont_dump(_ptr: NonNull<u8>, _size: usize) -> Status {
        Status::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_zeroed_page_aligned() {
        let mut b = LockedBuf::new(32).unwrap();
        assert_eq!(b.len(), 32);
        assert!(b.as_slice().iter().all(|&x| x == 0));
        assert_eq!(b.as_slice().as_ptr() as usize % imp::page_size(), 0);
        b.as_mut_slice().copy_from_slice(&[0xAA; 32]);
        assert_eq!(b.as_slice(), &[0xAA; 32]);
    }

    #[test]
    fn zero_length_is_fine() {
        let b = LockedBuf::new(0).unwrap();
        assert!(b.is_empty());
        assert_eq!(b.as_slice(), []);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_and_dontdump_on_linux() {
        let b = LockedBuf::new(64).unwrap();
        // A single page is within the default RLIMIT_MEMLOCK (8 MiB on most distros).
        assert_eq!(b.lock_status(), Status::Applied, "{b:?}");
        assert_eq!(b.dont_dump_status(), Status::Applied);
    }

    #[test]
    fn debug_has_no_contents() {
        let mut b = LockedBuf::new(4).unwrap();
        b.as_mut_slice().copy_from_slice(b"\x5e\x5e\x5e\x5e");
        let s = format!("{b:?}");
        assert!(!s.contains("94") && !s.contains("5e"), "{s}");
    }
}
