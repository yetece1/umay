//! Windows, tests only (feature `test-util`): putting the current process
//! into a new job object, to check how a child started with
//! `CREATE_BREAKAWAY_FROM_JOB` (the clipboard helper of the browser host)
//! fares inside a job like a browser's.
//!
//! A process cannot leave a job, so call [`enter_new_job`] only in a child
//! process started for the test, never in the test runner itself.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// The limits of the job [`enter_new_job`] creates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobLimits {
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: closing the last handle to the
    /// job kills every process still in it.
    pub kill_on_close: bool,
    /// `JOB_OBJECT_LIMIT_BREAKAWAY_OK`: a child created with
    /// `CREATE_BREAKAWAY_FROM_JOB` is not put into the job.
    pub breakaway_ok: bool,
}

/// Creates an unnamed job with `limits` and assigns the current process to
/// it. The returned handle keeps the job open; it is also closed when this
/// process exits. Inside a job already (a test runner's), the new job is
/// nested in it (Windows 8 and later).
///
/// # Errors
/// The OS error of the failing call.
pub fn enter_new_job(limits: JobLimits) -> io::Result<OwnedHandle> {
    // SAFETY: null security attributes (default) and null name (unnamed job)
    // are allowed; the call has no other inputs.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new, open job handle owned by nobody else; the
    // `OwnedHandle` closes it exactly once.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut flags = 0;
    if limits.kill_on_close {
        flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    if limits.breakaway_ok {
        flags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    }
    info.BasicLimitInformation.LimitFlags = flags;
    let len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(|_| io::Error::other("job limit information too large"))?;
    // SAFETY: `job` is an open job handle; `info` is a valid, initialized
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION of `len` bytes that outlives the
    // call, as JobObjectExtendedLimitInformation requires.
    let ok = unsafe {
        SetInformationJobObject(job.as_raw_handle(), JobObjectExtendedLimitInformation, (&raw const info).cast(), len)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetCurrentProcess has no inputs and returns a pseudo handle
    // that needs no closing.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: `job` is an open job handle and `me` the current process's
    // pseudo handle, valid for the call.
    let ok = unsafe { AssignProcessToJobObject(job.as_raw_handle(), me) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}
