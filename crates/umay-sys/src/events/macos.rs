//! macOS triggers: screen lock.
//!
//! - `com.apple.screenIsLocked` on the distributed notification center,
//!   observed from a dedicated thread running its own `CFRunLoop`.
//! - A fast user switch is detected only when it locks the screen (the
//!   default); otherwise it is a documented gap (`THREAT_MODEL.md` §9.5).
//! - Sleep comes from the clock gap; termination from the signal handler.

use core::ffi::c_void;
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use core_foundation_sys::base::kCFAllocatorDefault;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::notification_center::{
    CFNotificationCenterAddObserver, CFNotificationCenterGetDistributedCenter, CFNotificationCenterRef,
    CFNotificationSuspensionBehaviorDeliverImmediately,
};
use core_foundation_sys::runloop::CFRunLoopRun;
use core_foundation_sys::string::{CFStringCreateWithCString, CFStringRef, kCFStringEncodingUTF8};

use super::{LockEvent, Trigger, TriggerHandle, TriggerStatus, fail};

static SINK: OnceLock<Mutex<Sender<LockEvent>>> = OnceLock::new();
static STATUS: OnceLock<TriggerHandle> = OnceLock::new();

extern "C" fn on_screen_locked(
    _center: CFNotificationCenterRef,
    _observer: *mut c_void,
    _name: CFStringRef,
    _object: *const c_void,
    _info: CFDictionaryRef,
) {
    if let Some(tx) = SINK.get().and_then(|m| m.lock().ok()) {
        let _ = tx.send(LockEvent::ScreenLocked);
    }
}

fn observe(ready: &Sender<Result<(), String>>) {
    // SAFETY: returns the process-wide distributed center (never null on macOS).
    let center = unsafe { CFNotificationCenterGetDistributedCenter() };
    // SAFETY: a NUL-terminated ASCII literal and the default allocator. The
    // string is never released: it names the observation for the process lifetime.
    let name = unsafe {
        CFStringCreateWithCString(kCFAllocatorDefault, c"com.apple.screenIsLocked".as_ptr(), kCFStringEncodingUTF8)
    };
    if center.is_null() || name.is_null() {
        let _ = ready.send(Err("no distributed notification center".into()));
        return;
    }
    // SAFETY: `center` and `name` are valid; the callback is a plain function
    // that lives for the whole process; no observer object is used.
    unsafe {
        CFNotificationCenterAddObserver(
            center,
            core::ptr::null(),
            on_screen_locked,
            name,
            core::ptr::null(),
            CFNotificationSuspensionBehaviorDeliverImmediately,
        );
    }
    let _ = ready.send(Ok(()));
    // SAFETY: runs this thread's run loop, which delivers the notifications.
    unsafe { CFRunLoopRun() };
    // The run loop has no sources left (or was stopped): nothing will be
    // delivered any more. Fail closed.
    if let (Some(h), Some(tx)) = (STATUS.get(), SINK.get().and_then(|m| m.lock().ok()).map(|t| t.clone())) {
        fail(h, &tx, "the notification run loop ended");
    }
}

/// Starts the macOS triggers.
pub(crate) fn start(tx: Sender<LockEvent>) -> Vec<Trigger> {
    let _ = SINK.set(Mutex::new(tx));
    let (rtx, rrx) = mpsc::channel();
    let screen = match std::thread::Builder::new().name("umay-cf-notify".into()).spawn(move || observe(&rtx)) {
        Err(e) => TriggerStatus::Unavailable(format!("cannot start the notification thread: {e}")),
        Ok(_) => match rrx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => TriggerStatus::Active,
            Ok(Err(why)) => TriggerStatus::Unavailable(why),
            Err(_) => TriggerStatus::Unavailable("the notification thread did not start".into()),
        },
    };
    let status = STATUS.get_or_init(|| TriggerHandle::new(screen.clone()));
    status.set(screen);
    vec![
        Trigger { name: "screen-lock", status: status.clone() },
        Trigger::new(
            "user-switch",
            TriggerStatus::Unavailable("detected only when switching users locks the screen".into()),
        ),
    ]
}
