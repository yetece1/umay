//! Windows: `WM_CLOSE` on the event window (its own test binary: the trigger
//! sources are started once per process).

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::time::Duration;

#[cfg(windows)]
#[test]
fn wm_close_stops_the_agent_instead_of_killing_the_triggers() {
    use umay_sys::events::{LockEvent, TriggerStatus};
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};
    let (tx, rx) = std::sync::mpsc::channel();
    let triggers = umay_sys::events::start(&tx);
    let class: Vec<u16> = "UmayAgentEvents".encode_utf16().chain(Some(0)).collect();
    // SAFETY: `class` is NUL-terminated; a null window name matches any.
    let hwnd = unsafe { FindWindowW(class.as_ptr(), core::ptr::null()) };
    assert!(!hwnd.is_null());
    // SAFETY: `hwnd` is the event window of this process.
    assert_ne!(unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) }, 0);
    let e = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(e, LockEvent::Terminate);
    std::thread::sleep(Duration::from_millis(200));
    let screen = triggers.iter().find(|t| t.name == "screen-lock").unwrap();
    assert_eq!(screen.state(), TriggerStatus::Active, "the window must survive WM_CLOSE");
}
