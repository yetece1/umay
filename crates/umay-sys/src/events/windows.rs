//! Windows triggers: session lock, disconnect, suspend, logoff.
//!
//! - A hidden top-level window (not message-only: `WM_POWERBROADCAST` and
//!   `WM_ENDSESSION` are broadcast to top-level windows only) on its own
//!   thread, registered with `WTSRegisterSessionNotification`:
//!   `WTS_SESSION_LOCK` locks, `WTS_CONSOLE_DISCONNECT` / `WTS_REMOTE_DISCONNECT`
//!   (user switch, RDP disconnect) lock, `PBT_APMSUSPEND` locks before sleep,
//!   `WM_ENDSESSION` stops.
//! - `SetConsoleCtrlHandler` for Ctrl-C, close, logoff and shutdown.

use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, GetConsoleWindow,
    SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, PBT_APMSUSPEND, RegisterClassW, WM_CLOSE,
    WM_DESTROY, WM_ENDSESSION, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPED,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
};
use windows_sys::core::BOOL;

use super::{LockEvent, Trigger, TriggerHandle, TriggerStatus, fail, send_and_wait};

/// Where the window procedure and console handler deliver events (one agent
/// per process).
static SINK: OnceLock<Mutex<Sender<LockEvent>>> = OnceLock::new();
/// Status of the session triggers, for the window thread to report failure.
static SESSION_STATUS: OnceLock<TriggerHandle> = OnceLock::new();
/// How long the OS may wait for the agent to lock before suspending.
const SLEEP_ACK: Duration = Duration::from_secs(1);

fn sender() -> Option<Sender<LockEvent>> {
    SINK.get().and_then(|m| m.lock().ok()).map(|tx| tx.clone())
}

fn emit(e: LockEvent) {
    if let Some(tx) = sender() {
        let _ = tx.send(e);
    }
}

/// The window or its loop is gone: report it and lock (fail closed).
fn session_failed(why: &str) {
    if let (Some(h), Some(tx)) = (SESSION_STATUS.get(), sender()) {
        fail(h, &tx, why);
    }
}

/// What a `WM_WTSSESSION_CHANGE` code means.
pub(crate) fn classify_wts(code: usize) -> Option<LockEvent> {
    match u32::try_from(code).ok()? {
        WTS_SESSION_LOCK => Some(LockEvent::ScreenLocked),
        WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => Some(LockEvent::SessionInactive),
        _ => None,
    }
}

/// What a `WM_POWERBROADCAST` code means.
pub(crate) fn classify_power(code: usize) -> Option<LockEvent> {
    (u32::try_from(code).ok()? == PBT_APMSUSPEND).then_some(LockEvent::Sleep)
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        // `taskkill` without /F, installers, Restart Manager: stop cleanly
        // instead of letting DefWindowProc destroy the window (which would
        // silently end the session and power triggers).
        WM_CLOSE => {
            emit(LockEvent::Terminate);
            return 0;
        }
        WM_DESTROY => session_failed("the event window was destroyed"),
        WM_POWERBROADCAST => {
            if let Some(e) = classify_power(wparam)
                && let Some(tx) = sender()
            {
                // Lock before returning: the system suspends after this.
                let _ = send_and_wait(&tx, e, SLEEP_ACK);
            }
        }
        WM_WTSSESSION_CHANGE => {
            if let Some(e) = classify_wts(wparam) {
                emit(e);
            }
        }
        WM_ENDSESSION if wparam != 0 => emit(LockEvent::Terminate),
        _ => {}
    }
    // SAFETY: forwards the unmodified message to the default procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

extern "system" fn ctrl_handler(ctrl: u32) -> BOOL {
    match ctrl {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            emit(LockEvent::Terminate);
            1
        }
        _ => 0,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Runs the hidden window's message loop; reports registration first.
fn window_thread(ready: &Sender<Result<(), String>>) {
    let class = wide("UmayAgentEvents");
    // SAFETY: a null name returns this executable's module handle.
    let instance = unsafe { GetModuleHandleW(core::ptr::null()) };
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: core::ptr::null_mut(),
        hCursor: core::ptr::null_mut(),
        hbrBackground: core::ptr::null_mut(),
        lpszMenuName: core::ptr::null(),
        lpszClassName: class.as_ptr(),
    };
    // SAFETY: `wc` is fully initialized; `class` outlives the class (the
    // thread never returns while the window exists).
    if unsafe { RegisterClassW(&raw const wc) } == 0 {
        let _ = ready.send(Err("cannot register the event window".into()));
        return;
    }
    // SAFETY: the class was registered above; all pointers are valid or null.
    // Never shown: a hidden top-level window, so broadcasts reach it.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            instance,
            core::ptr::null(),
        )
    };
    if hwnd.is_null() {
        let _ = ready.send(Err("cannot create the event window".into()));
        return;
    }
    // SAFETY: `hwnd` is our live window.
    let registered = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
    let _ = ready.send(if registered { Ok(()) } else { Err("session notifications unavailable".into()) });
    // SAFETY: an all-zero MSG is a valid out-buffer.
    let mut msg: MSG = unsafe { core::mem::zeroed() };
    loop {
        // SAFETY: `msg` is a valid, writable MSG; null hwnd = any window of this thread.
        let r = unsafe { GetMessageW(&raw mut msg, core::ptr::null_mut(), 0, 0) };
        if r == 0 || r == -1 {
            session_failed("the event loop ended");
            return;
        }
        // SAFETY: `msg` was filled by GetMessageW.
        unsafe { DispatchMessageW(&raw const msg) };
    }
}

/// Starts the Windows triggers.
pub(crate) fn start(tx: Sender<LockEvent>) -> Vec<Trigger> {
    let _ = SINK.set(Mutex::new(tx));
    // SAFETY: `ctrl_handler` is a valid handler for the life of the process.
    let console = if unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) } != 0 {
        TriggerStatus::Active
    } else {
        TriggerStatus::Unavailable("cannot install the console handler".into())
    };
    let (rtx, rrx) = mpsc::channel();
    let session = match std::thread::Builder::new().name("umay-wts".into()).spawn(move || window_thread(&rtx)) {
        Err(e) => TriggerStatus::Unavailable(format!("cannot start the event thread: {e}")),
        Ok(_) => match rrx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => TriggerStatus::Active,
            Ok(Err(why)) => TriggerStatus::Unavailable(why),
            Err(_) => TriggerStatus::Unavailable("the event window did not start".into()),
        },
    };
    let status = SESSION_STATUS.get_or_init(|| TriggerHandle::new(session.clone()));
    // A detached agent has no console: logoff and shutdown reach it only as
    // WM_ENDSESSION on the event window, so that window's live state is what
    // "signals" reports. The console handler counts only with a console.
    let signals = match session {
        TriggerStatus::Active => Trigger { name: "signals", status: status.clone() },
        TriggerStatus::Unavailable(ref why) => {
            // SAFETY: no arguments; returns NULL when there is no console.
            let has_console = !unsafe { GetConsoleWindow() }.is_null();
            Trigger::new(
                "signals",
                match console {
                    TriggerStatus::Active if has_console => TriggerStatus::Active,
                    TriggerStatus::Active => TriggerStatus::Unavailable(format!("no console, and {why}")),
                    other @ TriggerStatus::Unavailable(_) => other,
                },
            )
        }
    };
    status.set(session);
    vec![
        signals,
        Trigger { name: "screen-lock", status: status.clone() },
        Trigger { name: "user-switch", status: status.clone() },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        WTS_SESSION_UNLOCK,
    };

    fn u(v: u32) -> usize {
        usize::try_from(v).unwrap_or(usize::MAX)
    }

    #[test]
    fn classify_wts_lock() {
        assert_eq!(classify_wts(u(WTS_SESSION_LOCK)), Some(LockEvent::ScreenLocked));
    }

    #[test]
    fn classify_wts_disconnect() {
        assert_eq!(classify_wts(u(WTS_CONSOLE_DISCONNECT)), Some(LockEvent::SessionInactive));
        assert_eq!(classify_wts(u(WTS_REMOTE_DISCONNECT)), Some(LockEvent::SessionInactive));
    }

    #[test]
    fn classify_wts_unlock_is_none() {
        assert_eq!(classify_wts(u(WTS_SESSION_UNLOCK)), None);
    }

    #[test]
    fn classify_power_suspend() {
        assert_eq!(classify_power(u(PBT_APMSUSPEND)), Some(LockEvent::Sleep));
        assert_eq!(classify_power(u(PBT_APMRESUMEAUTOMATIC)), None);
    }
}
