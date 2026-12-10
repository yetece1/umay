//! The lock watcher: the app must never go on showing an
//! unlocked vault after the agent locked it (`umay lock`, idle timeout,
//! screen lock, agent exit). A thread polls the agent's status and calls
//! back once per transition from unlocked to locked; the app then reloads the
//! web view, so nothing of the vault survives in its JS heap.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::core::Core;

/// Poll interval of the app. `Status` does not reset the agent's idle timer.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// A running lock watcher. Dropping it stops the thread without waiting.
pub struct WatchHandle {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl WatchHandle {
    /// Stops the watcher and waits for its thread (at most one status
    /// request in flight).
    pub fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}

/// Whether `core`'s current vault counts as unlocked. An error (an agent that
/// runs but cannot be asked) counts as locked: fail closed.
fn unlocked(core: &Core) -> bool {
    matches!(core.current_unlocked(), Ok(Some(true)))
}

/// Starts polling `core` every `every`. `on_locked` is called once each time
/// the current vault goes from unlocked to anything else: locked, agent gone,
/// another build, or the status check failing.
///
/// The starting state is read before this returns, so a lock right after
/// the call is seen as a transition. That first read is synchronous by design
/// (the race guarantee); if the agent hangs, the caller waits for its timeout.
pub fn spawn_lock_watch(core: Arc<Core>, every: Duration, on_locked: impl Fn() + Send + 'static) -> WatchHandle {
    let mut was_unlocked = unlocked(&core);
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        // A stop message or a dropped handle ends the loop.
        while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(every) {
            let now = unlocked(&core);
            if was_unlocked && !now {
                core.clear_holds();
                on_locked();
            }
            was_unlocked = now;
        }
    });
    WatchHandle { stop, thread }
}
