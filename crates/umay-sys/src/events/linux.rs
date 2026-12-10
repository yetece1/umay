//! logind triggers (system D-Bus): screen lock, session inactive, sleep.
//!
//! - Every graphical session (`x11`, `wayland`, `mir`) of this user is
//!   watched, not only the one the agent was started from (it may have been
//!   started over SSH); `SessionNew` / `SessionRemoved` keep the set current.
//! - `Session.Lock` and `LockedHint = true` (set by KDE and GNOME screen
//!   lockers; lockers that do not call logind, e.g. swaylock or i3lock, are
//!   not seen) mean the screen locked; `Active = false` means a user switch;
//!   `Manager.PrepareForSleep(true)` comes before suspend.
//! - A logind *delay* inhibitor is held while unlocked-or-not, so suspend
//!   waits (up to logind's `InhibitDelayMaxSec`) until the agent has locked.
//! - Only messages from logind's current bus owner are accepted (match rules
//!   name the sender, and the handler checks the unique name too, since
//!   unicast signals bypass match rules).
//! - A lost bus connection marks the triggers unavailable, locks (fail
//!   closed) and reconnects every [`RETRY`].

use std::collections::BTreeSet;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dbus::arg::{OwnedFd, PropMap};
use dbus::blocking::Connection;
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
use dbus::channel::MatchingReceiver;
use dbus::message::MatchRule;

use super::{LockEvent, Trigger, TriggerHandle, TriggerStatus, fail, send_and_wait};

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const SESSIONS_PATH: &str = "/org/freedesktop/login1/session";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const WATCHED: [&str; 2] = ["LockedHint", "Active"];
/// Reconnect interval after the bus or logind went away.
const RETRY: Duration = Duration::from_secs(10);
/// How long suspend may wait for the agent to lock.
const SLEEP_ACK: Duration = Duration::from_secs(2);

/// A logind signal, reduced to what decides a lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Signal {
    /// `org.freedesktop.login1.Session.Lock` on our session.
    Lock,
    /// `org.freedesktop.login1.Manager.PrepareForSleep(start)`.
    PrepareForSleep(bool),
    /// Our session's changed boolean properties (`LockedHint`, `Active`).
    Changed(Vec<(String, bool)>),
}

/// Which lock, if any, a signal means.
pub(crate) fn classify(s: &Signal) -> Option<LockEvent> {
    match s {
        Signal::Lock => Some(LockEvent::ScreenLocked),
        Signal::PrepareForSleep(start) => start.then_some(LockEvent::Sleep),
        Signal::Changed(props) => props.iter().find_map(|(name, v)| match (name.as_str(), v) {
            ("LockedHint", true) => Some(LockEvent::ScreenLocked),
            ("Active", false) => Some(LockEvent::SessionInactive),
            _ => None,
        }),
    }
}

/// Session types with a screen to lock.
pub(crate) fn is_graphical(session_type: &str) -> bool {
    matches!(session_type, "x11" | "wayland" | "mir")
}

fn our_uid() -> u32 {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    unsafe { libc::getuid() }
}

/// Starts watching logind. Returns the screen-lock and user-switch triggers
/// (one status: both come from logind).
pub(crate) fn start(tx: Sender<LockEvent>) -> Vec<Trigger> {
    let status = TriggerHandle::new(TriggerStatus::Unavailable("starting".into()));
    let presleep = TriggerHandle::new(TriggerStatus::Unavailable("starting".into()));
    let (ready_tx, ready_rx) = mpsc::channel();
    let h = status.clone();
    let p = presleep.clone();
    let spawned = std::thread::Builder::new().name("umay-logind".into()).spawn(move || run(&tx, &h, &p, ready_tx));
    match spawned {
        Ok(_) => {
            let _ = ready_rx.recv_timeout(CALL_TIMEOUT * 2);
        }
        Err(e) => status.set(TriggerStatus::Unavailable(format!("cannot start the logind thread: {e}"))),
    }
    vec![
        Trigger { name: "screen-lock", status: status.clone() },
        Trigger { name: "user-switch", status },
        // Locking *before* suspend (logind delay inhibitor); without it the
        // agent still locks on wake (clock gap).
        Trigger { name: "pre-sleep-lock", status: presleep },
    ]
}

/// Connects, watches until the connection is lost, reconnects.
fn run(tx: &Sender<LockEvent>, status: &TriggerHandle, presleep: &TriggerHandle, ready: Sender<()>) {
    let mut ready = Some(ready);
    let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
    loop {
        match connect(tx, &gone, presleep) {
            Ok(conn) => {
                status.set(TriggerStatus::Active);
                if let Some(r) = ready.take() {
                    let _ = r.send(());
                }
                while conn.process(Duration::from_secs(60)).is_ok() {
                    if gone.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                }
                presleep.set(TriggerStatus::Unavailable("lost the system D-Bus connection".into()));
                fail(status, tx, "lost the system D-Bus connection");
            }
            Err(why) => {
                presleep.set(TriggerStatus::Unavailable(why.clone()));
                status.set(TriggerStatus::Unavailable(why));
                if let Some(r) = ready.take() {
                    let _ = r.send(());
                }
            }
        }
        if gone.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(RETRY);
    }
}

/// One `ListSessions` entry: id, uid, user name, seat, object path.
type SessionEntry = (String, u32, String, String, dbus::Path<'static>);

/// The graphical sessions of this user, as object paths.
fn graphical_sessions(conn: &Connection) -> Result<BTreeSet<String>, dbus::Error> {
    let manager = conn.with_proxy(LOGIN1, MANAGER_PATH, CALL_TIMEOUT);
    let (list,): (Vec<SessionEntry>,) = manager.method_call(MANAGER, "ListSessions", ())?;
    let uid = our_uid();
    let mut out = BTreeSet::new();
    for (_, _, _, _, path) in list.into_iter().filter(|s| s.1 == uid) {
        let p = conn.with_proxy(LOGIN1, path.clone(), CALL_TIMEOUT);
        if p.get::<String>(SESSION, "Type").is_ok_and(|t| is_graphical(&t)) {
            out.insert(path.to_string());
        }
    }
    Ok(out)
}

/// Takes a delay inhibitor and reports whether the pre-sleep lock works.
fn take_inhibitor(conn: &Connection, presleep: &TriggerHandle) -> Option<OwnedFd> {
    let manager = conn.with_proxy(LOGIN1, MANAGER_PATH, CALL_TIMEOUT);
    let r: Result<(OwnedFd,), dbus::Error> =
        manager.method_call(MANAGER, "Inhibit", ("sleep", "Umay", "Lock unlocked vaults before sleep", "delay"));
    if let Ok((fd,)) = r {
        presleep.set(TriggerStatus::Active);
        Some(fd)
    } else {
        presleep.set(TriggerStatus::Unavailable("logind refused a delay inhibitor; locks on wake only".into()));
        None
    }
}

struct Watch {
    sessions: Mutex<BTreeSet<String>>,
    owner: String,
    inhibitor: Mutex<Option<OwnedFd>>,
    presleep: TriggerHandle,
}

fn connect(
    tx: &Sender<LockEvent>,
    gone: &Arc<std::sync::atomic::AtomicBool>,
    presleep: &TriggerHandle,
) -> Result<Connection, String> {
    let conn = Connection::new_system().map_err(|_| "no system D-Bus".to_owned())?;
    let bus = conn.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", CALL_TIMEOUT);
    let (owner,): (String,) = bus
        .method_call("org.freedesktop.DBus", "GetNameOwner", (LOGIN1,))
        .map_err(|_| "logind is not running".to_owned())?;
    let sessions = graphical_sessions(&conn).map_err(|_| "cannot list logind sessions".to_owned())?;
    if sessions.is_empty() {
        return Err("no graphical login session for this user".into());
    }
    let rules = [
        MatchRule::new_signal(SESSION, "Lock").with_namespaced_path(SESSIONS_PATH).with_sender(LOGIN1),
        MatchRule::new_signal(PROPERTIES, "PropertiesChanged").with_namespaced_path(SESSIONS_PATH).with_sender(LOGIN1),
        MatchRule::new_signal(MANAGER, "PrepareForSleep").with_path(MANAGER_PATH).with_sender(LOGIN1),
        MatchRule::new_signal(MANAGER, "SessionNew").with_path(MANAGER_PATH).with_sender(LOGIN1),
        MatchRule::new_signal(MANAGER, "SessionRemoved").with_path(MANAGER_PATH).with_sender(LOGIN1),
    ];
    for r in &rules {
        conn.add_match_no_cb(&r.match_str()).map_err(|_| "cannot watch logind signals".to_owned())?;
    }
    let watch = Arc::new(Watch {
        sessions: Mutex::new(sessions),
        owner,
        inhibitor: Mutex::new(take_inhibitor(&conn, presleep)),
        presleep: presleep.clone(),
    });
    let tx = tx.clone();
    let gone = Arc::clone(gone);
    conn.start_receive(
        MatchRule::new(),
        Box::new(move |msg, conn| {
            if msg.sender().is_none_or(|s| *s != *watch.owner) {
                return true;
            }
            match to_signal(&msg, conn, &watch) {
                Some(Signal::PrepareForSleep(true)) => {
                    // Lock, then let the suspend go ahead.
                    let _ = send_and_wait(&tx, LockEvent::Sleep, SLEEP_ACK);
                    drop(watch.inhibitor.lock().unwrap_or_else(PoisonError::into_inner).take());
                }
                Some(Signal::PrepareForSleep(false)) => {
                    *watch.inhibitor.lock().unwrap_or_else(PoisonError::into_inner) =
                        take_inhibitor(conn, &watch.presleep);
                }
                Some(sig) => {
                    if let Some(ev) = classify(&sig)
                        && tx.send(ev).is_err()
                    {
                        gone.store(true, std::sync::atomic::Ordering::Relaxed);
                        return false;
                    }
                }
                None => {}
            }
            true
        }),
    );
    Ok(conn)
}

fn to_signal(msg: &dbus::Message, conn: &Connection, watch: &Watch) -> Option<Signal> {
    let interface = msg.interface()?;
    let member = msg.member()?;
    let path = msg.path().map(|p| p.to_string()).unwrap_or_default();
    let watched = || watch.sessions.lock().unwrap_or_else(PoisonError::into_inner).contains(&path);
    match (&*interface, &*member) {
        (SESSION, "Lock") if watched() => Some(Signal::Lock),
        (MANAGER, "PrepareForSleep") => msg.read1::<bool>().ok().map(Signal::PrepareForSleep),
        (MANAGER, "SessionNew" | "SessionRemoved") => {
            if let Ok(set) = graphical_sessions(conn) {
                *watch.sessions.lock().unwrap_or_else(PoisonError::into_inner) = set;
            }
            None
        }
        (PROPERTIES, "PropertiesChanged") if watched() => {
            let (iface, changed, invalidated): (String, PropMap, Vec<String>) = msg.read3().ok()?;
            if iface != SESSION {
                return None;
            }
            let mut props: Vec<(String, bool)> = WATCHED
                .iter()
                .filter_map(|name| dbus::arg::prop_cast::<bool>(&changed, name).map(|v| ((*name).to_owned(), *v)))
                .collect();
            // Properties sent as "invalidated" must be read back.
            let proxy = conn.with_proxy(LOGIN1, path.clone(), CALL_TIMEOUT);
            for name in invalidated.iter().filter(|n| WATCHED.contains(&n.as_str())) {
                if let Ok(v) = proxy.get::<bool>(SESSION, name) {
                    props.push((name.clone(), v));
                }
            }
            Some(Signal::Changed(props))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(name: &str, v: bool) -> Signal {
        Signal::Changed(vec![(name.to_owned(), v)])
    }

    #[test]
    fn classify_lock_signal() {
        assert_eq!(classify(&Signal::Lock), Some(LockEvent::ScreenLocked));
    }

    #[test]
    fn classify_locked_hint_true() {
        assert_eq!(classify(&changed("LockedHint", true)), Some(LockEvent::ScreenLocked));
    }

    #[test]
    fn classify_locked_hint_false_is_none() {
        assert_eq!(classify(&changed("LockedHint", false)), None);
    }

    #[test]
    fn classify_active_false() {
        assert_eq!(classify(&changed("Active", false)), Some(LockEvent::SessionInactive));
        assert_eq!(classify(&changed("Active", true)), None);
    }

    #[test]
    fn classify_prepare_for_sleep() {
        assert_eq!(classify(&Signal::PrepareForSleep(true)), Some(LockEvent::Sleep));
        assert_eq!(classify(&Signal::PrepareForSleep(false)), None, "waking up");
    }

    #[test]
    fn only_graphical_sessions_are_watched() {
        assert!(is_graphical("wayland") && is_graphical("x11") && is_graphical("mir"));
        assert!(!is_graphical("tty") && !is_graphical("unspecified") && !is_graphical(""));
    }

    #[test]
    fn classify_ignores_other_properties() {
        assert_eq!(classify(&changed("IdleHint", true)), None);
        let both = Signal::Changed(vec![("IdleHint".into(), true), ("LockedHint".into(), true)]);
        assert_eq!(classify(&both), Some(LockEvent::ScreenLocked));
    }
}
