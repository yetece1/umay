//! Owner-only local IPC endpoint (`THREAT_MODEL.md` A-1).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use umay_sys::ipc::{BindError, ConnectError, Endpoint, Listener, PeerCheck, Stream, peer_matches};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        // Short names: socket paths must fit in sun_path (104 bytes on macOS).
        // macOS's per-user TMPDIR (/var/folders/…/T/) alone is about 50 bytes,
        // so use /tmp there.
        let n = std::process::id();
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let base = if cfg!(target_os = "macos") { PathBuf::from("/tmp") } else { std::env::temp_dir() };
        let p = base.join(format!("uipc-{tag}-{n}-{t}"));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An endpoint whose socket directory is `<tmp>/run`, for state dir `<tmp>/state`.
fn endpoint(t: &TempDir) -> Endpoint {
    Endpoint::in_dir(&t.0.join("run"), &t.0.join("state"))
}

fn lock_dir(t: &TempDir) -> PathBuf {
    t.0.join("locks")
}

#[test]
fn endpoint_differs_per_state_dir() {
    let a = Endpoint::in_dir(&PathBuf::from("/r"), &PathBuf::from("/home/u/.local/share/umay"));
    let b = Endpoint::in_dir(&PathBuf::from("/r"), &PathBuf::from("/tmp/other-state"));
    let a2 = Endpoint::in_dir(&PathBuf::from("/r"), &PathBuf::from("/home/u/.local/share/umay"));
    assert_ne!(a.display(), b.display());
    assert_eq!(a.display(), a2.display());
    assert!(a.display().starts_with("/r/agent-"), "{}", a.display());
}

#[test]
fn for_state_dir_fits_in_sun_path() {
    let t = TempDir::new("len");
    let deep = t.0.join("x".repeat(120)).join("state");
    let ep = Endpoint::for_state_dir(&deep).unwrap();
    assert!(ep.display().len() <= 103, "{}", ep.display());
}

#[test]
fn endpoint_dir_is_0700() {
    let t = TempDir::new("mode");
    let _l = Listener::bind(&endpoint(&t), &lock_dir(&t)).unwrap();
    let mode = std::fs::metadata(t.0.join("run")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn endpoint_refuses_symlinked_dir() {
    let t = TempDir::new("sym");
    std::fs::create_dir_all(t.0.join("real")).unwrap();
    std::os::unix::fs::symlink(t.0.join("real"), t.0.join("run")).unwrap();
    assert!(matches!(Listener::bind(&endpoint(&t), &lock_dir(&t)), Err(BindError::UnsafeDir(_))));
    assert!(matches!(Stream::connect(&endpoint(&t)), Err(ConnectError::WrongOwner)));
}

#[test]
fn client_accepts_readable_but_refuses_writable_dir() {
    let t = TempDir::new("cmode");
    let ep = endpoint(&t);
    let _l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let run = t.0.join("run");
    // Others can list but not create files: no way to plant a socket.
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    Stream::connect(&ep).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o775)).unwrap();
    match Stream::connect(&ep) {
        Err(e @ ConnectError::UnsafeDir(_)) => assert!(e.to_string().contains("chmod 700"), "{e}"),
        other => panic!("expected UnsafeDir, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn client_finds_agent_through_advertised_path() {
    // Agent and client computed different socket directories (for example
    // only the agent had XDG_RUNTIME_DIR).
    let t = TempDir::new("adv");
    let state = t.0.join("state");
    let agent_ep = Endpoint::in_dir(&t.0.join("a"), &state);
    let client_ep = Endpoint::in_dir(&t.0.join("b"), &state);
    let l = Listener::bind(&agent_ep, &lock_dir(&t)).unwrap();
    let advert = state.join("run").join("agent.endpoint");
    assert_eq!(std::fs::read_to_string(&advert).unwrap(), agent_ep.display());
    Stream::connect(&client_ep).unwrap();
    drop(l);
    assert!(!advert.exists(), "the advertisement goes with the agent");
    assert!(matches!(Stream::connect(&client_ep), Err(ConnectError::NotRunning)));
}

#[test]
fn advertised_path_must_name_the_same_socket() {
    let t = TempDir::new("advbad");
    let state = t.0.join("state");
    let other = TempDir::new("advoth");
    // An agent of another state dir listens; a tampered advert points at it.
    let foreign = Endpoint::in_dir(&other.0.join("a"), &other.0.join("state"));
    let _l = Listener::bind(&foreign, &other.0.join("locks")).unwrap();
    std::fs::create_dir_all(state.join("run")).unwrap();
    std::fs::write(state.join("run").join("agent.endpoint"), foreign.display()).unwrap();
    assert!(matches!(Stream::connect(&Endpoint::in_dir(&t.0.join("b"), &state)), Err(ConnectError::NotRunning)));
}

#[test]
fn stale_advert_into_a_bad_directory_falls_back_to_our_endpoint() {
    let t = TempDir::new("advfb");
    let state = t.0.join("state");
    let ep = Endpoint::in_dir(&t.0.join("run"), &state);
    let _l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    // An old advert names a directory that is now a symlink (not ours to use).
    std::fs::create_dir_all(t.0.join("real")).unwrap();
    std::os::unix::fs::symlink(t.0.join("real"), t.0.join("old")).unwrap();
    let name = std::path::Path::new(&ep.display()).file_name().unwrap().to_owned();
    std::fs::write(state.join("run").join("agent.endpoint"), t.0.join("old").join(&name).to_str().unwrap()).unwrap();
    Stream::connect(&ep).unwrap();
    // With nothing at our own endpoint, the advert's problem is what is reported.
    let other = Endpoint::in_dir(&t.0.join("none"), &state);
    assert!(matches!(Stream::connect(&other), Err(ConnectError::WrongOwner)));
}

#[test]
fn advert_that_is_not_a_regular_file_is_ignored() {
    let t = TempDir::new("advfifo");
    let state = t.0.join("state");
    std::fs::create_dir_all(state.join("run")).unwrap();
    let fifo = state.join("run").join("agent.endpoint");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    // Would block forever if the FIFO were opened.
    let (tx, rx) = std::sync::mpsc::channel();
    let ep = Endpoint::in_dir(&t.0.join("run"), &state);
    std::thread::spawn(move || tx.send(matches!(Stream::connect(&ep), Err(ConnectError::NotRunning))).unwrap());
    assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
}

#[test]
fn leftover_temp_socket_of_a_dead_process_is_removed_at_bind() {
    let t = TempDir::new("sweep");
    let run = t.0.join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let stale = run.join(format!(".b{dead}-0"));
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    let alive = run.join(format!(".b{}-999999", std::process::id()));
    drop(std::os::unix::net::UnixListener::bind(&alive).unwrap());
    let _l = Listener::bind(&endpoint(&t), &lock_dir(&t)).unwrap();
    assert!(!stale.exists(), "a dead process's temp socket is swept");
    assert!(alive.exists(), "a live process's temp socket is left alone");
}

#[test]
fn removed_socket_file_is_noticed() {
    let t = TempDir::new("gone");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let mark = l.mark();
    assert!(mark.present());
    std::fs::remove_file(ep.display()).unwrap();
    assert!(!mark.present());
    // accept_timeout returns instead of waiting for a connection that cannot come.
    assert!(l.accept_timeout(std::time::Duration::from_millis(50)).unwrap().is_none());
}

#[test]
fn accept_timeout_returns_a_waiting_client() {
    let t = TempDir::new("acc");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let _c = Stream::connect(&ep).unwrap();
    let (_, peer) = l.accept_timeout(std::time::Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!(peer, PeerCheck::SameUser);
}

#[test]
fn endpoint_refuses_group_readable_dir() {
    let t = TempDir::new("grp");
    std::fs::create_dir_all(t.0.join("run")).unwrap();
    std::fs::set_permissions(t.0.join("run"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // Our own directory with loose permissions is tightened, not refused.
    let _l = Listener::bind(&endpoint(&t), &lock_dir(&t)).unwrap();
    let mode = std::fs::metadata(t.0.join("run")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn connect_reports_same_user() {
    let t = TempDir::new("same");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, peer) = l.accept().unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        s.write_all(b"pong").unwrap();
        (peer, buf)
    });
    let mut c = Stream::connect(&ep).unwrap();
    c.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).unwrap();
    let (peer, got) = server.join().unwrap();
    assert_eq!((peer, &got, &buf), (PeerCheck::SameUser, b"ping", b"pong"));
}

#[test]
fn socket_file_is_owner_only() {
    let t = TempDir::new("sock");
    let ep = endpoint(&t);
    let _l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let mode = std::fs::metadata(ep.display()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0, "{mode:o}");
}

#[test]
fn second_bind_is_already_running() {
    let t = TempDir::new("twice");
    let ep = endpoint(&t);
    let _first = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    assert!(matches!(Listener::bind(&ep, &lock_dir(&t)), Err(BindError::AlreadyRunning)));
    // The first agent's socket still works.
    Stream::connect(&ep).unwrap();
}

#[test]
fn stale_socket_is_replaced_only_with_instance_lock() {
    let t = TempDir::new("stale");
    let ep = endpoint(&t);
    {
        // A crashed agent: the socket file stays, nobody listens.
        let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
        std::mem::forget(l);
    }
    // forget() kept the lock file handle open, so a second bind is refused and
    // must not delete the socket.
    assert!(matches!(Listener::bind(&ep, &lock_dir(&t)), Err(BindError::AlreadyRunning)));
    assert!(std::path::Path::new(&ep.display()).exists());

    // With no lock holder, a leftover socket file is replaced.
    let t2 = TempDir::new("stale2");
    let ep2 = endpoint(&t2);
    std::fs::create_dir_all(t2.0.join("run")).unwrap();
    std::fs::set_permissions(t2.0.join("run"), std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(std::os::unix::net::UnixListener::bind(ep2.display()).unwrap());
    assert!(matches!(Stream::connect(&ep2), Err(ConnectError::NotRunning)));
    let _l = Listener::bind(&ep2, &lock_dir(&t2)).unwrap();
    Stream::connect(&ep2).unwrap();
}

#[test]
fn drop_removes_socket_file() {
    let t = TempDir::new("drop");
    let ep = endpoint(&t);
    drop(Listener::bind(&ep, &lock_dir(&t)).unwrap());
    assert!(!std::path::Path::new(&ep.display()).exists());
}

#[test]
fn peer_matches_rejects_other_uid() {
    assert_eq!(peer_matches(Some(1001), 1000), PeerCheck::OtherUser);
    assert_eq!(peer_matches(Some(1000), 1000), PeerCheck::SameUser);
    assert_eq!(peer_matches(None, 1000), PeerCheck::Unknown);
}

#[test]
fn connect_not_running() {
    let t = TempDir::new("none");
    assert!(matches!(Stream::connect(&endpoint(&t)), Err(ConnectError::NotRunning)));
}

#[test]
fn spellings_of_one_state_dir_share_the_endpoint() {
    let t = TempDir::new("spell");
    let state = t.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut slash = state.clone().into_os_string();
    slash.push("/");
    let dotted = t.0.join("state").join(".");
    let a = Endpoint::for_state_dir(&state).unwrap();
    assert_eq!(a, Endpoint::for_state_dir(std::path::Path::new(&slash)).unwrap());
    assert_eq!(a, Endpoint::for_state_dir(&dotted).unwrap());
}

#[test]
fn one_agent_per_lock_dir_even_with_another_endpoint_name() {
    let t = TempDir::new("onelock");
    let a = Endpoint::in_dir(&t.0.join("run"), &t.0.join("state-a"));
    let b = Endpoint::in_dir(&t.0.join("run"), &t.0.join("state-b"));
    let _first = Listener::bind(&a, &lock_dir(&t)).unwrap();
    assert!(matches!(Listener::bind(&b, &lock_dir(&t)), Err(BindError::AlreadyRunning)));
}

#[test]
fn read_timeout_reports_timed_out() {
    let t = TempDir::new("tmo");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let _c = Stream::connect(&ep).unwrap();
    let (mut s, _) = l.accept().unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_millis(50))).unwrap();
    let mut b = [0u8; 1];
    assert_eq!(s.read(&mut b).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn final_reply_survives_shutdown() {
    let t = TempDir::new("shut");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &lock_dir(&t)).unwrap();
    let mut c = Stream::connect(&ep).unwrap();
    let (mut s, _) = l.accept().unwrap();
    s.write_all(b"bye").unwrap();
    s.shutdown();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"bye");
}
