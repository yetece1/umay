//! Named pipe endpoint (`THREAT_MODEL.md` A-1), Windows.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used, clippy::many_single_char_names)]

use std::io::{Read, Write};
use std::path::PathBuf;

use umay_sys::ipc::{BindError, ConnectError, Endpoint, Listener, PeerCheck, Stream};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("uipc-{tag}-{}-{t}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn endpoint(t: &TempDir) -> Endpoint {
    Endpoint::for_state_dir(&t.0.join("state")).unwrap()
}

#[test]
fn pipe_name_is_per_user_and_state_dir() {
    let (a, b) = (TempDir::new("a"), TempDir::new("b"));
    let (ea, eb) = (endpoint(&a), endpoint(&b));
    assert_ne!(ea.display(), eb.display());
    assert!(ea.display().starts_with(r"\\.\pipe\umay-S-1-"), "{}", ea.display());
}

#[test]
fn connect_reports_same_user() {
    let t = TempDir::new("same");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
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
fn two_clients_in_a_row() {
    let t = TempDir::new("two");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(b"x").unwrap();
        }
    });
    for _ in 0..2 {
        let mut c = Stream::connect(&ep).unwrap();
        let mut b = [0u8; 1];
        c.read_exact(&mut b).unwrap();
    }
    server.join().unwrap();
}

#[test]
fn read_timeout_fires() {
    let t = TempDir::new("timeout");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    let _c = std::thread::spawn({
        let ep = ep.clone();
        move || {
            let c = Stream::connect(&ep).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(800));
            drop(c);
        }
    });
    let (mut s, _) = l.accept().unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
    let mut b = [0u8; 1];
    let e = s.read(&mut b).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn second_bind_is_already_running() {
    let t = TempDir::new("twice");
    let ep = endpoint(&t);
    let _first = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    assert!(matches!(Listener::bind(&ep, &t.0.join("locks")), Err(BindError::AlreadyRunning)));
}

#[test]
fn pipe_squatter_makes_agent_fail() {
    let t = TempDir::new("squat");
    let ep = endpoint(&t);
    // Something else already owns the pipe name (here: a listener with a
    // different lock directory, i.e. without our instance lock).
    let _squatter = Listener::bind(&ep, &t.0.join("other-locks")).unwrap();
    let r = Listener::bind(&ep, &t.0.join("locks"));
    assert!(matches!(r, Err(BindError::Squatted)), "{r:?}");
}

#[test]
fn pipe_dacl_has_only_user_sid() {
    let t = TempDir::new("dacl");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    let sids = l.dacl_sids().unwrap();
    assert_eq!(sids.len(), 1, "{sids:?}");
    assert!(ep.display().contains(&sids[0]), "{sids:?} vs {}", ep.display());
}

#[test]
fn connect_not_running() {
    let t = TempDir::new("none");
    assert!(matches!(Stream::connect(&endpoint(&t)), Err(ConnectError::NotRunning)));
}

#[test]
fn early_client_close_does_not_wedge_accept() {
    let t = TempDir::new("early");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    // A client that connects and goes away before the server accepts.
    drop(Stream::connect(&ep).unwrap());
    let server = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"ok").unwrap();
    });
    let mut c = Stream::connect(&ep).unwrap();
    let mut b = [0u8; 2];
    c.read_exact(&mut b).unwrap();
    server.join().unwrap();
}

#[test]
fn pipe_owner_is_the_user() {
    let t = TempDir::new("owner");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    let owner = l.owner_sid().unwrap();
    assert!(ep.display().contains(&owner), "{owner} vs {}", ep.display());
}

#[test]
fn final_reply_survives_shutdown() {
    let t = TempDir::new("shut");
    let ep = endpoint(&t);
    let l = Listener::bind(&ep, &t.0.join("locks")).unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"bye").unwrap();
        s.shutdown();
    });
    let mut c = Stream::connect(&ep).unwrap();
    // shutdown() waits (FlushFileBuffers) until we have read the reply.
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    server.join().unwrap();
    assert_eq!(got, b"bye");
}

#[test]
fn spellings_of_one_state_dir_share_the_endpoint() {
    let t = TempDir::new("spell");
    let state = t.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut slash = state.clone().into_os_string();
    slash.push("\\");
    assert_eq!(
        Endpoint::for_state_dir(&state).unwrap(),
        Endpoint::for_state_dir(std::path::Path::new(&slash)).unwrap()
    );
}
