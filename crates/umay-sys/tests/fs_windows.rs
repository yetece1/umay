//! No-replace rename and owner-only new files, Windows.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used, clippy::print_stderr)]

use std::io::{ErrorKind, Write};
use std::path::PathBuf;

use umay_sys::fs::{create_new_private, file_dacl_sids, rename_noreplace};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("ufs-{tag}-{}-{t}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The current user's SID as text, read independently of `umay_sys::fs`
/// from the agent pipe name (`\\.\pipe\umay-<SID>-agent-<hex>`).
fn user_sid(t: &TempDir) -> String {
    let ep = umay_sys::ipc::Endpoint::for_state_dir(&t.0.join("state")).unwrap();
    let name = ep.display();
    let rest = name.strip_prefix(r"\\.\pipe\umay-").unwrap();
    let (sid, _) = rest.rsplit_once("-agent-").unwrap();
    assert!(sid.starts_with("S-1-"), "{sid}");
    sid.to_owned()
}

#[test]
fn rename_noreplace_moves_when_free() {
    let t = TempDir::new("free");
    let (a, b) = (t.0.join("a"), t.0.join("b"));
    std::fs::write(&a, b"payload").unwrap();
    rename_noreplace(&a, &b).unwrap();
    assert!(!a.exists());
    assert_eq!(std::fs::read(&b).unwrap(), b"payload");
}

#[test]
fn rename_noreplace_refuses_existing_file() {
    let t = TempDir::new("exists");
    let (a, b) = (t.0.join("a"), t.0.join("b"));
    std::fs::write(&a, b"new").unwrap();
    std::fs::write(&b, b"old").unwrap();
    let err = rename_noreplace(&a, &b).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err:?}");
    assert_eq!(std::fs::read(&b).unwrap(), b"old");
    assert_eq!(std::fs::read(&a).unwrap(), b"new");
}

// The dangling-symlink case is not tested here: creating a symlink needs
// SeCreateSymbolicLinkPrivilege (or Developer Mode).

#[test]
fn create_new_private_refuses_existing() {
    let t = TempDir::new("cnp");
    let p = t.0.join("f");
    let mut f = create_new_private(&p).unwrap();
    f.write_all(b"x").unwrap();
    drop(f);
    let err = create_new_private(&p).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err:?}");
    assert_eq!(std::fs::read(&p).unwrap(), b"x");
}

#[test]
fn create_new_private_has_a_protected_owner_only_dacl() {
    if umay_sys::running_under_wine() {
        // Wine maps the requested DACL onto the Unix mode (here `0750`, so the
        // Everyone entry disappears) but does not keep the descriptor: reading
        // it back yields a synthesized, unprotected DACL (SYSTEM + the user).
        // Real Windows returns exactly what was set.
        eprintln!("skipped under Wine: it does not keep file security descriptors");
        return;
    }
    let t = TempDir::new("dacl");
    let p = t.0.join("f");
    drop(create_new_private(&p).unwrap());
    let (protected, sids) = file_dacl_sids(&p).unwrap();
    assert!(protected, "DACL not protected: {sids:?}");
    assert_eq!(sids, vec![user_sid(&t)]);
}

/// Holds under Wine as well: the file is not readable by Everyone, unlike a
/// file created with the default (inherited) security.
#[test]
fn create_new_private_dacl_has_no_everyone_entry() {
    const EVERYONE: &str = "S-1-1-0";
    let t = TempDir::new("everyone");
    let p = t.0.join("f");
    drop(create_new_private(&p).unwrap());
    let (_, sids) = file_dacl_sids(&p).unwrap();
    assert!(sids.contains(&user_sid(&t)), "{sids:?}");
    assert!(!sids.iter().any(|s| s.ends_with(EVERYONE)), "{sids:?}");
}
