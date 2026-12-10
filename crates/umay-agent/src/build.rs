//! The agent build id.

use std::path::Path;

/// The build id client and agent must share: the version plus the size and
/// modification time of the executable, so replacing the binary (an upgrade
/// or a rebuild) is noticed while an old agent still runs.
///
/// Falls back to the bare version when the file's metadata is unreadable.
#[must_use]
pub fn build_id(exe: &Path) -> String {
    let version = env!("CARGO_PKG_VERSION");
    match std::fs::metadata(exe) {
        Ok(m) => {
            let mtime =
                m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
            format!("{version}+{}.{}", m.len(), mtime.as_nanos())
        }
        Err(_) => version.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::build_id;

    /// A per-test path in the system temp dir, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("umay-build-id-{}-{name}", std::process::id())))
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn same_file_same_id() {
        let t = Tmp::new("same");
        std::fs::write(&t.0, b"abc").unwrap();
        assert_eq!(build_id(&t.0), build_id(&t.0));
    }

    #[test]
    fn rewritten_file_changes_id() {
        let t = Tmp::new("rewritten");
        std::fs::write(&t.0, b"abc").unwrap();
        let before = build_id(&t.0);
        std::fs::write(&t.0, b"abcdef").unwrap();
        assert_ne!(before, build_id(&t.0));
    }

    #[test]
    fn missing_file_is_version_only() {
        let t = Tmp::new("missing");
        assert_eq!(build_id(&t.0), env!("CARGO_PKG_VERSION"));
    }
}
