//! Installing and removing the native messaging host manifests of the
//! supported browsers. Shared by `umay browser install|uninstall` and the
//! desktop app; reports per browser and never prints.

use std::io;
use std::path::{Path, PathBuf};

use super::manifest::{self, Os, Placement};

/// What installing did for one browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    /// The manifest (and on Windows the registry key) was written.
    Installed,
    /// The browser's data directory does not exist; nothing was written.
    NotFound,
    /// Writing failed; the `io::Error` text (paths only, never secrets).
    Failed(String),
}

/// What uninstalling did for one browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UninstallOutcome {
    /// At least one manifest or the registry key was removed.
    Removed,
    /// Nothing of Umay's was there.
    NotInstalled,
    /// Removing failed; the `io::Error` text.
    Failed(String),
}

/// Whether the host manifest is in place for one browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// At least one of Umay's manifests exists.
    Installed,
    /// The browser is found but has no manifest of Umay's.
    NotInstalled,
    /// The browser's data directory does not exist (install would skip it).
    NotFound,
}

/// One browser's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserRow<T> {
    /// [`manifest::Target::name`].
    pub browser: &'static str,
    /// What happened to it.
    pub outcome: T,
}

/// The result of [`install`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReport {
    /// One row per supported browser, in [`manifest::Target::ALL`] order.
    pub rows: Vec<BrowserRow<InstallOutcome>>,
    /// Existing Flatpak and Snap browser directories (not supported yet).
    pub sandboxed: Vec<PathBuf>,
}

/// The absolute path of `exe` as browsers will start it: canonical, UTF-8
/// and, on Windows, without the verbatim prefix.
///
/// # Errors
/// A message if the path cannot be resolved or is not valid UTF-8.
pub fn exe_path_string(exe: &Path) -> Result<String, String> {
    let exe = std::fs::canonicalize(exe).map_err(|e| format!("cannot find the umay executable: {e}"))?;
    let s = exe
        .to_str()
        .ok_or_else(|| "the path of the umay executable is not valid UTF-8, so browsers cannot start it".to_owned())?;
    Ok(if cfg!(windows) { manifest::strip_verbatim(s) } else { s.to_owned() })
}

/// Writes the manifests, pointing at `exe`, for every browser that is found.
#[must_use]
pub fn install(env: &manifest::Env, exe: &str) -> InstallReport {
    let rows = manifest::placements(env)
        .iter()
        .map(|p| {
            let manifests = p.manifests_to_write(Path::is_dir);
            let outcome = if manifests.is_empty() {
                InstallOutcome::NotFound
            } else {
                match install_one(p, &manifests, exe) {
                    Ok(()) => InstallOutcome::Installed,
                    Err(e) => InstallOutcome::Failed(e.to_string()),
                }
            };
            BrowserRow { browser: p.target.name(), outcome }
        })
        .collect();
    let sandboxed = manifest::sandboxed_browser_dirs(Os::CURRENT, env).into_iter().filter(|d| d.is_dir()).collect();
    InstallReport { rows, sandboxed }
}

/// Removes Umay's manifests (and on Windows the registry keys) of every
/// browser.
#[must_use]
pub fn uninstall(env: &manifest::Env) -> Vec<BrowserRow<UninstallOutcome>> {
    let rows = manifest::placements(env)
        .iter()
        .map(|p| {
            let outcome = match uninstall_one(p) {
                Ok(true) => UninstallOutcome::Removed,
                Ok(false) => UninstallOutcome::NotInstalled,
                Err(e) => UninstallOutcome::Failed(e.to_string()),
            };
            BrowserRow { browser: p.target.name(), outcome }
        })
        .collect();
    if cfg!(windows) {
        // Umay's own directory; removed only once empty.
        let _ = std::fs::remove_dir(env.state_dir.join(manifest::WINDOWS_DIR));
    }
    rows
}

/// Where each browser stands: installed, not installed, or not found.
#[must_use]
pub fn status(env: &manifest::Env) -> Vec<BrowserRow<Presence>> {
    manifest::placements(env)
        .iter()
        .map(|p| {
            // Not found first: on Windows all Chromium-family browsers share
            // one manifest file, so its existence says nothing about a
            // browser that is absent.
            let outcome = if p.manifests_to_write(Path::is_dir).is_empty() {
                Presence::NotFound
            } else if p.all_manifests().iter().any(|m| m.exists()) {
                Presence::Installed
            } else {
                Presence::NotInstalled
            };
            BrowserRow { browser: p.target.name(), outcome }
        })
        .collect()
}

/// Writes `p`'s manifest to each of `manifests` and, on Windows, its
/// registry key.
fn install_one(p: &Placement, manifests: &[&Path], exe: &str) -> io::Result<()> {
    let json = manifest::manifest_json(p.target, Path::new(exe));
    for path in manifests {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        umay_vault::store::write_atomic(path, json.as_bytes(), |_| true)?;
    }
    #[cfg(windows)]
    if let Some(key) = &p.registry_key {
        let path = p
            .manifest_path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the manifest path is not valid UTF-8"))?;
        umay_sys::registry::set_hkcu_default(key, path)?;
    }
    Ok(())
}

/// Removes the manifest files of every layout (only ever Umay's own file
/// name) and, on Windows, the registry key. `false` if none was there.
fn uninstall_one(p: &Placement) -> io::Result<bool> {
    let mut file = false;
    for path in p.all_manifests() {
        match std::fs::remove_file(path) {
            Ok(()) => file = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(windows)]
    let key = match &p.registry_key {
        Some(k) => umay_sys::registry::delete_hkcu_key(k)?,
        None => false,
    };
    #[cfg(not(windows))]
    let key = false;
    Ok(file || key)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use manifest::Target;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("umay-install-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn env(root: &Path) -> manifest::Env {
        manifest::Env {
            home: root.join("home"),
            xdg_config_home: None,
            local_app_data: Some(root.join("local")),
            app_data: Some(root.join("roaming")),
            state_dir: root.join("state"),
        }
    }

    fn placement(env: &manifest::Env, t: Target) -> Placement {
        manifest::placements(env).into_iter().find(|p| p.target == t).unwrap()
    }

    fn row<T: Clone>(rows: &[BrowserRow<T>], t: Target) -> T {
        rows.iter().find(|r| r.browser == t.name()).unwrap().outcome.clone()
    }

    #[test]
    fn install_skips_missing_browsers() {
        let tmp = TempDir::new("skip");
        let env = env(&tmp.0);
        let report = install(&env, "/usr/bin/umay");
        assert_eq!(report.rows.len(), Target::ALL.len());
        assert!(report.rows.iter().all(|r| r.outcome == InstallOutcome::NotFound));
        for p in manifest::placements(&env) {
            assert!(p.all_manifests().iter().all(|m| !m.exists()));
        }
    }

    // Installing on Windows writes the real registry, so these run elsewhere.
    #[cfg(unix)]
    #[test]
    fn install_writes_found_browsers() {
        let tmp = TempDir::new("write");
        let env = env(&tmp.0);
        let chromium = placement(&env, Target::Chromium);
        std::fs::create_dir_all(&chromium.browser_dir).unwrap();
        let report = install(&env, "/opt/umay/umay");
        assert_eq!(row(&report.rows, Target::Chromium), InstallOutcome::Installed);
        assert_eq!(row(&report.rows, Target::Chrome), InstallOutcome::NotFound);
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&chromium.manifest_path).unwrap()).unwrap();
        assert_eq!(json["path"], "/opt/umay/umay");
    }

    #[cfg(unix)]
    #[test]
    fn install_reports_failure_per_browser() {
        let tmp = TempDir::new("fail");
        let env = env(&tmp.0);
        let chromium = placement(&env, Target::Chromium);
        let brave = placement(&env, Target::Brave);
        std::fs::create_dir_all(&chromium.browser_dir).unwrap();
        std::fs::create_dir_all(&brave.browser_dir).unwrap();
        // The manifest directory is a regular file, so it cannot be created.
        std::fs::write(chromium.manifest_path.parent().unwrap(), b"x").unwrap();
        let report = install(&env, "/opt/umay/umay");
        assert!(matches!(row(&report.rows, Target::Chromium), InstallOutcome::Failed(_)));
        assert_eq!(row(&report.rows, Target::Brave), InstallOutcome::Installed);
        assert_eq!(row(&report.rows, Target::Chrome), InstallOutcome::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_removes_and_reports() {
        let tmp = TempDir::new("remove");
        let env = env(&tmp.0);
        let chromium = placement(&env, Target::Chromium);
        std::fs::create_dir_all(&chromium.browser_dir).unwrap();
        let _ = install(&env, "/opt/umay/umay");
        let rows = uninstall(&env);
        assert_eq!(row(&rows, Target::Chromium), UninstallOutcome::Removed);
        assert!(
            rows.iter()
                .filter(|r| r.browser != Target::Chromium.name())
                .all(|r| r.outcome == UninstallOutcome::NotInstalled)
        );
        assert!(!chromium.manifest_path.exists());
        assert!(uninstall(&env).iter().all(|r| r.outcome == UninstallOutcome::NotInstalled));
    }

    #[test]
    fn status_reflects_files() {
        let tmp = TempDir::new("status");
        let env = env(&tmp.0);
        let chromium = placement(&env, Target::Chromium);
        // Nothing exists: every browser is not found.
        assert!(status(&env).iter().all(|r| r.outcome == Presence::NotFound));
        // Found, no manifest.
        std::fs::create_dir_all(&chromium.browser_dir).unwrap();
        assert_eq!(row(&status(&env), Target::Chromium), Presence::NotInstalled);
        // Manifest present.
        std::fs::create_dir_all(chromium.manifest_path.parent().unwrap()).unwrap();
        std::fs::write(&chromium.manifest_path, b"{}").unwrap();
        let rows = status(&env);
        assert_eq!(row(&rows, Target::Chromium), Presence::Installed);
        assert_eq!(row(&rows, Target::Brave), Presence::NotFound);
    }
}
