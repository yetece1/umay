//! Native messaging host manifests: where each browser looks for them and
//! what they contain. Pure: every path is computed from an
//! injected [`Env`], so tests use a temporary home; writing the files and
//! the Windows registry values is the caller's job.

use std::path::{Path, PathBuf};

use serde::Serialize;

use super::ids::{FIREFOX_IDS, chromium_ids};

/// The host name browsers know Umay by.
pub const HOST_NAME: &str = "app.umay.host";

/// File name of the manifest on Linux and macOS (one per browser directory).
pub const MANIFEST_FILE: &str = "app.umay.host.json";

/// Windows: the Chromium-family manifest in the state directory.
pub const WINDOWS_CHROMIUM_FILE: &str = "app.umay.host.chromium.json";

/// Windows: the Firefox manifest in the state directory.
pub const WINDOWS_FIREFOX_FILE: &str = "app.umay.host.firefox.json";

/// Windows: the state-directory subdirectory holding both manifests.
pub const WINDOWS_DIR: &str = "native-messaging";

const DESCRIPTION: &str = "Umay password manager";

/// The directories the manifest locations derive from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Env {
    /// The user's home directory (`HOME`; Windows `USERPROFILE`).
    pub home: PathBuf,
    /// `XDG_CONFIG_HOME` if set to an absolute path (Linux).
    pub xdg_config_home: Option<PathBuf>,
    /// Windows: `LOCALAPPDATA` (Chromium-family profiles), if absolute.
    pub local_app_data: Option<PathBuf>,
    /// Windows: `APPDATA` (Firefox profiles), if absolute.
    pub app_data: Option<PathBuf>,
    /// Umay's device-local state directory (Windows keeps the manifests there).
    pub state_dir: PathBuf,
}

impl Env {
    /// The current user's directories, with `state_dir` given by the caller
    /// (it may be overridden by `--state-dir`). `None` if the home directory
    /// (`HOME`, Windows `USERPROFILE`) is unset or not absolute. Every
    /// variable goes through [`umay_sys::fs::absolute_env`], the policy the
    /// state directory lookup uses: a relative value counts as unset and
    /// nothing is guessed (see [`placements_for`] for unset Windows folders).
    #[must_use]
    pub fn from_process(state_dir: PathBuf) -> Option<Self> {
        use umay_sys::fs::absolute_env;
        Some(Self {
            home: absolute_env(HOME_VAR)?,
            xdg_config_home: absolute_env("XDG_CONFIG_HOME"),
            local_app_data: absolute_env("LOCALAPPDATA"),
            app_data: absolute_env("APPDATA"),
            state_dir,
        })
    }
}

/// The variable naming the home directory on this OS.
pub const HOME_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// Operating systems with distinct manifest locations. Other Unix systems
/// use the Linux (XDG) locations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// Linux and other non-Apple Unix.
    Linux,
    /// macOS.
    MacOs,
    /// Windows.
    Windows,
}

impl Os {
    /// The OS this binary was built for.
    pub const CURRENT: Self = if cfg!(windows) {
        Self::Windows
    } else if cfg!(target_vendor = "apple") {
        Self::MacOs
    } else {
        Self::Linux
    };
}

/// A browser Umay installs a manifest for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Google Chrome.
    Chrome,
    /// Chromium.
    Chromium,
    /// Microsoft Edge.
    Edge,
    /// Brave.
    Brave,
    /// Mozilla Firefox.
    Firefox,
}

impl Target {
    /// Every target, in the order they are reported.
    pub const ALL: [Self; 5] = [Self::Chrome, Self::Chromium, Self::Edge, Self::Brave, Self::Firefox];

    /// The name shown to the user.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Chromium => "Chromium",
            Self::Edge => "Edge",
            Self::Brave => "Brave",
            Self::Firefox => "Firefox",
        }
    }

    fn is_chromium_family(self) -> bool {
        self != Self::Firefox
    }

    /// Path components under the per-OS base directory: Linux under the XDG
    /// config dir, macOS under `~/Library/Application Support`, Windows under
    /// [`Env::local_app_data`] (Chromium family; `User Data` is appended).
    fn vendor_dir(self, os: Os) -> &'static [&'static str] {
        match (self, os) {
            (Self::Chrome, Os::Linux) => &["google-chrome"],
            (Self::Chrome, Os::MacOs | Os::Windows) => &["Google", "Chrome"],
            (Self::Chromium, Os::Linux) => &["chromium"],
            (Self::Chromium, Os::MacOs | Os::Windows) => &["Chromium"],
            (Self::Edge, Os::Linux) => &["microsoft-edge"],
            (Self::Edge, Os::MacOs) => &["Microsoft Edge"],
            (Self::Edge, Os::Windows) => &["Microsoft", "Edge"],
            (Self::Brave, _) => &["BraveSoftware", "Brave-Browser"],
            // Firefox has its own layout everywhere; see `placement`.
            (Self::Firefox, _) => &[],
        }
    }

    /// Windows registry key (under `HKEY_CURRENT_USER`) naming the manifest.
    fn registry_key(self) -> String {
        let vendor = match self {
            Self::Chrome => r"Google\Chrome",
            Self::Chromium => "Chromium",
            Self::Edge => r"Microsoft\Edge",
            Self::Brave => r"BraveSoftware\Brave-Browser",
            Self::Firefox => "Mozilla",
        };
        format!(r"Software\{vendor}\NativeMessagingHosts\{HOST_NAME}")
    }
}

/// Where one browser's manifest goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    /// The browser.
    pub target: Target,
    /// The browser's own data directory: the browser counts as installed
    /// (and gets a manifest) only if it exists. Empty (never a directory)
    /// when the environment does not say where it is (Windows without
    /// `LOCALAPPDATA` or `APPDATA`).
    pub browser_dir: PathBuf,
    /// The manifest file.
    pub manifest_path: PathBuf,
    /// Further layouts of the same browser (Linux Firefox: the XDG
    /// `$XDG_CONFIG_HOME/mozilla`). The browser also counts as found if one
    /// of their directories exists, and then gets that manifest as well.
    pub also: Vec<Layout>,
    /// Windows: the registry key under `HKEY_CURRENT_USER` whose default
    /// value is [`Placement::manifest_path`].
    pub registry_key: Option<String>,
}

/// One more data directory of a browser and the manifest that goes with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The browser's data directory in this layout.
    pub browser_dir: PathBuf,
    /// The manifest file for this layout.
    pub manifest_path: PathBuf,
}

impl Placement {
    /// The manifests to write, given which directories exist (`is_dir`).
    /// Empty if the browser is not found. Once it is found in any layout,
    /// [`Placement::manifest_path`] is always written, plus the manifest of
    /// every further layout whose directory exists.
    pub fn manifests_to_write(&self, is_dir: impl Fn(&Path) -> bool) -> Vec<&Path> {
        let extra: Vec<&Path> =
            self.also.iter().filter(|l| is_dir(&l.browser_dir)).map(|l| l.manifest_path.as_path()).collect();
        if extra.is_empty() && !is_dir(&self.browser_dir) {
            return Vec::new();
        }
        std::iter::once(self.manifest_path.as_path()).chain(extra).collect()
    }

    /// Every manifest Umay may have written for this browser (uninstall).
    #[must_use]
    pub fn all_manifests(&self) -> Vec<&Path> {
        std::iter::once(self.manifest_path.as_path())
            .chain(self.also.iter().map(|l| l.manifest_path.as_path()))
            .collect()
    }
}

/// The placements for the OS this binary was built for.
#[must_use]
pub fn placements(env: &Env) -> Vec<Placement> {
    placements_for(Os::CURRENT, env)
}

/// The placements for `os`, one per [`Target::ALL`] entry, in that order.
#[must_use]
pub fn placements_for(os: Os, env: &Env) -> Vec<Placement> {
    Target::ALL.iter().map(|&t| placement(os, env, t)).collect()
}

fn join(base: PathBuf, parts: &[&str]) -> PathBuf {
    parts.iter().fold(base, |p, c| p.join(c))
}

fn placement(os: Os, env: &Env, target: Target) -> Placement {
    let home = &env.home;
    let config = || env.xdg_config_home.clone().unwrap_or_else(|| home.join(".config"));
    let mut also = Vec::new();
    let (browser_dir, manifest_path) = match (os, target) {
        (Os::Linux, Target::Firefox) => {
            // Firefox keeps its profiles in `~/.mozilla` or, in newer
            // installs, the XDG `$XDG_CONFIG_HOME/mozilla`. Checked with
            // Firefox 161 (2026-12-08): it reads host manifests only from
            // `~/.mozilla/native-messaging-hosts`, even with profiles under
            // `~/.config/mozilla`. Both are written; the XDG one is for
            // other versions.
            let dir = home.join(".mozilla");
            let manifest = dir.join("native-messaging-hosts").join(MANIFEST_FILE);
            let xdg = config().join("mozilla");
            let xdg_manifest = xdg.join("native-messaging-hosts").join(MANIFEST_FILE);
            also.push(Layout { browser_dir: xdg, manifest_path: xdg_manifest });
            (dir, manifest)
        }
        (Os::Linux, t) => {
            let dir = join(config(), t.vendor_dir(os));
            let manifest = dir.join("NativeMessagingHosts").join(MANIFEST_FILE);
            (dir, manifest)
        }
        (Os::MacOs, t) => {
            let support = home.join("Library").join("Application Support");
            if t == Target::Firefox {
                // Firefox keeps its profiles under `Firefox/` but reads host
                // manifests from `Mozilla/`.
                (support.join("Firefox"), join(support, &["Mozilla", "NativeMessagingHosts", MANIFEST_FILE]))
            } else {
                let dir = join(support, t.vendor_dir(os));
                let manifest = dir.join("NativeMessagingHosts").join(MANIFEST_FILE);
                (dir, manifest)
            }
        }
        (Os::Windows, t) => {
            // Profiles live in LOCALAPPDATA (Chromium family) and APPDATA
            // (Firefox). Unset, the browser is not found: an empty path is
            // never a directory, and nothing is guessed from USERPROFILE.
            let manifests = env.state_dir.join(WINDOWS_DIR);
            if t == Target::Firefox {
                let dir = env.app_data.clone().map_or_else(PathBuf::new, |a| join(a, &["Mozilla", "Firefox"]));
                (dir, manifests.join(WINDOWS_FIREFOX_FILE))
            } else {
                let dir = env
                    .local_app_data
                    .clone()
                    .map_or_else(PathBuf::new, |l| join(l, t.vendor_dir(os)).join("User Data"));
                (dir, manifests.join(WINDOWS_CHROMIUM_FILE))
            }
        }
    };
    let registry_key = (os == Os::Windows).then(|| target.registry_key());
    Placement { target, browser_dir, manifest_path, also, registry_key }
}

/// Flatpak and Snap browser data directories under the home directory
/// (Linux only). Their sandboxes do not see host manifests installed here.
#[must_use]
pub fn sandboxed_browser_dirs(os: Os, env: &Env) -> Vec<PathBuf> {
    if os != Os::Linux {
        return Vec::new();
    }
    let flatpak = [
        "org.mozilla.firefox",
        "com.google.Chrome",
        "org.chromium.Chromium",
        "com.brave.Browser",
        "com.microsoft.Edge",
    ];
    let snap = ["firefox", "chromium"];
    let var_app = env.home.join(".var").join("app");
    let snap_dir = env.home.join("snap");
    flatpak.iter().map(|a| var_app.join(a)).chain(snap.iter().map(|s| snap_dir.join(s))).collect()
}

#[derive(Serialize)]
struct Manifest<'a> {
    name: &'a str,
    description: &'a str,
    path: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_origins: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_extensions: Option<Vec<String>>,
}

/// The manifest for `target` naming `exe` as the host. Chromium browsers get
/// `allowed_origins` ([`chromium_ids`] as `chrome-extension://<id>/`),
/// Firefox gets `allowed_extensions` ([`FIREFOX_IDS`]).
///
/// The caller must pass a UTF-8 path (JSON cannot carry anything else); any
/// other bytes would be replaced.
#[must_use]
pub fn manifest_json(target: Target, exe: &Path) -> String {
    let path = exe.to_string_lossy();
    let ids = |list: &[&str]| -> Vec<String> { list.iter().map(|&s| s.to_owned()).collect() };
    let (allowed_origins, allowed_extensions) = if target.is_chromium_family() {
        (Some(chromium_ids().iter().map(|id| format!("chrome-extension://{id}/")).collect()), None)
    } else {
        (None, Some(ids(FIREFOX_IDS)))
    };
    let m = Manifest {
        name: HOST_NAME,
        description: DESCRIPTION,
        path: &path,
        kind: "stdio",
        allowed_origins,
        allowed_extensions,
    };
    // Serializing a struct of strings cannot fail.
    let mut s = serde_json::to_string_pretty(&m).unwrap_or_default();
    s.push('\n');
    s
}

/// Windows: `canonicalize` returns a verbatim path (`\\?\C:\…`,
/// `\\?\UNC\server\share\…`), which browsers may not start. Turns it back
/// into the ordinary form; any other string is returned as it is.
#[must_use]
pub fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match path.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_owned(),
        _ => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn env(xdg: Option<&str>) -> Env {
        Env {
            home: PathBuf::from("/home/u"),
            xdg_config_home: xdg.map(PathBuf::from),
            local_app_data: None,
            app_data: None,
            state_dir: PathBuf::from("/home/u/.local/share/umay"),
        }
    }

    fn summary(ps: &[Placement]) -> Vec<(Target, String, String, Option<String>)> {
        ps.iter()
            .map(|p| {
                (
                    p.target,
                    p.browser_dir.to_string_lossy().replace('\\', "/"),
                    p.manifest_path.to_string_lossy().replace('\\', "/"),
                    p.registry_key.clone(),
                )
            })
            .collect()
    }

    fn row(t: Target, dir: &str, manifest: &str) -> (Target, String, String, Option<String>) {
        (t, dir.to_owned(), manifest.to_owned(), None)
    }

    #[test]
    fn placements_linux_default_config() {
        let got = summary(&placements_for(Os::Linux, &env(None)));
        let c = "/home/u/.config";
        assert_eq!(
            got,
            [
                row(
                    Target::Chrome,
                    &format!("{c}/google-chrome"),
                    &format!("{c}/google-chrome/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Chromium,
                    &format!("{c}/chromium"),
                    &format!("{c}/chromium/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Edge,
                    &format!("{c}/microsoft-edge"),
                    &format!("{c}/microsoft-edge/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Brave,
                    &format!("{c}/BraveSoftware/Brave-Browser"),
                    &format!("{c}/BraveSoftware/Brave-Browser/NativeMessagingHosts/app.umay.host.json")
                ),
                row(Target::Firefox, "/home/u/.mozilla", "/home/u/.mozilla/native-messaging-hosts/app.umay.host.json"),
            ]
        );
    }

    #[test]
    fn placements_linux_xdg() {
        let got = placements_for(Os::Linux, &env(Some("/cfg")));
        assert_eq!(got[0].browser_dir, Path::new("/cfg/google-chrome"));
        assert_eq!(got[0].manifest_path, Path::new("/cfg/google-chrome/NativeMessagingHosts/app.umay.host.json"));
        assert_eq!(
            got[3].manifest_path,
            Path::new("/cfg/BraveSoftware/Brave-Browser/NativeMessagingHosts/app.umay.host.json")
        );
        // Firefox: `~/.mozilla` first, then the XDG layout under XDG_CONFIG_HOME.
        assert_eq!(got[4].manifest_path, Path::new("/home/u/.mozilla/native-messaging-hosts/app.umay.host.json"));
        assert_eq!(
            got[4].also,
            [Layout {
                browser_dir: PathBuf::from("/cfg/mozilla"),
                manifest_path: PathBuf::from("/cfg/mozilla/native-messaging-hosts/app.umay.host.json"),
            }]
        );
        assert!(got.iter().all(|p| p.registry_key.is_none()));
    }

    #[test]
    fn linux_firefox_xdg_layout_defaults_to_dot_config() {
        let ff = placement(Os::Linux, &env(None), Target::Firefox);
        assert_eq!(
            ff.also,
            [Layout {
                browser_dir: PathBuf::from("/home/u/.config/mozilla"),
                manifest_path: PathBuf::from("/home/u/.config/mozilla/native-messaging-hosts/app.umay.host.json"),
            }]
        );
        // Only Linux Firefox has a second layout.
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            for p in placements_for(os, &env(None)) {
                assert_eq!(p.also.is_empty(), !(os == Os::Linux && p.target == Target::Firefox), "{os:?} {p:?}");
            }
        }
    }

    #[test]
    fn linux_firefox_found_in_either_layout() {
        let ff = placement(Os::Linux, &env(None), Target::Firefox);
        let legacy = Path::new("/home/u/.mozilla/native-messaging-hosts/app.umay.host.json");
        let xdg = Path::new("/home/u/.config/mozilla/native-messaging-hosts/app.umay.host.json");
        let with = |dirs: &'static [&'static str]| move |d: &Path| dirs.iter().any(|x| Path::new(x) == d);
        // Neither: not found.
        assert!(ff.manifests_to_write(with(&[])).is_empty());
        // `~/.mozilla` only: the classic manifest.
        assert_eq!(ff.manifests_to_write(with(&["/home/u/.mozilla"])), [legacy]);
        // XDG only: found; the classic manifest too (Firefox reads it), and the XDG one.
        assert_eq!(ff.manifests_to_write(with(&["/home/u/.config/mozilla"])), [legacy, xdg]);
        // Both.
        assert_eq!(ff.manifests_to_write(with(&["/home/u/.mozilla", "/home/u/.config/mozilla"])), [legacy, xdg]);
        // Uninstall looks at both, whatever exists.
        assert_eq!(ff.all_manifests(), [legacy, xdg]);
    }

    #[test]
    fn other_browsers_have_one_manifest() {
        let p = placement(Os::Linux, &env(None), Target::Chrome);
        assert!(p.manifests_to_write(|_| false).is_empty());
        assert_eq!(p.manifests_to_write(|d| d == p.browser_dir), [p.manifest_path.as_path()]);
        assert_eq!(p.all_manifests(), [p.manifest_path.as_path()]);
    }

    #[test]
    fn placements_macos() {
        let got = summary(&placements_for(Os::MacOs, &env(Some("/cfg"))));
        let s = "/home/u/Library/Application Support";
        assert_eq!(
            got,
            [
                row(
                    Target::Chrome,
                    &format!("{s}/Google/Chrome"),
                    &format!("{s}/Google/Chrome/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Chromium,
                    &format!("{s}/Chromium"),
                    &format!("{s}/Chromium/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Edge,
                    &format!("{s}/Microsoft Edge"),
                    &format!("{s}/Microsoft Edge/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Brave,
                    &format!("{s}/BraveSoftware/Brave-Browser"),
                    &format!("{s}/BraveSoftware/Brave-Browser/NativeMessagingHosts/app.umay.host.json")
                ),
                row(
                    Target::Firefox,
                    &format!("{s}/Firefox"),
                    &format!("{s}/Mozilla/NativeMessagingHosts/app.umay.host.json")
                ),
            ]
        );
    }

    #[test]
    fn placements_windows() {
        // Distinct from USERPROFILE (redirected folders): the browser
        // directories must come from LOCALAPPDATA and APPDATA.
        let e = Env {
            home: PathBuf::from("/Users/u"),
            xdg_config_home: None,
            local_app_data: Some(PathBuf::from("/L/Local")),
            app_data: Some(PathBuf::from("/R/Roaming")),
            state_dir: PathBuf::from("/S/Umay"),
        };
        let got = summary(&placements_for(Os::Windows, &e));
        let l = "/L/Local";
        let chromium = "/S/Umay/native-messaging/app.umay.host.chromium.json";
        let key = |v: &str| Some(format!(r"Software\{v}\NativeMessagingHosts\app.umay.host"));
        assert_eq!(
            got,
            [
                (Target::Chrome, format!("{l}/Google/Chrome/User Data"), chromium.to_owned(), key(r"Google\Chrome")),
                (Target::Chromium, format!("{l}/Chromium/User Data"), chromium.to_owned(), key("Chromium")),
                (Target::Edge, format!("{l}/Microsoft/Edge/User Data"), chromium.to_owned(), key(r"Microsoft\Edge")),
                (
                    Target::Brave,
                    format!("{l}/BraveSoftware/Brave-Browser/User Data"),
                    chromium.to_owned(),
                    key(r"BraveSoftware\Brave-Browser")
                ),
                (
                    Target::Firefox,
                    "/R/Roaming/Mozilla/Firefox".to_owned(),
                    "/S/Umay/native-messaging/app.umay.host.firefox.json".to_owned(),
                    key("Mozilla")
                ),
            ]
        );
    }

    #[test]
    fn placements_windows_without_app_data_dirs_find_nothing() {
        let e = Env {
            home: PathBuf::from("/Users/u"),
            xdg_config_home: None,
            local_app_data: None,
            app_data: None,
            state_dir: PathBuf::from("/S/Umay"),
        };
        for p in placements_for(Os::Windows, &e) {
            // Never guessed from the home directory; an empty path is never a directory.
            assert_eq!(p.browser_dir, PathBuf::new(), "{:?}", p.target);
            assert!(!p.browser_dir.is_dir());
            assert!(p.manifest_path.starts_with("/S/Umay/native-messaging"));
        }
    }

    #[test]
    fn sandboxed_dirs_only_on_linux() {
        let got = sandboxed_browser_dirs(Os::Linux, &env(None));
        for want in
            ["/home/u/.var/app/org.mozilla.firefox", "/home/u/.var/app/com.google.Chrome", "/home/u/snap/firefox"]
        {
            assert!(got.contains(&PathBuf::from(want)), "{want}");
        }
        assert!(sandboxed_browser_dirs(Os::MacOs, &env(None)).is_empty());
        assert!(sandboxed_browser_dirs(Os::Windows, &env(None)).is_empty());
    }

    fn parse(target: Target, exe: &str) -> serde_json::Value {
        let s = manifest_json(target, Path::new(exe));
        serde_json::from_str(&s).unwrap()
    }

    #[cfg(any(debug_assertions, feature = "dev-extension-id"))]
    #[test]
    fn manifest_json_chromium() {
        for t in [Target::Chrome, Target::Chromium, Target::Edge, Target::Brave] {
            let v = parse(t, "/usr/bin/umay");
            let want = serde_json::json!({
                "name": "app.umay.host",
                "description": "Umay password manager",
                "path": "/usr/bin/umay",
                "type": "stdio",
                "allowed_origins": chromium_ids()
                    .iter()
                    .map(|id| format!("chrome-extension://{id}/"))
                    .collect::<Vec<_>>(),
            });
            assert_eq!(v, want);
            // Debug builds list the dev id last, after any release id.
            assert_eq!(
                v["allowed_origins"].as_array().and_then(|a| a.last()),
                Some(&serde_json::json!("chrome-extension://aljpbahmalfagloehhkmmemiiheimkmo/"))
            );
        }
    }

    #[test]
    fn manifest_json_firefox() {
        let v = parse(Target::Firefox, "/usr/bin/umay");
        let want = serde_json::json!({
            "name": "app.umay.host",
            "description": "Umay password manager",
            "path": "/usr/bin/umay",
            "type": "stdio",
            "allowed_extensions": ["{00a20166-701a-4a32-8558-067bea4cf43a}"],
        });
        assert_eq!(v, want);
    }

    #[test]
    fn manifest_path_with_spaces_and_non_ascii_survives() {
        for exe in ["/opt/My Apps/Ümay şifre/umay", r#"C:\Program Files\Umay "x"\umay.exe"#] {
            for t in [Target::Chrome, Target::Firefox] {
                assert_eq!(parse(t, exe)["path"], exe);
            }
        }
    }

    #[test]
    fn strip_verbatim_forms() {
        assert_eq!(strip_verbatim(r"\\?\C:\Program Files\Umay\umay.exe"), r"C:\Program Files\Umay\umay.exe");
        assert_eq!(strip_verbatim(r"\\?\UNC\server\share\umay.exe"), r"\\server\share\umay.exe");
        assert_eq!(strip_verbatim(r"C:\x\umay.exe"), r"C:\x\umay.exe");
        assert_eq!(strip_verbatim("/usr/bin/umay"), "/usr/bin/umay");
        assert_eq!(strip_verbatim(r"\\?\Volume{x}\umay.exe"), r"\\?\Volume{x}\umay.exe");
    }
}
