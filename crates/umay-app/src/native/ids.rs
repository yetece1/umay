//! Extension ids compiled into the binary and the browser-launch argument
//! parser. The host refuses to run for any other caller.

use std::ffi::OsString;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::manifest;

/// Chromium id of the development extension, pinned by
/// [`CHROMIUM_DEV_PUBLIC_KEY`]. Accepted only in debug builds and in builds
/// with the `dev-extension-id` feature, never in a plain release build.
pub const CHROMIUM_DEV_ID: &str = "aljpbahmalfagloehhkmmemiiheimkmo";

/// Chromium id of the released extension, assigned by the Chrome Web Store
/// (`docs/RELEASING.md`). The release workflow refuses tag builds while this
/// is `None` (`scripts/release/check-release-ids.sh`).
pub const CHROMIUM_RELEASE_ID: Option<&str> = Some("jnmklgpnhaljblibafclkinjpahlcopf");

/// Chromium extension ids allowed to talk to the host: the release id when
/// there is one, then the dev id in debug or `dev-extension-id` builds.
#[must_use]
pub fn chromium_ids() -> Vec<&'static str> {
    ids_for(CHROMIUM_RELEASE_ID, cfg!(any(debug_assertions, feature = "dev-extension-id")))
}

/// The id list for a release id and a dev-id switch; split out so both
/// build kinds can be tested from one (debug) test build, because
/// `umay-app`'s dev-dependencies cannot be compiled in release mode.
fn ids_for(release: Option<&'static str>, allow_dev: bool) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = release.into_iter().collect();
    if allow_dev {
        ids.push(CHROMIUM_DEV_ID);
    }
    ids
}

/// Firefox add-on ids allowed to talk to the host.
pub const FIREFOX_IDS: &[&str] = &["{00a20166-701a-4a32-8558-067bea4cf43a}"];

/// Base64 DER `SubjectPublicKeyInfo` of the development key; the extension
/// manifest `key` pins the id [`CHROMIUM_DEV_ID`] to it. Public half
/// only: the private key lives outside the repository.
pub const CHROMIUM_DEV_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx/SAhM49aRFM65Cz/JwBBkwLAAe0N5UCl4yvgdKIdt0d1ArERdUAj9ef+33VbO7TFG7GLRBtFvzU4fi4nKLRN4D/73mF8JMpSS0DB9DoTBtkY5LqypfXc+qLo/bQ+V3PahStLeAggaJ6CmyTNY8fVfa0q3t7KYZjDP0nE7pLoOZkY527Wz5eFBTh1qQ2MINsY5sIT5VRH2vlat+dJhAvb1DlPJjnuzGFHFGT5tB99fri4NIv9Ca6uAaDpj5gW2s3ztFALSWM2p/7g4joH3Ms6a1WawJE9hwECeBIVh+zjsskFuWfjD8LOQOc9C/miwJtrRQN/tJ+zPrOei7E45PBJQIDAQAB";

/// Firefox manifest file names: [`manifest::MANIFEST_FILE`] on Linux and
/// macOS, [`manifest::WINDOWS_FIREFOX_FILE`] on Windows (next to the
/// Chromium one). The add-on id, not the name, is what identifies the caller.
const FIREFOX_MANIFEST_NAMES: [&str; 2] = [manifest::MANIFEST_FILE, manifest::WINDOWS_FIREFOX_FILE];
const CHROMIUM_SCHEME: &str = "chrome-extension://";

/// Which browser family launched the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    /// Chrome, Chromium, Edge, Brave and other Chromium derivatives.
    Chromium,
    /// Firefox.
    Firefox,
}

/// Who launched the host, as the browser stated in the process arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Browser family.
    pub browser: Browser,
    /// `chrome-extension://<id>/` or the Firefox add-on id.
    pub origin: String,
}

/// Recognises a browser launch: Chromium `[exe, "chrome-extension://<id>/",
/// ("--parent-window=<n>")?]`, Firefox `[exe, <path ending in
/// "app.umay.host.json" (Windows: "app.umay.host.firefox.json")>, <add-on
/// id>]`. Only compiled-in ids are accepted.
#[must_use]
pub fn caller_from_args(args: &[OsString]) -> Option<Caller> {
    match args {
        [_, origin] => chromium(origin),
        [_, origin, parent] if is_parent_window(parent) => chromium(origin),
        _ => None,
    }
    .or_else(|| firefox(args))
}

fn is_parent_window(arg: &OsString) -> bool {
    arg.to_str()
        .and_then(|a| a.strip_prefix("--parent-window="))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn chromium(origin: &OsString) -> Option<Caller> {
    let origin = origin.to_str()?;
    let id = origin.strip_prefix(CHROMIUM_SCHEME)?.strip_suffix('/')?;
    chromium_ids().contains(&id).then(|| Caller { browser: Browser::Chromium, origin: origin.to_owned() })
}

fn firefox(args: &[OsString]) -> Option<Caller> {
    let [_, manifest, id] = args else { return None };
    let name = Path::new(manifest).file_name()?;
    if !FIREFOX_MANIFEST_NAMES.iter().any(|n| name == *n) {
        return None;
    }
    let id = id.to_str()?;
    FIREFOX_IDS.contains(&id).then(|| Caller { browser: Browser::Firefox, origin: id.to_owned() })
}

/// Chromium extension id of a DER `SubjectPublicKeyInfo`: SHA-256, first 16
/// bytes, each nibble 0–15 mapped to `a`–`p`.
#[must_use]
pub fn chromium_id_from_public_key(der: &[u8]) -> String {
    Sha256::digest(der).iter().take(16).flat_map(|b| [b >> 4, b & 0x0f]).map(|n| char::from(b'a' + n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::msg::b64_decode;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    fn origin() -> String {
        format!("chrome-extension://{CHROMIUM_DEV_ID}/")
    }

    /// Debug test builds accept the dev id. That a plain release build
    /// refuses it is checked on the real binary by
    /// `scripts/release/check-dev-id-refused.sh` (this crate's tests cannot be
    /// built in release mode).
    #[cfg(any(debug_assertions, feature = "dev-extension-id"))]
    #[test]
    fn dev_id_accepted_in_dev_builds() {
        assert!(chromium_ids().contains(&CHROMIUM_DEV_ID));
        assert!(caller_from_args(&args(&["umay", &origin()])).is_some());
    }

    #[test]
    fn ids_for_each_build_kind() {
        let store = "p".repeat(32).leak();
        assert_eq!(ids_for(None, true), [CHROMIUM_DEV_ID]);
        assert!(ids_for(None, false).is_empty());
        assert_eq!(ids_for(Some(store), false), [&*store]);
        assert_eq!(ids_for(Some(store), true), [&*store, CHROMIUM_DEV_ID]);
    }

    #[test]
    fn release_id_is_listed_when_set() {
        let ids = chromium_ids();
        match CHROMIUM_RELEASE_ID {
            Some(id) => assert_eq!(ids.first(), Some(&id)),
            None => assert!(!ids.iter().any(|i| *i != CHROMIUM_DEV_ID)),
        }
    }

    #[test]
    fn ids_are_well_formed() {
        for id in chromium_ids().into_iter().chain([CHROMIUM_DEV_ID]).chain(CHROMIUM_RELEASE_ID) {
            assert_eq!(id.len(), 32);
            assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        }
        assert_eq!(FIREFOX_IDS, ["{00a20166-701a-4a32-8558-067bea4cf43a}"]);
    }

    #[test]
    fn chromium_id_matches_key() {
        let der = b64_decode(CHROMIUM_DEV_PUBLIC_KEY).unwrap();
        assert_eq!(chromium_id_from_public_key(&der), CHROMIUM_DEV_ID);
    }

    #[test]
    fn chromium_id_known_vector() {
        // Dev key DER, SHA-256 computed independently with
        // `openssl rsa -pubout -outform DER | sha256sum`:
        // 0b9f107c0b506be477acc4c88748cace...; nibbles 0b9f107c... map
        // 0->a b->l 9->j f->p 1->b 0->a 7->h c->m 0->a b->l ... = aljpbahmal...
        let der = b64_decode(CHROMIUM_DEV_PUBLIC_KEY).unwrap();
        assert!(chromium_id_from_public_key(&der).starts_with("aljpbahmal"));
        // Empty input: SHA-256("") starts e3b0c442 98fc1c14 9afbf4c8 996fb924
        // (e->o 3->d b->l 0->a c->m 4->e 4->e 2->c ...).
        assert_eq!(chromium_id_from_public_key(b""), "odlameecjipmbmbejkplpemijjgpljce");
    }

    #[test]
    fn caller_from_args_chromium() {
        let o = origin();
        let c = caller_from_args(&args(&["umay", &o])).unwrap();
        assert_eq!(c, Caller { browser: Browser::Chromium, origin: o.clone() });
        let c = caller_from_args(&args(&["umay", &o, "--parent-window=123"])).unwrap();
        assert_eq!(c.origin, o);
        assert!(caller_from_args(&args(&["umay", &o, "--parent-window="])).is_none());
        assert!(caller_from_args(&args(&["umay", &o, "--parent-window=1x"])).is_none());
        assert!(caller_from_args(&args(&["umay", &o, "--other"])).is_none());
    }

    #[test]
    fn caller_from_args_firefox() {
        let id = FIREFOX_IDS[0];
        let c = caller_from_args(&args(&["umay", "/home/u/.mozilla/native-messaging-hosts/app.umay.host.json", id]))
            .unwrap();
        assert_eq!(c, Caller { browser: Browser::Firefox, origin: id.to_owned() });
        // Windows keeps both manifests in one directory under distinct names.
        let c = caller_from_args(&args(&["umay", "/c/U/native-messaging/app.umay.host.firefox.json", id]));
        assert_eq!(c.unwrap().origin, id);
        assert!(caller_from_args(&args(&["umay", "/x/app.umay.host.chromium.json", id])).is_none());
        assert!(caller_from_args(&args(&["umay", "/x/other.json", id])).is_none());
        assert!(caller_from_args(&args(&["umay", "/x/app.umay.host.json", "{other}"])).is_none());
    }

    #[test]
    fn caller_from_args_rejects_unknown_and_extra() {
        let o = origin();
        let other = format!("chrome-extension://{}/", "a".repeat(32));
        assert!(caller_from_args(&args(&["umay", &other])).is_none());
        assert!(caller_from_args(&args(&["umay", o.trim_end_matches('/')])).is_none());
        assert!(caller_from_args(&args(&["umay", &format!("{o}x")])).is_none());
        assert!(caller_from_args(&args(&["umay", &o, "--parent-window=1", "extra"])).is_none());
        assert!(caller_from_args(&args(&["umay"])).is_none());
        assert!(caller_from_args(&args(&[])).is_none());
        // A Firefox id in Chromium form, and a Chromium id in Firefox position.
        assert!(caller_from_args(&args(&["umay", &format!("chrome-extension://{}/", FIREFOX_IDS[0])])).is_none());
        assert!(caller_from_args(&args(&["umay", "/x/app.umay.host.json", CHROMIUM_DEV_ID])).is_none());
    }
}
