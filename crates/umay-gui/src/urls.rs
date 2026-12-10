//! Which stored login URLs the app may open in the system browser.
//!
//! The web view never navigates to a stored URL itself: the frontend asks the
//! backend, which re-validates the URL with [`openable_url`] and hands it to
//! `umay_sys::open::open_url`. A stored URL is untrusted text (it may come
//! from an import), so only plain `http`/`https` URLs with a host and without
//! user info are opened.

use serde::Serialize;

/// Longest URL (serialized) the app opens, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// Whether `text` starts with a URL scheme and `://`
/// (`^[A-Za-z][A-Za-z0-9+.-]*://`). A `://` later in the text (e.g. in a
/// query parameter) does not count.
fn has_scheme(text: &str) -> bool {
    let Some((scheme, _)) = text.split_once("://") else { return false };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// The stored text parsed as a URL: trimmed, and taken as a host name
/// (`https://` prepended) unless it starts with a scheme. Text with a
/// backslash is refused: WHATWG parsing turns it into a path separator, so
/// the host a user reads would not be the host opened.
fn parse(stored: &str) -> Option<tauri::Url> {
    let text = stored.trim();
    if text.contains('\\') {
        return None;
    }
    if has_scheme(text) { tauri::Url::parse(text) } else { tauri::Url::parse(&format!("https://{text}")) }.ok()
}

/// The URL to open for the stored text `stored`, or `None` if it must not be
/// opened. Text that does not start with a scheme is taken as a host name
/// (`example.com` becomes `https://example.com/`).
#[must_use]
pub fn openable_url(stored: &str) -> Option<tauri::Url> {
    let url = parse(stored)?;
    let ok = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX_URL_LEN;
    ok.then_some(url)
}

/// What the frontend shows for a stored URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlInfo {
    /// The stored text, as stored.
    pub text: String,
    /// The host of the openable URL, if any.
    pub host: Option<String>,
    /// Whether [`openable_url`] accepts it.
    pub openable: bool,
    /// Whether a host label of the parsed URL (openable or not) is punycode
    /// (`xn--`), which can hide a look-alike domain: the frontend warns.
    pub punycode: bool,
}

/// Builds the [`UrlInfo`] for the stored text `stored`.
#[must_use]
pub fn url_info(stored: &str) -> UrlInfo {
    let url = openable_url(stored);
    let host = url.as_ref().and_then(|u| u.host_str()).map(str::to_owned);
    // From the parsed host even when the URL is not openable: the warning
    // still matters when the user reads or copies it.
    let punycode = parse(stored).is_some_and(|u| {
        u.host_str()
            .is_some_and(|h| h.split('.').any(|label| label.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--"))))
    });
    UrlInfo { text: stored.to_owned(), host, openable: url.is_some(), punycode }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn openable_url_rules() {
        assert_eq!(openable_url("https://example.com/a").unwrap().as_str(), "https://example.com/a");
        assert_eq!(openable_url("example.com").unwrap().as_str(), "https://example.com/");
        assert_eq!(openable_url("  example.com  ").unwrap().as_str(), "https://example.com/");
        assert_eq!(openable_url("http://x.test").unwrap().as_str(), "http://x.test/");
        let long = format!("https://example.com/{}", "a".repeat(3000));
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,x",
            "ftp://x",
            "https://user@bank.example",
            "https://:pw@x",
            "https://",
            "",
            "   ",
            long.as_str(),
        ] {
            assert!(openable_url(bad).is_none(), "{bad}");
        }
        // Exactly at the limit is fine, one byte over is not.
        let base = "https://example.com/";
        let at = format!("{base}{}", "a".repeat(MAX_URL_LEN - base.len()));
        assert!(openable_url(&at).is_some());
        assert!(openable_url(&format!("{at}a")).is_none());

        let puny = url_info("https://xn--pple-43d.com");
        assert_eq!(
            puny,
            UrlInfo {
                text: "https://xn--pple-43d.com".into(),
                host: Some("xn--pple-43d.com".into()),
                openable: true,
                punycode: true,
            }
        );
        // Unicode hosts are serialized as punycode, so they are flagged too.
        assert!(url_info("https://аpple.com").punycode);
        assert!(url_info("https://sub.xn--pple-43d.com").punycode);
        let plain = url_info("example.com");
        assert_eq!((plain.host.as_deref(), plain.openable, plain.punycode), (Some("example.com"), true, false));
        let bad = url_info("javascript:alert(1)");
        assert_eq!(bad, UrlInfo { text: "javascript:alert(1)".into(), host: None, openable: false, punycode: false });
    }

    #[test]
    fn scheme_detection_is_a_prefix() {
        // A `://` later in the text (a query parameter) is not a scheme.
        assert_eq!(
            openable_url("example.com/login?next=https://x").unwrap().as_str(),
            "https://example.com/login?next=https://x"
        );
        // Scheme and host are case-insensitive; the host is lowercased.
        let upper = openable_url("HTTPS://Example.COM").unwrap();
        assert_eq!(upper.as_str(), "https://example.com/");
        assert_eq!(url_info("HTTPS://Example.COM").host.as_deref(), Some("example.com"));
        // `https:` without `//` is not a scheme here, so it becomes part of
        // the authority (`https://https:example.com`): an invalid port.
        assert!(openable_url("https:example.com").is_none());
        // Backslashes are never opened: in `https:\\evil.com` they would
        // become path separators of host `https`.
        assert!(openable_url("https:\\\\evil.com").is_none());
        assert!(openable_url("https://example.com\\@evil.com").is_none());
        assert!(openable_url("example.com\\evil").is_none());
        // An IPv6 literal is a host like any other.
        let v6 = url_info("https://[::1]/");
        assert_eq!((v6.host.as_deref(), v6.openable, v6.punycode), (Some("[::1]"), true, false));
    }

    #[test]
    fn punycode_is_flagged_even_when_not_openable() {
        let info = url_info("https://user@xn--pple-43d.com");
        assert_eq!(
            info,
            UrlInfo { text: "https://user@xn--pple-43d.com".into(), host: None, openable: false, punycode: true }
        );
        assert!(url_info("ftp://xn--pple-43d.com").punycode);
        assert!(!url_info("ftp://apple.com").punycode);
        // Unparsable: nothing to flag.
        assert!(!url_info("https:xn--pple-43d.com").punycode);
    }

    #[test]
    fn url_info_serializes_camel_case() {
        let v = serde_json::to_value(url_info("example.com")).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"text": "example.com", "host": "example.com", "openable": true, "punycode": false})
        );
    }
}
