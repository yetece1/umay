//! URL matching: decides which stored login URLs a browser page may use.
//!
//! Only `http` and `https` pages match. Hosts are compared in their ASCII
//! (IDNA) lower-case form without a trailing dot; IP hosts are compared
//! exactly and never by registrable domain. Errors and `Debug` output never
//! contain URL text.

use core::fmt;

use umay_vault::model::{UrlEntry, UrlMatch};
use url::{Host, Url};

/// Longest page or stored URL (bytes) that is considered at all.
pub const MAX_PAGE_URL: usize = 8 * 1024;

/// Version of the compiled-in public suffix list crate (`psl`). A test checks
/// it against `Cargo.lock`.
pub const PSL_VERSION: &str = "2.1.271";

/// Why a URL was refused. Carries no URL text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UrlError {
    /// Longer than [`MAX_PAGE_URL`].
    TooLong,
    /// Not a parseable URL with a host.
    Invalid,
    /// Scheme other than `http` or `https`.
    UnsupportedScheme,
    /// The URL carries a user name or password.
    Userinfo,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "URL too long",
            Self::Invalid => "invalid URL",
            Self::UnsupportedScheme => "unsupported URL scheme",
            Self::Userinfo => "URL contains credentials",
        })
    }
}

impl std::error::Error for UrlError {}

/// A parsed, normalised `http(s)` URL.
#[derive(Clone, PartialEq, Eq)]
pub struct PageUrl {
    https: bool,
    host: String,
    is_ip: bool,
    port: u16,
    path: String,
}

impl fmt::Debug for PageUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PageUrl([REDACTED])")
    }
}

impl PageUrl {
    /// The ASCII host: lower case, IDNA-encoded, no trailing dot.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Whether any label of the host is punycode (`xn--`): the page may be
    /// an IDN look-alike.
    #[must_use]
    pub fn is_punycode(&self) -> bool {
        !self.is_ip && self.host.split('.').any(|l| l.starts_with("xn--"))
    }

    /// Whether the scheme is plain `http`.
    #[must_use]
    pub fn is_http(&self) -> bool {
        !self.https
    }
}

/// Parses a page or stored URL. Rejects userinfo and non-web schemes.
///
/// # Errors
/// See [`UrlError`].
pub fn parse_page(url: &str) -> Result<PageUrl, UrlError> {
    if url.len() > MAX_PAGE_URL {
        return Err(UrlError::TooLong);
    }
    let parsed = Url::parse(url).map_err(|_| UrlError::Invalid)?;
    let https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(UrlError::UnsupportedScheme),
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UrlError::Userinfo);
    }
    let (host, is_ip) = match parsed.host() {
        Some(Host::Domain(d)) => {
            let d = d.strip_suffix('.').unwrap_or(d);
            if d.split('.').any(str::is_empty) {
                return Err(UrlError::Invalid);
            }
            (d.to_ascii_lowercase(), false)
        }
        Some(h @ (Host::Ipv4(_) | Host::Ipv6(_))) => (h.to_string(), true),
        None => return Err(UrlError::Invalid),
    };
    let port = parsed.port_or_known_default().ok_or(UrlError::Invalid)?;
    Ok(PageUrl { https, host, is_ip, port, path: parsed.path().to_owned() })
}

/// How closely a stored URL matched. `Exact` is the strongest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Strength {
    /// Same registrable domain.
    Domain,
    /// Same host.
    Host,
    /// Same scheme, host, port and path.
    Exact,
}

/// The best match of a page against a login.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Matched {
    /// How closely the URL matched.
    pub strength: Strength,
    /// The page is `http` but the stored URL is `https`.
    pub downgrade: bool,
}

/// Whether `t` starts with `^[A-Za-z][A-Za-z0-9+.-]*://`.
fn has_scheme(t: &str) -> bool {
    let Some((scheme, _)) = t.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// Parses a stored URL: trimmed, `https://` assumed when there is no scheme.
fn parse_stored(text: &str) -> Option<PageUrl> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    // `parse_page` applies the length limit, after the prefix is added.
    if has_scheme(t) {
        parse_page(t).ok()
    } else if t.len() > MAX_PAGE_URL {
        None
    } else {
        parse_page(&format!("https://{t}")).ok()
    }
}

fn registrable(host: &str) -> Option<&str> {
    psl::domain_str(host)
}

fn match_one(page: &PageUrl, stored: &PageUrl, mode: UrlMatch) -> Option<Strength> {
    let same_host = page.host == stored.host && page.is_ip == stored.is_ip;
    match mode {
        UrlMatch::Never => None,
        UrlMatch::Host => same_host.then_some(Strength::Host),
        UrlMatch::Exact => {
            (page.https == stored.https && same_host && page.port == stored.port && page.path == stored.path)
                .then_some(Strength::Exact)
        }
        UrlMatch::Etld1 => {
            if page.is_ip || stored.is_ip {
                return same_host.then_some(Strength::Host);
            }
            match (registrable(&page.host), registrable(&stored.host)) {
                (Some(a), Some(b)) => (a == b).then_some(Strength::Domain),
                _ => same_host.then_some(Strength::Host),
            }
        }
    }
}

/// Best match over the login's URL entries; `None` if no entry matches.
/// Preference: no scheme downgrade first, then the stronger match.
#[must_use]
pub fn match_login(page: &PageUrl, entries: &[UrlEntry]) -> Option<Matched> {
    let mut best: Option<Matched> = None;
    for entry in entries {
        let Some(stored) = parse_stored(entry.url.expose()) else {
            continue;
        };
        let mode = entry.match_mode.unwrap_or_default();
        let Some(strength) = match_one(page, &stored, mode) else {
            continue;
        };
        let cand = Matched { strength, downgrade: !page.https && stored.https };
        let better = best.is_none_or(|b| (!cand.downgrade, cand.strength) > (!b.downgrade, b.strength));
        if better {
            best = Some(cand);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    fn entry(url: &str, mode: Option<UrlMatch>) -> UrlEntry {
        UrlEntry { url: url.into(), match_mode: mode, extra: BTreeMap::new() }
    }

    type Want = Option<(Strength, bool)>;

    fn run(page: &str, stored: &str, mode: UrlMatch) -> Want {
        let p = parse_page(page).expect("page parses");
        match_login(&p, &[entry(stored, Some(mode))]).map(|m| (m.strength, m.downgrade))
    }

    #[test]
    fn page_url_forms() {
        use Strength::{Domain, Exact, Host};
        use UrlMatch::{Etld1, Never};
        let t = UrlMatch::Host;
        let ex = UrlMatch::Exact;
        let cases: Vec<(&str, &str, UrlMatch, Want)> = vec![
            ("https://GitHub.com./login", "github.com", Etld1, Some((Domain, false))),
            ("https://gist.github.com", "https://github.com", Etld1, Some((Domain, false))),
            ("https://gist.github.com", "https://github.com", t, None),
            ("https://a.github.io", "https://b.github.io", Etld1, None),
            ("https://bbc.co.uk", "https://news.bbc.co.uk", Etld1, Some((Domain, false))),
            ("https://co.uk", "https://co.uk", Etld1, Some((Host, false))),
            ("https://evil.co.uk", "https://co.uk", Etld1, None),
            ("http://localhost:8080", "http://localhost:3000", Etld1, Some((Host, false))),
            ("https://192.168.1.10", "https://192.168.1.10:8443", t, Some((Host, false))),
            ("https://192.168.1.10", "https://192.168.1.10:8443", Etld1, Some((Host, false))),
            ("https://10.0.0.1", "https://10.0.0.2", Etld1, None),
            ("https://10.0.0.1", "https://10.0.0.2", t, None),
            ("https://[::1]/x", "https://[::1]", t, Some((Host, false))),
            ("https://bücher.de", "https://xn--bcher-kva.de", Etld1, Some((Domain, false))),
            ("http://github.com", "https://github.com", Etld1, Some((Domain, true))),
            ("https://github.com", "http://github.com", Etld1, Some((Domain, false))),
            ("https://x.com/a?q=1#f", "https://x.com/a", ex, Some((Exact, false))),
            ("https://x.com/a?q=1#f", "https://x.com/b", ex, None),
            ("https://x.com/a", "https://x.com:444/a", ex, None),
            ("https://x.com/a", "http://x.com/a", ex, None),
            ("https://x.com:443/a", "https://x.com/a", ex, Some((Exact, false))),
            ("http://x.com:80", "http://x.com", t, Some((Host, false))),
            ("https://github.com", "https://github.com", Never, None),
        ];
        for (page, stored, mode, want) in cases {
            assert_eq!(run(page, stored, mode), want, "{page} vs {stored} {mode:?}");
        }
        assert!(parse_page("https://bücher.de").unwrap().is_punycode());
        assert!(!parse_page("https://github.com").unwrap().is_punycode());
        assert!(!parse_page("https://10.0.0.1").unwrap().is_punycode());
        assert!(parse_page("http://x.com").unwrap().is_http());
        assert!(!parse_page("https://x.com").unwrap().is_http());
        assert_eq!(parse_page("https://GitHub.com./a").unwrap().host(), "github.com");
    }

    #[test]
    fn page_url_errors() {
        for u in ["about:blank", "chrome://settings", "file:///etc/passwd", "javascript:alert(1)"] {
            assert_eq!(parse_page(u).unwrap_err(), UrlError::UnsupportedScheme, "{u}");
        }
        assert_eq!(parse_page("https://u:p@x.com").unwrap_err(), UrlError::Userinfo);
        assert_eq!(parse_page("https://u@x.com").unwrap_err(), UrlError::Userinfo);
        let long = format!("https://x.com/{}", "a".repeat(MAX_PAGE_URL));
        assert_eq!(parse_page(&long).unwrap_err(), UrlError::TooLong);
        assert_eq!(parse_page("https://").unwrap_err(), UrlError::Invalid);
        assert_eq!(parse_page("https://.").unwrap_err(), UrlError::Invalid);
        assert_eq!(parse_page("").unwrap_err(), UrlError::Invalid);
        // Errors and Debug never echo the URL.
        let dbg = format!("{:?}", parse_page("https://secret-host.example/x").unwrap());
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn stored_url_forms() {
        let page = parse_page("https://github.com").unwrap();
        let junk = [
            entry("android://com.x", None),
            entry("https://u:p@evil.com", None),
            entry("", None),
            entry("   ", None),
            entry(&"x".repeat(100_000), None),
        ];
        assert_eq!(match_login(&page, &junk), None);
        let mut all = vec![entry("  github.com  ", None)];
        all.extend(junk);
        assert_eq!(match_login(&page, &all), Some(Matched { strength: Strength::Domain, downgrade: false }));
        // Stored URL with credentials never matches, even by host.
        let p2 = parse_page("https://evil.com").unwrap();
        assert_eq!(match_login(&p2, &all), None);
    }

    #[test]
    fn best_entry_wins() {
        let page = parse_page("http://github.com").unwrap();
        let entries =
            [entry("http://github.com", Some(UrlMatch::Host)), entry("https://github.com", Some(UrlMatch::Etld1))];
        assert_eq!(match_login(&page, &entries), Some(Matched { strength: Strength::Host, downgrade: false }));
        // Without the http entry only the downgrading match remains.
        assert_eq!(match_login(&page, &entries[1..]), Some(Matched { strength: Strength::Domain, downgrade: true }));
        // Same downgrade state: stronger wins.
        let page = parse_page("https://github.com/a").unwrap();
        let entries =
            [entry("https://github.com", Some(UrlMatch::Etld1)), entry("https://github.com/a", Some(UrlMatch::Exact))];
        assert_eq!(match_login(&page, &entries).map(|m| m.strength), Some(Strength::Exact));
    }

    #[test]
    fn default_mode_is_etld1() {
        let page = parse_page("https://www.github.com").unwrap();
        assert_eq!(match_login(&page, &[entry("github.com", None)]).map(|m| m.strength), Some(Strength::Domain));
    }

    #[test]
    fn ip_hosts_never_match_by_domain() {
        use UrlMatch::{Etld1, Host as H};
        for (page, stored, mode, want) in [
            ("https://10.0.0.1", "https://192.168.0.1", Etld1, None),
            ("https://10.0.0.1", "https://10.0.0.1", Etld1, Some((Strength::Host, false))),
            ("https://[::1]", "https://[::2]", Etld1, None),
            ("https://[::1]", "https://[::2]", H, None),
            ("https://[::1]", "https://[::1]", Etld1, Some((Strength::Host, false))),
        ] {
            assert_eq!(run(page, stored, mode), want, "{page} vs {stored}");
        }
    }

    #[test]
    fn empty_labels_are_invalid() {
        for u in ["https://a..com", "https://.github.com", "https://a.com..", "https://..", "https://a.b..c.d/x"] {
            assert_eq!(parse_page(u).unwrap_err(), UrlError::Invalid, "{u}");
        }
        assert!(parse_page("https://github.com.").is_ok());
        let page = parse_page("https://a.com").unwrap();
        for stored in ["a..com", ".a.com", "a.com..", "https://a..com"] {
            assert_eq!(match_login(&page, &[entry(stored, None)]), None, "{stored}");
        }
    }

    #[test]
    fn stored_scheme_detection() {
        use Strength::Domain;
        assert_eq!(
            run("https://github.com", "github.com/login?next=https://x", UrlMatch::Etld1),
            Some((Domain, false))
        );
        assert_eq!(run("https://github.com", "1http://github.com", UrlMatch::Etld1), None);
        assert_eq!(run("https://github.com", "HTTPS://github.com", UrlMatch::Etld1), Some((Domain, false)));
        // Over the limit once the prefix is added.
        let host = format!("{}.com", "a".repeat(MAX_PAGE_URL - 4 - 8 + 1));
        assert!(host.len() + 8 > MAX_PAGE_URL && host.len() <= MAX_PAGE_URL);
        let page = parse_page("https://github.com").unwrap();
        assert_eq!(match_login(&page, &[entry(&host, None)]), None);
    }

    #[test]
    fn lookalike_hosts_never_match() {
        for page in ["https://github.com.evil.com", "https://evilgithub.com"] {
            for mode in [UrlMatch::Etld1, UrlMatch::Host, UrlMatch::Exact, UrlMatch::Never] {
                assert_eq!(run(page, "github.com", mode), None, "{page} {mode:?}");
            }
        }
        assert_eq!(
            run("https://github.com:8443/a?x", "github.com:8443/a", UrlMatch::Exact),
            Some((Strength::Exact, false))
        );
        assert_eq!(run("https://github.com/a", "github.com:8443/a", UrlMatch::Exact), None);
        assert_eq!(run("https://github.com", "github.com:8443/a", UrlMatch::Host), Some((Strength::Host, false)));
    }

    #[test]
    fn psl_version_matches_lockfile() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).expect("Cargo.lock");
        let mut lines = lock.lines();
        let mut found = None;
        while let Some(l) = lines.next() {
            if l == "name = \"psl\"" {
                found = lines.next().and_then(|v| v.strip_prefix("version = \"")).and_then(|v| v.strip_suffix('"'));
                break;
            }
        }
        assert_eq!(found, Some(PSL_VERSION));
    }

    proptest! {
        #[test]
        fn never_across_domains(a in "[a-z]{1,10}", b in "[a-z]{1,10}", x in "[a-z]{1,10}") {
            prop_assume!(a != b);
            let page = parse_page(&format!("https://{x}.{a}.com")).unwrap();
            for mode in [UrlMatch::Etld1, UrlMatch::Host, UrlMatch::Exact, UrlMatch::Never] {
                let e = entry(&format!("https://{b}.com"), Some(mode));
                prop_assert_eq!(match_login(&page, &[e]), None);
            }
        }

        #[test]
        fn case_and_dot_insensitive(host in "[a-z]{1,10}(\\.[a-z]{1,10}){0,3}") {
            let page = parse_page(&format!("https://{}./p", host.to_uppercase())).unwrap();
            let got = match_login(&page, &[entry(&format!("https://{host}"), Some(UrlMatch::Host))]);
            prop_assert_eq!(got, Some(Matched { strength: Strength::Host, downgrade: false }));
        }
    }
}
