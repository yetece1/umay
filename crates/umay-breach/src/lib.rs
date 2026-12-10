//! Breach check against Have I Been Pwned's Pwned Passwords range API
//! (k-anonymity), `THREAT_MODEL.md` §8.9.
//!
//! - Only the first 5 hex characters of the password's SHA-1 leave the
//!   device (B1); the suffix is compared locally.
//! - Every request asks for padding (`Add-Padding: true`), so the response
//!   size does not reveal the bucket (B2).
//! - HTTPS only, with bundled webpki roots and no redirects (B3). Any
//!   failure or unexpected response is [`Status::Unknown`], never "safe".
//! - This is the only Umay crate with network code (B4, enforced by
//!   `cargo deny`), and it only runs when the user asks.
//!
//! SHA-1 is used because the API is defined over it, not as a security hash.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

mod http;

pub use crate::http::Hibp;

/// Range API endpoint (the prefix is appended).
pub const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
/// Largest accepted response body. Padded responses are around 30-40 KiB.
pub const MAX_BODY: u64 = 4 << 20;

/// The result for one password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Seen in breaches this many times.
    Breached {
        /// Occurrences in the HIBP corpus.
        count: u64,
    },
    /// Not in the corpus (as of the response).
    NotFound,
    /// The check failed; the reason has no secret data. Never read as "safe".
    Unknown(String),
}

/// A transport failure. The message never contains the prefix or password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError(pub String);

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NetError {}

/// One range response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeResponse {
    /// Body: `SUFFIX:COUNT` lines.
    pub body: String,
    /// The `Date` response header, if any.
    pub date: Option<String>,
}

/// How range requests are made. [`Hibp`] is the real one; tests use fakes.
pub trait Transport {
    /// Fetches the range for a 5-character upper-case hex `prefix`.
    ///
    /// # Errors
    /// [`NetError`] on any failure.
    fn range(&self, prefix: &str) -> Result<RangeResponse, NetError>;
}

/// SHA-1 of `password` as upper-case hex, split into the 5-character prefix
/// (sent) and the 35-character suffix (kept).
#[must_use]
pub fn split_hash(password: &str) -> (String, Zeroizing<String>) {
    let mut digest = [0u8; 20];
    digest.copy_from_slice(&Sha1::digest(password.as_bytes()));
    let digest = Zeroizing::new(digest);
    let mut hex = Zeroizing::new(String::with_capacity(40));
    for b in digest.iter() {
        let _ = write!(hex, "{b:02X}");
    }
    let prefix = hex.get(..5).unwrap_or_default().to_owned();
    let suffix = Zeroizing::new(hex.get(5..).unwrap_or_default().to_owned());
    (prefix, suffix)
}

/// Finds `suffix` in a range body. Malformed bodies are `Unknown`.
#[must_use]
pub fn find_in_range(body: &str, suffix: &str) -> Status {
    let mut lines = 0usize;
    let mut found = None;
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((s, c)) = line.split_once(':') else { return Status::Unknown("unexpected response".into()) };
        if s.len() != 35 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Status::Unknown("unexpected response".into());
        }
        let Ok(count) = c.trim().parse::<u64>() else { return Status::Unknown("unexpected response".into()) };
        lines += 1;
        // Keep scanning the whole body: the work does not depend on the result.
        if found.is_none() && s.eq_ignore_ascii_case(suffix) {
            found = Some(count);
        }
    }
    if lines == 0 {
        // A real (padded) response is never empty.
        return Status::Unknown("empty response".into());
    }
    match found {
        // Padding entries have count 0.
        Some(c) if c > 0 => Status::Breached { count: c },
        _ => Status::NotFound,
    }
}

/// Checks one password.
pub fn check(t: &dyn Transport, password: &str) -> Status {
    check_many(t, &[password]).pop().unwrap_or(Status::Unknown("no result".into()))
}

/// Checks several passwords, one request per distinct prefix.
pub fn check_many(t: &dyn Transport, passwords: &[&str]) -> Vec<Status> {
    let mut cache: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    passwords
        .iter()
        .map(|pw| {
            let (prefix, suffix) = split_hash(pw);
            let body = cache.entry(prefix.clone()).or_insert_with(|| t.range(&prefix).map(|r| r.body).map_err(|e| e.0));
            match body {
                Ok(b) => find_in_range(b, &suffix),
                Err(e) => Status::Unknown(e.clone()),
            }
        })
        .collect()
}

/// Parses an HTTP `Date` header (IMF-fixdate, RFC 9110 §5.6.7:
/// `Sun, 06 Nov 1994 08:49:37 GMT`) to unix seconds.
#[must_use]
#[allow(clippy::many_single_char_names)] // date fields
pub fn parse_http_date(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() != 29 || !s.ends_with(" GMT") {
        return None;
    }
    let p: Vec<&str> = s.get(5..25)?.split(' ').collect();
    let [day, mon, year, time] = p.as_slice() else { return None };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|m| m == mon)?;
    let num = |x: &str| -> Option<i64> { x.bytes().all(|b| b.is_ascii_digit()).then(|| x.parse().ok()).flatten() };
    let (d, y) = (num(day)?, num(year)?);
    let mut t = time.split(':');
    let (h, mi, sec) = (num(t.next()?)?, num(t.next()?)?, num(t.next()?)?);
    if t.next().is_some() || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let m = i64::try_from(month).ok()? + 1;
    // days_from_civil (Howard Hinnant).
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// "password" → SHA-1 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
    #[test]
    fn split_matches_known_sha1() {
        let (p, s) = split_hash("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(s.as_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(split_hash("").0, "DA39A");
    }

    struct Fake {
        body: Result<String, String>,
        asked: RefCell<Vec<String>>,
    }

    impl Transport for Fake {
        fn range(&self, prefix: &str) -> Result<RangeResponse, NetError> {
            self.asked.borrow_mut().push(prefix.to_owned());
            self.body.clone().map(|body| RangeResponse { body, date: None }).map_err(NetError)
        }
    }

    fn fake(body: &str) -> Fake {
        Fake { body: Ok(body.to_owned()), asked: RefCell::new(Vec::new()) }
    }

    #[test]
    fn found_not_found_and_padding() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n";
        let f = fake(body);
        assert_eq!(check(&f, "password"), Status::Breached { count: 9_659_365 });
        assert_eq!(f.asked.borrow().as_slice(), ["5BAA6"], "only the prefix is sent");
        let pad = fake("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n");
        assert_eq!(check(&pad, "password"), Status::NotFound, "padding entries do not count");
        assert_eq!(check(&fake("0018A45C4D1DEF81644B54AB7F969B88D65:3\n"), "password"), Status::NotFound);
    }

    #[test]
    fn failures_are_unknown_never_safe() {
        for body in ["", "<html>captive portal</html>", "1E4C9B93F3F0682250B6CF8331B7EE68FD8:x", "short:1"] {
            assert!(matches!(check(&fake(body), "password"), Status::Unknown(_)), "{body:?}");
        }
        let down = Fake { body: Err("timeout".into()), asked: RefCell::new(Vec::new()) };
        assert_eq!(check(&down, "password"), Status::Unknown("timeout".into()));
    }

    #[test]
    fn one_request_per_prefix() {
        let f = fake("0018A45C4D1DEF81644B54AB7F969B88D65:1\n");
        let r = check_many(&f, &["password", "password", "other"]);
        assert_eq!(r.len(), 3);
        assert_eq!(f.asked.borrow().len(), 2);
    }

    #[test]
    fn http_dates() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(1_700_000_000));
        for bad in [
            "",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
    }
}
