//! The real transport: HTTPS to `api.pwnedpasswords.com` with `ureq` and
//! `rustls` (bundled webpki roots, `ring` provider).

use std::time::Duration;

use crate::{MAX_BODY, NetError, RANGE_URL, RangeResponse, Transport};

/// Have I Been Pwned client.
pub struct Hibp {
    agent: ureq::Agent,
}

impl Default for Hibp {
    fn default() -> Self {
        Self::new()
    }
}

impl Hibp {
    /// A client with a 15 s overall timeout, HTTPS only, no redirects and a
    /// generic User-Agent (the API requires one; it says nothing about the user).
    /// Proxies from `HTTPS_PROXY`/`ALL_PROXY` are honoured; TLS still ends at
    /// HIBP, so the proxy sees only the host name.
    #[must_use]
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(15)))
            .user_agent("Umay-password-manager")
            .build()
            .new_agent();
        Self { agent }
    }
}

impl core::fmt::Debug for Hibp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hibp")
    }
}

fn describe(e: &ureq::Error) -> NetError {
    // ureq errors may contain the URL, which contains the prefix: describe
    // the kind only.
    NetError(match e {
        ureq::Error::Timeout(_) => "the request timed out".into(),
        ureq::Error::HostNotFound => "the server could not be found (offline?)".into(),
        ureq::Error::ConnectionFailed => "could not connect (offline?)".into(),
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => {
            "the TLS connection failed (certificate or proxy problem)".into()
        }
        ureq::Error::BodyExceedsLimit(_) => "the response was too large".into(),
        _ => "the request failed".into(),
    })
}

impl Transport for Hibp {
    fn range(&self, prefix: &str) -> Result<RangeResponse, NetError> {
        if prefix.len() != 5 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetError("invalid prefix".into()));
        }
        let mut resp = self
            .agent
            .get(&format!("{RANGE_URL}{prefix}"))
            .header("Add-Padding", "true")
            .call()
            .map_err(|e| describe(&e))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(NetError(format!("the server answered HTTP {status}")));
        }
        let date = resp.headers().get("date").and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = resp.body_mut().with_config().limit(MAX_BODY).read_to_string().map_err(|e| describe(&e))?;
        Ok(RangeResponse { body, date })
    }
}
