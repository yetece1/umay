//! Pairing a browser extension.
//!
//! An extension sends its public key and a label; the agent keeps at most one
//! pending request and derives a 6-digit code from the key and a fresh nonce.
//! The extension shows the code; the user compares it with the one the
//! desktop app or CLI shows and accepts or rejects. Accepting names the code,
//! so a request that replaced the one the user looked at (another key, a new
//! nonce) is refused rather than paired. The extension polls with its key for
//! the outcome.
//!
//! Every time is a monotonic clock value (including suspend) passed in by the
//! caller, so this module is pure and testable. Pending requests and
//! outcomes live [`PAIR_TTL`].

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::proto::PairState;

/// How long a pending request and an outcome are kept.
pub const PAIR_TTL: Duration = Duration::from_secs(120);

/// The 6-digit code for `public_key` and `nonce`:
/// `u32::from_be_bytes(SHA-256(public_key || nonce)[0..4]) % 1_000_000`,
/// zero-padded to 6 digits.
#[must_use]
pub fn code(public_key: &[u8], nonce: &[u8; 16]) -> String {
    let mut h = Sha256::new();
    h.update(public_key);
    h.update(nonce);
    let d = h.finalize();
    format!("{:06}", u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000)
}

struct Pending {
    public_key: Vec<u8>,
    label: String,
    code: String,
    at: Duration,
}

/// Why a confirmation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmError {
    /// No request is pending (none came, or it timed out).
    NothingPending,
    /// The pending request has another code: it was replaced after the user
    /// read the code.
    CodeChanged,
}

/// The pairing state machine: at most one pending request and the outcome of
/// the last decided one.
#[derive(Default)]
pub struct Pairing {
    pending: Option<Pending>,
    outcome: Option<(Vec<u8>, PairState, Duration)>,
}

impl core::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pairing")
            .field("pending", &self.pending.is_some())
            .field("outcome", &self.outcome.as_ref().map(|o| o.1))
            .finish()
    }
}

impl Pairing {
    /// A new pairing request; replaces any pending one. Returns its code.
    pub fn request(&mut self, public_key: Vec<u8>, label: String, nonce: [u8; 16], now: Duration) -> String {
        let code = code(&public_key, &nonce);
        if self.outcome.as_ref().is_some_and(|o| o.0 == public_key) {
            self.outcome = None;
        }
        self.pending = Some(Pending { public_key, label, code: code.clone(), at: now });
        code
    }

    /// How the request for `public_key` stands. An unknown or timed-out key
    /// is [`PairState::Expired`].
    pub fn poll(&mut self, public_key: &[u8], now: Duration) -> PairState {
        self.expire(now);
        if self.pending.as_ref().is_some_and(|p| p.public_key == public_key) {
            return PairState::Pending;
        }
        match &self.outcome {
            Some((key, state, _)) if key == public_key => *state,
            _ => PairState::Expired,
        }
    }

    /// The pending request's (code, label), if any.
    pub fn pending(&mut self, now: Duration) -> Option<(String, String)> {
        self.expire(now);
        self.pending.as_ref().map(|p| (p.code.clone(), p.label.clone()))
    }

    /// The user's answer to the pending request with `code`.
    /// Accept → `Ok(Some((public_key, label)))` for the caller to store, then
    /// [`Pairing::finish`]; reject → `Ok(None)`.
    ///
    /// # Errors
    /// [`ConfirmError::NothingPending`], or [`ConfirmError::CodeChanged`]
    /// (the pending request is left as it is).
    pub fn confirm(
        &mut self,
        code: &str,
        accept: bool,
        now: Duration,
    ) -> Result<Option<(Vec<u8>, String)>, ConfirmError> {
        self.expire(now);
        let Some(p) = &self.pending else {
            return Err(ConfirmError::NothingPending);
        };
        if p.code != code {
            return Err(ConfirmError::CodeChanged);
        }
        let Some(p) = self.pending.take() else {
            return Err(ConfirmError::NothingPending);
        };
        if accept {
            // Still `Pending` for the extension until the caller stored the
            // key and called `finish`.
            self.outcome = Some((p.public_key.clone(), PairState::Pending, now));
            Ok(Some((p.public_key, p.label)))
        } else {
            self.outcome = Some((p.public_key, PairState::Rejected, now));
            Ok(None)
        }
    }

    /// Records the final outcome for `public_key`: `Paired { id }` after the
    /// key was stored, `Rejected` if storing it failed.
    pub fn finish(&mut self, public_key: Vec<u8>, state: PairState, now: Duration) {
        self.outcome = Some((public_key, state, now));
    }

    /// Drops a pending request and an outcome older than [`PAIR_TTL`].
    fn expire(&mut self, now: Duration) {
        if self.pending.as_ref().is_some_and(|p| now.saturating_sub(p.at) > PAIR_TTL) {
            self.pending = None;
        }
        if self.outcome.as_ref().is_some_and(|o| now.saturating_sub(o.2) > PAIR_TTL) {
            self.outcome = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const T0: Duration = Duration::from_secs(1_000);

    fn key(b: u8) -> Vec<u8> {
        vec![b; 65]
    }

    #[test]
    fn code_is_six_digits_and_stable() {
        // SHA-256(0x04 * 65 || 0x00 * 16)[0..4] computed independently below.
        let pk = key(4);
        let nonce = [0u8; 16];
        let c = code(&pk, &nonce);
        assert_eq!(c.len(), 6);
        assert!(c.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(c, code(&pk, &nonce));
        let mut input = pk.clone();
        input.extend_from_slice(&nonce);
        let h = Sha256::digest(&input);
        let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
        assert_eq!(c, format!("{n:06}"));
        assert_ne!(c, code(&pk, &[1u8; 16]));
        // Leading zeros are kept: search a nonce whose code starts with 0.
        let small =
            (0u8..=255).map(|b| code(&pk, &[b; 16])).find(|c| c.starts_with('0')).expect("some code starts with 0");
        assert_eq!(small.len(), 6);
    }

    #[test]
    fn code_fixed_vector() {
        // Pinned so the extension's implementation can be checked against it.
        // Computed independently (Python hashlib).
        assert_eq!(code(&key(4), &[0u8; 16]), "783939");
        assert_eq!(code(&[], &[0u8; 16]), "402239");
        assert_eq!(code(&key(4), &[3u8; 16]), code_reference(&key(4), &[3u8; 16]));
    }

    fn code_reference(pk: &[u8], nonce: &[u8; 16]) -> String {
        let mut h = Sha256::new();
        h.update(pk);
        h.update(nonce);
        let d = h.finalize();
        format!("{:06}", u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000)
    }

    #[test]
    fn request_is_pending() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "Firefox".into(), [7; 16], T0);
        assert_eq!(c, code(&key(1), &[7; 16]));
        assert_eq!(p.poll(&key(1), T0), PairState::Pending);
        assert_eq!(p.pending(T0), Some((c, "Firefox".into())));
        assert_eq!(p.poll(&key(2), T0), PairState::Expired);
    }

    #[test]
    fn new_request_replaces_pending() {
        let mut p = Pairing::default();
        let first = p.request(key(1), "a".into(), [1; 16], T0);
        let second = p.request(key(2), "b".into(), [2; 16], T0);
        assert_eq!(p.poll(&key(1), T0), PairState::Expired);
        assert_eq!(p.poll(&key(2), T0), PairState::Pending);
        assert_eq!(p.pending(T0), Some((second, "b".into())));
        // The first code no longer confirms anything.
        assert_eq!(p.confirm(&first, true, T0), Err(ConfirmError::CodeChanged));
    }

    #[test]
    fn pending_expires_after_ttl() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        assert!(p.pending(T0 + Duration::from_secs(119)).is_some());
        let later = T0 + Duration::from_secs(121);
        assert_eq!(p.pending(later), None);
        assert_eq!(p.poll(&key(1), later), PairState::Expired);
        assert_eq!(p.confirm(&c, true, later), Err(ConfirmError::NothingPending));
    }

    #[test]
    fn confirm_checks_code() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        let wrong = if c == "000000" { "000001" } else { "000000" };
        assert_eq!(p.confirm(wrong, true, T0), Err(ConfirmError::CodeChanged));
        assert_eq!(p.confirm(wrong, false, T0), Err(ConfirmError::CodeChanged));
        assert_eq!(p.pending(T0), Some((c, "a".into())));
        assert_eq!(p.poll(&key(1), T0), PairState::Pending);
    }

    #[test]
    fn confirm_without_request() {
        let mut p = Pairing::default();
        assert_eq!(p.confirm("123456", true, T0), Err(ConfirmError::NothingPending));
    }

    #[test]
    fn reject_then_poll() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        assert_eq!(p.confirm(&c, false, T0), Ok(None));
        assert_eq!(p.pending(T0), None);
        assert_eq!(p.poll(&key(1), T0), PairState::Rejected);
        assert_eq!(p.poll(&key(2), T0), PairState::Expired);
        assert_eq!(p.confirm(&c, true, T0), Err(ConfirmError::NothingPending));
    }

    #[test]
    fn accept_then_finish_then_poll() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        assert_eq!(p.confirm(&c, true, T0), Ok(Some((key(1), "a".into()))));
        assert_eq!(p.pending(T0), None);
        // Being stored: still pending for the extension.
        assert_eq!(p.poll(&key(1), T0), PairState::Pending);
        p.finish(key(1), PairState::Paired { id: [9; 16] }, T0);
        assert_eq!(p.poll(&key(1), T0), PairState::Paired { id: [9; 16] });
        // Polling again gives the same answer.
        assert_eq!(p.poll(&key(1), T0), PairState::Paired { id: [9; 16] });
    }

    #[test]
    fn accept_then_failed_store_is_rejected() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        p.confirm(&c, true, T0).unwrap();
        p.finish(key(1), PairState::Rejected, T0);
        assert_eq!(p.poll(&key(1), T0), PairState::Rejected);
    }

    #[test]
    fn outcome_expires() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        p.confirm(&c, true, T0).unwrap();
        let done = T0 + Duration::from_secs(100);
        p.finish(key(1), PairState::Paired { id: [9; 16] }, done);
        // TTL counts from the outcome, not the request.
        assert_eq!(p.poll(&key(1), done + Duration::from_secs(119)), PairState::Paired { id: [9; 16] });
        assert_eq!(p.poll(&key(1), done + Duration::from_secs(121)), PairState::Expired);
    }

    #[test]
    fn new_request_after_outcome_is_pending() {
        let mut p = Pairing::default();
        let c = p.request(key(1), "a".into(), [1; 16], T0);
        p.confirm(&c, false, T0).unwrap();
        p.request(key(1), "a".into(), [2; 16], T0);
        assert_eq!(p.poll(&key(1), T0), PairState::Pending);
    }

    #[test]
    fn debug_shows_no_key_or_code() {
        let mut p = Pairing::default();
        let c = p.request(key(0xAB), "secret-label".into(), [1; 16], T0);
        let d = format!("{p:?}");
        assert!(!d.contains(&c) && !d.contains("171") && !d.contains("secret-label"), "{d}");
    }
}
