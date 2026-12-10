//! The JSON messages between the extension and the host. The schema has no
//! origin field and no request that confirms a pairing: what a browser
//! message can ask for is exactly what these types can express.

use std::{fmt, io};

use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use umay_agent::extsig::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

use super::frame::MAX_OUT;

/// A request from the extension. Unknown `type`s and fields are rejected.
/// `Debug` shows the variant only (URLs, labels and ids are not logged).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostRequest {
    /// Ask for a pairing; the user confirms it in the app or CLI.
    PairRequest {
        /// Base64 of the extension's public key.
        public_key: String,
        /// Human label shown to the user.
        label: String,
    },
    /// Ask how a pairing request is doing.
    PairPoll {
        /// Base64 of the extension's public key.
        public_key: String,
    },
    /// Ask for a fresh challenge nonce.
    Challenge,
    /// List logins matching a page.
    Matches {
        /// 32 hex digits.
        key_id: String,
        /// Base64 signature over the challenge and request.
        signature: String,
        /// Page URL.
        url: String,
    },
    /// Fetch the credential of one login for filling.
    Fill {
        /// 32 hex digits.
        key_id: String,
        /// Base64 signature.
        signature: String,
        /// Vault id.
        vault_id: String,
        /// Item id.
        item_id: String,
        /// Page URL.
        url: String,
        /// The user accepted filling over plain HTTP.
        allow_http: bool,
    },
    /// Copy one field to the clipboard (never sent to the browser).
    Copy {
        /// 32 hex digits.
        key_id: String,
        /// Base64 signature.
        signature: String,
        /// Vault id.
        vault_id: String,
        /// Item id.
        item_id: String,
        /// Page URL.
        url: String,
        /// The user accepted filling over plain HTTP.
        allow_http: bool,
        /// Which field.
        field: CopyFieldName,
    },
}

impl fmt::Debug for HostRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PairRequest { .. } => f.write_str("PairRequest { .. }"),
            Self::PairPoll { .. } => f.write_str("PairPoll { .. }"),
            Self::Challenge => f.write_str("Challenge"),
            Self::Matches { .. } => f.write_str("Matches { .. }"),
            Self::Fill { .. } => f.write_str("Fill { .. }"),
            Self::Copy { field, .. } => f.debug_struct("Copy").field("field", field).finish_non_exhaustive(),
        }
    }
}

/// Field a `Copy` request names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyFieldName {
    /// The login name.
    Username,
    /// The password.
    Password,
    /// The current TOTP code.
    Totp,
}

/// Error code in a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorName {
    /// Nothing is unlocked.
    Locked,
    /// This key is not paired.
    NotPaired,
    /// No such item.
    NotFound,
    /// The agent is a different build.
    VersionMismatch,
    /// The request was not understood.
    Malformed,
    /// No clipboard helper is available.
    CopyUnavailable,
    /// Anything else.
    Internal,
}

/// One login offered to the extension.
#[derive(Clone, Serialize)]
pub struct MatchOut {
    /// Vault id.
    pub vault_id: String,
    /// Vault display name.
    pub vault_name: String,
    /// Item id.
    pub item_id: String,
    /// Item title.
    #[serde(serialize_with = "ser_z")]
    pub title: Zeroizing<String>,
    /// Login name.
    #[serde(serialize_with = "ser_opt_z")]
    pub username: Option<Zeroizing<String>>,
    /// The item has a TOTP secret.
    pub has_totp: bool,
    /// `exact`, `host` or `domain`.
    pub strength: &'static str,
    /// The match is weaker than the user's usual rule (shown as a warning).
    pub downgrade: bool,
}

impl fmt::Debug for MatchOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchOut")
            .field("strength", &self.strength)
            .field("downgrade", &self.downgrade)
            .finish_non_exhaustive()
    }
}

/// A reply to the extension.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostReply {
    /// A pairing request was filed; the user compares this code.
    PairCode {
        /// Short code shown in both places.
        code: String,
    },
    /// Where a pairing request stands.
    PairState {
        /// `pending`, `paired`, `rejected` or `expired`.
        state: &'static str,
        /// The assigned key id once paired.
        key_id: Option<String>,
    },
    /// A challenge nonce.
    Challenge {
        /// Base64 nonce.
        nonce: String,
    },
    /// Matching logins.
    Matches {
        /// Matches, best first.
        matches: Vec<MatchOut>,
        /// Some matches were dropped to fit the frame limit.
        truncated: bool,
    },
    /// A credential to fill.
    Credential {
        /// Login name.
        #[serde(serialize_with = "ser_opt_z")]
        username: Option<Zeroizing<String>>,
        /// Password.
        #[serde(serialize_with = "ser_opt_z")]
        password: Option<Zeroizing<String>>,
    },
    /// A field was copied; the clipboard clears after this many seconds.
    Copied {
        /// Seconds until the clipboard is cleared.
        clear_secs: u64,
    },
    /// Something went wrong.
    Error {
        /// Machine-readable code.
        code: ErrorName,
        /// Fixed human text (never contains user data).
        message: String,
    },
}

impl fmt::Debug for HostReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PairCode { .. } => f.write_str("PairCode { .. }"),
            Self::PairState { state, .. } => f.debug_struct("PairState").field("state", state).finish_non_exhaustive(),
            Self::Challenge { .. } => f.write_str("Challenge { .. }"),
            Self::Matches { matches, truncated } => {
                f.debug_struct("Matches").field("count", &matches.len()).field("truncated", truncated).finish()
            }
            Self::Credential { .. } => f.write_str("Credential { .. }"),
            Self::Copied { clear_secs } => f.debug_struct("Copied").field("clear_secs", clear_secs).finish(),
            Self::Error { code, message } => {
                f.debug_struct("Error").field("code", code).field("message", message).finish()
            }
        }
    }
}

fn ser_z<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v)
}

// serde's `serialize_with` passes `&Option<T>`.
#[allow(clippy::ref_option)]
fn ser_opt_z<S: Serializer>(v: &Option<Zeroizing<String>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_some(&v.as_str()),
        None => s.serialize_none(),
    }
}

/// A request that is not acceptable. Carries no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgError;

impl fmt::Display for MsgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed request")
    }
}

impl std::error::Error for MsgError {}

/// Parses one request strictly: a single JSON object of a known type with
/// exactly its fields, no trailing bytes, valid UTF-8, well-formed key ids
/// and base64.
///
/// # Errors
/// [`MsgError`] for anything else; the error never contains input text.
pub fn parse_request(bytes: &[u8]) -> Result<HostRequest, MsgError> {
    // serde also accepts the sequence form `["pair_poll", ...]`: demand an object.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(MsgError);
    }
    let req: HostRequest = serde_json::from_slice(bytes).map_err(|_| MsgError)?;
    let ok = match &req {
        HostRequest::PairRequest { public_key, .. } | HostRequest::PairPoll { public_key } => {
            b64_len(public_key, PUBLIC_KEY_LEN)
        }
        // serde's `deny_unknown_fields` does not apply to unit variants of an
        // internally tagged enum: demand that `type` is the only key.
        HostRequest::Challenge => {
            serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(bytes).is_ok_and(|m| m.len() == 1)
        }
        HostRequest::Matches { key_id, signature, .. } => is_hex32(key_id) && b64_len(signature, SIGNATURE_LEN),
        HostRequest::Fill { key_id, signature, vault_id, item_id, .. }
        | HostRequest::Copy { key_id, signature, vault_id, item_id, .. } => {
            is_hex32(key_id) && b64_len(signature, SIGNATURE_LEN) && is_hex32(vault_id) && is_hex32(item_id)
        }
    };
    if ok { Ok(req) } else { Err(MsgError) }
}

/// Serialises a request (used by round-trip tests and the fuzz target).
#[must_use]
pub fn encode_request(req: &HostRequest) -> Vec<u8> {
    serde_json::to_vec(req).unwrap_or_default()
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn b64_len(s: &str, want: usize) -> bool {
    b64_decode(s).is_some_and(|d| d.len() == want)
}

/// Serialises a reply. For `Matches`, drops matches from the end (setting
/// `truncated`) until the frame fits [`MAX_OUT`]. Any other reply that cannot
/// fit, or fails to serialise, becomes a fixed `internal` error.
#[must_use]
pub fn encode_reply(reply: &HostReply) -> Zeroizing<Vec<u8>> {
    match reply {
        HostReply::Matches { matches, .. } if json_len(reply).is_none_or(|n| n > MAX_OUT) => {
            // The longest prefix that fits (fit is monotone in length).
            let fits = |n: usize| json_len(&MatchesOut::new(&matches[..n])).is_some_and(|l| l <= MAX_OUT);
            let (mut lo, mut hi) = (0, matches.len());
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if fits(mid) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            json_exact(&MatchesOut::new(&matches[..lo])).unwrap_or_else(internal_error)
        }
        _ => match json_len(reply) {
            Some(n) if n <= MAX_OUT => json_exact(reply).unwrap_or_else(internal_error),
            _ => internal_error(),
        },
    }
}

/// A byte counter: measures the JSON size without holding any output.
struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_len<T: Serialize>(v: &T) -> Option<usize> {
    let mut c = Counter(0);
    serde_json::to_writer(&mut c, v).ok()?;
    Some(c.0)
}

/// Serialises into a buffer of exactly the measured size, so a buffer that
/// holds secrets is never reallocated (and never left behind unzeroed).
fn json_exact<T: Serialize>(v: &T) -> Option<Zeroizing<Vec<u8>>> {
    let n = json_len(v)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(n));
    serde_json::to_writer(&mut *buf, v).ok()?;
    (buf.len() == n).then_some(buf)
}

fn internal_error() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(br#"{"type":"error","code":"internal","message":"internal error"}"#.to_vec())
}

/// A `matches` reply over a prefix of the matches, always `truncated`.
#[derive(Serialize)]
struct MatchesOut<'a> {
    r#type: &'static str,
    matches: &'a [MatchOut],
    truncated: bool,
}

impl<'a> MatchesOut<'a> {
    fn new(matches: &'a [MatchOut]) -> Self {
        Self { r#type: "matches", matches, truncated: true }
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard-alphabet base64 with padding (RFC 4648 §4).
#[must_use]
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(B64[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict decoder for [`b64_encode`] output: standard alphabet, padding
/// required, no whitespace, no non-zero trailing bits.
#[must_use]
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let quads = b.len() / 4;
    for (qi, q) in b.chunks(4).enumerate() {
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && qi + 1 != quads) {
            return None;
        }
        let mut n = 0u32;
        for &c in &q[..4 - pad] {
            let v = B64.iter().position(|&x| x == c)?;
            n = (n << 6) | u32::try_from(v).ok()?;
        }
        n <<= 6 * pad;
        let bytes = n.to_be_bytes();
        // Trailing bits of the last sextet must be zero (canonical form).
        if pad > 0 && bytes[1 + (3 - pad)..].iter().any(|&x| x != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(raw.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), raw.as_bytes());
        }
        for bad in ["Zg", "Zg=", "Zg==Zg==", "Z===", "Zm9v\n", "Zm 9", "Zh==", "Zm9=", "Zm9v-_==", "=Zg="] {
            assert!(b64_decode(bad).is_none(), "{bad:?} must be rejected");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)).unwrap(), all);
    }

    fn pk() -> String {
        b64_encode(&[7u8; 65])
    }
    fn sig() -> String {
        b64_encode(&[9u8; 64])
    }
    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn fill(key_id: &str, vault: &str, item: &str, allow: &str) -> String {
        format!(
            r#"{{"type":"fill","key_id":"{key_id}","signature":"{}","vault_id":"{vault}","item_id":"{item}","url":"https://a.test/","allow_http":{allow}}}"#,
            sig()
        )
    }

    #[test]
    fn parse_each_request_type() {
        let cases = [
            format!(r#"{{"type":"pair_request","public_key":"{}","label":"Firefox on laptop"}}"#, pk()),
            format!(r#"{{"type":"pair_poll","public_key":"{}"}}"#, pk()),
            r#"{"type":"challenge"}"#.to_owned(),
            format!(r#"{{"type":"matches","key_id":"{ID}","signature":"{}","url":"https://a.test/"}}"#, sig()),
            fill(ID, ID, ID, "false"),
            format!(
                r#"{{"type":"copy","key_id":"{ID}","signature":"{}","vault_id":"{ID}","item_id":"{ID}","url":"http://a.test/","allow_http":true,"field":"totp"}}"#,
                sig()
            ),
        ];
        for c in &cases {
            let req = parse_request(c.as_bytes()).unwrap_or_else(|_| panic!("{c}"));
            assert_eq!(parse_request(&encode_request(&req)).unwrap(), req);
        }
        assert!(matches!(
            parse_request(cases[5].as_bytes()).unwrap(),
            HostRequest::Copy { field: CopyFieldName::Totp, allow_http: true, .. }
        ));
        // Leading whitespace before the object is fine.
        assert!(parse_request(b" \n{\"type\":\"challenge\"}").is_ok());
    }

    #[test]
    fn parse_rejects() {
        let p = pk();
        let s = sig();
        let bad: Vec<Vec<u8>> = vec![
            format!(r#"{{"type":"pair_confirm","public_key":"{p}"}}"#).into_bytes(),
            br#"{"type":"pair_list"}"#.to_vec(),
            br#"{"type":"status"}"#.to_vec(),
            br#"{"type":"stop"}"#.to_vec(),
            br#"{"type":"challenge","origin":"chrome-extension://x/"}"#.to_vec(),
            fill(ID, ID, ID, "false").replace('}', r#","origin":"x"}"#).into_bytes(),
            br#"{"type":"pair_poll"}"#.to_vec(),
            br#"{"type":"pair_poll","public_key":5}"#.to_vec(),
            br#"{"type":"pair_poll","public_key":"not base64!"}"#.to_vec(),
            fill("short", ID, ID, "false").into_bytes(),
            fill(ID, ID, ID, r#""yes""#).into_bytes(),
            br#"{"type":"challenge"} x"#.to_vec(),
            br#"{"type":"challenge"}{"type":"challenge"}"#.to_vec(),
            br#"[{"type":"challenge"}]"#.to_vec(),
            br#""challenge""#.to_vec(),
            b"null".to_vec(),
            b"".to_vec(),
            b"{\"type\":\"pair_poll\",\"public_key\":\"\xff\xfe\"}".to_vec(),
            br#"{"type":"challenge","type":"challenge"}"#.to_vec(),
            format!(r#"{{"type":"copy","key_id":"{ID}","signature":"{s}","vault_id":"{ID}","item_id":"{ID}","url":"u","allow_http":false,"field":"note"}}"#).into_bytes(),
            // serde's sequence form must not be accepted.
            format!(r#"["pair_poll","{p}"]"#).into_bytes(),
            format!(r#"["matches","{ID}","{s}","https://x"]"#).into_bytes(),
            // Lengths and case.
            br#"{"type":"pair_poll","public_key":""}"#.to_vec(),
            format!(r#"{{"type":"pair_poll","public_key":"{}"}}"#, b64_encode(&[7u8; 64])).into_bytes(),
            format!(r#"{{"type":"pair_request","public_key":"{}","label":"l"}}"#, b64_encode(&[7u8; 66])).into_bytes(),
            fill(&ID.to_uppercase(), ID, ID, "false").into_bytes(),
            fill(ID, &ID[..31], ID, "false").into_bytes(),
            fill(ID, ID, &ID[..31], "false").into_bytes(),
            fill(ID, &ID.to_uppercase(), ID, "false").into_bytes(),
            fill(ID, ID, &format!("{ID}0"), "false").into_bytes(),
            format!(r#"{{"type":"matches","key_id":"{ID}","signature":"{}","url":"u"}}"#, b64_encode(&[9u8; 63])).into_bytes(),
        ];
        for b in bad {
            assert!(parse_request(&b).is_err(), "{}", String::from_utf8_lossy(&b));
        }
        assert_eq!(format!("{}", parse_request(b"{\"x\":\"SECRETTEXT\"}").unwrap_err()), "malformed request");
    }

    #[test]
    fn request_debug_redacts() {
        let reqs = [
            parse_request(fill(ID, ID, ID, "false").as_bytes()).unwrap(),
            parse_request(
                format!(
                    r#"{{"type":"matches","key_id":"{ID}","signature":"{}","url":"https://secret.test/x"}}"#,
                    sig()
                )
                .as_bytes(),
            )
            .unwrap(),
            parse_request(
                format!(r#"{{"type":"pair_request","public_key":"{}","label":"Laptop-label"}}"#, pk()).as_bytes(),
            )
            .unwrap(),
        ];
        for r in &reqs {
            let d = format!("{r:?}");
            for needle in ["a.test", "secret.test", "Laptop-label", ID, &pk(), &sig()] {
                assert!(!d.contains(needle), "{needle} leaked: {d}");
            }
        }
        assert!(format!("{:?}", reqs[0]).contains("Fill"));
    }

    #[test]
    fn no_request_carries_origin() {
        let reqs = [
            HostRequest::PairRequest { public_key: pk(), label: "l".into() },
            HostRequest::PairPoll { public_key: pk() },
            HostRequest::Challenge,
            HostRequest::Matches { key_id: ID.into(), signature: sig(), url: "u".into() },
            HostRequest::Fill {
                key_id: ID.into(),
                signature: sig(),
                vault_id: ID.into(),
                item_id: ID.into(),
                url: "u".into(),
                allow_http: false,
            },
            HostRequest::Copy {
                key_id: ID.into(),
                signature: sig(),
                vault_id: ID.into(),
                item_id: ID.into(),
                url: "u".into(),
                allow_http: false,
                field: CopyFieldName::Password,
            },
        ];
        for r in &reqs {
            let v: serde_json::Value = serde_json::from_slice(&encode_request(r)).unwrap();
            assert!(v.get("origin").is_none(), "{v}");
            assert_eq!(&parse_request(&encode_request(r)).unwrap(), r);
        }
    }

    #[test]
    fn encode_failure_is_a_fixed_error() {
        // A reply that cannot fit even alone falls back to a fixed error, never empty.
        let huge = HostReply::Credential { username: None, password: Some(Zeroizing::new("p".repeat(MAX_OUT + 10))) };
        let v: serde_json::Value = serde_json::from_slice(&encode_reply(&huge)).unwrap();
        assert_eq!(v["type"], "error");
        assert_eq!(v["code"], "internal");
    }

    fn big_match(i: usize) -> MatchOut {
        MatchOut {
            vault_id: "v".into(),
            vault_name: "Personal".into(),
            item_id: format!("item-{i}"),
            title: Zeroizing::new(format!("{i:03}{}", "t".repeat(20 * 1024))),
            username: Some(Zeroizing::new("user".into())),
            has_totp: false,
            strength: "exact",
            downgrade: false,
        }
    }

    #[test]
    fn matches_reply_truncates_to_fit() {
        let reply = HostReply::Matches { matches: (0..60).map(big_match).collect(), truncated: false };
        let out = encode_reply(&reply);
        assert!(out.len() <= MAX_OUT);
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["type"], "matches");
        assert_eq!(v["truncated"], true);
        let kept = v["matches"].as_array().unwrap();
        assert!(!kept.is_empty() && kept.len() < 60);
        for (i, m) in kept.iter().enumerate() {
            assert_eq!(m["item_id"], format!("item-{i}"));
        }
        // One more would not have fit.
        let all: Vec<MatchOut> = (0..=kept.len()).map(big_match).collect();
        assert!(json_len(&MatchesOut::new(&all)).unwrap() > MAX_OUT);
        // A small reply is untouched.
        let small = HostReply::Matches { matches: vec![], truncated: false };
        let v: serde_json::Value = serde_json::from_slice(&encode_reply(&small)).unwrap();
        assert_eq!(v["truncated"], false);
    }

    #[test]
    fn reply_shapes() {
        let v = |r: &HostReply| serde_json::from_slice::<serde_json::Value>(&encode_reply(r)).unwrap();
        assert_eq!(
            v(&HostReply::Error { code: ErrorName::VersionMismatch, message: "m".into() })["code"],
            "version_mismatch"
        );
        assert_eq!(v(&HostReply::PairState { state: "paired", key_id: Some(ID.into()) })["type"], "pair_state");
        let c = v(&HostReply::Credential { username: None, password: Some(Zeroizing::new("p".into())) });
        assert_eq!(c["type"], "credential");
        assert!(c["username"].is_null());
        assert_eq!(c["password"], "p");
        assert_eq!(v(&HostReply::Copied { clear_secs: 30 })["clear_secs"], 30);
    }

    #[test]
    fn reply_debug_redacts() {
        let cred = HostReply::Credential {
            username: Some(Zeroizing::new("alice-name".into())),
            password: Some(Zeroizing::new("hunter2-pass".into())),
        };
        let m = HostReply::Matches { matches: vec![big_match(7)], truncated: false };
        let s = format!("{cred:?} {m:?} {:?}", big_match(1));
        for needle in ["alice-name", "hunter2-pass", "ttttt", "user", "item-"] {
            assert!(!s.contains(needle), "{needle} leaked: {s}");
        }
    }
}
