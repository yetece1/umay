//! The native messaging host: `umay` started by a browser for one of the
//! extensions compiled into the binary (`umay_app::native::ids`).
//!
//! It reads length-prefixed JSON requests on stdin and answers each on
//! stdout, relaying exactly four agent requests: `PairRequest`, `PairPoll`,
//! `ExtChallenge` and `Ext`. The schema cannot express anything else (no
//! pairing confirmation, no unlock), and the `origin` an `Ext` request is
//! signed over is the caller identity from the process arguments, never a
//! value from a message.
//!
//! A frame that is oversized, unparseable or of an unknown type ends the
//! host without a reply. A valid request the agent rejects gets an `error`
//! reply and the host goes on. The only state kept between messages is one
//! agent connection with a live challenge; secrets the agent returns are
//! `Zeroizing` and dropped once written.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use umay_agent::client::{Client, ClientError, Session};
use umay_agent::extsig::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use umay_agent::proto::{CopyField, ErrorCode, ExtMatch, ExtOp, PairState, Response};
use umay_agent::server::CHALLENGE_TTL;
use umay_agent::urlmatch::Strength;
use umay_app::clipboard::{ClipboardError, CopyOptions, clamp_delay, copy_with};
use umay_app::native::frame::{FrameError, read_frame, write_frame};
use umay_app::native::ids::{Caller, caller_from_args};
use umay_app::native::msg::{
    CopyFieldName, ErrorName, HostReply, HostRequest, MatchOut, b64_decode, b64_encode, encode_reply, parse_request,
};
use umay_vault::local::hex;
use umay_vault::model::ItemId;

use crate::ctx::note;
use crate::error::exit;

mod relay;

use relay::Relayed;

/// Shown when the agent is another build: the browser manifest points at a
/// different `umay` than the one running the agent.
pub const VERSION_MISMATCH_MESSAGE: &str =
    "Umay was updated or installed twice: run Install browser support again from the Umay app";

/// Shown when Windows does not let the clipboard helper outlive the host.
pub const BREAKAWAY_MESSAGE: &str =
    "This browser does not allow Umay to clear the clipboard later, so copying is turned off here.";

/// Runs the host for `caller` until the browser closes stdin. `state_dir` is
/// `--state-dir` / `UMAY_STATE_DIR` if given, else the platform default.
pub fn run(caller: Caller, state_dir: Option<PathBuf>) -> ExitCode {
    let mut input = io::stdin().lock();
    let Ok(mut output) = unbuffered_stdout() else {
        note("browser host: cannot write to standard output; closing");
        return ExitCode::from(exit::FAILURE);
    };
    // The browser reads only stdout frames: say why in one.
    if let Err(e) = crate::guard_test_kdf() {
        let reply = HostReply::Error { code: ErrorName::Internal, message: e.message };
        let _ = write_frame(&mut output, &encode_reply(&reply));
        return ExitCode::from(exit::FAILURE);
    }
    let dir = match state_dir {
        Some(d) => std::path::absolute(d).ok(),
        None => umay_sys::fs::state_dir(),
    };
    let mut host = Host {
        origin: caller.origin,
        dir,
        build: crate::agent::launcher_for(false).build(),
        held: None,
        relaying: None,
    };
    serve(&mut host, &mut input, &mut output)
}

/// Standard output as an owned, unbuffered handle. `io::stdout()` is a
/// `LineWriter` whose buffer is never zeroized, so frames carrying
/// credentials would linger there; each frame is one `write_all` here.
fn unbuffered_stdout() -> io::Result<File> {
    #[cfg(unix)]
    let owned = {
        use std::os::fd::AsFd;
        io::stdout().as_fd().try_clone_to_owned()?
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::AsHandle;
        io::stdout().as_handle().try_clone_to_owned()?
    };
    Ok(File::from(owned))
}

/// `umay __native-host <args...>`: the same caller check on `args` as on a
/// browser launch (for tests and wrapper scripts).
pub fn run_subcommand(args: &[OsString], state_dir: Option<PathBuf>) -> ExitCode {
    let launch: Vec<OsString> = std::iter::once(OsString::from("umay")).chain(args.iter().cloned()).collect();
    let Some(caller) = caller_from_args(&launch) else {
        note("not started for a browser extension Umay knows; refusing to run the browser host");
        return ExitCode::from(exit::REFUSED);
    };
    run(caller, state_dir)
}

/// Answers requests until end of input.
fn serve(host: &mut Host, input: &mut impl Read, output: &mut impl Write) -> ExitCode {
    loop {
        let req = match read_frame(input) {
            Ok(body) => match parse_request(&body) {
                Ok(req) => req,
                Err(_) => return refuse("a browser message was not understood"),
            },
            Err(FrameError::Eof) => return ExitCode::SUCCESS,
            Err(FrameError::TooLarge) => return refuse("a browser message was too large"),
            Err(FrameError::Io(_)) => return refuse("the browser connection broke"),
        };
        let reply = host.handle(req);
        let bytes = encode_reply(&reply);
        drop(reply);
        if write_frame(output, &bytes).is_err() {
            return ExitCode::from(exit::FAILURE);
        }
    }
}

/// Ends the host without a reply. The note is fixed text, never message content.
fn refuse(why: &str) -> ExitCode {
    note(&format!("browser host: {why}; closing"));
    ExitCode::from(exit::FAILURE)
}

struct Host {
    /// The caller identity signed into every `Ext` request.
    origin: String,
    /// The state directory; `None` without a home directory.
    dir: Option<PathBuf>,
    /// This executable's build id, as the CLI presents it.
    build: String,
    /// The connection holding a live challenge, and when it was issued.
    held: Option<(Session, Instant)>,
    /// The relayed request the message being handled leads to.
    relaying: Option<relay::Kind>,
}

impl Host {
    fn handle(&mut self, req: HostRequest) -> HostReply {
        // A challenge serves only the next message, whatever it is.
        let held = self.held.take();
        self.relaying = Some(relay::kind_of(&req));
        let result = match req {
            HostRequest::PairRequest { public_key, label } => self.pair_request(&public_key, label),
            HostRequest::PairPoll { public_key } => self.pair_poll(&public_key),
            HostRequest::Challenge => self.challenge(),
            HostRequest::Matches { key_id, signature, url } => {
                self.signed(held, &key_id, &signature, ExtOp::Matches { url }).and_then(matches_reply)
            }
            HostRequest::Fill { key_id, signature, vault_id, item_id, url, allow_http } => {
                item_ids(&vault_id, &item_id).and_then(|(vault_id, item_id)| {
                    let op = ExtOp::Fill { vault_id, item_id, url, allow_http };
                    self.signed(held, &key_id, &signature, op).and_then(credential_reply)
                })
            }
            HostRequest::Copy { key_id, signature, vault_id, item_id, url, allow_http, field } => {
                item_ids(&vault_id, &item_id).and_then(|(vault_id, item_id)| {
                    let field = match field {
                        CopyFieldName::Username => CopyField::Username,
                        CopyFieldName::Password => CopyField::Password,
                        CopyFieldName::Totp => CopyField::Totp,
                    };
                    let op = ExtOp::Copy { vault_id, item_id, url, allow_http, field };
                    self.signed(held, &key_id, &signature, op).and_then(copy_reply)
                })
            }
        };
        self.relaying = None;
        result.unwrap_or_else(|e| e)
    }

    /// Sends `r`, the one agent request the current message leads to.
    fn relay(&self, session: &mut Session, r: Relayed) -> Result<Response, ClientError> {
        debug_assert_eq!(Some(r.kind()), self.relaying, "a browser message relayed an unexpected request");
        r.send(session)
    }

    /// A fresh, greeted agent connection.
    fn connect(&self) -> Result<Session, HostReply> {
        let dir = self.dir.as_deref().ok_or_else(|| error(ErrorName::Internal))?;
        Client::connect(dir, &self.build).and_then(|c| c.session()).map_err(|e| failure(&e))
    }

    fn pair_request(&self, public_key: &str, label: String) -> Result<HostReply, HostReply> {
        let public_key = decode(public_key, PUBLIC_KEY_LEN)?;
        let r = Relayed::PairRequest { public_key, label };
        match self.relay(&mut self.connect()?, r).map_err(|e| failure(&e))? {
            Response::PairCode { code } => Ok(HostReply::PairCode { code }),
            _ => Err(error(ErrorName::Internal)),
        }
    }

    fn pair_poll(&self, public_key: &str) -> Result<HostReply, HostReply> {
        let public_key = decode(public_key, PUBLIC_KEY_LEN)?;
        let Response::PairState(state) =
            self.relay(&mut self.connect()?, Relayed::PairPoll { public_key }).map_err(|e| failure(&e))?
        else {
            return Err(error(ErrorName::Internal));
        };
        let (state, key_id) = match state {
            PairState::Pending => ("pending", None),
            PairState::Paired { id } => ("paired", Some(hex(&id))),
            PairState::Rejected => ("rejected", None),
            PairState::Expired => ("expired", None),
        };
        Ok(HostReply::PairState { state, key_id })
    }

    /// Opens a connection, asks it for a challenge and holds it for the next
    /// message.
    fn challenge(&mut self) -> Result<HostReply, HostReply> {
        let mut session = self.connect()?;
        let Response::Challenge { nonce } = self.relay(&mut session, Relayed::ExtChallenge).map_err(|e| failure(&e))?
        else {
            return Err(error(ErrorName::Internal));
        };
        self.held = Some((session, Instant::now()));
        Ok(HostReply::Challenge { nonce: b64_encode(&nonce) })
    }

    /// Sends a signed request on the held connection, which is then dropped.
    /// The `Ext` request is never sent again.
    fn signed(
        &self,
        held: Option<(Session, Instant)>,
        key_id: &str,
        signature: &str,
        op: ExtOp,
    ) -> Result<Response, HostReply> {
        let key_id = unhex16(key_id).ok_or_else(|| error(ErrorName::Malformed))?;
        let signature = decode(signature, SIGNATURE_LEN)?;
        let (mut session, issued) = held.ok_or_else(|| error(ErrorName::NotPaired))?;
        match self.relay(&mut session, Relayed::Ext { key_id, origin: self.origin.clone(), signature, op }) {
            Ok(r) => Ok(r),
            Err(ClientError::Lost | ClientError::Io(_)) => {
                Err(classify_broken(issued.elapsed(), || self.connect().map(drop)))
            }
            Err(e) => Err(failure(&e)),
        }
    }
}

/// The reply when the held connection broke during `Ext`. At or after the
/// challenge TTL the agent may have closed it on its read timeout and would
/// have refused the stale challenge anyway: `not_paired`. Before that,
/// `probe` (a fresh connection) tells a stopped agent (`locked`, or another
/// build) from an unexplained break of a running one (`internal`).
fn classify_broken(age: Duration, probe: impl FnOnce() -> Result<(), HostReply>) -> HostReply {
    if age >= CHALLENGE_TTL {
        return error(ErrorName::NotPaired);
    }
    match probe() {
        Ok(()) => error(ErrorName::Internal),
        Err(reply) => reply,
    }
}

/// The vault and item ids of a `fill` or `copy`.
fn item_ids(vault_id: &str, item_id: &str) -> Result<([u8; 16], ItemId), HostReply> {
    match (unhex16(vault_id), unhex16(item_id)) {
        (Some(v), Some(i)) => Ok((v, ItemId(i))),
        _ => Err(error(ErrorName::Malformed)),
    }
}

/// Hands the value to the clipboard helper (`umay __clipboard-hold`), which
/// outlives the host and clears it later. The value never goes to the
/// browser; it is dropped (zeroized) here.
fn copy_reply(r: Response) -> Result<HostReply, HostReply> {
    let Response::CopyValue { value, clear_secs } = r else { return Err(error(ErrorName::Internal)) };
    let clear_secs = clamp_delay(Some(clear_secs));
    let exe = std::env::current_exe().map_err(|_| error(ErrorName::Internal))?;
    // Windows: browsers start the host in a job object that is killed with it.
    let opts = CopyOptions { break_away_from_job: cfg!(windows) };
    copy_with(&exe, &[], &value, clear_secs, opts).map_err(|e| copy_failure(&e))?;
    drop(value);
    Ok(HostReply::Copied { clear_secs })
}

fn copy_failure(e: &ClipboardError) -> HostReply {
    match e {
        ClipboardError::JobForbidsBreakaway => {
            HostReply::Error { code: ErrorName::CopyUnavailable, message: BREAKAWAY_MESSAGE.to_owned() }
        }
        ClipboardError::BadDelay | ClipboardError::Spawn(_) | ClipboardError::Helper(_) => error(ErrorName::Internal),
    }
}

fn matches_reply(r: Response) -> Result<HostReply, HostReply> {
    let Response::ExtMatches(list) = r else { return Err(error(ErrorName::Internal)) };
    let matches = list.into_iter().map(match_out).collect();
    Ok(HostReply::Matches { matches, truncated: false })
}

fn match_out(m: ExtMatch) -> MatchOut {
    MatchOut {
        vault_id: hex(&m.vault_id),
        vault_name: m.vault_name,
        item_id: hex(&m.item_id.0),
        title: m.title,
        username: m.username,
        has_totp: m.has_totp,
        strength: match m.strength {
            Strength::Exact => "exact",
            Strength::Host => "host",
            Strength::Domain => "domain",
        },
        downgrade: m.downgrade,
    }
}

fn credential_reply(r: Response) -> Result<HostReply, HostReply> {
    match r {
        Response::Credential { username, password } => Ok(HostReply::Credential { username, password }),
        _ => Err(error(ErrorName::Internal)),
    }
}

/// The reply for a failed agent call. Agent messages are not passed on (they
/// may name paths); each code has fixed text.
fn failure(e: &ClientError) -> HostReply {
    error(match e {
        ClientError::NotRunning => ErrorName::Locked,
        ClientError::VersionMismatch { .. } => ErrorName::VersionMismatch,
        ClientError::Agent { code, .. } => match code {
            ErrorCode::NotUnlocked | ErrorCode::Locked => ErrorName::Locked,
            ErrorCode::VersionMismatch => ErrorName::VersionMismatch,
            ErrorCode::Refused => ErrorName::NotPaired,
            ErrorCode::NotFound => ErrorName::NotFound,
            ErrorCode::Malformed => ErrorName::Malformed,
            ErrorCode::Conflict | ErrorCode::Auth | ErrorCode::Busy | ErrorCode::TooLarge | ErrorCode::Internal => {
                ErrorName::Internal
            }
        },
        ClientError::WrongOwner | ClientError::Lost | ClientError::Io(_) => ErrorName::Internal,
    })
}

fn error(code: ErrorName) -> HostReply {
    let message = match code {
        ErrorName::Locked => "Umay is locked: unlock a vault in the Umay app",
        ErrorName::NotPaired => "this browser is not paired with Umay, or its request has expired",
        ErrorName::NotFound => "no such login for this page",
        ErrorName::VersionMismatch => VERSION_MISMATCH_MESSAGE,
        ErrorName::Malformed => "the request was not understood",
        // `copy_failure` gives the breakaway reason when that is the cause.
        ErrorName::CopyUnavailable => "copying is not available here",
        ErrorName::Internal => "internal error",
    };
    HostReply::Error { code, message: message.to_owned() }
}

/// Base64 of exactly `len` bytes.
fn decode(s: &str, len: usize) -> Result<Vec<u8>, HostReply> {
    b64_decode(s).filter(|d| d.len() == len).ok_or_else(|| error(ErrorName::Malformed))
}

/// 32 lowercase hex digits.
fn unhex16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 16];
    for (o, &[hi, lo]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = nib(hi)? << 4 | nib(lo)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhex16_is_strict() {
        let id = [0xab; 16];
        assert_eq!(unhex16(&hex(&id)), Some(id));
        assert_eq!(unhex16(&hex(&id).to_uppercase()), None);
        assert_eq!(unhex16("ab"), None);
        assert_eq!(unhex16(&"g".repeat(32)), None);
    }

    #[test]
    fn every_agent_code_maps_to_a_fixed_text() {
        for code in ErrorCode::ALL {
            let secret = "/home/someone/secret path";
            let HostReply::Error { message, .. } = failure(&ClientError::Agent { code, message: secret.into() }) else {
                panic!()
            };
            assert!(!message.contains(secret));
        }
        let HostReply::Error { code, message } = failure(&ClientError::VersionMismatch { agent: "x".into() }) else {
            panic!()
        };
        assert_eq!((code, message.as_str()), (ErrorName::VersionMismatch, VERSION_MISMATCH_MESSAGE));
    }

    /// Serves `frames` and returns the exit code and what was written.
    fn serve_bytes(input: &[u8]) -> (ExitCode, Vec<u8>) {
        let mut host = Host { origin: "o".into(), dir: None, build: "b".into(), held: None, relaying: None };
        let mut out = Vec::new();
        let code = serve(&mut host, &mut &input[..], &mut out);
        (code, out)
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut f = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        f.extend_from_slice(body);
        f
    }

    #[test]
    fn signed_request_without_challenge_is_not_paired_without_agent_contact() {
        let sig = b64_encode(&[0; 64]);
        let body =
            format!(r#"{{"type":"matches","key_id":"{}","signature":"{sig}","url":"https://a.b"}}"#, "0".repeat(32));
        let (code, out) = serve_bytes(&frame(body.as_bytes()));
        assert_eq!(code, ExitCode::SUCCESS);
        let text = String::from_utf8_lossy(&out[4..]).into_owned();
        assert!(text.contains(r#""code":"not_paired""#), "{text}");
    }

    #[test]
    fn copy_without_challenge_is_not_paired_and_garbage_ends_the_loop() {
        let sig = b64_encode(&[0; 64]);
        let z = "0".repeat(32);
        let copy = format!(
            r#"{{"type":"copy","key_id":"{z}","signature":"{sig}","vault_id":"{z}","item_id":"{z}","url":"https://a.b","allow_http":false,"field":"password"}}"#
        );
        let mut input = frame(copy.as_bytes());
        input.extend(frame(b"junk"));
        input.extend(frame(copy.as_bytes()));
        let (code, out) = serve_bytes(&input);
        assert_ne!(code, ExitCode::SUCCESS);
        // Exactly one reply: the second copy is never answered.
        let len = u32::from_le_bytes(out[..4].try_into().unwrap()) as usize;
        assert_eq!(out.len(), 4 + len);
        assert!(String::from_utf8_lossy(&out[4..]).contains(r#""code":"not_paired""#));
    }

    fn code_of(r: &HostReply) -> ErrorName {
        let HostReply::Error { code, .. } = r else { panic!("not an error: {r:?}") };
        *code
    }

    #[test]
    fn broken_connection_after_the_challenge_ttl_is_not_paired_without_probing() {
        for age in [CHALLENGE_TTL, CHALLENGE_TTL + Duration::from_secs(1)] {
            let r = classify_broken(age, || panic!("must not probe"));
            assert_eq!(code_of(&r), ErrorName::NotPaired);
        }
    }

    #[test]
    fn broken_connection_within_the_ttl_follows_the_probe() {
        let young = CHALLENGE_TTL.checked_sub(Duration::from_millis(1)).unwrap();
        assert_eq!(code_of(&classify_broken(young, || Err(error(ErrorName::Locked)))), ErrorName::Locked);
        assert_eq!(code_of(&classify_broken(Duration::ZERO, || Ok(()))), ErrorName::Internal);
        let r = classify_broken(young, || Err(error(ErrorName::VersionMismatch)));
        assert_eq!(code_of(&r), ErrorName::VersionMismatch);
    }

    /// This file's code, without its tests.
    fn production_source() -> &'static str {
        let src = include_str!("native_host.rs");
        &src[..src.find("#[cfg(test)]").unwrap()]
    }

    #[test]
    fn only_the_relay_module_builds_agent_requests() {
        // Every agent request goes through `relay::Relayed` (four kinds);
        // this file neither imports nor names the agent's `Request`.
        let src = production_source();
        let bare = src.match_indices("Request").filter(|(i, _)| {
            let before = &src[..*i];
            !["Host", "Pair"].iter().any(|p| before.ends_with(p))
        });
        let lines: Vec<&str> = bare.map(|(i, _)| src[i..].lines().next().unwrap_or("")).collect();
        assert!(lines.is_empty(), "agent `Request` named outside relay.rs: {lines:?}");
    }

    #[test]
    fn replies_bypass_the_buffered_stdout() {
        // `Stdout` is a `LineWriter` whose buffer is never zeroized: frames
        // carrying credentials go to an unbuffered handle instead.
        let src = production_source();
        assert!(!src.contains("stdout().lock()"));
        assert!(src.contains("unbuffered_stdout()"));
    }

    #[test]
    fn job_forbids_breakaway_is_copy_unavailable_with_its_text() {
        let r = copy_failure(&ClipboardError::JobForbidsBreakaway);
        let HostReply::Error { code, message } = r else { panic!() };
        assert_eq!(code, ErrorName::CopyUnavailable);
        assert_eq!(message, BREAKAWAY_MESSAGE);
        assert_eq!(code_of(&copy_failure(&ClipboardError::Helper("x".into()))), ErrorName::Internal);
        assert_eq!(code_of(&copy_failure(&ClipboardError::BadDelay)), ErrorName::Internal);
        // The generic default does not claim a breakaway cause.
        let HostReply::Error { message, .. } = error(ErrorName::CopyUnavailable) else { panic!() };
        assert_ne!(message, BREAKAWAY_MESSAGE);
        assert!(!message.is_empty());
    }
}
