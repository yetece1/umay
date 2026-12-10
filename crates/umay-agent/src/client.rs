//! Talking to the agent. Each [`Client::call`] uses a fresh connection
//! (`Hello`, one request, one response), so a client that waits on the user
//! between calls never runs into the agent's read timeout. A [`Session`]
//! keeps one connection for requests bound to it (an extension challenge and
//! the signed request that uses it).

use core::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;

use umay_sys::ipc::{ConnectError, Endpoint, Stream};

use crate::frame::{self, FrameError};
use crate::proto::{ErrorCode, PROTOCOL, Request, Response};

/// How long to wait for a reply (an unlock runs Argon2id).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(120);

/// Why a call failed.
#[derive(Debug)]
pub enum ClientError {
    /// No agent is listening.
    NotRunning,
    /// The endpoint is not owned by this user; never used.
    WrongOwner,
    /// The agent is another build.
    VersionMismatch {
        /// The agent's build id.
        agent: String,
    },
    /// The connection broke after the request was sent: the outcome is unknown.
    Lost,
    /// The agent answered with an error.
    Agent {
        /// What kind.
        code: ErrorCode,
        /// Secret-free text for the user.
        message: String,
    },
    /// Before the request was sent.
    Io(io::Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("the agent is not running"),
            Self::WrongOwner => f.write_str("the agent endpoint is not owned by this user; refusing to use it"),
            Self::VersionMismatch { .. } => {
                f.write_str("the running agent is from another Umay build; run `umay agent stop`")
            }
            Self::Lost => f.write_str("the agent stopped before answering"),
            Self::Agent { message, .. } => f.write_str(message),
            Self::Io(e) => write!(f, "cannot reach the agent: {e}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<ConnectError> for ClientError {
    fn from(e: ConnectError) -> Self {
        match e {
            ConnectError::NotRunning => Self::NotRunning,
            ConnectError::WrongOwner => Self::WrongOwner,
            e @ ConnectError::UnsafeDir(_) => Self::Io(io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())),
            ConnectError::Io(e) => Self::Io(e),
        }
    }
}

/// A client of the agent for one state directory.
#[derive(Debug)]
pub struct Client {
    ep: Endpoint,
    build: String,
}

impl Client {
    /// Checks that an agent of this `build` runs for `state_dir`.
    ///
    /// # Errors
    /// [`ClientError::NotRunning`], [`ClientError::VersionMismatch`], ...
    pub fn connect(state_dir: &Path, build: &str) -> Result<Self, ClientError> {
        let ep = Endpoint::for_state_dir(state_dir).map_err(ClientError::Io)?;
        let c = Self { ep, build: build.to_owned() };
        drop(c.open()?);
        Ok(c)
    }

    fn open(&self) -> Result<Stream, ClientError> {
        let mut s = Stream::connect(&self.ep)?;
        s.set_read_timeout(Some(REPLY_TIMEOUT)).map_err(ClientError::Io)?;
        frame::write_request(&mut s, &Request::Hello { protocol: PROTOCOL, build: self.build.clone() })
            .map_err(ClientError::Io)?;
        match frame::read_response(&mut s) {
            Ok(Response::Hello { .. }) => Ok(s),
            Ok(Response::Error { code: ErrorCode::VersionMismatch, message }) => {
                Err(ClientError::VersionMismatch { agent: message })
            }
            Ok(Response::Error { code, message }) => Err(ClientError::Agent { code, message }),
            // The agent is shutting down.
            Err(FrameError::Closed) => Err(ClientError::NotRunning),
            Ok(_) | Err(_) => Err(ClientError::Io(io::ErrorKind::InvalidData.into())),
        }
    }

    /// Stops the agent for `state_dir`, whatever its build (same protocol).
    /// Returns `false` if none was running.
    ///
    /// # Errors
    /// [`ClientError`] other than "not running".
    pub fn stop_any(state_dir: &Path) -> Result<bool, ClientError> {
        let ep = Endpoint::for_state_dir(state_dir).map_err(ClientError::Io)?;
        let mut s = match Stream::connect(&ep) {
            Ok(s) => s,
            Err(ConnectError::NotRunning) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        s.set_read_timeout(Some(REPLY_TIMEOUT)).map_err(ClientError::Io)?;
        // Any build string: a mismatch is expected and only allows Stop.
        frame::write_request(&mut s, &Request::Hello { protocol: PROTOCOL, build: String::from("stop") })
            .map_err(ClientError::Io)?;
        match frame::read_response(&mut s) {
            Ok(Response::Hello { .. } | Response::Error { code: ErrorCode::VersionMismatch, .. }) => {}
            Ok(Response::Error { code, message }) => return Err(ClientError::Agent { code, message }),
            Err(FrameError::Closed) => return Ok(false),
            Ok(_) | Err(_) => return Err(ClientError::Io(io::ErrorKind::InvalidData.into())),
        }
        frame::write_request(&mut s, &Request::Stop).map_err(ClientError::Io)?;
        match frame::read_response(&mut s) {
            Ok(Response::Ok) => Ok(true),
            Ok(Response::Error { code, message }) => Err(ClientError::Agent { code, message }),
            _ => Err(ClientError::Lost),
        }
    }

    /// Opens one connection (after `Hello`) for several requests.
    ///
    /// # Errors
    /// As [`Client::connect`].
    pub fn session(&self) -> Result<Session, ClientError> {
        Ok(Session { stream: self.open()? })
    }

    /// Sends one request on a fresh connection. An agent error reply becomes
    /// [`ClientError::Agent`].
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::Lost`] means the request may or may
    /// not have been carried out.
    pub fn call(&mut self, r: &Request) -> Result<Response, ClientError> {
        self.session()?.call(r)
    }
}

/// One open, greeted connection to the agent. The agent closes it after a
/// refused extension request; later calls then fail, they do not hang.
pub struct Session {
    stream: Stream,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session { .. }")
    }
}

impl Session {
    /// Sends one request on this connection. An agent error reply becomes
    /// [`ClientError::Agent`].
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::Lost`] means the request may or may
    /// not have been carried out.
    pub fn call(&mut self, r: &Request) -> Result<Response, ClientError> {
        frame::write_request(&mut self.stream, r).map_err(ClientError::Io)?;
        match frame::read_response(&mut self.stream) {
            Ok(Response::Error { code, message }) => Err(ClientError::Agent { code, message }),
            Ok(resp) => Ok(resp),
            Err(_) => Err(ClientError::Lost),
        }
    }
}
