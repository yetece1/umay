//! Length-prefixed framing: a 4-byte big-endian length, then one strict-CBOR
//! value. The length is checked against [`MAX_FRAME`] before anything is
//! allocated, and the frame buffer is zeroized after decoding.

use core::fmt;
use std::io::{self, Read, Write};

use umay_vault::cbor::{self, CborError, Value};
use zeroize::Zeroizing;

use crate::proto::{MAX_FRAME, ProtoError, Request, Response};

/// Why a frame could not be read. Carries no message data.
#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the connection before a new frame started.
    Closed,
    /// The announced length exceeds [`MAX_FRAME`].
    TooLarge,
    /// Transport error, including a connection closed mid-frame.
    Io(io::Error),
    /// Not valid strict CBOR.
    Cbor(CborError),
    /// Valid CBOR, but not a protocol message.
    Proto(ProtoError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the connection was closed"),
            Self::TooLarge => f.write_str("agent message too large"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Cbor(e) => write!(f, "malformed agent message ({e})"),
            Self::Proto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Writes one frame. The encoded bytes are zeroized afterwards.
///
/// # Errors
/// I/O errors; [`io::ErrorKind::InvalidInput`] if the value exceeds [`MAX_FRAME`].
pub fn write_frame(w: &mut impl Write, v: &Value) -> io::Result<()> {
    let bytes = cbor::encode(v);
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "agent message too large"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // One write per frame keeps frames contiguous on the wire.
    let mut buf = Zeroizing::new(Vec::with_capacity(4 + bytes.len()));
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&bytes);
    w.write_all(&buf)?;
    w.flush()
}

/// Reads one frame.
///
/// # Errors
/// [`FrameError`].
pub fn read_frame(r: &mut impl Read) -> Result<Value, FrameError> {
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        let rest = head.get_mut(got..).ok_or(FrameError::TooLarge)?;
        match r.read(rest) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = usize::try_from(u32::from_be_bytes(head)).map_err(|_| FrameError::TooLarge)?;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body)?;
    cbor::decode(&body).map_err(FrameError::Cbor)
}

/// Writes a request frame.
///
/// # Errors
/// As [`write_frame`].
pub fn write_request(w: &mut impl Write, r: &Request) -> io::Result<()> {
    write_frame(w, &r.to_value())
}

/// Writes a response frame.
///
/// # Errors
/// As [`write_frame`].
pub fn write_response(w: &mut impl Write, r: &Response) -> io::Result<()> {
    write_frame(w, &r.to_value())
}

/// Reads and decodes a request frame.
///
/// # Errors
/// [`FrameError`].
pub fn read_request(r: &mut impl Read) -> Result<Request, FrameError> {
    Request::from_value(read_frame(r)?).map_err(FrameError::Proto)
}

/// Reads and decodes a response frame.
///
/// # Errors
/// [`FrameError`].
pub fn read_response(r: &mut impl Read) -> Result<Response, FrameError> {
    Response::from_value(read_frame(r)?).map_err(FrameError::Proto)
}
