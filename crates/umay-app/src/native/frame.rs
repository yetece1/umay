//! Native messaging frames: a `u32` little-endian length, then that many
//! bytes of UTF-8 JSON.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// Largest frame the host accepts from the browser.
pub const MAX_IN: usize = 64 * 1024;
/// Largest frame the host sends (the browser's limit is 1 MiB).
pub const MAX_OUT: usize = 1024 * 1024 - 64 * 1024;

/// Why a frame could not be read or written.
#[derive(Debug)]
pub enum FrameError {
    /// Clean end of input before the first byte of a length prefix.
    Eof,
    /// The frame exceeds [`MAX_IN`] (reading) or [`MAX_OUT`] (writing).
    TooLarge,
    /// The stream failed or ended inside a frame.
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Eof => f.write_str("end of input"),
            Self::TooLarge => f.write_str("frame too large"),
            Self::Io(e) => write!(f, "frame i/o error: {}", e.kind()),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads one frame body. The length is checked before any body byte is read
/// or allocated.
///
/// # Errors
/// [`FrameError::Eof`] when the input ends cleanly before a prefix,
/// [`FrameError::TooLarge`] above [`MAX_IN`], [`FrameError::Io`] otherwise
/// (including a prefix or body cut short).
pub fn read_frame(r: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut prefix = [0u8; 4];
    let mut got = 0;
    while got < prefix.len() {
        match r.read(&mut prefix[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Eof),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_le_bytes(prefix) as usize;
    if len > MAX_IN {
        return Err(FrameError::TooLarge);
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body)?;
    Ok(body)
}

/// Writes one frame with a single `write_all`, then flushes. The frame is
/// assembled in a zeroized buffer, so an unbuffered writer sees it whole and
/// no copy of a secret reply outlives the call here.
///
/// # Errors
/// [`FrameError::TooLarge`] when `json` exceeds [`MAX_OUT`] (nothing is
/// written), [`FrameError::Io`] when the stream fails.
pub fn write_frame(w: &mut impl Write, json: &[u8]) -> Result<(), FrameError> {
    if json.len() > MAX_OUT {
        return Err(FrameError::TooLarge);
    }
    let len = u32::try_from(json.len()).map_err(|_| FrameError::TooLarge)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + json.len()));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(json);
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that fails the test if the body is touched.
    struct PrefixOnly(Vec<u8>);
    impl Read for PrefixOnly {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.0.is_empty(), "body read after oversized prefix");
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }

    #[test]
    fn frame_round_trip() {
        let mut out = Vec::new();
        write_frame(&mut out, b"{\"type\":\"challenge\"}").unwrap();
        assert_eq!(&out[..4], &20u32.to_le_bytes());
        let body = read_frame(&mut out.as_slice()).unwrap();
        assert_eq!(&body[..], b"{\"type\":\"challenge\"}");
    }

    #[test]
    fn frame_rejects_over_64k_in() {
        let prefix = u32::try_from(MAX_IN + 1).unwrap().to_le_bytes().to_vec();
        assert!(matches!(read_frame(&mut PrefixOnly(prefix)), Err(FrameError::TooLarge)));
        // Exactly MAX_IN is fine.
        let mut ok = u32::try_from(MAX_IN).unwrap().to_le_bytes().to_vec();
        ok.extend(vec![b' '; MAX_IN]);
        assert_eq!(read_frame(&mut ok.as_slice()).unwrap().len(), MAX_IN);
    }

    #[test]
    fn frame_eof_before_prefix_is_eof() {
        assert!(matches!(read_frame(&mut [].as_slice()), Err(FrameError::Eof)));
    }

    #[test]
    fn frame_short_prefix_and_short_body_are_io_errors() {
        assert!(matches!(read_frame(&mut [1u8, 0].as_slice()), Err(FrameError::Io(_))));
        let mut short = 10u32.to_le_bytes().to_vec();
        short.extend(b"abc");
        assert!(matches!(read_frame(&mut short.as_slice()), Err(FrameError::Io(_))));
    }

    /// Counts `write` calls and flushes; accepts every byte at once.
    #[derive(Default)]
    struct Calls {
        writes: Vec<usize>,
        flushes: usize,
    }
    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.push(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn frame_is_one_write_then_a_flush() {
        // The host writes to an unbuffered handle: one frame, one write.
        let mut w = Calls::default();
        write_frame(&mut w, b"{\"type\":\"challenge\"}").unwrap();
        assert_eq!(w.writes, [4 + 20]);
        assert_eq!(w.flushes, 1);
    }

    #[test]
    fn write_over_limit_is_too_large() {
        let mut out = Vec::new();
        assert!(matches!(write_frame(&mut out, &vec![b'a'; MAX_OUT + 1]), Err(FrameError::TooLarge)));
        assert!(out.is_empty());
        write_frame(&mut out, &vec![b'a'; MAX_OUT]).unwrap();
    }
}
