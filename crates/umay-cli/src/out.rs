//! Standard output. A closed pipe ends the command quietly (exit status 141)
//! instead of panicking like `println!` would.

use std::io::{self, Write};

use crate::error::Result;

/// Line-oriented writer for command results. Messages go to stderr instead.
pub struct Out {
    inner: io::Stdout,
}

impl Out {
    pub fn new() -> Self {
        Self { inner: io::stdout() }
    }

    /// Writes `s` and a newline.
    pub fn line(&mut self, s: &str) -> Result<()> {
        let mut l = self.inner.lock();
        l.write_all(s.as_bytes())?;
        l.write_all(b"\n")?;
        Ok(())
    }

    /// Writes raw bytes (no newline added).
    pub fn raw(&mut self, b: &[u8]) -> Result<()> {
        self.inner.lock().write_all(b)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.inner.flush()?;
        Ok(())
    }
}
