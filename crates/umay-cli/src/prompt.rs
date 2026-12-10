//! User input: hidden prompts on the terminal, or line-by-line from stdin.
//!
//! With `--password-stdin` every answer (master password first, then any
//! other prompt in the order the command asks) is read as one line from
//! stdin. That mode is never "interactive": confirmations that guard
//! dangerous actions must then be given as flags.

use std::io::{self, BufRead, IsTerminal, Read, Write};

use zeroize::Zeroizing;

use crate::error::{CliError, Result, exit};

/// Longest accepted input line.
const MAX_LINE: u64 = 64 * 1024;

/// Source of answers.
pub struct Prompter {
    stdin_mode: bool,
}

impl Prompter {
    /// `stdin_mode` = `--password-stdin`.
    pub fn new(stdin_mode: bool) -> Self {
        Self { stdin_mode }
    }

    /// Whether a person can answer prompts on a terminal.
    pub fn interactive(&self) -> bool {
        !self.stdin_mode && io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn stdin_line(label: &str) -> Result<Zeroizing<String>> {
        let mut line = Zeroizing::new(String::new());
        let n = io::stdin().lock().take(MAX_LINE).read_line(&mut line)?;
        if n == 0 {
            return Err(CliError::new(format!("stdin ended before \"{label}\" was answered")));
        }
        if !line.ends_with('\n') && n as u64 >= MAX_LINE {
            return Err(CliError::new("input line is too long"));
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }

    fn require_terminal(&self, label: &str) -> Result<()> {
        if self.interactive() {
            Ok(())
        } else {
            Err(CliError::with_code(
                exit::USAGE,
                format!("\"{label}\" needs a terminal; use --password-stdin to answer prompts from stdin"),
            ))
        }
    }

    /// A plain answer (not a secret: echoed on a terminal). The question goes
    /// to stderr; the answer is one line from stdin in every mode.
    pub fn line(question: &str) -> Result<Zeroizing<String>> {
        let mut err = io::stderr();
        write!(err, "{question} ")?;
        err.flush()?;
        Self::stdin_line(question)
    }

    /// A secret, without echo.
    pub fn secret(&mut self, label: &str) -> Result<Zeroizing<String>> {
        if self.stdin_mode {
            return Self::stdin_line(label);
        }
        self.require_terminal(label)?;
        let s = rpassword::prompt_password(format!("{label}: "))?;
        Ok(Zeroizing::new(s))
    }

    /// A new secret, typed twice on a terminal (once in stdin mode).
    pub fn new_secret(&mut self, label: &str) -> Result<Zeroizing<String>> {
        let first = self.secret(label)?;
        if !self.stdin_mode {
            let again = self.secret(&format!("{label} (again)"))?;
            if !umay_crypto::ct_eq(first.as_bytes(), again.as_bytes()) {
                return Err(CliError::new("the two entries do not match"));
            }
        }
        Ok(first)
    }

    /// A yes/no question on the terminal. Defaults to no, and is always "no"
    /// when nobody can answer (stdin mode, no terminal): callers then require
    /// an explicit flag instead.
    pub fn confirm(&mut self, question: &str) -> Result<bool> {
        if !self.interactive() {
            return Ok(false);
        }
        let mut err = io::stderr();
        write!(err, "{question} [y/N] ")?;
        err.flush()?;
        let answer = Self::stdin_line(question)?;
        Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}
