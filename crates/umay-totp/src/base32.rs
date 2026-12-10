//! RFC 4648 Base32 (the alphabet `otpauth://` secrets use).
//!
//! Decoding is lenient where authenticator apps are: case-insensitive,
//! spaces, hyphens and trailing `=` padding are ignored. Anything else is an
//! error. Output is zeroized on drop.

use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Why a Base32 string was rejected. Carries no input data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base32Error {
    /// A character outside the alphabet, or padding in the middle.
    InvalidCharacter,
    /// The length cannot come from whole bytes (1, 3 or 6 trailing symbols),
    /// or the unused trailing bits are not zero.
    InvalidLength,
}

fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

/// Decodes Base32. `max_out` bounds the output so huge inputs are refused
/// before any allocation proportional to them.
///
/// # Errors
/// [`Base32Error`].
pub fn decode(input: &str, max_out: usize) -> Result<Zeroizing<Vec<u8>>, Base32Error> {
    let trimmed = input.trim_end_matches(['=', ' ']);
    let mut out = Zeroizing::new(Vec::with_capacity(max_out.min(trimmed.len() * 5 / 8 + 1)));
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut symbols: usize = 0;
    for &c in trimmed.as_bytes() {
        if c == b' ' || c == b'-' {
            continue;
        }
        let v = value(c).ok_or(Base32Error::InvalidCharacter)?;
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        symbols += 1;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_out {
                return Err(Base32Error::InvalidLength);
            }
            // Masked to one byte.
            #[allow(clippy::cast_possible_truncation)]
            out.push((acc >> bits) as u8);
            acc &= (1u64 << bits) - 1;
        }
    }
    // Valid final groups have 0, 2, 4, 5 or 7 symbols; leftover bits must be zero.
    if matches!(symbols % 8, 1 | 3 | 6) || acc != 0 {
        return Err(Base32Error::InvalidLength);
    }
    Ok(out)
}

/// Encodes without padding (the form authenticator apps expect).
#[must_use]
pub fn encode(data: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(data.len().div_ceil(5) * 8));
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1u64 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    zeroize::Zeroize::zeroize(&mut acc);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        let v: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ];
        for (raw, enc) in v {
            assert_eq!(encode(raw).as_str(), enc);
            assert_eq!(decode(enc, 64).unwrap().as_slice(), raw);
        }
        // Padded, lower case and grouped forms decode too.
        assert_eq!(decode("mzxw6ytboi======", 64).unwrap().as_slice(), b"foobar");
        assert_eq!(decode("MZXW 6YTB OI", 64).unwrap().as_slice(), b"foobar");
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(decode("MZXW1", 64), Err(Base32Error::InvalidCharacter));
        assert_eq!(decode("MZ=XW", 64), Err(Base32Error::InvalidCharacter));
        assert_eq!(decode("M", 64), Err(Base32Error::InvalidLength));
        assert_eq!(decode("MZX", 64), Err(Base32Error::InvalidLength));
        // Non-zero trailing bits: "MZ" is canonical for "f", "M3" is not.
        assert_eq!(decode("M3", 64), Err(Base32Error::InvalidLength));
        assert_eq!(decode("MZXW6YTBOI", 5), Err(Base32Error::InvalidLength));
        assert_eq!(decode("é", 64), Err(Base32Error::InvalidCharacter));
    }
}
