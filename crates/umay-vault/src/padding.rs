//! Plaintext framing and padding, `VAULT_FORMAT.md` §6.3.
//!
//! ```text
//! plaintext = body_len (u32 LE) || body || zero padding
//! ```
//!
//! The padded length `L` is the next multiple of 256 if `4 + body_len <= 16384`,
//! otherwise the Padmé length.

#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use zeroize::Zeroizing;

const BUCKET: usize = 256;
const BUCKET_LIMIT: usize = 16_384;

/// Padded length for an unpadded length `n = 4 + body_len`.
///
/// Returns `None` if the result would overflow `usize`.
#[must_use]
pub fn padded_len(n: usize) -> Option<usize> {
    if n <= BUCKET_LIMIT {
        // n == 0 still gets one bucket, so every record has a non-empty plaintext.
        return n.max(1).checked_next_multiple_of(BUCKET);
    }
    padme(n)
}

/// Padmé (Nikitin et al., 2019): keep the top `floor(log2(E)) + 1` bits of `L`
/// where `E = floor(log2(L))`, rounding up.
#[must_use]
pub fn padme(l: usize) -> Option<usize> {
    if l < 2 {
        return Some(l);
    }
    let e = usize::BITS.checked_sub(1)?.checked_sub(l.leading_zeros())?; // floor(log2 l)
    let s = u32::BITS.checked_sub(e.leading_zeros())?; // floor(log2 e) + 1
    let last_bits = e.checked_sub(s)?;
    let mask = 1usize.checked_shl(last_bits)?.checked_sub(1)?;
    Some(l.checked_add(mask)? & !mask)
}

/// Frames and pads `body`.
///
/// Returns `None` if `body` is longer than `u32::MAX` (callers enforce much
/// smaller limits first).
#[must_use]
pub fn frame(body: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let body_len = u32::try_from(body.len()).ok()?;
    let n = body.len().checked_add(4)?;
    let l = padded_len(n)?;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(l).ok()?;
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(l, 0);
    Some(out)
}

/// Checks framing and zero padding and returns the body.
///
/// Returns `None` if the plaintext is shorter than 4 bytes, `body_len` exceeds
/// `L - 4`, or any padding byte is non-zero.
#[must_use]
pub fn unframe(plaintext: &[u8]) -> Option<&[u8]> {
    let (len_bytes, rest) = plaintext.split_first_chunk::<4>()?;
    let body_len = usize::try_from(u32::from_le_bytes(*len_bytes)).ok()?;
    let (body, padding) = rest.split_at_checked(body_len)?;
    // Constant-time is not needed: this runs only after authentication succeeded.
    if padding.iter().any(|&b| b != 0) {
        return None;
    }
    Some(body)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn buckets() {
        assert_eq!(padded_len(4), Some(256));
        assert_eq!(padded_len(256), Some(256));
        assert_eq!(padded_len(257), Some(512));
        assert_eq!(padded_len(16_384), Some(16_384));
    }

    #[test]
    fn padme_values() {
        // Values from the PURBs paper's definition, computed by hand:
        // L=16385: E=14, S=4, lastBits=10 -> round up to 1024 -> 17408.
        assert_eq!(padded_len(16_385), Some(17_408));
        // L=1_000_000: E=19, S=5, lastBits=14 -> 16384 multiple -> 1_015_808.
        assert_eq!(padme(1_000_000), Some(1_015_808));
        // Exact power of two stays.
        assert_eq!(padme(1 << 20), Some(1 << 20));
        assert_eq!(padme(usize::MAX), None);
    }

    #[test]
    fn unframe_rejects_bad_padding_and_length() {
        let mut f = frame(b"hello").unwrap().to_vec();
        assert_eq!(unframe(&f), Some(&b"hello"[..]));
        f[100] = 1;
        assert_eq!(unframe(&f), None);
        let mut f = frame(b"hello").unwrap().to_vec();
        f[..4].copy_from_slice(&253u32.to_le_bytes());
        assert_eq!(unframe(&f), None);
        assert_eq!(unframe(&[1, 0, 0]), None);
        assert_eq!(unframe(&u32::MAX.to_le_bytes()), None);
    }

    proptest! {
        #[test]
        fn roundtrip(body in proptest::collection::vec(any::<u8>(), 0..20_000)) {
            let f = frame(&body).unwrap();
            prop_assert_eq!(f.len(), padded_len(body.len() + 4).unwrap());
            prop_assert!(f.len() >= body.len() + 4);
            prop_assert_eq!(unframe(&f), Some(&body[..]));
        }

        #[test]
        fn padme_monotonic_and_bounded(l in 2usize..(1 << 40)) {
            let p = padme(l).unwrap();
            prop_assert!(p >= l);
            // Overhead is at most ~12% for these sizes (paper: < 1/(2 log2 L) relative).
            prop_assert!(p - l <= l / 8 + 1);
            prop_assert!(padme(l + 1).unwrap() >= p);
        }
    }
}
