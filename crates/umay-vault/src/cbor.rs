//! A strict CBOR (RFC 8949) subset, `VAULT_FORMAT.md` §6.6 and §7.
//!
//! Accepted: unsigned and negative integers, byte strings, text strings,
//! definite-length arrays and maps with integer keys, `false`, `true`, `null`.
//!
//! Rejected: indefinite lengths, tags, floats, other simple values, duplicate
//! map keys, non-integer map keys, nesting deeper than [`MAX_DEPTH`], strings
//! longer than [`MAX_STRING`], arrays/maps longer than [`MAX_ITEMS`], invalid
//! UTF-8, and trailing bytes.
//!
//! The decoder never allocates more than the input could possibly contain, never
//! recurses deeper than [`MAX_DEPTH`], and never panics.
//!
//! The encoder writes RFC 8949 §4.2.1 deterministic encoding: shortest heads and
//! map keys sorted by their encoded bytes.
//!
//! Text and byte strings are zeroized on drop: decoded plaintext holds secrets.

#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use core::fmt;

use zeroize::Zeroizing;

/// Maximum nesting depth (§7).
pub const MAX_DEPTH: usize = 16;
/// Maximum byte or text string length in bytes (§7).
pub const MAX_STRING: usize = 1 << 20;
/// Maximum array or map length (§7).
pub const MAX_ITEMS: usize = 100_000;

/// A map key: a CBOR integer in `-2^64 ..= 2^64 - 1`.
pub type Key = i128;

/// A decoded CBOR value.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// Integer (major types 0 and 1).
    Int(i128),
    /// Byte string.
    Bytes(Zeroizing<Vec<u8>>),
    /// Text string.
    Text(Zeroizing<String>),
    /// Array.
    Array(Vec<Value>),
    /// Map with integer keys, in the order they were read or inserted.
    Map(Vec<(Key, Value)>),
    /// `false` / `true`.
    Bool(bool),
    /// `null`.
    Null,
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values hold decrypted item contents: show structure only.
        match self {
            Self::Int(_) => f.write_str("Int(..)"),
            Self::Bytes(b) => write!(f, "Bytes(len={})", b.len()),
            Self::Text(t) => write!(f, "Text(len={})", t.len()),
            Self::Array(a) => f.debug_list().entries(a).finish(),
            Self::Map(m) => f.debug_map().entries(m.iter().map(|(k, v)| (k, v))).finish(),
            Self::Bool(_) => f.write_str("Bool(..)"),
            Self::Null => f.write_str("Null"),
        }
    }
}

/// Why CBOR decoding failed. Carries no input data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CborError {
    /// Input ended inside a value.
    Truncated,
    /// Bytes left over after the top-level value.
    TrailingBytes,
    /// Indefinite length, tag, float or unsupported simple value.
    Unsupported,
    /// A string, array or map exceeds the limits.
    TooLarge,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Text string is not valid UTF-8.
    InvalidUtf8,
    /// A map key is not an integer.
    NonIntegerKey,
    /// The same key appears twice in a map.
    DuplicateKey,
    /// Reserved additional-information value (28..=30).
    Malformed,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated CBOR",
            Self::TrailingBytes => "trailing bytes after CBOR value",
            Self::Unsupported => "unsupported CBOR feature",
            Self::TooLarge => "CBOR value exceeds limits",
            Self::TooDeep => "CBOR nesting too deep",
            Self::InvalidUtf8 => "invalid UTF-8 in CBOR text",
            Self::NonIntegerKey => "non-integer CBOR map key",
            Self::DuplicateKey => "duplicate CBOR map key",
            Self::Malformed => "malformed CBOR",
        })
    }
}

impl std::error::Error for CborError {}

/// Decodes exactly one value occupying all of `input`.
///
/// # Errors
/// [`CborError`] on any violation of the subset or the limits.
pub fn decode(input: &[u8]) -> Result<Value, CborError> {
    let mut d = Decoder { input, pos: 0 };
    let v = d.value(0)?;
    if d.pos != input.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.input.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.input.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos = self.pos.checked_add(1).ok_or(CborError::Truncated)?;
        Ok(b)
    }

    /// Reads the argument for additional information `ai`.
    fn argument(&mut self, ai: u8) -> Result<u64, CborError> {
        Ok(match ai {
            0..=23 => u64::from(ai),
            24 => u64::from(self.byte()?),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| CborError::Truncated)?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| CborError::Truncated)?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| CborError::Truncated)?),
            28..=30 => return Err(CborError::Malformed),
            _ => return Err(CborError::Unsupported), // 31: indefinite length
        })
    }

    /// A length that must not exceed `max` nor the bytes left (each element
    /// needs at least `min_bytes_each` byte).
    fn length(&mut self, ai: u8, max: usize, min_bytes_each: usize) -> Result<usize, CborError> {
        let n = usize::try_from(self.argument(ai)?).map_err(|_| CborError::TooLarge)?;
        if n > max {
            return Err(CborError::TooLarge);
        }
        if n.checked_mul(min_bytes_each).is_none_or(|need| need > self.remaining()) {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth >= MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        match major {
            0 => Ok(Value::Int(i128::from(self.argument(ai)?))),
            // -1 - n for n <= u64::MAX always fits in i128.
            1 => Ok(Value::Int((-1i128).saturating_sub(i128::from(self.argument(ai)?)))),
            2 => {
                let n = self.length(ai, MAX_STRING, 1)?;
                Ok(Value::Bytes(Zeroizing::new(self.take(n)?.to_vec())))
            }
            3 => {
                let n = self.length(ai, MAX_STRING, 1)?;
                let bytes = Zeroizing::new(self.take(n)?.to_vec());
                let s = core::str::from_utf8(&bytes).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(Zeroizing::new(s.to_owned())))
            }
            4 => {
                let n = self.length(ai, MAX_ITEMS, 1)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value(depth.saturating_add(1))?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.length(ai, MAX_ITEMS, 2)?;
                let mut entries: Vec<(Key, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let Value::Int(k) = self.value(depth.saturating_add(1))? else {
                        return Err(CborError::NonIntegerKey);
                    };
                    let v = self.value(depth.saturating_add(1))?;
                    entries.push((k, v));
                }
                // Duplicate check: sort a list of keys (O(n log n), no hashing).
                let mut keys: Vec<Key> = entries.iter().map(|(k, _)| *k).collect();
                keys.sort_unstable();
                if keys.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
                    return Err(CborError::DuplicateKey);
                }
                Ok(Value::Map(entries))
            }
            6 => Err(CborError::Unsupported), // tags
            _ => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                // undefined, other simple values, floats, break
                _ => Err(CborError::Unsupported),
            },
        }
    }
}

/// Encodes deterministically (RFC 8949 §4.2.1).
#[must_use]
pub fn encode(v: &Value) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    write_value(&mut out, v);
    out
}

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    // Each branch's range check makes the narrowing casts lossless.
    #[allow(clippy::cast_possible_truncation)]
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=0xff => {
            out.push(m | 0x18);
            out.push(arg as u8);
        }
        0x100..=0xffff => {
            out.push(m | 0x19);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 0x1a);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 0x1b);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

fn write_int(out: &mut Vec<u8>, i: i128) {
    // Values outside -2^64..2^64 cannot be represented; they never come from the
    // decoder and Umay never creates them, so they are clamped rather than panicking.
    if i >= 0 {
        write_head(out, 0, u64::try_from(i).unwrap_or(u64::MAX));
    } else {
        let n = (-1i128).saturating_sub(i);
        write_head(out, 1, u64::try_from(n).unwrap_or(u64::MAX));
    }
}

fn write_len(out: &mut Vec<u8>, major: u8, len: usize) {
    write_head(out, major, u64::try_from(len).unwrap_or(u64::MAX));
}

fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Int(i) => write_int(out, *i),
        Value::Bytes(b) => {
            write_len(out, 2, b.len());
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            write_len(out, 3, t.len());
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(a) => {
            write_len(out, 4, a.len());
            for x in a {
                write_value(out, x);
            }
        }
        Value::Map(m) => {
            write_len(out, 5, m.len());
            let mut sorted: Vec<(Vec<u8>, &Value)> = m
                .iter()
                .map(|(k, v)| {
                    let mut kb = Vec::with_capacity(9);
                    write_int(&mut kb, *k);
                    (kb, v)
                })
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (kb, v) in sorted {
                out.extend_from_slice(&kb);
                write_value(out, v);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

impl Value {
    /// A text value.
    #[must_use]
    pub fn text(s: &str) -> Self {
        Self::Text(Zeroizing::new(s.to_owned()))
    }

    /// A byte string value.
    #[must_use]
    pub fn bytes(b: &[u8]) -> Self {
        Self::Bytes(Zeroizing::new(b.to_vec()))
    }

    /// An unsigned integer value.
    #[must_use]
    pub fn uint(u: u64) -> Self {
        Self::Int(i128::from(u))
    }

    /// A signed integer value.
    #[must_use]
    pub fn int(i: i64) -> Self {
        Self::Int(i128::from(i))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc8949_appendix_a_integers() {
        for (n, h) in [
            (0i128, "00"),
            (23, "17"),
            (24, "1818"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
            (18_446_744_073_709_551_615, "1bffffffffffffffff"),
            (-1, "20"),
            (-10, "29"),
            (-100, "3863"),
            (-1000, "3903e7"),
            (-18_446_744_073_709_551_616, "3bffffffffffffffff"),
        ] {
            assert_eq!(&encode(&Value::Int(n))[..], &hex(h)[..], "{n}");
            assert_eq!(decode(&hex(h)).unwrap(), Value::Int(n));
        }
    }

    #[test]
    fn rfc8949_appendix_a_other() {
        assert_eq!(decode(&hex("6449455446")).unwrap(), Value::text("IETF"));
        assert_eq!(decode(&hex("4401020304")).unwrap(), Value::bytes(&[1, 2, 3, 4]));
        assert_eq!(decode(&hex("f4")).unwrap(), Value::Bool(false));
        assert_eq!(decode(&hex("f6")).unwrap(), Value::Null);
        assert_eq!(decode(&hex("a201020304")).unwrap(), Value::Map(vec![(1, Value::Int(2)), (3, Value::Int(4))]));
    }

    #[test]
    fn rejects_unsupported() {
        for (h, e) in [
            ("5f42010243030405ff", CborError::Unsupported), // indefinite bytes
            ("9fff", CborError::Unsupported),               // indefinite array
            ("c11a514b67b0", CborError::Unsupported),       // tag
            ("f93c00", CborError::Unsupported),             // half float
            ("fb3ff199999999999a", CborError::Unsupported), // double
            ("f7", CborError::Unsupported),                 // undefined
            ("1c", CborError::Malformed),
            ("a1616101", CborError::NonIntegerKey), // {"a": 1}
            ("a201010102", CborError::DuplicateKey),
            ("62c328", CborError::InvalidUtf8),
            ("0000", CborError::TrailingBytes),
            ("18", CborError::Truncated),
            ("", CborError::Truncated),
            ("5a ffffffff".replace(' ', "").as_str(), CborError::TooLarge),
            ("9a000186a1", CborError::TooLarge),  // array of 100001
            ("9a000186a0", CborError::Truncated), // claims 100000 elements, has none
        ] {
            assert_eq!(decode(&hex(h)).unwrap_err(), e, "{h}");
        }
    }

    #[test]
    fn depth_limit() {
        let mut ok = vec![0x81u8; MAX_DEPTH - 1];
        ok.push(0x00);
        assert!(decode(&ok).is_ok());
        let mut deep = vec![0x81u8; MAX_DEPTH];
        deep.push(0x00);
        assert_eq!(decode(&deep).unwrap_err(), CborError::TooDeep);
    }

    #[test]
    fn map_keys_sorted_deterministically() {
        let m = Value::Map(vec![(10, Value::Null), (-1, Value::Null), (1, Value::Null), (100, Value::Null)]);
        // keys: 1 (01), 10 (0a), 100 (1864), -1 (20)
        assert_eq!(&encode(&m)[..], &hex("a401f60af61864f620f6")[..]);
    }

    #[test]
    fn debug_hides_contents() {
        let v = Value::Map(vec![(1, Value::text("hunter2")), (2, Value::bytes(b"\x99"))]);
        let s = format!("{v:?}");
        assert!(!s.contains("hunter2") && !s.contains("153"), "{s}");
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<u64>().prop_map(Value::uint),
            any::<i64>().prop_map(Value::int),
            Just(Value::Int(-18_446_744_073_709_551_616)),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(|b| Value::bytes(&b)),
            ".{0,20}".prop_map(|s: String| Value::text(&s)),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
        ];
        leaf.prop_recursive(6, 64, 8, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
                proptest::collection::btree_map(any::<i64>(), inner, 0..8)
                    .prop_map(|m| Value::Map(m.into_iter().map(|(k, v)| (i128::from(k), v)).collect())),
            ]
        })
    }

    fn sort_maps(v: &mut Value) {
        match v {
            Value::Array(a) => a.iter_mut().for_each(sort_maps),
            Value::Map(m) => {
                for (_, v) in m.iter_mut() {
                    sort_maps(v);
                }
                let enc = |k: &Key| {
                    let mut b = Vec::new();
                    write_int(&mut b, *k);
                    b
                };
                m.sort_by_key(|a| enc(&a.0));
            }
            _ => {}
        }
    }

    proptest! {
        #[test]
        fn roundtrip(v in arb_value()) {
            let enc = encode(&v);
            let mut dec = decode(&enc).unwrap();
            let mut expect = v.clone();
            sort_maps(&mut expect);
            sort_maps(&mut dec);
            prop_assert_eq!(&dec, &expect);
            // Deterministic: re-encoding the decoded value gives the same bytes.
            prop_assert_eq!(&encode(&dec)[..], &enc[..]);
        }

        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode(&bytes);
        }
    }
}
