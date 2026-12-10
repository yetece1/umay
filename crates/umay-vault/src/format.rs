//! Binary container: header, key slots and records, `VAULT_FORMAT.md` §6.1–§6.2, §7.
//!
//! This module only checks structure. It never decrypts; see [`crate::Vault`].
//! Every length is checked against the §7 limits before anything is allocated.

#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use core::fmt;

use umay_crypto::hash::{HASH_LEN, labeled_sha256};
use umay_crypto::labels::{self, push_label};
use umay_crypto::{ID_LEN, KdfParams, NONCE_LEN, SALT_LEN, SlotType, TAG_LEN, WRAPPED_KEY_LEN, WrappedKey};

/// File magic, `"\x89UMAY\r\n\x1a"`.
pub const MAGIC: [u8; 8] = [0x89, b'U', b'M', b'A', b'Y', 0x0D, 0x0A, 0x1A];
/// Major format version written and read by this implementation.
pub const FORMAT_MAJOR: u16 = 1;
/// Minor format version written for new files.
pub const FORMAT_MINOR: u16 = 0;
/// Bytes before the header body: magic, major, minor, `header_len`.
pub const PREAMBLE_LEN: usize = 16;
/// Fixed part of the header body before the slots.
pub const HEADER_BODY_FIXED: usize = 24;
/// Size of one key slot.
pub const SLOT_LEN: usize = 136;
/// Maximum number of key slots.
pub const MAX_SLOTS: usize = 8;
/// Record framing before the ciphertext: `ct_len` and nonce.
pub const RECORD_PREFIX: usize = 4 + NONCE_LEN;

/// Maximum vault file size (§7).
pub const MAX_FILE_LEN: usize = 128 << 20;
/// Maximum manifest ciphertext length (§7).
pub const MAX_MANIFEST_CT: usize = 16 << 20;
/// Maximum item ciphertext length (§7).
pub const MAX_ITEM_CT: usize = 2 << 20;
/// Maximum number of items, tombstones included (§7).
pub const MAX_ITEMS: usize = 100_000;
/// Smallest valid ciphertext: one 256-byte padding bucket plus the tag.
pub const MIN_CT: usize = 256 + TAG_LEN;

const KDF_ARGON2ID: u8 = 1;

/// File kind (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A vault.
    Vault,
    /// An encrypted backup (one password-only slot).
    Backup,
}

impl FileKind {
    /// Wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Vault => 1,
            Self::Backup => 2,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Vault),
            2 => Some(Self::Backup),
            _ => None,
        }
    }
}

/// One key slot (136 bytes on disk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySlot {
    /// Slot type.
    pub slot_type: SlotType,
    /// Random slot id, unique within the file.
    pub slot_id: [u8; ID_LEN],
    /// Argon2id parameters.
    pub params: KdfParams,
    /// Argon2id salt.
    pub salt: [u8; SALT_LEN],
    /// The wrapped Vault Key.
    pub wrapped: WrappedKey,
}

/// The plaintext, authenticated header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Minor version: a reader may open a higher minor (§13).
    pub format_minor: u16,
    /// Vault or backup.
    pub file_kind: FileKind,
    /// Starts at 1, incremented on every `rekey`.
    pub key_epoch: u32,
    /// Random vault id.
    pub vault_id: [u8; ID_LEN],
    /// Key slots, 1..=8.
    pub slots: Vec<KeySlot>,
}

/// A record as stored: nonce and ciphertext with tag.
#[derive(Clone, PartialEq, Eq)]
pub struct RawRecord {
    /// Random nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the tag.
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for RawRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawRecord").field("ct_len", &self.ciphertext.len()).finish_non_exhaustive()
    }
}

/// A structurally valid file, not yet decrypted.
#[derive(Debug, Clone)]
pub struct Container {
    /// Parsed header.
    pub header: Header,
    /// `H`, the header hash over the header bytes exactly as stored.
    pub header_hash: [u8; HASH_LEN],
    /// The manifest record.
    pub manifest: RawRecord,
    /// Item records in file order.
    pub items: Vec<RawRecord>,
}

/// Why a file was rejected before decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// Wrong magic: not an Umay file.
    NotAVault,
    /// `format_major` is not 1.
    UnsupportedVersion,
    /// Larger than the file size limit.
    TooLarge,
    /// Structurally invalid. The reason is a fixed string for diagnostics.
    Corrupted(&'static str),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAVault => f.write_str("not an Umay vault file"),
            Self::UnsupportedVersion => f.write_str("unsupported vault format version"),
            Self::TooLarge => f.write_str("vault file is too large"),
            Self::Corrupted(why) => write!(f, "vault file is damaged ({why})"),
        }
    }
}

impl std::error::Error for FormatError {}

/// Little-endian cursor over untrusted bytes. Never panics.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or(FormatError::Corrupted(what))?;
        let s = self.buf.get(self.pos..end).ok_or(FormatError::Corrupted(what))?;
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], FormatError> {
        self.take(N, what)?.try_into().map_err(|_| FormatError::Corrupted(what))
    }

    fn u8(&mut self, what: &'static str) -> Result<u8, FormatError> {
        Ok(self.array::<1>(what)?[0])
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

/// Header length for a slot count.
#[must_use]
pub fn header_body_len(slot_count: usize) -> usize {
    HEADER_BODY_FIXED.saturating_add(SLOT_LEN.saturating_mul(slot_count))
}

fn parse_slot(r: &mut Reader<'_>) -> Result<KeySlot, FormatError> {
    let slot_type = SlotType::from_u8(r.u8("slot type")?).ok_or(FormatError::Corrupted("slot type"))?;
    if r.u8("kdf alg")? != KDF_ARGON2ID {
        return Err(FormatError::Corrupted("kdf alg"));
    }
    if r.u16("slot reserved")? != 0 {
        return Err(FormatError::Corrupted("slot reserved"));
    }
    let slot_id = r.array("slot id")?;
    let params = KdfParams { m_cost_kib: r.u32("m")?, t_cost: r.u32("t")?, p_cost: r.u32("p")? };
    // Floor and ceiling before Argon2 ever runs (§5, §8 step 3).
    params.validate(slot_type).map_err(|_| FormatError::Corrupted("kdf params"))?;
    let salt = r.array("salt")?;
    let nonce = r.array("slot nonce")?;
    let ciphertext: [u8; WRAPPED_KEY_LEN] = r.array("wrapped key")?;
    Ok(KeySlot { slot_type, slot_id, params, salt, wrapped: WrappedKey { nonce, ciphertext } })
}

fn check_slot_rules(kind: FileKind, slots: &[KeySlot]) -> Result<(), FormatError> {
    match kind {
        FileKind::Vault if slots.iter().all(|s| s.slot_type == SlotType::PasswordAndSecretKey) => {}
        FileKind::Backup if matches!(slots, [s] if s.slot_type == SlotType::PasswordOnly) => {}
        _ => return Err(FormatError::Corrupted("slot rules")),
    }
    let mut ids: Vec<[u8; ID_LEN]> = slots.iter().map(|s| s.slot_id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        return Err(FormatError::Corrupted("duplicate slot id"));
    }
    Ok(())
}

/// Parses and validates the header. Returns the header and its byte length.
///
/// # Errors
/// [`FormatError`] for anything that violates §6.1.
pub fn parse_header(file: &[u8]) -> Result<(Header, usize), FormatError> {
    let mut r = Reader { buf: file, pos: 0 };
    if r.take(MAGIC.len(), "magic").map_err(|_| FormatError::NotAVault)? != MAGIC {
        return Err(FormatError::NotAVault);
    }
    if r.u16("major")? != FORMAT_MAJOR {
        return Err(FormatError::UnsupportedVersion);
    }
    let format_minor = r.u16("minor")?;
    let header_len = usize::try_from(r.u32("header len")?).map_err(|_| FormatError::Corrupted("header len"))?;
    if header_len > header_body_len(MAX_SLOTS) {
        return Err(FormatError::Corrupted("header len"));
    }
    let body = r.take(header_len, "header body")?;
    let mut b = Reader { buf: body, pos: 0 };
    let file_kind = FileKind::from_u8(b.u8("file kind")?).ok_or(FormatError::Corrupted("file kind"))?;
    let slot_count = usize::from(b.u8("slot count")?);
    if !(1..=MAX_SLOTS).contains(&slot_count) || header_len != header_body_len(slot_count) {
        return Err(FormatError::Corrupted("slot count"));
    }
    if b.u16("reserved")? != 0 {
        return Err(FormatError::Corrupted("reserved"));
    }
    let key_epoch = b.u32("key epoch")?;
    if key_epoch == 0 {
        return Err(FormatError::Corrupted("key epoch"));
    }
    let vault_id = b.array("vault id")?;
    let mut slots = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        slots.push(parse_slot(&mut b)?);
    }
    if !b.at_end() {
        return Err(FormatError::Corrupted("header len"));
    }
    check_slot_rules(file_kind, &slots)?;
    Ok((Header { format_minor, file_kind, key_epoch, vault_id, slots }, r.pos))
}

impl Header {
    /// Serializes the header exactly as §6.1 lays it out.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let body_len = header_body_len(self.slots.len());
        let mut out = Vec::with_capacity(PREAMBLE_LEN.saturating_add(body_len));
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_MAJOR.to_le_bytes());
        out.extend_from_slice(&self.format_minor.to_le_bytes());
        out.extend_from_slice(&u32::try_from(body_len).unwrap_or(u32::MAX).to_le_bytes());
        out.push(self.file_kind.to_u8());
        out.push(u8::try_from(self.slots.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.key_epoch.to_le_bytes());
        out.extend_from_slice(&self.vault_id);
        for s in &self.slots {
            out.push(s.slot_type.to_u8());
            out.push(KDF_ARGON2ID);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&s.slot_id);
            out.extend_from_slice(&s.params.m_cost_kib.to_le_bytes());
            out.extend_from_slice(&s.params.t_cost.to_le_bytes());
            out.extend_from_slice(&s.params.p_cost.to_le_bytes());
            out.extend_from_slice(&s.salt);
            out.extend_from_slice(&s.wrapped.nonce);
            out.extend_from_slice(&s.wrapped.ciphertext);
        }
        out
    }

    /// `AAD_slot` (§4.3) for a slot of this header. `slot.wrapped` is not part of it.
    #[must_use]
    pub fn slot_aad(&self, slot: &KeySlot) -> Vec<u8> {
        let mut a = Vec::with_capacity(128);
        push_label(&mut a, labels::AAD_SLOT);
        a.extend_from_slice(&FORMAT_MAJOR.to_le_bytes());
        a.push(self.file_kind.to_u8());
        a.extend_from_slice(&self.key_epoch.to_le_bytes());
        a.extend_from_slice(&self.vault_id);
        a.push(slot.slot_type.to_u8());
        a.push(KDF_ARGON2ID);
        a.extend_from_slice(&0u16.to_le_bytes());
        a.extend_from_slice(&slot.slot_id);
        a.extend_from_slice(&slot.params.m_cost_kib.to_le_bytes());
        a.extend_from_slice(&slot.params.t_cost.to_le_bytes());
        a.extend_from_slice(&slot.params.p_cost.to_le_bytes());
        a.extend_from_slice(&slot.salt);
        a
    }

    /// `AAD_manifest` (§6.4).
    #[must_use]
    pub fn manifest_aad(&self, header_hash: &[u8; HASH_LEN]) -> Vec<u8> {
        let mut a = Vec::with_capacity(96);
        push_label(&mut a, labels::AAD_MANIFEST);
        a.extend_from_slice(&FORMAT_MAJOR.to_le_bytes());
        a.push(self.file_kind.to_u8());
        a.extend_from_slice(&self.key_epoch.to_le_bytes());
        a.extend_from_slice(&self.vault_id);
        a.extend_from_slice(header_hash);
        a
    }

    /// `AAD_item` (§6.5).
    #[must_use]
    pub fn item_aad(&self, item_id: &[u8; ID_LEN], rev: u64) -> Vec<u8> {
        item_aad(&self.vault_id, item_id, rev)
    }
}

/// `AAD_item` (§6.5).
#[must_use]
pub fn item_aad(vault_id: &[u8; ID_LEN], item_id: &[u8; ID_LEN], rev: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(64);
    push_label(&mut a, labels::AAD_ITEM);
    a.extend_from_slice(&FORMAT_MAJOR.to_le_bytes());
    a.extend_from_slice(vault_id);
    a.extend_from_slice(item_id);
    a.extend_from_slice(&rev.to_le_bytes());
    a
}

/// `H = SHA-256("umay/v1/header-hash" || 0x00 || header bytes)`.
#[must_use]
pub fn header_hash(header_bytes: &[u8]) -> [u8; HASH_LEN] {
    labeled_sha256(labels::HEADER_HASH, &[header_bytes])
}

impl RawRecord {
    /// `record_hash` (§6.2).
    #[must_use]
    pub fn hash(&self) -> [u8; HASH_LEN] {
        let ct_len = u32::try_from(self.ciphertext.len()).unwrap_or(u32::MAX).to_le_bytes();
        labeled_sha256(labels::RECORD_HASH, &[&ct_len, &self.nonce, &self.ciphertext])
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&u32::try_from(self.ciphertext.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
    }
}

fn parse_record(r: &mut Reader<'_>, max_ct: usize) -> Result<RawRecord, FormatError> {
    let ct_len = usize::try_from(r.u32("ct len")?).map_err(|_| FormatError::Corrupted("ct len"))?;
    // Checked before `take`, so no allocation depends on an unchecked length.
    if !(MIN_CT..=max_ct).contains(&ct_len) {
        return Err(FormatError::Corrupted("ct len"));
    }
    let nonce = r.array("record nonce")?;
    let ciphertext = r.take(ct_len, "record")?.to_vec();
    Ok(RawRecord { nonce, ciphertext })
}

/// Parses a whole file structurally (§8 steps 1–4).
///
/// # Errors
/// [`FormatError`].
pub fn parse_container(file: &[u8]) -> Result<Container, FormatError> {
    if file.len() > MAX_FILE_LEN {
        return Err(FormatError::TooLarge);
    }
    let (header, header_end) = parse_header(file)?;
    let header_hash = header_hash(file.get(..header_end).ok_or(FormatError::Corrupted("header"))?);
    let mut r = Reader { buf: file, pos: header_end };
    let manifest = parse_record(&mut r, MAX_MANIFEST_CT)?;
    let mut items = Vec::new();
    while !r.at_end() {
        if items.len() >= MAX_ITEMS {
            return Err(FormatError::Corrupted("too many records"));
        }
        items.push(parse_record(&mut r, MAX_ITEM_CT)?);
    }
    Ok(Container { header, header_hash, manifest, items })
}

/// Serializes a file from encoded header bytes and records.
#[must_use]
pub fn encode_container(header_bytes: &[u8], manifest: &RawRecord, items: &[RawRecord]) -> Vec<u8> {
    let size = items
        .iter()
        .fold(header_bytes.len(), |acc, r| acc.saturating_add(RECORD_PREFIX).saturating_add(r.ciphertext.len()));
    let mut out = Vec::with_capacity(size.saturating_add(RECORD_PREFIX).saturating_add(manifest.ciphertext.len()));
    out.extend_from_slice(header_bytes);
    manifest.encode_into(&mut out);
    for r in items {
        r.encode_into(&mut out);
    }
    out
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn sample_header(slots: usize) -> Header {
        let slot = |i: u8| KeySlot {
            slot_type: SlotType::PasswordAndSecretKey,
            slot_id: [i; 16],
            params: KdfParams::default_for(SlotType::PasswordAndSecretKey),
            salt: [3; 32],
            wrapped: WrappedKey { nonce: [4; 24], ciphertext: [5; 48] },
        };
        Header {
            format_minor: 0,
            file_kind: FileKind::Vault,
            key_epoch: 1,
            vault_id: [9; 16],
            slots: (0..slots).map(|i| slot(u8::try_from(i).unwrap())).collect(),
        }
    }

    #[test]
    fn header_roundtrip_and_layout() {
        let h = sample_header(2);
        let bytes = h.encode();
        assert_eq!(bytes.len(), PREAMBLE_LEN + 24 + 2 * SLOT_LEN);
        assert_eq!(&bytes[..8], &MAGIC);
        assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 24 + 2 * 136);
        let (back, end) = parse_header(&bytes).unwrap();
        assert_eq!(back, h);
        assert_eq!(end, bytes.len());
    }

    #[test]
    fn header_rejections() {
        let good = sample_header(1).encode();
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            parse_header(&b).map(|_| ()).unwrap_err()
        };
        assert_eq!(with(&|b| b[0] = 0x88), FormatError::NotAVault);
        assert_eq!(with(&|b| b[8] = 2), FormatError::UnsupportedVersion);
        assert!(parse_header(&good[..5]).is_err());
        assert!(matches!(with(&|b| b[16] = 3), FormatError::Corrupted("file kind")));
        assert!(matches!(with(&|b| b[16] = 2), FormatError::Corrupted("slot rules")));
        assert!(matches!(with(&|b| b[17] = 0), FormatError::Corrupted("slot count")));
        assert!(matches!(with(&|b| b[18] = 1), FormatError::Corrupted("reserved")));
        assert!(matches!(with(&|b| b[20..24].copy_from_slice(&[0; 4])), FormatError::Corrupted("key epoch")));
        assert!(matches!(with(&|b| b[40] = 9), FormatError::Corrupted("slot type")));
        assert!(matches!(with(&|b| b[41] = 2), FormatError::Corrupted("kdf alg")));
        assert!(matches!(with(&|b| b[42] = 1), FormatError::Corrupted("slot reserved")));
        // m_cost = 0 and m_cost = u32::MAX: refused, nothing allocated.
        assert!(matches!(with(&|b| b[60..64].copy_from_slice(&[0; 4])), FormatError::Corrupted("kdf params")));
        assert!(matches!(with(&|b| b[60..64].copy_from_slice(&[0xff; 4])), FormatError::Corrupted("kdf params")));
        // Huge header_len.
        assert!(matches!(with(&|b| b[12..16].copy_from_slice(&[0xff; 4])), FormatError::Corrupted("header len")));
    }

    #[test]
    fn duplicate_slot_ids_rejected() {
        let mut h = sample_header(2);
        h.slots[1].slot_id = h.slots[0].slot_id;
        assert!(matches!(parse_header(&h.encode()), Err(FormatError::Corrupted("duplicate slot id"))));
    }

    #[test]
    fn records_and_limits() {
        let h = sample_header(1).encode();
        let rec = |n: usize| RawRecord { nonce: [1; 24], ciphertext: vec![2; n] };
        let file = encode_container(&h, &rec(MIN_CT), &[rec(MIN_CT), rec(512 + 16)]);
        let c = parse_container(&file).unwrap();
        assert_eq!(c.items.len(), 2);
        assert_eq!(c.header_hash, header_hash(&h));
        // Trailing partial record.
        let mut bad = file.clone();
        bad.push(0);
        assert!(parse_container(&bad).is_err());
        // Missing manifest.
        assert!(parse_container(&h).is_err());
        // ct_len = u32::MAX: refused before reading.
        let mut huge = h.clone();
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        huge.extend_from_slice(&[0; 24]);
        assert!(matches!(parse_container(&huge), Err(FormatError::Corrupted("ct len"))));
        // Item larger than the item limit.
        let big = encode_container(&h, &rec(MIN_CT), &[rec(MAX_ITEM_CT + 1)]);
        assert!(matches!(parse_container(&big), Err(FormatError::Corrupted("ct len"))));
    }
}
