//! Typed manifest and item bodies, `VAULT_FORMAT.md` §6.4–§6.5.
//!
//! Every Umay-defined map keeps unknown keys in an `extra` map and writes them
//! back unchanged (§13). Values are checked strictly on decode; anything that
//! does not match the CDDL is rejected.
//!
//! All user-entered strings are [`SecretText`]: zeroized on drop and redacted
//! in `Debug`.

#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use core::fmt;
use core::ops::RangeInclusive;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::cbor::{Key, Value};
use crate::error::VaultError;

/// Unknown keys of a map, preserved on rewrite.
pub type Extra = BTreeMap<Key, Value>;

/// Maximum `ancestors` length (§6.5).
pub const MAX_ANCESTORS: usize = 64;
/// Maximum login password history length (§6.5).
pub const MAX_PASSWORD_HISTORY: usize = 50;

/// Why a decrypted body does not match the schema. Carries no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelError(pub &'static str);

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid vault contents ({})", self.0)
    }
}

impl std::error::Error for ModelError {}

type Result<T> = core::result::Result<T, ModelError>;

// ---------------------------------------------------------------------------
// Secret strings

/// User-entered text. Zeroized on drop, never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wraps a string.
    #[must_use]
    pub fn new(s: impl Into<String>) -> Self {
        Self(Zeroizing::new(s.into()))
    }

    /// The contents.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<&str> for SecretText {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

/// Secret bytes (TOTP shared secrets). Zeroized on drop, never printed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps bytes.
    #[must_use]
    pub fn new(b: impl Into<Vec<u8>>) -> Self {
        Self(Zeroizing::new(b.into()))
    }

    /// The contents.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// ---------------------------------------------------------------------------
// Ids

/// A 128-bit random item id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItemId(pub [u8; 16]);

impl fmt::Debug for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A 128-bit random revision id.
pub type RevId = [u8; 16];
/// A 128-bit device id.
pub type DeviceId = [u8; 16];

// ---------------------------------------------------------------------------
// Decoding helpers

struct Fields(Vec<(Key, Value)>);

impl Fields {
    fn new(v: Value, what: &'static str) -> Result<Self> {
        match v {
            Value::Map(m) => Ok(Self(m)),
            _ => Err(ModelError(what)),
        }
    }

    fn take(&mut self, k: Key) -> Option<Value> {
        let i = self.0.iter().position(|(key, _)| *key == k)?;
        Some(self.0.swap_remove(i).1)
    }

    fn req<T>(&mut self, k: Key, what: &'static str, f: impl FnOnce(Value) -> Result<T>) -> Result<T> {
        f(self.take(k).ok_or(ModelError(what))?)
    }

    fn opt<T>(&mut self, k: Key, f: impl FnOnce(Value) -> Result<T>) -> Result<Option<T>> {
        self.take(k).map(f).transpose()
    }

    fn list<T>(&mut self, k: Key, what: &'static str, f: impl FnMut(Value) -> Result<T>) -> Result<Vec<T>> {
        Ok(self.opt(k, |v| array(v, what)?.into_iter().map(f).collect::<Result<Vec<T>>>())?.unwrap_or_default())
    }

    fn keys(&self) -> impl Iterator<Item = Key> + '_ {
        self.0.iter().map(|(k, _)| *k)
    }

    fn extra(self) -> Extra {
        self.0.into_iter().collect()
    }
}

// Conversions take `Value` by value so they compose with `Fields::req` closures.
#[allow(clippy::needless_pass_by_value)]
fn uint(v: Value, what: &'static str) -> Result<u64> {
    match v {
        Value::Int(i) => u64::try_from(i).map_err(|_| ModelError(what)),
        _ => Err(ModelError(what)),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn int(v: Value, what: &'static str) -> Result<i64> {
    match v {
        Value::Int(i) => i64::try_from(i).map_err(|_| ModelError(what)),
        _ => Err(ModelError(what)),
    }
}

fn uint_in(v: Value, lo: u64, hi: u64, what: &'static str) -> Result<u64> {
    let u = uint(v, what)?;
    if (lo..=hi).contains(&u) { Ok(u) } else { Err(ModelError(what)) }
}

fn text(v: Value, what: &'static str) -> Result<SecretText> {
    match v {
        Value::Text(t) => Ok(SecretText(t)),
        _ => Err(ModelError(what)),
    }
}

fn bytes_n<const N: usize>(v: Value, what: &'static str) -> Result<[u8; N]> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| ModelError(what)),
        _ => Err(ModelError(what)),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn boolean(v: Value, what: &'static str) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err(ModelError(what)),
    }
}

fn array(v: Value, what: &'static str) -> Result<Vec<Value>> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(ModelError(what)),
    }
}

fn schema_version(f: &mut Fields, what: &'static str) -> Result<()> {
    match f.req(0, what, |v| uint(v, what))? {
        1 => Ok(()),
        _ => Err(ModelError(what)),
    }
}

// ---------------------------------------------------------------------------
// Encoding helpers

struct MapBuilder(Vec<(Key, Value)>);

impl MapBuilder {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn put(&mut self, k: Key, v: Value) -> &mut Self {
        self.0.push((k, v));
        self
    }

    fn opt(&mut self, k: Key, v: Option<Value>) -> &mut Self {
        if let Some(v) = v {
            self.0.push((k, v));
        }
        self
    }

    fn list<T>(&mut self, k: Key, items: &[T], f: impl Fn(&T) -> Value) -> &mut Self {
        if !items.is_empty() {
            self.0.push((k, Value::Array(items.iter().map(f).collect())));
        }
        self
    }

    fn finish(mut self, extra: &Extra) -> Value {
        // Unknown keys never collide with known ones: known keys were removed on decode.
        self.0.extend(extra.iter().map(|(k, v)| (*k, v.clone())));
        Value::Map(self.0)
    }
}

fn tv(t: &SecretText) -> Value {
    Value::text(t.expose())
}

fn otv(t: Option<&SecretText>) -> Option<Value> {
    t.map(tv)
}

// ---------------------------------------------------------------------------
// Manifest

/// One manifest entry: which item, which revision, which record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Item id.
    pub item_id: ItemId,
    /// Item revision.
    pub rev: u64,
    /// `record_hash` of the item record.
    pub record_hash: [u8; 32],
}

/// Vault settings (§6.4). `None` means "use the default".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Settings {
    pub autolock_desktop_secs: Option<u64>,
    pub clipboard_clear_secs: Option<u64>,
    pub history_limit: Option<u64>,
    pub trash_retention_days: Option<u64>,
    pub tombstone_retention_days: Option<u64>,
    pub autolock_mobile_secs: Option<u64>,
    pub quick_unlock_max_days: Option<u64>,
    pub extra: Extra,
}

impl Settings {
    /// Desktop auto-lock, default 600 s.
    #[must_use]
    pub fn autolock_desktop_secs(&self) -> u64 {
        self.autolock_desktop_secs.unwrap_or(600)
    }
    /// Clipboard clear, default 30 s.
    #[must_use]
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.clipboard_clear_secs.unwrap_or(30)
    }
    /// Revisions kept per item, default 20.
    #[must_use]
    pub fn history_limit(&self) -> u64 {
        self.history_limit.unwrap_or(20)
    }
    /// Days in the trash before becoming a tombstone, default 30.
    #[must_use]
    pub fn trash_retention_days(&self) -> u64 {
        self.trash_retention_days.unwrap_or(30)
    }
    /// Days a tombstone is kept, default 365.
    #[must_use]
    pub fn tombstone_retention_days(&self) -> u64 {
        self.tombstone_retention_days.unwrap_or(365)
    }
    /// Mobile auto-lock after going to background, default 120 s.
    #[must_use]
    pub fn autolock_mobile_secs(&self) -> u64 {
        self.autolock_mobile_secs.unwrap_or(120)
    }
    /// Quick unlock lifetime, default 14 days (0 = off).
    #[must_use]
    pub fn quick_unlock_max_days(&self) -> u64 {
        self.quick_unlock_max_days.unwrap_or(14)
    }

    fn decode(v: Value) -> Result<Self> {
        let mut f = Fields::new(v, "settings")?;
        let mut u = |k| f.opt(k, |v| uint(v, "settings value"));
        let s = Self {
            autolock_desktop_secs: u(0)?,
            clipboard_clear_secs: u(1)?,
            history_limit: u(2)?,
            trash_retention_days: u(3)?,
            tombstone_retention_days: u(4)?,
            autolock_mobile_secs: u(5)?,
            quick_unlock_max_days: u(6)?,
            extra: Extra::new(),
        };
        Ok(Self { extra: f.extra(), ..s })
    }

    fn encode(&self) -> Value {
        let mut m = MapBuilder::new();
        for (k, v) in [
            (0, self.autolock_desktop_secs),
            (1, self.clipboard_clear_secs),
            (2, self.history_limit),
            (3, self.trash_retention_days),
            (4, self.tombstone_retention_days),
            (5, self.autolock_mobile_secs),
            (6, self.quick_unlock_max_days),
        ] {
            m.opt(k, v.map(Value::uint));
        }
        m.finish(&self.extra)
    }
}

/// Accepted values of [`Settings::autolock_desktop_secs`] for a settings
/// change: one minute to one day.
pub const AUTOLOCK_DESKTOP_SECS: RangeInclusive<u64> = 60..=86_400;
/// Accepted values of [`Settings::clipboard_clear_secs`] for a settings
/// change: one second to one hour.
pub const CLIPBOARD_CLEAR_SECS: RangeInclusive<u64> = 1..=3_600;

/// A change to the user-editable vault settings.
///
/// For each field the outer `None` keeps the current value, `Some(None)`
/// returns to the default and `Some(Some(v))` sets `v`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettingsChange {
    /// Desktop auto-lock, within [`AUTOLOCK_DESKTOP_SECS`].
    pub autolock_desktop_secs: Option<Option<u64>>,
    /// Clipboard clear, within [`CLIPBOARD_CLEAR_SECS`].
    pub clipboard_clear_secs: Option<Option<u64>>,
}

impl SettingsChange {
    /// Checks every value that is set against its bounds.
    ///
    /// # Errors
    /// [`VaultError::InvalidSetting`] naming the first setting out of range.
    pub fn validate(&self) -> core::result::Result<(), VaultError> {
        for (value, range, name) in [
            (self.autolock_desktop_secs, &AUTOLOCK_DESKTOP_SECS, "autolock_desktop_secs"),
            (self.clipboard_clear_secs, &CLIPBOARD_CLEAR_SECS, "clipboard_clear_secs"),
        ] {
            if let Some(Some(v)) = value
                && !range.contains(&v)
            {
                return Err(VaultError::InvalidSetting(name));
            }
        }
        Ok(())
    }
}

/// Vault metadata (§6.4).
///
/// `changed_at` and `changed_by` stamp the last change of the name or a
/// setting (not item writes); a merge keeps the meta with the later stamp
/// (§10.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultMeta {
    /// Vault name.
    pub name: Option<SecretText>,
    /// Settings.
    pub settings: Settings,
    /// When the name or a setting last changed, unix seconds UTC.
    pub changed_at: Option<i64>,
    /// Device id of that change.
    pub changed_by: Option<DeviceId>,
    /// Unknown keys.
    pub extra: Extra,
}

impl VaultMeta {
    fn decode(v: Value) -> Result<Self> {
        let mut f = Fields::new(v, "vault meta")?;
        let name = f.opt(0, |v| text(v, "vault name"))?;
        let settings = f.opt(1, Settings::decode)?.unwrap_or_default();
        let changed_at = f.opt(2, |v| int(v, "meta changed at"))?;
        let changed_by = f.opt(3, |v| bytes_n(v, "meta changed by"))?;
        Ok(Self { name, settings, changed_at, changed_by, extra: f.extra() })
    }

    fn encode(&self) -> Value {
        let mut m = MapBuilder::new();
        m.opt(0, otv(self.name.as_ref()));
        if self.settings != Settings::default() {
            m.put(1, self.settings.encode());
        }
        m.opt(2, self.changed_at.map(Value::int));
        m.opt(3, self.changed_by.as_ref().map(|d| Value::bytes(d)));
        m.finish(&self.extra)
    }
}

/// The decrypted manifest (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// +1 on every write, never decreases.
    pub vault_revision: u64,
    /// Device id of the writer.
    pub written_by: DeviceId,
    /// Unix seconds UTC; informational only.
    pub written_at: i64,
    /// +1 whenever key slots change.
    pub header_generation: u64,
    /// Name and settings.
    pub meta: VaultMeta,
    /// Item entries, sorted by item id, unique.
    pub entries: Vec<Entry>,
    /// Unknown keys.
    pub extra: Extra,
}

impl Manifest {
    /// Decodes and validates a manifest body.
    ///
    /// # Errors
    /// [`ModelError`] if it does not match §6.4, including unsorted or duplicate entries.
    pub fn decode(v: Value) -> Result<Self> {
        let mut f = Fields::new(v, "manifest")?;
        schema_version(&mut f, "manifest version")?;
        let vault_revision = f.req(1, "vault revision", |v| uint(v, "vault revision"))?;
        let written_by = f.req(2, "written by", |v| bytes_n(v, "written by"))?;
        let written_at = f.req(3, "written at", |v| int(v, "written at"))?;
        let header_generation = f.req(4, "header generation", |v| uint(v, "header generation"))?;
        let meta = f.req(5, "vault meta", VaultMeta::decode)?;
        let entries = f.req(6, "entries", |v| {
            array(v, "entries")?
                .into_iter()
                .map(|e| match <[Value; 3]>::try_from(array(e, "entry")?) {
                    Ok([id, rev, hash]) => Ok(Entry {
                        item_id: ItemId(bytes_n(id, "entry id")?),
                        rev: uint_in(rev, 1, u64::MAX, "entry rev")?,
                        record_hash: bytes_n(hash, "entry hash")?,
                    }),
                    Err(_) => Err(ModelError("entry")),
                })
                .collect::<Result<Vec<_>>>()
        })?;
        if entries.windows(2).any(|w| matches!(w, [a, b] if a.item_id >= b.item_id)) {
            return Err(ModelError("entries not sorted"));
        }
        Ok(Self { vault_revision, written_by, written_at, header_generation, meta, entries, extra: f.extra() })
    }

    /// Encodes the manifest body.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut m = MapBuilder::new();
        m.put(0, Value::uint(1))
            .put(1, Value::uint(self.vault_revision))
            .put(2, Value::bytes(&self.written_by))
            .put(3, Value::int(self.written_at))
            .put(4, Value::uint(self.header_generation))
            .put(5, self.meta.encode())
            .put(
                6,
                Value::Array(
                    self.entries
                        .iter()
                        .map(|e| {
                            Value::Array(vec![
                                Value::bytes(&e.item_id.0),
                                Value::uint(e.rev),
                                Value::bytes(&e.record_hash),
                            ])
                        })
                        .collect(),
                ),
            );
        m.finish(&self.extra)
    }
}

// ---------------------------------------------------------------------------
// Items

/// Item kind (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
    Totp,
}

impl ItemKind {
    /// The kind's number in the format (§6.5).
    #[must_use]
    pub fn code(self) -> u64 {
        self.to_u64()
    }

    /// The kind for a format number.
    ///
    /// # Errors
    /// [`ModelError`] for an unknown number.
    pub fn from_code(v: u64) -> Result<Self> {
        Self::from_u64(v)
    }

    fn to_u64(self) -> u64 {
        match self {
            Self::Login => 1,
            Self::Note => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::Totp => 5,
        }
    }

    fn from_u64(v: u64) -> Result<Self> {
        Ok(match v {
            1 => Self::Login,
            2 => Self::Note,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::Totp,
            _ => return Err(ModelError("item kind")),
        })
    }
}

/// Item state (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemState {
    /// Normal item.
    Active,
    /// In the trash.
    Trashed,
    /// Deleted; only keys 0–6 and 15 remain.
    Tombstone,
}

impl ItemState {
    /// The state's number in the format (§6.5).
    #[must_use]
    pub fn code(self) -> u64 {
        self.to_u64()
    }

    /// The state for a format number.
    ///
    /// # Errors
    /// [`ModelError`] for an unknown number.
    pub fn from_code(v: u64) -> Result<Self> {
        Self::from_u64(v)
    }

    fn to_u64(self) -> u64 {
        match self {
            Self::Active => 0,
            Self::Trashed => 1,
            Self::Tombstone => 2,
        }
    }

    fn from_u64(v: u64) -> Result<Self> {
        Ok(match v {
            0 => Self::Active,
            1 => Self::Trashed,
            2 => Self::Tombstone,
            _ => return Err(ModelError("item state")),
        })
    }
}

/// URL match mode (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UrlMatch {
    /// Registrable domain (eTLD+1), the default.
    #[default]
    Etld1,
    /// Exact host.
    Host,
    /// Exact URL.
    Exact,
    /// Never fill.
    Never,
}

/// A URL of a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlEntry {
    /// The URL.
    pub url: SecretText,
    /// Match mode; `None` means the default.
    pub match_mode: Option<UrlMatch>,
    /// Unknown keys.
    pub extra: Extra,
}

/// Native-app platform of an [`AppEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPlatform {
    /// Android package.
    Android,
    /// Apple app id (team id + bundle id).
    Apple,
}

/// A native app a login may be filled into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    /// Platform.
    pub platform: AppPlatform,
    /// Package name or Apple app id.
    pub id: SecretText,
    /// Android: SHA-256 of allowed signing certificates (required for fill).
    pub cert_sha256: Vec<[u8; 32]>,
    /// Unknown keys.
    pub extra: Extra,
}

/// TOTP hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// TOTP parameters (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpParams {
    /// Shared secret, 1..=128 raw bytes.
    pub secret: SecretBytes,
    /// Algorithm; `None` = SHA-1.
    pub algorithm: Option<TotpAlgorithm>,
    /// Digits 6..=10; `None` = 6.
    pub digits: Option<u8>,
    /// Period seconds 1..=3600; `None` = 30.
    pub period: Option<u32>,
    /// Issuer.
    pub issuer: Option<SecretText>,
    /// Account name.
    pub account: Option<SecretText>,
    /// Unknown keys.
    pub extra: Extra,
}

impl TotpParams {
    /// Checks the §6.5 limits: secret 1..=128 bytes, 6..=10 digits, period 1..=3600 s.
    ///
    /// # Errors
    /// [`ModelError`].
    pub fn validate(&self) -> Result<()> {
        if !(1..=128).contains(&self.secret.expose().len()) {
            return Err(ModelError("totp secret"));
        }
        if self.digits.is_some_and(|d| !(6..=10).contains(&d)) {
            return Err(ModelError("totp digits"));
        }
        if self.period.is_some_and(|p| !(1..=3600).contains(&p)) {
            return Err(ModelError("totp period"));
        }
        Ok(())
    }
}

/// Login body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Login {
    pub username: Option<SecretText>,
    pub password: Option<SecretText>,
    pub urls: Vec<UrlEntry>,
    pub totp: Option<TotpParams>,
    pub notes: Option<SecretText>,
    /// `(changed_at, old password)`, at most 50.
    pub password_history: Vec<(i64, SecretText)>,
    pub apps: Vec<AppEntry>,
    pub extra: Extra,
}

/// Secure note body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Note {
    /// Note text.
    pub body: SecretText,
    /// Unknown keys.
    pub extra: Extra,
}

/// Payment card body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Card {
    pub cardholder: Option<SecretText>,
    pub number: Option<SecretText>,
    /// 1..=12.
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u64>,
    pub cvv: Option<SecretText>,
    pub pin: Option<SecretText>,
    pub notes: Option<SecretText>,
    pub extra: Extra,
}

/// Identity field indices (CBOR keys 0..=11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum IdentityField {
    GivenName = 0,
    FamilyName = 1,
    FullName = 2,
    Email = 3,
    Phone = 4,
    AddressLine = 5,
    City = 6,
    PostalCode = 7,
    Region = 8,
    Country = 9,
    DateOfBirth = 10,
    Notes = 11,
}

/// Identity body: twelve optional text fields indexed by [`IdentityField`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identity {
    /// Fields by [`IdentityField`] index.
    pub fields: [Option<SecretText>; 12],
    /// Unknown keys.
    pub extra: Extra,
}

impl Identity {
    /// A field.
    #[must_use]
    pub fn get(&self, f: IdentityField) -> Option<&SecretText> {
        self.fields.get(f as usize).and_then(Option::as_ref)
    }

    /// Sets a field.
    pub fn set(&mut self, f: IdentityField, v: Option<SecretText>) {
        if let Some(slot) = self.fields.get_mut(f as usize) {
            *slot = v;
        }
    }
}

/// Standalone TOTP item body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpItem {
    /// Parameters.
    pub params: TotpParams,
    /// Notes.
    pub notes: Option<SecretText>,
    /// Unknown keys.
    pub extra: Extra,
}

/// The kind-specific body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum KindBody {
    Login(Login),
    Note(Note),
    Card(Card),
    Identity(Identity),
    Totp(TotpItem),
}

impl KindBody {
    /// The item kind this body belongs to.
    #[must_use]
    pub fn kind(&self) -> ItemKind {
        match self {
            Self::Login(_) => ItemKind::Login,
            Self::Note(_) => ItemKind::Note,
            Self::Card(_) => ItemKind::Card,
            Self::Identity(_) => ItemKind::Identity,
            Self::Totp(_) => ItemKind::Totp,
        }
    }
}

/// Custom field type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FieldType {
    Text,
    Hidden,
    Url,
}

/// A user-defined field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomField {
    /// Field name.
    pub name: SecretText,
    /// Type.
    pub field_type: FieldType,
    /// Value.
    pub value: SecretText,
    /// Unknown keys.
    pub extra: Extra,
}

/// User-editable contents of an item (everything except revision metadata).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ItemData {
    /// Title.
    pub title: Option<SecretText>,
    /// Kind-specific body; must match the item kind.
    pub body: Option<KindBody>,
    /// Custom fields.
    pub custom_fields: Vec<CustomField>,
    /// Tags.
    pub tags: Vec<SecretText>,
    /// Favourite flag.
    pub favourite: Option<bool>,
}

/// A previous revision kept in an item's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Revision number of the snapshot.
    pub rev: u64,
    /// When that revision was made.
    pub modified_at: i64,
    /// The snapshot, without `ancestors` and `history`.
    pub snapshot: Box<Item>,
}

/// A decrypted item (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Kind.
    pub kind: ItemKind,
    /// Random id of this revision.
    pub rev_id: RevId,
    /// Previous revision ids, newest first, at most 64.
    pub ancestors: Vec<RevId>,
    /// Creation time, unix seconds.
    pub created_at: i64,
    /// Last modification time, unix seconds.
    pub modified_at: i64,
    /// State.
    pub state: ItemState,
    /// When it was trashed.
    pub trashed_at: Option<i64>,
    /// User-editable contents.
    pub data: ItemData,
    /// Older revisions, newest first.
    pub history: Vec<HistoryEntry>,
    /// The item this conflict copy came from.
    pub conflict_of: Option<ItemId>,
    /// Device id of the last writer.
    pub last_device: Option<DeviceId>,
    /// Unknown keys.
    pub extra: Extra,
}

fn decode_totp_params(v: Value) -> Result<TotpParams> {
    let mut f = Fields::new(v, "totp params")?;
    let secret = f.req(0, "totp secret", |v| match v {
        Value::Bytes(b) if (1..=128).contains(&b.len()) => Ok(SecretBytes(b)),
        _ => Err(ModelError("totp secret")),
    })?;
    let algorithm = f.opt(1, |v| {
        Ok(match uint(v, "totp algorithm")? {
            1 => TotpAlgorithm::Sha1,
            2 => TotpAlgorithm::Sha256,
            3 => TotpAlgorithm::Sha512,
            _ => return Err(ModelError("totp algorithm")),
        })
    })?;
    let digits =
        f.opt(2, |v| u8::try_from(uint_in(v, 6, 10, "totp digits")?).map_err(|_| ModelError("totp digits")))?;
    let period =
        f.opt(3, |v| u32::try_from(uint_in(v, 1, 3600, "totp period")?).map_err(|_| ModelError("totp period")))?;
    let issuer = f.opt(4, |v| text(v, "totp issuer"))?;
    let account = f.opt(5, |v| text(v, "totp account"))?;
    Ok(TotpParams { secret, algorithm, digits, period, issuer, account, extra: f.extra() })
}

fn encode_totp_params(p: &TotpParams) -> Value {
    let mut m = MapBuilder::new();
    m.put(0, Value::bytes(p.secret.expose()))
        .opt(
            1,
            p.algorithm.map(|a| {
                Value::uint(match a {
                    TotpAlgorithm::Sha1 => 1,
                    TotpAlgorithm::Sha256 => 2,
                    TotpAlgorithm::Sha512 => 3,
                })
            }),
        )
        .opt(2, p.digits.map(|d| Value::uint(u64::from(d))))
        .opt(3, p.period.map(|d| Value::uint(u64::from(d))))
        .opt(4, otv(p.issuer.as_ref()))
        .opt(5, otv(p.account.as_ref()));
    m.finish(&p.extra)
}

fn decode_login(v: Value) -> Result<Login> {
    let mut f = Fields::new(v, "login")?;
    let username = f.opt(0, |v| text(v, "username"))?;
    let password = f.opt(1, |v| text(v, "password"))?;
    let urls = f.list(2, "urls", |v| {
        let mut u = Fields::new(v, "url entry")?;
        let url = u.req(0, "url", |v| text(v, "url"))?;
        let match_mode = u.opt(1, |v| {
            Ok(match uint(v, "url match")? {
                0 => UrlMatch::Etld1,
                1 => UrlMatch::Host,
                2 => UrlMatch::Exact,
                3 => UrlMatch::Never,
                _ => return Err(ModelError("url match")),
            })
        })?;
        Ok(UrlEntry { url, match_mode, extra: u.extra() })
    })?;
    let totp = f.opt(3, decode_totp_params)?;
    let notes = f.opt(4, |v| text(v, "login notes"))?;
    let password_history = f.list(5, "password history", |v| match <[Value; 2]>::try_from(array(v, "pw entry")?) {
        Ok([t, p]) => Ok((int(t, "pw changed at")?, text(p, "old password")?)),
        Err(_) => Err(ModelError("pw entry")),
    })?;
    if password_history.len() > MAX_PASSWORD_HISTORY {
        return Err(ModelError("password history too long"));
    }
    let apps = f.list(6, "apps", |v| {
        let mut a = Fields::new(v, "app entry")?;
        let platform = a.req(0, "app platform", |v| {
            Ok(match uint(v, "app platform")? {
                1 => AppPlatform::Android,
                2 => AppPlatform::Apple,
                _ => return Err(ModelError("app platform")),
            })
        })?;
        let id = a.req(1, "app id", |v| text(v, "app id"))?;
        let cert_sha256 = a
            .opt(2, |v| {
                let list = array(v, "app certs")?;
                if list.is_empty() {
                    return Err(ModelError("app certs"));
                }
                list.into_iter().map(|c| bytes_n(c, "app cert")).collect::<Result<Vec<_>>>()
            })?
            .unwrap_or_default();
        Ok(AppEntry { platform, id, cert_sha256, extra: a.extra() })
    })?;
    Ok(Login { username, password, urls, totp, notes, password_history, apps, extra: f.extra() })
}

fn encode_login(l: &Login) -> Value {
    let mut m = MapBuilder::new();
    m.opt(0, otv(l.username.as_ref()))
        .opt(1, otv(l.password.as_ref()))
        .list(2, &l.urls, |u| {
            let mut e = MapBuilder::new();
            e.put(0, tv(&u.url)).opt(
                1,
                u.match_mode.map(|mm| {
                    Value::uint(match mm {
                        UrlMatch::Etld1 => 0,
                        UrlMatch::Host => 1,
                        UrlMatch::Exact => 2,
                        UrlMatch::Never => 3,
                    })
                }),
            );
            e.finish(&u.extra)
        })
        .opt(3, l.totp.as_ref().map(encode_totp_params))
        .opt(4, otv(l.notes.as_ref()))
        .list(5, &l.password_history, |(t, p)| Value::Array(vec![Value::int(*t), tv(p)]))
        .list(6, &l.apps, |a| {
            let mut e = MapBuilder::new();
            e.put(0, Value::uint(if a.platform == AppPlatform::Android { 1 } else { 2 })).put(1, tv(&a.id));
            e.list(2, &a.cert_sha256, |c| Value::bytes(c));
            e.finish(&a.extra)
        });
    m.finish(&l.extra)
}

fn decode_card(v: Value) -> Result<Card> {
    let mut f = Fields::new(v, "card")?;
    Ok(Card {
        cardholder: f.opt(0, |v| text(v, "cardholder"))?,
        number: f.opt(1, |v| text(v, "card number"))?,
        expiry_month: f.opt(2, |v| u8::try_from(uint_in(v, 1, 12, "month")?).map_err(|_| ModelError("month")))?,
        expiry_year: f.opt(3, |v| uint(v, "year"))?,
        cvv: f.opt(4, |v| text(v, "cvv"))?,
        pin: f.opt(5, |v| text(v, "pin"))?,
        notes: f.opt(6, |v| text(v, "card notes"))?,
        extra: f.extra(),
    })
}

fn encode_card(c: &Card) -> Value {
    let mut m = MapBuilder::new();
    m.opt(0, otv(c.cardholder.as_ref()))
        .opt(1, otv(c.number.as_ref()))
        .opt(2, c.expiry_month.map(|x| Value::uint(u64::from(x))))
        .opt(3, c.expiry_year.map(Value::uint))
        .opt(4, otv(c.cvv.as_ref()))
        .opt(5, otv(c.pin.as_ref()))
        .opt(6, otv(c.notes.as_ref()));
    m.finish(&c.extra)
}

fn decode_identity(v: Value) -> Result<Identity> {
    let mut f = Fields::new(v, "identity")?;
    let mut fields: [Option<SecretText>; 12] = Default::default();
    for (k, slot) in (0..).zip(fields.iter_mut()) {
        *slot = f.opt(k, |v| text(v, "identity field"))?;
    }
    Ok(Identity { fields, extra: f.extra() })
}

fn encode_identity(i: &Identity) -> Value {
    let mut m = MapBuilder::new();
    for (k, v) in (0..).zip(i.fields.iter()) {
        m.opt(k, otv(v.as_ref()));
    }
    m.finish(&i.extra)
}

fn decode_body(kind: ItemKind, v: Value) -> Result<KindBody> {
    Ok(match kind {
        ItemKind::Login => KindBody::Login(decode_login(v)?),
        ItemKind::Note => {
            let mut f = Fields::new(v, "note")?;
            let body = f.req(0, "note body", |v| text(v, "note body"))?;
            KindBody::Note(Note { body, extra: f.extra() })
        }
        ItemKind::Card => KindBody::Card(decode_card(v)?),
        ItemKind::Identity => KindBody::Identity(decode_identity(v)?),
        ItemKind::Totp => {
            let mut f = Fields::new(v, "totp item")?;
            let params = f.req(0, "totp item params", decode_totp_params)?;
            let notes = f.opt(1, |v| text(v, "totp notes"))?;
            KindBody::Totp(TotpItem { params, notes, extra: f.extra() })
        }
    })
}

fn encode_body(b: &KindBody) -> Value {
    match b {
        KindBody::Login(l) => encode_login(l),
        KindBody::Note(n) => {
            let mut m = MapBuilder::new();
            m.put(0, tv(&n.body));
            m.finish(&n.extra)
        }
        KindBody::Card(c) => encode_card(c),
        KindBody::Identity(i) => encode_identity(i),
        KindBody::Totp(t) => {
            let mut m = MapBuilder::new();
            m.put(0, encode_totp_params(&t.params)).opt(1, otv(t.notes.as_ref()));
            m.finish(&t.extra)
        }
    }
}

/// Keys a tombstone may contain (§6.5).
const TOMBSTONE_KEYS: [Key; 8] = [0, 1, 2, 3, 4, 5, 6, 15];

impl ItemData {
    /// Decodes item contents sent on their own (keys 8–12 of §6.5, nothing
    /// else) for an item of `kind`. Used by the local agent protocol.
    ///
    /// # Errors
    /// [`ModelError`] on any mismatch, including unknown keys.
    pub fn decode(kind: ItemKind, v: Value) -> Result<Self> {
        let mut f = Fields::new(v, "item data")?;
        let d = Self::take_fields(&mut f, kind)?;
        if f.keys().next().is_some() {
            return Err(ModelError("item data keys"));
        }
        Ok(d)
    }

    /// Encodes item contents on their own (keys 8–12 of §6.5).
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut m = MapBuilder::new();
        self.put_fields(&mut m);
        m.finish(&Extra::new())
    }

    fn take_fields(f: &mut Fields, kind: ItemKind) -> Result<Self> {
        let title = f.opt(8, |v| text(v, "title"))?;
        let body = f.opt(9, |v| decode_body(kind, v))?;
        let custom_fields = f.list(10, "custom fields", |v| {
            let mut c = Fields::new(v, "custom field")?;
            let name = c.req(0, "field name", |v| text(v, "field name"))?;
            let field_type = c.req(1, "field type", |v| {
                Ok(match uint(v, "field type")? {
                    0 => FieldType::Text,
                    1 => FieldType::Hidden,
                    2 => FieldType::Url,
                    _ => return Err(ModelError("field type")),
                })
            })?;
            let value = c.req(2, "field value", |v| text(v, "field value"))?;
            Ok(CustomField { name, field_type, value, extra: c.extra() })
        })?;
        let tags = f.list(11, "tags", |v| text(v, "tag"))?;
        let favourite = f.opt(12, |v| boolean(v, "favourite"))?;
        Ok(Self { title, body, custom_fields, tags, favourite })
    }

    fn put_fields(&self, m: &mut MapBuilder) {
        m.opt(8, otv(self.title.as_ref()))
            .opt(9, self.body.as_ref().map(encode_body))
            .list(10, &self.custom_fields, |c| {
                let mut e = MapBuilder::new();
                e.put(0, tv(&c.name))
                    .put(
                        1,
                        Value::uint(match c.field_type {
                            FieldType::Text => 0,
                            FieldType::Hidden => 1,
                            FieldType::Url => 2,
                        }),
                    )
                    .put(2, tv(&c.value));
                e.finish(&c.extra)
            })
            .list(11, &self.tags, tv)
            .opt(12, self.favourite.map(Value::Bool));
    }
}

impl Item {
    /// Decodes and validates an item body.
    ///
    /// # Errors
    /// [`ModelError`] if it does not match §6.5.
    pub fn decode(v: Value) -> Result<Self> {
        Self::decode_inner(v, false)
    }

    fn decode_inner(v: Value, snapshot: bool) -> Result<Self> {
        let mut f = Fields::new(v, "item")?;
        schema_version(&mut f, "item version")?;
        let kind = ItemKind::from_u64(f.req(1, "item kind", |v| uint(v, "item kind"))?)?;
        let rev_id = f.req(2, "rev id", |v| bytes_n(v, "rev id"))?;
        let ancestors = if snapshot {
            if f.take(3).is_some() {
                return Err(ModelError("snapshot has ancestors"));
            }
            Vec::new()
        } else {
            f.req(3, "ancestors", |v| array(v, "ancestors")?.into_iter().map(|a| bytes_n(a, "ancestor")).collect())?
        };
        if ancestors.len() > MAX_ANCESTORS {
            return Err(ModelError("too many ancestors"));
        }
        let created_at = f.req(4, "created at", |v| int(v, "created at"))?;
        let modified_at = f.req(5, "modified at", |v| int(v, "modified at"))?;
        let state = ItemState::from_u64(f.req(6, "state", |v| uint(v, "state"))?)?;
        if state == ItemState::Tombstone && f.keys().any(|k| !TOMBSTONE_KEYS.contains(&k)) {
            return Err(ModelError("tombstone with contents"));
        }
        let trashed_at = f.opt(7, |v| int(v, "trashed at"))?;
        let data = ItemData::take_fields(&mut f, kind)?;
        let history = if snapshot {
            if f.take(13).is_some() {
                return Err(ModelError("snapshot has history"));
            }
            Vec::new()
        } else {
            f.list(13, "history", |v| {
                let mut h = Fields::new(v, "history entry")?;
                let rev = h.req(0, "history rev", |v| uint(v, "history rev"))?;
                let modified_at = h.req(1, "history time", |v| int(v, "history time"))?;
                let snapshot = Box::new(h.req(2, "history item", |v| Self::decode_inner(v, true))?);
                if h.keys().next().is_some() {
                    return Err(ModelError("history entry keys"));
                }
                Ok(HistoryEntry { rev, modified_at, snapshot })
            })?
        };
        let conflict_of = f.opt(14, |v| bytes_n(v, "conflict of").map(ItemId))?;
        let last_device = f.opt(15, |v| bytes_n(v, "last device"))?;
        Ok(Self {
            kind,
            rev_id,
            ancestors,
            created_at,
            modified_at,
            state,
            trashed_at,
            data,
            history,
            conflict_of,
            last_device,
            extra: f.extra(),
        })
    }

    /// Encodes the item body.
    #[must_use]
    pub fn encode(&self) -> Value {
        self.encode_inner(false)
    }

    fn encode_inner(&self, snapshot: bool) -> Value {
        let mut m = MapBuilder::new();
        m.put(0, Value::uint(1)).put(1, Value::uint(self.kind.to_u64())).put(2, Value::bytes(&self.rev_id));
        if !snapshot {
            m.put(3, Value::Array(self.ancestors.iter().map(|a| Value::bytes(a)).collect()));
        }
        m.put(4, Value::int(self.created_at))
            .put(5, Value::int(self.modified_at))
            .put(6, Value::uint(self.state.to_u64()))
            .opt(7, self.trashed_at.map(Value::int));
        self.data.put_fields(&mut m);
        if !snapshot {
            m.list(13, &self.history, |h| {
                Value::Map(vec![
                    (0, Value::uint(h.rev)),
                    (1, Value::int(h.modified_at)),
                    (2, h.snapshot.encode_inner(true)),
                ])
            });
        }
        m.opt(14, self.conflict_of.map(|c| Value::bytes(&c.0))).opt(15, self.last_device.map(|d| Value::bytes(&d)));
        m.finish(&self.extra)
    }

    /// Checks invariants that decoding cannot express: body matches kind.
    ///
    /// # Errors
    /// [`ModelError`].
    pub fn validate(&self) -> Result<()> {
        if let Some(b) = &self.data.body
            && b.kind() != self.kind
        {
            return Err(ModelError("body does not match kind"));
        }
        // The same limits the decoder enforces, so nothing is written that
        // could not be read back.
        match &self.data.body {
            Some(KindBody::Login(l)) => {
                if l.password_history.len() > MAX_PASSWORD_HISTORY {
                    return Err(ModelError("password history"));
                }
                if let Some(t) = &l.totp {
                    t.validate()?;
                }
            }
            Some(KindBody::Card(c)) => {
                if c.expiry_month.is_some_and(|m| !(1..=12).contains(&m)) {
                    return Err(ModelError("month"));
                }
            }
            Some(KindBody::Totp(t)) => t.params.validate()?,
            Some(KindBody::Note(_) | KindBody::Identity(_)) | None => {}
        }
        Ok(())
    }

    /// Turns this item into a tombstone: keeps only keys 0–6 and 15 (§6.5).
    pub fn make_tombstone(&mut self) {
        self.state = ItemState::Tombstone;
        self.trashed_at = None;
        self.data = ItemData::default();
        self.history.clear();
        self.conflict_of = None;
        self.extra.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;

    #[test]
    fn validate_matches_decoder_limits() {
        let mut item = sample_login();
        if let Some(KindBody::Login(l)) = &mut item.data.body {
            l.password_history = vec![(0, "x".into()); MAX_PASSWORD_HISTORY + 1];
        }
        assert!(item.validate().is_err());
        assert!(Item::decode(item.encode()).is_err(), "decoder agrees");

        let mut card = sample_login();
        card.kind = ItemKind::Card;
        card.data.body = Some(KindBody::Card(Card { expiry_month: Some(13), ..Card::default() }));
        assert!(card.validate().is_err());

        let bad = TotpParams {
            secret: SecretBytes::new(vec![1u8; 129]),
            algorithm: None,
            digits: None,
            period: None,
            issuer: None,
            account: None,
            extra: Extra::new(),
        };
        assert!(bad.validate().is_err());
        assert!(
            TotpParams { secret: SecretBytes::new(vec![1u8; 10]), digits: Some(5), ..bad.clone() }.validate().is_err()
        );
        assert!(TotpParams { secret: SecretBytes::new(vec![1u8; 10]), ..bad }.validate().is_ok());
    }

    pub(crate) fn sample_login() -> Item {
        Item {
            kind: ItemKind::Login,
            rev_id: [1; 16],
            ancestors: vec![[2; 16]],
            created_at: 1_700_000_000,
            modified_at: 1_700_000_100,
            state: ItemState::Active,
            trashed_at: None,
            data: ItemData {
                title: Some("Example".into()),
                body: Some(KindBody::Login(Login {
                    username: Some("alice".into()),
                    password: Some("p4ssw0rd-SECRET".into()),
                    urls: vec![UrlEntry {
                        url: "https://example.com".into(),
                        match_mode: Some(UrlMatch::Host),
                        extra: Extra::new(),
                    }],
                    totp: Some(TotpParams {
                        secret: SecretBytes::new(b"12345678901234567890".to_vec()),
                        algorithm: None,
                        digits: Some(8),
                        period: None,
                        issuer: Some("Ex".into()),
                        account: None,
                        extra: Extra::new(),
                    }),
                    password_history: vec![(1_600_000_000, "old-SECRET".into())],
                    apps: vec![AppEntry {
                        platform: AppPlatform::Android,
                        id: "com.example".into(),
                        cert_sha256: vec![[7; 32]],
                        extra: Extra::new(),
                    }],
                    ..Login::default()
                })),
                custom_fields: vec![CustomField {
                    name: "pin".into(),
                    field_type: FieldType::Hidden,
                    value: "pin-73915".into(),
                    extra: Extra::new(),
                }],
                tags: vec!["work".into()],
                favourite: Some(true),
            },
            history: vec![],
            conflict_of: None,
            last_device: Some([9; 16]),
            extra: Extra::new(),
        }
    }

    fn roundtrip(item: &Item) -> Item {
        let bytes = cbor::encode(&item.encode());
        Item::decode(cbor::decode(&bytes).unwrap()).unwrap()
    }

    #[test]
    fn item_roundtrip_with_history() {
        let mut item = sample_login();
        let mut snap = sample_login();
        snap.ancestors.clear();
        item.history.push(HistoryEntry { rev: 1, modified_at: 5, snapshot: Box::new(snap) });
        assert_eq!(roundtrip(&item), item);
    }

    #[test]
    fn unknown_keys_preserved() {
        let mut v = sample_login().encode();
        if let Value::Map(m) = &mut v {
            m.push((99, Value::text("future")));
            m.push((-5, Value::Array(vec![Value::Null])));
        }
        let item = Item::decode(v).unwrap();
        assert_eq!(item.extra.len(), 2);
        let again = Item::decode(cbor::decode(&cbor::encode(&item.encode())).unwrap()).unwrap();
        assert_eq!(again.extra, item.extra);
    }

    #[test]
    fn tombstone_rules() {
        let mut t = sample_login();
        t.make_tombstone();
        assert_eq!(roundtrip(&t), t);
        let Value::Map(keys) = t.encode() else { unreachable!() };
        assert!(keys.iter().all(|(k, _)| TOMBSTONE_KEYS.contains(k)));
        // A tombstone that still has a title is rejected.
        let mut v = t.encode();
        if let Value::Map(m) = &mut v {
            m.push((8, Value::text("leftover")));
        }
        assert_eq!(Item::decode(v).unwrap_err(), ModelError("tombstone with contents"));
    }

    #[test]
    fn strict_values() {
        let mut v = sample_login().encode();
        if let Value::Map(m) = &mut v {
            for (k, val) in m.iter_mut() {
                if *k == 1 {
                    *val = Value::uint(9);
                }
            }
        }
        assert!(Item::decode(v).is_err());
        let mut item = sample_login();
        item.ancestors = vec![[0; 16]; MAX_ANCESTORS + 1];
        assert!(Item::decode(item.encode()).is_err());
        // A body is always decoded by the item's kind, so a mismatch can only
        // arise in memory; `validate` catches it before writing.
        let mut item = sample_login();
        assert!(item.validate().is_ok());
        item.kind = ItemKind::Note;
        assert_eq!(item.validate().unwrap_err(), ModelError("body does not match kind"));
        // A note without its required body key is rejected.
        let mut v = sample_login().encode();
        if let Value::Map(m) = &mut v {
            for (k, val) in m.iter_mut() {
                if *k == 1 {
                    *val = Value::uint(2);
                }
                if *k == 9 {
                    *val = Value::Map(vec![(1, Value::text("x"))]);
                }
            }
        }
        assert_eq!(Item::decode(v).unwrap_err(), ModelError("note body"));
    }

    #[test]
    fn debug_never_shows_secrets() {
        let s = format!("{:?}", sample_login());
        for secret in ["p4ssw0rd", "old-SECRET", "alice", "example.com", "Example", "pin-73915"] {
            assert!(!s.contains(secret), "{secret}");
        }
    }

    #[test]
    fn manifest_roundtrip_and_order() {
        let m = Manifest {
            vault_revision: 7,
            written_by: [1; 16],
            written_at: -5,
            header_generation: 2,
            meta: VaultMeta {
                name: Some("Personal".into()),
                settings: Settings { history_limit: Some(5), ..Settings::default() },
                changed_at: Some(-3),
                changed_by: Some([9; 16]),
                extra: Extra::new(),
            },
            entries: vec![
                Entry { item_id: ItemId([1; 16]), rev: 1, record_hash: [0; 32] },
                Entry { item_id: ItemId([2; 16]), rev: 3, record_hash: [1; 32] },
            ],
            extra: Extra::new(),
        };
        let back = Manifest::decode(cbor::decode(&cbor::encode(&m.encode())).unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.meta.settings.history_limit(), 5);
        assert_eq!(back.meta.settings.clipboard_clear_secs(), 30);
        let mut unsorted = m.clone();
        unsorted.entries.swap(0, 1);
        assert!(Manifest::decode(unsorted.encode()).is_err());
        let mut dup = m.clone();
        dup.entries[1].item_id = dup.entries[0].item_id;
        assert!(Manifest::decode(dup.encode()).is_err());
        // Meta stamps are type-checked: int time, 16-byte device id.
        for (k, bad) in [(2, Value::text("x")), (3, Value::bytes(&[1; 15])), (3, Value::int(1))] {
            let mut meta = m.meta.encode();
            if let Value::Map(entries) = &mut meta {
                entries.retain(|(key, _)| *key != k);
                entries.push((k, bad));
            }
            assert!(VaultMeta::decode(meta).is_err(), "key {k}");
        }
    }
}
