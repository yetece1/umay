//! Edit-form patches and their application.
//!
//! The web view never holds the stored secrets of an item it edits, so it
//! cannot send the whole item back. It sends an [`ItemPatch`]: per field
//! keep, set or clear, and full lists for URLs, tags and custom fields.
//! [`apply_patch`] applies it to the stored [`ItemData`], so everything the
//! form does not show (unknown CBOR keys, password history, app entries, URL
//! match modes, TOTP details) is carried over. [`new_item`] is the same
//! patch applied to an empty item of the chosen kind.
//!
//! Pure: no agent, no I/O. Every patch type's `Debug` hides every value.

use core::fmt;
use std::collections::BTreeMap;

use serde::Deserialize;
use umay_vault::model::{
    Card, CustomField, Extra, FieldType, Identity, IdentityField, ItemData, ItemKind, KindBody, Login, Note,
    SecretText, TotpItem, TotpParams, UrlEntry,
};
use zeroize::Zeroizing;

use crate::dto::{FieldTypeDto, MAX_INDEX, present, zeroizing_string};
use crate::error::CmdError;

/// Longest text value accepted from a form, in bytes.
pub const MAX_TEXT_BYTES: usize = 65_536;
/// Most custom fields an item may be given.
pub const MAX_CUSTOM_FIELDS: usize = 256;
/// Most URLs a login may be given.
pub const MAX_URLS: usize = 64;
/// Most tags an item may be given.
pub const MAX_TAGS: usize = 64;

// ---------------------------------------------------------------------------
// Wire types

/// The change to one scalar field. `{"op":"keep"}`, `{"op":"set","value":…}`
/// or `{"op":"clear"}`; a field missing from a body patch is `Keep`.
///
/// Parsed through [`RawFieldChange`]: serde's internally tagged enums ignore
/// unknown keys next to a unit variant, so `{"op":"keep","value":"x"}` would
/// otherwise be accepted.
#[derive(Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "RawFieldChange")]
pub enum FieldChange {
    /// Leave the stored value.
    #[default]
    Keep,
    /// Store this value (empty or whitespace-only clears an optional field).
    Set {
        /// The new value.
        value: Zeroizing<String>,
    },
    /// Remove the value.
    Clear,
}

impl fmt::Debug for FieldChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "Keep",
            Self::Set { .. } => "Set(<redacted>)",
            Self::Clear => "Clear",
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Op {
    Keep,
    Set,
    Clear,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFieldChange {
    op: Op,
    #[serde(default, deserialize_with = "present_secret")]
    value: Option<Zeroizing<String>>,
}

/// A present, non-null string, moved straight into a [`Zeroizing`] wrapper.
fn present_secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    zeroizing_string(d).map(Some)
}

/// A patch key missing or not taken by its tag. Carries no data, so serde's
/// error text cannot quote a value.
#[derive(Debug)]
pub struct BadShape;

impl fmt::Display for BadShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid patch shape")
    }
}

impl TryFrom<RawFieldChange> for FieldChange {
    type Error = BadShape;

    fn try_from(r: RawFieldChange) -> Result<Self, BadShape> {
        match (r.op, r.value) {
            (Op::Keep, None) => Ok(Self::Keep),
            (Op::Clear, None) => Ok(Self::Clear),
            (Op::Set, Some(value)) => Ok(Self::Set { value }),
            _ => Err(BadShape),
        }
    }
}

/// The change to a card's expiry: `{"op":"keep"}`,
/// `{"op":"set","month":12,"year":2030}` or `{"op":"clear"}`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "RawExpiryChange")]
pub enum ExpiryChange {
    /// Leave the stored expiry.
    #[default]
    Keep,
    /// Store this expiry (month 1–12, year 2000–9999).
    Set {
        /// Month.
        month: u8,
        /// Four-digit year.
        year: u64,
    },
    /// Remove the expiry.
    Clear,
}

impl fmt::Debug for ExpiryChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "Keep",
            Self::Set { .. } => "Set(<redacted>)",
            Self::Clear => "Clear",
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExpiryChange {
    op: Op,
    #[serde(default, deserialize_with = "present")]
    month: Option<u8>,
    #[serde(default, deserialize_with = "present")]
    year: Option<u64>,
}

impl TryFrom<RawExpiryChange> for ExpiryChange {
    type Error = BadShape;

    fn try_from(r: RawExpiryChange) -> Result<Self, BadShape> {
        match (r.op, r.month, r.year) {
            (Op::Keep, None, None) => Ok(Self::Keep),
            (Op::Clear, None, None) => Ok(Self::Clear),
            (Op::Set, Some(month), Some(year)) => Ok(Self::Set { month, year }),
            _ => Err(BadShape),
        }
    }
}

/// The kind-specific part of a patch, tagged `kind` like `BodyView`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum BodyPatch {
    /// A login.
    Login {
        /// User name.
        #[serde(default)]
        username: FieldChange,
        /// Password.
        #[serde(default)]
        password: FieldChange,
        /// Notes.
        #[serde(default)]
        notes: FieldChange,
        /// The full URL list, or `None` to leave it.
        #[serde(default)]
        urls: Option<Vec<String>>,
        /// TOTP: Base32 secret or `otpauth://` URI.
        #[serde(default)]
        totp: FieldChange,
    },
    /// A secure note.
    Note {
        /// The note text (required).
        #[serde(default)]
        body: FieldChange,
    },
    /// A payment card.
    Card {
        /// Card holder.
        #[serde(default)]
        cardholder: FieldChange,
        /// Card number.
        #[serde(default)]
        number: FieldChange,
        /// CVV.
        #[serde(default)]
        cvv: FieldChange,
        /// PIN.
        #[serde(default)]
        pin: FieldChange,
        /// Notes.
        #[serde(default)]
        notes: FieldChange,
        /// Expiry.
        #[serde(default)]
        expiry: ExpiryChange,
    },
    /// An identity.
    Identity {
        /// Changes by `umay_app::identity` name (`given`, `email`, ...; not
        /// `notes`). Fields not named are kept.
        #[serde(default)]
        fields: BTreeMap<String, FieldChange>,
        /// Notes.
        #[serde(default)]
        notes: FieldChange,
    },
    /// A stand-alone TOTP item.
    Totp {
        /// TOTP: Base32 secret or `otpauth://` URI (required).
        #[serde(default)]
        totp: FieldChange,
        /// Notes.
        #[serde(default)]
        notes: FieldChange,
    },
}

impl BodyPatch {
    /// The item kind this body patch is for.
    #[must_use]
    pub fn kind(&self) -> ItemKind {
        match self {
            Self::Login { .. } => ItemKind::Login,
            Self::Note { .. } => ItemKind::Note,
            Self::Card { .. } => ItemKind::Card,
            Self::Identity { .. } => ItemKind::Identity,
            Self::Totp { .. } => ItemKind::Totp,
        }
    }
}

impl fmt::Debug for BodyPatch {
    /// The kind only: URLs and identity names are left out with the values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyPatch").field("kind", &self.kind()).finish_non_exhaustive()
    }
}

/// Where a custom field in the patch's list comes from: `{"from":"new"}` or
/// `{"from":"stored","index":2}` (its position in the stored list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawCustomSource")]
pub enum CustomSource {
    /// A stored custom field, by position.
    Stored {
        /// Position in the stored list, below [`MAX_INDEX`].
        index: u32,
    },
    /// A field added in the form.
    New,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum FromTag {
    Stored,
    New,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCustomSource {
    from: FromTag,
    #[serde(default, deserialize_with = "present")]
    index: Option<u32>,
}

impl TryFrom<RawCustomSource> for CustomSource {
    type Error = BadShape;

    fn try_from(r: RawCustomSource) -> Result<Self, BadShape> {
        match (r.from, r.index) {
            (FromTag::Stored, Some(index)) => Ok(Self::Stored { index }),
            (FromTag::New, None) => Ok(Self::New),
            _ => Err(BadShape),
        }
    }
}

/// One entry of the patch's custom field list.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomPatch {
    /// Stored field or new one.
    pub source: CustomSource,
    /// Field name.
    pub name: String,
    /// Field type.
    pub field_type: FieldTypeDto,
    /// `Keep` (stored fields only) or `Set`; never `Clear`.
    pub value: FieldChange,
}

impl fmt::Debug for CustomPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomPatch")
            .field("source", &self.source)
            .field("name", &"<redacted>")
            .field("field_type", &self.field_type)
            .field("value", &self.value)
            .finish()
    }
}

/// A create or update request's item contents.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemPatch {
    /// New title (trimmed), or `None` to leave it.
    #[serde(default)]
    pub title: Option<String>,
    /// New favourite flag, or `None` to leave it.
    #[serde(default)]
    pub favourite: Option<bool>,
    /// The full tag list, or `None` to leave it.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// The kind-specific changes.
    pub body: BodyPatch,
    /// The full custom field list, or `None` to leave it.
    #[serde(default)]
    pub custom: Option<Vec<CustomPatch>>,
}

impl fmt::Debug for ItemPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemPatch")
            .field("title", &self.title.as_ref().map(|_| "<redacted>"))
            .field("favourite", &self.favourite)
            .field("tags", &self.tags.as_ref().map(Vec::len))
            .field("body", &self.body)
            .field("custom", &self.custom)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Application

/// The data of a new item of `kind` built from `patch`: the patch applied to
/// an empty item. A title is required, except that a TOTP item without one
/// takes its issuer, then its account (as `umay add`). `Stored` custom
/// fields are refused; a note needs its body and a TOTP item its secret.
///
/// # Errors
/// [`CmdError::InvalidArgument`] for a malformed patch (a web view bug),
/// [`CmdError::InvalidValue`] for a value the user can fix.
pub fn new_item(kind: ItemKind, patch: &ItemPatch) -> Result<ItemData, CmdError> {
    if patch.custom.iter().flatten().any(|c| matches!(c.source, CustomSource::Stored { .. })) {
        return Err(CmdError::InvalidValue { field: "custom" });
    }
    // On create a blank title counts as none, so a TOTP item can fall back.
    let title = patch.title.as_deref().map(str::trim).filter(|t| !t.is_empty());
    let mut data = apply(&ItemData::default(), kind, patch, title)?;
    if data.title.is_none() {
        let fallback = match &data.body {
            Some(KindBody::Totp(t)) => [t.params.issuer.as_ref(), t.params.account.as_ref()]
                .into_iter()
                .flatten()
                .map(|s| s.expose().trim())
                .find(|s| !s.is_empty()),
            _ => None,
        };
        let t = fallback.ok_or(CmdError::InvalidValue { field: "title" })?;
        check_new(t, "title")?;
        data.title = Some(SecretText::new(t));
    }
    Ok(data)
}

/// `stored` with `patch` applied. Everything the patch does not change is
/// carried over, unknown keys included; the vault itself records the old
/// password in the history when the password changes.
///
/// # Errors
/// As [`new_item`].
pub fn apply_patch(stored: &ItemData, kind: ItemKind, patch: &ItemPatch) -> Result<ItemData, CmdError> {
    let title = match patch.title.as_deref() {
        None => None,
        // Sent back unchanged: kept as stored, even with a line break.
        Some(t) if stored.title.as_ref().is_some_and(|s| s.expose() == t && !t.trim().is_empty()) => None,
        Some(t) if t.trim().is_empty() => return Err(CmdError::InvalidValue { field: "title" }),
        Some(t) => Some(t.trim()),
    };
    apply(stored, kind, patch, title)
}

/// Whether two custom field lists are the same, in order: name, type, value
/// and unknown keys of every field.
#[must_use]
pub fn custom_fields_equal(a: &[CustomField], b: &[CustomField]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.name == y.name && x.field_type == y.field_type && x.value == y.value && x.extra == y.extra)
}

/// The shared part of [`new_item`] and [`apply_patch`]; `title` is the
/// trimmed new title, or `None` to keep the stored one.
fn apply(stored: &ItemData, kind: ItemKind, patch: &ItemPatch, title: Option<&str>) -> Result<ItemData, CmdError> {
    if patch.body.kind() != kind {
        return Err(CmdError::InvalidArgument { field: "patch" });
    }
    let stored_body = match &stored.body {
        // `Item::validate` keeps body and kind in step.
        Some(b) if b.kind() != kind => return Err(CmdError::Internal),
        b => b.as_ref(),
    };
    let body = apply_body(stored_body, &patch.body)?;
    let title = match title {
        Some(t) => {
            check_new(t, "title")?;
            Some(SecretText::new(t))
        }
        None => stored.title.clone(),
    };
    let tags = match &patch.tags {
        Some(t) => apply_tags(&stored.tags, t)?,
        None => stored.tags.clone(),
    };
    let custom_fields = match &patch.custom {
        Some(c) => apply_custom(&stored.custom_fields, c)?,
        None => stored.custom_fields.clone(),
    };
    let favourite = match patch.favourite {
        // Unchanged: an unset flag stays unset rather than becoming `false`.
        Some(f) if f != (stored.favourite == Some(true)) => Some(f),
        _ => stored.favourite,
    };
    Ok(ItemData { title, body: Some(body), custom_fields, tags, favourite })
}

/// Checks a value the patch sets: at most [`MAX_TEXT_BYTES`], one line.
fn check_new(s: &str, field: &'static str) -> Result<(), CmdError> {
    if s.len() > MAX_TEXT_BYTES || s.contains(['\n', '\r']) {
        return Err(CmdError::InvalidValue { field });
    }
    Ok(())
}

/// The value of a `Set` after the checks, or `None` if it is blank.
fn set_value<'a>(value: &'a str, field: &'static str) -> Result<Option<&'a str>, CmdError> {
    if value.len() > MAX_TEXT_BYTES {
        return Err(CmdError::InvalidValue { field });
    }
    if value.trim().is_empty() {
        return Ok(None);
    }
    check_new(value, field)?;
    Ok(Some(value))
}

/// An optional text field: `Set` of a blank value clears it.
fn optional(
    cur: Option<&SecretText>,
    change: &FieldChange,
    field: &'static str,
) -> Result<Option<SecretText>, CmdError> {
    match change {
        FieldChange::Keep => Ok(cur.cloned()),
        FieldChange::Clear => Ok(None),
        FieldChange::Set { value } => Ok(set_value(value, field)?.map(SecretText::new)),
    }
}

/// A required text field: `Clear`, a blank `Set`, or `Keep` with nothing
/// stored is refused.
fn required(cur: Option<&SecretText>, change: &FieldChange, field: &'static str) -> Result<SecretText, CmdError> {
    let invalid = CmdError::InvalidValue { field };
    match change {
        FieldChange::Keep => cur.cloned().ok_or(invalid),
        FieldChange::Clear => Err(invalid),
        FieldChange::Set { value } => set_value(value, field)?.map(SecretText::new).ok_or(invalid),
    }
}

/// Parses a TOTP secret or URI the user entered (not blank).
fn parse_totp(input: &str) -> Result<TotpParams, CmdError> {
    let invalid = CmdError::InvalidValue { field: "totp" };
    check_new(input, "totp")?;
    // The error text is `umay-totp`'s; it is dropped, not shown.
    let p = umay_app::totp::parse(input).map_err(|_| invalid)?;
    p.validate().map_err(|_| invalid)?;
    Ok(p)
}

/// A login's optional TOTP.
fn optional_totp(cur: Option<&TotpParams>, change: &FieldChange) -> Result<Option<TotpParams>, CmdError> {
    match change {
        FieldChange::Keep => Ok(cur.cloned()),
        FieldChange::Clear => Ok(None),
        FieldChange::Set { value } => set_value(value, "totp")?.map(parse_totp).transpose(),
    }
}

/// A TOTP item's required TOTP.
fn required_totp(cur: Option<&TotpParams>, change: &FieldChange) -> Result<TotpParams, CmdError> {
    optional_totp(cur, change)?.ok_or(CmdError::InvalidValue { field: "totp" })
}

fn apply_body(stored: Option<&KindBody>, patch: &BodyPatch) -> Result<KindBody, CmdError> {
    Ok(match patch {
        BodyPatch::Login { username, password, notes, urls, totp } => {
            let mut l = match stored {
                Some(KindBody::Login(l)) => l.clone(),
                _ => Login::default(),
            };
            l.username = optional(l.username.as_ref(), username, "username")?;
            l.password = optional(l.password.as_ref(), password, "password")?;
            l.notes = optional(l.notes.as_ref(), notes, "notes")?;
            if let Some(urls) = urls {
                l.urls = apply_urls(&l.urls, urls)?;
            }
            l.totp = optional_totp(l.totp.as_ref(), totp)?;
            KindBody::Login(l)
        }
        BodyPatch::Note { body } => {
            let cur = match stored {
                Some(KindBody::Note(n)) => Some(n),
                _ => None,
            };
            KindBody::Note(Note {
                body: required(cur.map(|n| &n.body), body, "body")?,
                extra: cur.map(|n| n.extra.clone()).unwrap_or_default(),
            })
        }
        BodyPatch::Card { cardholder, number, cvv, pin, notes, expiry } => {
            let mut c = match stored {
                Some(KindBody::Card(c)) => c.clone(),
                _ => Card::default(),
            };
            c.cardholder = optional(c.cardholder.as_ref(), cardholder, "cardholder")?;
            c.number = optional(c.number.as_ref(), number, "number")?;
            c.cvv = optional(c.cvv.as_ref(), cvv, "cvv")?;
            c.pin = optional(c.pin.as_ref(), pin, "pin")?;
            c.notes = optional(c.notes.as_ref(), notes, "notes")?;
            match *expiry {
                ExpiryChange::Keep => {}
                ExpiryChange::Clear => (c.expiry_month, c.expiry_year) = (None, None),
                ExpiryChange::Set { month, year } => {
                    if !(1..=12).contains(&month) || !(2000..=9999).contains(&year) {
                        return Err(CmdError::InvalidValue { field: "expiry" });
                    }
                    (c.expiry_month, c.expiry_year) = (Some(month), Some(year));
                }
            }
            KindBody::Card(c)
        }
        BodyPatch::Identity { fields, notes } => {
            let mut i = match stored {
                Some(KindBody::Identity(i)) => i.clone(),
                _ => Identity::default(),
            };
            for (name, change) in fields {
                let f = umay_app::identity::field(name).ok_or(CmdError::InvalidArgument { field: "patch" })?;
                let v = optional(i.get(f), change, "identity")?;
                i.set(f, v);
            }
            let v = optional(i.get(IdentityField::Notes), notes, "notes")?;
            i.set(IdentityField::Notes, v);
            KindBody::Identity(i)
        }
        BodyPatch::Totp { totp, notes } => {
            let cur = match stored {
                Some(KindBody::Totp(t)) => Some(t),
                _ => None,
            };
            KindBody::Totp(TotpItem {
                params: required_totp(cur.map(|t| &t.params), totp)?,
                notes: optional(cur.and_then(|t| t.notes.as_ref()), notes, "notes")?,
                extra: cur.map(|t| t.extra.clone()).unwrap_or_default(),
            })
        }
    })
}

/// The new URL list, blank entries dropped. A URL whose text is unchanged at
/// the same position in the list as sent (blanks counted) keeps its stored
/// entry (match mode, unknown keys); any other gets none.
fn apply_urls(stored: &[UrlEntry], urls: &[String]) -> Result<Vec<UrlEntry>, CmdError> {
    if urls.iter().filter(|u| !u.trim().is_empty()).count() > MAX_URLS {
        return Err(CmdError::InvalidValue { field: "url" });
    }
    urls.iter()
        .enumerate()
        .filter(|(_, u)| !u.trim().is_empty())
        .map(|(i, u)| {
            if let Some(e) = stored.get(i).filter(|e| e.url.expose() == u) {
                return Ok(e.clone());
            }
            // A stored URL moved elsewhere is not new: not checked again.
            if !stored.iter().any(|e| e.url.expose() == u) {
                check_new(u, "url")?;
            }
            Ok(UrlEntry { url: SecretText::new(u.as_str()), match_mode: None, extra: Extra::new() })
        })
        .collect()
}

/// The new tag list, blank entries and duplicates dropped (the first one
/// stays).
fn apply_tags(stored: &[SecretText], tags: &[String]) -> Result<Vec<SecretText>, CmdError> {
    if tags.iter().filter(|t| !t.trim().is_empty()).count() > MAX_TAGS {
        return Err(CmdError::InvalidValue { field: "tag" });
    }
    let mut out: Vec<SecretText> = Vec::new();
    for t in tags.iter().filter(|t| !t.trim().is_empty()) {
        if out.iter().any(|o| o.expose() == t) {
            continue;
        }
        if !stored.iter().any(|s| s.expose() == t) {
            check_new(t, "tag")?;
        }
        out.push(SecretText::new(t.as_str()));
    }
    Ok(out)
}

/// The new custom field list.
fn apply_custom(stored: &[CustomField], patch: &[CustomPatch]) -> Result<Vec<CustomField>, CmdError> {
    let invalid = CmdError::InvalidArgument { field: "custom" };
    if patch.len() > MAX_CUSTOM_FIELDS {
        return Err(CmdError::InvalidValue { field: "custom" });
    }
    let mut used = vec![false; stored.len()];
    let new_text = |s: &str| -> Result<SecretText, CmdError> {
        check_new(s, "custom")?;
        Ok(SecretText::new(s))
    };
    // A name the patch sets must not be blank; a value may be empty.
    let new_name = |s: &str| -> Result<SecretText, CmdError> {
        if s.trim().is_empty() {
            return Err(CmdError::InvalidValue { field: "custom" });
        }
        new_text(s)
    };
    patch
        .iter()
        .map(|p| {
            let field_type = match p.field_type {
                FieldTypeDto::Text => FieldType::Text,
                FieldTypeDto::Hidden => FieldType::Hidden,
                FieldTypeDto::Url => FieldType::Url,
            };
            match p.source {
                CustomSource::Stored { index } => {
                    let i = usize::try_from(index).ok().filter(|_| index < MAX_INDEX).ok_or(invalid)?;
                    let (s, seen) = stored.get(i).zip(used.get_mut(i)).ok_or(invalid)?;
                    if core::mem::replace(seen, true) {
                        return Err(invalid);
                    }
                    let name = if s.name.expose() == p.name { s.name.clone() } else { new_name(&p.name)? };
                    let value = match &p.value {
                        FieldChange::Keep => s.value.clone(),
                        FieldChange::Set { value } => new_text(value)?,
                        FieldChange::Clear => return Err(invalid),
                    };
                    Ok(CustomField { name, field_type, value, extra: s.extra.clone() })
                }
                CustomSource::New => {
                    let FieldChange::Set { value } = &p.value else { return Err(invalid) };
                    Ok(CustomField {
                        name: new_name(&p.name)?,
                        field_type,
                        value: new_text(value)?,
                        extra: Extra::new(),
                    })
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use proptest::prelude::*;
    use serde_json::{Value as Json, json};
    use umay_vault::cbor::Value;
    use umay_vault::model::{AppEntry, AppPlatform, SecretBytes, TotpAlgorithm, UrlMatch};

    use super::*;

    const URI: &str = "otpauth://totp/Ex:alice?secret=JBSWY3DPEHPK3PXP&issuer=Ex";
    const SENTINEL: &str = "s3cr3t-sentinel";

    fn patch(v: Json) -> ItemPatch {
        serde_json::from_value(v).unwrap()
    }

    fn st(s: &str) -> SecretText {
        SecretText::new(s)
    }

    fn set(s: &str) -> FieldChange {
        FieldChange::Set { value: Zeroizing::new(s.to_owned()) }
    }

    fn extra(k: i128, v: u64) -> Extra {
        BTreeMap::from([(k, Value::uint(v))])
    }

    fn custom(name: &str, field_type: FieldType, value: &str, extra: Extra) -> CustomField {
        CustomField { name: st(name), field_type, value: st(value), extra }
    }

    fn login_of(d: &ItemData) -> &Login {
        match &d.body {
            Some(KindBody::Login(l)) => l,
            other => panic!("not a login: {other:?}"),
        }
    }

    /// A login with everything set, unknown keys included.
    fn seeded_login() -> ItemData {
        ItemData {
            title: Some(st("Mail")),
            body: Some(KindBody::Login(Login {
                username: Some(st("u")),
                password: Some(st("p")),
                urls: vec![
                    UrlEntry { url: st("https://a.test"), match_mode: Some(UrlMatch::Host), extra: extra(9, 1) },
                    UrlEntry { url: st("https://b.test"), match_mode: None, extra: Extra::new() },
                ],
                totp: Some(umay_app::totp::parse(URI).unwrap()),
                notes: Some(st("n")),
                password_history: vec![(5, st("old"))],
                apps: vec![AppEntry {
                    platform: AppPlatform::Android,
                    id: st("x.y"),
                    cert_sha256: vec![[7; 32]],
                    extra: Extra::new(),
                }],
                extra: extra(30, 3),
            })),
            custom_fields: vec![
                custom("pin", FieldType::Hidden, "1234", extra(8, 2)),
                custom("site", FieldType::Url, "x.test", Extra::new()),
            ],
            tags: vec![st("work")],
            favourite: Some(true),
        }
    }

    fn login_patch(body: Json) -> ItemPatch {
        let mut b = body;
        b["kind"] = json!("login");
        patch(json!({ "body": b }))
    }

    #[test]
    fn patch_json_shapes() {
        let p = patch(json!({
            "title": "T",
            "favourite": true,
            "tags": ["a"],
            "body": {
                "kind": "login",
                "username": { "op": "set", "value": "u" },
                "password": { "op": "clear" },
                "notes": { "op": "keep" },
                "urls": ["https://a.test"]
            },
            "custom": [
                { "source": { "from": "stored", "index": 2 }, "name": "n", "fieldType": "hidden", "value": { "op": "keep" } },
                { "source": { "from": "new" }, "name": "m", "fieldType": "url", "value": { "op": "set", "value": "v" } }
            ]
        }));
        assert_eq!(p.title.as_deref(), Some("T"));
        assert_eq!(p.favourite, Some(true));
        let BodyPatch::Login { username, password, notes, urls, totp } = &p.body else { panic!("not login") };
        assert_eq!(*username, set("u"));
        assert_eq!(*password, FieldChange::Clear);
        assert_eq!(*notes, FieldChange::Keep);
        assert_eq!(*totp, FieldChange::Keep, "missing = keep");
        assert_eq!(urls.as_deref(), Some(&["https://a.test".to_owned()][..]));
        let c = p.custom.as_ref().unwrap();
        assert_eq!(c[0].source, CustomSource::Stored { index: 2 });
        assert_eq!(c[0].field_type, FieldTypeDto::Hidden);
        assert_eq!(c[1].source, CustomSource::New);
        assert_eq!(c[1].value, set("v"));

        let p = patch(json!({ "body": { "kind": "card", "expiry": { "op": "set", "month": 12, "year": 2030 } } }));
        assert!(matches!(p.body, BodyPatch::Card { expiry: ExpiryChange::Set { month: 12, year: 2030 }, .. }));
        let p = patch(json!({ "body": { "kind": "card", "expiry": { "op": "clear" } } }));
        assert!(matches!(p.body, BodyPatch::Card { expiry: ExpiryChange::Clear, .. }));
        let p = patch(json!({ "body": { "kind": "identity", "fields": { "given": { "op": "set", "value": "A" } } } }));
        let BodyPatch::Identity { fields, .. } = &p.body else { panic!("not identity") };
        assert_eq!(fields["given"], set("A"));
        for kind in ["note", "totp"] {
            assert_eq!(
                patch(json!({ "body": { "kind": kind } })).body.kind(),
                if kind == "note" { ItemKind::Note } else { ItemKind::Totp }
            );
        }

        let fails = |v: Json| serde_json::from_value::<ItemPatch>(v).is_err();
        let in_login = |f: Json| fails(json!({ "body": { "kind": "login", "username": f } }));
        assert!(in_login(json!({ "op": "set" })), "set without value");
        assert!(in_login(json!({ "op": "keep", "value": "x" })), "keep with value");
        assert!(in_login(json!({ "op": "clear", "value": "x" })), "clear with value");
        assert!(in_login(json!({ "op": "set", "value": null })), "null value");
        assert!(in_login(json!({ "op": "set", "value": "x", "extra": 1 })), "unknown key in change");
        assert!(in_login(json!({ "op": "replace", "value": "x" })), "unknown op");
        assert!(in_login(json!("x")), "bare string");
        let in_card = |e: Json| fails(json!({ "body": { "kind": "card", "expiry": e } }));
        assert!(in_card(json!({ "op": "set", "month": 1 })), "set without year");
        assert!(in_card(json!({ "op": "keep", "month": 1 })), "keep with month");
        assert!(in_card(json!({ "op": "clear", "x": 1 })), "unknown key in expiry");
        assert!(fails(json!({ "body": { "kind": "login", "cardholder": { "op": "keep" } } })), "card key on login");
        assert!(fails(json!({ "body": { "kind": "note", "x": 1 } })), "unknown body key");
        assert!(fails(json!({ "body": { "kind": "folder" } })), "unknown kind");
        assert!(fails(json!({ "body": { "kind": "note" }, "x": 1 })), "unknown patch key");
        assert!(fails(json!({ "title": "t" })), "missing body");
        let entry = |source: Json| {
            fails(json!({ "body": { "kind": "note" }, "custom": [
                { "source": source, "name": "n", "fieldType": "text", "value": { "op": "keep" } }
            ] }))
        };
        assert!(entry(json!({ "from": "stored" })), "stored without index");
        assert!(entry(json!({ "from": "new", "index": 1 })), "new with index");
        assert!(entry(json!({ "from": "stored", "index": 1, "x": 1 })), "unknown key in source");
        assert!(entry(json!({ "from": "stored", "index": -1 })), "negative index");
        assert!(
            fails(json!({ "body": { "kind": "note" }, "custom": [
                { "source": { "from": "new" }, "name": "n", "fieldType": "secret", "value": { "op": "keep" } }
            ] })),
            "unknown field type"
        );
        assert!(
            fails(json!({ "body": { "kind": "note" }, "custom": [
                { "source": { "from": "new" }, "name": "n", "fieldType": "text", "value": { "op": "keep" }, "x": 1 }
            ] })),
            "unknown key in custom entry"
        );
    }

    #[test]
    fn debug_hides_every_value() {
        let p = patch(json!({
            "title": SENTINEL,
            "tags": [SENTINEL],
            "body": {
                "kind": "login",
                "username": { "op": "set", "value": SENTINEL },
                "password": { "op": "set", "value": SENTINEL },
                "urls": [SENTINEL],
                "totp": { "op": "set", "value": SENTINEL }
            },
            "custom": [
                { "source": { "from": "new" }, "name": SENTINEL, "fieldType": "hidden", "value": { "op": "set", "value": SENTINEL } }
            ]
        }));
        let card = patch(json!({ "body": { "kind": "card", "number": { "op": "set", "value": SENTINEL },
            "expiry": { "op": "set", "month": 11, "year": 2087 } } }));
        let identity =
            patch(json!({ "body": { "kind": "identity", "fields": { "email": { "op": "set", "value": SENTINEL } } } }));
        for s in [
            format!("{p:?}"),
            format!("{:?}", p.body),
            format!("{:?}", p.custom),
            format!("{card:?}"),
            format!("{identity:?}"),
            format!("{:?}", set(SENTINEL)),
            format!("{:?}", ExpiryChange::Set { month: 11, year: 2087 }),
        ] {
            assert!(!s.contains(SENTINEL), "{s}");
            assert!(!s.contains("2087"), "{s}");
            assert!(!s.contains("email"), "{s}");
        }
    }

    #[test]
    fn create_each_kind() {
        let login = new_item(
            ItemKind::Login,
            &patch(json!({ "title": "  Mail ", "body": {
                "kind": "login",
                "username": { "op": "set", "value": "u" },
                "password": { "op": "set", "value": "p w" },
                "urls": ["https://a.test", "https://b.test"],
                "totp": { "op": "set", "value": URI }
            } })),
        )
        .unwrap();
        let url = |u: &str| UrlEntry { url: st(u), match_mode: None, extra: Extra::new() };
        assert_eq!(
            login,
            ItemData {
                title: Some(st("Mail")),
                body: Some(KindBody::Login(Login {
                    username: Some(st("u")),
                    password: Some(st("p w")),
                    urls: vec![url("https://a.test"), url("https://b.test")],
                    totp: Some(umay_app::totp::parse(URI).unwrap()),
                    ..Login::default()
                })),
                ..ItemData::default()
            }
        );

        let note = new_item(
            ItemKind::Note,
            &patch(json!({ "title": "N", "favourite": true, "tags": ["a", "b", "a"],
                "body": { "kind": "note", "body": { "op": "set", "value": "hello" } } })),
        )
        .unwrap();
        assert_eq!(
            note,
            ItemData {
                title: Some(st("N")),
                body: Some(KindBody::Note(Note { body: st("hello"), extra: Extra::new() })),
                tags: vec![st("a"), st("b")],
                favourite: Some(true),
                ..ItemData::default()
            }
        );

        let card = new_item(
            ItemKind::Card,
            &patch(json!({ "title": "C", "body": {
                "kind": "card",
                "cardholder": { "op": "set", "value": "A B" },
                "number": { "op": "set", "value": "4111111111111111" },
                "cvv": { "op": "set", "value": "123" },
                "pin": { "op": "set", "value": "" },
                "expiry": { "op": "set", "month": 12, "year": 2030 }
            } })),
        )
        .unwrap();
        assert_eq!(
            card.body,
            Some(KindBody::Card(Card {
                cardholder: Some(st("A B")),
                number: Some(st("4111111111111111")),
                expiry_month: Some(12),
                expiry_year: Some(2030),
                cvv: Some(st("123")),
                ..Card::default()
            }))
        );

        let identity = new_item(
            ItemKind::Identity,
            &patch(json!({ "title": "Me", "body": { "kind": "identity", "fields": {
                "given": { "op": "set", "value": "Ada" },
                "email": { "op": "set", "value": "ada@x.test" }
            } } })),
        )
        .unwrap();
        let mut expected = Identity::default();
        expected.set(IdentityField::GivenName, Some(st("Ada")));
        expected.set(IdentityField::Email, Some(st("ada@x.test")));
        assert_eq!(identity.body, Some(KindBody::Identity(expected)));

        let totp = new_item(
            ItemKind::Totp,
            &patch(json!({ "body": { "kind": "totp", "totp": { "op": "set", "value": URI } } })),
        )
        .unwrap();
        assert_eq!(
            totp,
            ItemData {
                title: Some(st("Ex")),
                body: Some(KindBody::Totp(TotpItem {
                    params: umay_app::totp::parse(URI).unwrap(),
                    notes: None,
                    extra: Extra::new()
                })),
                ..ItemData::default()
            }
        );
        // No title, no issuer, no account.
        let bare = patch(json!({ "body": { "kind": "totp", "totp": { "op": "set", "value": "JBSWY3DPEHPK3PXP" } } }));
        assert_eq!(new_item(ItemKind::Totp, &bare), Err(CmdError::InvalidValue { field: "title" }));
    }

    #[test]
    fn create_requires_values() {
        // An explicit title wins over the issuer.
        let titled = new_item(
            ItemKind::Totp,
            &patch(json!({ "title": "Mine", "body": { "kind": "totp", "totp": { "op": "set", "value": URI } } })),
        )
        .unwrap();
        assert_eq!(titled.title, Some(st("Mine")));
        let custom = new_item(
            ItemKind::Note,
            &patch(json!({ "title": "N", "body": { "kind": "note", "body": { "op": "set", "value": "x" } },
                "custom": [{ "source": { "from": "new" }, "name": "pin", "fieldType": "hidden",
                    "value": { "op": "set", "value": "0000" } }] })),
        )
        .unwrap();
        assert_eq!(custom.custom_fields, vec![self::custom("pin", FieldType::Hidden, "0000", Extra::new())]);

        let untitled = patch(json!({ "body": { "kind": "note", "body": { "op": "set", "value": "x" } } }));
        assert_eq!(new_item(ItemKind::Note, &untitled), Err(CmdError::InvalidValue { field: "title" }));
        let blank = patch(json!({ "title": "  ", "body": { "kind": "note", "body": { "op": "set", "value": "x" } } }));
        assert_eq!(new_item(ItemKind::Note, &blank), Err(CmdError::InvalidValue { field: "title" }));
        let no_body = patch(json!({ "title": "N", "body": { "kind": "note" } }));
        assert_eq!(new_item(ItemKind::Note, &no_body), Err(CmdError::InvalidValue { field: "body" }));
        let no_secret = patch(json!({ "title": "T", "body": { "kind": "totp" } }));
        assert_eq!(new_item(ItemKind::Totp, &no_secret), Err(CmdError::InvalidValue { field: "totp" }));
        let stored = patch(json!({ "title": "N", "body": { "kind": "note", "body": { "op": "set", "value": "x" } },
            "custom": [{ "source": { "from": "stored", "index": 0 }, "name": "a", "fieldType": "text",
                "value": { "op": "keep" } }] }));
        assert_eq!(new_item(ItemKind::Note, &stored), Err(CmdError::InvalidValue { field: "custom" }));
        let bad_totp =
            patch(json!({ "title": "T", "body": { "kind": "totp", "totp": { "op": "set", "value": "not base32!" } } }));
        assert_eq!(new_item(ItemKind::Totp, &bad_totp), Err(CmdError::InvalidValue { field: "totp" }));
    }

    type Getter = fn(&Login) -> Option<&SecretText>;

    #[test]
    fn keep_clear_set_per_field() {
        let stored = seeded_login();
        let keep = login_patch(json!({}));
        assert_eq!(apply_patch(&stored, ItemKind::Login, &keep).unwrap(), stored);

        let cases: [(&str, Getter); 3] = [
            ("username", |l| l.username.as_ref()),
            ("password", |l| l.password.as_ref()),
            ("notes", |l| l.notes.as_ref()),
        ];
        for (name, get) in cases {
            let run = |change: Json| {
                let d = apply_patch(&stored, ItemKind::Login, &login_patch(json!({ name: change }))).unwrap();
                let l = login_of(&d);
                // Everything else untouched.
                assert_eq!(l.password_history, login_of(&stored).password_history);
                assert_eq!(l.apps, login_of(&stored).apps);
                assert_eq!(l.extra, login_of(&stored).extra);
                assert_eq!(d.custom_fields, stored.custom_fields);
                get(l).map(|s| s.expose().to_owned())
            };
            let before = get(login_of(&stored)).map(|s| s.expose().to_owned());
            assert_eq!(run(json!({ "op": "keep" })), before, "{name} keep");
            assert_eq!(run(json!({ "op": "clear" })), None, "{name} clear");
            assert_eq!(run(json!({ "op": "set", "value": "" })), None, "{name} set empty");
            assert_eq!(run(json!({ "op": "set", "value": " \t " })), None, "{name} set blank");
            assert_eq!(run(json!({ "op": "set", "value": " new " })).as_deref(), Some(" new "), "{name} set");
        }

        // TOTP: clear, set; keep keeps issuer, account and unknown keys.
        let mut seeded = stored.clone();
        if let Some(KindBody::Login(l)) = &mut seeded.body {
            l.totp.as_mut().unwrap().extra = extra(40, 4);
        }
        let d = apply_patch(&seeded, ItemKind::Login, &keep).unwrap();
        assert_eq!(login_of(&d).totp, login_of(&seeded).totp);
        let d = apply_patch(&seeded, ItemKind::Login, &login_patch(json!({ "totp": { "op": "clear" } }))).unwrap();
        assert_eq!(login_of(&d).totp, None);
        let d = apply_patch(&seeded, ItemKind::Login, &login_patch(json!({ "totp": { "op": "set", "value": "" } })))
            .unwrap();
        assert_eq!(login_of(&d).totp, None);
        let d = apply_patch(
            &seeded,
            ItemKind::Login,
            &login_patch(json!({ "totp": { "op": "set", "value": "JBSWY3DPEHPK3PXP" } })),
        )
        .unwrap();
        assert_eq!(login_of(&d).totp, Some(umay_app::totp::parse("JBSWY3DPEHPK3PXP").unwrap()));
    }

    #[test]
    fn set_common_and_card_fields() {
        let stored = seeded_login();
        // Title, tags, favourite.
        let d = apply_patch(
            &stored,
            ItemKind::Login,
            &patch(
                json!({ "title": " New ", "favourite": false, "tags": ["b", "a", "b"], "body": { "kind": "login" } }),
            ),
        )
        .unwrap();
        assert_eq!(d.title, Some(st("New")));
        assert_eq!(d.favourite, Some(false));
        assert_eq!(d.tags, vec![st("b"), st("a")]);
        let d =
            apply_patch(&stored, ItemKind::Login, &patch(json!({ "tags": [], "body": { "kind": "login" } }))).unwrap();
        assert!(d.tags.is_empty());
        // Blank tags are dropped and do not count toward the limit.
        let p = patch(json!({ "tags": ["", "a", "  ", "b"], "body": { "kind": "login" } }));
        assert_eq!(apply_patch(&stored, ItemKind::Login, &p).unwrap().tags, vec![st("a"), st("b")]);
        let mut tags: Vec<String> = (0..MAX_TAGS).map(|i| format!("t{i}")).collect();
        tags.extend(std::iter::repeat_n(String::new(), 10));
        let p = patch(json!({ "tags": tags, "body": { "kind": "login" } }));
        assert_eq!(apply_patch(&stored, ItemKind::Login, &p).unwrap().tags.len(), MAX_TAGS);

        // Card fields and expiry.
        let card = ItemData {
            title: Some(st("C")),
            body: Some(KindBody::Card(Card {
                cardholder: Some(st("A")),
                number: Some(st("4111")),
                expiry_month: Some(1),
                expiry_year: Some(2030),
                cvv: Some(st("1")),
                pin: Some(st("2")),
                notes: None,
                extra: extra(20, 1),
            })),
            ..ItemData::default()
        };
        let d = apply_patch(
            &card,
            ItemKind::Card,
            &patch(json!({ "body": { "kind": "card", "number": { "op": "set", "value": "5555" },
                "cvv": { "op": "clear" }, "notes": { "op": "set", "value": "n" }, "expiry": { "op": "clear" } } })),
        )
        .unwrap();
        assert_eq!(
            d.body,
            Some(KindBody::Card(Card {
                cardholder: Some(st("A")),
                number: Some(st("5555")),
                expiry_month: None,
                expiry_year: None,
                cvv: None,
                pin: Some(st("2")),
                notes: Some(st("n")),
                extra: extra(20, 1),
            }))
        );
    }

    #[test]
    fn set_identity_note_and_totp_fields() {
        // Identity: named fields change, others stay.
        let mut idn = Identity::default();
        idn.set(IdentityField::GivenName, Some(st("Ada")));
        idn.set(IdentityField::City, Some(st("X")));
        idn.set(IdentityField::Notes, Some(st("n")));
        let stored_idn = ItemData { title: Some(st("I")), body: Some(KindBody::Identity(idn)), ..ItemData::default() };
        let d = apply_patch(
            &stored_idn,
            ItemKind::Identity,
            &patch(json!({ "body": { "kind": "identity", "fields": {
                "given": { "op": "clear" }, "email": { "op": "set", "value": "a@b" } }, "notes": { "op": "keep" } } })),
        )
        .unwrap();
        let Some(KindBody::Identity(i)) = &d.body else { panic!("not identity") };
        assert_eq!(i.get(IdentityField::GivenName), None);
        assert_eq!(i.get(IdentityField::Email), Some(&st("a@b")));
        assert_eq!(i.get(IdentityField::City), Some(&st("X")));
        assert_eq!(i.get(IdentityField::Notes), Some(&st("n")));

        // Note body and TOTP item.
        let note = ItemData {
            title: Some(st("N")),
            body: Some(KindBody::Note(Note { body: st("a\nb"), extra: extra(3, 3) })),
            ..ItemData::default()
        };
        assert_eq!(apply_patch(&note, ItemKind::Note, &patch(json!({ "body": { "kind": "note" } }))).unwrap(), note);
        let d = apply_patch(
            &note,
            ItemKind::Note,
            &patch(json!({ "body": { "kind": "note", "body": { "op": "set", "value": "c" } } })),
        )
        .unwrap();
        assert_eq!(d.body, Some(KindBody::Note(Note { body: st("c"), extra: extra(3, 3) })));
        let totp = new_item(
            ItemKind::Totp,
            &patch(json!({ "body": { "kind": "totp", "totp": { "op": "set", "value": URI } } })),
        )
        .unwrap();
        let d = apply_patch(
            &totp,
            ItemKind::Totp,
            &patch(json!({ "body": { "kind": "totp", "notes": { "op": "set", "value": "n" } } })),
        )
        .unwrap();
        let Some(KindBody::Totp(t)) = &d.body else { panic!("not totp") };
        assert_eq!(t.params, umay_app::totp::parse(URI).unwrap());
        assert_eq!(t.notes, Some(st("n")));
    }

    #[test]
    fn urls_keep_entries_by_position() {
        let stored = seeded_login();
        let urls = |list: Json| {
            let d = apply_patch(&stored, ItemKind::Login, &login_patch(json!({ "urls": list }))).unwrap();
            login_of(&d).urls.clone()
        };
        let plain = |u: &str| UrlEntry { url: st(u), match_mode: None, extra: Extra::new() };
        let a = UrlEntry { url: st("https://a.test"), match_mode: Some(UrlMatch::Host), extra: extra(9, 1) };
        assert_eq!(urls(json!(["https://a.test", "https://c.test"])), vec![a.clone(), plain("https://c.test")]);
        assert_eq!(
            urls(json!(["https://b.test", "https://a.test"])),
            vec![plain("https://b.test"), plain("https://a.test")]
        );
        assert_eq!(urls(json!([])), Vec::<UrlEntry>::new());
        // Blank entries are dropped; positions are those of the list as sent,
        // so a blank in front of `a` moves it off index 0 and it loses its entry.
        assert_eq!(urls(json!(["https://a.test", " ", "https://b.test"])), vec![a.clone(), plain("https://b.test")]);
        assert_eq!(urls(json!(["", "https://a.test"])), vec![plain("https://a.test")]);
        assert_eq!(urls(json!(["https://a.test", "", "\t"])), vec![a.clone()]);
        // Blanks do not count toward the limit.
        let mut many: Vec<String> = (0..MAX_URLS).map(|i| format!("https://{i}.test")).collect();
        many.extend(std::iter::repeat_n(String::from(" "), 10));
        assert_eq!(urls(json!(many)).len(), MAX_URLS);
        // `None` leaves the list as stored.
        assert_eq!(
            login_of(&apply_patch(&stored, ItemKind::Login, &login_patch(json!({}))).unwrap()).urls,
            login_of(&stored).urls
        );
    }

    #[test]
    fn custom_fields_edit() {
        let stored = seeded_login();
        let entry = |source: Json, name: &str, ty: &str, value: Json| json!({ "source": source, "name": name, "fieldType": ty, "value": value });
        let keep = json!({ "op": "keep" });
        let run = |list: Vec<Json>| {
            apply_patch(&stored, ItemKind::Login, &patch(json!({ "body": { "kind": "login" }, "custom": list })))
                .unwrap()
                .custom_fields
        };
        let s = |i: u32| json!({ "from": "stored", "index": i });

        // Keep: value and unknown keys carried over.
        assert_eq!(
            run(vec![entry(s(0), "pin", "hidden", keep.clone()), entry(s(1), "site", "url", keep.clone())]),
            stored.custom_fields
        );
        // Rename, reorder, hidden toggle, change value.
        assert_eq!(
            run(vec![
                entry(s(1), "web", "text", json!({ "op": "set", "value": "y.test" })),
                entry(s(0), "PIN", "text", keep.clone()),
            ]),
            vec![
                custom("web", FieldType::Text, "y.test", Extra::new()),
                custom("PIN", FieldType::Text, "1234", extra(8, 2)),
            ]
        );
        // Remove one, add one.
        assert_eq!(
            run(vec![
                entry(s(0), "pin", "hidden", keep.clone()),
                entry(json!({ "from": "new" }), "memo", "text", json!({ "op": "set", "value": "m" })),
            ]),
            vec![
                custom("pin", FieldType::Hidden, "1234", extra(8, 2)),
                custom("memo", FieldType::Text, "m", Extra::new()),
            ]
        );
        // Remove all; a set value may be empty.
        assert!(run(vec![]).is_empty());
        assert_eq!(
            run(vec![entry(s(0), "pin", "hidden", json!({ "op": "set", "value": "" }))]),
            vec![custom("pin", FieldType::Hidden, "", extra(8, 2))]
        );
        // A stored name with a line break may be kept as it is.
        let mut multi = stored.clone();
        multi.custom_fields[0].name = st("a\nb");
        let d = apply_patch(
            &multi,
            ItemKind::Login,
            &patch(json!({ "body": { "kind": "login" }, "custom": [entry(s(0), "a\nb", "hidden", keep)] })),
        )
        .unwrap();
        assert_eq!(d.custom_fields[0].name, st("a\nb"));
    }

    /// The error of `p` applied to [`seeded_login`] as an item of `kind`.
    fn err(kind: ItemKind, p: Json) -> CmdError {
        apply_patch(&seeded_login(), kind, &patch(p)).unwrap_err()
    }

    fn arg(field: &'static str) -> CmdError {
        CmdError::InvalidArgument { field }
    }

    fn value(field: &'static str) -> CmdError {
        CmdError::InvalidValue { field }
    }

    /// The error of a login body patch applied to [`seeded_login`].
    fn login(body: Json) -> CmdError {
        let mut b = body;
        b["kind"] = json!("login");
        err(ItemKind::Login, json!({ "body": b }))
    }

    /// The error of a custom field list applied to [`seeded_login`].
    #[allow(clippy::needless_pass_by_value)]
    fn customs(list: Json) -> CmdError {
        err(ItemKind::Login, json!({ "body": { "kind": "login" }, "custom": list }))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn entry(source: Json, value: Json) -> Json {
        json!({ "source": source, "name": "n", "fieldType": "text", "value": value })
    }

    fn new_entry(name: &str, v: &str) -> Json {
        json!({ "source": { "from": "new" }, "name": name, "fieldType": "text", "value": { "op": "set", "value": v } })
    }

    fn stored_at(i: u32) -> Json {
        json!({ "from": "stored", "index": i })
    }

    #[test]
    fn patch_rejects_bad_shapes() {
        let stored = seeded_login();
        let keep = json!({ "op": "keep" });

        assert_eq!(err(ItemKind::Login, json!({ "body": { "kind": "card" } })), arg("patch"));
        assert_eq!(customs(json!([entry(stored_at(5), keep.clone())])), arg("custom"));
        assert_eq!(customs(json!([entry(stored_at(2), keep.clone())])), arg("custom"));
        assert_eq!(customs(json!([entry(stored_at(MAX_INDEX), keep.clone())])), arg("custom"));
        assert_eq!(
            customs(json!([entry(stored_at(1), keep.clone()), entry(stored_at(1), keep.clone())])),
            arg("custom")
        );
        assert_eq!(customs(json!([entry(json!({ "from": "new" }), keep.clone())])), arg("custom"));
        assert_eq!(customs(json!([entry(stored_at(0), json!({ "op": "clear" }))])), arg("custom"));
        assert_eq!(customs(json!([entry(json!({ "from": "new" }), json!({ "op": "clear" }))])), arg("custom"));

        // Lengths: 65 536 bytes is fine, one more is not.
        let at_limit = "x".repeat(MAX_TEXT_BYTES);
        let over = "x".repeat(MAX_TEXT_BYTES + 1);
        let d = apply_patch(
            &stored,
            ItemKind::Login,
            &login_patch(json!({ "username": { "op": "set", "value": at_limit } })),
        )
        .unwrap();
        assert_eq!(login_of(&d).username.as_ref().unwrap().expose().len(), MAX_TEXT_BYTES);
        assert_eq!(login(json!({ "username": { "op": "set", "value": over } })), value("username"));
        assert_eq!(login(json!({ "password": { "op": "set", "value": over } })), value("password"));
        assert_eq!(login(json!({ "urls": [over] })), value("url"));
        assert_eq!(login(json!({ "totp": { "op": "set", "value": over } })), value("totp"));
        assert_eq!(err(ItemKind::Login, json!({ "title": over, "body": { "kind": "login" } })), value("title"));
        assert_eq!(err(ItemKind::Login, json!({ "tags": [over], "body": { "kind": "login" } })), value("tag"));
        assert_eq!(customs(json!([new_entry(&over, "v")])), value("custom"));
        assert_eq!(customs(json!([new_entry("n", &over)])), value("custom"));

        // Counts.
        let many: Vec<Json> = (0..=MAX_CUSTOM_FIELDS).map(|_| new_entry("n", "v")).collect();
        assert_eq!(customs(json!(many)), value("custom"));
        let fine: Vec<Json> = (0..MAX_CUSTOM_FIELDS).map(|_| new_entry("n", "v")).collect();
        assert!(
            apply_patch(&stored, ItemKind::Login, &patch(json!({ "body": { "kind": "login" }, "custom": fine })))
                .is_ok()
        );
        let urls: Vec<String> = (0..=MAX_URLS).map(|i| format!("https://{i}.test")).collect();
        assert_eq!(login(json!({ "urls": urls })), value("url"));
        let tags: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert_eq!(err(ItemKind::Login, json!({ "tags": tags, "body": { "kind": "login" } })), value("tag"));
    }

    #[test]
    fn patch_rejects_bad_values() {
        let keep = json!({ "op": "keep" });
        // Line breaks in new values.
        assert_eq!(login(json!({ "username": { "op": "set", "value": "a\nb" } })), value("username"));
        assert_eq!(login(json!({ "notes": { "op": "set", "value": "a\rb" } })), value("notes"));
        assert_eq!(login(json!({ "urls": ["https://a.test/\n"] })), value("url"));
        assert_eq!(err(ItemKind::Login, json!({ "title": "a\nb", "body": { "kind": "login" } })), value("title"));
        assert_eq!(err(ItemKind::Login, json!({ "tags": ["a\nb"], "body": { "kind": "login" } })), value("tag"));
        assert_eq!(customs(json!([new_entry("a\nb", "v")])), value("custom"));
        assert_eq!(customs(json!([new_entry("n", "a\rb")])), value("custom"));
        // Blank names, new or renamed; an empty value is fine.
        assert_eq!(customs(json!([new_entry("", "v")])), value("custom"));
        assert_eq!(customs(json!([new_entry(" \t", "v")])), value("custom"));
        let renamed = |name: &str| json!([{ "source": stored_at(0), "name": name, "fieldType": "hidden", "value": { "op": "keep" } }]);
        assert_eq!(customs(renamed("")), value("custom"));
        assert_eq!(customs(renamed("  ")), value("custom"));
        let d = apply_patch(
            &seeded_login(),
            ItemKind::Login,
            &patch(json!({ "body": { "kind": "login" }, "custom": [new_entry("n", "")] })),
        )
        .unwrap();
        assert_eq!(d.custom_fields, vec![custom("n", FieldType::Text, "", Extra::new())]);
        assert_eq!(
            customs(json!([{ "source": stored_at(0), "name": "renamed\n", "fieldType": "text", "value": keep }])),
            value("custom")
        );

        // Required values.
        assert_eq!(err(ItemKind::Login, json!({ "title": "", "body": { "kind": "login" } })), value("title"));
        assert_eq!(err(ItemKind::Login, json!({ "title": " \t", "body": { "kind": "login" } })), value("title"));
        let note =
            ItemData { title: Some(st("N")), body: Some(KindBody::Note(Note::default())), ..ItemData::default() };
        for change in [json!({ "op": "clear" }), json!({ "op": "set", "value": " " })] {
            let p = patch(json!({ "body": { "kind": "note", "body": change } }));
            assert_eq!(apply_patch(&note, ItemKind::Note, &p), Err(value("body")));
        }
        let totp = new_item(
            ItemKind::Totp,
            &patch(json!({ "body": { "kind": "totp", "totp": { "op": "set", "value": URI } } })),
        )
        .unwrap();
        for change in [json!({ "op": "clear" }), json!({ "op": "set", "value": "" })] {
            let p = patch(json!({ "body": { "kind": "totp", "totp": change } }));
            assert_eq!(apply_patch(&totp, ItemKind::Totp, &p), Err(value("totp")));
        }
        assert_eq!(
            login(json!({ "totp": { "op": "set", "value": "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP" } })),
            value("totp")
        );

        // Expiry.
        let card =
            ItemData { title: Some(st("C")), body: Some(KindBody::Card(Card::default())), ..ItemData::default() };
        for (month, year) in [(13, 2030), (0, 2030), (12, 1999), (1, 10_000)] {
            let p =
                patch(json!({ "body": { "kind": "card", "expiry": { "op": "set", "month": month, "year": year } } }));
            assert_eq!(apply_patch(&card, ItemKind::Card, &p), Err(value("expiry")), "{month}/{year}");
        }
        for (month, year) in [(1, 2000), (12, 9999)] {
            let p =
                patch(json!({ "body": { "kind": "card", "expiry": { "op": "set", "month": month, "year": year } } }));
            assert!(apply_patch(&card, ItemKind::Card, &p).is_ok(), "{month}/{year}");
        }

        // Identity: unknown or `notes` key; line break in a value.
        let idn = ItemData {
            title: Some(st("I")),
            body: Some(KindBody::Identity(Identity::default())),
            ..ItemData::default()
        };
        for name in ["notes", "nickname"] {
            let p = patch(json!({ "body": { "kind": "identity", "fields": { name: { "op": "set", "value": "x" } } } }));
            assert_eq!(apply_patch(&idn, ItemKind::Identity, &p), Err(arg("patch")), "{name}");
        }
        let p =
            patch(json!({ "body": { "kind": "identity", "fields": { "city": { "op": "set", "value": "a\nb" } } } }));
        assert_eq!(apply_patch(&idn, ItemKind::Identity, &p), Err(value("identity")));
    }

    #[test]
    fn custom_fields_equal_rules() {
        let a = seeded_login().custom_fields;
        assert!(custom_fields_equal(&a, &a.clone()));
        assert!(custom_fields_equal(&[], &[]));
        let mut swapped = a.clone();
        swapped.swap(0, 1);
        assert!(!custom_fields_equal(&a, &swapped));
        let mut value = a.clone();
        value[0].value = st("9999");
        assert!(!custom_fields_equal(&a, &value));
        let mut ext = a.clone();
        ext[0].extra = extra(8, 3);
        assert!(!custom_fields_equal(&a, &ext));
        let mut name = a.clone();
        name[1].name = st("Site");
        assert!(!custom_fields_equal(&a, &name));
        let mut ty = a.clone();
        ty[1].field_type = FieldType::Text;
        assert!(!custom_fields_equal(&a, &ty));
        assert!(!custom_fields_equal(&a, &a[..1]));
    }

    // -- proptest ------------------------------------------------------------

    fn text() -> impl Strategy<Value = SecretText> {
        "[a-z0-9 \n]{0,8}".prop_map(SecretText::new)
    }

    fn opt_text() -> impl Strategy<Value = Option<SecretText>> {
        proptest::option::of(text())
    }

    fn extras() -> impl Strategy<Value = Extra> {
        proptest::collection::btree_map(50i128..60, any::<u64>().prop_map(Value::uint), 0..3)
    }

    fn url_entry() -> impl Strategy<Value = UrlEntry> {
        let mode = proptest::option::of(prop_oneof![
            Just(UrlMatch::Etld1),
            Just(UrlMatch::Host),
            Just(UrlMatch::Exact),
            Just(UrlMatch::Never)
        ]);
        (text(), mode, extras()).prop_map(|(url, match_mode, extra)| UrlEntry { url, match_mode, extra })
    }

    fn totp_params() -> impl Strategy<Value = TotpParams> {
        let algorithm = proptest::option::of(prop_oneof![
            Just(TotpAlgorithm::Sha1),
            Just(TotpAlgorithm::Sha256),
            Just(TotpAlgorithm::Sha512)
        ]);
        (
            proptest::collection::vec(any::<u8>(), 1..20),
            algorithm,
            proptest::option::of(6u8..=10),
            proptest::option::of(1u32..=3600),
            opt_text(),
            opt_text(),
            extras(),
        )
            .prop_map(|(secret, algorithm, digits, period, issuer, account, extra)| TotpParams {
                secret: SecretBytes::new(secret),
                algorithm,
                digits,
                period,
                issuer,
                account,
                extra,
            })
    }

    fn custom_field() -> impl Strategy<Value = CustomField> {
        let ty = prop_oneof![Just(FieldType::Text), Just(FieldType::Hidden), Just(FieldType::Url)];
        (text(), ty, text(), extras()).prop_map(|(name, field_type, value, extra)| CustomField {
            name,
            field_type,
            value,
            extra,
        })
    }

    fn login_body() -> impl Strategy<Value = KindBody> {
        let app = (text(), extras()).prop_map(|(id, extra)| AppEntry {
            platform: AppPlatform::Apple,
            id,
            cert_sha256: Vec::new(),
            extra,
        });
        (
            (opt_text(), opt_text(), proptest::collection::vec(url_entry(), 0..4), proptest::option::of(totp_params())),
            (
                opt_text(),
                proptest::collection::vec((any::<i64>(), text()), 0..3),
                proptest::collection::vec(app, 0..2),
                extras(),
            ),
        )
            .prop_map(|((username, password, urls, totp), (notes, password_history, apps, extra))| {
                KindBody::Login(Login { username, password, urls, totp, notes, password_history, apps, extra })
            })
    }

    fn card_body() -> impl Strategy<Value = KindBody> {
        (
            (opt_text(), opt_text(), proptest::option::of(1u8..=12), proptest::option::of(2000u64..=9999)),
            (opt_text(), opt_text(), opt_text(), extras()),
        )
            .prop_map(|((cardholder, number, expiry_month, expiry_year), (cvv, pin, notes, extra))| {
                KindBody::Card(Card { cardholder, number, expiry_month, expiry_year, cvv, pin, notes, extra })
            })
    }

    fn item_data(body: impl Strategy<Value = KindBody>) -> impl Strategy<Value = ItemData> {
        (
            opt_text(),
            body,
            proptest::collection::vec(custom_field(), 0..4),
            proptest::collection::vec(text(), 0..4),
            proptest::option::of(any::<bool>()),
        )
            .prop_map(|(title, body, custom_fields, tags, favourite)| ItemData {
                title,
                body: Some(body),
                custom_fields,
                tags,
                favourite,
            })
    }

    proptest! {
        #[test]
        fn all_keep_patch_is_identity(login in item_data(login_body()), card in item_data(card_body())) {
            let keep_login = patch(json!({ "body": { "kind": "login" } }));
            prop_assert_eq!(apply_patch(&login, ItemKind::Login, &keep_login).unwrap(), login);
            let keep_card = patch(json!({ "body": { "kind": "card" } }));
            prop_assert_eq!(apply_patch(&card, ItemKind::Card, &keep_card).unwrap(), card);
        }
    }
}
