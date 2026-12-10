//! Import from and export to other password managers.
//!
//! | Format | Import | Export |
//! |---|---|---|
//! | Bitwarden JSON (unencrypted) | yes | yes (plaintext) |
//! | Bitwarden CSV | yes | yes (plaintext; logins and notes only) |
//! | Chrome / Chromium CSV | yes | no |
//! | Firefox CSV | yes | no |
//! | KeePass 2 XML (KeePass, KeePassXC) | yes | no |
//! | KeePassXC CSV | yes | no |
//!
//! Import files are untrusted input (`THREAT_MODEL.md` TB6, I1): every parser
//! works on a size-limited buffer, bounds the item count and every field,
//! never panics and never recurses without limit. Problems with single items
//! are reported as [`Warning`]s and the item is skipped; only a file that is
//! not the claimed format at all is an error.
//!
//! Plaintext export writes secrets in clear text; callers must confirm with
//! the user and keep it out of the sync folder (I2). CSV cells that a
//! spreadsheet would treat as formulas are counted so the caller can warn (I4);
//! they are not altered, because altering them would corrupt passwords.
//!
//! Third-party parsers (`serde_json`, `csv`) keep intermediate copies of the
//! data that are not zeroized; our own buffers are.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

use core::fmt;

use umay_vault::model::{ItemData, ItemKind};

mod bitwarden;
mod browser;
mod csvutil;
pub mod date;
mod keepass;

pub use crate::bitwarden::{export_bitwarden_csv, export_bitwarden_json};

/// Largest accepted import file.
pub const MAX_FILE: usize = 64 << 20;
/// Most items in one import (the vault limit).
pub const MAX_ITEMS: usize = 100_000;
/// Longest accepted text field in bytes; longer values are skipped with a warning.
pub const MAX_FIELD: usize = 256 << 10;
/// Most URLs, custom fields or history entries kept per item.
pub const MAX_LIST: usize = 100;

/// Supported formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden CSV export.
    BitwardenCsv,
    /// Chrome / Chromium / Edge password CSV.
    ChromeCsv,
    /// Firefox password CSV.
    FirefoxCsv,
    /// KeePass 2 XML export (also written by KeePassXC).
    KeePassXml,
    /// KeePassXC CSV export.
    KeePassXcCsv,
}

impl Format {
    /// Human-readable name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::BitwardenJson => "Bitwarden JSON",
            Self::BitwardenCsv => "Bitwarden CSV",
            Self::ChromeCsv => "Chrome CSV",
            Self::FirefoxCsv => "Firefox CSV",
            Self::KeePassXml => "KeePass XML",
            Self::KeePassXcCsv => "KeePassXC CSV",
        }
    }
}

/// Why a file could not be imported at all. Carries no file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportError {
    /// Larger than [`MAX_FILE`].
    TooLarge,
    /// More than [`MAX_ITEMS`] items.
    TooManyItems,
    /// The format could not be recognised.
    UnknownFormat,
    /// A Bitwarden export that is itself encrypted.
    EncryptedExport,
    /// Not valid for the given format; the reason has no file contents.
    Malformed(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the file is larger than {} MiB", MAX_FILE >> 20),
            Self::TooManyItems => write!(f, "the file has more than {MAX_ITEMS} items"),
            Self::UnknownFormat => f.write_str("the file format was not recognised; pass --format"),
            Self::EncryptedExport => f.write_str(
                "this Bitwarden export is encrypted; export again choosing \"JSON\" (not \"JSON (Encrypted)\")",
            ),
            Self::Malformed(why) => write!(f, "the file is not valid: {why}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// Where a [`Warning`] applies. Positions are 1-based, as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A CSV row.
    Row(usize),
    /// An item of the file; `title` is the item title the user sees anyway.
    Item {
        /// 1-based position in the file.
        index: usize,
        /// The item title, when known. Never a secret value.
        title: Option<String>,
    },
}

/// The name of a field a [`Warning`] is about (a label such as `password` or
/// `user name`, or a custom field name from the file; never a field value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field(pub String);

/// What went wrong, without prose. Front ends translate by [`Self::code`];
/// the [`fmt::Display`] of a [`Warning`] is the English text the CLI prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarningKind {
    /// A CSV row with no URL, user name or password.
    EmptyLogin,
    /// A field longer than the limit was dropped.
    TooLong {
        /// The dropped field.
        field: Field,
    },
    /// A TOTP value could not be parsed; kept as a hidden custom field.
    TotpNotImported {
        /// The parser's fixed English message (it carries no input data).
        detail: String,
    },
    /// KeePass `TimeOtp` settings could not be understood.
    TotpNotUnderstood,
    /// KeePass: more custom fields than the limit.
    TooManyFields,
    /// Bitwarden: more custom fields than the limit.
    TooManyCustomFields,
    /// Bitwarden linked custom fields were dropped.
    LinkedFieldsDropped,
    /// More URLs than the limit.
    TooManyUrls,
    /// A "starts with" or regex URL match now matches the site.
    UrlMatchWidened,
    /// Password history longer than the limit.
    HistoryTruncated,
    /// Passkeys are not imported.
    PasskeysSkipped,
    /// A card expiry month outside 1..=12 was dropped.
    InvalidExpiryMonth,
    /// A Bitwarden trash item was skipped.
    InBitwardenTrash,
    /// A Bitwarden SSH key became a note.
    SshKeyAsNote,
    /// An item of an unknown type was skipped.
    UnknownItemType,
    /// An item above the size limit was skipped.
    ItemTooLarge,
    /// A Bitwarden CSV row of an unsupported type was skipped.
    UnsupportedCsvType {
        /// The `type` column value.
        ty: String,
    },
    /// A Bitwarden JSON entry that is not an item was skipped.
    NotABitwardenItem,
    /// A KeePassXC recycle bin row was skipped.
    InKeepassXcRecycleBin,
    /// KeePass recycle bin entries were skipped.
    KeepassRecycleBinSkipped {
        /// How many.
        count: usize,
    },
    /// KeePass attachments were not imported.
    AttachmentsSkipped {
        /// Entries with attachments.
        count: usize,
    },
    /// Export: trashed items were left out.
    TrashNotExported {
        /// How many.
        count: usize,
    },
    /// Export: cards and identities cannot go into Bitwarden CSV.
    CardsNotExported {
        /// How many.
        count: usize,
    },
    /// Export: Bitwarden has one folder per item.
    ExtraTagsNotExported {
        /// How many tags.
        count: usize,
    },
}

impl WarningKind {
    /// Every [`Self::code`], once. Front ends keep a translation for each.
    pub const ALL_CODES: &'static [&'static str] = &[
        "empty_login",
        "too_long",
        "totp_not_imported",
        "totp_not_understood",
        "too_many_fields",
        "too_many_custom_fields",
        "linked_fields_dropped",
        "too_many_urls",
        "url_match_widened",
        "history_truncated",
        "passkeys_skipped",
        "invalid_expiry_month",
        "in_bitwarden_trash",
        "ssh_key_as_note",
        "unknown_item_type",
        "item_too_large",
        "unsupported_csv_type",
        "not_a_bitwarden_item",
        "in_keepassxc_recycle_bin",
        "keepass_recycle_bin_skipped",
        "attachments_skipped",
        "trash_not_exported",
        "cards_not_exported",
        "extra_tags_not_exported",
    ];

    /// A stable `snake_case` identifier for translation catalogues.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyLogin => "empty_login",
            Self::TooLong { .. } => "too_long",
            Self::TotpNotImported { .. } => "totp_not_imported",
            Self::TotpNotUnderstood => "totp_not_understood",
            Self::TooManyFields => "too_many_fields",
            Self::TooManyCustomFields => "too_many_custom_fields",
            Self::LinkedFieldsDropped => "linked_fields_dropped",
            Self::TooManyUrls => "too_many_urls",
            Self::UrlMatchWidened => "url_match_widened",
            Self::HistoryTruncated => "history_truncated",
            Self::PasskeysSkipped => "passkeys_skipped",
            Self::InvalidExpiryMonth => "invalid_expiry_month",
            Self::InBitwardenTrash => "in_bitwarden_trash",
            Self::SshKeyAsNote => "ssh_key_as_note",
            Self::UnknownItemType => "unknown_item_type",
            Self::ItemTooLarge => "item_too_large",
            Self::UnsupportedCsvType { .. } => "unsupported_csv_type",
            Self::NotABitwardenItem => "not_a_bitwarden_item",
            Self::InKeepassXcRecycleBin => "in_keepassxc_recycle_bin",
            Self::KeepassRecycleBinSkipped { .. } => "keepass_recycle_bin_skipped",
            Self::AttachmentsSkipped { .. } => "attachments_skipped",
            Self::TrashNotExported { .. } => "trash_not_exported",
            Self::CardsNotExported { .. } => "cards_not_exported",
            Self::ExtraTagsNotExported { .. } => "extra_tags_not_exported",
        }
    }
}

impl fmt::Display for WarningKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLogin => f.write_str("empty login skipped"),
            Self::TooLong { field } => write!(f, "{} is too long and was not imported", field.0),
            Self::TotpNotImported { detail } => {
                write!(f, "TOTP not imported ({detail}); it was kept as a hidden custom field")
            }
            Self::TotpNotUnderstood => f.write_str("TOTP settings not understood; kept as hidden custom fields"),
            Self::TooManyFields => f.write_str("too many fields; the rest were dropped"),
            Self::TooManyCustomFields => f.write_str("too many custom fields; the rest were dropped"),
            Self::LinkedFieldsDropped => f.write_str("linked fields are not supported and were dropped"),
            Self::TooManyUrls => f.write_str("too many URLs; the rest were dropped"),
            Self::UrlMatchWidened => {
                f.write_str("a URL used \"starts with\" or regex matching; it now matches the site")
            }
            Self::HistoryTruncated => f.write_str("password history longer than 50 entries; the oldest were dropped"),
            Self::PasskeysSkipped => f.write_str("passkeys are not supported yet and were not imported"),
            Self::InvalidExpiryMonth => f.write_str("invalid expiry month dropped"),
            Self::InBitwardenTrash => f.write_str("in the Bitwarden trash; skipped"),
            Self::SshKeyAsNote => f.write_str("SSH key imported as a note with hidden fields"),
            Self::UnknownItemType => f.write_str("unknown item type; skipped"),
            Self::ItemTooLarge => f.write_str("larger than 512 KiB; skipped"),
            Self::UnsupportedCsvType { ty } => write!(f, "type \"{ty}\" is not supported in Bitwarden CSV; skipped"),
            Self::NotABitwardenItem => f.write_str("not a valid Bitwarden item; skipped"),
            Self::InKeepassXcRecycleBin => f.write_str("in the KeePassXC recycle bin; skipped"),
            Self::KeepassRecycleBinSkipped { count } => {
                write!(f, "{count} entries in the KeePass recycle bin were skipped")
            }
            Self::AttachmentsSkipped { count } => {
                write!(f, "{count} entries have attachments, which were not imported")
            }
            Self::TrashNotExported { count } => write!(f, "{count} items in the trash were not exported"),
            Self::CardsNotExported { count } => write!(
                f,
                "{count} cards and identities were not exported: Bitwarden CSV only holds logins and notes (use JSON)"
            ),
            Self::ExtraTagsNotExported { count } => {
                write!(f, "Bitwarden has one folder per item: {count} additional tags were not exported")
            }
        }
    }
}

/// A problem with one item or field. Names the item by its position (and
/// title, which the user sees anyway), never by a secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// Where it applies; `None` for a whole-file note.
    pub at: Option<Place>,
    /// What happened.
    pub kind: WarningKind,
}

impl Warning {
    /// A whole-file warning.
    pub(crate) const fn file(kind: WarningKind) -> Self {
        Self { at: None, kind }
    }

    /// A warning about the CSV row at 0-based `row`.
    pub(crate) const fn row(row: usize, kind: WarningKind) -> Self {
        Self { at: Some(Place::Row(row + 1)), kind }
    }

    /// A warning about the item at 0-based `index`, with its title if known.
    pub(crate) fn item(index: usize, title: Option<&str>, kind: WarningKind) -> Self {
        Self { at: Some(Place::Item { index: index + 1, title: title.map(str::to_owned) }), kind }
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.at {
            None => write!(f, "{}", self.kind),
            Some(Place::Row(n)) => write!(f, "row {n}: {}", self.kind),
            Some(Place::Item { index, title: None }) => write!(f, "item {index}: {}", self.kind),
            Some(Place::Item { index, title: Some(t) }) => write!(f, "item {index} ({t}): {}", self.kind),
        }
    }
}

/// An item ready for `Vault::create_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewItem {
    /// Item kind.
    pub kind: ItemKind,
    /// Contents.
    pub data: ItemData,
}

/// The result of parsing an import file.
#[derive(Debug, Default)]
pub struct Imported {
    /// Items to add.
    pub items: Vec<NewItem>,
    /// Skipped items and lost details.
    pub warnings: Vec<Warning>,
}

/// Guesses the format from the content (not the file name).
#[must_use]
pub fn detect(bytes: &[u8]) -> Option<Format> {
    let text = core::str::from_utf8(bytes.get(..bytes.len().min(64 << 10))?).ok().or_else(|| {
        // The prefix may cut a multi-byte character; retry a little shorter.
        let cut = bytes.len().min(64 << 10).saturating_sub(4);
        core::str::from_utf8(bytes.get(..cut)?).ok()
    })?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if text.starts_with('{') {
        return Some(Format::BitwardenJson);
    }
    if text.starts_with('<') {
        return text.contains("<KeePassFile").then_some(Format::KeePassXml);
    }
    let header = csvutil::header_fields(text.lines().next()?);
    let has = |n: &str| header.iter().any(|h| h == n);
    if has("login_password") && has("type") {
        Some(Format::BitwardenCsv)
    } else if has("group") && has("title") && has("username") && has("password") {
        Some(Format::KeePassXcCsv)
    } else if has("httprealm") || has("formactionorigin") {
        Some(Format::FirefoxCsv)
    } else if has("url") && has("username") && has("password") {
        Some(Format::ChromeCsv)
    } else {
        None
    }
}

/// Parses an import file.
///
/// # Errors
/// [`ImportError`] if the file is not usable at all.
pub fn import(bytes: &[u8], format: Format) -> Result<Imported, ImportError> {
    if bytes.len() > MAX_FILE {
        return Err(ImportError::TooLarge);
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let out = match format {
        Format::BitwardenJson => bitwarden::import_json(bytes)?,
        Format::BitwardenCsv => bitwarden::import_csv(bytes)?,
        Format::ChromeCsv => browser::import_chrome(bytes)?,
        Format::FirefoxCsv => browser::import_firefox(bytes)?,
        Format::KeePassXml => keepass::import_xml(bytes)?,
        Format::KeePassXcCsv => keepass::import_xc_csv(bytes)?,
    };
    if out.items.len() > MAX_ITEMS {
        return Err(ImportError::TooManyItems);
    }
    Ok(out)
}

/// A plaintext export.
pub struct Export {
    /// The file contents (zeroized on drop).
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    /// Formula-like CSV cells (always zero for JSON).
    pub csv_risk: CsvRisk,
    /// What was left out.
    pub warnings: Vec<Warning>,
}

impl fmt::Debug for Export {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Export")
            .field("bytes", &format_args!("[{} bytes]", self.bytes.len()))
            .field("csv_risk", &self.csv_risk)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// What a plaintext CSV export contains that deserves a warning.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CsvRisk {
    /// Cells starting with `=`, `+`, `-`, `@`, tab or carriage return, which
    /// spreadsheet programs may run as formulas.
    pub formula_like_cells: usize,
}

/// Trims, drops empty values and refuses oversized ones.
pub(crate) fn clean(v: Option<&str>, what: &str, item: usize, warnings: &mut Vec<Warning>) -> Option<String> {
    let v = v?.trim();
    if v.is_empty() {
        return None;
    }
    if v.len() > MAX_FIELD {
        warnings.push(Warning::item(item, None, WarningKind::TooLong { field: Field(what.to_owned()) }));
        return None;
    }
    Some(v.to_owned())
}

/// Like [`clean`] but keeps leading and trailing spaces (passwords, notes).
pub(crate) fn exact(v: Option<&str>, what: &str, item: usize, warnings: &mut Vec<Warning>) -> Option<String> {
    let v = v?;
    if v.is_empty() {
        return None;
    }
    if v.len() > MAX_FIELD {
        warnings.push(Warning::item(item, None, WarningKind::TooLong { field: Field(what.to_owned()) }));
        return None;
    }
    Some(v.to_owned())
}

/// A TOTP secret given as Base32.
pub(crate) fn base32_secret(s: &str) -> Option<Vec<u8>> {
    umay_totp::base32::decode(s, *umay_totp::SECRET_LEN.end()).ok().map(|v| v.to_vec())
}

/// A TOTP secret given as hex.
pub(crate) fn hex_secret(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !s.len().is_multiple_of(2) || s.len() > 2 * *umay_totp::SECRET_LEN.end() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Vault TOTP parameters for a parsed generator.
pub(crate) fn totp_params(t: &umay_totp::Totp) -> umay_vault::model::TotpParams {
    use umay_vault::model::{Extra, SecretBytes, SecretText, TotpAlgorithm};
    umay_vault::model::TotpParams {
        secret: SecretBytes::new(t.secret().to_vec()),
        algorithm: match t.algorithm() {
            umay_totp::Algorithm::Sha1 => None,
            umay_totp::Algorithm::Sha256 => Some(TotpAlgorithm::Sha256),
            umay_totp::Algorithm::Sha512 => Some(TotpAlgorithm::Sha512),
        },
        digits: (t.digits() != umay_totp::DEFAULT_DIGITS).then_some(t.digits()),
        period: (t.period() != umay_totp::DEFAULT_PERIOD).then_some(t.period()),
        issuer: t.issuer.as_deref().map(SecretText::new),
        account: t.account.as_deref().map(SecretText::new),
        extra: Extra::new(),
    }
}

/// A TOTP value from another manager: `otpauth://` URI or Base32 secret.
pub(crate) fn totp(
    v: &str,
    title: &str,
    item: usize,
    warnings: &mut Vec<Warning>,
) -> Option<umay_vault::model::TotpParams> {
    let v = v.trim();
    let parsed = if v.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
        umay_totp::Totp::from_uri(v)
    } else {
        umay_totp::Totp::from_base32(v)
    };
    match parsed {
        Ok(t) => Some(totp_params(&t)),
        Err(e) => {
            // `UriError` is a fixed message and carries no input data.
            warnings.push(Warning::item(item, Some(title), WarningKind::TotpNotImported { detail: e.to_string() }));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection() {
        assert_eq!(detect(b"  {\"items\": []}"), Some(Format::BitwardenJson));
        assert_eq!(detect(b"\xef\xbb\xbf{}"), Some(Format::BitwardenJson));
        assert_eq!(
            detect(
                b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
            ),
            Some(Format::BitwardenCsv)
        );
        assert_eq!(detect(b"name,url,username,password,note\n"), Some(Format::ChromeCsv));
        assert_eq!(
            detect(b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n"),
            Some(Format::FirefoxCsv)
        );
        assert_eq!(detect(b"<?xml version=\"1.0\"?>\n<KeePassFile><Root/></KeePassFile>"), Some(Format::KeePassXml));
        assert_eq!(detect(b"<html></html>"), None);
        assert_eq!(
            detect(b"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n"),
            Some(Format::KeePassXcCsv)
        );
        assert_eq!(detect(b"hello world"), None);
        assert_eq!(detect(b""), None);
    }

    #[test]
    fn oversized_input_is_refused_before_parsing() {
        let big = vec![b' '; MAX_FILE + 1];
        assert_eq!(import(&big, Format::ChromeCsv).unwrap_err(), ImportError::TooLarge);
    }

    #[test]
    fn warnings_display_unchanged() {
        // The English text the CLI printed before the warnings were typed.
        let item = |kind| Warning::item(1, Some("Mail"), kind).to_string();
        let bare = |kind| Warning::item(2, None, kind).to_string();
        let row = |kind| Warning::row(0, kind).to_string();
        let file = |kind| Warning::file(kind).to_string();
        assert_eq!(row(WarningKind::EmptyLogin), "row 1: empty login skipped");
        assert_eq!(
            bare(WarningKind::TooLong { field: Field("user name".into()) }),
            "item 3: user name is too long and was not imported"
        );
        assert_eq!(
            item(WarningKind::TotpNotImported { detail: "the otpauth URI is badly encoded".into() }),
            "item 2 (Mail): TOTP not imported (the otpauth URI is badly encoded); it was kept as a hidden custom field"
        );
        assert_eq!(
            item(WarningKind::TotpNotUnderstood),
            "item 2 (Mail): TOTP settings not understood; kept as hidden custom fields"
        );
        assert_eq!(item(WarningKind::TooManyFields), "item 2 (Mail): too many fields; the rest were dropped");
        assert_eq!(
            item(WarningKind::TooManyCustomFields),
            "item 2 (Mail): too many custom fields; the rest were dropped"
        );
        assert_eq!(
            item(WarningKind::LinkedFieldsDropped),
            "item 2 (Mail): linked fields are not supported and were dropped"
        );
        assert_eq!(item(WarningKind::TooManyUrls), "item 2 (Mail): too many URLs; the rest were dropped");
        assert_eq!(
            item(WarningKind::UrlMatchWidened),
            "item 2 (Mail): a URL used \"starts with\" or regex matching; it now matches the site"
        );
        assert_eq!(
            item(WarningKind::HistoryTruncated),
            "item 2 (Mail): password history longer than 50 entries; the oldest were dropped"
        );
        assert_eq!(
            item(WarningKind::PasskeysSkipped),
            "item 2 (Mail): passkeys are not supported yet and were not imported"
        );
        assert_eq!(item(WarningKind::InvalidExpiryMonth), "item 2 (Mail): invalid expiry month dropped");
        assert_eq!(item(WarningKind::InBitwardenTrash), "item 2 (Mail): in the Bitwarden trash; skipped");
        assert_eq!(item(WarningKind::SshKeyAsNote), "item 2 (Mail): SSH key imported as a note with hidden fields");
        assert_eq!(item(WarningKind::UnknownItemType), "item 2 (Mail): unknown item type; skipped");
        assert_eq!(item(WarningKind::ItemTooLarge), "item 2 (Mail): larger than 512 KiB; skipped");
        assert_eq!(
            item(WarningKind::UnsupportedCsvType { ty: "card".into() }),
            "item 2 (Mail): type \"card\" is not supported in Bitwarden CSV; skipped"
        );
        assert_eq!(bare(WarningKind::NotABitwardenItem), "item 3: not a valid Bitwarden item; skipped");
        assert_eq!(row(WarningKind::InKeepassXcRecycleBin), "row 1: in the KeePassXC recycle bin; skipped");
        assert_eq!(
            file(WarningKind::KeepassRecycleBinSkipped { count: 4 }),
            "4 entries in the KeePass recycle bin were skipped"
        );
        assert_eq!(
            file(WarningKind::AttachmentsSkipped { count: 2 }),
            "2 entries have attachments, which were not imported"
        );
        assert_eq!(file(WarningKind::TrashNotExported { count: 3 }), "3 items in the trash were not exported");
        assert_eq!(
            file(WarningKind::CardsNotExported { count: 5 }),
            "5 cards and identities were not exported: Bitwarden CSV only holds logins and notes (use JSON)"
        );
        assert_eq!(
            file(WarningKind::ExtraTagsNotExported { count: 6 }),
            "Bitwarden has one folder per item: 6 additional tags were not exported"
        );
    }

    #[test]
    fn warning_codes_are_unique_and_complete() {
        let f = || Field(String::new());
        let all = [
            WarningKind::EmptyLogin,
            WarningKind::TooLong { field: f() },
            WarningKind::TotpNotImported { detail: String::new() },
            WarningKind::TotpNotUnderstood,
            WarningKind::TooManyFields,
            WarningKind::TooManyCustomFields,
            WarningKind::LinkedFieldsDropped,
            WarningKind::TooManyUrls,
            WarningKind::UrlMatchWidened,
            WarningKind::HistoryTruncated,
            WarningKind::PasskeysSkipped,
            WarningKind::InvalidExpiryMonth,
            WarningKind::InBitwardenTrash,
            WarningKind::SshKeyAsNote,
            WarningKind::UnknownItemType,
            WarningKind::ItemTooLarge,
            WarningKind::UnsupportedCsvType { ty: String::new() },
            WarningKind::NotABitwardenItem,
            WarningKind::InKeepassXcRecycleBin,
            WarningKind::KeepassRecycleBinSkipped { count: 0 },
            WarningKind::AttachmentsSkipped { count: 0 },
            WarningKind::TrashNotExported { count: 0 },
            WarningKind::CardsNotExported { count: 0 },
            WarningKind::ExtraTagsNotExported { count: 0 },
        ];
        let codes: std::collections::BTreeSet<&str> = WarningKind::ALL_CODES.iter().copied().collect();
        assert_eq!(codes.len(), WarningKind::ALL_CODES.len(), "duplicate code in ALL_CODES");
        let used: std::collections::BTreeSet<&str> = all.iter().map(WarningKind::code).collect();
        assert_eq!(used.len(), all.len(), "two variants share a code");
        assert_eq!(used, codes);
    }
}
