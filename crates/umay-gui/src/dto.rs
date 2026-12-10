//! Command arguments and results exchanged with the web view.
//!
//! Field names are camelCase on the wire and must match
//! `ui/src/lib/api.ts`; the tests below pin every shape.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use umay_agent::proto::{AuditEntry, Summary, VaultId};
use umay_app::transfer::{KindCounts, PlainKind, SourceFormat};
use umay_import::Format;
use umay_vault::local::{self as local, hex};
use umay_vault::model::{ItemId, ItemKind, SettingsChange};
use umay_vault::session::Notice;
use zeroize::Zeroizing;

use crate::edit::ItemPatch;
use crate::error::CmdError;

/// A command argument whose deserialization cannot fail inside Tauri.
///
/// Tauri turns a failed argument into the string
/// ``invalid args `<key>` for command `<name>`: <serde error>`` and sends it
/// to the web view (`tauri` 2.12.6, `ipc/command.rs` and
/// `From<tauri::Error> for InvokeError`). serde's text can quote the value
/// (`invalid type: string "...", expected a boolean`), and a value can be a
/// password. Commands therefore take `Arg<T>`: the inner parse error is
/// dropped unseen and [`Arg::parse`] returns a fixed
/// [`CmdError::InvalidArgument`]. A missing key ends up the same way.
pub struct Arg<T>(Option<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Arg<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // A partly built `T` is dropped here, so a password already moved
        // into its `Zeroizing` wrapper is wiped.
        Ok(Self(T::deserialize(d).ok()))
    }
}

impl<T> Arg<T> {
    /// The parsed value.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `field` (the argument's key) if
    /// it did not parse.
    pub fn parse(self, field: &'static str) -> Result<T, CmdError> {
        self.0.ok_or(CmdError::InvalidArgument { field })
    }
}

impl<T> fmt::Debug for Arg<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "Arg(<parsed>)" } else { "Arg(<invalid>)" })
    }
}

/// Longest master password accepted from the web view, in bytes.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Arguments of `unlock`. The password is required: accepting a suspected
/// rollback asks for it again.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlockReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// The user confirmed opening an older vault file.
    pub accept_rollback: bool,
}

impl fmt::Debug for UnlockReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockReq")
            .field("vault_id", &self.vault_id)
            .field("password", &"<redacted>")
            .field("accept_rollback", &self.accept_rollback)
            .finish()
    }
}

impl UnlockReq {
    /// Checks the lengths and formats; returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `password`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = parse_vault_id(&self.vault_id).ok_or(CmdError::InvalidArgument { field: "vaultId" })?;
        if self.password.is_empty() || self.password.len() > MAX_PASSWORD_BYTES {
            return Err(CmdError::InvalidArgument { field: "password" });
        }
        Ok(id)
    }
}

/// Moves the deserialized string straight into a [`Zeroizing`] wrapper.
pub(crate) fn zeroizing_string<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// A vault id: exactly 32 lowercase hex characters.
fn parse_vault_id(s: &str) -> Option<VaultId> {
    parse_id(s)
}

/// An item id: exactly 32 lowercase hex characters.
fn parse_item_id(s: &str) -> Option<ItemId> {
    parse_id(s).map(ItemId)
}

/// Exactly 32 lowercase hex characters.
fn parse_id(s: &str) -> Option<[u8; 16]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (out, &[hi, lo]) in id.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *out = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(id)
}

/// What the start screen needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    /// This device has a profile.
    pub has_profile: bool,
    /// The profile's Recovery Kit was never confirmed: the app
    /// shows the kit gate (with a registered vault) before anything else.
    pub kit_pending: bool,
    /// Registered vaults.
    pub vaults: Vec<VaultDto>,
    /// The agent.
    pub agent: AgentState,
    /// The vault last unlocked through the app (hex id), if any.
    pub current: Option<String>,
    /// This device's look and the disclaimer acknowledgement; known without
    /// a profile and while locked.
    pub appearance: AppearanceDto,
}

/// A look enum on the wire: lowercase names (or the given ones), with
/// conversions to and from the stored enum of `umay_vault::local`.
macro_rules! wire_enum {
    ($(#[$m:meta])* $wire:ident <=> $stored:ident { $($(#[$vm:meta])* $v:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $wire {
            $($(#[$vm])* #[serde(rename = $s)] $v),+
        }

        impl From<local::$stored> for $wire {
            fn from(v: local::$stored) -> Self {
                match v { $(local::$stored::$v => Self::$v),+ }
            }
        }

        impl From<$wire> for local::$stored {
            fn from(v: $wire) -> Self {
                match v { $($wire::$v => Self::$v),+ }
            }
        }
    };
}

wire_enum! {
    /// Colour scheme on the wire.
    ThemeWire <=> Theme {
        /// Follow the system.
        #[default]
        System = "system",
        /// Light.
        Light = "light",
        /// Dark.
        Dark = "dark",
    }
}

wire_enum! {
    /// Accent colour on the wire.
    AccentWire <=> Accent {
        /// Gold.
        #[default]
        Gold = "gold",
        /// Rose.
        Rose = "rose",
        /// Lavender.
        Lavender = "lavender",
        /// Sea.
        Sea = "sea",
        /// Sage.
        Sage = "sage",
    }
}

wire_enum! {
    /// Decoration level on the wire.
    DecorationWire <=> Decoration {
        /// Decorations and animation.
        #[default]
        Lively = "lively",
        /// Plain.
        Calm = "calm",
    }
}

/// Language preference on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanguageWire {
    /// Follow the system.
    #[default]
    #[serde(rename = "system")]
    System,
    /// Turkish.
    #[serde(rename = "tr")]
    Tr,
    /// English.
    #[serde(rename = "en")]
    En,
}

impl From<local::LanguagePref> for LanguageWire {
    fn from(v: local::LanguagePref) -> Self {
        match v {
            local::LanguagePref::System => Self::System,
            local::LanguagePref::Turkish => Self::Tr,
            local::LanguagePref::English => Self::En,
        }
    }
}

impl From<LanguageWire> for local::LanguagePref {
    fn from(v: LanguageWire) -> Self {
        match v {
            LanguageWire::System => Self::System,
            LanguageWire::Tr => Self::Turkish,
            LanguageWire::En => Self::English,
        }
    }
}

wire_enum! {
    /// Vault colour on the wire.
    VaultColorWire <=> VaultColor {
        /// Gold.
        #[default]
        Gold = "gold",
        /// Rose.
        Rose = "rose",
        /// Lavender.
        Lavender = "lavender",
        /// Sea.
        Sea = "sea",
        /// Sage.
        Sage = "sage",
        /// Clay.
        Clay = "clay",
    }
}

wire_enum! {
    /// Vault icon on the wire.
    VaultIconWire <=> VaultIcon {
        /// Wing.
        #[default]
        Wing = "wing",
        /// Home.
        Home = "home",
        /// Work.
        Work = "work",
        /// Star.
        Star = "star",
        /// Heart.
        Heart = "heart",
        /// Shield.
        Shield = "shield",
        /// Key.
        Key = "key",
        /// Leaf.
        Leaf = "leaf",
    }
}

/// This device's look and the disclaimer acknowledgement (local state only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceDto {
    /// Colour scheme.
    pub theme: ThemeWire,
    /// Accent colour.
    pub accent: AccentWire,
    /// Decoration level.
    pub decoration: DecorationWire,
    /// Language preference.
    pub language: LanguageWire,
    /// Version of the disclaimer the user acknowledged (0: none yet).
    pub disclaimer_ack: u32,
}

impl From<&local::DeviceSettings> for AppearanceDto {
    fn from(d: &local::DeviceSettings) -> Self {
        Self {
            theme: d.theme().into(),
            accent: d.accent().into(),
            decoration: d.decoration().into(),
            language: d.language().into(),
            disclaimer_ack: d.disclaimer_ack(),
        }
    }
}

/// Arguments of `set_vault_look`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultLookReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault: String,
    /// The new colour.
    pub color: VaultColorWire,
    /// The new icon.
    pub icon: VaultIconWire,
}

impl VaultLookReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vault`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        parse_vault_id(&self.vault).ok_or(CmdError::InvalidArgument { field: "vault" })
    }
}

/// A registered vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDto {
    /// Hex id.
    pub id: String,
    /// Local alias, or the first 8 hex characters of the id.
    pub name: String,
    /// The device default.
    pub is_default: bool,
    /// Absolute path of the vault file (lossy UTF-8, for display only).
    pub path: String,
    /// Colour chosen on this device.
    pub color: VaultColorWire,
    /// Icon chosen on this device.
    pub icon: VaultIconWire,
}

/// The agent as the app sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state")]
pub enum AgentState {
    /// No agent runs.
    NotRunning,
    /// An agent of another Umay build runs.
    OtherBuild,
    /// An agent runs but cannot be reached.
    Unreachable,
    /// An agent of this build runs.
    Running {
        /// Hex ids of the unlocked vaults.
        unlocked: Vec<String>,
    },
}

/// Result of `unlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome")]
pub enum UnlockOutcome {
    /// The vault is unlocked in the agent.
    Unlocked {
        /// Messages for the user.
        notices: Vec<NoticeDto>,
    },
    /// The vault file is older than this device has seen; nothing was
    /// unlocked. Repeat with `acceptRollback` and the password to open it.
    #[serde(rename_all = "camelCase")]
    RollbackSuspected {
        /// Revision seen before.
        seen: u64,
        /// Revision on disk.
        found: u64,
        /// First 8 hex characters of the writing device's id.
        written_by: String,
        /// When the file was written (unix seconds).
        written_at: i64,
    },
}

/// A [`Notice`] for the web view. Names, paths and reasons are file names and
/// library error text, never secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code")]
pub enum NoticeDto {
    /// See [`Notice::Divergence`].
    Divergence,
    /// See [`Notice::InvalidMarkReplaced`].
    InvalidMarkReplaced,
    /// See [`Notice::MergedConflictCopy`].
    MergedConflictCopy {
        /// File name.
        name: String,
        /// Items changed by the merge.
        changed: u64,
        /// Items kept as conflict copies.
        conflicts: u64,
    },
    /// See [`Notice::LeftConflictCopy`].
    LeftConflictCopy {
        /// File name.
        name: String,
        /// Why.
        reason: String,
    },
    /// See [`Notice::MergedConcurrentWrite`].
    MergedConcurrentWrite {
        /// Items taken over or merged.
        items: u64,
    },
    /// See [`Notice::MarkNotRecorded`].
    MarkNotRecorded {
        /// Why.
        reason: String,
    },
    /// See [`Notice::MoveFailed`].
    MoveFailed {
        /// Source path.
        from: String,
        /// Target directory.
        to: String,
        /// Why.
        reason: String,
    },
}

impl From<Notice> for NoticeDto {
    fn from(n: Notice) -> Self {
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        match n {
            Notice::Divergence => Self::Divergence,
            Notice::InvalidMarkReplaced => Self::InvalidMarkReplaced,
            Notice::MergedConflictCopy { name, changed, conflicts } => {
                Self::MergedConflictCopy { name, changed: count(changed), conflicts: count(conflicts) }
            }
            Notice::LeftConflictCopy { name, reason } => Self::LeftConflictCopy { name, reason },
            Notice::MergedConcurrentWrite { items } => Self::MergedConcurrentWrite { items: count(items) },
            Notice::MarkNotRecorded { reason } => Self::MarkNotRecorded { reason },
            Notice::MoveFailed { from, to, reason } => Self::MoveFailed {
                from: from.to_string_lossy().into_owned(),
                to: to.to_string_lossy().into_owned(),
                reason,
            },
        }
    }
}

/// Longest search query accepted from the web view, in bytes.
pub const MAX_QUERY_BYTES: usize = 256;

fn vault_arg(id: &str) -> Result<VaultId, CmdError> {
    parse_vault_id(id).ok_or(CmdError::InvalidArgument { field: "vaultId" })
}

/// Arguments of `select_vault`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
}

impl VaultReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        vault_arg(&self.vault_id)
    }
}

/// An item kind on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KindDto {
    /// Login.
    Login,
    /// Secure note.
    Note,
    /// Payment card.
    Card,
    /// Identity.
    Identity,
    /// Stand-alone TOTP.
    Totp,
}

impl From<ItemKind> for KindDto {
    fn from(k: ItemKind) -> Self {
        match k {
            ItemKind::Login => Self::Login,
            ItemKind::Note => Self::Note,
            ItemKind::Card => Self::Card,
            ItemKind::Identity => Self::Identity,
            ItemKind::Totp => Self::Totp,
        }
    }
}

impl From<KindDto> for ItemKind {
    fn from(k: KindDto) -> Self {
        match k {
            KindDto::Login => Self::Login,
            KindDto::Note => Self::Note,
            KindDto::Card => Self::Card,
            KindDto::Identity => Self::Identity,
            KindDto::Totp => Self::Totp,
        }
    }
}

/// Arguments of `list_items`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// List the trash instead of the active items.
    pub trash: bool,
    /// Only this kind (absent or `null`: every kind).
    #[serde(default)]
    pub kind: Option<KindDto>,
}

impl ListReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        vault_arg(&self.vault_id)
    }
}

/// Arguments of `search_items`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SearchReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// What to look for, at most [`MAX_QUERY_BYTES`] bytes; empty lists
    /// every active item.
    #[serde(deserialize_with = "zeroizing_string")]
    pub query: Zeroizing<String>,
}

impl fmt::Debug for SearchReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchReq").field("vault_id", &self.vault_id).field("query", &"<redacted>").finish()
    }
}

impl SearchReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `query`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = vault_arg(&self.vault_id)?;
        if self.query.len() > MAX_QUERY_BYTES {
            return Err(CmdError::InvalidArgument { field: "query" });
        }
        Ok(id)
    }
}

/// Arguments naming one item.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The item id: 32 lowercase hex characters.
    pub item_id: String,
}

impl ItemReq {
    /// Returns the vault and item ids.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `itemId`.
    pub fn validate(&self) -> Result<(VaultId, ItemId), CmdError> {
        item_ids(&self.vault_id, &self.item_id)
    }
}

/// One line of the item list. Never a password, card number (only its last
/// four digits in the subtitle), TOTP secret or note body.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryDto {
    /// Hex id.
    pub id: String,
    /// Kind.
    pub kind: KindDto,
    /// Title.
    pub title: String,
    /// Username and first URL, masked card number, or identity name/email.
    pub subtitle: String,
    /// Marked as favourite.
    pub favourite: bool,
}

impl fmt::Debug for SummaryDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SummaryDto").field("id", &self.id).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl From<&Summary> for SummaryDto {
    fn from(s: &Summary) -> Self {
        Self {
            id: hex(&s.id.0),
            kind: s.kind.into(),
            title: s.title.as_str().to_owned(),
            subtitle: s.subtitle.as_str().to_owned(),
            favourite: s.favourite,
        }
    }
}

/// One item as the detail view shows it: every field the user may read
/// without asking, and for each secret field only whether it is set
/// (`THREAT_MODEL.md` decision 1). Built by [`crate::view::item_view`].
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    /// Hex id.
    pub id: String,
    /// Revision, for a later update.
    pub revision: u64,
    /// Hex id of this revision (not secret): names it after a conflict
    /// ([`UpdateReq::rebased_from`]).
    pub rev_id: String,
    /// Kind.
    pub kind: KindDto,
    /// In the trash.
    pub trashed: bool,
    /// Title; empty if the item has none.
    pub title: String,
    /// Marked as favourite.
    pub favourite: bool,
    /// Tags.
    pub tags: Vec<String>,
    /// Creation time (unix seconds).
    pub created_at: i64,
    /// Last change (unix seconds).
    pub modified_at: i64,
    /// First 8 hex characters of the item this is a conflict copy of.
    pub conflict_of: Option<String>,
    /// Kind-specific fields.
    pub body: BodyView,
    /// Custom fields, in stored order.
    pub custom: Vec<CustomView>,
}

impl fmt::Debug for ItemView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemView")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The kind-specific part of an [`ItemView`]. `Debug` prints the kind only.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum BodyView {
    /// A login: the password only as `has_password`.
    #[serde(rename_all = "camelCase")]
    Login {
        /// User name.
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// A non-empty password is stored.
        has_password: bool,
        /// Stored URLs.
        urls: Vec<crate::urls::UrlInfo>,
        /// TOTP parameters, without the secret.
        totp: Option<TotpInfo>,
        /// Notes.
        #[serde(skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
        /// Number of earlier passwords kept.
        history_count: u64,
    },
    /// A secure note.
    Note {
        /// The note text.
        body: String,
    },
    /// A payment card: the number only as its last four digits, CVV and PIN
    /// only as whether they are set.
    #[serde(rename_all = "camelCase")]
    Card {
        /// Card holder.
        #[serde(skip_serializing_if = "Option::is_none")]
        cardholder: Option<String>,
        /// A non-empty number is stored (shown masked even when it is too
        /// short for `number_last4`).
        has_number: bool,
        /// Last four digits of the number, only for a number of more than
        /// four digits.
        #[serde(skip_serializing_if = "Option::is_none")]
        number_last4: Option<String>,
        /// Expiry, if a month or year is stored.
        #[serde(skip_serializing_if = "Option::is_none")]
        expiry: Option<ExpiryView>,
        /// A non-empty CVV is stored.
        has_cvv: bool,
        /// A non-empty PIN is stored.
        has_pin: bool,
        /// Notes.
        #[serde(skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// An identity.
    Identity {
        /// The set fields, in the CLI's order.
        fields: Vec<IdentityFieldView>,
        /// Notes.
        #[serde(skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// A stand-alone TOTP entry.
    Totp {
        /// Parameters, without the secret.
        totp: TotpInfo,
        /// Notes.
        #[serde(skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
}

impl fmt::Debug for BodyView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Login { .. } => "BodyView::Login",
            Self::Note { .. } => "BodyView::Note",
            Self::Card { .. } => "BodyView::Card",
            Self::Identity { .. } => "BodyView::Identity",
            Self::Totp { .. } => "BodyView::Totp",
        })
    }
}

/// A card's expiry; either part may be missing (imports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExpiryView {
    /// Month, 1 to 12.
    pub month: Option<u8>,
    /// Year.
    pub year: Option<u64>,
}

/// One set identity field.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct IdentityFieldView {
    /// Field name as the CLI's `--field` takes it (`given`, `email`, ...).
    pub name: &'static str,
    /// Value.
    pub value: String,
}

/// TOTP parameters without the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TotpInfo {
    /// Issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Account name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Hash algorithm.
    pub algorithm: TotpAlgorithmDto,
    /// Code length.
    pub digits: u8,
    /// Step length in seconds.
    pub period: u32,
}

/// TOTP hash algorithm on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithmDto {
    /// HMAC-SHA-1.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// A custom field's type on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldTypeDto {
    /// Plain text.
    Text,
    /// Secret: the value is never in an [`ItemView`].
    Hidden,
    /// A URL.
    Url,
}

/// A custom field. The value of a hidden field is left out.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomView {
    /// Position among the item's custom fields.
    pub index: u32,
    /// Field name.
    pub name: String,
    /// Field type.
    pub field_type: FieldTypeDto,
    /// Value; absent for hidden fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Custom field and URL indexes accepted from the web view are below this.
pub const MAX_INDEX: u32 = 1024;

/// One field of an item, as the web view names it. Tagged by `field`:
/// `{ "field": "password" }`, `{ "field": "url", "index": 0 }`,
/// `{ "field": "identity", "name": "email" }`.
///
/// Parsed through [`RawFieldRef`]: serde's internally tagged enums ignore
/// unknown keys next to a unit variant, and every key a variant does not take
/// must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawFieldRef")]
pub enum FieldRef {
    /// A login's user name.
    Username,
    /// A login's password.
    Password,
    /// The notes of a login, card, identity or TOTP item.
    Notes,
    /// A secure note's text.
    NoteBody,
    /// A card's holder.
    Cardholder,
    /// A card's number.
    CardNumber,
    /// A card's CVV.
    Cvv,
    /// A card's PIN.
    Pin,
    /// A login URL, by position.
    Url {
        /// Position, below [`MAX_INDEX`].
        index: u32,
    },
    /// An identity field, by the CLI's name (`given`, `email`, ...).
    Identity {
        /// The field name.
        name: String,
    },
    /// A custom field's value, by position.
    Custom {
        /// Position, below [`MAX_INDEX`].
        index: u32,
    },
    /// The current TOTP code (copy only).
    Totp,
}

/// The tag of a [`FieldRef`].
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum FieldTag {
    Username,
    Password,
    Notes,
    NoteBody,
    Cardholder,
    CardNumber,
    Cvv,
    Pin,
    Url,
    Identity,
    Custom,
    Totp,
}

/// A [`FieldRef`] as sent: the tag and whichever of `index` and `name` were
/// given.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFieldRef {
    field: FieldTag,
    #[serde(default, deserialize_with = "present")]
    index: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
}

/// A key that is either absent (`None` through `default`) or present with a
/// real value: an explicit `null` is refused, not read as absent.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A key missing or not taken by the tag.
#[derive(Debug)]
struct BadFieldRef;

impl fmt::Display for BadFieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid field reference")
    }
}

impl TryFrom<RawFieldRef> for FieldRef {
    type Error = BadFieldRef;

    fn try_from(r: RawFieldRef) -> Result<Self, BadFieldRef> {
        let plain = |f: Self| if r.index.is_none() && r.name.is_none() { Ok(f) } else { Err(BadFieldRef) };
        match r.field {
            FieldTag::Username => plain(Self::Username),
            FieldTag::Password => plain(Self::Password),
            FieldTag::Notes => plain(Self::Notes),
            FieldTag::NoteBody => plain(Self::NoteBody),
            FieldTag::Cardholder => plain(Self::Cardholder),
            FieldTag::CardNumber => plain(Self::CardNumber),
            FieldTag::Cvv => plain(Self::Cvv),
            FieldTag::Pin => plain(Self::Pin),
            FieldTag::Totp => plain(Self::Totp),
            FieldTag::Url | FieldTag::Custom => match (r.index, r.name) {
                (Some(index), None) if matches!(r.field, FieldTag::Url) => Ok(Self::Url { index }),
                (Some(index), None) => Ok(Self::Custom { index }),
                _ => Err(BadFieldRef),
            },
            FieldTag::Identity => match (r.index, r.name) {
                (None, Some(name)) => Ok(Self::Identity { name }),
                _ => Err(BadFieldRef),
            },
        }
    }
}

impl FieldRef {
    /// Whether the indexes and names are in range.
    fn is_valid(&self) -> bool {
        match self {
            Self::Url { index } | Self::Custom { index } => *index < MAX_INDEX,
            Self::Identity { name } => crate::view::identity_field(name).is_some(),
            _ => true,
        }
    }
}

/// Arguments naming one field of one item at the revision the user saw.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The item id: 32 lowercase hex characters.
    pub item_id: String,
    /// The item revision the request was made from.
    pub revision: u64,
    /// Which field.
    pub field: FieldRef,
}

impl FieldReq {
    /// Returns the vault and item ids.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `itemId` or `field`.
    pub fn validate(&self) -> Result<(VaultId, ItemId), CmdError> {
        let ids = item_ids(&self.vault_id, &self.item_id)?;
        if !self.field.is_valid() {
            return Err(CmdError::InvalidArgument { field: "field" });
        }
        Ok(ids)
    }
}

/// Arguments naming one login URL of one item at the revision the user saw.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UrlReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The item id: 32 lowercase hex characters.
    pub item_id: String,
    /// The item revision the request was made from.
    pub revision: u64,
    /// Position of the URL, below [`MAX_INDEX`].
    pub index: u32,
}

impl UrlReq {
    /// Returns the vault and item ids.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `itemId` or `index`.
    pub fn validate(&self) -> Result<(VaultId, ItemId), CmdError> {
        let ids = item_ids(&self.vault_id, &self.item_id)?;
        if self.index >= MAX_INDEX {
            return Err(CmdError::InvalidArgument { field: "index" });
        }
        Ok(ids)
    }
}

/// Arguments of `create_item`. `Debug` hides the values (see [`ItemPatch`]).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The new item's kind; the patch body must be of the same kind.
    pub kind: KindDto,
    /// The item's contents, as a patch on an empty item.
    pub patch: ItemPatch,
}

impl CreateReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        vault_arg(&self.vault_id)
    }
}

/// Result of `create_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Created {
    /// Hex id of the new item.
    pub item_id: String,
    /// The write's notices (a concurrent write merged, the high-water mark
    /// not recorded, ...), for the user.
    pub notices: Vec<NoticeDto>,
}

/// Result of `update_item` and `change_item_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    /// The write's notices, as [`Created::notices`].
    pub notices: Vec<NoticeDto>,
}

/// Arguments of `update_item`. `Debug` hides the values (see [`ItemPatch`]).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The item id: 32 lowercase hex characters.
    pub item_id: String,
    /// The revision the patch is to be applied to.
    pub base_revision: u64,
    /// After a conflict: the id of the revision the form was built from
    /// (its [`ItemView::rev_id`], 32 lowercase hex characters), when the
    /// patch is re-sent against `base_revision`. Absent or
    /// `null` otherwise. An id, not a revision number: a sync merge can
    /// reuse numbers.
    #[serde(default)]
    pub rebased_from: Option<String>,
    /// The changes.
    pub patch: ItemPatch,
}

impl UpdateReq {
    /// Returns the vault and item ids and the revision id of
    /// `rebased_from`.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `itemId` or
    /// `rebasedFrom`.
    pub fn validate(&self) -> Result<(VaultId, ItemId, Option<[u8; 16]>), CmdError> {
        let (vault, item) = item_ids(&self.vault_id, &self.item_id)?;
        let from = match &self.rebased_from {
            None => None,
            Some(s) => Some(parse_id(s).ok_or(CmdError::InvalidArgument { field: "rebasedFrom" })?),
        };
        Ok((vault, item, from))
    }
}

/// A change of an item's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StateOpDto {
    /// Move to the trash.
    Trash,
    /// Restore from the trash.
    Restore,
    /// Delete permanently.
    Delete,
}

/// Arguments of `change_item_state`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The item id: 32 lowercase hex characters.
    pub item_id: String,
    /// The item revision the request was made from.
    pub revision: u64,
    /// What to do.
    pub op: StateOpDto,
}

impl StateReq {
    /// Returns the vault and item ids.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `itemId`.
    pub fn validate(&self) -> Result<(VaultId, ItemId), CmdError> {
        item_ids(&self.vault_id, &self.item_id)
    }
}

fn item_ids(vault_id: &str, item_id: &str) -> Result<(VaultId, ItemId), CmdError> {
    let vault = vault_arg(vault_id)?;
    let item = parse_item_id(item_id).ok_or(CmdError::InvalidArgument { field: "itemId" })?;
    Ok((vault, item))
}

/// Serializes a zeroizing string as a plain string.
fn expose<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v)
}

/// Result of `reveal_field`: one field's value. `Debug` hides it.
#[derive(Serialize)]
pub struct Revealed {
    /// The value (zeroized on drop).
    #[serde(serialize_with = "expose")]
    pub value: Zeroizing<String>,
}

impl fmt::Debug for Revealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Revealed").field("value", &"<redacted>").finish()
    }
}

/// Arguments of `generate_password`: the options of `umay generate`, one
/// set per mode. The ranges are checked by `umay-gen`.
#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", rename_all_fields = "camelCase", deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent switches, as on the form
pub enum GenerateReq {
    /// Random characters.
    Password {
        /// Length in characters.
        length: usize,
        /// Include `a-z`.
        lower: bool,
        /// Include `A-Z`.
        upper: bool,
        /// Include `0-9`.
        digits: bool,
        /// Include symbols.
        symbols: bool,
        /// Leave out look-alike characters.
        avoid_ambiguous: bool,
    },
    /// Random words.
    Passphrase {
        /// Number of words.
        words: usize,
        /// Text between words, at most [`MAX_SEPARATOR_BYTES`] bytes.
        separator: String,
        /// Capitalize each word.
        capitalize: bool,
        /// Append a digit to one word.
        number: bool,
    },
}

/// Longest passphrase separator accepted, in bytes.
pub const MAX_SEPARATOR_BYTES: usize = 16;

/// Result of `generate_password`: a freshly generated value. `Debug` hides
/// it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedDto {
    /// The password or passphrase (zeroized on drop).
    #[serde(serialize_with = "expose")]
    pub value: Zeroizing<String>,
    /// `log2` of the number of equally likely outputs for the options.
    pub entropy_bits: f64,
}

impl fmt::Debug for GeneratedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedDto").field("value", &"<redacted>").field("entropy_bits", &self.entropy_bits).finish()
    }
}

/// Longest password `password_strength` takes, in bytes.
pub const MAX_STRENGTH_BYTES: usize = 65_536;
/// Most hints `password_strength` takes.
pub const MAX_HINTS: usize = 4;
/// Longest hint, in bytes.
pub const MAX_HINT_BYTES: usize = 256;

/// Arguments of `password_strength`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StrengthReq {
    /// The password to rate, up to [`MAX_STRENGTH_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// Words the attacker would try first (user name, site), up to
    /// [`MAX_HINTS`] of [`MAX_HINT_BYTES`] bytes.
    pub hints: Vec<String>,
}

impl StrengthReq {
    /// Checks the sizes.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `password` or `hints`.
    pub fn validate(&self) -> Result<(), CmdError> {
        if self.password.len() > MAX_STRENGTH_BYTES {
            return Err(CmdError::InvalidArgument { field: "password" });
        }
        if self.hints.len() > MAX_HINTS || self.hints.iter().any(|h| h.len() > MAX_HINT_BYTES) {
            return Err(CmdError::InvalidArgument { field: "hints" });
        }
        Ok(())
    }
}

impl fmt::Debug for StrengthReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Hints are often a user name: hidden as well.
        f.debug_struct("StrengthReq").field("password", &"<redacted>").field("hints", &"<redacted>").finish()
    }
}

/// Result of `password_strength`. `warning` and `suggestions` are stable
/// codes (the variant names of the estimator's enums); the web view
/// translates them.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StrengthDto {
    /// 0 (weakest) to 4.
    pub score: u8,
    /// `log10` of the estimated number of guesses.
    pub guesses_log10: f64,
    /// Code of the main weakness, if any.
    pub warning: Option<String>,
    /// Codes of the suggestions.
    pub suggestions: Vec<String>,
    /// Only the first characters were evaluated.
    pub truncated: bool,
}

/// Arguments of `copy_generated`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CopyGeneratedReq {
    /// A value `generate_password` returned recently.
    #[serde(deserialize_with = "zeroizing_string")]
    pub value: Zeroizing<String>,
    /// The vault whose clipboard delay applies, if it is unlocked.
    #[serde(default)]
    pub vault_id: Option<String>,
}

impl CopyGeneratedReq {
    /// Checks the formats; returns the vault id if one was given.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `value`.
    pub fn validate(&self) -> Result<Option<VaultId>, CmdError> {
        if self.value.len() > MAX_STRENGTH_BYTES {
            return Err(CmdError::InvalidArgument { field: "value" });
        }
        self.vault_id.as_deref().map(vault_arg).transpose()
    }
}

impl fmt::Debug for CopyGeneratedReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyGeneratedReq").field("value", &"<redacted>").field("vault_id", &self.vault_id).finish()
    }
}

/// Result of `copy_field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copied {
    /// Seconds until the clipboard is cleared.
    pub clear_after_secs: u64,
}

/// Result of `totp_code`. `Debug` hides the code.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCodeDto {
    /// The current code (zeroized on drop).
    #[serde(serialize_with = "expose")]
    pub code: Zeroizing<String>,
    /// Seconds the code stays valid.
    pub seconds_left: u32,
    /// The step length in seconds.
    pub period: u32,
    /// Why the code may be wrong because of the clock.
    pub clock: Vec<ClockWarningDto>,
}

impl fmt::Debug for TotpCodeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCodeDto")
            .field("code", &"<redacted>")
            .field("seconds_left", &self.seconds_left)
            .field("period", &self.period)
            .field("clock", &self.clock)
            .finish()
    }
}

/// A [`ClockWarning`](umay_app::totp::ClockWarning) on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "code")]
pub enum ClockWarningDto {
    /// The OS says the clock is not synchronized.
    Unsynchronized,
    /// The clock is behind the newest vault timestamp.
    Behind {
        /// About this many minutes.
        minutes: i64,
    },
}

impl From<umay_app::totp::ClockWarning> for ClockWarningDto {
    fn from(w: umay_app::totp::ClockWarning) -> Self {
        match w {
            umay_app::totp::ClockWarning::Unsynchronized => Self::Unsynchronized,
            umay_app::totp::ClockWarning::Behind { minutes } => Self::Behind { minutes },
        }
    }
}

// ----- tools and settings -----

/// Checks a master password typed in the web view: 1 to
/// [`MAX_PASSWORD_BYTES`] bytes.
fn password_arg(password: &str, field: &'static str) -> Result<(), CmdError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(CmdError::InvalidArgument { field });
    }
    Ok(())
}

/// One row of `audit`: a login with a password, never the password.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRowDto {
    /// Hex id.
    pub item_id: String,
    /// Title.
    pub title: String,
    /// Strength score (0..=4) when below the audit threshold.
    pub weak_score: Option<u8>,
    /// Active logins sharing this password (1 = not reused).
    pub reused_in: u32,
}

impl fmt::Debug for AuditRowDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditRowDto")
            .field("item_id", &self.item_id)
            .field("weak_score", &self.weak_score)
            .field("reused_in", &self.reused_in)
            .finish_non_exhaustive()
    }
}

impl From<&AuditEntry> for AuditRowDto {
    fn from(e: &AuditEntry) -> Self {
        Self {
            item_id: hex(&e.id.0),
            title: e.title.as_str().to_owned(),
            weak_score: e.weak_score,
            reused_in: e.reused_in,
        }
    }
}

/// The breach check's result for one password. `Unknown` carries no reason:
/// the library's text must not reach the web view, and the UI shows one
/// "the check failed; this does NOT mean the password is safe" line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum BreachDto {
    /// Seen in breaches.
    Breached {
        /// This many times.
        count: u64,
    },
    /// Not in the corpus.
    NotFound,
    /// The check failed. Never "safe".
    Unknown,
}

impl From<&umay_breach::Status> for BreachDto {
    fn from(s: &umay_breach::Status) -> Self {
        match s {
            umay_breach::Status::Breached { count } => Self::Breached { count: *count },
            umay_breach::Status::NotFound => Self::NotFound,
            umay_breach::Status::Unknown(_) => Self::Unknown,
        }
    }
}

/// One row of `breach_all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachRowDto {
    /// Hex id.
    pub item_id: String,
    /// The result.
    pub breach: BreachDto,
}

/// Result of `breach_all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachChecked {
    /// One row per audited password, in `audit` order.
    pub rows: Vec<BreachRowDto>,
    /// The open's notices (a sync conflict copy merged or left alone, ...),
    /// as [`Created::notices`].
    pub notices: Vec<NoticeDto>,
}

/// Arguments of `breach_all`: a vault and its master password.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
}

impl fmt::Debug for PasswordReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordReq").field("vault_id", &self.vault_id).field("password", &"<redacted>").finish()
    }
}

impl PasswordReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `password`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.password, "password")?;
        Ok(id)
    }
}

/// Arguments of `change_password`. The UI compares the two copies of the
/// new password; only one is sent.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The current master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub current: Zeroizing<String>,
    /// The new master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub new: Zeroizing<String>,
}

impl fmt::Debug for ChangePasswordReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordReq")
            .field("vault_id", &self.vault_id)
            .field("current", &"<redacted>")
            .field("new", &"<redacted>")
            .finish()
    }
}

impl ChangePasswordReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `current` or `new`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.current, "current")?;
        password_arg(&self.new, "new")?;
        Ok(id)
    }
}

/// A change of one vault setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
// `Keep {}` and `Default {}` are struct variants: serde ignores extra keys
// next to the tag of a unit variant even with `deny_unknown_fields`.
pub enum SettingPatch {
    /// Leave it as it is.
    Keep {},
    /// Return to the default (no stored value).
    Default {},
    /// Store this value.
    Set {
        /// Seconds.
        value: u64,
    },
}

impl SettingPatch {
    /// The [`SettingsChange`] field: `None` keeps, `Some(None)` resets.
    #[allow(clippy::option_option)] // the shape of `SettingsChange`'s fields
    fn change(self) -> Option<Option<u64>> {
        match self {
            Self::Keep {} => None,
            Self::Default {} => Some(None),
            Self::Set { value } => Some(Some(value)),
        }
    }
}

/// Arguments of `set_vault_settings`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultSettingsReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// Desktop auto-lock, seconds.
    pub autolock: SettingPatch,
    /// Clipboard clear delay, seconds.
    pub clipboard: SettingPatch,
}

impl fmt::Debug for VaultSettingsReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSettingsReq")
            .field("vault_id", &self.vault_id)
            .field("password", &"<redacted>")
            .field("autolock", &self.autolock)
            .field("clipboard", &self.clipboard)
            .finish()
    }
}

impl VaultSettingsReq {
    /// Returns the vault id and the change, checked against the bounds
    /// ([`AUTOLOCK_DESKTOP_SECS`](umay_vault::model::AUTOLOCK_DESKTOP_SECS),
    /// [`CLIPBOARD_CLEAR_SECS`](umay_vault::model::CLIPBOARD_CLEAR_SECS)).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `password`;
    /// [`CmdError::InvalidValue`] naming `autolock` or `clipboard`.
    pub fn validate(&self) -> Result<(VaultId, SettingsChange), CmdError> {
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.password, "password")?;
        let change = SettingsChange {
            autolock_desktop_secs: self.autolock.change(),
            clipboard_clear_secs: self.clipboard.change(),
        };
        change.validate().map_err(|e| setting_error(&e))?;
        Ok((id, change))
    }
}

/// A [`VaultError::InvalidSetting`](umay_vault::VaultError::InvalidSetting)
/// as the form field it belongs to; any other vault error is internal.
#[must_use]
pub fn setting_error(e: &umay_vault::VaultError) -> CmdError {
    match e {
        umay_vault::VaultError::InvalidSetting("autolock_desktop_secs") => CmdError::InvalidValue { field: "autolock" },
        umay_vault::VaultError::InvalidSetting("clipboard_clear_secs") => CmdError::InvalidValue { field: "clipboard" },
        _ => CmdError::Internal,
    }
}

/// What the settings screen shows. No secrets.
#[allow(clippy::struct_excessive_bools)] // independent flags of the wire shape
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    /// The vault's stored desktop auto-lock, seconds; `None` = the default.
    pub autolock_setting: Option<u64>,
    /// The vault's stored clipboard clear delay, seconds; `None` = the default.
    pub clipboard_setting: Option<u64>,
    /// The agent's idle lock in effect, seconds.
    pub effective_idle_secs: u64,
    /// `effective_idle_secs` comes from `umay unlock --idle`.
    pub idle_override: bool,
    /// Exclude the window from screen capture.
    pub capture_exclusion: bool,
    /// The platform can exclude windows from capture (Windows, macOS).
    pub capture_supported: bool,
    /// Closing the window hides it in the tray instead of locking.
    pub keep_in_tray: bool,
    /// Hex id of the device's default vault.
    pub default_vault: Option<String>,
}

/// Arguments of `set_device_settings`; an absent key keeps the value.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceSettingsReq {
    /// Exclude the window from screen capture.
    #[serde(default)]
    pub capture_exclusion: Option<bool>,
    /// Keep the session unlocked while the window is hidden in the tray.
    #[serde(default)]
    pub keep_in_tray: Option<bool>,
    /// Hex id of a registered vault to make the default.
    #[serde(default)]
    pub default_vault: Option<String>,
    /// Colour scheme.
    #[serde(default)]
    pub theme: Option<ThemeWire>,
    /// Accent colour.
    #[serde(default)]
    pub accent: Option<AccentWire>,
    /// Decoration level.
    #[serde(default)]
    pub decoration: Option<DecorationWire>,
    /// Language preference.
    #[serde(default)]
    pub language: Option<LanguageWire>,
    /// Disclaimer version acknowledged, `1..=`[`MAX_DISCLAIMER_ACK`].
    #[serde(default)]
    pub disclaimer_ack: Option<u32>,
}

/// Largest disclaimer version accepted.
pub const MAX_DISCLAIMER_ACK: u32 = 1000;

impl DeviceSettingsReq {
    /// Returns the default vault's id, if one is given.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `defaultVault` or `disclaimerAck`.
    pub fn validate(&self) -> Result<Option<VaultId>, CmdError> {
        if self.disclaimer_ack.is_some_and(|n| !(1..=MAX_DISCLAIMER_ACK).contains(&n)) {
            return Err(CmdError::InvalidArgument { field: "disclaimerAck" });
        }
        self.default_vault
            .as_deref()
            .map(|s| parse_vault_id(s).ok_or(CmdError::InvalidArgument { field: "defaultVault" }))
            .transpose()
    }
}

/// Result of `set_device_settings`: the settings in effect after the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSettingsDto {
    /// Exclude the window from screen capture.
    pub capture_exclusion: bool,
    /// Closing the window hides it in the tray instead of locking.
    pub keep_in_tray: bool,
    /// Hex id of the device's default vault.
    pub default_vault: Option<String>,
    /// Look and disclaimer acknowledgement.
    pub appearance: AppearanceDto,
}

/// Longest dialog title accepted from the web view, in bytes.
pub const MAX_PICK_TITLE_BYTES: usize = 200;
/// Longest proposed vault name accepted from the web view, in bytes.
pub const MAX_PICK_NAME_BYTES: usize = 64;

/// Arguments of `pick_new_vault_path` and `pick_existing_vault_path`. The web
/// view supplies text for the dialog, never a path.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PickReq {
    /// The dialog title, 1 to [`MAX_PICK_TITLE_BYTES`] bytes.
    pub title: String,
    /// The vault name the save dialog proposes a file name from, 1 to
    /// [`MAX_PICK_NAME_BYTES`] bytes. Ignored by the open dialog.
    #[serde(default)]
    pub name: Option<String>,
}

impl PickReq {
    /// Checks the bounds.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `title` or `name`.
    pub fn validate(&self) -> Result<(), CmdError> {
        if self.title.is_empty() || self.title.len() > MAX_PICK_TITLE_BYTES {
            return Err(CmdError::InvalidArgument { field: "title" });
        }
        if let Some(name) = &self.name
            && (name.is_empty() || name.len() > MAX_PICK_NAME_BYTES)
        {
            return Err(CmdError::InvalidArgument { field: "name" });
        }
        Ok(())
    }

    /// The file name a save dialog proposes: the vault name (or `vault`)
    /// with path separators, reserved and control characters replaced, and
    /// the `.umay` extension.
    #[must_use]
    pub fn default_file_name(&self) -> String {
        let base: String = self
            .name
            .as_deref()
            .unwrap_or("vault")
            .chars()
            .map(|c| if c.is_control() || "/\\:*?\"<>|".contains(c) { '_' } else { c })
            .collect();
        format!("{}.umay", base.trim())
    }
}

/// Result of a pick command: the chosen path as text, for display only. The
/// path itself stays in the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedDto {
    /// The path as text.
    pub display: String,
}

// ----- onboarding -----

/// Longest vault name accepted from the web view, in characters.
pub const MAX_VAULT_NAME_CHARS: usize = 64;
/// Longest typed Secret Key accepted from the web view, in bytes (a valid
/// one is about 40; spacing is allowed).
pub const MAX_SECRET_KEY_BYTES: usize = 1024;

/// Result of `secret_store_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretStoreDto {
    /// The platform keyring is reachable: the Secret Key can be stored
    /// without the owner-only file (and without asking for consent).
    pub platform: bool,
    /// The Secret Key goes to the owner-only file by an explicit choice
    /// (`UMAY_SECRET_STORE=file`): no keyring is tried, so there is no
    /// consent to ask for.
    pub file_store: bool,
}

/// Arguments of `create_vault`. The path comes from `pick_new_vault_path`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateVaultReq {
    /// The vault's name, 1 to [`MAX_VAULT_NAME_CHARS`] characters, no
    /// control characters. Stored encrypted; also the local alias when that
    /// is free.
    pub name: String,
    /// The new master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// The user agreed to keep the Secret Key in the owner-only file if no
    /// keyring is reachable.
    pub allow_file_store: bool,
}

impl fmt::Debug for CreateVaultReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateVaultReq")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .field("allow_file_store", &self.allow_file_store)
            .finish()
    }
}

impl CreateVaultReq {
    /// Checks the bounds.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `name` or `password`.
    pub fn validate(&self) -> Result<(), CmdError> {
        let n = self.name.chars().count();
        if n == 0 || n > MAX_VAULT_NAME_CHARS || self.name.trim().is_empty() || self.name.chars().any(char::is_control)
        {
            return Err(CmdError::InvalidArgument { field: "name" });
        }
        password_arg(&self.password, "password")
    }
}

/// Arguments of `enroll_device`. The path comes from
/// `pick_existing_vault_path`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollReq {
    /// The Secret Key as typed from the Recovery Kit, 1 to
    /// [`MAX_SECRET_KEY_BYTES`] bytes; parsed in Rust.
    #[serde(deserialize_with = "zeroizing_string")]
    pub secret_key: Zeroizing<String>,
    /// The vault's master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// As [`CreateVaultReq::allow_file_store`].
    pub allow_file_store: bool,
}

impl fmt::Debug for EnrollReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollReq")
            .field("secret_key", &"<redacted>")
            .field("password", &"<redacted>")
            .field("allow_file_store", &self.allow_file_store)
            .finish()
    }
}

impl EnrollReq {
    /// Checks the bounds (the Secret Key's form is checked when parsed).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `secretKey` or `password`.
    pub fn validate(&self) -> Result<(), CmdError> {
        if self.secret_key.is_empty() || self.secret_key.len() > MAX_SECRET_KEY_BYTES {
            return Err(CmdError::InvalidArgument { field: "secretKey" });
        }
        password_arg(&self.password, "password")
    }
}

/// Arguments of `add_vault`: the master password of the vault file chosen
/// with `pick_existing_vault_path`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddVaultReq {
    /// The master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
}

impl fmt::Debug for AddVaultReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddVaultReq").field("password", &"<redacted>").finish()
    }
}

impl AddVaultReq {
    /// Checks the bounds.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `password`.
    pub fn validate(&self) -> Result<(), CmdError> {
        password_arg(&self.password, "password")
    }
}

/// The Recovery Kit for the kit screen: the only place the Secret Key goes
/// to the web view. `Debug` hides the key and the QR code (which encodes it).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KitDto {
    /// Names the core's hold of this kit (32 hex characters), for saving it.
    pub handle: String,
    /// When the profile was set up on this device (unix seconds).
    pub created_at: i64,
    /// The Secret Key in its display form.
    #[serde(serialize_with = "expose")]
    pub secret_key: Zeroizing<String>,
    /// The Secret Key's QR code: `data:image/svg+xml,` and the percent-encoded
    /// SVG document.
    #[serde(serialize_with = "expose")]
    pub qr_svg_data_url: Zeroizing<String>,
}

impl fmt::Debug for KitDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitDto")
            .field("handle", &self.handle)
            .field("created_at", &self.created_at)
            .field("secret_key", &"<redacted>")
            .field("qr_svg_data_url", &"<redacted>")
            .finish()
    }
}

/// Arguments of `show_recovery_kit`: the master password of a registered
/// vault, which the core proves by opening that vault directly
/// (`THREAT_MODEL.md` A-2).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KitPasswordReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// Also unlock the vault in the agent (the kit gate at start,).
    pub unlock: bool,
}

impl fmt::Debug for KitPasswordReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitPasswordReq")
            .field("vault_id", &self.vault_id)
            .field("password", &"<redacted>")
            .field("unlock", &self.unlock)
            .finish()
    }
}

impl KitPasswordReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId` or `password`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.password, "password")?;
        Ok(id)
    }
}

/// Result of `show_recovery_kit`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShownKitDto {
    /// The kit, held for saving under its handle.
    pub kit: KitDto,
    /// The vault is now unlocked in the agent. Always `false` without
    /// `unlock`; with it, `false` means the agent unlock failed after the
    /// password was proved (the kit is shown anyway, the UI unlocks the
    /// usual way afterwards).
    pub unlocked: bool,
}

/// Longest kit text template accepted from the web view, in bytes.
pub const MAX_KIT_TEMPLATE_BYTES: usize = 4096;
/// The template's placeholder for the profile's date.
pub const KIT_DATE_PLACEHOLDER: &str = "{date}";
/// The template's placeholder for the Secret Key.
pub const KIT_KEY_PLACEHOLDER: &str = "{secretKey}";
/// The template's optional placeholder for the Secret Key's QR code as
/// dense terminal art.
pub const KIT_QR_PLACEHOLDER: &str = "{qr}";

/// Arguments of `save_recovery_kit_text`: the held kit's handle, the save
/// dialog's title and the kit text in the app's language (plan Decision 1).
/// The web view never sends the Secret Key or a path.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveKitReq {
    /// The handle from [`KitDto::handle`].
    pub handle: String,
    /// The save dialog's title, 1 to [`MAX_PICK_TITLE_BYTES`] bytes.
    pub title: String,
    /// The kit text with [`KIT_DATE_PLACEHOLDER`] and
    /// [`KIT_KEY_PLACEHOLDER`] exactly once each, [`KIT_QR_PLACEHOLDER`] at
    /// most once and no other `{` or `}`; at most [`MAX_KIT_TEMPLATE_BYTES`] bytes.
    pub template: String,
}

impl fmt::Debug for SaveKitReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The template is not secret, but it is free text from the web view.
        f.debug_struct("SaveKitReq")
            .field("handle", &self.handle)
            .field("title", &self.title)
            .field("template_len", &self.template.len())
            .finish()
    }
}

/// The pieces of a valid kit text template, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitPiece<'a> {
    /// Text copied as it is.
    Text(&'a str),
    /// Where the date goes.
    Date,
    /// Where the Secret Key goes.
    SecretKey,
    /// Where the Secret Key's QR code (dense terminal art) goes.
    Qr,
}

impl SaveKitReq {
    /// Checks the bounds and the template; returns the handle and the
    /// template's pieces.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `handle`, `title` or `template`.
    pub fn validate(&self) -> Result<([u8; 16], Vec<KitPiece<'_>>), CmdError> {
        let handle = parse_id(&self.handle).ok_or(CmdError::InvalidArgument { field: "handle" })?;
        if self.title.is_empty() || self.title.len() > MAX_PICK_TITLE_BYTES {
            return Err(CmdError::InvalidArgument { field: "title" });
        }
        let pieces = kit_template(&self.template).ok_or(CmdError::InvalidArgument { field: "template" })?;
        Ok((handle, pieces))
    }
}

/// Splits a kit text template into pieces (plan Decision 1): at most
/// [`MAX_KIT_TEMPLATE_BYTES`] bytes, [`KIT_DATE_PLACEHOLDER`] and
/// [`KIT_KEY_PLACEHOLDER`] exactly once each, [`KIT_QR_PLACEHOLDER`] at most
/// once, and no other `{` or `}`.
fn kit_template(template: &str) -> Option<Vec<KitPiece<'_>>> {
    if template.len() > MAX_KIT_TEMPLATE_BYTES {
        return None;
    }
    let mut pieces = Vec::new();
    let (mut dates, mut keys, mut qrs) = (0, 0, 0);
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        let (text, tail) = rest.split_at(i);
        if !text.is_empty() {
            pieces.push(KitPiece::Text(text));
        }
        if let Some(after) = tail.strip_prefix(KIT_DATE_PLACEHOLDER) {
            dates += 1;
            pieces.push(KitPiece::Date);
            rest = after;
        } else if let Some(after) = tail.strip_prefix(KIT_QR_PLACEHOLDER) {
            qrs += 1;
            pieces.push(KitPiece::Qr);
            rest = after;
        } else {
            let after = tail.strip_prefix(KIT_KEY_PLACEHOLDER)?;
            keys += 1;
            pieces.push(KitPiece::SecretKey);
            rest = after;
        }
    }
    if !rest.is_empty() {
        pieces.push(KitPiece::Text(rest));
    }
    (dates == 1 && keys == 1 && qrs <= 1).then_some(pieces)
}

/// Result of `save_recovery_kit_text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedKitDto {
    /// The file was written; `false` if the user cancelled the dialog.
    pub saved: bool,
}

/// Result of `create_vault`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedDto {
    /// The new vault (hex id), unlocked in the agent.
    pub vault_id: String,
    /// The Recovery Kit, while the profile's kit is not confirmed (a new
    /// profile, or one whose kit was never confirmed); the app shows it
    /// before the vault.
    pub kit: Option<KitDto>,
    /// The unlock's notices.
    pub notices: Vec<NoticeDto>,
}

/// Result of `enroll_device` and `add_vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedDto {
    /// The vault (hex id), registered and unlocked in the agent.
    pub vault_id: String,
    /// The vault was registered already; its path was updated ("location
    /// updated").
    pub updated: bool,
    /// The open's and the unlock's notices.
    pub notices: Vec<NoticeDto>,
}

// ----- import -----

/// Longest import tag, in bytes (after trimming).
pub const MAX_TAG_BYTES: usize = 128;

/// An import format on the wire (plan Decision 4): `auto` is `None`.
///
/// # Errors
/// [`CmdError::InvalidArgument`] naming `format` for any other name.
pub fn parse_source_format(name: &str) -> Result<Option<SourceFormat>, CmdError> {
    Ok(Some(match name {
        "auto" => return Ok(None),
        "umay_backup" => SourceFormat::Backup,
        "bitwarden_json" => SourceFormat::File(Format::BitwardenJson),
        "bitwarden_csv" => SourceFormat::File(Format::BitwardenCsv),
        "chrome_csv" => SourceFormat::File(Format::ChromeCsv),
        "firefox_csv" => SourceFormat::File(Format::FirefoxCsv),
        "keepass_xml" => SourceFormat::File(Format::KeePassXml),
        "keepassxc_csv" => SourceFormat::File(Format::KeePassXcCsv),
        _ => return Err(CmdError::InvalidArgument { field: "format" }),
    }))
}

/// The wire name of a resolved import format (never `auto`).
#[must_use]
pub fn source_format_name(f: SourceFormat) -> &'static str {
    match f {
        SourceFormat::Backup => "umay_backup",
        SourceFormat::File(Format::BitwardenJson) => "bitwarden_json",
        SourceFormat::File(Format::BitwardenCsv) => "bitwarden_csv",
        SourceFormat::File(Format::ChromeCsv) => "chrome_csv",
        SourceFormat::File(Format::FirefoxCsv) => "firefox_csv",
        SourceFormat::File(Format::KeePassXml) => "keepass_xml",
        SourceFormat::File(Format::KeePassXcCsv) => "keepassxc_csv",
    }
}

/// Arguments of `preview_import`. The file comes from `pick_import_file`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewReq {
    /// `auto` or a format name ([`parse_source_format`]).
    pub format: String,
}

impl PreviewReq {
    /// The requested format (`None`: detect it).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `format`.
    pub fn validate(&self) -> Result<Option<SourceFormat>, CmdError> {
        parse_source_format(&self.format)
    }
}

/// Items per kind in an import file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KindCountsDto {
    /// Logins.
    pub login: u32,
    /// Secure notes.
    pub note: u32,
    /// Payment cards.
    pub card: u32,
    /// Identities.
    pub identity: u32,
    /// Stand-alone TOTP items.
    pub totp: u32,
}

impl From<KindCounts> for KindCountsDto {
    fn from(c: KindCounts) -> Self {
        let n = count_u32;
        Self { login: n(c.login), note: n(c.note), card: n(c.card), identity: n(c.identity), totp: n(c.totp) }
    }
}

/// An import or export warning on the wire: a stable `code` the UI translates
/// (`import.warning.<code>`) and the parameters of the message. `title` is
/// the item title the user sees anyway; `detail` is an English-only parser
/// message that carries no input data. Never a secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarningDto {
    /// The warning kind's `snake_case` code.
    pub code: String,
    /// 1-based CSV row, when the warning is about a row.
    pub row: Option<u32>,
    /// 1-based item position, when the warning is about an item.
    pub item: Option<u32>,
    /// The item's title, when known.
    pub title: Option<String>,
    /// A count, for the whole-file warnings.
    pub count: Option<u32>,
    /// The field the warning is about.
    pub field: Option<String>,
    /// English-only detail (the TOTP parser's message, an unsupported CSV
    /// type).
    pub detail: Option<String>,
}

impl From<&umay_import::Warning> for WarningDto {
    fn from(w: &umay_import::Warning) -> Self {
        use umay_import::{Place, WarningKind as K};
        let (mut row, mut item, mut title) = (None, None, None);
        match &w.at {
            None => {}
            Some(Place::Row(n)) => row = Some(count_u32(*n)),
            Some(Place::Item { index, title: t }) => {
                item = Some(count_u32(*index));
                title.clone_from(t);
            }
        }
        let (mut count, mut field, mut detail) = (None, None, None);
        match &w.kind {
            K::TooLong { field: f } => field = Some(f.0.clone()),
            K::TotpNotImported { detail: d } => detail = Some(d.clone()),
            K::UnsupportedCsvType { ty } => detail = Some(ty.clone()),
            K::KeepassRecycleBinSkipped { count: n }
            | K::AttachmentsSkipped { count: n }
            | K::TrashNotExported { count: n }
            | K::CardsNotExported { count: n }
            | K::ExtraTagsNotExported { count: n } => count = Some(count_u32(*n)),
            _ => {}
        }
        Self { code: w.kind.code().to_owned(), row, item, title, count, field, detail }
    }
}

/// Result of `preview_import`: no item content, only counts, the format and
/// the parser's warnings (which name items by position and title, never by
/// a secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewDto {
    /// The file's path as text, for display only.
    pub display: String,
    /// The resolved format's wire name (never `auto`).
    pub format: String,
    /// An Umay encrypted backup: its items are counted once it is opened.
    pub backup: bool,
    /// Items per kind; `None` for a backup.
    pub counts: Option<KindCountsDto>,
    /// The first [`umay_app::transfer::MAX_SHOWN_WARNINGS`] warnings, typed
    /// so the UI can translate them.
    pub warnings: Vec<WarningDto>,
    /// How many warnings are not in `warnings`.
    pub more_warnings: u32,
}

/// Arguments of `import_items`. The file is the one previewed last.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The previewed format's wire name, as `preview_import` returned it.
    pub format: String,
    /// A tag added to each imported item that does not carry it: trimmed,
    /// 1 to [`MAX_TAG_BYTES`] bytes, no control characters.
    #[serde(default)]
    pub tag: Option<String>,
    /// The vault's master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// The backup password, 1 to [`MAX_PASSWORD_BYTES`] bytes: given if and
    /// only if the file is an Umay backup.
    #[serde(default, deserialize_with = "zeroizing_opt_string")]
    pub backup_password: Option<Zeroizing<String>>,
}

impl fmt::Debug for ImportReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportReq")
            .field("vault_id", &self.vault_id)
            .field("format", &self.format)
            .field("tag", &self.tag)
            .field("password", &"<redacted>")
            .field("backup_password", &self.backup_password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What [`ImportReq::validate`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportArgs {
    /// The vault.
    pub vault_id: VaultId,
    /// The format (never `auto`).
    pub format: SourceFormat,
    /// The tag, trimmed.
    pub tag: Option<String>,
}

impl ImportReq {
    /// Checks the bounds.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `format` (`auto`
    /// included: the import names the previewed format), `password` or
    /// `backupPassword`; [`CmdError::InvalidValue`] naming `tag`.
    pub fn validate(&self) -> Result<ImportArgs, CmdError> {
        let vault_id = vault_arg(&self.vault_id)?;
        let format = parse_source_format(&self.format)?.ok_or(CmdError::InvalidArgument { field: "format" })?;
        password_arg(&self.password, "password")?;
        if let Some(b) = &self.backup_password {
            password_arg(b, "backupPassword")?;
        }
        let tag = match &self.tag {
            None => None,
            Some(t) => {
                let t = t.trim();
                if t.is_empty() || t.len() > MAX_TAG_BYTES || t.chars().any(char::is_control) {
                    return Err(CmdError::InvalidValue { field: "tag" });
                }
                Some(t.to_owned())
            }
        };
        Ok(ImportArgs { vault_id, format, tag })
    }
}

fn zeroizing_opt_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|o| o.map(Zeroizing::new))
}

/// Result of `import_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedDto {
    /// Items added.
    pub added: u32,
    /// Items skipped because the vault already holds them.
    pub duplicates: u32,
    /// The parser's warnings (their count; the preview showed them).
    pub warnings: u32,
    /// The source is not encrypted: the UI reminds the user to delete it,
    /// even if nothing was added (plan Decision 6).
    pub plaintext_source: bool,
    /// The file's path as text, for the reminder.
    pub display: String,
    /// The open's and the write's notices.
    pub notices: Vec<NoticeDto>,
}

/// A count for the web view, saturating at `u32::MAX`.
#[must_use]
pub fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

// ----- export -----

/// What an export writes (plan Decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// An Umay encrypted backup.
    Backup,
    /// A plaintext Bitwarden file.
    Plain(PlainKind),
}

/// An export kind on the wire: `backup`, `bitwarden_json`, `bitwarden_csv`.
///
/// # Errors
/// [`CmdError::InvalidArgument`] naming `kind` for any other name.
pub fn parse_export_kind(name: &str) -> Result<ExportKind, CmdError> {
    match name {
        "backup" => Ok(ExportKind::Backup),
        "bitwarden_json" => Ok(ExportKind::Plain(PlainKind::BitwardenJson)),
        "bitwarden_csv" => Ok(ExportKind::Plain(PlainKind::BitwardenCsv)),
        _ => Err(CmdError::InvalidArgument { field: "kind" }),
    }
}

/// Arguments of `pick_export_file`. The web view supplies text for the
/// dialog, never a path.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PickExportReq {
    /// The dialog title, 1 to [`MAX_PICK_TITLE_BYTES`] bytes.
    pub title: String,
    /// The vault's display name the proposed file name is built from, 1 to
    /// [`MAX_VAULT_NAME_CHARS`] characters, not only spaces.
    pub name: String,
    /// The export kind ([`parse_export_kind`]).
    pub kind: String,
}

impl PickExportReq {
    /// Checks the bounds and returns the kind.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `title`, `name` or `kind`.
    pub fn validate(&self) -> Result<ExportKind, CmdError> {
        if self.title.is_empty() || self.title.len() > MAX_PICK_TITLE_BYTES {
            return Err(CmdError::InvalidArgument { field: "title" });
        }
        if self.name.trim().is_empty() || self.name.chars().count() > MAX_VAULT_NAME_CHARS {
            return Err(CmdError::InvalidArgument { field: "name" });
        }
        parse_export_kind(&self.kind)
    }

    /// The file name the save dialog proposes (plan Decision 3): the vault
    /// name with path separators, reserved and control characters replaced by
    /// `-`, then `backup <date>.umay`, `export.json` or `export.csv`. `date`
    /// is today's UTC date, `YYYY-MM-DD`.
    #[must_use]
    pub fn default_file_name(&self, kind: ExportKind, date: &str) -> String {
        let base: String =
            self.name.chars().map(|c| if c.is_control() || "/\\:*?\"<>|".contains(c) { '-' } else { c }).collect();
        let base = base.trim();
        match kind {
            ExportKind::Backup => format!("{base} backup {date}.umay"),
            ExportKind::Plain(PlainKind::BitwardenJson) => format!("{base} export.json"),
            ExportKind::Plain(PlainKind::BitwardenCsv) => format!("{base} export.csv"),
        }
    }
}

/// Arguments of `export_backup`. The target comes from `pick_export_file`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportBackupReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// The vault's master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// The new backup password, 1 to [`MAX_PASSWORD_BYTES`] bytes. The UI
    /// compares the two copies; only one is sent.
    #[serde(deserialize_with = "zeroizing_string")]
    pub backup_password: Zeroizing<String>,
}

impl fmt::Debug for ExportBackupReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportBackupReq")
            .field("vault_id", &self.vault_id)
            .field("password", &"<redacted>")
            .field("backup_password", &"<redacted>")
            .finish()
    }
}

impl ExportBackupReq {
    /// Returns the vault id.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `password` or
    /// `backupPassword`.
    pub fn validate(&self) -> Result<VaultId, CmdError> {
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.password, "password")?;
        password_arg(&self.backup_password, "backupPassword")?;
        Ok(id)
    }
}

/// Arguments of `export_plaintext`. The target comes from `pick_export_file`
/// with the same kind.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportPlainReq {
    /// The vault id: 32 lowercase hex characters.
    pub vault_id: String,
    /// `bitwarden_json` or `bitwarden_csv`.
    pub kind: String,
    /// The vault's master password, 1 to [`MAX_PASSWORD_BYTES`] bytes.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: Zeroizing<String>,
    /// The user ticked "I understand this file will not be encrypted"; must
    /// be `true`.
    pub confirmed: bool,
}

impl fmt::Debug for ExportPlainReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPlainReq")
            .field("vault_id", &self.vault_id)
            .field("kind", &self.kind)
            .field("password", &"<redacted>")
            .field("confirmed", &self.confirmed)
            .finish()
    }
}

impl ExportPlainReq {
    /// Returns the vault id and the plaintext format.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `confirmed` (not confirmed),
    /// `kind` (`backup` included), `vaultId` or `password`.
    pub fn validate(&self) -> Result<(VaultId, PlainKind), CmdError> {
        if !self.confirmed {
            return Err(CmdError::InvalidArgument { field: "confirmed" });
        }
        let ExportKind::Plain(kind) = parse_export_kind(&self.kind)? else {
            return Err(CmdError::InvalidArgument { field: "kind" });
        };
        let id = vault_arg(&self.vault_id)?;
        password_arg(&self.password, "password")?;
        Ok((id, kind))
    }
}

/// Result of `export_backup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedDto {
    /// The written file's path as text, for display only.
    pub display: String,
    /// Active items in the backup (it also carries the trash).
    pub items: u32,
    /// The open's notices.
    pub notices: Vec<NoticeDto>,
}

/// Result of `export_plaintext`: no item content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlainExportedDto {
    /// The written file's path as text, for display only.
    pub display: String,
    /// The first [`umay_app::transfer::MAX_SHOWN_WARNINGS`] warnings (what
    /// was left out), typed so the UI can translate them.
    pub warnings: Vec<WarningDto>,
    /// How many warnings are not in `warnings`.
    pub more_warnings: u32,
    /// CSV cells a spreadsheet may run as formulas (zero for JSON).
    pub formula_like_cells: u32,
    /// The open's notices.
    pub notices: Vec<NoticeDto>,
}

// ----- Browser pairing and browser support -----

/// The pairing request waiting for the user, as the confirmation dialog
/// shows it. The code the extension shows never leaves the core: the dialog
/// sends what the user typed back with `token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPairingDto {
    /// Opaque handle of this pending code (32 lowercase hex characters); a
    /// new code gets a new token.
    pub token: String,
    /// The browser's name as it names itself (unverified; shown as text).
    pub label: String,
}

/// Result of `confirm_pairing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PairOutcomeDto {
    /// The codes matched: the browser is paired.
    Connected,
    /// The codes differ: the request was rejected.
    CodesDiffer,
    /// The codes matched, but the device already has the most paired
    /// browsers allowed: nothing was paired; remove one first.
    TooMany,
    /// The request the token named is gone (expired, replaced by another,
    /// already answered, or the agent stopped): nothing was decided.
    Gone,
}

/// A paired browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedBrowserDto {
    /// Its pairing id: 32 lowercase hex characters.
    pub id: String,
    /// The name it gave itself when it paired (unverified; shown as text).
    pub label: String,
    /// When it was paired (unix seconds).
    pub paired_at: i64,
}

/// Browser support for one browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum BrowserSupportState {
    /// The host manifest is in place (or was just written).
    Installed,
    /// The browser is found but has no manifest of Umay's (after an
    /// uninstall: there was nothing to remove).
    NotInstalled,
    /// The browser's data directory does not exist.
    NotFound,
    /// The manifest was just removed.
    Removed,
    /// Writing or removing failed; see [`BrowserSupportRowDto::error`].
    Failed,
}

/// One browser's row in the Settings section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSupportRowDto {
    /// The browser's display name (`Chrome`, `Chromium`, ...).
    pub browser: String,
    /// Where it stands.
    pub state: BrowserSupportState,
    /// For [`BrowserSupportState::Failed`]: the system's error text (paths,
    /// never secrets).
    pub error: Option<String>,
}

/// Result of `browser_support`, `install_browser_support` and
/// `uninstall_browser_support`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSupportDto {
    /// One row per supported browser.
    pub rows: Vec<BrowserSupportRowDto>,
    /// Flatpak and Snap browser directories found (not supported yet), for
    /// display only.
    pub sandboxed: Vec<String>,
}

/// The `code` argument of `confirm_pairing`: what the user typed. It may be
/// the pairing code, so it is wiped on drop and `Debug` hides it.
#[derive(Deserialize)]
pub struct TypedCode(#[serde(deserialize_with = "zeroizing_string")] pub Zeroizing<String>);

impl fmt::Debug for TypedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedCode(<redacted>)")
    }
}

/// A pairing token or a paired browser's id: exactly 32 lowercase hex
/// characters.
#[must_use]
pub fn parse_hex_id(s: &str) -> Option<[u8; 16]> {
    parse_id(s)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::path::PathBuf;

    use serde_json::json;

    use super::*;

    const ID: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn kit_template_accepts_optional_qr() {
        let none = kit_template("a {date} b {secretKey} c").unwrap();
        assert!(!none.contains(&KitPiece::Qr));
        let one = kit_template("a {date} b {secretKey}\n{qr}\nc").unwrap();
        assert_eq!(one.iter().filter(|p| **p == KitPiece::Qr).count(), 1);
        assert_eq!(one.len(), 7);
        assert!(kit_template("{date} {secretKey} {qr} {qr}").is_none());
        assert!(kit_template("{date} {qr} {QR}").is_none());
        // `{qr}` alone does not replace the required placeholders.
        assert!(kit_template("{qr}").is_none());
    }

    #[test]
    fn unlock_req_from_frontend_json() {
        let req: UnlockReq =
            serde_json::from_value(json!({ "vaultId": ID, "password": "pw", "acceptRollback": true })).unwrap();
        assert_eq!(req.vault_id, ID);
        assert_eq!(req.password.as_str(), "pw");
        assert!(req.accept_rollback);
        assert_eq!(req.validate().unwrap()[..2], [0x00, 0x11]);
        assert_eq!(req.validate().unwrap()[15], 0xff);
    }

    #[test]
    fn unlock_req_needs_every_field_and_no_other() {
        for v in [
            json!({ "vaultId": ID, "acceptRollback": true }),
            json!({ "vaultId": ID, "password": "pw" }),
            json!({ "vaultId": ID, "password": "pw", "acceptRollback": false, "idleSecs": 1 }),
            json!({ "vault_id": ID, "password": "pw", "acceptRollback": false }),
        ] {
            assert!(serde_json::from_value::<UnlockReq>(v).is_err());
        }
    }

    #[test]
    fn vault_id_must_be_32_lowercase_hex() {
        assert!(parse_vault_id(ID).is_some());
        for bad in ["", "0011", &ID.to_uppercase(), &format!("{ID}00"), "g0112233445566778899aabbccddeeff", "ä"] {
            assert!(parse_vault_id(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn pairing_shapes() {
        let p = PendingPairingDto { token: ID.into(), label: "<b>Firefox</b>".into() };
        assert_eq!(serde_json::to_value(&p).unwrap(), json!({ "token": ID, "label": "<b>Firefox</b>" }));
        for (o, s) in [
            (PairOutcomeDto::Connected, "Connected"),
            (PairOutcomeDto::CodesDiffer, "CodesDiffer"),
            (PairOutcomeDto::TooMany, "TooMany"),
            (PairOutcomeDto::Gone, "Gone"),
        ] {
            assert_eq!(serde_json::to_value(o).unwrap(), json!(s));
        }
        let b = PairedBrowserDto { id: ID.into(), label: "Chrome".into(), paired_at: 1_700_000_000 };
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            json!({ "id": ID, "label": "Chrome", "pairedAt": 1_700_000_000 })
        );
        let code: TypedCode = serde_json::from_value(json!("123 456")).unwrap();
        assert_eq!(code.0.as_str(), "123 456");
        assert!(!format!("{code:?}").contains("123"));
        assert_eq!(parse_hex_id(ID).map(|id| id[15]), Some(0xff));
        assert_eq!(parse_hex_id(&ID.to_uppercase()), None);
    }

    #[test]
    fn browser_support_shape() {
        let d = BrowserSupportDto {
            rows: vec![
                BrowserSupportRowDto { browser: "Chrome".into(), state: BrowserSupportState::Installed, error: None },
                BrowserSupportRowDto {
                    browser: "Brave".into(),
                    state: BrowserSupportState::Failed,
                    error: Some("Permission denied".into()),
                },
            ],
            sandboxed: vec!["/home/u/.var/app/org.chromium.Chromium".into()],
        };
        assert_eq!(
            serde_json::to_value(&d).unwrap(),
            json!({
                "rows": [
                    { "browser": "Chrome", "state": "Installed", "error": null },
                    { "browser": "Brave", "state": "Failed", "error": "Permission denied" },
                ],
                "sandboxed": ["/home/u/.var/app/org.chromium.Chromium"],
            })
        );
        for (st, s) in [
            (BrowserSupportState::NotInstalled, "NotInstalled"),
            (BrowserSupportState::NotFound, "NotFound"),
            (BrowserSupportState::Removed, "Removed"),
        ] {
            assert_eq!(serde_json::to_value(st).unwrap(), json!(s));
        }
    }

    #[test]
    fn app_status_shape() {
        let s = AppStatus {
            has_profile: true,
            kit_pending: true,
            vaults: vec![VaultDto {
                id: ID.into(),
                name: "work".into(),
                is_default: true,
                path: "/sync/work.umay".into(),
                color: VaultColorWire::Sea,
                icon: VaultIconWire::Key,
            }],
            agent: AgentState::Running { unlocked: vec![ID.into()] },
            current: Some(ID.into()),
            appearance: AppearanceDto {
                theme: ThemeWire::Dark,
                accent: AccentWire::Lavender,
                decoration: DecorationWire::Calm,
                language: LanguageWire::Tr,
                disclaimer_ack: 1,
            },
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({
                "hasProfile": true,
                "kitPending": true,
                "vaults": [{
                    "id": ID, "name": "work", "isDefault": true,
                    "path": "/sync/work.umay", "color": "sea", "icon": "key",
                }],
                "agent": { "state": "Running", "unlocked": [ID] },
                "current": ID,
                "appearance": {
                    "theme": "dark", "accent": "lavender", "decoration": "calm",
                    "language": "tr", "disclaimerAck": 1,
                },
            })
        );
        let s = AppStatus {
            has_profile: false,
            kit_pending: false,
            vaults: vec![],
            agent: AgentState::NotRunning,
            current: None,
            appearance: AppearanceDto::default(),
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({
                "hasProfile": false,
                "kitPending": false,
                "vaults": [],
                "agent": { "state": "NotRunning" },
                "current": null,
                "appearance": {
                    "theme": "system", "accent": "gold", "decoration": "lively",
                    "language": "system", "disclaimerAck": 0,
                },
            })
        );
    }

    #[test]
    fn agent_state_shapes() {
        assert_eq!(serde_json::to_value(AgentState::OtherBuild).unwrap(), json!({ "state": "OtherBuild" }));
        assert_eq!(serde_json::to_value(AgentState::Unreachable).unwrap(), json!({ "state": "Unreachable" }));
    }

    #[test]
    fn unlock_outcome_shapes() {
        assert_eq!(
            serde_json::to_value(UnlockOutcome::Unlocked { notices: vec![NoticeDto::Divergence] }).unwrap(),
            json!({ "outcome": "Unlocked", "notices": [{ "code": "Divergence" }] })
        );
        let o = UnlockOutcome::RollbackSuspected { seen: 5, found: 3, written_by: "d1d1d1d1".into(), written_at: 100 };
        assert_eq!(
            serde_json::to_value(o).unwrap(),
            json!({ "outcome": "RollbackSuspected", "seen": 5, "found": 3, "writtenBy": "d1d1d1d1", "writtenAt": 100 })
        );
    }

    #[test]
    fn notice_shapes() {
        let cases = [
            (Notice::Divergence, json!({ "code": "Divergence" })),
            (Notice::InvalidMarkReplaced, json!({ "code": "InvalidMarkReplaced" })),
            (
                Notice::MergedConflictCopy { name: "v (conflict).umay".into(), changed: 2, conflicts: 1 },
                json!({ "code": "MergedConflictCopy", "name": "v (conflict).umay", "changed": 2, "conflicts": 1 }),
            ),
            (
                Notice::LeftConflictCopy { name: "x.umay".into(), reason: "bad".into() },
                json!({ "code": "LeftConflictCopy", "name": "x.umay", "reason": "bad" }),
            ),
            (Notice::MergedConcurrentWrite { items: 3 }, json!({ "code": "MergedConcurrentWrite", "items": 3 })),
            (Notice::MarkNotRecorded { reason: "io".into() }, json!({ "code": "MarkNotRecorded", "reason": "io" })),
            (
                Notice::MoveFailed {
                    from: PathBuf::from("a.umay"),
                    to: PathBuf::from("conflicts"),
                    reason: "io".into(),
                },
                json!({ "code": "MoveFailed", "from": "a.umay", "to": "conflicts", "reason": "io" }),
            ),
        ];
        for (notice, expected) in cases {
            assert_eq!(serde_json::to_value(NoticeDto::from(notice)).unwrap(), expected);
        }
    }

    #[test]
    fn bad_arguments_become_a_fixed_error() {
        const SECRET: &str = "hunter2-secret";
        let bad = [
            json!({ "vaultId": ID, "password": "pw", "acceptRollback": SECRET }),
            json!({ "vaultId": ID, "password": "pw", "acceptRollback": false, SECRET: 1 }),
            json!({ "vaultId": ID, "password": 7, "acceptRollback": false }),
            json!(SECRET),
            json!(null),
        ];
        for v in bad {
            // serde's own message would quote the value; this one cannot.
            let arg: Arg<UnlockReq> = serde_json::from_value(v).unwrap();
            assert!(!format!("{arg:?}").contains(SECRET));
            let e = arg.parse("req").unwrap_err();
            assert_eq!(e, CmdError::InvalidArgument { field: "req" });
            assert!(!serde_json::to_string(&e).unwrap().contains(SECRET));
        }
        let good: Arg<UnlockReq> =
            serde_json::from_value(json!({ "vaultId": ID, "password": SECRET, "acceptRollback": false })).unwrap();
        assert!(!format!("{good:?}").contains(SECRET));
        assert_eq!(good.parse("req").unwrap().password.as_str(), SECRET);
    }

    #[test]
    fn debug_redacts_the_password() {
        let req: UnlockReq =
            serde_json::from_value(json!({ "vaultId": ID, "password": "hunter2-secret", "acceptRollback": false }))
                .unwrap();
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("hunter2-secret"));
        assert!(dbg.contains("<redacted>"));
    }

    const ITEM: &str = "ffeeddccbbaa99887766554433221100";

    #[test]
    fn browse_requests_from_frontend_json() {
        let r: VaultReq = serde_json::from_value(json!({ "vaultId": ID })).unwrap();
        assert_eq!(r.validate().unwrap()[0], 0x00);
        let r: ListReq = serde_json::from_value(json!({ "vaultId": ID, "trash": true, "kind": "card" })).unwrap();
        assert!(r.trash);
        assert_eq!(r.kind, Some(KindDto::Card));
        assert!(r.validate().is_ok());
        let r: ListReq = serde_json::from_value(json!({ "vaultId": ID, "trash": false, "kind": null })).unwrap();
        assert_eq!(r.kind, None);
        let r: ListReq = serde_json::from_value(json!({ "vaultId": ID, "trash": false })).unwrap();
        assert_eq!(r.kind, None);
        let r: SearchReq = serde_json::from_value(json!({ "vaultId": ID, "query": "git" })).unwrap();
        assert_eq!(r.query.as_str(), "git");
        assert!(r.validate().is_ok());
        let r: ItemReq = serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM })).unwrap();
        let (v, i) = r.validate().unwrap();
        assert_eq!((v[15], i.0[0], i.0[15]), (0xff, 0xff, 0x00));
    }

    #[test]
    fn browse_requests_reject_unknown_and_missing_keys() {
        for v in [json!({ "vaultId": ID, "x": 1 }), json!({}), json!({ "vault_id": ID })] {
            assert!(serde_json::from_value::<VaultReq>(v).is_err());
        }
        for v in [
            json!({ "vaultId": ID }),
            json!({ "vaultId": ID, "trash": false, "kind": "password" }),
            json!({ "vaultId": ID, "trash": false, "kind": "Login" }),
            json!({ "vaultId": ID, "trash": false, "state": 1 }),
        ] {
            assert!(serde_json::from_value::<ListReq>(v).is_err());
        }
        for v in [json!({ "vaultId": ID }), json!({ "vaultId": ID, "query": "q", "limit": 5 })] {
            assert!(serde_json::from_value::<SearchReq>(v).is_err());
        }
        for v in [json!({ "vaultId": ID }), json!({ "vaultId": ID, "itemId": ITEM, "field": "password" })] {
            assert!(serde_json::from_value::<ItemReq>(v).is_err());
        }
    }

    #[test]
    fn browse_requests_validate_ids_and_query() {
        let invalid = |field| Err(CmdError::InvalidArgument { field });
        let r: ItemReq = serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM.to_uppercase() })).unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("itemId"));
        let r: ItemReq = serde_json::from_value(json!({ "vaultId": "x", "itemId": "y" })).unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("vaultId"));
        let r: VaultReq = serde_json::from_value(json!({ "vaultId": &ID[1..] })).unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("vaultId"));
        let at = "q".repeat(MAX_QUERY_BYTES);
        let r: SearchReq = serde_json::from_value(json!({ "vaultId": ID, "query": at })).unwrap();
        assert!(r.validate().is_ok());
        let over = format!("{}ä", "q".repeat(MAX_QUERY_BYTES - 1));
        let r: SearchReq = serde_json::from_value(json!({ "vaultId": ID, "query": over })).unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("query"));
        let r: SearchReq = serde_json::from_value(json!({ "vaultId": ID, "query": "" })).unwrap();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn edit_requests_from_frontend_json() {
        let patch = json!({ "title": "t", "body": { "kind": "login", "password": { "op": "set", "value": "p" } } });
        let r: CreateReq = serde_json::from_value(json!({ "vaultId": ID, "kind": "login", "patch": patch })).unwrap();
        assert_eq!(r.kind, KindDto::Login);
        assert_eq!(r.patch.title.as_deref(), Some("t"));
        assert!(r.validate().is_ok());
        let r: UpdateReq = serde_json::from_value(json!({
            "vaultId": ID, "itemId": ITEM, "baseRevision": 7, "rebasedFrom": "0f".repeat(16), "patch": patch,
        }))
        .unwrap();
        assert_eq!((r.base_revision, r.rebased_from.as_deref()), (7, Some("0f".repeat(16).as_str())));
        assert_eq!(r.validate().map(|(_, _, from)| from), Ok(Some([0x0f; 16])));
        for bad in ["1", "0F".repeat(16).as_str(), "0f".repeat(17).as_str(), ""] {
            let r: UpdateReq = serde_json::from_value(json!({
                "vaultId": ID, "itemId": ITEM, "baseRevision": 7, "rebasedFrom": bad, "patch": patch,
            }))
            .unwrap();
            assert_eq!(r.validate().map(|_| ()), Err(CmdError::InvalidArgument { field: "rebasedFrom" }));
        }
        for rebased in [json!({ "rebasedFrom": null }), json!({})] {
            let mut v = json!({ "vaultId": ID, "itemId": ITEM, "baseRevision": 7, "patch": patch });
            v.as_object_mut().unwrap().extend(rebased.as_object().unwrap().clone());
            assert_eq!(serde_json::from_value::<UpdateReq>(v).unwrap().rebased_from, None);
        }
        for (op, want) in
            [("trash", StateOpDto::Trash), ("restore", StateOpDto::Restore), ("delete", StateOpDto::Delete)]
        {
            let r: StateReq =
                serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM, "revision": 3, "op": op })).unwrap();
            assert_eq!((r.revision, r.op), (3, want));
            assert!(r.validate().is_ok());
        }
        let r: UpdateReq = serde_json::from_value(json!({
            "vaultId": ID, "itemId": ITEM.to_uppercase(), "baseRevision": 1, "patch": patch,
        }))
        .unwrap();
        assert_eq!(r.validate().map(|_| ()), Err(CmdError::InvalidArgument { field: "itemId" }));
        let r: CreateReq = serde_json::from_value(json!({ "vaultId": "x", "kind": "note", "patch": patch })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "vaultId" }));
        assert_eq!(
            serde_json::to_value(Created { item_id: ITEM.into(), notices: vec![] }).unwrap(),
            json!({ "itemId": ITEM, "notices": [] })
        );
        assert_eq!(
            serde_json::to_value(Saved { notices: vec![NoticeDto::MergedConcurrentWrite { items: 2 }] }).unwrap(),
            json!({ "notices": [{ "code": "MergedConcurrentWrite", "items": 2 }] })
        );
    }

    #[test]
    fn edit_requests_reject_unknown_keys() {
        let patch = json!({ "body": { "kind": "note" } });
        for v in [
            json!({ "vaultId": ID, "kind": "note", "patch": patch, "x": 1 }),
            json!({ "vaultId": ID, "kind": "note" }),
            json!({ "vaultId": ID, "kind": "Note", "patch": patch }),
            json!({ "vaultId": ID, "kind": "note", "patch": { "body": { "kind": "note" }, "x": 1 } }),
        ] {
            assert!(serde_json::from_value::<CreateReq>(v).is_err());
        }
        for v in [
            json!({ "vaultId": ID, "itemId": ITEM, "baseRevision": 1, "patch": patch, "revision": 1 }),
            json!({ "vaultId": ID, "itemId": ITEM, "patch": patch }),
            json!({ "vaultId": ID, "itemId": ITEM, "baseRevision": -1, "patch": patch }),
            json!({ "vaultId": ID, "itemId": ITEM, "baseRevision": 1, "rebasedFrom": 1, "patch": patch }),
        ] {
            assert!(serde_json::from_value::<UpdateReq>(v).is_err());
        }
        for v in [
            json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "op": "purge" }),
            json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "op": "Trash" }),
            json!({ "vaultId": ID, "itemId": ITEM, "op": "trash" }),
            json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "op": "trash", "x": 1 }),
        ] {
            assert!(serde_json::from_value::<StateReq>(v).is_err());
        }
    }

    #[test]
    fn kind_dto_names() {
        for (k, name) in [
            (ItemKind::Login, "login"),
            (ItemKind::Note, "note"),
            (ItemKind::Card, "card"),
            (ItemKind::Identity, "identity"),
            (ItemKind::Totp, "totp"),
        ] {
            let dto = KindDto::from(k);
            assert_eq!(serde_json::to_value(dto).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<KindDto>(json!(name)).unwrap(), dto);
            assert_eq!(ItemKind::from(dto), k);
        }
    }

    #[test]
    fn summary_shape_and_debug() {
        let s = Summary {
            id: ItemId([0xab; 16]),
            kind: ItemKind::Card,
            state: umay_vault::model::ItemState::Active,
            title: Zeroizing::new("Visa".into()),
            subtitle: Zeroizing::new("•••• 1111".into()),
            favourite: true,
        };
        let dto = SummaryDto::from(&s);
        assert_eq!(
            serde_json::to_value(&dto).unwrap(),
            json!({ "id": "ab".repeat(16), "kind": "card", "title": "Visa", "subtitle": "•••• 1111", "favourite": true })
        );
        let dbg = format!("{dto:?}");
        assert!(dbg.contains(&"ab".repeat(16)) && dbg.contains("Card"), "{dbg}");
        assert!(!dbg.contains("Visa") && !dbg.contains("1111"), "{dbg}");
    }

    fn view(body: BodyView, custom: Vec<CustomView>) -> ItemView {
        ItemView {
            id: ITEM.into(),
            revision: 3,
            rev_id: "5a".repeat(16),
            kind: KindDto::Login,
            trashed: false,
            title: "Title-Marker".into(),
            favourite: false,
            tags: vec!["work".into()],
            created_at: 10,
            modified_at: 20,
            conflict_of: Some("01234567".into()),
            body,
            custom,
        }
    }

    #[test]
    fn item_view_shape() {
        let body = BodyView::Login {
            username: Some("alice".into()),
            has_password: true,
            urls: vec![crate::urls::url_info("example.com")],
            totp: None,
            notes: None,
            history_count: 2,
        };
        let custom = vec![
            CustomView { index: 0, name: "pin".into(), field_type: FieldTypeDto::Hidden, value: None },
            CustomView { index: 1, name: "site".into(), field_type: FieldTypeDto::Url, value: Some("x.test".into()) },
            CustomView { index: 2, name: "memo".into(), field_type: FieldTypeDto::Text, value: Some("m".into()) },
        ];
        let v = view(body, custom);
        assert_eq!(
            serde_json::to_value(&v).unwrap(),
            json!({
                "id": ITEM,
                "revision": 3,
                "revId": "5a".repeat(16),
                "kind": "login",
                "trashed": false,
                "title": "Title-Marker",
                "favourite": false,
                "tags": ["work"],
                "createdAt": 10,
                "modifiedAt": 20,
                "conflictOf": "01234567",
                "body": {
                    "kind": "login",
                    "username": "alice",
                    "hasPassword": true,
                    "urls": [{ "text": "example.com", "host": "example.com", "openable": true, "punycode": false }],
                    "totp": null,
                    "historyCount": 2,
                },
                "custom": [
                    { "index": 0, "name": "pin", "fieldType": "hidden" },
                    { "index": 1, "name": "site", "fieldType": "url", "value": "x.test" },
                    { "index": 2, "name": "memo", "fieldType": "text", "value": "m" },
                ],
            })
        );
        let dbg = format!("{v:?}");
        assert!(dbg.contains(ITEM) && dbg.contains("Login"), "{dbg}");
        assert!(!dbg.contains("Title-Marker") && !dbg.contains("alice"), "{dbg}");
        let mut v = v;
        v.conflict_of = None;
        assert_eq!(serde_json::to_value(&v).unwrap()["conflictOf"], json!(null));
    }

    #[test]
    fn body_view_shapes() {
        let totp = TotpInfo {
            issuer: Some("ACME".into()),
            account: None,
            algorithm: TotpAlgorithmDto::Sha256,
            digits: 8,
            period: 60,
        };
        let cases = [
            (BodyView::Note { body: "text".into() }, json!({ "kind": "note", "body": "text" })),
            (
                BodyView::Card {
                    cardholder: Some("A B".into()),
                    has_number: true,
                    number_last4: Some("1111".into()),
                    expiry: Some(ExpiryView { month: Some(4), year: Some(2030) }),
                    has_cvv: true,
                    has_pin: false,
                    notes: Some("n".into()),
                },
                json!({
                    "kind": "card", "cardholder": "A B", "hasNumber": true, "numberLast4": "1111",
                    "expiry": { "month": 4, "year": 2030 }, "hasCvv": true, "hasPin": false, "notes": "n",
                }),
            ),
            (
                BodyView::Card {
                    cardholder: None,
                    has_number: false,
                    number_last4: None,
                    expiry: Some(ExpiryView { month: None, year: Some(2030) }),
                    has_cvv: false,
                    has_pin: false,
                    notes: None,
                },
                json!({
                    "kind": "card", "hasNumber": false, "expiry": { "month": null, "year": 2030 },
                    "hasCvv": false, "hasPin": false,
                }),
            ),
            (
                BodyView::Identity {
                    fields: vec![IdentityFieldView { name: "email", value: "a@b.c".into() }],
                    notes: None,
                },
                json!({ "kind": "identity", "fields": [{ "name": "email", "value": "a@b.c" }] }),
            ),
            (
                BodyView::Totp { totp: totp.clone(), notes: None },
                json!({
                    "kind": "totp",
                    "totp": { "issuer": "ACME", "algorithm": "SHA256", "digits": 8, "period": 60 },
                }),
            ),
            (
                BodyView::Login {
                    username: None,
                    has_password: false,
                    urls: vec![],
                    totp: Some(totp),
                    notes: Some("n".into()),
                    history_count: 0,
                },
                json!({
                    "kind": "login", "hasPassword": false, "urls": [],
                    "totp": { "issuer": "ACME", "algorithm": "SHA256", "digits": 8, "period": 60 },
                    "notes": "n", "historyCount": 0,
                }),
            ),
        ];
        for (body, expected) in cases {
            assert!(!format!("{body:?}").contains("1111"));
            assert_eq!(serde_json::to_value(body).unwrap(), expected);
        }
        for (a, name) in [
            (TotpAlgorithmDto::Sha1, "SHA1"),
            (TotpAlgorithmDto::Sha256, "SHA256"),
            (TotpAlgorithmDto::Sha512, "SHA512"),
        ] {
            assert_eq!(serde_json::to_value(a).unwrap(), json!(name));
        }
    }

    #[test]
    fn search_req_debug_redacts_the_query() {
        let r: SearchReq = serde_json::from_value(json!({ "vaultId": ID, "query": "Query-Marker" })).unwrap();
        assert!(!format!("{r:?}").contains("Query-Marker"));
    }

    #[test]
    fn field_req_from_frontend_json() {
        let cases = [
            (json!({ "field": "username" }), FieldRef::Username),
            (json!({ "field": "password" }), FieldRef::Password),
            (json!({ "field": "notes" }), FieldRef::Notes),
            (json!({ "field": "noteBody" }), FieldRef::NoteBody),
            (json!({ "field": "cardholder" }), FieldRef::Cardholder),
            (json!({ "field": "cardNumber" }), FieldRef::CardNumber),
            (json!({ "field": "cvv" }), FieldRef::Cvv),
            (json!({ "field": "pin" }), FieldRef::Pin),
            (json!({ "field": "url", "index": 2 }), FieldRef::Url { index: 2 }),
            (json!({ "field": "identity", "name": "email" }), FieldRef::Identity { name: "email".into() }),
            (json!({ "field": "custom", "index": 1023 }), FieldRef::Custom { index: 1023 }),
            (json!({ "field": "totp" }), FieldRef::Totp),
        ];
        for (field, expected) in cases {
            let r: FieldReq =
                serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM, "revision": 4, "field": field }))
                    .unwrap();
            assert_eq!((r.revision, &r.field), (4, &expected));
            assert!(r.validate().is_ok(), "{expected:?}");
        }
        let r: UrlReq =
            serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM, "revision": 2, "index": 1023 })).unwrap();
        assert_eq!((r.revision, r.index), (2, 1023));
        assert!(r.validate().is_ok());
    }

    #[test]
    fn field_req_rejects_bad_shapes_and_values() {
        let req = |field: serde_json::Value| json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "field": field });
        for v in [
            req(json!({ "field": "password", "index": 0 })),
            req(json!({ "field": "totp", "name": "x" })),
            req(json!({ "field": "url", "index": 0, "name": "x" })),
            req(json!({ "field": "identity", "name": "email", "index": 0 })),
            req(json!({ "field": "custom", "name": "x" })),
            req(json!({ "field": "pin", "extra": true })),
            req(json!({ "field": "password", "index": null })),
            req(json!({ "field": "password", "name": null })),
            req(json!({ "field": "url", "index": null })),
            req(json!({ "field": "identity", "name": null })),
            req(json!({})),
            req(json!({ "field": "Password" })),
            req(json!({ "field": "url" })),
            req(json!({ "field": "custom", "index": -1 })),
            req(json!({ "field": "identity" })),
            req(json!("password")),
            json!({ "vaultId": ID, "itemId": ITEM, "field": { "field": "password" } }),
            json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "field": { "field": "pin" }, "x": 1 }),
        ] {
            assert!(serde_json::from_value::<FieldReq>(v.clone()).is_err(), "{v}");
        }
        let invalid = |field| Err(CmdError::InvalidArgument { field });
        for field in [
            json!({ "field": "url", "index": 1024 }),
            json!({ "field": "custom", "index": 1024 }),
            json!({ "field": "identity", "name": "notes" }),
            json!({ "field": "identity", "name": "EMAIL" }),
        ] {
            let r: FieldReq = serde_json::from_value(req(field)).unwrap();
            assert_eq!(r.validate().map(|_| ()), invalid("field"));
        }
        let r: FieldReq =
            serde_json::from_value(json!({ "vaultId": ID, "itemId": "x", "revision": 1, "field": { "field": "pin" } }))
                .unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("itemId"));
        let r: UrlReq =
            serde_json::from_value(json!({ "vaultId": ID, "itemId": ITEM, "revision": 1, "index": 1024 })).unwrap();
        assert_eq!(r.validate().map(|_| ()), invalid("index"));
        assert!(serde_json::from_value::<UrlReq>(json!({ "vaultId": ID, "itemId": ITEM, "index": 0 })).is_err());
    }

    #[test]
    fn secret_results_shape_and_debug() {
        let r = Revealed { value: Zeroizing::new("Value-Marker".into()) };
        assert_eq!(serde_json::to_value(&r).unwrap(), json!({ "value": "Value-Marker" }));
        assert!(!format!("{r:?}").contains("Value-Marker"));
        let c = TotpCodeDto {
            code: Zeroizing::new("287082".into()),
            seconds_left: 12,
            period: 30,
            clock: vec![ClockWarningDto::Unsynchronized, ClockWarningDto::Behind { minutes: 7 }],
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            json!({
                "code": "287082", "secondsLeft": 12, "period": 30,
                "clock": [{ "code": "Unsynchronized" }, { "code": "Behind", "minutes": 7 }],
            })
        );
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("287082") && dbg.contains("Behind"), "{dbg}");
        assert_eq!(serde_json::to_value(Copied { clear_after_secs: 45 }).unwrap(), json!({ "clearAfterSecs": 45 }));
        assert_eq!(
            ClockWarningDto::from(umay_app::totp::ClockWarning::Behind { minutes: 3 }),
            ClockWarningDto::Behind { minutes: 3 }
        );
        assert_eq!(
            ClockWarningDto::from(umay_app::totp::ClockWarning::Unsynchronized),
            ClockWarningDto::Unsynchronized
        );
    }

    #[test]
    fn generator_requests_and_results() {
        let r: GenerateReq = serde_json::from_value(json!({
            "mode": "password", "length": 20, "lower": true, "upper": true, "digits": false,
            "symbols": false, "avoidAmbiguous": true,
        }))
        .unwrap();
        assert!(matches!(r, GenerateReq::Password { length: 20, digits: false, avoid_ambiguous: true, .. }));
        let r: GenerateReq = serde_json::from_value(
            json!({ "mode": "passphrase", "words": 5, "separator": ".", "capitalize": true, "number": false }),
        )
        .unwrap();
        assert!(matches!(r, GenerateReq::Passphrase { words: 5, capitalize: true, .. }));
        for bad in [
            json!({ "mode": "pin", "length": 4 }),
            json!({ "mode": "password", "length": -1, "lower": true, "upper": true, "digits": true, "symbols": true, "avoidAmbiguous": false }),
            json!({ "mode": "password", "length": 8, "lower": true, "upper": true, "digits": true, "symbols": true }),
            json!({ "mode": "passphrase", "words": 5, "separator": ".", "capitalize": true, "number": false, "x": 1 }),
            json!({ "words": 5 }),
        ] {
            assert!(serde_json::from_value::<GenerateReq>(bad).is_err());
        }
        let g = GeneratedDto { value: Zeroizing::new("GEN-SECRET-VALUE".into()), entropy_bits: 64.5 };
        assert_eq!(serde_json::to_value(&g).unwrap(), json!({ "value": "GEN-SECRET-VALUE", "entropyBits": 64.5 }));
        let dbg = format!("{g:?}");
        assert!(!dbg.contains("GEN-SECRET-VALUE") && dbg.contains("64.5"), "{dbg}");
    }

    #[test]
    fn strength_and_copy_generated_requests() {
        let r: StrengthReq =
            serde_json::from_value(json!({ "password": "STR-SECRET", "hints": ["alice-HINT"] })).unwrap();
        assert!(r.validate().is_ok());
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("STR-SECRET") && !dbg.contains("alice-HINT"), "{dbg}");
        assert!(serde_json::from_value::<StrengthReq>(json!({ "password": "x" })).is_err());
        assert!(serde_json::from_value::<StrengthReq>(json!({ "password": "x", "hints": [], "y": 1 })).is_err());
        let s = StrengthDto {
            score: 1,
            guesses_log10: 3.5,
            warning: Some("W".into()),
            suggestions: vec!["S".into()],
            truncated: false,
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({ "score": 1, "guessesLog10": 3.5, "warning": "W", "suggestions": ["S"], "truncated": false })
        );

        let r: CopyGeneratedReq = serde_json::from_value(json!({ "value": "COPY-SECRET" })).unwrap();
        assert_eq!(r.validate(), Ok(None));
        let r: CopyGeneratedReq = serde_json::from_value(json!({ "value": "COPY-SECRET", "vaultId": ID })).unwrap();
        assert!(matches!(r.validate(), Ok(Some(_))));
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("COPY-SECRET") && dbg.contains(ID), "{dbg}");
        let r: CopyGeneratedReq = serde_json::from_value(json!({ "value": "x", "vaultId": "bad" })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "vaultId" }));
        assert!(serde_json::from_value::<CopyGeneratedReq>(json!({ "value": "x", "extra": 1 })).is_err());
        assert!(serde_json::from_value::<CopyGeneratedReq>(json!({ "vaultId": ID })).is_err());
    }

    #[test]
    fn breach_dto_shapes() {
        assert_eq!(
            serde_json::to_value(BreachDto::Breached { count: 42 }).unwrap(),
            json!({ "status": "breached", "count": 42 })
        );
        assert_eq!(serde_json::to_value(BreachDto::NotFound).unwrap(), json!({ "status": "notFound" }));
        assert_eq!(serde_json::to_value(BreachDto::Unknown).unwrap(), json!({ "status": "unknown" }));
        // The library's reason never reaches the web view.
        let unknown = BreachDto::from(&umay_breach::Status::Unknown("REASON-TEXT".into()));
        assert_eq!(unknown, BreachDto::Unknown);
        assert!(!serde_json::to_string(&unknown).unwrap().contains("REASON"));
        let row = BreachRowDto { item_id: ITEM.into(), breach: BreachDto::NotFound };
        assert_eq!(serde_json::to_value(&row).unwrap(), json!({ "itemId": ITEM, "breach": { "status": "notFound" } }));
        let checked = BreachChecked { rows: vec![row], notices: vec![NoticeDto::MergedConcurrentWrite { items: 1 }] };
        assert_eq!(
            serde_json::to_value(checked).unwrap(),
            json!({
                "rows": [{ "itemId": ITEM, "breach": { "status": "notFound" } }],
                "notices": [{ "code": "MergedConcurrentWrite", "items": 1 }]
            })
        );
        let a = AuditRowDto { item_id: ITEM.into(), title: "AUDIT-TITLE".into(), weak_score: Some(1), reused_in: 2 };
        assert_eq!(
            serde_json::to_value(&a).unwrap(),
            json!({ "itemId": ITEM, "title": "AUDIT-TITLE", "weakScore": 1, "reusedIn": 2 })
        );
        assert!(!format!("{a:?}").contains("AUDIT-TITLE"));
    }

    #[test]
    fn setting_patch_shapes() {
        let p = |v| serde_json::from_value::<SettingPatch>(v);
        assert_eq!(p(json!({ "op": "keep" })).unwrap(), SettingPatch::Keep {});
        assert_eq!(p(json!({ "op": "default" })).unwrap(), SettingPatch::Default {});
        assert_eq!(p(json!({ "op": "set", "value": 120 })).unwrap(), SettingPatch::Set { value: 120 });
        for bad in [
            json!({ "op": "set" }),
            json!({ "op": "set", "value": -1 }),
            json!({ "op": "set", "value": 1.5 }),
            json!({ "op": "set", "value": "120" }),
            json!({ "op": "keep", "value": 1 }),
            json!({ "op": "default", "x": 1 }),
            json!({ "op": "set", "value": 1, "x": 1 }),
            json!({ "op": "Keep" }),
            json!({}),
            json!(null),
        ] {
            assert!(p(bad.clone()).is_err(), "{bad}");
        }
        let req = |a, c| {
            serde_json::from_value::<VaultSettingsReq>(
                json!({ "vaultId": ID, "password": "SET-SECRET", "autolock": a, "clipboard": c }),
            )
            .unwrap()
        };
        let r = req(json!({ "op": "set", "value": 60 }), json!({ "op": "default" }));
        let (_, change) = r.validate().unwrap();
        assert_eq!(change.autolock_desktop_secs, Some(Some(60)));
        assert_eq!(change.clipboard_clear_secs, Some(None));
        assert!(!format!("{r:?}").contains("SET-SECRET"));
        let r = req(json!({ "op": "set", "value": 86_401 }), json!({ "op": "keep" }));
        assert_eq!(r.validate().unwrap_err(), CmdError::InvalidValue { field: "autolock" });
        let r = req(json!({ "op": "keep" }), json!({ "op": "set", "value": 0 }));
        assert_eq!(r.validate().unwrap_err(), CmdError::InvalidValue { field: "clipboard" });
    }

    #[test]
    fn settings_dto_shapes() {
        let s = SettingsDto {
            autolock_setting: Some(120),
            clipboard_setting: None,
            effective_idle_secs: 120,
            idle_override: false,
            capture_exclusion: true,
            capture_supported: false,
            keep_in_tray: false,
            default_vault: Some(ID.into()),
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({
                "autolockSetting": 120,
                "clipboardSetting": null,
                "effectiveIdleSecs": 120,
                "idleOverride": false,
                "captureExclusion": true,
                "captureSupported": false,
                "keepInTray": false,
                "defaultVault": ID,
            })
        );
        let d = DeviceSettingsDto {
            capture_exclusion: false,
            keep_in_tray: true,
            default_vault: None,
            appearance: AppearanceDto::default(),
        };
        assert_eq!(
            serde_json::to_value(&d).unwrap(),
            json!({
                "captureExclusion": false, "keepInTray": true, "defaultVault": null,
                "appearance": {
                    "theme": "system", "accent": "gold", "decoration": "lively",
                    "language": "system", "disclaimerAck": 0,
                },
            })
        );
        let r: DeviceSettingsReq = serde_json::from_value(json!({})).unwrap();
        assert_eq!(r.validate(), Ok(None));
        let r: DeviceSettingsReq = serde_json::from_value(json!({ "defaultVault": ID, "keepInTray": true })).unwrap();
        assert!(matches!(r.validate(), Ok(Some(_))));
        assert_eq!(r.keep_in_tray, Some(true));
        let r: DeviceSettingsReq = serde_json::from_value(json!({ "defaultVault": "work" })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "defaultVault" }));
        assert!(serde_json::from_value::<DeviceSettingsReq>(json!({ "keepInTray": "yes" })).is_err());
        assert!(serde_json::from_value::<DeviceSettingsReq>(json!({ "colour": "dark" })).is_err());
        assert!(serde_json::from_value::<DeviceSettingsReq>(json!({ "theme": "blue" })).is_err());
        let r: DeviceSettingsReq = serde_json::from_value(
            json!({ "theme": "dark", "accent": "rose", "decoration": "calm", "language": "en", "disclaimerAck": 7 }),
        )
        .unwrap();
        assert_eq!(r.validate(), Ok(None));
        assert_eq!(r.theme, Some(ThemeWire::Dark));
        assert_eq!(r.language, Some(LanguageWire::En));
        assert_eq!(r.disclaimer_ack, Some(7));
        let r: DeviceSettingsReq = serde_json::from_value(json!({ "disclaimerAck": 0 })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "disclaimerAck" }));
        let r: DeviceSettingsReq = serde_json::from_value(json!({ "disclaimerAck": 1001 })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "disclaimerAck" }));
    }

    #[test]
    fn wire_enums_map_to_the_stored_numbers() {
        use umay_vault::local as l;
        assert_eq!(serde_json::to_value(LanguageWire::Tr).unwrap(), json!("tr"));
        assert_eq!(serde_json::to_value(LanguageWire::En).unwrap(), json!("en"));
        for n in 0..=2 {
            let l = l::LanguagePref::from_u8(n).unwrap();
            assert_eq!(l::LanguagePref::from(LanguageWire::from(l)), l);
        }
        for n in 0..=5 {
            let c = l::VaultColor::from_u8(n).unwrap();
            assert_eq!(l::VaultColor::from(VaultColorWire::from(c)), c);
        }
        for n in 0..=7 {
            let i = l::VaultIcon::from_u8(n).unwrap();
            assert_eq!(l::VaultIcon::from(VaultIconWire::from(i)), i);
        }
        assert_eq!(serde_json::to_value(VaultIconWire::Wing).unwrap(), json!("wing"));
        let r: VaultLookReq = serde_json::from_value(json!({ "vault": ID, "color": "clay", "icon": "leaf" })).unwrap();
        assert_eq!((r.color, r.icon), (VaultColorWire::Clay, VaultIconWire::Leaf));
        assert!(serde_json::from_value::<VaultLookReq>(json!({ "vault": ID, "color": "clay" })).is_err());
        assert!(serde_json::from_value::<VaultLookReq>(json!({ "vault": ID, "color": "x", "icon": "leaf" })).is_err());
    }

    #[test]
    fn password_requests_validate_and_redact() {
        let r: PasswordReq = serde_json::from_value(json!({ "vaultId": ID, "password": "PW-SECRET" })).unwrap();
        assert!(r.validate().is_ok());
        assert!(!format!("{r:?}").contains("PW-SECRET"));
        let r: PasswordReq = serde_json::from_value(json!({ "vaultId": ID, "password": "" })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "password" }));
        assert!(serde_json::from_value::<PasswordReq>(json!({ "vaultId": ID, "password": "x", "y": 1 })).is_err());
        let r: ChangePasswordReq =
            serde_json::from_value(json!({ "vaultId": ID, "current": "CUR-SECRET", "new": "NEW-SECRET" })).unwrap();
        assert!(r.validate().is_ok());
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("CUR-SECRET") && !dbg.contains("NEW-SECRET"), "{dbg}");
        let long = "x".repeat(MAX_PASSWORD_BYTES + 1);
        let r: ChangePasswordReq =
            serde_json::from_value(json!({ "vaultId": ID, "current": "x", "new": long })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "new" }));
        let r: ChangePasswordReq = serde_json::from_value(json!({ "vaultId": ID, "current": "", "new": "x" })).unwrap();
        assert_eq!(r.validate(), Err(CmdError::InvalidArgument { field: "current" }));
        assert!(
            serde_json::from_value::<ChangePasswordReq>(
                json!({ "vaultId": ID, "current": "x", "new": "y", "confirm": "y" })
            )
            .is_err()
        );
    }

    #[test]
    fn onboarding_request_shapes() {
        let c: CreateVaultReq =
            serde_json::from_value(json!({ "name": "Personal", "password": "pw", "allowFileStore": true })).unwrap();
        assert_eq!(c.name, "Personal");
        assert_eq!(c.password.as_str(), "pw");
        assert!(c.allow_file_store);
        c.validate().unwrap();
        let e: EnrollReq =
            serde_json::from_value(json!({ "secretKey": "U1-x", "password": "pw", "allowFileStore": false })).unwrap();
        assert_eq!(e.secret_key.as_str(), "U1-x");
        e.validate().unwrap();
        let a: AddVaultReq = serde_json::from_value(json!({ "password": "pw" })).unwrap();
        a.validate().unwrap();
        for v in [
            json!({ "name": "P", "password": "pw" }),
            json!({ "name": "P", "password": "pw", "allowFileStore": false, "path": "/x" }),
            json!({ "name": "P", "password": "pw", "allow_file_store": false }),
        ] {
            assert!(serde_json::from_value::<CreateVaultReq>(v).is_err());
        }
        assert!(serde_json::from_value::<EnrollReq>(json!({ "secretKey": "k", "password": "pw" })).is_err());
        assert!(serde_json::from_value::<AddVaultReq>(json!({ "password": "pw", "vaultId": ID })).is_err());
    }

    #[test]
    fn onboarding_request_bounds() {
        let create = |name: &str, pw: &str| CreateVaultReq {
            name: name.to_owned(),
            password: Zeroizing::new(pw.to_owned()),
            allow_file_store: false,
        };
        assert!(create(&"ş".repeat(64), "pw").validate().is_ok());
        for bad in [String::new(), "ş".repeat(65), "  ".into(), "a\tb".into()] {
            assert_eq!(create(&bad, "pw").validate(), Err(CmdError::InvalidArgument { field: "name" }));
        }
        assert_eq!(create("P", "").validate(), Err(CmdError::InvalidArgument { field: "password" }));
        assert!(create("P", &"p".repeat(1024)).validate().is_ok());
        assert_eq!(create("P", &"p".repeat(1025)).validate(), Err(CmdError::InvalidArgument { field: "password" }));
        let enroll = |k: &str| EnrollReq {
            secret_key: Zeroizing::new(k.to_owned()),
            password: Zeroizing::new("pw".into()),
            allow_file_store: false,
        };
        assert!(enroll(&"k".repeat(1024)).validate().is_ok());
        for bad in ["", &"k".repeat(1025)] {
            assert_eq!(enroll(bad).validate(), Err(CmdError::InvalidArgument { field: "secretKey" }));
        }
    }

    #[test]
    fn onboarding_result_shapes() {
        assert_eq!(
            serde_json::to_value(SecretStoreDto { platform: true, file_store: false }).unwrap(),
            json!({ "platform": true, "fileStore": false })
        );
        let kit = KitDto {
            handle: ID.into(),
            created_at: 1_700_000_000,
            secret_key: Zeroizing::new("U1-SECRET".into()),
            qr_svg_data_url: Zeroizing::new("data:image/svg+xml,%3Csvg".into()),
        };
        let dbg = format!("{kit:?}");
        assert!(!dbg.contains("U1-SECRET") && !dbg.contains("data:image"), "{dbg}");
        let created = CreatedDto { vault_id: ID.into(), kit: Some(kit), notices: vec![NoticeDto::Divergence] };
        assert!(!format!("{created:?}").contains("U1-SECRET"));
        assert_eq!(
            serde_json::to_value(&created).unwrap(),
            json!({
                "vaultId": ID,
                "kit": {
                    "handle": ID,
                    "createdAt": 1_700_000_000,
                    "secretKey": "U1-SECRET",
                    "qrSvgDataUrl": "data:image/svg+xml,%3Csvg",
                },
                "notices": [{ "code": "Divergence" }],
            })
        );
        let none = CreatedDto { vault_id: ID.into(), kit: None, notices: vec![] };
        assert_eq!(serde_json::to_value(&none).unwrap(), json!({ "vaultId": ID, "kit": null, "notices": [] }));
        let opened = OpenedDto { vault_id: ID.into(), updated: true, notices: vec![] };
        assert_eq!(serde_json::to_value(&opened).unwrap(), json!({ "vaultId": ID, "updated": true, "notices": [] }));
    }

    #[test]
    fn import_format_names_round_trip() {
        assert_eq!(parse_source_format("auto"), Ok(None));
        for name in [
            "umay_backup",
            "bitwarden_json",
            "bitwarden_csv",
            "chrome_csv",
            "firefox_csv",
            "keepass_xml",
            "keepassxc_csv",
        ] {
            assert_eq!(source_format_name(parse_source_format(name).unwrap().unwrap()), name);
        }
        for bad in ["", "Auto", "bitwarden", "chrome", "kdbx", "umay_backup "] {
            assert_eq!(parse_source_format(bad), Err(CmdError::InvalidArgument { field: "format" }), "{bad}");
        }
    }

    #[test]
    fn import_request_shapes() {
        let p: PreviewReq = serde_json::from_value(json!({ "format": "auto" })).unwrap();
        assert_eq!(p.validate(), Ok(None));
        for v in [json!({}), json!({ "format": "auto", "path": "/x" })] {
            assert!(serde_json::from_value::<PreviewReq>(v).is_err());
        }
        let r: ImportReq = serde_json::from_value(json!({
            "vaultId": ID, "format": "chrome_csv", "tag": " web ", "password": "PW-SECRET", "backupPassword": null,
        }))
        .unwrap();
        let args = r.validate().unwrap();
        assert_eq!(args.format, SourceFormat::File(Format::ChromeCsv));
        assert_eq!(args.tag.as_deref(), Some("web"));
        assert!(r.backup_password.is_none());
        let r: ImportReq = serde_json::from_value(
            json!({ "vaultId": ID, "format": "umay_backup", "password": "PW-SECRET", "backupPassword": "BK-SECRET" }),
        )
        .unwrap();
        assert_eq!(r.validate().unwrap().tag, None);
        assert_eq!(r.backup_password.as_deref().map(String::as_str), Some("BK-SECRET"));
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("PW-SECRET") && !dbg.contains("BK-SECRET"), "{dbg}");
        for v in [
            json!({ "vaultId": ID, "format": "auto" }),
            json!({ "vaultId": ID, "format": "auto", "password": "pw", "path": "/x" }),
            json!({ "vault_id": ID, "format": "auto", "password": "pw" }),
        ] {
            assert!(serde_json::from_value::<ImportReq>(v).is_err());
        }
    }

    #[test]
    fn import_request_bounds() {
        let req = |format: &str, tag: Option<&str>, pw: &str, backup: Option<&str>| ImportReq {
            vault_id: ID.into(),
            format: format.into(),
            tag: tag.map(str::to_owned),
            password: Zeroizing::new(pw.into()),
            backup_password: backup.map(|b| Zeroizing::new(b.to_owned())),
        };
        assert_eq!(req("auto", None, "pw", None).validate(), Err(CmdError::InvalidArgument { field: "format" }));
        assert_eq!(req("x", None, "pw", None).validate(), Err(CmdError::InvalidArgument { field: "format" }));
        assert_eq!(req("chrome_csv", None, "", None).validate(), Err(CmdError::InvalidArgument { field: "password" }));
        let long = "p".repeat(MAX_PASSWORD_BYTES + 1);
        assert_eq!(
            req("umay_backup", None, "pw", Some(&long)).validate(),
            Err(CmdError::InvalidArgument { field: "backupPassword" })
        );
        assert_eq!(
            req("umay_backup", None, "pw", Some("")).validate(),
            Err(CmdError::InvalidArgument { field: "backupPassword" })
        );
        assert!(req("chrome_csv", Some(&"ş".repeat(64)), "pw", None).validate().is_ok());
        for bad in [String::new(), " \t ".into(), "a\nb".into(), "x".repeat(MAX_TAG_BYTES + 1)] {
            assert_eq!(
                req("chrome_csv", Some(&bad), "pw", None).validate(),
                Err(CmdError::InvalidValue { field: "tag" }),
                "{bad:?}"
            );
        }
        let mut bad_id = req("chrome_csv", None, "pw", None);
        bad_id.vault_id = "nope".into();
        assert_eq!(bad_id.validate(), Err(CmdError::InvalidArgument { field: "vaultId" }));
    }

    #[test]
    fn import_result_shapes() {
        let counts = KindCountsDto { login: 3, note: 1, card: 0, identity: 2, totp: 1 };
        let preview = PreviewDto {
            display: "/home/a/export.csv".into(),
            format: "bitwarden_csv".into(),
            backup: false,
            counts: Some(counts),
            warnings: vec![WarningDto {
                code: "in_bitwarden_trash".into(),
                row: None,
                item: Some(2),
                title: Some("X".into()),
                count: None,
                field: None,
                detail: None,
            }],
            more_warnings: 4,
        };
        assert_eq!(
            serde_json::to_value(&preview).unwrap(),
            json!({
                "display": "/home/a/export.csv",
                "format": "bitwarden_csv",
                "backup": false,
                "counts": { "login": 3, "note": 1, "card": 0, "identity": 2, "totp": 1 },
                "warnings": [{
                    "code": "in_bitwarden_trash", "row": null, "item": 2, "title": "X",
                    "count": null, "field": null, "detail": null,
                }],
                "moreWarnings": 4,
            })
        );
        let backup = PreviewDto { counts: None, backup: true, warnings: vec![], more_warnings: 0, ..preview };
        assert_eq!(serde_json::to_value(&backup).unwrap()["counts"], serde_json::Value::Null);
        let imported = ImportedDto {
            added: 5,
            duplicates: 2,
            warnings: 1,
            plaintext_source: true,
            display: "/home/a/export.csv".into(),
            notices: vec![NoticeDto::Divergence],
        };
        assert_eq!(
            serde_json::to_value(&imported).unwrap(),
            json!({
                "added": 5,
                "duplicates": 2,
                "warnings": 1,
                "plaintextSource": true,
                "display": "/home/a/export.csv",
                "notices": [{ "code": "Divergence" }],
            })
        );
        let kc = umay_app::transfer::KindCounts { login: 1, note: 2, card: 3, identity: 4, totp: 5 };
        assert_eq!(KindCountsDto::from(kc), KindCountsDto { login: 1, note: 2, card: 3, identity: 4, totp: 5 });
    }

    #[test]
    fn export_kinds_and_default_names() {
        assert_eq!(parse_export_kind("backup"), Ok(ExportKind::Backup));
        assert_eq!(parse_export_kind("bitwarden_json"), Ok(ExportKind::Plain(PlainKind::BitwardenJson)));
        assert_eq!(parse_export_kind("bitwarden_csv"), Ok(ExportKind::Plain(PlainKind::BitwardenCsv)));
        for bad in ["", "Backup", "umay_backup", "chrome_csv", "csv"] {
            assert_eq!(parse_export_kind(bad), Err(CmdError::InvalidArgument { field: "kind" }), "{bad}");
        }
        let req = |name: &str| PickExportReq { title: "t".into(), name: name.into(), kind: "backup".into() };
        let date = "2026-12-03";
        assert_eq!(req("Personal").default_file_name(ExportKind::Backup, date), "Personal backup 2026-12-03.umay");
        assert_eq!(
            req(" a/b\\c:d*e?f\"g<h>i|j\u{1}k ").default_file_name(ExportKind::Plain(PlainKind::BitwardenJson), date),
            "a-b-c-d-e-f-g-h-i-j-k export.json"
        );
        assert_eq!(req("İş").default_file_name(ExportKind::Plain(PlainKind::BitwardenCsv), date), "İş export.csv");
        assert_eq!(req("ok").validate(), Ok(ExportKind::Backup));
        assert_eq!(req(&"ş".repeat(MAX_VAULT_NAME_CHARS)).validate(), Ok(ExportKind::Backup));
        for bad in [String::new(), "  ".into(), "x".repeat(MAX_VAULT_NAME_CHARS + 1)] {
            assert_eq!(req(&bad).validate(), Err(CmdError::InvalidArgument { field: "name" }), "{bad:?}");
        }
        let mut long_title = req("ok");
        long_title.title = "t".repeat(MAX_PICK_TITLE_BYTES + 1);
        assert_eq!(long_title.validate(), Err(CmdError::InvalidArgument { field: "title" }));
        long_title.title = String::new();
        assert_eq!(long_title.validate(), Err(CmdError::InvalidArgument { field: "title" }));
    }

    #[test]
    fn export_request_shapes() {
        let p: PickExportReq =
            serde_json::from_value(json!({ "title": "Save", "name": "Personal", "kind": "bitwarden_csv" })).unwrap();
        assert_eq!(p.validate(), Ok(ExportKind::Plain(PlainKind::BitwardenCsv)));
        for v in [
            json!({ "title": "Save", "name": "Personal" }),
            json!({ "title": "Save", "kind": "backup" }),
            json!({ "title": "Save", "name": "P", "kind": "backup", "path": "/x" }),
        ] {
            assert!(serde_json::from_value::<PickExportReq>(v).is_err());
        }
        let b: ExportBackupReq =
            serde_json::from_value(json!({ "vaultId": ID, "password": "PW-SECRET", "backupPassword": "BK-SECRET" }))
                .unwrap();
        assert_eq!(b.validate(), Ok(parse_vault_id(ID).unwrap()));
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("PW-SECRET") && !dbg.contains("BK-SECRET"), "{dbg}");
        let e: ExportPlainReq = serde_json::from_value(
            json!({ "vaultId": ID, "kind": "bitwarden_json", "password": "PW-SECRET", "confirmed": true }),
        )
        .unwrap();
        assert_eq!(e.validate(), Ok((parse_vault_id(ID).unwrap(), PlainKind::BitwardenJson)));
        let dbg = format!("{e:?}");
        assert!(!dbg.contains("PW-SECRET"), "{dbg}");
        for v in [
            json!({ "vaultId": ID, "password": "pw" }),
            json!({ "vaultId": ID, "password": "pw", "backupPassword": "b", "path": "/x" }),
            json!({ "vault_id": ID, "password": "pw", "backupPassword": "b" }),
        ] {
            assert!(serde_json::from_value::<ExportBackupReq>(v).is_err());
        }
        for v in [
            json!({ "vaultId": ID, "kind": "bitwarden_csv", "password": "pw" }),
            json!({ "vaultId": ID, "kind": "bitwarden_csv", "password": "pw", "confirmed": "true" }),
            json!({ "vaultId": ID, "kind": "bitwarden_csv", "password": "pw", "confirmed": true, "path": "/x" }),
        ] {
            assert!(serde_json::from_value::<ExportPlainReq>(v).is_err());
        }
    }

    #[test]
    fn export_request_bounds() {
        let backup = |id: &str, pw: &str, bpw: &str| ExportBackupReq {
            vault_id: id.into(),
            password: Zeroizing::new(pw.into()),
            backup_password: Zeroizing::new(bpw.into()),
        };
        let long = "p".repeat(MAX_PASSWORD_BYTES + 1);
        assert_eq!(backup("nope", "pw", "b").validate(), Err(CmdError::InvalidArgument { field: "vaultId" }));
        assert_eq!(backup(ID, "", "b").validate(), Err(CmdError::InvalidArgument { field: "password" }));
        assert_eq!(backup(ID, &long, "b").validate(), Err(CmdError::InvalidArgument { field: "password" }));
        assert_eq!(backup(ID, "pw", "").validate(), Err(CmdError::InvalidArgument { field: "backupPassword" }));
        assert_eq!(backup(ID, "pw", &long).validate(), Err(CmdError::InvalidArgument { field: "backupPassword" }));
        let plain = |kind: &str, pw: &str, confirmed: bool| ExportPlainReq {
            vault_id: ID.into(),
            kind: kind.into(),
            password: Zeroizing::new(pw.into()),
            confirmed,
        };
        assert_eq!(
            plain("bitwarden_csv", "pw", false).validate(),
            Err(CmdError::InvalidArgument { field: "confirmed" })
        );
        assert_eq!(plain("backup", "pw", true).validate(), Err(CmdError::InvalidArgument { field: "kind" }));
        assert_eq!(plain("x", "pw", true).validate(), Err(CmdError::InvalidArgument { field: "kind" }));
        assert_eq!(plain("bitwarden_csv", "", true).validate(), Err(CmdError::InvalidArgument { field: "password" }));
        let mut bad_id = plain("bitwarden_csv", "pw", true);
        bad_id.vault_id = "nope".into();
        assert_eq!(bad_id.validate(), Err(CmdError::InvalidArgument { field: "vaultId" }));
    }

    #[test]
    fn export_result_shapes() {
        let exported = ExportedDto { display: "/home/a/b.umay".into(), items: 7, notices: vec![NoticeDto::Divergence] };
        assert_eq!(
            serde_json::to_value(&exported).unwrap(),
            json!({ "display": "/home/a/b.umay", "items": 7, "notices": [{ "code": "Divergence" }] })
        );
        let plain = PlainExportedDto {
            display: "/home/a/e.csv".into(),
            warnings: vec![WarningDto::from(&umay_import::Warning {
                at: None,
                kind: umay_import::WarningKind::TrashNotExported { count: 1 },
            })],
            more_warnings: 2,
            formula_like_cells: 3,
            notices: vec![],
        };
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            json!({
                "display": "/home/a/e.csv",
                "warnings": [{
                    "code": "trash_not_exported", "row": null, "item": null, "title": null,
                    "count": 1, "field": null, "detail": null,
                }],
                "moreWarnings": 2,
                "formulaLikeCells": 3,
                "notices": [],
            })
        );
        assert_eq!(count_u32(5), 5);
        assert_eq!(count_u32(usize::MAX), u32::MAX);
    }

    #[test]
    fn onboarding_requests_debug_hides_secrets() {
        let e: EnrollReq = serde_json::from_value(
            json!({ "secretKey": "U1-KEY-SECRET", "password": "pw-secret", "allowFileStore": true }),
        )
        .unwrap();
        let c: CreateVaultReq =
            serde_json::from_value(json!({ "name": "P", "password": "pw-secret", "allowFileStore": true })).unwrap();
        let a: AddVaultReq = serde_json::from_value(json!({ "password": "pw-secret" })).unwrap();
        for dbg in [format!("{e:?}"), format!("{c:?}"), format!("{a:?}")] {
            assert!(!dbg.contains("KEY-SECRET") && !dbg.contains("pw-secret"), "{dbg}");
        }
    }
}
