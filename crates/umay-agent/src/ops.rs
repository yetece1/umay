//! Vault operations behind every agent request. The CLI's direct mode calls
//! the same functions, so both modes select, list, write and audit alike.
//!
//! Nothing here returns more than one item's secrets: summaries and audit
//! entries carry titles and metadata only.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use umay_vault::VaultError;
use umay_vault::local::hex;
use umay_vault::model::{
    IdentityField, Item, ItemData, ItemId, ItemKind, ItemState, KindBody, Login, SecretText, TotpAlgorithm, TotpParams,
};
use umay_vault::session::{OpenVault, SessionError};
use zeroize::Zeroizing;

use crate::proto::{AuditEntry, CopyField, ExtMatch, Summary, VaultInfo, WriteOp, WriteResult};
use crate::urlmatch::{PageUrl, match_login};

/// At most this many matches are listed for an ambiguous selector.
pub const MAX_AMBIGUOUS: usize = 10;
/// A password scoring below this (0..=4) is reported as weak.
pub const WEAK_BELOW: u8 = 3;

/// Why an operation failed. Carries no secrets; `Debug` and `Display` leave
/// out the titles of [`OpsError::Ambiguous`] (encrypted metadata).
pub enum OpsError {
    /// No such item.
    NotFound,
    /// Several items match; `(id, title)`, at most [`MAX_AMBIGUOUS`].
    Ambiguous(Vec<(ItemId, Zeroizing<String>)>),
    /// The item changed since the client read it.
    Conflict,
    /// Opening, refreshing or saving the vault failed.
    Session(SessionError),
    /// The vault refused the change.
    Vault(VaultError),
}

impl fmt::Display for OpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("no such item"),
            Self::Ambiguous(l) => write!(f, "{} items match", l.len()),
            Self::Conflict => f.write_str("the item was changed meanwhile; run the command again"),
            Self::Session(e) => write!(f, "{e}"),
            Self::Vault(e) => write!(f, "{e}"),
        }
    }
}

impl fmt::Debug for OpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("NotFound"),
            Self::Ambiguous(l) => write!(f, "Ambiguous(len={})", l.len()),
            Self::Conflict => f.write_str("Conflict"),
            Self::Session(e) => f.debug_tuple("Session").field(e).finish(),
            Self::Vault(e) => f.debug_tuple("Vault").field(e).finish(),
        }
    }
}

impl std::error::Error for OpsError {}

impl From<SessionError> for OpsError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

impl From<VaultError> for OpsError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::ItemNotFound | VaultError::ItemDeleted => Self::NotFound,
            other => Self::Vault(other),
        }
    }
}

fn title(item: &Item) -> &str {
    item.data.title.as_ref().map_or("(untitled)", SecretText::expose)
}

/// `•••• 1234` for a card number.
#[must_use]
pub fn last4(n: &str) -> String {
    let digits: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
    let tail: String = digits.iter().skip(digits.len().saturating_sub(4)).collect();
    format!("•••• {tail}")
}

/// Built in place in a zeroizing buffer of the final size (no reallocation
/// leaves a copy behind).
fn subtitle(item: &Item) -> Zeroizing<String> {
    let joined = |parts: &[&str]| {
        let parts: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
        let mut out = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len() + 2).sum()));
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(p);
        }
        out
    };
    match &item.data.body {
        Some(KindBody::Login(l)) => joined(&[
            l.username.as_ref().map(SecretText::expose).unwrap_or_default(),
            l.urls.first().map(|u| u.url.expose()).unwrap_or_default(),
        ]),
        Some(KindBody::Card(c)) => Zeroizing::new(c.number.as_ref().map(|n| last4(n.expose())).unwrap_or_default()),
        Some(KindBody::Identity(i)) => {
            joined(&[i.get(IdentityField::FullName).or(i.get(IdentityField::Email)).map_or("", SecretText::expose)])
        }
        _ => Zeroizing::new(String::new()),
    }
}

fn summary(id: ItemId, i: &Item) -> Summary {
    Summary {
        id,
        kind: i.kind,
        state: i.state,
        title: Zeroizing::new(title(i).to_owned()),
        subtitle: subtitle(i),
        favourite: i.data.favourite == Some(true),
    }
}

/// Lowercase characters of `s`, compared without allocating a lowercase copy.
fn folded(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().flat_map(char::to_lowercase)
}

fn sorted(mut list: Vec<Summary>) -> Vec<Summary> {
    list.sort_by(|a, b| folded(&a.title).cmp(folded(&b.title)));
    list
}

/// Vault settings and metadata the CLI needs.
#[must_use]
pub fn info(s: &OpenVault) -> VaultInfo {
    let v = &s.vault;
    let settings = &v.manifest().meta.settings;
    VaultInfo {
        clipboard_clear_secs: settings.clipboard_clear_secs(),
        latest_change: v.items().map(|(_, i)| i.modified_at).fold(v.manifest().written_at, i64::max),
        alias: s.known.alias.clone(),
        autolock_setting: settings.autolock_desktop_secs,
        clipboard_setting: settings.clipboard_clear_secs,
    }
}

/// Items in `state` (optionally of one kind), sorted by title.
#[must_use]
pub fn list(s: &OpenVault, state: ItemState, kind: Option<ItemKind>) -> Vec<Summary> {
    sorted(
        s.vault
            .items()
            .filter(|(_, i)| i.state == state && kind.is_none_or(|k| i.kind == k))
            .map(|(id, i)| summary(id, i))
            .collect(),
    )
}

/// Active items matching `query` (title, tags, username, URLs), sorted by title.
#[must_use]
pub fn search(s: &OpenVault, query: &str) -> Vec<Summary> {
    sorted(s.vault.search(query).into_iter().filter_map(|id| s.vault.get(id).map(|i| summary(id, i))).collect())
}

/// One item by hex id prefix (at least 4 characters) or by exact title
/// (case-insensitive). Trashed items count only with `include_trash`.
///
/// # Errors
/// [`OpsError::NotFound`], [`OpsError::Ambiguous`].
pub fn resolve(s: &OpenVault, selector: &str, include_trash: bool) -> Result<ItemId, OpsError> {
    let candidates = || {
        s.vault
            .items()
            .filter(move |(_, i)| i.state == ItemState::Active || (include_trash && i.state == ItemState::Trashed))
    };
    let mut hits: Vec<(ItemId, &Item)> = Vec::new();
    if selector.len() >= 4 && selector.bytes().all(|b| b.is_ascii_hexdigit()) {
        let lower = selector.to_ascii_lowercase();
        hits = candidates().filter(|(id, _)| hex(&id.0).starts_with(&lower)).collect();
    }
    if hits.is_empty() {
        hits = candidates().filter(|(_, i)| folded(title(i)).eq(folded(selector))).collect();
    }
    match hits.as_slice() {
        [(id, _)] => Ok(*id),
        [] => Err(OpsError::NotFound),
        many => Err(OpsError::Ambiguous(
            many.iter().take(MAX_AMBIGUOUS).map(|(id, i)| (*id, Zeroizing::new(title(i).to_owned()))).collect(),
        )),
    }
}

/// One item with its secrets, and its revision for a later update.
///
/// # Errors
/// [`OpsError::NotFound`] (also for tombstones).
pub fn get(s: &OpenVault, id: ItemId) -> Result<(Item, u64), OpsError> {
    match (s.vault.get(id), s.vault.revision(id)) {
        (Some(i), Some(rev)) if i.state != ItemState::Tombstone => Ok((i.clone(), rev)),
        _ => Err(OpsError::NotFound),
    }
}

fn field(s: Option<&SecretText>) -> &[u8] {
    s.map_or(&[], |s| s.expose().as_bytes())
}

/// What makes two items "the same" for duplicate detection, hashed so the
/// set of known items holds no extra plaintext copies. The fields are hashed
/// in place (each with a length prefix), so no plaintext is copied.
#[must_use]
pub fn fingerprint(kind: ItemKind, d: &ItemData) -> [u8; 32] {
    let mut fields: Vec<&[u8]> = vec![field(d.title.as_ref())];
    match &d.body {
        Some(KindBody::Login(l)) => fields.extend([
            field(l.username.as_ref()),
            field(l.password.as_ref()),
            l.urls.first().map_or(&[][..], |u| u.url.expose().as_bytes()),
        ]),
        Some(KindBody::Note(n)) => fields.push(n.body.expose().as_bytes()),
        Some(KindBody::Card(c)) => fields.push(field(c.number.as_ref())),
        Some(KindBody::Identity(i)) => fields.extend(i.fields.iter().map(|x| field(x.as_ref()))),
        Some(KindBody::Totp(x)) => fields.push(x.params.secret.expose()),
        None => {}
    }
    let kind_code = kind.code().to_le_bytes();
    let lens: Vec<[u8; 8]> = fields.iter().map(|f| (f.len() as u64).to_le_bytes()).collect();
    let mut parts: Vec<&[u8]> = vec![&kind_code];
    for (len, f) in lens.iter().zip(&fields) {
        parts.push(len);
        parts.push(f);
    }
    umay_crypto::hash::labeled_sha256(b"umay/cli/import-fingerprint/v2", &parts)
}

fn existing_fingerprints(s: &OpenVault) -> BTreeSet<[u8; 32]> {
    s.vault
        .items()
        .filter(|(_, i)| i.state != ItemState::Tombstone)
        .map(|(_, i)| fingerprint(i.kind, &i.data))
        .collect()
}

/// For `import --dry-run`: how many of `items` are new and how many are
/// already in the vault (or repeated in `items`).
#[must_use]
pub fn count_new(s: &OpenVault, items: &[(ItemKind, ItemData)]) -> (usize, usize) {
    let mut seen = existing_fingerprints(s);
    let added = items.iter().filter(|(k, d)| seen.insert(fingerprint(*k, d))).count();
    (added, items.len() - added)
}

/// Applies `ops` in order and saves once. All or nothing: if any op fails,
/// unsaved in-memory changes are discarded by re-reading the file and
/// nothing is written.
///
/// # Errors
/// [`OpsError`]; [`OpsError::Session`] from the discard step means the
/// session can no longer be trusted and must be locked. A vault refusal
/// found while saving (e.g. an item too large) is [`OpsError::Vault`],
/// returned after the discard step succeeded.
pub fn write(s: &mut OpenVault, state_dir: &Path, ops: Vec<WriteOp>, now: i64) -> Result<WriteResult, OpsError> {
    let saved = match apply(s, ops, now) {
        // Nothing changed (every create was a duplicate): no new revision.
        Ok((r, false)) => return Ok(r),
        Ok((mut r, true)) => s.save(state_dir, now).map(|n| {
            r.notices.extend(n.0.iter().cloned());
            r
        }),
        Err(e) => {
            s.reload(state_dir, now)?;
            return Err(e);
        }
    };
    saved.or_else(|e| {
        // The save failed: drop the applied changes so a later write cannot
        // persist them.
        s.reload(state_dir, now)?;
        // The session is consistent again. A vault refusal found while
        // sealing (an item or the vault too large) is a refusal of this
        // write, like the same error from `apply`, not a broken session.
        Err(match e {
            SessionError::Vault(v) => OpsError::Vault(v),
            e => e.into(),
        })
    })
}

/// Applies the ops in memory; the flag says whether anything changed.
fn apply(s: &mut OpenVault, ops: Vec<WriteOp>, now: i64) -> Result<(WriteResult, bool), OpsError> {
    let mut changed = false;
    let ctx = s.write_ctx(now);
    let mut r = WriteResult { ids: Vec::new(), skipped_duplicates: 0, notices: Vec::new() };
    let mut seen: Option<BTreeSet<[u8; 32]>> = None;
    for op in ops {
        match op {
            WriteOp::Create { kind, data, skip_duplicate } => {
                if skip_duplicate {
                    let set = seen.get_or_insert_with(|| existing_fingerprints(s));
                    if !set.insert(fingerprint(kind, &data)) {
                        r.skipped_duplicates = r.skipped_duplicates.saturating_add(1);
                        continue;
                    }
                }
                r.ids.push(s.vault.create_item(kind, data, ctx)?);
                changed = true;
            }
            WriteOp::Update { id, base_revision, kind, data } => {
                let (current, rev) = get(s, id)?;
                if rev != base_revision {
                    return Err(OpsError::Conflict);
                }
                if current.kind != kind {
                    return Err(OpsError::Vault(VaultError::InvalidItem(umay_vault::model::ModelError("kind"))));
                }
                s.vault.update_item(id, data, ctx)?;
                changed = true;
            }
            WriteOp::Trash { id } => {
                s.vault.trash_item(id, ctx)?;
                changed = true;
            }
            WriteOp::Restore { id } => {
                s.vault.restore_item(id, ctx)?;
                changed = true;
            }
            WriteOp::Delete { id } => {
                s.vault.delete_item(id, ctx)?;
                changed = true;
            }
        }
    }
    Ok((r, changed))
}

/// Every active login with a password: weak score (when below
/// [`WEAK_BELOW`]) and how many logins share its password.
#[must_use]
pub fn audit(s: &OpenVault) -> Vec<AuditEntry> {
    let entries: Vec<(ItemId, &Item, &SecretText)> = s
        .vault
        .items()
        .filter(|(_, i)| i.state == ItemState::Active)
        .filter_map(|(id, i)| match &i.data.body {
            Some(KindBody::Login(l)) => l.password.as_ref().filter(|p| !p.expose().is_empty()).map(|p| (id, i, p)),
            _ => None,
        })
        .collect();
    let hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|(_, _, p)| umay_crypto::hash::labeled_sha256(b"umay/cli/audit-reuse", &[p.expose().as_bytes()]))
        .collect();
    let mut groups: BTreeMap<[u8; 32], u32> = BTreeMap::new();
    for h in &hashes {
        *groups.entry(*h).or_default() += 1;
    }
    entries
        .iter()
        .zip(&hashes)
        .map(|((id, i, p), h)| {
            let username = match &i.data.body {
                Some(KindBody::Login(l)) => l.username.as_ref().map(SecretText::expose),
                _ => None,
            };
            let hints: Vec<&str> = username.into_iter().chain([title(i)]).collect();
            let weak_score = umay_gen::estimate(p.expose(), &hints).map(|st| st.score).filter(|sc| *sc < WEAK_BELOW);
            AuditEntry {
                id: *id,
                title: Zeroizing::new(title(i).to_owned()),
                weak_score,
                reused_in: groups.get(h).copied().unwrap_or(1),
            }
        })
        .collect()
}

// --- Browser extension ---
//
// The extension names an item and the page it is on; the agent checks the
// item against that page again for every fill or copy, so a compromised
// extension cannot read a login by id for a page it does not belong to.
// Every refusal is `NotFound`: the extension learns nothing about why.

/// The login body of an active login item.
fn active_login(item: &Item) -> Option<&Login> {
    match &item.data.body {
        Some(KindBody::Login(l)) if item.state == ItemState::Active => Some(l),
        _ => None,
    }
}

/// The active login `id` if it matches `page`; a scheme downgrade only with
/// `allow_http`.
fn login_for_page<'a>(s: &'a OpenVault, id: ItemId, page: &PageUrl, allow_http: bool) -> Result<&'a Login, OpsError> {
    let login = s.vault.get(id).and_then(active_login).ok_or(OpsError::NotFound)?;
    match match_login(page, &login.urls) {
        Some(m) if allow_http || !m.downgrade => Ok(login),
        _ => Err(OpsError::NotFound),
    }
}

fn copied(t: Option<&SecretText>) -> Option<Zeroizing<String>> {
    t.map(|t| Zeroizing::new(t.expose().to_owned()))
}

/// Sorts extension matches: strongest first, then by title (case-insensitive).
pub fn sort_matches(list: &mut [ExtMatch]) {
    list.sort_by(|a, b| b.strength.cmp(&a.strength).then_with(|| folded(&a.title).cmp(folded(&b.title))));
}

/// Active logins of this vault matching `page`, sorted by [`sort_matches`].
/// Titles and user names only, never a password.
#[must_use]
pub fn ext_matches(s: &OpenVault, vault_name: &str, page: &PageUrl) -> Vec<ExtMatch> {
    let vault_id = s.vault.vault_id();
    let mut list: Vec<ExtMatch> = s
        .vault
        .items()
        .filter_map(|(id, i)| {
            let login = active_login(i)?;
            let m = match_login(page, &login.urls)?;
            Some(ExtMatch {
                vault_id,
                vault_name: vault_name.to_owned(),
                item_id: id,
                title: Zeroizing::new(title(i).to_owned()),
                username: copied(login.username.as_ref()),
                has_totp: login.totp.is_some(),
                strength: m.strength,
                downgrade: m.downgrade,
            })
        })
        .collect();
    sort_matches(&mut list);
    list
}

/// `(user name, password)` of a login, each absent if missing or empty.
pub type Credential = (Option<Zeroizing<String>>, Option<Zeroizing<String>>);

/// User name and password of the active login `id` for a fill on `page`.
///
/// # Errors
/// [`OpsError::NotFound`] when the item is missing, trashed or not a login,
/// when its URLs do not match `page`, or when the match is a scheme
/// downgrade (`https` login, `http` page) without `allow_http`; also when
/// the login has neither a user name nor a password.
pub fn ext_credential(s: &OpenVault, id: ItemId, page: &PageUrl, allow_http: bool) -> Result<Credential, OpsError> {
    let login = login_for_page(s, id, page, allow_http)?;
    let present = |t: Option<&SecretText>| copied(t).filter(|v| !v.is_empty());
    match (present(login.username.as_ref()), present(login.password.as_ref())) {
        (None, None) => Err(OpsError::NotFound),
        both => Ok(both),
    }
}

/// A TOTP code at `unix_now` for stored parameters; `None` if `umay-totp`
/// rejects them (only a vault written by a buggy client).
fn totp_code(p: &TotpParams, unix_now: u64) -> Option<Zeroizing<String>> {
    let algorithm = match p.algorithm.unwrap_or_default() {
        TotpAlgorithm::Sha1 => umay_totp::Algorithm::Sha1,
        TotpAlgorithm::Sha256 => umay_totp::Algorithm::Sha256,
        TotpAlgorithm::Sha512 => umay_totp::Algorithm::Sha512,
    };
    let t = umay_totp::Totp::new(
        p.secret.expose(),
        algorithm,
        p.digits.unwrap_or(umay_totp::DEFAULT_DIGITS),
        p.period.unwrap_or(umay_totp::DEFAULT_PERIOD),
    )
    .ok()?;
    Some(t.generate(unix_now))
}

/// One field of the active login `id` for a copy on `page`, and the vault's
/// clipboard clear delay (seconds).
///
/// # Errors
/// As [`ext_credential`]; also [`OpsError::NotFound`] when the field is
/// missing or empty.
pub fn ext_value(
    s: &OpenVault,
    id: ItemId,
    page: &PageUrl,
    allow_http: bool,
    field: CopyField,
    unix_now: u64,
) -> Result<(Zeroizing<String>, u64), OpsError> {
    let login = login_for_page(s, id, page, allow_http)?;
    let value = match field {
        CopyField::Username => copied(login.username.as_ref()),
        CopyField::Password => copied(login.password.as_ref()),
        CopyField::Totp => login.totp.as_ref().and_then(|p| totp_code(p, unix_now)),
    };
    let value = value.filter(|v| !v.is_empty()).ok_or(OpsError::NotFound)?;
    Ok((value, s.vault.manifest().meta.settings.clipboard_clear_secs()))
}
