//! An open vault: create, open (§8), seal for writing (§9), item operations,
//! credential operations (§11).

use std::collections::BTreeMap;

use umay_crypto::hash::HASH_LEN;
use umay_crypto::{
    CryptoError, ID_LEN, KdfParams, KekInput, MasterPassword, SALT_LEN, SecretKey, StretchedPassword, Subkeys,
    VaultKey, rng,
};
use zeroize::Zeroizing;

use crate::cbor;
use crate::error::{OpenError, VaultError};
use crate::format::{
    self, Container, FORMAT_MINOR, FileKind, Header, KeySlot, MAX_ITEM_CT, MAX_ITEMS, MAX_MANIFEST_CT, RawRecord,
};
use crate::model::{
    DeviceId, Entry, HistoryEntry, Item, ItemData, ItemId, ItemKind, ItemState, KindBody, MAX_ANCESTORS,
    MAX_PASSWORD_HISTORY, Manifest, SecretText, SettingsChange, VaultMeta,
};
use crate::padding;

/// Maximum encoded item body (§7).
pub const MAX_ITEM_BODY: usize = 1 << 20;

/// Who is writing, and when. Time is informational (`THREAT_MODEL.md` §10.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteContext {
    /// This device's id.
    pub device_id: DeviceId,
    /// Current time, unix seconds UTC.
    pub now: i64,
}

/// Credentials for opening a file.
#[derive(Debug, Clone, Copy)]
pub enum Unlock<'a> {
    /// A vault: master password plus every Secret Key this device holds.
    /// Argon2id runs once per slot; each Secret Key is tried in the cheap HKDF step.
    Vault {
        /// Master password.
        password: &'a MasterPassword,
        /// Candidate Secret Keys.
        secret_keys: &'a [SecretKey],
    },
    /// An encrypted backup: password only.
    Backup {
        /// Backup password.
        password: &'a MasterPassword,
    },
}

#[derive(Debug, Clone)]
struct Stored {
    item: Item,
    rev: u64,
    /// The record exactly as on disk, if the item is unchanged since.
    raw: Option<RawRecord>,
}

/// An unlocked vault held in memory.
///
/// Opening is all-or-nothing: a `Vault` only exists if every record
/// authenticated and decoded.
#[derive(Debug)]
#[allow(clippy::struct_field_names)]
pub struct Vault {
    header: Header,
    header_bytes: Vec<u8>,
    header_hash: [u8; HASH_LEN],
    vault_key: VaultKey,
    subkeys: Subkeys,
    manifest: Manifest,
    /// `record_hash` of the manifest record last read or written.
    manifest_record_hash: [u8; HASH_LEN],
    items: BTreeMap<ItemId, Stored>,
    /// SHA-256 of the file bytes last read or written; `None` for a new vault.
    disk_hash: Option<[u8; HASH_LEN]>,
}

/// A sealed vault ready to be written. Apply with [`Vault::commit`] once the
/// bytes are durably on disk.
#[derive(Debug)]
pub struct PendingWrite {
    /// The complete file.
    pub bytes: Vec<u8>,
    manifest: Manifest,
    manifest_record_hash: [u8; HASH_LEN],
    raws: Vec<(ItemId, RawRecord)>,
}

fn random_id() -> Result<[u8; ID_LEN], CryptoError> {
    rng::array()
}

fn seal_body(key: &umay_crypto::AeadKey, body: &[u8], aad: &[u8], max_ct: usize) -> Result<RawRecord, VaultError> {
    let framed = padding::frame(body).ok_or(VaultError::ItemTooLarge)?;
    let sealed = key.seal(&framed, aad)?;
    if sealed.ciphertext.len() > max_ct {
        return Err(VaultError::ItemTooLarge);
    }
    Ok(RawRecord { nonce: sealed.nonce, ciphertext: sealed.ciphertext })
}

fn open_body(
    key: &umay_crypto::AeadKey,
    rec: &RawRecord,
    aad: &[u8],
    what: &'static str,
) -> Result<cbor::Value, OpenError> {
    let pt = key.open(&rec.nonce, &rec.ciphertext, aad).map_err(|_| OpenError::Corrupted(what))?;
    let body = padding::unframe(&pt).ok_or(OpenError::Corrupted("padding"))?;
    cbor::decode(body).map_err(|_| OpenError::Corrupted("cbor"))
}

fn file_hash(bytes: &[u8]) -> [u8; HASH_LEN] {
    umay_crypto::hash::labeled_sha256(b"umay/v1/file-identity", &[bytes])
}

/// Decrypted contents of a container under known subkeys.
struct Decrypted {
    manifest: Manifest,
    manifest_record_hash: [u8; HASH_LEN],
    items: BTreeMap<ItemId, Stored>,
}

/// §8 steps 6–8.
fn decrypt_contents(c: &Container, subkeys: &Subkeys) -> Result<Decrypted, OpenError> {
    let aad = c.header.manifest_aad(&c.header_hash);
    let manifest = Manifest::decode(open_body(&subkeys.manifest, &c.manifest, &aad, "manifest")?)?;
    if manifest.entries.len() != c.items.len() {
        return Err(OpenError::Corrupted("record count"));
    }
    let mut items = BTreeMap::new();
    for (entry, rec) in manifest.entries.iter().zip(&c.items) {
        if rec.hash() != entry.record_hash {
            return Err(OpenError::Corrupted("record hash"));
        }
        let aad = c.header.item_aad(&entry.item_id.0, entry.rev);
        let item = Item::decode(open_body(&subkeys.item, rec, &aad, "item")?)?;
        item.validate()?;
        items.insert(entry.item_id, Stored { item, rev: entry.rev, raw: Some(rec.clone()) });
    }
    Ok(Decrypted { manifest, manifest_record_hash: c.manifest.hash(), items })
}

/// §8 step 5 (password path).
fn unwrap_vault_key(c: &Container, unlock: Unlock<'_>) -> Result<VaultKey, OpenError> {
    let (password, inputs): (&MasterPassword, Vec<KekInput<'_>>) = match unlock {
        Unlock::Vault { password, secret_keys } => {
            if c.header.file_kind != FileKind::Vault {
                return Err(OpenError::WrongFileKind);
            }
            (password, secret_keys.iter().map(KekInput::WithSecretKey).collect())
        }
        Unlock::Backup { password } => {
            if c.header.file_kind != FileKind::Backup {
                return Err(OpenError::WrongFileKind);
            }
            (password, vec![KekInput::PasswordOnly])
        }
    };
    for slot in &c.header.slots {
        let Some(input) = inputs.first() else { break };
        if slot.slot_type != input.slot_type() {
            continue;
        }
        let stretched =
            StretchedPassword::derive(password, &slot.salt, &slot.params, slot.slot_type).map_err(OpenError::Crypto)?;
        let aad = c.header.slot_aad(slot);
        for input in &inputs {
            let kek =
                stretched.kek(*input, &slot.salt, &c.header.vault_id, &slot.slot_id).map_err(OpenError::Crypto)?;
            if let Ok(vk) = kek.unwrap_vault_key(&slot.wrapped, &aad) {
                return Ok(vk);
            }
        }
    }
    Err(OpenError::WrongCredentialsOrCorrupted)
}

fn new_slot(
    header: &Header,
    slot_id: [u8; ID_LEN],
    password: &MasterPassword,
    input: KekInput<'_>,
    params: KdfParams,
    vk: &VaultKey,
) -> Result<KeySlot, VaultError> {
    new_slot_with_salt(header, slot_id, rng::array()?, password, input, params, vk)
}

fn new_slot_with_salt(
    header: &Header,
    slot_id: [u8; ID_LEN],
    salt: [u8; SALT_LEN],
    password: &MasterPassword,
    input: KekInput<'_>,
    params: KdfParams,
    vk: &VaultKey,
) -> Result<KeySlot, VaultError> {
    let slot_type = input.slot_type();
    let stretched = StretchedPassword::derive(password, &salt, &params, slot_type)?;
    let kek = stretched.kek(input, &salt, &header.vault_id, &slot_id)?;
    let mut slot = KeySlot {
        slot_type,
        slot_id,
        params,
        salt,
        wrapped: umay_crypto::WrappedKey { nonce: [0; 24], ciphertext: [0; 48] },
    };
    slot.wrapped = kek.wrap_vault_key(vk, &header.slot_aad(&slot))?;
    Ok(slot)
}

impl Vault {
    /// Creates a new, empty vault (`file_kind = 1`) with one password + Secret Key slot.
    ///
    /// `params` should come from [`umay_crypto::calibrate`].
    ///
    /// # Errors
    /// [`VaultError::Crypto`] for out-of-range parameters or RNG failure.
    pub fn create(
        password: &MasterPassword,
        secret_key: &SecretKey,
        params: KdfParams,
        meta: VaultMeta,
        ctx: WriteContext,
    ) -> Result<Self, VaultError> {
        Self::create_kind(FileKind::Vault, password, KekInput::WithSecretKey(secret_key), params, meta, ctx)
    }

    fn create_kind(
        file_kind: FileKind,
        password: &MasterPassword,
        input: KekInput<'_>,
        params: KdfParams,
        meta: VaultMeta,
        ctx: WriteContext,
    ) -> Result<Self, VaultError> {
        let vault_key = VaultKey::generate()?;
        let mut header =
            Header { format_minor: FORMAT_MINOR, file_kind, key_epoch: 1, vault_id: random_id()?, slots: Vec::new() };
        let slot = new_slot(&header, random_id()?, password, input, params, &vault_key)?;
        header.slots.push(slot);
        let subkeys = vault_key.subkeys(&header.vault_id)?;
        let header_bytes = header.encode();
        let header_hash = format::header_hash(&header_bytes);
        let manifest = Manifest {
            vault_revision: 0,
            written_by: ctx.device_id,
            written_at: ctx.now,
            header_generation: 1,
            meta,
            entries: Vec::new(),
            extra: BTreeMap::new(),
        };
        Ok(Self {
            header,
            header_bytes,
            header_hash,
            vault_key,
            subkeys,
            manifest,
            manifest_record_hash: [0; HASH_LEN],
            items: BTreeMap::new(),
            disk_hash: None,
        })
    }

    /// Test-vector constructor with fixed ids, salt and Vault Key
    /// (`docs/test-vectors/v1`). Only exists with `insecure-test-kdf`, which
    /// cannot be compiled into a release build.
    ///
    /// # Errors
    /// As [`Self::create`].
    #[cfg(feature = "insecure-test-kdf")]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn insecure_create_for_test_vectors(
        password: &MasterPassword,
        secret_key: &SecretKey,
        params: KdfParams,
        vault_id: [u8; ID_LEN],
        slot_id: [u8; ID_LEN],
        salt: [u8; SALT_LEN],
        vault_key: VaultKey,
        ctx: WriteContext,
    ) -> Result<Self, VaultError> {
        let mut header = Header {
            format_minor: FORMAT_MINOR,
            file_kind: FileKind::Vault,
            key_epoch: 1,
            vault_id,
            slots: Vec::new(),
        };
        let input = KekInput::WithSecretKey(secret_key);
        header.slots.push(new_slot_with_salt(&header, slot_id, salt, password, input, params, &vault_key)?);
        let subkeys = vault_key.subkeys(&header.vault_id)?;
        let header_bytes = header.encode();
        let header_hash = format::header_hash(&header_bytes);
        let manifest = Manifest {
            vault_revision: 0,
            written_by: ctx.device_id,
            written_at: ctx.now,
            header_generation: 1,
            meta: VaultMeta::default(),
            entries: Vec::new(),
            extra: BTreeMap::new(),
        };
        Ok(Self {
            header,
            header_bytes,
            header_hash,
            vault_key,
            subkeys,
            manifest,
            manifest_record_hash: [0; HASH_LEN],
            items: BTreeMap::new(),
            disk_hash: None,
        })
    }

    /// Opens a vault or backup file with a password (§8).
    ///
    /// # Errors
    /// [`OpenError`]; show users its `Display`, which never distinguishes a wrong
    /// password from a damaged file.
    pub fn open(file: &[u8], unlock: Unlock<'_>) -> Result<Self, OpenError> {
        let c = format::parse_container(file)?;
        let vault_key = unwrap_vault_key(&c, unlock)?;
        Self::finish_open(file, c, vault_key)
    }

    /// Opens with an already unwrapped Vault Key (quick unlock, §12.4).
    ///
    /// # Errors
    /// [`OpenError`].
    pub fn open_with_vault_key(file: &[u8], vault_key: VaultKey) -> Result<Self, OpenError> {
        let c = format::parse_container(file)?;
        Self::finish_open(file, c, vault_key)
    }

    /// Opens `file` with this vault's Vault Key, without the password. Used to
    /// pick up a newer copy of the same vault (sync, another process). Fails
    /// like [`Self::open`] if the file was rekeyed or is another vault.
    ///
    /// # Errors
    /// [`OpenError`].
    pub fn reopen(&self, file: &[u8]) -> Result<Self, OpenError> {
        let key = self.vault_key.try_clone().map_err(OpenError::Crypto)?;
        Self::open_with_vault_key(file, key)
    }

    fn finish_open(file: &[u8], c: Container, vault_key: VaultKey) -> Result<Self, OpenError> {
        let subkeys = vault_key.subkeys(&c.header.vault_id).map_err(OpenError::Crypto)?;
        let d = decrypt_contents(&c, &subkeys)?;
        let header_bytes = c.header.encode();
        Ok(Self {
            header: c.header,
            header_bytes,
            header_hash: c.header_hash,
            vault_key,
            subkeys,
            manifest: d.manifest,
            manifest_record_hash: d.manifest_record_hash,
            items: d.items,
            disk_hash: Some(file_hash(file)),
        })
    }

    // ----- accessors -----

    /// The vault id.
    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.header.vault_id
    }

    /// Vault or backup.
    #[must_use]
    pub fn file_kind(&self) -> FileKind {
        self.header.file_kind
    }

    /// Current key epoch.
    #[must_use]
    pub fn key_epoch(&self) -> u32 {
        self.header.key_epoch
    }

    /// The manifest as last read, written or merged.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Mutable vault name and settings. Saved with the next write.
    ///
    /// Does **not** stamp `changed_at`/`changed_by`, so a merge decides by
    /// revision for this change (§10.2). For tests and future name editing
    /// only; settings change through [`Self::change_settings`].
    pub fn meta_mut(&mut self) -> &mut VaultMeta {
        &mut self.manifest.meta
    }

    /// Applies a settings change. Saved with the next write.
    ///
    /// Returns whether any stored value changed; only then the meta is
    /// stamped with `ctx.device_id` and `ctx.now`, or one second past the
    /// stamp already there if that is later, so a merge keeps this change
    /// over an older one (§10.2). Setting a value equal to the stored
    /// one, or the default when no value is stored, is no change.
    ///
    /// # Errors
    /// [`VaultError::InvalidSetting`] if a value is out of range
    /// ([`crate::model::AUTOLOCK_DESKTOP_SECS`], [`crate::model::CLIPBOARD_CLEAR_SECS`]); nothing changes.
    pub fn change_settings(&mut self, change: &SettingsChange, ctx: WriteContext) -> Result<bool, VaultError> {
        change.validate()?;
        let meta = &mut self.manifest.meta;
        let mut changed = false;
        for (stored, new) in [
            (&mut meta.settings.autolock_desktop_secs, change.autolock_desktop_secs),
            (&mut meta.settings.clipboard_clear_secs, change.clipboard_clear_secs),
        ] {
            if let Some(new) = new
                && *stored != new
            {
                *stored = new;
                changed = true;
            }
        }
        if changed {
            // Past any stamp already here (a device with a clock ahead may
            // have written it): a change made after seeing it beats it.
            meta.changed_at = Some(meta.changed_at.map_or(ctx.now, |prev| ctx.now.max(prev.saturating_add(1))));
            meta.changed_by = Some(ctx.device_id);
        }
        Ok(changed)
    }

    /// The key slots.
    #[must_use]
    pub fn slots(&self) -> &[KeySlot] {
        &self.header.slots
    }

    /// Header bytes as they will be written.
    #[must_use]
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// Subkeys (for device-local state MACs).
    #[must_use]
    pub fn subkeys(&self) -> &Subkeys {
        &self.subkeys
    }

    /// `record_hash` of the manifest record last read or written (`H_manifest`).
    #[must_use]
    pub fn manifest_record_hash(&self) -> [u8; HASH_LEN] {
        self.manifest_record_hash
    }

    /// Whether `file` is byte-identical to what this vault last read or wrote.
    #[must_use]
    pub fn matches_disk(&self, file: &[u8]) -> bool {
        self.disk_hash == Some(file_hash(file))
    }

    /// One item.
    #[must_use]
    pub fn get(&self, id: ItemId) -> Option<&Item> {
        self.items.get(&id).map(|s| &s.item)
    }

    /// The current revision number of an item.
    #[must_use]
    pub fn revision(&self, id: ItemId) -> Option<u64> {
        self.items.get(&id).map(|s| s.rev)
    }

    /// All items including trashed ones and tombstones, sorted by id.
    pub fn items(&self) -> impl Iterator<Item = (ItemId, &Item)> {
        self.items.iter().map(|(id, s)| (*id, &s.item))
    }

    /// Case-insensitive search over title, username, URLs and tags of active
    /// items. Built in memory on each call; nothing is written to disk (§8 step 10).
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<ItemId> {
        let q = Zeroizing::new(query.to_lowercase());
        self.items
            .iter()
            .filter(|(_, s)| s.item.state == ItemState::Active)
            .filter(|(_, s)| {
                let d = &s.item.data;
                let mut fields: Vec<&str> = Vec::new();
                fields.extend(d.title.as_ref().map(SecretText::expose));
                fields.extend(d.tags.iter().map(SecretText::expose));
                if let Some(KindBody::Login(l)) = &d.body {
                    fields.extend(l.username.as_ref().map(SecretText::expose));
                    fields.extend(l.urls.iter().map(|u| u.url.expose()));
                }
                fields.iter().any(|f| Zeroizing::new(f.to_lowercase()).contains(q.as_str()))
            })
            .map(|(id, _)| *id)
            .collect()
    }

    // ----- item operations -----

    fn history_limit(&self) -> usize {
        usize::try_from(self.manifest.meta.settings.history_limit()).unwrap_or(usize::MAX)
    }

    /// Adds a new item.
    ///
    /// # Errors
    /// [`VaultError::InvalidItem`] if the body does not match `kind`,
    /// [`VaultError::TooManyItems`] at the item limit.
    pub fn create_item(&mut self, kind: ItemKind, data: ItemData, ctx: WriteContext) -> Result<ItemId, VaultError> {
        if self.items.len() >= MAX_ITEMS {
            return Err(VaultError::TooManyItems);
        }
        let item = Item {
            kind,
            rev_id: random_id()?,
            ancestors: Vec::new(),
            created_at: ctx.now,
            modified_at: ctx.now,
            state: ItemState::Active,
            trashed_at: None,
            data,
            history: Vec::new(),
            conflict_of: None,
            last_device: Some(ctx.device_id),
            extra: BTreeMap::new(),
        };
        item.validate()?;
        let mut id = ItemId(random_id()?);
        while self.items.contains_key(&id) {
            id = ItemId(random_id()?);
        }
        self.items.insert(id, Stored { item, rev: 1, raw: None });
        Ok(id)
    }

    /// Starts a new revision of `stored` (§9 step 3), optionally keeping the
    /// previous revision in history.
    fn bump(
        stored: &mut Stored,
        ctx: WriteContext,
        keep_history: bool,
        history_limit: usize,
    ) -> Result<(), VaultError> {
        let old = &stored.item;
        if keep_history && history_limit > 0 {
            let mut snapshot = old.clone();
            snapshot.ancestors.clear();
            snapshot.history.clear();
            let entry = HistoryEntry { rev: stored.rev, modified_at: old.modified_at, snapshot: Box::new(snapshot) };
            stored.item.history.insert(0, entry);
            stored.item.history.truncate(history_limit);
        }
        let old_rev_id = stored.item.rev_id;
        stored.item.ancestors.insert(0, old_rev_id);
        stored.item.ancestors.truncate(MAX_ANCESTORS);
        stored.item.rev_id = random_id()?;
        stored.item.modified_at = ctx.now;
        stored.item.last_device = Some(ctx.device_id);
        stored.rev = stored.rev.checked_add(1).ok_or(VaultError::ItemTooLarge)?;
        stored.raw = None;
        Ok(())
    }

    fn live_mut(&mut self, id: ItemId) -> Result<&mut Stored, VaultError> {
        let s = self.items.get_mut(&id).ok_or(VaultError::ItemNotFound)?;
        if s.item.state == ItemState::Tombstone {
            return Err(VaultError::ItemDeleted);
        }
        Ok(s)
    }

    /// Replaces an item's contents, keeping the previous revision in history.
    /// A changed login password is also added to the login's password history.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`], [`VaultError::ItemDeleted`],
    /// [`VaultError::InvalidItem`].
    pub fn update_item(&mut self, id: ItemId, mut data: ItemData, ctx: WriteContext) -> Result<(), VaultError> {
        let limit = self.history_limit();
        let s = self.live_mut(id)?;
        if let Some(b) = &data.body
            && b.kind() != s.item.kind
        {
            return Err(VaultError::InvalidItem(crate::model::ModelError("body does not match kind")));
        }
        if let (Some(KindBody::Login(old)), Some(KindBody::Login(new))) = (&s.item.data.body, &mut data.body)
            && let Some(old_pw) = &old.password
            && new.password.as_ref() != Some(old_pw)
        {
            new.password_history.insert(0, (ctx.now, old_pw.clone()));
            new.password_history.truncate(MAX_PASSWORD_HISTORY);
        }
        Self::bump(s, ctx, true, limit)?;
        s.item.data = data;
        Ok(())
    }

    /// Moves an item to the trash.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`], [`VaultError::ItemDeleted`].
    pub fn trash_item(&mut self, id: ItemId, ctx: WriteContext) -> Result<(), VaultError> {
        let s = self.live_mut(id)?;
        if s.item.state == ItemState::Trashed {
            return Ok(());
        }
        Self::bump(s, ctx, false, 0)?;
        s.item.state = ItemState::Trashed;
        s.item.trashed_at = Some(ctx.now);
        Ok(())
    }

    /// Restores an item from the trash.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`], [`VaultError::ItemDeleted`].
    pub fn restore_item(&mut self, id: ItemId, ctx: WriteContext) -> Result<(), VaultError> {
        let s = self.live_mut(id)?;
        if s.item.state == ItemState::Active {
            return Ok(());
        }
        Self::bump(s, ctx, false, 0)?;
        s.item.state = ItemState::Active;
        s.item.trashed_at = None;
        Ok(())
    }

    /// Deletes an item permanently: it becomes a tombstone without any
    /// secrets or history (§6.5).
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`], [`VaultError::ItemDeleted`].
    pub fn delete_item(&mut self, id: ItemId, ctx: WriteContext) -> Result<(), VaultError> {
        let s = self.live_mut(id)?;
        Self::bump(s, ctx, false, 0)?;
        s.item.make_tombstone();
        Ok(())
    }

    /// Applies trash and tombstone retention (§10.4). Returns how many items
    /// became tombstones and how many tombstones were removed.
    ///
    /// # Errors
    /// [`VaultError::Crypto`] on RNG failure.
    pub fn apply_retention(&mut self, ctx: WriteContext) -> Result<(usize, usize), VaultError> {
        let days = |d: u64| i64::try_from(d.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let trash = days(self.manifest.meta.settings.trash_retention_days());
        let tomb = days(self.manifest.meta.settings.tombstone_retention_days());
        let mut expired = 0usize;
        for s in self.items.values_mut() {
            if s.item.state == ItemState::Trashed
                && s.item.trashed_at.is_some_and(|t| ctx.now.saturating_sub(t) >= trash)
            {
                Self::bump(s, ctx, false, 0)?;
                s.item.make_tombstone();
                expired = expired.saturating_add(1);
            }
        }
        let before = self.items.len();
        self.items.retain(|_, s| {
            !(s.item.state == ItemState::Tombstone && ctx.now.saturating_sub(s.item.modified_at) >= tomb)
        });
        Ok((expired, before.saturating_sub(self.items.len())))
    }

    // ----- writing -----

    fn encode_item(&self, id: ItemId, stored: &Stored) -> Result<RawRecord, VaultError> {
        let mut item = stored.item.clone();
        let mut body = cbor::encode(&item.encode());
        // §7: drop oldest history entries until the body fits.
        while body.len() > MAX_ITEM_BODY {
            if item.history.pop().is_none() {
                return Err(VaultError::ItemTooLarge);
            }
            body = cbor::encode(&item.encode());
        }
        seal_body(&self.subkeys.item, &body, &self.header.item_aad(&id.0, stored.rev), MAX_ITEM_CT)
    }

    /// Encrypts changed items and a new manifest (§9 steps 3–4).
    ///
    /// `high_water_revision` is this device's high-water mark for the vault, if
    /// any; the new revision is `max(on-disk, high-water) + 1`.
    ///
    /// Unchanged item records are copied byte for byte. Nothing in `self`
    /// changes until [`Self::commit`].
    ///
    /// # Errors
    /// [`VaultError`].
    pub fn seal(&self, ctx: WriteContext, high_water_revision: Option<u64>) -> Result<PendingWrite, VaultError> {
        let mut entries = Vec::with_capacity(self.items.len());
        let mut records = Vec::with_capacity(self.items.len());
        let mut raws = Vec::new();
        for (id, s) in &self.items {
            let raw = if let Some(r) = &s.raw {
                r.clone()
            } else {
                let r = self.encode_item(*id, s)?;
                raws.push((*id, r.clone()));
                r
            };
            entries.push(Entry { item_id: *id, rev: s.rev, record_hash: raw.hash() });
            records.push(raw);
        }
        let base = self.manifest.vault_revision.max(high_water_revision.unwrap_or(0));
        let manifest = Manifest {
            vault_revision: base.checked_add(1).ok_or(VaultError::TooManyItems)?,
            written_by: ctx.device_id,
            written_at: ctx.now,
            entries,
            ..self.manifest.clone()
        };
        let body = cbor::encode(&manifest.encode());
        let mrec =
            seal_body(&self.subkeys.manifest, &body, &self.header.manifest_aad(&self.header_hash), MAX_MANIFEST_CT)?;
        let bytes = format::encode_container(&self.header_bytes, &mrec, &records);
        if bytes.len() > format::MAX_FILE_LEN {
            return Err(VaultError::TooManyItems);
        }
        Ok(PendingWrite { bytes, manifest, manifest_record_hash: mrec.hash(), raws })
    }

    /// Fully verifies sealed bytes with the in-memory keys (§9 step 6).
    #[must_use]
    pub fn verify(&self, file: &[u8]) -> bool {
        let Ok(c) = format::parse_container(file) else { return false };
        if c.header.encode() != self.header_bytes {
            return false;
        }
        decrypt_contents(&c, &self.subkeys).is_ok()
    }

    /// Records that a sealed write is durable on disk.
    pub fn commit(&mut self, w: PendingWrite) {
        for (id, raw) in w.raws {
            if let Some(s) = self.items.get_mut(&id) {
                s.raw = Some(raw);
            }
        }
        self.manifest = w.manifest;
        self.manifest_record_hash = w.manifest_record_hash;
        self.disk_hash = Some(file_hash(&w.bytes));
    }

    // ----- credential operations (§11) -----

    fn replace_header(&mut self, header: Header) {
        self.header_bytes = header.encode();
        self.header_hash = format::header_hash(&self.header_bytes);
        self.header = header;
        self.manifest.header_generation = self.manifest.header_generation.saturating_add(1);
    }

    /// Changes the master password (and optionally the Secret Key) of a vault.
    /// Only the Vault Key is re-wrapped; item records stay byte-identical (G8).
    ///
    /// # Errors
    /// [`VaultError::UnsupportedSlots`] unless the vault has exactly one slot.
    pub fn change_password(
        &mut self,
        new_password: &MasterPassword,
        secret_key: &SecretKey,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        self.rewrap(new_password, KekInput::WithSecretKey(secret_key), params)
    }

    fn rewrap(&mut self, password: &MasterPassword, input: KekInput<'_>, params: KdfParams) -> Result<(), VaultError> {
        let [slot] = self.header.slots.as_slice() else { return Err(VaultError::UnsupportedSlots) };
        if slot.slot_type != input.slot_type() {
            return Err(VaultError::UnsupportedSlots);
        }
        let mut header = self.header.clone();
        let new = new_slot(&header, slot.slot_id, password, input, params, &self.vault_key)?;
        header.slots = vec![new];
        self.replace_header(header);
        Ok(())
    }

    /// Rotates the Vault Key: new key, `key_epoch + 1`, every record re-encrypted.
    ///
    /// # Errors
    /// [`VaultError`].
    pub fn rekey(
        &mut self,
        password: &MasterPassword,
        secret_key: &SecretKey,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        let [slot] = self.header.slots.as_slice() else { return Err(VaultError::UnsupportedSlots) };
        let slot_id = slot.slot_id;
        let vault_key = VaultKey::generate()?;
        let mut header = self.header.clone();
        header.key_epoch = header.key_epoch.checked_add(1).ok_or(VaultError::UnsupportedSlots)?;
        header.slots =
            vec![new_slot(&header, slot_id, password, KekInput::WithSecretKey(secret_key), params, &vault_key)?];
        self.subkeys = vault_key.subkeys(&header.vault_id)?;
        self.vault_key = vault_key;
        self.replace_header(header);
        for s in self.items.values_mut() {
            s.raw = None;
        }
        Ok(())
    }

    /// Exports an encrypted backup: new vault id, new Vault Key, one
    /// password-only slot (`file_kind = 2`), every item re-encrypted (§11).
    ///
    /// # Errors
    /// [`VaultError::Crypto`] if `params` are below the backup floor.
    pub fn export_backup(
        &self,
        password: &MasterPassword,
        params: KdfParams,
        ctx: WriteContext,
    ) -> Result<Vec<u8>, VaultError> {
        let mut backup = Self::create_kind(
            FileKind::Backup,
            password,
            KekInput::PasswordOnly,
            params,
            self.manifest.meta.clone(),
            ctx,
        )?;
        backup.items =
            self.items.iter().map(|(id, s)| (*id, Stored { item: s.item.clone(), rev: s.rev, raw: None })).collect();
        let w = backup.seal(ctx, None)?;
        if !backup.verify(&w.bytes) {
            return Err(VaultError::VerifyFailed);
        }
        Ok(w.bytes)
    }

    // ----- merge (§10) -----

    /// Merges another copy of this vault (a conflict copy, or the file on disk
    /// that changed since it was loaded).
    ///
    /// The other copy must authenticate under this vault's keys (same vault id
    /// and key epoch); anything else is rejected without changes.
    ///
    /// The vault meta comes from the side with the later meta change stamp
    /// (`take_other_meta`, §10.2); unknown manifest keys from the side with
    /// the higher `vault_revision`.
    ///
    /// # Errors
    /// [`VaultError::Open`] if the other file does not authenticate;
    /// [`VaultError::HeaderConflict`] if both sides changed the key slots
    /// independently (the user must choose; nothing was changed).
    pub fn merge_file(&mut self, other: &[u8], ctx: WriteContext) -> Result<crate::merge::MergeReport, VaultError> {
        let c = format::parse_container(other).map_err(OpenError::from)?;
        if c.header.vault_id != self.header.vault_id || c.header.key_epoch != self.header.key_epoch {
            return Err(OpenError::DifferentVault.into());
        }
        let d = decrypt_contents(&c, &self.subkeys)?;
        let other_gen = d.manifest.header_generation;
        let adopt_header = match other_gen.cmp(&self.manifest.header_generation) {
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Less => false,
            core::cmp::Ordering::Equal if c.header.encode() == self.header_bytes => false,
            core::cmp::Ordering::Equal => return Err(VaultError::HeaderConflict),
        };

        let (report, merged) = crate::merge::merge_items(self.items_view(), d.items_view(), ctx)?;
        self.apply_merged(merged);

        if adopt_header {
            self.header_bytes = c.header.encode();
            self.header_hash = c.header_hash;
            self.header = c.header;
            self.manifest.header_generation = other_gen;
        }
        let other_newer = d.manifest.vault_revision > self.manifest.vault_revision;
        if crate::merge::take_other_meta(
            &self.manifest.meta,
            self.manifest.vault_revision,
            &d.manifest.meta,
            d.manifest.vault_revision,
        ) {
            self.manifest.meta = d.manifest.meta;
        }
        if other_newer {
            self.manifest.extra = d.manifest.extra;
        }
        self.manifest.vault_revision = self.manifest.vault_revision.max(d.manifest.vault_revision);
        Ok(report)
    }

    fn items_view(&self) -> BTreeMap<ItemId, crate::merge::Side> {
        self.items
            .iter()
            .map(|(id, s)| (*id, crate::merge::Side { item: s.item.clone(), rev: s.rev, raw: s.raw.clone() }))
            .collect()
    }

    fn apply_merged(&mut self, merged: BTreeMap<ItemId, crate::merge::Side>) {
        self.items = merged.into_iter().map(|(id, s)| (id, Stored { item: s.item, rev: s.rev, raw: s.raw })).collect();
    }
}

impl Decrypted {
    fn items_view(&self) -> BTreeMap<ItemId, crate::merge::Side> {
        self.items
            .iter()
            .map(|(id, s)| (*id, crate::merge::Side { item: s.item.clone(), rev: s.rev, raw: s.raw.clone() }))
            .collect()
    }
}
