# Umay Vault Format, version 1

- **Status:** v1 format, implemented. First written 2026-11-24
- **Platforms:** Linux, macOS, Windows, iOS, Android. The file format is byte-identical on all of them.
- **Companion document:** [`THREAT_MODEL.md`](THREAT_MODEL.md)

> **Umay has not been independently audited.** This specification has not been
> reviewed by a third party.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

---

## 1. Overview

A vault is **one file** (`*.umay`) that is safe to place in a synchronised folder.
It contains:

```
┌───────────────────────────────┐
│ Header (plaintext,            │  magic, version, vault id, key epoch,
│         authenticated)        │  key slots (KDF params + wrapped Vault Key)
├───────────────────────────────┤
│ Manifest record (encrypted)   │  vault revision, settings, list of
│                               │  (item id, revision, record hash)
├───────────────────────────────┤
│ Item record 1 (encrypted)     │
│ Item record 2 (encrypted)     │
│ ...                           │  exactly as many as manifest entries
└───────────────────────────────┘  then EOF; trailing bytes are an error
```

Design choices:

- **One file, per-item encryption.** One file keeps atomic writes simple and lets
  sync tools see a single unit. Per-item encryption gives each item its own AAD
  binding (item id + revision), so swap and replay of items are cryptographically
  detected, and unchanged records are copied byte-for-byte on save.
- **Item ids and revisions are not in plaintext.** They live in the encrypted
  manifest. The plaintext container only reveals record count and padded sizes.
- **No general-purpose database** (e.g. SQLite): a small hand-written container
  parser is easier to bound, fuzz and audit.
- **Items use CBOR** (RFC 8949) with integer keys: compact, schema-evolvable
  (unknown keys are preserved), and only parsed *after* authentication.
- **Platform neutral.** No platform-specific bytes, fixed little-endian integers,
  UTF-8 text, Unix-seconds timestamps. Everything device-specific (Secret Key
  storage, quick unlock, rollback high-water mark, locks) lives *outside* the vault
  file in device-local storage (§12.3), so the same file works on every OS and every
  sync provider.

## 2. Primitives

Only RustCrypto implementations are used. No custom primitives.

| Purpose | Primitive | Parameters |
|---|---|---|
| Password hashing | Argon2id, version 0x13 (RFC 9106) | calibrated, see §5 |
| Key derivation | HKDF-SHA256 (RFC 5869) | |
| AEAD | XChaCha20-Poly1305 | 256-bit key, 192-bit **random** nonce, 128-bit tag |
| Hash | SHA-256 | |
| MAC (local state only) | HMAC-SHA256 | key `K_local` |
| RNG | OS CSPRNG via `getrandom` | |

Nonces MUST be 24 bytes from the OS CSPRNG, drawn fresh for every encryption.
Nonces MUST NOT come from a counter or be derived. With random 192-bit nonces the
collision probability is negligible for any realistic number of encryptions.

## 3. Encoding conventions

- All integers are **little-endian**, unsigned, fixed width.
- `u8`, `u16`, `u32`, `u64` are 1, 2, 4, 8 bytes.
- `bytes[n]` is exactly `n` bytes.
- `||` is concatenation.
- Labels are ASCII strings written **without** a terminator, followed by a single
  `0x00` byte, then fixed-width fields. Since every field after the label is fixed
  width, the encoding is unambiguous.
- Reserved fields MUST be zero on write and MUST be checked to be zero on read.

## 4. Keys and derivation

### 4.1 Secrets

| Name | Size | Source |
|---|---|---|
| `P` master password | variable | user; normalised to Unicode **NFC** (RFC 8265 OpaqueString), encoded UTF-8. Empty password is rejected. Max 1024 bytes after normalisation. |
| `SK` Secret Key | 16 bytes | CSPRNG at profile creation (§12.1); stored on each enrolled device in platform secure storage and in the Recovery Kit, never in the sync folder |
| `VK` Vault Key | 32 bytes | CSPRNG at vault creation (and at `rekey`) |

### 4.2 Key Encryption Key (per slot)

For a slot of type 1 (password + Secret Key):

```
A   = Argon2id(password = P, salt = slot.salt, m = slot.m_cost_kib,
               t = slot.t_cost, p = slot.p_cost, output = 32 bytes,
               no secret, no associated data)
KEK = HKDF-SHA256(
        salt = slot.salt,
        ikm  = A || SK,
        info = "umay/v1/kek" || 0x00 || vault_id || slot_id,
        L    = 32)
```

For a slot of type 2 (password only, **backup files only**): `ikm = A`.

`A` and `KEK` MUST be zeroized after use.

### 4.3 Wrapping the Vault Key

```
slot.wrapped_vk = XChaCha20-Poly1305-Encrypt(
        key   = KEK,
        nonce = slot.nonce,           ; fresh random 24 bytes per wrap
        pt    = VK,                   ; 32 bytes -> 48 bytes with tag
        aad   = AAD_slot)

AAD_slot = "umay/v1/aad/slot" || 0x00
        || format_major (u16) || file_kind (u8) || key_epoch (u32) || vault_id (16)
        || slot_type (u8) || kdf_alg (u8) || slot_reserved (u16) || slot_id (16)
        || m_cost_kib (u32) || t_cost (u32) || p_cost (u32) || salt (32)
```

Changing any KDF parameter, the version, the file kind or the key epoch makes
unwrapping fail (downgrade protection).

### 4.4 Subkeys from the Vault Key

```
K_item     = HKDF-SHA256(salt = vault_id, ikm = VK, info = "umay/v1/subkey/item",     L = 32)
K_manifest = HKDF-SHA256(salt = vault_id, ikm = VK, info = "umay/v1/subkey/manifest", L = 32)
K_local    = HKDF-SHA256(salt = vault_id, ikm = VK, info = "umay/v1/subkey/local",    L = 32)
```

`VK` itself is used for nothing except deriving these subkeys.

### 4.5 Full list of domain labels

| Label | Used for |
|---|---|
| `umay/v1/kek` | HKDF info for KEK |
| `umay/v1/subkey/item` | HKDF info, item encryption key |
| `umay/v1/subkey/manifest` | HKDF info, manifest encryption key |
| `umay/v1/subkey/local` | HKDF info, local state MAC key |
| `umay/v1/aad/slot` | AAD prefix, key slot |
| `umay/v1/aad/manifest` | AAD prefix, manifest |
| `umay/v1/aad/item` | AAD prefix, item records |
| `umay/v1/header-hash` | Header hash prefix |
| `umay/v1/record-hash` | Record hash prefix |
| `umay/v1/secret-key-check` | Secret Key typo check characters |
| `umay/v1/quick-unlock` | HKDF info, quick-unlock record key (§12.4) |
| `umay/v1/aad/quick-unlock` | AAD prefix, quick-unlock record |

## 5. Argon2id parameters

| | Floor (refuse below) | Ceiling (refuse above) | Default (vault, slot type 1) | Default (backup, slot type 2) |
|---|---|---|---|---|
| `m_cost_kib` | 65 536 (64 MiB) | 4 194 304 (4 GiB) | 262 144 (256 MiB), fixed | 524 288 (512 MiB), fixed |
| `t_cost` | 3 | 64 | calibrated, 3..=8 | calibrated, 4..=16 |
| `p_cost` | 1 | 16 | 4, fixed | 4, fixed |
| salt | 32 bytes random, new on every password change | | | |

The floor is RFC 9106's second recommended option. Backup files (no Secret Key)
have a higher floor: `m_cost_kib ≥ 262 144`, `t_cost ≥ 4`.

**Portability rule.** A vault is opened on every device the user owns, including
phones. Memory is therefore fixed at a value that fits the main app on current
iOS and Android devices (256 MiB), and only `t` is calibrated: at vault creation
and on password change, raise `t` from 3 until one derivation takes about 1 s on
the current device, but never above 8. A user may choose a "high security"
profile (up to 1 GiB) after a warning that older phones may fail to unlock.

The security cost of these portable settings is small: a stolen vault file alone is
protected by the 128-bit Secret Key (G2); Argon2id matters only for an attacker who
also has the Secret Key (ADV7).

**Autofill extensions** (iOS AutoFill, Android Autofill) MUST NOT run Argon2 at the
vault's parameters if the OS memory limit for the extension is lower than
`m_cost + 64 MiB`. They use the quick-unlock record (§12.4) or ask the user to
open the main app.

Floor and ceiling MUST be checked **before** Argon2 runs or memory is allocated.
Test builds MAY use a cargo feature `insecure-test-kdf` that lowers the floor; it
MUST NOT be enabled in release builds (enforced in CI).

## 6. File layout

### 6.1 Header

```
Offset  Size  Field
0       8     magic         = 89 55 4D 41 59 0D 0A 1A   ("\x89UMAY\r\n\x1a")
8       2     format_major  = 1
10      2     format_minor  = 0
12      4     header_len    = byte length of the header body that follows
-- header body --
16      1     file_kind     1 = vault, 2 = encrypted backup
17      1     slot_count    1..=8
18      2     reserved      = 0
20      4     key_epoch     starts at 1, +1 on every rekey
24      16    vault_id      random
40      136 × slot_count    key slots
```

`header_len` MUST equal `24 + 136 × slot_count`. Any other value is an error.

The magic starts with a non-ASCII byte and contains CR LF and Ctrl-Z, so text-mode
transfers that mangle line endings are detected (same idea as PNG).

**Key slot (136 bytes):**

```
Size  Field
1     slot_type     1 = password + Secret Key, 2 = password only (backup only)
1     kdf_alg       1 = Argon2id v0x13
2     reserved      = 0
16    slot_id       random
4     m_cost_kib
4     t_cost
4     p_cost
32    salt
24    nonce
48    wrapped_vk    32-byte ciphertext + 16-byte tag
```

Rules: a `file_kind = 1` vault has only type-1 slots in v1; a `file_kind = 2`
backup has exactly one type-2 slot. `slot_id`s within a file are unique.

**Header hash:**

```
H = SHA-256("umay/v1/header-hash" || 0x00 || bytes[0 .. 16 + header_len])
```

### 6.2 Records

After the header come one or more records with this layout:

```
Size        Field
4           ct_len   (u32, length of ciphertext including the 16-byte tag)
24          nonce
ct_len      ciphertext
```

The first record is the manifest. The remaining records are items, in exactly
the order of the manifest's item list. The file MUST end right after the last
record.

**Record hash** (committed in the manifest):

```
record_hash = SHA-256("umay/v1/record-hash" || 0x00 || ct_len (u32) || nonce || ciphertext)
```

### 6.3 Plaintext framing and padding

Every manifest and item plaintext is framed and padded before encryption:

```
plaintext = body_len (u32) || body (CBOR, body_len bytes) || zero padding
```

The padded length `L = 4 + body_len + padding` is:

- the next multiple of 256 bytes, if `4 + body_len ≤ 16 384`;
- otherwise the Padmé length (Nikitin et al., "Reducing Metadata Leakage from
  Encrypted Files and Communication with PURBs", 2019), which leaks at most
  O(log log L) bits about the size.

On decryption the reader MUST check `body_len ≤ L − 4` and that all padding bytes
are zero.

### 6.4 Manifest record

```
AAD_manifest = "umay/v1/aad/manifest" || 0x00
            || format_major (u16) || file_kind (u8) || key_epoch (u32) || vault_id (16) || H (32)
key          = K_manifest
```

Because `H` covers the entire header, the manifest authenticates the header,
including all slots (not only the one used to unlock).

Manifest body (CDDL, RFC 8610):

```cddl
manifest = {
  0: 1,                      ; manifest schema version
  1: uint,                   ; vault_revision, +1 on every write, never decreases
  2: bstr .size 16,          ; written_by: device id of the writer
  3: int,                    ; written_at: unix seconds UTC (informational only)
  4: uint,                   ; header_generation: +1 whenever key slots change
  5: vault-meta,
  6: [* entry],              ; sorted by item_id ascending, no duplicates
  * int => any               ; unknown keys MUST be preserved on rewrite
}

entry = [
  item_id:     bstr .size 16,
  rev:         uint,          ; item revision, starts at 1
  record_hash: bstr .size 32,
]

vault-meta = {
  ? 0: tstr,                 ; vault name
  ? 1: settings,
  ? 2: int,                  ; meta changed_at: unix seconds UTC of the last name/settings change (writers stamp past the previous value, §10.2)
  ? 3: bstr .size 16,        ; meta changed_by: device id of that change
  * int => any
}

settings = {
  ? 0: uint,                 ; autolock_desktop_secs    (default 600)
  ? 1: uint,                 ; clipboard_clear_secs     (default 30)
  ? 2: uint,                 ; history_limit            (default 20)
  ? 3: uint,                 ; trash_retention_days     (default 30)
  ? 4: uint,                 ; tombstone_retention_days (default 365)
  ? 5: uint,                 ; autolock_mobile_secs     (default 120, time in background)
  ? 6: uint,                 ; quick_unlock_max_days    (default 14, 0 = quick unlock off)
  * int => any
}
```

### 6.5 Item records

```
AAD_item = "umay/v1/aad/item" || 0x00
        || format_major (u16) || vault_id (16) || item_id (16) || rev (u64)
key      = K_item
```

`item_id` and `rev` come from the manifest entry at the same position. Hence:

- swapping two records → AAD mismatch → authentication failure;
- copying a record from another vault → `vault_id` mismatch → failure;
- replaying an older revision → `rev` mismatch (and `record_hash` mismatch) → failure.

Item body (CDDL):

```cddl
item = {
  0: 1,                      ; item schema version
  1: item-kind,
  2: bstr .size 16,          ; rev_id: random id of this revision
  3: [* bstr .size 16],      ; ancestors: previous rev_ids, newest first, max 64
  4: int,                    ; created_at  (unix seconds)
  5: int,                    ; modified_at (unix seconds)
  6: item-state,
  ? 7: int,                  ; trashed_at
  ? 8: tstr,                 ; title
  ? 9: kind-body,            ; must match item-kind
  ? 10: [* custom-field],
  ? 11: [* tstr],            ; tags
  ? 12: bool,                ; favourite
  ? 13: [* history-entry],   ; newest first, max settings.history_limit
  ? 14: bstr .size 16,       ; conflict_of: item_id this conflict copy came from
  ? 15: bstr .size 16,       ; last_device: device id of last writer
  * int => any
}

item-kind  = 1 / 2 / 3 / 4 / 5   ; login / note / card / identity / totp
item-state = 0 / 1 / 2           ; active / trashed / tombstone

kind-body = login / note / card / identity / totp-item

login = {
  ? 0: tstr,                 ; username
  ? 1: tstr,                 ; password
  ? 2: [* url-entry],
  ? 3: totp-params,
  ? 4: tstr,                 ; notes
  ? 5: [* [int, tstr]],      ; password history: (changed_at, old password), max 50
  ? 6: [* app-entry],        ; native apps this login may be filled into
  * int => any
}
url-entry = {
  0: tstr,                   ; URL
  ? 1: 0 / 1 / 2 / 3,        ; match: eTLD+1 (default) / exact host / exact URL / never
  * int => any
}
app-entry = {
  0: 1 / 2,                  ; 1 = Android, 2 = Apple (iOS / macOS)
  1: tstr,                   ; Android package name / Apple app id (team id + bundle id)
  ? 2: [+ bstr .size 32],    ; Android: SHA-256 of allowed signing certificates.
                             ; REQUIRED for Android fill; package name alone never fills.
  * int => any
}

note = { 0: tstr, * int => any }   ; body

card = {
  ? 0: tstr,                 ; cardholder
  ? 1: tstr,                 ; number
  ? 2: uint,                 ; expiry month 1..12
  ? 3: uint,                 ; expiry year
  ? 4: tstr,                 ; CVV
  ? 5: tstr,                 ; PIN
  ? 6: tstr,                 ; notes
  * int => any
}

identity = {
  ? 0: tstr, ? 1: tstr, ? 2: tstr,   ; given name, family name, full name
  ? 3: tstr, ? 4: tstr,              ; email, phone
  ? 5: tstr, ? 6: tstr, ? 7: tstr,   ; address line, city, postal code
  ? 8: tstr, ? 9: tstr,              ; region, country (ISO 3166-1 alpha-2)
  ? 10: tstr,                        ; date of birth (YYYY-MM-DD)
  ? 11: tstr,                        ; notes
  * int => any
}

totp-item = { 0: totp-params, ? 1: tstr, * int => any }   ; params, notes

totp-params = {
  0: bstr .size (1..128),    ; shared secret (raw bytes, not base32)
  ? 1: 1 / 2 / 3,            ; SHA1 (default) / SHA256 / SHA512
  ? 2: 6..10,                ; digits (default 6)
  ? 3: 1..3600,              ; period seconds (default 30)
  ? 4: tstr,                 ; issuer
  ? 5: tstr,                 ; account name
  * int => any
}

custom-field = {
  0: tstr,                   ; name
  1: 0 / 1 / 2,              ; text / hidden / URL
  2: tstr,                   ; value
  * int => any
}

history-entry = {
  0: uint,                   ; rev
  1: int,                    ; modified_at
  2: item,                   ; snapshot WITHOUT keys 3 and 13
}
```

**Tombstones** (`state = 2`) contain only keys 0–6 and 15. Every other key,
including history, MUST be removed so a deleted item no longer holds secrets.

### 6.6 CBOR restrictions

Readers MUST reject: indefinite-length items, tags, floats, duplicate map keys,
non-integer map keys in Umay-defined maps, nesting deeper than 16, invalid UTF-8
in text strings. Writers SHOULD use RFC 8949 §4.2.1 deterministic encoding.
Item *contents* (titles, passwords, notes) are stored exactly as entered and are
not Unicode-normalised.

## 7. Limits

| Limit | Value |
|---|---|
| File size | 128 MiB (vaults without attachments are typically well under 10 MiB; the cap keeps mobile memory use bounded) |
| `header_len` | ≤ 24 + 136 × 8 |
| Manifest `ct_len` | ≤ 16 MiB |
| Item `ct_len` | ≤ 2 MiB |
| Item body (CBOR) | ≤ 1 MiB (writer drops oldest history entries first to fit) |
| Items per vault (incl. tombstones) | ≤ 100 000 |
| Any CBOR string / array length | ≤ 1 MiB / ≤ 100 000 |
| CBOR nesting depth | ≤ 16 |
| Master password | ≤ 1024 bytes after NFC |

Every length field is checked against these limits **before** allocating.

## 8. Opening a vault

1. Read at most the file-size limit. Check magic → else `NotAVault`.
2. Check `format_major == 1` → else `UnsupportedVersion`. A higher
   `format_minor` MAY be opened (see §13).
3. Parse the header strictly (lengths, reserved zero, slot rules, KDF floor and
   ceiling) → else `Corrupted`.
4. Parse all records structurally (lengths only, no decryption) → else `Corrupted`.
5. Obtain `VK`, by one of:
   - **Quick unlock** (§12.4): the OS verifies the user and releases the device key;
     decrypt the quick-unlock record → `VK`. If the record is missing, expired,
     invalidated, or its `key_epoch` differs, fall back to the password.
   - **Password:** obtain `SK` from device-local storage (§12.3) or the user, ask
     for `P`, derive `KEK`, unwrap `VK`. Argon2 runs once; if the device holds
     several Secret Keys (several profiles), each is tried in the cheap HKDF step.
     Try each type-1 slot (v1 normally has one).
   AEAD failure is `WrongCredentialsOrCorrupted`.
6. Derive subkeys, compute `H`, decrypt the manifest → else `Corrupted`.
7. Check that the item record count equals the manifest entry count, that entries
   are sorted and unique, and that each `record_hash` matches → else `Corrupted`.
8. Decrypt each item with its AAD; validate framing, padding and CBOR → else `Corrupted`.
9. Rollback check (§10.3).
10. Build the in-memory search index (titles, URLs, usernames, tags). It never
    touches disk.

The user-facing error for steps 3–8 is a single message: *"wrong master password
or Secret Key, or the vault file is damaged."* Opening is all-or-nothing: no
partially decrypted vault is ever returned.

## 9. Writing a vault

Only the main app, the CLI and the desktop agent write. **Autofill extensions and
the browser extension never write the vault**; a credential saved from autofill is
handed to the main app or agent, which writes it.

1. Take the exclusive write lock (per-platform table below). Lock files live in
   device-local storage, never in the sync folder.
2. Re-read the vault file. If it differs from what was loaded, reload and merge (§10)
   before continuing.
3. For each changed item: `rev += 1`, new `rev_id`, push old `rev_id` to
   `ancestors`, move the old snapshot into history, encrypt with a **fresh nonce**.
   Unchanged records are copied byte-for-byte.
4. New manifest: `vault_revision = max(on-disk, high-water mark) + 1`; re-encrypt
   with a fresh nonce.
5. Write to `.<name>.tmp-<random hex>` in the same directory (owner-only
   permissions where the OS has them) and make it durable.
6. Read the temp file back and verify it fully with the in-memory keys.
7. Atomically replace the vault with the temp file and make the replace durable.
8. Update the local high-water mark (same procedure, in device-local storage).
9. Release the lock.

Per-platform implementation of steps 1, 5 and 7:

| Platform | Lock | Durable write (5) | Atomic replace (7) |
|---|---|---|---|
| Linux | `flock` on `$XDG_RUNTIME_DIR/umay/locks/<vault_id>.lock` | `fsync` | `rename`, then `fsync` the directory |
| macOS | `flock` on a lock file in `~/Library/Caches/Umay/locks/` | `fcntl(F_FULLFSYNC)` (plain `fsync` does not reach the disk on macOS) | `rename`; inside iCloud Drive / File Provider folders use `NSFileCoordinator` with `.forReplacing` |
| Windows | `LockFileEx` on `%LOCALAPPDATA%\Umay\locks\<vault_id>.lock` | `FlushFileBuffers` | `ReplaceFileW`, or `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)`; retry briefly on sharing violations caused by sync clients and antivirus |
| iOS | `NSFileCoordinator` (also coordinates with the AutoFill extension and the Files provider) | coordinated write | coordinated `.forReplacing` write |
| Android (Storage Access Framework) | in-process lock + lock file in app-private storage | write the temp document, read it back | If the provider supports `DocumentsContract.renameDocument` in that tree: replace via rename. Otherwise: keep the verified temp document, overwrite the original in `"wt"` mode, read it back and verify; on mismatch restore from the temp document and report the error. The temp document is removed only after the original verifies. |

The vault's location is remembered as a security-scoped bookmark (macOS/iOS) or a
persisted URI permission (Android), so the app keeps access without broad storage
permissions.

## 10. Sync, conflicts and merge

### 10.1 Detecting conflict copies

Sync tools create copies when two devices write concurrently, each with its own
naming (Syncthing `name.sync-conflict-…`, Dropbox `name (… conflicted copy …)`,
OneDrive `name-COMPUTERNAME`, Google Drive / iCloud `name (1)` / `name 2`, Nextcloud
`name (conflicted copy …)`). Umay does **not** depend on these names: after
unlocking, it scans the vault's directory for every `*.umay` file whose header has
the same `vault_id`. Names are only used for display. On iCloud Drive Umay also
reads unresolved versions via `NSFileVersion` and marks them resolved after the
merge. A candidate is accepted only if its manifest authenticates under the
current Vault Key (same `key_epoch`). A candidate with another `key_epoch` needs
the old credentials; a candidate that does not authenticate is reported and left
alone.

Since a password change only re-wraps `VK`, a conflict copy written with an old
password can still be merged without asking for that password.

### 10.2 Item merge

For each `item_id` present on side L and/or side R:

| Case | Result |
|---|---|
| Only on one side | Take it |
| Same `rev_id` | Identical, take either |
| R's `rev_id` is in L's `ancestors` | L is newer, take L |
| L's `rev_id` is in R's `ancestors` | R is newer, take R |
| Otherwise (concurrent edits) | Winner = greater `modified_at`, tie broken by greater `rev_id`. The loser is kept as a **new item** (new `item_id`, `conflict_of` set, title suffixed "(conflict)"). |
| Concurrent edit vs. tombstone | The edited item wins (data is never dropped) |

The merged item gets `rev = max(L.rev, R.rev) + 1` and both heads in `ancestors`.
Header: take the side with the higher `header_generation`; if equal but different,
ask the user which credentials are current.

Vault meta (name and settings): a writer that changes the name or a setting sets
meta keys 2 and 3 to its time and device id; item writes leave them alone. If
the stored `changed_at` is not before the writer's time, the writer stamps
`changed_at + 1` instead, so its change beats the one it saw. The
merge takes the meta of the side with the greater `(changed_at, changed_by)`; a
side with `changed_at` beats one without; with equal stamps, or no stamp on either
side, the side with the strictly higher `vault_revision` wins (otherwise keep the
local one). So a settings change survives a merge with a copy that only wrote
more items. Same last-writer-wins rule and clock caveat as concurrent item edits.
Unknown manifest keys come from the side with the higher `vault_revision`. After a successful merge the result
is written (§9) and the conflict copy is moved to a `.umay-conflicts/` subfolder,
not deleted. Copies there are removed after 30 days; their contents are already part
of the merged vault.

### 10.3 Rollback check

Each device keeps, per vault, a high-water mark `(vault_revision, H_manifest)`
in local state, MACed with HMAC-SHA256 under `K_local`:

```
H_manifest = record_hash of the manifest record (§6.2)
mac        = HMAC-SHA256(K_local, vault_id (16) || vault_revision (u64) || H_manifest (32))
```

`K_local` is used for nothing else, so the MAC needs no label. A mark from
another vault or key epoch fails verification and is treated as absent, with a
notice to the user.

- `manifest.vault_revision < hw.revision` → **suspected rollback**: interactive
  clients show a warning (revision seen vs. revision found, which device wrote it,
  when) and require an explicit confirmation, e.g. for restoring a backup on
  purpose. The non-interactive CLI refuses unless `--accept-rollback` is passed.
  Autofill extensions refuse and send the user to the main app.
- Equal revision, different manifest → **divergence**: look for conflict copies
  (§10.1) and warn that changes may be missing.
- Otherwise update the high-water mark after a successful open.

### 10.4 Retention

Trashed items become tombstones after `trash_retention_days`. Tombstones are
removed after `tombstone_retention_days`. A device offline for longer than that
may bring a removed item back on its next sync; this is accepted and documented.

## 11. Credential operations

| Operation | What changes | Items re-encrypted? |
|---|---|---|
| Change master password | New salt, recalibrated params, new nonce, re-wrapped `VK`; `header_generation += 1`; manifest re-encrypted (header hash changed) | No |
| Rotate Secret Key | New `SK` for the profile; every vault of the profile is re-wrapped as above; new Recovery Kit; other devices must be enrolled again | No |
| `rekey` | New `VK`, `key_epoch += 1`, every record re-encrypted | Yes |
| Export encrypted backup | New file: `file_kind = 2`, new `vault_id`, new `VK`, one password-only slot | Yes (new keys) |

## 12. Secret Key, devices and Recovery Kit

### 12.1 One Secret Key per profile

A **profile** is one person's set of vaults. All vaults of a profile use the same
Secret Key, so the user has one Recovery Kit and one thing to enrol on each device.
Keys still differ per vault, because the KEK derivation includes `vault_id` and
`slot_id` (§4.2). Vaults that belong to different people (v2 sharing) never share a
Secret Key.

### 12.2 Encoding

**Encoding:** `U1-` + 26 Crockford Base32 characters of the 128-bit key (130 bits;
the 2 unused top bits MUST be zero) + 2 check characters.

```
U1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC
```

Check characters = the first 10 bits of
`SHA-256("umay/v1/secret-key-check" || 0x00 || SK)`, Base32. They only catch typos.
They are never stored in the vault file; a check value in the file would let an
attacker test Secret Key guesses without running Argon2.

Input is case-insensitive; hyphens and spaces are ignored; Crockford aliases
(`I`, `L` → `1`, `O` → `0`) are accepted.

**Recovery Kit** (PDF and plain text, generated when the profile is created and
again after a Secret Key rotation): profile name, creation date, the Secret Key as
text and as a QR code, an empty field for the user to write the master password,
and the warning: *"Keep this outside your sync folder and outside the cloud account
that stores your vault. Anyone with this kit and your master password can open your
vaults."* The app asks the user to confirm they saved it before the first vault is
used.

**Adding a device:** the new device needs the vault file (via sync) and the Secret
Key, entered in one of two ways:

1. Scan an enrolment QR shown by an already unlocked device. That device shows it
   only after the master password is entered again, hides it after 60 s, and blocks
   screenshots while it is visible (THREAT_MODEL §9.4). QR payload:
   `umay-sk:1:<26 Base32 chars><2 check chars>`.
2. Type or scan the Secret Key from the Recovery Kit.

The master password is always typed on the new device; it never travels in a QR code.

### 12.3 Device-local data (never synced)

| Data | Storage |
|---|---|
| Device id (16 random bytes) | Local state file |
| Secret Key(s) | Platform secure storage (THREAT_MODEL §9.2), device-only, excluded from backups |
| Quick-unlock records | Platform secure storage, device-only |
| High-water marks `(vault_id, revision, manifest hash, MAC)` | Local state file, MAC under `K_local` |
| Known vault locations (paths, bookmarks, URI permissions) | Local state file |
| Write locks | Per-platform lock directory (§9) |

Local state directory: Linux `$XDG_DATA_HOME/umay/`, macOS
`~/Library/Application Support/Umay/`, Windows `%LOCALAPPDATA%\Umay\` (never
`%APPDATA%`, which roams), iOS the app group container with backup exclusion,
Android `noBackupFilesDir`. Owner-only permissions on desktop.

**Local state file** `state.cbor` (CBOR with the restrictions of §6.6; at most
1 MiB; unknown keys are preserved; every update is read-modify-write under an
exclusive lock on `state.lock` and written with the atomic procedure of §9):

```
local-state = {
  0: 1,                       ; schema version
  1: bstr .size 16,           ; device id
  ? 2: profile,
  ? 3: [* known-vault],       ; at most 1000
  ? 4: bstr .size 16,         ; default vault id
  ? 5: device-settings,
  ? 6: [* paired-extension],  ; at most 32; written only when non-empty
  * int => any
}
paired-extension = {
  0: bstr .size 16,           ; pairing id (unique)
  1: bstr,                    ; extension public key, at most 65 bytes (uncompressed SEC1 P-256)
  2: tstr,                    ; label, 1..64 bytes
  3: int,                     ; paired_at (unix seconds)
  * int => any
}
profile     = { 0: bstr .size 16, 1: int, ? 2: bool, * int => any }
              ; 0: profile id, 1: created_at,
              ; 2: recovery kit not yet confirmed (written only when true; absent = confirmed)
device-settings = {
  ? 0: bool,                  ; exclude windows from screen capture (default true)
  ? 1: bool,                  ; keep unlocked while hidden in the tray (default false)
  ? 2: uint,                  ; theme, see table below (default 0)
  ? 3: uint,                  ; accent colour (default 0)
  ? 4: uint,                  ; decoration (default 0)
  ? 5: uint,                  ; interface language (default 0)
  ? 6: uint,                  ; newest disclaimer version the user acknowledged (default 0)
  * int => any
}
known-vault = {
  0: bstr .size 16,           ; vault id
  1: tstr,                    ; absolute path, UTF-8
  ? 2: tstr,                  ; local alias (1..64 bytes, unique)
  ? 3: bstr .size 88,         ; high-water mark: vault_id || revision (u64 LE) || H_manifest || mac
  ? 4: uint,                  ; vault colour (default 0)
  ? 5: uint,                  ; vault icon (default 0)
  * int => any
}
```

Appearance values (desktop app; written only when the user chose one):

| Key | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| device 2 theme | system | light | dark | | | | | |
| device 3 accent | gold | rose | lavender | sea | sage | | | |
| device 4 decoration | lively | calm | | | | | | |
| device 5 language | system | Turkish | English | | | | | |
| vault 4 colour | gold | rose | lavender | sea | sage | clay | | |
| vault 5 icon | wing | home | work | star | heart | shield | key | leaf |

Device key 6 is an unsigned integer that fits 32 bits. Every other appearance
value must be an unsigned integer that fits 8 bits; a negative number, another
type or a larger number makes the file corrupted. A number that fits but is
unknown (written by a newer version) is read as the default (`0`) and kept as it
is when the file is rewritten. The CLI ignores device keys 2 to 5 and keeps
following the system language. These preferences live only in this file: never in
a vault file, never synced. The look of a vault is part of its `known-vault`
entry, so forgetting a vault removes its colour and icon, and registering it again
starts from the defaults.

Key 6 is not secret; tampering only adds or removes a pairing for the same user
(OUT1). Point validity of the public key is checked by the agent, not by the parser.

The file contains no secret. The Secret Key entry in secure storage is named
`secret-key-<hex profile id>`. A high-water mark that is only ever raised is the
rule; it is lowered only when the user accepts a suspected rollback (§10.3).
Write locks live in `<state dir>/locks/`.

### 12.4 Quick-unlock record

Created only when the user enables it, only on platforms with hardware-backed user
verification, and only after a successful password unlock.

```
D    = 32-byte secret released by the platform only after user verification:
         Apple:   Secure Enclave P-256 key, access control .biometryCurrentSet
                  (or device passcode); D is stored ECIES-encrypted to that key
         Android: Keystore AES-256-GCM key (StrongBox if available),
                  setUserAuthenticationRequired(true),
                  setInvalidatedByBiometricEnrollment(true); D is stored encrypted by it
         Windows: Windows Hello (KeyCredentialManager) signature over a fixed,
                  per-record random challenge; D = SHA-256 of the signature
                  (to be validated on real hardware)
K_qu = HKDF-SHA256(salt = record_id, ikm = D, info = "umay/v1/quick-unlock", L = 32)
record.ct = XChaCha20-Poly1305(K_qu, nonce, VK,
             aad = "umay/v1/aad/quick-unlock" || 0x00 || vault_id || key_epoch (u32)
                   || device_id || record_id || created_at (i64) || expires_at (i64))
```

The record is deleted: when it expires (`quick_unlock_max_days`), after a restart on
first use (the password is required once per boot), on biometric enrolment change,
on password change, Secret Key rotation, `rekey`, or when the user turns it off.

## 13. Versioning

- `format_major` changes for any change to the binary container, primitives,
  derivations or AAD layout. Readers MUST refuse unknown majors.
- `format_minor` changes only add optional CBOR keys. Readers MAY open a higher
  minor; on rewrite they MUST preserve unknown keys and keep the higher minor.
- A writer MUST NOT lower `format_minor`.

## 14. Test vectors

`docs/test-vectors/v1/` holds a known `P`, `SK`, salt and low-cost
parameters (test feature only), the expected `A`, `KEK`, wrapped `VK`, subkeys,
`H`, a minimal vault file and its decrypted contents. Independent implementations
MUST reproduce them byte for byte.

## 15. Recorded decisions

| Topic | Decision | Reason |
|---|---|---|
| Secret Key scope | One per profile (§12.1) | One Recovery Kit and one enrolment per device; per-vault key separation is kept by the KEK derivation |
| Argon2id defaults | 256 MiB fixed, `t` calibrated 3..=8, `p = 4` (§5) | Same vault must unlock on phones; the Secret Key carries the stolen-file case |
| Retention | History 20 revisions, trash 30 days, tombstones 365 days | A longer tombstone window makes it less likely that a long-offline device brings back deleted items |
| Extensions writing | Never; the main app / agent writes | One writer path per device, simpler locking on mobile |
| Attachments | Not in v1, nothing reserved | Can be added later as optional keys or a new major version |
