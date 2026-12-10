# Umay Threat Model

- **Status:** v1 design, implemented; kept current with the code. First written 2026-11-24
- **Platforms:** Linux, macOS, Windows (v1); iOS, Android (v2, designed for now)
- **Companion document:** [`VAULT_FORMAT.md`](VAULT_FORMAT.md)

> **Umay has not been independently audited.** This document describes what we
> *intend* to protect and how. It is not a guarantee. "Zero vulnerabilities" is not
> a promise anyone can make; what we commit to is a process: audited libraries,
> a small attack surface, fuzzing, tests for every security property, and this
> threat model kept up to date.

---

## 1. Scope

Umay is designed for all major platforms from the start. The vault format and
the security properties are **identical on every platform**. Only the way each
property is enforced (secure storage, memory locking, IPC, autofill) differs, and
§9 lists those differences.

Components covered:

| Component | Platforms | Notes |
|---|---|---|
| `umay-crypto`, `umay-vault`, `umay-totp`, `umay-gen`, `umay-breach`, `umay-import` | all | Portable Rust core, no platform code |
| `umay-sys` | all | The only crate with `unsafe`: memory locking, dump protection, per-platform secure storage bindings |
| `umay-cli` | Linux, macOS, Windows | |
| `umay-agent` | Linux, macOS, Windows | Holds the session on desktop |
| `umay-gui` | desktop (Tauri); mobile app shell is planned | |
| `umay-ext` | Chrome/Chromium, Firefox, Edge, Safari (macOS) | MV3 + native messaging |
| Mobile apps + OS autofill (iOS AutoFill Credential Provider, Android Autofill Service) | iOS, Android | **Ships in v2.** Rust core through a thin FFI layer; native autofill extensions |

**Release plan:** v1 ships on Linux, macOS and Windows. The mobile apps ship in v2,
but they are part of this threat model and of the vault format now, so that no v1
decision has to be undone for mobile. Rows marked "mobile" in §8 are v2 work.

Not covered yet (will each get a threat model update before work starts): server
sync, passkeys, email aliases, sharing.

## 2. System overview

```
 ┌────────────────────────── desktop (Linux / macOS / Windows) ──────────────────────────┐
 │                                                                                         │
 │  umay-cli ─┐   local IPC: unix socket (Linux/macOS) / named pipe (Windows),            │
 │  umay-gui ─┼── owner-only permissions + peer identity check ──► umay-agent             │
 │  native  ──┘                                                   (Vault Key in locked    │
 │  msg host ◄── browser extension (stdio)                         memory, auto-lock)      │
 │                                                                    │                    │
 │  platform secure storage: Secret Key, quick-unlock key, local state │ atomic write      │
 └────────────────────────────────────────────────────────────────────┼───────────────────┘
                                                                      ▼
                                                             ┌────────────────┐
             Syncthing / iCloud Drive / OneDrive / Dropbox / │  vault.umay    │  UNTRUSTED
             Google Drive / USB / any folder sync ◄────────► │  (sync folder) │  storage and
                                                             └────────────────┘  channel
                                                                      ▲
 ┌──────────────────────────── mobile (iOS / Android) ─────────────────┼──────────────────┐
 │  Umay app (Rust core via FFI) ── reads/writes through the OS file API (Files / SAF)    │
 │      │ shared, hardware-protected secure storage (Keychain access group / Keystore)    │
 │      ▼                                                                                  │
 │  AutoFill extension / Autofill service: unlocks with the quick-unlock key,             │
 │  fills one credential after the OS has verified the requesting app or domain           │
 └─────────────────────────────────────────────────────────────────────────────────────────┘

  umay-breach ── HTTPS, only on explicit request ──► api.pwnedpasswords.com
                 sends only the first 5 hex chars of SHA-1(password);
                 `umay clock check` sends the fixed prefix 00000 (Date header only)
```

**Trust boundaries** (TB):

| ID | Boundary | Trusted side | Untrusted side |
|---|---|---|---|
| TB1 | Vault file on disk / in sync folder | Umay after authentication | File contents, sync peers, cloud storage, backups |
| TB2 | Desktop IPC (socket / named pipe) | Agent | Any connecting process |
| TB3 | Native messaging | Native host / agent | Extension messages and the pages behind them |
| TB4 | Web page ↔ extension content script | Extension background | Page DOM, iframes, scripts |
| TB5 | Network (breach check) | Umay | Network, HIBP server |
| TB6 | Import files | Umay | File contents |
| TB7 | WebView ↔ Rust core (Tauri) | Rust core | WebView |
| TB8 | Build inputs | Reviewed source + lockfile | Crate registry, toolchains, app store tooling |
| TB9 | OS autofill framework ↔ Umay autofill extension | Umay extension | The requesting app / web page; identifiers the OS passes along |
| TB10 | Platform secure storage | OS keystore / Secure Enclave / TPM-backed store | Other apps, other users, offline disk access |

## 3. Assets

| ID | Asset | Sensitivity | Where it lives |
|---|---|---|---|
| A1 | Master password | Critical | User's head; process memory only during unlock |
| A2 | Secret Key (128-bit) | Critical (half of the unlock secret) | Platform secure storage on each enrolled device, Recovery Kit. **Never** in the sync folder, never in a cloud keychain. |
| A3 | Vault Key and its subkeys | Critical | Wrapped in the vault file; plaintext only in memory while unlocked |
| A4 | Item contents: passwords, notes, cards, identities, TOTP seeds | Critical | Encrypted in the vault file |
| A5 | Item metadata: titles, URLs, app ids, usernames, tags, timestamps | High | Encrypted, same as A4 |
| A6 | Vault integrity | High | Vault file + device-local high-water mark |
| A7 | Clipboard contents after copy | High, short-lived | System clipboard |
| A8 | Encrypted backup exports | Critical (password-only protection) | Wherever the user puts them |
| A9 | Plaintext import/export files | Critical | User's disk |
| A10 | Build / release / signing keys | High | CI, maintainer hardware keys |
| A11 | Quick-unlock record (Vault Key wrapped by a hardware-bound device key) | Critical | Platform secure storage of one device; never synced |

## 4. Adversaries

### In scope

| ID | Adversary | Capabilities | What we must achieve |
|---|---|---|---|
| ADV1 | **Passive storage attacker:** cloud/sync provider, stolen USB stick, leaked backup | Reads any number of vault copies, including old versions | Learns nothing about A4/A5 beyond §7. Without A2 an offline attack needs ≥ 2^128 work. |
| ADV2 | **Active storage attacker:** compromised sync peer, malicious cloud, write access to the sync folder | Modifies, truncates, swaps, replays, deletes files; plants conflict copies | Every modification is detected; item swap and per-item rollback are cryptographically prevented; whole-file rollback is detected on any device that saw a newer state. Deletion (DoS) cannot be prevented. |
| ADV3 | **Network attacker** on the breach-check path | Observes / modifies traffic | Never sees a password or full hash. |
| ADV4 | **Other local users** on a shared desktop | Reach files and IPC endpoints the OS lets them | Cannot read vault, Secret Key, local state, or talk to the agent. |
| ADV5 | **Malicious web pages** | Arbitrary HTML/JS, iframes, lookalike domains, clickjacking | No fill without a user gesture, no fill for another eTLD+1, no fill into cross-origin iframes, no access to the Vault Key. |
| ADV6 | **Malicious input files:** crafted vault, import files, `otpauth://` URIs, URLs, QR codes | Arbitrary bytes | No panic, no unbounded memory, no infinite loop; a clean error. |
| ADV7 | **Offline guesser with the Secret Key** (disk image of a powered-off desktop without full-disk encryption) | Vault file + A2 | Each password guess costs one Argon2id evaluation. Password strength then decides. |
| ADV8 | **Device thief:** stolen or lost phone/laptop, locked screen | Physical device, may try biometrics spoofing, may wait | Vault stays locked. Quick unlock needs the OS's biometric/device-credential check through hardware-bound keys; it expires (§5 G16). No path to A2 without the device passcode/login. |
| ADV9 | **Malicious app on the same phone** | Normal app permissions; can pose as another app or web view | Cannot read Umay's sandbox; Android autofill only fills apps whose signing certificate matches what the item stores, iOS only fills domains the OS verified. |

### Out of scope (stated plainly)

| ID | Adversary | Why / what we still do |
|---|---|---|
| OUT1 | Malware running **as the same user** on desktop while unlocked | Can read memory (where debugging is allowed), keylog, read the clipboard, talk to the agent. We raise the bar (§9) but cannot defend against it. |
| OUT2 | Same-user malware **before** the next unlock | Can capture the password and read the Secret Key. Not defensible at application level. |
| OUT3 | Root / kernel / firmware / hypervisor / DMA / cold-boot attackers; **jailbroken or rooted phones** | Out of scope. Umay warns when it detects an obviously rooted/jailbroken device, but detection is best effort and not a security boundary. |
| OUT4 | Coercion; shoulder surfing beyond default masking | Out of scope. |
| OUT5 | Compromised OS RNG, compiler, RustCrypto crates, OS keystore | Assumed trustworthy (§10). |
| OUT6 | Cross-process / cross-VM side channels | Out of scope beyond constant-time library code. |
| OUT7 | User loses both the master password and the Recovery Kit (and every enrolled device) | No recovery by design. |
| OUT8 | Denial of service by deleting/corrupting synced files | Keep encrypted backups. |
| OUT9 | Platform vendor (Apple, Google, Microsoft) acting maliciously through the OS | Out of scope. We do not rely on their cloud services for any secret (no iCloud Keychain / Google backup of A2, A11). |

## 5. Security goals

- **G1 Confidentiality at rest.** Item contents **and** metadata (titles, URLs, app
  ids, usernames, tags, timestamps, vault name, settings) are encrypted with
  XChaCha20-Poly1305. Plaintext leakage is limited to §7.
- **G2 Two-secret key derivation.** Unlocking with the password needs the master
  password **and** the Secret Key. A vault copy alone (ADV1) needs ≥ 2^128 work.
- **G3 Password hardening.** Argon2id with stored, authenticated parameters; a floor
  and a ceiling are enforced before Argon2 runs. Defaults are chosen so the same
  vault opens on the weakest supported device (VAULT_FORMAT §5).
- **G4 Whole-file integrity.** Every byte of the vault file is authenticated. Any bit
  flip yields an error; never a panic, never a partially opened vault.
- **G5 No item swap, no per-item rollback.** Each item ciphertext is bound by AAD to
  `(format version, vault id, item id, item revision)`.
- **G6 Whole-file rollback detection.** Each device stores a high-water mark and warns
  on an older vault; restoring needs an explicit confirmation. *Limit:* a device that
  never saw the newer state cannot detect it.
- **G7 No downgrade.** Format version, file kind, key epoch and KDF parameters are
  authenticated.
- **G8 Cheap credential change.** Password / Secret Key changes only re-wrap the
  Vault Key. A library function `rekey` can rotate the Vault Key itself, but
  no CLI or app command calls it yet (see §6 item 2).
- **G9 No secrets in diagnostics.** Never in logs, panics, error strings, `Debug`,
  crash reports or OS analytics. `secrecy` wrappers, hand-written `Debug`, `zeroize`,
  constant-time comparisons (`subtle`).
- **G10 Memory hygiene.** Crash dumps disabled or excluded, key pages locked in RAM
  where the OS allows it, buffers zeroized. Per-platform mechanisms in §9.1.
- **G11 Session limits.** Auto-lock on idle, on screen lock / sleep, and on mobile
  shortly after going to background. The app switcher and screen capture show no
  secrets (§9.4). Clipboard copies expire and are marked sensitive / local-only.
- **G12 Network minimalism.** Only `umay-breach` uses the network, only on explicit
  request (in the desktop app: after a consent dialog shown each time), sending a 5-hex-char SHA-1 prefix with `Add-Padding: true`.
  The one other request is `umay clock check`, also user-started, to the same
  endpoint with the fixed prefix `00000`; only the reply's `Date` header is used
  and nothing about the user's passwords is sent.
- **G13 Robust parsing.** Every untrusted-input parser has size limits, bounded
  depth, never panics, and has a fuzz target.
- **G14 Sync safety.** Merging never silently drops a revision. Writes are atomic and
  durable on every platform (VAULT_FORMAT §9).
- **G15 Autofill safety.** Browser extension and mobile autofill never hold the
  Vault Key; they receive one credential at a time, only for an exact eTLD+1 match
  (web) or a verified app identity (mobile), never into cross-origin iframes, and
  only after a user action. Punycode / mixed-script domains trigger a warning.
- **G16 Safe quick unlock.** Optional biometric / device-credential unlock
  (Touch ID, Face ID, Windows Hello, Android BiometricPrompt) wraps the Vault Key with
  a **non-exportable, hardware-bound** key that the OS only releases after user
  verification. The record is device-only, invalidated when biometric enrollment
  changes, and the master password is required again after a restart and at least
  every 14 days (configurable). Platforms without hardware-backed user verification
  (most Linux desktops) do not offer quick unlock.
- **G17 Platform parity.** No platform gets a weaker format or weaker cryptography.
  A platform that cannot meet a goal shows that to the user instead of silently
  degrading.

## 6. Non-goals and known limits

1. Secrets while unlocked against same-user malware (OUT1).
2. **Old copies after a password change** remain readable with the *old* password +
   Secret Key, and that combination yields the Vault Key, which also decrypts the
   current items: `umay passwd` re-wraps the Vault Key but does not replace it.
   There is no user-facing Vault Key rotation command yet. If the old credentials
   may have leaked, treat the vault as exposed and change the affected site
   passwords.
3. Whole-file rollback on a device that never saw the newer revision.
4. Availability of synced files (keep encrypted backups).
5. Plaintext export files once written. Copy-on-write filesystems (btrfs, APFS),
   snapshots (snapper, Time Machine, Windows shadow copies) and cloud version history
   may keep deleted plaintext and old vault versions.
6. TOTP next to the password: opening the vault exposes both factors.
7. Breach-check traffic analysis: HIBP learns that checks happened and how many.
8. Clipboard tools that ignore sensitivity hints (§9.3).
9. Quick unlock is as strong as the device's biometric and passcode; a weak phone
   passcode weakens it. Umay requires that a device passcode is set before enabling it.
10. TOTP codes depend on the system clock, which Umay does not set and does not
    check over the network unless the user runs `umay clock check` (G12). It warns when the OS reports the clock as not
    synchronized (Linux `adjtimex`; unknown elsewhere) or when the vault holds
    timestamps more than 5 minutes in this device's future, and `umay totp --window`
    shows the neighbouring codes. A clock that is ahead is not detectable offline; `umay clock check` compares the
    clock with the `Date` header of a breach-check endpoint reply (±1 s).
11. **Recovery Kit QR residue in freed heap.** Rendering the QR code of the
    Secret Key for the Recovery Kit text file leaves copies of its modules in
    memory that was freed but not wiped: the intermediate `Vec<Color>` and the
    `qrcode` crate's internals cannot be zeroized from outside, and the crate
    offers no zeroizing API. Reading them needs a memory-disclosure attacker
    on the device (a core dump is disabled, but swap, a debugger or a cold-boot
    attack could expose them). It affects the CLI and the desktop Recovery Kit
    save. The final text buffer is `Zeroizing`.

## 7. Metadata leakage (attacker holding the file)

| Visible in plaintext | Why | Mitigation |
|---|---|---|
| Magic, format version, file kind | Parsing | none needed |
| Vault id (random 128-bit) | Links copies of one vault; conflict detection | Random, meaningless |
| Key epoch, slot count, KDF parameters, salts | KEK derivation | Authenticated (G7) |
| Number of records (incl. tombstones) | Container structure | Tombstones and trash blur the live count |
| Approximate size of each record | Ciphertext length | Padding buckets (VAULT_FORMAT §6.3) |
| Which records changed between two copies | New nonces | Inherent to per-item encryption; accepted |
| File size, mtime, conflict file names, cloud version history | Filesystem / provider | Accepted |

Item ids, revisions, titles, URLs, app ids, usernames, timestamps, tags and settings
are **not** visible.

## 8. STRIDE analysis

**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege. "Delivery" says which release
the mitigation belongs to: v1 (Linux, macOS, Windows) or v2 (mobile).

### 8.1 Vault file and sync folder (TB1)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| V1 | I | Offline brute force of a stolen file | Secret Key (G2), Argon2id (G3) | v1 |
| V2 | T | Bit flips, truncation, appended data | Full-file authentication, strict parser (G4) | v1 |
| V3 | T | Item swap between items or vaults | AAD binding (G5) | v1 |
| V4 | T | Replay of an old item revision | Revision from the authenticated manifest in AAD; record hash in manifest | v1 |
| V5 | T | Whole-file rollback | High-water mark (G6) | v1 |
| V6 | T | KDF / format downgrade | Slot AAD + header hash; floor and ceiling (G3, G7) | v1 |
| V7 | D | Huge KDF params or length fields | Limits checked before allocation (G13) | v1 |
| V8 | S | Planted fake conflict copy or foreign vault with the same id | Merge accepts only files whose manifest authenticates under our Vault Key | v1 |
| V9 | T | Concurrent writes, sync arriving mid-write, cloud provider replacing the file | Exclusive lock, re-read-and-compare, platform-correct atomic replace (iOS/macOS file coordination, Android SAF strategy) | v1, v2 (mobile) |
| V10 | I | Non-committing AEAD / partition oracles | No online oracle; manifest commits to each record with SHA-256 | v1 |
| V11 | R | "Who changed this item?" | Writer device id recorded inside encryption; not an audit log | v1 |
| V13 | T | A sync peer or a device with a wrong clock overwrites vault settings or the vault name through a merge | The vault meta carries `changed_at` and `changed_by`, inside the authenticated encryption; the merge takes the meta with the greater (`changed_at`, device id). This is a second place where the clock decides (§10 assumption 7). An attacker without the Vault Key cannot forge a meta (V2, V8); a legitimate device with a clock far in the future can win every meta merge against changes made without seeing its stamp; a change made after seeing it is stamped one second past it and wins. Accepted: the meta holds no keys or item data, and idle values are clamped when used (A-4) | v1 |

### 8.2 Key derivation and key management

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| K1 | I | Weak master password | Strength meter; generated passphrase suggested by default; Argon2id floor | v1 |
| K2 | I | Secret Key leaks via sync or cloud backup | Stored only in device-only secure storage (§9.2), excluded from OS backups and cloud keychains; never in the sync folder | v1 |
| K3 | I | Same password, different bytes (macOS/iOS often produce NFD, others NFC) | Password normalized to NFC (RFC 8265 OpaqueString) on every platform | v1 |
| K4 | I | Nonce reuse | 192-bit random nonce per encryption | v1 |
| K5 | I | Key reuse across purposes | HKDF subkeys with distinct labels | v1 |
| K6 | I | Secrets in logs / errors / Debug / crash reports | G9; tests format every error and check for secret bytes | v1 |
| K7 | S | Rogue device enrollment by showing a fake QR | Enrollment QR is shown only on an unlocked device after re-entering the master password; the new device shows the vault name and id for the user to confirm | v1 |

### 8.3 Local state and memory

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| L1 | I | Keys in crash dumps | Per-platform dump exclusion (§9.1) | v1 |
| L2 | I | Keys in swap / hibernation file | Memory locking where available (§9.1); recommend full-disk encryption; hibernation is a documented residual risk | v1 |
| L3 | I | Other users read local state | Owner-only permissions / app sandbox | v1 |
| L4 | T | High-water mark tampered to hide a rollback | Local state MACed with a Vault-Key-derived key | v1 |
| L5 | I | Decrypted items in the agent's memory reach swap or a hibernation image | Keys (Vault Key, subkeys, KEK) live on dedicated `mlock`/`VirtualLock`ed, dump-excluded pages (`umay agent status`: "Keys in locked memory"; `umay unlock` warns if not). Decrypted items stay in the normal heap while a vault is unlocked (the in-memory search index needs them): **residual risk** for swap. Hibernation is covered only by locking before sleep, which zeroizes everything: on Linux (logind delay inhibitor) and Windows (`PBT_APMSUSPEND`); macOS locks on wake, so a hibernation image there may hold unlocked state (**residual risk**). The agent is non-dumpable on Linux. Full-disk encryption remains the recommendation | v1 |

### 8.4 Desktop agent and IPC (TB2)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| A-1 | S | Another OS user connects | Linux/macOS: socket in a 0700 per-user dir (symlink/foreign owner refused) + peer uid check on both sides (`SO_PEERCRED` / `getpeereid`). Windows: named pipe owned by the user with a protected DACL for the user's SID only (`O:<SID>D:P(A;;GRGW;;;<SID>)`), `PIPE_REJECT_REMOTE_CLIENTS`, first-instance + existence check against squatting; server checks the client process SID, client checks the pipe owner and server process SID. One agent per state directory (lock file, canonical path) | v1 |
| A-2 | S | Same-user process impersonates the CLI/GUI | Out of scope (OUT1). Minimal request set, at most one item's secrets per request; bulk export, import, merge, whole-vault breach check (`breach_all`), vault settings changes, master password change, Secret Key display and, in the app, import and export need the master password again (direct mode; the app's Recovery Kit hold and `create_vault` while the kit is pending: D18) | v1 |
| A-3 | T | Malformed IPC messages | u32 length prefix (4 MiB, checked before allocating) + strict CBOR, typed requests, unknown keys refused, 64 write ops max; fuzz target `agent_protocol`; 8 connections max, 30 s read timeout. Protocol 2 carries vault notices as typed values (tag + bounded fields: at most 64 notices, text fields at most 4096 bytes; capped when encoding, refused beyond the limit when decoding) instead of preformatted text, so the desktop app can localize them | v1 |
| A-4 | I | Agent stays unlocked | Idle timeout (a per-vault setting, default 10 min, changed only with the master password; stored values are clamped to 60 s to 24 h when used for locking; an explicit `umay unlock --idle` overrides it until the last vault locks; with several vaults open the shortest idle wins; `Status` carries the per-vault settings and does not renew the timer, so `umay status` and the app's settings screen do not keep a vault open; suspend counts as idle; also checked on every request), screen lock, user switch, sleep, termination signals (§9.5). Trigger status is live: a trigger whose thread or OS connection dies is shown unavailable and locks the agent (fail closed). A lock during an unlock wins | v1 |
| A-5 | E | Excess privilege | Runs as the user; the agent's code path has no network client (`deny.toml`: the breach client may only be a dependency of `umay-cli` and `umay-gui`, which is checked in CI; the agent runs as `umay __agent`, the same executable as the CLI, but never calls it, and the desktop app only starts that executable); spawns nothing; non-dumpable; `chdir` to the state directory; leaves the terminal session (`setsid`) | v1 |

### 8.5 Desktop app (Tauri, TB7)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| D1 | E | XSS / remote content reaches Rust commands | Strict CSP (`default-src 'self'`, no `unsafe-inline`/`unsafe-eval`), no remote URLs, navigation blocked, explicit capability allowlist, no shell/fs plugins | v1 |
| D2 | I | Secrets linger in the JS heap | Secrets reach the WebView only on reveal, in the generator, in edit forms the user is typing in, on the Recovery Kit screen, as typed input in the enroll form (the Secret Key; cleared after submit, like the master password, D5), and, while an item with TOTP is open, as its current TOTP code, which is fetched without a reveal (refresh rule below); a revealed value is held only by the component showing it and dropped when hidden, when the item closes and on lock (reload); copy happens in Rust and the value never enters the WebView. **Secret fields** (masked, sent one field at a time and only on an explicit Reveal): login password, card number (the view carries only its last four digits, and only for numbers longer than four digits), CVV, PIN, hidden custom fields; the TOTP secret is never sent, only the current code. Known limit: a card number of four digits or fewer appears whole in the item list subtitle (the agent's `last4`, as in `umay list`); kept so the CLI output stays unchanged. Shown without a reveal, as `umay show` without `--reveal` shows them: titles, usernames, URLs, notes, note bodies, identity fields, tags, non-hidden custom fields. Reveal, copy and open name the field by kind and index together with the item revision the view was built from; another revision is `ItemChanged` and the item is reloaded. **TOTP refresh:** the code counts down locally and is fetched again at a period boundary only if the user pressed a key or used the pointer in the window during the last 120 s; otherwise it shows as expired until clicked. Every agent request except `Status` renews the idle timer, so this bounds the delay an open item can add to the idle lock to 120 s plus one period. The item list is reloaded on vault or view change, on window focus and on the refresh button, never on a timer | v1 |
| D3 | T | IPC argument confusion | Typed, validated commands | v1 |
| D4 | I | Screenshots / screen sharing | Capture exclusion where the OS supports it (§9.4); masking by default | v1 |
| D5 | I | Master password in the WebView JS heap | It is typed in a WebView input and passes through the JS heap once on its way to Rust; the field is cleared right after submit and never stored (no store, no history). JS strings cannot be zeroized: **known limit**. The backup password typed in the export and import screens passes through the JS heap once in the same way | v1 |
| D6 | E | App process holds keys | During password-gated operations (direct mode, A-2: init, enroll, Recovery Kit, password change, vault settings change, import, export, whole-vault breach check) the app process opens the vault and holds its keys, as the CLI does; hardened the same way (core dumps off, non-dumpable, keys in locked memory, §9.1); keys dropped after the operation, a pending multi-step operation is dropped on confirm, cancel, lock, window close or after 120 s | v1 |
| D7 | S | App starts a wrong or substituted agent | The app spawns the bundled `umay` binary (the file next to its own executable, never a `PATH` lookup); the expected build id is computed from that same file; a running agent with another build id is shown as a mismatch with an explicit "stop it" action, never ignored or silently used | v1 |
| D8 | S/E | A compromised WebView or a hostile stored URL opens something other than a web page | No navigation or links in the WebView; URLs are shown as text. Opening is a command over an item URL (vault, item, revision, URL index), never a raw URL from the WebView, so the WebView can only open URLs stored in the vault. Rust accepts only `http`/`https` with a host and no user info, at most 2048 bytes; stored text without a scheme gets `https://`. The app asks first and shows the host; a punycode (`xn--`) host gets a lookalike warning. Opened by `xdg-open` (Linux), `/usr/bin/open` (macOS), `ShellExecuteExW` with `SEE_MASK_NOASYNC \| SEE_MASK_FLAG_NO_UI` (Windows), all in `umay-sys` | v1 |
| D9 | I | Opening an edit form leaks stored secrets into the WebView | The edit form is built from the same view as the detail card: it carries no stored secret. `update_item` is a patch with keep / set / clear per field; an untouched secret field is "keep" and never travels. A secret reaches the WebView only when the user types it, generates it, or reveals it one field at a time with `reveal_field` (D2). `update_item` and `change_item_state` (trash, restore, delete; delete asks for confirmation) name the item with the revision the view was built from; another revision is `ItemChanged` / a conflict shown to the user (`create_item` makes a new item and names no revision). Two accepted exceptions: the agent's trash/restore/delete take no revision, so the core checks it with `GetItem` just before the write and a change landing between the two requests is not detected; and "Apply my changes to the newer version" after a conflict deliberately writes the fields the user changed over the newer values (untouched fields keep the newer ones). Custom fields referenced by stored position are only applied when the revision the form was built from, named by its random revision id, has the same custom fields as the current one, else `CustomFieldsChanged` | v1 |
| D10 | T/E | A compromised WebView uses `copy_generated` as a general clipboard writer | `copy_generated` accepts only a value whose labeled SHA-256 is among the last 16 values produced by `generate_password` in this app process; anything else is `Refused`. The copy itself happens in Rust with the sensitive hint and the auto-clear delay (§8.11). Known limit: a compromised WebView can still copy a value it generated itself | v1 |
| D11 | D/I | Keep-alive extends the idle timer indefinitely, or a lock is missed while a form is open | While an item form is open the UI calls `keep_alive` at most once per 60 s, and only if there was keyboard or pointer input in the last 60 s (checked every 15 s); the core sends the agent's `Info` request, which renews the idle timer. This is a bounded extension: while a form is open, keep-alive extends the idle lock by at most about 60-75 s beyond the normal idle time, counted from the last input (a renewal can happen up to one 60 s window plus one 15 s tick after the last input, and the normal idle timeout then elapses). Screen lock, sleep, user switch and `umay lock` are unaffected. A compromised WebView need not fake input: it can call `keep_alive` directly, as often as it likes, and keep the vault open indefinitely (until screen lock, sleep, user switch or `umay lock`). Accepted: same as D2's TOTP refresh, the WebView is already trusted with the open vault view | v1 |
| D12 | D | An item over the vault's size limit makes the save fail and lock the vault | The app checks the size as the vault stores it and refuses with `TooLarge` before writing. The agent itself still locks on such a write (CLI `umay add` / `umay edit`); this is a known limitation | v1 |
| D13 | I | The breach check puts passwords in the app process or sends them out | `breach_item` reads one item's password in Rust, `breach_all` opens the vault directly with the master password (A-2, D6), reads every login password, and holds them in the app process memory only for the duration of the check (zeroized afterwards). No password and no hash is sent to the WebView in either command; results carry only item ids and a status (breached with a count, not breached, unknown). Network traffic is the 5-char prefix only (B1, B2) and starts only after the consent dialog (B4). Known limit: while `breach_all` runs the app process holds every password, as the CLI `umay breach` does | v1 |
| D14 | I/T | A settings or change-password form leaks or weakens the master password | The master password typed in the settings and change-password forms follows D5 (field cleared on submit, never stored). Vault settings and `change_password` open the vault directly with the master password (A-2); wrong password is an error and changes nothing; the agent keeps the vault unlocked afterwards (only the Vault Key wrap or the meta changed). A wrong or old password is never kept; the new password goes through the strength check and the same NFC normalization (K3). No secret reaches the WebView in any app command beyond what D2 and D5 already allow | v1 |
| D15 | I | Device settings (capture exclusion, keep unlocked in the tray, default vault) weaken protection | Device settings are local state, not synced, not authenticated by the vault. Capture exclusion defaults on and applies on Windows and macOS only (D4; on Linux it is not available and the control says so). Keep unlocked in the tray defaults off and needs a tray icon; when on, closing the window hides it and the vault stays unlocked until the idle lock or an explicit Quit (Quit locks); the lock watcher keeps running while the window is hidden. A same-user attacker can change these files (OUT1); a failed save leaves the old value in effect and the control shows the stored value | v1 |
| D16 | I | The Secret Key reaches the WebView during onboarding | The Secret Key reaches the WebView only in the Recovery Kit screen's `KitDto` and as typed input to `enroll_device` (D2); it is never in an error, event, store, log or the clipboard, and there is no "copy Secret Key" control. Typed passwords and Secret Keys are `Zeroizing<String>` in the request, `Debug` is redacted, input is at most 1 024 bytes. JS strings cannot be zeroized: **known limit**, as D5 | v1 |
| D17 | I | Recovery Kit text file written somewhere unsafe | `save_recovery_kit_text` writes through `store::write_new`: an owner-only temporary file (0600 on Unix, a protected owner-only DACL on Windows), fsync, read-back, then a strict no-replace rename (`renameat2(RENAME_NOREPLACE)`, `renamex_np(RENAME_EXCL)`, `MoveFileExW` without replace), so an existing file is `FileExists` and never replaced; on a filesystem without no-replace support it falls back to check-then-rename (a file created in that small window would be replaced). It also refuses a folder inside any registered vault's folder or a recognised sync folder (best-effort detection: `.stfolder` and similar markers, well-known sync directory names; folders synced by a cloud service without a marker, such as macOS iCloud "Desktop & Documents", are not detected). What the user does with the file afterwards is the user's responsibility; no copy button. The file name and folder come from the Rust-side save dialog (D20), never from the WebView. The text template comes from the WebView (localized) but only the placeholders `{date}` and `{secretKey}` are allowed, and it is at most 4 096 bytes; anything else is `InvalidArgument` and nothing is written. | v1 |
| D18 | I/D | Kit hold in the app process | `create_vault` and the kit gate keep the kit in the core under a random handle; the handle is compared in constant time, expires after 600 s and is cleared on lock, window close (also when the window is only hidden to the tray), profile removal and confirm; it is re-checked after the save dialog returns. `create_vault` returns the Secret Key (and holds it) while the profile's kit is pending, gated by the master password just chosen for the new vault: whoever can create a vault through the app sees the kit of an unconfirmed profile, which is the person who set the device up; a confirmed profile's kit is never returned by `create_vault`. An unknown or expired handle is `KitHoldExpired` and nothing is written. `show_recovery_kit` and `save_recovery_kit_text` are password-gated (A-2): the app opens the vault directly, as the CLI `recovery-kit` does, and a wrong password returns no Secret Key | v1 |
| D19 | T/D | Removing a profile, or the kit pending flag, is abused | `remove_profile` locks every vault in the agent, then deletes the Secret Key from this device and then the profile, only while no vault is registered (`VaultsRegistered` otherwise). The key is deleted before the profile, so there is never a stored key without its profile; a failure can leave a profile without its key, which is reported and can be retried. With the platform keyring unreachable, the key is deleted only if it lives in the owner-only file; otherwise the removal is refused (`KeyringUnavailable`) and the profile kept, since the key may still be in that keyring. Known limit: the store choice must match where the key lives. With `UMAY_SECRET_STORE=file` set while the key is actually in the keyring, the keyring is not consulted: unlock reports `SecretKeyMissing`, and `remove_profile` deletes only the (absent) file copy and leaves the keyring entry orphaned. The user is warned if the kit was never confirmed. A local attacker who can call it could already delete the state directory (OUT1). The kit pending flag lives in the local state (`VAULT_FORMAT.md` §12.3): it is not a secret, and tampering only hides or shows a reminder. `confirm_recovery_kit` needs no shown kit: a compromised WebView can clear the flag, which is only a reminder, and such a WebView could reach the kit anyway through the gated commands only with the password (D18). The kit gate offers "Continue without the kit for now" only when the kit cannot be shown (vault file missing, rollback suspected, Secret Key missing, ...); it lasts one app run and the flag stays on disk | v1 |
| D20 | T/E | A compromised WebView names a file to read or write | File dialogs run in Rust (`tauri-plugin-dialog` is a Rust-only dependency; no dialog permission is granted to the WebView in `capabilities/main.json`). The picked path stays in the core (`NoPathPicked` if a command needs one and none was picked); the WebView receives display text only. `create_vault`, `add_vault` and `save_recovery_kit_text` use the core's picked path, so the WebView cannot make the app write or register an arbitrary file | v1 |
| D21 | E | Onboarding leaves a half-created state or stores the key in the wrong place | The Secret Key is stored before the profile is written; on removal it is deleted before the profile; a failed create or enroll leaves a state the next attempt accepts (a retry reuses the profile). Enroll with a mistyped Secret Key writes nothing (`SecretKeyTypo`); with a valid key of another profile or a wrong password it returns one error code (`WrongPassword`) and writes nothing. If the platform keyring is unavailable the app returns `KeyringUnavailable` before writing anything and stores the key in the owner-only file store only after explicit consent (VAULT_FORMAT §12.3, `docs/THREAT_MODEL.md` §9.2) | v1 |
| D22 | I | The import preview leaks imported data or is swapped before import | `preview_import` parses the file in Rust and sends the WebView only the resolved format, counts and the parser's warnings (they can name item titles; no secret value: password, note, TOTP seed, card number, custom field value). Parsed items are not kept between preview and import: the core keeps a stamp (path, SHA-256 digest of the file, format) and `import_items` parses again and refuses (`SourceChanged`) if the digest differs; no stamp means `NoPathPicked`. The stamp is cleared by a successful import, a new import pick, lock and window close. The file path comes from the Rust-side dialog (D20). Import is password-gated and written as one atomic write, all or nothing (A-2). A plaintext source stays on disk: the result reminds the user to delete it | v1 |
| D23 | I/T | Encrypted backup export is weak or lands unsafe | The backup password is checked for strength (score at least 4, vault alias as hint) before any key derivation, then used in the password-only slot (I3); it is a separate password (nothing refuses one equal to the master password, as in the CLI). Export writes atomically and is refused over an existing file (checked after the dialog, again just before the write, and finally by a strict no-replace rename: `renameat2`/`renamex_np`/`MoveFileExW` without replace; on filesystems without support it falls back to check-then-rename). The file is owner-only (0600 on Unix, a protected owner-only DACL on Windows). Importing a backup needs the backup password alone, not the Secret Key; a wrong password or damaged file is the same error (`BackupNotOpened`), so no oracle beyond the format's own (V10) | v1 |

### 8.6 Browser extension (TB3, TB4)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| E1 | S | Phishing via lookalike domain | The agent matches, not the extension: `crates/umay-agent/src/urlmatch.rs` normalises the page URL (`url` + IDNA to ASCII) and compares the exact registrable domain (eTLD+1) from the compiled-in Public Suffix List (`psl` pinned to 2.1.271, released 2026-12-04, sourced in the `Cargo.toml` comment on the `psl` dependency; `PSL_VERSION` is tested against `Cargo.lock`, so a list update is a reviewed change). A homograph host such as `xn--bnk-6cd.localhost` is a different domain and matches nothing. The result carries a punycode flag and the popup shows a warning (`src/lib/page.ts`). A login saved as `https` on an `http` page is not offered for fill or copy without an explicit consent for that one action (`allow_http` is part of the signed request, so a copy needs its own consent). Fuzz target `url_match`. Residual: the PSL snapshot ages; a site that is not on the list or a look-alike registered under the same registrable domain is not distinguished | v1 |
| E2 | I | Hidden / cross-origin iframe harvesting | Fill runs only in the top frame (`frameIds: [0]` in `src/background/main.ts`) and `fillPage` in `src/fill.ts` re-checks `location.origin` against the origin the agent matched and returns `origin_changed` otherwise; it fills only visible, enabled fields. There is no content script, so nothing runs on page load; Fill and Copy happen only on a click in the popup (`activeTab`: the page URL is not readable before that click). A form inside a cross-origin iframe is never reached (the top frame then reports "no login form"). Residual: a same-origin hidden field in the top frame that passes the visibility check is filled | v1 |
| E3 | I | Extension compromise leaks the vault | The extension holds no Vault Key, Secret Key or master password and cannot unlock (a locked vault only produces a "locked" state). The agent returns one credential per click, for one item the user picked, and only after a signed request that matches the page; there is no call that lists all logins or URLs. The popup receives no secret: its view carries titles and ids, and the password reaches only the injected `fillPage` call. Copy never sends the value to the browser: the agent writes the clipboard through the clipboard helper with the sensitive hint and the timed clear (§8.11). Residual: a compromised extension, or a compromised browser profile while the browser runs, can still request credentials for the page the user is on, one click at a time | v1 |
| E4 | S | Another extension, or a side-loaded copy, talks to the native host | Host manifest `allowed_origins` (Chromium family) / `allowed_extensions` (Firefox) hold only Umay's ids; Windows registers the host per user in HKCU. A Chromium id comes from a public `key`, so a copy with that key has the same id: pairing is the second gate. The extension makes a non-extractable ECDSA P-256 key pair (`src/background/keys.ts`, IndexedDB), asks to pair, and the user confirms by **typing** the 6-digit code shown in the extension into the desktop app or `umay browser pair`; the code is compared in constant time in Rust and never reaches the web view. A pairing request lasts 120 s, a newer request replaces it, a mismatch rejects it, at most 32 paired browsers. Every request is signed with the key over a fresh single-use agent nonce (30 s) plus the extension id and the canonical request; a request without a session, with a bad signature or from a removed pairing is refused. The `origin` that the host passes on comes from its argv set by the browser, not from the JSON. Paired browsers are listed and removable (`umay browser list|remove`, Settings). Residual: other code running as the same OS user can read the state or drive the agent (OUT1); the label is the extension's own claim, so the code is what the user checks | v1 |
| E5 | T | Page data injected as commands | The manifest has no `content_scripts`, no `externally_connectable` and no `web_accessible_resources` (re-checked on the built output by `scripts/check-dist.mjs`), so a page has no channel to the extension. The background accepts runtime messages only from the extension's own `popup.html` and `pair.html` (`senderAllowed`, `src/background/actions.ts`), parses them strictly and gives no reply to anything else. The host (`crates/umay-app/src/native/msg.rs`) accepts a closed set of JSON requests (`deny_unknown_fields`): it forwards only `PairRequest`, `PairPoll`, `Challenge` and signed `Matches`, `Fill`, `Copy`; no request can confirm a pairing, change state or carry an origin. Frames are limited to 64 KiB in and under 1 MiB out. CSP `script-src 'self'; object-src 'none'`; no remote code. Fuzz target `native_message` | v1 |
| E6 | D/T | Malformed or hostile input to the native host (stdin frames) | Length prefix checked against `MAX_IN` before allocation, a short or oversized frame ends the connection, JSON is parsed with unknown types and fields refused, replies are capped at `MAX_OUT` (a long match list is truncated, anything else becomes an internal error). Errors carry codes, not URLs, labels or ids; `Debug` shows variants only. The host holds no key and no vault: it relays to the agent, so a bug in it grants no more than a request an unpaired client could make. Fuzzed (`native_message`) | v1 |
| E7 | T/I | Pairing state in the local state | Paired extensions (id, public key, label, time) live in the local state (`VAULT_FORMAT.md` §12.3) which has no secrets: public keys only. Tampering needs write access to the user's state directory (OUT1) and at most adds a key the attacker holds. That is no more than a same-user attacker could do through the agent while a vault is unlocked; a new pairing through the agent still needs the code typed in the app or CLI, so planting a key in the state is the extra capability, and it is covered only by OUT1. The list is bounded (32) and parsed strictly like the rest of the local state | v1 |
| E8 | I | Extension private key in browser storage | The key is generated non-extractable (`extractable: false`) and kept in the extension's IndexedDB, so its bytes cannot be copied out by script, only used. Residual risk, stated plainly: a compromised browser profile, or code running inside the extension, can use the key to sign requests while the browser runs, which lets it do what the user could do from the popup; it cannot copy the key to another machine. Removing the pairing makes the key useless at once | v1 |

### 8.7 Mobile apps and OS autofill (TB9, TB10)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| M1 | S | Android app claims a package name it does not own | Items store the package name **and** the SHA-256 of the signing certificate; fill only on match. For web domains, accept only verified Digital Asset Links | v2 (mobile) |
| M2 | S | Web view inside an app asks for a website's credential | Android: domain from the autofill structure is used only when the app is a known browser or verified by Digital Asset Links. iOS: only service identifiers supplied by the OS are used | v2 (mobile) |
| M3 | I | Autofill extension memory limits force weak KDF settings | The extension does not run Argon2 when a quick-unlock record exists; otherwise it asks the user to open the main app. KDF defaults stay portable (VAULT_FORMAT §5) | v2 (mobile) |
| M4 | I | App switcher snapshot / screenshots / screen recording | iOS: cover view on `willResignActive`; Android: `FLAG_SECURE` on all secret-showing windows | v2 (mobile) |
| M5 | I | OS backups copy local secrets | Secret Key and quick-unlock records use device-only, non-backed-up storage (iOS `…ThisDeviceOnly`, Android: excluded from Auto Backup and device transfer) | v2 (mobile) |
| M6 | T | Files / SAF document provider changes or caches the vault | Same integrity checks as desktop; write via file coordination (iOS) or write-then-verify (Android, §9 of VAULT_FORMAT) | v2 (mobile) |
| M7 | E | Malicious QR code / `otpauth://` link | Parsed as untrusted input with limits (G13); the user confirms the parsed issuer and account before saving | v1, v2 (mobile) |

### 8.8 Quick unlock (A11)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| Q1 | S | Thief with a stolen device | Hardware-bound key needs biometric or device credential; rate limits come from the OS / secure hardware | v1, v2 (mobile) |
| Q2 | S | Attacker adds their own fingerprint / face | Key invalidated on enrollment change (iOS `.biometryCurrentSet`, Android `setInvalidatedByBiometricEnrollment(true)`, Windows Hello key re-check); master password then required | same as Q1 |
| Q3 | I | Record copied to another device | Key is non-exportable (Secure Enclave, StrongBox/TEE, TPM via Windows Hello); record is useless elsewhere | same as Q1 |
| Q4 | I | Indefinite password-free use | Master password required after restart and every 14 days (default) | same as Q1 |

### 8.9 Breach check (TB5)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| B1 | I | Password or full hash sent | Only 5 hex chars of SHA-1; suffix comparison is local | v1 |
| B2 | I | Response size reveals the bucket | `Add-Padding: true` | v1 |
| B3 | S/T | MITM claims "not breached" | HTTPS with bundled webpki roots; failure means "unknown", never "safe" | v1 |
| B4 | I | Unintended network use | HTTP client only in `umay-breach`, checked in CI (`umay clock check` uses it too: a user-started request with the fixed prefix `00000`, only the `Date` header is read); mobile apps declare no other network use. The desktop app's Rust core (not the WebView, whose CSP allows no remote connection) calls `umay-breach`, so the app process now contains the HTTP/TLS stack; it makes a request only after the user accepts a consent dialog that is shown every time (one item or the whole vault), never in the background and never on unlock. `deny.toml` still limits the breach client to `umay-cli` and `umay-gui`; the agent has no network code (A-5). A failed request is "unknown", never "safe" (B3) | v1 |

### 8.10 Import / export (TB6)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| I1 | D/E | Crafted CSV/JSON/XML exhausts memory or crashes | Streaming parsers with limits; XML without DTD/entity expansion; fuzz target per format | v1 |
| I2 | I | Plaintext export left behind | Encrypted backup is the default export; plaintext needs `--plaintext` plus confirmation and is refused inside a known vault's folder or under a folder a sync client marks (Syncthing `.stfolder`, Dropbox, Nextcloud/ownCloud, OneDrive/Google Drive/iCloud folder names). Best effort: an unmarked synced folder is not recognised. Import reminds the user to delete the plaintext source. The desktop app adds a confirmation screen (in the app UI's flow the file cannot be picked before the user confirms; the core refuses `export_plaintext` without `confirmed: true`) and the same refusal of a vault folder or recognised sync folder, checked after the save dialog and again just before the write; an existing target is refused, never replaced. Exports are written by `store::write_new`: 0600 on Unix, a protected owner-only DACL on Windows, strict no-replace rename (check-then-rename fallback on filesystems without it, as D17) | v1 |
| I3 | I | Backup brute force (no Secret Key) | Password-only slot with a higher Argon2id floor; strength meter enforces a strong backup password | v1 |
| I4 | T | CSV formula injection | Risky cells flagged in the export warning | v1 |

### 8.11 Clipboard

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| C1 | I | Secret stays in the clipboard | Cleared after 30 s, only if it still holds our value; OS expiry used where available | v1 |
| C2 | I | History / cloud clipboard keeps or syncs it | Per-platform hints (§9.3) | v1 |

### 8.12 Build, distribution, supply chain (TB8)

| # | STRIDE | Threat | Mitigation | Delivery |
|---|---|---|---|---|
| S1 | T | Malicious / vulnerable dependency | Minimal, justified dependencies; committed lockfile; `cargo audit`, `cargo deny`, `cargo geiger` | v1 |
| S2 | T | Tampered binaries | Release checksums with a minisign signature, SBOM, a reproducible Linux CLI build; Apple notarization, Windows Authenticode and mobile store signing are planned (current macOS and Windows builds are unsigned) | v1 |

## 9. Platform security matrix

### 9.1 Memory and crash dumps

| Platform | Mechanism |
|---|---|
| Linux | `setrlimit(RLIMIT_CORE, 0)`, `prctl(PR_SET_DUMPABLE, 0)` (also blocks same-uid ptrace), `mlock`, `madvise(MADV_DONTDUMP)` |
| macOS | `setrlimit(RLIMIT_CORE, 0)`, `mlock`, Hardened Runtime without `get-task-allow` (blocks debugger attach) |
| Windows | `VirtualLock`, exclusion from Windows Error Reporting dumps, process mitigation policies; no debugger privilege needed by Umay |
| iOS | No swap to disk; app sandbox; no debugging entitlement in release builds |
| Android | App sandbox; `android:debuggable=false`; no core dumps for app processes by default |

`mlock`/`VirtualLock` limits are small; Umay keeps each 256-bit key (Vault
Key, subkeys, KEK) on its own locked page (`locked-memory`, on in the CLI and
agent) and reports when locking fails instead of failing silently
(`umay agent status`, and a warning at `umay unlock`). The master password,
the Secret Key, the Argon2id output and its working memory are in ordinary,
zeroized heap memory for the duration of an unlock only. Locked pages do not
keep memory out of a hibernation image; only locking (zeroizing) before sleep
does (§9.5).

On Windows the crash-report exclusion is a per-user registry entry
(`WerAddExcludedApplication`, keyed by the executable name) that every `umay`
run writes and that stays after uninstall (see `docs/UNINSTALL.md`). The
mitigation policies (no extension-point DLLs, no remote or low-integrity
images) are applied to the agent when it is created
(`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`), so they already cover DLLs that
load before `main` (e.g. `AppInit_DLLs`, which load with user32); the agent
inherits no handle but the pipe it reports readiness on. Every `umay` process
also sets them at run time as a second layer; for a CLI or desktop app
started by the user that is the only layer, and DLLs loaded before `main`
are not kept out there.

### 9.2 Device-local secret storage (Secret Key, quick-unlock record, local state key)

| Platform | Storage | Rules |
|---|---|---|
| macOS / iOS | Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (`AfterFirstUnlockThisDeviceOnly` for the AutoFill extension's shared access group); quick unlock with a Secure Enclave key and `.biometryCurrentSet` | No iCloud Keychain sync. While macOS builds are unsigned the macOS CLI uses the file-based login keychain, which never syncs to iCloud; the data-protection keychain with `ThisDeviceOnly` needs a signed binary with a keychain access group |
| Windows | DPAPI (user scope) for the Secret Key; quick unlock with a Windows Hello (TPM-backed) key | Not roamed |
| Android | Keystore (StrongBox if present, else TEE) key wrapping a file in app-private storage; quick unlock with a `setUserAuthenticationRequired` + biometric key | Excluded from Auto Backup and device-to-device transfer |
| Linux | Secret Service (GNOME Keyring, KWallet), plain session: the value crosses the user's own session bus, observable only by same-user processes (OUT1) | Fallback: 0600 file in `$XDG_DATA_HOME/umay/`, only after an explicit choice (`--secret-store file`, or an interactive confirmation), with a warning that it is only as safe as the user account. No quick unlock. |

### 9.3 Clipboard hints

| Platform | Hint |
|---|---|
| Windows | `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0` |
| macOS | `org.nspasteboard.ConcealedType` + `org.nspasteboard.TransientType`, both set by the clipboard helper that the CLI and the desktop app share (`ConcealedType` through the clipboard library, `TransientType` added by `umay-sys`; if it cannot be added the value is taken back off and the copy fails) |
| iOS | `UIPasteboard` with `.localOnly` (no Universal Clipboard) and `.expirationDate` |
| Android 13+ | `ClipDescription.EXTRA_IS_SENSITIVE` |
| Linux (KDE) | `x-kde-passwordManagerHint: secret`; other clipboard managers may ignore hints (documented). The CLI uses X11, which on Wayland desktops goes through XWayland (verified on KDE Plasma 6); a Wayland session without XWayland has no CLI clipboard |

### 9.4 Screen capture and app switcher

| Platform | Mechanism |
|---|---|
| Windows | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` for windows showing secrets |
| macOS | `NSWindow.sharingType = .none` for those windows |
| iOS | Cover view when the app leaves the foreground |
| Android | `FLAG_SECURE` |
| Linux | Not enforceable (X11/Wayland); masking by default only |

### 9.5 Auto-lock triggers

| Platform | Triggers |
|---|---|
| Desktop | Idle timeout (default 10 min), screen lock, sleep, user switch |
| Mobile | 2 min after going to background (default), device lock, restart |

Desktop agent, per platform:

| Trigger | Linux | macOS | Windows |
|---|---|---|---|
| Sleep | logind `PrepareForSleep` with a *delay* inhibitor (locks before suspend), and a clock gap `CLOCK_BOOTTIME` − `CLOCK_MONOTONIC` on wake | clock gap `CLOCK_MONOTONIC_RAW` − `CLOCK_UPTIME_RAW` on wake (no pre-sleep event) | `PBT_APMSUSPEND` (waits up to 1 s for the lock), and a clock gap on wake |
| Screen lock | logind `Session.Lock` / `LockedHint` on every graphical session of the user | `com.apple.screenIsLocked` | `WTS_SESSION_LOCK` |
| User switch | logind `Active = false` | **gap:** only when the switch locks the screen (the default) | `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT` |
| Termination | `SIGTERM`, `SIGINT`, `SIGHUP` (another one ≥ 3 s after the first exits at once) | same | `WM_ENDSESSION`, `WM_CLOSE`, console control events |
| Logout | the agent socket disappears with `$XDG_RUNTIME_DIR`: the agent locks and exits | — (socket in the state directory) | `WM_ENDSESSION` |

Exiting always locks; an agent that is killed (SIGKILL, a Windows job
object with kill-on-close, Task Manager) dies with its keys, which the OS
frees with the process. That only locks earlier, never later. A further
termination signal at least 3 s after the first means the clean shutdown is
stuck and ends the agent with `_exit`: memory is then freed without being
zeroized first. Signals closer together (systemd sends SIGTERM and SIGHUP
back to back) keep the clean shutdown.

Known limits: on Linux, screen lockers that do not tell logind (e.g.
swaylock, i3lock) are not seen; without logind (non-systemd systems) only
idle, sleep (clock gap) and signals work, and `umay unlock` warns. macOS and
Windows behaviour is covered by the manual plan `docs/AGENT_MANUAL_TESTS.md`;
the macOS code is only cross-compiled so far.

## 10. Assumptions

1. OS CSPRNGs are secure.
2. RustCrypto Argon2id, HKDF-SHA256, HMAC-SHA256, SHA-256 and XChaCha20-Poly1305
   are correct and constant time where they claim to be.
3. Platform keystores (Keychain/Secure Enclave, DPAPI/Windows Hello, Android
   Keystore, Secret Service) do what their documentation says.
4. The device is not compromised at vault creation and at unlock time.
5. The Recovery Kit is kept outside the sync folder and outside the cloud account
   that holds the vault.
6. The storage layer provides an atomic replace when used as VAULT_FORMAT §9
   describes. Where it does not (some Android document providers), Umay verifies
   after every write and keeps the previous file until the new one verifies.
7. Clocks can be wrong. Time is used for display and in two places where it decides: merge tie-breaking between item revisions, and the vault meta merge (`changed_at`, then device id), where the meta with the greater (`changed_at`, device id) wins. A device with a wrong clock can make its settings or name win a merge; it cannot affect item contents or key material, and the meta is authenticated like any record (V11, V13).

## 11. Verification: goal → test

| Goal | Evidence |
|---|---|
| G1, G2 | KATs for Argon2id, HKDF, XChaCha20-Poly1305; wrong password / wrong Secret Key fail |
| G3 | Out-of-range parameters refused before Argon2 runs |
| G4 | **Bit-flip test:** each bit of a sample vault flipped → error, never `Ok`, never panic; truncation at every length; appended bytes |
| G5 | Item swap (two items, two vaults); old-revision replay |
| G6 | Rollback against a stored high-water mark |
| G7 | Tamper tests on each header field |
| G8 | Password change leaves item records byte-identical |
| G9 | Every error and `Debug` impl formatted and scanned for secret bytes |
| G10 | `cargo geiger`: `unsafe` only in `umay-sys`; `#![forbid(unsafe_code)]` elsewhere |
| G13 | Fuzz targets: vault parser, each import format, URL parser, TOTP URI; `proptest` round-trips |
| G14 | Merge property tests: no revision lost under random concurrent edits; write procedure tested on each desktop OS in CI (Linux, macOS, Windows runners) |
| G15, G16 | Browser extension and mobile: per-platform integration tests, documented manual test plans. Browser extension (E1-E8): agent tests for matching, pairing and signed requests; host frame and schema tests; `scripts/check-dist.mjs` manifest checks; fuzz targets `url_match` and `native_message`; manual list `docs/EXTENSION_MANUAL_TESTS.md` with a fixture site |
| G17 | Same test vectors pass on every target (CI cross-tests on x86_64 and aarch64, desktop and mobile targets) |

## 12. Recorded decisions

| Topic | Decision | Reason |
|---|---|---|
| Secret Key storage | Device-only platform secure storage (§9.2); Linux fallback file with warning | Strongest storage each OS offers; nothing roams to a cloud account |
| Adding a device | QR code shown on an unlocked device after re-entering the password, or typing the Recovery Kit | Convenient without putting the Secret Key in any cloud |
| Quick unlock | Offered where hardware-backed user verification exists; password again after restart and every 14 days | Daily convenience on phones without weakening the stolen-file case |
| Defaults | Auto-lock 10 min desktop / 2 min mobile background; clipboard 30 s | Common, tested trade-off |
| Suspected rollback | Interactive: warning + explicit confirmation. Non-interactive CLI: refuse unless `--accept-rollback` | Restoring a backup must stay possible; scripts must never accept it silently |
