# Security Policy

> **Status: experimental, under development.** Umay may contain bugs, including
> security bugs. It is not a replacement for established password managers.
>
> **Umay has not been independently audited.**
>
> *Umay bağımsız bir denetimden geçmedi.*

Umay is a local-first, end-to-end encrypted password manager written in Rust
(CLI, desktop app, browser extension). We do not promise "zero vulnerabilities";
nobody can. What we offer is a process: widely used RustCrypto libraries (some independently audited), a small
attack surface, fuzzing, tests for the security properties (mapped in threat
model §11), and a threat model
that is kept up to date.

## Supported versions

Umay is pre-1.0. Only the latest commit on `main` (and, once releases exist, the
latest release) receives security fixes. There are no backports.

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

- **Contact:** GitHub private vulnerability reporting:
  <https://github.com/yetece1/umay/security/advisories/new> ("Report a
  vulnerability" on the repository's Security tab). This is the only channel.
- Do not open a public issue for a vulnerability.

Please include:

- what you found and which component it affects (`umay-crypto`, `umay-vault`,
  agent, CLI, desktop app, extension, ...);
- the Umay version or commit, your OS, and your browser if the extension is
  involved;
- steps or a proof of concept that reproduce it, and what an attacker gains;
- whether you plan to publish, and any deadline you have in mind.

What to expect (intentions, not guarantees; Umay is a volunteer project):

- we aim to acknowledge a report within 7 days;
- we aim to give an assessment and a fix plan within 30 days;
- we aim to fix confirmed issues in the latest version and to credit reporters
  who want credit, and we ask for coordinated disclosure while a fix is made.

Please do not test against vaults or accounts that are not yours, and do not
include real secrets in a report.

## Threat model summary

The full model is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (vault
format: [`docs/VAULT_FORMAT.md`](docs/VAULT_FORMAT.md)). It is a statement of
what we intend to protect, not a guarantee. Condensed STRIDE view (section
numbers refer to the threat model):

| | Threat | Main mitigation |
|---|---|---|
| **S**poofing | Another OS user or process talks to the agent (§8.4) | Per-user socket / named pipe with peer identity checks |
| | Lookalike or punycode domain gets a credential (§8.6, E1) | Exact eTLD+1 match from a pinned Public Suffix List, punycode warning |
| | Another extension talks to the native host (§8.6, E4) | Host manifest allow-list plus pairing with a code the user types |
| | Planted conflict copy or foreign vault (§8.1, V8) | Merge accepts only files that authenticate under the Vault Key |
| **T**ampering | Modified, truncated, swapped or rolled-back vault data (§8.1) | Whole-file authentication, AAD binding of item and revision, high-water mark |
| | KDF or format downgrade (§8.1, V6) | KDF parameters and header authenticated, floor and ceiling enforced |
| | Page data injected as extension commands (§8.6, E5) | No content scripts, strict closed message set |
| **R**epudiation | "Who changed this item?" (§8.1, V11) | Writer device id recorded inside the encryption; not an audit log |
| **I**nformation disclosure | Stolen or synced vault file (§8.1, §8.2) | XChaCha20-Poly1305, Argon2id, plus a 128-bit Secret Key that is never synced |
| | Secrets in logs, errors, dumps, clipboard (§8.3, §8.11) | `secrecy`/`zeroize`, redacted `Debug`, core dumps off, locked key pages, clipboard auto-clear |
| | Breach-check traffic (§8.9) | 5-character hash prefix only, padded responses, user-initiated |
| **D**enial of service | Malformed vault, import file, URL, IPC or native message (§8.1, §8.4, §8.6, §8.10) | Size limits before allocation, strict parsers, fuzz targets; deleting synced files cannot be prevented |
| **E**levation of privilege | Compromised page or WebView reaches Rust commands (§8.5, §8.6) | Strict CSP, no remote content, typed allow-listed commands, no vault key in the extension |

## What Umay protects

- **The vault at rest.** Item contents and metadata (titles, URLs, usernames,
  tags, timestamps) are encrypted; every byte of the file is authenticated. A
  copy of the file alone (sync provider, backup, stolen USB stick) needs about
  2^128 work to attack, because the key also depends on the Secret Key (G1, G2,
  G4; threat model §5 and §7 for what is still visible, such as file size and
  the number of records).
- **The sync folder.** A sync peer or cloud provider that modifies, swaps,
  replays or truncates files is detected; it can still delete files, so keep
  encrypted backups (ADV2, OUT8).
- **A copy of the vault without the Secret Key.** Someone who gets the vault
  file (from the sync folder or a backup) but not the Secret Key cannot attack
  the password offline. The Secret Key lives in device-local secure storage
  (Secret Service, Keychain, DPAPI), never in the sync folder (K2).
- **A lost or stolen device is a different case.** The Secret Key is on that
  device (in the keyring, or in an owner-only file if you agreed to the file
  fallback), so protection rests on the master password (Argon2id), the
  operating-system account and full-disk encryption. The file fallback is only
  as safe as the account. Turn on full-disk encryption.
- **Other users on the same computer.** Vault state and the agent endpoint are
  owner-only (ADV4, §8.4).
- **Browser autofill.** The extension never holds the Vault Key. It fills only
  on an exact registrable-domain match, only in the top frame, only after a click
  in the popup, and it must be paired with the desktop side (G15, E1-E8).
- **The clipboard.** Copied secrets carry the platform's "sensitive" hint and are
  cleared after 30 seconds (the default; you can change it) if the clipboard still holds our value (C1, C2;
  clipboard tools that ignore the hint are a known limit).
- **Parsers.** The vault format, imports, URLs, TOTP URIs and IPC messages are
  treated as untrusted input: no panic, no unbounded memory, no endless loop
  (G13).
- **Session limits.** The agent locks on idle, screen lock, sleep and user
  switch (G11, A-4).

## What Umay does not protect

These are stated plainly in threat model §4 (out of scope) and §6 (known limits):

- **Malware running as your user** while the vault is unlocked, or before your
  next unlock. It can read memory, log keystrokes, read the clipboard and talk to
  the agent (OUT1, OUT2).
- **A compromised operating system, browser, kernel, firmware, hypervisor,**
  or a rooted or jailbroken phone (OUT3). A compromised browser or browser
  profile can use the extension's paired key while it runs (E8).
- **Memory disclosure residues.** Decrypted items stay in normal heap memory
  while a vault is unlocked, so swap or a hibernation image can hold them (L5).
  JavaScript strings in the desktop app's WebView cannot be zeroized: the master
  password passes through one once (D5). Rendering the Secret Key's QR code for
  the Recovery Kit leaves copies of its modules in freed, unwiped heap memory
  because the `qrcode` crate offers no zeroizing API (§6 item 11). Reading any of
  this needs a memory-disclosure attacker on the device.
- **Old copies after a password change.** `umay passwd` only re-wraps the Vault
  Key. An old copy of the vault file, together with the old password and the
  Secret Key, still yields the Vault Key, and that key also decrypts the current
  items. There is no Vault Key rotation command yet (the library has a `rekey`
  function, but nothing in the CLI or the app calls it). If the old password
  may have leaked, treat the vault as exposed and change the passwords stored
  in it (§6 item 2).
- **Plaintext exports** once written, including copies kept by snapshots,
  copy-on-write filesystems and cloud version history (§6 item 5).
- **Forgetting the master password, or losing the Secret Key together with the
  Recovery Kit** (and every enrolled device). There is no recovery by design
  (OUT7).
- **Whole-file rollback** on a device that never saw the newer state (§6 item 3).
- **Traffic analysis of the breach check:** the service learns that checks
  happened and how many (§6 item 7).
- **A wrong system clock** affects TOTP codes; Umay never sets the clock, and it
  checks it over the network only when you run `umay clock check` (§6 item 10).
- **TOTP next to the password.** A TOTP secret stored in the same vault means
  that opening the vault exposes both factors (§6 item 6).

See [`docs/UNINSTALL.md`](docs/UNINSTALL.md) for what Umay leaves on a computer
and how to remove it, including the Secret Key stored on the device.

## Security process

The list below says what the repository's CI is configured to run. CI has not
yet produced a green run on Linux, macOS and Windows, and no release has been
built by it. Until it has, treat these checks as configured, not as proven on
every change.

- **Cryptography:** the RustCrypto family only (Argon2id, HKDF, XChaCha20-Poly1305
  with random 192-bit nonces). We do not write our own cryptography or invent
  primitives.
- **Small unsafe surface:** `umay-crypto` and `umay-vault` (and the other core,
  agent and app crates) are `#![forbid(unsafe_code)]`. The platform `unsafe`
  (memory locking, dump protection, IPC, secure storage) lives in `umay-sys`. CI
  prints a `cargo geiger` report for the key crates; it is informational, not a
  gate.
- **Tests:** known-answer test vectors, `proptest` round trips, and a tamper
  test that flips every bit of a vault file and requires an authentication error,
  never a panic or a wrong open (`crates/umay-vault/tests/vault.rs`).
- **Fuzzing:** `cargo-fuzz` targets for the vault container and opening, every
  import format, URLs, TOTP URIs, the agent protocol, native messages, local
  state, the Secret Key and more (`fuzz/fuzz_targets/`). CI runs each target
  for a short smoke run (60 seconds).
- **Miri:** CI runs Miri over the `umay-crypto` and `umay-vault` tests. A few
  tests are skipped under Miri (the exhaustive bit-flip test and tests that need
  directory `fsync` or real files); they run natively, and tampered-file handling
  is also exercised by the `vault_open` fuzz target.
- **Lints and formatting:** `cargo clippy -- -D warnings` with the clippy
  `pedantic` group, and `cargo fmt --check`. The desktop app is linted in a
  separate CI job.
- **Dependencies:** a committed lockfile, `cargo audit --deny warnings`,
  `cargo deny` (advisories, licences, sources and a ban list), and `npm audit`
  for the frontend and extension runtime dependencies. `deny.toml` also makes
  CI fail if an HTTP client appears anywhere except `umay-breach`.
- **No telemetry:** Umay has no analytics, crash reporting or update check.
- **Secrets hygiene:** `secrecy` wrappers, hand-written redacted `Debug`,
  `zeroize`, constant-time comparisons with `subtle`.

Not everything in the threat model is verified the same way; section 11 of the
threat model maps each goal to its test.

## Privacy

This section describes what Umay does with data. It is written with the Turkish
Personal Data Protection Law (KVKK) and similar laws in mind; it is not legal
advice.

- **Umay collects no personal data.** There is no Umay server, no account, no
  telemetry, no analytics and no crash reporting. The authors receive nothing
  from your use of Umay.
- **Your data stays on your devices** and in the sync folder you choose (for
  example Syncthing, a USB stick or a cloud-synced folder). Item contents and
  metadata are encrypted before they are written there. What the folder's
  provider can still see is listed in threat model §7 (file size, number of
  records, timestamps).
- **The only network use** is an HTTPS `GET` to
  `https://api.pwnedpasswords.com/range/<prefix>` (Have I Been Pwned), and it
  starts only when you ask for it: `umay breach`, `umay audit --breach`, the
  desktop app's breach check (after a consent dialog shown every time), or
  `umay clock check`. For a breach check, `<prefix>` is the first 5 hex
  characters of the password's SHA-1 hash, sent with the `Add-Padding: true`
  header so that the response size does not reveal the bucket. The password and
  the full hash never leave your computer; matching is done locally.
  `umay clock check` sends the fixed prefix `00000`, which has nothing to do with
  your data, and uses only the `Date` header of the reply to compare clocks. The
  service sees your IP address and the request like any web request, and a proxy
  from `HTTPS_PROXY` or `ALL_PROXY` is honoured if you have set one. See their own privacy
  policy for their handling.
- **The browser extension makes no network requests.** It declares no host
  permissions, no content scripts and no remote code. It does hold the
  `activeTab` and `scripting` permissions: after you click in the popup it
  reads the address of the current tab and injects the fill script into it; it talks only to the
  local Umay app through the browser's native messaging channel.
- **Local data Umay keeps** on your computer (vault files you chose, the state
  directory with profile, pairing and device settings, and the Secret Key in the
  OS secure storage) is listed in [`docs/UNINSTALL.md`](docs/UNINSTALL.md),
  together with how to delete it.
- **Open files in the app:** if you open a stored link, the app asks first and
  hands the address to your default browser; that is your browser's request, not
  Umay's.

## Release verification

Signed releases, checksums, a software bill of materials and a verification
procedure (planned: minisign signatures and build attestations) are **not yet
available**. They are part of a later phase. Until then, build from source and
review the code yourself. This section will describe the exact procedure when
releases exist.

## Disclaimer

Umay is provided as is, without warranty. To the extent permitted by applicable
law, the authors are not liable for damage arising from its use. This does not
exclude liability for intent or gross negligence where the law forbids excluding
it (for example Turkish Code of Obligations, TBK art. 115). The authors are not
lawyers, and the disclaimer has not been reviewed by a lawyer.
