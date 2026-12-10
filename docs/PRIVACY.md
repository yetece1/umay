# Privacy policy

Effective date: 2026-12-09

This policy covers Umay: the command-line tool (`umay`), the desktop app, the
local agent, and the Umay browser extension for Chromium-based browsers and
Firefox. Umay is experimental software and has not been independently
audited; see [DISCLAIMER.md](../DISCLAIMER.md) and [SECURITY.md](../SECURITY.md).

## Summary

The developer collects nothing. Umay has no server, no account, no analytics,
no telemetry and no crash reporting. Your passwords and everything else you
store stay on your own devices, encrypted.

## What Umay stores, and where

- **Your vault** is one encrypted file in a folder you choose. Item contents
  and metadata (titles, URLs) are encrypted with keys derived from your master
  password and your Secret Key. The developer never receives the file, the
  keys or the master password.
- **Local state** (settings, the vault list, the pairing records of your
  browsers) is kept on your device in Umay's state directory.
- **The Secret Key** is kept in your operating system's secret store (Linux
  Secret Service, macOS Keychain, Windows DPAPI), or, only if you agree to it,
  in an owner-only file.
- If you keep the vault in a folder that a sync tool of your own (Syncthing, a
  cloud drive, a USB stick) copies, that tool, not Umay, moves the encrypted
  file. Its privacy terms are between you and its provider.

## The browser extension

- The extension talks only to the Umay desktop/CLI installation on the same
  computer, through the browser's native messaging. It makes no network
  requests of its own and has no access to any website's data beyond what is
  described below.
- **Active tab address.** The extension reads the address (URL) of the active
  tab only after you click the extension's button (`activeTab`). The address is
  sent to the local Umay agent so it can find matching logins; it is not stored
  by the extension and never leaves your computer.
- **Filling.** When you choose to fill, the extension injects a small script
  into that tab to enter the username, password or TOTP code you picked. It
  does not read page content for any other purpose.
- **What the extension keeps.** `storage` holds only the identifier of its
  pairing key. The pairing key itself is a non-extractable WebCrypto (P-256)
  key stored in the extension's IndexedDB; it is used to sign requests to the
  local agent and cannot be exported, even by the extension. The extension
  never holds your vault key, Secret Key or master password.
- It does not collect browsing history, and it sends nothing to the developer
  or to any third party.

## Network use

Umay makes network requests only when you explicitly ask for them:

- **Breach check** (`umay breach`, `umay audit`, and the app's breach check
  after you accept its consent dialog). Umay asks the Have I Been Pwned
  "Pwned Passwords" service (`https://api.pwnedpasswords.com/range/`) for a
  hash range. Only the first 5 hexadecimal characters of the password's SHA-1
  hash are sent (k-anonymity), with padding requested; the password and the
  full hash never leave your device, and the matching is done locally. The
  service operates under its own privacy policy.
- **Clock check** (`umay clock check`). One request to the same HIBP range
  endpoint with the fixed prefix `00000`; only the response's `Date` header is
  read, to compare it with your computer's clock. No user data is in it.

Nothing runs in the background and nothing runs when you unlock. If a request
fails, Umay reports "unknown", never "safe".

## What the developer collects

Nothing: no analytics, no telemetry, no crash reports, no usage statistics, no
update pings. The source code contains no such code, and the only HTTP client
is the one in `umay-breach` described above. Your operating system or browser
may collect data under its own policies (for example, crash reports); Umay
asks Windows to exclude its processes from crash reports.

## Contact

Questions about this policy: open an issue at
<https://github.com/yetece1/umay/issues>. For security problems, do not open
a public issue; use <https://github.com/yetece1/umay/security/advisories/new>.

Changes to this policy are made in this file; the history is the repository's
history.
