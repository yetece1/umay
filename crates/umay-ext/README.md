# umay-ext

Browser extension (Manifest V3) for Umay. It talks to the local Umay app
through native messaging; it never holds the vault key and never unlocks the
vault.

Umay has not been independently audited.

## What it does

- Lists the logins in your unlocked vault that match the current page.
- Fills the top frame of the page when you click Fill in the popup.
- Copies a username, password or TOTP code through Umay's clipboard helper
  (cleared automatically after a short time).

## What it does not do

- No unlock in the browser: unlock Umay first (app or `umay unlock`).
- No autofill on page load, only on your click.
- No filling into iframes.
- No save or update prompts.
- Flatpak and Snap browsers are not supported (they cannot reach the host).

## Build

```sh
cd crates/umay-ext
npm ci && npm run build
```

Output: `dist/chromium` and `dist/firefox`.

`npm run build:store` makes the Chrome Web Store upload: the same build, but
`dist/chromium/manifest.json` has no `key` (the store refuses it and assigns
the release id itself). Load-unpacked installs need the normal build.

## Install

Chromium, Chrome, Edge, Brave (development install): open `chrome://extensions`,
enable Developer mode, choose Load unpacked and select `dist/chromium`. The
fixed `key` in the manifest keeps the extension id
`aljpbahmalfagloehhkmmemiiheimkmo`.

Firefox: release Firefox only runs signed add-ons. Run
`scripts/sign-firefox.sh` once with your own AMO API credentials
(`WEB_EXT_API_KEY`, `WEB_EXT_API_SECRET`), then install the signed `.xpi` from
`web-ext-artifacts/`. The working tree must be clean, and each new signing
needs a higher `version` in `package.json`.

Then register the native messaging host:

```sh
umay browser install
```

## Pairing

Open the popup and choose "Connect to Umay". The page shows a code. Type
that code in Umay: into the dialog the Umay app shows (it asks while it runs,
even when every vault is locked), or into `umay browser pair`. Umay compares
the code you type with the one the browser shows; it never shows the code
itself.
