# Browser extension manual tests

Checks that need a real browser and a human. Tick a line only after you did it
and write the date, OS and browser version next to the result. Umay has not
been independently audited; this list is evidence of what was tried, not a
guarantee.

## Setup

1. Build the CLI normally (a test-KDF build refuses to start the agent) and the
   extension:

   ```
   cargo build -p umay-cli
   cd crates/umay-ext && npm ci && npm run build
   ```

2. Use a throwaway state directory and a throwaway browser profile.
3. Register the native host for the browsers on this machine:
   `umay browser install` (or Settings, Browsers, in the desktop app).
   Firefox on Linux reads host manifests only from
   `~/.mozilla/native-messaging-hosts`; `install` writes there and to the XDG
   location.
4. Load the extension: Chromium family, `chrome://extensions`, developer mode,
   "Load unpacked", `crates/umay-ext/dist/chromium`. Firefox,
   `about:debugging`, "This Firefox", "Load Temporary Add-on", the
   `manifest.json` in `crates/umay-ext/dist/firefox`.
5. Start the fixture site (loopback only, ports 8765 and 8766):

   ```
   node crates/umay-ext/scripts/serve-fixtures.mjs
   ```

   Pages: `http://127.0.0.1:8765/login.html`, `/iframe.html` (embeds
   `http://127.0.0.1:8766/login.html`), `/navigate.html` (moves to
   `/other.html` after 3 seconds), `/navigate-away.html` (moves to the
   lookalike host after 3 seconds). Any `*.localhost` name reaches the same
   pages and resolves to loopback in Chromium and Firefox without hosts edits.
6. Test vault (`umay init`, then `umay add`, then `umay unlock`), with these logins:
   - "Local fixture": URL `http://127.0.0.1:8765`, username `alice`, a
     password, and a TOTP seed.
   - "Bank": URL `http://bank.localhost:8765`.
   - "Downgrade": URL `https://127.0.0.1:8765` (saved as https, page is http).
7. Lookalike host: `bank.localhost` with a Cyrillic `а` (U+0430) is
   `xn--bnk-6cd.localhost` after IDNA
   (`new URL("http://bаnk.localhost").hostname`). Open
   `http://xn--bnk-6cd.localhost:8765/login.html`.

## Checklist (repeat per browser)

Browsers: Chrome, Chromium, Brave, Edge, Firefox. Platforms: Linux, macOS,
Windows.

- [ ] Pairing, CLI: open the popup, "Connect to Umay"; the page shows a 6-digit
      code. `umay browser pair`, type the code: paired. A wrong code is
      rejected and the page says so. `umay browser list` shows the browser.
- [ ] Pairing, desktop app: same, but a dialog appears in the app (all vaults
      may be locked); type the code there. The label is shown as the extension
      names itself. A wrong code is rejected.
- [ ] Fill: on `http://127.0.0.1:8765/login.html` the popup lists "Local
      fixture"; Fill puts `alice` and the password in the fields. Nothing is
      filled on page load, only after the click.
- [ ] Copy username, password and TOTP: the clipboard holds the value, the
      desktop clipboard manager treats it as sensitive (KDE:
      `x-kde-passwordManagerHint`), and it is cleared after 30 seconds.
- [ ] Locked state: lock every vault (`umay lock`); the popup says so and
      offers no unlock; Fill and Copy are not offered.
- [ ] Lookalike domain: on `http://xn--bnk-6cd.localhost:8765/login.html`
      "Bank" is not offered (no match) and the popup shows the punycode
      warning. On `http://bank.localhost:8765/login.html` it is offered.
- [ ] Cross-origin iframe: on `/iframe.html` Fill reports no login form; the
      frame on :8766 stays empty.
- [ ] http page, https-saved login: on `http://127.0.0.1:8765/login.html` the
      "Downgrade" login asks for explicit consent for Fill. After consenting to
      Fill, Copy of the same login asks again (consent is per action).
- [ ] Navigation, same origin: open `/navigate.html`, open the popup, wait for
      the page to move to `/other.html`, then click Fill: "No login form found
      on this page", nothing is filled.
- [ ] Navigation, cross site: open `http://bank.localhost:8765/navigate-away.html`,
      open the popup (it lists "Bank"), wait for the move to
      `http://xn--bnk-6cd.localhost:8765/login.html`: the popup falls back to
      "Umay only fills logins on web pages" (the browser ends the activeTab
      grant on navigation), and nothing is filled.
- [ ] Removal: `umay browser remove <id>` (or Remove in Settings); the next
      click in the popup asks to pair again and nothing is filled.

## Results

Linux, 2026-12-08, isolated profiles, real native host and agent:

- Chromium 158 (fixture cases, 2026-12-08): on `bank.localhost` Fill fills the
  Bank login; on `xn--bnk-6cd.localhost` there is no match and the punycode
  warning shows; on `/iframe.html` Fill says "No login form found" and the
  cross-origin iframe's inputs stay empty (checked per frame); `/navigate.html`
  then Fill: "No login form found on this page", nothing filled; cross-site
  move while the popup is open: the popup falls back to "Umay only fills
  logins on web pages", nothing filled.
- Chromium 158: pairing (a wrong code is rejected), list, fill, copy of
  username, password and TOTP (KDE `x-kde-passwordManagerHint` set, cleared
  after 30 s), an https-saved login on an http page needs explicit per-action
  consent (the Fill consent does not carry to Copy), locked state shown.
- Firefox 161: pairing, activeTab (the page URL is not available before the
  action click), list, fill, TOTP copy. Firefox 161 reads host manifests only
  from `~/.mozilla/native-messaging-hosts`, even with profiles under
  `~/.config/mozilla`; `umay browser install` writes both.
- `bank.localhost` and `xn--bnk-6cd.localhost` resolve to loopback in
  Chromium 158 and Firefox 161 without hosts edits.

## Popup in the Kanat look

- [ ] Open the popup with the browser in a light theme and in a dark theme
      (Chromium and Firefox): text and buttons are readable, the focus ring is
      visible, the wing emblem shows, and the "experimental" note is present.
- [ ] The popup follows the OS theme (it has no own setting); locked, no-match
      and punycode-warning states are readable in both.

## Motion and layout

Not run by an agent. Use a throwaway state directory and a clean browser
profile as in "Setup". Repeat in Chromium and Firefox.

- [ ] Open the popup: the brand and the match rows appear with a short
      stagger. With the OS reduce-motion setting on, nothing animates.
- [ ] Locked state: the emblem floats gently; it is still under reduce-motion.
- [ ] Press Fill on a login form: the filled fields flash briefly, then the
      popup closes after a short pause. A failure notice (nothing to fill,
      origin changed) keeps the popup open.
- [ ] While the popup is closing after a fill, pressing another button does
      nothing.
- [ ] Copy username, password or code: a feather rises from the pressed
      button and a check mark appears next to the notice; the clipboard is
      cleared after the stated time.
- [ ] Pairing page: the six code digits appear one after another. A screen
      reader announces the code once, as a whole (no digit-by-digit
      repeat).
- [ ] The popup and the pairing page text is comfortably readable at the
      default zoom (slightly larger than before); nothing is clipped in
      English or Turkish.
- [ ] The pairing page in a full-screen 1920x1080 browser window and in a
      1280x720 window: the content stays centred in a readable column.

## Still open

- macOS and Windows, all browsers (Windows: the clipboard helper surviving
  job breakaway, the helper inheriting the browser's stdio handles).
- Chrome, Brave and Edge (only Chromium was run); the Firefox runs covered
  pairing, activeTab, list, fill and TOTP copy, not the other checklist lines.
- The signed Firefox build (`scripts/sign-firefox.sh`); only a temporary
  add-on was run.
- The desktop app's pairing dialog by hand (`docs/GUI_MANUAL_TESTS.md`, "Browser pairing").
