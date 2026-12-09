# Desktop app manual tests

Checks that need a real window, a real OS session or a human. Tick a line only
after you did it; add the date and OS next to the result.

## Setup

- Tooling: `tauri-cli` 2.12.5 (`cargo tauri --version`).
- Dev command (from the repository root):

  ```
  cargo build -p umay-cli && cd crates/umay-gui && cargo tauri dev
  ```

- Rebuild the CLI first. A test-KDF `target/debug/umay` left behind by
  `cargo test` refuses to start the agent; the app then shows the
  "cannot be started from a test build" error (`AgentStartFailed.TestBuild`).
- Debug builds (`cargo tauri dev`) have DevTools; release builds do not.
- For the language checks start the app with `LANG=tr_TR.UTF-8` (Turkish) and
  with `LANG=en_US.UTF-8` (English).
- Have a profile: `umay init` (a vault must exist before the unlock lines).

## Already verified

Checked on KDE Plasma (Wayland), 2026-12-01:

- [x] The app starts and the page renders.
- [x] `invoke` passes the isolation hook (tray labels switched to Turkish).
- [x] Tray "Quit" locks a vault that was unlocked from the CLI.
- [x] Closing the window locks a vault that was unlocked from the CLI.

Screens, 2026-12-01: only the build and a headless start with
`timeout` (no panic, page loads) were run; nothing was clicked.

## Linux (KDE Plasma, Wayland and X11)

- [ ] First start without a running agent: the lock screen appears and the app
      starts the agent when you unlock.
- [ ] Unlock with the right password: the vault screen opens with the vault
      selected in the sidebar; `umay status` in a terminal shows it unlocked.
- [ ] Wrong password: the "Wrong master password" message appears, the field is
      empty, and you can try again.
- [ ] After pressing Unlock the password field is cleared at once (before the
      result arrives).
- [ ] With two vaults the vault picker appears, with the default preselected.
- [ ] Rollback warning (restore an older copy of the vault file): the warning
      shows revisions, device and date; "Cancel" returns to the form; "Open
      anyway" asks for the password again and then opens.
- [ ] `umay lock` in a terminal: the window returns to the lock screen within
      about 2 s (the watcher reloads the window).
- [ ] Screen lock / suspend and resume: the app shows the lock screen.
- [ ] Closing the window: `umay status` shows locked.
- [ ] Tray "Lock" locks; tray "Quit" locks and exits; tray "Show" brings the
      window back.
- [ ] Tray tooltip and menu labels are right in both languages and the tooltip
      follows locked/unlocked.
- [ ] Mismatch flow: start an agent from a copied, touched `umay` binary
      (`UMAY_TEST_AGENT_BUILD` is test-only, so copy the binary, `touch` it and
      run `unlock` from the copy). The app shows the mismatch screen; "Stop it
      and continue" locks everything, ends that agent and shows the lock screen.
- [ ] Unreachable agent (agent from another login session or user): the
      "cannot be reached" screen appears with a "Try again" button.
- [ ] No profile (`UMAY_STATE_DIR` pointing at an empty temporary directory): the "No vault on this device yet"
      message appears.
- [ ] Language: with `LANG=tr_TR.UTF-8` the whole UI and the tray are Turkish;
      otherwise English.
- [ ] CSP: no violation messages in the DevTools console of a debug build
      (`cargo tauri dev`) while going through every screen. Release builds have
      no DevTools, so this check only exists for debug builds.
- [ ] `window.open(...)` (DevTools console, debug build), links with
      `target=_blank` and navigation to an external URL do nothing.
- [ ] Downloads are blocked.

## Browse (vault list, items, reveal, copy, TOTP, URLs)

Setup used: a throwaway `UMAY_STATE_DIR` with `--secret-store file`, two
vaults (`personal`, `work`), and in `personal` one item of each kind plus a
login with text and hidden custom fields (Bitwarden JSON import), a login with
three URLs (`https://example.com/login`, `xn--80ak6aa92e.com`,
`javascript:alert(1)`) and a TOTP secret, and one trashed login.

Checked on KDE Plasma 6 (Wayland), debug build (`cargo tauri dev`),
2026-12-01. No input tool works on this Wayland session (AT-SPI key synthesis
did not reach the window), so the page was driven from the WebKit remote
inspector (`WEBKIT_INSPECTOR_HTTP_SERVER`): fields set with an `input` event
and buttons activated with `click()`. That is not a human click; the lines
below say what was observed through the DOM, the CLI and the clipboard.

- [x] Unlock through the app; the password field is empty right after
      pressing Unlock.
- [x] Each view lists the right items: All (7), Logins, Notes, Cards,
      Identities, One-time codes; Trash shows only the trashed login. The
      favourite star shows on the favourite item.
- [x] Search: no request before 250 ms; "alice" in All finds the identity and
      the login, in Logins only the login; no match shows "No items match".
      In Trash the loaded rows are filtered at once, case-insensitive ("BOB").
- [x] Detail of every kind (login, note, card, identity, TOTP, login with
      custom fields): non-secret fields shown, password / card number (as
      `•••• 1111`) / CVV / PIN / hidden custom field masked.
- [x] Reveal shows the exact value for password, card number, CVV, PIN and the
      hidden custom field; Hide removes it from the page; switching to another
      item and back shows it masked again.
- [x] Copy password: "Copied. The clipboard is cleared after 30 s."; the
      clipboard (`wl-paste`) holds the value with the `x-kde-passwordManagerHint`
      type, and it was gone about 30 s later.
- [x] Linux/KDE: Klipper does not record the copied secret (its history,
      read over D-Bus, did not contain it during or after the copy).
- [x] Copy TOTP: the clipboard holds the code shown on screen.
- [x] TOTP: the code equals `umay totp` for the same item at the same time
      and counts down locally.
- [x] TOTP expired state: with the page clock moved 125 s ahead (no input in
      that time) the code is dropped and "The code expired…" shows; "Show
      code" fetches a fresh one. With real pointer movement over the window
      the code kept refreshing past 4 minutes, as intended.
- [ ] TOTP expired state after a real 2 minutes without input (not done: the
      window kept receiving pointer input from the desktop during the run).
- [x] URLs are text, not links; `javascript:alert(1)` has no Open button; the
      punycode host has the short warning in the row and the long one in the
      dialog; Cancel closes the dialog; Open on `https://example.com/login`
      shows host `example.com`, then "Opened in your browser" (`xdg-open`
      returned success; the browser window itself was not looked at).
- [x] `umay edit` of the open item from a terminal, then Reveal: the item
      reloads with the new title, "changed elsewhere" is shown and the value
      is not revealed; the list shows the new title.
- [x] Vault switching: picking the locked `work` vault opens the unlock screen
      with `work` preselected and a Back button; Back returns to `personal`;
      unlocking `work` shows its items; picking `personal` again switches
      without a password.
- [x] `umay lock` in a terminal: the lock screen appears within about 2 s.
- [x] The app's Lock button: lock screen; `umay status` shows 0 vaults
      unlocked.
- [x] Turkish (`LANG=tr_TR.UTF-8`): sidebar, list, card detail and the open
      dialog are in Turkish; dates use the Turkish format.
- [x] No CSP violation reported (`securitypolicyviolation` listener) while
      going through the browse screens in both languages.
- [ ] Look and layout checked by eye (not done: no screenshot was taken of
      the user's desktop).
- [ ] Keyboard-only use (Tab through sidebar, list, fields; Escape closes the
      open dialog).

macOS (later):

- [ ] After a copy, `osascript -e 'clipboard info'` lists both
      `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType`.
- [ ] Every "Browse" Linux line above.

Windows (later):

- [ ] "Open" on a URL opens the default browser reliably (the `ShellExecuteExW`
      path; never run locally, only cross-linted); an unopenable URL shows an
      error in the app, no Windows dialog.
- [ ] Every "Browse" Linux line above; clipboard history (Win+V) does not show the
      copied secret.

## Editing (forms, conflicts, keep-alive, generator, trash)

Linux:

- [x] New item, one of each kind (login, note, card, identity, TOTP): the form
      shows that kind's fields, saves, and the item appears in the list with the
      right type.
- [x] Edit each kind: change a field, save, the card shows the change. Opening
      the form shows secret fields masked and empty-as-"unchanged"; leaving one
      untouched keeps the stored value (check with Reveal / `umay show --reveal`).
- [x] Clear a secret field explicitly: it is gone after save.
- [x] Conflict: open an item's edit form, change the same item from a terminal
      (`umay edit ...`), then save in the app: the app reports the conflict and
      does not overwrite; reloading shows the CLI's version.
- [x] Keep-alive: `umay unlock --idle 1m`, open an item form and leave it
      untouched: the vault locks after the 1 m idle time plus at most about
      75 s of keep-alive (so within about 2.5 min, not within 1 m). Repeat while typing in the
      form every ~30 s: it stays unlocked. Close the form: the idle lock applies
      again.
- [x] Generator copy: generate a password, copy it; paste works, and after the
      clear delay the clipboard is empty.
- [x] Generator popover in a login form: press Enter in its length (or word
      count, separator) input: nothing is saved and the form stays open; "Use"
      puts the value in the password field. Enter in the title field still
      saves.
- [x] Write notices: with the state directory read-only
      (`chmod a-w <state dir>`, restore afterwards), save an item: it is saved
      and the notices banner says the high-water mark was not recorded.
- [x] Trash an item, restore it from the trash, trash it again and delete it
      permanently: the delete asks for confirmation; cancel keeps the item.
- [x] An item too large for the vault (very long note or many custom fields):
      the app shows a "too large" error and the vault stays unlocked.
- [x] Turkish (`LANG=tr_TR.UTF-8`) and English: every form label, button,
      error and the delete confirmation are translated.
- [x] No CSP violation reported while going through the forms in both
      languages.

macOS (later) and Windows (later):

- [ ] Every "Editing" Linux line above; the generator copy is hidden from clipboard
      history (Win+V) and carries the macOS concealed hints.

## Audit, breach check, settings, change password, device settings

Linux:

- [x] Audit view: logins with a weak password (with its strength rating) and
      reused passwords (with the number of logins sharing them) are listed;
      opening an entry goes to the item. No password appears anywhere in the
      view.
- [x] Breach check, one item: the consent dialog is shown every time (accept,
      then start it again: it asks again; cancel sends nothing). With the
      network on, a known breached password (for example `password`) shows a
      count and a fresh generated one shows "not breached".
- [x] Breach check, whole vault: it asks for the master password and shows the
      consent dialog; the result rows match the items. A wrong password
      reports "wrong password" and sends nothing.
- [x] Network off (or a blocked host): the result is "unknown", never "safe".
- [x] Vault settings: change the idle lock, save with the master password; the
      value is visible on the `Vault settings:` line of `umay status`. A wrong
      password in the settings form shows an error and changes nothing.
- [x] `umay unlock --idle 2m`, then `umay lock`, then unlock from the app: the
      app's unlock uses the vault setting, not the 2 m override.
- [x] `umay status` polled repeatedly does not keep the vault unlocked:
      `umay unlock --idle 1m`, run `umay status` every 10 s; the vault locks
      after about 1 minute.
- [x] Change password: a wrong current password is an error; a weak new
      password is refused; a good one succeeds, the app stays unlocked, and a
      CLI direct command (for example `umay export`) now needs the new
      password (the old one fails).
- [x] Device settings: with keep in tray on, closing the window hides it (the
      tray icon stays) and Quit from the tray locks. With it off, closing the
      window behaves as in "Browse".
- [x] Keep in tray on, hide the window and wait more than 2 s: the lock watcher
      keeps running; `umay lock` from a terminal, then show the window: it
      shows the lock screen.
- [x] A device setting that fails to save (make the state directory read-only,
      `chmod a-w <state dir>`, restore afterwards) leaves its control showing
      the stored value and shows an error.
- [x] Default vault: after changing it, the vault list's default mark may
      update only after the next status refresh (expected).
- [x] The capture exclusion control is shown as unavailable on Linux.
- [x] Turkish (`LANG=tr_TR.UTF-8`) and English: every new label, dialog,
      result and error is translated.
- [x] No CSP violation reported while going through these screens in both
      languages.

macOS (later) and Windows (later):

- [ ] Every "Audit" Linux line above.
- [ ] Capture exclusion toggle: on (default), screenshots and recordings show
      the window as blank; off, they show it.

## Onboarding, Recovery Kit, enroll, Vaults section

Every check here uses a throwaway state directory and the file Secret Key
store, never the real system keyring (KDE Wallet):

```
export UMAY_STATE_DIR=$(mktemp -d)
export UMAY_SECRET_STORE=file
```

`UMAY_SECRET_STORE=file` (as for the CLI) keeps the Secret Key in the
owner-only file without a consent screen. The choice must match where a
profile's key already lives: with `file` set for a profile whose key is in
the keyring, unlock reports the key missing, and removing the profile would
delete only the file copy, leaving the keyring entry orphaned. The only exception is the KDE
Wallet check below: unset `UMAY_SECRET_STORE` for it and disable the wallet,
never store a key into it. Rebuild the CLI first (Setup).

- [ ] First run on a clean `UMAY_STATE_DIR`: the welcome screen shows; create
      a vault (pick a new file, weak password refused, good password
      accepted); the Recovery Kit screen shows the Secret Key; confirming
      ends in the unlocked vault list. No dead flash after confirm.
- [ ] The date on the kit screen equals the date in the saved file.
- [ ] Restart on the kit screen: create a vault, close the app before
      confirming, start it again with the same `UMAY_STATE_DIR`: the password
      prompt, then the kit is shown again and the vault unlocks.
- [ ] Kit gate way out: with the kit still pending, move the vault file away
      and start the app: "Continue without the kit for now" appears (only
      because the kit cannot be shown), it lets you through for this run
      only, and after the next start the gate is back (flag stays on disk).
- [ ] Print on Linux: the Print button on the kit screen. Unverified by
      automation (R3): note whether a print dialog opens and the page shows
      the Secret Key.
- [ ] Save as text into a synced folder (a folder containing `.stfolder`, or
      inside the vault's own folder): refused with an explanation, nothing
      written.
- [ ] Save as text into the documents folder: the save dialog defaults to the
      documents folder; the file is created with mode 0600 (`ls -l`) and holds
      the localized text and the Secret Key.
- [ ] Enroll a second state dir from the first kit: with
      `UMAY_STATE_DIR` set to a new directory, "Add this device" with the
      first vault file, the Secret Key from the kit and the password:
      unlocked, no kit pending.
- [ ] Typo in the Secret Key: a one-character change shows the typo message;
      no profile is created (a valid key of another profile or a wrong
      password shows the generic wrong-password error).
- [ ] KDE Wallet disabled (disable the wallet in KDE System Settings; do not
      store into it; `UMAY_SECRET_STORE` unset): create shows the consent
      screen for the file store; declining writes nothing, accepting stores
      the key in the owner-only file. With `UMAY_SECRET_STORE=file` no
      consent screen shows.
- [ ] Missing Secret Key: with `UMAY_SECRET_STORE=file`, a vault created,
      the kit confirmed and the app closed, delete
      `$UMAY_STATE_DIR/secrets/*.secret` and start the app: unlocking shows
      the keyring advice first, then a "Forget on this device" button per
      vault (confirmation names the vault and says the file stays). After
      the last one is forgotten the no-vault screen shows with "Remove this
      device's profile". Repeat with the kit still pending: the kit gate
      shows the same advice and buttons next to "Continue without the kit
      for now".
- [ ] KDE Wallet locked or disabled with a profile whose key is in it
      (`UMAY_SECRET_STORE` unset; do not create a new key in it for this):
      unlock says the keyring cannot be reached; "Remove this device's
      profile" (after forgetting the vaults) is refused with the same message
      and the profile stays.
- [ ] Keep in tray on, a kit shown from Settings, close the window (hidden to
      the tray), show it again: "Save as text" reports the kit expired (the
      hold was dropped on hide); confirming still works.
- [ ] Removing the profile and enrolling or creating again in the same app
      run: a kit left unconfirmed by the new profile gates again even if the
      old one was passed over with "Continue without the kit for now".
- [ ] Vaults section (Settings): create another vault; add an existing vault
      file; forget the default vault (the next one becomes default); forget
      the last vault: the no-vault screen shows; remove the profile (warned
      if the kit was never confirmed): the welcome screen shows and
      enrolling works again.
- [ ] Tray menu after Forget: the vault entries match the remaining vaults.
- [ ] Turkish (`LANG=tr_TR.UTF-8`) and English: every new label, dialog and
      error is translated; no CSP violation reported.

## Import and export

Not run by an agent: the agent could only confirm that the app starts. Use a
throwaway state directory and the file Secret Key store, as in "Onboarding":

```
export UMAY_STATE_DIR=$(mktemp -d)
export UMAY_SECRET_STORE=file
```

Rebuild the CLI first (Setup). Use real exports from the apps, not fixtures.

- [ ] Real Bitwarden JSON export: pick it; the preview names the format and
      shows counts per kind; "Details" lists the parser's warnings (English
      text); no password, note or TOTP seed appears anywhere on screen.
- [ ] Real Chrome CSV and real Firefox CSV exports: format detected, counts
      match the file, import adds the items.
- [ ] A KeePassXC CSV export: detected as KeePassXC, counts match.
- [ ] Optional tag: enter a tag; every imported item carries it (check one
      with an existing tag too: no duplicate tag). An empty tag adds nothing.
- [ ] Wrong master password at import: error, vault unchanged. Right password:
      items appear in the list and the result shows the counts.
- [ ] Re-import the same file: the result counts duplicates (nothing added)
      and the "delete the plaintext source" reminder still shows.
- [ ] Auto-lock (short idle) while the preview is on screen: after unlocking
      again the screen is back at "Choose file"; no stale preview.
- [ ] Change the file on disk after the preview, then import: refused as
      changed; pick and preview again works.
- [ ] Encrypted backup export: a weak backup password is refused; a strong one
      writes the file; an existing target is refused.
- [ ] Re-import that backup into a second vault (a second state dir with a new
      vault): the backup password alone is enough, no Secret Key; a wrong
      backup password shows "wrong backup password or damaged backup"; the
      active items arrive, trash is not imported.
- [ ] Plaintext export: the confirmation screen shows first and the file
      cannot be picked before the box is ticked; after confirming, the file is
      mode 0600 (`ls -l`) and reads back as the same items.
- [ ] Plaintext export into a Syncthing folder (a folder with `.stfolder`) or
      the vault's own folder: refused with an explanation, nothing written,
      before the password is asked.
- [ ] Plaintext export over an existing file: refused, the file is untouched.
- [ ] CSV formula warning: an item whose title starts with `=` (for example
      `=1+1`); export as CSV and see the warning about risky cells; open the
      file in a text editor, not a spreadsheet.
- [ ] Turkish (`LANG=tr_TR.UTF-8`) and English: every label, dialog, result and
      error on both screens is translated (the parser's warnings stay
      English, deferred); no CSP violation reported.

## Browser pairing dialog and Browsers settings

Not run by an agent: the dialog and the Settings section were only built and
type-checked. Use a throwaway state directory, as in "Onboarding", and a throwaway
browser profile. Rebuild the CLI first (Setup). Build the extension
(`cd crates/umay-ext && npm run build`) and load `dist/chromium` (or
`dist/firefox`) as an unpacked extension.

Browsers section (Settings, below "This device"):

- [ ] The section lists one row per supported browser with "Installed", "Not
      installed" or "Not found"; "Paired browsers" shows "No paired browsers."
      on a fresh state directory.
- [ ] "Install browser support": rows of found browsers become "Installed";
      the manifest file in the browser's native messaging directory has
      `path` equal to the absolute path of the `umay` CLI (not the GUI
      binary). "Remove browser support": rows become "Removed"; clicking it
      again shows "Not installed".
- [ ] Make a browser directory read-only (`chmod -w` on its
      `NativeMessagingHosts`) and install: that row says "Failed: ..." with
      the system's text, the other rows still install, nothing crashes.
- [ ] With a Flatpak or Snap browser present, the line "Flatpak and Snap
      browsers are not supported yet." shows.
- [ ] With HOME unset for the app (`env -u HOME`), the section shows the
      "cannot find your home directory" error instead of rows.

Pairing dialog (any screen, vaults locked or unlocked; needs a running agent,
so unlock a vault first, then lock it again to test the locked case):

- [ ] In the extension popup choose "Connect to Umay": within about 2 seconds
      the app shows "A browser wants to connect to Umay", the browser name
      "as it names itself", and a focused 6-digit field. Connect stays
      disabled until six digits are typed; letters and spaces are dropped;
      Escape does nothing.
- [ ] Type the code the browser shows, press Connect: the dialog closes with
      the short notice "Connected."; the browser page says connected; the
      browser appears under "Paired browsers" with today's date.
- [ ] Wrong code: the dialog says the codes differ; Dismiss closes it; the
      browser page shows the pairing was rejected; nothing was added to the
      paired list. Starting again in the browser works.
- [ ] Reject: the dialog closes; the browser page shows the rejection.
- [ ] Replaced request: open the dialog, then in the browser start pairing
      again (new code). Type the OLD code and Connect: the dialog says "This
      request expired or was replaced." above the new request, whose field is
      empty; the browser that was replaced is NOT paired. The new code works.
      If instead the new request is also gone (let it expire first), the
      dialog stays open with only that message and Dismiss.
- [ ] After a refused answer (for example stop the agent between typing and
      Connect), the code field is focused again.
- [ ] Paste "123 456" into the code field: it becomes 123456 (not truncated).
- [ ] With Settings open, pair a browser: it appears under "Paired browsers"
      without leaving the screen.
- [ ] Agent stops while the dialog is open (`umay agent stop`): within about
      2 seconds the dialog closes quietly, with no error. Note: while the app
      is open, its 2-second `PairPending` poll counts as a client and resets
      the agent's one-hour no-client exit timer, so the agent does not exit on
      its own then (no security effect: a locked agent holds no keys).
- [ ] Pairing 32 browsers (or a state directory with 32 pairings) and a 33rd
      with the right code: the dialog says the device already has the most
      paired browsers; remove one in Settings and pair again works.
- [ ] A browser label with markup: build the extension with its label set to
      `<img src=x onerror=alert(1)>` (or pair through a test host), the
      dialog and the paired list show it as plain text; no alert, no CSP
      violation.
- [ ] Paired list: "Remove" asks "Remove {name}?" and "That browser must pair
      again."; Cancel keeps it; confirm removes it. The removed browser's next
      request (autofill lookup) is refused and it must pair again.
- [ ] Turkish (`LANG=tr_TR.UTF-8`) and English: every label, notice and error
      above is translated; the date follows the language.
- [ ] `umay browser pair` still works in a terminal while the app is open: the
      dialog and the terminal compete for the same request; whichever answers
      first wins, the other says it is gone or sees nothing waiting.

## Kanat look, appearance, language, disclaimer

Not run by an agent: no check below was done in a live window. Use a throwaway
state directory as in "Onboarding". Run each line in both themes where it says so; note
the web view (WebKitGTK here; WebView2 and WKWebView when tested there).

Look and appearance:

- [ ] Theme "Light", "Dark" and "System": with "System", switch the OS theme
      while the app is open; the app follows live, without a restart.
- [ ] Each of the five accents (gold, rose, lavender, sea, sage) in both
      themes: button text is readable by eye, the focus ring is visible on
      buttons, fields, list items and the vault look picker.
- [ ] "Calm" decoration: no wing animation, no idle flap, no hover lift.
- [ ] OS reduce-motion on with "Lively": every animation and transition is
      off. Toggle reduce-motion while the app is open: it re-applies live.
- [ ] Wing keyframes: the unlock and lock overlays open and fold the wings
      (WebKitGTK; WebView2 and WKWebView when tested). Any key and any click
      skips the animation. Typing right after unlock reaches the vault view
      (the first characters of a search are not lost).
- [ ] `transform` on the main window during the 480 ms animation versus open
      dialogs (an open confirm dialog or the look picker while unlocking or
      locking): no dialog jumps or is clipped.
- [ ] The sidebar brand emblem (and the disclaimer emblem) also play the wing
      animation during unlock and lock. Known and visual only; judge it.
- [ ] Hover lift on cards and list items, and the TOTP ring progress: smooth,
      correct, no flicker. The `::after` hover shadow is not clipped at the
      edges of a card or list item.
- [ ] A short window (about 500 px high): the sidebar stays usable and
      scrolls; nothing overlaps.
- [ ] Light theme: the selected card's border is not too heavy with each
      accent.
- [ ] The unlock error text (wrong password) is readable in the dark theme at
      dawn and at dusk (the daypart tint). Danger is also marked by text,
      never by colour alone.
- [ ] The unlock screen left open across 17:00 shows the daypart tint
      changing within about 10 minutes and the greeting refreshing with it.
- [ ] Startup: kill the agent (or make it hang) and start the app: the window
      is not blank for long; it shows "loading" and then the screen.

Per-vault colour and icon:

- [ ] The vault's colour and icon show in the unlock badge, the vault
      switcher and Settings > Vaults.
- [ ] The vault look picker (Change look): it opens as a native dialog and
      focuses the first control; Escape closes it; focus returns to the
      "Change look" button; arrow keys move between the choices.
- [ ] Press Escape a second time while a save is in flight (WebView2 closes
      a native dialog on its own): the picker does not get stuck and the
      saved look is the last one chosen.
- [ ] Choose several looks quickly: the last one wins; an error reverts the
      radios.
- [ ] The avatar tint in the item list uses the vault palette: judge whether
      it reads as the vault's colour (known, visual call); the lavender
      avatar letter is readable.

Language:

- [ ] Settings > Language (System, English, Turkish): the whole app changes at
      once, including the tray tooltip and menu labels, and the native open
      and save dialog filter labels (import, export, Recovery Kit save).
- [ ] The choice persists across restarts; "System" follows `LANG`.

Disclaimer and About:

- [ ] Fresh profile: the experimental disclaimer appears before the first
      vault is created; "I understand" continues; it does not return after a
      restart. Escape and clicking outside do nothing.
- [ ] A profile that existed before the upgrade, with its vault already
      unlocked: the disclaimer replaces the vault view on the next start
      (planned), and after "I understand" the vault view returns unlocked.
- [ ] Settings > About: the version equals `umay --version`; it says
      experimental and "has not been independently audited"; the disclaimer
      text is readable there; licence shown.
- [ ] The experimental line on the unlock screen is present and readable.

Import preview and Recovery Kit:

- [ ] Import a file that produces warnings in Turkish: the preview "Details"
      show Turkish sentences, no secret value appears. Fixed English field
      labels inside the Turkish too-long sentence and the English TOTP detail
      are known (deferred).
- [ ] Recovery Kit text file saved from the app: the QR in the file scans
      with a phone and yields the Secret Key.
- [ ] Print the Recovery Kit in the dark theme: it comes out black on white
      (no light grey text, no glass background).
- [ ] The same QR check for `umay init` / the CLI kit save.

## Motion and layout

Not run by an agent: no check below was done in a live window. Use a throwaway
state directory as in "Onboarding". Run the motion lines under "Lively",
"Calm" and with the OS reduce-motion setting on.

Motion:

- [ ] "Lively": switching screens, opening dialogs, list rows appearing and
      the generator output all move softly (short fade or slide). Nothing
      blocks input while it moves.
- [ ] "Calm": the same actions change instantly or with a plain fade; no
      slide, no stagger.
- [ ] OS reduce-motion on, with "Lively": no animation at all. Toggle it
      while the app is open: it re-applies live.
- [ ] Copy a password: a feather rises from the copy button and a check mark
      appears; under "Calm" or reduce-motion only the check mark shows.
- [ ] Unlock a vault with many items: the list sweeps in once, not on every
      keystroke of a search.
- [ ] An empty vault: the emblem breathes slowly; it stops under "Calm" and
      reduce-motion.

Layout and text:

- [ ] Full screen at 1920x1080: the list and the detail pane use the width
      sensibly, nothing stretches into very long lines, no large empty areas.
- [ ] A 1280x720 window: no horizontal scroll, nothing is cut off, the
      sidebar, list and detail pane all remain usable.
- [ ] Settings > Vaults at a narrow window width: each vault row wraps its
      buttons below the name instead of overflowing.
- [ ] Text is comfortably readable at the default size in both themes; no
      label is clipped by the slightly larger text (check buttons, tabs,
      the unlock screen, dialogs; Turkish and English).

Locking:

- [ ] KDE: with the app open on a vault list, lock the screen (Meta+L) and
      unlock the session: the app shows the unlock screen by itself, without
      any click.
- [ ] With the window in the background, let the vault lock (`umay lock` or
      the idle timeout), then bring the window to the front: it shows the
      unlock screen, not a stale vault list or an error.

## macOS (later)

- [ ] Every Linux line above, with the Keychain Secret Key store.
- [ ] Screen capture exclusion (`content_protected`): screenshots and screen
      recordings show the window as blank.
- [ ] Tray tooltip and menu labels in both languages.

## Windows (later)

- [ ] Every Linux line above, with the DPAPI Secret Key store.
- [ ] Screen capture exclusion (`content_protected`): screenshots and screen
      recordings show the window as blank.
- [ ] Tray tooltip and menu labels in both languages.
