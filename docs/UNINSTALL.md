# Removing Umay

Umay is experimental software. Umay has not been independently audited. This page
lists what Umay leaves on your computer and how to remove it. Removing the
program is one step (below, "Remove the package"); what Umay wrote outside the
package is a few more.

> **Warning: your vault files are not removed by any of this.**
>
> - A vault is a file you chose when you ran `umay init` (or created in the
>   app), usually in a sync folder. Nothing below deletes it, and nothing below
>   needs to.
> - Before you remove the profile (step 3), make sure you still have your
>   **Recovery Kit** and, if you want to keep your data, an **encrypted
>   export** (`umay export backup <file>`). The other `umay export`
>   subcommands write plaintext files.
> - If you have lost the Recovery Kit, `umay recovery-kit` shows it again (it
>   asks for the master password). Do that before you remove the Secret Key.
> - Removing the Secret Key from this device without the Recovery Kit makes
>   your vaults **unrecoverable**: the vault file is protected by the master
>   password and the Secret Key together, and nobody can recover either for
>   you.

## Remove the package

If you installed the Linux or macOS package, run step 1 first: those packages
cannot clean up per-user files, and step 1 needs the `umay` program. Packages
never touch your vault files or your state directory.

| How you installed | Remove |
|---|---|
| `.deb` (Debian, Ubuntu) | `sudo apt remove umay` (`dpkg -l umay` shows it is installed) |
| `.rpm` (Fedora, openSUSE) | `sudo dnf remove umay` on Fedora, `sudo zypper remove umay` on openSUSE (`rpm -q umay` shows it is installed) |
| Arch (AUR) | `sudo pacman -R umay` |
| Windows installer | Settings, Apps, Installed apps (Apps & Features), Umay, Uninstall. The uninstaller runs `umay browser uninstall` for you and removes the PATH entry the installer added. It keeps your vaults, your state directory and the Secret Key. |
| macOS `.dmg` | Quit Umay, drag `Umay.app` from Applications to the Trash. It does not run `umay browser uninstall` and does not remove anything else |
| CLI archive | Delete the unpacked folder (and the copy you put on your PATH) |

On Linux and macOS, `umay browser uninstall` must therefore be run **before**
you remove the package or the app (step 1). On Windows the uninstaller does it,
unless you upgraded in place or ran `uninstall.exe _?=<dir>` yourself; then do
step 1 by hand. If the program is already gone, steps 2 to 6 below list
everything by hand. These package steps were derived from how the packages are
built; they have not been run on a real macOS or Windows system.

Do the steps in this order. Paths below are the defaults; if you used
`--state-dir` or `UMAY_STATE_DIR`, your state directory is where you pointed it.

## 1. Remove browser support

Run this first, while `umay` is still installed:

```
umay browser uninstall
```

In the desktop app you can do the same under Settings, Browsers, "Remove
browser support". Either one removes the native messaging manifests (step 2)
and, on Windows, the registry keys. The command prints `removed for <browser>`
for each browser it cleaned up.

Then remove the Umay extension from each browser in the browser's own
extension page. Paired browsers are listed under Settings, Browsers, and in
`umay browser list`; pairings are stored in the state directory (step 4) and go
away with it. To drop them earlier, use `umay browser remove` or the "Remove"
button there.

## 2. Native messaging manifests

`umay browser uninstall` removes all of these. If you can no longer run it,
delete the files by hand. The host name is `app.umay.host`. Umay writes
manifests for Chrome, Chromium, Edge, Brave and Firefox only, and only for
browsers whose data directory exists. Browsers installed as Flatpak or Snap
are not supported.

Uninstalling leaves the now-empty `NativeMessagingHosts` (or
`native-messaging-hosts`) directories in place. They are harmless and may be
deleted if empty.

### Linux

`$XDG_CONFIG_HOME` defaults to `~/.config`.

| Browser | File |
|---|---|
| Chrome | `$XDG_CONFIG_HOME/google-chrome/NativeMessagingHosts/app.umay.host.json` |
| Chromium | `$XDG_CONFIG_HOME/chromium/NativeMessagingHosts/app.umay.host.json` |
| Edge | `$XDG_CONFIG_HOME/microsoft-edge/NativeMessagingHosts/app.umay.host.json` |
| Brave | `$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/NativeMessagingHosts/app.umay.host.json` |
| Firefox | `~/.mozilla/native-messaging-hosts/app.umay.host.json` |
| Firefox (also, if `$XDG_CONFIG_HOME/mozilla` exists) | `$XDG_CONFIG_HOME/mozilla/native-messaging-hosts/app.umay.host.json` |

### macOS

All under `~/Library/Application Support/`:

| Browser | File |
|---|---|
| Chrome | `Google/Chrome/NativeMessagingHosts/app.umay.host.json` |
| Chromium | `Chromium/NativeMessagingHosts/app.umay.host.json` |
| Edge | `Microsoft Edge/NativeMessagingHosts/app.umay.host.json` |
| Brave | `BraveSoftware/Brave-Browser/NativeMessagingHosts/app.umay.host.json` |
| Firefox | `Mozilla/NativeMessagingHosts/app.umay.host.json` |

### Windows

The manifests are two files in the Umay state directory
(`%LOCALAPPDATA%\Umay\`), in a `native-messaging` folder:

- `app.umay.host.chromium.json` (Chrome, Chromium, Edge, Brave)
- `app.umay.host.firefox.json` (Firefox)

Browsers find them through these per-user registry keys, whose default value is
the manifest path. Delete the key `app.umay.host` under each (all under
`HKEY_CURRENT_USER`):

| Browser | Key |
|---|---|
| Chrome | `Software\Google\Chrome\NativeMessagingHosts\app.umay.host` |
| Chromium | `Software\Chromium\NativeMessagingHosts\app.umay.host` |
| Edge | `Software\Microsoft\Edge\NativeMessagingHosts\app.umay.host` |
| Brave | `Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.umay.host` |
| Firefox | `Software\Mozilla\NativeMessagingHosts\app.umay.host` |

Umay deletes only the `app.umay.host` key itself. The parent
`NativeMessagingHosts` keys are left, and may belong to other software.

## 3. The Secret Key on this device

The Secret Key is stored under the name `secret-key-<profile id>`, where the
profile id is 32 hex digits. `umay profile remove` deletes it and the profile
record, but only when no vault is registered on this device. So first run
`umay vault list`, then `umay vault forget <vault>` for each vault (this
forgets the vault on this device only; the file is not touched), then:

```
umay profile remove
```

It asks you to type `remove`; `--yes` skips the question. If the system
keyring is unreachable, Umay refuses rather than leave the key behind. If you
cannot run the command, remove the entry by hand:

| Platform | Where the key is | Manual removal |
|---|---|---|
| Linux | Secret Service (GNOME Keyring, KDE Wallet), item with attributes `application` = `umay` and `umay-name` = `secret-key-<profile id>` | Delete that item in your keyring manager (Seahorse, KDE Wallet Manager). With `secret-tool`: `secret-tool clear application umay umay-name secret-key-<profile id>` (not tested for this page) |
| macOS | Keychain generic password, service `umay`, account `secret-key-<profile id>` | Delete it in Keychain Access, or `security delete-generic-password -s umay -a secret-key-<profile id>` (not tested for this page) |
| Windows | DPAPI-protected file `%LOCALAPPDATA%\Umay\secrets\secret-key-<profile id>.dpapi` | Delete the file |

If you chose the owner-only file instead of the system keyring (or Umay asked
and you agreed because no keyring was available), the key is the file
`secrets/secret-key-<profile id>.secret` in the state directory (step 4), on
every platform. `umay profile remove` deletes it too.

`umay status` prints the state directory, where the Secret Key is stored and
only the first 8 hex characters of the profile id. The full 32-hex id is part
of the entry name: read it from the file name in the `secrets` folder
(file-based key, Windows), or from the keyring entry's `umay-name` attribute
or account name.

## 4. The local state directory

Device-local data (see `VAULT_FORMAT.md`, section 12.3) lives here and is never
synced:

| Platform | Directory |
|---|---|
| Linux | `$XDG_DATA_HOME/umay/`, default `~/.local/share/umay/` |
| macOS | `~/Library/Application Support/Umay/` |
| Windows | `%LOCALAPPDATA%\Umay\` |

Contents:

- `state.cbor`: device id, profile record, the list of vaults known to this
  device with their rollback protection data, settings, paired browsers
- `state.lock`
- `locks/`: write locks (`<vault id>.lock`, `agent.lock`)
- `secrets/`: only if a file-based Secret Key exists (step 3)
- `run/`: agent endpoint advert on Linux and macOS (`agent.endpoint`)
- Windows only: `native-messaging/` (step 2)

After `umay profile remove`, `state.cbor` still exists with the device id and
settings, and the lock files remain; the directory is not deleted. Stop the
agent first (`umay agent stop`), then delete the whole directory. Deleting
`state.cbor` also forgets this device's rollback protection records, which is
fine when you are removing Umay for good.

### The desktop app's WebView data

The desktop app has the Tauri identifier `dev.umay.desktop`. Tauri tells the
WebView to keep its own data (cache, local storage, cookies) in the app's
local data directory, named after that identifier. It holds no vault data or
keys, but it is left behind when you remove the package:

| Platform | Directory |
|---|---|
| Linux | `$XDG_DATA_HOME/dev.umay.desktop/`, default `~/.local/share/dev.umay.desktop/` |
| Windows | `%LOCALAPPDATA%\dev.umay.desktop\` |
| macOS | not set by Umay: macOS's own WebKit keeps the data, normally under `~/Library/WebKit/dev.umay.desktop` and `~/Library/Caches/dev.umay.desktop`; check those paths (not verified for this page) |

On Windows the NSIS uninstaller has a "Delete the application data" checkbox.
It removes `%APPDATA%\dev.umay.desktop` and `%LOCALAPPDATA%\dev.umay.desktop`,
that is the WebView data above. It does not touch the Umay state directory
(`%LOCALAPPDATA%\Umay\`, step 4), your vaults or the Secret Key.

## 5. Runtime files

The agent (started by `umay unlock`) stops by itself after a period without
use, or with `umay agent stop`. Its socket is removed when it stops, but a
crash can leave a stale file.

- Linux: the socket `agent-<16 hex>.sock` in `$XDG_RUNTIME_DIR/umay/`. If that
  is not usable, in `<state dir>/run/`, then `$TMPDIR/umay-<uid>/` (or
  `/tmp/umay-<uid>/`). The `umay` directory inside `$XDG_RUNTIME_DIR` stays
  behind empty and can be deleted.
- macOS: the socket in `<state dir>/run/`, else `$TMPDIR/umay-<uid>/` or
  `/tmp/umay-<uid>/` when the path is too long.
- Windows: a named pipe `\\.\pipe\umay-<SID>-agent-<16 hex>`. It is not a file
  and disappears when the agent exits.

## 6. Windows: crash report exclusion

On Windows, every Umay process asks Windows Error Reporting to leave Umay
out of crash reports for this user (`WerAddExcludedApplication`, current user
only, for the executable's file name, such as `umay.exe`). Umay has no
command to undo this, and it does not name the registry location in its code.
It is a Windows setting for your user account; you may leave it, since it only
suppresses crash dumps for a program that is no longer there. If you want it
gone, look for an entry named after the executable (`umay.exe`, `umay-gui.exe`)
in your Windows Error Reporting excluded-applications list for your user, and
check Microsoft's documentation for where that list is stored on your Windows
version.

## 7. The programs

If you did not use a package (a source build, a CLI archive), delete the
programs themselves: the `umay` command line tool (`umay.exe` on Windows) and
the desktop app (`umay-gui`), wherever you put them. Packages are removed as
described under "Remove the package". Do this last: the manifests from step 2
point at the `umay` executable, and `umay browser uninstall` needs it.

## Check

- `umay status` (before you delete the program) says `Profile:         none`.
- The step 2 files and keys are gone.
- The state directory is gone.
- Your vault file still exists wherever you keep it. Delete it only if you
  are sure you will never need it.
