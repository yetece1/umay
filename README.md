> **Status: experimental, under development.** Umay may contain bugs, including
> security bugs. It is not a replacement for established password managers.
>
> **Umay has not been independently audited.**

# Umay

Umay is an end-to-end encrypted, local-first password manager written in Rust.
It is named after Umay Ana, the protective goddess of Turkic mythology. Your
vault is one encrypted file on your own disk; there is no Umay server and no
account. You can keep that file in any folder you already synchronise.

Umay is a young project. Please read [DISCLAIMER.md](DISCLAIMER.md)
before you trust it with passwords you cannot afford to lose, and keep backups.

Privacy: Umay collects nothing and has no telemetry; see
[docs/PRIVACY.md](docs/PRIVACY.md). Source and issues:
https://github.com/yetece1/umay

## Features (v1)

- Encrypted local-first vault. The key comes from your master password and a
  random 128-bit Secret Key; a Recovery Kit is produced when you create the
  vault. Item contents and metadata (titles, URLs) are encrypted.
- Item types: login, note, card, identity, TOTP.
- Command-line interface (`umay`) with a local agent that keeps the vault
  unlocked for a limited time.
- Desktop app (Tauri) for Linux, macOS and Windows.
- Browser extension for Chromium-based browsers and Firefox. It talks to the
  local app through native messaging and never holds the vault key.
- TOTP codes (RFC 6238).
- Password and passphrase generator, and a strength meter.
- Import from Bitwarden, KeePass 2 XML, KeePassXC CSV, and Chrome and Firefox
  CSV. Export as an encrypted backup (plaintext Bitwarden export only on
  explicit request).
- Have I Been Pwned check using k-anonymity. It runs only when you ask, and
  only the first 5 characters of a SHA-1 hash leave your computer.
- Sync through any folder (Syncthing, a USB stick, a cloud-drive folder). On a
  conflict Umay produces a conflict copy that you merge with `umay merge`.

Planned for v2, not available now: server sync, passkeys, e-mail aliases,
sharing, and the iOS and Android apps (with OS autofill).

## Platforms

| Platform | v1 | What has been tested |
|---|---|---|
| Linux | delivered | CI is configured for it. Checked by hand on CachyOS with KDE Plasma: the CLI and the browser extension (Chromium and Firefox), which also exercised the agent. The desktop app's manual checklists are partly done (browse, editing, audit); the onboarding, import and export, KDE, browser pairing and Kanat look lists are still open, and so are the agent's KDE screen-lock and suspend checks. |
| macOS | delivered | CI is configured for it. Manual checks are still pending. |
| Windows | delivered | CI is configured for it. Manual checks are still pending. |
| iOS, Android | v2 | Not started. The vault format and threat model already allow for them. |

CI (GitHub Actions) is configured for Linux, macOS and Windows, but it has not
yet produced a green run on every platform, and no release has been built by
it. The first run in this repository is the first thing to check.

The manual checklists are [docs/GUI_MANUAL_TESTS.md](docs/GUI_MANUAL_TESTS.md),
[docs/EXTENSION_MANUAL_TESTS.md](docs/EXTENSION_MANUAL_TESTS.md) and
[docs/AGENT_MANUAL_TESTS.md](docs/AGENT_MANUAL_TESTS.md).

## Install and verify

Releases are on the [releases page](https://github.com/yetece1/umay/releases)
(the first is [v0.1.0](https://github.com/yetece1/umay/releases/tag/v0.1.0)).
All release files are experimental. Umay has not been independently audited.

A release is a list of files and a checksum list, `SHA256SUMS`. The maintainer
signs `SHA256SUMS` with [minisign](https://jedisct1.github.io/minisign/) and
publishes `SHA256SUMS.minisig` beside it. Verify before you install anything.

The minisign public key:

```
untrusted comment: minisign public key 27744646600CC520
RWQgxQxgRkZ0J3S4B6c7Vd8YCdjvYh/4ujZ7V6p+L6pRMClAGSwClnzv
```

Save these two lines as `umay.pub`. The key id is `27744646600CC520`. To
check `SHA256SUMS` without a file, pass the key on the command line:

```sh
minisign -Vm SHA256SUMS -P RWQgxQxgRkZ0J3S4B6c7Vd8YCdjvYh/4ujZ7V6p+L6pRMClAGSwClnzv
```

### Verify the download

Put every file of the release in one empty folder, then either run the
repository's script, which insists on the **complete** set (no file missing,
none extra) and checks the signature and every hash:

```sh
scripts/release/verify.sh <folder> umay.pub
```

or, if you downloaded only the files you want, check the signature of the
checksum list and then only the hashes of the files you have (Linux, or macOS
with GNU coreutils; on other systems compare the line of `SHA256SUMS` with
`shasum -a 256 <file>` or PowerShell `Get-FileHash <file>` by hand):

```sh
cd <folder>
minisign -Vm SHA256SUMS -p umay.pub         # reads SHA256SUMS.minisig beside it
sha256sum -c --ignore-missing SHA256SUMS    # every file you have must say OK
```

The script stops at the first failed step; `sha256sum` checks every line and
then fails if any was wrong. Do not install a file that fails or that
`SHA256SUMS` does not list. `minisign -V` also prints the trusted comment
that was signed along with the file (`sign.sh` writes the release version
there): check that it names the version you meant to install. The signature proves the checksum list came from
the holder of the minisign key; it does not prove the code is free of bugs.

### Install

| Package | File | Install |
|---|---|---|
| Debian, Ubuntu | `Umay_<version>_amd64.deb` (`arm64` too) | `sudo apt install ./Umay_<version>_amd64.deb` |
| Fedora, openSUSE | `Umay-<version>-1.x86_64.rpm` (`aarch64` too) | Fedora: `sudo dnf install ./Umay-<version>-1.x86_64.rpm`; openSUSE: `sudo zypper install ./Umay-<version>-1.x86_64.rpm` |
| Arch | AUR package `umay` (builds from the tag source; not published yet) | an AUR helper, or `makepkg -si` in a clone of the AUR repository |
| Windows | `Umay_<version>_x64-setup.exe` | run it; per user, no administrator rights; it asks whether to add `umay` to PATH |
| macOS | `Umay_<version>_universal.dmg` | open it and drag Umay to Applications |
| CLI only | `umay-<version>-<target>.tar.gz` (`.zip` on Windows) | unpack; run `umay` from the folder or copy it to a folder on your PATH |

The AUR package is built on your machine from the release tag's source tarball (checked
against the checksum in its `PKGBUILD`), so the minisign steps above do not
apply to it; check its `PKGBUILD` before you build.
The desktop packages put `umay` next to `umay-gui`; they must stay together.
The macOS command line tool is
`/Applications/Umay.app/Contents/MacOS/umay`.

SBOM files (CycloneDX JSON) list the dependencies of each build.

### Browser extension

The extension fills logins from your vault in Chromium-based browsers
(Chrome, Chromium, Brave, Edge) and in Firefox. It talks only to Umay on the
same computer, so install Umay first (the desktop app or the CLI above).

1. **Add the extension.**
   - **Chrome, Chromium, Brave, Edge:** install it from the
     [Chrome Web Store](https://chromewebstore.google.com/detail/umay/jnmklgpnhaljblibafclkinjpahlcopf).
     The `umay-ext-<version>-chromium.zip` in the release is the store upload,
     not an install file: loaded by hand it gets a different extension id,
     and a release build of Umay refuses it.
   - **Firefox (140 or newer):** download `umay-ext-<version>-firefox.xpi`
     from the [latest release](https://github.com/yetece1/umay/releases/latest)
     (check it with the minisign steps above), then open it in Firefox: drag
     the file into a Firefox window, or go to `about:addons`, the gear menu,
     "Install Add-on From File…". Mozilla has signed it, so it stays installed
     after a restart.
2. **Let your browsers start Umay.** Run `umay browser install`, or in the
   desktop app open Settings, Browsers, "Install browser support". This writes
   the native messaging host files for the browsers found on this computer.
3. **Pair the browser.** Click the Umay icon in the toolbar, then "Connect to
   Umay". The extension shows a 6-digit code. Confirm it in the desktop app
   (a dialog appears) or with `umay browser pair`, typing the same code.
4. **Use it.** On a site's login page, click the Umay icon. Only logins whose
   address matches the page are listed, and nothing is filled until you
   click; while the vault is locked the list stays empty.

Paired browsers are listed by `umay browser list` (and in Settings,
Browsers); `umay browser remove <id>` unpairs one, and
`umay browser uninstall` undoes step 2. Browsers installed as Flatpak or Snap
packages are not supported yet. To build and load the extension from source,
see [Quick start](#quick-start) and
[docs/EXTENSION_MANUAL_TESTS.md](docs/EXTENSION_MANUAL_TESTS.md).

### macOS and Windows: unsigned (experimental)

Until code-signing certificates exist, the macOS and Windows builds are not
signed by a recognised publisher. The operating system will warn you; that
warning is expected and is not a sign that the file was tampered with, which
is what the checks above are for. Do the minisign check first.

- macOS (Gatekeeper): "Umay can't be opened because it is from an unidentified
  developer". Control-click (right-click) the app, choose Open, then Open
  again. Or remove the quarantine flag once:
  `xattr -d com.apple.quarantine /Applications/Umay.app`.
- Windows (SmartScreen): "Windows protected your PC". Choose "More info", then
  "Run anyway".

If you are not comfortable with that, build from source.

Release builds are described in [docs/RELEASING.md](docs/RELEASING.md).

## Build from source

You need Rust 1.90 or newer, the declared minimum version (`rust-version` in
[Cargo.toml](Cargo.toml); it is not tested separately in CI), and
Node.js (CI uses version 26).

On Linux, install the system libraries first (Debian/Ubuntu names, as used in
CI):

```sh
sudo apt-get install -y pkg-config libdbus-1-dev libwebkit2gtk-4.1-dev \
  libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libsoup-3.0-dev
```

Build the desktop app's web interface first; every cargo build that includes
the desktop crate needs it:

```sh
(cd crates/umay-gui/ui && npm ci && npm run build)
cargo build --release -p umay-cli       # the `umay` command, in target/release/
cargo install tauri-cli --locked        # once, for the desktop app
# the desktop app:
(cd crates/umay-gui && cargo tauri build --features custom-protocol -- --locked)
```

The `umay-gui` program must stay in the same directory as `umay`: the app
starts the agent from the `umay` next to it. The installer packages put
`umay` there for you: `/usr/bin/umay` next to `/usr/bin/umay-gui` in the
`.deb` and `.rpm`, the install folder on Windows, and inside the app on macOS,
where the command-line tool is `/Applications/Umay.app/Contents/MacOS/umay`
(see [docs/RELEASING.md](docs/RELEASING.md) for how the packages are built).

`cargo build --workspace` (debug) also works. A plain release build of the
desktop crate does not; it needs the `custom-protocol` feature, which
`cargo tauri build` does not turn on by itself (it enables only Tauri's own
feature of that name), hence `--features custom-protocol` above. Build the
browser extension, which is written to `crates/umay-ext/dist/chromium` and
`crates/umay-ext/dist/firefox`:

```sh
(cd crates/umay-ext && npm ci && npm run build)
```

To run the desktop app from source:
`cargo build -p umay-cli && cd crates/umay-gui && cargo tauri dev`.
Build `umay` first: the app starts the agent from it.

## Quick start

```sh
umay init ~/Sync/personal.umay      # create a vault; shows your Recovery Kit
umay add login --title Example --url https://example.com -u me -g
umay unlock                         # keep the vault open in the agent for a while
umay list
umay get Example                    # print the password (add --help for options)
umay browser install                # let your browsers start Umay for the extension
```

`umay init` stores the Secret Key in your system keyring (Linux Secret
Service, macOS Keychain, Windows DPAPI). If there is no keyring it asks before
using an owner-only file instead. Write down the Recovery Kit and keep it
somewhere safe. There is no recovery by design: if you forget the master
password, or lose the Secret Key together with the Recovery Kit, the vault
cannot be opened. Run `umay --help`
for all commands.

For the browser extension, load `crates/umay-ext/dist/chromium` as an unpacked
extension (Firefox: `dist/firefox`, as a temporary add-on), then pair it. A
release build of Umay deliberately refuses the unpacked development extension
in Chromium-based browsers (its id is not the store's), so for local
development use a debug `umay` (`cargo build -p umay-cli`, and
`cargo tauri dev` for the app) or build with `--features dev-extension-id`
(on `umay-cli`, and on `umay-gui` for Settings, Browsers). Firefox is not
affected. Pairing: the
app (or `umay browser pair`) shows a confirmation for the waiting browser. See
[docs/EXTENSION_MANUAL_TESTS.md](docs/EXTENSION_MANUAL_TESTS.md).
When you build from source there is no menu entry: run the `umay-gui` program
from the build output, or use `cargo tauri dev` as above.

## Privacy

Umay collects no personal data, has no server and sends no telemetry. The only
network requests are the optional Have I Been Pwned check and
`umay clock check`, both of which you start yourself. See [SECURITY.md](SECURITY.md#privacy).

## Security

Read [SECURITY.md](SECURITY.md) (how to report a vulnerability, what Umay does
and does not protect), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/VAULT_FORMAT.md](docs/VAULT_FORMAT.md). We do not promise zero
vulnerabilities; we offer a process: audited libraries, a small attack
surface, fuzzing and a threat model. None of it replaces an independent audit.

## Uninstall

See [docs/UNINSTALL.md](docs/UNINSTALL.md).

## Licence

MIT OR Apache-2.0; see [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE). Use of the software is subject to the
[disclaimer](DISCLAIMER.md). The licences and sources of the third-party Rust
crates and npm packages that Umay is built from are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); every package and archive
carries a copy.

---

# Türkçe

> **Durum: deneysel, geliştirme aşamasında.** Umay, güvenlik hataları da dahil
> olmak üzere hatalar içerebilir. Yerleşik parola yöneticilerinin yerine geçmez.
>
> **Umay bağımsız bir denetimden geçmedi.**

Umay, Rust ile yazılmış, uçtan uca şifreli, yerel öncelikli bir parola
yöneticisidir. Adı Türk mitolojisindeki koruyucu tanrıça Umay Ana'dan gelir.
Kasa kendi diskinizdeki tek bir şifreli dosyadır; Umay sunucusu ve hesap yoktur.
Komut satırı, masaüstü uygulaması (Linux, macOS, Windows) ve tarayıcı eklentisi
(Chromium, Firefox) vardır. Sunucu senkronu, passkey, e-posta alias'ı, paylaşım
ve iOS/Android uygulamaları v2'de gelecektir.

İlk sürüm v0.1.0 yayımlandı: kurulum dosyaları
[sürümler sayfasındadır](https://github.com/yetece1/umay/releases/latest)
(indirdiğiniz dosyayı yukarıdaki "Verify the download" adımlarıyla doğrulayın).
Kaynaktan derlemek için yukarıdaki "Build from source" bölümüne bakın.
Önemli parolalarınızı emanet etmeden önce [DISCLAIMER.md](DISCLAIMER.md) (Türkçe bölümü dahil) dosyasını okuyun ve yedek
alın.

## Tarayıcı eklentisi

Eklenti, kasanızdaki giriş bilgilerini Chromium tabanlı tarayıcılarda (Chrome,
Chromium, Brave, Edge) ve Firefox'ta doldurur. Yalnızca aynı bilgisayardaki
Umay ile konuşur; bu yüzden önce Umay'ı (masaüstü uygulaması ya da komut
satırı) kurun.

1. **Eklentiyi ekleyin.**
   - **Chrome, Chromium, Brave, Edge:**
     [Chrome Web Mağazası](https://chromewebstore.google.com/detail/umay/jnmklgpnhaljblibafclkinjpahlcopf)
     üzerinden kurun. Sürümdeki `umay-ext-<sürüm>-chromium.zip` mağazaya
     yüklenen dosyadır, kurulum dosyası değildir: elle yüklenirse farklı bir
     eklenti kimliği alır ve Umay'ın sürüm derlemesi onu reddeder.
   - **Firefox (140 veya üstü):** `umay-ext-<sürüm>-firefox.xpi` dosyasını
     [son sürümden](https://github.com/yetece1/umay/releases/latest) indirin
     (minisign ile doğrulayın), sonra Firefox'ta açın: dosyayı bir Firefox
     penceresine sürükleyin ya da `about:addons` sayfasında dişli menüsünden
     "Dosyadan Eklenti Yükle…" seçeneğini kullanın. Mozilla tarafından
     imzalandığı için yeniden başlatmadan sonra da kurulu kalır.
2. **Tarayıcıların Umay'ı başlatmasına izin verin.** `umay browser install`
   komutunu çalıştırın ya da masaüstü uygulamasında Ayarlar, Tarayıcılar,
   "Tarayıcı desteğini kur" düğmesine tıklayın.
3. **Tarayıcıyı eşleştirin.** Araç çubuğundaki Umay simgesine, sonra
   "Umay'a bağlan" düğmesine tıklayın. Eklenti 6 haneli bir kod gösterir. Kodu
   masaüstü uygulamasında açılan pencerede ya da `umay browser pair` komutuyla
   aynı kodu yazarak onaylayın.
4. **Kullanın.** Bir sitenin giriş sayfasında Umay simgesine tıklayın. Yalnızca
   adresi sayfayla eşleşen girişler listelenir ve siz tıklamadan hiçbir şey
   doldurulmaz; kasa kilitliyken liste boş kalır.

Eşleştirilmiş tarayıcılar `umay browser list` (ve Ayarlar, Tarayıcılar) ile
görülür; `umay browser remove <id>` birini kaldırır, `umay browser uninstall`
ise ikinci adımı geri alır. Flatpak ya da Snap paketi olarak kurulan
tarayıcılar henüz desteklenmiyor.

## Bağlantılar

- Güvenlik ve zafiyet bildirimi: [SECURITY.md](SECURITY.md)
- Tehdit modeli: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Kasa biçimi: [docs/VAULT_FORMAT.md](docs/VAULT_FORMAT.md)
- Gizlilik (KVKK): Umay kişisel veri toplamaz, sunucusu ve telemetrisi yoktur;
  ağ istekleri yalnızca sizin başlattığınız isteğe bağlı sızıntı kontrolü ve
  `umay clock check` komutudur ([SECURITY.md](SECURITY.md#privacy))
- Kaldırma: [docs/UNINSTALL.md](docs/UNINSTALL.md)
- Lisans: MIT veya Apache-2.0

Umay bağımsız bir denetimden geçmedi.
