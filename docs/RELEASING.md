# Releasing Umay

> **Umay has not been independently audited.** Release packages are
> experimental; the macOS and Windows builds are not signed yet.

This page is the release checklist first, then the reference for each part:
desktop packages, CLI archives, checksums and signature, the reproducible
Linux CLI, SBOMs, the release workflow, and last the list of things only a
real run can show. "Not yet verified" below means it has not run in CI yet:
everything so marked has not been proved to work.

## Who holds what

| Item | Held by | Where it is used |
|---|---|---|
| minisign secret key | the maintainer, on their own machine | `scripts/release/sign.sh`; never in CI, never in the repository |
| minisign public key | everyone; published in the README | `verify.sh`, users |
| `WEB_EXT_API_KEY`, `WEB_EXT_API_SECRET` | repository secrets (AMO account) | tag build, Firefox signing only; without them there is no Firefox file |
| `WINDOWS_CERTIFICATE` (base64 `.pfx`), `WINDOWS_CERTIFICATE_PASSWORD` | repository secrets, optional | tag build, Authenticode of the installer; without them it is unsigned |
| `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | repository secrets, optional; set all six together (the workflow tests only `APPLE_CERTIFICATE`) | tag build, signing and notarization of the `.dmg`; without them it is unsigned |
| Chrome Web Store developer account | the maintainer, by hand | the upload in step 6; no credential is in CI |
| AUR account and its SSH key | the maintainer, by hand | pushing `packaging/aur` |

The workflow passes each secret only to the step that uses it. No secret is
ever committed.

## Release checklist

Once, before the first release (the order matters):

1. Keep the minisign secret key off every shared machine. The public key
   (key id `27744646600CC520`) is published in the README ("The minisign
   public key"); if the key is ever replaced, change it there and in the
   release notes.
2. First upload to the Chrome Web Store, by hand, of a store build (see
   "Chrome Web Store" below). The store assigns the extension id.
3. Copy that id into `CHROMIUM_RELEASE_ID` in
   `crates/umay-app/src/native/ids.rs`, and add the store's public key to the
   development manifest if you want a development build to keep the same id
   (see below). Commit it. Until this is done the tag build fails on
   `check-release-ids.sh`, on purpose.
4. Update the AUR `PKGBUILD` checksums with `updpkgsums` and regenerate
   `.SRCINFO`.

For every release:

1. Set the version in three places: `Cargo.toml` (`[workspace.package]`),
   `crates/umay-gui/ui/package.json` and `crates/umay-ext/package.json`.
   Then refresh the lock files and commit them: `cargo update --workspace`
   (changes only the workspace members' entries in `Cargo.lock`; every
   `--locked` build fails without it) and `npm install --package-lock-only`
   in `crates/umay-gui/ui` and in `crates/umay-ext`.
   `scripts/release/check-version.sh v<version>` checks the three versions and
   the lock files (it also runs in the workflow on a tag).
   When any dependency changed, also regenerate the third-party notices
   (`scripts/release/notices.sh .` with `cargo-about` 0.9.3 installed, see
   "Third-party notices" below) and commit `THIRD-PARTY-NOTICES.md`; CI fails
   while it is stale.
2. Dry run: `gh workflow run release.yml --ref <branch>`. Every build job must
   be green and keep its files as workflow-run artifacts; nothing is
   published. Optionally `scripts/release/repro-check.sh` locally.
3. Tag and push: `git tag v<version> && git push origin v<version>`. The
   workflow builds everything and creates a **draft** release holding every
   file and `SHA256SUMS`. It never signs and never publishes.
4. Download the draft's files into an empty folder, sign and verify on your
   machine:

   ```sh
   UMAY_MINISIGN_KEY=<path to secret key> scripts/release/sign.sh <dir>
   scripts/release/verify.sh <dir> <public key file>
   ```

5. Upload `SHA256SUMS.minisig` to the draft
   (`gh release upload v<version> <dir>/SHA256SUMS.minisig`), read the notes,
   publish the release by hand.
6. Upload the Chrome Web Store `.zip` from the release by hand (see below).
7. Publish the AUR package: bump `pkgver`, `updpkgsums`, `makepkg
   --printsrcinfo > .SRCINFO`, build in a clean chroot, push.
8. Check the attestations (`gh attestation verify <file> --repo
   yetece1/umay`) and that the README commands work on the published files.

### Chrome Web Store

The store refuses a manifest with `key`, so the upload file is built with
`npm run build:store` (the workflow does this and attaches
`umay-ext-<version>-chromium.zip`). On the first upload the store assigns the
extension id (a 32-letter id of `a` to `p`) and holds the key that pins it.
Copy the id into `CHROMIUM_RELEASE_ID` (`ids.rs`; the line must stay a single
`pub const CHROMIUM_RELEASE_ID: Option<&str> = Some("...");` for
`check-release-ids.sh`). If you want a development build to carry the same
id, take the public key from the store's developer dashboard (package tab) and
put it in `CHROMIUM_DEV_PUBLIC_KEY` in both `ids.rs` and
`crates/umay-ext/scripts/manifest.mjs`, and update `CHROMIUM_DEV_ID`; a test
checks that the two copies agree. Otherwise leave the development key alone:
development builds then keep their own id, which only debug builds accept.
Release builds of `umay` refuse the development id (checked by
`check-dev-id-refused.sh`).

### Firefox (AMO)

With the AMO secrets set, a tag build signs the extension as an unlisted
add-on (`crates/umay-ext/scripts/sign-firefox.sh`) and attaches
`umay-ext-<version>-firefox.xpi`. An unsigned `.xpi` does not install in
release Firefox, so without the secrets the run only warns and the release has
no Firefox file. AMO signs a version once: a re-run of the same tag fails at
that step, so bump the version instead.

## Reference

### Desktop packages

Every desktop package installs `umay` next to the app executable `umay-gui`,
because the app starts the agent, the native messaging host and the clipboard
helper from the `umay` in its own directory (`cli_exe_path` in
`crates/umay-gui/src/core.rs`).

| Package | App | `umay` |
|---|---|---|
| `.deb`, `.rpm` | `/usr/bin/umay-gui` | `/usr/bin/umay` |
| Windows NSIS (per user) | `<install dir>\umay-gui.exe` | `<install dir>\umay.exe` |
| macOS `.dmg` (universal) | `Umay.app/Contents/MacOS/umay-gui` | `Umay.app/Contents/MacOS/umay` |

The bundling settings live in `crates/umay-gui/tauri.bundle.conf.json`, not in
`tauri.conf.json`: `externalBin` there makes `tauri-build` copy the staged
`umay` into the target directory on every build, which would replace the
test build of `umay` that `cargo test` uses. Pass the file only when making
packages. The package version is the workspace version (`Cargo.toml`;
`tauri.conf.json` has no `version`).

Steps, from a clean tree (the UI must be built first, see README):

```sh
scripts/release/stage-cli.sh <target-triple>
cd crates/umay-gui
cargo tauri build --config tauri.bundle.conf.json --target <target-triple> \
    --features custom-protocol --bundles <bundles> -- --locked
```

`stage-cli.sh` builds the release `umay` and copies it to
`crates/umay-gui/binaries/umay-<target-triple>[.exe]` (git-ignored), the name
Tauri's `externalBin` expects; Tauri installs it as `umay[.exe]`. For macOS
use the target `universal-apple-darwin` for both commands; `stage-cli.sh` then
stages `umay-aarch64-apple-darwin` and `umay-x86_64-apple-darwin` as well as
the `lipo`-joined `umay-universal-apple-darwin`: `cargo tauri build` builds
each architecture separately and `tauri-build` needs the per-architecture
file for each, while the bundle takes the universal one.
`--features custom-protocol` is required: `cargo tauri build` enables only
Tauri's own `custom-protocol` feature, and a release `umay-gui` refuses to
compile without its own. Everything after `--` goes to `cargo build`, hence
`--locked` there.

| System | `<target-triple>` | `<bundles>` | Output (`target/<target-triple>/release/bundle/`) |
|---|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `deb,rpm` | `deb/Umay_<version>_amd64.deb`, `rpm/Umay-<version>-1.x86_64.rpm` |
| Linux aarch64 | `aarch64-unknown-linux-gnu` | `deb,rpm` | `deb/…_arm64.deb`, `rpm/…aarch64.rpm` |
| Windows | `x86_64-pc-windows-msvc` | `nsis` | `nsis/Umay_<version>_x64-setup.exe` |
| macOS | `universal-apple-darwin` | `dmg` | `dmg/Umay_<version>_universal.dmg` |

#### Linux

Runtime dependencies: Tauri adds WebKitGTK 4.1 and GTK 3 itself. The bundle
config adds D-Bus (`umay` and `umay-gui` link `libdbus-1.so.3` for the Secret
Service) and Ayatana AppIndicator for the tray icon: the tray library is
loaded at run time (`dlopen`), so it is not a linked library, and Tauri adds
it only when the app crate has its own `tray-icon` feature (here it is set on
the workspace `tauri` dependency).

| | `.deb` `Depends` | `.rpm` `Requires` |
|---|---|---|
| from the config | `libdbus-1-3`, `libayatana-appindicator3-1` | `libdbus-1.so.3()(64bit)`, `libayatana-appindicator3.so.1()(64bit)` |
| added by Tauri | `libwebkit2gtk-4.1-0`, `libgtk-3-0` | `libwebkit2gtk-4.1.so.0()(64bit)`, `libgtk-3.so.0()(64bit)` |

The `.rpm` names libraries, not packages, as Tauri does, so it resolves on
Fedora (`dbus-libs`, `libayatana-appindicator-gtk3`, `webkit2gtk4.1`, `gtk3`)
and other RPM distributions alike; `(64bit)` is right for x86_64 and aarch64.

#### Windows installer

Per-user install (`installMode: currentUser`, no administrator rights).
`crates/umay-gui/windows/hooks.nsh` adds:

- Before copying files, and before uninstalling: the same "is it running"
  check Tauri does for the app, for `umay.exe` (agent, native messaging host,
  clipboard helper keep it open).
- After install: "Add umay to PATH?" (default No). Yes appends the install
  folder to the user's PATH (`HKCU\Environment\Path`). Silent (`/S`) and
  passive (`/P`) installs never ask and never change PATH. No question when
  the folder is already on PATH.
- Before uninstall: `umay.exe browser uninstall` (removes the browsers'
  native messaging manifests and registry keys), then removes every PATH
  entry exactly equal to the install folder (compared without case); other
  entries keep their text and order.
- A user PATH longer than 1023 characters (the NSIS string limit of Tauri's
  NSIS build) is never written: the installer says so and the user adds the
  folder by hand; the uninstaller logs it.

Upgrades keep browser support and the PATH entry. Tauri's reinstall page
runs the old uninstaller in place (`uninstall.exe _?=<install dir>`) before an
upgrade, while a normal uninstall first copies itself to `%TEMP%` and runs
from there. So the hook skips `browser uninstall` and the PATH change when the
uninstaller runs from the install folder (`$EXEDIR == $INSTDIR`). Caveats:

- An upgrade into a different install folder leaves the browsers'
  manifests pointing to the old `umay.exe`, which is gone: turn browser
  support on again in Settings, Browsers. The old PATH entry stays as well;
  remove it by hand.
- Running `uninstall.exe _?=<dir>` by hand is treated the same way and skips
  this cleanup (see docs/UNINSTALL.md for doing it by hand).

### CLI archives, checksums and signature

- `scripts/release/package-cli.sh <triple> <out-dir>` writes
  `umay-<version>-<triple>.tar.gz` (`.zip` for Windows). It takes the binary
  from `stage-cli.sh` and is deterministic: sorted entries, mtime from
  `SOURCE_DATE_EPOCH` (default: last commit time), owner 0, `gzip -n`. On
  macOS it needs GNU tar (`brew install gnu-tar`, found as `gtar`). The zip
  is written by `zip-deterministic.py` (Python is on every runner; `zip` is
  not guaranteed in Windows Git Bash).
- `scripts/release/checksums.sh <dir>` writes `<dir>/SHA256SUMS`.
- `scripts/release/sign.sh <dir>` signs it with minisign. This runs on the
  maintainer's machine after downloading the draft release's artifacts, with
  `UMAY_MINISIGN_KEY=<path to secret key>`; the key never goes to CI and no
  key lives in the repository. The public key is published in the README at
  the first release.
- `scripts/release/verify.sh <dir> <public-key-file>` runs `minisign -V` and
  `sha256sum -c`; users do the same by hand.

Checked locally with a throwaway key: sign and verify pass; one flipped byte
in an artifact and an edited `SHA256SUMS` both fail. Not yet verified in CI: the
macOS `universal-apple-darwin` archive and the Windows `.zip` (neither can be
built here), and `gtar` on the macOS runner.

### Reproducible Linux CLI

`scripts/release/build-cli.sh <triple>` is the one way release `umay`
binaries are built (`stage-cli.sh`, and so `package-cli.sh`, call it):
`--locked`, `SOURCE_DATE_EPOCH` = last commit time, `--remap-path-prefix` for
the source dir, `$CARGO_HOME` and `$RUSTUP_HOME` and the target dir, and `-C strip=symbols`. `RUSTFLAGS` is
set to that fixed value (the caller's `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`,
`CARGO_BUILD_RUSTFLAGS` and rustc wrappers are dropped).
`scripts/release/repro-check.sh` exports `HEAD` into two different absolute
paths, builds each with its own target dir and compares the SHA-256 of the two
binaries (uncommitted changes are not built; on a mismatch the trees are kept
and a `diffoscope` command is printed). Only the Linux x86_64 CLI is claimed
reproducible, and only on the same toolchain and the same system libraries
(the CLI links glibc dynamically); macOS and Windows builds are not checked.

### Third-party notices

`scripts/release/notices.sh <out-dir>` writes `THIRD-PARTY-NOTICES.md`: the
licence texts and source addresses of the Rust crates (`cargo-about` 0.9.3,
installed as a tool with `cargo install --locked cargo-about@0.9.3 --features
cli`; configuration in `about.toml`, template `about.hbs`, the accepted
licences and targets mirror `deny.toml`) and of the production npm packages of
the desktop interface and the extension (`npm-notices.mjs`, from the lockfiles
installed with `npm ci --omit=dev` in a temporary copy). The output is
deterministic (generated twice, byte-identical). The committed copy at the
repository root is checked by the `notices` job in `ci.yml`. It ships in the CLI archives,
the deb/rpm/NSIS/dmg packages (Tauri `resources`; under `/usr/lib/Umay/` in deb and rpm),
the AUR package (`/usr/share/licenses/umay/`), the extension builds (npm part
only) and as a release file. `is-reference` ships no licence file: the script
prints the standard MIT text with the author from its `package.json`.

### SBOMs

`scripts/release/sbom.sh <out-dir>` writes CycloneDX 1.5 JSON: the Rust
dependency trees of `umay-cli` and `umay-gui` (`cargo-cyclonedx` 0.5.10, from
`cargo cyclonedx`; one file per shipped binary, not one merged file) and the
production npm trees of the desktop UI and the extension
(`@cyclonedx/cyclonedx-npm` 7.0.1 through `npx`, from the lockfiles). Both
tools are release-side only; the versions are pinned in the script and must
match `release.yml`. The script refuses a different `cargo-cyclonedx` version.
The npm half was run here and gave CycloneDX 1.5 files with 19 (UI) and 18
(extension) components. The cargo half is not yet verified in CI unless noted
otherwise below.

What `repro-check.sh` exercises: different source paths, different target dirs
and different `$CARGO_HOME` paths (a symlink to the real one under two names).
Not exercised: a different `$RUSTUP_HOME` (the toolchain stays at its real
path), a different user or home directory, other system libraries. The remaps
are Unix-style paths only, so Windows builds are not claimed reproducible.
`package-cli.sh` and `verify.sh` fail on a missing archive entry and on files
that `SHA256SUMS` does not list (only `SHA256SUMS.minisig` is exempt; any other
`.minisig` is an unlisted file); `package-cli.sh` needs GNU tar for the
`.tar.gz` archives, not for the Windows `.zip`.

### Release workflow

`.github/workflows/release.yml` builds every release file. It runs for real
only in the public repository; locally it is linted with `actionlint`
1.7.12 (shellcheck on the inline scripts included), not run.

Jobs: `check` (on a tag: `check-version.sh <tag>`, `check-release-ids.sh`),
then in parallel `linux` (x86_64 on `ubuntu-latest`, aarch64 on
`ubuntu-24.04-arm`: CLI `.tar.gz`, `.deb`, `.rpm`), `windows` (CLI `.zip`,
NSIS installer), `macos` (universal CLI `.tar.gz` and `.dmg`), `extension`
(Chrome Web Store `.zip`; Firefox `.xpi`), `sbom`; then on a tag `release`
and, in a public repository, `attest`. Every build job runs
`check-dev-id-refused.sh` on its release `umay`. Permissions: `contents:
read` everywhere, `contents: write` only for `release`, `id-token: write` and
`attestations: write` only for `attest`.

Dry run: `gh workflow run release.yml --ref <branch>`. Every build job runs
and keeps its files as workflow-run artifacts; nothing is published and no
outside service is contacted (beyond fetching dependencies): the version
checks, Authenticode, Apple signing and notarization, the Firefox signing,
the draft release and the attestations all require a tag push
(`github.event_name == 'push'`), so a dispatch on a tag does not release
either. Every `actions/checkout` uses `persist-credentials: false`.

Actions are pinned to major versions like the other workflows (pin to commit
SHAs if wanted). `actions/checkout`, `setup-node`, `upload-artifact`
and `download-artifact` are on `@v4`, as in `ci.yml`, which run on Node 20;
newer majors exist; bump all workflows together.

## Verified locally and not yet verified in CI

Verified on Linux x86_64 (CachyOS) on 2026-12-09, locally:

- `.deb` and `.rpm` built with the steps above; both list `/usr/bin/umay`
  and `/usr/bin/umay-gui` side by side, the desktop entry and the icons; the
  declared dependencies are as described under Linux.
- `tauri.conf.json` merged with `tauri.bundle.conf.json` validates against
  the Tauri 2 config schema (tauri-cli 2.12.5 `config.schema.json`).
- `hooks.nsh` compiles with the NSIS 3.13 build Tauri downloads (warnings as
  errors) against Tauri's own `utils.nsh`, and its PATH logic was run under
  Wine: entry removed from the start, middle and end, case-insensitive match,
  look-alike entries (`...\Umay2`, `...\Umay\`), empty entries and `%VAR%` text
  kept, PATH that is too long left untouched, the value deleted when the
  install folder was its only entry, no change when silent; a normal
  uninstall removes the PATH entry and an in-place one (`_?=`, as the
  reinstall page runs it) keeps it.
- CLI archive, `SHA256SUMS`, `sign.sh` and `verify.sh` with a throwaway key:
  sign and verify pass; one flipped byte in an artifact and an edited
  `SHA256SUMS` both fail. The README's raw commands were run against that set.
- Two builds of the Linux x86_64 CLI from different paths give the same
  SHA-256 (`repro-check.sh`).
- SBOM: the npm half gave CycloneDX 1.5 files (19 UI, 18 extension components).
- `npm audit --omit=dev --audit-level=high` (UI and extension): 0
  vulnerabilities.
- `actionlint` on the workflows; `shellcheck` on `scripts/release/*.sh`.

Not yet verified in CI (needs CI or the real systems; not claimed to work yet):

- [ ] A dispatch run on a branch: every build job green, artifacts present,
      no release, no attestation.
- [ ] A tag run: draft release with every file and `SHA256SUMS`;
      `sign.sh`/`verify.sh` on the downloaded files; attestations present.
- [ ] A first green CI run on Linux, macOS and Windows, including the
      desktop app's `transfer` test, which hung on macOS and Windows in an
      earlier run for a cause that was never found; if it hangs again, add a
      job that runs it alone with stack dumps (the job timeout bounds it).
- [ ] Linux aarch64 `.deb`/`.rpm` (built on `ubuntu-24.04-arm`).
- [ ] `.deb` installs and runs on Debian/Ubuntu, `.rpm` on Fedora: the
      package manager resolves every dependency, the app starts the agent.
- [ ] Windows NSIS installer builds; the app finds `umay.exe` beside it; the
      CLI `.zip`; LF scripts under Git Bash, `$RUNNER_TEMP` paths, `python`
      for the zip.
- [ ] Windows hooks on a real system: the PATH question (default No) and the
      new PATH in a new terminal, `umay browser uninstall` at uninstall, the
      running-`umay` check, upgrade over an older version.
- [ ] Windows: the `job_windows` test (hangs under Wine; not run on real
      Windows yet) and the clipboard helper surviving its parent.
- [ ] macOS universal `.dmg` builds; `Umay.app/Contents/MacOS/umay` is a
      universal binary (`lipo -info`) and the app starts the agent from it;
      the universal CLI archive; `gtar` on the runner.
- [ ] Unsigned macOS/Windows packages open after the OS warning (README).
- [ ] `rustup toolchain install` (no argument; needs rustup 1.28 or later)
      reads `rust-toolchain.toml` on every runner.
- [ ] The Authenticode and Apple steps with real secrets; the AMO signing.
- [ ] The Chrome Web Store accepts the store `.zip`; the released id matches
      `CHROMIUM_RELEASE_ID`.
- [ ] SBOM: the cargo half (`cargo-cyclonedx` 0.5.10) on the runner.
- [ ] AUR: `makepkg` builds from the tag tarball in a clean chroot
      (`extra-x86_64-build`) before anything is pushed, its `check()` passes
      (the release `umay` refuses the development extension id), and the
      installed app starts once and finds `/usr/bin/umay`.
