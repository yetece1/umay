#!/bin/sh
# Usage: sbom.sh <out-dir>
#
# Writes CycloneDX 1.5 JSON SBOMs into <out-dir>:
#   umay-cli.cdx.json, umay-gui.cdx.json  the Rust dependency trees of the two
#                                         shipped binaries (cargo-cyclonedx)
#   umay-gui-ui.cdx.json                  the desktop UI's npm tree, no dev deps
#   umay-ext.cdx.json                     the browser extension's npm tree, no dev deps
#
# Pinned release-side tools (not runtime dependencies; keep release.yml equal):
#   cargo install --locked cargo-cyclonedx@0.5.10
#   npx --yes @cyclonedx/cyclonedx-npm@7.0.1
# cargo-cyclonedx only reads `cargo metadata`; cyclonedx-npm reads
# package-lock.json (--package-lock-only), so no node_modules is needed.
set -eu

CARGO_CYCLONEDX_VERSION=0.5.10
CYCLONEDX_NPM_VERSION=7.0.1

if [ $# -ne 1 ]; then
    echo "usage: $0 <out-dir>" >&2
    exit 2
fi
mkdir -p -- "$1"
out=$(CDPATH='' cd -- "$1" && pwd)
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    echo "error: the working tree has changes; commit or stash them before producing release SBOMs" >&2
    exit 1
fi

SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

have=$(cargo cyclonedx --version 2>/dev/null || true)
echo "cargo-cyclonedx: ${have:-not installed} (pinned $CARGO_CYCLONEDX_VERSION)"
case $have in
    *" $CARGO_CYCLONEDX_VERSION") ;;
    *)
        echo "error: install it with: cargo install --locked cargo-cyclonedx@$CARGO_CYCLONEDX_VERSION" >&2
        exit 1
        ;;
esac
echo "@cyclonedx/cyclonedx-npm: $CYCLONEDX_NPM_VERSION (pinned)"

# cargo-cyclonedx writes <crate>.cdx.json next to each workspace member's
# Cargo.toml; move the two release crates out and leave the tree as it was.
# `--target all` lists the dependencies of every platform, so the Windows and
# macOS ones that ship appear too. The trap removes stray files on failure.
clean() { rm -f crates/*/*.cdx.json fuzz/*.cdx.json; }
trap clean EXIT
# INT/TERM: exit non-zero; the EXIT trap then cleans up.
trap 'exit 130' INT
trap 'exit 143' TERM
cargo cyclonedx --format json --spec-version 1.5 --target all --quiet
for crate in umay-cli umay-gui; do
    mv "crates/$crate/$crate.cdx.json" "$out/$crate.cdx.json"
    echo "wrote $out/$crate.cdx.json"
done
clean

npm_sbom() {
    # $1 = project dir (with package-lock.json), $2 = output file name
    (
        cd "$root/$1"
        npx --yes "@cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION" \
            --omit dev --package-lock-only --output-format JSON \
            --spec-version 1.5 --output-file "$out/$2"
    )
    echo "wrote $out/$2"
}
npm_sbom crates/umay-gui/ui umay-gui-ui.cdx.json
npm_sbom crates/umay-ext umay-ext.cdx.json
