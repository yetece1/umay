#!/bin/sh
# Usage: notices.sh <out-dir>
#
# Writes <out-dir>/THIRD-PARTY-NOTICES.md: the licence texts and source
# locations of the Rust crates (cargo-about) and the production npm packages
# of the desktop interface and the browser extension. Deterministic: the same
# commit gives the same bytes (crate order and licence texts come from
# Cargo.lock and cargo-about's embedded SPDX data; npm packages are sorted).
# The committed copy at the repository root is checked by CI.
#
# Pinned release-side tool (not a runtime dependency; keep ci.yml equal):
#   cargo install --locked cargo-about@0.9.3 --features cli
# Needs Node and network access to the registries (cargo fetch, npm ci).
set -eu

CARGO_ABOUT_VERSION=0.9.3

if [ $# -ne 1 ]; then
    echo "usage: $0 <out-dir>" >&2
    exit 2
fi
mkdir -p -- "$1"
out=$(CDPATH='' cd -- "$1" && pwd)
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    echo "error: the working tree has changes; commit or stash them before generating the notices" >&2
    exit 1
fi

have=$(cargo about --version 2>/dev/null || true)
echo "cargo-about: ${have:-not installed} (pinned $CARGO_ABOUT_VERSION)"
case $have in
    *" $CARGO_ABOUT_VERSION") ;;
    *)
        echo "error: install it with: cargo install --locked cargo-about@$CARGO_ABOUT_VERSION --features cli" >&2
        exit 1
        ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Rust crates. `--locked` keeps Cargo.lock as it is.
cargo about generate --locked --all-features --config about.toml --output-file "$work/rust.md" about.hbs

# npm: production dependencies only, installed from the lockfiles into temporary
# copies so the working tree is not touched. --ignore-scripts: nothing runs.
for pkg in crates/umay-gui/ui crates/umay-ext; do
    d=$work/npm/$pkg
    mkdir -p "$d"
    cp "$pkg/package.json" "$pkg/package-lock.json" "$d/"
    (cd "$d" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error)
done
node "$root/scripts/release/npm-notices.mjs" "$work/npm/crates/umay-gui/ui" "$work/npm/crates/umay-ext" > "$work/npm.md"

# Assemble in a temporary file, then move, so an interrupted run leaves no
# half-written notices.
cat "$work/rust.md" > "$work/THIRD-PARTY-NOTICES.md"
printf '\n' >> "$work/THIRD-PARTY-NOTICES.md"
cat "$work/npm.md" >> "$work/THIRD-PARTY-NOTICES.md"
mv "$work/THIRD-PARTY-NOTICES.md" "$out/THIRD-PARTY-NOTICES.md"
echo "wrote $out/THIRD-PARTY-NOTICES.md"
