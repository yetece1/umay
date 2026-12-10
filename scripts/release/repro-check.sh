#!/bin/sh
# Usage: repro-check.sh [target-triple]
#
# Reproducibility check for the Linux CLI: exports the committed tree
# (`git archive HEAD`) into two different absolute paths, builds each with
# build-cli.sh and its own CARGO_TARGET_DIR, and compares the SHA-256 of the
# two `umay` binaries. Differing paths and target dirs are the point: they are
# what --remap-path-prefix has to hide. Uncommitted changes are NOT built.
# Default target: the host's. Needs several GB of disk; both trees are removed on success, kept on a mismatch.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
triple=${1:-$(rustc -vV | sed -n 's/^host: //p')}

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
keep=1
trap 'if [ "$keep" -eq 0 ]; then rm -rf "$work"; fi' EXIT
# Interrupted: the partial trees are useless, remove them and exit non-zero.
trap 'keep=0; exit 130' INT
trap 'keep=0; exit 143' TERM

hashes=
for name in a/one b/deeper/two; do
    src=$work/$name/src
    mkdir -p "$src"
    git archive HEAD | tar -x -C "$src"
    # A differently named CARGO_HOME (a symlink to the real one, so nothing is
    # downloaded again) exercises the $CARGO_HOME remap as well.
    ln -s "${CARGO_HOME:-$HOME/.cargo}" "$work/$name/cargo-home"
    start=$(date +%s)
    # A subshell per build: its own cwd, target dir and nothing leaks across.
    (
        cd "$src"
        CARGO_HOME=$work/$name/cargo-home CARGO_TARGET_DIR=$work/$name/target \
            "$src/scripts/release/build-cli.sh" "$triple" >&2
    )
    h=$(sha256sum "$work/$name/target/$triple/release/umay" | cut -d' ' -f1)
    echo "build $name: $h ($(($(date +%s) - start)) s)" >&2
    hashes="$hashes $h"
done

# shellcheck disable=SC2086
set -- $hashes
if [ "$1" = "$2" ]; then
    keep=0
    echo "reproducible: both builds give $1"
else
    echo "NOT reproducible:" >&2
    echo "  build 1: $1" >&2
    echo "  build 2: $2" >&2
    echo "  compare with: diffoscope $work/a/one/target/$triple/release/umay $work/b/deeper/two/target/$triple/release/umay" >&2
    echo "  (the build trees are kept in $work; delete it when done)" >&2
    exit 1
fi
