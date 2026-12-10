#!/bin/sh
# Usage: package-cli.sh <target-triple> <out-dir>
#
# Writes <out-dir>/umay-<version>-<triple>.tar.gz (Linux, macOS) or .zip
# (Windows) holding the CLI-only release: umay[.exe], the licenses, README,
# THIRD-PARTY-NOTICES.md, SECURITY, DISCLAIMER and docs/UNINSTALL.md under one top-level folder.
#
# The binary comes from stage-cli.sh (so `universal-apple-darwin`, built with
# lipo, is handled in one place). The archive is deterministic: sorted
# entries, mtime fixed to SOURCE_DATE_EPOCH (default: last commit time),
# owner 0, `gzip -n`. The zip is written with zip-deterministic.py (Python is
# on every CI runner; `zip` is not guaranteed in Windows Git Bash).
set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 <target-triple> <out-dir>" >&2
    exit 2
fi
triple=$1
mkdir -p -- "$2"
out=$(CDPATH='' cd -- "$2" && pwd)
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}

version=$(awk '
    /^\[/ { in_ws = ($0 == "[workspace.package]") }
    in_ws && /^version[[:space:]]*=/ { gsub(/^[^"]*"|".*$/, ""); print; exit }
' "$root/Cargo.toml")
if [ -z "$version" ]; then
    echo "error: no version in [workspace.package]" >&2
    exit 1
fi

"$root/scripts/release/stage-cli.sh" "$triple" >&2

case $triple in
    *-windows-*) exe=umay.exe ;;
    *) exe=umay ;;
esac
staged=$root/crates/umay-gui/binaries/umay-$triple
case $triple in *-windows-*) staged=$staged.exe ;; esac

name=umay-$version-$triple
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# INT/TERM: exit non-zero; the EXIT trap then cleans up.
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$work/$name/docs"
cp "$staged" "$work/$name/$exe"
chmod 755 "$work/$name/$exe"
for f in LICENSE-MIT LICENSE-APACHE THIRD-PARTY-NOTICES.md README.md SECURITY.md DISCLAIMER.md; do
    cp "$root/$f" "$work/$name/$f"
    chmod 644 "$work/$name/$f"
done
cp "$root/docs/UNINSTALL.md" "$work/$name/docs/UNINSTALL.md"
chmod 644 "$work/$name/docs/UNINSTALL.md"
chmod 755 "$work/$name/docs" "$work/$name"

case $triple in
    *-windows-*)
        archive=$out/$name.zip
        rm -f "$archive"
        # Windows runners have `python`; `python3` there may be the Store
        # stub, which exists but does not run. Take the first that runs.
        py=
        for c in python3 python; do
            if "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
                py=$c
                break
            fi
        done
        if [ -z "$py" ]; then
            echo "error: Python 3 is required for the zip" >&2
            exit 1
        fi
        "$py" -I "$root/scripts/release/zip-deterministic.py" "$archive" "$epoch" "$work" "$name"
        "$py" -I -m zipfile -l "$archive" > "$work/list.txt"
        ;;
    *)
        # GNU tar is required (--sort); macOS ships bsdtar, Homebrew has `gtar`.
        tar=tar
        if command -v gtar >/dev/null 2>&1; then tar=gtar; fi
        if ! "$tar" --version 2>/dev/null | grep -q GNU; then
            echo "error: GNU tar is required (on macOS: brew install gnu-tar)" >&2
            exit 1
        fi
        archive=$out/$name.tar.gz
        # Each step is separate so a failing tar cannot be masked by a pipe.
        "$tar" --sort=name --format=gnu --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
            -cf "$work/archive.tar" -C "$work" "$name"
        gzip -n -9 < "$work/archive.tar" > "$archive"
        "$tar" -tzf "$archive" > "$work/list.txt"
        ;;
esac
for entry in "$exe" LICENSE-MIT LICENSE-APACHE THIRD-PARTY-NOTICES.md README.md SECURITY.md DISCLAIMER.md docs/UNINSTALL.md; do
    if ! grep -q "$name/$entry\( \|\$\)" "$work/list.txt"; then
        echo "error: $archive is missing $entry" >&2
        rm -f "$archive"
        exit 1
    fi
done
echo "wrote $archive"
