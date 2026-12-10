#!/bin/sh
# Usage: check-version.sh <tag>
# The tag must be "v" + the workspace version, and the desktop UI and browser
# extension package.json files, their package-lock.json root entries and the
# workspace members' entries in Cargo.lock must carry the same version.
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <tag>" >&2
    exit 2
fi
tag=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)

# First `version = "x"` inside [workspace.package].
ws=$(awk '
    /^\[/ { in_ws = ($0 == "[workspace.package]") }
    in_ws && /^version[[:space:]]*=/ { gsub(/^[^"]*"|".*$/, ""); print; exit }
' "$root/Cargo.toml")
if [ -z "$ws" ]; then
    echo "error: no version in [workspace.package] of $root/Cargo.toml" >&2
    exit 1
fi

pkg_version() {
    sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

fail=0
if [ "$tag" != "v$ws" ]; then
    echo "error: tag $tag does not match workspace version v$ws" >&2
    fail=1
fi
for f in crates/umay-gui/ui/package.json crates/umay-ext/package.json; do
    v=$(pkg_version "$root/$f")
    if [ "$v" != "$ws" ]; then
        echo "error: $f has version '$v', workspace version is $ws" >&2
        fail=1
    fi
done
# package-lock.json: the root version is the first "version" inside the
# "packages" -> "" entry, which pkg_version (first match in the file) also
# reads, because npm writes the top-level version first.
for f in crates/umay-gui/ui/package-lock.json crates/umay-ext/package-lock.json; do
    v=$(pkg_version "$root/$f")
    if [ "$v" != "$ws" ]; then
        echo "error: $f has version '$v', workspace version is $ws (run: npm install --package-lock-only)" >&2
        fail=1
    fi
done
# Cargo.lock: every workspace member (a umay-* package with no `source` line).
stale=$(awk '
    /^\[\[package\]\]/ { name = ""; ver = ""; src = 0; next }
    /^name = / { gsub(/^name = "|"$/, ""); name = $0 }
    /^version = / { gsub(/^version = "|"$/, ""); ver = $0 }
    /^source = / { src = 1 }
    /^$/ { if (name ~ /^umay-/ && !src && ver != want) print name " " ver; name = "" }
    END { if (name ~ /^umay-/ && !src && ver != want) print name " " ver }
' want="$ws" "$root/Cargo.lock")
if [ -n "$stale" ]; then
    echo "error: Cargo.lock has workspace members not at $ws (run: cargo update --workspace):" >&2
    echo "$stale" >&2
    fail=1
fi
if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "ok: $tag matches workspace, UI, extension and lock file versions ($ws)"
