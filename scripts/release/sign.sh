#!/bin/sh
# Usage: UMAY_MINISIGN_KEY=<path to secret key> sign.sh <dir>
#
# Signs <dir>/SHA256SUMS with minisign, producing SHA256SUMS.minisig. Run on
# the maintainer's machine after downloading the draft release's artifacts;
# the secret key never goes to CI. The key path comes from the environment
# only; there is no default, and no key is ever kept in the repository.
# minisign asks for the key's password itself.
set -eu

if [ $# -ne 1 ]; then
    echo "usage: UMAY_MINISIGN_KEY=<secret key> $0 <dir>" >&2
    exit 2
fi
dir=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)

if [ -z "${UMAY_MINISIGN_KEY:-}" ]; then
    echo "error: set UMAY_MINISIGN_KEY to the path of the minisign secret key" >&2
    exit 1
fi
if [ ! -f "$UMAY_MINISIGN_KEY" ]; then
    echo "error: no such key file: $UMAY_MINISIGN_KEY" >&2
    exit 1
fi
if [ ! -f "$dir/SHA256SUMS" ]; then
    echo "error: $dir/SHA256SUMS not found (run checksums.sh first)" >&2
    exit 1
fi
version=$(awk '
    /^\[/ { in_ws = ($0 == "[workspace.package]") }
    in_ws && /^version[[:space:]]*=/ { gsub(/^[^"]*"|".*$/, ""); print; exit }
' "$root/Cargo.toml")

# Never sign a SHA256SUMS that does not match the files next to it.
(cd -- "$dir" && sha256sum --strict -c SHA256SUMS >/dev/null)

minisign -S -s "$UMAY_MINISIGN_KEY" -m "$dir/SHA256SUMS" \
    -t "umay $version release checksums" -c "umay $version SHA256SUMS"
echo "wrote $dir/SHA256SUMS.minisig"
