#!/bin/sh
# Usage: verify.sh <dir> <public-key-file>
# Checks <dir>/SHA256SUMS against its minisign signature, requires that the
# files in <dir> are exactly the ones SHA256SUMS lists (no extra, none
# missing), then checks every hash. Exits non-zero on the first failure.
set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 <dir> <public-key-file>" >&2
    exit 2
fi
cd -- "$1"
minisign -V -p "$2" -m SHA256SUMS

listed=$(sed 's/^[^ ]*  //' SHA256SUMS | LC_ALL=C sort)
present=
for f in * .[!.]* ..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    case $f in SHA256SUMS | SHA256SUMS.minisig) continue ;; esac
    present="$present$f
"
done
present=$(printf '%s' "$present" | LC_ALL=C sort)
if [ "$listed" != "$present" ]; then
    echo "error: files in $PWD differ from SHA256SUMS" >&2
    printf '%s\n%s\n' "$listed" "$present" | LC_ALL=C sort | uniq -u | sed 's/^/  differs: /' >&2
    exit 1
fi
sha256sum --strict -c SHA256SUMS
