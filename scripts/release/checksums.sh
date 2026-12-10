#!/bin/sh
# Usage: checksums.sh <dir>
# Writes <dir>/SHA256SUMS: `sha256sum` lines for every file directly in <dir>
# except SHA256SUMS and SHA256SUMS.minisig, sorted by name (C locale). Anything
# that is not a regular file (directory, symlink) is an error.
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <dir>" >&2
    exit 2
fi
cd -- "$1"

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# INT/TERM: exit non-zero; the EXIT trap then cleans up.
trap 'exit 130' INT
trap 'exit 143' TERM

# Collect names with a glob (dotfiles too); sorted by sha256sum's caller below.
n=0
list=
for f in * .[!.]* ..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    case $f in
        SHA256SUMS | SHA256SUMS.minisig) continue ;;
    esac
    if [ -L "$f" ] || [ ! -f "$f" ]; then
        echo "error: not a regular file: $f" >&2
        exit 1
    fi
    list="$list$f
"
    n=$((n + 1))
done
if [ "$n" -eq 0 ]; then
    echo "error: no files to checksum in $PWD" >&2
    exit 1
fi
# Sort in the C locale, then one sha256sum call: a failure fails the script.
sorted=$(printf '%s' "$list" | LC_ALL=C sort)
set --
while IFS= read -r f; do set -- "$@" "$f"; done <<EOT
$sorted
EOT
# One call: a failing sha256sum fails the script (no pipe in between).
sha256sum -- "$@" > "$tmp"
cat "$tmp" > SHA256SUMS
echo "wrote $PWD/SHA256SUMS ($n files)"
