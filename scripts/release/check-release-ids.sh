#!/bin/sh
# Fails unless CHROMIUM_RELEASE_ID is set: a release build whose host accepts
# no released Chromium extension id would ship browser support that cannot work.
set -eu
# Byte ranges: in some locales (tr_TR) [a-p] does not match "i".
export LC_ALL=C

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
file=$root/crates/umay-app/src/native/ids.rs

# The pattern relies on the const being declared on a single line.
if grep -Eq '^pub const CHROMIUM_RELEASE_ID: Option<&str> = Some\("[a-p]{32}"\);' "$file"; then
    echo "ok: CHROMIUM_RELEASE_ID is set"
else
    echo "error: CHROMIUM_RELEASE_ID in $file is None or malformed;" >&2
    echo "       fill in the Chrome Web Store id first (see docs/RELEASING.md)" >&2
    exit 1
fi
