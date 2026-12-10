#!/bin/sh
# Sign the Firefox build as an unlisted add-on on addons.mozilla.org (AMO).
# Run by the user with their own AMO API credentials. AMO keeps every
# uploaded source, so the working tree must be clean.
set -eu

WEB_EXT_VERSION="10.9.0"

missing=""
[ -n "${WEB_EXT_API_KEY:-}" ] || missing="$missing WEB_EXT_API_KEY"
[ -n "${WEB_EXT_API_SECRET:-}" ] || missing="$missing WEB_EXT_API_SECRET"
if [ -n "$missing" ]; then
    echo "error: set these environment variables first:$missing" >&2
    exit 1
fi

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ext_dir=$(dirname -- "$script_dir")
cd -- "$ext_dir"

if ! dirty=$(git status --porcelain -- .); then
    echo "error: git status failed" >&2
    exit 1
fi
if [ -n "$dirty" ]; then
    echo "error: uncommitted changes in crates/umay-ext; commit or stash them first" >&2
    exit 1
fi

# Install and build without the credentials in the environment, so no
# dependency or build script can read them; only `web-ext sign` gets them.
(
    unset WEB_EXT_API_KEY WEB_EXT_API_SECRET
    npm ci
    npm run build
)

npx --yes "web-ext@$WEB_EXT_VERSION" sign \
    --channel=unlisted \
    --source-dir dist/firefox \
    --artifacts-dir web-ext-artifacts

echo "Signed .xpi is in $ext_dir/web-ext-artifacts/"
echo "The next signing needs a higher \"version\" in package.json."
