#!/bin/sh
# Usage: check-dev-id-refused.sh <path-to-release-umay>
# A release build of `umay` must not accept the development extension id.
# Chromium starts the native messaging host as `umay <origin>` with the
# extension origin as the only argument. When the caller is recognised the host
# serves frames and exits 0 on end of input; when it is not, the argument is
# parsed as a CLI subcommand and clap exits 2 with "unrecognized subcommand".
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <path-to-release-umay>" >&2
    exit 2
fi
exe=$1
if [ ! -x "$exe" ]; then
    echo "error: $exe is not an executable file" >&2
    exit 2
fi

origin='chrome-extension://aljpbahmalfagloehhkmmemiiheimkmo/'
errfile=$(mktemp)
trap 'rm -f "$errfile"' EXIT
code=0
"$exe" "$origin" </dev/null >/dev/null 2>"$errfile" || code=$?

# Refusal is exactly clap's usage error (exit 2) about an unknown subcommand;
# any other outcome (success, crash, unrelated failure) fails the check.
if [ "$code" -eq 2 ] && grep -q 'unrecognized subcommand' "$errfile"; then
    echo "ok: $exe refuses the development extension id"
    exit 0
fi
echo "error: expected exit 2 with 'unrecognized subcommand', got exit $code" >&2
echo "stderr:" >&2
cat "$errfile" >&2
exit 1
