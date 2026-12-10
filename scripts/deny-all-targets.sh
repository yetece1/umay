#!/bin/sh
# Run `cargo deny check` once per target listed in deny.toml `[graph] targets`.
#
# A single run over all targets merges every target's dependency edges into one
# graph, so a path that exists on no real target can appear (umay-gui -> tauri
# is desktop-only, tauri -> reqwest is mobile-only) and trip the bans. One run
# per target checks each real graph. The list is read from deny.toml so the two
# cannot drift.
#
# Usage: scripts/deny-all-targets.sh [extra `cargo deny check` arguments]
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
config="$root/deny.toml"

# Quoted strings inside `targets = [ ... ]` of the `[graph]` table.
targets=$(awk '
    /^\[/ { in_graph = ($0 == "[graph]"); in_targets = 0; next }
    in_graph && /^targets[ \t]*=[ \t]*\[/ { in_targets = 1 }
    in_targets {
        line = $0
        sub(/#.*/, "", line)
        code = line
        while (match(line, /"[^"]*"/)) {
            print substr(line, RSTART + 1, RLENGTH - 2)
            line = substr(line, RSTART + RLENGTH)
        }
        if (code ~ /\]/) { in_targets = 0 }
    }
' "$config")

if [ -z "$targets" ]; then
    echo "deny-all-targets: no [graph] targets found in $config" >&2
    exit 1
fi

failed=""
for t in $targets; do
    echo "== cargo deny --target $t check"
    if ! cargo deny --manifest-path "$root/Cargo.toml" --target "$t" check "$@"; then
        failed="$failed $t"
    fi
done

if [ -n "$failed" ]; then
    echo "deny-all-targets: failed for:$failed" >&2
    exit 1
fi
echo "deny-all-targets: all targets passed"
