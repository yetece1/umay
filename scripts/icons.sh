#!/bin/sh
# Regenerate every icon from the wing emblem, assets/emblem.svg. Dev-time
# only: the outputs are committed and no build runs this. Needs rsvg-convert
# (librsvg) and the Tauri CLI (`cargo tauri`).
#
#   crates/umay-gui/icons/   app icons named in tauri.conf.json (32x32.png,
#                            128x128.png, 128x128@2x.png, icon.icns, icon.ico)
#                            and icon.png; the tray uses the same window icon.
#   crates/umay-ext/public/icons/   16, 32, 48 and 128 px PNGs for the
#                            extension manifest (`icons`, `action.default_icon`).
#
# Usage: scripts/icons.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
src="$root/assets/emblem.svg"
gui_icons="$root/crates/umay-gui/icons"
ext_icons="$root/crates/umay-ext/public/icons"

for tool in rsvg-convert cargo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "icons.sh: $tool not found" >&2; exit 1; }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

rsvg-convert --width 1024 --height 1024 --output "$tmp/emblem-1024.png" "$src"

# `cargo tauri icon` also writes Windows Store, Android and iOS sets; only
# the files the desktop bundle uses are copied over.
if ! cargo tauri icon --output "$tmp/tauri" "$tmp/emblem-1024.png" >"$tmp/tauri.log" 2>&1; then
    cat "$tmp/tauri.log" >&2
    exit 1
fi
for f in 32x32.png 128x128.png 128x128@2x.png icon.icns icon.ico icon.png; do
    cp "$tmp/tauri/$f" "$gui_icons/$f"
done

# Small sizes straight from the SVG (sharper than downscaling the 1024 PNG).
mkdir -p "$ext_icons"
for size in 16 32 48 128; do
    rsvg-convert --width "$size" --height "$size" --output "$ext_icons/$size.png" "$src"
done

echo "icons.sh: wrote $gui_icons and $ext_icons"
