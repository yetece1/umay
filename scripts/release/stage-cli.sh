#!/bin/sh
# Usage: stage-cli.sh <target-triple>
#
# Builds the release `umay` for <target-triple> (with build-cli.sh, the
# reproducible-build flags) and copies it to
# crates/umay-gui/binaries/umay-<target-triple>[.exe] (git-ignored), where
# Tauri's `externalBin` (crates/umay-gui/tauri.bundle.conf.json) picks it up
# and installs it as `umay` next to the app executable: the desktop app starts
# the agent from there (`cli_exe_path`, crates/umay-gui/src/core.rs).
#
# `universal-apple-darwin` builds both macOS architectures and joins them with
# `lipo` (macOS only), as Tauri expects a universal sidecar for that target.
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <target-triple>" >&2
    exit 2
fi
triple=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
# rustup picks the toolchain (rust-toolchain.toml) from the working directory.
cd "$root"

if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    echo "error: the working tree has changes; commit or stash them before staging a release binary" >&2
    exit 1
fi

target_dir=${CARGO_TARGET_DIR:-$root/target}

# Prints the path of the release `umay` built for $1.
build() {
    "$root/scripts/release/build-cli.sh" "$1" >&2
    case $1 in
        *-windows-*) echo "$target_dir/$1/release/umay.exe" ;;
        *) echo "$target_dir/$1/release/umay" ;;
    esac
}

case $triple in
    *-windows-*) dest=$root/crates/umay-gui/binaries/umay-$triple.exe ;;
    *) dest=$root/crates/umay-gui/binaries/umay-$triple ;;
esac
mkdir -p "$root/crates/umay-gui/binaries"

if [ "$triple" = universal-apple-darwin ]; then
    # `cargo tauri build --target universal-apple-darwin` builds each
    # architecture on its own, and tauri-build then needs
    # binaries/umay-<arch-triple> for each; the bundle takes the universal one.
    bins=$root/crates/umay-gui/binaries
    for arch in aarch64-apple-darwin x86_64-apple-darwin; do
        cp "$(build "$arch")" "$bins/umay-$arch"
        chmod 755 "$bins/umay-$arch"
        echo "staged $bins/umay-$arch"
    done
    lipo -create -output "$dest" "$bins/umay-aarch64-apple-darwin" "$bins/umay-x86_64-apple-darwin"
else
    src=$(build "$triple")
    cp "$src" "$dest"
fi
chmod 755 "$dest"
echo "staged $dest"
