#!/bin/sh
# Usage: build-cli.sh <target-triple>
#
# Builds the release `umay` for <target-triple> so that the same commit gives
# the same bytes wherever it is built:
#  - `--locked` and the toolchain from rust-toolchain.toml;
#  - SOURCE_DATE_EPOCH = last commit time (kept if already set);
#  - --remap-path-prefix for the source dir, target dir, $CARGO_HOME and
#    $RUSTUP_HOME (Unix-style paths only; Windows paths are not handled), so
#    no build path ends up in the binary;
#  - symbols stripped (-C strip=symbols; Cargo.toml's [profile.release] has
#    no `strip`, and is left unchanged).
# Honors CARGO_TARGET_DIR. The binary is $CARGO_TARGET_DIR/<triple>/release/umay.
#
# RUSTFLAGS is set to a fixed value, not appended to: whatever the caller has
# in RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS or a rustc
# wrapper is dropped, so the flags cannot differ between builders. (RUSTFLAGS
# also replaces `build.rustflags` from cargo config files; the repo has none.)
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <target-triple>" >&2
    exit 2
fi
triple=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
fi
export SOURCE_DATE_EPOCH

cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
target_dir=${CARGO_TARGET_DIR:-$root/target}
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
RUSTFLAGS="--remap-path-prefix=$root=/build/umay --remap-path-prefix=$target_dir=/build/target --remap-path-prefix=$cargo_home=/build/cargo --remap-path-prefix=$rustup_home=/build/rustup -C strip=symbols"
export RUSTFLAGS

cargo build --release --locked -p umay-cli --target "$triple"
