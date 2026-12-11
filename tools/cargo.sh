#!/usr/bin/env bash
# A pinned Cargo with the external path dependency hashing fix. Keep rustc
# selected by the caller's rust-toolchain.toml, independently of Cargo.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/source-pins.sh"
if [ -z "$L4H_CARGO_SHA256" ]; then
    echo "tools/cargo.sh: no pinned Cargo for build host $L4H_HOST_TRIPLE" >&2
    exit 1
fi
out=$root/build/cargo-$L4H_CARGO_DATE-$L4H_HOST_TRIPLE
if [ ! -x "$out/cargo" ]; then
    mkdir -p "$out" "$root/build/dl"
    archive=$root/build/dl/cargo-$L4H_CARGO_DATE-$L4H_HOST_TRIPLE.tar.xz
    [ -f "$archive" ] || curl -sSfL -o "$archive" \
        "https://static.rust-lang.org/dist/$L4H_CARGO_DATE/cargo-nightly-$L4H_HOST_TRIPLE.tar.xz"
    echo "$L4H_CARGO_SHA256  $archive" | sha256sum -c --quiet
    tar -xJf "$archive" -C "$out" --strip-components=3 \
        "cargo-nightly-$L4H_HOST_TRIPLE/cargo/bin/cargo"
fi
export RUSTC=${RUSTC:-$(rustup which rustc)}
export RUSTDOC=${RUSTDOC:-$(rustup which rustdoc)}
case "${RUSTC_WRAPPER:-}" in
    ''|*/tools/rustc-reproducible.sh) ;;
    *) export L4H_RUSTC_WRAPPER=$RUSTC_WRAPPER ;;
esac
export RUSTC_WRAPPER=$root/tools/rustc-reproducible.sh
# Put all --config values after the subcommand: clap otherwise drops the
# parent's values when the caller also supplies --config to `build`.
exec "$out/cargo" "$@" --config 'profile.dev.trim-paths="all"' \
    --config 'profile.release.trim-paths="all"'
