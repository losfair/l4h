#!/usr/bin/env bash
# The complete set of published x86_64 and aarch64 artifacts, also used for replay.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/reproducible-env.sh"
export L4H_RELEASE=1
export L4H_VERSION=$("$root/tools/version.sh")
make -C "$root/docs/manual"
"$root/tools/build-efi.sh"
L4H_ARCH=x86_64 "$root/tools/build-dom0.sh"
L4H_ARCH=aarch64 L4H_LINUX_CC="${L4H_LINUX_CC_AARCH64:-}" "$root/tools/build-fl4-efi.sh"
L4H_ARCH=aarch64 "$root/tools/build-dom0.sh"
cp "$root/tools/l4h-attest.py" "$root/docs/manual/l4h-manual.pdf" "$root/build/efi/"
# manifest.json: per architecture, each artifact's kind, SHA-256 and size
# (tools/release-manifest.py), itself in SHA256SUMS.
python3 "$root/tools/release-manifest.py" "$root/build/efi" "$L4H_VERSION" >"$root/build/efi/manifest.json"
(cd "$root/build/efi" && sha256sum l4h-*.efi l4h-*.tar.xz l4h-attest.py l4h-manual.pdf manifest.json > SHA256SUMS)
cat "$root/build/efi/SHA256SUMS"
