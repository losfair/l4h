#!/usr/bin/env bash
# Package the native FL4 release EFI. The FL4 kernel, root, guest kernel and
# SDK are embedded. The selected filesystem supplies dom0's initrd and config.
# Usage: mkfl4-release-efi.sh OUT.efi [l4h-root.elf] [FL4 kernel.elf]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/reproducible-env.sh"
source "$root/tools/host-profile.sh"
source "$root/tools/prepare-fl4.sh"
out=$(realpath -m "$1")
arch=${L4H_ARCH:-x86_64}
case "$arch" in
    x86_64)
        objcopy_bin=objcopy
        uefi_target=x86_64-unknown-uefi
        default_root=$root/host/target/x86_64-sel4-roottask/$l4h_profile/l4h-root.elf
        default_kernel=$root/build/sel4-fl4/bin/kernel.elf
        default_guest=$root/build/linux-l4h/vmlinux
        ;;
    aarch64)
        objcopy_bin=aarch64-linux-gnu-objcopy
        uefi_target=aarch64-unknown-uefi
        default_root=$root/host/target/aarch64-sel4-roottask/$l4h_profile/l4h-root.elf
        default_kernel=$root/build/sel4-fl4-aarch64/bin/kernel.elf
        default_guest=$root/build/linux-l4h-aarch64/vmlinux
        ;;
    *) echo "unsupported L4H_ARCH: $arch" >&2; exit 1 ;;
esac
rootelf=${2:-$default_root}
kernel=${3:-$default_kernel}
revision=$(dirname "$kernel")/../fl4-revision
if [ -f "$revision" ] && [ "$(cat "$revision")" != "$base" ]; then
    echo "FL4 kernel and EFI handoff library have different revisions" >&2
    exit 1
fi
guest=${L4H_GUEST_KERNEL:-$default_guest}
sdk=${L4H_GUEST_SDK-$(dirname "$guest")/sdk.erofs}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
loader=$root/boot/l4h-fl4-efi
library=$work/fl4
mkdir -p "$library"
# The loader links the EFI library of the pinned FL4 revision, the same one
# the kernel is built from, extracted as is: l4h applies no patch to FL4.
git -C "$src" archive "$base" -- crates/fl4-efi crates/fl4-bootinfo | tar -xC "$library"
cp -R "$loader"/{Cargo.toml,Cargo.lock,src} "$work/"
"$objcopy_bin" --strip-debug "$kernel" "$work/kernel.elf"
"$objcopy_bin" --strip-debug "$rootelf" "$work/root.elf"
"$objcopy_bin" --strip-debug "$guest" "$work/vmlinux"
if [ -n "$sdk" ]; then
    cp "$sdk" "$work/sdk.erofs"
else
    : > "$work/sdk.erofs"
fi
export L4H_EFI_KERNEL=$work/kernel.elf L4H_EFI_ROOT_TASK=$work/root.elf L4H_EFI_GUEST_KERNEL=$work/vmlinux
export L4H_EFI_SDK=$work/sdk.erofs L4H_EFI_FB_CONSOLE=${L4H_FB_CONSOLE:-0}
# Map even the random private staging directory in every crate, and ask
# the PE linker for reproducible output without a PDB path.
(
    cd "$root/kernel/fl4"
    stage_map=$(python3 -c 'import json, sys; print(json.dumps(["--remap-path-prefix=" + sys.argv[1] + "=/l4h/efi"]))' "$work")
    cargo rustc "${l4h_cargo[@]}" --config "build.rustflags=$stage_map" \
        --manifest-path "$work/Cargo.toml" -p l4h-fl4-efi --target-dir "$work/target" \
        --target "$uefi_target" --release \
        -- -C link-arg=/Brepro -C link-arg=/DEBUG:NONE
)
cp "$work/target/$uefi_target/release/l4h-fl4-efi.efi" "$out"
