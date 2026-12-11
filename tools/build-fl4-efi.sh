#!/usr/bin/env bash
# Build the FL4 UEFI application (x86_64 or aarch64) and its matching debug
# archive. L4H_RELEASE=1 builds optimised host components and FL4's release
# profile. The host and ABI provider use FL4's libsel4; Linux and modules are
# shared with seL4. This application has no multikernel shim.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/reproducible-env.sh"
out=$root/build/efi
mkdir -p "$out"
source "$root/tools/host-profile.sh"
arch=${L4H_ARCH:-x86_64}
export L4H_ARCH=$arch L4H_KERNEL_VARIANT=fl4
case "$arch" in
    x86_64)
        export SEL4_PREFIX=$root/build/sel4-fl4
        fl4_build=$root/tools/build-fl4.sh
        fl4_log=$out/kernel-fl4.log
        host_build=$root/tools/build-host.sh
        roottask_target=x86_64-sel4-roottask
        comp_target=x86_64-sel4
        guest_dir=$root/build/linux-l4h
        efi_out=$out/l4h-fl4.efi
        debug_name=l4h-debug-fl4-x86_64
        extra_comps=()
        ;;
    aarch64)
        export SEL4_PREFIX=$root/build/sel4-fl4-aarch64
        fl4_build=$root/tools/build-fl4-aarch64.sh
        fl4_log=$out/kernel-fl4-aarch64.log
        host_build=$root/tools/build-host-aarch64.sh
        roottask_target=aarch64-sel4-roottask
        comp_target=aarch64-sel4
        guest_dir=$root/build/linux-l4h-aarch64
        efi_out=$out/l4h-fl4-aarch64.efi
        debug_name=l4h-debug-fl4-aarch64
        extra_comps=("$root/host/target/$comp_target/$l4h_profile/l4h-hvm.elf")
        ;;
    *) echo "unsupported L4H_ARCH: $arch" >&2; exit 1 ;;
esac
"$fl4_build" >"$fl4_log" 2>&1 \
    || { tail -n 40 "$fl4_log"; exit 1; }
"$host_build"
if [ "${L4H_GUEST_BUILT:-0}" != 1 ]; then
    "$root/tools/build-sdk.sh" >/dev/null
fi
export L4H_GUEST_KERNEL=$guest_dir/vmlinux
export L4H_GUEST_SDK=$guest_dir/sdk.erofs
"$root/tools/mkfl4-release-efi.sh" "$efi_out" \
    "$root/host/target/$roottask_target/$l4h_profile/l4h-root.elf" \
    "$SEL4_PREFIX/bin/kernel.elf"

debug=$(mktemp -d)
trap 'rm -rf "$debug"' EXIT
symbols=$debug/$debug_name
mkdir -p "$symbols"
cp "$root/host/target/$roottask_target/$l4h_profile/l4h-root.elf" \
    "$root"/host/target/"$comp_target"/"$l4h_profile"/l4h-{vmmgr,vmm,blkd,netd,trustd,memd,logd,usbd,nicd-*}.elf \
    "${extra_comps[@]}" \
    "$L4H_GUEST_KERNEL" "$symbols/"
cp "$SEL4_PREFIX/bin/kernel.elf" "$SEL4_PREFIX/fl4-revision" "$symbols/"
cp "$SEL4_PREFIX/guest-provider/provider.bin" "$symbols/guest-provider.bin"
cp "$SEL4_PREFIX/guest-provider/provider.elf" "$symbols/guest-provider.elf"
l4h_tar -C "$debug" -cJf "$out/$debug_name.tar.xz" "$debug_name"
echo "$out/$debug_name.tar.xz: $(( $(stat -c %s "$out/$debug_name.tar.xz") >> 10 )) KiB"
