#!/usr/bin/env bash
# Build the host components and the root task that embeds them, without
# their debug information, which only takes memory there; the unstripped
# ELFs stay in host/target/x86_64-sel4/{debug,release}.  dom0 is not
# built in (see host/l4h-root/build.rs).  Extra arguments go to the root
# task's cargo build.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/reproducible-env.sh"
export L4H_VERSION=$("$root/tools/version.sh")
cd "$root/host"
# L4H_RELEASE=1 builds the shipped, optimised components (the cargo release
# profile); otherwise the dev profile (tools/host-profile.sh).
source "$root/tools/host-profile.sh"
if [ "${L4H_PREBUILT:-0}" = 1 ] && [ "$#" -eq 0 ] && [ -z "${L4H_EXTRA_DRIVERS:-}" ] &&
   [ "${L4H_TEST_VMM_BUSY:-0}" != 1 ] &&
   { [ "${L4H_TEST_INJECT:-0}" != 1 ] || [ "${L4H_PREBUILT_INJECT:-0}" = 1 ]; } &&
   [ -f "$root/host/target/x86_64-sel4-roottask/$l4h_profile/l4h-root.elf" ]; then
    exit 0
fi
out=$root/host/target/x86_64-sel4/$l4h_profile
mkdir -p "$out/stripped"
strip() {
    for c in "$@"; do
        # Replace the copy only when it changes: whatever embeds it rebuilds
        # when it does.
        objcopy --strip-debug "$out/l4h-$c.elf" "$out/stripped/l4h-$c.elf.new"
        cmp -s "$out/stripped/l4h-$c.elf.new" "$out/stripped/l4h-$c.elf" \
            && rm "$out/stripped/l4h-$c.elf.new" || mv "$out/stripped/l4h-$c.elf.new" "$out/stripped/l4h-$c.elf"
        export "L4H_$(echo "$c" | tr a-z- A-Z_)_ELF=$out/stripped/l4h-$c.elf"
    done
}
# l4h-hvm needs the kernel's VT-x/AMD-V interface: only with it is it built
# and embedded in vmmgr, which otherwise gets an empty image.
sel4_prefix=${SEL4_PREFIX:-$root/build/sel4}
hvm_pkg=()
hvm_strip=()
if grep -q '^#define CONFIG_VTX  *1$' "$sel4_prefix/libsel4/include/kernel/gen_config.h" 2>/dev/null; then
    hvm_pkg=(-p l4h-hvm)
    hvm_strip=(hvm)
else
    unset L4H_HVM_ELF
fi
nicds=(virtio gvnic ena ixgbe e1000e igb mlx5 r8125)
nicd_pkgs=()
for d in "${nicds[@]}"; do nicd_pkgs+=(-p "l4h-nicd-$d"); done
"$root/tools/cargo.sh" build "${l4h_cargo[@]}" -q "${l4h_cargo_profile[@]}" --target x86_64-sel4 -p l4h-vmm "${hvm_pkg[@]}" -p l4h-blkd -p l4h-netd -p l4h-trustd -p l4h-memd -p l4h-logd -p l4h-usbd \
    "${nicd_pkgs[@]}"
strip vmm "${hvm_strip[@]}" blkd netd trustd memd logd usbd "${nicds[@]/#/nicd-}"
# The NIC drivers, as the bundle root has built in (the l4h-drivers boot
# module replaces it).  Extra images: $L4H_EXTRA_DRIVERS (test drivers).
drivers=()
for d in "${nicds[@]}"; do drivers+=("$out/stripped/l4h-nicd-$d.elf"); done
# shellcheck disable=SC2206
drivers+=(${L4H_EXTRA_DRIVERS:-})
python3 "$root/tools/mkdrivers.py" "$out/stripped/l4h-drivers.bin.new" "${drivers[@]}"
cmp -s "$out/stripped/l4h-drivers.bin.new" "$out/stripped/l4h-drivers.bin" \
    && rm "$out/stripped/l4h-drivers.bin.new" || mv "$out/stripped/l4h-drivers.bin.new" "$out/stripped/l4h-drivers.bin"
export L4H_DRIVERS_BIN=$out/stripped/l4h-drivers.bin
# vmmgr embeds l4h-vmm and, when the kernel has VT-x/AMD-V, l4h-hvm; root
# embeds vmmgr.
"$root/tools/cargo.sh" build "${l4h_cargo[@]}" -q "${l4h_cargo_profile[@]}" --target x86_64-sel4 -p l4h-vmmgr
strip vmmgr
"$root/tools/cargo.sh" build "${l4h_cargo[@]}" -q "${l4h_cargo_profile[@]}" -p l4h-root "$@"
