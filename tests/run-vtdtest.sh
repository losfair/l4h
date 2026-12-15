#!/usr/bin/env bash
# Host-side VT-d firmware parser and hardware format checks.
# --qemu also runs the existing DMA, lifecycle, NIC and serial tests.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/build/vtdtest
mkdir -p "$out"
if [ "${1:-}" != --qemu-only ]; then
    rustc +stable --edition=2024 --test "$root/tests/vtd.rs" -o "$out/unit-tests"
    "$out/unit-tests"
fi
if [ "${1:-}" = --qemu ] || [ "${1:-}" = --qemu-only ]; then
    [ "${L4H_ARCH:-x86_64}" = x86_64 ] || { echo "VT-d QEMU tests require x86_64" >&2; exit 1; }
    export L4H_QEMU_IOMMU=intel
    "$root/tests/run-blktest.sh"
    cp "$root/build/qemu.log" "$out/virtio-blk.log"
    BLKTEST_DEV=nvme "$root/tests/run-blktest.sh"
    cp "$root/build/qemu.log" "$out/nvme.log"
    "$root/tests/run-ctltest.sh"
    cp "$root/build/qemu.log" "$out/ctl.log"
    "$root/tests/run-nettest.sh"
    cp "$root/build/qemu.log" "$out/net.log"
    python3 "$root/tests/vtd-net-qemu.py"
    # Service CPUs (DESIGN.md §7.8): with one of the 4 CPUs, blkd, netd
    # and the nicd run on CPU 3 and their MSI-X are remapped to it.
    L4H_SERVICE_CPUS=1 BLKTEST_DEV=nvme "$root/tests/run-blktest.sh"
    cp "$root/build/qemu.log" "$out/service-nvme.log"
    grep -aq 'l4h-root: 1 service CPU(s) of 1 asked: 0x8' "$out/service-nvme.log"
    grep -aq 'blkd on CPU 3, MSIs to APIC ID 3' "$out/service-nvme.log"
    L4H_SERVICE_CPUS=1 "$root/tests/run-nettest.sh"
    cp "$root/build/qemu.log" "$out/service-net.log"
    grep -aq 'l4h-root: netd on CPU 3' "$out/service-net.log"
    "$root/tests/run-monitor.sh"
    cp "$root/build/qemu-monitor.log" "$out/monitor.log"
    python3 "$root/tests/vtd-qemu.py"
    python3 "$root/tests/vtd-qemu.py" --bridge pci
    python3 "$root/tests/vtd-qemu.py" --bridge pcie-pci
    for setting in iommu_intremap=0 iommu=0; do
        printf '%s\n' "$setting" > "$out/disabled.conf"
        L4H_CONFIG="$out/disabled.conf" "$root/tests/run-blktest.sh"
        cp "$root/build/qemu.log" "$out/$setting.log"
        if [ "$setting" = iommu_intremap=0 ]; then
            grep -aq 'VT-d at .*enabled, .*interrupts not remapped' "$root/build/qemu.log"
        else
            grep -aq 'iommu=0: DMA is not confined' "$root/build/qemu.log"
        fi
    done
fi
