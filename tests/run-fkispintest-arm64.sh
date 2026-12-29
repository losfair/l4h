#!/usr/bin/env bash
# An event that a vCPU collected with interrupts off ends the next FKI user
# run (DESIGN.md §5.4): dom0, with two vCPUs and fki.enable=1, loads
# tests/guest/fkispin on FL4.  Its user context does not stop by itself, so
# a run that the event does not end holds the vCPU.
# Needs build/sel4-fl4-aarch64 (tools/build-fl4-aarch64.sh) and the
# AArch64 host (SEL4_PREFIX=build/sel4-fl4-aarch64
# tools/build-host-aarch64.sh), as tests/run-highpactest-arm64.sh.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export L4H_ARCH=aarch64
source "$root/tools/guest-env.sh"
out=$root/build/fkispin
rm -rf "$out" && mkdir -p "$out/fkispin"
"$root/tools/build-linux.sh" vmlinux modules >"$out/linux-build.log" 2>&1 \
    || { grep -E "error|undefined" "$out/linux-build.log"; exit 1; }
cp "$root"/tests/guest/fkispin/* "$out/fkispin/"
"$root/tools/build-linux.sh" M="$out/fkispin" modules >"$out/fkispin-build.log" 2>&1 \
    || { cat "$out/fkispin-build.log"; exit 1; }
cat >"$out/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
insmod /bin/l4h_fkispin.ko || echo 'FKISPIN: FAIL load'
rmmod l4h_fkispin || echo 'FKISPIN: FAIL unload'
echo 'FKISPINTEST: DONE'
poweroff -f
INIT
"$root/tools/mkinitramfs.sh" "$out/fkispin.cpio.gz" "$out/init" "$out/fkispin/l4h_fkispin.ko" >/dev/null
aarch64-linux-gnu-objcopy --strip-debug "$l4h_linux_out/vmlinux" "$out/vmlinux"
printf 'dom0_mem_mb=%s\ndom0_vcpus=2\ndom0_cmdline=console=hvc0 fki.enable=1\n' \
    "${L4H_DOM0_MEM_MB:-512}" >"$out/l4h.conf"
L4H_GUEST_KERNEL=$out/vmlinux L4H_DOM0_INITRD=$out/fkispin.cpio.gz \
    L4H_CONFIG=$out/l4h.conf "$root/tools/mkfl4-efi-aarch64.sh" "$out/fkispin.efi" \
    "$root/host/target/aarch64-sel4-roottask/$l4h_profile/l4h-root.elf" \
    "$root/build/sel4-fl4-aarch64/bin/kernel.elf"
log=$out/qemu.log
L4H_QEMU_VIRTUALIZATION=${L4H_QEMU_VIRTUALIZATION:-off} timeout "${L4H_TEST_TIMEOUT:-300}" \
    "$root/tools/run-fl4-aarch64.sh" "$out/fkispin.efi" </dev/null >"$log" 2>&1 &
qemu=$!
stopped=0
kill_tree() {
    local c
    for c in $(pgrep -P "$1"); do
        kill_tree "$c"
    done
    kill "$1" 2>/dev/null || true
}
# The machine never powers off by itself: stop it once dom0 has stopped.
while kill -0 "$qemu" 2>/dev/null; do
    if grep -aq "l4h-vmmgr: all guests stopped" "$log"; then
        stopped=1
        sleep 1
        kill_tree "$qemu"
        break
    fi
    # A held vCPU never lets dom0 stop.
    if grep -aq "FKISPIN: FAIL the run is still held" "$log"; then
        sleep 1
        kill_tree "$qemu"
        break
    fi
    sleep 2
done
wait "$qemu" 2>/dev/null || true
sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$log" | grep -a 'FKISPIN'
for t in 'FKISPIN: PASS' 'FKISPINTEST: DONE'; do
    grep -aq "$t" "$log" || { echo "no '$t'" >&2; exit 1; }
done
if grep -aq 'FKISPIN: FAIL' "$log"; then
    echo 'the test failed' >&2
    exit 1
fi
[ "$stopped" = 1 ] || { echo 'dom0 did not stop' >&2; exit 1; }
