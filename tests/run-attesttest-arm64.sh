#!/usr/bin/env bash
# Attestation on AArch64 (DESIGN.md §10.2): FL4 booted by UEFI with ACPI on
# QEMU's virt machine (tools/run-fl4-aarch64.sh, L4H_QEMU_ACPI=on, as cloud
# Arm instances boot) with a software TPM (swtpm).  Two boots:
#   1. tpm-tis-device: QEMU's TPM2 table gives a FIFO TPM no address (it is
#      in the DSDT), which root never guesses on Arm: dom0 boots, flags
#      only.
#   2. tpm-crb-device (start method 7, the CRB on QEMU's platform bus),
#      where qemu-system-aarch64 has it (QEMU 10.0 does not; skipped
#      then): root finds the TPM in the TPM2 table, dom0 and a guest get
#      reports, and tools/l4h-attest.py verifies them against the host
#      evidence (EK certificate from swtpm's CA, PCR 9 of the UEFI boot).
# Needs build/sel4-fl4-aarch64 (tools/build-fl4-aarch64.sh), the AArch64
# host (SEL4_PREFIX=build/sel4-fl4-aarch64 tools/build-host-aarch64.sh),
# qemu-system-aarch64, swtpm, and L4H_FL4_SOURCE as for those.
# Usage: run-attesttest-arm64.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export L4H_ARCH=aarch64
source "$root/tools/guest-env.sh"
out=$root/build/attest-arm64
rm -rf "$out" && mkdir -p "$out"
fail() { echo "ATTESTTEST-ARM64: FAIL: $*"; exit 1; }
crb=1
qemu-system-aarch64 -device help 2>/dev/null | grep -q '"tpm-crb-device"' || crb=0
command -v swtpm >/dev/null || fail "no swtpm"
"$root/tools/build-linux.sh" vmlinux >"$out/linux-build.log" 2>&1 \
    || { grep -E "error|undefined" "$out/linux-build.log"; exit 1; }
aarch64-linux-gnu-objcopy --strip-debug "$l4h_linux_out/vmlinux" "$out/vmlinux"
"$root/tools/build-l4hctl.sh"
"$root/tools/mkinitramfs.sh" "$out/vm.cpio.gz" "$root/tests/guest/init-attestvm" "$l4h_ctl" >/dev/null
"$root/tools/mkinitramfs.sh" "$out/dom0.cpio.gz" "$root/tests/guest/init-attest" \
    "$l4h_ctl" "$out/vm.cpio.gz" >/dev/null
nonce=$(head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n')
cmdline="console=hvc0 quiet attest_nonce=$nonce"
printf 'dom0_disks=0\ndom0_mem_mb=%s\ndom0_cmdline="%s"\n' "${L4H_DOM0_MEM_MB:-768}" "$cmdline" >"$out/l4h.conf"
# The shipped loader (boot/l4h-fl4-efi), which measures what it loads into
# PCR 9; dom0's initrd and l4h.conf come from the ESP (run-fl4-aarch64.sh).
L4H_GUEST_KERNEL=$out/vmlinux L4H_GUEST_SDK= "$root/tools/mkfl4-release-efi.sh" "$out/attest.efi" \
    "$root/host/target/aarch64-sel4-roottask/debug/l4h-root.elf" \
    "$root/build/sel4-fl4-aarch64/bin/kernel.elf"
kill_tree() {
    local c
    for c in $(pgrep -P "$1"); do
        kill_tree "$c"
    done
    kill "$1" 2>/dev/null || true
}
# swtpm's socket path must fit sockaddr_un (108 bytes): not under $out.
tpm=$(mktemp -d /tmp/l4h-tpm.XXXXXX)
active_qemu=
trap '[ -n "$active_qemu" ] && kill_tree "$active_qemu"; rm -rf "$tpm"' EXIT
boot() {  # boot <name> <tpm device>
    local log=$out/$1.log
    "$root/tools/swtpm.sh" "$tpm"
    L4H_QEMU_ACPI=on L4H_DOM0_INITRD=$out/dom0.cpio.gz L4H_CONFIG=$out/l4h.conf \
        timeout "${ATTESTTEST_TIMEOUT:-1200}" "$root/tools/run-fl4-aarch64.sh" "$out/attest.efi" \
        -chardev socket,id=tpm,path="$tpm/sock" -tpmdev emulator,id=tpm0,chardev=tpm \
        -device "$2",tpmdev=tpm0 </dev/null >"$log" 2>&1 &
    local qemu=$!
    active_qemu=$qemu
    while kill -0 "$qemu" 2>/dev/null; do
        if grep -aq "ATTEST: done\|l4h-vmmgr: all guests stopped" "$log"; then
            sleep 1
            kill_tree "$qemu"
            break
        fi
        sleep 2
    done
    wait "$qemu" 2>/dev/null || true
    active_qemu=
    sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$log" | grep -aE "ATTEST|trustd|TPM|panic" | cut -c1-160 || true
}
field() {  # field <log> <what> <out file>
    sed -E 's/^\[vm[0-9]+\] //' "$1" | grep -a "^$2 [0-9a-f]*"$'\r'"*$" | head -1 | tr -d '\r' | sed "s/^$2 //" \
        | python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))" > "$3"
    [ -s "$3" ] || fail "no $2 in $1"
}

boot tis tpm-tis-device
log=$out/tis.log
grep -aq "FIFO TPM without an address" "$log" || fail "FIFO TPM without an address not refused"
! grep -aq "l4h-root: TPM 2.0 (FIFO)" "$log" || fail "root guessed a FIFO TPM address"
grep -aq "ATTEST: dom0 up" "$log" || fail "dom0 did not boot without the TPM"
echo "ATTESTTEST-ARM64: FIFO TPM without an address refused, flags only"

if [ "$crb" = 0 ]; then
    echo "ATTESTTEST-ARM64: SKIP CRB: qemu-system-aarch64 has no tpm-crb-device"
    echo "ATTESTTEST-ARM64: PASS"
    exit 0
fi
boot crb tpm-crb-device
log=$out/crb.log
grep -aq "l4h-root: TPM 2.0 (CRB) at" "$log" || fail "root found no CRB TPM"
field "$log" "ATTEST: dom0 report" "$out/dom0.report"
field "$log" "ATTEST: evidence" "$out/evidence"
field "$log" "ATTESTVM: report" "$out/vm.report"
attest=$root/tools/l4h-attest.py
ca=$tpm/ca/issuercert.pem
dom0_launch=$(python3 "$attest" measure "$out/vmlinux" --initrd "$out/dom0.cpio.gz" --cmdline "$cmdline")
vm_launch=$(python3 "$attest" measure "$out/vmlinux" --initrd "$out/vm.cpio.gz" --cmdline "$cmdline")
python3 "$attest" verify "$out/dom0.report" "$out/evidence" --data "$nonce" \
    --launch "$dom0_launch" --ek-ca "$ca" --insecure-unpinned-ak --insecure-unpinned-measurements \
    > "$out/dom0.json" || fail "dom0 report"
python3 "$attest" verify "$out/vm.report" "$out/evidence" --data "$nonce" \
    --launch "$vm_launch" --ek-ca "$ca" --insecure-unpinned-ak --insecure-unpinned-measurements \
    > "$out/vm.json" || fail "guest report"
json() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))" "$@"; }
[ "$(json "$out/dom0.json" 'd["guest"]["dom0"]')" = True ] || fail "dom0 not marked dom0"
[ "$(json "$out/vm.json" 'd["guest"]["dom0"]')" = False ] || fail "guest marked dom0"
zero=$(printf '0%.0s' $(seq 64))
for pcr in 2 4 9; do
    v=$(json "$out/dom0.json" "d['host']['pcrs']['$pcr']")
    echo "ATTESTTEST-ARM64: PCR $pcr $v"
done
[ "$(json "$out/dom0.json" 'd["host"]["pcrs"]["9"]')" != "$zero" ] || fail "PCR 9 empty"
echo "ATTESTTEST-ARM64: CRB reports verify"

echo "ATTESTTEST-ARM64: PASS"
