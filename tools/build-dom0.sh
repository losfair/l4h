#!/usr/bin/env bash
# Build the shipped dom0 package, build/efi/l4h-dom0-<arch>.tar.xz: the
# dom0 userspace tools, for a dom0 of any distribution (see the user
# manual; the kernel is in the UEFI application):
#   bin/l4hctl         the control CLI (static)
#   share/licenses/l4hctl/LICENSE   the CLI's BSD 2-Clause license
#   l4h.conf.example   host settings, for l4h/l4h.conf
#   install/           static initramfs and kernel.release (plus install.py on x86_64)
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/tools/reproducible-env.sh"
arch=${L4H_ARCH:-x86_64}
case "$arch" in
    x86_64)
        l4hctl_bin=$root/tools/l4hctl/target/release/l4hctl
        kernel_release=$root/build/linux-l4h/include/config/kernel.release
        busybox=${L4H_BUSYBOX:-$(command -v busybox)}
        busybox_copyright=/usr/share/doc/busybox-static/copyright
        elf_machine='Machine:.*X86-64'
        pkg_name=l4h-dom0-x86_64
        ;;
    aarch64)
        l4hctl_bin=$root/tools/l4hctl/target/aarch64-unknown-linux-gnu/release/l4hctl
        kernel_release=$root/build/linux-l4h-aarch64/include/config/kernel.release
        busybox=${L4H_BUSYBOX:-$root/build/busybox-aarch64/usr/bin/busybox}
        busybox_copyright=$root/build/busybox-aarch64/usr/share/doc/busybox-static/copyright
        elf_machine='Machine:.*AArch64'
        pkg_name=l4h-dom0-aarch64
        ;;
    *) echo "unsupported L4H_ARCH: $arch" >&2; exit 1 ;;
esac

check_static_exec() {
    local bin=$1 label=$2 hdr phdrs dyn
    if [ ! -f "$bin" ]; then
        echo "build-dom0: missing $label ($bin)" >&2
        exit 1
    fi
    hdr=$(readelf -h "$bin")
    if ! printf '%s\n' "$hdr" | grep -q "$elf_machine"; then
        echo "build-dom0: $label must target $arch" >&2
        exit 1
    fi
    if ! printf '%s\n' "$hdr" | grep -qE 'Type:[[:space:]]*(EXEC|DYN)\b'; then
        echo "build-dom0: $label must be an executable ELF ($bin)" >&2
        exit 1
    fi
    phdrs=$(readelf -l "$bin")
    if ! printf '%s\n' "$phdrs" | grep -q '^[[:space:]]*LOAD[[:space:]]'; then
        echo "build-dom0: $label has no PT_LOAD segment ($bin)" >&2
        exit 1
    fi
    if printf '%s\n' "$phdrs" | grep -q 'INTERP'; then
        echo "build-dom0: $label must be a static $arch binary" >&2
        exit 1
    fi
    dyn=$(readelf -d "$bin")
    if printf '%s\n' "$dyn" | grep -q '(NEEDED)'; then
        echo "build-dom0: $label must not have shared library dependencies" >&2
        exit 1
    fi
}

out=$root/build/efi
mkdir -p "$out"
L4H_ARCH=$arch "$root/tools/build-l4hctl.sh"
check_static_exec "$l4hctl_bin" "l4hctl"
pkg=$(mktemp -d)
trap 'rm -rf "$pkg"' EXIT
dir=$pkg/$pkg_name
mkdir -p "$dir/bin" "$dir/share/licenses/l4hctl" "$dir/install"
cp "$l4hctl_bin" "$dir/bin/l4hctl"
cp "$root/tools/l4hctl/LICENSE" "$dir/share/licenses/l4hctl/LICENSE"
if [ "$arch" = x86_64 ]; then
    cp "$root/tools/install/install.py" "$dir/install/"
fi
cp "$kernel_release" "$dir/install/"
# A distro initramfs contains drivers for its native kernel. The installer
# needs only built-in L4H drivers, UUID lookup and switch_root, so ship a
# small static initramfs that works for both apt and yum distributions.
if [ ! -f "$busybox" ]; then
    echo "build-dom0: missing static $arch BusyBox ($busybox); set L4H_BUSYBOX or run tools/ci-setup.sh $arch" >&2
    exit 1
fi
check_static_exec "$busybox" "L4H_BUSYBOX"
L4H_ARCH=$arch L4H_BUSYBOX=$busybox "$root/tools/mkinitramfs.sh" "$dir/install/initrd" "$root/tools/install/init" "$dir/bin/l4hctl"
if [ -f "$busybox_copyright" ]; then
    mkdir -p "$dir/share/licenses/busybox"
    cp "$busybox_copyright" "$dir/share/licenses/busybox/"
fi
cat > "$dir/l4h.conf.example" <<'CONF'
# l4h host settings: copy to l4h/l4h.conf on the EFI system partition.
# One key=value per line; GRUB reads this file too, so no spaces around
# "=", and double quotes around values with spaces.  See the user manual
# for every key.
dom0_mem_mb=1024
dom0_vcpus=2
dom0_cmdline="console=hvc0"
# serial_port=0x2f8
# serial_irq=3
# uplink_nic=01:00.1
CONF
l4h_tar -C "$pkg" -cJf "$out/$pkg_name.tar.xz" "$pkg_name"
echo "$out/$pkg_name.tar.xz: $(( $(stat -c %s "$out/$pkg_name.tar.xz") >> 10 )) KiB"
