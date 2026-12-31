//! Host and dom0 settings.  The defaults are fixed when root is built
//! ($L4H_* variables); the `l4h-config` boot module, a file of `key=value`
//! lines on the EFI system partition, overrides them at boot (DESIGN.md
//! §10.1).  GRUB sources the same file, so it is also valid GRUB script: no
//! spaces around `=`, and values with spaces in double quotes.


/// A decimal number, or hexadecimal after "0x".
const fn try_parse_usize(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let (mut i, radix) = if b.len() > 2 && b[0] == b'0' && b[1] == b'x' { (2, 16) } else { (0, 10) };
    if i == b.len() {
        return None;
    }
    let mut v: usize = 0;
    while i < b.len() {
        let d = match b[i] {
            b'0'..=b'9' => b[i] - b'0',
            b'a'..=b'f' => b[i] - b'a' + 10,
            b'A'..=b'F' => b[i] - b'A' + 10,
            _ => return None,
        };
        if d as usize >= radix {
            return None;
        }
        v = match v.checked_mul(radix) {
            Some(v) => v,
            None => return None,
        };
        v = match v.checked_add(d as usize) {
            Some(v) => v,
            None => return None,
        };
        i += 1;
    }
    Some(v)
}

/// A PCI address "bus:device.function" (hexadecimal) as bus << 8 |
/// device << 3 | function.
const fn try_parse_bdf(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut v = [0u32; 3];
    let mut digits = [0usize; 3];
    let (mut i, mut f) = (0, 0);
    while i < b.len() {
        match b[i] {
            b':' if f == 0 => f = 1,
            b'.' if f == 1 => f = 2,
            c => {
                let d = match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    b'A'..=b'F' => c - b'A' + 10,
                    _ => return None,
                };
                if digits[f] == 2 {
                    return None;
                }
                v[f] = v[f] * 16 + d as u32;
                digits[f] += 1;
            }
        }
        i += 1;
    }
    if f != 2 || digits[0] == 0 || digits[1] == 0 || digits[2] != 1 {
        return None;
    }
    if v[1] > 31 || v[2] > 7 {
        return None;
    }
    Some(v[0] << 8 | v[1] << 3 | v[2])
}

const fn parse_usize(s: Option<&str>, default: usize) -> usize {
    match s {
        None => default,
        Some(s) => match try_parse_usize(s) {
            Some(v) => v,
            None => panic!("not a number"),
        },
    }
}

const fn parse_bdf(s: Option<&str>) -> Option<u32> {
    match s {
        None => None,
        Some(s) => match try_parse_bdf(s) {
            Some(v) => Some(v),
            None => panic!("not a PCI address"),
        },
    }
}

/// Sentinel value for `uplink2_nic=auto` (pick the first NIC other than `uplink_nic`).
pub const UPLINK2_AUTO: u32 = u32::MAX;

pub struct Config {
    pub dom0_mem_mb: usize,
    pub dom0_vcpus: usize,
    /// L4H CPU whose physical core is reserved for dom0's first vCPU.
    pub dom0_cpu0_core: Option<usize>,
    /// dom0's I/O pool (a power of two, 1-256 MiB); 0, the default: room
    /// for full receive rings on its vNICs (host::iopool::for_nics), at
    /// least 4 MiB.
    pub dom0_io_pool_mb: usize,
    /// dom0's process VSpaces (address spaces resident at once, up to 256,
    /// a page and an ASID each, at least one per vCPU); 0, the default:
    /// vmmgr's (64).
    pub dom0_vspaces: usize,
    /// Disks passed to dom0 at boot (the first n); the rest are free for
    /// the control API.
    pub dom0_disks: usize,
    /// Of host disk 0 (the boot disk), dom0 gets only the first n MiB; the
    /// rest is free for the control API, as windows (§9.2).  0, or more than
    /// the disk: all of it.
    pub dom0_disk0_mb: usize,
    /// Explicit disk 0 ranges, each exposed as a separate filesystem device.
    /// Syntax: start:count,... in 512-byte sectors. Replaces disk0_mb.
    pub dom0_disk0_windows: Option<&'static str>,
    /// vNICs of dom0 on switch 0, which has the first NIC as its uplink.
    pub dom0_nics: usize,
    /// Receive GSO on dom0's vNIC that uses the primary uplink MAC.
    pub dom0_uplink_rx_gso: bool,
    /// Internal switches, after switch 0 and the second uplink's (1..=n, or
    /// 2..=n+1), created at first boot, each with one more vNIC of dom0 (a
    /// normal port, for routing between it and isolated guests).
    pub dom0_internal_switches: usize,
    /// dom0's kernel command line.
    pub dom0_cmdline: &'static str,
    /// The PCI address (bus:dev.fn) of the uplink NIC, when it is not the
    /// first NIC: e.g. the public port of a two-port card.
    pub uplink_nic: Option<u32>,
    /// The PCI address of a second uplink NIC: the uplink of switch 1,
    /// where dom0 has one more vNIC, with the NIC's MAC address; the
    /// internal switches follow. E.g. a provider's storage network on the
    /// other port.
    pub uplink2_nic: Option<u32>,
    /// The PCI address of the boot disk's controller, when it is not the
    /// first disk controller: it becomes host disk 0.
    pub boot_disk: Option<u32>,
    /// The serial monitor's port and IRQ (x86).
    pub serial_port: u16,
    pub serial_irq: u64,
    /// The kernel copies its console to the lower half of the screen.
    pub fb_console: bool,
    /// Seconds between watchdog dumps of guest vCPU state; 0 disables.
    pub watchdog_secs: usize,
    /// Confine devices with the platform IOMMU, if there is one (§9.5).
    pub iommu: bool,
    /// With it, remap their interrupts too.
    pub iommu_intremap: bool,
    /// With it, turn on PCIe Access Control Services, so that peer
    /// requests pass the IOMMU too (acs.rs).
    pub pcie_acs: bool,
    /// `host::TEST_INJECT` only: panic early in root's boot.
    pub test_early_panic: bool,
    /// xHCI controllers (PCI addresses, comma-separated) every dom0 gets,
    /// claimed when dom0 is created: none by default, so that the
    /// firmware keeps every controller until an operator gives it away.
    pub dom0_usb: [Option<u32>; l4h_host::usb::MAX_GUEST_USB],
    /// `host::TEST_INJECT` only: usbd's legacy handoff times out.
    pub test_usb_handoff_timeout: bool,
    /// Bind every NIC to the first driver of the bundle that matches
    /// (`nic_auto`, default 1), but those `nic_bind` names.
    pub nic_auto: bool,
    /// `nic_bind = BDF DRIVER` (or `none`, to leave the NIC to the
    /// firmware), one line each.
    pub nic_bind: [Option<(u32, &'static str)>; l4h_host::net::MAX_UPLINKS],
    /// Restarts of a NIC's driver within an hour, then it stays stopped.
    pub nic_max_restarts: usize,
    /// How guests share SMT siblings (DESIGN.md §7.3):
    /// `smt_policy = shared` (the default), `shared-spread`, `no-smt-sharing`,
    /// `exclusive-core` or `exclusive-core-paired`.
    pub smt_policy: u64,
    /// CPUs for blkd, netd and the nicds and their devices' MSIs
    /// (service.rs, §7.8); None (`auto`, the default): service::auto_count.
    pub service_cpus: Option<usize>,
}

/// The VmmgrConfig encoding of a `smt_policy` value.
pub fn smt_policy(value: &str) -> Option<u64> {
    match value {
        "shared" => Some(l4h_abi::SMT_SHARED),
        "shared-spread" => Some(l4h_host::vmmgr::SMT_SHARED_SPREAD),
        "no-smt-sharing" => Some(l4h_abi::SMT_NO_SHARING),
        "exclusive-core" => Some(l4h_abi::SMT_EXCLUSIVE),
        "exclusive-core-paired" => Some(l4h_abi::SMT_EXCLUSIVE_PAIRED),
        _ => None,
    }
}

impl Config {
    /// What `nic_bind` says of the NIC at `bdf`: a driver's name, None
    /// (`none`) to leave it, or nothing.
    pub fn nic_pin(&self, bdf: u32) -> Option<Option<&'static str>> {
        let (_, d) = self.nic_bind.iter().flatten().find(|(b, _)| *b == bdf)?;
        Some(if *d == "none" { None } else { Some(*d) })
    }

    /// The settings built in, overridden by `text` (the `l4h-config`
    /// module).  Bad lines are reported and ignored.
    pub fn new(text: Option<&'static [u8]>) -> Self {
        let mut c = Config {
            dom0_mem_mb: parse_usize(option_env!("L4H_DOM0_MEM_MB"), 256),
            dom0_vcpus: parse_usize(option_env!("L4H_DOM0_VCPUS"), 1),
            dom0_cpu0_core: None,
            dom0_io_pool_mb: parse_usize(option_env!("L4H_DOM0_IO_POOL_MB"), 0),
            dom0_vspaces: parse_usize(option_env!("L4H_DOM0_VSPACES"), 0),
            dom0_disks: parse_usize(option_env!("L4H_DOM0_DISKS"), 64),
            dom0_disk0_mb: parse_usize(option_env!("L4H_DOM0_DISK0_MB"), 0),
            dom0_disk0_windows: option_env!("L4H_DOM0_DISK0_WINDOWS"),
            dom0_nics: parse_usize(option_env!("L4H_DOM0_NICS"), 1),
            dom0_uplink_rx_gso: true,
            dom0_internal_switches: parse_usize(option_env!("L4H_DOM0_INTERNAL_SWITCHES"), 0),
            dom0_cmdline: option_env!("L4H_DOM0_CMDLINE").unwrap_or("console=hvc0"),
            uplink_nic: parse_bdf(option_env!("L4H_UPLINK_NIC")),
            uplink2_nic: parse_bdf(option_env!("L4H_UPLINK2_NIC")),
            boot_disk: parse_bdf(option_env!("L4H_BOOT_DISK")),
            serial_port: parse_usize(option_env!("L4H_SERIAL_PORT"), 0x3f8) as u16,
            serial_irq: parse_usize(option_env!("L4H_SERIAL_IRQ"), 4) as u64,
            fb_console: parse_usize(option_env!("L4H_FB_CONSOLE"), 0) != 0,
            watchdog_secs: parse_usize(option_env!("L4H_WATCHDOG_SECS"), 0),
            iommu: parse_usize(option_env!("L4H_IOMMU"), 1) != 0,
            iommu_intremap: parse_usize(option_env!("L4H_IOMMU_INTREMAP"), 1) != 0,
            pcie_acs: parse_usize(option_env!("L4H_PCIE_ACS"), 1) != 0,
            test_early_panic: false,
            dom0_usb: [None; l4h_host::usb::MAX_GUEST_USB],
            test_usb_handoff_timeout: false,
            nic_auto: parse_usize(option_env!("L4H_NIC_AUTO"), 1) != 0,
            nic_bind: [None; l4h_host::net::MAX_UPLINKS],
            nic_max_restarts: parse_usize(option_env!("L4H_NIC_MAX_RESTARTS"), 5),
            smt_policy: l4h_abi::SMT_SHARED,
            service_cpus: match option_env!("L4H_SERVICE_CPUS") {
                None | Some("auto") => None,
                s => Some(parse_usize(s, 0)),
            },
        };
        let Some(text) = text else { return c };
        let Ok(text) = core::str::from_utf8(text) else {
            log!("l4h-root: config: not UTF-8, ignored");
            return c;
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = match line.split_once('=') {
                Some((key, value)) => c.set(key.trim(), unquote(value.trim())),
                None => false,
            };
            if !ok {
                log!("l4h-root: config line {}: '{}' ignored", n + 1, line);
            }
        }
        c
    }

    fn set(&mut self, key: &str, value: &'static str) -> bool {
        let num = |v: &mut usize| try_parse_usize(value).map(|n| *v = n).is_some();
        let bdf = |v: &mut Option<u32>| try_parse_bdf(value).map(|n| *v = Some(n)).is_some();
        let flag = |v: &mut bool| match value {
            "0" | "1" => {
                *v = value == "1";
                true
            }
            _ => false,
        };
        match key {
            "dom0_mem_mb" => num(&mut self.dom0_mem_mb),
            "dom0_vcpus" => num(&mut self.dom0_vcpus),
            "dom0_cpu0_core" => try_parse_usize(value).map(|n| self.dom0_cpu0_core = Some(n)).is_some(),
            "dom0_io_pool_mb" => num(&mut self.dom0_io_pool_mb),
            "dom0_vspaces" => num(&mut self.dom0_vspaces),
            "dom0_disks" => num(&mut self.dom0_disks),
            "dom0_disk0_mb" => num(&mut self.dom0_disk0_mb),
            "dom0_disk0_windows" => {
                // Validate against disk capacity in dom0_plan. Never ignore
                // a malformed range and fall back to whole-disk access.
                self.dom0_disk0_windows = Some(value);
                true
            }
            "dom0_nics" => num(&mut self.dom0_nics),
            "dom0_uplink_rx_gso" => flag(&mut self.dom0_uplink_rx_gso),
            "dom0_internal_switches" => num(&mut self.dom0_internal_switches),
            "dom0_cmdline" => {
                self.dom0_cmdline = value;
                true
            }
            "uplink_nic" => bdf(&mut self.uplink_nic),
            "uplink2_nic" => {
                if value == "auto" {
                    self.uplink2_nic = Some(UPLINK2_AUTO);
                    true
                } else {
                    bdf(&mut self.uplink2_nic)
                }
            }
            "boot_disk" => bdf(&mut self.boot_disk),
            "serial_port" => match try_parse_usize(value) {
                Some(p) if p <= 0xfff8 => {
                    self.serial_port = p as u16;
                    true
                }
                _ => false,
            },
            "serial_irq" => match try_parse_usize(value) {
                Some(irq) if irq < 24 => {
                    self.serial_irq = irq as u64;
                    true
                }
                _ => false,
            },
            "fb_console" => flag(&mut self.fb_console),
            "iommu" => flag(&mut self.iommu),
            "iommu_intremap" => flag(&mut self.iommu_intremap),
            "pcie_acs" => flag(&mut self.pcie_acs),
            "test_early_panic" => flag(&mut self.test_early_panic),
            "test_usb_handoff_timeout" => flag(&mut self.test_usb_handoff_timeout),
            "dom0_usb" => {
                let mut list = [None; l4h_host::usb::MAX_GUEST_USB];
                let mut n = 0;
                for part in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    match try_parse_bdf(part) {
                        Some(b) if n < list.len() => {
                            list[n] = Some(b);
                            n += 1;
                        }
                        _ => return false,
                    }
                }
                self.dom0_usb = list;
                true
            }
            "watchdog_secs" => num(&mut self.watchdog_secs),
            "nic_auto" => flag(&mut self.nic_auto),
            "nic_max_restarts" => num(&mut self.nic_max_restarts),
            "smt_policy" => smt_policy(value).map(|p| self.smt_policy = p).is_some(),
            "service_cpus" => match value {
                "auto" => {
                    self.service_cpus = None;
                    true
                }
                _ => try_parse_usize(value).map(|n| self.service_cpus = Some(n)).is_some(),
            },
            "nic_bind" => {
                let Some((b, d)) = value.split_once(char::is_whitespace) else { return false };
                let (Some(b), d) = (try_parse_bdf(b), d.trim()) else { return false };
                match self.nic_bind.iter_mut().find(|e| e.is_none_or(|(x, _)| x == b)) {
                    Some(e) => {
                        *e = Some((b, d));
                        true
                    }
                    None => false,
                }
            }
            _ => false,
        }
    }
}

/// The value without one pair of surrounding quotes.
fn unquote(v: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    v
}
