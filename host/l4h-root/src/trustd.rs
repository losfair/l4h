//! The attestation service, l4h-trustd (DESIGN.md §10.2): finding the TPM,
//! starting trustd with it and its flags server, making guests'
//! attestation devices (vmmgr adds them to guests), the registry page
//! through which trustd learns about guests, and what trustd asks root
//! for: raising a device's event when it has answered (vmmgr raises it),
//! and the hardware accesses of its AML interpreter.
//!
//! The TPM is found in ACPI (the TPM2 table), on x86_64 and on AArch64
//! machines booted with ACPI (FIFO and plain CRB there: the ACPI start
//! method's AML and Pluton stay x86's); without one trustd runs flags
//! only.  In a multikernel secondary, which has no TPM, trustd has the primary's
//! trustd quote its key and run its ActivateCredential, through the relay
//! pages and the control channel (trust::RELAY_*).
//!
//! On an Intel TDX trust domain (FL4's BootInfo TDX_INFO, never with other
//! partitions) root ignores any TPM and gives trustd the TdxControl
//! capability, a private page for TDREPORTs, a 2 MiB frame shared with the
//! VMM for GetQuote, and the CC event log.
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code, unused_imports))]


use core::cell::Cell;
use core::sync::atomic::{Ordering, fence};

use sel4::{CapRights, ObjectBlueprint, VmAttributes, cap, cap_type};

use l4h_abi as abi;
use l4h_host as host;
use l4h_host::fixed::ArrayVec;
use l4h_host::wiring;
use l4h_host::trust::{self, GuestRecord, TrustdConfig};

use crate::component::{self, Component, Obj, SpawnArgs, abs_of, o, p};
use crate::devmem::DevMem;
use crate::mem::{Alloc, Arena, ObjCtx};
use crate::vspace::{FRAME_BP, map_frame};
use crate::window::Window;
use crate::{AsidPools, Host, HostInfo};

pub use l4h_host::trust::AML_MAX;

static TRUSTD_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/l4h-trustd.elf"));

const PAGE: usize = 4096;
pub use l4h_host::root::{FLAGS_ID, TRUSTD_ID};
/// The registry page in the root task.
const REGISTRY_VA: usize = crate::layout::TRUSTD_REGISTRY.base;
/// Mapping capabilities trustd's ranges, AML and event log pages (TPM and
/// CC), its TDX frames, and the flags server's pages, can need.
const KEEP_BITS: usize = 12;
/// SEL4_BOOTINFO_HEADER_TPM_EVENT_LOG (FL4's seL4_TpmEventLog: paddr,
/// size, flags), not taken from libsel4, whose older revisions lack it.
const TPM_EVENT_LOG: u64 = 12;
/// SEL4_BOOTINFO_HEADER_CC_EVENT_LOG (FL4 on a TD: paddr, size, flags, as
/// TPM_EVENT_LOG) and SEL4_BOOTINFO_HEADER_TDX_INFO (gpaw, attributes,
/// td_ctls, num_vcpus, max_vcpus).
const CC_EVENT_LOG: u64 = 13;
const TDX_INFO: u64 = 14;
const _: () = assert!(trust::CC_EVENT_LOG_MAX == trust::EVENT_LOG_MAX);

/// An event log the boot loader passed on, whose pages trustd maps
/// read-only (the UEFI TPM log at trust::EVENT_LOG_VA, the CC event log at
/// trust::CC_EVENT_LOG_VA): carved once, before trustd is made, so that
/// every way it starts (with the TPM, or flags only after a TPM that
/// failed) maps the same frames.
struct EventLog {
    size: u64,
    flags: u64,
    /// Its frames, in order: root slots that stay its for good.
    frames: ArrayVec<crate::mem::Slot, { trust::EVENT_LOG_MAX / PAGE }>,
}

impl EventLog {
    const NONE: EventLog = EventLog { size: 0, flags: 0, frames: ArrayVec::new() };

    /// From the BootInfo record `chunk` (TPM_EVENT_LOG, CC_EVENT_LOG), if
    /// there is one root can use: none is no event log, never a failure.
    fn find(bootinfo: &sel4::BootInfoPtr, alloc: &mut Alloc, devmem: &mut DevMem, chunk: u64) -> EventLog {
        let what = if chunk == CC_EVENT_LOG { "CC" } else { "TPM" };
        let Some(c) = l4h_task::bootinfo::extra_chunk(bootinfo, chunk) else { return EventLog::NONE };
        if c.len() < 24 {
            log!("l4h-root: {} event log record of {} bytes, ignored", what, c.len());
            return EventLog::NONE;
        }
        let word = |i: usize| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let (paddr, size, flags) = (word(0), word(8), word(16));
        // The kernel's word; each page keeps a root slot, as boot modules do.
        let pages = (size.min(trust::EVENT_LOG_MAX as u64) as usize).div_ceil(PAGE);
        if paddr == 0 || paddr % PAGE as u64 != 0 || size == 0 || size > trust::EVENT_LOG_MAX as u64
            || paddr.checked_add((pages * PAGE) as u64).is_none()
            || alloc.slots.available() < pages + crate::CNODE_SLOTS / 2
        {
            log!("l4h-root: {} event log of {} bytes at {:#x} unusable, ignored", what, size, paddr);
            return EventLog::NONE;
        }
        let mut frames = ArrayVec::new();
        let carved = devmem.frames_range(alloc, paddr as usize, pages * PAGE, |_, chunk| {
            for s in chunk {
                // frames_range carves exactly the pages asked for.
                let _ = frames.push(s);
            }
        });
        if carved.is_none() || frames.len() != pages {
            log!("l4h-root: {} event log at {:#x} is not device memory, ignored", what, paddr);
            return EventLog::NONE;
        }
        info!("l4h-root: {} event log: {} bytes{}", what, size, if flags & trust::EVENT_LOG_TRUNCATED != 0 { " (truncated)" } else { "" });
        EventLog { size, flags, frames }
    }
}

/// The TD trustd attests with (BootInfo TDX_INFO), and the frame shared
/// with the VMM for its quotes, made before trustd (as the event logs are).
struct Tdx {
    gpaw: u32,
    attributes: u64,
    /// The 2 MiB shared frame (trust::TDX_QUOTE_VA): a root slot that stays
    /// its for good, as its Untyped does.
    quote_frame: crate::mem::Slot,
}

impl Tdx {
    /// From the BootInfo TDX_INFO payload `c`, if root may give trustd TDX:
    /// not in a machine split into partitions (FL4 runs alone), and only
    /// with a kernel that has TdxControl and shares frames with the VMM.
    fn find(c: &[u8], alloc: &mut Alloc) -> Option<Tdx> {
        if c.len() < 40 {
            log!("l4h-root: TDX_INFO record of {} bytes, ignored", c.len());
            return None;
        }
        let word = |i: usize| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap());
        let (gpaw, attributes, td_ctls, vcpus, max_vcpus) = (word(0), word(1), word(2), word(3), word(4));
        if !l4h_task::tdx::SUPPORTED {
            log!("l4h-root: a TD, but this kernel's interface has no TdxControl: no TDX attestation");
            return None;
        }
        if !alloc.shared_dma {
            log!("l4h-root: a TD whose kernel shares no frames with the VMM: no TDX attestation");
            return None;
        }
        if crate::partition::get().is_some_and(|d| d.count > 1) {
            log!("l4h-root: a TD split into partitions: no TDX attestation");
            return None;
        }
        let bits = trust::TDX_QUOTE_FRAME.trailing_zeros() as usize;
        let quote_frame = alloc.global(|alloc| {
            let (ut, page) = (alloc.slots.alloc(), alloc.slots.alloc());
            let Some(mut region) = alloc.split(bits, ut) else {
                alloc.slots.free(ut);
                alloc.slots.free(page);
                return None;
            };
            region.retype_dma(true, &crate::vspace::LARGE_PAGE_BP, 1, crate::mem::Dest::new(alloc.slots.cnode(), page))?;
            Some(page)
        });
        let Some(quote_frame) = quote_frame else {
            log!("l4h-root: no memory for the TDX quote buffer: no TDX attestation");
            return None;
        };
        info!("l4h-root: Intel TDX: GPAW {}, attributes {:#x}, TD_CTLS {:#x}, {} of {} vCPUs", gpaw, attributes, td_ctls, vcpus, max_vcpus);
        Some(Tdx { gpaw: gpaw as u32, attributes, quote_frame })
    }
}

/// What the boot loader passed on for trustd besides the TPM: the event
/// logs, whether BootInfo identifies a TD (even if its TDX resources are
/// unusable), and the usable TD resources.
struct Extra {
    ev: EventLog,
    cc: EventLog,
    in_td: bool,
    tdx: Option<Tdx>,
}

impl Extra {
    const NONE: Extra = Extra { ev: EventLog::NONE, cc: EventLog::NONE, in_td: false, tdx: None };

    fn find(bootinfo: &sel4::BootInfoPtr, alloc: &mut Alloc, devmem: &mut DevMem, tdx_info: Option<&[u8]>) -> Extra {
        let in_td = tdx_info.is_some();
        let ev = if in_td { EventLog::NONE } else { EventLog::find(bootinfo, alloc, devmem, TPM_EVENT_LOG) };
        let tdx = tdx_info.and_then(|c| Tdx::find(c, alloc));
        // The CC event log is the TD's: without TDX nothing quotes it.
        let cc = if tdx.is_some() { EventLog::find(bootinfo, alloc, devmem, CC_EVENT_LOG) } else { EventLog::NONE };
        Extra { ev, cc, in_td, tdx }
    }
}

pub struct Trustd {
    comp: Component,
    /// The flags server (host::KIND_FLAGS), on a scheduling context of
    /// its own (trust::FLAGS_BUDGET_US).
    flags_server: Component,
    #[allow(dead_code)]
    arena: Arena,
    registry: *mut GuestRecord,
    no_reports: bool,
    failed: bool,
    /// Multikernel: the kick, badged trust::RELAY_BADGE, to tell trustd about a
    /// message in its relay inbox.
    relay: Option<cap::Notification>,
    /// TDX: the same kick, which root signals on its timer while trustd
    /// asks it to (trust::Status::wake).
    wake: Option<cap::Notification>,
    /// The two request pages of each guest id, mapped in trustd
    /// (trust::page_of), and which of them the id's guest has (the second:
    /// true).
    pages: [[cap::Granule; 2]; trust::MAX_RECORDS],
    second: [Cell<bool>; trust::MAX_RECORDS],
    /// trustd's status page (trust::Status), which root reads through its
    /// window.
    status: cap::Granule,
    /// Guests signal it, badged with badges::trustd_kick::GUEST bit
    /// trust::kick_bit(id).
    kick: cap::Notification,
    /// The flags table: the flags server maps it writable, trustd, root and
    /// vmmgr read-only.
    flags: [cap::Granule; trust::FLAGS_SIZE / PAGE],
    /// What the ACPI start method's AML may reach (`hw`); None for every
    /// other TPM interface, whose trustd gets no hardware access.
    #[cfg(target_arch = "x86_64")]
    hw: Option<Hw>,
    /// Refused accesses (`hw`) that root logs: trustd asks as often as it
    /// likes, and must not fill root's log with them.
    #[cfg(target_arch = "x86_64")]
    hw_refusals: host::log::RateLimit<1>,
}

/// What `hw` serves trustd's AML from, and refuses it.
#[cfg(target_arch = "x86_64")]
struct Hw {
    /// The device pages it touched, a table of its own (acpi::Frames::hw).
    frames: crate::acpi::Frames,
    /// The MCFG's ECAM windows, of every segment, and whether these are
    /// all of them.  If the firmware lists more than root keeps, no memory
    /// write is served: any could be a configuration write.
    ecam: ArrayVec<trust::Ecam, { trust::MAX_ECAM }>,
    ecam_complete: bool,
    /// The MCFG has a window of a segment other than 0, whose functions
    /// root never reads: their MSI-X tables are not in Host::msix_blocks,
    /// so no memory write is served.
    other_segments: bool,
    /// I/O ports that reset the machine, put it to sleep, enter SMM or
    /// program the legacy interrupt controllers and timer: (first, count).
    ports: ArrayVec<(usize, usize), { trust::HW_REFUSED_PORTS.len() + trust::FADT_SLEEP_PORTS }>,
    /// The FADT's sleep registers in memory space (trust::fadt_sleep).
    sleep: ArrayVec<(u64, u64), { trust::FADT_SLEEP_MMIO }>,
    /// Memory it never reaches: the HPETs' registers (trust::HPET_DEFAULT),
    /// the I/O APICs' and the local APICs' (trust::IOAPIC_DEFAULT,
    /// trust::LAPIC_MSI, and each I/O APIC's page the MADT lists).
    mmio: ArrayVec<(u64, u64), { 4 + trust::MAX_IOAPIC_PAGES }>,
    /// Whether `mmio` has every I/O APIC: if the MADT cannot be read, or
    /// lists more than root keeps, no memory write is served.
    mmio_complete: bool,
}

#[cfg(target_arch = "x86_64")]
impl Hw {
    /// From the firmware's tables, read with `phys`.
    fn find(bootinfo: &sel4::BootInfoPtr, phys: &mut crate::acpi::Phys) -> Hw {
        let mut hw = Hw {
            frames: crate::acpi::Frames::hw(), ecam: ArrayVec::new(), ecam_complete: true, other_segments: false,
            ports: ArrayVec::new(), sleep: ArrayVec::new(), mmio: ArrayVec::new(), mmio_complete: true,
        };
        for r in trust::HW_REFUSED_PORTS {
            hw.ports.must_push(r);
        }
        // The HPET where PCs have it, and where its table says it is; the
        // chipset's I/O APIC's page, the local APICs' megabyte, and every
        // I/O APIC the MADT lists elsewhere: a seL4 kernel may have left one in device
        // memory (another kernel's, or one past those it drives).
        for b in [trust::HPET_DEFAULT, trust::IOAPIC_DEFAULT, trust::LAPIC_MSI] {
            let _ = hw.mmio.push(b);
        }
        let mut buf = [0; 56];
        if let Some(b) = crate::acpi::find(bootinfo, phys, b"HPET", &mut buf).and_then(trust::hpet_block) {
            if b != trust::HPET_DEFAULT {
                let _ = hw.mmio.push(b);
            }
        }
        let mut buf = [0; 32 << 10];
        let (pages, complete) = match crate::acpi::find_len(bootinfo, phys, b"APIC", &mut buf) {
            Ok(Some((t, len))) => trust::madt_ioapic_pages(t, len),
            _ => (ArrayVec::new(), false),
        };
        hw.mmio_complete = complete;
        for &(base, size) in pages.iter() {
            if !trust::hw_within(base as usize, size as usize, trust::IOAPIC_DEFAULT.0, trust::IOAPIC_DEFAULT.1) {
                hw.mmio_complete &= hw.mmio.push((base, size)).is_ok();
            }
        }
        if !hw.mmio_complete {
            log!("l4h-root: the MADT cannot be read, or lists more than {} I/O APICs: the TPM's AML gets no memory writes", trust::MAX_IOAPIC_PAGES);
        }
        let mut buf = [0; crate::acpi::FADT_LEN];
        // The FADT's sleep registers and SMI command port, in I/O or
        // memory space (each fits: room for every one).
        if let Some(f) = crate::acpi::find(bootinfo, phys, b"FACP", &mut buf) {
            let sleep = trust::fadt_sleep(f);
            for &r in sleep.ports.iter() {
                hw.ports.must_push(r);
            }
            for &r in sleep.mmio.iter() {
                hw.sleep.must_push(r);
            }
        }
        // Every ECAM window, or the AML writes no memory: a write into
        // one root does not know of would go unchecked.
        let mut buf = [0; trust::MCFG_MAX];
        match crate::acpi::find_len(bootinfo, phys, b"MCFG", &mut buf) {
            Ok(None) => {}
            Ok(Some((t, len))) => (hw.ecam, hw.ecam_complete) = trust::mcfg_windows(t, len),
            Err(crate::acpi::Unreadable) => hw.ecam_complete = false,
        }
        if !hw.ecam_complete {
            log!("l4h-root: the MCFG cannot be read, or lists more than {} ECAM windows: the TPM's AML gets no memory writes", trust::MAX_ECAM);
        }
        hw.other_segments = hw.ecam.iter().any(|w| w.segment != 0);
        if hw.other_segments {
            log!("l4h-root: the MCFG has PCI segments other than 0, whose functions root does not read: the TPM's AML gets no memory writes");
        }
        hw
    }

    /// Whether ports [port, port + width) are any of `ports`.
    fn refused_port(&self, port: usize, width: usize) -> bool {
        self.ports.iter().any(|&(p, n)| port < p + n && p < port + width)
    }

    /// The PCI function whose ECAM page `paddr` is in, if it is one, and
    /// the offset in its configuration space: (segment, bus, device,
    /// function, offset).
    fn ecam_function(&self, paddr: usize) -> Option<(u16, u8, u8, u8, usize)> {
        self.ecam.iter().find_map(|w| w.function(paddr).map(|(bus, dev, func, off)| (w.segment, bus, dev, func, off)))
    }
}

/// Where the TPM is: its interface and the ranges trustd maps, with the
/// registers and buffers in them as (range, offset in it).
#[derive(Default)]
struct Layout {
    iface: u32,
    start: u32,
    ranges: ArrayVec<(usize, usize), { trust::MAX_RANGES }>,
    loc: Option<(usize, usize)>,
    ctrl: Option<(usize, usize)>,
    cmd: Option<(usize, usize, usize)>,
    rsp: Option<(usize, usize, usize)>,
    start_bell: Option<(usize, usize)>,
    reply_bell: Option<(usize, usize)>,
}

impl Layout {
    /// A new range covering [paddr, paddr + len): (range, offset).
    fn range(&mut self, paddr: usize, len: usize) -> Option<(usize, usize)> {
        // The firmware's or the TPM's: the end must not wrap.
        let base = paddr & !(PAGE - 1);
        let size = paddr.checked_add(len)?.checked_next_multiple_of(PAGE)? - base;
        if size > trust::RANGE_STRIDE {
            return None;
        }
        self.ranges.push((base, size)).ok()?;
        Some((self.ranges.len() - 1, paddr - base))
    }

    fn va((r, off): (usize, usize)) -> u64 {
        (trust::TPM_VA + r * trust::RANGE_STRIDE + off) as u64
    }

    fn config(&self, aml_size: usize, extra: &Extra) -> TrustdConfig {
        let mut ranges = [trust::Range::default(); trust::MAX_RANGES];
        for (r, &(paddr, size)) in self.ranges.iter().enumerate() {
            ranges[r] = trust::Range { paddr: paddr as u64, size: size as u64 };
        }
        let va = |x: Option<(usize, usize)>| x.map_or(0, Self::va);
        let buf = |x: Option<(usize, usize, usize)>| x.map_or((0, 0), |(r, off, n)| (Self::va((r, off)), n as u64));
        let (cmd_va, cmd_size) = buf(self.cmd);
        let (rsp_va, rsp_size) = buf(self.rsp);
        TrustdConfig {
            iface: self.iface,
            start: self.start,
            ranges,
            loc_va: va(self.loc),
            ctrl_va: va(self.ctrl),
            cmd_va,
            cmd_size,
            rsp_va,
            rsp_size,
            start_va: va(self.start_bell),
            reply_va: va(self.reply_bell),
            aml_size: aml_size as u64,
            partition: crate::partition::get().map_or(0, |d| d.index),
            partitions: crate::partition::get().map_or(1, |d| d.count),
            event_log_size: extra.ev.size,
            event_log_flags: extra.ev.flags,
            tdx: trust::tdx_mode(extra.in_td, extra.tdx.is_some()),
            tdx_gpaw: extra.tdx.as_ref().map_or(0, |t| t.gpaw),
            tdx_attributes: extra.tdx.as_ref().map_or(0, |t| t.attributes),
            tdx_quote_buf_size: if extra.tdx.is_some() { trust::TDX_QUOTE_BUF as u64 } else { 0 },
            cc_event_log_size: extra.cc.size,
            cc_event_log_flags: extra.cc.flags,
        }
    }
}

/// Dedicated page table for TPM MMIO frames, isolated from `acpi::Frames`
/// so TPM MMIO can never alias ACPI tables, IOMMU, reset or other
/// already-carved device pages.
struct TpmFrames {
    pages: ArrayVec<(usize, cap::Granule), 64>,
}

impl TpmFrames {
    const fn new() -> Self {
        TpmFrames { pages: ArrayVec::new() }
    }

    fn get(&self, page: usize) -> Option<cap::Granule> {
        let i = self.pages.binary_search_by_key(&page, |&(p, _)| p).ok()?;
        Some(self.pages[i].1)
    }

    fn frame(&mut self, alloc: &mut Alloc, devmem: &mut DevMem, paddr: usize) -> Option<cap::Granule> {
        let page = paddr & !(PAGE - 1);
        let i = match self.pages.binary_search_by_key(&page, |&(p, _)| p) {
            Ok(i) => return Some(self.pages[i].1),
            Err(i) => i,
        };
        if self.pages.is_full() {
            return None;
        }
        let f = crate::devmem::granule(alloc.slots.global(|slots| devmem.frames(slots, page, PAGE))?.start);
        let _ = self.pages.insert(i, (page, f));
        Some(f)
    }

    fn read_into_attrs(
        &mut self,
        alloc: &mut Alloc,
        devmem: &mut DevMem,
        win: &mut Window,
        paddr: usize,
        buf: &mut [u8],
        attrs: sel4::VmAttributes,
    ) -> Option<()> {
        let mut done = 0;
        while done < buf.len() {
            let at = paddr.checked_add(done)?;
            let n = (PAGE - at % PAGE).min(buf.len() - done);
            let f = self.frame(alloc, devmem, at)?;
            let dst = &mut buf[done..done + n];
            // Through l4h_virtio::Mmio, which has no writeback addressing a
            // hypervisor emulating the TPM (a cloud vTPM on AArch64:
            // ESR_EL2.ISV) could not decode: 32 bits at a time where
            // aligned, as the CRB registers are, else a byte at a time.
            win.with_frame_attrs(&abs_of(f), attrs, |p| {
                let src = l4h_virtio::Mmio(p as usize + at % PAGE);
                let mut i = 0;
                while i < dst.len() {
                    if (at + i) % 4 == 0 && dst.len() - i >= 4 {
                        dst[i..i + 4].copy_from_slice(&src.r32(i).to_le_bytes());
                        i += 4;
                    } else {
                        dst[i] = src.r8(i);
                        i += 1;
                    }
                }
            });
            done += n;
        }
        Some(())
    }
}

/// Memory of root's own devices a TPM must not be at, besides PCI BARs and
/// MSI-X blocks (`tpm_range_ok`) and the architecture's fixed ranges
/// (trust::TPM_FORBIDDEN): on AArch64 the GIC's frames (from the MADT),
/// every ECAM window of the MCFG, and the UART, RTC, ECAM and GICv2m root
/// found (fdt::hw); trust::arm_tpm_forbidden.  None if they cannot all be
/// known, and then no TPM is used.
type Forbidden = ArrayVec<(u64, u64), { trust::MAX_ARM_FORBIDDEN }>;

#[cfg(target_arch = "x86_64")]
fn root_devices(_bootinfo: &sel4::BootInfoPtr, _phys: &mut crate::acpi::Phys) -> Option<Forbidden> {
    Some(ArrayVec::new())
}

#[cfg(target_arch = "aarch64")]
fn root_devices(bootinfo: &sel4::BootInfoPtr, phys: &mut crate::acpi::Phys) -> Option<Forbidden> {
    let mut buf = [0; 32 << 10];
    let (gic, complete) = match crate::acpi::find_len(bootinfo, phys, b"APIC", &mut buf) {
        Ok(Some((t, len))) => trust::madt_gic_ranges(t, len),
        _ => (ArrayVec::new(), false),
    };
    if !complete {
        log!("l4h-root: the MADT cannot be read, has no GIC distributor, or lists more than {} GIC frames", trust::MAX_GIC_RANGES);
        return None;
    }
    let mut buf = [0; trust::MCFG_MAX];
    let ecam = match crate::acpi::find_len(bootinfo, phys, b"MCFG", &mut buf) {
        Ok(None) => ArrayVec::new(),
        Ok(Some((t, len))) => match trust::mcfg_windows(t, len) {
            (w, true) => w,
            (_, false) => {
                log!("l4h-root: the MCFG cannot be read whole, or lists more than {} ECAM windows", trust::MAX_ECAM);
                return None;
            }
        },
        Err(crate::acpi::Unreadable) => {
            log!("l4h-root: the MCFG cannot be read");
            return None;
        }
    };
    let hw = crate::fdt::hw();
    let page = |b: Option<usize>| b.map_or((0, 0), |b| (b as u64, PAGE as u64));
    let devices = [
        page(hw.pl011_base),
        page(hw.pl031_base),
        (hw.pci_ecam.0 as u64, hw.pci_ecam.1 as u64),
        hw.gicv2m.map_or((0, 0), |(b, _)| (b, trust::GIC_MSI_SIZE)),
    ];
    trust::arm_tpm_forbidden(&gic, &ecam, &devices)
}

fn tpm_range_ok(
    base: usize,
    size: usize,
    forbidden: &[(u64, u64)],
    msix_blocks: &[(u64, u64)],
    ctrls: &[crate::blkd::Controller],
    balloon: Option<&crate::pci::Device>,
) -> bool {
    if !trust::tpm_range_allowed(base, size, forbidden) || !trust::tpm_range_allowed(base, size, msix_blocks) {
        return false;
    }
    !ctrls.iter().map(|c| &c.pci)
        .chain(crate::nicd::nics().iter().map(|n| &n.pci))
        .chain(crate::usb::ctrls().iter().map(|c| &c.pci))
        .chain(balloon)
        .flat_map(|d| d.bars.iter())
        .any(|b| b.size != 0 && !b.is_io && trust::hw_meets(base, size, b.addr, b.size))
}

/// The TPM, from its ACPI table (DESIGN.md §10.2).  Only called outside a TD.
/// The ACPI `TPM2` table itself is read through `acpi_frames`; all TPM MMIO
/// pages (including the CRB control area) are carved into the dedicated
/// `tpm_frames` table so they can never alias `acpi_frames`.
#[allow(clippy::too_many_arguments)]
fn find_tpm(
    bootinfo: &sel4::BootInfoPtr,
    alloc: &mut Alloc,
    devmem: &mut DevMem,
    win: &mut Window,
    acpi_frames: &mut crate::acpi::Frames,
    tpm_frames: &mut TpmFrames,
    msix_blocks: &[(u64, u64)],
    ctrls: &[crate::blkd::Controller],
    balloon: Option<&crate::pci::Device>,
    in_td: bool,
) -> Option<Layout> {
    use crate::blkd::DEVICE_ATTRS;
    /// Where a FIFO TPM is when the ACPI table gives no address: the PC's
    /// standard one, and none on other architectures (never guessed).
    const TPM_TIS_DEFAULT: Option<usize> = if cfg!(target_arch = "x86_64") { Some(trust::TPM_TIS_PC_BASE) } else { None };
    // The TPM2 table, up to the Pluton doorbells (revision 4 is 76 bytes).
    let mut buf = [0; 76];
    let (t_len, forbidden) = {
        let mut phys = crate::acpi::Phys::new(alloc, devmem, win, acpi_frames);
        let Some(t) = crate::acpi::find(bootinfo, &mut phys, b"TPM2", &mut buf).filter(|t| t.len() >= 52) else {
            info!("l4h-root: no TPM, no attestation");
            return None;
        };
        let t_len = t.len();
        let Some(forbidden) = root_devices(bootinfo, &mut phys) else {
            log!("l4h-root: TPM unusable, no attestation: root's own devices are not all known");
            return None;
        };
        (t_len, forbidden)
    };
    let tpm_range_ok = |base, size| tpm_range_ok(base, size, &forbidden, msix_blocks, ctrls, balloon);
    let t = &buf[..t_len];
    let u64_at = |i: usize| u64::from_le_bytes(t[i..i + 8].try_into().unwrap()) as usize;
    let control = u64_at(40);
    let method = u32::from_le_bytes(t[48..52].try_into().unwrap());
    let mut l = Layout::default();
    let unusable = |why: &str| -> Option<Layout> {
        log!("l4h-root: TPM (start method {}) unusable, no attestation: {}", method, why);
        None
    };
    if method == 6 {
        if in_td {
            log!("l4h-root: TDX guest: ignoring FIFO TPM");
            return None;
        }
        // FIFO ("TIS"): locality 0's registers.
        l.iface = trust::TPM_TIS;
        let Some(base) = trust::tpm_tis_base(control, TPM_TIS_DEFAULT) else {
            return unusable("FIFO TPM without an address");
        };
        l.loc = l.range(base, PAGE);
        if l.loc.is_none() || l.ranges.iter().any(|&(base, size)| !tpm_range_ok(base, size)) {
            return unusable("MMIO range overlaps system or PCI device memory");
        }
        return Some(l);
    }
    l.iface = trust::TPM_CRB;
    l.start = match trust::tpm_crb_start(method, cfg!(target_arch = "x86_64")) {
        Ok(start) => start,
        Err(why) => return unusable(why),
    };
    if !trust::tpm_start_allowed(in_td, l.start) {
        log!("l4h-root: TDX guest: ignoring TPM (start method {})", method);
        return None;
    }
    if control == 0 {
        return unusable("no control area");
    }
    // The registers are read and written 32 bits at a time: on AArch64 a
    // misaligned one would fault.
    if cfg!(target_arch = "aarch64") && !trust::tpm_regs_aligned(&[control]) {
        return unusable("control area not 4-byte aligned");
    }
    // Validate the CRB control area range before reading it.
    let ctrl_base = control & !(PAGE - 1);
    let Some(ctrl_size) = control.checked_add(0x30).and_then(|e| e.checked_next_multiple_of(PAGE)).map(|e| e - ctrl_base) else {
        return unusable("control area wraps");
    };
    if !tpm_range_ok(ctrl_base, ctrl_size) {
        return unusable("control area overlaps system or PCI device memory");
    }
    // Only plain CRB has locality registers, the page the control area is
    // at 0x40 of (as Linux tpm_crb).
    if method == 7 {
        if control % PAGE != 0x40 {
            return unusable("control area not in the locality page");
        }
        l.loc = l.range(control & !(PAGE - 1), PAGE);
    }
    // The control area and the buffers it names, read through dedicated TPM frames.
    let mut regs = [0; 0x30];
    if tpm_frames.read_into_attrs(alloc, devmem, win, control, &mut regs, DEVICE_ATTRS).is_none() {
        return unusable("cannot read the CRB control area");
    }
    let w32 = |i: usize| u32::from_le_bytes(regs[i..i + 4].try_into().unwrap()) as usize;
    let (cmd, cmd_size) = (w32(0x1c) | w32(0x20) << 32, w32(0x18));
    let (rsp, rsp_size) = (w32(0x28) | w32(0x2c) << 32, w32(0x24));
    if cmd == 0 || rsp == 0 || cmd_size < 10 || rsp_size < 10 {
        return unusable("no command or response buffer");
    }
    if cmd_size > trust::TPM_CRB_BUF_MAX || rsp_size > trust::TPM_CRB_BUF_MAX {
        return unusable("command or response buffer exceeds 64 KiB");
    }
    l.ctrl = l.range(control, 0x30);
    l.cmd = l.range(cmd, cmd_size).map(|(r, off)| (r, off, cmd_size));
    l.rsp = l.range(rsp, rsp_size).map(|(r, off)| (r, off, rsp_size));
    if method == 13 {
        // Pluton: the doorbells' addresses (struct tpm2_crb_pluton in
        // Linux) right after the table's fixed part, in place of the
        // start method parameters.
        if t.len() < 52 + 16 {
            return unusable("no Pluton doorbells");
        }
        l.start_bell = l.range(u64_at(52), 4);
        l.reply_bell = l.range(u64_at(60), 4);
    }
    if l.ctrl.is_none() || l.cmd.is_none() || l.rsp.is_none() || (method == 13 && l.reply_bell.is_none()) {
        return unusable("registers or buffers too large");
    }
    if l.ranges.iter().any(|&(base, size)| !tpm_range_ok(base, size)) {
        return unusable("MMIO range overlaps system or PCI device memory");
    }
    Some(l)
}

/// Start trustd whenever built in. Without a usable TPM it serves flags.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    bootinfo: &sel4::BootInfoPtr,
    alloc: &mut Alloc,
    devmem: &mut DevMem,
    win: &mut Window,
    asids: &mut AsidPools,
    info: &HostInfo,
    frames: &mut crate::acpi::Frames,
    msix_blocks: &[(u64, u64)],
    ctrls: &[crate::blkd::Controller],
    balloon: Option<&crate::pci::Device>,
) -> Option<Trustd> {
    if TRUSTD_ELF.is_empty() {
        return None;
    }
    // Identify a TD from trusted BootInfo TDX_INFO once, independently
    // of TDX resource availability and before the secondary early return.
    let tdx_info = l4h_task::bootinfo::extra_chunk(bootinfo, TDX_INFO);
    let in_td = tdx_info.is_some();
    // A secondary's TPM is the primary's, over the control channel.
    let to_primary = crate::partition::get()
        .is_some_and(|d| d.channels().iter().any(|c| c.peer == 0 && c.kind & l4h_partition::CHANNEL_CONTROL != 0));
    if crate::partition::secondary() {
        if in_td {
            log!("l4h-root: a TD split into partitions: flags only");
            return flags_only(alloc, win, asids, info, &Extra { in_td: true, ..Extra::NONE });
        }
        // A secondary's key comes from the CPU (RDRAND): elsewhere it has
        // none, and flags only.
        let iface = if to_primary && cfg!(target_arch = "x86_64") { trust::TPM_REMOTE } else { trust::TPM_NONE };
        return without_tpm(alloc, win, asids, info, iface, &Extra::NONE);
    }
    // Whether or not the TPM below is usable.
    let ev = Extra::find(bootinfo, alloc, devmem, tdx_info);
    // In a TDX guest, completely ignore any TPM (do not parse ACPI TPM2 or
    // map any TPM MMIO pages).
    if ev.in_td {
        info!("l4h-root: TDX guest: ignoring TPM");
        return without_tpm(alloc, win, asids, info, trust::TPM_NONE, &ev);
    }
    let mut tpm_frames = TpmFrames::new();
    let Some(l) = find_tpm(bootinfo, alloc, devmem, win, frames, &mut tpm_frames, msix_blocks, ctrls, balloon, ev.in_td) else {
        return flags_only(alloc, win, asids, info, &ev);
    };
    // Carve every page of each TPM range into `tpm_frames` (isolated from `frames`).
    for &(base, size) in &l.ranges {
        if (0..size / PAGE).any(|p| tpm_frames.frame(alloc, devmem, base + p * PAGE).is_none()) {
            log!("l4h-root: TPM at {:#x} is not free device memory, no attestation", base);
            return flags_only(alloc, win, asids, info, &ev);
        }
    }
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut, unused_variables))]
    let mut phys = crate::acpi::Phys::new(alloc, devmem, win, frames);
    // The AML's size.  Its pages are carved now, so that copying it
    // once trustd exists cannot fail for want of them.
    let aml_size = match l.start {
        #[cfg(target_arch = "x86_64")]
        trust::START_ACPI => {
            let touch = |phys: &mut crate::acpi::Phys, pa: usize, len: usize| {
                (pa & !(PAGE - 1)..pa.checked_add(len)?).step_by(PAGE).try_for_each(|p| phys.frame(p).map(drop))
            };
            match crate::acpi::aml_tables(bootinfo, &mut phys, touch) {
                Some(n) => n,
                None => {
                    log!("l4h-root: cannot read the ACPI tables for the TPM, no attestation");
                    return flags_only(alloc, win, asids, info, &ev);
                }
            }
        }
        _ => 0,
    };
    // Only the ACPI start method runs AML, which needs root's hardware
    // (x86 only: find_tpm refuses it elsewhere).
    #[cfg(target_arch = "x86_64")]
    let hw = (l.start == trust::START_ACPI).then(|| Hw::find(bootinfo, &mut phys));
    info!(
        "l4h-root: TPM 2.0 ({}) at {:#x}",
        match (l.iface, l.start) {
            (trust::TPM_TIS, _) => "FIFO",
            (_, trust::START_ACPI) => "CRB, ACPI start",
            (_, trust::START_PLUTON) => "CRB, Pluton",
            _ => "CRB",
        },
        l.ranges[0].0
    );
    let cfg = l.config(aml_size, &ev);
    let (comp, flags_server, arena, keep) = create(&cfg, alloc, win, asids, info, aml_size)?;
    let mut keep_next = 0;
    let mut keep_slot = || {
        keep_next += 1;
        keep.absolute_cptr_from_bits_with_depth(keep_next - 1, KEEP_BITS)
    };
    let mut arena = arena;
    for (r, &(base, size)) in l.ranges.iter().enumerate() {
        for p in 0..size / PAGE {
            let f = tpm_frames.get(base + p * PAGE).expect("TPM page carved above");
            let va = trust::TPM_VA + r * trust::RANGE_STRIDE + p * PAGE;
            comp.map_copy(alloc, &mut arena, &abs_of(f), va, CapRights::read_write(), crate::blkd::DEVICE_ATTRS, keep_slot());
        }
    }
    // The ACPI tables, copied into fresh frames a piece at a time, as
    // trustd sees them: back to back from AML_VA.
    if aml_size != 0 {
        let mut at = 0;
        let mut frame = None;
        let copy = |phys: &mut crate::acpi::Phys, pa: usize, len: usize| {
            let mut buf = [0; 512];
            let mut done = 0;
            while done < len {
                if at % PAGE == 0 {
                    let f = arena.object_cap::<cap_type::Granule>(phys.alloc, FRAME_BP);
                    comp.map_copy(phys.alloc, &mut arena, &abs_of(f), trust::AML_VA + at, CapRights::read_only(), VmAttributes::DEFAULT, keep_slot());
                    frame = Some(f);
                }
                let n = (len - done).min(PAGE - at % PAGE).min(buf.len());
                phys.read_into(pa.checked_add(done)?, &mut buf[..n])?;
                let off = at % PAGE;
                phys.win.with_frame(&abs_of(frame?), |dst| unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(off), n) });
                (done, at) = (done + n, at + n);
            }
            Some(())
        };
        let mut phys = crate::acpi::Phys::new(alloc, devmem, win, frames);
        if crate::acpi::aml_tables(bootinfo, &mut phys, copy) != Some(aml_size) {
            log!("l4h-root: cannot copy the ACPI tables for the TPM, no attestation");
            alloc.reclaim(arena);
            return flags_only(alloc, win, asids, info, &ev);
        }
    }
    finish(comp, flags_server, arena, alloc, &mut keep_slot, false, &ev, #[cfg(target_arch = "x86_64")] hw)
}

/// The same flags service on machines with no usable TPM.
fn flags_only(alloc: &mut Alloc, win: &mut Window, asids: &mut AsidPools, info: &HostInfo, ev: &Extra) -> Option<Trustd> {
    without_tpm(alloc, win, asids, info, trust::TPM_NONE, ev)
}

/// trustd with no TPM of its own: flags only (or TDX alone), or
/// (TPM_REMOTE) the primary's TPM through the relay.
fn without_tpm(alloc: &mut Alloc, win: &mut Window, asids: &mut AsidPools, info: &HostInfo, iface: u32, ev: &Extra) -> Option<Trustd> {
    let cfg = TrustdConfig { iface, ..Layout::default().config(0, ev) };
    let (comp, flags_server, arena, keep) = create(&cfg, alloc, win, asids, info, 0)?;
    let mut next = 0;
    finish(comp, flags_server, arena, alloc, &mut || {
        let slot = keep.absolute_cptr_from_bits_with_depth(next, KEEP_BITS);
        next += 1;
        slot
    }, iface == trust::TPM_NONE && ev.tdx.is_none(), ev, #[cfg(target_arch = "x86_64")] None)
}

/// Create trustd with configuration `cfg`, its flags server, and the CNode
/// that keeps their mapping capabilities.
fn create(
    cfg: &TrustdConfig,
    alloc: &mut Alloc,
    win: &mut Window,
    asids: &mut AsidPools,
    info: &HostInfo,
    aml_size: usize,
) -> Option<(Component, Component, Arena, cap::CNode)> {
    // trustd and the flags server are an image each (with the AML
    // interpreter's heap), and trustd has the AML's copy.
    let mut arena = alloc.arena((12 << 20) + 2 * aml_size).expect("memory for trustd and flags service");
    let cfg_bytes = unsafe {
        core::slice::from_raw_parts(cfg as *const TrustdConfig as *const u8, core::mem::size_of::<TrustdConfig>())
    };
    let args = SpawnArgs {
        id: TRUSTD_ID,
        kind: host::KIND_TRUSTD,
        elf: TRUSTD_ELF,
        prio: host::PRIO_VMM,
        // At most a quarter of a core, whatever the TPM or its firmware's
        // AML does (trustd sleeps between polls of the TPM).
        budget_us: info.timeslice_us,
        period_us: 4 * info.timeslice_us,
        config: cfg_bytes,
        ntfn: None,
        service_ep: None,
        cnode: None,
        cnode_bits: None,
    };
    let comp = component::create(
        &args, alloc, &mut arena, win, &mut |alloc, vspace| asids.assign(alloc, vspace),
        &info.spawn_context(info.cores - 1),
    );
    // The flags server: the same image, with spaces of its own, so that
    // nothing trustd's main thread does (it parses guests' pages and runs
    // the firmware's AML) reaches the flags but its calls.  It runs at
    // root's priority, the maximum, so that no caller waits behind
    // another thread, on a scheduling context of its own, as its keeper
    // does: a tenth of a core each at most (trust::FLAGS_BUDGET_US), which
    // a caller's flood can use up and nothing more.  It never runs on a
    // caller's: a server without a scheduling context would stop for good
    // on a message sent without a call, which donates none, and its
    // callers with it.
    let args = SpawnArgs {
        id: FLAGS_ID,
        kind: host::KIND_FLAGS,
        elf: TRUSTD_ELF,
        prio: 255,
        budget_us: trust::FLAGS_BUDGET_US,
        period_us: trust::FLAGS_PERIOD_US,
        config: &[],
        ntfn: None,
        service_ep: None,
        cnode: None,
        cnode_bits: None,
    };
    let flags_server = component::create(
        &args, alloc, &mut arena, win, &mut |alloc, vspace| asids.assign(alloc, vspace),
        &info.spawn_context(info.cores - 1),
    );
    let keep = arena.object_cap::<cap_type::CNode>(alloc, ObjectBlueprint::CNode { size_bits: KEEP_BITS });
    Some((comp, flags_server, arena, keep))
}

/// Map the registry, request, status and flags pages, give trustd its
/// kick notification and its capability to the flags server, start the
/// flags server, then trustd.
fn finish(
    comp: Component,
    flags_server: Component,
    mut arena: Arena,
    alloc: &mut Alloc,
    keep: &mut impl FnMut() -> sel4::AbsoluteCPtr,
    no_reports: bool,
    extra: &Extra,
    #[cfg(target_arch = "x86_64")]
    hw: Option<Hw>,
) -> Option<Trustd> {
    for p in 0..trust::REGISTRY_PAGES {
        let registry = alloc.object_cap::<cap_type::Granule>(FRAME_BP);
        alloc.global(|alloc| {
            let copy = alloc.slots.alloc();
            abs_of(sel4::init_thread::Slot::<cap_type::Null>::from_index(copy).cap())
                .copy(&abs_of(registry), CapRights::all())
                .expect("registry copy");
            let f = sel4::init_thread::Slot::<cap_type::Granule>::from_index(copy).cap();
            map_frame(&mut ObjCtx::global(alloc), sel4::init_thread::slot::VSPACE.cap(), f, REGISTRY_VA + p * PAGE,
                CapRights::read_write(), VmAttributes::DEFAULT);
        });
        for c in [&comp, &flags_server] {
            c.map_copy(alloc, &mut arena, &abs_of(registry), trust::REGISTRY_VA + p * PAGE, CapRights::read_only(), VmAttributes::DEFAULT, keep());
        }
    }
    let pages = core::array::from_fn(|g| {
        [false, true].map(|b| {
            let f = arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
            comp.map_copy(alloc, &mut arena, &abs_of(f), trust::page_va(trust::page_of(g, b)), CapRights::read_write(), VmAttributes::DEFAULT, keep());
            f
        })
    });
    let status = arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
    comp.map_copy(alloc, &mut arena, &abs_of(status), trust::STATUS_VA, CapRights::read_write(), VmAttributes::DEFAULT, keep());
    // The TPM event log, read-only in trustd alone (under SEV-SNP the
    // kernel made its frames private: the default attributes keep them so).
    for (log, va) in [(&extra.ev, trust::EVENT_LOG_VA), (&extra.cc, trust::CC_EVENT_LOG_VA)] {
        for (p, &s) in log.frames.iter().enumerate() {
            comp.map_copy(alloc, &mut arena, &abs_of(crate::devmem::granule(s)), va + p * PAGE,
                CapRights::read_only(), VmAttributes::DEFAULT, keep());
        }
    }
    if let Some(t) = &extra.tdx {
        give_tdx(&comp, t, alloc, &mut arena, keep);
    }
    let kick = arena.object_cap::<cap_type::Notification>(alloc, ObjectBlueprint::Notification);
    comp.give(trust::SLOT_KICK, kick, CapRights::all());
    // The relay pages, shared with root, when there are other partitions
    // (never in a TD).
    let multikernel = !extra.in_td && crate::partition::get().is_some_and(|d| d.count > 1);
    let relay = multikernel.then(|| {
        for p in 0..trust::RELAY_PAGES {
            let f = arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
            comp.map_copy(alloc, &mut arena, &abs_of(f), trust::RELAY_VA + p * PAGE, CapRights::read_write(), VmAttributes::DEFAULT, keep());
            map_frame(&mut ObjCtx::global(alloc), sel4::init_thread::slot::VSPACE.cap(), f,
                crate::layout::TRUSTD_RELAY.base + p * PAGE, CapRights::read_write(), VmAttributes::DEFAULT);
        }
    });
    // Root's kick, for the relay and for root's timer (TDX).
    let root_kick = (multikernel || extra.tdx.is_some()).then(|| {
        let slot = alloc.slots.alloc();
        let badged = sel4::init_thread::Slot::<cap_type::Notification>::from_index(slot).cap();
        component::mint_edge(&abs_of(badged), &wiring::ROOT_TRUSTD_RELAY, 0, &Obj::claim(p::Trustd, o::Kick, abs_of(kick))).expect("relay kick");
        badged
    });
    let (relay, wake) = (relay.and(root_kick), root_kick.filter(|_| extra.tdx.is_some()));
    // The flags: writable only in the flags server.
    let flags = core::array::from_fn(|p| {
        let f = arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        flags_server.map_copy(alloc, &mut arena, &abs_of(f), trust::FLAGS_VA + p * PAGE, CapRights::read_write(), VmAttributes::DEFAULT, keep());
        comp.map_copy(alloc, &mut arena, &abs_of(f), trust::FLAGS_VA + p * PAGE, CapRights::read_only(), VmAttributes::DEFAULT, keep());
        map_frame(&mut ObjCtx::global(alloc), sel4::init_thread::slot::VSPACE.cap(), f,
            crate::layout::TRUSTD_FLAGS.base + p * PAGE, CapRights::read_only(), VmAttributes::DEFAULT);
        f
    });
    let flags_obj = flags_server.obj::<p::Flags, o::Endpoint>();
    comp.give_edge(&wiring::TRUSTD_FLAGS, 0, 0, &flags_obj);
    let slot = alloc.slots.alloc();
    let flags_ep = sel4::init_thread::Slot::<cap_type::Endpoint>::from_index(slot).cap();
    component::mint_edge(&abs_of(flags_ep), &wiring::ROOT_FLAGS, 0, &flags_obj).expect("root flags endpoint");
    component::start(&flags_server);
    // Root's one call to it, before any guest exists: the server answers
    // once it serves its endpoint.  One that failed meanwhile answers
    // FAILED (its keeper), as it does every later call: their actions are
    // refused.  It keeps its scheduling context (`create`).
    {
        use l4h_host::trust::call::Client;
        if l4h_ipc::Endpoint::chosen(&wiring::ROOT_FLAGS, wiring::p::Root, flags_ep).ready().is_err() {
            log!("l4h-root: the flags server failed: no guest action can be recorded");
        }
    }
    let _ = abs_of(flags_ep).delete();
    alloc.slots.free(slot);
    component::start(&comp);
    Some(Trustd { comp, flags_server, arena, registry: REGISTRY_VA as *mut GuestRecord,
        no_reports, failed: false, relay, wake, pages, second: core::array::from_fn(|_| Cell::new(false)), status, kick, flags,
        #[cfg(target_arch = "x86_64")] hw,
        #[cfg(target_arch = "x86_64")] hw_refusals: host::log::RateLimit::new() })
}

/// Give trustd the TD: the TdxControl capability (moved: root never uses
/// it), a private page for TDG.MR.REPORT, read-only at TDX_REPORT_VA, and
/// the shared quote frame, writable at TDX_QUOTE_VA; for the frames,
/// unmapped copies besides, which the kernel's calls take.
fn give_tdx(comp: &Component, t: &Tdx, alloc: &mut Alloc, arena: &mut Arena, keep: &mut impl FnMut() -> sel4::AbsoluteCPtr) {
    use sel4::init_thread::Slot;
    let control = abs_of(Slot::<cap_type::Null>::from_index(l4h_task::tdx::ROOT_SLOT).cap());
    if comp.slot(trust::SLOT_TDX).move_(&control).is_err() {
        log!("l4h-root: no TdxControl capability in slot {}: TDX attestation will fail", l4h_task::tdx::ROOT_SLOT);
    }
    let report = arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
    comp.map_copy(alloc, arena, &abs_of(report), trust::TDX_REPORT_VA, CapRights::read_only(), VmAttributes::DEFAULT, keep());
    comp.give(trust::SLOT_TDX_REPORT_FRAME, report, CapRights::all());
    let frame = Slot::<cap_type::LargePage>::from_index(t.quote_frame).cap();
    let s = alloc.slots.alloc();
    let copy = Slot::<cap_type::LargePage>::from_index(s).cap();
    abs_of(copy).copy(&abs_of(frame), CapRights::all()).expect("copy TDX quote frame");
    crate::vspace::map_large_page(&mut ObjCtx::arena(alloc, arena), comp.vspace, copy, trust::TDX_QUOTE_VA, CapRights::read_write());
    keep().move_(&abs_of(copy)).expect("keep TDX quote frame mapping");
    alloc.slots.free(s);
    comp.give(trust::SLOT_TDX_QUOTE_FRAME, frame, CapRights::all());
}

impl Trustd {
    /// trustd's kick notification, which root made.
    fn kick_obj(&self) -> Obj<p::Trustd, o::Kick> {
        Obj::claim(p::Trustd, o::Kick, abs_of(self.kick))
    }

    /// Give vmmgr the flags: read-only at FLAGS_VA, and the capability to
    /// act on them for the console (its own, badged Sender::Vmmgr:
    /// wiring::VMMGR_FLAGS).
    pub fn give_vmmgr(&self, vmmgr: &Component, alloc: &mut Alloc, arena: &mut Arena, keep: &mut impl FnMut() -> sel4::AbsoluteCPtr) {
        vmmgr.give_edge(&wiring::VMMGR_FLAGS, 0, 0, &self.flags_server.obj::<p::Flags, o::Endpoint>());
        for (p, &f) in self.flags.iter().enumerate() {
            vmmgr.map_copy(alloc, arena, &abs_of(f), l4h_host::vmmgr::FLAGS_VA + p * PAGE, CapRights::read_only(), VmAttributes::DEFAULT, keep());
        }
    }

    /// Make guest `id`'s attestation device: its request page, cleared,
    /// copied into `page`, and a kick capability badged with its id, into
    /// `kick`.  False if trustd has failed.
    pub fn give(&self, id: usize, win: &mut Window, page: &sel4::AbsoluteCPtr, kick: &sel4::AbsoluteCPtr) -> bool {
        if self.failed { return false; }
        // The id's last guest is unregistered.  If trustd may still be
        // writing an answer for it into its page, this guest gets the
        // other one (trust::Status).
        fence(Ordering::SeqCst);
        let answering = win.with_frame(&abs_of(self.status), |p| unsafe {
            (*(p as *const trust::Status)).answering.load(Ordering::SeqCst)
        });
        let second = &self.second[id];
        if answering == trust::page_of(id, second.get()) as u64 + 1 {
            second.set(!second.get());
        }
        let p = self.pages[id][second.get() as usize];
        win.with_frame(&abs_of(p), |p| unsafe {
            // Do not carry any guest-writable state across instances.
            // If TPM initialization failed, trustd also sets NO_REPORTS
            // on the new guest's probe request before answering it.
            core::ptr::write_bytes(p, 0, PAGE);
            core::ptr::addr_of_mut!((*(p as *mut abi::AttestPage)).state)
                .write_volatile(if self.no_reports { abi::ATTEST_NO_REPORTS } else { 0 });
        });
        page.copy(&abs_of(p), CapRights::all()).expect("attestation page");
        component::mint_edge(kick, &wiring::GUEST_TRUSTD, trust::kick_bit(id), &self.kick_obj()).expect("attestation kick");
        true
    }

    /// Guest `id`, instance `instance`, starts: its reports describe it
    /// from now on.  False, and nothing changes, if it is registered
    /// already: a running guest's record stays as it is, and its instance
    /// never reads as 0, which would let trustd drop an answer and the
    /// flags server take another instance for it.
    pub fn register(&mut self, id: usize, instance: u64, record: GuestRecord) -> bool {
        if self.failed { return true; }
        let Some(second) = self.second.get(id) else { return false };
        let page = if second.get() { trust::RECORD_PAGE_B } else { 0 };
        let record = GuestRecord { flags: record.flags & !trust::RECORD_PAGE_B | page, ..record };
        // The registry is ours to write, and mapped for good.
        unsafe { trust::write_record(self.registry as usize, id, instance, &record) }
    }

    /// Guest `id` is destroyed.  Before its id is given again (`give`):
    /// trustd either sees it gone or has said which page it answers in.
    pub fn unregister(&mut self, id: usize) {
        unsafe { trust::clear_record(self.registry as usize, id) };
    }

    /// The main thread faulted (the firmware's AML can make it panic): stop it,
    /// mark every guest's page failed and answer what it asked with -EIO,
    /// so that no guest waits for good.  New guests get no attestation.
    fn fail(&mut self, h: &mut Host) {
        self.failed = true;
        let _ = self.comp.tcb.tcb_suspend();
        let kick = abs_of(self.kick);
        let _ = kick.revoke();
        for id in 0..h.guests.len() {
            if h.guests[id].as_ref().is_none_or(|g| !g.attest) {
                continue;
            }
            h.wins.a.with_frame(&abs_of(self.pages[id][self.second[id].get() as usize]), |p| unsafe {
                let p = p as *mut abi::AttestPage;
                core::ptr::addr_of_mut!((*p).state).write_volatile(abi::ATTEST_FAILED);
                let seq = core::ptr::addr_of!((*p).seq).read_volatile();
                core::ptr::addr_of_mut!((*p).status).write_volatile(-(crate::ctl::EIO as i32));
                core::ptr::addr_of_mut!((*p).total).write_volatile(0);
                core::ptr::addr_of_mut!((*p).out_len).write_volatile(0);
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                core::ptr::addr_of_mut!((*p).done).write_volatile(seq);
            });
            done(h, id);
        }
        log!("l4h-root: trustd failed, no attestation");
    }
}

/// A fault of trustd's main thread: stop it (`fail`).  The flags server
/// is a component of its own, which the main thread cannot reach but by
/// its calls: its faults go to its keeper, which answers every call FAILED
/// from then on (the actions they were for are refused, so seals stay
/// enforced); only the keeper's own faults come here.
pub fn fault(h: &mut Host, id: u32) {
    match id {
        TRUSTD_ID => {
            if let Some(mut t) = h.trustd.take() {
                t.fail(h);
                h.trustd = Some(t);
            }
        }
        FLAGS_ID => log!("l4h-root: the flags server's keeper faulted"),
        _ => {}
    }
}

/// `attest_done`: trustd answered guest `id`; vmmgr raises the
/// event of its attestation device.
pub fn done(h: &mut Host, id: usize) {
    if h.guests.get(id).and_then(|g| g.as_ref()).is_some_and(|g| g.attest) {
        if let Some(v) = h.vmmgr.as_mut() {
            v.attest_done(id);
        }
    }
}

/// `hw` from trustd: one access the firmware's AML makes (trust::HW_*),
/// served only for the ACPI start method.  Returns what it read (all ones
/// when refused).  trustd's main thread runs that AML and parses guests'
/// pages, so root takes its requests for an attacker's and serves only
/// what cannot reach beyond the hardware root has no use for:
///
/// - memory that is free device memory: not RAM, and not what root carved
///   for itself or a driver, which its frame table cannot have again.  On
///   a machine split into partitions, only where it is known to be no
///   partition's memory (`partition_allows`).  Never the HPET's, the
///   I/O APICs' or the local APICs' registers (trust::HPET_DEFAULT,
///   trust::IOAPIC_DEFAULT, trust::LAPIC_MSI, the MADT's I/O APICs), nor
///   the FADT's sleep registers there (trust::fadt_sleep);
/// - I/O ports seL4 has not issued, other than those that reset the
///   machine, put it to sleep, enter SMM or program the legacy interrupt
///   controllers and timer (trust::HW_REFUSED_PORTS);
/// - of the BARs of the functions root drives, nothing;
/// - PCI configuration, by the configuration mechanism or through ECAM:
///   reads; writes only to functions root does not manage (`managed`),
///   and in no function to the command register, the BARs, the
///   expansion ROM's or extended configuration space
///   (trust::hw_config_write_protected), so that the AML neither moves a
///   device onto another's addresses nor lets one master the bus, nor
///   turns off ACS, nor enables SR-IOV or ATS, nor to the MSI and MSI-X
///   capabilities, nor to PCI Express's (phantom functions, No Snoop,
///   FLR) or power management's (D3hot) (`cap_protected`), and in
///   memory never to an MSI-X table or its pending bits
///   (pci::MSIX_BLOCKS): a function the firmware left mastering the bus
///   would send the AML's message as an interrupt, where none is
///   remapped any vector to any CPU.  So no memory write at all where
///   root may not know every one: a PCI segment other than 0, a
///   capability list it cannot walk, an MADT it cannot read whole.
///
/// Refusals are logged a few a second at most.
#[cfg(target_arch = "x86_64")]
pub fn hw(h: &mut Host, op: u64, addr: usize, off: usize, width: usize, value: u64) -> u64 {
    match hw_access(h, op, addr, off, width, value) {
        Ok(read) => read,
        Err(why) => {
            let (now, hz) = (host::ticks::now(), h.info.tsc_hz);
            if let Some(more) = h.trustd.as_mut().and_then(|t| t.hw_refusals.allow(0, now, hz)) {
                info!("l4h-root: trustd: refused hardware access {} at {:#x}+{:#x}: {}{}", op, addr, off, why, more);
            }
            u64::MAX
        }
    }
}

/// `hw`: what was read (0 for a write), or why the access is refused.
#[cfg(target_arch = "x86_64")]
fn hw_access(h: &mut Host, op: u64, addr: usize, off: usize, width: usize, value: u64) -> Result<u64, &'static str> {
    let write = op & 1 != 0;
    let Some(hw) = h.trustd.as_ref().and_then(|t| t.hw.as_ref()) else { return Err("no ACPI start method") };
    let r = match op {
        trust::HW_MEM_READ | trust::HW_MEM_WRITE => {
            // `addr` and `width` are trustd's: the access must not wrap,
            // and, aligned, lies in one page.
            if !matches!(width, 1 | 2 | 4 | 8) || addr % width != 0 || addr.checked_add(width).is_none() {
                return Err("bad width or address");
            }
            if !partition_allows(addr, width) {
                return Err("not known to be outside the partitions' memory");
            }
            if hw.mmio.iter().any(|&(base, size)| trust::hw_meets(addr, width, base, size)) {
                return Err("the HPET or an APIC, whose interrupts the IOMMU does not remap");
            }
            if hw.sleep.iter().any(|&(base, size)| trust::hw_meets(addr, width, base, size)) {
                return Err("a register that puts the machine to sleep or turns it off");
            }
            if write {
                if !hw.ecam_complete {
                    return Err("a memory write, with more ECAM windows than root knows");
                }
                if hw.other_segments {
                    return Err("a memory write, with PCI segments root does not read");
                }
                if !hw.mmio_complete {
                    return Err("a memory write, with I/O APICs root may not know of");
                }
                if !h.msix_complete {
                    return Err("a memory write, with MSI-X tables root may not know of");
                }
                if h.msix_blocks.iter().any(|&(base, size)| trust::hw_meets(addr, width, base, size)) {
                    return Err("a function's MSI-X table or pending bits");
                }
                if let Some((segment, b, d, f, o)) = hw.ecam_function(addr) {
                    if trust::hw_config_write_protected(o, width) {
                        return Err("a function's command register, BARs, ROM or extended configuration");
                    }
                    // Root reads only segment 0, and cannot tell what a
                    // function of another is.
                    if segment != 0 || managed(h, b, d, f) {
                        return Err("configuration of a function root manages");
                    }
                    if cap_protected(h, b, d, f, o, width) {
                        return Err("a function's MSI, MSI-X, PCI Express or power management capability");
                    }
                }
            }
            if in_bars(h, addr, width, false) {
                return Err("a BAR of a function root manages");
            }
            // ECAM root mapped for itself (pci::Pci::map_extended) is no
            // longer device memory: through root's mapping.
            if let Some(read) = h.pci.ecam_memory(addr, width, write, value) {
                Some(read)
            } else {
                let Some(hw) = h.trustd.as_mut().and_then(|t| t.hw.as_mut()) else { return Err("no ACPI start method") };
                crate::acpi::Phys::new(&mut h.alloc, &mut h.devmem, &mut h.wins.a, &mut hw.frames).access(addr, width, write, value)
            }
        }
        trust::HW_IO_READ | trust::HW_IO_WRITE => {
            if !matches!(width, 1 | 2 | 4) || addr.checked_add(width).is_none_or(|e| e > 0x1_0000) {
                return Err("bad width or port");
            }
            if hw.refused_port(addr, width) || in_bars(h, addr, width, true) {
                return Err("a port the AML has no business with");
            }
            io(&mut h.alloc, addr, width, write, value)
        }
        trust::HW_PCI_READ | trust::HW_PCI_WRITE => {
            let (bus, dev, func) = ((addr >> 8) as u8, (addr >> 3 & 0x1f) as u8, (addr & 7) as u8);
            // Width first: the `off % width` and `off + width` below are
            // undefined or overflow for a width (or offset) trustd chose
            // badly, and a panic here is the whole host.
            if !matches!(width, 1 | 2 | 4) || addr >> 16 != 0 || off.checked_add(width).is_none_or(|e| e > 256)
                || off % width != 0 {
                return Err("bad width or offset");
            }
            if write && trust::hw_config_write_protected(off, width) {
                return Err("a function's command register, BARs or ROM");
            }
            if write && managed(h, bus, dev, func) {
                return Err("configuration of a function root manages");
            }
            if write && cap_protected(h, bus, dev, func, off, width) {
                return Err("a function's MSI, MSI-X, PCI Express or power management capability");
            }
            let (word, shift) = (off as u8 & !3, (off % 4) * 8);
            let old = h.pci.read32(bus, dev, func, word);
            let mask = if width == 4 { u32::MAX } else { ((1u32 << (8 * width)) - 1) << shift };
            if write {
                h.pci.write32(bus, dev, func, word, (old & !mask) | ((value as u32) << shift & mask));
            }
            Some(((old & mask) >> shift) as u64)
        }
        _ => return Err("no such access"),
    };
    r.ok_or("in use, or not device memory")
}

/// Whether a configuration write [off, off + width) of bus:dev.func meets
/// its MSI, MSI-X, PCI Express or power management capability
/// (trust::hw_config_cap_protected).
#[cfg(target_arch = "x86_64")]
fn cap_protected(h: &Host, bus: u8, dev: u8, func: u8, off: usize, width: usize) -> bool {
    trust::hw_config_cap_protected(off, width, |i| (h.pci.read32(bus, dev, func, i as u8 & !3) >> (i % 4 * 8)) as u8)
}

/// Whether memory [addr, addr + width) may be the AML's on this machine,
/// as far as partitions go.  With the machine to itself root knows its RAM
/// from the device memory seL4 gave it.  One of several partitions does
/// not: the others' RAM, their kernels and the memory the shim shares
/// between them are all device memory to this kernel, and the partition
/// descriptor does not list them.  So there the AML gets memory only where
/// it cannot be any of that: the chipset's addresses below 4 GiB
/// (trust::HW_CHIPSET), the ECAM window, and the memory BARs of this
/// partition's own PCI functions.
#[cfg(target_arch = "x86_64")]
fn partition_allows(addr: usize, width: usize) -> bool {
    let Some(d) = crate::partition::get().filter(|d| d.count > 1) else { return true };
    let within = |base: u64, size: u64| trust::hw_within(addr, width, base, size);
    let buses = (d.ecam_bus_end as u64 + 1).saturating_sub(d.ecam_bus_start as u64);
    within(trust::HW_CHIPSET.0, trust::HW_CHIPSET.1)
        || d.ecam_base != 0 && within(d.ecam_base.saturating_add((d.ecam_bus_start as u64) << 20), buses << 20)
        || d.funcs().iter().flat_map(|f| f.bars.iter())
            .any(|b| b.size != 0 && b.flags & l4h_partition::BAR_IO == 0 && within(b.addr, b.size))
}

/// Whether root manages PCI function bus:dev.func, whose configuration
/// the AML may then read but not write: the disk controllers and the
/// NICs it lists (nicd.rs), every xHCI controller (each is root's or the
/// firmware's until claimed), the balloon device, IOMMUs, every bridge
/// (the host bridge's and the PCI bridges' bus numbers and windows route
/// the others; an ISA or LPC bridge's registers place the chipset's
/// power and reset blocks), and the function that holds the FADT's reset
/// register.  So is a function root cannot read, and on a machine split
/// into partitions, one that is not this partition's.
#[cfg(target_arch = "x86_64")]
fn managed(h: &Host, bus: u8, dev: u8, func: u8) -> bool {
    let is = |d: &crate::pci::Device| (d.bus, d.dev, d.func) == (bus, dev, func);
    // Another partition's function, or one in none: not this one's to let
    // the AML write (root reads another's bridges, and partition 0 every
    // function).
    if !crate::pci::ours((bus as u16) << 8 | (dev as u16) << 3 | func as u16) {
        return true;
    }
    if h.ctrls.iter().any(|c| is(&c.pci)) || crate::nicd::nics().iter().any(|n| is(&n.pci)) || crate::usb::ctrls().iter().any(|c| is(&c.pci)) {
        return true;
    }
    let id = h.pci.read32(bus, dev, func, 0);
    // Class, subclass and programming interface.
    let class = h.pci.read32(bus, dev, func, 8) >> 8;
    let header = h.pci.read32(bus, dev, func, 0xc) >> 16 & 0x7f;
    id & 0xffff == 0xffff
        || header != 0
        // Base class 6: every bridge.
        || class >> 16 == 0x06
        || class >> 8 == 0x0806
        || class == 0x0c0330
        // virtio's balloon, modern and transitional (memd::is_balloon).
        || id & 0xffff == 0x1af4 && matches!(id >> 16, 0x1045 | 0x1002)
        || h.reset.pci_function() == Some((bus, dev, func))
}

/// Whether [start, start + len), memory or (`io`) ports, meets a BAR of a
/// function root drives (memd's balloon too, every BAR, including the
/// legacy ports of a transitional one memd drives through its modern
/// interface): what its drivers reach is not the AML's.
#[cfg(target_arch = "x86_64")]
fn in_bars(h: &Host, start: usize, len: usize, io: bool) -> bool {
    let end = start.saturating_add(len);
    h.ctrls.iter().map(|c| &c.pci).chain(crate::nicd::nics().iter().map(|n| &n.pci)).chain(crate::usb::ctrls().iter().map(|c| &c.pci))
        .chain(h.balloon.iter())
        .flat_map(|d| d.bars.iter())
        .any(|b| b.size != 0 && b.is_io == io && (b.addr as usize) < end && start < (b.addr as usize).saturating_add(b.size as usize))
}

#[cfg(not(target_arch = "x86_64"))]
pub fn hw(_h: &mut Host, _op: u64, _addr: usize, _off: usize, _width: usize, _value: u64) -> u64 {
    u64::MAX
}

/// An I/O port access, through a capability for just those ports: seL4
/// refuses ports already given out (the serial port, PCI configuration,
/// legacy NICs).
#[cfg(target_arch = "x86_64")]
fn io(alloc: &mut Alloc, port: usize, width: usize, write: bool, value: u64) -> Option<u64> {
    if !matches!(width, 1 | 2 | 4) || port.checked_add(width).is_none_or(|e| e > 0x1_0000) {
        return None;
    }
    let cap = crate::pci::io_ports(alloc, port as u16, width as u16)?;
    let (c, p) = (cap.bits(), port as u16);
    let r = sel4::with_ipc_buffer_mut(|ipc| {
        let ipc = ipc.inner_mut();
        match (width, write) {
            (1, false) => ipc.seL4_X86_IOPort_In8(c, p).result as u64,
            (2, false) => ipc.seL4_X86_IOPort_In16(c, p).result as u64,
            (_, false) => ipc.seL4_X86_IOPort_In32(c, p).result as u64,
            (1, true) => {
                ipc.seL4_X86_IOPort_Out8(c, p as u64, value);
                0
            }
            (2, true) => {
                ipc.seL4_X86_IOPort_Out16(c, p as u64, value);
                0
            }
            (_, true) => {
                ipc.seL4_X86_IOPort_Out32(c, p as u64, value);
                0
            }
        }
    });
    let _ = abs_of(cap).delete();
    alloc.slots.free(cap.bits() as usize);
    Some(r)
}

// A relayed message fits a control channel's ring.
const _: () = assert!(8 + trust::RELAY_MSG_MAX as u64
    <= l4h_partition::MsgRing::max_room(l4h_partition::CHANNEL_SIZE / 2 - l4h_partition::MSG_RING_HEADER as u64));

/// The relay page at `off` in root.
fn relay_va(off: usize) -> usize {
    crate::layout::TRUSTD_RELAY.base + off
}

/// A trustd message from partition `peer` (channel.rs): requests reach
/// the primary, replies the secondaries.  Into the peer's inbox slot,
/// replacing what trustd has not read (a request is repeated until
/// answered).
pub fn channel_message(h: &mut Host, peer: u32, ty: u32, msg: &[u8]) {
    let want = if crate::partition::secondary() { l4h_partition::MSG_TPM_REPLY } else { l4h_partition::MSG_TPM_REQUEST };
    let Some(relay) = h.trustd.as_ref().filter(|t| !t.failed).and_then(|t| t.relay) else { return };
    if ty != want || peer as usize >= trust::MAX_PARTITIONS || msg.len() > trust::RELAY_MSG_MAX {
        return;
    }
    let va = relay_va(trust::relay_slot_va(peer as usize) - trust::RELAY_VA);
    let slot = unsafe { &*(va as *const trust::RelaySlot) };
    // The count is in a page trustd maps writable: whatever it holds,
    // the write leaves it even, and wraps.
    host::seqlock::write(&slot.seq, |_| {
        unsafe {
            host::gpu::copy_volatile(msg.as_ptr(), (va + trust::RELAY_SLOT_HEADER) as *mut u8, msg.len());
        }
        slot.len.store(msg.len() as u32, core::sync::atomic::Ordering::Relaxed);
    });
    relay.signal();
}

/// `relay` from trustd: its outbox (`len` bytes) to partition `peer`.
/// 0, or u64::MAX if root cannot.
pub fn relay(h: &mut Host, peer: u32, len: usize) -> u64 {
    let secondary = crate::partition::secondary();
    let ty = if secondary { l4h_partition::MSG_TPM_REQUEST } else { l4h_partition::MSG_TPM_REPLY };
    // Secondaries ask only the primary, which answers only them.
    let (Some(cs), true) = (h.channels.as_ref(), h.trustd.as_ref().is_some_and(|t| t.relay.is_some())) else { return u64::MAX };
    if len > trust::RELAY_MSG_MAX || (secondary && peer != 0) || (!secondary && peer == 0) {
        return u64::MAX;
    }
    // trustd's page: it may write it meanwhile, so a copy, not a slice.
    let mut msg = [0u8; trust::RELAY_MSG_MAX];
    unsafe { host::gpu::copy_volatile(relay_va(trust::RELAY_SLOT_HEADER) as *const u8, msg.as_mut_ptr(), len) };
    if cs.send(peer, ty, &[&msg[..len]]) { 0 } else { u64::MAX }
}

/// Root's timer: guests' allowance of attestation notices is new
/// (trust::AttestNotices); and kick trustd while it waits for an answer
/// from another partition, so that it can ask again or give up.
pub fn tick(h: &mut Host) {
    if let Some(v) = h.vmmgr.as_mut() {
        v.attest_tick();
    }
    let Some(t) = h.trustd.as_ref().filter(|t| !t.failed) else { return };
    let (relay, wake, status) = (t.relay, t.wake, t.status);
    if let Some(relay) = relay {
        let out = unsafe { &*(relay_va(0) as *const trust::RelaySlot) };
        if out.wake.load(core::sync::atomic::Ordering::Relaxed) != 0 {
            relay.signal();
        }
    }
    // TDX: while trustd waits for the VMM's quote, or for its slot.
    if let Some(wake) = wake {
        let asked = h.wins.a.with_frame(&abs_of(status), |p| unsafe {
            (*(p as *const trust::Status)).wake.load(core::sync::atomic::Ordering::Relaxed)
        });
        if asked != 0 {
            wake.signal();
        }
    }
}

/// Whether trustd or guest attestation notices need the fast 100 ms root timer tick.
pub fn needs_fast_tick(h: &mut Host) -> bool {
    if h.vmmgr.as_ref().is_some_and(|v| v.attest_needs_tick()) {
        return true;
    }
    let Some(t) = h.trustd.as_ref().filter(|t| !t.failed) else { return false };
    let (relay, wake, status) = (t.relay, t.wake, t.status);
    if relay.is_some() {
        let out = unsafe { &*(relay_va(0) as *const trust::RelaySlot) };
        if out.wake.load(core::sync::atomic::Ordering::Relaxed) != 0 {
            return true;
        }
    }
    if wake.is_some() {
        let asked = h.wins.a.with_frame(&abs_of(status), |p| unsafe {
            (*(p as *const trust::Status)).wake.load(core::sync::atomic::Ordering::Relaxed)
        });
        if asked != 0 {
            return true;
        }
    }
    false
}
