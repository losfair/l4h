//! Passing a disk (virtio-blk, virtio-scsi or NVMe PCI device) through to
//! a guest: a blkd component drives the device, and the guest's l4h-vmm
//! presents it as virtio-l4h.

use core::ops::Range;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use l4h_abi as abi;
use l4h_host::errno::Errno;
use l4h_virtio::Mmio;
use sel4::{CapRights, VmAttributes, cap, cap_type};

use l4h_host::mailbox::RING;
use l4h_host::blk::call::{Request, reply};
use l4h_host::{self as host, blk, wire, wiring};

use crate::component::{self, Component, SpawnArgs, abs_of};
use crate::devmem::DevMem;
use crate::iommu::{Iommu, Domain};
use crate::mailbox::{self, Mailbox};
use crate::mem::{Alloc, Arena, Dest, Slot};
use crate::pci::{self, Pci};
use crate::vmmgr::{OpResult, RootGuest};
use crate::vspace::FRAME_BP;
use crate::window::Window;
use crate::{AsidPools, Host, HostInfo, ctl};

static BLKD_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/l4h-blkd.elf"));

const PAGE: usize = 4096;

/// Disk windows start and end on a multiple of this many 512-byte sectors
/// (4 KiB), the largest logical block size blkd supports: devices address
/// whole blocks, so an unaligned window would reach outside itself.
pub const WINDOW_ALIGN: u64 = blk::WINDOW_ALIGN;
/// Reserve all addressable, aligned sectors when a boot disk's capacity
/// is unknown or cannot form an aligned whole-disk window. This is never
/// advertised as capacity to a guest.
pub const UNKNOWN_CAPACITY: u64 = u64::MAX & !(WINDOW_ALIGN - 1);

/// An automatic whole-disk plan must remain reserved even if its geometry
/// cannot be attached. Attachment checks the real capacity and leaves a
/// dummy device on failure; explicit ranges still use the known capacity.
pub fn dom0_reservation(start: u64, sectors: u64, capacity: u64) -> Option<blk::DiskWindow> {
    let capacity = if capacity == 0 || (start == 0 && sectors == 0 && capacity % WINDOW_ALIGN != 0) {
        UNKNOWN_CAPACITY
    } else {
        capacity
    };
    blk::DiskWindow::new(start, sectors, capacity)
}

/// dom0's explicit windows of a disk (`dom0_disk0_windows`), and whether
/// they fit its `capacity`, which is its blkd's word.  A list that does
/// not is planned all the same: its windows stay reserved
/// (`dom0_plan_reservation`), root refuses to attach those beyond the disk
/// and dom0 gets placeholders for them, as for an automatic plan that
/// cannot attach. An unresolved end-relative window conservatively
/// reserves through UNKNOWN_CAPACITY minus its tail; it cannot attach
/// against the real, smaller capacity. None if the text is no list of
/// nonoverlapping, aligned windows of either capacity.
pub fn dom0_windows<const N: usize>(text: &str, capacity: u64) -> Option<([blk::DiskWindow; N], usize, bool)> {
    match blk::DiskWindow::parse_list::<N>(text, capacity) {
        Some((windows, len)) => Some((windows, len, true)),
        None => blk::DiskWindow::parse_list::<N>(text, UNKNOWN_CAPACITY).map(|(windows, len)| (windows, len, false)),
    }
}

/// What a range of dom0's boot plan reserves: `dom0_reservation`, or for
/// an explicit window beyond the disk's capacity the window itself, which
/// keeps its sectors from others and is never addressed.
pub fn dom0_plan_reservation(start: u64, sectors: u64, capacity: u64) -> Option<blk::DiskWindow> {
    dom0_reservation(start, sectors, capacity)
        .or_else(|| if sectors == 0 { None } else { blk::DiskWindow::new(start, sectors, UNKNOWN_CAPACITY) })
}

/// Mapping attributes for device registers.
#[cfg(target_arch = "x86_64")]
pub const DEVICE_ATTRS: VmAttributes = VmAttributes::CACHE_DISABLED;
#[cfg(target_arch = "aarch64")]
pub const DEVICE_ATTRS: VmAttributes = VmAttributes::EXECUTE_NEVER;

/// Mapping attributes for device memory written in bursts (ENA's LLQ):
/// write-combining where the architecture has it.
pub fn wc_attrs() -> VmAttributes {
    #[cfg(target_arch = "x86_64")]
    return VmAttributes::from_inner(sel4::sys::seL4_X86_VMAttributes::seL4_X86_WriteCombining);
    #[cfg(target_arch = "aarch64")]
    return DEVICE_ATTRS;
}
const DMA_BITS: usize = 22;
/// Each BAR is mapped at MMIO_VA + bar * BAR_STRIDE.
pub const BAR_STRIDE: usize = 0x100_0000;

const VIRTIO_VENDOR: u16 = 0x1af4;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// A disk controller (PCI device) and its persistent blkd. Its disks are
/// the units blkd finds, including SCSI LUNs and NVMe namespaces.
pub struct Controller {
    pub pci: pci::Device,
    pub kind: u32,
    /// Frames of the BARs the driver uses, carved once.
    bars: BarCache,
    /// blkd's client channels, shared by the controller's disks: this
    /// controller's row of CLIENTS.  What root attached and reserved, for
    /// teardown and reports; blkd decides who may use which sectors.
    pub clients: &'static mut [Option<Attachment>; blk::MAX_CLIENTS],
    /// Reset, provisioning or drain failed: the device may still access
    /// its DMA targets, so it is quarantined until host reboot.
    pub failed: bool,
    /// IOPort capability for the registers of a legacy virtio device,
    /// issued once.
    io: Option<cap::Null>,
    driver: Option<Blkd>,
    /// The device's IOMMU domain: blkd's DMA memory and its clients'
    /// I/O pools.
    dom: Domain,
    /// Root's requests in blkd's ring, by number mod RING, and what the
    /// answer is for (`poll`).
    ops: [Option<BlkOp>; RING],
    /// A check and attachment, or a provisioning write, uses blkd's
    /// staging buffer: one at a time.
    staging_busy: bool,
    /// Some removal waits for room in the ring.
    backlog: bool,
    /// Timestamp of the last 1 Hz periodic mailbox kick (NVMe).
    last_kick: Option<u64>,
}

/// What a request to blkd is for.
enum BlkOp {
    Reserve { disk: usize, window: blk::DiskWindow, read_only: bool },
    /// The first step of attaching a disk for pending request `token`
    /// (vmmgr.rs) of guest `id`; `claims`: it may claim a dom0 boot range.
    Check { token: usize, id: usize, instance: u64, disk: usize, unit: u64, start: u64, n: usize, volatile: bool, claims: bool },
    Add { token: usize, chan: Channel, kick: cap::Notification },
    Remove { client: usize },
    Provision { token: usize, kind: Provision },
    Extent { token: usize, vals: [u64; 6] },
}

/// What a provisioning request (BLK_WRITE, BLK_DISCARD) asked blkd for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Provision {
    /// A write of staging, or a flush.
    Write,
    Discard,
    /// Zeros, from staging filled with them or by the device's own
    /// command, of the sectors asked.
    Zero(u64),
}

const _: () = assert!(abi::CTL_ZERO_MAX == blk::ZERO_MAX_SECTORS * 512);

/// How blkd's requests fail once it has.
const FAILED: host::mailbox::Reply = host::mailbox::Reply::FAILED;

/// A host disk: unit `unit` of controller `ctrl`.
pub struct Disk {
    pub ctrl: usize,
    pub unit: u64,
    /// Known once the controller's blkd runs (0 before).
    pub capacity: u64,
    pub block_size: u32,
    pub read_only: bool,
    /// Where the unit is on the controller (blk::PublishedUnit).
    pub address: u64,
}

impl Disk {
    pub fn new(ctrl: usize, unit: u64) -> Self {
        Disk { ctrl, unit, capacity: 0, block_size: 0, read_only: false, address: 0 }
    }
}

/// The client slots of every controller, in .bss: one controller's are
/// too large to pass by value on root's 64 KiB stack. Controllers
/// live until reboot, so each takes the next row, CLIENT_ROWS of them.
static mut CLIENTS: [[Option<Attachment>; blk::MAX_CLIENTS]; pci::MAX_DISK_CTRLS] =
    [const { [const { None }; blk::MAX_CLIENTS] }; pci::MAX_DISK_CTRLS];
static CLIENT_ROWS: AtomicUsize = AtomicUsize::new(0);

impl Controller {
    /// At most pci::MAX_DISK_CTRLS controllers can be made.
    pub fn new(pci: pci::Device) -> Self {
        let kind = if is_nvme(&pci) {
            blk::BLKD_NVME
        } else if is_ahci(&pci) {
            blk::BLKD_AHCI
        } else if is_sas3008(&pci) {
            blk::BLKD_SAS3008
        } else if is_virtio_scsi(&pci) {
            blk::BLKD_VIRTIO_SCSI
        } else {
            blk::BLKD_VIRTIO
        };
        let row = CLIENT_ROWS.fetch_add(1, Ordering::Relaxed);
        assert!(row < pci::MAX_DISK_CTRLS, "more than {} disk controllers", pci::MAX_DISK_CTRLS);
        // Each row is handed out once, so this is its only reference.
        let clients = unsafe { &mut (*addr_of_mut!(CLIENTS))[row] };
        Controller { pci, kind, bars: [const { None }; 6], clients, failed: false, io: None, driver: None, dom: Domain::NONE,
            ops: [const { None }; RING], staging_busy: false, backlog: false, last_kick: None }
    }

    /// The attachments of disk `disk`, with their client indices.
    pub fn attachments(&self, disk: usize) -> impl Iterator<Item = (usize, &Attachment)> {
        self.clients.iter().enumerate().filter_map(move |(i, a)| a.as_ref().filter(|a| a.disk == disk).map(|a| (i, a)))
    }

    /// The first VM disk `disk` is attached to.
    pub fn owner(&self, disk: usize) -> Option<usize> {
        self.attachments(disk).next().map(|(_, a)| a.vm)
    }

    /// Whether blkd has published its units, or never will (it has
    /// failed, or there is none).
    pub fn ready(&self) -> bool {
        match &self.driver {
            Some(d) => self.failed || d.mailbox.published::<blk::Published>().ready.load(Ordering::Acquire) != 0,
            None => true,
        }
    }

    /// Post a request to blkd, which `poll` finishes with `op`; the op back
    /// if the ring is full.
    fn post(&mut self, req: Request, op: BlkOp) -> Result<(), BlkOp> {
        let Some(driver) = self.driver.as_mut() else { return Err(op) };
        match driver.mailbox.send(&req) {
            Some(k) => {
                self.ops[k as usize % RING] = Some(op);
                Ok(())
            }
            None => Err(op),
        }
    }

    /// Whether a request can be posted now.
    fn room(&self) -> bool {
        self.driver.as_ref().is_some_and(|d| d.mailbox.room())
    }

    /// Keep boot ranges owned even when dom0 has no live disk channel.
    /// blkd holds the reservation; a failed controller, which serves
    /// nothing, only lists it.  Posted before anything can attach, so blkd
    /// has it before any check.
    pub fn reserve_dom0(&mut self, disk: usize, unit: u64, window: blk::DiskWindow, read_only: bool) {
        let op = BlkOp::Reserve { disk, window, read_only };
        if self.failed {
            self.list_reservation(disk, window, read_only, None);
        } else if self.post(Request::Reserve { unit: unit as usize, start: window.start, sectors: window.sectors, read_only }, op).is_err() {
            panic!("l4h-root: more dom0 disk reservations than blkd's ring");
        }
    }

    /// Record a dom0 boot range: in slot `slot`, as blkd said, or for a
    /// failed controller in any free one.
    fn list_reservation(&mut self, disk: usize, window: blk::DiskWindow, read_only: bool, slot: Option<usize>) {
        let i = slot.or_else(|| self.clients.iter().position(Option::is_none));
        match i {
            Some(i) if i < blk::MAX_CLIENTS && self.clients[i].is_none() => {
                self.clients[i] = Some(Attachment { vm: 0, disk, window, extents: 0, read_only, volatile: false,
                    reserved: true, pool: None, remove: None });
            }
            _ => log!("l4h-root: disk {}: conflicting or excessive dom0 disk reservations", disk),
        }
    }

    /// The `k`th extent (start, sectors) of client `i`'s disk, into
    /// vals[2..4] for pending request `token`: Ok(false) if blkd cannot say
    /// (they are u64::MAX and 0 then), Ok(true) if `poll` answers it.
    pub fn extent(&mut self, i: usize, k: usize, token: usize, vals: &mut [u64; 6]) -> Result<bool, Errno> {
        if self.failed {
            (vals[2], vals[3]) = (u64::MAX, 0);
            return Ok(false);
        }
        self.post(Request::Extent { client: i, k }, BlkOp::Extent { token, vals: *vals }).map_err(|_| ctl::EBUSY)?;
        Ok(true)
    }

    /// Copy `len` bytes from `from`, or zeros, into blkd's staging buffer.
    fn stage(&self, from: Option<*const u8>, len: usize, win: &mut Window) {
        let driver = self.driver.as_ref().unwrap();
        for (i, s) in driver.staging.clone().take(len.div_ceil(PAGE)).enumerate() {
            let f = sel4::init_thread::Slot::<cap_type::Granule>::from_index(s).cap();
            let n = PAGE.min(len - i * PAGE);
            win.with_frame(&abs_of(f), |p| unsafe {
                // Volatile: `from` is dom0's control data area, which it
                // may write meanwhile.
                if let Some(from) = from { host::gpu::copy_volatile(from.add(i * PAGE), p, n); }
                else { core::ptr::write_bytes(p, 0, n); }
            });
        }
    }

    /// `unit` as blkd published it: (disk geometry, number of units), None
    /// if there is no such unit or blkd cannot say.
    pub fn info(&self, unit: u64) -> (Option<Disk>, u64) {
        let Some(d) = self.driver.as_ref().filter(|_| !self.failed) else { return (None, 0) };
        let p = d.mailbox.published::<blk::Published>();
        if p.ready.load(Ordering::Acquire) == 0 {
            return (None, 0);
        }
        let units = p.units.load(Ordering::Relaxed).min(blk::MAX_UNITS as u64);
        let disk = (unit < units).then(|| {
            let u = &p.unit[unit as usize];
            Disk {
                ctrl: 0, unit,
                capacity: u.capacity.load(Ordering::Relaxed),
                block_size: u.block_size.load(Ordering::Relaxed) as u32,
                read_only: u.read_only.load(Ordering::Relaxed) != 0,
                address: u.address.load(Ordering::Relaxed),
            }
        });
        (disk, units)
    }

    /// The BARs `start` maps, bit b for BAR b: the registers and the
    /// MSI-X table.
    fn used_bars(&self) -> u8 {
        let d = &self.pci;
        let regs = match self.kind {
            blk::BLKD_NVME => 1,
            blk::BLKD_AHCI => 1 << 5,
            blk::BLKD_SAS3008 => 1 << 1,
            _ if self.legacy_io().is_some() => 0,
            _ => virtio_bar_mask(d),
        };
        regs | if self.kind == blk::BLKD_AHCI { 0 } else { d.msix.map_or(0, |m| 1 << m.table_bar) }
    }

    /// Base of the I/O BAR of a legacy virtio device.
    fn legacy_io(&self) -> Option<u16> {
        is_legacy_virtio(&self.pci).then_some(self.pci.bars[0].addr as u16)
    }

    /// The IOPort capability of a legacy device, issued on first use.
    fn io_cap(&mut self, alloc: &mut Alloc) -> Option<cap::Null> {
        if self.io.is_none() {
            let base = self.legacy_io()?;
            self.io = pci::io_ports(alloc, base, self.pci.bars[0].size as u16);
        }
        self.io
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            blk::BLKD_NVME => "nvme",
            blk::BLKD_AHCI => "ahci",
            blk::BLKD_SAS3008 => "sas3008",
            blk::BLKD_VIRTIO_SCSI => "virtio-scsi",
            _ => "virtio-blk",
        }
    }
}

/// A virtio-blk device, modern or legacy.
pub fn is_virtio_blk(d: &pci::Device) -> bool {
    d.vendor == VIRTIO_VENDOR
        && (d.device == 0x1042 || d.device == 0x1001)
        && (is_modern_virtio(d) || (d.device == 0x1001 && is_legacy_virtio(d)))
        && ((pci::has_msix_support() && d.msix.is_some()) || (pci::has_intx_support() && is_modern_virtio(d)))
}

/// A virtio 1.x device with the structures `virtio_regions` gives its
/// driver, and the device status `reset` writes (pci.rs keeps only
/// structures inside their BARs).
pub fn is_modern_virtio(d: &pci::Device) -> bool {
    (VIRTIO_PCI_CAP_COMMON_CFG..=VIRTIO_PCI_CAP_DEVICE_CFG).all(|t| d.virtio_caps.iter().any(|c| c.cfg_type == t))
        && d.virtio_caps.iter().any(|c| c.cfg_type == VIRTIO_PCI_CAP_COMMON_CFG && c.length as usize > VIRTIO_DEVICE_STATUS)
}

/// A virtio 0.9.5 ("legacy") device: registers in I/O BAR 0, no virtio
/// capabilities.  GCE's virtio-net and virtio-scsi are legacy devices, and
/// so are all of a hypervisor's whose virtio predates 1.0.  The BAR is in
/// the 16-bit port space, as its users take it.
pub fn is_legacy_virtio(d: &pci::Device) -> bool {
    let b = d.bars[0];
    cfg!(target_arch = "x86_64") && d.vendor == VIRTIO_VENDOR
        && d.virtio_caps.is_empty() && b.is_io && b.size >= 0x20
        && b.addr.checked_add(b.size).is_some_and(|end| end <= 0x1_0000)
}

/// A virtio-scsi controller, modern or legacy (as on GCE).
pub fn is_virtio_scsi(d: &pci::Device) -> bool {
    d.vendor == VIRTIO_VENDOR
        && (d.device == 0x1048 || d.device == 0x1004)
        && (is_modern_virtio(d) || (d.device == 0x1004 && is_legacy_virtio(d)))
        && ((pci::has_msix_support() && d.msix.is_some()) || (pci::has_intx_support() && is_modern_virtio(d)))
}

pub fn is_nvme(d: &pci::Device) -> bool {
    d.class == 0x01 && d.subclass == 0x08 && d.prog_if == 0x02 && d.msix.is_some() && d.bars[0].size >= 0x2000
}

/// Standard AHCI SATA functions with a memory ABAR and plain MSI that
/// reaches the MSI doorbell (a 32-bit capability cannot reach an ITS's
/// above 4 GiB).
pub fn is_ahci(d: &pci::Device) -> bool {
    d.class == 0x01 && d.subclass == 0x06 && d.prog_if == 0x01
        && d.msi.is_some_and(|m| m.is64 || pci::msi_address() <= u32::MAX as u64)
        && !d.bars[5].is_io && d.bars[5].size >= 0x180
}

fn is_sas3008(d: &pci::Device) -> bool {
    (d.vendor, d.device) == (0x1000, 0x0097)
        && (d.class, d.subclass) == (0x01, 0x07)
        && !d.bars[1].is_io && d.bars[1].size >= 0x1000
        && pci::has_msix_support() && d.msix.is_some()
}

/// Disks l4h can pass through: also, the BARs `start` maps can be.
pub fn is_disk(d: &pci::Device) -> bool {
    let bars = if is_nvme(d) {
        1
    } else if is_ahci(d) {
        1 << 5
    } else if is_sas3008(d) {
        1 << 1
    } else if is_legacy_virtio(d) {
        0
    } else {
        virtio_bar_mask(d)
    };
    (is_virtio_blk(d) || is_virtio_scsi(d) || is_nvme(d) || is_ahci(d) || is_sas3008(d))
        && mappable(d, bars | if is_ahci(d) { 0 } else { d.msix.map_or(0, |m| 1 << m.table_bar) })
}

/// Whether BARs `bars` (bit b for BAR b) of `d` are memory `bar_frames`
/// can map, in `bar_pages` frames: their sizes and addresses are the
/// device's.
pub fn mappable(d: &pci::Device, bars: u8) -> bool {
    (0..6).filter(|b| bars & 1 << b != 0).all(|b| {
        let bar = d.bars[b];
        !bar.is_io && bar.size.is_power_of_two() && bar.size <= BAR_STRIDE as u64 && bar.addr % bar.size.max(PAGE as u64) == 0
    })
}

pub struct Attachment {
    pub vm: usize,
    /// Host disk index.
    pub disk: usize,
    /// The disk's first sector (of a window) and its sectors.
    pub window: blk::DiskWindow,
    /// Extents of a disk made of them (blkd has them), else 0.
    pub extents: usize,
    pub read_only: bool,
    /// Flushes complete at once and the guest is offered none (abi::BLK_VOLATILE).
    pub volatile: bool,
    /// A dom0 boot range survives failed attachment and dom0 restart.
    reserved: bool,
    /// The active client's I/O pool; None for an unattached reservation,
    /// or once the client is being removed.
    pool: Option<(usize, usize)>,
    /// Being removed: what waits for it (vmmgr::Zombie), and whether the
    /// request is posted.
    remove: Option<Removal>,
}

struct Removal {
    zombie: Option<usize>,
    posted: bool,
}

impl Attachment {
    /// Whether blkd may give this slot to a new client: only a dom0 boot
    /// range without a client, to dom0 (`claims`), as the window of the
    /// disk that was reserved.  blkd gives a reservation's slot to nothing
    /// else (blk::Reservations::claimable).
    fn claimed_by(&self, claims: bool, disk: usize, window: blk::DiskWindow) -> bool {
        self.reserved && self.pool.is_none() && self.remove.is_none() && claims && self.disk == disk && self.window == window
    }
}

struct Blkd {
    comp: Component,
    arena: Arena,
    mailbox: Mailbox<blk::call::Proto>,
    /// Slots of the frames of the staging buffer (the end of the DMA
    /// memory).
    staging: Range<Slot>,
}

fn bdf(d: &pci::Device) -> u32 {
    ((d.bus as u32) << 8) | ((d.dev as u32) << 3) | d.func as u32
}

/// Start one persistent driver for the physical controller, at boot: the
/// host fails to boot if there is no memory for it.  Never for a
/// controller whose reset failed: it must stay disabled.
#[allow(clippy::too_many_arguments)]
pub fn start(
    ctrl: usize,
    disk: &mut Controller,
    pci: &Pci,
    iommu: &mut Iommu,
    alloc: &mut Alloc,
    win: &mut Window,
    asids: &mut AsidPools,
    host_info: &HostInfo,
) {
    assert!(
        !disk.failed,
        "l4h-root: cannot start disk {:02x}:{:02x}.{}: reset failed",
        disk.pci.bus, disk.pci.dev, disk.pci.func
    );
    // Its CPU: a service CPU (§7.8), its MSIs routed there too, so the
    // interrupt wakes blkd where it runs; else core 0, MSIs to root's CPU.
    let place = host_info.service.assign();
    let (core, dest) = place.map_or((0, crate::partition::msi_dest()), |p| (p.core, p.dest));
    // The interrupt first, its vector (MSI vector n: CPU vector 0x30 + n
    // on x86, ITS event and LPI n or GICv2m SPI 80 + n on aarch64) with
    // it: without one (no vector or MSI controller left, or the ITS is
    // full) the controller stays disabled, nothing else is made and the
    // vector is free for another device.
    let p = disk.pci;
    if place.is_some() {
        log!("l4h-root: disk {:02x}:{:02x}.{}: blkd on CPU {}, MSIs to APIC ID {}", p.bus, p.dev, p.func, core, dest);
    }
    let use_msix = pci::has_msix_support() && p.msix.is_some();
    let use_intx = pci::has_intx_support()
        && matches!(disk.kind, blk::BLKD_VIRTIO | blk::BLKD_VIRTIO_SCSI)
        && disk.legacy_io().is_none();
    let irq = if use_intx {
        let irq_slot = alloc.slots.global(|s| s.alloc());
        match pci::intx_irq(&p, core, &abs_of(sel4::init_thread::Slot::<cap_type::Null>::from_index(irq_slot).cap())) {
            Ok(()) => Ok((None, irq_slot)),
            Err(why) => {
                alloc.slots.global(|s| s.free(irq_slot));
                Err(why)
            }
        }
    } else {
        pci::vector_alloc().ok_or("no interrupt vector left").and_then(|vector| {
            let irq_slot = alloc.slots.global(|s| s.alloc());
            match pci::msi_irq(&p, vector, &abs_of(sel4::init_thread::Slot::<cap_type::Null>::from_index(irq_slot).cap())) {
                Ok(()) => Ok((Some(vector), irq_slot)),
                Err(why) => {
                    alloc.slots.global(|s| s.free(irq_slot));
                    pci::vector_free(vector);
                    Err(why)
                }
            }
        })
    };
    let (vector, irq_slot) = match irq {
        Ok(irq) => irq,
        Err(why) => {
            log!("l4h-root: disk {:02x}:{:02x}.{}: {}, leaving disabled", p.bus, p.dev, p.func, why);
            disk.failed = true;
            return;
        }
    };
    let io = disk.io_cap(alloc);
    let legacy_io = disk.legacy_io();
    let d = &disk.pci;
    let bar_va = |b: u8| host::MMIO_VA + b as usize * BAR_STRIDE;
    let msix_table = if disk.kind == blk::BLKD_AHCI || !use_msix { blk::PciRegion::default() } else {
        let msix = d.msix.unwrap();
        blk::PciRegion { va: (bar_va(msix.table_bar) + msix.table_offset as usize) as u64, len: msix.table_size as u64 * 16 }
    };
    let regions = (matches!(disk.kind, blk::BLKD_VIRTIO | blk::BLKD_VIRTIO_SCSI) && legacy_io.is_none())
        .then(|| virtio_regions(d, bar_va));
    let bars = disk.used_bars();

    let mut arena = alloc.arena(8 << 20).expect("blkd arena");

    // ---- DMA memory: one physically contiguous chunk.
    let dma_slot = alloc.slots.alloc();
    let mut dma_region = alloc.split(DMA_BITS, dma_slot).expect("blkd DMA memory");
    let dma_paddr = dma_region.paddr;
    let n_dma = (1 << DMA_BITS) / PAGE;
    let dma_frames = alloc.slots.alloc_range(n_dma);
    dma_region
        .retype_dma(alloc.shared_dma, &FRAME_BP, n_dma, Dest::new(crate::slot::CNODE.cap(), dma_frames.start))
        .expect("blkd DMA frames");
    arena.own(dma_slot, dma_paddr, DMA_BITS);
    // The device reaches this memory, and the pools of attached clients.
    let dom = iommu.attach(alloc, d);
    iommu.map(alloc, dom, dma_paddr, 1 << DMA_BITS, true);

    // Plain integers: all zeroes is a valid (empty) configuration.
    let mut cfg: blk::BlkdConfig = unsafe { core::mem::zeroed() };
    cfg.kind = disk.kind;
    cfg.legacy_io = legacy_io.unwrap_or(0) as u32;
    let register_bar = match disk.kind {
        blk::BLKD_AHCI => 5,
        blk::BLKD_SAS3008 => 1,
        _ => 0,
    };
    cfg.bar0 = blk::PciRegion { va: bar_va(register_bar) as u64, len: d.bars[register_bar as usize].size };
    cfg.pci_bdf = bdf(d);
    if let Some(vector) = vector {
        (cfg.msi_address, cfg.msi_data) = iommu.msi_to(dom, vector, dest);
    }
    if let Some(VirtioRegions { common, notify, notify_mult, isr, device, .. }) = regions {
        cfg.common = common;
        cfg.notify = notify;
        cfg.notify_off_multiplier = notify_mult;
        cfg.isr = isr;
        cfg.device = device;
    }
    cfg.msix_table = msix_table;
    cfg.dma_va = host::DMA_VA as u64;
    cfg.dma_paddr = dma_paddr as u64;
    // Keep a 1 MiB scratch buffer beyond the driver's queue allocator.
    cfg.dma_size = (1 << DMA_BITS) - blk::STAGING_SIZE as u64;
    let cfg_bytes = unsafe {
        core::slice::from_raw_parts(&cfg as *const blk::BlkdConfig as *const u8, core::mem::size_of::<blk::BlkdConfig>())
    };

    let args = SpawnArgs {
        id: BLKD_ID_BASE + ctrl as u32,
        kind: host::KIND_BLKD,
        elf: BLKD_ELF,
        prio: host::PRIO_SERVICE,
        budget_us: host_info.timeslice_us,
        period_us: host_info.timeslice_us,
        config: cfg_bytes,
        ntfn: None,
        service_ep: None,
        cnode: None,
        cnode_bits: None,
    };
    let comp = component::create(
        &args, alloc, &mut arena, win, &mut |alloc, vspace| asids.assign(alloc, vspace),
        &host_info.spawn_context(core),
    );

    // Mapping caps are kept in a CNode of the arena, sized for the BARs.
    let keep_bits = keep_bits(n_dma + bar_pages(d, bars) + host::mailbox::MAILBOX_PAGES);
    let keep = arena.object_cap::<cap_type::CNode>(alloc, sel4::ObjectBlueprint::CNode { size_bits: keep_bits });
    let mut keep_next = 0u64;
    let mut keep_slot = || {
        let s = keep.absolute_cptr_from_bits_with_depth(keep_next, keep_bits);
        keep_next += 1;
        s
    };

    // ---- Device BARs (uncached).
    map_bar_mask(&comp, alloc, &mut arena, &disk.bars, bars, 0, bar_va, &mut keep_slot);
    for i in 0..n_dma {
        let f = sel4::init_thread::Slot::<cap_type::Granule>::from_index(dma_frames.start + i).cap();
        comp.map_copy(alloc, &mut arena, &abs_of(f), host::DMA_VA + i * PAGE, CapRights::read_write(), VmAttributes::DEFAULT, keep_slot());
    }
    // ---- Interrupt (made above), notifications.
    let irq = sel4::init_thread::Slot::<cap_type::IrqHandler>::from_index(irq_slot).cap();
    let irq_ntfn_slot = alloc.slots.alloc();
    let irq_ntfn = sel4::init_thread::Slot::<cap_type::Notification>::from_index(irq_ntfn_slot).cap();
    component::mint_edge(&abs_of(irq_ntfn), &wiring::IRQ_BLKD, 0, &comp.obj()).expect("IRQ notification");
    irq.irq_handler_set_notification(irq_ntfn).expect("IRQ set notification");
    comp.give(blk::BLKD_SLOT_IRQ, irq, CapRights::all());
    if legacy_io.is_some() {
        comp.give(blk::BLKD_SLOT_IOPORT, io.expect("legacy virtio I/O ports"), CapRights::all());
        pci.enable_io(d);
    }
    pci.enable(d);
    if disk.kind == blk::BLKD_AHCI {
        pci.enable_msi(d, cfg.msi_address, cfg.msi_data);
    } else if use_msix {
        pci.enable_msix(d);
    } else {
        pci.enable_intx(d);
    }
    let mailbox = Mailbox::new(&comp, mailbox::blkd_mailbox(ctrl), &wiring::ROOT_BLKD_CALL, &wiring::BLKD_DONE, alloc, &mut arena, &mut keep_slot);
    component::start(&comp);

    let staging = dma_frames.start + n_dma - blk::STAGING_SIZE / PAGE..dma_frames.end;
    disk.driver = Some(Blkd { comp, arena, mailbox, staging });
    disk.dom = dom;
}

/// What attaching a client of `extents` extents makes: in the guest's
/// arena, its frames (blk::attach_pages) and the keep CNode of blkd's
/// mappings of them; in blkd's, the page tables of those mappings.
fn attach_bytes(extents: usize) -> (usize, usize) {
    let pages = blk::attach_pages(extents);
    (pages * PAGE + (32 << blk::ATTACH_KEEP_BITS), host::map_tables(blk::CHANNEL_PAGES) + host::map_tables(pages - blk::CHANNEL_PAGES))
}

/// Room for an attachment of `extents` extents in the guest's arena and
/// blkd's (`attach_bytes`), and its keep CNode, the largest object: made
/// before blkd is given anything, as `attach`'s allocations panic.
/// ENOMEM, with no CNode, if either arena cannot grow; what they grew by
/// stays theirs.
fn prepare(ctrl: &mut Controller, client: &mut RootGuest, extents: usize, alloc: &mut Alloc) -> Result<cap::CNode, Errno> {
    let (bytes, tables) = attach_bytes(extents);
    let driver = ctrl.driver.as_mut().expect("started blkd");
    // blkd's page tables outlive the guest, as its mappings' slots do.
    if !alloc.global(|alloc| driver.arena.reserve(alloc, tables)) || !client.arena.reserve(alloc, bytes) {
        return Err(ctl::ENOMEM);
    }
    let Some(slot) = client.arena.try_object(alloc, sel4::ObjectBlueprint::CNode { size_bits: blk::ATTACH_KEEP_BITS }) else {
        return Err(ctl::ENOMEM);
    };
    let keep = sel4::init_thread::Slot::<cap_type::CNode>::from_index(slot).cap();
    // What the CNode's alignment took may leave too little for the frames:
    // the CNode's memory stays the arena's, its slot is freed.
    if !client.arena.reserve(alloc, bytes - (32 << blk::ATTACH_KEEP_BITS)) {
        drop_keep(keep, alloc);
        return Err(ctl::ENOMEM);
    }
    Ok(keep)
}

/// Give up a keep CNode `prepare` made.
fn drop_keep(keep: cap::CNode, alloc: &mut Alloc) {
    let _ = abs_of(keep).delete();
    alloc.slots.free(keep.bits() as Slot);
}

/// Attach a disk of host disk `disk` that blkd allowed in slot `i`
/// (`checked`), a window or `extents` extents, to one client of its
/// running shared controller, whose blkd has been given the client's done
/// notification.  `keep` and the room for the rest are `prepare`'s.
/// Returns the channel frames (the client's) and a kick capability (in a
/// slot of its own) for the client's l4h-vmm.
#[allow(clippy::too_many_arguments)]
fn attach(ctrl: &mut Controller, i: usize, disk: usize, client: &mut RootGuest, window: blk::DiskWindow,
    extents: usize, read_only: bool, volatile: bool, keep: cap::CNode, alloc: &mut Alloc, iommu: &mut Iommu) -> (Channel, cap::Notification) {
    const KEEP_BITS: usize = blk::ATTACH_KEEP_BITS;
    let reserved = ctrl.clients[i].as_ref().is_some_and(|a| a.reserved);
    let driver = ctrl.driver.as_mut().expect("started blkd");
    // Frames and blkd's page tables, within the room `prepare` made.
    let chan: Channel = (0..blk::CHANNEL_PAGES)
        .map(|_| client.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP)).collect();
    // Initial values are delivered via the service call, not guest-chosen IDs.
    for (page, f) in chan.iter().enumerate() {
        alloc.global(|alloc| driver.comp.map_copy(alloc, &mut driver.arena, &abs_of(*f), blk::channel_va(i) + page * PAGE,
            CapRights::read_write(), VmAttributes::DEFAULT,
            keep.absolute_cptr_from_bits_with_depth(page as u64, KEEP_BITS)));
    }
    // The pages of the disk's extent table that blkd builds; no one else
    // maps them.
    for (k, page) in blk::table_pages(extents.max(1)).into_iter().flatten().enumerate() {
        let f = client.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        alloc.global(|alloc| driver.comp.map_copy(alloc, &mut driver.arena, &abs_of(f), blk::extent_va(i) + page * PAGE,
            CapRights::read_write(), VmAttributes::DEFAULT,
            keep.absolute_cptr_from_bits_with_depth((blk::CHANNEL_PAGES + k) as u64, KEEP_BITS)));
    }
    let kick_slot = alloc.slots.alloc();
    let kick = sel4::init_thread::Slot::<cap_type::Notification>::from_index(kick_slot).cap();
    component::mint_edge(&abs_of(kick), &wiring::VMM_BLKD_KICK, 0, &driver.comp.obj()).expect("blkd kick");
    // Reads write the pool, writes read it.
    let pool = (client.pool.paddr, client.pool.size);
    iommu.map(alloc, ctrl.dom, pool.0, pool.1, true);
    ctrl.clients[i] = Some(Attachment { vm: client.id, disk, window, extents, read_only, volatile, reserved, pool: Some(pool), remove: None });
    (chan, kick)
}

/// The frames of a client's channel.
pub type Channel = l4h_host::fixed::ArrayVec<cap::Granule, { blk::CHANNEL_PAGES }>;

/// Start attaching unit `unit` (host disk `disk`) of controller `c` to
/// guest `id`, for pending request `token` (vmmgr.rs), which `poll`
/// answers: a window (`start`, `sectors`, 0 = to the end), or the `n`
/// extents at `list`.  blkd checks it first, then takes the client.  EBUSY
/// while another attachment or a provisioning write is under way on the
/// controller, or blkd has left too much unanswered.
#[allow(clippy::too_many_arguments)]
pub fn attach_start(h: &mut Host, c: usize, token: usize, id: usize, disk: usize, unit: u64, (start, sectors): (u64, u64),
    (n, list): (usize, *const u8), read_only: bool, volatile: bool, dom0: bool) -> Result<(), Errno> {
    let instance = h.guests[id].as_ref().ok_or(ctl::ENOENT)?.instance;
    let ctrl = &mut h.ctrls[c];
    if ctrl.failed { return Err(ctl::EIO); }
    if ctrl.staging_busy || !ctrl.room() { return Err(ctl::EBUSY); }
    // blkd reads the list from staging, where `add` finds it too.
    ctrl.stage(Some(list), 16 * n, &mut h.wins.a);
    // Only dom0's window claims a boot range, never an extent list:
    // root's record of the range is a window (`checked`).
    let claims = dom0 && n == 0;
    let op = BlkOp::Check { token, id, instance, disk, unit, start, n, volatile, claims };
    ctrl.post(Request::Check { unit: unit as usize, start, sectors, read_only, dom0: claims, n }, op).map_err(|_| ctl::EBUSY)?;
    ctrl.staging_busy = true;
    Ok(())
}

/// blkd answered the check of an attachment (`attach_start`) with `w`: the
/// slot to attach in and the disk's window (its sectors, and whether it is
/// read-only), or the errno it refuses with.  A slot root cannot use is
/// EIO, and quarantines the controller.
#[allow(clippy::too_many_arguments)]
fn checked(h: &mut Host, c: usize, token: usize, id: usize, instance: u64, disk: usize, unit: u64, start: u64, n: usize,
    volatile: bool, claims: bool, w: host::mailbox::Reply) {
    let r = (|| {
        let ctrl = &mut h.ctrls[c];
        let ok = match wire::reply::<reply::Check>(&w) {
            Ok(ok) => ok,
            Err(wire::FAILED) => {
                quarantine(ctrl, &h.pci, "check failed");
                return Err(ctl::EIO);
            }
            Err(errno) => return Err(errno),
        };
        let i = ok.slot;
        let (window, read_only) = (blk::DiskWindow { start, sectors: ok.sectors }, ok.read_only);
        // A slot that is free, or dom0's boot range that this claims.
        let usable = i < blk::MAX_CLIENTS && ctrl.clients[i].as_ref().is_none_or(|a| a.claimed_by(claims, disk, window));
        if !usable {
            quarantine(ctrl, &h.pci, "unusable slot");
            return Err(ctl::EIO);
        }
        if h.guests[id].as_ref().is_none_or(|g| g.instance != instance) { return Err(ctl::ENOENT); }
        let (bytes, tables) = attach_bytes(n);
        if !h.can_afford((1 << 20) + bytes + tables, 0, blk::attach_pages(n) + 16) { return Err(ctl::ENOMEM); }
        crate::vmmgr::with_guest(h, id, |h, g| {
            if g.disks.is_full() {
                return Err(ctl::ENOSPC);
            }
            // The IOMMU's tables mapping the guest's pool for the
            // controller (`attach`), whose map would panic without them.
            let pages = h.iommu.map_pages(h.ctrls[c].dom, g.pool.size);
            if !h.iommu.reserve(&mut h.alloc, pages) {
                return Err(ctl::ENOMEM);
            }
            // Room for what the attachment makes, before blkd is given
            // anything: none of it can fail after.
            let keep = prepare(&mut h.ctrls[c], g, n, &mut h.alloc)?;
            // Client i's completions go to the guest's VMM, given before
            // its channel is made: a blkd that keeps filling the slot
            // misbehaves, as one whose answer names a bad slot.
            let driver = h.ctrls[c].driver.as_ref().expect("started blkd");
            if driver.comp.give_edge_live(&wiring::BLKD_VMM_DONE, i, 0, &g.vmm_ntfn).is_err() {
                drop_keep(keep, &mut h.alloc);
                quarantine(&mut h.ctrls[c], &h.pci, "client notification slot busy");
                return Err(ctl::EIO);
            }
            let (chan, kick) = attach(&mut h.ctrls[c], i, disk, g, window, n, read_only, volatile, keep, &mut h.alloc, &mut h.iommu);
            g.disks.must_push((c, i));
            activate(&mut h.ctrls[c], unit, i, g, chan, kick, token, &mut h.wins.a)
        })
    })();
    if let Err(e) = r {
        h.ctrls[c].staging_busy = false;
        crate::vmmgr::op_done(h, token, Err(e));
    }
}

/// Publish root-owned client configuration, then have blkd activate the
/// channel; `poll` hands vmmgr the channel and kick when it has.  The
/// kick stays in a slot of the guest's until then.
#[allow(clippy::too_many_arguments)]
fn activate(ctrl: &mut Controller, unit: u64, i: usize, client: &RootGuest, chan: Channel, kick: cap::Notification,
    token: usize, win: &mut Window) -> Result<(), Errno> {
    let a = ctrl.clients[i].as_ref().unwrap();
    let (read_only, volatile) = (a.read_only, a.volatile);
    win.with_frame(&abs_of(chan[0]), |p| unsafe {
        let c = p as *mut blk::Channel;
        core::ptr::addr_of_mut!((*c).capacity_sectors).write(a.window.sectors);
        core::ptr::addr_of_mut!((*c).lba_start).write(a.window.start);
        core::ptr::addr_of_mut!((*c).read_only).write(read_only as u32);
        core::ptr::addr_of_mut!((*c).volatile).write(volatile as u32);
        core::ptr::addr_of_mut!((*c).pool).write(blk::Pool {
            gpa: client.pool.gpa as u64, paddr: client.pool.paddr as u64, size: client.pool.size as u64,
        });
    });
    // As `attach_start` asked blkd.
    let n = a.extents;
    let dom0 = client.dom0 && n == 0;
    // The check's answer has just left room in the ring.  The attachment
    // stays with the guest either way, for its teardown.
    ctrl.post(Request::Add { client: i, unit: unit as usize, dom0, n }, BlkOp::Add { token, chan, kick }).map_err(|_| ctl::EBUSY)
}

/// Component ids of the controllers' blkds: BLKD_ID_BASE + controller.
pub const BLKD_ID_BASE: u32 = 0x100;

/// Component `id`'s fault, if it is a blkd's: quarantine its controller and
/// finish what it has not answered.  Whether it was one.
pub fn fault(h: &mut Host, id: u32) -> bool {
    let Some(c) = id.checked_sub(BLKD_ID_BASE).map(|c| c as usize).filter(|&c| c < h.ctrls.len()) else { return false };
    if h.ctrls[c].driver.is_none() {
        return false;
    }
    if !h.ctrls[c].failed {
        quarantine(&mut h.ctrls[c], &h.pci, "blkd fault");
    }
    poll(h, c);
    true
}

/// Controller `c`'s blkd has not published its units in the time boot
/// gives the drivers (main.rs): it is failed as one that faulted, and the
/// host boots without its disks.
pub fn unpublished(h: &mut Host, c: usize) {
    if h.ctrls[c].ready() {
        return;
    }
    quarantine(&mut h.ctrls[c], &h.pci, "did not report disks");
    poll(h, c);
}

/// Whether a periodic 1 Hz kick is due at `now`.
///
/// Backward clock steps reset the baseline without kicking, and subtraction
/// against `prev` avoids `u64::MAX` saturation storms.
fn kick_due(last: &mut Option<u64>, now: u64, period: u64) -> bool {
    if let Some(prev) = *last {
        if now < prev {
            *last = Some(now);
            return false;
        }
        if now - prev < period {
            return false;
        }
    }
    *last = Some(now);
    true
}

/// Periodically wake ready NVMe blkd instances at 1 Hz over their existing
/// mailbox notification so they can reap completions and run health checks
/// even if an interrupt is missed.
pub fn tick(h: &mut Host) {
    let now = crate::rdtsc();
    let period = h.info.tsc_hz;
    if period == 0 {
        return;
    }
    for ctrl in h.ctrls.iter_mut() {
        if ctrl.failed || ctrl.kind != blk::BLKD_NVME || !ctrl.ready() {
            continue;
        }
        if !kick_due(&mut ctrl.last_kick, now, period) {
            continue;
        }
        if let Some(driver) = ctrl.driver.as_ref() {
            driver.mailbox.kick();
        }
    }
}

/// Stop using controller `disk` until host reboot: its blkd is suspended
/// and the device can no longer reach memory.  What blkd has not answered
/// fails (`poll`).
fn quarantine(disk: &mut Controller, pci: &Pci, reason: &str) {
    if !disk.failed {
        let p = &disk.pci;
        log!(
            "l4h-root: disk {:02x}:{:02x}.{} ({}): quarantined until reboot ({})",
            p.bus, p.dev, p.func, disk.kind_name(), reason
        );
    }
    disk.failed = true;
    let _ = disk.driver.as_ref().unwrap().comp.tcb.tcb_suspend();
    pci.disable(&disk.pci);
}

/// The guest of client `i` of controller `c` is going: take its pool out
/// of the device's IOMMU domain.  Whether the device can no longer reach
/// it (there is a domain).
pub fn cut_off(h: &mut Host, c: usize, i: usize) -> bool {
    let ctrl = &mut h.ctrls[c];
    if let Some((pa, len)) = ctrl.clients[i].as_mut().and_then(|a| a.pool.take()) {
        h.iommu.unmap(ctrl.dom, pa, len);
    }
    ctrl.dom != Domain::NONE
}

/// Have blkd drain client `i` of controller `c` (cut off) and release it;
/// then `zombie` (vmmgr::Zombie), which holds the client's memory, is told
/// (`removed`).  A drain that fails quarantines the controller.
pub fn remove(h: &mut Host, c: usize, i: usize, zombie: Option<usize>) {
    let Some(a) = h.ctrls[c].clients[i].as_mut() else {
        crate::vmmgr::zombie_disk_done(h, zombie, true);
        return;
    };
    a.remove = Some(Removal { zombie, posted: false });
    h.ctrls[c].backlog = true;
    flush_backlog(h, c);
}

/// Post the removals that wait for room in the ring; a failed
/// controller's are done at once.
fn flush_backlog(h: &mut Host, c: usize) {
    if !h.ctrls[c].backlog {
        return;
    }
    h.ctrls[c].backlog = false;
    for i in 0..blk::MAX_CLIENTS {
        let ctrl = &mut h.ctrls[c];
        if !ctrl.clients[i].as_ref().and_then(|a| a.remove.as_ref()).is_some_and(|r| !r.posted) {
            continue;
        }
        if ctrl.failed {
            removed(h, c, i, false);
            continue;
        }
        if ctrl.post(Request::Remove { client: i }, BlkOp::Remove { client: i }).is_err() {
            ctrl.backlog = true;
            break;
        }
        ctrl.clients[i].as_mut().unwrap().remove.as_mut().unwrap().posted = true;
    }
}

/// Client `i` is released: drained (`quiet`), or not, which quarantines
/// the controller.  Its pool can be reused if it was drained or is cut
/// off.
fn removed(h: &mut Host, c: usize, i: usize, quiet: bool) {
    let ctrl = &mut h.ctrls[c];
    if !quiet && !ctrl.failed {
        quarantine(ctrl, &h.pci, "drain failed");
    }
    if let Some(d) = ctrl.driver.as_ref() {
        let _ = d.comp.slot(blk::BLKD_SLOT_CLIENT_DONE + i as u64).delete();
    }
    let Some(mut a) = ctrl.clients[i].take() else { return };
    let zombie = a.remove.take().and_then(|r| r.zombie);
    if a.reserved {
        ctrl.clients[i] = Some(a);
    }
    let reusable = quiet || ctrl.dom != Domain::NONE;
    crate::vmmgr::zombie_disk_done(h, zombie, reusable);
}

/// Provision an unattached range of host disk `disk`, for pending request
/// `token`, which `poll` answers. Data copies occur only during seeding. A
/// zero-length request flushes the disk. Never trust discard to zero.
/// blkd refuses ranges anything holds.
pub fn write(h: &mut Host, disk: usize, sector: u64, len: usize, from: Option<*const u8>, token: usize) -> Result<(), Errno> {
    let (c, unit) = (h.disks[disk].ctrl, h.disks[disk].unit);
    let ctrl = &mut h.ctrls[c];
    if ctrl.failed { return Err(ctl::EIO); }
    // The staging buffer's size bounds the copy.
    if len > blk::STAGING_SIZE { return Err(ctl::EINVAL); }
    if ctrl.staging_busy || !ctrl.room() { return Err(ctl::EBUSY); }
    ctrl.stage(from, len, &mut h.wins.a);
    let r = if len == 0 {
        ctrl.post(Request::Flush { unit: unit as usize }, BlkOp::Provision { token, kind: Provision::Write })
    } else {
        ctrl.post(Request::Write { sector, length: len, unit: unit as usize }, BlkOp::Provision { token, kind: Provision::Write })
    };
    r.map_err(|_| ctl::EBUSY)?;
    ctrl.staging_busy = true;
    Ok(())
}

/// Ask blkd to discard a range. The request carries no staged data.
pub fn discard(h: &mut Host, disk: usize, sector: u64, sectors: u64, token: usize) -> Result<(), Errno> {
    let (c, unit) = (h.disks[disk].ctrl, h.disks[disk].unit);
    let ctrl = &mut h.ctrls[c];
    if ctrl.failed { return Err(ctl::EIO); }
    ctrl.post(Request::Discard { sector, sectors, unit: unit as usize }, BlkOp::Provision { token, kind: Provision::Discard })
        .map_err(|_| ctl::EBUSY)
}

/// Ask blkd to zero a prefix of an unattached range (blk::call::Zero), for
/// pending request `token`, whose answer is the bytes zeroed.  Staging is
/// filled with zeros for the writes blkd makes when the device cannot zero
/// by itself.
pub fn zero(h: &mut Host, disk: usize, sector: u64, sectors: u64, token: usize) -> Result<(), Errno> {
    let (c, unit) = (h.disks[disk].ctrl, h.disks[disk].unit);
    let ctrl = &mut h.ctrls[c];
    if ctrl.failed { return Err(ctl::EIO); }
    if ctrl.staging_busy || !ctrl.room() { return Err(ctl::EBUSY); }
    // blkd writes no more than the range from it.
    ctrl.stage(None, blk::STAGING_SIZE.min(sectors.saturating_mul(512) as usize), &mut h.wins.a);
    ctrl.post(Request::Zero { sector, sectors, unit: unit as usize }, BlkOp::Provision { token, kind: Provision::Zero(sectors) })
        .map_err(|_| ctl::EBUSY)?;
    ctrl.staging_busy = true;
    Ok(())
}

/// Make controller `c`'s blkd stop answering, for tests/run-hangtest.sh,
/// as a compromised one might: what waits for it stays pending.
pub fn inject_hang(h: &mut Host, c: usize) {
    let ctrl = &mut h.ctrls[c];
    if let Some(driver) = ctrl.driver.as_mut().filter(|_| !ctrl.failed) {
        let _ = driver.mailbox.send(&Request::TestHang {});
    }
}

/// Finish what blkd has answered on controller `c`, and everything it has
/// not if the controller is quarantined: blkd is stopped then.
pub fn poll(h: &mut Host, c: usize) {
    loop {
        let ctrl = &mut h.ctrls[c];
        let failed = ctrl.failed;
        let Some(driver) = ctrl.driver.as_mut() else { return };
        let next = if failed { driver.mailbox.abandon().map(|k| (k, FAILED)) } else { driver.mailbox.answer() };
        let Some((k, w)) = next else { break };
        if let Some(op) = ctrl.ops[k as usize % RING].take() {
            complete(h, c, op, w);
        }
    }
    flush_backlog(h, c);
}

/// blkd answered `op` with `w`.
fn complete(h: &mut Host, c: usize, op: BlkOp, w: host::mailbox::Reply) {
    match op {
        BlkOp::Reserve { disk, window, read_only } => {
            let ctrl = &mut h.ctrls[c];
            // A refused reservation is no slot.
            let i = wire::reply::<reply::Reserve>(&w).unwrap_or(usize::MAX);
            if !ctrl.failed && (i >= blk::MAX_CLIENTS || ctrl.clients[i].is_some()) {
                log!("l4h-root: disk {}: blkd refused a dom0 boot range: conflicting or excessive reservations", disk);
                quarantine(ctrl, &h.pci, "reserve refused");
            }
            let slot = (!ctrl.failed).then_some(i);
            ctrl.list_reservation(disk, window, read_only, slot);
        }
        BlkOp::Check { token, id, instance, disk, unit, start, n, volatile, claims } =>
            checked(h, c, token, id, instance, disk, unit, start, n, volatile, claims, w),
        BlkOp::Add { token, chan, kick } => {
            let ctrl = &mut h.ctrls[c];
            ctrl.staging_busy = false;
            let r = if wire::reply::<reply::Add>(&w).is_ok() {
                Ok(OpResult::Disk { chan, kick })
            } else {
                quarantine(ctrl, &h.pci, "add failed");
                Err(ctl::EIO)
            };
            crate::vmmgr::op_done(h, token, r);
        }
        BlkOp::Remove { client } => match wire::reply::<reply::Remove>(&w) {
            // Still draining, on a device that completes: asked again
            // (flush_backlog), after whatever else waits in the ring.
            Err(host::errno::EAGAIN) => {
                let ctrl = &mut h.ctrls[c];
                if let Some(r) = ctrl.clients[client].as_mut().and_then(|a| a.remove.as_mut()) {
                    r.posted = false;
                }
                ctrl.backlog = true;
            }
            r => removed(h, c, client, r.is_ok()),
        },
        BlkOp::Provision { token, kind } => {
            let ctrl = &mut h.ctrls[c];
            // The bytes a zeroing request zeroed: its answer to dom0.
            let mut zeroed = 0;
            let status = match kind {
                Provision::Discard => wire::reply::<reply::Discard>(&w),
                // Flush's reply is write's.
                Provision::Write => {
                    ctrl.staging_busy = false;
                    wire::reply::<reply::Write>(&w)
                }
                Provision::Zero(asked) => {
                    ctrl.staging_busy = false;
                    wire::reply::<reply::Zero>(&w).map(|(status, sectors)| {
                        zeroed = sectors.saturating_mul(512);
                        // Success zeroes a 4 KiB prefix of the range, not
                        // none: dom0 would ask forever.
                        if status == 0 && (sectors == 0 || sectors > asked || sectors % 8 != 0) {
                            blk::STATUS_IOERR as u64
                        } else { status }
                    })
                }
            };
            let r = match status {
                Ok(0) if matches!(kind, Provision::Zero(_)) => Ok(OpResult::Vals([zeroed].into_iter().collect())),
                Ok(0) => Ok(OpResult::Vals(Default::default())),
                Ok(s) if kind == Provision::Discard && s == blk::STATUS_UNSUPP as u64 => Ok(OpResult::Vals(Default::default())),
                // The device failed, or blkd did.
                Ok(u64::MAX) | Err(wire::FAILED) => {
                    quarantine(ctrl, &h.pci, "provision failed");
                    Err(ctl::EIO)
                }
                Ok(_) => Err(ctl::EIO),
                // The range refused.
                Err(errno) => Err(errno),
            };
            crate::vmmgr::op_done(h, token, r);
        }
        BlkOp::Extent { token, mut vals } => {
            (vals[2], vals[3]) = wire::reply::<reply::Extent>(&w).unwrap_or((u64::MAX, 0));
            crate::vmmgr::op_done(h, token, Ok(OpResult::Vals(vals.into_iter().collect())));
        }
    }
}

/// NVMe controller registers (in BAR 0).
const NVME_CAP: usize = 0x00;
const NVME_CC: usize = 0x14;
const NVME_CSTS: usize = 0x1c;
/// Offset of `device_status` in the virtio-pci common configuration.
const VIRTIO_DEVICE_STATUS: usize = 20;
/// Device status register of a legacy virtio device (I/O BAR 0).
const VIRTIO_LEGACY_STATUS: u16 = 0x12;
/// The virtio spec sets no bound on a reset.
const VIRTIO_RESET_MS: u64 = 2000;

/// Reset `disk` so that it can no longer access memory: NVMe clears
/// CC.EN and waits for CSTS.RDY to clear (within CAP.TO), which aborts all
/// commands and deletes the queues; virtio writes 0 to the device status
/// and waits until it reads back 0.  Memory (or I/O) decoding is turned on
/// for this; bus mastering is left as it is, so that DMA the device
/// finishes while resetting lands in memory that is still the client's.
/// First the BARs `start` maps are carved (`carve_bars`).  On failure,
/// marks the disk failed and returns false.
pub fn reset(disk: &mut Controller, pci: &Pci, alloc: &mut Alloc, devmem: &mut DevMem, win: &mut Window, ticks_per_ms: u64) -> bool {
    if disk.failed {
        return false;
    }
    let bars = disk.used_bars();
    if !carve_bars(alloc, devmem, &disk.pci, &mut disk.bars, bars) {
        disk.failed = true;
        return false;
    }
    if let Some(base) = disk.legacy_io() {
        let ok = match disk.io_cap(alloc) {
            Some(io) => {
                pci.enable_io(&disk.pci);
                pci::out8(io, base + VIRTIO_LEGACY_STATUS, 0);
                let end = host::ticks::now() + VIRTIO_RESET_MS * ticks_per_ms;
                loop {
                    if pci::in8(io, base + VIRTIO_LEGACY_STATUS) == 0 { break true; }
                    if host::ticks::now() > end { break false; }
                    core::hint::spin_loop();
                }
            }
            None => false,
        };
        if !ok {
            let p = &disk.pci;
            log!("l4h-root: disk {:02x}:{:02x}.{}: device did not reset; it stays disabled", p.bus, p.dev, p.func);
            disk.failed = true;
        }
        return ok;
    }
    let nvme = disk.kind == blk::BLKD_NVME;
    let ahci = disk.kind == blk::BLKD_AHCI;
    let sas = disk.kind == blk::BLKD_SAS3008;
    let (bar, off) = if sas {
        (1, 0)
    } else if nvme {
        (0, 0)
    } else if ahci {
        (5, 0)
    } else {
        let c = disk.pci.virtio_caps.iter().find(|c| c.cfg_type == VIRTIO_PCI_CAP_COMMON_CFG).unwrap();
        (c.bar, c.offset as usize + VIRTIO_DEVICE_STATUS)
    };
    let frame = crate::devmem::granule(bar_frames(&disk.bars, bar).start + off / PAGE);
    pci.enable_memory(&disk.pci);
    let ok = win.with_frame_attrs(&abs_of(frame), DEVICE_ATTRS, |page| {
        let mmio = Mmio(page as usize);
        let r32 = |o| mmio.r32(o);
        let w32 = |o, v| mmio.w32(o, v);
        let wait = |ms: u64, done: &dyn Fn() -> bool| {
            let end = host::ticks::now() + ms * ticks_per_ms;
            while !done() {
                if host::ticks::now() > end {
                    return false;
                }
                core::hint::spin_loop();
            }
            true
        };
        if sas {
            match reset_sas3008(&mmio, ticks_per_ms) {
                Ok(()) => true,
                Err(stage) => {
                    log!("l4h-root: SAS3008 {}: doorbell {:#010x}, diagnostic {:#010x}",
                        stage, r32(0), r32(8));
                    false
                }
            }
        } else if ahci {
            if r32(0) == u32::MAX { return false; }
            // AHCI 1.3.1 BIOS/OS handoff, then HBA reset. HR clearing
            // means every port's command/FIS engines have stopped.
            if r32(0x24) & 1 != 0 {
                let bohc = r32(0x28);
                if bohc & 2 == 0 { w32(0x28, (bohc & !(1 << 3)) | 2); }
                if !wait(2000, &|| r32(0x28) & (1 | (1 << 4)) == 0) { return false; }
            }
            w32(0x04, 1 << 31);
            w32(0x04, (1 << 31) | 1);
            wait(1000, &|| r32(0x04) & 1 == 0)
        } else if nvme {
            if r32(NVME_CSTS) == u32::MAX {
                return false;
            }
            // CAP.TO: the worst-case time to become (not) ready, in 500 ms.
            let to_ms = ((r32(NVME_CAP) >> 24) & 0xff).max(1) as u64 * 500;
            // Clear EN and any shutdown request.
            w32(NVME_CC, r32(NVME_CC) & !(1 | (3 << 14)));
            wait(to_ms, &|| r32(NVME_CSTS) & 1 == 0)
        } else {
            let status = off % PAGE;
            mmio.w8(status, 0);
            wait(VIRTIO_RESET_MS, &|| mmio.r8(status) == 0)
        }
    });
    if !ok {
        let p = &disk.pci;
        log!("l4h-root: disk {:02x}:{:02x}.{}: device did not reset; it stays disabled", p.bus, p.dev, p.func);
        disk.failed = true;
    }
    ok
}

/// Move the IOC to READY with PCI bus mastering still disabled.
fn reset_sas3008(mmio: &Mmio, ticks_per_ms: u64) -> Result<(), &'static str> {
    const DOORBELL: usize = 0;
    const WRITE_SEQUENCE: usize = 4;
    const HOST_DIAGNOSTIC: usize = 8;
    const STATE: u32 = 0xf000_0000;
    const DOORBELL_USED: u32 = 0x0800_0000;
    const READY: u32 = 0x1000_0000;
    const WRITE_ENABLE: u32 = 0x80;
    const RESET_ADAPTER: u32 = 4;
    const HOLD_RESET: u32 = 2;
    const HOST_BOOT: u32 = 0x100;

    let delay = |ms: u64| {
        let deadline = host::ticks::now() + ms * ticks_per_ms;
        while host::ticks::now() < deadline {
            core::hint::spin_loop();
        }
    };
    let doorbell = || mmio.r32(DOORBELL);
    let ready = || doorbell() & (STATE | DOORBELL_USED) == READY;
    let diagnostic = || mmio.r32(HOST_DIAGNOSTIC);
    let state = doorbell();
    if state == u32::MAX {
        return Err("registers unavailable");
    }
    if state & STATE == 0 {
        // Firmware may still be bringing the controller out of reset.
        for _ in 0..100 {
            if ready() {
                return Ok(());
            }
            if doorbell() & STATE != 0 {
                break;
            }
            delay(100);
        }
        if doorbell() & STATE == 0 {
            return Err("firmware did not exit reset");
        }
    }
    if ready() {
        return Ok(());
    }

    // Like mpt3sas, retry the full unlock sequence when firmware misses it.
    let mut diag = 0;
    for _ in 0..20 {
        for key in [0, 0xf, 4, 0xb, 2, 7, 0xd] {
            mmio.w32(WRITE_SEQUENCE, key);
        }
        delay(100);
        diag = diagnostic();
        if diag == u32::MAX {
            return Err("diagnostic register unavailable during unlock");
        }
        if diag & WRITE_ENABLE != 0 {
            break;
        }
    }
    if diag & WRITE_ENABLE == 0 {
        return Err("diagnostic unlock timed out");
    }
    mmio.w32(HOST_DIAGNOSTIC, diag | RESET_ADAPTER);
    delay(50);
    let deadline = host::ticks::now() + 30_000 * ticks_per_ms;
    loop {
        diag = diagnostic();
        if diag != u32::MAX && diag & RESET_ADAPTER == 0 {
            break;
        }
        if host::ticks::now() >= deadline {
            return Err("adapter reset timed out");
        }
        delay(256);
    }
    if diag & HOST_BOOT != 0 {
        // Host boot would need the previous kernel's HCB DMA memory.
        mmio.w32(WRITE_SEQUENCE, 0);
        return Err("host boot mode requires preserved HCB memory");
    }
    mmio.w32(HOST_DIAGNOSTIC, diag & !HOLD_RESET);
    mmio.w32(WRITE_SEQUENCE, 0);
    for _ in 0..200 {
        if ready() {
            return Ok(());
        }
        delay(100);
    }
    if ready() { Ok(()) } else { Err("firmware did not enter READY") }
}

/// The virtio-pci structures of a device, at the addresses its BARs are
/// mapped at (`bar_va`).
pub struct VirtioRegions {
    pub common: blk::PciRegion,
    pub notify: blk::PciRegion,
    pub notify_mult: u32,
    pub isr: blk::PciRegion,
    pub device: blk::PciRegion,
}

pub fn virtio_regions(d: &pci::Device, bar_va: impl Fn(u8) -> usize) -> VirtioRegions {
    let region = |cfg_type: u8| -> (blk::PciRegion, u32) {
        let c = d
            .virtio_caps
            .iter()
            .find(|c| c.cfg_type == cfg_type)
            .unwrap_or_else(|| panic!("virtio device {:x}: no capability {}", bdf(d), cfg_type));
        let va = bar_va(c.bar) + c.offset as usize;
        (blk::PciRegion { va: va as u64, len: c.length as u64 }, c.notify_off_multiplier)
    };
    VirtioRegions {
        common: region(VIRTIO_PCI_CAP_COMMON_CFG).0,
        notify: region(VIRTIO_PCI_CAP_NOTIFY_CFG).0,
        notify_mult: region(VIRTIO_PCI_CAP_NOTIFY_CFG).1,
        isr: region(VIRTIO_PCI_CAP_ISR_CFG).0,
        device: region(VIRTIO_PCI_CAP_DEVICE_CFG).0,
    }
}

/// BARs holding a virtio device's common, notify, ISR and device
/// structures (types 1-4; PCI config access and shared memory are unused)
/// and its MSI-X table, bit b for BAR b.
pub fn virtio_bar_mask(d: &pci::Device) -> u8 {
    let caps = d.virtio_caps.iter().filter(|c| (1..=4).contains(&c.cfg_type));
    caps.map(|c| c.bar).chain(d.msix.map(|m| m.table_bar)).fold(0, |m, b| m | 1 << b)
}

/// Pages of BARs `bars` (bit b for BAR b) of `d`: what map_bar_mask maps.
pub fn bar_pages(d: &pci::Device, bars: u8) -> usize {
    (0..6).filter(|b| bars & 1 << b != 0).map(|b| (d.bars[b].size as usize).div_ceil(PAGE)).sum()
}

/// Radix of a CNode keeping the mapping caps of `pages` pages.
pub fn keep_bits(pages: usize) -> usize {
    pages.next_power_of_two().trailing_zeros().max(1) as usize
}

/// The frames of a device's BARs (`carve_bars`): their slots, by BAR.
pub type BarCache = [Option<Range<Slot>>; 6];

/// Carve the frames of BARs `bars` (bit b for BAR b) of `d` into `cache`:
/// whether all could be.  The device names its BARs' addresses, which may
/// be RAM or memory already carved, another device's BAR included; root
/// drives a device only once this succeeds, so `bar_frames` always finds
/// them.
pub fn carve_bars(alloc: &mut Alloc, devmem: &mut DevMem, d: &pci::Device, cache: &mut BarCache, bars: u8) -> bool {
    (0..6).filter(|b| bars & 1 << b != 0).all(|b| {
        let bar = d.bars[b];
        if cache[b].is_none() && mappable(d, 1 << b) {
            cache[b] = alloc.slots.global(|slots| devmem.frames(slots, bar.addr as usize, bar.size as usize));
        }
        if cache[b].is_none() {
            log!("l4h-root: pci {:02x}:{:02x}.{}: BAR {} at {:#x} is not free device memory; not driven",
                d.bus, d.dev, d.func, b, bar.addr);
        }
        cache[b].is_some()
    })
}

/// Map BARs `bars` (bit b for BAR b, carved into `cache`) into `comp`,
/// uncached, or write-combining for those in `wc`.
#[allow(clippy::too_many_arguments)]
pub fn map_bar_mask(
    comp: &Component,
    alloc: &mut Alloc,
    arena: &mut Arena,
    cache: &BarCache,
    bars: u8,
    wc: u8,
    bar_va: impl Fn(u8) -> usize,
    keep: &mut impl FnMut() -> sel4::AbsoluteCPtr,
) {
    for b in (0..6).filter(|b| bars & 1 << b != 0) {
        let frames = bar_frames(cache, b);
        let attrs = if wc & 1 << b != 0 { wc_attrs() } else { DEVICE_ATTRS };
        for (i, f) in frames.map(crate::devmem::granule).enumerate() {
            comp.map_copy(
                alloc,
                arena,
                &abs_of(f),
                bar_va(b) + i * PAGE,
                CapRights::read_write(),
                attrs,
                keep(),
            );
        }
    }
}

/// The frames of BAR `b`, which `carve_bars` carved into `cache` before
/// root chose to drive the device.
pub fn bar_frames(cache: &BarCache, b: u8) -> Range<Slot> {
    cache[b as usize].clone().expect("BAR carved when its device was chosen")
}
