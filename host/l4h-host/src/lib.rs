//! Definitions shared by l4h-root and the host components it spawns
//! (l4h-vmmgr, l4h-vmm, blkd, netd, trustd, memd): the component address-space and CSpace layout,
//! the component info page, and the inter-component queue formats.
//!
//! This crate owns component protocols, shared data structures, bounded
//! containers, and pure helpers. It stays independent of seL4 calls and
//! runtime initialization. Component runtime support belongs in `l4h-rt`;
//! kernel-object allocation and task construction belong in `l4h-task`.
//! See DESIGN.md §10 for the shared crate boundaries.

#![no_std]

pub mod badges;
pub mod blk;
pub mod errno;
pub mod fixed;
pub mod font;
pub mod gpu;
pub mod hvm;
pub mod hypercall;
pub mod iopool;
pub mod log;
pub mod mailbox;
pub mod memd;
pub mod net;
pub mod nicd;
pub mod ring;
pub mod root;
pub mod seqlock;
pub mod serial;
pub mod spsc;
pub mod trust;
pub mod uplink;
pub mod usb;
pub mod vmmgr;
pub mod wire;
pub mod wiring;

/// The wiring audit (l4h_rt::init, l4h_task's give_edge), which uses
/// seL4_DebugCapIdentify, runs in debug host builds only.  A host is built
/// against the debug kernel's headers whatever kernel it boots, so the
/// kernel's DEBUG_BUILD does not say whether that call exists: the release
/// kernels (`L4H_RELEASE=1`) boot release hosts, which do not make it.
pub const AUDIT: bool = match option_env!("L4H_RELEASE") {
    Some(v) => !matches!(v.as_bytes(), [b'1']),
    None => true,
};

/// Whether the host has the test-only fault injection tests/run-logdtest.sh
/// uses (`L4H_TEST_INJECT=1` when the host is built).
pub const TEST_INJECT: bool = match option_env!("L4H_TEST_INJECT") {
    Some(v) => matches!(v.as_bytes(), [b'1']),
    None => false,
};

/// Host priorities, around guest vCPUs' `PRIO_KERNEL`: logd above vCPUs,
/// so that a busy guest cannot starve it, and below boosted VMMs, which it must
/// not delay; then the services VMMs call, and which root waits for.
pub const PRIO_LOGD: u64 = l4h_abi::PRIO_KERNEL + 2;
pub const PRIO_VMM: u64 = l4h_abi::PRIO_KERNEL + 3;
/// Throttled VMMs stay above guest kernels; their combined SC budgets
/// leave CPU time for guests. Their MCP still cannot restore the I/O boost.
pub const PRIO_VMM_FAIR: u64 = l4h_abi::PRIO_KERNEL + 1;
pub const PRIO_SERVICE: u64 = l4h_abi::PRIO_KERNEL + 4;
/// Guest and VMM scheduling contexts keep 16 refills for short IPC turns.
pub const GUEST_SC_BITS: usize = 9;
pub const GUEST_EXTRA_REFILLS: u64 = 14;

/// Maximum devices attached to one guest.
pub const MAX_GUEST_DEVICES: usize = l4h_abi::MAX_DEVICES;

/// Component address-space layout.
pub const INFO_VA: usize = 0x1000_0000;
pub const INFO_SIZE: usize = 0x4000;
pub const IPCBUF_VA: usize = 0x1001_0000;
/// The keeper's (has_keeper kinds).
pub const KEEPER_IPCBUF_VA: usize = IPCBUF_VA + 0x1000;
/// The main thread's stack, [STACK_TOP - STACK_SIZE, STACK_TOP), and the
/// keeper's: l4h-root maps fresh frames there, and nothing below either,
/// so an overflow faults instead of writing over other memory.  The ELF
/// image lies below INFO_VA.
pub const STACK_TOP: usize = 0x1100_0000;
pub const STACK_SIZE: usize = 256 * 1024;
/// l4h-vmm keeps its device models and in-flight block requests on its stack.
pub const VMM_STACK_SIZE: usize = 1 << 20;
pub const KEEPER_STACK_TOP: usize = 0x1080_0000;
pub const KEEPER_STACK_SIZE: usize = 16 * 1024;
/// vmmgr's main stack, larger: it builds guests as root did, with root's
/// stack.
pub const VMMGR_STACK_SIZE: usize = 1 << 20;
// Unmapped pages below each stack.
const _: () = assert!(KEEPER_IPCBUF_VA + 0x1000 < KEEPER_STACK_TOP - KEEPER_STACK_SIZE);
const _: () = assert!(KEEPER_STACK_TOP < STACK_TOP - STACK_SIZE);
const _: () = assert!(KEEPER_STACK_TOP < STACK_TOP - VMM_STACK_SIZE);
const _: () = assert!(KEEPER_STACK_TOP < STACK_TOP - VMMGR_STACK_SIZE);

/// The size of the main stack of a component of `kind`.
pub const fn stack_size(kind: u32) -> usize {
    match kind {
        KIND_VMM | KIND_HVM => VMM_STACK_SIZE,
        KIND_VMMGR => VMMGR_STACK_SIZE,
        _ => STACK_SIZE,
    }
}
/// Shared regions (device pages, queues, buffers) are mapped from here.
pub const SHARED_VA: usize = 0x2000_0000_0000;
/// Device MMIO (drivers).
pub const MMIO_VA: usize = 0x3000_0000_0000;
/// DMA memory (drivers).
pub const DMA_VA: usize = 0x3800_0000_0000;
/// The guest's I/O pool (l4h-vmm): GPA g in the pool is mapped at
/// IO_POOL_VA + (g - io_pool_gpa).  l4h-vmm never maps guest RAM.
pub const IO_POOL_VA: usize = 0x4000_0000_0000;

/// Bytes of the paging structures mapping `pages` contiguous pages
/// anywhere in a 4-level address space, at most: a page table for every
/// 512 pages and one more where they cross a table's boundary, and a
/// directory and a pointer table at either end.  What an arena is
/// reserved for (Arena::reserve) before such a mapping, whose
/// allocations panic.
pub const fn map_tables(pages: usize) -> usize {
    (pages.div_ceil(512) + 5) * 4096
}

/// Component CSpace: one CNode of 2^CNODE_BITS slots resolving the whole
/// CPtr, so a CPtr is simply a slot number.
pub const CNODE_BITS: usize = 12;
// blkd: every client's channel and "done" notification slot fit.
const _: () = assert!(blk::CHANNEL_VA + blk::MAX_CLIENTS * blk::CHANNEL_STRIDE <= MMIO_VA);
const _: () = assert!(blk::BLKD_SLOT_CLIENT_DONE as usize + blk::MAX_CLIENTS <= 1 << CNODE_BITS);
pub const SLOT_CNODE: u64 = 1;
pub const SLOT_VSPACE: u64 = 2;
pub const SLOT_TCB: u64 = 3;
/// Endpoint to the component's parent: l4h-root, or l4h-vmmgr for a guest's
/// l4h-vmm (badged with the component id).
pub const SLOT_ROOT_EP: u64 = 4;
/// Notification bound to the component's TCB.
pub const SLOT_NTFN: u64 = 5;
/// Endpoint the component serves (if any).
pub const SLOT_SERVICE_EP: u64 = 6;
/// Reply object for receiving on SLOT_SERVICE_EP.
pub const SLOT_REPLY: u64 = 7;
/// A keeper's thread (has_keeper kinds): it waits on SLOT_FAULT_EP, the
/// main thread's fault endpoint, and once the main thread has faulted
/// answers SLOT_SERVICE_EP for it.
pub const SLOT_KEEPER: u64 = 8;
pub const SLOT_FAULT_EP: u64 = 9;
/// The keeper's reply object for SLOT_FAULT_EP (never answered).
pub const SLOT_KEEPER_REPLY: u64 = 10;
/// First component-specific slot.
pub const SLOT_FIRST_FREE: u64 = 16;

pub const INFO_MAGIC: u64 = 0x4f464e4948344c00; // "\0L4HINFO"

pub const KIND_VMM: u32 = 1;
pub const KIND_BLKD: u32 = 2;
pub const KIND_NETD: u32 = 3;
pub const KIND_TRUSTD: u32 = 4;
pub const KIND_MEMD: u32 = 5;
pub const KIND_VMMGR: u32 = 6;
pub const KIND_LOGD: u32 = 7;
pub const KIND_USBD: u32 = 8;
/// trustd's flags server (trust::call): the trustd image, in spaces of its
/// own.
pub const KIND_FLAGS: u32 = 9;
/// A NIC driver (nicd: crate::nicd).
pub const KIND_NICD: u32 = 10;
/// A guest's hardware-virtualized machine monitor (crate::hvm), in place
/// of its l4h-vmm.
pub const KIND_HVM: u32 = 11;

/// The kinds that serve calls: root calls memd, guests' VMMs call vmmgr,
/// vmmgr and trustd call the flags server.  A caller blocked in a call
/// could not wait for their faults to be reported, so a keeper thread
/// answers for a failed one.  The drivers serve root's mailbox
/// (crate::mailbox), which root never waits on: their faults go to root,
/// which acts on them itself.
pub const fn has_keeper(kind: u32) -> bool {
    matches!(kind, KIND_MEMD | KIND_VMMGR | KIND_FLAGS)
}


/// Driver address-space layout: the device structures, then DMA memory.
pub const fn blkd_chan_va() -> usize {
    SHARED_VA
}

/// Header of the component info page at INFO_VA.  The kind-specific
/// configuration follows at `config`.
#[repr(C)]
pub struct InfoHeader {
    pub magic: u64,
    pub kind: u32,
    pub id: u32,
    pub tsc_hz: u64,
    pub reserved: [u64; 5],
}

pub const CONFIG_OFFSET: usize = 64;


/// Per-guest l4h-vmm configuration.
pub const VMM_MAX_DEVICES: usize = MAX_GUEST_DEVICES;

/// Device kinds served by l4h-vmm.
pub const VDEV_CONSOLE: u32 = 0;
pub const VDEV_BLK: u32 = 1;
pub const VDEV_NET: u32 = 2;
pub const VDEV_CTL: u32 = 3;
/// virtio-gpu: chan_va is its display area (gpu::VMM_DISPLAY_VA, chan_size
/// bytes), its tables are at gpu::VMM_GPU_STATE_VA, and width and height
/// are its scanout's.
pub const VDEV_GPU: u32 = 4;
/// Zero-capacity virtio-blk placeholder, with no backend channel.
pub const VDEV_BLK_UNAVAILABLE: u32 = 5;
/// A USB controller (l4h_abi::DEV_USB): the VMM only raises its event when
/// usbd signals badges::vmm::USB bit chan_kick_slot; it maps nothing of it.
pub const VDEV_USB: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VmmDevice {
    pub kind: u32,
    /// Index in the guest's boot info device table.
    pub guest_index: u32,
    /// Event line raised on the guest vCPU.
    pub event: u32,
    /// VDEV_NET: omit the guest receive segmentation features.
    pub net_no_rx_gso: u32,
    /// VA of the shared device page in the VMM.
    pub page_va: u64,
    /// Backend channel (VDEV_BLK / VDEV_NET): queue region VA and size,
    /// notification slot to kick the backend server.
    pub chan_va: u64,
    pub chan_size: u64,
    pub chan_kick_slot: u64,
    pub mac: [u8; 8],
    /// Block devices: capacity in 512-byte sectors, read-only flag.
    pub capacity: u64,
    pub read_only: u32,
    pub reserved1: u32,
    /// VDEV_GPU: the scanout's size in pixels.
    pub width: u32,
    pub height: u32,
}

#[repr(C)]
pub struct VmmConfig {
    pub guest_id: u32,
    pub nr_vcpus: u32,
    /// The guest's I/O pool (guest-physical range), mapped at IO_POOL_VA:
    /// every address a virtio device uses must lie in it.
    pub io_pool_gpa: u64,
    pub io_pool_size: u64,
    pub nr_devices: u32,
    pub reserved0: u32,
    /// Slot of the badged (L4H_BADGE_EVENT) notification of vCPU v is
    /// VCPU_NTFN_SLOT_BASE + v; its event page is at event_page_va(v).
    pub dom0: u32,
    /// Also copy console output to the host serial port (with a prefix
    /// unless dom0).
    pub serial: u32,
    pub devices: [VmmDevice; VMM_MAX_DEVICES],
    /// Wall clock (ns since the Unix epoch, 0 if unknown) at tick count
    /// epoch_ticks.
    pub epoch_ns: u64,
    pub epoch_ticks: u64,
    /// The guest's memory device (DESIGN.md §8.5): its boot info index plus
    /// one (0: none); its page is at vmm_device_page_va(index).  Hotplug
    /// calls go to memd on VMM_SLOT_MEMD_EP.
    pub mem_dev: u32,
    /// Hotplug blocks in the guest's region.
    pub hp_count: u32,
    /// Event line of the memory device.
    pub mem_event: u32,
    /// Event line of the console device, raised when a console output ring
    /// the guest found full has room.
    pub console_event: u32,
}
const _: () = assert!(CONFIG_OFFSET + core::mem::size_of::<VmmConfig>() <= INFO_SIZE);

/// The VMM's capability to memd's service endpoint, badged for its guest.
pub const VMM_SLOT_MEMD_EP: u64 = 30;

pub const VCPU_NTFN_SLOT_BASE: u64 = 64;
/// Backend kick capabilities follow all vCPU notification capabilities.
pub const VMM_KICK_SLOT_BASE: u64 = VCPU_NTFN_SLOT_BASE + l4h_abi::MAX_VCPUS as u64;
const _: () = assert!(VMM_KICK_SLOT_BASE as usize + VMM_MAX_DEVICES <= 1 << CNODE_BITS);
pub const fn vmm_event_page_va(v: usize) -> usize {
    SHARED_VA + v * 0x1000
}
pub const fn vmm_device_page_va(d: usize) -> usize {
    SHARED_VA + 0x100_0000 + d * 0x1000
}
/// Console output ring of the guest, shared by l4h-vmm (writer) and
/// l4h-vmmgr (reader).
pub const VMM_CONSOLE_RING_VA: usize = SHARED_VA + 0x80_0000;
pub const CONSOLE_RING_PAGES: usize = 4;
pub const CONSOLE_RING_DATA: usize = CONSOLE_RING_PAGES * 4096 - 64;

#[repr(C)]
pub struct ConsoleRing {
    /// Total bytes ever written; byte i is at data[i % CONSOLE_RING_DATA].
    /// The VMM stores it and vmmgr loads it, once per read: an atomic, as
    /// each has the other's memory behind its reference.
    pub head: core::sync::atomic::AtomicU64,
    pub reserved: [u64; 7],
    pub data: [u8; CONSOLE_RING_DATA],
}
const _: () = assert!(core::mem::size_of::<ConsoleRing>() == CONSOLE_RING_PAGES * 4096
    && core::mem::offset_of!(ConsoleRing, head) == 0 && core::mem::offset_of!(ConsoleRing, data) == 64);

// 4 MiB holds a netd port or block channel; 64 fit before the GPU display.
const VMM_CHANNEL_STRIDE: usize = 0x40_0000;
pub const fn vmm_chan_va(d: usize) -> usize {
    SHARED_VA + 0x1000_0000 + d * VMM_CHANNEL_STRIDE
}
const _: () = assert!(blk::CHANNEL_PAGES * 4096 <= VMM_CHANNEL_STRIDE);
const _: () = assert!(net::PORT_PAGES * 4096 <= VMM_CHANNEL_STRIDE);
const _: () = assert!(gpu::SHARED_VA == SHARED_VA && vmm_chan_va(VMM_MAX_DEVICES) <= gpu::VMM_DISPLAY_VA);

// The VMM's badges are badges::vmm.

/// The architectural time counter that seL4 deadlines (seL4_TCB_SetTimer)
/// are expressed in: the TSC on x86_64, the virtual counter on aarch64.
pub mod ticks {
    #[cfg(target_arch = "x86_64")]
    pub fn now() -> u64 {
        let lo: u32;
        let hi: u32;
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        ((hi as u64) << 32) | lo as u64
    }

    #[cfg(target_arch = "aarch64")]
    pub fn now() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)) };
        v
    }

    /// `now`, read after every earlier load and store is done and before
    /// any later one starts: a time that orders with memory accesses, as
    /// the log's writers and readers need (log::Ring::read).
    #[cfg(target_arch = "x86_64")]
    pub fn now_ordered() -> u64 {
        let lo: u32;
        let hi: u32;
        unsafe { core::arch::asm!("mfence", "lfence", "rdtsc", "lfence", out("eax") lo, out("edx") hi, options(nostack)) };
        ((hi as u64) << 32) | lo as u64
    }

    #[cfg(target_arch = "aarch64")]
    pub fn now_ordered() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("dsb sy", "isb", "mrs {}, cntvct_el0", "isb", out(reg) v, options(nostack)) };
        v
    }

    /// Counter frequency, where the architecture defines a register for it.
    #[cfg(target_arch = "aarch64")]
    pub fn hz() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `map_tables` covers the page tables, directories and pointer tables
    /// a mapping of `pages` pages at any address needs, counted one by one:
    /// those a mapping at a boundary of each level crosses most.
    #[test]
    fn map_tables_covers_any_mapping() {
        const PAGE: usize = 4096;
        // Distinct tables of the level whose entries each map 2^shift bytes.
        let spanned = |va: usize, pages: usize, shift: u32| (va + pages * PAGE - 1) / (512 << shift) - va / (512 << shift) + 1;
        for pages in [1, 2, 16, 128, 511, 512, 513, 1024, 1025, 4096] {
            for va in [SHARED_VA, SHARED_VA + PAGE, SHARED_VA + (2 << 20) - PAGE, SHARED_VA + (1 << 30) - PAGE,
                SHARED_VA + (512 << 30) - PAGE, DMA_VA - PAGE * pages / 2] {
                let tables = spanned(va, pages, 12) + spanned(va, pages, 21) + spanned(va, pages, 30);
                assert!(map_tables(pages) >= tables * PAGE, "{pages} pages at {va:#x}: {tables} tables");
            }
        }
    }
}
