//! Construction of a guest: its CSpace, guest-kernel VSpace, RAM, vCPUs and
//! boot info, following `include/l4h/abi.h`.
//!
//! A guest is created empty (`create`), gets devices attached and its
//! image loaded (`write_ram`, `load_ram`), and is then booted
//! (`write_boot_info`, `start`).  All its objects come from its arena, so
//! `destroy` reclaims everything by revoking the arena.  What devices
//! reach (the I/O pool, disk channels, netd ports) is l4h-root's: root
//! makes it when vmmgr asks (root.rs), and takes it back after `destroy`.
//!
//! Guest RAM is a list of 2 MiB blocks, each its own Untyped from any free
//! 2 MiB of host memory (DESIGN.md §8.2).  l4h-memd keeps the original
//! Untyped of every block (memd.rs); the guest gets a copy of those it may
//! retype (all but the boot blocks, of which vmmgr gets a copy to fill
//! with frames for the image).  memd revokes the originals at destroy,
//! which deletes whatever the guest and vmmgr made of them.
//!
//! The blocks of the kernel image that every guest shares (kimage.rs) are
//! not among them: they hold read-only copies of the boot module's
//! frames, and are guest-physical space on top of the RAM the guest was
//! given.  Guest block b is memd's block b less the shared blocks below
//! it (`memd_block`).
//!
//! Above the I/O pool, every guest has a hotplug region (DESIGN.md §8.5):
//! guest-physical space up to abi::GPA_END in hotplug blocks of 128 MiB,
//! which its l4h-vmm plugs and unplugs with memd while it runs.  All the
//! host makes for it is the level-1 hotplug CNode (16 KiB).

use core::ptr;

use crate::slot;
use sel4::{CNodeCapData, CapRights, ObjectBlueprint, VmAttributes, cap, cap_type};

use l4h_abi as abi;
use l4h_host as host;
use l4h_host::fixed::{ArrayString, ArrayVec, Scratch};
use l4h_host::vmmgr as proto;
use l4h_host::wiring::{self, E, o, p};
use l4h_task::edge::{Obj, mint as mint_edge};

use crate::component::Component;
use crate::ctl::{self, Errno};
use crate::kimage::Kernel;
use crate::layout;
use crate::mem::{Alloc, Arena, Dest, ObjCtx, Slot, UtRegion};
use crate::{memd, root, vmm};
use crate::vspace::{FRAME_BP, PML4_BP, map_frame};
use crate::window::Window;
use crate::{AsidPools, HostInfo};

const PAGE: usize = 4096;
/// A block of guest RAM, and its frames.
pub const BLOCK: usize = abi::BLOCK_SIZE;
const BLOCK_FRAMES: usize = BLOCK / PAGE;
/// Blocks of host frames after the image: the guest kernel's memory until
/// it has mapped the rest of its RAM.
pub const BOOT_SLACK: usize = 1;
/// Host memory and slots filling a block with frames takes: its
/// level-2 RAM CNode and a page table of the direct map, and slots for
/// them and for its Untyped (block_frames).  The bytes count the
/// alignment: a 16 KiB CNode after a page table skips 12 KiB.
const BLOCK_FRAMES_BYTES: usize = 2 * (32 << abi::RAM_L2_BITS);
const BLOCK_FRAMES_SLOTS: usize = 3;
/// Devices a guest can have (console, control, virtio).
pub use l4h_host::MAX_GUEST_DEVICES;

/// What adding a device takes from the guest's arena (`Guest::add_device`):
/// its shared page and the page tables mapping it in the guest.  Reserved
/// before anything is made for the device elsewhere (root's backend):
/// add_device's allocations panic.
pub const DEVICE_BYTES: usize = PAGE + host::map_tables(1);
/// The same for a USB controller (`Guest::add_usb`), whose pages are
/// root's: the page tables mapping its queue area.
pub const USB_BYTES: usize = host::map_tables(abi::usb::AREA_PAGES);
/// Slots of ours either takes: the page, the guest's copy and the page
/// tables (and, for USB, a copy of each page).
pub const DEVICE_SLOTS: usize = 8;
/// VSpaces of a guest's processes (the guest's VSpace pool), at most, and
/// by default: each costs the host a page and an ASID, so guests get the
/// default unless their config asks for more.
pub const MAX_VSPACES: usize = abi::VM_VSPACES_MAX;
pub const DEFAULT_VSPACES: usize = abi::VM_VSPACES_DEFAULT;
/// ArmHighVSpaces (abi::SLOT_HIGH_VSPACE) of a guest, each an ASID too:
/// one on FL4 AArch64.
#[cfg(all(target_arch = "aarch64", l4h_arm_high_vspace))]
pub const HIGH_VSPACES: usize = 1;
#[cfg(not(all(target_arch = "aarch64", l4h_arm_high_vspace)))]
pub const HIGH_VSPACES: usize = 0;
/// seL4_ARM_HighVSpaceBits: FL4's ArmHighVSpace, its TTBR1 level-0 table
/// and the window's level-1 table.
#[cfg(all(target_arch = "aarch64", l4h_arm_high_vspace))]
const HIGH_VSPACE_BITS: usize = 13;


/// Where vmmgr maps a guest's pages for itself (layout::GUEST_PAGES):
/// its control page, its console page, then from these offsets its
/// console ring and the event page of each vCPU.
pub(crate) fn self_guest_va(id: usize) -> usize {
    assert!(id < crate::MAX_GUESTS);
    layout::GUEST_PAGES.base + id * layout::GUEST_STRIDE
}
pub(crate) const GUEST_RING_OFF: usize = 0x1_0000;
pub(crate) const GUEST_EVENTS_OFF: usize = 0x2_0000;
const _: () = assert!(2 * PAGE <= GUEST_RING_OFF);
const _: () = assert!(GUEST_RING_OFF + host::CONSOLE_RING_PAGES * PAGE <= GUEST_EVENTS_OFF);
const _: () = assert!(GUEST_EVENTS_OFF + abi::MAX_VCPUS * PAGE <= layout::GUEST_STRIDE);

/// Default size of a guest's I/O pool, and its bounds (a power of two).
pub const IO_POOL_DEFAULT: usize = 4 << 20;
pub const IO_POOL_MIN: usize = 1 << 20;
pub const IO_POOL_MAX: usize = 256 << 20;
/// Bounds of a guest's RAM, in bytes.
pub const RAM_MIN: usize = 8 << 20;
pub const RAM_MAX: usize = abi::MAX_BLOCKS * BLOCK;
/// The I/O pool starts at the first GPA above RAM with this alignment.
const IO_POOL_ALIGN: usize = 2 << 20;

pub struct GuestConfig<'a> {
    pub name: &'a str,
    /// Bytes of RAM, rounded up to whole blocks.  The shared blocks of the
    /// kernel image come on top.
    pub ram: usize,
    pub vcpus: usize,
    /// Bytes of I/O pool (a power of two, IO_POOL_MIN..=IO_POOL_MAX).
    pub io_pool: usize,
    pub vspaces: usize,
    /// Guest-virtual address of GPA 0 (from the kernel image).
    pub ram_base: usize,
    pub dom0: bool,
    /// An HVM guest (hvm.rs): `ram_base` and `vspaces` do not apply.
    pub hvm: bool,
    /// Its own SMT policy (abi::VM_CREATE_SMT); None: the node's.
    pub smt: Option<crate::sched::Smt>,
}

/// How the guest kicks a device (Guest::add_device_with).
pub enum Kick {
    /// vmmgr's notification (wiring::GUEST_CTL).
    Ctl,
    /// The VMM's, as a hotplug request (GUEST_VMM_MEM).
    Mem,
    /// The VMM's, as a device kick (GUEST_VMM_KICK).
    Device,
    /// trustd's, which root minted for the guest and vmmgr passes on
    /// (GUEST_TRUSTD).
    Attest(cap::Notification),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevKind {
    Console,
    Ctl,
    Virtio(u32),
    /// Served by trustd, which owns the page (trustd.rs).
    Attest,
    /// Memory hotplug (abi::MemPage), written by l4h-vmm.
    Mem,
    /// USB controller n (abi::usb): its queue area is usbd's, mapped at
    /// abi::usb::area_va(n); `page` is a copy of its first frame.
    Usb(u8),
}

pub struct GuestDev {
    pub kind: DevKind,
    pub page: cap::Granule,
}

/// Event line of boot info device `d`.
pub fn dev_event(d: usize) -> u32 {
    16 + d as u32
}
const _: () = assert!(16 + MAX_GUEST_DEVICES <= abi::NR_EVENTS);

/// Disjoint ranges of guest RAM, (gpa, len) in order: what was loaded
/// before boot.  When there are more islands than fit, the two closest
/// merge, which covers more than was loaded: checks against it can only
/// be stricter.
#[derive(Default)]
pub struct Ranges(ArrayVec<(usize, usize), 16>);

impl Ranges {
    pub fn add(&mut self, gpa: usize, len: usize) {
        let (mut lo, mut hi) = (gpa, gpa + len);
        // Absorb every range this touches.
        self.0.retain(|&(g, l)| {
            let touches = g <= hi && lo <= g + l;
            if touches {
                lo = lo.min(g);
                hi = hi.max(g + l);
            }
            !touches
        });
        let i = self.0.iter().position(|&(g, _)| g > lo).unwrap_or(self.0.len());
        if self.0.is_full() {
            // Merge the two ranges with the smallest gap between them.
            let j = (1..self.0.len()).min_by_key(|&j| self.0[j].0 - (self.0[j - 1].0 + self.0[j - 1].1)).unwrap();
            let (g, l) = self.0.remove(j);
            let prev = &mut self.0[j - 1];
            prev.1 = g + l - prev.0;
            return self.add(lo, hi - lo);
        }
        let _ = self.0.insert(i, (lo, hi - lo));
    }

    /// Whether `add` of this range would keep every range as loaded,
    /// merging none across a gap: there is room for it, or it touches one.
    pub fn fits(&self, gpa: usize, len: usize) -> bool {
        !self.0.is_full() || self.0.iter().any(|&(g, l)| g <= gpa + len && gpa <= g + l)
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.0.iter().copied()
    }
}

/// Boot info under construction (16 KiB), before it is copied into the
/// guest's frames.
static BOOTINFO: Scratch<core::mem::MaybeUninit<abi::BootInfo>> = Scratch::new(core::mem::MaybeUninit::zeroed());

/// The guest's I/O pool: host-owned, physically contiguous memory above
/// guest RAM in guest-physical space.  All device I/O goes through it
/// (the guest bounces with swiotlb); devices and host components never
/// access guest RAM.  The guest gets mappings of it, not capabilities.
/// Root makes it (it maps it for disks) and holds its Untyped: vmmgr has
/// copies of its frames.
pub struct IoPool {
    pub gpa: usize,
    pub size: usize,
    /// The frames, slot i = page i (radix `radix`).
    pub(crate) frames: cap::CNode,
    pub(crate) radix: usize,
}

impl IoPool {
    pub fn frame(&self, i: usize) -> sel4::AbsoluteCPtr {
        self.frames.absolute_cptr_from_bits_with_depth(i as u64, self.radix)
    }

    pub fn pages(&self) -> usize {
        self.size / PAGE
    }
}

pub struct Vcpu {
    pub ktcb: cap::Tcb,
    pub ntfn: cap::Notification,
    pub event: cap::Granule,
    pub sc_k: cap::SchedContext,
    /// The scheduling context of its user tasks: none for an HVM guest's
    /// vCPU, which runs on SC_K alone (sched::pair).
    pub sc_u: Option<cap::SchedContext>,
    pub core: usize,
    /// Its virtual core (abi::BootInfo::vcpu_core): the guest's vCPUs of
    /// one vCore share a physical core, alone of this guest's.
    pub vcore: usize,
    /// Capacity published in its event page (sched::publish_capacity).
    pub host_cap: u32,
    /// Balancer periods before the vCPU may move again.
    pub cooldown: u32,
    /// CPU used in the last balancer period, in permille of a core.
    pub usage: u32,
    /// Under a CPU cap: SC_K's part of the vCPU's budget, in permille
    /// (sched::budget::plan, after reserving the VMM's part on vCPU 0).
    pub k_share: u32,
    /// 0, or SC_K gets at most 1/kernel_divisor of its period: a PV vCPU
    /// on a CPU with an HVM guest's vCPU, the PV kernels there sharing a
    /// half or a quarter of it (sched::kernel_divisors, budget::limit_kernel).
    pub kernel_divisor: u16,
    /// Steal-time bookkeeping (counter ticks): time since the vCPU first
    /// ran, CPU it consumed; steal published so far (ns).
    pub wall_ticks: u64,
    pub run_ticks: u64,
    pub steal_ns: u64,
    /// What SC_K and SC_U consumed since the balancer last read them
    /// (sched::read_consumption), for the step that reads them now.
    pub consumed: [u64; 2],
}

/// A vCPU's event page, as the scheduler reads it (Guest::event_page).
pub type EventPage = abi::EventPage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Created,
    Running,
    Stopped,
}

pub struct Guest {
    pub id: usize,
    /// Unique since host boot, assigned before any console input.
    pub instance: u64,
    pub name: ArrayString<{ abi::CTL_NAME_MAX }>,
    pub arena: Arena,
    pub cnode: cap::CNode,
    pub vspace: cap::VSpace,
    pub ram_base: usize,
    /// Blocks of guest-physical RAM: memd's (it holds their Untypeds) and
    /// the shared ones.
    pub nr_blocks: usize,
    /// Shared blocks of the kernel image, one bit each (Kernel::shared).
    shared: u64,
    /// Blocks vmmgr filled with frames (boot blocks, shared blocks),
    /// one bit each; their level-2 RAM CNodes are in `ram_l1`.
    pub(crate) filled: [u64; abi::MAX_BLOCKS / 64],
    /// Level-1 RAM CNodes, one per GiB of guest-physical space.
    ram_l1: ArrayVec<cap::CNode, { abi::MAX_RAM_L1 }>,
    /// Blocks [0, boot_blocks) are host frames; set at boot.
    pub boot_blocks: usize,
    pub pool: IoPool,
    /// dom0: the control device's data area (VM_LOAD source), mapped in
    /// vmmgr at proto::CTL_DATA_VA.
    ctl_data: bool,
    pub vcpus: ArrayVec<Vcpu, { abi::MAX_VCPUS }>,
    pub state: State,
    pub dom0: bool,
    /// Root attaches a device for it, and answers later (root::Later):
    /// no other device changes, nor does it start, meanwhile.
    pub root_pending: bool,
    /// dom0: the seq of the last control request taken (abi::CtlSync),
    /// answered or waiting for root.
    pub ctl_taken: u32,
    /// Its processes' VSpaces (the pool it recycles, abi::SLOT_VSPACE_POOL).
    vspaces: ArrayVec<cap::VSpace, MAX_VSPACES>,
    /// EPT roots in its pool (abi::SLOT_EPT_POOL).
    nr_ept_roots: usize,
    /// abi::SLOT_HIGH_VSPACE holds its ArmHighVSpace (abi::BOOT_HIGH_VSPACE).
    high_vspace: bool,
    bootinfo: ArrayVec<cap::Granule, { abi::BOOTINFO_SIZE as usize / PAGE }>,
    entry: u64,
    /// Objects l4h-vmm serves the guest with: its endpoint (the guest's
    /// HYP_EP), its bound notification (device kicks) and the device pages.
    pub vmm_ep: cap::Endpoint,
    pub vmm_ntfn: cap::Notification,
    dev_cn: cap::CNode,
    pub devices: ArrayVec<GuestDev, MAX_GUEST_DEVICES>,
    /// Host side of each virtio device, by device index.
    pub backends: ArrayVec<(usize, vmm::Backend), MAX_GUEST_DEVICES>,
    pub console_ring: ArrayVec<cap::Granule, { host::CONSOLE_RING_PAGES }>,
    /// Large VMM objects reserved at creation, before VM_LOAD uses the arena.
    pub vmm_cnodes: Option<vmm::Cnodes>,
    pub vmm: Option<Component>,
    /// Its host core and the last installed limits (the VMM stays on its
    /// start core when the balancer moves a guest vCPU).
    pub vmm_limits: Option<(usize, crate::sched::budget::Plan)>,
    /// VMM's part of vCPU 0's capped budget, in permille.
    pub vmm_share: u32,
    /// VMM CPU used in the last balancer period, permille of a core.
    pub vmm_usage: u32,
    /// What the VMM's context consumed since the balancer last read it
    /// (sched::read_consumption).
    pub vmm_consumed: u64,
    /// How its vCPUs share physical cores (sched::Smt::effective), fixed
    /// at creation.
    pub smt: crate::sched::Smt,
    /// Elevated I/O priority, withdrawn when VMMs dominate their core.
    pub vmm_boosted: bool,
    /// Backoff after repeated priority abuse.
    pub vmm_guard: crate::sched::budget::BoostGuard,
    /// Throttle a demoted VMM while a running guest is assigned to its core,
    /// including when that guest blocks or waits for a budget refill.
    pub vmm_limited: bool,
    /// CPU cap per vCPU in percent of a core (0 = none).
    pub cpu_cap_pct: u32,
    /// ASIDs held by its VSpaces (its own, its processes', its components').
    pub asids: usize,
    /// It has an attestation device (trustd.rs).
    pub attest: bool,
    /// Guest RAM ranges loaded before boot (`load_ram`: what dom0 loaded,
    /// and dom0's own initramfs), which must lie in what the launch digest
    /// covers.  The kernel `boot` writes is not among them.  An HVM
    /// guest's are its kernel image and initrd (hvm.rs).
    pub(crate) loaded: Ranges,
    /// The launch digest, set at boot (DESIGN.md §10.2).
    pub launch: Option<[u8; 32]>,
    /// Bytes of the SDK image mapped at SDK_VA (kimage.rs), 0 if none.
    pub sdk_size: usize,
    /// Its virtio-gpu's scanout size, if it has one; the display area is
    /// mapped at gpu::self_display_va(id).
    pub gpu: Option<(u32, u32)>,
    /// Its hotplug region: hp_count hotplug blocks from hp_gpa.
    pub hp_gpa: usize,
    pub hp_count: usize,
    /// Its memory device (DevKind::Mem).
    pub mem_dev: Option<usize>,
    /// USB controllers it has (DevKind::Usb).
    pub usbs: usize,
    /// A CNode made for a netd port that root then refused
    /// (Vmmgr::create_nic), empty: the next port's.
    pub port_spare: Option<cap::CNode>,
    /// What a GPU attach that ran out of host memory had made
    /// (gpu::attach): the next attach goes on from it.
    pub gpu_parts: Option<crate::gpu::Parts>,
    /// An HVM guest (hvm.rs): what its l4h-hvm, in place of an l4h-vmm,
    /// is given.  Its `cnode`, `vspace`, `dev_cn` and `vmm_ep` are null:
    /// the guest has no capabilities.
    pub hvm: Option<crate::hvm::Hvm>,
}

pub(crate) fn abs(c: impl sel4::HasCPtrWithDepth) -> sel4::AbsoluteCPtr {
    slot::CNODE.cap().absolute_cptr(c)
}

/// A CNode of 2^bits slots from `arena`, or None if the host is out of
/// memory or too fragmented for it (Arena::object panics).
pub(crate) fn try_cnode(arena: &mut Arena, alloc: &mut Alloc, bits: usize) -> Option<cap::CNode> {
    arena.try_object(alloc, ObjectBlueprint::CNode { size_bits: bits }).map(self_cap::<cap_type::CNode>)
}

pub(crate) fn self_cap<T: sel4::CapType>(s: Slot) -> sel4::Cap<T> {
    sel4::init_thread::Slot::<T>::from_index(s).cap()
}


impl Guest {
    /// A guest with nothing attached, built by `create` and hvm::create.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn blank(id: usize, name: &str, arena: Arena, cnode: cap::CNode, vspace: cap::VSpace, ram_base: usize,
        shared: u64, pool_gpa: usize, dom0: bool, hp_gpa: usize, hp_count: usize) -> Guest {
        Guest {
            id,
            instance: 0,
            name: ArrayString::from_str_truncate(name),
            arena,
            cnode,
            vspace,
            ram_base,
            nr_blocks: 0,
            shared,
            filled: [0; abi::MAX_BLOCKS / 64],
            ram_l1: ArrayVec::new(),
            boot_blocks: 0,
            pool: IoPool { gpa: pool_gpa, size: 0, frames: cap::CNode::from_bits(0), radix: 0 },
            ctl_data: false,
            vcpus: ArrayVec::new(),
            state: State::Created,
            dom0,
            root_pending: false,
            ctl_taken: 0,
            vspaces: ArrayVec::new(),
            nr_ept_roots: 0,
            high_vspace: false,
            bootinfo: ArrayVec::new(),
            entry: 0,
            vmm_ep: cap::Endpoint::from_bits(0),
            vmm_ntfn: cap::Notification::from_bits(0),
            dev_cn: cap::CNode::from_bits(0),
            devices: ArrayVec::new(),
            backends: ArrayVec::new(),
            console_ring: ArrayVec::new(),
            vmm_cnodes: None,
            vmm: None,
            vmm_limits: None,
            vmm_share: crate::sched::budget::VMM_SHARE_INIT,
            vmm_usage: 0,
            vmm_consumed: 0,
            smt: crate::sched::Smt::Shared,
            vmm_boosted: true,
            vmm_guard: Default::default(),
            vmm_limited: false,
            cpu_cap_pct: 0,
            asids: 0,
            attest: false,
            loaded: Ranges::default(),
            launch: None,
            sdk_size: 0,
            gpu: None,
            hp_gpa,
            hp_count,
            mem_dev: None,
            usbs: 0,
            port_spare: None,
            gpu_parts: None,
            hvm: None,
        }
    }
}

impl Guest {
    pub fn ctx<'a>(&'a mut self, alloc: &'a mut Alloc) -> ObjCtx<'a> {
        ObjCtx::arena(alloc, &mut self.arena)
    }

    /// Bytes of guest-physical RAM, shared blocks included.
    pub fn ram_size(&self) -> usize {
        self.nr_blocks * BLOCK
    }

    /// Bytes of RAM the guest was given: without the shared blocks.
    pub fn owned_ram(&self) -> usize {
        (self.nr_blocks - self.shared.count_ones() as usize) * BLOCK
    }

    pub(crate) fn is_filled(&self, b: usize) -> bool {
        self.filled[b / 64] & (1 << (b % 64)) != 0
    }

    fn is_shared(&self, b: usize) -> bool {
        b < 64 && self.shared & (1 << b) != 0
    }

    /// Shared blocks below block `b`.
    fn shared_below(&self, b: usize) -> usize {
        (self.shared & 1u64.checked_shl(b as u32).map_or(u64::MAX, |m| m - 1)).count_ones() as usize
    }

    /// memd's index of guest block `b`, which is not shared.
    fn memd_block(&self, b: usize) -> usize {
        b - self.shared_below(b)
    }

    /// Destination for a capability in the guest's root CNode.
    fn guest_slot(&self, idx: usize) -> sel4::AbsoluteCPtr {
        self.cnode.absolute_cptr_from_bits_with_depth(idx as u64, abi::ROOT_CNODE_BITS)
    }

    fn give(&self, idx: usize, src: impl sel4::HasCPtrWithDepth, rights: CapRights) {
        self.guest_slot(idx)
            .copy(&abs(src), rights)
            .unwrap_or_else(|e| panic!("guest slot {} copy failed: {:?}", idx, e));
    }

    /// Give it a CNode, with `guard`: the one mint that is no edge.
    pub(crate) fn give_cnode(&self, idx: usize, cnode: cap::CNode, guard: CNodeCapData) {
        l4h_task::edge::mint_cnode(&self.guest_slot(idx), slot::CNODE.cap(), cnode, guard)
            .unwrap_or_else(|e| panic!("guest slot {} mint failed: {:?}", idx, e));
    }

    /// Its l4h-vmm's notification, which root made (root::guest_new).
    pub(crate) fn vmm_ntfn_obj(&self) -> Obj<p::Vmm, o::Notification> {
        Obj::claim(p::Vmm, o::Notification, abs(self.vmm_ntfn))
    }

    /// vCPU v's notification.
    pub(crate) fn vcpu_obj(&self, v: usize) -> Obj<p::Guest, o::Vcpu> {
        Obj::claim(p::Guest, o::Vcpu, abs(self.vcpus[v].ntfn))
    }

    /// Mint `e`, which the guest holds in one slot of its root CNode, from
    /// `src`.
    pub(crate) fn give_edge<T, O, P>(&self, e: &E<p::Guest, T, O, P>, src: &Obj<T, O>)
    where
        T: p::IsParty,
        O: o::IsObject,
        P: l4h_host::wire::Protocol,
    {
        let idx = e.slot(0) as usize;
        mint_edge(&self.guest_slot(idx), e, 0, src)
            .unwrap_or_else(|err| panic!("guest slot {} ({}) mint failed: {:?}", idx, e.name, err));
    }

    /// The frame capability backing guest-physical address `gpa`, which
    /// must be in a block vmmgr filled with frames.
    pub fn ram_frame(&self, gpa: usize) -> sel4::AbsoluteCPtr {
        let b = gpa / BLOCK;
        assert!(self.is_filled(b), "guest RAM block without host frames");
        // Through the level-1 RAM CNode, which holds the block's level-2
        // CNode at its index (both without guard).
        let l2 = b & ((1 << abi::RAM_L2_BITS) - 1);
        self.ram_l1[b >> abi::RAM_L2_BITS]
            .absolute_cptr_from_bits_with_depth(((l2 << abi::RAM_L2_BITS) | (gpa % BLOCK) / PAGE) as u64, 2 * abi::RAM_L2_BITS)
    }

    pub fn valid_gpa(&self, gpa: usize, len: usize) -> bool {
        gpa.checked_add(len).is_some_and(|end| end <= self.ram_size())
    }

    /// Fill block `b` with frames: a level-2 RAM CNode (which the guest
    /// finds in its level-1 CNode) holding 512 frames retyped from the
    /// block's Untyped, mapped in the direct map.  The block becomes a
    /// boot block: the guest gets no Untyped for it.  False if memd has
    /// failed, or the host has no memory for its objects (the callers
    /// reserved it, `block_frames_cost`), with nothing filled.
    fn block_frames(&mut self, alloc: &mut Alloc, b: usize) -> bool {
        if self.is_filled(b) {
            return true;
        }
        // Its level-2 CNode and the page tables of its direct map (a
        // pointer table, a directory and a table at worst), whose
        // allocations (map_frame's) panic: the room checked first, as
        // its callers count it.
        if !self.arena.reserve(alloc, self.block_frames_cost(b..b + 1).0) {
            return false;
        }
        // A copy of the block's Untyped, which memd revokes at destroy.
        // First: a failed memd leaves nothing to undo.
        let ut = alloc.slots.alloc();
        let Some(paddr) = memd::guest_copy(alloc, self.id, self.memd_block(b), ut) else {
            alloc.slots.free(ut);
            return false;
        };
        let Some(l2) = try_cnode(&mut self.arena, alloc, abi::RAM_L2_BITS) else {
            let _ = abs(self_cap::<cap_type::Null>(ut)).delete();
            alloc.slots.free(ut);
            return false;
        };
        self.ram_l1[b >> abi::RAM_L2_BITS]
            .absolute_cptr_from_bits_with_depth((b & ((1 << abi::RAM_L2_BITS) - 1)) as u64, abi::RAM_L2_BITS)
            .copy(&abs(l2), CapRights::all())
            .expect("level-2 RAM CNode");
        UtRegion::fresh(self_cap::<cap_type::Untyped>(ut), paddr, abi::BLOCK_SHIFT)
            .retype(&FRAME_BP, BLOCK_FRAMES, Dest { cnode: abs(l2), offset: 0 })
            .expect("RAM frames");
        self.filled[b / 64] |= 1 << (b % 64);
        // The direct map uses the original frame caps; the guest maps
        // copies elsewhere.
        let tmp = alloc.slots.alloc();
        for i in 0..BLOCK_FRAMES {
            let gpa = b * BLOCK + i * PAGE;
            abs(self_cap::<cap_type::Null>(tmp)).move_(&self.ram_frame(gpa)).expect("move frame");
            let frame = self_cap::<cap_type::Granule>(tmp);
            let (vspace, va) = (self.vspace, self.ram_base + gpa);
            map_frame(&mut self.ctx(alloc), vspace, frame, va, CapRights::read_write(), VmAttributes::DEFAULT);
            self.ram_frame(gpa).move_(&abs(frame)).expect("move frame back");
        }
        alloc.slots.free(tmp);
        true
    }

    /// Fill shared block `b` with read-only copies of the kernel's frames
    /// for it, mapped in the direct map.  It has no Untyped: nothing of it
    /// is the guest's.  False, with nothing filled, if there is no memory
    /// for its level-2 CNode.
    fn share_block(&mut self, alloc: &mut Alloc, kernel: &Kernel, b: usize) -> bool {
        let Some(l2) = try_cnode(&mut self.arena, alloc, abi::RAM_L2_BITS) else {
            return false;
        };
        self.ram_l1[b >> abi::RAM_L2_BITS]
            .absolute_cptr_from_bits_with_depth((b & ((1 << abi::RAM_L2_BITS) - 1)) as u64, abi::RAM_L2_BITS)
            .copy(&abs(l2), CapRights::all())
            .expect("level-2 RAM CNode");
        self.filled[b / 64] |= 1 << (b % 64);
        let tmp = alloc.slots.alloc();
        for i in 0..BLOCK_FRAMES {
            let gpa = b * BLOCK + i * PAGE;
            kernel.copy_frame(gpa, tmp);
            let frame = self_cap::<cap_type::Granule>(tmp);
            let (vspace, va) = (self.vspace, self.ram_base + gpa);
            map_frame(&mut self.ctx(alloc), vspace, frame, va, CapRights::read_only(), VmAttributes::DEFAULT);
            self.ram_frame(gpa).move_(&abs(frame)).expect("move shared frame");
        }
        alloc.slots.free(tmp);
        true
    }

    /// Make guest RAM [gpa, gpa + len) host frames, to load an image into
    /// it before the guest runs.  Shared blocks are read-only: nothing is
    /// loaded into them.
    fn prepare_ram(&mut self, alloc: &mut Alloc, gpa: usize, len: usize) -> bool {
        if !self.valid_gpa(gpa, len) || self.state != State::Created || self.boot_blocks != 0 {
            return false;
        }
        if len != 0 {
            let blocks = gpa / BLOCK..=(gpa + len - 1) / BLOCK;
            if blocks.clone().any(|b| self.is_shared(b)) {
                return false;
            }
            for b in blocks {
                if !self.block_frames(alloc, b) {
                    return false;
                }
            }
        }
        true
    }

    /// Copy `data` into guest RAM at `gpa` (before boot).
    pub fn write_ram(&mut self, alloc: &mut Alloc, win: &mut Window, gpa: usize, data: &[u8]) -> bool {
        self.load_ram(alloc, win, gpa, data.as_ptr(), data.len())
    }

    /// Copy `len` bytes from `from` (memory of vmmgr) into guest
    /// RAM at `gpa` (before boot), and record the range as loaded.
    pub fn load_ram(&mut self, alloc: &mut Alloc, win: &mut Window, gpa: usize, from: *const u8, len: usize) -> bool {
        if self.hvm.is_some() {
            return crate::hvm::load_ram(self, alloc, gpa, from, len);
        }
        if !self.copy_ram(alloc, win, gpa, from, len) {
            return false;
        }
        if len != 0 {
            self.loaded.add(gpa, len);
        }
        true
    }

    /// `load_ram` without the record, for the kernel image (`boot`): it
    /// is the host's, always within what the launch digest covers, and
    /// written again by a start made again, so it is not among what was
    /// loaded into the guest.
    fn copy_ram(&mut self, alloc: &mut Alloc, win: &mut Window, gpa: usize, from: *const u8, len: usize) -> bool {
        if !self.prepare_ram(alloc, gpa, len) {
            return false;
        }
        let mut off = 0;
        while off < len {
            let d = gpa + off;
            let dp = d & !(PAGE - 1);
            let n = (PAGE - (d - dp)).min(len - off);
            win.with_frame(&self.ram_frame(dp), |to| unsafe {
                ptr::copy_nonoverlapping(from.add(off), to.add(d - dp), n);
            });
            off += n;
        }
        true
    }

    /// dom0's control data area (VM_LOAD source) as mapped in vmmgr.  It
    /// belongs to the host: vmmgr never reads a guest's RAM.
    pub fn ctl_data(&self) -> Option<*const u8> {
        self.ctl_data.then_some(proto::CTL_DATA_VA as *const u8)
    }

    /// Add a device: a shared page mapped in the guest at its device area
    /// and a kick capability (badged notification of l4h-vmm).  Its
    /// allocations panic: the caller reserves DEVICE_BYTES first.
    pub fn add_device(&mut self, alloc: &mut Alloc, kind: DevKind) -> Option<usize> {
        let d = self.devices.len();
        if d >= self.max_devices() || self.state != State::Created {
            return None;
        }
        if self.hvm.is_some() {
            return crate::hvm::add_device(self, alloc, kind);
        }
        let page = self.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        let kick = match kind {
            // Control requests go to vmmgr itself, not through the VMM.
            DevKind::Ctl => Kick::Ctl,
            DevKind::Mem => Kick::Mem,
            _ => Kick::Device,
        };
        self.add_device_with(alloc, kind, page, kick)
    }

    /// The devices it can have, its console included: an HVM guest's are
    /// PCI functions of one bus (console and l4h_host::hvm::MAX_DEVICES).
    pub fn max_devices(&self) -> usize {
        if self.hvm.is_some() { l4h_host::hvm::MAX_DEVICES + 1 } else { MAX_GUEST_DEVICES }
    }

    /// Add a device with shared page `page`, which the guest kicks with
    /// `kick`.
    pub fn add_device_with(&mut self, alloc: &mut Alloc, kind: DevKind, page: cap::Granule, kick: Kick) -> Option<usize> {
        let d = self.devices.len();
        if d >= MAX_GUEST_DEVICES || self.state != State::Created {
            return None;
        }
        let vspace = self.vspace;
        let mut ctx = self.ctx(alloc);
        // The guest maps a copy; the original is kept for l4h-vmm.
        let copy = ctx.alloc.slots.alloc();
        abs(self_cap::<cap_type::Null>(copy)).copy(&abs(page), CapRights::all()).expect("device page copy");
        map_frame(&mut ctx, vspace, self_cap::<cap_type::Granule>(copy), abi::dev_area_va(d) as usize, CapRights::read_write(), VmAttributes::DEFAULT);
        let kick_slot = self.dev_cn.absolute_cptr_from_bits_with_depth(d as u64, abi::ROOT_CNODE_BITS);
        match kick {
            // Control requests go to vmmgr itself, not through the VMM.
            Kick::Ctl => mint_edge(&kick_slot, &wiring::GUEST_CTL, 0, &Obj::claim(p::Vmmgr, o::Notification, abs(crate::slot::NTFN.cap()))),
            Kick::Mem => mint_edge(&kick_slot, &wiring::GUEST_VMM_MEM, 0, &self.vmm_ntfn_obj()),
            Kick::Device => mint_edge(&kick_slot, &wiring::GUEST_VMM_KICK, 0, &self.vmm_ntfn_obj()),
            Kick::Attest(n) => l4h_task::edge::pass(&kick_slot, &wiring::GUEST_TRUSTD, &abs(n)),
        }
        .expect("device kick cap");
        // Console and control pages are also used by vmmgr itself.
        let self_va = match kind {
            DevKind::Ctl => Some(self_guest_va(self.id)),
            DevKind::Console => Some(self_guest_va(self.id) + PAGE),
            DevKind::Virtio(_) | DevKind::Attest | DevKind::Mem | DevKind::Usb(_) => None,
        };
        if let Some(va) = self_va {
            self.map_in_self(alloc, page, va);
        }
        if kind == DevKind::Ctl {
            // The data area for VM_LOAD: host frames that root made, mapped
            // in vmmgr and root and in every dom0.
            let frames = self_cap::<cap_type::CNode>(proto::SLOT_CTL_DATA as Slot);
            for i in 0..proto::CTL_DATA_PAGES {
                let copy = alloc.slots.alloc();
                abs(self_cap::<cap_type::Null>(copy))
                    .copy(&frames.absolute_cptr_from_bits_with_depth(i as u64, proto::CTL_DATA_RADIX), CapRights::all())
                    .expect("ctl data copy");
                let vspace = self.vspace;
                let va = abi::CTL_DATA_VA as usize + i * PAGE;
                map_frame(&mut self.ctx(alloc), vspace, self_cap::<cap_type::Granule>(copy), va, CapRights::read_write(), VmAttributes::DEFAULT);
            }
            self.ctl_data = true;
        }
        self.devices.must_push(GuestDev { kind, page });
        Some(d)
    }

    /// Add USB controller `n`: its queue area (frames in `frames`, radix
    /// USB_QUEUE_RADIX) at abi::usb::area_va(n), the pages usbd writes
    /// read-only, and usbd's kick.  The caller reserves USB_BYTES first.
    pub fn add_usb(&mut self, alloc: &mut Alloc, n: usize, frames: cap::CNode, kick: cap::Notification) -> Option<usize> {
        let d = self.devices.len();
        if d >= MAX_GUEST_DEVICES || self.state != State::Created || n != self.usbs {
            return None;
        }
        let vspace = self.vspace;
        let mut first = None;
        for p in 0..abi::usb::AREA_PAGES {
            // Page 0 (usbd's info) and the CQ and EQ are usbd's to write.
            let rw = matches!(p, 1..=67);
            let rights = if rw { CapRights::read_write() } else { CapRights::read_only() };
            let mut ctx = self.ctx(alloc);
            let copy = ctx.alloc.slots.alloc();
            abs(self_cap::<cap_type::Null>(copy))
                .copy(&frames.absolute_cptr_from_bits_with_depth(p as u64, proto::USB_QUEUE_RADIX), CapRights::all())
                .expect("USB queue frame copy");
            map_frame(&mut ctx, vspace, self_cap::<cap_type::Granule>(copy), abi::usb::area_va(n) as usize + p * PAGE,
                rights, VmAttributes::DEFAULT);
            first.get_or_insert(self_cap::<cap_type::Granule>(copy));
        }
        let kick_slot = self.dev_cn.absolute_cptr_from_bits_with_depth(d as u64, abi::ROOT_CNODE_BITS);
        // usbd's kick, which root minted: the guest rings it.
        l4h_task::edge::pass(&kick_slot, &wiring::GUEST_USBD_KICK, &abs(kick)).expect("USB kick cap");
        self.devices.must_push(GuestDev { kind: DevKind::Usb(n as u8), page: first? });
        self.usbs += 1;
        Some(d)
    }

    /// Map (a copy of) one of our frames into vmmgr.  The paging
    /// structures are global: the region is reused by later guests.
    pub(crate) fn map_in_self(&mut self, alloc: &mut Alloc, frame: cap::Granule, va: usize) {
        self.map_abs_in_self(alloc, &abs(frame), va);
    }

    /// map_in_self for a frame in any CNode.
    pub(crate) fn map_abs_in_self(&mut self, alloc: &mut Alloc, frame: &sel4::AbsoluteCPtr, va: usize) {
        let copy = alloc.slots.alloc();
        abs(self_cap::<cap_type::Null>(copy)).copy(frame, CapRights::all()).expect("vmmgr map copy");
        alloc.global(|alloc| {
            map_frame(&mut ObjCtx::global(alloc), slot::VSPACE.cap(), self_cap::<cap_type::Granule>(copy), va, CapRights::read_write(), VmAttributes::DEFAULT);
        });
    }

    pub fn ctl_page(&self) -> Option<*mut u8> {
        self.devices.iter().any(|d| d.kind == DevKind::Ctl).then(|| self_guest_va(self.id) as *mut u8)
    }

    pub fn console_page(&self) -> *mut abi::ConsolePage {
        (self_guest_va(self.id) + PAGE) as *mut abi::ConsolePage
    }

    /// Raise event line `ev` on vCPU 0, as l4h-vmm does for devices.
    pub fn raise_event(&self, alloc: &mut Alloc, ev: u32) {
        let page = self.event_page(0);
        unsafe {
            let w = core::ptr::addr_of_mut!((*page).pending[(ev / 64) as usize]) as *const core::sync::atomic::AtomicU64;
            (*w).fetch_or(1 << (ev % 64), core::sync::atomic::Ordering::SeqCst);
        }
        let s = alloc.slots.alloc();
        let badged = self_cap::<cap_type::Notification>(s);
        mint_edge(&abs(badged), &wiring::VMMGR_VCPU, 0, &self.vcpu_obj(0)).expect("event cap");
        badged.signal();
        abs(badged).delete().expect("delete event cap");
        alloc.slots.free(s);
    }

    /// Signal the guest's l4h-vmm on `e`.
    pub fn signal_vmm(&self, alloc: &mut Alloc, e: &E<p::Vmmgr, p::Vmm, o::Notification>) {
        let s = alloc.slots.alloc();
        let badged = self_cap::<cap_type::Notification>(s);
        mint_edge(&abs(badged), e, 0, &self.vmm_ntfn_obj()).expect("VMM signal cap");
        badged.signal();
        abs(badged).delete().expect("delete VMM signal cap");
        alloc.slots.free(s);
    }

    /// Event page of vCPU `v`, as mapped in vmmgr.
    pub fn event_page(&self, v: usize) -> *mut abi::EventPage {
        (self_guest_va(self.id) + GUEST_EVENTS_OFF + v * PAGE) as *mut abi::EventPage
    }

    pub fn console_ring(&self) -> *const host::ConsoleRing {
        (self_guest_va(self.id) + GUEST_RING_OFF) as *const host::ConsoleRing
    }

    /// Host memory and slots filling these blocks with frames can
    /// need. Already filled blocks take nothing; page directories and a
    /// PDPT are counted conservatively even if they are already present.
    fn block_frames_cost(&self, blocks: core::ops::Range<usize>) -> (usize, usize) {
        let n = blocks.clone().filter(|&b| !self.is_filled(b)).count();
        if n == 0 {
            return (0, 0);
        }
        let dirs = blocks.end.div_ceil(512) - blocks.start / 512 + 1;
        (n * BLOCK_FRAMES_BYTES + dirs * PAGE, n * BLOCK_FRAMES_SLOTS + dirs)
    }

    /// What loading [gpa, gpa + len) costs before any block is filled.
    /// None for a range or state that load_ram refuses.
    pub fn load_cost(&self, gpa: usize, len: usize) -> Option<(usize, usize)> {
        if self.hvm.is_some() {
            return crate::hvm::load_cost(self, gpa, len);
        }
        if !self.valid_gpa(gpa, len) || self.state != State::Created || self.boot_blocks != 0 {
            return None;
        }
        if len == 0 {
            return Some((0, 0));
        }
        let blocks = gpa / BLOCK..(gpa + len).div_ceil(BLOCK);
        if blocks.clone().any(|b| self.is_shared(b)) {
            return None;
        }
        Some(self.block_frames_cost(blocks))
    }

    /// The boot blocks for an image ending at `kernel_end` and `initrd`: a
    /// prefix of RAM up to the image (and anything else loaded), plus
    /// slack.  None if the guest would have no block of its own left for
    /// seL4 objects.
    fn boot_prefix(&self, kernel_end: usize, initrd: (usize, usize)) -> Option<usize> {
        // An empty initrd has no end: its address must not grow the prefix.
        let image_end = if initrd.1 != 0 { kernel_end.max(initrd.0.checked_add(initrd.1)?) } else { kernel_end };
        let loaded = (0..self.nr_blocks).rev().find(|&b| self.is_filled(b)).map_or(0, |b| b + 1);
        let boot = image_end.div_ceil(BLOCK).max(loaded) + BOOT_SLACK;
        (boot < self.nr_blocks).then_some(boot)
    }

    /// What booting with `kernel_end` and `initrd` costs the host, in bytes
    /// and slots: filling the boot blocks that have no frames yet,
    /// and a page directory for every GiB of them.  dom0 chooses the
    /// prefix, which can be most of the guest's RAM, so it is checked
    /// before booting (and the bytes reserved, `reserve`) rather than
    /// covered by the guest's arena estimate.
    pub fn boot_cost(&self, kernel_end: usize, initrd: (usize, usize)) -> Option<(usize, usize)> {
        let boot = self.boot_prefix(kernel_end, initrd)?;
        Some(self.block_frames_cost(0..boot))
    }

    /// Grow the guest's arena to hold `bytes` more objects.
    pub fn reserve(&mut self, alloc: &mut Alloc, bytes: usize) -> bool {
        self.arena.reserve(alloc, bytes)
    }

    /// Host memory spawning its l4h-vmm takes (Vmmgr::spawn_vmm), to
    /// reserve first: the VMM itself and its mappings of the backends.
    pub fn start_bytes(&self) -> usize {
        if self.hvm.is_some() {
            return crate::hvm::start_bytes(self);
        }
        let maps: usize = self.backends.iter().map(|(_, b)| b.map_bytes()).sum();
        vmm::start_bytes(self.pool.size, self.vcpus.len(), self.devices.len()) + maps
    }

    /// What `write_boot_info` requires of the boot parameters and of what
    /// was loaded, all that does not depend on host memory or memd: the
    /// boot blocks, or None.  `boot` checks it before it writes the
    /// kernel, so that a start refused for its parameters leaves the guest
    /// as it was.
    fn boot_plan(&self, entry: u64, kernel_end: usize, initrd: (usize, usize)) -> Option<usize> {
        let ram = self.ram_size();
        let entry_gpa = (entry as usize).wrapping_sub(self.ram_base);
        if kernel_end > ram || kernel_end % PAGE != 0 || entry_gpa >= kernel_end || !self.valid_gpa(initrd.0, initrd.1) {
            return None;
        }
        if self.boot_blocks != 0 {
            return None;
        }
        // Everything loaded must be measured: the kernel image or the
        // initramfs.
        let within = |(gpa, len): (usize, usize), (lo, n): (usize, usize)| gpa >= lo && gpa + len <= lo + n;
        if !self.loaded.iter().all(|r| within(r, (0, kernel_end)) || within(r, initrd)) {
            return None;
        }
        let boot = self.boot_prefix(kernel_end, initrd)?;
        // memd gives its blocks from the first after the boot blocks on, at
        // their guest index: past the shared blocks, which are all in the
        // image.
        (self.shared_below(boot) == self.shared.count_ones() as usize).then_some(boot)
    }

    /// Write the boot info and give the guest its RAM: the boot blocks
    /// (image, initrd and BOOT_SLACK more) as host frames, the others as
    /// Untyped copies.  Validates the boot parameters.
    pub fn write_boot_info(
        &mut self,
        alloc: &mut Alloc,
        win: &mut Window,
        host_info: &HostInfo,
        entry: u64,
        kernel_end: usize,
        initrd: (usize, usize),
        cmdline: &[u8],
    ) -> bool {
        let Some(boot) = self.boot_plan(entry, kernel_end, initrd) else {
            return false;
        };
        // What can still fail is memd's: blocks filled by then stay
        // filled, and are boot blocks of a later attempt.
        if !(0..boot).all(|b| self.block_frames(alloc, b)) {
            return false;
        }
        let shared = self.shared_below(boot);
        if !memd::guest_give(alloc, self.id, boot - shared, shared) {
            return false;
        }
        self.boot_blocks = boot;
        BOOTINFO.with(|bi| {
            *bi = core::mem::MaybeUninit::zeroed();
            self.fill_boot_info(unsafe { bi.assume_init_mut() }, win, host_info, entry, kernel_end, initrd, cmdline);
        });
        self.entry = entry;
        true
    }

    fn fill_boot_info(
        &mut self,
        bi: &mut abi::BootInfo,
        win: &mut Window,
        host_info: &HostInfo,
        entry: u64,
        kernel_end: usize,
        initrd: (usize, usize),
        cmdline: &[u8],
    ) {
        let ram = self.ram_size();
        bi.magic = abi::BOOTINFO_MAGIC;
        bi.abi_version = abi::ABI_VERSION;
        bi.guest_id = self.id as u64;
        bi.ram_base_va = self.ram_base as u64;
        bi.ram_size = ram as u64;
        bi.kernel_end_gpa = kernel_end as u64;
        if initrd.1 != 0 {
            bi.initrd_gpa = initrd.0 as u64;
            bi.initrd_size = initrd.1 as u64;
        }
        bi.nr_vcpus = self.vcpus.len() as u64;
        bi.tsc_hz = host_info.tsc_hz;
        bi.cpu_id = host_info.cpu_id;
        bi.nr_blocks = self.nr_blocks as u64;
        bi.boot_blocks = self.boot_blocks as u64;
        bi.nr_vspaces = self.vspaces.len() as u64;
        bi.nr_ept_roots = self.nr_ept_roots as u64;
        bi.arm_virt = host_info.arm_virt;
        if !host_info.has_gicv_frames {
            bi.arm_virt.gicv_size = 0;
        }
        bi.provider_va = abi::PROVIDER_VA;
        bi.provider_size = crate::provider::IMAGE.len() as u64;
        if self.sdk_size != 0 {
            bi.sdk_va = abi::SDK_VA;
            bi.sdk_size = self.sdk_size as u64;
        }

        bi.flags = if self.dom0 { abi::BOOT_DOM0 } else { 0 } | abi::BOOT_TOPOLOGY
            | if self.high_vspace { abi::BOOT_HIGH_VSPACE } else { 0 };
        for (v, vcpu) in self.vcpus.iter().enumerate() {
            bi.vcpu_core[v] = vcpu.vcore as u8;
        }
        bi.io_pool_gpa = self.pool.gpa as u64;
        bi.io_pool_size = self.pool.size as u64;
        bi.hp_gpa = self.hp_gpa as u64;
        bi.hp_count = self.hp_count as u64;
        bi.nr_devices = self.devices.len() as u64;
        for (d, dev) in self.devices.iter().enumerate() {
            let (ty, virtio_id) = match dev.kind {
                DevKind::Console => (abi::DEV_CONSOLE, 0),
                DevKind::Ctl => (abi::DEV_CTL, 0),
                DevKind::Virtio(id) => (abi::DEV_VIRTIO, id),
                DevKind::Attest => (abi::DEV_ATTEST, 0),
                DevKind::Mem => (abi::DEV_MEM, 0),
                DevKind::Usb(_) => (abi::DEV_USB, 0),
            };
            let (page_va, page_size) = match dev.kind {
                DevKind::Usb(n) => (abi::usb::area_va(n as usize), (abi::usb::AREA_PAGES * PAGE) as u64),
                _ => (abi::dev_area_va(d), PAGE as u64),
            };
            let (data_va, data_size) = match dev.kind {
                DevKind::Ctl => (abi::CTL_DATA_VA, abi::CTL_LOAD_MAX),
                _ => (0, 0),
            };
            bi.devices[d] = abi::DevDesc {
                ty,
                virtio_id,
                page_va,
                page_size,
                event: dev_event(d),
                kick_slot: d as u32,
                data_va,
                data_size,
            };
        }
        let n = cmdline.iter().position(|&c| c == 0).unwrap_or(cmdline.len()).min(abi::CMDLINE_SIZE - 1);
        bi.cmdline[..n].copy_from_slice(&cmdline[..n]);
        if self.attest {
            self.launch = Some(self.measure(win, entry, kernel_end, initrd, &cmdline[..n]));
        }

        let bi_bytes = unsafe {
            core::slice::from_raw_parts(bi as *const abi::BootInfo as *const u8, core::mem::size_of::<abi::BootInfo>())
        };
        for (p, frame) in self.bootinfo.iter().enumerate() {
            let lo = (p * PAGE).min(bi_bytes.len());
            let hi = ((p + 1) * PAGE).min(bi_bytes.len());
            let chunk = &bi_bytes[lo..hi];
            win.with_frame(&abs(*frame), |dst| unsafe {
                ptr::write_bytes(dst, 0, PAGE);
                ptr::copy_nonoverlapping(chunk.as_ptr(), dst, chunk.len());
            });
        }
    }

    /// The launch digest (DESIGN.md §10.2): SHA-256 over the image as it is
    /// in guest RAM, the boot parameters that locate it, and the command
    /// line.  The initrd's address is among them: with kernel_end it fixes
    /// boot_plan's blocks, which dom0 could otherwise change (moving the
    /// initrd up) without changing the digest.
    fn measure(&self, win: &mut Window, entry: u64, kernel_end: usize, initrd: (usize, usize), cmdline: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"l4h-launch-v2");
        h.update((self.ram_base as u64).to_le_bytes());
        h.update(entry.to_le_bytes());
        h.update((kernel_end as u64).to_le_bytes());
        let mut range = |h: &mut Sha256, gpa: usize, len: usize| {
            let mut at = gpa;
            while at < gpa + len {
                let page = at & !(PAGE - 1);
                let n = (page + PAGE).min(gpa + len) - at;
                win.with_frame(&self.ram_frame(page), |p| h.update(unsafe { core::slice::from_raw_parts(p.add(at - page), n) }));
                at += n;
            }
        };
        range(&mut h, 0, kernel_end);
        let initrd_gpa = if initrd.1 != 0 { initrd.0 as u64 } else { 0 };
        h.update(initrd_gpa.to_le_bytes());
        h.update((initrd.1 as u64).to_le_bytes());
        range(&mut h, initrd.0, initrd.1);
        h.update((cmdline.len() as u64).to_le_bytes());
        h.update(cmdline);
        h.finalize().into()
    }

    /// Drop the cores none of its vCPUs is on from the TLB bitmaps of its
    /// VSpaces, the kernel's and its processes', after the balancer moved
    /// a vCPU (vspace::flush_tlb_bitmap).  A VSpace's threads run only on
    /// the cores of the guest's vCPUs, so its bitmap holds those cores and
    /// no others.  Processes moving between the guest's vCPUs are left to
    /// it: their VSpaces may still name the cores of other vCPUs.
    pub fn flush_tlb_bitmaps(&self) {
        // An HVM guest's vCPU threads run in its l4h-hvm's VSpace; seL4
        // tracks the cores of its EPT itself.
        if self.hvm.is_some() {
            if let Some(v) = &self.vmm {
                crate::vspace::flush_tlb_bitmap(v.vspace);
            }
            return;
        }
        crate::vspace::flush_tlb_bitmap(self.vspace);
        for &vs in &self.vspaces {
            crate::vspace::flush_tlb_bitmap(vs);
        }
    }

    /// Start vCPU 0 at the kernel entry point.
    pub fn start(&mut self) {
        // An l4h-hvm starts its vCPU threads itself, once this is answered.
        if self.hvm.is_some() {
            self.state = State::Running;
            info!("l4h-vmmgr: guest {} '{}' started (HVM)", self.id, self.name);
            return;
        }
        let mut regs = sel4::UserContext::default();
        *regs.pc_mut() = self.entry;
        *regs.c_param_mut(0) = abi::BOOTINFO_VA;
        self.vcpus[0].ktcb.tcb_write_all_registers(true, &mut regs).expect("start vCPU 0");
        self.state = State::Running;
        info!("l4h-vmmgr: guest {} '{}' started", self.id, self.name);
    }

    /// Stop all threads of the guest and its VMM, for good: a stopped
    /// guest is only destroyed.  The guest needs its kTCBs and SC_Us with
    /// every right (it starts its other vCPUs with WriteRegisters, arms
    /// their timers, binds SC_U to its tasks), and a TCB capability has no
    /// rights to take away, so suspending the kTCBs is not enough: a thread
    /// of the guest's still running on an SC_U could resume them, or bind
    /// that SC_U again.  First every capability the guest has of them goes
    /// (copies of ours, which revoking ours deletes; it can make no SC of
    /// its own), so nothing of it can touch them any more; then the kTCBs
    /// stop and every SC lets go of whatever thread, notification or call
    /// chain it was bound to, so none of the guest's threads runs.
    pub fn stop(&mut self) {
        for v in &self.vcpus {
            let _ = abs(v.ktcb).revoke();
            if let Some(sc_u) = v.sc_u {
                let _ = abs(sc_u).revoke();
            }
        }
        // An l4h-hvm's threads hold each other's TCBs (its own, and its
        // vCPU threads'): none may resume another once stopped.
        if let (Some(v), true) = (&self.vmm, self.hvm.is_some()) {
            let _ = abs(v.tcb).revoke();
        }
        for v in &self.vcpus {
            let _ = v.ktcb.tcb_suspend();
            let _ = v.sc_k.unbind();
            if let Some(sc_u) = v.sc_u {
                let _ = sc_u.unbind();
            }
        }
        if let Some(v) = &self.vmm {
            let _ = v.tcb.tcb_suspend();
        }
        self.state = State::Stopped;
    }

    /// Destroy the guest and return all its memory and slots, then have
    /// root drain its devices and take back what it made for it.  Guest
    /// RAM is never a DMA target, so it is reused at once; root keeps the
    /// I/O pool out of use for good if a disk could not be stopped.
    pub fn destroy(mut self, alloc: &mut Alloc) {
        self.stop();
        crate::ctl_failure::remove(self.id);
        // The arena first: it holds the VSpace roots, and once they are
        // gone, deleting the guest's frames (and the pool's, which root
        // revokes) unmaps nothing.  The other way round, every frame is
        // unmapped (and the TLBs of every core flushed) one by one, which
        // made destroy five times slower.
        alloc.reclaim(self.arena);
        // Then guest RAM: memd's revocation deletes all that was made of
        // it, the guest's objects and vmmgr's frames of boot blocks.
        memd::guest_destroy(alloc, self.id);
        // Capabilities that do not derive from the arena (badged endpoints,
        // copies of root's frames) are left in their slots.
        alloc.slots.free_owned(self.id);
        root::guest_del(self.id);
    }
}

/// What creating a guest of `cfg` takes, checked and computed before
/// anything is made (`create`, and vmmgr's `can_afford` before it).
pub struct Plan {
    /// The guest's own blocks, and the kernel's shared blocks it gets.
    pub owned: usize,
    pub shared: u64,
    pub nr_blocks: usize,
    pub pool_gpa: usize,
    pub hp_gpa: usize,
    pub hp_count: usize,
    /// Bytes of its arena at creation.
    pub estimate: usize,
    /// vmmgr's slots of its objects at creation, at most.
    pub slots: usize,
}

/// The Plan of a guest of `cfg`, or None if the control API asked for one
/// that cannot be.
pub fn plan(cfg: &GuestConfig, host_info: &HostInfo, kernel: &Kernel) -> Option<Plan> {
    // Every value comes from the control API: check before computing.
    if cfg.vcpus < 1 || cfg.vcpus > abi::MAX_VCPUS || cfg.ram < RAM_MIN || cfg.ram > RAM_MAX {
        return None;
    }
    // Each vCPU may run a thread of another process at once, each pinning
    // a VSpace: fewer than that and the guest's kernel cannot go on.
    if cfg.vspaces > MAX_VSPACES || cfg.vspaces < cfg.vcpus {
        return None;
    }
    if cfg.ram_base % PAGE != 0 || cfg.ram_base != kernel.ram_base {
        return None;
    }
    if !cfg.io_pool.is_power_of_two() || cfg.io_pool < IO_POOL_MIN || cfg.io_pool > IO_POOL_MAX {
        return None;
    }
    let ram_base = cfg.ram_base;
    // The guest's own blocks, and the kernel's shared blocks on top, of
    // those that fall within them (all, unless RAM is too small for the
    // image to boot).
    let owned = cfg.ram.next_multiple_of(BLOCK) / BLOCK;
    let mut shared = kernel.shared;
    loop {
        let n = owned + shared.count_ones() as usize;
        let within = shared & 1u64.checked_shl(n as u32).map_or(u64::MAX, |m| m - 1);
        if within == shared {
            break;
        }
        shared = within;
    }
    let nr_blocks = owned + shared.count_ones() as usize;
    if nr_blocks > abi::MAX_BLOCKS {
        return None;
    }
    let ram = nr_blocks * BLOCK;
    // The I/O pool follows RAM in guest-physical space and in the direct map.
    let pool_gpa = ram.next_multiple_of(IO_POOL_ALIGN);
    if ram_base == 0 || ram_base.checked_add(pool_gpa + cfg.io_pool).is_none_or(|end| end as u64 > abi::SPECIAL_BASE) {
        return None;
    }
    // The hotplug region fills guest-physical space above the pool.
    let hp_gpa = (pool_gpa + cfg.io_pool).next_multiple_of(abi::HP_SIZE);
    let hp_count = (abi::GPA_END.saturating_sub(hp_gpa) / abi::HP_SIZE).min(abi::HP_MAX);
    if ram_base.checked_add(hp_gpa + hp_count * abi::HP_SIZE).is_none_or(|end| end as u64 > abi::SPECIAL_BASE) {
        return None;
    }

    // Host-side objects for this guest (its arena grows if this is too
    // little): CNodes, the RAM CNodes of the boot blocks and the paging
    // structures mapping them, vCPU objects, the VSpace pool, the I/O
    // pool's mapping CNode, boot info, its l4h-vmm.  The pool itself is
    // root's.  Guest
    // RAM other than the boot blocks costs the host nothing but the
    // block's own memory and a slot: the guest makes its own RAM CNodes,
    // page tables and objects from it.
    let n_l1 = nr_blocks.div_ceil(1 << abi::RAM_L2_BITS);
    let pool_pages = cfg.io_pool / PAGE;
    let estimate = (32 << abi::ROOT_CNODE_BITS) * 4
        + n_l1 * (32 << abi::RAM_L2_BITS)
        + (16 + shared.count_ones() as usize) * ((32 << abi::RAM_L2_BITS) + PAGE)
        + 32 * pool_pages
        + (cfg.io_pool / 512 + 2 * PAGE)
        + cfg.vcpus * (16 << 10)
        + cfg.vspaces * PAGE
        + high_vspace_bytes()
        + kvm_bytes(host_info)
        + abi::BOOTINFO_SIZE as usize
        + crate::provider::IMAGE.len().next_multiple_of(PAGE) + 3 * PAGE
        + if cfg.dom0 { abi::CTL_LOAD_MAX as usize } else { 0 }
        + vmm::arena_bytes(cfg.io_pool, cfg.vcpus, MAX_GUEST_DEVICES);
    // A slot each: the CNodes, VSpaces and EPT roots, the vCPUs' objects,
    // the boot info and provider frames, and page tables.
    let slots = 64 + n_l1 + cfg.vspaces + HIGH_VSPACES + abi::MAX_EPT_ROOTS + abi::GICV_PAGES + cfg.vcpus * 16
        + (abi::BOOTINFO_SIZE as usize + crate::provider::IMAGE.len()).div_ceil(PAGE)
        + (pool_pages + nr_blocks.min(64) * BLOCK_FRAMES).div_ceil(512) + 3 * 16;
    Some(Plan { owned, shared, nr_blocks, pool_gpa, hp_gpa, hp_count, estimate, slots })
}

/// Host memory for the guest's ArmHighVSpace, if it gets one.
const fn high_vspace_bytes() -> usize {
    #[cfg(all(target_arch = "aarch64", l4h_arm_high_vspace))]
    return 1 << HIGH_VSPACE_BITS;
    #[cfg(not(all(target_arch = "aarch64", l4h_arm_high_vspace)))]
    return 0;
}

/// Host memory for the guest's KVM: its EPT roots (4 KiB EPT PML4s on
/// x86_64, 8 KiB Stage-2 roots on AArch64), and on a GICv2 host the CNode
/// of the GICV frames.
fn kvm_bytes(host_info: &HostInfo) -> usize {
    if !host_info.vtx {
        return 0;
    }
    #[cfg(target_arch = "aarch64")]
    let bytes = abi::MAX_EPT_ROOTS * (1 << STAGE2_ROOT_BITS)
        + if host_info.has_gicv_frames { 32 << abi::ROOT_CNODE_BITS } else { 0 };
    #[cfg(target_arch = "x86_64")]
    let bytes = abi::MAX_EPT_ROOTS * PAGE;
    bytes
}

/// seL4_ARM_Stage2VSpaceBits: FL4's Stage-2 root, two concatenated 4 KiB
/// tables (and its ASID).
#[cfg(target_arch = "aarch64")]
const STAGE2_ROOT_BITS: usize = 13;

/// Create a guest with no image.  Slots allocated here and in later
/// operations on the guest must be tracked into `Guest::slots` by the
/// caller (see `Alloc::slots`).  On failure, returns the partly built
/// guest (if there is one, for the caller to destroy) and its errno.
#[allow(clippy::result_large_err)]
pub fn create(
    id: usize,
    cfg: &GuestConfig,
    alloc: &mut Alloc,
    asids: &mut AsidPools,
    host_info: &HostInfo,
    kernel: &Kernel,
    cores: &[(usize, usize)],
) -> Result<Guest, (Option<Guest>, Errno)> {
    let Some(Plan { owned, shared, nr_blocks, pool_gpa, hp_gpa, hp_count, estimate, .. }) = plan(cfg, host_info, kernel) else {
        return Err((None, ctl::EINVAL));
    };
    let ram_base = cfg.ram_base;
    let n_l1 = nr_blocks.div_ceil(1 << abi::RAM_L2_BITS);
    let block_radix = (nr_blocks.next_power_of_two().trailing_zeros() as usize).max(1);
    let pool_pages = cfg.io_pool / PAGE;
    // memd makes the block and hotplug CNodes, of a block it may need.
    if alloc.free_bytes() < estimate + (owned + 1) * BLOCK {
        return Err((None, ctl::ENOMEM));
    }
    let mut arena = alloc.arena(estimate).ok_or((None, ctl::ENOMEM))?;

    // Guest root CNode.
    let cnode_slot = alloc.slots.alloc();
    if arena.retype(alloc, &ObjectBlueprint::CNode { size_bits: abi::ROOT_CNODE_BITS }, 1, Dest::new(crate::slot::CNODE.cap(), cnode_slot)).is_none() {
        // Its slot is the guest's, freed with the others.
        alloc.reclaim(arena);
        return Err((None, ctl::ENOMEM));
    }
    let vspace_slot = arena.object(alloc, PML4_BP);
    let vspace = self_cap::<cap_type::VSpace>(vspace_slot);
    if let Err(e) = asids.try_assign(vspace) {
        alloc.reclaim(arena);
        return Err((None, crate::asid_errno(e)));
    }

    let mut g = Guest::blank(id, cfg.name, arena, self_cap::<cap_type::CNode>(cnode_slot), vspace, ram_base, shared, pool_gpa, cfg.dom0, hp_gpa, hp_count);

    let Some(cnodes) = vmm::Cnodes::new(&mut g.arena, alloc, cfg.io_pool) else {
        return Err((Some(g), ctl::ENOMEM));
    };
    g.vmm_cnodes = Some(cnodes);
    // The CNode of the I/O pool's mappings, as large as the VMM's pool
    // CNode (2 MiB for a 256 MiB pool): made now, while memd still has the
    // blocks that guest_create below takes for RAM.
    let pool_radix = cfg.io_pool.trailing_zeros() as usize - 12;
    let Some(keep) = try_cnode(&mut g.arena, alloc, pool_radix) else {
        return Err((Some(g), ctl::ENOMEM));
    };

    let guard34 = CNodeCapData::new(0, abi::ROOT_GUARD_BITS);
    let guard6 = CNodeCapData::new(0, abi::L2_INDEX_BITS - abi::ROOT_CNODE_BITS);
    let Some(meta) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
        return Err((Some(g), ctl::ENOMEM));
    };
    l4h_task::edge::mint_cnode(&meta.absolute_cptr_from_bits_with_depth(0, abi::ROOT_CNODE_BITS), slot::CNODE.cap(), g.cnode, guard34)
        .expect("meta CNode");
    g.give_cnode(abi::SLOT_META, meta, guard6.clone());
    g.give(abi::SLOT_VSPACE, g.vspace, CapRights::all());

    // ---- RAM: 2 MiB blocks, each an Untyped from any free 2 MiB of host
    // memory (physically contiguous within the block only).  Nothing is
    // retyped yet: the image is loaded into blocks that become host
    // frames (boot blocks), and the guest gets the others as Untypeds.
    // The shared blocks of the image are filled now.
    // Level-1 RAM CNodes (one per GiB, resolving 9 bits) for the guest's
    // level-2 RAM CNodes.
    let guard0 = CNodeCapData::new(0, 0);
    for n in 0..n_l1 {
        let Some(cn) = try_cnode(&mut g.arena, alloc, abi::RAM_L2_BITS) else {
            return Err((Some(g), ctl::ENOMEM));
        };
        g.give_cnode(abi::SLOT_RAM_L1_BASE + n, cn, guard0.clone());
        g.ram_l1.must_push(cn);
    }
    // The block CNode for the Untyped copies, and the hotplug CNode: the
    // guest makes a level-2 CNode in slot m before plugging hotplug block
    // m, and memd copies its blocks into it.  memd makes both, so that it
    // never invokes a capability of ours as a CNode.
    let cnodes = [alloc.slots.alloc(), alloc.slots.alloc()];
    if !memd::guest_create(alloc, id, owned, block_radix, hp_count, cnodes) {
        // What memd gave, if anything: its guest_destroy revokes it too.
        for s in cnodes {
            let _ = abs(self_cap::<cap_type::Null>(s)).delete();
            alloc.slots.free(s);
        }
        return Err((Some(g), ctl::ENOMEM));
    }
    let [block_cn, hp_cn] = cnodes.map(|s| self_cap::<cap_type::CNode>(s));
    g.give_cnode(abi::SLOT_BLOCKS, block_cn, CNodeCapData::new(0, abi::L2_INDEX_BITS - block_radix));
    g.give_cnode(abi::SLOT_HP, hp_cn, CNodeCapData::new(0, abi::HP_L1_GUARD));
    g.nr_blocks = nr_blocks;
    for b in 0..nr_blocks.min(64) {
        if g.is_shared(b) && !g.share_block(alloc, kernel, b) {
            return Err((Some(g), ctl::ENOMEM));
        }
    }
    // ---- Hypercall endpoint (served by l4h-vmm).
    g.vmm_ep = g.arena.object_cap::<cap_type::Endpoint>(alloc, ObjectBlueprint::Endpoint);
    // The VMM's endpoint, which we made.
    g.give_edge(&wiring::GUEST_VMM, &Obj::claim(p::Vmm, o::Endpoint, abs(g.vmm_ep)));

    // ---- I/O pool: root's physically contiguous memory, whose frames we
    // map after RAM in the direct map.  The guest gets these mappings
    // only, never a capability to the pool.  And the VMM's notification,
    // which root's backends signal: root's too.
    let new = match root::guest_new(alloc, id, cfg.io_pool, pool_gpa, cfg.dom0) {
        Ok(new) => new,
        Err(_) => return Err((Some(g), ctl::ENOMEM)),
    };
    g.instance = new.instance;
    g.vmm_ntfn = new.vmm_ntfn;
    // The vCPUs' console output rings (in their event pages) are l4h-vmm's.
    g.give_edge(&wiring::GUEST_VMM_CONSOLE, &g.vmm_ntfn_obj());
    g.pool = IoPool { gpa: pool_gpa, size: cfg.io_pool, frames: new.pool_frames, radix: pool_radix };
    let tmp = alloc.slots.alloc();
    for i in 0..pool_pages {
        abs(self_cap::<cap_type::Null>(tmp)).copy(&g.pool.frame(i), CapRights::all()).expect("pool frame copy");
        let frame = self_cap::<cap_type::Granule>(tmp);
        let vspace = g.vspace;
        map_frame(&mut g.ctx(alloc), vspace, frame, ram_base + pool_gpa + i * PAGE, CapRights::read_write(), VmAttributes::DEFAULT);
        keep.absolute_cptr_from_bits_with_depth(i as u64, pool_radix).move_(&abs(frame)).expect("keep pool mapping");
    }
    alloc.slots.free(tmp);


    // ---- VSpace pool for guest processes and device CNode.
    let Some(pool_cn) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
        return Err((Some(g), ctl::ENOMEM));
    };
    for i in 0..cfg.vspaces {
        let vs = g.arena.object_cap::<cap_type::VSpace>(alloc, PML4_BP);
        if let Err(e) = asids.try_assign(vs) {
            return Err((Some(g), crate::asid_errno(e)));
        }
        g.vspaces.must_push(vs);
        pool_cn
            .absolute_cptr_from_bits_with_depth(i as u64, abi::ROOT_CNODE_BITS)
            .copy(&abs(vs), CapRights::all())
            .expect("vspace pool copy");
    }
    g.give_cnode(abi::SLOT_VSPACE_POOL, pool_cn, guard6.clone());

    // ---- FL4 AArch64: the TTBR1 EL0 window its threads may bind
    // (seL4_TCB_SetHighVSpace).  It needs no EL2, so no `vtx`.
    #[cfg(all(target_arch = "aarch64", l4h_arm_high_vspace))]
    {
        let ty = sel4::sys::_object::seL4_ARM_HighVSpaceObject as u64;
        let high = g.arena.object_cap_raw::<cap_type::VSpace>(alloc, ty, HIGH_VSPACE_BITS);
        if let Err(e) = asids.try_assign(high) {
            return Err((Some(g), crate::asid_errno(e)));
        }
        g.give(abi::SLOT_HIGH_VSPACE, high, CapRights::all());
        g.high_vspace = true;
    }

    // ---- EPT roots for the guest's KVM.
    sel4::sel4_cfg_if! {
        if #[sel4_cfg(all(ARCH_X86_64, VTX))] {
            if host_info.vtx {
                let bp: ObjectBlueprint = sel4::ObjectBlueprintSeL4Arch::EPTPML4.into();
                let Some(ept_cn) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
                    return Err((Some(g), ctl::ENOMEM));
                };
                for i in 0..abi::MAX_EPT_ROOTS {
                    let root = g.arena.object_cap::<cap_type::VSpace>(alloc, bp);
                    if let Err(e) = asids.try_assign(root) {
                        return Err((Some(g), crate::asid_errno(e)));
                    }
                    ept_cn
                        .absolute_cptr_from_bits_with_depth(i as u64, abi::ROOT_CNODE_BITS)
                        .copy(&abs(root), CapRights::all())
                        .expect("EPT pool copy");
                }
                g.nr_ept_roots = abi::MAX_EPT_ROOTS;
                g.give_cnode(abi::SLOT_EPT_POOL, ept_cn, guard6.clone());
            }
        }
    }
    // ---- Stage-2 roots for the guest's KVM (FL4 at EL2), and GICv2's
    // virtual CPU interface for its VMs.
    #[cfg(all(target_arch = "aarch64", l4h_arm_virt))]
    if host_info.vtx {
        let Some(ept_cn) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
            return Err((Some(g), ctl::ENOMEM));
        };
        let s2_type = sel4::sys::_object::seL4_ARM_Stage2VSpaceObject as u64;
        for i in 0..abi::MAX_EPT_ROOTS {
            let root = g.arena.object_cap_raw::<cap_type::VSpace>(alloc, s2_type, STAGE2_ROOT_BITS);
            if let Err(e) = asids.try_assign(root) {
                return Err((Some(g), crate::asid_errno(e)));
            }
            ept_cn
                .absolute_cptr_from_bits_with_depth(i as u64, abi::ROOT_CNODE_BITS)
                .copy(&abs(root), CapRights::all())
                .expect("Stage-2 pool copy");
        }
        g.nr_ept_roots = abi::MAX_EPT_ROOTS;
        g.give_cnode(abi::SLOT_EPT_POOL, ept_cn, guard6.clone());
        if host_info.has_gicv_frames {
            let Some(gicv_cn) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
                return Err((Some(g), ctl::ENOMEM));
            };
            for i in 0..abi::GICV_PAGES {
                let frame = cap::Granule::from_bits(proto::SLOT_GICV_FRAMES + i as u64);
                gicv_cn
                    .absolute_cptr_from_bits_with_depth(i as u64, abi::ROOT_CNODE_BITS)
                    .copy(&abs(frame), CapRights::read_write())
                    .expect("GICV frame copy");
            }
            g.give_cnode(abi::SLOT_GICV, gicv_cn, guard6.clone());
        }
    }
    let Some(dev_cn) = try_cnode(&mut g.arena, alloc, abi::ROOT_CNODE_BITS) else {
        return Err((Some(g), ctl::ENOMEM));
    };
    g.dev_cn = dev_cn;
    g.give_cnode(abi::SLOT_DEV_CNODE, g.dev_cn, guard6);

    // ---- vCPUs.
    for (v, &(core, vcore)) in cores.iter().enumerate().take(cfg.vcpus) {
        let mut ctx = ObjCtx::arena(alloc, &mut g.arena);
        let ktcb = ctx.cap::<cap_type::Tcb>(ObjectBlueprint::Tcb);
        let ep = ctx.cap::<cap_type::Endpoint>(ObjectBlueprint::Endpoint);
        let ntfn = ctx.cap::<cap_type::Notification>(ObjectBlueprint::Notification);
        let sc_bits = host::GUEST_SC_BITS;
        let sc_k = ctx.cap::<cap_type::SchedContext>(ObjectBlueprint::SchedContext { size_bits: sc_bits });
        let sc_u = ctx.cap::<cap_type::SchedContext>(ObjectBlueprint::SchedContext { size_bits: sc_bits });
        let ipcbuf = ctx.cap::<cap_type::Granule>(FRAME_BP);
        let event = ctx.cap::<cap_type::Granule>(FRAME_BP);
        let vspace = g.vspace;
        map_frame(&mut ctx, vspace, ipcbuf, abi::vcpu_ipcbuf_va(v) as usize, CapRights::read_write(), VmAttributes::DEFAULT);
        map_frame(&mut ctx, vspace, event, abi::vcpu_event_va(v) as usize, CapRights::read_write(), VmAttributes::DEFAULT);

        let sched_control = host_info.sched_control(core);
        sched_control
            .sched_control_configure_flags(sc_k, crate::sched::guest_timeslice(host_info), crate::sched::guest_timeslice(host_info), 0, 0, 0)
            .expect("configure SC_K");
        sched_control
            .sched_control_configure_flags(sc_u, crate::sched::guest_timeslice(host_info), crate::sched::guest_timeslice(host_info), 0, 0, 0)
            .expect("configure SC_U");

        ktcb.tcb_configure(g.cnode, CNodeCapData::new(0, abi::ROOT_GUARD_BITS), g.vspace, abi::vcpu_ipcbuf_va(v), ipcbuf)
            .expect("kTCB configure");
        let fault_slot = alloc.slots.alloc();
        mint_edge(&abs(self_cap::<cap_type::Null>(fault_slot)), &wiring::GUEST_FAULT, wiring::guest_fault(id, v), &Obj::claim(p::Vmmgr, o::Endpoint, abs(host_info.hyp_ep)))
            .expect("fault ep");
        // Priority P_K, but an MCP of P_U: the guest holds this TCB and
        // uses it as the authority for its user TCBs, which must stay at
        // P_U, below every guest's kernel (DESIGN.md §7.1).  seL4 checks a
        // new priority against the authority's MCP, not the target's own.
        ktcb.tcb_set_sched_params(
            slot::TCB.cap(),
            abi::PRIO_USER,
            abi::PRIO_KERNEL,
            sc_k,
            self_cap::<cap_type::Endpoint>(fault_slot),
        )
        .expect("kTCB sched params");
        ktcb.tcb_bind_notification(ntfn).expect("bind notification");

        let base = abi::slot_vcpu(v);
        g.give(base + abi::VCPU_KTCB, ktcb, CapRights::all());
        g.give(base + abi::VCPU_EP, ep, CapRights::all());
        g.give(base + abi::VCPU_NTFN, ntfn, CapRights::all());
        g.give(base + abi::VCPU_SC_U, sc_u, CapRights::all());
        // The vCPU's notification, which we just made.
        mint_edge(&g.guest_slot(base + abi::VCPU_IPI), &wiring::GUEST_IPI, 0, &Obj::claim(p::Guest, o::Vcpu, abs(ntfn))).expect("vCPU IPI cap");
        g.give(base + abi::VCPU_IPCBUF, ipcbuf, CapRights::read_write());
        g.give(base + abi::VCPU_EVENT, event, CapRights::read_write());
        g.vcpus.must_push(Vcpu { ktcb, ntfn, event, sc_k, sc_u: Some(sc_u), core, vcore, host_cap: 1024, cooldown: 0, usage: 0, k_share: crate::sched::K_SHARE_INIT, kernel_divisor: 0, wall_ticks: 0, run_ticks: 0, steal_ns: 0, consumed: [0; 2] });
    }

    // ---- Event pages in vmmgr too (steal time).
    for v in 0..g.vcpus.len() {
        let ev = g.vcpus[v].event;
        g.map_in_self(alloc, ev, self_guest_va(id) + GUEST_EVENTS_OFF + v * PAGE);
        unsafe { ptr::addr_of_mut!((*g.event_page(v)).host_cap).write_volatile(1024) };
    }

    // ---- Boot info frames (written at boot).
    for p in 0..(abi::BOOTINFO_SIZE as usize / PAGE) {
        let frame = g.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        let vspace = g.vspace;
        map_frame(&mut g.ctx(alloc), vspace, frame, abi::BOOTINFO_VA as usize + p * PAGE, CapRights::read_only(), VmAttributes::DEFAULT);
        g.bootinfo.must_push(frame);
    }

    // ---- Console (input page, output ring) and, for dom0, control.
    g.add_device(alloc, DevKind::Console).unwrap();
    for i in 0..host::CONSOLE_RING_PAGES {
        let f = g.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        let va = self_guest_va(id) + GUEST_RING_OFF + i * PAGE;
        g.map_in_self(alloc, f, va);
        g.console_ring.must_push(f);
    }
    if cfg.dom0 {
        let d = g.add_device(alloc, DevKind::Ctl).unwrap();
        // The failure service cannot allocate a notification after the
        // manager has failed. Keep this cap in the guest's tracked slots.
        let done = self_cap::<cap_type::Notification>(alloc.slots.alloc());
        mint_edge(&abs(done), &wiring::VMMGR_VCPU, 0, &g.vcpu_obj(0)).expect("control failure event");
        unsafe { crate::ctl_failure::register(g.id, g.ctl_page().unwrap(), g.event_page(0), dev_event(d), done.bits()) };
    }
    if hp_count != 0 {
        g.mem_dev = g.add_device(alloc, DevKind::Mem);
    }
    // ---- The attestation device, which trustd serves: root cleared its
    // page, and badged the kick for this guest.
    if let Some((page, kick)) = new.attest {
        g.attest = g.add_device_with(alloc, DevKind::Attest, page, Kick::Attest(kick)).is_some();
    }

    info!(
        "l4h-vmmgr: guest {} '{}' created: {} MiB RAM in {} blocks (and {} shared), {} vCPU(s), {} MiB I/O pool, {} KiB host objects",
        id, g.name, owned * BLOCK >> 20, owned, nr_blocks - owned, cfg.vcpus, g.pool.size >> 20, g.arena.bytes() >> 10
    );
    info!("l4h-vmmgr: guest {} '{}' initial CPUs {:?}", id, g.name, crate::sched::Cores(&g.vcpus));
    Ok(g)
}

/// Load the guest kernel into `g`, whose initrd (if any) is at `initrd`,
/// and write the boot info.  Only the initrd may have been loaded before:
/// the kernel is the host's.  Returns false if the parameters are bad or
/// the image does not fit, before anything is written: a guest refused so
/// is as it was, and can be booted with other parameters.  False also if
/// memd has failed, which may leave the kernel in the guest's RAM and
/// some boot blocks filled: a later boot writes the one again and counts
/// the others in.
pub fn boot(g: &mut Guest, alloc: &mut Alloc, win: &mut Window, host_info: &HostInfo, kernel: &Kernel, initrd: (usize, usize), cmdline: &[u8]) -> bool {
    // dom0 chose the initrd's range.
    let Some(initrd_end) = initrd.0.checked_add(initrd.1) else { return false };
    let within = |(gpa, len): (usize, usize)| gpa >= initrd.0 && gpa + len <= initrd_end;
    if g.ram_base != kernel.ram_base || (initrd.1 != 0 && initrd.0 < kernel.end) || !g.loaded.iter().all(within) {
        return false;
    }
    if g.boot_plan(kernel.elf.entry, kernel.end, initrd).is_none() {
        return false;
    }
    // Into every block but the shared ones, which already hold the image.
    for seg in kernel.elf.segments() {
        let gpa = seg.vaddr as usize - g.ram_base;
        let mut off = 0;
        while off < seg.data.len() {
            let n = (BLOCK - (gpa + off) % BLOCK).min(seg.data.len() - off);
            if !g.is_shared((gpa + off) / BLOCK) && !g.copy_ram(alloc, win, gpa + off, seg.data[off..].as_ptr(), n) {
                return false;
            }
            off += n;
        }
    }
    g.write_boot_info(alloc, win, host_info, kernel.elf.entry, kernel.end, initrd, cmdline)
}

/// Boot the guest kernel with an initrd held by vmmgr (dom0's).
pub fn boot_with(g: &mut Guest, alloc: &mut Alloc, win: &mut Window, host_info: &HostInfo, kernel: &Kernel, initrd: &[u8], cmdline: &[u8]) -> bool {
    let initrd_gpa = kernel.initrd_gpa();
    if !initrd.is_empty() && !g.write_ram(alloc, win, initrd_gpa, initrd) {
        return false;
    }
    boot(g, alloc, win, host_info, kernel, (initrd_gpa, initrd.len()), cmdline)
}
