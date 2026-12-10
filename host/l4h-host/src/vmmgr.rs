//! l4h-vmmgr, the guest manager (DESIGN.md §10.3): its CSpace, its
//! configuration, its calls to l4h-root, and the pages the two share.
//!
//! vmmgr builds guests and runs their lifecycle, schedules their vCPUs and
//! serves dom0's control API.  l4h-root keeps the hardware and the memory
//! devices reach: guests' I/O pools, disk channels and netd ports.  vmmgr
//! calls root (crate::root::call), never the other way round: root posts
//! its notices in vmmgr's mailbox (`call`, from Sender::Root).
//!
//! Capabilities cross in vmmgr's exchange slots, which root reaches through
//! the CNode it holds of vmmgr's (root dominates vmmgr).  Root empties a
//! slot before it puts a capability there, and takes none from vmmgr.  Root takes ids,
//! disk numbers, windows and sizes from vmmgr, and checks them against its
//! own tables (a disk window against the disk's capacity; an extent list
//! is blkd's to read and check), but never a physical address.

use crate::memd;

pub const VMMGR_ID: u32 = 0x500;

/// Radix of vmmgr's CNode, a single level (guard 64 - CNODE_BITS) like
/// root's own: every guest object has a slot in it.
pub const CNODE_BITS: usize = 18;

/// vmmgr's slots, after the standard ones (crate::SLOT_*).
///
/// memd's service endpoint, badged as memd::Sender::Vmmgr.
pub const SLOT_MEMD_EP: u64 = 16;
/// Its exchange area with memd: the CNode the two share (memd::XCHG_RADIX).
pub const SLOT_MEMD_XCHG: u64 = 17;
/// trustd's flags service, badged as trust::Sender::Vmmgr (root minted
/// it, wiring::VMMGR_FLAGS): ACT for the host bits of the console.
pub const SLOT_FLAGS_EP: u64 = 18;
/// The CNode of the boot module frames root maps into vmmgr (radix
/// `VmmgrConfig::modules_radix`): frame i is page i of MODULES_VA.
pub const SLOT_MODULES: u64 = 19;
/// The CNode of dom0's control data area (CTL_DATA_PAGES frames): host
/// memory that root allocates once, mapped into every dom0.
pub const SLOT_CTL_DATA: u64 = 20;
/// GICv2 GICV frames (`VmmgrConfig::has_gicv_frames`): SLOT_GICV_FRAMES +
/// i, i < l4h_abi::GICV_PAGES, for the guests' L4H_SLOT_GICV.
pub const SLOT_GICV_FRAMES: u64 = 21;
/// vmmgr's own scheduling context, with which its balancer moves itself
/// to a CPU to read the contexts there without stalling it (sched.rs,
/// read_consumption).
pub const SLOT_SELF_SC: u64 = SLOT_GICV_FRAMES + l4h_abi::GICV_PAGES as u64;
const _: () = assert!(SLOT_SELF_SC < SLOT_XCHG);
/// Exchange slots: SLOT_XCHG + i.
pub const SLOT_XCHG: u64 = 32;
pub const XCHG_SLOTS: usize = 32;
/// SchedControl of core c: SLOT_SCHED_CONTROL + c.
pub const SLOT_SCHED_CONTROL: u64 = 64;
pub const MAX_CORES: usize = 128;
/// ASID pools: SLOT_ASID_POOL + i, `VmmgrConfig::asid_pools` of them.
pub const SLOT_ASID_POOL: u64 = SLOT_SCHED_CONTROL + MAX_CORES as u64;
/// Every pool C seL4 has but root's boot pool (2^seL4_NumASIDPoolsBits: 8
/// on x86_64, 128 on AArch64), so that the kernel, not l4h, bounds vmmgr's
/// ASIDs; FL4 on x86_64 has 2048, of which these hold MAX_GUESTS guests
/// with the largest VSpace pools (root asserts one or the other).  Root
/// makes them all when it starts vmmgr: 4 KiB each.
pub const MAX_ASID_POOLS: usize = 256;
/// ASIDs in a pool (2^seL4_ASIDPoolIndexBits, 9 in every configuration;
/// root asserts it).
pub const ASIDS_PER_POOL: usize = 512;
/// The most ASIDs a guest takes: the largest VSpace pool, its kernel
/// VSpace and VMM and margin (vmmgr's count), a high VSpace, EPT roots.
pub const GUEST_MAX_ASIDS: usize = l4h_abi::VM_VSPACES_MAX + 4 + 1 + l4h_abi::MAX_EPT_ROOTS;
const _: () = assert!(MAX_ASID_POOLS * ASIDS_PER_POOL >= memd::MAX_GUESTS * GUEST_MAX_ASIDS);

/// How many ASID pools root makes for vmmgr when it starts it, of the
/// `total` the kernel can have, root having made `root` (at least one,
/// its boot pool) to assign its own components' ASIDs from: fresh ones,
/// up to MAX_ASID_POOLS.  The two never share a pool: each would count
/// the ASIDs the other assigns there as free, and the one that found
/// none left where it counted some would panic (root's ASID pools are
/// the host's, vmmgr's its control plane's).
pub const fn vmmgr_asid_pools(total: usize, root: usize) -> usize {
    let root = if root == 0 { 1 } else { root };
    let left = total.saturating_sub(root);
    if left < MAX_ASID_POOLS { left } else { MAX_ASID_POOLS }
}
/// The smallest VSpace pool a PV guest created with the default one
/// (CTL_VM_CREATE's vspaces 0) gets when ASIDs run short, or its vCPU
/// count if higher: the guest kernel needs a VSpace per running thread and
/// recycles the rest (DESIGN.md §5, "VSpace pool"), so a smaller pool costs
/// its processes refaults, never correctness.
pub const MIN_DEFAULT_VSPACES: usize = 8;
const _: () = assert!(MIN_DEFAULT_VSPACES <= l4h_abi::VM_VSPACES_DEFAULT);

/// The VSpace pool of a PV guest with `vcpus` vCPUs created with the
/// default one, when `available` ASIDs are left, `free` guest ids are (its
/// own included) and a guest takes `other` ASIDs besides its pool (kernel
/// VSpace, VMM, EPT roots): the default, max(VM_VSPACES_DEFAULT, vcpus),
/// while that leaves every other free id the ASIDs of a guest with
/// MIN_DEFAULT_VSPACES; less once it would not, so that ASIDs do not end
/// guest creation before MAX_GUESTS does, down to max(MIN_DEFAULT_VSPACES,
/// vcpus) (creation fails ENOSPC if not even that is left).  An explicit
/// pool size is taken as it is.
pub const fn default_vspaces(vcpus: usize, other: usize, available: usize, free: usize) -> usize {
    let full = if vcpus > l4h_abi::VM_VSPACES_DEFAULT { vcpus } else { l4h_abi::VM_VSPACES_DEFAULT };
    let floor = if vcpus > MIN_DEFAULT_VSPACES { vcpus } else { MIN_DEFAULT_VSPACES };
    let reserve = free.saturating_sub(1).saturating_mul(MIN_DEFAULT_VSPACES + other);
    let room = available.saturating_sub(reserve).saturating_sub(other);
    if room > full { full } else if room < floor { floor } else { room }
}

/// memd's endpoint for guest g's l4h-vmm (badged as memd::Sender::Vmm(g)),
/// which vmmgr copies into it: SLOT_VMM_MEMD_EP + g.
pub const SLOT_VMM_MEMD_EP: u64 = SLOT_ASID_POOL + MAX_ASID_POOLS as u64;
/// The guests' VMMs' serial lanes, dom0's included (serial::VMM_PAGES
/// frames, from page 0 of serial::Lanes), each mapped into its own VMM.
pub const SLOT_SERIAL_FRAMES: u64 = 576;
const SERIAL_FRAMES: usize = crate::serial::VMM_PAGES;
/// The VMMs' log lanes (log::VMM_PAGES frames, from page 0 of the log
/// area), each mapped into its VMM.
pub const SLOT_LOG_FRAMES: u64 = SLOT_SERIAL_FRAMES + SERIAL_FRAMES as u64;
/// vmmgr's own allocations start here.
pub const SLOT_DYN_BASE: u64 = SLOT_LOG_FRAMES + crate::log::VMM_PAGES as u64;
const _: () = assert!(SLOT_VMM_MEMD_EP + memd::MAX_GUESTS as u64 <= SLOT_SERIAL_FRAMES);
const _: () = assert!(SLOT_XCHG + XCHG_SLOTS as u64 <= SLOT_SCHED_CONTROL);

/// Pages of dom0's control data area.
pub const CTL_DATA_PAGES: usize = l4h_abi::CTL_LOAD_MAX as usize / 4096;
pub const CTL_DATA_RADIX: usize = CTL_DATA_PAGES.trailing_zeros() as usize;

/// Where root maps things into vmmgr, above its image and stacks.
///
/// The boot modules vmmgr loads from (guest kernel, SDK image, dom0's
/// initramfs), page after page.
pub const MODULES_VA: usize = 0x5000_0000_0000;
pub const MODULES_SIZE: usize = 64 << 30;
/// trustd's flags, read-only.
pub const FLAGS_VA: usize = 0x5100_0000_0000;
/// memd's status page, read-only.
pub const MEMD_STATUS_VA: usize = 0x5100_0010_0000;
/// The status pages (`Status`, STATUS_PAGES of them): vmmgr writes, root
/// reads.
pub const STATUS_VA: usize = 0x5100_0030_0000;
/// The result page: root writes a host op's data (`HOST_OP`), vmmgr
/// reads it.
pub const RESULT_VA: usize = 0x5100_0040_0000;
/// dom0's control data area, CTL_DATA_PAGES pages.
pub const CTL_DATA_VA: usize = 0x5100_0100_0000;


/// Requests root answers later (crate::root::Later), at most: tokens.
/// A driver that never answers leaves its token pending; the guest's
/// `guest_del` still answers ENOENT for it (and the token is free once
/// vmmgr has taken that and the driver has answered).  A disk controller holds at
/// most PENDING_PER_CTRL of them for requests blkd has not answered (EBUSY
/// past that), so drivers that never answer leave tokens for the others.
pub const MAX_PENDING: usize = 320;
pub const PENDING_PER_CTRL: usize = 2;

use crate::badges::vmmgr as recv;

crate::senders! {
    /// Who calls vmmgr: a guest's l4h-vmm, on its endpoint, badged with its
    /// guest (badges::vmmgr, COMPONENT | ID); l4h-root, in its mailbox
    /// (crate::mailbox), which root gives it.
    pub enum Sender in recv {
        Vmm(ID): [COMPONENT];
        Root: mailbox;
    }
}

crate::protocol! {
    /// The calls guests' l4h-vmms make on vmmgr's endpoint, whose guest is
    /// the badge's, and root's notices in vmmgr's mailbox, which root never
    /// waits on (a full ring keeps them in root until there is room).  A
    /// reply's first word is 0 or an errno; a caller vmmgr stops or
    /// destroys gets none.
    pub mod call (from: Sender) {
        /// The guest asks to power off, reboot or crash (abi::POWER_*).
        GuestPower / guest_power = 1 from [Vmm] (how: u64) -> ();
        /// The VMM has initialised the device pages: start the guest.
        VmmReady / vmm_ready = 3 from [Vmm] () -> ();
        /// Root has the answer of a request it answers later
        /// (crate::root::Later::Token): take it with root::call::result.
        OpDone / op_done = 0x10 from [Root] (token: usize) -> ();
        /// trustd answered guest `guest`: raise its attestation device's
        /// event.
        AttestDone / attest_done = 0x11 from [Root] (guest: usize) -> ();
        /// The serial monitor: destroy guest `guest`, which is not dom0.
        Destroy / destroy = 0x12 from [Root] (guest: usize) -> ();
        /// The serial monitor: restart dom0, or boot it if there is none.
        RestartDom0 / restart_dom0 = 0x13 from [Root] () -> ();
    }
}
const _: () = assert!(call::Request::MAX_WORDS <= crate::mailbox::ARGS
    && call::Request::MAX_REPLY_WORDS <= crate::mailbox::ANSWER);

/// Radix of the CNode of a USB controller's queue frames.
pub const USB_QUEUE_RADIX: usize = 7;

/// Radix of the CNode of a netd port's frames.
pub const PORT_RADIX: usize = 10;

/// Whether `mac` is one a guest's vNIC can be asked for (root::call::
/// nic_add): 48 bits and not multicast, or 0 for root to choose.  High
/// bits are refused, not cut off, which would make the all-zero MAC of a
/// nonzero request.
pub const fn nic_mac_ok(mac: u64) -> bool {
    mac >> 48 == 0 && mac >> 40 & 1 == 0
}

/// The abi::NIC_* flags a vNIC can be created with.
pub const NIC_FLAGS: u64 = l4h_abi::NIC_NO_MAC_LOCK | l4h_abi::NIC_ISOLATED | l4h_abi::NIC_IP_FILTER;

/// Whether a vNIC can be created with `flags`: known ones, and no L3
/// filter without the MAC lock, whose frames could take another port's MAC
/// (and with it its traffic, and the MAC the filter's ARP and Neighbor
/// Discovery checks compare with).
pub const fn nic_flags_ok(flags: u64) -> bool {
    use l4h_abi::{NIC_IP_FILTER, NIC_NO_MAC_LOCK};
    flags & !NIC_FLAGS == 0 && flags & (NIC_IP_FILTER | NIC_NO_MAC_LOCK) != NIC_IP_FILTER | NIC_NO_MAC_LOCK
}

/// A guest as vmmgr reports it to root (for the dashboard and the
/// monitor), under a sequence count: odd while it is being written.
#[repr(C)]
pub struct GuestStatus {
    pub seq: core::sync::atomic::AtomicU32,
    /// 0: no guest; abi::VM_CREATED, VM_RUNNING or VM_STOPPED, plus one.
    pub state: u8,
    pub dom0: u8,
    pub vcpus: u8,
    pub cap_pct: u8,
    pub ram_mb: u32,
    /// CPU used by all vCPUs and the VMM in the last balancer period,
    /// permille of a core.
    pub cpu: u32,
    /// The cores of its first CORES vCPUs.
    pub cores: [u8; STATUS_CORES],
    pub name: [u8; l4h_abi::CTL_NAME_MAX],
}

pub const STATUS_CORES: usize = 8;

/// The status pages.
#[repr(C)]
pub struct Status {
    pub guests: [GuestStatus; memd::MAX_GUESTS],
}
pub const STATUS_PAGES: usize = core::mem::size_of::<Status>().div_ceil(4096);
const _: () = assert!(STATUS_VA + STATUS_PAGES * 4096 <= RESULT_VA);

impl GuestStatus {
    /// A consistent copy of the fields, None while it is being written.
    pub fn read(&self) -> Option<GuestStatus> {
        crate::seqlock::look(&self.seq, || unsafe { core::ptr::read_volatile(self) })
    }
}

/// A boot module root mapped for vmmgr: at MODULES_VA + `offset`, `len`
/// bytes (len 0: none).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ModuleRange {
    pub offset: u64,
    pub len: u64,
}

/// One of dom0's disks: a window of host disk `disk` (sectors 0: to end).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Dom0Disk {
    pub disk: u64,
    pub start: u64,
    pub sectors: u64,
}

/// One of dom0's vNICs: on `switch`, with MAC `mac` (0: choose).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Dom0Nic {
    pub switch: u64,
    pub mac: u64,
    pub no_rx_gso: u64,
}

pub const DOM0_MAX_DISKS: usize = crate::MAX_GUEST_DEVICES;
pub const DOM0_MAX_NICS: usize = crate::MAX_GUEST_DEVICES;

/// vmmgr's configuration (its info page).
#[repr(C)]
pub struct VmmgrConfig {
    pub cores: u64,
    pub tsc_hz: u64,
    pub timeslice_us: u64,
    pub cpu_id: [u64; 5],
    /// The topology (sched::topology::Topology): CPUs, each CPU's physical
    /// core, the placement order.
    pub topo_cpus: u64,
    pub topo_physical: [u8; MAX_CORES],
    pub topo_order: [u8; MAX_CORES],
    /// Nonzero if every CPU's physical core was read from the CPU and no
    /// other partition holds a sibling of ours (Topology::verified):
    /// else vmmgr refuses whole-core SMT policies.
    pub topo_verified: u64,
    pub watchdog_secs: u64,
    /// trustd runs: its flags are at FLAGS_VA, SLOT_FLAGS_EP acts on them.
    pub trust: u64,
    /// The kernel makes VT-x objects: guests get EPT roots.
    pub vtx: u64,
    /// ASID pools in its CSpace, and the ASIDs already used in each: fresh
    /// pools of its own (`vmmgr_asid_pools`), so none.
    pub asid_pools: u64,
    pub asids_used: [u64; MAX_ASID_POOLS],
    /// The CNode at SLOT_MODULES: its radix, and the pages mapped.
    pub modules_radix: u64,
    pub modules_pages: u64,
    pub kernel: ModuleRange,
    pub sdk: ModuleRange,
    pub dom0_initrd: ModuleRange,
    pub dom0_mem: u64,
    pub dom0_vcpus: u64,
    pub dom0_io_pool: u64,
    pub dom0_disks: u64,
    pub dom0_disk: [Dom0Disk; DOM0_MAX_DISKS],
    pub dom0_nics: u64,
    pub dom0_nic: [Dom0Nic; DOM0_MAX_NICS],
    /// USB controllers (CTL_USB_INFO indices) every dom0 gets.
    pub dom0_usbs: u64,
    pub dom0_usb: [u64; crate::usb::MAX_GUEST_USB],
    pub dom0_cmdline: [u8; l4h_abi::CMDLINE_SIZE],
    /// AArch64 hardware virtualization (FL4 at EL2) for the guests'
    /// bootinfo; all zero on x86_64.
    pub arm_virt: l4h_abi::ArmVirtInfo,
    /// Nonzero if the GICv2 GICV frames are at SLOT_GICV_FRAMES.
    pub has_gicv_frames: u64,
    /// dom0's process VSpaces; 0: vmmgr's default.
    pub dom0_vspaces: u64,
    /// The reserved CPU for dom0 vCPU 0, plus one. Zero leaves placement unchanged.
    pub dom0_cpu0_core: u64,
    /// The node's SMT policy, l4h_abi::SMT_* (l4h.conf `smt_policy`).
    pub smt_policy: u64,
    /// CPUs root runs its device drivers on and routes their MSIs to
    /// (bit n: CPU n; DESIGN.md §7.8), for guest placement to avoid.
    pub service_cpus: u128,
    /// CPUs where root runs other components of its own (trustd, and the
    /// nicds on a host without service CPUs): no guest leases their cores.
    pub host_cpus: u128,
}
const _: () = assert!(crate::CONFIG_OFFSET + core::mem::size_of::<VmmgrConfig>() <= crate::INFO_SIZE);

/// Outcome of assigning an ASID from a single pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolAssign<E> {
    Ok,
    /// Pool has no free ASID slots (`seL4_DeleteFirst`).
    Full,
    /// Another kernel error; the pool's fullness is unchanged.
    Err(E),
}

/// Failure of [`AsidPoolSet::try_assign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsidError<E> {
    /// Every pool is full.
    Exhausted,
    /// A kernel invocation failed for another reason.
    Other(E),
}

/// Accounting and pool selection over a fixed set of ASID pools.
pub struct AsidPoolSet<P, const MAX: usize> {
    pools: crate::fixed::ArrayVec<(P, usize), MAX>,
    per_pool: usize,
    /// ASIDs assigned to live VSpaces of these pools.
    pub in_use: usize,
}

impl<P: Copy, const MAX: usize> AsidPoolSet<P, MAX> {
    pub fn new(pools: crate::fixed::ArrayVec<(P, usize), MAX>, per_pool: usize) -> Self {
        let in_use = pools.iter().map(|&(_, n)| n).sum();
        Self { pools, per_pool, in_use }
    }

    pub fn capacity(&self) -> usize {
        self.pools.len() * self.per_pool
    }

    pub fn available(&self) -> usize {
        self.capacity().saturating_sub(self.in_use)
    }

    /// Assign an ASID via `assign(pool)`, trying pools with remaining
    /// estimated capacity first and then retrying "full" pools (whose deleted
    /// VSpaces may have freed ASIDs in the kernel).  Non-full kernel errors
    /// are propagated without marking the pool full or changing `in_use`.
    pub fn try_assign<E>(&mut self, mut assign: impl FnMut(P) -> PoolAssign<E>) -> Result<(), AsidError<E>> {
        if self.in_use >= self.capacity() {
            return Err(AsidError::Exhausted);
        }
        for (pool, used) in self.pools.iter_mut() {
            if *used < self.per_pool {
                match assign(*pool) {
                    PoolAssign::Ok => {
                        *used += 1;
                        self.in_use += 1;
                        return Ok(());
                    }
                    PoolAssign::Full => *used = self.per_pool,
                    PoolAssign::Err(e) => return Err(AsidError::Other(e)),
                }
            }
        }
        // ASIDs of deleted VSpaces are freed by the kernel, so "full" pools
        // may have room again.
        for (pool, used) in self.pools.iter_mut() {
            match assign(*pool) {
                PoolAssign::Ok => {
                    *used = (self.per_pool / 2).max(1);
                    self.in_use += 1;
                    return Ok(());
                }
                PoolAssign::Full => {}
                PoolAssign::Err(e) => return Err(AsidError::Other(e)),
            }
        }
        Err(AsidError::Exhausted)
    }

    /// Commit or roll back ASID accounting recorded at `before`: `Ok(v)`
    /// returns `(v, assigned)`; `Err(e)` restores `self.in_use = before`
    /// (the caller destroys any partial VSpaces).
    pub fn settle<T, E>(&mut self, before: usize, res: Result<T, E>) -> Result<(T, usize), E> {
        match res {
            Ok(v) => Ok((v, self.in_use - before)),
            Err(e) => {
                self.in_use = before;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn nic_macs() {
        assert!(nic_mac_ok(0));
        assert!(nic_mac_ok(0x0200_0000_0001));
        assert!(nic_mac_ok(0xfeff_ffff_ffff));
        // The group bit of the first octet.
        assert!(!nic_mac_ok(0x0100_0000_0000));
        assert!(!nic_mac_ok(0xffff_ffff_ffff));
        // More than 48 bits, the low 48 of which are a unicast MAC, or 0.
        assert!(!nic_mac_ok(1 << 48));
        assert!(!nic_mac_ok(0x1_0200_0000_0001));
        assert!(!nic_mac_ok(u64::MAX));
    }

    #[test]
    fn asid_pools_are_never_shared() {
        // x86_64: 8 pools.  Root keeps its boot pool, vmmgr gets the
        // other seven.  AArch64 (64 or 128 pools): the same, every pool
        // but root's.  FL4 on x86_64 (2048): MAX_ASID_POOLS, root may
        // make more of the rest.
        assert_eq!(vmmgr_asid_pools(8, 1), 7);
        assert_eq!(vmmgr_asid_pools(64, 1), 63);
        assert_eq!(vmmgr_asid_pools(128, 1), 127);
        assert_eq!(vmmgr_asid_pools(2048, 1), MAX_ASID_POOLS);
        // Root counts as having its boot pool even before it lists one.
        assert_eq!(vmmgr_asid_pools(8, 0), 7);
        assert_eq!(vmmgr_asid_pools(8, 8), 0);
        assert_eq!(vmmgr_asid_pools(1, 1), 0);
        for total in 1..=2 * MAX_ASID_POOLS {
            for root in 0..=total {
                let v = vmmgr_asid_pools(total, root);
                assert!(root.max(1) + v <= total, "{total} pools, root {root}: vmmgr {v}");
                assert!(v <= MAX_ASID_POOLS);
            }
            // Up to C seL4's counts, l4h is not what limits vmmgr.
            if total <= MAX_ASID_POOLS + 1 {
                assert_eq!(vmmgr_asid_pools(total, 1), total - 1);
            }
        }
    }

    /// x86_64 C seL4: vmmgr's seven pools, 3584 ASIDs, dom0 (64 + 12)
    /// first, then PV guests of 2 vCPUs with the default pool until the ids
    /// run out: every one is created, the first ones with 64 VSpaces.
    #[test]
    fn default_vspaces_shrink_before_asids_run_out() {
        for other in [4, 4 + l4h_abi::MAX_EPT_ROOTS] {
            let mut available = 7 * 512 - (64 + other);
            let mut sizes = std::vec::Vec::new();
            for free in (1..memd::MAX_GUESTS).rev() {
                let n = default_vspaces(2, other, available, free);
                assert!(n + other <= available, "other {other}, free {free}: {n} of {available}");
                available -= n + other;
                sizes.push(n);
            }
            assert_eq!(sizes.len(), memd::MAX_GUESTS - 1);
            assert!(sizes.windows(2).all(|w| w[0] >= w[1]));
            assert!(sizes[..16].iter().all(|&n| n == l4h_abi::VM_VSPACES_DEFAULT), "{sizes:?}");
            assert_eq!(*sizes.last().unwrap(), MIN_DEFAULT_VSPACES);
        }
        // Plenty of ASIDs (AArch64's 63 pools): always the default.
        assert_eq!(default_vspaces(2, 12, 63 * 512, memd::MAX_GUESTS), l4h_abi::VM_VSPACES_DEFAULT);
        // More vCPUs than either bound.
        assert_eq!(default_vspaces(100, 4, 100_000, 1), 100);
        assert_eq!(default_vspaces(32, 4, 0, 1), 32);
        // Nothing left: the floor, which creation then refuses (ENOSPC).
        assert_eq!(default_vspaces(2, 4, 0, 5), MIN_DEFAULT_VSPACES);
    }

    #[test]
    fn nic_flags() {
        use l4h_abi::{NIC_IP_FILTER, NIC_ISOLATED, NIC_NO_MAC_LOCK};
        assert!(nic_flags_ok(0));
        assert!(nic_flags_ok(NIC_NO_MAC_LOCK | NIC_ISOLATED));
        assert!(nic_flags_ok(NIC_IP_FILTER | NIC_ISOLATED));
        // The filter's checks trust the MAC lock.
        assert!(!nic_flags_ok(NIC_IP_FILTER | NIC_NO_MAC_LOCK));
        assert!(!nic_flags_ok(1 << 3));
    }

    #[test]
    fn asid_pool_exhaustion_returns_exhausted_without_bumping_in_use() {
        let mut pools = crate::fixed::ArrayVec::<(usize, usize), 4>::new();
        pools.must_push((0, 0));
        pools.must_push((1, 0));
        let mut set = AsidPoolSet::new(pools, 4);
        let mut live = [0usize; 2];

        for _ in 0..8 {
            set.try_assign::<u32>(|p| {
                if live[p] < 4 {
                    live[p] += 1;
                    PoolAssign::Ok
                } else {
                    PoolAssign::Full
                }
            })
            .unwrap();
        }
        assert_eq!(set.in_use, 8);
        assert_eq!(set.available(), 0);
        // Exhaustion returns Exhausted and leaves in_use unchanged.
        assert_eq!(
            set.try_assign::<u32>(|_| PoolAssign::Full),
            Err(AsidError::Exhausted)
        );
        assert_eq!(set.in_use, 8);
    }

    #[test]
    fn asid_pool_other_error_preserves_pool_used_and_in_use() {
        let mut pools = crate::fixed::ArrayVec::<(usize, usize), 4>::new();
        pools.must_push((0, 0));
        pools.must_push((1, 0));
        let mut set = AsidPoolSet::new(pools, 4);

        assert_eq!(
            set.try_assign::<u32>(|_| PoolAssign::Err(7)),
            Err(AsidError::Other(7))
        );
        assert_eq!(set.in_use, 0);
        // Pool 0 was NOT marked full by the non-Full error, so the next assign
        // still targets pool 0 first.
        let mut picked = None;
        set.try_assign::<u32>(|p| {
            picked = Some(p);
            PoolAssign::Ok
        })
        .unwrap();
        assert_eq!(picked, Some(0));
        assert_eq!(set.in_use, 1);
    }

    #[test]
    fn asid_pool_settle_commits_or_rolls_back_in_use() {
        let mut pools = crate::fixed::ArrayVec::<(usize, usize), 4>::new();
        pools.must_push((0, 0));
        pools.must_push((1, 0));
        let mut set = AsidPoolSet::new(pools, 4);
        let mut kernel_live = [0usize; 2];

        // Commit 5 ASIDs across pools 0 and 1.
        let before = set.in_use;
        for _ in 0..5 {
            set.try_assign::<u32>(|p| {
                if kernel_live[p] < 4 {
                    kernel_live[p] += 1;
                    PoolAssign::Ok
                } else {
                    PoolAssign::Full
                }
            })
            .unwrap();
        }
        assert_eq!(set.settle::<(), AsidError<u32>>(before, Ok(())), Ok(((), 5)));
        assert_eq!(set.in_use, 5);
        assert_eq!(set.available(), 3);

        // Allocate 3 more, hit exhaustion on the 4th, and settle(Err) rolls
        // back in_use to 5; once the caller destroys the partial VSpaces,
        // those 3 ASIDs are reused cleanly.
        let before = set.in_use;
        let mut partial_pools = crate::fixed::ArrayVec::<usize, 8>::new();
        let mut res = Ok(());
        for _ in 0..4 {
            match set.try_assign::<u32>(|p| {
                if kernel_live[p] < 4 {
                    kernel_live[p] += 1;
                    partial_pools.must_push(p);
                    PoolAssign::Ok
                } else {
                    PoolAssign::Full
                }
            }) {
                Ok(()) => {}
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        assert_eq!(set.settle(before, res), Err(AsidError::Exhausted));
        assert_eq!(set.in_use, 5);
        assert_eq!(set.available(), 3);
        for &p in &partial_pools {
            kernel_live[p] -= 1;
        }

        let before = set.in_use;
        for _ in 0..3 {
            set.try_assign::<u32>(|p| {
                if kernel_live[p] < 4 {
                    kernel_live[p] += 1;
                    PoolAssign::Ok
                } else {
                    PoolAssign::Full
                }
            })
            .unwrap();
        }
        assert_eq!(set.settle::<(), AsidError<u32>>(before, Ok(())), Ok(((), 3)));
        assert_eq!(set.in_use, 8);
        assert_eq!(kernel_live, [4, 4]);
    }
}
