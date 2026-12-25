//! l4h-vmmgr: the guest manager (DESIGN.md §10.3).  Builds guests and their
//! l4h-vmm, runs their lifecycle and schedules their vCPUs, serves their
//! VMMs, their kernels' faults and dom0's control API.  l4h-root spawns it
//! and keeps the hardware: what guests get of disks, NICs, I/O pools and
//! attestation, vmmgr asks root for (root.rs, l4h_host::vmmgr).

#![no_std]
#![no_main]

/// Always retained and queued for logd in every build.
macro_rules! info {
    ($($arg:tt)*) => {
        l4h_rt::info!($($arg)*)
    };
}

mod component;
mod ctl;
mod ctl_failure;
mod gpu;
mod guest;
mod hvm;
mod kimage;
mod provider;
mod layout;
mod memd;
mod root;
mod sched;
mod vmm;


use l4h_host::errno::{EINVAL, Errno};
use sel4::cap;

use l4h_abi as abi;
use l4h_host as host;
use l4h_host::fixed::{ArrayVec, StaticCell};
use l4h_host::vmmgr::{self as proto, VmmgrConfig};
use l4h_rt::Info;
use l4h_task::{elf, mem, topology, vspace, window};
use l4h_task::reply::ReplySlot;

use l4h_host::badges::vmmgr as recv;
use l4h_host::vmmgr::call;
use crate::guest::{Guest, GuestConfig, State};
use crate::mem::{Alloc, Slots};
use crate::window::{Window, Windows};

pub use crate::guest::MAX_GUEST_DEVICES;

/// vmmgr's own capabilities, at the standard component slots.
pub mod slot {
    use l4h_host as host;
    use sel4::cap_type;
    use sel4::init_thread::Slot;

    pub const CNODE: Slot<cap_type::CNode> = Slot::from_index(host::SLOT_CNODE as usize);
    pub const VSPACE: Slot<cap_type::VSpace> = Slot::from_index(host::SLOT_VSPACE as usize);
    pub const TCB: Slot<cap_type::Tcb> = Slot::from_index(host::SLOT_TCB as usize);
    pub const NTFN: Slot<cap_type::Notification> = Slot::from_index(host::SLOT_NTFN as usize);
}

pub const CNODE_SLOTS: usize = 1 << proto::CNODE_BITS;
static SLOT_STORAGE: StaticCell<mem::SlotStorage<{ CNODE_SLOTS / 64 }, CNODE_SLOTS>> =
    StaticCell::new(mem::SlotStorage::new());
static ALLOC_STORAGE: StaticCell<mem::AllocStorage> = StaticCell::new(mem::AllocStorage::new());
pub use host::memd::MAX_GUESTS;
/// The guests, by id: too large for a stack.
static GUESTS: StaticCell<[Option<Guest>; MAX_GUESTS]> = StaticCell::new([const { None }; MAX_GUESTS]);
/// Memory and CNode slots kept back from guest requests.
const RESERVE_BYTES: usize = host::memd::HOST_RESERVE;
const RESERVE_SLOTS: usize = 16384;


/// Facts about the host the guests run on.
pub struct HostInfo {
    pub cores: usize,
    pub topology: topology::Topology,
    pub dom0_cpu0_core: Option<usize>,
    /// CPUs running root's device drivers, where their MSIs land (bit n:
    /// CPU n; VmmgrConfig::service_cpus, DESIGN.md §7.8): guest placement
    /// should avoid them.  0 on small hosts.
    pub service_cpus: u128,
    pub tsc_hz: u64,
    /// The kernel makes VCPU and EPT objects, on VT-x or AMD-V (VmmgrConfig::vtx).
    pub vtx: bool,
    /// AArch64 feature ID registers for the guests' bootinfo.
    pub cpu_id: [u64; 5],
    /// AArch64 hardware virtualization for the guests' bootinfo
    /// (VmmgrConfig::arm_virt); all zero on x86_64.
    pub arm_virt: l4h_abi::ArmVirtInfo,
    /// GICv2's GICV frames are at proto::SLOT_GICV_FRAMES, for the guests'
    /// abi::SLOT_GICV (VmmgrConfig::has_gicv_frames).
    pub has_gicv_frames: bool,
    /// vmmgr's endpoint: VMMs call it, guest kernels fault to it.
    pub hyp_ep: cap::Endpoint,
    pub timeslice_us: u64,
    /// Wall clock at root's boot (ns since the epoch, 0 if unknown) and
    /// the tick count when it was read.
    pub clock_anchor: [u64; 2],
    /// New guests so far, to stagger their placement.
    placement: core::cell::Cell<usize>,
    /// The node's SMT policy (VmmgrConfig::smt_policy), which a guest
    /// follows unless it asks for its own (sched::Smt::effective).
    pub smt: sched::Smt,
    /// The CPUs guests may run on under it (sched::policy::usable).
    pub usable: u128,
    /// CPUs whose cores no guest leases: where the host's services run.
    pub reserved: u128,
}

impl HostInfo {
    pub fn spawn_context(&self, core: usize) -> component::SpawnContext {
        component::SpawnContext {
            authority: slot::TCB.cap(),
            sched_control: self.sched_control(core),
            parent_ep: self.hyp_ep,
            parent: l4h_host::wiring::Party::Vmmgr,
            tsc_hz: self.tsc_hz,
            log_frames: proto::SLOT_LOG_FRAMES,
            serial_frames: proto::SLOT_SERIAL_FRAMES,
            serial_lanes: proto::SLOT_SERIAL_FRAMES,
        }
    }

    /// Rotate ties in the placement of each new guest (sched::place).
    pub fn stagger(&self) -> usize {
        let c = self.placement.get();
        self.placement.set(c.wrapping_add(1));
        c
    }

    pub fn sched_control(&self, core: usize) -> cap::SchedControl {
        assert!(core < self.cores);
        sel4::Cap::from_bits(proto::SLOT_SCHED_CONTROL + core as u64)
    }
}

const ASIDS_PER_POOL: usize = 1 << sel4::sys::seL4_ASIDPoolIndexBits;

/// Error assigning an ASID from [`AsidPools`].
pub type AsidError = proto::AsidError<sel4::Error>;

pub fn asid_errno(e: AsidError) -> Errno {
    match e {
        AsidError::Exhausted => ctl::ENOSPC,
        AsidError::Other(_) => ctl::EIO,
    }
}

pub fn asid_to_create_error(e: AsidError) -> component::CreateError {
    match e {
        AsidError::Exhausted => component::CreateError::AsidExhausted,
        AsidError::Other(err) => component::CreateError::Sel4(err),
    }
}

/// The ASID pools root gave us: fresh ones of our own, which root never
/// assigns from (l4h_host::vmmgr::vmmgr_asid_pools); none can be made.
pub struct AsidPools(proto::AsidPoolSet<cap::AsidPool, { proto::MAX_ASID_POOLS }>);

impl AsidPools {
    pub fn new(pools: ArrayVec<(cap::AsidPool, usize), { proto::MAX_ASID_POOLS }>) -> Self {
        Self(proto::AsidPoolSet::new(pools, ASIDS_PER_POOL))
    }

    pub fn in_use(&self) -> usize {
        self.0.in_use
    }

    pub fn set_in_use(&mut self, n: usize) {
        self.0.in_use = n;
    }

    pub fn available(&self) -> usize {
        self.0.available()
    }

    /// Assign an ASID to `vspace`, returning `AsidError::Exhausted` if every
    /// pool is full or `AsidError::Other(e)` for other kernel errors.
    pub fn try_assign(&mut self, vspace: cap::VSpace) -> Result<(), AsidError> {
        self.0.try_assign(|pool| match pool.asid_pool_assign(vspace) {
            Ok(()) => proto::PoolAssign::Ok,
            Err(sel4::Error::DeleteFirst) => proto::PoolAssign::Full,
            Err(e) => proto::PoolAssign::Err(e),
        })
    }

    /// Run `f` tracking assigned ASIDs, restoring `in_use` on `Err`.
    pub fn transaction<T, E>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<(T, usize), E> {
        let before = self.0.in_use;
        let res = f(self);
        self.0.settle(before, res)
    }
}

/// All state of vmmgr.
pub struct Vmmgr {
    pub info: HostInfo,
    pub alloc: Alloc,
    pub wins: Windows,
    pub asids: AsidPools,
    pub guests: &'static mut [Option<Guest>; MAX_GUESTS],
    pub cfg: &'static VmmgrConfig,
    /// The kernel all guests run, and its SDK image (kimage.rs).
    pub kernel: Option<kimage::Kernel>,
    pub sdk: Option<kimage::Sdk>,
    /// dom0's initramfs, kept for restarts.
    pub dom0_initrd: &'static [u8],
    /// trustd's flags, if it runs.
    pub flags: Option<root::Flags>,
    /// Requests root answers later (root::Later::Token), by token: what
    /// their answers are for.
    pub root_ops: [Option<RootOp>; proto::MAX_PENDING],
    /// The dom0 control request being executed: its dom0 and seq.
    pub ctl_now: Option<(usize, u32)>,
    /// dom0's boot waits for a busy disk controller.
    pub dom0_wait: Option<Dom0Wait>,
    /// As `dom0_wait`, for a USB controller of dom0's boot (dom0_usbs).
    pub dom0_usb_wait: Option<Dom0Wait>,
    /// What a guest or its VMM can make us log, per guest id.
    pub log_limit: l4h_host::log::RateLimit<MAX_GUESTS>,
}

/// What a request root answers later is for.
pub enum RootOp {
    /// Disk device `d` of guest `id` (instance `instance`).
    Disk { id: usize, instance: u64, d: usize, then: Then },
    /// A host op of the control request `waits`.
    HostOp { waits: CtlWait },
}

/// A control request that waits for root's answer: dom0 `caller`'s
/// (`instance`) request `seq`.
#[derive(Clone, Copy)]
pub struct CtlWait {
    pub caller: usize,
    pub instance: u64,
    pub seq: u32,
}

/// What follows a request root answered later.
#[derive(Clone, Copy)]
pub enum Then {
    /// Answer the control request.
    Ctl(CtlWait),
    /// Go on booting dom0, after its boot disk `k`.
    Dom0Boot { k: usize },
}

impl Vmmgr {
    /// Run `f` on guest `id` with slot allocations tracked into it.
    pub fn with_guest<R>(&mut self, id: usize, f: impl FnOnce(&mut Vmmgr, &mut Guest) -> R) -> Option<R> {
        let mut g = self.guests.get_mut(id)?.take()?;
        self.alloc.slots.track(id);
        let asids = self.asids.in_use();
        let r = f(self, &mut g);
        g.asids += self.asids.in_use() - asids;
        self.alloc.slots.untrack();
        self.guests[id] = Some(g);
        Some(r)
    }

    pub fn guest(&self, id: usize) -> Option<&Guest> {
        self.guests.get(id)?.as_ref()
    }

    /// Resources a guest operation may need, checked before starting it so
    /// that requests fail cleanly instead of exhausting vmmgr.
    pub fn can_afford(&self, bytes: usize, asids: usize, slots: usize) -> bool {
        bytes.checked_add(RESERVE_BYTES).is_some_and(|b| self.alloc.free_bytes() >= b)
            && self.asids.available() >= asids
            && slots.checked_add(RESERVE_SLOTS).is_some_and(|s| self.alloc.slots.available() >= s)
    }

    /// Like `can_afford`, distinguishing ASID exhaustion (`ENOSPC`) from
    /// memory or CNode slot exhaustion (`ENOMEM`).
    pub fn check_afford(&self, bytes: usize, asids: usize, slots: usize) -> Result<(), Errno> {
        if self.asids.available() < asids {
            return Err(ctl::ENOSPC);
        }
        if !self.can_afford(bytes, asids, slots) {
            return Err(ctl::ENOMEM);
        }
        Ok(())
    }

    /// ASIDs a PV guest takes besides its VSpace pool: its kernel VSpace,
    /// its VMM's, and its high VSpaces and EPT roots where it has them.
    fn guest_asids(&self) -> usize {
        4 + guest::HIGH_VSPACES + if self.info.vtx { abi::MAX_EPT_ROOTS } else { 0 }
    }

    /// The VSpace pool of a PV guest created with the default one
    /// (proto::default_vspaces): smaller than the default once ASIDs could
    /// not give it to a guest in each free id.
    pub fn default_vspaces(&self, vcpus: usize) -> usize {
        let free = (0..MAX_GUESTS).filter(|&i| self.guest(i).is_none()).count();
        proto::default_vspaces(vcpus, self.guest_asids(), self.asids.available(), free)
    }

    /// A new guest's SMT policy (sched::smt_for) and its vCPUs' CPUs and
    /// vCores (sched::place); refused if the topology cannot keep the
    /// policy or too few whole cores are free for a lease.
    fn place(&self, cfg: &GuestConfig) -> Result<(sched::Smt, ArrayVec<(usize, usize), { abi::MAX_VCPUS }>), Errno> {
        let smt = sched::smt_for(&self.info, cfg.smt, cfg.dom0)
            .inspect_err(|_| info!("l4h-vmmgr: cannot create guest '{}': CPU topology unverified, no {:?} placement",
                cfg.name, sched::Smt::effective(self.info.smt, cfg.smt)))?;
        let cores = sched::place(self, cfg.vcpus, self.info.stagger(), smt, cfg.dom0 && !cfg.hvm).ok_or(ctl::ENOSPC)
            .inspect_err(|_| info!("l4h-vmmgr: cannot create guest '{}': too few free whole cores for {:?}", cfg.name, smt))?;
        Ok((smt, cores))
    }

    pub fn create_guest(&mut self, cfg: &GuestConfig) -> Result<usize, Errno> {
        if cfg.hvm {
            return self.create_hvm(cfg);
        }
        let kernel = self.kernel.as_ref().ok_or(ctl::ENOSYS)?;
        // Its RAM and I/O pool, the arena and slots of its objects, the
        // block memd may need for its CNodes, and the SDK's mapping.
        let plan = guest::plan(cfg, &self.info, kernel).ok_or(ctl::EINVAL)?;
        let sdk = self.sdk.as_ref().map_or(0, |k| k.bytes());
        let bytes = cfg.ram.checked_add(cfg.io_pool)
            .and_then(|b| b.checked_add(sdk))
            .and_then(|b| b.checked_add(plan.estimate))
            .and_then(|b| b.checked_add(guest::BLOCK))
            .ok_or(ctl::ENOMEM)?;
        let needed_asids = cfg.vspaces + self.guest_asids();
        if let Err(e) = self.check_afford(bytes, needed_asids, plan.slots) {
            if e == ctl::ENOSPC {
                info!("l4h-vmmgr: cannot create guest '{}': out of ASIDs (need {}, available {})", cfg.name, needed_asids, self.asids.available());
            }
            return Err(e);
        }
        let id = (0..MAX_GUESTS).find(|&i| self.guest(i).is_none()).ok_or(ctl::ENOSPC)?;
        // Placed before slot tracking starts: a refused lease returns here
        // with nothing to give back.
        let (smt, cores) = self.place(cfg)?;
        self.alloc.slots.track(id);
        let g = self.asids.transaction(|asids| {
            match guest::create(id, cfg, &mut self.alloc, asids, &self.info, kernel, &cores) {
                Ok(mut g) => {
                    let mapped = provider::map(&mut g, &mut self.alloc, &mut self.wins.a)
                        && self.sdk.as_ref().is_none_or(|k| k.map(&mut g, &mut self.alloc));
                    if mapped { Ok(g) } else { Err((Some(g), ctl::ENOMEM)) }
                }
                Err(e) => Err(e),
            }
        });
        self.alloc.slots.untrack();
        match g {
            Ok((mut g, used_asids)) => {
                g.asids = used_asids;
                g.smt = smt;
                self.guests[id] = Some(g);
                Ok(id)
            }
            Err((partial, errno)) => {
                // Give back whatever was built (`transaction` restored `asids.in_use`).
                match partial {
                    Some(g) => g.destroy(&mut self.alloc),
                    None => self.alloc.slots.free_owned(id),
                }
                let reason = match errno {
                    ctl::ENOSPC => "out of ASIDs",
                    ctl::ENOMEM => "out of memory",
                    ctl::EINVAL => "invalid configuration",
                    ctl::ENODEV => "unsupported on this host",
                    _ => "creation failed",
                };
                info!("l4h-vmmgr: cannot create guest '{}': {} (errno {})", cfg.name, reason, errno);
                Err(errno)
            }
        }
    }

    /// Create an HVM guest (hvm.rs), as create_guest.
    fn create_hvm(&mut self, cfg: &GuestConfig) -> Result<usize, Errno> {
        let plan = hvm::plan(cfg).ok_or(ctl::EINVAL)?;
        let bytes = cfg.ram.checked_add(cfg.io_pool)
            .and_then(|b| b.checked_add(plan.estimate))
            .and_then(|b| b.checked_add(guest::BLOCK))
            .ok_or(ctl::ENOMEM)?;
        if let Err(e) = self.check_afford(bytes, 2, plan.slots) {
            if e == ctl::ENOSPC {
                info!("l4h-vmmgr: cannot create HVM guest '{}': out of ASIDs", cfg.name);
            }
            return Err(e);
        }
        let id = (0..MAX_GUESTS).find(|&i| self.guest(i).is_none()).ok_or(ctl::ENOSPC)?;
        // Placed before slot tracking starts: a refused lease returns here
        // with nothing to give back.
        let (smt, cores) = self.place(cfg)?;
        self.alloc.slots.track(id);
        let g = self.asids.transaction(|asids| {
            hvm::create(id, cfg, &mut self.alloc, asids, &self.info, &cores)
        });
        self.alloc.slots.untrack();
        match g {
            Ok((mut g, used_asids)) => {
                g.asids = used_asids;
                g.smt = smt;
                self.guests[id] = Some(g);
                Ok(id)
            }
            Err((partial, errno)) => {
                match partial {
                    Some(g) => g.destroy(&mut self.alloc),
                    None => self.alloc.slots.free_owned(id),
                }
                let reason = match errno {
                    ctl::ENOSPC => "out of ASIDs",
                    ctl::ENOMEM => "out of memory",
                    ctl::EINVAL => "invalid configuration",
                    ctl::ENODEV => "unsupported on this host",
                    _ => "creation failed",
                };
                info!("l4h-vmmgr: cannot create HVM guest '{}': {} (errno {})", cfg.name, reason, errno);
                Err(errno)
            }
        }
    }

    /// Pass host disk `disk` (or sectors [lba_start, lba_start + lba_count)
    /// of it; 0 = to the end) through to guest `id` before it starts.
    /// `flags`: abi::BLK_*.  Attach a window of host disk `disk`, or the
    /// `extents.0` extents at offset `extents.1` of dom0's control data area.
    /// Root answers later, after blkd: Ok is that it will, and then `then`
    /// follows (`root_done`).  No device of the guest changes, nor does it
    /// start, meanwhile.
    pub fn attach_disk(&mut self, id: usize, disk: usize, flags: u64, lba_start: u64, lba_count: u64,
        extents: (u64, u64), then: Then) -> Result<(), Errno> {
        if !self.can_afford((1 << 20) + guest::DEVICE_BYTES, 0, guest::DEVICE_SLOTS) { return Err(ctl::ENOMEM); }
        let instance = self.guest(id).ok_or(ctl::ENOENT)?.instance;
        self.with_guest(id, |h, g| {
            // Like every other attach path (attach_usb, create_nic, ...):
            // refuse once start_guest has spawned the VMM, which took the
            // devices there were then: a disk added before VmmReady would
            // be one it never serves.  (start_guest refuses while
            // root_pending, so no answer can come after the VMM is spawned.)
            if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                return Err(ctl::EBUSY);
            }
            if g.devices.len() >= g.max_devices() {
                return Err(ctl::ENOSPC);
            }
            // Room for the device, which is added once root has answered
            // (add_disk, which makes sure of it again).
            if !g.reserve(&mut h.alloc, guest::DEVICE_BYTES) {
                return Err(ctl::ENOMEM);
            }
            // Root checks the window and the disk's other users, and makes
            // the channel; the device is added once it has.
            let d = g.devices.len();
            let t = root::disk_attach(id, disk, flags, lba_start, lba_count, extents)?;
            g.root_pending = true;
            h.root_ops[t] = Some(RootOp::Disk { id, instance, d, then });
            Ok(())
        })
        .ok_or(ctl::ENOENT)?
    }

    /// Root answered the disk attachment of guest `id` (`attach_disk`).
    fn disk_attached(&mut self, id: usize, instance: u64, d: usize, token: usize) -> Result<(), Errno> {
        if self.guest(id).is_none_or(|g| g.instance != instance) {
            root::discard(token);
            return Err(ctl::ENOENT);
        }
        self.with_guest(id, |h, g| {
            g.root_pending = false;
            let backend = root::disk_attach_result(&mut h.alloc, token)?;
            add_disk(h, g, d, backend)
        })
        .ok_or(ctl::ENOENT)?
    }

    /// Root has the answers of the requests in `done` (tokens' bits).
    pub fn root_done(&mut self, done: [u64; proto::MAX_PENDING / 64]) {
        for t in (0..proto::MAX_PENDING).filter(|&t| done[t / 64] & (1 << (t % 64)) != 0) {
            match self.root_ops[t].take() {
                Some(RootOp::Disk { id, instance, d, then }) => {
                    let r = self.disk_attached(id, instance, d, t);
                    match then {
                        Then::Ctl(waits) => ctl::answer(self, waits, r.map(|()| [0; 6])),
                        Then::Dom0Boot { k } => dom0_disk_done(self, id, instance, k, r),
                    }
                }
                Some(RootOp::HostOp { waits }) => {
                    let r = root::host_op_result(t);
                    ctl::answer(self, waits, r);
                }
                None => root::discard(t),
            }
        }
    }

    /// Give guest `id` (before it starts) the whole USB controller `ctrl`
    /// (DESIGN.md §9.7).  Root claims it on its first attachment.
    pub fn attach_usb(&mut self, id: usize, ctrl: usize) -> Result<(), Errno> {
        if !self.can_afford((1 << 20) + guest::USB_BYTES, 0, l4h_abi::usb::AREA_PAGES + guest::DEVICE_SLOTS) { return Err(ctl::ENOMEM); }
        self.with_guest(id, |h, g| {
            if g.hvm.is_some() {
                return Err(ctl::EOPNOTSUPP);
            }
            if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                return Err(ctl::EBUSY);
            }
            if g.devices.len() >= MAX_GUEST_DEVICES || g.usbs >= host::usb::MAX_GUEST_USB {
                return Err(ctl::ENOSPC);
            }
            // Room for the device before root gives the controller, which
            // stays the guest's.
            if !g.reserve(&mut h.alloc, guest::USB_BYTES) {
                return Err(ctl::ENOMEM);
            }
            let d = g.devices.len();
            let (frames, kick, n) = root::usb_attach(&mut h.alloc, id, ctrl)?;
            assert_eq!(n, g.usbs, "root and vmmgr number USB controllers alike");
            let added = g.add_usb(&mut h.alloc, n, frames, kick);
            assert_eq!(added, Some(d), "guest device room checked");
            g.backends.must_push((d, vmm::Backend::Usb { n }));
            Ok(())
        })
        .ok_or(ctl::ENOENT)?
    }

    /// Keep a failed boot disk's position without a channel or DMA access.
    pub fn attach_dummy_disk(&mut self, id: usize) -> Result<(), Errno> {
        if !self.can_afford(guest::DEVICE_BYTES, 0, guest::DEVICE_SLOTS) { return Err(ctl::ENOMEM); }
        self.with_guest(id, |h, g| {
            // As every attach path: not once the VMM, which was given the
            // devices there were, is spawned.
            if g.state != State::Created || g.vmm.is_some() || g.root_pending { return Err(ctl::EBUSY); }
            if g.devices.len() >= g.max_devices() { return Err(ctl::ENOSPC); }
            if !g.reserve(&mut h.alloc, guest::DEVICE_BYTES) { return Err(ctl::ENOMEM); }
            let d = g.add_device(&mut h.alloc, guest::DevKind::Virtio(2)).ok_or(ctl::ENOSPC)?;
            g.backends.must_push((d, vmm::Backend::UnavailableBlk));
            Ok(())
        }).ok_or(ctl::ENOENT)?
    }

    /// Spawn the guest's l4h-vmm; the guest starts when the VMM is ready.
    pub fn start_guest(&mut self, id: usize) -> Result<(), Errno> {
        self.with_guest(id, |h, g| {
            if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                return Err(ctl::EBUSY);
            }
            if !g.reserve(&mut h.alloc, g.start_bytes()) {
                return Err(ctl::ENOMEM);
            }
            h.spawn_vmm(g)
        })
        .ok_or(ctl::ENOENT)?
    }

    /// Spawn `g`'s l4h-vmm, within `with_guest`.  The caller checked that
    /// `g` is created, without a VMM or a device root is attaching, and
    /// reserved `Guest::start_bytes`. A scheduling failure stops this
    /// guest and is reported to its caller without taking down vmmgr.
    pub fn spawn_vmm(&mut self, g: &mut Guest) -> Result<(), Errno> {
        self.info.clock_anchor = root::clock_anchor()?;
        let limits = sched::prepare_vmm(self, g).ok_or(ctl::EIO)?;
        if g.attest {
            root::trust_register(g);
        }
        let spawned = if g.hvm.is_some() {
            hvm::spawn(g, &mut self.alloc, &mut self.wins.a, &mut self.asids, &self.info, limits)
        } else {
            vmm::spawn(g, &mut self.alloc, &mut self.wins.a, &mut self.asids, &self.info, limits)
        };
        let v = match spawned {
            Ok(v) => v,
            Err(component::CreateError::AsidExhausted) => {
                l4h_rt::log!("l4h-vmmgr: create guest {} VMM: out of ASIDs", g.id);
                g.stop();
                return Err(ctl::ENOSPC);
            }
            Err(component::CreateError::Sel4(e)) => {
                l4h_rt::log!("l4h-vmmgr: create guest {} VMM scheduling: {:?}", g.id, e);
                g.stop();
                return Err(ctl::EIO);
            }
        };
        // Its CPU's PV kernels beside an HVM vCPU make room for it first.
        sched::vmm_arriving(self, g.id, g.vmm_limits.expect("VMM limits").0);
        component::start(&v);
        g.vmm = Some(v);
        Ok(())
    }

    /// Give guest `id` (before it starts) a virtio-net device on `switch`,
    /// with abi::NIC_* `flags`.  Returns the MAC.
    pub fn create_nic(&mut self, id: usize, switch: u32, mac: u64, flags: u64, no_rx_gso: bool) -> Result<u64, Errno> {
        // What root would refuse, before anything is made for the port.
        if !proto::nic_mac_ok(mac) || !proto::nic_flags_ok(flags) {
            return Err(ctl::EINVAL);
        }
        if !self.can_afford((1 << 20) + guest::DEVICE_BYTES, 0, guest::DEVICE_SLOTS) {
            return Err(ctl::ENOMEM);
        }
        self.with_guest(id, |h, g| {
            if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                return Err(ctl::EBUSY);
            }
            // Everything that can fail comes before the device is added:
            // it stays with the guest until it is destroyed.
            if g.devices.len() >= g.max_devices() {
                return Err(ctl::ENOSPC);
            }
            let d = g.devices.len();
            // The CNode of the VMM's mappings is made first, as it may not
            // fit, and an arena gives nothing back: one that root's refusal
            // (the switch, netd's ports) left unused is the next request's,
            // so refused requests take no more than one.
            let keep = match g.port_spare.take() {
                Some(keep) => keep,
                None => root::port_keep(&mut h.alloc, &mut g.arena).ok_or(ctl::ENOMEM)?,
            };
            // Then room for the device, before root gives the port.
            if !g.reserve(&mut h.alloc, guest::DEVICE_BYTES) {
                g.port_spare = Some(keep);
                return Err(ctl::ENOMEM);
            }
            let backend = match root::nic_add(&mut h.alloc, keep, id, switch, mac, flags, no_rx_gso) {
                Ok(backend) => backend,
                Err(e) => {
                    g.port_spare = Some(keep);
                    return Err(e);
                }
            };
            let mac = match &backend {
                vmm::Backend::Net { mac, .. } => mac.iter().fold(0, |m, &b| m << 8 | b as u64),
                _ => unreachable!(),
            };
            let added = g.add_device(&mut h.alloc, guest::DevKind::Virtio(1));
            assert_eq!(added, Some(d), "guest device room checked");
            g.backends.must_push((d, backend));
            Ok(mac)
        })
        .ok_or(ctl::ENOENT)?
    }

    /// Give guest `id` (before it starts) a virtio-gpu device with one
    /// scanout of `width` x `height` pixels.
    pub fn attach_gpu(&mut self, id: usize, width: u64, height: u64) -> Result<(), Errno> {
        let (Ok(width), Ok(height)) = (u32::try_from(width), u32::try_from(height)) else { return Err(ctl::EINVAL) };
        if !gpu::valid_size(width.into(), height.into()) {
            return Err(ctl::EINVAL);
        }
        let bytes = gpu::attach_bytes(width, height);
        let pages = host::gpu::display_pages(width, height);
        // The display area's mappings in vmmgr: a slot and page tables,
        // from the global allocator.
        if !self.can_afford(bytes + gpu::table_bytes(pages) + guest::DEVICE_BYTES, 0, pages + guest::DEVICE_SLOTS) {
            return Err(ctl::ENOMEM);
        }
        self.with_guest(id, |h, g| {
            if g.hvm.is_some() {
                return Err(ctl::EOPNOTSUPP);
            }
            if g.state != State::Created || g.vmm.is_some() || g.gpu.is_some() || g.root_pending {
                return Err(ctl::EBUSY);
            }
            // The guest's buffers bounce through the pool.
            if g.pool.size < l4h_abi::GPU_POOL_IMAGES * host::gpu::image_bytes(width, height) {
                return Err(ctl::EINVAL);
            }
            if g.devices.len() >= g.max_devices() {
                return Err(ctl::ENOSPC);
            }
            let backend = gpu::attach(g, &mut h.alloc, width, height)?;
            let d = g.add_device(&mut h.alloc, guest::DevKind::Virtio(16)).expect("guest device room checked");
            g.backends.must_push((d, backend));
            Ok(())
        })
        .ok_or(ctl::ENOENT)?
    }

    pub fn destroy_guest(&mut self, id: usize) -> Result<(), Errno> {
        let g = self.guests.get_mut(id).and_then(|g| g.take()).ok_or(ctl::ENOENT)?;
        let name = g.name.clone();
        self.asids.set_in_use(self.asids.in_use() - g.asids);
        // Everything of ours first, then root drains the disks and takes
        // back the I/O pool (Guest::destroy).
        g.destroy(&mut self.alloc);
        sched::reconcile(self);
        info!("l4h-vmmgr: guest {} '{}' destroyed, {} MiB free", id, name, self.alloc.free_bytes() >> 20);
        Ok(())
    }

    /// Publish the guests in the status page, for root's dashboard and
    /// monitor.
    fn publish(&self) {
        let st = unsafe { &mut *(proto::STATUS_VA as *mut proto::Status) };
        for (id, e) in st.guests.iter_mut().enumerate() {
            let p = e as *mut proto::GuestStatus;
            host::seqlock::write(unsafe { &(*p).seq }, |_| unsafe {
                match self.guest(id) {
                    None => core::ptr::addr_of_mut!((*p).state).write_volatile(0),
                    Some(g) => {
                        let state = match g.state {
                            State::Created => abi::VM_CREATED,
                            State::Running => abi::VM_RUNNING,
                            State::Stopped => abi::VM_STOPPED,
                        };
                        let mut cores = [0; proto::STATUS_CORES];
                        for (c, v) in cores.iter_mut().zip(g.vcpus.iter()) {
                            *c = v.core as u8;
                        }
                        let mut name = [0; abi::CTL_NAME_MAX];
                        let nb = g.name.as_bytes();
                        name[..nb.len().min(abi::CTL_NAME_MAX - 1)].copy_from_slice(&nb[..nb.len().min(abi::CTL_NAME_MAX - 1)]);
                        core::ptr::addr_of_mut!((*p).state).write_volatile(state as u8 + 1);
                        core::ptr::addr_of_mut!((*p).dom0).write_volatile(g.dom0 as u8);
                        core::ptr::addr_of_mut!((*p).vcpus).write_volatile(g.vcpus.len() as u8);
                        core::ptr::addr_of_mut!((*p).cap_pct).write_volatile(g.cpu_cap_pct as u8);
                        core::ptr::addr_of_mut!((*p).ram_mb).write_volatile((g.owned_ram() >> 20) as u32);
                        core::ptr::addr_of_mut!((*p).cpu).write_volatile(g.vcpus.iter().map(|v| v.usage).sum::<u32>() + g.vmm_usage);
                        core::ptr::addr_of_mut!((*p).cores).write_volatile(cores);
                        core::ptr::addr_of_mut!((*p).name).write_volatile(name);
                    }
                }
            });
        }
    }
}

/// The modules root mapped for us, as slices of MODULES_VA.
fn module(r: &proto::ModuleRange) -> Option<&'static [u8]> {
    (r.len != 0).then(|| unsafe { core::slice::from_raw_parts((proto::MODULES_VA + r.offset as usize) as *const u8, r.len as usize) })
}

fn main(info: &'static Info) -> ! {
    l4h_rt::set_failure_handler(&ctl_failure::HANDLER);
    let cfg: &'static VmmgrConfig = unsafe { info.config() };
    let slots = Slots::new(slot::CNODE.cap(), SLOT_STORAGE.take(), proto::SLOT_DYN_BASE as usize..CNODE_SLOTS);
    let mut alloc = Alloc::empty(slots, ALLOC_STORAGE.take());
    alloc.memd = Some(memd::link());
    alloc.refill();
    l4h_task::edge::minter(l4h_host::wiring::Party::Vmmgr);
    component::audit_in(alloc.slots.alloc());
    // Root made SLOT_REPLY, which cannot be replaced: ours is there, where
    // the keeper finds it if vmmgr fails, so that the caller it holds gets
    // an answer (l4h_rt::abort_trap).
    let reply = sel4::Cap::from_bits(host::SLOT_REPLY);
    slot::CNODE.cap().absolute_cptr(reply).delete().expect("delete reply object");
    let reply = ReplySlot::new(&mut alloc, reply);
    let wins = Windows {
        a: Window::new(&mut alloc, slot::VSPACE.cap(), layout::WINDOWS.base),
        b: Window::new(&mut alloc, slot::VSPACE.cap(), layout::WINDOWS.base + 4096),
    };
    let mut pools = ArrayVec::new();
    for i in 0..cfg.asid_pools as usize {
        pools.must_push((sel4::Cap::from_bits(proto::SLOT_ASID_POOL + i as u64), cfg.asids_used[i] as usize));
    }
    let asids = AsidPools::new(pools);
    let cores = cfg.cores as usize;
    let topology = topology::Topology::from_raw(cfg.topo_cpus as usize, cfg.topo_physical, cfg.topo_order)
        .with_verified(cfg.topo_verified != 0);
    let dom0_cpu0_core = cfg.dom0_cpu0_core.checked_sub(1).map(|cpu| cpu as usize);
    let info = HostInfo {
        cores,
        topology,
        dom0_cpu0_core,
        service_cpus: cfg.service_cpus,
        tsc_hz: cfg.tsc_hz,
        vtx: cfg.vtx != 0,
        cpu_id: cfg.cpu_id,
        arm_virt: cfg.arm_virt,
        has_gicv_frames: cfg.has_gicv_frames != 0,
        hyp_ep: cap::Endpoint::from_bits(host::SLOT_SERVICE_EP),
        timeslice_us: cfg.timeslice_us,
        clock_anchor: [0; 2],
        placement: core::cell::Cell::new(0),
        smt: sched::Smt::Shared,
        usable: 0,
        reserved: 0,
    };
    let info = sched::host_policy(info, cfg.smt_policy, cfg.host_cpus);
    if info.service_cpus != 0 {
        l4h_rt::log!("l4h-vmmgr: service CPUs {:#x}", info.service_cpus);
    }
    let modules = kimage::Modules::new(cfg.modules_radix as usize, cfg.modules_pages as usize);
    let kernel = module(&cfg.kernel).and_then(|k| {
        kimage::Kernel::parse(k, &modules)
            .inspect_err(|e| l4h_rt::log!("l4h-vmmgr: the guest kernel cannot be loaded: {}", e))
            .ok()
    });
    let sdk = module(&cfg.sdk).and_then(|m| kimage::Sdk::new(&modules, m));
    let mut h = Vmmgr {
        info,
        alloc,
        wins,
        asids,
        guests: GUESTS.take(),
        cfg,
        kernel,
        sdk,
        dom0_initrd: module(&cfg.dom0_initrd).unwrap_or(&[]),
        flags: root::Flags::new(cfg),
        root_ops: [const { None }; proto::MAX_PENDING],
        log_limit: l4h_host::log::RateLimit::new(),
        ctl_now: None,
        dom0_wait: None,
        dom0_usb_wait: None,
    };
    if h.kernel.is_none() {
        l4h_rt::log!("l4h-vmmgr: no guest kernel, nothing to do");
    } else {
        boot_dom0(&mut h);
    }
    h.publish();
    serve(&mut h, reply)
}

/// Build and start dom0 with root's plan (Dom0Plan).  One that cannot be
/// built is logged and given back, not a panic of vmmgr: the other guests
/// stay managed, and the serial monitor's restart-dom0 tries again.
pub fn boot_dom0(h: &mut Vmmgr) {
    let ram_base = h.kernel.as_ref().expect("guest kernel").ram_base;
    let cfg = GuestConfig {
        name: "dom0",
        ram: h.cfg.dom0_mem as usize,
        vcpus: h.cfg.dom0_vcpus as usize,
        io_pool: h.cfg.dom0_io_pool as usize,
        // The config file's: plan() refuses more than MAX_VSPACES, and
        // fewer than one per vCPU, which this gives at least.
        vspaces: match h.cfg.dom0_vspaces {
            0 => guest::DEFAULT_VSPACES,
            n => n as usize,
        }
        .max(h.cfg.dom0_vcpus as usize),
        ram_base,
        dom0: true,
        hvm: false,
        // Never a lease: dom0 must come up on any host.
        smt: Some(sched::Smt::Shared),
    };
    let Ok(id) = h.create_guest(&cfg) else {
        l4h_rt::log!("l4h-vmmgr: cannot create dom0; the serial monitor's restart-dom0 tries again");
        return;
    };
    // Count the actual console/control, memory and attestation devices
    // before attaching anything. A placeholder still needs a device slot.
    let used = h.guest(id).unwrap().devices.len();
    let total = used + h.cfg.dom0_disks as usize + h.cfg.dom0_nics as usize + h.cfg.dom0_usbs as usize;
    if total > MAX_GUEST_DEVICES {
        l4h_rt::log!("l4h-vmmgr: dom0 device plan needs {} slots ({} built-in, {} disks, {} NICs); limit is {}",
            total, used, h.cfg.dom0_disks, h.cfg.dom0_nics, MAX_GUEST_DEVICES);
        return dom0_failed(h, id, "too many devices");
    }
    dom0_disks(h, id, 0);
}

/// dom0 `id` cannot be built: give it back.
fn dom0_failed(h: &mut Vmmgr, id: usize, why: &str) {
    l4h_rt::log!("l4h-vmmgr: cannot boot dom0: {}; the serial monitor's restart-dom0 tries again", why);
    (h.dom0_wait, h.dom0_usb_wait) = (None, None);
    let _ = h.destroy_guest(id);
}

/// How long dom0's boot waits for a disk controller root answers EBUSY
/// for (another attachment or a provisioning write uses its staging, its
/// ring is full, the last dom0's disks are being let go) before it takes
/// a placeholder for the disk.
const DOM0_DISK_WAIT_MS: u64 = 10_000;

/// How long dom0's boot waits for a USB controller root answers EBUSY for
/// (the firmware is resetting it: root looks for a few milliseconds and no
/// longer, as it serves every guest) before dom0 starts without it.
const DOM0_USB_WAIT_MS: u64 = 1000;

/// dom0's boot waits for a busy controller: boot disk `k` of dom0 `id`
/// (`instance`), or its `k`th USB controller, is tried again on vmmgr's
/// timer, until `until` (ticks).
#[derive(Clone, Copy)]
pub struct Dom0Wait {
    id: usize,
    instance: u64,
    k: usize,
    until: u64,
}

/// Attach dom0's boot disks from the `k`th on, which root answers later,
/// then go on (dom0_finish).  Root keeps every boot disk range reserved,
/// even if its driver cannot attach.  Preserve the disk's position so later
/// devices keep their names.
fn dom0_disks(h: &mut Vmmgr, id: usize, mut k: usize) {
    while k < h.cfg.dom0_disks as usize {
        let cfg = h.cfg;
        let d = &cfg.dom0_disk[k];
        match h.attach_disk(id, d.disk as usize, 0, d.start, d.sectors, (0, 0), Then::Dom0Boot { k }) {
            Ok(()) => {
                // Pending now (root_pending): not tried again meanwhile.
                h.dom0_wait = None;
                return;
            }
            Err(e) => if !dom0_no_disk(h, id, k, e) { return },
        }
        k += 1;
    }
    h.dom0_wait = None;
    dom0_finish(h, id);
}

/// Root answered dom0's boot disk `k` with `r`: the next, unless this dom0
/// (`instance`) is gone.
fn dom0_disk_done(h: &mut Vmmgr, id: usize, instance: u64, k: usize, r: Result<(), Errno>) {
    if h.guest(id).is_none_or(|g| g.instance != instance) {
        return;
    }
    if let Err(e) = r {
        if !dom0_no_disk(h, id, k, e) {
            return;
        }
    }
    dom0_disks(h, id, k + 1);
}

/// vmmgr's timer: try the boot disk, or the USB controller, dom0 waits
/// for again.
fn dom0_retry(h: &mut Vmmgr) {
    if let Some(w) = h.dom0_wait {
        if h.guest(w.id).is_none_or(|g| g.instance != w.instance) {
            h.dom0_wait = None;
        } else {
            dom0_disks(h, w.id, w.k);
        }
    }
    if let Some(w) = h.dom0_usb_wait {
        if h.guest(w.id).is_none_or(|g| g.instance != w.instance) {
            h.dom0_usb_wait = None;
        } else {
            dom0_usbs(h, w.id, w.k);
        }
    }
}

/// dom0's boot disk `k` cannot be attached (`e`): whether boot goes on,
/// with a zero-capacity placeholder.  A busy controller is waited for
/// (dom0_retry), a while, rather than dom0 losing its disk to another
/// guest's attachment; dom0 without a placeholder is given back.
fn dom0_no_disk(h: &mut Vmmgr, id: usize, k: usize, e: Errno) -> bool {
    let now = rdtsc();
    if e == ctl::EBUSY {
        let instance = h.guest(id).map_or(0, |g| g.instance);
        let until = match h.dom0_wait {
            Some(w) if w.id == id && w.instance == instance && w.k == k => w.until,
            _ => now.saturating_add(h.info.tsc_hz.saturating_mul(DOM0_DISK_WAIT_MS) / 1000),
        };
        if now < until {
            h.dom0_wait = Some(Dom0Wait { id, instance, k, until });
            return false;
        }
    }
    h.dom0_wait = None;
    let d = &h.cfg.dom0_disk[k];
    l4h_rt::log!("l4h-vmmgr: disk {} window {}:{} unavailable to dom0: error {}; using zero-capacity device",
        d.disk, d.start, d.sectors, e);
    if h.attach_dummy_disk(id).is_err() {
        dom0_failed(h, id, "no room for a disk placeholder");
        return false;
    }
    true
}

/// dom0's NICs and USB controllers, after which it starts.
fn dom0_finish(h: &mut Vmmgr, id: usize) {
    for n in &h.cfg.dom0_nic[..h.cfg.dom0_nics as usize] {
        let r = u32::try_from(n.switch).map_err(|_| ctl::EINVAL)
            .and_then(|sw| h.create_nic(id, sw, n.mac, 0, n.no_rx_gso != 0));
        if let Err(e) = r {
            l4h_rt::log!("l4h-vmmgr: cannot give dom0 a NIC on switch {}: error {}", n.switch, e);
        }
    }
    dom0_usbs(h, id, 0);
}

/// dom0's USB controllers from the `k`th on, in their order (which is
/// their numbers in dom0), then it starts (dom0_start).  One that root
/// says is busy is tried again on vmmgr's timer for DOM0_USB_WAIT_MS
/// (dom0_retry) before dom0 goes without it.
fn dom0_usbs(h: &mut Vmmgr, id: usize, from: usize) {
    for k in from..h.cfg.dom0_usbs as usize {
        let c = h.cfg.dom0_usb[k];
        let Err(e) = h.attach_usb(id, c as usize) else { continue };
        let now = rdtsc();
        if e == ctl::EBUSY {
            let instance = h.guest(id).map_or(0, |g| g.instance);
            let until = match h.dom0_usb_wait {
                Some(w) if w.id == id && w.instance == instance && w.k == k => w.until,
                _ => now.saturating_add(h.info.tsc_hz.saturating_mul(DOM0_USB_WAIT_MS) / 1000),
            };
            if now < until {
                h.dom0_usb_wait = Some(Dom0Wait { id, instance, k, until });
                return;
            }
        }
        l4h_rt::log!("l4h-vmmgr: cannot give dom0 USB controller {}: error {}", c, e);
    }
    h.dom0_usb_wait = None;
    dom0_start(h, id);
}

/// dom0's image, and it starts.
fn dom0_start(h: &mut Vmmgr, id: usize) {
    let cmdline = &h.cfg.dom0_cmdline;
    let cmdline = &cmdline[..cmdline.iter().position(|&c| c == 0).unwrap_or(cmdline.len())];
    let booted = h.with_guest(id, |h, g| {
        let kernel = h.kernel.as_ref().unwrap();
        // As CTL_VM_START: the boot blocks it fills with frames, reserved
        // first (block_frames's allocations panic).
        let Some((bytes, slots)) = g.boot_cost(kernel.end, (kernel.initrd_gpa(), h.dom0_initrd.len())) else {
            return false;
        };
        if !h.can_afford(bytes, 0, slots) || !g.reserve(&mut h.alloc, bytes) {
            return false;
        }
        guest::boot_with(g, &mut h.alloc, &mut h.wins.a, &h.info, kernel, h.dom0_initrd, cmdline)
    });
    if booted != Some(true) {
        return dom0_failed(h, id, "its image does not fit");
    }
    if let Err(e) = h.start_guest(id) {
        l4h_rt::log!("l4h-vmmgr: dom0's l4h-vmm: error {}", e);
        dom0_failed(h, id, "it cannot start");
    }
}

/// Add the disk device of `backend` to `g` as device `d`, the index root
/// made the channel for.  attach_disk checked there was room and, while
/// root_pending, nothing else can add a device or spawn the VMM, so this
/// holds; should it not, the channel is given back rather than vmmgr
/// panicking or the channel landing on another device.
fn add_disk(h: &mut Vmmgr, g: &mut Guest, d: usize, backend: vmm::Backend) -> Result<(), Errno> {
    if g.state != State::Created || g.vmm.is_some() || g.devices.len() != d {
        root::disk_backend_drop(&mut h.alloc, backend);
        return Err(ctl::EBUSY);
    }
    // attach_disk made room, which what ran meanwhile (other guests'
    // requests too) may have used: its bytes and slots.
    if h.alloc.slots.available() < guest::DEVICE_SLOTS || !g.reserve(&mut h.alloc, guest::DEVICE_BYTES) {
        root::disk_backend_drop(&mut h.alloc, backend);
        return Err(ctl::ENOMEM);
    }
    let Some(added) = g.add_device(&mut h.alloc, guest::DevKind::Virtio(2)) else {
        root::disk_backend_drop(&mut h.alloc, backend);
        return Err(ctl::ENOSPC);
    };
    debug_assert_eq!(added, d);
    g.backends.must_push((d, backend));
    Ok(())
}

/// Guest `id` runs no more: its kernel or VMM faulted, or it asked to
/// stop. Replace dom0 unless it powered off. Stop any other guest.
fn end_guest(h: &mut Vmmgr, id: usize, reason: u32) {
    if reason != abi::VM_STOP_OFF && h.guest(id).is_some_and(|g| g.dom0) {
        restart_dom0(h, id);
        return;
    }
    if let Some(Some(g)) = h.guests.get_mut(id) {
        // A second notification must not change the first cause of death.
        if g.state != State::Stopped {
            g.stop_reason = reason;
        }
        g.stop();
        // Its neighbours' limits follow at once (an HVM guest's PV
        // neighbours have SC_K whole again).
        sched::reconcile(h);
    }
    if h.guests.iter().flatten().all(|g| g.state != State::Running) {
        info!("l4h-vmmgr: all guests stopped");
    }
}

/// dom0 rebooted or crashed: replace it.  Other guests keep running; the
/// new dom0 finds them with the control API.
pub fn restart_dom0(h: &mut Vmmgr, id: usize) {
    // A dom0 that crashes as it boots would log each time.
    if let Some(s) = h.log_limit.allow(id, rdtsc(), h.info.tsc_hz) {
        l4h_rt::log!("l4h-vmmgr: restarting dom0{}", s);
    }
    let _ = h.destroy_guest(id);
    boot_dom0(h);
}

fn rdtsc() -> u64 {
    host::ticks::now()
}

/// vmmgr's periodic timer: balancer and watchdog.
const IDLE_BALANCE_MS: u64 = 500;
const IDLE_TICKS_THRESHOLD: u32 = 10;

fn arm_timer_ms(info: &HostInfo, ms: u64) -> u64 {
    let deadline = rdtsc() + info.tsc_hz * ms / 1000;
    set_timer(deadline);
    deadline
}

fn is_idle(h: &Vmmgr) -> bool {
    if h.dom0_wait.is_some() || h.dom0_usb_wait.is_some() {
        return false;
    }
    h.guests.iter().flatten().all(|g| {
        if g.state == State::Created {
            return false;
        }
        if g.state == State::Running {
            return g.vmm_boosted && g.vmm_usage < 50 && g.vcpus.iter().all(|v| v.usage < 50);
        }
        true
    })
}

fn set_timer(deadline: u64) {
    let tcb = slot::TCB.cap();
    sel4::with_ipc_buffer_mut(|ipc| ipc.inner_mut().seL4_TCB_SetTimer(tcb.bits(), deadline, recv::TIMER));
}

fn watchdog_dump(h: &Vmmgr) {
    for g in h.guests.iter().flatten() {
        if g.state != State::Running {
            continue;
        }
        // An HVM guest's vCPU threads are l4h-hvm's: their registers are
        // not the guest's.
        if g.hvm.is_some() {
            continue;
        }
        for (v, vcpu) in g.vcpus.iter().enumerate() {
            match vcpu.ktcb.tcb_read_all_registers(false) {
                Ok(r) => l4h_rt::log!(
                    "l4h-vmmgr: watchdog: guest {} vCPU {} rip={:#x} rsp={:#x}",
                    g.id, v, *r.pc(), *r.sp()
                ),
                Err(e) => l4h_rt::log!("l4h-vmmgr: watchdog: guest {} vCPU {}: {:?}", g.id, v, e),
            }
        }
    }
}


/// vmmgr's thread: calls from guests' VMMs, faults of guest kernels and
/// VMMs, root's notices and dom0's control requests, and the timer.
struct Serve<'a> {
    h: &'a mut Vmmgr,
    next_watchdog: u64,
    last_balance: u64,
    deadline: u64,
    idle_ticks: u32,
}

impl Serve<'_> {
    fn wake_fast_balance(&mut self) {
        self.idle_ticks = 0;
        let fast = rdtsc() + self.h.info.tsc_hz * sched::BALANCE_MS / 1000;
        if self.deadline > fast {
            self.deadline = fast;
            set_timer(fast);
        }
    }
}

fn serve(h: &mut Vmmgr, reply: ReplySlot) -> ! {
    let deadline = arm_timer_ms(&h.info, sched::BALANCE_MS);
    let next_watchdog = rdtsc() + h.info.tsc_hz * h.cfg.watchdog_secs;
    let hyp_ep = h.info.hyp_ep;
    l4h_ipc::run(hyp_ep, reply, &mut Serve { h, next_watchdog, last_balance: rdtsc(), deadline, idle_ticks: 0 })
}

impl l4h_ipc::Server for Serve<'_> {
    const SIGNALS: u64 = recv::SIGNALS;
    const FAULT: u64 = recv::FAULT;
    type Sender = proto::Sender;

    fn notification(&self) -> Option<l4h_ipc::Bound> {
        Some(l4h_ipc::Bound::new(slot::TCB.cap(), slot::NTFN.cap()))
    }

    fn rebound(&mut self) {
        set_timer(self.deadline);
    }

    fn received(&mut self) {
        self.h.alloc.refill();
    }

    fn signal(&mut self, badge: u64) {
        let h = &mut *self.h;
        if badge & recv::MAILBOX != 0 {
            root_notices(h);
        }
        if badge & recv::CTL_KICK != 0 {
            ctl::kicked(h);
        }
        if badge & (recv::MAILBOX | recv::CTL_KICK) != 0 {
            self.wake_fast_balance();
        }
        if badge & recv::TIMER != 0 {
            let h = &mut *self.h;
            let now = rdtsc();
            sched::balance(h, (now - self.last_balance) * 1_000_000 / h.info.tsc_hz, now);
            self.last_balance = now;
            if h.cfg.watchdog_secs != 0 && rdtsc() >= self.next_watchdog {
                watchdog_dump(h);
                self.next_watchdog = rdtsc() + h.info.tsc_hz * h.cfg.watchdog_secs;
            }
            dom0_retry(h);
            if is_idle(h) {
                self.idle_ticks = self.idle_ticks.saturating_add(1);
            } else {
                self.idle_ticks = 0;
            }
            let ms = if self.idle_ticks >= IDLE_TICKS_THRESHOLD { IDLE_BALANCE_MS } else { sched::BALANCE_MS };
            self.deadline = arm_timer_ms(&h.info, ms);
        }
    }

    fn fault(&mut self, badge: u64, info: &sel4::MessageInfo) {
        let h = &mut *self.h;
        let id = recv::ID.get(badge) as usize;
        let fault = sel4::with_ipc_buffer(|b| sel4::Fault::new(b, info));
        if let Some(s) = h.log_limit.allow(id, rdtsc(), h.info.tsc_hz) {
            if badge & recv::COMPONENT != 0 {
                l4h_rt::log!("l4h-vmmgr: guest {:#x}'s l4h-vmm fault: {:x?}{}", id, fault, s);
            } else {
                let vcpu = recv::VCPU.get(badge) as usize;
                l4h_rt::log!("l4h-vmmgr: guest {} vCPU {} kernel fault: {:x?}{}", id, vcpu, fault, s);
            }
        }
        // Without its kernel, or its device model (a guest whose VMM is
        // gone cannot be served), the guest cannot go on.
        let reason = if badge & recv::COMPONENT != 0 { abi::VM_STOP_VMM_FAULT } else { abi::VM_STOP_KERNEL_FAULT };
        end_guest(h, id, reason);
    }

    fn call(&mut self, from: proto::Sender, badge: u64, info: &sel4::MessageInfo) -> Option<sel4::MessageInfo> {
        match from {
            // The VMMs' component ids are their guests'.
            proto::Sender::Vmm(g) if g < MAX_GUESTS => {
                l4h_ipc::serve::<call::Proto>(info, |label, args, out| {
                    let res = call::serve(&mut VmmCalls(self.h), label, args, from, out);
                    self.wake_fast_balance();
                    res
                })
            }
            _ => {
                self.unknown(badge, info);
                self.wake_fast_balance();
                Some(l4h_ipc::refuse())
            }
        }
    }

    fn unknown(&mut self, badge: u64, info: &sel4::MessageInfo) {
        let h = &mut *self.h;
        if let Some(s) = h.log_limit.allow(recv::ID.get(badge) as usize, rdtsc(), h.info.tsc_hz) {
            l4h_rt::log!("l4h-vmmgr: unknown call {} badged {:#x}{}", info.label(), badge, s);
        }
    }

    fn next(&mut self) -> l4h_ipc::Next {
        self.h.publish();
        l4h_ipc::Next::Wait
    }
}

/// Root's notices, in our mailbox (l4h_host::vmmgr::call, from Root).
fn root_notices(h: &mut Vmmgr) {
    let mut calls = VmmCalls(h);
    if l4h_rt::mailbox::serve(|label, args, out| call::serve(&mut calls, label, args, proto::Sender::Root, out)) {
        l4h_rt::mailbox::signal();
    }
}

/// The VMMs' calls, as l4h_host::vmmgr::call declares them.
struct VmmCalls<'a>(&'a mut Vmmgr);

impl call::Server for VmmCalls<'_> {
    fn vmm_ready(&mut self, from: proto::Sender) -> Result<(), Errno> {
        let proto::Sender::Vmm(id) = from else { return Err(EINVAL) };
        // Only a freshly built guest starts: a second VmmReady, or one from
        // the VMM of a running or stopped guest, must not reset vCPU 0.
        sched::start(self.0, id)
    }

    fn guest_power(&mut self, from: proto::Sender, how: u64) -> Result<(), Errno> {
        let proto::Sender::Vmm(id) = from else { return Err(EINVAL) };
        let h = &mut *self.0;
        let (reason, label) = match how {
            abi::POWER_OFF => (abi::VM_STOP_OFF, "power off"),
            abi::POWER_REBOOT => (abi::VM_STOP_REBOOT, "reboot"),
            abi::POWER_CRASH => (abi::VM_STOP_CRASH, "kernel panic"),
            _ => (abi::VM_STOP_OTHER, "unknown"),
        };
        if let Some(s) = h.log_limit.allow(id, rdtsc(), h.info.tsc_hz) {
            info!("l4h-vmmgr: guest {} power request {} ({}){}", id, how, label, s);
        }
        end_guest(h, id, reason);
        // The caller, the guest's VMM, is stopped or destroyed with it.
        Err(l4h_host::wire::NO_REPLY)
    }

    fn op_done(&mut self, _: proto::Sender, token: usize) -> Result<(), Errno> {
        if token >= proto::MAX_PENDING {
            return Err(EINVAL);
        }
        let mut done = [0; proto::MAX_PENDING / 64];
        done[token / 64] = 1 << (token % 64);
        self.0.root_done(done);
        Ok(())
    }

    fn attest_done(&mut self, _: proto::Sender, guest: usize) -> Result<(), Errno> {
        let h = &mut *self.0;
        let g = h.guests.get(guest).and_then(|g| g.as_ref()).ok_or(EINVAL)?;
        if g.hvm.is_some() {
            // Its l4h-hvm has the device (hvm.rs).
            if g.attest {
                hvm::signal_attest(g, &mut h.alloc);
            }
        } else if let Some(d) = g.devices.iter().position(|d| d.kind == guest::DevKind::Attest) {
            g.raise_event(&mut h.alloc, guest::dev_event(d));
        }
        Ok(())
    }

    fn destroy(&mut self, _: proto::Sender, guest: usize) -> Result<(), Errno> {
        let h = &mut *self.0;
        if !h.guest(guest).is_some_and(|g| !g.dom0) {
            l4h_rt::log!("l4h-vmmgr: monitor: destroy {} refused", guest);
            return Err(EINVAL);
        }
        let _ = h.destroy_guest(guest);
        Ok(())
    }

    fn restart_dom0(&mut self, _: proto::Sender) -> Result<(), Errno> {
        let h = &mut *self.0;
        match h.guests.iter().flatten().find(|g| g.dom0).map(|g| g.id) {
            Some(id) => restart_dom0(h, id),
            None if h.kernel.is_some() => boot_dom0(h),
            None => {}
        }
        Ok(())
    }
}

l4h_rt::component!(main, no_heap);
