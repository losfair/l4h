//! l4h-vmmgr, the guest manager (DESIGN.md §10.3): spawning it with what it
//! needs, and serving its calls (l4h_host::vmmgr).
//!
//! vmmgr builds and runs the guests.  Root keeps what devices reach: each
//! guest's I/O pool, disk channels and netd ports, made here when vmmgr
//! asks (`RootGuest`), and taken back when it is done with the guest.  The
//! addresses root gives the IOMMU, blkd and netd are all its own: vmmgr
//! passes guest ids, disk numbers, windows and sizes.


use l4h_host::errno::Errno;
use sel4::{CapRights, ObjectBlueprint, VmAttributes, cap, cap_type};

use l4h_abi as abi;
use l4h_host as host;
use l4h_host::fixed::ArrayVec;
use l4h_host::root::{Later, NewGuest, Sender, Vals as RootVals, call as root_call};
use l4h_host::vmmgr::{self as proto, VmmgrConfig, call::Request as Notice};

use l4h_host::wire::Cap;
use l4h_ipc::kind_of;

use crate::mailbox::Mailbox;

use crate::blkd::{self, Channel};
use crate::bootmod::Modules;
use crate::component::{self, Component, SpawnArgs, abs_of, root_cap};
use crate::mem::{Arena, Dest, Slot};
use crate::netd::Netd;
use crate::vspace::{FRAME_BP, map_frame};
use crate::{Host, MAX_GUESTS, ctl};

static VMMGR_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/l4h-vmmgr.elf"));

const PAGE: usize = 4096;
/// Devices a guest can have (console, control, virtio).
pub use l4h_host::MAX_GUEST_DEVICES;
/// Bounds of a guest's I/O pool (a power of two).
const IO_POOL_MIN: usize = 1 << 20;
const IO_POOL_MAX: usize = 256 << 20;
/// Default size of dom0's I/O pool, when its vNICs need less.
pub const IO_POOL_DEFAULT: usize = 4 << 20;

/// Where root maps the pages it shares with vmmgr.
const STATUS_VA: usize = crate::layout::VMMGR_PAGES.base;
const RESULT_VA: usize = STATUS_VA + proto::STATUS_PAGES * PAGE;
/// dom0's control data area (the source of CTL_BLK_WRITE).
pub const CTL_DATA_VA: usize = crate::layout::CTL_DATA.base;

/// The I/O pool of a guest: physically contiguous memory at `paddr`,
/// which the guest sees at `gpa`.
#[derive(Clone, Copy)]
pub struct Pool {
    pub gpa: usize,
    pub paddr: usize,
    pub size: usize,
}

/// What root made for a guest of vmmgr's.
pub struct RootGuest {
    pub id: usize,
    pub instance: u64,
    pub dom0: bool,
    /// The pool, disk channels and port memory: revoked at GUEST_DEL.
    pub arena: Arena,
    pub pool: Pool,
    /// The CNode of the pool's frames, carved from an Untyped of the
    /// arena's own: (that Untyped's physical address, the CNode's root
    /// slot).  It holds the frames' original capabilities, so a pool
    /// kept out of use keeps it too (`keep_pool_cnode`).
    pub pool_cnode: (usize, Slot),
    /// Its l4h-vmm's notification, which root makes: backends signal it
    /// (badged).
    pub vmm_ntfn: component::Obj<component::p::Vmm, component::o::Notification>,
    /// Disk windows attached to the guest: (controller, blkd client).
    pub disks: ArrayVec<(usize, usize), MAX_GUEST_DEVICES>,
    /// netd ports of its virtio-net devices.
    pub ports: ArrayVec<usize, MAX_GUEST_DEVICES>,
    /// It has an attestation device (trustd.rs).
    pub attest: bool,
    /// vmmgr registered its start with trustd (`trust_register`): once.
    pub registered: bool,
    /// USB controllers it has (usb.rs), in the order attached: the
    /// position is its USB number.
    pub usbs: ArrayVec<usize, { host::usb::MAX_GUEST_USB }>,
}

/// vmmgr, as root keeps it.
pub struct Vmmgr {
    comp: Component,
    #[allow(dead_code)]
    arena: Arena,
    /// Root's notices to vmmgr (l4h_host::vmmgr::call), and those that wait
    /// for room in its ring: answers by token, guests trustd answered
    /// (which also wait for vmmgr to take the guest's last notice, and for
    /// the guest's allowance: trust::AttestNotices), and one monitor
    /// command.
    mailbox: Mailbox<proto::call::Proto>,
    ops_waiting: [u64; proto::MAX_PENDING / 64],
    attest: host::trust::AttestNotices,
    monitor_waiting: Option<Notice>,
}

impl Vmmgr {
    /// Root has the answer of pending request `token`.
    fn op_done(&mut self, token: usize) {
        self.ops_waiting[token / 64] |= 1 << (token % 64);
        self.flush();
    }

    /// trustd answered guest `id`: vmmgr raises its device's event.
    /// However often trustd says so, the guest has one notice in the ring
    /// at a time, and a bounded number between two timer ticks.
    pub fn attest_done(&mut self, id: usize) {
        self.attest.answered(id);
        self.flush();
    }

    /// Root's timer: the guests' allowance of attestation notices is new.
    pub fn attest_tick(&mut self) {
        self.attest.tick();
        self.flush();
    }

    pub fn attest_needs_tick(&self) -> bool {
        self.attest.needs_tick()
    }

    /// Have vmmgr run a monitor command (Notice::Destroy, RestartDom0);
    /// false if the last one still waits for room.
    pub fn monitor(&mut self, cmd: Notice) -> bool {
        if self.monitor_waiting.is_some() {
            return false;
        }
        self.monitor_waiting = Some(cmd);
        self.flush();
        true
    }

    /// vmmgr took notices: post those that waited for room, or for the
    /// guest's last one to be taken.
    pub fn poll(&mut self) {
        while let Some((k, _)) = self.mailbox.answer() {
            self.attest.taken(k);
        }
        self.flush();
    }

    /// Post what waits, while the ring has room.
    fn flush(&mut self) {
        for w in 0..self.ops_waiting.len() {
            while self.ops_waiting[w] != 0 {
                let t = self.ops_waiting[w].trailing_zeros() as usize;
                if self.mailbox.send(&Notice::OpDone { token: 64 * w + t }).is_none() {
                    return;
                }
                self.ops_waiting[w] &= !(1 << t);
            }
        }
        while let Some(g) = self.attest.next() {
            let Some(k) = self.mailbox.send(&Notice::AttestDone { guest: g }) else { return };
            self.attest.posted(g, k);
        }
        if let Some(cmd) = self.monitor_waiting.clone() {
            if self.mailbox.send(&cmd).is_some() {
                self.monitor_waiting = None;
            }
        }
    }

    /// Guest `id` as vmmgr last reported it.
    pub fn guest(&self, id: usize) -> Option<proto::GuestStatus> {
        let st = unsafe { &*(STATUS_VA as *const proto::Status) };
        let e = st.guests.get(id)?;
        // A few tries: vmmgr rewrites the page after every request.
        (0..16).find_map(|_| e.read()).filter(|g| g.state != 0)
    }

    /// CPU time vmmgr used since the last call, in timer ticks.
    pub fn consumed(&self) -> u64 {
        crate::sched_consumed(self.comp.sc)
    }
}

/// dom0's disks and vNICs, which root chooses at boot (it makes the
/// switches): the same for every dom0 vmmgr starts.
#[derive(Default)]
pub struct Dom0Plan {
    pub io_pool: usize,
    pub disks: ArrayVec<proto::Dom0Disk, { proto::DOM0_MAX_DISKS }>,
    pub nics: ArrayVec<proto::Dom0Nic, { proto::DOM0_MAX_NICS }>,
    /// USB controllers (usb.rs indices), from dom0_usb.
    pub usbs: ArrayVec<u64, { host::usb::MAX_GUEST_USB }>,
}

/// The vmmgr configuration under construction.
static CONFIG: l4h_host::fixed::Scratch<core::mem::MaybeUninit<VmmgrConfig>> =
    l4h_host::fixed::Scratch::new(core::mem::MaybeUninit::zeroed());

/// Spawn vmmgr, the last component: give it the modules guests boot from,
/// the CPUs' scheduling controls and the ASID pools, and endpoints to memd
/// and trustd's flags.
pub fn spawn(h: &mut Host, modules: &Modules, plan: &Dom0Plan) -> Vmmgr {
    let dom0_cpu0_core = h.cfg.dom0_cpu0_core.filter(|&cpu| {
        if !h.info.topology_known || cpu >= h.info.cores || h.info.topology.physical_cores() < 2 {
            return false;
        }
        let physical = h.info.topology.core(cpu);
        let shares_core = |other| h.info.topology.core(other) == physical;
        !shares_core(0)
            && !(h.trustd.is_some() && shares_core(h.info.cores - 1))
            && !(0..crate::nicd::nics().len()).any(|i| shares_core(crate::nicd::service_core(h.info.cores, i)))
    });
    if let Some(cpu) = h.cfg.dom0_cpu0_core.filter(|_| dom0_cpu0_core.is_none()) {
        log!("l4h-root: cannot reserve CPU {} for dom0 vCPU 0; check CPU topology and host services", cpu);
    }
    // The modules, page after page at MODULES_VA, and their frames.
    let mods = ["guest-kernel", "guest-sdk", "dom0-initrd"].map(|name| modules.iter().find(|m| m.name == name).map(|m| m.data));
    let frames = modules.frames();
    let page_range = |d: &[u8]| {
        let p = d.as_ptr() as usize;
        (p & !(PAGE - 1))..(p + d.len()).next_multiple_of(PAGE)
    };
    // A module some page of which has no known frame stays root's.
    let mods = mods.map(|m| m.filter(|d| !d.is_empty() && page_range(d).step_by(PAGE).all(|va| frames.get(va).is_some())));
    let pages: usize = mods.iter().flatten().map(|d| page_range(d).len() / PAGE).sum();
    let radix = pages.max(1).next_power_of_two().trailing_zeros() as usize;
    assert!(pages * PAGE <= proto::MODULES_SIZE, "l4h-root: boot modules too large for vmmgr");

    let bits = proto::CNODE_BITS;
    let mut arena = h.alloc
        .arena((32 << bits) + 2 * (32 << radix) + (pages / 512 + 64) * PAGE + (4 << 20))
        .expect("memory for vmmgr");
    let mut ranges = [proto::ModuleRange::default(); 3];
    // Its ASID pools: fresh ones of its own, made now (none can be made
    // without ASIDControl, which stays here).  Its own VSpace's ASID is
    // root's, as every component's.
    let pools = h.asids.hand_over(&mut h.alloc);
    let comp = CONFIG.with(|cfg| {
        *cfg = core::mem::MaybeUninit::zeroed();
        let cfg = unsafe { cfg.assume_init_mut() };
        cfg.cores = h.info.cores as u64;
        cfg.tsc_hz = h.info.tsc_hz;
        cfg.timeslice_us = h.info.timeslice_us;
        cfg.cpu_id = h.info.cpu_id;
        let (cpus, physical, order) = h.info.topology.raw();
        (cfg.topo_cpus, cfg.topo_physical, cfg.topo_order) = (cpus as u64, physical, order);
        cfg.topo_verified = (h.info.topology.verified() && !crate::partition::cores_unverified()) as u64;
        cfg.service_cpus = h.info.service.mask();
        cfg.host_cpus = crate::nicd::host_cpus(h)
            | if h.trustd.is_some() { 1u128 << (h.info.cores - 1) } else { 0 };
        cfg.watchdog_secs = h.cfg.watchdog_secs as u64;
        cfg.trust = h.trustd.is_some() as u64;
        cfg.vtx = h.info.vtx as u64;
        cfg.arm_virt = h.info.arm_virt;
        cfg.has_gicv_frames = h.info.gicv_frames.is_some() as u64;
        cfg.modules_radix = radix as u64;
        cfg.modules_pages = pages as u64;
        let mut at = 0;
        for (r, m) in ranges.iter_mut().zip(mods.iter()) {
            let Some(d) = m else { continue };
            let range = page_range(d);
            *r = proto::ModuleRange { offset: (at + d.as_ptr() as usize % PAGE) as u64, len: d.len() as u64 };
            at += range.len();
        }
        (cfg.kernel, cfg.sdk, cfg.dom0_initrd) = (ranges[0], ranges[1], ranges[2]);
        // The config file's: vmmgr refuses what it cannot give.
        cfg.dom0_mem = (h.cfg.dom0_mem_mb as u64).saturating_mul(1 << 20);
        cfg.dom0_vcpus = h.cfg.dom0_vcpus.min(h.info.cores).max(1) as u64;
        cfg.dom0_cpu0_core = dom0_cpu0_core.map_or(0, |cpu| cpu as u64 + 1);
        cfg.dom0_io_pool = plan.io_pool as u64;
        cfg.dom0_vspaces = h.cfg.dom0_vspaces as u64;
        cfg.smt_policy = h.cfg.smt_policy;
        cfg.dom0_disks = plan.disks.len() as u64;
        cfg.dom0_disk[..plan.disks.len()].copy_from_slice(&plan.disks);
        cfg.dom0_nics = plan.nics.len() as u64;
        cfg.dom0_nic[..plan.nics.len()].copy_from_slice(&plan.nics);
        cfg.dom0_usbs = plan.usbs.len() as u64;
        cfg.dom0_usb[..plan.usbs.len()].copy_from_slice(&plan.usbs);
        let cmdline = h.cfg.dom0_cmdline.as_bytes();
        let n = cmdline.len().min(abi::CMDLINE_SIZE - 1);
        cfg.dom0_cmdline[..n].copy_from_slice(&cmdline[..n]);
        // Fresh: no ASID used in any (asids_used stays zero).
        cfg.asid_pools = pools.len() as u64;
        let cfg_bytes = unsafe {
            core::slice::from_raw_parts(cfg as *const VmmgrConfig as *const u8, core::mem::size_of::<VmmgrConfig>())
        };
        let args = SpawnArgs {
            id: proto::VMMGR_ID,
            kind: host::KIND_VMMGR,
            elf: VMMGR_ELF,
            // Above the guests and their VMMs, which it configures.
            prio: host::PRIO_SERVICE,
            budget_us: h.info.timeslice_us,
            period_us: h.info.timeslice_us,
            config: cfg_bytes,
            ntfn: None,
            service_ep: None,
            cnode: None,
            cnode_bits: Some(bits),
        };
        component::create(
            &args, &mut h.alloc, &mut arena, &mut h.wins.a,
            &mut |alloc, vspace| h.asids.assign(alloc, vspace), &h.info.spawn_context(0),
        )
    });

    // The VMMs' lanes, to give each its own: none of another writer's.
    for i in 0..host::log::VMM_PAGES {
        comp.give(proto::SLOT_LOG_FRAMES + i as u64,
            cap::Granule::from_bits(h.info.log_frames + i as u64), CapRights::read_write());
    }
    let serial = h.info.serial_lanes();
    for i in 0..host::serial::VMM_PAGES {
        comp.give(proto::SLOT_SERIAL_FRAMES + i as u64, cap::Granule::from_bits(serial + i as u64), CapRights::read_write());
    }
    for core in 0..h.info.cores {
        comp.give(proto::SLOT_SCHED_CONTROL + core as u64, h.info.sched_control(core), CapRights::all());
    }
    // Its own context: it holds every CPU's SchedControl already, and
    // moves itself to read guests' contexts where they run.
    comp.give(proto::SLOT_SELF_SC, comp.sc, CapRights::all());
    for (i, &pool) in pools.iter().enumerate() {
        comp.give(proto::SLOT_ASID_POOL + i as u64, pool, CapRights::all());
    }
    // The GICv2 virtual CPU interface, which the guests' KVM maps into
    // its VMs (L4H_SLOT_GICV).
    if let Some(frames) = h.info.gicv_frames {
        for (i, f) in frames.into_iter().enumerate() {
            comp.give(proto::SLOT_GICV_FRAMES + i as u64, f, CapRights::read_write());
        }
    }
    crate::memd::give_vmmgr(&mut h.alloc, &mut arena, &comp);

    // Mapping capabilities: the modules', and the shared pages'.
    let keep_mods = arena.object_cap::<cap_type::CNode>(&mut h.alloc, ObjectBlueprint::CNode { size_bits: radix });
    let mods_cn = arena.object_cap::<cap_type::CNode>(&mut h.alloc, ObjectBlueprint::CNode { size_bits: radix });
    comp.give(proto::SLOT_MODULES, mods_cn, CapRights::all());
    let mut i = 0;
    for d in mods.iter().flatten() {
        for va in page_range(d).step_by(PAGE) {
            let f = abs_of(root_cap::<cap_type::Granule>(frames.get(va).unwrap()));
            mods_cn.absolute_cptr_from_bits_with_depth(i as u64, radix).copy(&f, CapRights::read_only()).expect("vmmgr module frame");
            let keep = keep_mods.absolute_cptr_from_bits_with_depth(i as u64, radix);
            comp.map_copy(&mut h.alloc, &mut arena, &f, proto::MODULES_VA + i * PAGE, CapRights::read_only(), VmAttributes::DEFAULT, keep);
            i += 1;
        }
    }
    const KEEP_BITS: usize = 10;
    let keep = arena.object_cap::<cap_type::CNode>(&mut h.alloc, ObjectBlueprint::CNode { size_bits: KEEP_BITS });
    let mut keep_next = 0;
    let mut keep_slot = || {
        keep_next += 1;
        keep.absolute_cptr_from_bits_with_depth(keep_next - 1, KEEP_BITS)
    };
    if let Some(t) = &h.trustd {
        t.give_vmmgr(&comp, &mut h.alloc, &mut arena, &mut keep_slot);
    }
    h.memd.map_status(&comp, &mut h.alloc, &mut arena, keep_slot());
    // The status pages (vmmgr writes), the result page (root writes), all
    // host memory of root's.
    let status = (0..proto::STATUS_PAGES).map(|p| (STATUS_VA + p * PAGE, proto::STATUS_VA + p * PAGE, true));
    for (root_va, va, status) in status.chain([(RESULT_VA, proto::RESULT_VA, false)]) {
        let f = h.alloc.object_cap::<cap_type::Granule>(FRAME_BP);
        let (root_rights, rights) = if status {
            (CapRights::read_only(), CapRights::read_write())
        } else {
            (CapRights::read_write(), CapRights::read_only())
        };
        map_in_root(h, f, root_va, root_rights);
        comp.map_copy(&mut h.alloc, &mut arena, &abs_of(f), va, rights, VmAttributes::DEFAULT, keep_slot());
    }
    // dom0's control data area: vmmgr maps it into every dom0.  Root
    // reads it too (the source of CTL_BLK_WRITE, and extent lists), so
    // the frames' own capabilities stay in a CNode of root's, and vmmgr
    // gets a CNode of copies: revoking a copy takes nothing from root,
    // where revoking the frame's own capability would unmap root's page
    // and fault root at its next read.
    let ctl_frames = arena.object_cap::<cap_type::CNode>(&mut h.alloc, ObjectBlueprint::CNode { size_bits: proto::CTL_DATA_RADIX });
    let ctl_cn = arena.object_cap::<cap_type::CNode>(&mut h.alloc, ObjectBlueprint::CNode { size_bits: proto::CTL_DATA_RADIX });
    arena
        .retype(&mut h.alloc, &FRAME_BP, proto::CTL_DATA_PAGES, Dest { cnode: abs_of(ctl_frames), offset: 0 })
        .expect("dom0 control data area");
    for p in 0..proto::CTL_DATA_PAGES {
        let f = ctl_frames.absolute_cptr_from_bits_with_depth(p as u64, proto::CTL_DATA_RADIX);
        ctl_cn.absolute_cptr_from_bits_with_depth(p as u64, proto::CTL_DATA_RADIX)
            .copy(&f, CapRights::all()).expect("vmmgr's control data frame");
        let copy = h.alloc.slots.alloc();
        abs_of(root_cap::<cap_type::Null>(copy)).copy(&f, CapRights::all()).expect("control data copy");
        map_in_root(h, root_cap(copy), CTL_DATA_VA + p * PAGE, CapRights::read_only());
        comp.map_copy(&mut h.alloc, &mut arena, &f, proto::CTL_DATA_VA + p * PAGE, CapRights::read_write(), VmAttributes::DEFAULT, keep_slot());
    }
    comp.give(proto::SLOT_CTL_DATA, ctl_cn, CapRights::all());

    let mailbox = Mailbox::new(&comp, crate::mailbox::VMMGR_MAILBOX, &l4h_host::wiring::ROOT_VMMGR_CALL, &l4h_host::wiring::VMMGR_DONE, &mut h.alloc, &mut arena, &mut keep_slot);
    component::start(&comp);
    info!("l4h-root: vmmgr started with {} MiB of boot modules", pages * PAGE >> 20);
    Vmmgr { comp, arena, mailbox, ops_waiting: [0; proto::MAX_PENDING / 64], attest: host::trust::AttestNotices::new(), monitor_waiting: None }
}

/// Map frame `f` (a root slot) at `va` in the root task, for good.
fn map_in_root(h: &mut Host, f: cap::Granule, va: usize, rights: CapRights) {
    h.alloc.global(|alloc| {
        map_frame(&mut crate::mem::ObjCtx::global(alloc), crate::slot::VSPACE.cap(), f, va, rights, VmAttributes::DEFAULT);
    });
}

/// Slot `i` of vmmgr's exchange area (root_call::XCHG), emptied for root
/// to put a capability in: whatever vmmgr left there must not make root
/// fail.
fn xchg(h: &Host, i: usize) -> sel4::AbsoluteCPtr {
    let s = h.vmmgr.as_ref().expect("vmmgr").comp.slot(proto::SLOT_XCHG + i as u64);
    let _ = s.delete();
    s
}

/// Copy `src` into slot `i` of vmmgr's exchange area.  A slot vmmgr fills
/// again between root's emptying and filling it (from another thread)
/// fails the call, not root.
fn give(h: &Host, i: usize, src: &sel4::AbsoluteCPtr) -> Result<(), Errno> {
    xchg(h, i).copy(src, CapRights::all()).map_err(|_| ctl::EINVAL)
}

/// `give`, moving `src`.
fn give_moved(h: &Host, i: usize, src: &sel4::AbsoluteCPtr) -> Result<(), Errno> {
    xchg(h, i).move_(src).map_err(|_| ctl::EINVAL)
}

/// The calls on root's endpoint (l4h_host::root::call), trustd's and
/// vmmgr's: `serve` lets each make only its own.
pub struct Calls<'a>(pub &'a mut Host);


impl root_call::Server for Calls<'_> {
    fn hw(&mut self, _: Sender, op: u64, addr: usize, off: usize, width: usize, value: u64) -> Result<u64, Errno> {
        Ok(crate::trustd::hw(self.0, op, addr, off, width, value))
    }

    fn attest_done(&mut self, _: Sender, guest: usize) -> Result<(), Errno> {
        crate::trustd::done(self.0, guest);
        Ok(())
    }

    fn relay(&mut self, _: Sender, peer: u32, len: usize) -> Result<(), Errno> {
        if crate::trustd::relay(self.0, peer, len) == 0 { Ok(()) } else { Err(ctl::EIO) }
    }

    fn guest_new(&mut self, _: Sender, guest: usize, pool: usize, gpa: usize, dom0: bool) -> Result<NewGuest, Errno> {
        guest_new(self.0, guest, pool, gpa, dom0)
    }

    fn guest_del(&mut self, _: Sender, guest: usize) -> Result<u64, Errno> {
        guest_del(self.0, guest)
    }

    fn disk_attach(&mut self, _: Sender, guest: usize, disk: usize, flags: u64, lba_start: u64, lba_count: u64,
        n: usize, list: u64) -> Result<Later<()>, u64> {
        disk_attach(self.0, guest, disk, flags, lba_start, lba_count, n, list)
    }

    fn nic_add(&mut self, _: Sender, guest: usize, switch: u32, mac: u64, flags: u64) -> Result<u64, Errno> {
        nic_add(self.0, guest, switch, mac, flags)
    }

    fn trust_register(&mut self, _: Sender, guest: usize, ram: u64, vcpus: u32, launch: [u64; 4]) -> Result<(), Errno> {
        trust_register(self.0, guest, ram, vcpus, launch)
    }

    fn host_op(&mut self, _: Sender, op: u32, args: [u64; 6]) -> Result<Later<RootVals>, Errno> {
        let data = unsafe { &mut *(RESULT_VA as *mut [u8; abi::CTL_DATA_MAX]) };
        data.fill(0);
        ctl::host_op(self.0, op, &args, data).map(|a| match a {
            Answer::Now(vals) => Later::Now(RootVals::of(&vals)),
            Answer::Later(t) => Later::Token(t),
        })
    }

    fn result(&mut self, _: Sender, token: usize) -> Result<RootVals, Errno> {
        result(self.0, token).map(|vals| RootVals::of(&vals))
    }

    fn clock_anchor(&mut self, _: Sender) -> Result<[u64; 2], Errno> {
        let h = &mut self.0;
        if !crate::partition::secondary() {
            let ticks = host::ticks::now();
            let ns = h.rtc.read_ns(&mut h.wins.a);
            if ns != 0 {
                return Ok([ns, ticks]);
            }
        }
        Ok([h.info.epoch_ns, h.info.epoch_ticks])
    }

    fn usb_attach(&mut self, _: Sender, guest: usize, ctrl: usize) -> Result<u64, Errno> {
        usb_attach(self.0, guest, ctrl)
    }
}

/// Up to six reply values.
pub type Vals = ArrayVec<u64, 6>;

/// A request's answer: now, or later (Later::Token), when a driver has
/// answered, for this token.
pub enum Answer {
    Now(Vals),
    Later(usize),
}

/// What a pending request answers.
pub enum OpResult {
    Vals(Vals),
    /// An attached disk's channel frames, and its kick, in a slot of the
    /// guest's.
    Disk { chan: Channel, kick: cap::Notification },
}

/// A request root answers later (Later::Token): for a guest (id,
/// instance), if any; the disk controller it waits for; whether the driver
/// owes its answer; the answer for vmmgr, once there is one, and whether
/// vmmgr has taken it.  The token is free once both are done: a driver
/// that answers late must not find it reused.
pub struct Op {
    guest: Option<(usize, u64)>,
    ctrl: usize,
    owed: bool,
    done: Option<Result<OpResult, Errno>>,
    taken: bool,
}

pub type Ops = [Option<Op>; proto::MAX_PENDING];

// Even if no blkd or nicd ever answers, as many tokens again are left for
// answers vmmgr has yet to take (a nicd's are keyed MAX_DISK_CTRLS + its
// NIC, nicd.rs).
const _: () = assert!(2 * proto::PENDING_PER_CTRL * (crate::pci::MAX_DISK_CTRLS + crate::nicd::MAX_NICS) <= proto::MAX_PENDING
    && proto::MAX_PENDING % 64 == 0);

/// A token for a request to controller `ctrl` to be answered later, for
/// `guest` if any.  EBUSY if the controller has PENDING_PER_CTRL
/// unanswered, or vmmgr has as many waiting as there are tokens.
pub fn op_new(h: &mut Host, guest: Option<usize>, ctrl: usize) -> Result<usize, Errno> {
    let guest = match guest {
        Some(id) => Some((id, h.guests.get(id).and_then(|g| g.as_ref()).ok_or(ctl::ENOENT)?.instance)),
        None => None,
    };
    if h.ops.iter().flatten().filter(|op| op.ctrl == ctrl && op.owed).count() >= proto::PENDING_PER_CTRL {
        return Err(ctl::EBUSY);
    }
    let t = h.ops.iter().position(Option::is_none).ok_or(ctl::EBUSY)?;
    h.ops[t] = Some(Op { guest, ctrl, owed: true, done: None, taken: false });
    Ok(t)
}

/// The driver answered the request of `token`: tell vmmgr.  Not its
/// guest's if that has gone since (a disk's kick is in one of its slots,
/// which go with it): GUEST_DEL answered vmmgr ENOENT already.
pub fn op_done(h: &mut Host, token: usize, r: Result<OpResult, Errno>) {
    let Some(op) = h.ops[token].as_mut().filter(|op| op.owed) else { return };
    op.owed = false;
    if op.taken {
        h.ops[token] = None;
        return;
    }
    if op.done.is_some() {
        return;
    }
    let gone = op.guest.is_some_and(|(id, instance)| h.guests[id].as_ref().is_none_or(|g| g.instance != instance));
    op.done = Some(if gone { Err(ctl::ENOENT) } else { r });
    if let Some(v) = h.vmmgr.as_mut() {
        v.op_done(token);
    }
}

/// `result`: the answer of pending request `token`, which frees it (once
/// its driver has answered too).
fn result(h: &mut Host, token: usize) -> Result<Vals, Errno> {
    let slot = h.ops.get_mut(token).ok_or(ctl::EINVAL)?;
    let op = slot.as_mut().filter(|op| !op.taken).ok_or(ctl::EINVAL)?;
    let done = op.done.take().ok_or(ctl::EAGAIN)?;
    if op.owed {
        op.taken = true;
    } else {
        *slot = None;
    }
    match done? {
        OpResult::Vals(vals) => Ok(vals),
        OpResult::Disk { chan, kick } => {
            use root_call::caps::result::{CHANNEL, KICK};
            let given = chan.iter().enumerate().try_for_each(|(i, f)| give(h, CHANNEL.passed_out(i, kind_of(f)), &abs_of(*f)))
                .and_then(|()| give_moved(h, KICK.passed_out(0, kind_of(&kick)), &abs_of(kick)));
            // The kick, if vmmgr did not get it.  The disk stays the
            // guest's until GUEST_DEL.
            let _ = abs_of(kick).delete();
            h.alloc.slots.free(kick.bits() as Slot);
            given.map(|()| Vals::new())
        }
    }
}

/// What a guest leaves behind while drivers may still use some of it:
/// the memory they map (disk channels, extent tables, port memory), and
/// its I/O pool while a disk may still write it (`ZombiePool`).  Its root
/// slots belong to zombie_owner(z) meanwhile.
pub struct Zombie {
    arena: Arena,
    /// Removals the drivers have not finished.
    waits: usize,
    /// Those of them that are disks' (blkd's): the pool waits for these.
    disk_waits: usize,
    pool: ZombiePool,
    /// A disk that could not be stopped keeps an `InArena` pool out of
    /// use for good.
    pin: bool,
}

/// Where a deleted guest's I/O pool is, until it can be reused.
pub enum ZombiePool {
    /// Not the zombie's to free: freed at once (cut off, and no disk can
    /// still run the guest's commands), freed after its disks' drains, or
    /// not among the guest's regions.
    Gone,
    /// Still in the guest's arena, at `pool`, and freed with it: no
    /// IOMMU cut it off (it is pinned if a disk could not be stopped,
    /// `Zombie::pin`, with the CNode of its frames: `RootGuest::pool_cnode`),
    /// or no zombie counts its disks' drains (the arena is lost, and the
    /// pool with it).
    InArena { pool: usize, cnode_ut: usize, cnode_slot: Slot },
    /// Cut off from the devices' IOMMU domains and taken out of the
    /// arena, but not freed yet: a disk controller may still finish what
    /// the guest had started (blkd's drain), and its domain may meanwhile
    /// map another client's pool at the same addresses, which those
    /// commands would then reach.  It goes once the guest's disks are all
    /// removed (`Zombie::disk_waits`), whatever netd does.
    Cut(Arena),
}

impl ZombiePool {
    /// Guest pool `pool`, in `arena`, at deletion: where it waits, and what
    /// is to be freed at once.  `cnode`: its `RootGuest::pool_cnode`, which
    /// stays in the arena.  `cut`: no device's IOMMU domain maps it any
    /// more.  `disks`: a disk controller may still run the guest's
    /// commands.  `zombie`: a zombie will count those disks' drains.  The
    /// pool is freed at once only if it is cut off and no disk can reach it
    /// again; it is taken out of the arena to wait for the drains only if a
    /// zombie counts them.
    pub fn at_deletion(arena: &mut Arena, pool: usize, cnode: (usize, Slot), cut: bool, disks: bool, zombie: bool) -> (Self, Option<Arena>) {
        if !cut || (disks && !zombie) {
            return (Self::InArena { pool, cnode_ut: cnode.0, cnode_slot: cnode.1 }, None);
        }
        let Some(k) = arena.owned.iter().position(|o| o.1 == pool) else { return (Self::Gone, None) };
        let (slot, paddr, bits) = arena.owned.remove(k);
        let mut a = Arena::new();
        a.own(slot, paddr, bits);
        if disks { (Self::Cut(a), None) } else { (Self::Gone, Some(a)) }
    }
}

pub type Zombies = [Option<Zombie>; MAX_GUESTS];

/// Root slot owners of zombies, after the guests'; of a guest's slots that
/// had no zombie to go to.
const fn zombie_owner(z: usize) -> usize {
    MAX_GUESTS + z
}
const LOST_OWNER: usize = 2 * MAX_GUESTS;
const _: () = assert!(LOST_OWNER < crate::mem::GLOBAL as usize);

/// A driver has finished a removal that zombie `z` waits for: whether the
/// pool can be reused.  The zombie's memory is reclaimed after the last.
pub fn zombie_done(h: &mut Host, z: Option<usize>, pool_reusable: bool) {
    let Some(z) = z else { return };
    let Some(zb) = h.zombies[z].as_mut() else { return };
    zb.pin |= !pool_reusable;
    zb.waits -= 1;
    if zb.waits > 0 {
        return;
    }
    let zb = h.zombies[z].take().unwrap();
    let in_arena = match zb.pool {
        ZombiePool::Cut(a) => {
            h.alloc.reclaim(a);
            None
        }
        ZombiePool::InArena { pool, cnode_ut, cnode_slot } => Some((pool, cnode_ut, cnode_slot)),
        ZombiePool::Gone => None,
    };
    let pin = zb.pin;
    let kept = in_arena.filter(|_| pin);
    if let Some((_, _, cnode_slot)) = kept {
        keep_pool_cnode(h, cnode_slot);
    }
    let pinned = h.alloc.reclaim_pinning(zb.arena, |p| kept.is_some_and(|(pool, cnode_ut, _)| p == pool || p == cnode_ut));
    h.alloc.slots.free_owned(zombie_owner(z));
    if pinned != 0 {
        log!("l4h-root: {} MiB of I/O pool kept out of use: a disk of a deleted guest could not be stopped", pinned >> 20);
    }
}

/// blkd has finished removing one of zombie `z`'s disks (`zombie_done`):
/// after the last, no disk can reach its I/O pool, which goes then.
/// A removal is counted once: one more than the zombie has disks waits for
/// nothing and changes nothing, rather than count as another driver's
/// (which would free memory netd may still map).
pub fn zombie_disk_done(h: &mut Host, z: Option<usize>, pool_reusable: bool) {
    if let Some((z, zb)) = z.and_then(|z| Some((z, h.zombies[z].as_mut()?))) {
        let Some(n) = zb.disk_waits.checked_sub(1) else {
            log!("l4h-root: zombie {}: a disk removal more than it has disks", z);
            return;
        };
        zb.disk_waits = n;
        if zb.disk_waits == 0 && matches!(zb.pool, ZombiePool::Cut(_)) {
            if let ZombiePool::Cut(a) = core::mem::replace(&mut zb.pool, ZombiePool::Gone) {
                h.alloc.reclaim(a);
            }
        }
    }
    zombie_done(h, z, pool_reusable);
}

fn guest_arg(id: usize) -> Result<usize, Errno> {
    if id < MAX_GUESTS { Ok(id) } else { Err(ctl::ENOENT) }
}

/// Keep the CNode of a pinned I/O pool's frames, in root slot `slot`, for
/// good: its capabilities are the frames' last, and deleting a shared DMA
/// frame's last makes its memory private again while the device that
/// could not be stopped may still write it.  The slot it leaves is freed
/// with the guest's or zombie's others.
fn keep_pool_cnode(h: &mut Host, slot: Slot) {
    let keep = h.alloc.slots.global(|s| s.alloc());
    abs_of(root_cap::<cap_type::Null>(keep))
        .move_(&abs_of(root_cap::<cap_type::Null>(slot)))
        .expect("keep pinned pool CNode");
}

/// Run `f` on guest `id` with root slot allocations tracked into it.
pub fn with_guest<R>(h: &mut Host, id: usize, f: impl FnOnce(&mut Host, &mut RootGuest) -> Result<R, Errno>) -> Result<R, Errno> {
    let mut g = h.guests.get_mut(id).and_then(|g| g.take()).ok_or(ctl::ENOENT)?;
    h.alloc.slots.track(id);
    let r = f(h, &mut g);
    h.alloc.slots.untrack();
    h.guests[id] = Some(g);
    r
}

/// `guest_new`: the pool, and the attestation device.
fn guest_new(h: &mut Host, id: usize, size: usize, gpa: usize, dom0: bool) -> Result<NewGuest, Errno> {
    let id = guest_arg(id)?;
    if h.guests[id].is_some() || !size.is_power_of_two() || !(IO_POOL_MIN..=IO_POOL_MAX).contains(&size) || gpa % PAGE != 0 {
        return Err(ctl::EINVAL);
    }
    // There is one dom0, which is root's to say: what a guest gets as
    // dom0 (its reports' claim, blkd's boot ranges, the uplink's identity
    // in netd, a place past the limit below) no second one gets while the
    // first lives.  vmmgr deletes a dom0 before it makes the next.
    if dom0 && h.guests.iter().flatten().any(|g| g.dom0) {
        return Err(ctl::EEXIST);
    }
    // Every guest's deletion finds a zombie (guest_del): one whose drivers
    // have not let go of it keeps a guest's place.  dom0 must come back
    // all the same; should it take the last place, a deletion that then
    // finds no zombie leaves its memory to the drivers.
    if !dom0 && h.guests.iter().flatten().count() + h.zombies.iter().flatten().count() >= MAX_GUESTS {
        return Err(ctl::EBUSY);
    }
    let bits = size.trailing_zeros() as usize;
    let radix = bits - 12;
    if !h.can_afford(size + (32 << radix) + PAGE, 0, 6) {
        return Err(ctl::ENOMEM);
    }
    h.alloc.slots.track(id);
    let r = (|| {
        // The pool's CNode has an Untyped of its own (below).
        let mut arena = h.alloc.arena(PAGE).ok_or(ctl::ENOMEM)?;
        // Its VMM's notification, which backends signal: root's, so that
        // it is a notification whatever vmmgr does.
        let vmm_ntfn = arena.object_cap::<cap_type::Notification>(&mut h.alloc, ObjectBlueprint::Notification);
        // One physically contiguous Untyped retyped into frames, kept in
        // a CNode.
        let pool_slot = h.alloc.slots.alloc();
        let Some(mut region) = h.alloc.split(bits, pool_slot) else {
            h.alloc.reclaim(arena);
            return Err(ctl::ENOMEM);
        };
        let paddr = region.paddr;
        arena.own(pool_slot, paddr, bits);
        // The CNode that holds the frames, in an Untyped of its own: a
        // pool kept out of use keeps it unrevoked, with the pool's
        // (guest_del, zombie_done), and the arena's regions go.
        let cnode_bp = ObjectBlueprint::CNode { size_bits: radix };
        let cnode_ut_bits = cnode_bp.physical_size_bits();
        let cnode_ut_slot = h.alloc.slots.alloc();
        let Some(mut cnode_ut) = h.alloc.split(cnode_ut_bits, cnode_ut_slot) else {
            h.alloc.reclaim(arena);
            return Err(ctl::ENOMEM);
        };
        arena.own(cnode_ut_slot, cnode_ut.paddr, cnode_ut_bits);
        let frames_slot = h.alloc.slots.alloc();
        cnode_ut.retype(&cnode_bp, 1, Dest::new(crate::slot::CNODE.cap(), frames_slot)).expect("I/O pool CNode");
        let frames = root_cap::<cap_type::CNode>(frames_slot);
        region
            .retype_dma(h.alloc.shared_dma, &FRAME_BP, size / PAGE, Dest { cnode: abs_of(frames), offset: 0 })
            .expect("I/O pool frames");
        let pool_cnode = (cnode_ut.paddr, frames_slot);
        use root_call::caps::guest_new::{ATTEST_KICK, ATTEST_PAGE, POOL_FRAMES, VMM_NTFN};
        // trustd fills root's slots, which then go with the others.
        let (page_slot, kick_slot) = (h.alloc.slots.alloc(), h.alloc.slots.alloc());
        let (page, kick) = (abs_of(root_cap::<cap_type::Null>(page_slot)), abs_of(root_cap::<cap_type::Null>(kick_slot)));
        let attest = match &h.trustd {
            Some(t) => t.give(id, &mut h.wins.a, &page, &kick),
            None => false,
        };
        let (page_out, kick_out) = (ATTEST_PAGE.passed_out(0, Cap::Granule), ATTEST_KICK.passed_out(0, Cap::Notification));
        // vmmgr gets the CNode that holds the pool frames' own
        // capabilities, and can revoke them: that unmaps the pool from the
        // guest and its VMM, vmmgr's own to break.  Root never maps the
        // pool and no driver does (devices reach it by DMA), so nothing of
        // theirs depends on those capabilities.
        let given = give(h, POOL_FRAMES.passed_out(0, kind_of(&frames)), &abs_of(frames))
            .and_then(|()| give(h, VMM_NTFN.passed_out(0, kind_of(&vmm_ntfn)), &abs_of(vmm_ntfn)))
            .and_then(|()| if attest {
                give_moved(h, page_out, &page).and_then(|()| give_moved(h, kick_out, &kick))
            } else {
                let _ = (xchg(h, page_out), xchg(h, kick_out));
                Ok(())
            });
        let _ = (page.delete(), kick.delete());
        h.alloc.slots.free(page_slot);
        h.alloc.slots.free(kick_slot);
        if let Err(e) = given {
            // Revoking the pool and arena deletes what vmmgr got of them.
            h.alloc.reclaim(arena);
            return Err(e);
        }
        let instance = h.next_instance;
        h.next_instance = instance.checked_add(1).expect("guest instance exhausted");
        h.guests[id] = Some(RootGuest {
            id,
            instance,
            dom0,
            arena,
            pool: Pool { gpa, paddr, size },
            pool_cnode,
            vmm_ntfn: component::Obj::claim(component::p::Vmm, component::o::Notification, abs_of(vmm_ntfn)),
            disks: ArrayVec::new(),
            ports: ArrayVec::new(),
            attest,
            registered: false,
            usbs: ArrayVec::new(),
        });
        Ok(NewGuest { instance, attest })
    })();
    h.alloc.slots.untrack();
    if r.is_err() {
        h.alloc.slots.free_owned(id);
    }
    r
}

/// `guest_del`: vmmgr has stopped and torn down guest `id`.  Disks
/// are cut off from the I/O pool by the IOMMU at once; what drivers map
/// (disk channels, port memory) is kept until they say they no longer use
/// it, which root never waits for (a Zombie).  Without an IOMMU the pool
/// is kept with it, as a disk may still write to it.
fn guest_del(h: &mut Host, id: usize) -> Result<u64, Errno> {
    let mut g = h.guests.get_mut(id).and_then(|g| g.take()).ok_or(ctl::ENOENT)?;
    if let Some(t) = &mut h.trustd {
        t.unregister(id);
    }
    // Its requests are answered ENOENT, those its driver has not
    // answered yet too (op_done drops that answer when it comes).
    for t in 0..proto::MAX_PENDING {
        let Some(op) = h.ops[t].as_mut().filter(|op| op.guest == Some((id, g.instance)) && !op.taken) else { continue };
        let tell = op.done.is_none();
        op.done = Some(Err(ctl::ENOENT));
        if let (true, Some(v)) = (tell, h.vmmgr.as_mut()) {
            v.op_done(t);
        }
    }
    let mut cut = true;
    for &(c, i) in &g.disks {
        cut &= blkd::cut_off(h, c, i);
    }
    // A USB controller is cut off from the pool (and the guest from its
    // queue frames, root's) before the pool goes.
    for &u in &g.usbs {
        cut &= crate::usb::remove(h, u);
    }
    let waits = g.disks.len() + g.ports.len();
    if waits == 0 {
        let (pool, (cnode_ut, cnode_slot)) = (g.pool.paddr, g.pool_cnode);
        if !cut {
            keep_pool_cnode(h, cnode_slot);
        }
        let kept = h.alloc.reclaim_pinning(g.arena, |p| !cut && (p == pool || p == cnode_ut));
        h.alloc.slots.free_owned(id);
        return Ok(kept as u64);
    }
    // No device can reach the pool any more, but a disk controller may
    // still be finishing the guest's commands, and could reach it again
    // once its domain maps another client's pool at the same addresses:
    // with disks, the pool goes once blkd has drained them all
    // (`zombie_disk_done`).  Without, it goes now.  A blkd that never
    // answers keeps it, as it would without an IOMMU: its device may
    // still run those commands, and only a quarantine (`blkd::removed`)
    // stops it.  Without a zombie's place, the pool stays with the rest of
    // the guest's memory, for good, as no drain can then be counted.
    let z = h.zombies.iter().position(Option::is_none);
    let (pool, now) = ZombiePool::at_deletion(&mut g.arena, g.pool.paddr, g.pool_cnode, cut, !g.disks.is_empty(), z.is_some());
    if let Some(a) = now {
        h.alloc.reclaim(a);
    }
    match z {
        Some(z) => {
            h.zombies[z] = Some(Zombie { arena: g.arena, waits, disk_waits: g.disks.len(), pool, pin: false });
            h.alloc.slots.reown(id, zombie_owner(z));
        }
        None => {
            // Only after dom0 took the last place (guest_new).  `pool` is
            // InArena or Gone: what is left of it is lost with the arena.
            let _ = pool;
            log!("l4h-root: guest {}: its memory stays with the drivers for good: too many guests' does", id);
            h.alloc.slots.reown(id, LOST_OWNER);
        }
    }
    for &p in &g.ports {
        Netd::remove_port(h, p, z);
    }
    for &(c, i) in &g.disks {
        blkd::remove(h, c, i, z);
    }
    // Whether the pool is kept for good the drivers say later: zombie_done.
    Ok(0)
}

/// `disk_attach`: pass host disk `disk` (or sectors [lba_start,
/// lba_start + lba_count) of it, 0 = to the end; or the n extents at
/// `list` in dom0's control data area) through to the guest, with
/// abi::BLK_* flags.  blkd decides whether the disk may attach, and in
/// which slot: answered later (blkd::poll).
#[allow(clippy::too_many_arguments)]
fn disk_attach(h: &mut Host, id: usize, disk: usize, flags: u64, lba_start: u64, lba_count: u64, n: usize, list: u64)
    -> Result<Later<()>, Errno> {
    let id = guest_arg(id)?;
    let (read_only, volatile) = (flags & abi::BLK_RO != 0, flags & abi::BLK_VOLATILE != 0);
    if flags & !(abi::BLK_RO | abi::BLK_VOLATILE) != 0 || n > l4h_host::blk::MAX_EXTENTS
        || list.checked_add(16 * n as u64).is_none_or(|end| end > l4h_abi::CTL_LOAD_MAX) {
        return Err(ctl::EINVAL);
    }
    h.ensure_disk(disk)?;
    // A window within the disk, as blkd checks it too; an extent list is
    // blkd's to read and check.
    if n == 0 && l4h_host::blk::DiskWindow::new(lba_start, lba_count, h.disks[disk].capacity).is_none() {
        return Err(ctl::EINVAL);
    }
    let (c, unit) = (h.disks[disk].ctrl, h.disks[disk].unit);
    let dom0 = h.guests[id].as_ref().ok_or(ctl::ENOENT)?.dom0;
    let list = (CTL_DATA_VA + list as usize) as *const u8;
    let t = op_new(h, Some(id), c)?;
    match blkd::attach_start(h, c, t, id, disk, unit, (lba_start, lba_count), (n, list), read_only, volatile, dom0) {
        Ok(()) => Ok(Later::Token(t)),
        Err(e) => {
            h.ops[t] = None;
            Err(e)
        }
    }
}

/// `nic_add`: a port of `switch` for the guest.  Returns the MAC.
fn nic_add(h: &mut Host, id: usize, switch: u32, mac: u64, flags: u64) -> Result<u64, Errno> {
    let id = guest_arg(id)?;
    // 48 bits, unicast; 0 asks root for one (the checks vmmgr makes before
    // it allocates for the port).
    if !l4h_host::vmmgr::nic_mac_ok(mac) || !l4h_host::vmmgr::nic_flags_ok(flags) {
        return Err(ctl::EINVAL);
    }
    // As DiskAttach and UsbAttach with a failed driver: a port netd never
    // gets is no NIC.
    if h.netd.failed() {
        return Err(ctl::EIO);
    }
    // The port's CNodes, kick and memory, and netd's page tables.
    if !h.can_afford(8 << 20, 0, l4h_host::net::PORT_PAGES / 512 + 16) {
        return Err(ctl::ENOMEM);
    }
    with_guest(h, id, |h, g| {
        if g.ports.is_full() {
            return Err(ctl::ENOSPC);
        }
        if !h.netd.room() {
            return Err(ctl::EBUSY);
        }
        let p = h.netd.free_port(switch)?;
        // Generated: 02:4c:34:<partition>:<guest>:<port>, unique across the
        // partitions of a machine, which a link may put on one L2.
        let part = crate::partition::get().map_or(0, |d| d.index as u64);
        let mac = if mac == 0 { 0x02_4c_34_00_00_00 | part << 16 | ((id as u64) << 8) | p as u64 } else { mac };
        // netd's mapping of the port cannot fail once it is given.
        if !h.netd.port_room(&mut h.alloc) {
            return Err(ctl::ENOMEM);
        }
        h.netd.give_port_done(p, g, &h.pci)?;
        let memory = crate::netd::Netd::port_memory(&mut h.alloc).inspect_err(|_| h.netd.take_port_done(p))?;
        let (chan, kick) = h.netd.add_port(g, p, switch, mac, flags, memory, &mut h.alloc);
        g.ports.must_push(p);
        use root_call::caps::nic_add::{KICK, PORT_FRAMES};
        let given = give(h, PORT_FRAMES.passed_out(0, kind_of(&chan)), &abs_of(chan))
            .and_then(|()| give_moved(h, KICK.passed_out(0, kind_of(&kick)), &abs_of(kick)));
        // The kick, if vmmgr did not get it.  The port stays the guest's
        // until GUEST_DEL.
        let _ = abs_of(kick).delete();
        h.alloc.slots.free(kick.bits() as Slot);
        given.map(|()| mac)
    })
}

/// `usb_attach`: give the guest a whole USB controller.  Returns its USB
/// number.
fn usb_attach(h: &mut Host, id: usize, ctrl: usize) -> Result<u64, Errno> {
    let id = guest_arg(id)?;
    // Room first, as NicAdd: the claim takes the controller from the
    // firmware for good.
    if h.guests[id].as_ref().ok_or(ctl::ENOENT)?.usbs.is_full() {
        return Err(ctl::ENOSPC);
    }
    crate::usb::ensure_claimed(h, ctrl)?;
    with_guest(h, id, |h, g| {
        let n = g.usbs.len();
        let att = crate::usb::attach(h, ctrl, g)?;
        use root_call::caps::usb_attach::{KICK, QUEUE_FRAMES};
        let given = give(h, QUEUE_FRAMES.passed_out(0, kind_of(&att.frames)), &abs_of(att.frames))
            .and_then(|()| give_moved(h, KICK.passed_out(0, kind_of(&att.kick)), &abs_of(att.kick)));
        // The kick, if vmmgr did not get it.  The controller stays the
        // guest's until GUEST_DEL.
        let _ = abs_of(att.kick).delete();
        crate::usb::free_slot(h, att.kick);
        given.map(|()| n as u64)
    })
}

/// `trust_register`: the guest starts.  Once: what its reports say of a
/// running guest does not change, so a second registration is EEXIST.
fn trust_register(h: &mut Host, id: usize, ram: u64, vcpus: u32, words: [u64; 4]) -> Result<(), Errno> {
    let id = guest_arg(id)?;
    let g = h.guests[id].as_mut().ok_or(ctl::ENOENT)?;
    if !g.attest {
        return Err(ctl::EINVAL);
    }
    if g.registered {
        return Err(ctl::EEXIST);
    }
    g.registered = true;
    let mut launch = [0; 32];
    for (i, w) in words.iter().enumerate() {
        launch[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    let record = host::trust::GuestRecord {
        instance: 0,
        ram,
        vcpus,
        // dom0 is root's to say.
        flags: if g.dom0 { host::trust::RECORD_DOM0 } else { 0 },
        launch,
        reserved: 0,
    };
    let instance = g.instance;
    if h.trustd.as_mut().is_some_and(|t| !t.register(id, instance, record)) {
        return Err(ctl::EEXIST);
    }
    Ok(())
}
