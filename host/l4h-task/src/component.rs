//! Spawning host components as separate seL4 processes with the layout
//! defined in `l4h-host`: root spawns blkd, netd, trustd, memd and vmmgr,
//! and vmmgr spawns guests' l4h-vmm.

use core::ptr;

use sel4::{CNodeCapData, CapRights, ObjectBlueprint, VmAttributes, cap, cap_type};

use l4h_host as host;

use crate::cap_at;
use crate::elf::Elf;
use crate::mem::{Alloc, Arena, ObjCtx};
use crate::vspace::{FRAME_BP, PML4_BP, map_frame};
use crate::window::Window;

const PAGE: usize = 4096;

use l4h_host::badges::parent;
use l4h_host::wire::Protocol;
use l4h_host::wiring::{self, E, Object, o, p};

use crate::edge::Obj;

/// The badge of a component's calls on its parent's endpoint (badges::parent).
pub const fn component_badge(id: u32) -> u64 {
    parent::COMPONENT | parent::ID.put(id as u64)
}

pub struct Component {
    local_cnode: cap::CNode,
    pub id: u32,
    /// host::KIND_*.
    pub kind: u32,
    pub tcb: cap::Tcb,
    pub cnode: cap::CNode,
    pub vspace: cap::VSpace,
    pub ntfn: cap::Notification,
    pub service_ep: cap::Endpoint,
    pub sc: cap::SchedContext,
    /// Radix of its CNode.
    pub cnode_bits: usize,
}

/// A slot of the caller's in which give_edge looks at what it minted (0:
/// it does not).
static AUDIT_SLOT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Check what this task mints into its components (debug builds), looking
/// at it in `slot`, an empty slot of its own CSpace kept for it.
/// Every component also audits its whole CSpace in l4h_rt::init, but an
/// HVM monitor, whose MCP is below the debug syscalls': its parent does
/// (Component::audit_cspace).  A VMM's ordinary copies and live installs
/// are checked here too.
pub fn audit_in(slot: crate::mem::Slot) {
    AUDIT_SLOT.store(slot, core::sync::atomic::Ordering::Relaxed);
}

impl Component {
    /// Destination for a capability in the component's CNode.
    pub fn slot(&self, idx: u64) -> sel4::AbsoluteCPtr {
        self.cnode.absolute_cptr_from_bits_with_depth(idx, self.cnode_bits)
    }

    pub fn give(&self, idx: u64, src: impl sel4::HasCPtrWithDepth, rights: CapRights) {
        self.slot(idx)
            .copy(&self.local_cnode.absolute_cptr(src), rights)
            .unwrap_or_else(|e| panic!("component {} slot {} copy: {:?}", self.id, idx, e));
        self.audit_vmm_copy(idx);
    }

    /// Give it a CNode, with `guard`: the one mint that is no edge.
    pub fn give_cnode(&self, idx: u64, cnode: cap::CNode, guard: CNodeCapData) {
        crate::edge::mint_cnode(&self.slot(idx), self.local_cnode, cnode, guard)
            .unwrap_or_else(|e| panic!("component {} slot {} mint: {:?}", self.id, idx, e));
        self.audit_vmm_copy(idx);
    }

    fn audit_vmm_copy(&self, idx: u64) {
        self.audit_vmm_source(idx, &self.slot(idx));
    }

    fn audit_vmm_source(&self, idx: u64, source: &sel4::AbsoluteCPtr) {
        if self.kind == host::KIND_VMM || self.kind == host::KIND_HVM {
            if let Some(tag) = self.identify_cap(source) {
                if let Err(why) = host::wiring::audit(self.kind, idx, tag) {
                    panic!("component {} wiring audit: slot {} (tag {}) {}", self.id, idx, tag, why);
                }
            }
        }
    }

    /// Mint instance `i` of `e`, which this component holds, from `src`
    /// into the edge's n-th slot.
    pub fn give_edge<H, T, O, P>(&self, e: &E<H, T, O, P>, n: usize, i: usize, src: &Obj<T, O>)
    where
        H: p::IsParty,
        T: p::IsParty,
        O: o::IsObject,
        P: Protocol,
    {
        let idx = self.held(e, n);
        crate::edge::mint(&self.slot(idx), e, i, src)
            .unwrap_or_else(|err| panic!("component {} slot {} ({}: {}) mint: {:?}", self.id, idx, e.name, e.what, err));
        self.minted(e, idx);
    }

    /// `give_edge` into a component that is already running.  It holds its
    /// own CNode (SLOT_CNODE), so it may have filled the slot, and may fill
    /// it again at any time: a full slot is emptied (and logged) and the
    /// mint tried once more.  If the component refilled it meanwhile, the
    /// error (DeleteFirst) comes back, logged, rather than its parent
    /// panicking: a component that does so misbehaves, and the caller fails
    /// what it was giving the capability for, and the component (as its
    /// other faults).  Any other error is the parent's own mistake and
    /// panics, as in the other gives, which are for a component that has
    /// not started, where even a full slot is.
    pub fn give_edge_live<H, T, O, P>(&self, e: &E<H, T, O, P>, n: usize, i: usize, src: &Obj<T, O>) -> sel4::Result<()>
    where
        H: p::IsParty,
        T: p::IsParty,
        O: o::IsObject,
        P: Protocol,
    {
        let idx = self.held(e, n);
        // Check the stable source: a running child can replace its slot
        // before we could inspect it after the mint.
        self.audit_vmm_source(idx, src.cptr());
        self.live(idx, e.name, || crate::edge::mint(&self.slot(idx), e, i, src))
    }

    /// `give` into a running component, as `give_edge_live`.
    pub fn give_live(&self, idx: u64, src: impl sel4::HasCPtrWithDepth + Copy, rights: CapRights, what: &str) -> sel4::Result<()> {
        self.audit_vmm_source(idx, &self.local_cnode.absolute_cptr(src));
        self.live(idx, what, || self.slot(idx).copy(&self.local_cnode.absolute_cptr(src), rights.clone()))
    }

    /// Put into slot `idx` of a running component with `put`, replacing
    /// once what it holds there (`give_edge_live`).
    fn live(&self, idx: u64, what: &str, put: impl FnMut() -> sel4::Result<()>) -> sel4::Result<()> {
        use l4h_host::wiring::Live;
        match l4h_host::wiring::put_live(&sel4::Error::DeleteFirst, put, || { let _ = self.slot(idx).delete(); }) {
            Live::Given => Ok(()),
            Live::Replaced => {
                log!("component {} slot {} ({}): was not empty: replaced what the component put there", self.id, idx, what);
                Ok(())
            }
            Live::Refilled => {
                log!("component {} slot {} ({}): not given: the component keeps filling the slot", self.id, idx, what);
                Err(sel4::Error::DeleteFirst)
            }
            Live::Failed(err) => panic!("component {} slot {} ({}): {:?}", self.id, idx, what, err),
        }
    }

    /// Pass on to it a capability of `e`, which this component holds, that
    /// was minted already (`minted`: this task's own of the same badge, or
    /// one a call passed to it), into the edge's n-th slot.
    pub fn pass_edge<H, T, O, P>(&self, e: &E<H, T, O, P>, n: usize, minted: impl sel4::HasCPtrWithDepth)
    where
        H: p::IsParty,
        T: p::IsParty,
        O: o::IsObject,
        P: Protocol,
    {
        let idx = self.held(e, n);
        self.slot(idx)
            .copy(&self.local_cnode.absolute_cptr(minted), crate::edge::rights(e))
            .unwrap_or_else(|err| panic!("component {} slot {} ({}: {}) copy: {:?}", self.id, idx, e.name, e.what, err));
        self.minted(e, idx);
    }

    /// `pass_edge` of a capability its minter may have revoked meanwhile
    /// (trustd's kick for a guest, once trustd has failed): false, and the
    /// slot stays empty, if it is gone.
    pub fn try_pass_edge<H, T, O, P>(&self, e: &E<H, T, O, P>, n: usize, minted: impl sel4::HasCPtrWithDepth) -> bool
    where
        H: p::IsParty,
        T: p::IsParty,
        O: o::IsObject,
        P: Protocol,
    {
        let idx = self.held(e, n);
        // Not looked at again as pass_edge's is (`minted`): it can be
        // revoked at any time after the copy too, and the slot then reads
        // as empty, which is no fault of the wiring.
        self.slot(idx).copy(&self.local_cnode.absolute_cptr(minted), crate::edge::rights(e)).is_ok()
    }

    /// The n-th slot of `e`, which this component must hold.
    fn held<H: p::IsParty, T, O, P>(&self, e: &E<H, T, O, P>, n: usize) -> u64 {
        assert!(H::PARTY.kind() == Some(self.kind), "component {} does not hold {}", self.id, e.name);
        e.slot(n)
    }

    /// What is now in slot `idx` is a capability to the edge's object, as
    /// far as its type says (debug builds).
    fn minted<H, T, O: o::IsObject, P>(&self, e: &E<H, T, O, P>, idx: u64) {
        if let Some(t) = self.identify(idx) {
            assert!(t == wiring::cap_tag(O::OBJECT), "component {} slot {} ({}): not a capability to {:?}", self.id, idx, e.name, O::OBJECT);
        }
    }

    /// Audit its whole CSpace as l4h_rt::init does a component's own
    /// (debug builds): for a component that cannot (an HVM monitor, below
    /// the debug syscalls' MCP), before it starts.  An empty slot is
    /// CAP_NULL; a capability that cannot be looked at (copied) past the
    /// standard slots stops the parent, as one the wiring does not give.
    pub fn audit_cspace(&self) {
        sel4::sel4_cfg_if! {
            if #[sel4_cfg(DEBUG_BUILD)] {
                let slot = AUDIT_SLOT.load(core::sync::atomic::Ordering::Relaxed);
                if slot == 0 || !host::AUDIT {
                    return;
                }
                let scratch = self.local_cnode.absolute_cptr(cap_at::<cap_type::Null>(slot));
                for idx in 0..1u64 << self.cnode_bits {
                    let tag = match scratch.copy(&self.slot(idx), CapRights::all()) {
                        Ok(()) => {
                            let t = cap_at::<cap_type::Null>(slot).debug_identify();
                            scratch.delete().expect("audit scratch slot");
                            t
                        }
                        Err(sel4::Error::FailedLookup) => host::wiring::CAP_NULL,
                        Err(_) if idx < host::SLOT_FIRST_FREE => continue,
                        Err(e) => panic!("component {} wiring audit: slot {} cannot be looked at: {:?}", self.id, idx, e),
                    };
                    if let Err(why) = host::wiring::audit(self.kind, idx, tag) {
                        panic!("component {} wiring audit: slot {} (tag {}) {}", self.id, idx, tag, why);
                    }
                }
            }
        }
    }

    /// The type (seL4's cap tag) of what is in slot `idx`, which is not
    /// empty, in debug builds.
    fn identify(&self, idx: u64) -> Option<u32> {
        self.identify_cap(&self.slot(idx))
    }

    fn identify_cap(&self, source: &sel4::AbsoluteCPtr) -> Option<u32> {
        sel4::sel4_cfg_if! {
            if #[sel4_cfg(DEBUG_BUILD)] {
                let slot = AUDIT_SLOT.load(core::sync::atomic::Ordering::Relaxed);
                if slot == 0 || !host::AUDIT {
                    return None;
                }
                let scratch = self.local_cnode.absolute_cptr(cap_at::<cap_type::Null>(slot));
                if scratch.copy(source, CapRights::all()).is_err() {
                    return None;
                }
                let t = cap_at::<cap_type::Null>(slot).debug_identify();
                scratch.delete().expect("audit scratch slot");
                Some(t)
            } else {
                let _ = source;
                None
            }
        }
    }

    /// Its notification or service endpoint, as T's: it must be one.
    pub fn obj<T: p::IsParty, O: o::IsObject>(&self) -> Obj<T, O> {
        assert!(T::PARTY.kind() == Some(self.kind), "component {} is not {:?}", self.id, T::PARTY);
        let cap = match O::OBJECT {
            Object::Notification => self.local_cnode.absolute_cptr(self.ntfn),
            Object::Endpoint => self.local_cnode.absolute_cptr(self.service_ep),
            o => panic!("a component has no {:?} of its own", o),
        };
        Obj::of(cap)
    }

    /// Map `pages` frames, from the parent's capability `first` on, at `va`,
    /// keeping the mapping capabilities in a CNode of its arena.
    fn map_frames(&self, alloc: &mut Alloc, arena: &mut Arena, first: u64, pages: usize, va: usize, rights: CapRights) {
        let radix = (pages.next_power_of_two().trailing_zeros() as usize).max(1);
        let keep = arena.object_cap::<cap_type::CNode>(alloc, ObjectBlueprint::CNode { size_bits: radix });
        for i in 0..pages {
            let frame = cap::Granule::from_bits(first + i as u64);
            self.map_copy(
                alloc, arena, &self.local_cnode.absolute_cptr(frame), va + i * PAGE, rights.clone(), VmAttributes::DEFAULT,
                keep.absolute_cptr_from_bits_with_depth(i as u64, radix),
            );
        }
    }

    /// Map `frame` (a capability anywhere in the parent's CSpace) into the
    /// component at `va`.  The mapping capability is a fresh copy that is
    /// moved into `keep` (a CNode slot that must outlive the mapping).
    pub fn map_copy(
        &self,
        alloc: &mut Alloc,
        arena: &mut Arena,
        frame: &sel4::AbsoluteCPtr,
        va: usize,
        rights: CapRights,
        attrs: VmAttributes,
        keep: sel4::AbsoluteCPtr,
    ) {
        let s = alloc.slots.alloc();
        self.local_cnode.absolute_cptr(cap_at::<cap_type::Null>(s)).copy(frame, CapRights::all()).expect("copy frame");
        let f = cap_at::<cap_type::Granule>(s);
        map_frame(&mut ObjCtx::arena(alloc, arena), self.vspace, f, va, rights, attrs);
        keep.move_(&self.local_cnode.absolute_cptr(f)).expect("keep mapping cap");
        alloc.slots.free(s);
    }
}

pub struct SpawnArgs<'a> {
    pub id: u32,
    pub kind: u32,
    pub elf: &'a [u8],
    pub prio: u64,
    pub budget_us: u64,
    pub period_us: u64,
    /// Kind-specific configuration written to the info page.
    pub config: &'a [u8],
    /// Pre-made bound notification / service endpoint (created if None).
    pub ntfn: Option<cap::Notification>,
    pub service_ep: Option<cap::Endpoint>,
    /// A CNode allocated in advance (the VMM's); otherwise made here.
    pub cnode: Option<cap::CNode>,
    /// Radix of its CNode, if not host::CNODE_BITS (memd's holds every
    /// Untyped).
    pub cnode_bits: Option<usize>,
}

/// Capabilities and clock supplied by the spawning task. The scheduling
/// control selects the child's CPU; the caller owns placement policy.
pub struct SpawnContext {
    pub authority: cap::Tcb,
    pub sched_control: cap::SchedControl,
    pub parent_ep: cap::Endpoint,
    /// Whose parent_ep is: the components' calls and faults go to it.
    pub parent: wiring::Party,
    pub tsc_hz: u64,
    /// First of the parent's contiguous capabilities to the frames of the
    /// log area (`host::log::Ring`), from its page 0: all of it in root,
    /// the VMMs' lanes in vmmgr.
    pub log_frames: u64,
    /// The same for root's private serial ring, mapped only into logd.
    pub serial_frames: u64,
    /// The same for this partition's serial lanes (`host::serial::Lanes`):
    /// in root, all of them; in vmmgr, the VMMs'.
    pub serial_lanes: u64,
}

/// Failure of [`try_create`]: distinguishes ASID pool exhaustion from kernel
/// invocation errors so callers can report `ENOSPC` vs `EIO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateError {
    AsidExhausted,
    Sel4(sel4::Error),
}

impl From<sel4::Error> for CreateError {
    fn from(e: sel4::Error) -> Self {
        CreateError::Sel4(e)
    }
}

/// Create a component, without starting it.  Objects come from `arena`.
pub fn create(
    args: &SpawnArgs,
    alloc: &mut Alloc,
    arena: &mut Arena,
    win: &mut Window,
    assign_asid: &mut dyn FnMut(&mut Alloc, cap::VSpace),
    context: &SpawnContext,
) -> Component {
    try_create(args, alloc, arena, win, &mut |alloc, vspace| {
        assign_asid(alloc, vspace);
        Ok(())
    }, context)
    .expect("component scheduling")
}

/// As create, but let a VMM's parent isolate a scheduling or ASID failure to
/// that guest. Its unstarted objects remain owned by the guest's arena.
pub fn try_create(
    args: &SpawnArgs,
    alloc: &mut Alloc,
    arena: &mut Arena,
    win: &mut Window,
    assign_asid: &mut dyn FnMut(&mut Alloc, cap::VSpace) -> Result<(), CreateError>,
    context: &SpawnContext,
) -> Result<Component, CreateError> {
    let local_cnode = alloc.slots.cnode();
    let elf = Elf::parse(args.elf).expect("component ELF");
    let mut ctx = ObjCtx::arena(alloc, arena);

    let vspace = ctx.cap::<cap_type::VSpace>(PML4_BP);
    let cnode_bits = args.cnode_bits.unwrap_or(host::CNODE_BITS);
    let cnode = args.cnode.unwrap_or_else(|| ctx.cap::<cap_type::CNode>(ObjectBlueprint::CNode { size_bits: cnode_bits }));
    let tcb = ctx.cap::<cap_type::Tcb>(ObjectBlueprint::Tcb);
    let ntfn = args.ntfn.unwrap_or_else(|| ctx.cap::<cap_type::Notification>(ObjectBlueprint::Notification));
    let service_ep = args.service_ep.unwrap_or_else(|| ctx.cap::<cap_type::Endpoint>(ObjectBlueprint::Endpoint));
    let reply = ctx.cap::<cap_type::Reply>(ObjectBlueprint::Reply);
    let sc = ctx.cap::<cap_type::SchedContext>(ObjectBlueprint::SchedContext {
        size_bits: if guest_kind(args.kind) { host::GUEST_SC_BITS } else { sel4::sys::seL4_MinSchedContextBits as usize },
    });
    let ipcbuf = ctx.cap::<cap_type::Granule>(FRAME_BP);
    // A keeper: its thread, scheduling context, the endpoint and reply
    // object it takes the main thread's faults with, and IPC buffer.
    let keeper = host::has_keeper(args.kind).then(|| {
        (
            ctx.cap::<cap_type::Tcb>(ObjectBlueprint::Tcb),
            ctx.cap::<cap_type::SchedContext>(ObjectBlueprint::SchedContext {
                size_bits: sel4::sys::seL4_MinSchedContextBits as usize,
            }),
            ctx.cap::<cap_type::Endpoint>(ObjectBlueprint::Endpoint),
            ctx.cap::<cap_type::Reply>(ObjectBlueprint::Reply),
            ctx.cap::<cap_type::Granule>(FRAME_BP),
        )
    });
    drop(ctx);
    assign_asid(alloc, vspace)?;

    let c = Component { local_cnode, id: args.id, kind: args.kind, tcb, cnode, vspace, ntfn, service_ep, sc, cnode_bits };

    // Diagnostics: its own lanes, which only it (and its parent) can write,
    // and, for their readers, every lane read-only. Mapping caps belong to
    // the child's arena, so destroying a VMM releases them without revoking
    // the shared frames.
    let writer = host::log::Writer::of(args.kind, args.id);
    let log_records = writer.and_then(host::log::lane_at).map_or(0, |l| {
        c.map_frames(alloc, arena, context.log_frames + l.page as u64, l.pages, host::log::VA, CapRights::read_write());
        l.records
    });
    // A VMM's config says whether it is dom0's, whose console has a lane of its own.
    let dom0 = args.kind == host::KIND_VMM
        && args.config.get(core::mem::offset_of!(host::VmmConfig, dom0)..).is_some_and(|b| b.len() >= 4 && b[..4] != [0; 4]);
    let serial_records = host::serial::writer(args.kind, args.id, dom0).and_then(host::serial::lane_at).map_or(0, |l| {
        c.map_frames(alloc, arena, context.serial_lanes + l.page as u64, l.pages, host::serial::VA, CapRights::read_write());
        l.records
    });
    match args.kind {
        host::KIND_VMMGR => {
            c.map_frames(alloc, arena, context.log_frames, host::log::PAGES, host::log::READ_VA, CapRights::read_only());
        }
        // Root's ring: logd says in it what it printed.
        host::KIND_LOGD => {
            c.map_frames(alloc, arena, context.serial_frames, host::serial::PAGES, host::serial::RINGS_VA, CapRights::read_write());
            c.map_frames(alloc, arena, context.serial_lanes, host::serial::LANES_PAGES, host::serial::LANES_VA, CapRights::read_only());
        }
        _ => {}
    }

    // ---- Load the ELF image, one fresh frame per page; pages are writable
    // only if a writable segment covers them.  Segments come in ascending
    // order of address (as the ELF spec requires of PT_LOAD), so a page
    // two segments share is the last one's: the page before is reused.
    // An empty segment has no page, even at an unaligned address (where
    // its range would still hold the page it starts in).
    let page_range = |vaddr: u64, memsz: u64| (vaddr as usize & !(PAGE - 1))..(vaddr + memsz) as usize;
    let segments = || elf.segments().filter(|s| s.memsz != 0);
    let writable = |page: usize| segments().any(|s| s.writable && page_range(s.vaddr, s.memsz).contains(&page));
    let mut last: Option<(usize, cap::Granule)> = None;
    for seg in segments() {
        let range = page_range(seg.vaddr, seg.memsz);
        assert!(last.is_none_or(|(p, _)| p <= range.start), "component ELF segments out of order");
        assert!(range.end <= host::INFO_VA, "component ELF reaches its info area and stacks");
        for page in range.step_by(PAGE) {
            let frame = match last {
                Some((p, f)) if p == page => f,
                _ => {
                    let mut ctx = ObjCtx::arena(alloc, &mut *arena);
                    let f = ctx.cap::<cap_type::Granule>(FRAME_BP);
                    let rights = if writable(page) { CapRights::read_write() } else { CapRights::read_only() };
                    map_frame(&mut ctx, vspace, f, page, rights, VmAttributes::DEFAULT);
                    last = Some((page, f));
                    f
                }
            };
            // Copy the part of the segment's file data that lies in this page.
            let seg_lo = seg.vaddr as usize;
            let lo = page.max(seg_lo);
            let hi = (page + PAGE).min(seg_lo + seg.data.len());
            if lo < hi {
                let src = &seg.data[lo - seg_lo..hi - seg_lo];
                // A mapped frame cannot be mapped again: copy the cap for the window.
                win.with_frame(&local_cnode.absolute_cptr(frame), |p| unsafe {
                    ptr::copy_nonoverlapping(src.as_ptr(), p.add(lo - page), src.len());
                });
            }
        }
    }

    // ---- Info pages and IPC buffer.  The header and the configuration are
    // written straight into the info frames (fresh, so zeroed).
    let hdr = host::InfoHeader {
        magic: host::INFO_MAGIC,
        kind: args.kind,
        id: args.id,
        tsc_hz: context.tsc_hz,
        reserved: {
            let mut r = [0; 5];
            r[host::log::LANES_INFO] = host::log::lanes_info(log_records, serial_records);
            r
        },
    };
    let hdr = unsafe {
        core::slice::from_raw_parts(&hdr as *const host::InfoHeader as *const u8, core::mem::size_of::<host::InfoHeader>())
    };
    assert!(host::CONFIG_OFFSET + args.config.len() <= host::INFO_SIZE, "component config too large");
    for i in 0..host::INFO_SIZE / PAGE {
        let mut ctx = ObjCtx::arena(alloc, &mut *arena);
        let f = ctx.cap::<cap_type::Granule>(FRAME_BP);
        map_frame(&mut ctx, vspace, f, host::INFO_VA + i * PAGE, CapRights::read_only(), VmAttributes::DEFAULT);
        let page = i * PAGE..(i + 1) * PAGE;
        win.with_frame(&local_cnode.absolute_cptr(f), |p| {
            // The part of `src`, at `at` in the info area, in this page.
            for (at, src) in [(0, hdr), (host::CONFIG_OFFSET, args.config)] {
                let (lo, hi) = (at.max(page.start), (at + src.len()).min(page.end));
                if lo < hi {
                    unsafe { ptr::copy_nonoverlapping(src[lo - at..].as_ptr(), p.add(lo - page.start), hi - lo) };
                }
            }
        });
    }
    map_frame(
        &mut ObjCtx::arena(alloc, &mut *arena),
        vspace,
        ipcbuf,
        host::IPCBUF_VA,
        CapRights::read_write(),
        VmAttributes::DEFAULT,
    );

    if let Some((.., kipcbuf)) = keeper {
        map_frame(
            &mut ObjCtx::arena(alloc, &mut *arena),
            vspace,
            kipcbuf,
            host::KEEPER_IPCBUF_VA,
            CapRights::read_write(),
            VmAttributes::DEFAULT,
        );
    }

    // ---- Stacks: fresh frames, with nothing mapped below them.
    let mut stacks = [(host::STACK_TOP, host::stack_size(args.kind)), (0, 0)];
    if keeper.is_some() {
        stacks[1] = (host::KEEPER_STACK_TOP, host::KEEPER_STACK_SIZE);
    }
    for (top, size) in stacks {
        for va in (top - size..top).step_by(PAGE) {
            let mut ctx = ObjCtx::arena(alloc, &mut *arena);
            let f = ctx.cap::<cap_type::Granule>(FRAME_BP);
            map_frame(&mut ctx, vspace, f, va, CapRights::read_write(), VmAttributes::DEFAULT);
        }
    }

    // ---- CSpace.
    let guard = CNodeCapData::new(0, 64 - cnode_bits);
    c.give_cnode(host::SLOT_CNODE, cnode, guard);
    c.give(host::SLOT_VSPACE, vspace, CapRights::all());
    c.give(host::SLOT_TCB, tcb, CapRights::all());
    // Only a component that calls its parent can.
    if let Some(e) = wiring::parent_call(args.kind) {
        assert_eq!(e.badge(args.id as usize), component_badge(args.id), "{}: the parent knows the caller by its id", e.name);
        assert!(e.target == context.parent, "{} is not to the parent", e.name);
        let dst = c.slot(e.slot(0));
        crate::edge::mint_dyn(&dst, e, args.id as usize, &local_cnode.absolute_cptr(context.parent_ep))
            .expect("component's parent endpoint");
        c.audit_vmm_copy(e.slot(0));
    }
    c.give(host::SLOT_NTFN, ntfn, CapRights::all());
    c.give(host::SLOT_SERVICE_EP, service_ep, CapRights::all());
    c.give(host::SLOT_REPLY, reply, CapRights::all());

    // ---- Thread.
    tcb.tcb_configure(cnode, CNodeCapData::new(0, 64 - cnode_bits), vspace, host::IPCBUF_VA as u64, ipcbuf)
        .expect("component TCB configure");
    context.sched_control
        .sched_control_configure_flags(sc, args.budget_us, args.period_us,
            if guest_kind(args.kind) { host::GUEST_EXTRA_REFILLS } else { 0 }, 0, 0)?;
    // To the parent go the faults of the keeper, if there is one, or else
    // of the main thread.
    let fault = if keeper.is_some() { wiring::keeper_fault(args.kind) } else { wiring::parent_fault(args.kind) }
        .expect("a component's faults go to its parent");
    assert_eq!(fault.badge(args.id as usize), component_badge(args.id) | parent::FAULT, "{}", fault.name);
    assert!(fault.target == context.parent, "{} is not to the parent", fault.name);
    let fault_slot = alloc.slots.alloc();
    crate::edge::mint_dyn(&local_cnode.absolute_cptr(cap_at::<cap_type::Null>(fault_slot)), fault, args.id as usize,
        &local_cnode.absolute_cptr(context.parent_ep))
        .expect("component fault ep");
    let root_fault = cap_at::<cap_type::Endpoint>(fault_slot);
    // The keeper is left suspended: the main thread starts it, on its own
    // stack and TLS (l4h_rt::init).
    if let Some((ktcb, ksc, kep, kreply, kipcbuf)) = keeper {
        c.give(host::SLOT_KEEPER, ktcb, CapRights::all());
        c.give(host::SLOT_FAULT_EP, kep, CapRights::all());
        c.give(host::SLOT_KEEPER_REPLY, kreply, CapRights::all());
        ktcb.tcb_configure(cnode, CNodeCapData::new(0, 64 - cnode_bits), vspace, host::KEEPER_IPCBUF_VA as u64, kipcbuf)
            .expect("keeper TCB configure");
        context.sched_control
            .sched_control_configure_flags(ksc, args.budget_us, args.period_us, 0, 0, 0)
            .expect("keeper SC");
        ktcb.tcb_set_sched_params(context.authority, args.prio, args.prio, ksc, root_fault)
            .expect("keeper sched params");
    }
    let fault_ep = keeper.map_or(root_fault, |(_, _, kep, ..)| kep);
    let scheduled = tcb.tcb_set_sched_params(context.authority, args.prio, args.prio, sc, fault_ep);
    // This scratch slot is outside the component's arena, including on
    // failure. The TCB now owns its fault-handler reference on success.
    local_cnode.absolute_cptr(root_fault).delete().expect("component fault slot");
    alloc.slots.free(fault_slot);
    scheduled?;
    tcb.tcb_bind_notification(ntfn).expect("component bind notification");
    let mut regs = sel4::UserContext::default();
    *regs.pc_mut() = elf.entry;
    tcb.tcb_write_all_registers(false, &mut regs).expect("component registers");
    Ok(c)
}

/// A guest's own component (its l4h-vmm or l4h-hvm), scheduled as a guest's.
fn guest_kind(kind: u32) -> bool {
    kind == host::KIND_VMM || kind == host::KIND_HVM
}

pub fn start(c: &Component) {
    c.tcb.tcb_resume().expect("start component");
}
