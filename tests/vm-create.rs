//! Exercise the production `AsidPools`, `check_afford`, `Vmmgr::create_guest`
//! and `Vmmgr::create_hvm` rollback paths with mocked kernel/allocator state.
#![allow(dead_code)]

use std::cell::RefCell;

use l4h_abi as abi;
use l4h_host::errno::Errno;
use l4h_host::fixed::ArrayVec;
use l4h_host::vmmgr as proto;

const MAX_GUESTS: usize = 4;
const RESERVE_BYTES: usize = 4 << 20;
const RESERVE_SLOTS: usize = 8;
const ASIDS_PER_POOL: usize = 4;

thread_local! {
    static KERNEL_POOLS: RefCell<[usize; 2]> = const { RefCell::new([0, 0]) };
    static PROVIDER_MAP_OK: RefCell<bool> = const { RefCell::new(true) };
    static CREATE_MODE: RefCell<CreateMode> = const { RefCell::new(CreateMode::Normal) };
    static LOGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

macro_rules! info {
    ($($a:tt)*) => {{ LOGS.with(|l| l.borrow_mut().push(format!($($a)*))); }};
}

mod ctl {
    pub use l4h_host::errno::{EINVAL, EIO, ENODEV, ENOMEM, ENOSPC, ENOSYS};
}

mod sel4 {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Error {
        DeleteFirst,
        InvalidCapability,
    }
}

mod component {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CreateError {
        AsidExhausted,
        Sel4(super::sel4::Error),
    }
}

mod cap {
    use super::{ASIDS_PER_POOL, KERNEL_POOLS, sel4};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AsidPool(pub usize);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VSpace(pub usize);

    impl AsidPool {
        pub fn asid_pool_assign(self, _vs: VSpace) -> Result<(), sel4::Error> {
            KERNEL_POOLS.with(|p| {
                let mut pools = p.borrow_mut();
                if pools[self.0] < ASIDS_PER_POOL {
                    pools[self.0] += 1;
                    Ok(())
                } else {
                    Err(sel4::Error::DeleteFirst)
                }
            })
        }
    }
}

#[derive(Clone, Copy)]
enum CreateMode {
    Normal,
    /// Allocate `bytes`, `slots`, and `asids` into a partial `Guest`, then
    /// trigger an extra `try_assign` that exhausts the pool -> `Err((Some(g), ENOSPC))`.
    ExhaustMidGuest { extra_asids: usize },
    /// Allocate tracked slots and 1 ASID, then fail before constructing a
    /// `Guest` -> `Err((None, ENOMEM))`.
    FailBeforeGuest,
}

struct Slots {
    free: usize,
    tracking: Option<usize>,
    owned: [usize; MAX_GUESTS],
}

impl Slots {
    fn new(free: usize) -> Self {
        Self { free, tracking: None, owned: [0; MAX_GUESTS] }
    }
    fn available(&self) -> usize {
        self.free
    }
    fn track(&mut self, id: usize) {
        self.tracking = Some(id);
    }
    fn untrack(&mut self) {
        self.tracking = None;
    }
    fn alloc(&mut self, n: usize) {
        let id = self.tracking.expect("tracking guest");
        self.free -= n;
        self.owned[id] += n;
    }
    fn free_owned(&mut self, id: usize) {
        self.free += self.owned[id];
        self.owned[id] = 0;
    }
}

struct Alloc {
    free: usize,
    slots: Slots,
}

impl Alloc {
    fn free_bytes(&self) -> usize {
        self.free
    }
    fn take_bytes(&mut self, n: usize) {
        self.free -= n;
    }
    fn return_bytes(&mut self, n: usize) {
        self.free += n;
    }
}

struct Windows {
    a: (),
}

struct HostInfo {
    vtx: bool,
    smt: sched::Smt,
}

impl HostInfo {
    fn stagger(&self) -> usize {
        0
    }
}

struct Kernel;
struct Sdk {
    bytes: usize,
}
impl Sdk {
    fn bytes(&self) -> usize {
        self.bytes
    }
    fn map(&self, _g: &mut Guest, _alloc: &mut Alloc) -> bool {
        true
    }
}

struct GuestConfig<'a> {
    name: &'a str,
    ram: usize,
    vcpus: usize,
    io_pool: usize,
    vspaces: usize,
    dom0: bool,
    hvm: bool,
    smt: Option<sched::Smt>,
}

struct Guest {
    id: usize,
    bytes: usize,
    /// Pool indices of VSpaces assigned in `KERNEL_POOLS`, released by `destroy`.
    kernel_asids: Vec<usize>,
    asids: usize,
    destroyed: bool,
    smt: sched::Smt,
}

impl Guest {
    fn destroy(mut self, alloc: &mut Alloc) {
        self.destroyed = true;
        alloc.return_bytes(self.bytes);
        alloc.slots.free_owned(self.id);
        KERNEL_POOLS.with(|p| {
            let mut pools = p.borrow_mut();
            for idx in self.kernel_asids {
                pools[idx] -= 1;
            }
        });
    }
}

struct Vmmgr {
    info: HostInfo,
    alloc: Alloc,
    wins: Windows,
    asids: AsidPools,
    guests: [Option<Guest>; MAX_GUESTS],
    kernel: Option<Kernel>,
    sdk: Option<Sdk>,
}

impl Vmmgr {
    fn guest(&self, id: usize) -> Option<&Guest> {
        self.guests.get(id)?.as_ref()
    }
}

mod sched {
    use super::Vmmgr;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Smt { Shared }
    impl Smt {
        pub fn effective(node: Smt, own: Option<Smt>) -> Smt { own.unwrap_or(node) }
    }
    pub fn smt_for(info: &super::HostInfo, own: Option<Smt>, _dom0: bool) -> Result<Smt, l4h_host::errno::Errno> {
        Ok(Smt::effective(info.smt, own))
    }
    pub fn place(_: &Vmmgr, vcpus: usize, _: usize, _: Smt, _: bool) -> Option<l4h_host::fixed::ArrayVec<(usize, usize), { l4h_abi::MAX_VCPUS }>> {
        Some((0..vcpus).map(|i| (i, i)).collect())
    }
}

mod provider {
    use super::{Alloc, Guest, PROVIDER_MAP_OK};
    pub fn map(_: &mut Guest, _: &mut Alloc, _: &mut ()) -> bool {
        PROVIDER_MAP_OK.with(|ok| *ok.borrow())
    }
}

fn assign_tracked(asids: &mut AsidPools, out: &mut Vec<usize>) -> Result<(), AsidError> {
    let before = KERNEL_POOLS.with(|p| *p.borrow());
    asids.try_assign(cap::VSpace(out.len()))?;
    let after = KERNEL_POOLS.with(|p| *p.borrow());
    let pool = (0..2).find(|&i| after[i] > before[i]).expect("pool incremented");
    out.push(pool);
    Ok(())
}

mod guest {
    use super::*;
    pub const BLOCK: usize = 2 << 20;
    pub const HIGH_VSPACES: usize = 0;

    pub struct Plan {
        pub estimate: usize,
        pub slots: usize,
    }

    pub fn plan(cfg: &GuestConfig, _: &HostInfo, _: &Kernel) -> Option<Plan> {
        Some(Plan { estimate: 1 << 20, slots: cfg.vspaces + 4 })
    }

    pub fn create(
        id: usize,
        cfg: &GuestConfig,
        alloc: &mut Alloc,
        asids: &mut AsidPools,
        _: &HostInfo,
        _: &Kernel,
        _: &[(usize, usize)],
    ) -> Result<Guest, (Option<Guest>, Errno)> {
        let mode = CREATE_MODE.with(|m| *m.borrow());
        match mode {
            CreateMode::FailBeforeGuest => {
                alloc.slots.alloc(3);
                let mut tmp = Vec::new();
                assign_tracked(asids, &mut tmp).map_err(|e| (None, asid_errno(e)))?;
                // Reclaim the single pre-Guest VSpace (mirrors `alloc.reclaim(arena)`).
                KERNEL_POOLS.with(|p| {
                    let mut pools = p.borrow_mut();
                    for idx in tmp {
                        pools[idx] -= 1;
                    }
                });
                Err((None, ctl::ENOMEM))
            }
            CreateMode::ExhaustMidGuest { extra_asids } => {
                let bytes = cfg.ram + (1 << 20);
                alloc.take_bytes(bytes);
                alloc.slots.alloc(5);
                let mut g = Guest { id, bytes, kernel_asids: Vec::new(), asids: 0, destroyed: false, smt: sched::Smt::Shared };
                for _ in 0..(cfg.vspaces + extra_asids) {
                    if let Err(e) = assign_tracked(asids, &mut g.kernel_asids) {
                        return Err((Some(g), asid_errno(e)));
                    }
                }
                Ok(g)
            }
            CreateMode::Normal => {
                let bytes = cfg.ram + (1 << 20);
                alloc.take_bytes(bytes);
                alloc.slots.alloc(5);
                let mut g = Guest { id, bytes, kernel_asids: Vec::new(), asids: 0, destroyed: false, smt: sched::Smt::Shared };
                for _ in 0..cfg.vspaces {
                    if let Err(e) = assign_tracked(asids, &mut g.kernel_asids) {
                        return Err((Some(g), asid_errno(e)));
                    }
                }
                Ok(g)
            }
        }
    }
}

mod hvm {
    use super::*;

    pub struct Plan {
        pub estimate: usize,
        pub slots: usize,
    }

    pub fn plan(_: &GuestConfig) -> Option<Plan> {
        Some(Plan { estimate: 1 << 20, slots: 6 })
    }

    pub fn create(
        id: usize,
        cfg: &GuestConfig,
        alloc: &mut Alloc,
        asids: &mut AsidPools,
        _: &HostInfo,
        _: &[(usize, usize)],
    ) -> Result<Guest, (Option<Guest>, Errno)> {
        let mode = CREATE_MODE.with(|m| *m.borrow());
        let bytes = cfg.ram + (1 << 20);
        alloc.take_bytes(bytes);
        alloc.slots.alloc(4);
        let mut g = Guest { id, bytes, kernel_asids: Vec::new(), asids: 0, destroyed: false, smt: sched::Smt::Shared };
        let count = match mode {
            CreateMode::ExhaustMidGuest { extra_asids } => 1 + extra_asids,
            _ => 1,
        };
        for _ in 0..count {
            if let Err(e) = assign_tracked(asids, &mut g.kernel_asids) {
                return Err((Some(g), asid_errno(e)));
            }
        }
        Ok(g)
    }
}

include!(env!("L4H_VM_CREATE_TEST_SRC"));

fn fixture(free_bytes: usize, free_slots: usize) -> Vmmgr {
    KERNEL_POOLS.with(|p| *p.borrow_mut() = [0, 0]);
    PROVIDER_MAP_OK.with(|ok| *ok.borrow_mut() = true);
    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::Normal);
    LOGS.with(|l| l.borrow_mut().clear());
    let mut pools = ArrayVec::new();
    pools.must_push((cap::AsidPool(0), 0));
    pools.must_push((cap::AsidPool(1), 0));
    Vmmgr {
        info: HostInfo { vtx: false, smt: sched::Smt::Shared },
        alloc: Alloc { free: free_bytes, slots: Slots::new(free_slots) },
        wins: Windows { a: () },
        asids: AsidPools::new(pools),
        guests: [const { None }; MAX_GUESTS],
        kernel: Some(Kernel),
        sdk: None,
    }
}

fn pv_cfg(name: &'static str, vspaces: usize) -> GuestConfig<'static> {
    GuestConfig { name, ram: 8 << 20, vcpus: 1, io_pool: 1 << 20, vspaces, dom0: false, hvm: false, smt: None }
}

fn hvm_cfg(name: &'static str) -> GuestConfig<'static> {
    GuestConfig { name, ram: 8 << 20, vcpus: 1, io_pool: 1 << 20, vspaces: 0, dom0: false, hvm: true, smt: None }
}

#[test]
fn pv_mid_create_asid_exhaustion_rolls_back_and_retry_succeeds() {
    let mut h = fixture(64 << 20, 64);
    // First guest succeeds using 2 ASIDs.
    let id0 = h.create_guest(&pv_cfg("g0", 2)).unwrap();
    assert_eq!(id0, 0);
    assert_eq!(h.asids.in_use(), 2);
    let bytes_after_g0 = h.alloc.free_bytes();
    let slots_after_g0 = h.alloc.slots.available();

    // Second guest passes preflight (needs 2+4=6 <= 6 available), then
    // exhausts ASIDs mid-creation after taking 6 more (total 8 -> 9th fails).
    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::ExhaustMidGuest { extra_asids: 5 });
    assert_eq!(h.create_guest(&pv_cfg("g1-fail", 2)), Err(ctl::ENOSPC));
    // Production rollback must restore ASIDs, RAM, slots, kernel pools, and slot table.
    assert_eq!(h.asids.in_use(), 2);
    assert_eq!(h.alloc.free_bytes(), bytes_after_g0);
    assert_eq!(h.alloc.slots.available(), slots_after_g0);
    assert!(h.guest(1).is_none());
    KERNEL_POOLS.with(|p| assert_eq!(*p.borrow(), [2, 0]));

    // Immediately retrying a valid creation on the same Vmmgr succeeds and
    // reuses the rolled-back ASIDs, slots, and memory.
    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::Normal);
    let id1 = h.create_guest(&pv_cfg("g1-ok", 2)).unwrap();
    assert_eq!(id1, 1);
    assert_eq!(h.asids.in_use(), 4);
}

#[test]
fn pv_provider_map_failure_destroys_partial_guest_and_rolls_back() {
    let mut h = fixture(64 << 20, 64);
    let initial_bytes = h.alloc.free_bytes();
    let initial_slots = h.alloc.slots.available();

    PROVIDER_MAP_OK.with(|ok| *ok.borrow_mut() = false);
    assert_eq!(h.create_guest(&pv_cfg("g-nomap", 3)), Err(ctl::ENOMEM));
    assert_eq!(h.asids.in_use(), 0);
    assert_eq!(h.alloc.free_bytes(), initial_bytes);
    assert_eq!(h.alloc.slots.available(), initial_slots);
    assert!(h.guest(0).is_none());
    KERNEL_POOLS.with(|p| assert_eq!(*p.borrow(), [0, 0]));

    PROVIDER_MAP_OK.with(|ok| *ok.borrow_mut() = true);
    let id = h.create_guest(&pv_cfg("g-ok", 3)).unwrap();
    assert_eq!(id, 0);
    assert_eq!(h.asids.in_use(), 3);
}

#[test]
fn pv_create_err_none_frees_owned_slots_and_rolls_back() {
    let mut h = fixture(64 << 20, 64);
    let initial_bytes = h.alloc.free_bytes();
    let initial_slots = h.alloc.slots.available();

    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::FailBeforeGuest);
    assert_eq!(h.create_guest(&pv_cfg("g-none", 2)), Err(ctl::ENOMEM));
    assert_eq!(h.asids.in_use(), 0);
    assert_eq!(h.alloc.free_bytes(), initial_bytes);
    assert_eq!(h.alloc.slots.available(), initial_slots);
    assert!(h.guest(0).is_none());

    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::Normal);
    assert_eq!(h.create_guest(&pv_cfg("g-ok", 2)), Ok(0));
    assert_eq!(h.asids.in_use(), 2);
}

#[test]
fn hvm_preflight_and_mid_create_rollback_work() {
    let mut h = fixture(64 << 20, 64);
    // Exhaust all 8 ASIDs except 1: HVM needs 2 -> preflight check_afford returns ENOSPC.
    h.asids.set_in_use(7);
    assert_eq!(h.create_guest(&hvm_cfg("hvm-preflight")), Err(ctl::ENOSPC));
    assert_eq!(h.asids.in_use(), 7);

    // Reset to 0 in_use and test mid-create HVM ASID exhaustion rollback.
    h.asids.set_in_use(0);
    let initial_bytes = h.alloc.free_bytes();
    let initial_slots = h.alloc.slots.available();
    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::ExhaustMidGuest { extra_asids: 8 });
    assert_eq!(h.create_guest(&hvm_cfg("hvm-mid")), Err(ctl::ENOSPC));
    assert_eq!(h.asids.in_use(), 0);
    assert_eq!(h.alloc.free_bytes(), initial_bytes);
    assert_eq!(h.alloc.slots.available(), initial_slots);
    assert!(h.guest(0).is_none());
    KERNEL_POOLS.with(|p| assert_eq!(*p.borrow(), [0, 0]));

    // Retry succeeds cleanly.
    CREATE_MODE.with(|m| *m.borrow_mut() = CreateMode::Normal);
    assert_eq!(h.create_guest(&hvm_cfg("hvm-ok")), Ok(0));
    assert_eq!(h.asids.in_use(), 1);
}
