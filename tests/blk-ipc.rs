//! Run the production block service with mocked IPC, root's mailbox and
//! disk hardware.  Kernel invocations overwrite MRs just as the Rust seL4
//! stubs do.
#![allow(dead_code)]

extern crate self as l4h_rt;
pub mod host {
    pub use l4h_host::*;
    pub mod ticks {
        pub fn now() -> u64 {
            crate::clock_now()
        }
    }
}

use host::blk::{self, BlkdConfig, Channel};
use host::blk::call::{Request, reply};
use host::wire;
use host::errno;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub use production::{DevInfo, Driver, Seg};

#[path = "../host/l4h-blkd/src/health.rs"]
mod health;
#[path = "../host/l4h-blkd/src/nvme/namespaces.rs"]
mod nvme_namespaces;
#[path = "../host/l4h-blkd/src/nvme/reset.rs"]
mod nvme_reset;

#[macro_export]
macro_rules! info { ($($a:tt)*) => {{ let _ = format_args!($($a)*); }}; }
#[macro_export]
macro_rules! component { ($($a:tt)*) => {}; }

pub struct Header { id: u32, tsc_hz: u64 }
pub struct Info { header: Header, config: BlkdConfig }
impl Info {
    pub fn header(&self) -> &Header { &self.header }
    pub unsafe fn config<T>(&self) -> &T {
        unsafe { &*core::ptr::from_ref(&self.config).cast::<T>() }
    }
}

pub fn cap<T>(slot: u64) -> sel4::Cap<T> { sel4::Cap(slot, core::marker::PhantomData) }
pub fn test_hang() -> ! { unreachable!("host::TEST_INJECT is off") }

pub mod sel4 {
    pub mod cap_type {
        #[derive(Clone, Copy)] pub struct Endpoint;
        #[derive(Clone, Copy)] pub struct Reply;
        #[derive(Clone, Copy)] pub struct Notification;
        #[derive(Clone, Copy)] pub struct IrqHandler;
    }
    #[derive(Clone, Copy)]
    pub struct Cap<T>(pub u64, pub core::marker::PhantomData<T>);
    pub mod cap { pub type Notification = super::Cap<super::cap_type::Notification>; }
    #[derive(Clone, Copy)]
    pub struct MessageInfo { label: u64, length: usize }
    impl MessageInfo {
        pub fn new(label: u64, _: u64, _: u64, length: usize) -> Self { Self { label, length } }
        pub fn label(&self) -> u64 { self.label }
    }
    pub struct IpcBuffer(pub [u64; 120]);
    impl IpcBuffer {
        pub fn msg_regs(&self) -> &[u64] { &self.0 }
        pub fn msg_regs_mut(&mut self) -> &mut [u64] { &mut self.0 }
    }
    pub fn with_ipc_buffer<R>(f: impl FnOnce(&IpcBuffer) -> R) -> R {
        crate::KERNEL.with_borrow(|k| f(&k.ipc))
    }
    pub fn with_ipc_buffer_mut<R>(f: impl FnOnce(&mut IpcBuffer) -> R) -> R {
        crate::KERNEL.with_borrow_mut(|k| f(&mut k.ipc))
    }
    impl Cap<cap_type::Notification> {
        pub fn signal(self) { crate::KERNEL.with_borrow_mut(|k| k.signals += 1); }
        /// Root's signal (badges::driver::CALL) or a scripted wake; the test
        /// ends once every request and scripted wake is consumed.
        pub fn wait(self) -> (MessageInfo, u64) {
            let next = crate::KERNEL.with_borrow_mut(|k| {
                if !k.requests.is_empty() {
                    return Some(crate::host::badges::driver::CALL);
                }
                if let Some((badge, unstick)) = k.extra_wakes.pop_front() {
                    if unstick {
                        k.stuck = false;
                    }
                    return Some(badge);
                }
                None
            });
            match next {
                Some(badge) => (MessageInfo::new(0, 0, 0, 0), badge),
                None => std::panic::panic_any(crate::Finished),
            }
        }
    }
    impl Cap<cap_type::IrqHandler> {
        pub fn irq_handler_ack(self) -> Result<(), ()> {
            crate::KERNEL.with_borrow_mut(|k| k.irq_acks += 1);
            Ok(())
        }
    }
}

/// Root's requests, as l4h_rt::mailbox gives them.
pub mod mailbox {
    use super::*;
    static PUBLISHED: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
    pub fn published<T>() -> &'static T {
        const { assert!(core::mem::size_of::<T>() <= 4096) };
        unsafe { &*PUBLISHED.as_ptr().cast::<T>() }
    }
    pub fn serve(mut f: impl FnMut(u64, &[u64], &mut [u64; 5]) -> Option<usize>) -> bool {
        let mut answered = false;
        loop {
            let Some((label, args, pending_io)) = crate::KERNEL.with_borrow_mut(|k| k.requests.pop_front()) else {
                return answered;
            };
            if pending_io {
                let (client, shrink) = crate::KERNEL.with_borrow(|k| (k.publish, k.shrink));
                match shrink {
                    // The device has no more room from now on.
                    Some(room) => crate::KERNEL.with_borrow_mut(|k| k.room = room),
                    // A client publishes work while root's request is taken.
                    // submit() must notify the hardware.
                    None => unsafe { (*crate::chan(client)).sq.head.store(1, Ordering::Relaxed); },
                }
            }
            let mut words = [0; 5];
            if f(label, &args, &mut words).is_none() {
                words = [crate::host::wire::FAILED, 0, 0, 0, 0];
            }
            crate::KERNEL.with_borrow_mut(|k| k.replies.push(words));
            answered = true;
            if crate::KERNEL.with_borrow(|k| k.serve_one) {
                return true;
            }
        }
    }
    pub fn signal() {}
    /// blkd's signal of a client: counted as the kernel's.
    pub fn notify(client: crate::sel4::cap::Notification) { client.signal(); }
}

mod production {
    use crate::{ahci, health, l4h_virtio, nvme, sas3008, scsi, virtio};
    include!(env!("L4H_BLKD_TEST_SRC"));

    pub fn run(info: &'static crate::Info) -> ! {
        // Tests serialize access, and the previous loop has unwound.
        unsafe {
            CLIENTS = [const { None }; blk::MAX_CLIENTS];
            RESERVED = blk::Reservations::new();
        }
        main(info)
    }
}

mod ahci {
    pub struct Ahci(crate::MockDriver);
    impl Ahci { pub fn new(id: u32, cfg: &crate::host::blk::BlkdConfig, _: u64) -> Self { Self(crate::MockDriver::new(id, cfg)) } }
    impl crate::Driver for Ahci {
        fn units(&self) -> usize { self.0.units() }
        fn info(&self, u: usize) -> crate::DevInfo { self.0.info(u) }
        fn can_start(&self) -> bool { self.0.can_start() }
        fn start(&mut self, t: u64, u: usize, o: u32, s: u64, d: &[crate::Seg]) -> Result<(), u32> { self.0.start(t,u,o,s,d) }
        fn kick(&mut self) { self.0.kick() }
        fn reap(&mut self, d: &mut dyn FnMut(u64,u32)) -> bool { self.0.reap(d) }
    }
}
mod nvme { pub type Nvme = crate::MockDriver; }
mod sas3008 { pub type Sas3008 = crate::MockDriver; }
mod scsi { pub type VirtioScsi = crate::MockDriver; }
mod virtio { pub type VirtioBlk = crate::MockDriver; }
mod l4h_virtio {
    pub struct Mmio(pub usize);
    impl Mmio {
        pub fn r8(&self, _: usize) -> u8 { 0 }
    }
}

struct Kernel {
    ipc: sel4::IpcBuffer,
    requests: VecDeque<(u64, [u64; 6], bool)>,
    /// Additional notification wakes after `requests` drains: `(badge, unstick)`.
    extra_wakes: VecDeque<(u64, bool)>,
    replies: Vec<[u64; 5]>,
    retry: bool,
    status: u32,
    kicks: usize,
    signals: usize,
    irq_acks: usize,
    /// Virtual monotonic clock in ticks, and per-read advance (or scripted
    /// jumps applied before `clock_step`).
    now: u64,
    clock_step: u64,
    clock_jumps: VecDeque<i64>,
    /// Requests the mock device holds at once.
    room: usize,
    /// Started requests: tag, sector, bytes.
    started: Vec<(u64, u64, u64)>,
    /// Ticks between two completions of the mock device, which then
    /// completes one request at a time (0: all at once); when it last did.
    pace: u64,
    last: u64,
    /// The mock device completes nothing.
    stuck: bool,
    /// The client whose ring a request flagged `pending_io` publishes in,
    /// or the room the device has from then on instead.
    publish: usize,
    shrink: Option<usize>,
    /// Tags in the order the device started (true) and completed them.
    log: Vec<(bool, u64)>,
    /// Data pieces of a request the mock device takes.
    seg_max: usize,
    /// Root's provisioning I/O the device started: op (OP_WRITE, or
    /// WRITE_ZEROES), sector, bytes.
    provisioned: Vec<(u32, u64, u64)>,
    /// The device's write_zeroes_max (0: it has none); whether its write
    /// zeroes fail; the ticks a provisioning request takes (u64::MAX: stuck).
    zeroes: u32,
    zeroes_fail: bool,
    provision_ticks: u64,
    /// Diagnostics logged via `Driver::dump_diagnostics`.
    diags: Vec<(String, usize, usize, u64)>,
    /// Scripted outcomes for `MockDriver::reset` (empty => `Err("unsupported")`).
    reset_outcomes: VecDeque<Result<(), &'static str>>,
    /// Number of times `MockDriver::reset` ran a scripted reset.
    reset_calls: usize,
    /// Clear `stuck` / infinite `provision_ticks` after a successful reset.
    unstick_on_reset: bool,
    /// Optional per-provisioning-request tick durations (overrides `provision_ticks`).
    provision_script: VecDeque<u64>,
    /// When `Some(n)` and `reset_calls == n`, the next `MockDriver::reap`
    /// consumes this trigger and returns `true` without invoking `done`
    /// (simulating a partial CQE of a multi-command request).
    partial_reap_after_resets: Option<usize>,
    /// Serve at most one mailbox request per main-loop iteration so
    /// `check_health()` runs between requests.
    serve_one: bool,
}

fn clock_now() -> u64 {
    KERNEL.with_borrow_mut(|k| {
        if let Some(delta) = k.clock_jumps.pop_front() {
            if delta >= 0 {
                k.now = k.now.saturating_add(delta as u64);
            } else {
                k.now = k.now.saturating_sub(delta.unsigned_abs());
            }
        } else {
            k.now = k.now.saturating_add(k.clock_step);
        }
        k.now
    })
}

/// `provisioned`'s op for a write zeroes.
const WRITE_ZEROES: u32 = 99;
thread_local! {
    static KERNEL: RefCell<Kernel> = RefCell::new(Kernel {
        ipc: sel4::IpcBuffer([0; 120]), requests: VecDeque::new(), extra_wakes: VecDeque::new(),
        replies: Vec::new(), retry: false, status: 0, kicks: 0, signals: 0, irq_acks: 0,
        now: 1_000_000_000, clock_step: 0, clock_jumps: VecDeque::new(),
        room: usize::MAX, started: Vec::new(),
        pace: 0, last: 0, stuck: false, publish: 0, shrink: None, log: Vec::new(), seg_max: production::MAX_PIECES,
        provisioned: Vec::new(), zeroes: 0, zeroes_fail: false, provision_ticks: 0, diags: Vec::new(),
        reset_outcomes: VecDeque::new(), reset_calls: 0, unstick_on_reset: false,
        provision_script: VecDeque::new(), partial_reap_after_resets: None, serve_one: false,
    });
}

pub struct MockDriver { legacy_io: u32, queue: u16, provisioning: bool, in_flight: Vec<u64>,
    /// The provisioning request is a write zeroes; when it started; its duration.
    zeroing: bool, provision_at: u64, provision_dur: u64 }
impl MockDriver {
    pub fn new(_: u32, cfg: &BlkdConfig) -> Self {
        let queue = if cfg.kind == blk::BLKD_VIRTIO_SCSI { 2 } else { 0 };
        Self { legacy_io: cfg.legacy_io, queue, provisioning: false, in_flight: Vec::new(),
            zeroing: false, provision_at: 0, provision_dur: 0 }
    }
    fn notify(&self) {
        KERNEL.with_borrow_mut(|k| {
            k.kicks += 1;
            if self.legacy_io != 0 {
                // seL4_X86_IOPort_Out16 marshals port and data into MR0/1.
                // A successful empty kernel reply leaves those arguments.
                k.ipc.0[..2].copy_from_slice(&[self.legacy_io as u64 + 0x10, self.queue as u64]);
            }
        });
    }
}
impl Driver for MockDriver {
    fn units(&self) -> usize { 1 }
    fn info(&self, _: usize) -> DevInfo {
        DevInfo { capacity: 131072, block_size: 512, read_only: false, flush: true, address: 0x301,
            seg_max: KERNEL.with_borrow(|k| k.seg_max) }
    }
    fn can_start(&self) -> bool { KERNEL.with_borrow(|k| self.in_flight.len() < k.room) }
    fn start(&mut self, tag: u64, _: usize, op: u32, sector: u64, data: &[Seg]) -> Result<(), u32> {
        if tag == u64::MAX {
            self.provisioning = true;
            self.provision_at = host::ticks::now();
            self.provision_dur = KERNEL.with_borrow_mut(|k| {
                k.provision_script.pop_front().unwrap_or(k.provision_ticks)
            });
            let bytes = data.iter().map(|s| s.len as u64).sum();
            KERNEL.with_borrow_mut(|k| k.provisioned.push((op, sector, bytes)));
        }
        if tag != u64::MAX {
            self.in_flight.push(tag);
            let bytes = data.iter().map(|s| s.len as u64).sum();
            KERNEL.with_borrow_mut(|k| { k.started.push((tag, sector, bytes)); k.log.push((true, tag)); });
        }
        Ok(())
    }
    fn discard_max(&self, _: usize) -> u32 { 16 }
    fn start_discard(&mut self, tag: u64, unit: usize, sector: u64, sectors: u32) -> Result<(), u32> {
        assert!(sectors > 0 && sectors <= self.discard_max(unit));
        if tag == u64::MAX {
            KERNEL.with_borrow_mut(|k| k.started.push((tag, sector, u64::from(sectors) * 512)));
        }
        self.start(tag, unit, blk::OP_DISCARD, sector, &[Seg { pa: 0, len: sectors * 512 }])
    }
    fn write_zeroes_max(&self, _: usize) -> u32 { KERNEL.with_borrow(|k| k.zeroes) }
    fn start_write_zeroes(&mut self, tag: u64, unit: usize, sector: u64, sectors: u32) -> Result<(), u32> {
        assert!(tag == u64::MAX && sectors > 0 && sectors <= self.write_zeroes_max(unit));
        (self.provisioning, self.zeroing, self.provision_at) = (true, true, host::ticks::now());
        self.provision_dur = KERNEL.with_borrow_mut(|k| {
            k.provision_script.pop_front().unwrap_or(k.provision_ticks)
        });
        KERNEL.with_borrow_mut(|k| k.provisioned.push((WRITE_ZEROES, sector, u64::from(sectors) * 512)));
        Ok(())
    }
    fn kick(&mut self) { self.notify(); }
    fn dump_diagnostics(&self, reason: &str, pending_count: usize, draining: usize, reaped: u64) {
        KERNEL.with_borrow_mut(|k| k.diags.push((reason.to_string(), pending_count, draining, reaped)));
    }
    fn reset(&mut self, _ticks_per_sec: u64, done: &mut dyn FnMut(u64, u32)) -> Result<(), &'static str> {
        let outcome = KERNEL.with_borrow_mut(|k| {
            let Some(res) = k.reset_outcomes.pop_front() else {
                return Err("unsupported");
            };
            k.reset_calls += 1;
            if res.is_ok() && k.unstick_on_reset {
                k.stuck = false;
                if k.provision_ticks == u64::MAX {
                    k.provision_ticks = 0;
                }
            }
            res
        });
        outcome?;
        for tag in self.in_flight.drain(..) {
            done(tag, blk::STATUS_IOERR);
        }
        if core::mem::take(&mut self.provisioning) {
            self.zeroing = false;
            done(u64::MAX, blk::STATUS_IOERR);
        }
        Ok(())
    }
    fn reap(&mut self, done: &mut dyn FnMut(u64, u32)) -> bool {
        let mut progressed = KERNEL.with_borrow_mut(|k| {
            if k.partial_reap_after_resets == Some(k.reset_calls) {
                k.partial_reap_after_resets = None;
                true
            } else {
                false
            }
        });
        let stuck = KERNEL.with_borrow(|k| k.stuck);
        let ticks = self.provision_dur;
        if self.provisioning && !stuck && ticks != u64::MAX
            && host::ticks::now().saturating_sub(self.provision_at) >= ticks {
            self.provisioning = false;
            progressed = true;
            let (status, retry, fail) = KERNEL.with_borrow(|k| (k.status, k.retry, k.zeroes_fail));
            let zeroing = core::mem::take(&mut self.zeroing);
            done(u64::MAX, if zeroing && fail { blk::STATUS_IOERR } else { status });
            // VirtioScsi::reap notifies after all callbacks when another
            // completion in the batch needs retrying (BUSY/UNIT_ATTENTION).
            if retry { self.notify(); }
        }
        let (pace, last, stuck) = KERNEL.with_borrow(|k| (k.pace, k.last, k.stuck));
        let now = host::ticks::now();
        let n = match (stuck, pace) {
            (true, _) => 0,
            (_, 0) => self.in_flight.len(),
            _ if now.saturating_sub(last) >= pace => self.in_flight.len().min(1),
            _ => 0,
        };
        for tag in self.in_flight.drain(..n) {
            progressed = true;
            KERNEL.with_borrow_mut(|k| { k.last = now; k.log.push((false, tag)); });
            done(tag, blk::STATUS_OK);
        }
        progressed
    }
}

struct Finished;
static LOCK: Mutex<()> = Mutex::new(());
/// One test at a time: they share blkd's statics and the clients' fixed
/// addresses.  A test that failed does not fail the others.
fn lock() -> std::sync::MutexGuard<'static, ()> { LOCK.lock().unwrap_or_else(|e| e.into_inner()) }
unsafe extern "C" {
    fn mmap(addr: usize, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    fn munmap(addr: usize, len: usize) -> i32;
}
fn channel() -> *mut Channel { chan(0) }
fn chan(client: usize) -> *mut Channel { blk::channel_va(client) as *mut Channel }

/// Map client 0's channel and extent table, as root does.
fn map_client() { map(0) }
fn unmap_client() { unmap(0) }

fn map(client: usize) {
    for (va, len) in [(chan(client) as usize, blk::CHANNEL_PAGES * 4096), (blk::extent_va(client), blk::EXTENT_STRIDE)] {
        // MAP_FIXED_NOREPLACE: never overwrite an unrelated mapping.
        assert_eq!(unsafe { mmap(va, len, 3, 0x100022, -1, 0) }, va);
    }
}

fn unmap(client: usize) {
    for (va, len) in [(chan(client) as usize, blk::CHANNEL_PAGES * 4096), (blk::extent_va(client), blk::EXTENT_STRIDE)] {
        assert_eq!(unsafe { munmap(va, len) }, 0);
    }
}

/// A request as root posts it: label and argument words.
fn post(r: Request) -> (u64, [u64; 6]) {
    let mut args = [0; 6];
    r.encode(&mut args);
    (r.label(), args)
}

fn add() -> (u64, [u64; 6]) {
    post(Request::Add { client: 0, unit: 0, dom0: false, n: 0 })
}

/// Not a request of blkd's.
const UNKNOWN: (u64, [u64; 6]) = (u64::MAX, [0; 6]);

fn run(kind: u32, legacy: bool, (label, args): (u64, [u64; 6]), pending_io: bool, retry: bool, status: u32) -> [u64; 5] {
    let _lock = lock();
    map_client();
    unsafe {
        (*channel()).capacity_sectors = 8;
        (*channel()).pool = blk::Pool { gpa: 0x8000000, paddr: 0x10000000, size: 4096 };
        (*channel()).reqs[0] = blk::Req { op: blk::OP_READ, nr_segs: 1, ..Default::default() };
        (*channel()).reqs[0].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
    }
    KERNEL.with_borrow_mut(|k| {
        k.ipc.0.fill(0);
        k.requests = [(add().0, add().1, false), (label, args, pending_io)].into();
        k.extra_wakes.clear();
        k.replies.clear();
        k.retry = retry;
        k.status = status;
        k.kicks = 0;
        k.signals = 0;
        k.irq_acks = 0;
        (k.now, k.clock_step) = (1_000_000_000, 0);
        k.clock_jumps.clear();
        k.room = usize::MAX;
        k.started.clear();
        (k.pace, k.last, k.stuck, k.publish, k.shrink) = (0, 0, false, 0, None);
        k.provision_ticks = 0;
        k.diags.clear();
        k.reset_outcomes.clear();
        k.reset_calls = 0;
        k.unstick_on_reset = false;
        k.provision_script.clear();
        k.partial_reap_after_resets = None;
        k.serve_one = false;
    });
    // BlkdConfig consists entirely of integer fields.
    let mut config: BlkdConfig = unsafe { core::mem::zeroed() };
    config.kind = kind;
    config.legacy_io = if legacy { 0xc000 } else { 0 };
    let info = Box::leak(Box::new(Info { header: Header { id: 1, tsc_hz: 1_000_000_000 }, config }));
    let stopped = std::panic::catch_unwind(|| production::run(info)).unwrap_err();
    unmap_client();
    assert!(stopped.is::<Finished>(), "service failed before sending every reply");
    KERNEL.with_borrow(|k| {
        assert_eq!(k.replies.len(), 2);
        assert_eq!(k.replies[0][0], 0, "client must attach successfully");
        assert!(k.kicks > 0, "the clobbering driver path must run");
        k.replies[1]
    })
}

#[test]
fn units_are_published_and_requests_survive_pending_io() {
    for kind in [blk::BLKD_VIRTIO, blk::BLKD_VIRTIO_SCSI] {
        for legacy in [false, true] {
            assert_eq!(run(kind, legacy, UNKNOWN, true, false, 0)[0], errno::EINVAL);
            let p = mailbox::published::<blk::Published>();
            let u = &p.unit[0];
            let unit = [&u.capacity, &u.block_size, &u.read_only, &u.address].map(|w| w.load(Ordering::Relaxed));
            assert_eq!((p.ready.load(Ordering::Relaxed), p.units.load(Ordering::Relaxed), unit), (1, 1, [131072, 512, 0, 0x301]));
        }
    }
}

#[test]
fn service_status_survives_pending_io() {
    for kind in [blk::BLKD_VIRTIO, blk::BLKD_VIRTIO_SCSI] {
        assert_eq!(wire::reply::<reply::Flush>(&run(kind, true, post(Request::Flush { unit: 0 }), true, false, 0)), Ok(0));
        assert_eq!(run(kind, true, UNKNOWN, true, false, 0)[0], errno::EINVAL);
    }
}

#[test]
fn provisioning_status_survives_scsi_retry() {
    for status in [blk::STATUS_OK, blk::STATUS_IOERR] {
        let r = run(blk::BLKD_VIRTIO_SCSI, true, post(Request::Flush { unit: 0 }), false, true, status);
        assert_eq!(wire::reply::<reply::Flush>(&r), Ok(status as u64));
    }
}

#[test]
fn refused_provisioning_reports_its_errno() {
    // Sector 0, length 0: not a flush, so not a valid range.
    let r = run(blk::BLKD_VIRTIO, true, post(Request::Write { sector: 0, length: 0, unit: 0 }), true, false, 0);
    assert_eq!(wire::reply::<reply::Write>(&r), Err(errno::EINVAL));
}

/// Run a request split across two extents on a device with room for one
/// piece: `between` are root's requests after the one during which the
/// client publishes it, then the client is removed.  The replies, the
/// pieces started, and the client's completion.
fn run_split(op: u32, between: &[(u64, [u64; 6])]) -> (Vec<[u64; 5]>, Vec<(u64, u64, u64)>, (u32, u64, u32)) {
    run_split_with(op, between, |_| {})
}

/// run_split with the mock device set up by `device` first.
fn run_split_with(op: u32, between: &[(u64, [u64; 6])], device: impl FnOnce(&mut Kernel))
    -> (Vec<[u64; 5]>, Vec<(u64, u64, u64)>, (u32, u64, u32)) {
    let _lock = lock();
    map_client();
    // Guest sectors 0..8192 are disk sectors 40960.., then 8192...
    let staging: &'static [[u64; 2]] = Box::leak(Box::new([[40960, 8192], [8192, 8192]]));
    unsafe {
        (*channel()).pool = blk::Pool { gpa: 0x8000000, paddr: 0x10000000, size: 1 << 20 };
        let mut req = blk::Req { id: 7, op, sector: 8184, ..Default::default() };
        if op == blk::OP_DISCARD {
            req.discard_sectors = 16;
        } else {
            req.nr_segs = 1;
            req.segs[0] = blk::Seg { gpa: 0x8000000, len: 8192, flags: blk::SEG_WRITE };
        }
        (*channel()).reqs[0] = req;
    }
    KERNEL.with_borrow_mut(|k| {
        k.ipc.0.fill(0);
        // Attach the two extents; the request arrives with an extent query;
        // the device has room for one piece; then remove the client.
        let (add, extent, remove) = (post(Request::Add { client: 0, unit: 0, dom0: false, n: 2 }),
            post(Request::Extent { client: 0, k: 0 }), post(Request::Remove { client: 0 }));
        k.requests = [(add.0, add.1, false), (extent.0, extent.1, true)].into();
        k.requests.extend(between.iter().map(|&(l, a)| (l, a, false)));
        k.requests.push_back((remove.0, remove.1, false));
        k.extra_wakes.clear();
        k.replies.clear();
        (k.retry, k.status, k.kicks, k.signals, k.irq_acks, k.room) = (false, 0, 0, 0, 0, 1);
        (k.now, k.clock_step) = (1_000_000_000, 0);
        k.clock_jumps.clear();
        (k.pace, k.last, k.stuck, k.publish, k.shrink) = (0, 0, false, 0, None);
        k.started.clear();
        k.provisioned.clear();
        k.diags.clear();
        k.reset_outcomes.clear();
        k.reset_calls = 0;
        k.unstick_on_reset = false;
        k.provision_script.clear();
        k.partial_reap_after_resets = None;
        k.serve_one = false;
        (k.zeroes, k.zeroes_fail, k.provision_ticks) = (0, false, 0);
        device(k);
    });
    let mut config: BlkdConfig = unsafe { core::mem::zeroed() };
    config.dma_va = staging.as_ptr() as u64;
    let info = Box::leak(Box::new(Info { header: Header { id: 1, tsc_hz: 1_000_000_000 }, config }));
    let stopped = std::panic::catch_unwind(|| production::run(info)).unwrap_err();
    let (cq, resp) = unsafe { ((*channel()).cq.head.load(Ordering::Relaxed), (*channel()).resps[0]) };
    unmap_client();
    assert!(stopped.is::<Finished>(), "service failed before sending every reply");
    KERNEL.with_borrow(|k| (k.replies.clone(), k.started.clone(), (cq, resp.id, resp.status)))
}

#[test]
fn a_split_request_waits_for_room() {
    // A flush waits for the device's room, which reaps the first piece;
    // the carried one then starts before anything else.
    let (replies, started, done) = run_split(blk::OP_READ, &[post(Request::Flush { unit: 0 })]);
    assert_eq!(replies[0][0], 0, "the extents attach");
    assert_eq!(replies.last().unwrap()[0], 0, "remove drains");
    // Pending slot 0: piece 0 at the end of the first extent, piece 1
    // at the start of the second, once the first completed.
    assert_eq!(started, [(0, 49144, 4096), (1, 8192, 4096)]);
    assert_eq!(done, (1, 7, blk::STATUS_OK));
}

#[test]
fn control_discard_refuses_live_and_reserved_sectors_before_issuing_io() {
    let discard = |sector, sectors| post(Request::Discard { unit: 0, sector, sectors });
    let requests = [
        post(Request::Reserve { unit: 0, start: 64, sectors: 8, read_only: true }),
        discard(32, 48),    // overlaps the boot reservation
        discard(8176, 32),  // overlaps an active extent after an unattached prefix
        discard(7, 8),
        discard(0, 0),
        discard(131064, 16),
        discard(32, 32),    // ends at the reservation, in two device commands
    ];
    let (replies, started, done) = run_split(blk::OP_DISCARD, &requests);
    let statuses: Vec<_> = replies[3..9].iter().map(|words| wire::reply::<reply::Discard>(words)).collect();
    assert_eq!(statuses, [Err(errno::EBUSY), Err(errno::EBUSY), Err(errno::EINVAL),
        Err(errno::EINVAL), Err(errno::EINVAL), Ok(blk::STATUS_OK as u64)]);
    let (control, guest): (Vec<_>, Vec<_>) = started.into_iter().partition(|&(tag, _, _)| tag == u64::MAX);
    assert_eq!(control, [(u64::MAX, 32, 8192), (u64::MAX, 48, 8192)]);
    assert_eq!(guest, [(0, 49144, 4096), (1, 8192, 4096)]);
    assert_eq!(done, (1, 7, blk::STATUS_OK));
}

fn zero(sector: u64, sectors: u64) -> (u64, [u64; 6]) { post(Request::Zero { unit: 0, sector, sectors }) }

/// Zero requests after the split request's extents attach (40960..49152
/// and 8192..16384) and a boot reservation of 64..72: their answers and
/// root's provisioning I/O.
fn run_zero(requests: &[(u64, [u64; 6])], device: impl FnOnce(&mut Kernel))
    -> (Vec<Result<(u64, u64), errno::Errno>>, Vec<(u32, u64, u64)>) {
    let mut all = vec![post(Request::Reserve { unit: 0, start: 64, sectors: 8, read_only: true })];
    all.extend_from_slice(requests);
    // (the client's split request is run_split's to check)
    let (replies, _, _) = run_split_with(blk::OP_READ, &all, device);
    let answers = replies[3..3 + requests.len()].iter().map(|w| wire::reply::<reply::Zero>(w)).collect();
    (answers, KERNEL.with_borrow(|k| k.provisioned.clone()))
}

const MIB_SECTORS: u64 = 2048;
const OK: u64 = blk::STATUS_OK as u64;

#[test]
fn control_zero_refuses_live_reserved_and_malformed_ranges_before_any_io() {
    let (answers, io) = run_zero(&[
        zero(32, 48),       // overlaps the boot reservation
        zero(8176, 32),     // overlaps an attached extent
        zero(7, 8),
        zero(8, 7),
        zero(0, 0),
        zero(131064, 16),   // past the disk
        zero(0, blk::ZERO_MAX_SECTORS + 8),
    ], |_| {});
    assert_eq!(answers, [Err(errno::EBUSY), Err(errno::EBUSY), Err(errno::EINVAL), Err(errno::EINVAL),
        Err(errno::EINVAL), Err(errno::EINVAL), Err(errno::EINVAL)]);
    assert_eq!(io, []);
}

#[test]
fn control_zero_writes_staging_on_a_device_without_write_zeroes() {
    // 2.5 MiB from sector 16384: staging (root's zeros) a MiB at a time.
    let (answers, io) = run_zero(&[zero(16384, 5 * MIB_SECTORS / 2)], |_| {});
    assert_eq!(answers, [Ok((OK, 5 * MIB_SECTORS / 2))]);
    assert_eq!(io, [(blk::OP_WRITE, 16384, 1 << 20), (blk::OP_WRITE, 16384 + MIB_SECTORS, 1 << 20),
        (blk::OP_WRITE, 16384 + 2 * MIB_SECTORS, 1 << 19)]);
}

#[test]
fn control_zero_uses_the_devices_write_zeroes_up_to_its_limit() {
    let (answers, io) = run_zero(&[zero(16384, 5 * MIB_SECTORS)], |k| k.zeroes = 2 * MIB_SECTORS as u32);
    assert_eq!(answers, [Ok((OK, 5 * MIB_SECTORS))]);
    assert_eq!(io, [(WRITE_ZEROES, 16384, 2 << 20), (WRITE_ZEROES, 16384 + 2 * MIB_SECTORS, 2 << 20),
        (WRITE_ZEROES, 16384 + 4 * MIB_SECTORS, 1 << 20)]);
}

#[test]
fn write_zeroes_asks_at_most_16_mib_whole_4k_blocks_at_once() {
    // A device that takes 1 GiB, or 7 sectors more than 2 MiB, at once: 16
    // MiB, or 2 MiB, per request, so each answers within the slice and is a
    // 4 KiB multiple dom0 goes on from.
    let (answers, io) = run_zero(&[zero(65536, 20 * MIB_SECTORS)], |k| k.zeroes = (1 << 30) / 512);
    assert_eq!(answers, [Ok((OK, 20 * MIB_SECTORS))]);
    assert_eq!(io, [(WRITE_ZEROES, 65536, 16 << 20), (WRITE_ZEROES, 65536 + 16 * MIB_SECTORS, 4 << 20)]);
    let (answers, io) = run_zero(&[zero(16384, 3 * MIB_SECTORS)], |k| k.zeroes = 2 * MIB_SECTORS as u32 + 7);
    assert_eq!(answers, [Ok((OK, 3 * MIB_SECTORS))]);
    assert_eq!(io, [(WRITE_ZEROES, 16384, 2 << 20), (WRITE_ZEROES, 16384 + 2 * MIB_SECTORS, 1 << 20)]);
}

#[test]
fn a_failed_write_zeroes_is_written_over_and_never_used_again() {
    // The device says it zeroes and fails: that range, and every later
    // one, has zeros written instead; the answer is success.
    let (answers, io) = run_zero(&[zero(16384, 2 * MIB_SECTORS), zero(20480, MIB_SECTORS)], |k| {
        (k.zeroes, k.zeroes_fail) = (4 * MIB_SECTORS as u32, true);
    });
    assert_eq!(answers, [Ok((OK, 2 * MIB_SECTORS)), Ok((OK, MIB_SECTORS))]);
    assert_eq!(io, [(WRITE_ZEROES, 16384, 2 << 20), (blk::OP_WRITE, 16384, 1 << 20),
        (blk::OP_WRITE, 16384 + MIB_SECTORS, 1 << 20), (blk::OP_WRITE, 20480, 1 << 20)]);
}

#[test]
fn control_zero_answers_what_one_slice_zeroed() {
    // Each MiB takes 40 ms of the 100 ms slice on the deterministic virtual
    // clock (1 GHz, 10 ms per clock read): the answer is the prefix done when
    // the slice ran out, at least one MiB.
    let (answers, io) = run_zero(&[zero(65536, 16 * MIB_SECTORS)], |k| {
        k.clock_step = 10_000_000;
        k.provision_ticks = 40_000_000;
    });
    let Ok((status, done)) = answers[0] else { panic!("{answers:?}") };
    assert_eq!(status, OK);
    assert!(done >= MIB_SECTORS && done < 16 * MIB_SECTORS && done % MIB_SECTORS == 0, "{done}");
    assert_eq!(io.len() as u64, done / MIB_SECTORS);
    assert!(io.iter().enumerate().all(|(i, &(op, s, b))| op == blk::OP_WRITE && s == 65536 + i as u64 * MIB_SECTORS && b == 1 << 20));
}

#[test]
fn control_zero_reports_a_failed_device_with_what_it_zeroed() {
    // A device error on a write: the status, and the prefix zeroed before.
    let (answers, io) = run_zero(&[zero(16384, 2 * MIB_SECTORS)], |k| k.status = blk::STATUS_IOERR);
    assert_eq!(answers, [Ok((blk::STATUS_IOERR as u64, 0))]);
    assert_eq!(io, [(blk::OP_WRITE, 16384, 1 << 20)]);
}

#[test]
fn a_removed_clients_carried_piece_never_starts() {
    // The client is removed while its second piece waits for room: root
    // has cut its pool off from the device, so the piece fails instead of
    // starting, and the request completes with the first.
    let (replies, started, done) = run_split(blk::OP_READ, &[]);
    assert_eq!(replies[0][0], 0, "the extents attach");
    assert_eq!(replies[2][0], 0, "remove drains");
    assert_eq!(started, [(0, 49144, 4096)]);
    assert_eq!(done, (1, 7, blk::STATUS_IOERR));
}

#[test]
fn completion_batch_wakes_the_client_once_and_returns_every_request() {
    let _lock = lock();
    map_client();
    unsafe {
        (*channel()).pool = blk::Pool { gpa: 0x8000000, paddr: 0x10000000, size: 4096 };
        for i in 0..4 {
            (*channel()).reqs[i] = blk::Req { id: i as u64, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
            (*channel()).reqs[i].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
        }
        (*channel()).sq.head.store(4, Ordering::Relaxed);
    }
    KERNEL.with_borrow_mut(|k| {
        k.ipc.0.fill(0);
        let remove = post(Request::Remove { client: 0 });
        k.requests = [(add().0, add().1, false), (remove.0, remove.1, false)].into();
        k.extra_wakes.clear();
        k.replies.clear();
        (k.retry, k.status, k.kicks, k.signals, k.irq_acks, k.room) = (false, 0, 0, 0, 0, usize::MAX);
        (k.now, k.clock_step) = (1_000_000_000, 0);
        k.clock_jumps.clear();
        (k.pace, k.last, k.stuck, k.publish, k.shrink) = (0, 0, false, 0, None);
        k.started.clear();
        k.diags.clear();
        k.reset_outcomes.clear();
        k.reset_calls = 0;
        k.unstick_on_reset = false;
        k.provision_script.clear();
        k.partial_reap_after_resets = None;
        k.serve_one = false;
    });
    let config: BlkdConfig = unsafe { core::mem::zeroed() };
    let info = Box::leak(Box::new(Info { header: Header { id: 1, tsc_hz: 1_000_000_000 }, config }));
    let stopped = std::panic::catch_unwind(|| production::run(info)).unwrap_err();
    assert!(stopped.is::<Finished>());
    unsafe {
        assert_eq!((*channel()).cq.head.load(Ordering::Relaxed), 4);
        for i in 0..4 { assert_eq!(((*channel()).resps[i].id, (*channel()).resps[i].status), (i as u64, blk::STATUS_OK)); }
    }
    unmap_client();
    KERNEL.with_borrow(|k| { assert_eq!(k.started.len(), 4); assert_eq!(k.signals, 1); });
}

/// Deterministic virtual clock rate (1 GHz) for paced tests.
const VIRTUAL_HZ: u64 = 1_000_000_000;
/// Default virtual clock step (100 ms per clock read) for paced tests.
const VIRTUAL_STEP: u64 = VIRTUAL_HZ / 10;

/// Run blkd with client 0 attached and `reads` one-block reads in its
/// ring, then root's `requests`; the mock device is `set` up first.  The
/// replies to `requests`.
fn run_paced(reads: u32, requests: &[((u64, [u64; 6]), bool)], set: impl FnOnce(&mut Kernel, u64)) -> Vec<[u64; 5]> {
    run_paced_hz(VIRTUAL_HZ, reads, requests, set)
}

fn run_paced_hz(tsc_hz: u64, reads: u32, requests: &[((u64, [u64; 6]), bool)], set: impl FnOnce(&mut Kernel, u64)) -> Vec<[u64; 5]> {
    unsafe {
        (*channel()).capacity_sectors = 8;
        (*channel()).pool = blk::Pool { gpa: 0x8000000, paddr: 0x10000000, size: 4096 };
        for i in 0..reads as usize {
            (*channel()).reqs[i] = blk::Req { id: i as u64, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
            (*channel()).reqs[i].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
        }
        (*channel()).sq.head.store(reads, Ordering::Relaxed);
    }
    KERNEL.with_borrow_mut(|k| {
        k.ipc.0.fill(0);
        k.requests = [(add().0, add().1, false)].into_iter().chain(requests.iter().map(|&((l, a), io)| (l, a, io))).collect();
        k.extra_wakes.clear();
        k.replies.clear();
        (k.retry, k.status, k.kicks, k.signals, k.irq_acks, k.room) = (false, 0, 0, 0, 0, usize::MAX);
        (k.now, k.clock_step) = (VIRTUAL_HZ, VIRTUAL_STEP);
        k.clock_jumps.clear();
        (k.pace, k.last, k.stuck, k.publish, k.shrink, k.seg_max) = (0, 0, false, 0, None, production::MAX_PIECES);
        k.started.clear();
        k.provisioned.clear();
        k.provision_ticks = 0;
        k.log.clear();
        k.diags.clear();
        k.reset_outcomes.clear();
        k.reset_calls = 0;
        k.unstick_on_reset = false;
        k.provision_script.clear();
        k.partial_reap_after_resets = None;
        k.serve_one = false;
        set(k, tsc_hz);
    });
    let config: BlkdConfig = unsafe { core::mem::zeroed() };
    let info = Box::leak(Box::new(Info { header: Header { id: 1, tsc_hz }, config }));
    let stopped = std::panic::catch_unwind(|| production::run(info)).unwrap_err();
    assert!(stopped.is::<Finished>(), "service failed before sending every reply");
    KERNEL.with_borrow(|k| {
        assert_eq!(k.replies[0][0], 0, "client must attach successfully");
        k.replies[1..].to_vec()
    })
}

#[test]
fn a_slow_device_drains_and_one_that_stopped_does_not() {
    let _lock = lock();
    // Root asks again while blkd says the client still drains (EAGAIN,
    // after a 1 s slice: a fifth of the 5 s bound).
    let remove = [(post(Request::Remove { client: 0 }), false); 12];
    let outcome = |r: &[[u64; 5]]| {
        let all: Vec<_> = r.iter().map(|w| wire::reply::<reply::Remove>(w)).collect();
        let again = all.iter().take_while(|&&a| a == Err(errno::EAGAIN)).count();
        (again, all.get(again).copied())
    };
    // A completion every 600 ms: twelve requests take > 7 s (> 5 s bound),
    // but each completes well within 5 s of the previous one.
    map_client();
    let r = run_paced(12, &remove, |k, hz| k.pace = hz * 600 / 1000);
    let done = unsafe { (*channel()).cq.head.load(Ordering::Relaxed) };
    unmap_client();
    let (again, end) = outcome(&r);
    assert_eq!(end, Some(Ok(())), "a device that keeps completing is not failed: {r:?}");
    // The drain took more than one slice: root's other requests had
    // their turn in between.
    assert!(again >= 2, "one call drained for {again} slices only");
    assert_eq!(done, 12);
    // A device that completes nothing for the 5 s bound has failed, and not
    // before the bound: blkd says so after the 1 s slices of one.
    map_client();
    let r = run_paced(2, &remove, |k, _| k.stuck = true);
    unmap_client();
    let (again, end) = outcome(&r);
    assert_eq!(end, Some(Err(errno::EBUSY)), "{r:?}");
    assert!((3..=6).contains(&again), "given up after {again} slices");
}

#[test]
fn other_clients_are_served_while_one_drains() {
    let _lock = lock();
    map(0);
    map(1);
    unsafe {
        (*chan(1)).capacity_sectors = 8;
        (*chan(1)).lba_start = 64;
        (*chan(1)).pool = blk::Pool { gpa: 0x8000000, paddr: 0x20000000, size: 4096 };
        (*chan(1)).reqs[0] = blk::Req { id: 9, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
        (*chan(1)).reqs[0].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
    }
    // Client 1 attaches, and publishes its request once root's removal of
    // client 0 is under way; client 0's two requests complete slowly.
    // Client 1 is then removed in turn, which drains its request.
    let requests = [(post(Request::Add { client: 1, unit: 0, dom0: false, n: 0 }), false),
        (post(Request::Remove { client: 0 }), true), (post(Request::Remove { client: 0 }), false),
        (post(Request::Remove { client: 1 }), false), (post(Request::Remove { client: 1 }), false)];
    let r = run_paced(2, &requests, |k, hz| (k.pace, k.publish) = (hz * 600 / 1000, 1));
    let answered = unsafe { ((*chan(1)).cq.head.load(Ordering::Relaxed), (*chan(1)).resps[0].id) };
    unmap(0);
    unmap(1);
    // Each removal is asked for twice: a drain may take more than a slice,
    // and one asked of a client that is gone is done.
    let removed = |k: usize| wire::reply::<reply::Remove>(&r[k]);
    assert_eq!(r[0][0], 0);
    assert!(matches!(removed(1), Ok(()) | Err(errno::EAGAIN)), "{:?}", removed(1));
    assert_eq!((removed(2), removed(4)), (Ok(()), Ok(())));
    assert!(matches!(removed(3), Ok(()) | Err(errno::EAGAIN)), "{:?}", removed(3));
    assert_eq!(answered, (1, 9));
    KERNEL.with_borrow(|k| {
        // The third request the device starts is client 1's, at its
        // window: before the second of client 0's completes.
        assert_eq!((k.started.len(), k.started[2].1, k.started[2].2), (3, 64, 512));
        let at = |started: bool, nth: usize| k.log.iter().enumerate().filter(|(_, l)| l.0 == started).nth(nth).unwrap().0;
        assert!(at(true, 2) < at(false, 1), "client 1 waited for the drain: {:?}", k.log);
    });
}

#[test]
fn provisioning_waits_for_a_slow_device() {
    let _lock = lock();
    // The device has twelve requests and no room until all are done, a
    // completion every 600 ms; then the write starts.
    let write = [(post(Request::Write { sector: 4096, length: 4096, unit: 0 }), true)];
    map_client();
    let r = run_paced(12, &write, |k, hz| (k.pace, k.shrink) = (hz * 600 / 1000, Some(1)));
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(blk::STATUS_OK as u64));
    // A device that completes nothing has failed.
    map_client();
    let r = run_paced(2, &write, |k, _| (k.stuck, k.shrink) = (true, Some(1)));
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(u64::MAX));
}

#[test]
fn a_client_is_told_the_segments_the_device_takes() {
    let _lock = lock();
    // A driver that cuts requests itself, one whose device takes three
    // pieces, and one that names none.
    for (device, told) in [(production::MAX_PIECES, blk::SEG_MAX as u32), (3, 3), (0, 1)] {
        map_client();
        run_paced(0, &[], |k, _| k.seg_max = device);
        let (seg_max, ready) = unsafe { ((*channel()).seg_max, (*channel()).ready) };
        unmap_client();
        assert_eq!((seg_max, ready), (told, 1));
    }
}

#[test]
fn health_watch_and_cohort_table() {
    const CAP: u64 = 1_000;
    const TIMEOUT: u64 = 5_000;

    // Watch: (active, progressed, now, expected_trigger, expected_stalled)
    let cases = [
        (true, false, 10_000, false, 0),      // initial sample sets baseline
        (true, false, 11_000, false, 1_000),  // +1s
        (true, false, 9_500, false, 1_000),   // backward clock step counts as 0
        (true, false, 19_500, false, 2_000),  // single 10s preemption jump capped to 1s
        (true, true, 20_000, false, 0),       // progress clears stalled counter
        (true, false, 21_000, false, 1_000),  // +1s
        (true, false, 22_000, false, 2_000),  // +1s
        (true, false, 23_000, false, 3_000),  // +1s
        (true, false, 24_000, false, 4_000),  // +1s
        (true, false, 25_000, true, 5_000),   // reaches 5s -> triggers once
        (true, false, 26_000, false, 6_000),  // rate-limited in same stall episode
        (false, false, 27_000, false, 0),     // idle resets watch
        (true, false, 28_000, false, 0),      // new stall episode baseline
        (true, false, 29_000, false, 1_000),
        (true, false, 30_000, false, 2_000),
        (true, false, 31_000, false, 3_000),
        (true, false, 32_000, false, 4_000),
        (true, false, 33_000, true, 5_000),   // triggers again on new stall
    ];
    let mut watch = health::Watch::new();
    for (idx, &(active, progressed, now, expect_fire, expect_stalled)) in cases.iter().enumerate() {
        let fired = watch.observe(active, progressed, now, CAP, TIMEOUT);
        assert_eq!(fired, expect_fire, "case {idx}: trigger mismatch");
        assert_eq!(watch.stalled(), expect_stalled, "case {idx}: stalled mismatch");
    }

    // Cohort: catches a single permanently stuck CID even while other CIDs
    // keep completing and being reused.
    assert_eq!(core::mem::size_of::<health::Cohort>(), 128);
    let mut busy = [false; health::COHORT_BITS];
    busy[37] = true;
    busy[42] = true;
    busy[1023] = true;
    let mut cohort = health::Cohort::new();
    assert!(cohort.is_empty());
    assert!(cohort.snapshot(&busy));
    assert_eq!(cohort.remaining(), 3);
    assert!(!cohort.clear(1024)); // out-of-range ignored
    assert!(cohort.clear(42));
    assert!(cohort.clear(1023));
    assert_eq!(cohort.remaining(), 1);

    // CIDs 42 and 1023 are reused and complete repeatedly while CID 37 stays stuck.
    let mut cwatch = health::Watch::new();
    assert!(!cwatch.observe(!cohort.is_empty(), true, 0, CAP, TIMEOUT));
    let mut fired_at = None;
    for sec in 1..=6u64 {
        // Re-completing CIDs not in the old cohort must not count as progress.
        let p1 = cohort.clear(42);
        let p2 = cohort.clear(1023);
        assert!(!p1 && !p2);
        assert!(cohort.snapshot(&busy)); // must not overwrite non-empty cohort
        assert_eq!(cohort.remaining(), 1);
        if cwatch.observe(!cohort.is_empty(), p1 || p2, sec * 1_000, CAP, TIMEOUT) {
            fired_at = Some(sec);
        }
    }
    assert_eq!(fired_at, Some(5), "single stuck CID must trigger at 5s despite other completions");

    // Once CID 37 finally completes, the cohort drains and accepts the next batch.
    assert!(cohort.clear(37));
    assert!(cohort.is_empty());
    busy[37] = false;
    assert!(cohort.snapshot(&busy));
    assert_eq!(cohort.remaining(), 2);
}

#[test]
fn mailbox_kick_without_irq_reaps_completions() {
    let _lock = lock();
    map_client();
    // Client 0 publishes a read while the device is temporarily stuck; then
    // root sends a pure mailbox kick (CALL badge, no mailbox request, no IRQ)
    // once the completion is ready in the CQ.
    let r = run_paced(1, &[], |k, _| {
        k.stuck = true;
        k.extra_wakes.push_back((host::badges::driver::CALL, true));
    });
    let (cq, resp) = unsafe { ((*channel()).cq.head.load(Ordering::Relaxed), (*channel()).resps[0]) };
    unmap_client();
    assert!(r.is_empty());
    assert_eq!((cq, resp.id, resp.status), (1, 0, blk::STATUS_OK));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.irq_acks, 0, "must reap via mailbox kick without any IRQ");
        assert_eq!(k.signals, 1, "client must be notified of the reaped completion");
    });
}

#[test]
fn remove_survives_single_clock_jump_and_freezes_on_real_timeout() {
    let _lock = lock();

    // 1. A single 10 s clock jump during remove() is capped to 1 s and must
    //    NOT falsely return EBUSY; once the device unstucks, remove() drains.
    map_client();
    let reqs = [(post(Request::Remove { client: 0 }), false)];
    let r = run_paced(1, &reqs, |k, hz| {
        k.stuck = true;
        // Calls 1..=5: Add's reap + check_health, Remove's initial watch +
        // slice_start + first reap; call 6 is the first loop `now()` (+10 s).
        k.clock_step = hz / 10;
        k.clock_jumps = [0, 0, 0, 0, 0, (10 * hz) as i64].into();
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Remove>(&r[0]), Err(errno::EAGAIN),
        "single 10s preemption jump must yield EAGAIN, not EBUSY");
    KERNEL.with_borrow(|k| {
        assert!(k.diags.is_empty(), "single jump must not trigger timeout diagnostics: {:?}", k.diags);
    });

    // 2. Sustained silence hits the 5 s bound -> logs remove-timeout, returns
    //    EBUSY, and freezes Blkd so submit() accepts 0 new requests afterward.
    map(0);
    map(1);
    unsafe {
        (*chan(1)).capacity_sectors = 8;
        (*chan(1)).lba_start = 64;
        (*chan(1)).pool = blk::Pool { gpa: 0x8000000, paddr: 0x20000000, size: 4096 };
        (*chan(1)).reqs[0] = blk::Req { id: 99, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
        (*chan(1)).reqs[0].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
    }
    let mut requests = vec![(post(Request::Add { client: 1, unit: 0, dom0: false, n: 0 }), false)];
    for _ in 0..8 {
        requests.push((post(Request::Remove { client: 0 }), false));
    }
    // After remove times out, client 1 publishes a new request alongside a
    // mailbox query; submit() must accept 0 new requests.
    requests.push((post(Request::Extent { client: 1, k: 0 }), true));
    let r = run_paced(1, &requests, |k, hz| {
        k.stuck = true;
        k.publish = 1;
        k.clock_step = hz / 2; // 500 ms per clock read
    });
    unmap(0);
    unmap(1);
    let remove_replies: Vec<_> = r[1..9].iter().map(|w| wire::reply::<reply::Remove>(w)).collect();
    assert!(remove_replies.contains(&Err(errno::EBUSY)), "expected EBUSY on real timeout: {remove_replies:?}");
    KERNEL.with_borrow(|k| {
        assert_eq!(k.started.len(), 1, "submit() must accept 0 new requests after remove timeout: {:?}", k.started);
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "remove-timeout"),
            "expected remove-timeout diagnostic: {:?}", k.diags);
    });
}

#[test]
fn provision_timeout_logs_diagnostics_and_freezes_subsequent_io() {
    let _lock = lock();
    map_client();
    let requests = [
        (post(Request::Write { sector: 4096, length: 4096, unit: 0 }), false),
        // Subsequent mailbox requests after the timeout must fail without
        // starting any new hardware I/O.
        (post(Request::Write { sector: 4096, length: 4096, unit: 0 }), true),
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Discard { sector: 4096, sectors: 8, unit: 0 }), false),
        (post(Request::Zero { sector: 4096, sectors: 8, unit: 0 }), false),
    ];
    let r = run_paced(0, &requests, |k, hz| {
        k.provision_ticks = u64::MAX;
        k.clock_step = hz / 2;
        k.publish = 0;
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(u64::MAX));
    assert_eq!(wire::reply::<reply::Write>(&r[1]), Ok(u64::MAX));
    assert_eq!(wire::reply::<reply::Flush>(&r[2]), Ok(u64::MAX));
    assert_eq!(wire::reply::<reply::Discard>(&r[3]), Ok(u64::MAX));
    assert_eq!(wire::reply::<reply::Zero>(&r[4]), Ok((u64::MAX, 0)));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.provisioned.len(), 1, "no new provisioning I/O after freeze: {:?}", k.provisioned);
        assert_eq!(k.started.len(), 0, "no new client I/O after freeze: {:?}", k.started);
        assert_eq!(k.diags.len(), 1, "expected exactly one provision-timeout diagnostic: {:?}", k.diags);
        assert_eq!(k.diags[0].0, "provision-timeout");
    });
}

struct MockResetHw {
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    now: u64,
    step: u64,
    /// Polls remaining before CSTS.RDY clears to 0 after CC.EN=0 (None = stuck).
    disable_polls: Option<usize>,
    /// Polls remaining before CSTS becomes `reenable_csts` after CC.EN=1 (None = stuck).
    enable_polls: Option<usize>,
    reenable_csts: u32,
    queues_reset: bool,
    msix_written: Option<(u64, u32)>,
    admin_cmds: Vec<(u8, u64, u32, u32)>,
    /// Scripted CQE status for each admin command (`None` = never completes).
    admin_responses: VecDeque<Option<u16>>,
    pending_admin: Option<Option<u16>>,
    events: Vec<&'static str>,
}

impl MockResetHw {
    fn new(step: u64) -> Self {
        Self {
            cc: nvme_reset::CC_ENABLE,
            csts: 1, // RDY=1
            aqa: 0,
            asq: 0,
            acq: 0,
            now: 10_000_000_000,
            step,
            disable_polls: Some(2),
            enable_polls: Some(2),
            reenable_csts: 1, // RDY=1, CFS=0
            queues_reset: false,
            msix_written: None,
            admin_cmds: Vec::new(),
            admin_responses: [Some(0), Some(0), Some(0)].into(),
            pending_admin: None,
            events: Vec::new(),
        }
    }
}

impl nvme_reset::ResetOps for MockResetHw {
    fn r32(&self, reg: usize) -> u32 {
        match reg {
            nvme_reset::REG_CC => self.cc,
            nvme_reset::REG_CSTS => self.csts,
            nvme_reset::REG_AQA => self.aqa,
            _ => 0,
        }
    }

    fn w32(&mut self, reg: usize, val: u32) {
        match reg {
            nvme_reset::REG_CC => {
                self.cc = val;
                if val & 1 == 0 {
                    self.events.push("cc_disable");
                } else {
                    self.events.push("cc_enable");
                }
            }
            nvme_reset::REG_AQA => {
                self.aqa = val;
                self.events.push("w_aqa");
            }
            _ => {}
        }
    }

    fn w64(&mut self, reg: usize, val: u64) {
        match reg {
            nvme_reset::REG_ASQ => {
                self.asq = val;
                self.events.push("w_asq");
            }
            nvme_reset::REG_ACQ => {
                self.acq = val;
                self.events.push("w_acq");
            }
            _ => {}
        }
    }

    fn now(&mut self) -> u64 {
        self.now = self.now.saturating_add(self.step);
        if self.cc & 1 == 0 && (self.csts & 1) != 0
            && let Some(left) = self.disable_polls.as_mut()
        {
            if *left == 0 {
                self.csts &= !1;
                self.events.push("csts_rdy_0");
            } else {
                *left -= 1;
            }
        } else if self.cc & 1 != 0 && (self.csts & 3) == 0
            && let Some(left) = self.enable_polls.as_mut()
        {
            if *left == 0 {
                self.csts = self.reenable_csts;
                self.events.push("csts_ready_or_cfs");
            } else {
                *left -= 1;
            }
        }
        self.now
    }

    fn reset_queues(&mut self) {
        assert_eq!(self.csts & 1, 0, "DMA queues must never be cleared before CSTS.RDY == 0");
        self.queues_reset = true;
        self.events.push("reset_queues");
    }

    fn write_msix(&mut self, address: u64, data: u32) {
        self.msix_written = Some((address, data));
        self.events.push("write_msix");
    }

    fn admin_submit(&mut self, opcode: u8, prp1: u64, cdw10: u32, cdw11: u32) {
        self.admin_cmds.push((opcode, prp1, cdw10, cdw11));
        self.pending_admin = Some(self.admin_responses.pop_front().unwrap_or(None));
        self.events.push(match opcode {
            nvme_reset::ADMIN_SET_FEATURES => "admin_set_features",
            nvme_reset::ADMIN_CREATE_CQ => "admin_create_cq",
            nvme_reset::ADMIN_CREATE_SQ => "admin_create_sq",
            _ => "admin_other",
        });
    }

    fn admin_poll(&mut self) -> Option<u16> {
        let status = self.pending_admin.flatten()?;
        self.pending_admin = None;
        Some(status)
    }
}

fn default_reset_params() -> nvme_reset::ResetParams {
    nvme_reset::ResetParams {
        cap: 2u64 << 24, // CAP.TO = 2 => 1000 ms
        ticks_per_sec: VIRTUAL_HZ,
        admin_depth: 16,
        io_depth: 16,
        asq_pa: 0x1_0000,
        acq_pa: 0x2_0000,
        sq_pa: 0x3_0000,
        cq_pa: 0x4_0000,
        cids: 15,
        has_msix: true,
        msi_address: 0xfee0_0000,
        msi_data: 0x4021,
    }
}

#[test]
fn nvme_reset_happy_path_rebuilds_queues_and_aborts_inflight_once() {
    // Verify CAP.TO clamping (500 ms floor, 30 s ceiling), step_cap <= timeout / 2,
    // and ticks_per_sec==0 fallback.
    assert_eq!(nvme_reset::timeout_bounds(0, VIRTUAL_HZ), (VIRTUAL_HZ / 8, VIRTUAL_HZ / 2));
    assert_eq!(nvme_reset::timeout_bounds(0xffu64 << 24, VIRTUAL_HZ), (30 * VIRTUAL_HZ / 4, 30 * VIRTUAL_HZ));
    let (tiny_cap, tiny_to) = nvme_reset::timeout_bounds(0, 1);
    assert!(tiny_to >= 2 && tiny_cap <= tiny_to / 2);
    let (z_cap, z_to) = nvme_reset::timeout_bounds(0, 0);
    assert_eq!(z_cap, 1);
    assert!(z_to >= 2);

    let params = default_reset_params();
    let mut hw = MockResetHw::new(VIRTUAL_HZ / 10);
    let mut cid_busy = [false; 16];
    cid_busy[1] = true;
    cid_busy[2] = true;
    cid_busy[5] = true;
    let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
    for i in [0u16, 3, 4] {
        let _ = free_cids.push(i);
    }
    let mut cohort = health::Cohort::new();
    cohort.snapshot(&cid_busy);
    let mut cohort_progressed = true;
    let mut last_sqhd = 9u16;
    let mut last_sqid = 1u16;
    let mut reqs = [nvme_reset::Request::default(); 8];
    reqs[0] = nvme_reset::Request { tag: 0x10, pending: 2, status: 0 };
    reqs[3] = nvme_reset::Request { tag: u64::MAX, pending: 1, status: 0 };
    let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
    for i in [1u16, 2, 4] {
        let _ = free_reqs.push(i);
    }

    let mut aborted = Vec::new();
    let mut state = nvme_reset::ResetState {
        cid_busy: &mut cid_busy,
        free_cids: &mut free_cids,
        cohort: &mut cohort,
        cohort_progressed: &mut cohort_progressed,
        last_sqhd: &mut last_sqhd,
        last_sqid: &mut last_sqid,
        reqs: &mut reqs,
        free_reqs: &mut free_reqs,
    };
    let res = nvme_reset::run_reset(&mut hw, &params, &mut state, &mut |tag, status| {
        aborted.push((tag, status));
    });
    assert_eq!(res, Ok(()));
    assert_eq!(
        hw.events,
        vec![
            "cc_disable",
            "csts_rdy_0",
            "reset_queues",
            "w_aqa",
            "w_asq",
            "w_acq",
            "cc_enable",
            "csts_ready_or_cfs",
            "write_msix",
            "admin_set_features",
            "admin_create_cq",
            "admin_create_sq",
        ]
    );
    assert_eq!(hw.aqa, (15 << 16) | 15);
    assert_eq!(hw.asq, params.asq_pa);
    assert_eq!(hw.acq, params.acq_pa);
    assert_eq!(hw.cc, nvme_reset::CC_ENABLE);
    assert_eq!(hw.msix_written, Some((params.msi_address, params.msi_data)));
    assert_eq!(
        hw.admin_cmds,
        vec![
            (nvme_reset::ADMIN_SET_FEATURES, 0, 7, 0),
            (nvme_reset::ADMIN_CREATE_CQ, params.cq_pa, (15 << 16) | 1, (1 << 1) | 1),
            (nvme_reset::ADMIN_CREATE_SQ, params.sq_pa, (15 << 16) | 1, (1 << 16) | 1),
        ]
    );
    assert_eq!(aborted, vec![(0x10, blk::STATUS_IOERR), (u64::MAX, blk::STATUS_IOERR)]);
    assert!(cid_busy.iter().all(|&b| !b));
    assert_eq!(&free_cids[..], &(0..15u16).rev().collect::<Vec<_>>()[..]);
    assert_eq!(&free_reqs[..], &(0..8u16).rev().collect::<Vec<_>>()[..]);
    assert!(reqs.iter().all(|r| r.pending == 0 && r.tag == 0 && r.status == 0));
    assert!(cohort.is_empty());
    assert!(!cohort_progressed);
    assert_eq!((last_sqhd, last_sqid), (0, 0));
}

#[test]
fn nvme_reset_disable_timeout_fails_closed_without_touching_inflight() {
    for ticks_per_sec in [VIRTUAL_HZ, 0] {
        let mut params = default_reset_params();
        params.cap = 1u64 << 24; // 500 ms
        params.ticks_per_sec = ticks_per_sec;
        let mut hw = MockResetHw::new(VIRTUAL_HZ / 4);
        hw.disable_polls = None; // CSTS.RDY remains 1 forever

        let mut cid_busy = [false; 16];
        cid_busy[4] = true;
        let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
        let _ = free_cids.push(0);
        let mut cohort = health::Cohort::new();
        cohort.snapshot(&cid_busy);
        let mut cohort_progressed = true;
        let mut last_sqhd = 3u16;
        let mut last_sqid = 1u16;
        let mut reqs = [nvme_reset::Request::default(); 8];
        reqs[2] = nvme_reset::Request { tag: 0x42, pending: 1, status: 0 };
        let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
        let _ = free_reqs.push(7);

        let mut aborted = Vec::new();
        let mut state = nvme_reset::ResetState {
            cid_busy: &mut cid_busy,
            free_cids: &mut free_cids,
            cohort: &mut cohort,
            cohort_progressed: &mut cohort_progressed,
            last_sqhd: &mut last_sqhd,
            last_sqid: &mut last_sqid,
            reqs: &mut reqs,
            free_reqs: &mut free_reqs,
        };
        let res = nvme_reset::run_reset(&mut hw, &params, &mut state, &mut |tag, status| {
            aborted.push((tag, status));
        });
        assert_eq!(res, Err("disable-timeout"));
        assert!(aborted.is_empty(), "must never invoke done when DMA halt is unproven");
        assert!(!hw.queues_reset, "must never clear DMA queues before CSTS.RDY == 0");
        assert!(hw.msix_written.is_none());
        assert!(hw.admin_cmds.is_empty());
        assert!(cid_busy[4]);
        assert_eq!(&free_cids[..], &[0]);
        assert_eq!(reqs[2].pending, 1);
        assert_eq!(reqs[2].tag, 0x42);
        assert_eq!(&free_reqs[..], &[7]);
    }
}

#[test]
fn nvme_reset_reenable_and_admin_failures_fail_closed() {
    let params = default_reset_params();

    type ResetFailureCase = (&'static str, fn(&mut MockResetHw), &'static str);
    let cases: [ResetFailureCase; 4] = [
        (
            "cfs-set",
            |hw| {
                hw.reenable_csts = 2; // CSTS.CFS = 1
            },
            "controller-fatal",
        ),
        (
            "create-cq-status",
            |hw| {
                hw.admin_responses = [Some(0), Some(0x0002), Some(0)].into();
            },
            "create-cq-failed",
        ),
        (
            "create-sq-status",
            |hw| {
                hw.admin_responses = [Some(0), Some(0), Some(0x0005)].into();
            },
            "create-sq-failed",
        ),
        (
            "create-sq-timeout",
            |hw| {
                hw.admin_responses = [Some(0), Some(0), None].into();
            },
            "create-sq-timeout",
        ),
    ];

    for (name, configure, expected_err) in cases {
        let mut hw = MockResetHw::new(VIRTUAL_HZ / 4);
        configure(&mut hw);
        let mut cid_busy = [false; 16];
        cid_busy[2] = true;
        let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
        let _ = free_cids.push(1);
        let mut cohort = health::Cohort::new();
        cohort.snapshot(&cid_busy);
        let mut cohort_progressed = false;
        let mut last_sqhd = 5u16;
        let mut last_sqid = 1u16;
        let mut reqs = [nvme_reset::Request::default(); 8];
        reqs[1] = nvme_reset::Request { tag: 0x20, pending: 1, status: 0 };
        let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
        let _ = free_reqs.push(6);

        let mut aborted = Vec::new();
        let mut state = nvme_reset::ResetState {
            cid_busy: &mut cid_busy,
            free_cids: &mut free_cids,
            cohort: &mut cohort,
            cohort_progressed: &mut cohort_progressed,
            last_sqhd: &mut last_sqhd,
            last_sqid: &mut last_sqid,
            reqs: &mut reqs,
            free_reqs: &mut free_reqs,
        };
        let res = nvme_reset::run_reset(&mut hw, &params, &mut state, &mut |tag, status| {
            aborted.push((tag, status));
        });
        assert_eq!(res, Err(expected_err), "case {name}");
        assert!(aborted.is_empty(), "case {name}: must not invoke done on failure");
        assert_eq!(hw.cc & 1, 0, "case {name}: must best-effort clear CC.EN");
        assert!(cid_busy[2], "case {name}: cid_busy must stay intact");
        assert_eq!(reqs[1].pending, 1, "case {name}: reqs must stay intact");
        assert_eq!(&free_cids[..], &[1], "case {name}: free_cids must stay intact");
        assert_eq!(&free_reqs[..], &[6], "case {name}: free_reqs must stay intact");
    }
}

#[test]
fn reset_budget_exhaustion_freezes_and_real_cqe_clears_counter() {
    let _lock = lock();

    // 1. 3 consecutive resets without any real CQE succeed; 4th is refused
    //    with reset-budget-exhausted and freezes the controller.
    map_client();
    let flushes = [(post(Request::Flush { unit: 0 }), false); 5];
    let r = run_paced(0, &flushes, |k, hz| {
        k.provision_ticks = u64::MAX;
        k.clock_step = hz / 2;
        k.reset_outcomes = [Ok(()), Ok(()), Ok(()), Ok(())].into();
    });
    unmap_client();
    let replies: Vec<_> = r.iter().map(|w| wire::reply::<reply::Flush>(w)).collect();
    assert_eq!(
        replies,
        vec![
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(u64::MAX),
            Ok(u64::MAX),
        ]
    );
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 3, "4th reset must be refused before invoking driver");
        assert_eq!(k.provisioned.len(), 4, "5th flush must be rejected immediately after freeze");
        assert!(
            k.diags.iter().any(|(reason, _, _, _)| reason == "reset-budget-exhausted"),
            "expected reset-budget-exhausted diagnostic: {:?}",
            k.diags
        );
    });

    // 2. Real hardware CQE progress clears consecutive_resets back to 0:
    //    2 resets -> 1 real completion -> 3 more resets -> 4th refuses.
    map_client();
    let flushes = [(post(Request::Flush { unit: 0 }), false); 7];
    let r = run_paced(0, &flushes, |k, hz| {
        k.clock_step = hz / 2;
        k.provision_script = [u64::MAX, u64::MAX, 0, u64::MAX, u64::MAX, u64::MAX, u64::MAX].into();
        k.reset_outcomes = [Ok(()), Ok(()), Ok(()), Ok(()), Ok(()), Ok(())].into();
    });
    unmap_client();
    let replies: Vec<_> = r.iter().map(|w| wire::reply::<reply::Flush>(w)).collect();
    assert_eq!(
        replies,
        vec![
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_OK as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(blk::STATUS_IOERR as u64),
            Ok(u64::MAX),
        ]
    );
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 5, "real CQE must clear consecutive_resets to allow 3 more resets");
    });
}

#[test]
fn remove_recovers_via_inplace_reset_and_fails_closed_on_reset_error() {
    let _lock = lock();

    // 1. Mock reset succeeds: draining client gets STATUS_IOERR, remove()
    //    returns DRAINED (Ok(())), and another client's subsequent I/O works.
    map(0);
    map(1);
    unsafe {
        (*chan(1)).capacity_sectors = 8;
        (*chan(1)).lba_start = 64;
        (*chan(1)).pool = blk::Pool { gpa: 0x8000000, paddr: 0x20000000, size: 4096 };
        (*chan(1)).reqs[0] = blk::Req { id: 99, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
        (*chan(1)).reqs[0].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
    }
    let mut requests = vec![(post(Request::Add { client: 1, unit: 0, dom0: false, n: 0 }), false)];
    for _ in 0..8 {
        requests.push((post(Request::Remove { client: 0 }), false));
    }
    requests.push((post(Request::Extent { client: 1, k: 0 }), true));
    requests.push((post(Request::Remove { client: 1 }), false));
    let r = run_paced(1, &requests, |k, hz| {
        k.stuck = true;
        k.publish = 1;
        k.clock_step = hz / 2;
        k.reset_outcomes = [Ok(())].into();
        k.unstick_on_reset = true;
    });
    let c0 = unsafe { ((*chan(0)).cq.head.load(Ordering::Relaxed), (*chan(0)).resps[0]) };
    let c1 = unsafe { ((*chan(1)).cq.head.load(Ordering::Relaxed), (*chan(1)).resps[0]) };
    unmap(0);
    unmap(1);
    let remove0: Vec<_> = r[1..9].iter().map(|w| wire::reply::<reply::Remove>(w)).collect();
    assert!(remove0.contains(&Ok(())), "remove must return DRAINED after reset: {remove0:?}");
    assert!(!remove0.contains(&Err(errno::EBUSY)), "remove must not return EBUSY: {remove0:?}");
    assert_eq!((c0.0, c0.1.id, c0.1.status), (1, 0, blk::STATUS_IOERR));
    assert_eq!((c1.0, c1.1.id, c1.1.status), (1, 99, blk::STATUS_OK));
    assert_eq!(wire::reply::<reply::Remove>(&r[10]), Ok(()));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
    });

    // 2. Mock reset fails: failed=true, remove() returns EBUSY, submit()
    //    accepts 0 new requests from client 1.
    map(0);
    map(1);
    unsafe {
        (*chan(1)).capacity_sectors = 8;
        (*chan(1)).lba_start = 64;
        (*chan(1)).pool = blk::Pool { gpa: 0x8000000, paddr: 0x20000000, size: 4096 };
        (*chan(1)).reqs[0] = blk::Req { id: 99, op: blk::OP_READ, nr_segs: 1, ..Default::default() };
        (*chan(1)).reqs[0].segs[0] = blk::Seg { gpa: 0x8000000, len: 512, flags: blk::SEG_WRITE };
    }
    let mut requests = vec![(post(Request::Add { client: 1, unit: 0, dom0: false, n: 0 }), false)];
    for _ in 0..8 {
        requests.push((post(Request::Remove { client: 0 }), false));
    }
    requests.push((post(Request::Extent { client: 1, k: 0 }), true));
    let r = run_paced(1, &requests, |k, hz| {
        k.stuck = true;
        k.publish = 1;
        k.clock_step = hz / 2;
        k.reset_outcomes = [Err("disable-timeout")].into();
    });
    let c0_cq = unsafe { (*chan(0)).cq.head.load(Ordering::Relaxed) };
    unmap(0);
    unmap(1);
    let remove0: Vec<_> = r[1..9].iter().map(|w| wire::reply::<reply::Remove>(w)).collect();
    assert!(remove0.contains(&Err(errno::EBUSY)), "expected EBUSY on failed reset: {remove0:?}");
    assert_eq!(c0_cq, 0, "failed reset must not complete in-flight client request");
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert_eq!(k.started.len(), 1, "submit() must reject new requests after failed reset");
    });
}

#[test]
fn provision_io_recovers_via_inplace_reset_and_fails_closed_on_reset_error() {
    let _lock = lock();

    // 1. Completion timeout + reset succeeds -> returns STATUS_IOERR and
    //    controller stays healthy for subsequent provisioning writes.
    map_client();
    let writes = [
        (post(Request::Write { sector: 4096, length: 4096, unit: 0 }), false),
        (post(Request::Write { sector: 4096, length: 4096, unit: 0 }), false),
    ];
    let r = run_paced(0, &writes, |k, hz| {
        k.provision_ticks = u64::MAX;
        k.clock_step = hz / 2;
        k.reset_outcomes = [Ok(())].into();
        k.unstick_on_reset = true;
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Write>(&r[1]), Ok(blk::STATUS_OK as u64));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert_eq!(k.provisioned.len(), 2);
    });

    // 2. Waiting for can_start() times out + reset succeeds -> frees room,
    //    resets watch, submits write, and completes with STATUS_OK.
    map_client();
    let write = [(post(Request::Write { sector: 4096, length: 4096, unit: 0 }), true)];
    let r = run_paced(1, &write, |k, hz| {
        k.stuck = true;
        k.shrink = Some(1);
        k.clock_step = hz / 2;
        k.reset_outcomes = [Ok(())].into();
        k.unstick_on_reset = true;
    });
    let c0 = unsafe { ((*channel()).cq.head.load(Ordering::Relaxed), (*channel()).resps[0]) };
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(blk::STATUS_OK as u64));
    assert_eq!((c0.0, c0.1.id, c0.1.status), (1, 0, blk::STATUS_IOERR));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
    });

    // 3. Reset fails -> controller freezes and returns u64::MAX.
    map_client();
    let r = run_paced(0, &writes, |k, hz| {
        k.provision_ticks = u64::MAX;
        k.clock_step = hz / 2;
        k.reset_outcomes = [Err("disable-timeout")].into();
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Write>(&r[0]), Ok(u64::MAX));
    assert_eq!(wire::reply::<reply::Write>(&r[1]), Ok(u64::MAX));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert_eq!(k.provisioned.len(), 1, "no new provisioning I/O after failed reset");
    });
}

#[test]
fn split_request_with_carry_completes_once_on_reset() {
    // Client 0 submits a 2-piece read on a device with room=1 while stuck:
    // piece 0 is in flight, piece 1 sits in Blkd::carry. A provisioning flush
    // times out waiting for can_start() and triggers try_reset(): piece 0 is
    // aborted by drv.reset and piece 1 is flushed from self.carry, so client 0
    // immediately receives exactly one STATUS_IOERR and its outstanding drops
    // to 0 (subsequent remove() returns DRAINED on the first call).
    let (replies, started, done) = run_split_with(
        blk::OP_READ,
        &[post(Request::Flush { unit: 0 })],
        |k| {
            k.stuck = true;
            k.clock_step = VIRTUAL_HZ / 2;
            k.reset_outcomes = [Ok(())].into();
            k.unstick_on_reset = true;
        },
    );
    assert_eq!(replies[0][0], 0, "extents attach");
    assert_eq!(wire::reply::<reply::Flush>(&replies[2]), Ok(blk::STATUS_OK as u64));
    assert_eq!(wire::reply::<reply::Remove>(&replies[3]), Ok(()), "outstanding must be 0 after carry flush");
    assert_eq!(started, [(0, 49144, 4096)], "carried second piece must never start");
    assert_eq!(done, (1, 7, blk::STATUS_IOERR));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
    });
}

#[test]
fn nvme_reset_cap_to_1_survives_preemption_jump_and_stalled_clock_terminates() {
    // 1. CAP.TO=1 (500 ms) has step_cap = 125 ms (<= timeout/2). A single 2 s
    //    preemption jump on the first poll must NOT falsely trigger timeout.
    struct JumpThenReadyHw {
        inner: MockResetHw,
        now_calls: usize,
    }
    impl nvme_reset::ResetOps for JumpThenReadyHw {
        fn r32(&self, reg: usize) -> u32 { self.inner.r32(reg) }
        fn w32(&mut self, reg: usize, val: u32) { self.inner.w32(reg, val) }
        fn w64(&mut self, reg: usize, val: u64) { self.inner.w64(reg, val) }
        fn now(&mut self) -> u64 {
            self.now_calls += 1;
            if self.now_calls == 2 {
                // Single 2 s preemption jump while CSTS.RDY is still 1.
                self.inner.now = self.inner.now.saturating_add(2 * VIRTUAL_HZ);
                return self.inner.now;
            }
            if self.now_calls == 3 && (self.inner.csts & 1) != 0 {
                // Controller clears CSTS.RDY on the next observation.
                self.inner.csts &= !1;
                self.inner.events.push("csts_rdy_0");
            }
            self.inner.now()
        }
        fn reset_queues(&mut self) { self.inner.reset_queues() }
        fn write_msix(&mut self, address: u64, data: u32) { self.inner.write_msix(address, data) }
        fn admin_submit(&mut self, opcode: u8, prp1: u64, cdw10: u32, cdw11: u32) {
            self.inner.admin_submit(opcode, prp1, cdw10, cdw11)
        }
        fn admin_poll(&mut self) -> Option<u16> { self.inner.admin_poll() }
    }

    let mut params = default_reset_params();
    params.cap = 1u64 << 24; // CAP.TO = 1 => 500 ms
    let mut hw = JumpThenReadyHw { inner: MockResetHw::new(VIRTUAL_HZ / 20), now_calls: 0 };
    hw.inner.disable_polls = None; // controlled explicitly by JumpThenReadyHw::now
    let mut cid_busy = [false; 16];
    let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
    let mut cohort = health::Cohort::new();
    let mut cohort_progressed = false;
    let mut last_sqhd = 0u16;
    let mut last_sqid = 0u16;
    let mut reqs = [nvme_reset::Request::default(); 8];
    reqs[0] = nvme_reset::Request { tag: 0x99, pending: 1, status: 0 };
    let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
    let mut aborted = Vec::new();
    let mut state = nvme_reset::ResetState {
        cid_busy: &mut cid_busy,
        free_cids: &mut free_cids,
        cohort: &mut cohort,
        cohort_progressed: &mut cohort_progressed,
        last_sqhd: &mut last_sqhd,
        last_sqid: &mut last_sqid,
        reqs: &mut reqs,
        free_reqs: &mut free_reqs,
    };
    let res = nvme_reset::run_reset(&mut hw, &params, &mut state, &mut |tag, status| {
        aborted.push((tag, status));
    });
    assert_eq!(res, Ok(()), "single 2s preemption jump must not expire CAP.TO=1");
    assert_eq!(aborted, vec![(0x99, blk::STATUS_IOERR)]);

    // 2. Non-zero ticks_per_sec with a stalled clock (now() never advances)
    //    must terminate via MAX_STALLED_CLOCK_POLLS with 0 done callbacks.
    let mut stalled_hw = MockResetHw::new(0); // step = 0 => constant now()
    stalled_hw.disable_polls = None;
    let mut reqs2 = [nvme_reset::Request::default(); 8];
    reqs2[0] = nvme_reset::Request { tag: 0xaa, pending: 1, status: 0 };
    let mut aborted2 = Vec::new();
    let mut state2 = nvme_reset::ResetState {
        cid_busy: &mut cid_busy,
        free_cids: &mut free_cids,
        cohort: &mut cohort,
        cohort_progressed: &mut cohort_progressed,
        last_sqhd: &mut last_sqhd,
        last_sqid: &mut last_sqid,
        reqs: &mut reqs2,
        free_reqs: &mut free_reqs,
    };
    let res2 = nvme_reset::run_reset(&mut stalled_hw, &params, &mut state2, &mut |tag, status| {
        aborted2.push((tag, status));
    });
    assert_eq!(res2, Err("disable-timeout"));
    assert!(aborted2.is_empty());
    assert!(!stalled_hw.queues_reset);
}

#[test]
fn nvme_reset_additional_failure_and_no_msix_paths() {
    type ExtraCase = (&'static str, fn(&mut MockResetHw), &'static str);
    let cases: [ExtraCase; 3] = [
        (
            "enable-timeout",
            |hw| {
                hw.enable_polls = None;
            },
            "enable-timeout",
        ),
        (
            "set-features-failed",
            |hw| {
                hw.admin_responses = [Some(0x0001), Some(0), Some(0)].into();
            },
            "set-features-failed",
        ),
        (
            "create-cq-timeout",
            |hw| {
                hw.admin_responses = [Some(0), None, Some(0)].into();
            },
            "create-cq-timeout",
        ),
    ];

    let params = default_reset_params();
    for (name, configure, expected_err) in cases {
        let mut hw = MockResetHw::new(VIRTUAL_HZ / 4);
        configure(&mut hw);
        let mut cid_busy = [false; 16];
        cid_busy[1] = true;
        let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
        let mut cohort = health::Cohort::new();
        let mut cohort_progressed = false;
        let mut last_sqhd = 0u16;
        let mut last_sqid = 0u16;
        let mut reqs = [nvme_reset::Request::default(); 8];
        reqs[0] = nvme_reset::Request { tag: 0x33, pending: 1, status: 0 };
        let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
        let mut aborted = Vec::new();
        let mut state = nvme_reset::ResetState {
            cid_busy: &mut cid_busy,
            free_cids: &mut free_cids,
            cohort: &mut cohort,
            cohort_progressed: &mut cohort_progressed,
            last_sqhd: &mut last_sqhd,
            last_sqid: &mut last_sqid,
            reqs: &mut reqs,
            free_reqs: &mut free_reqs,
        };
        let res = nvme_reset::run_reset(&mut hw, &params, &mut state, &mut |tag, status| {
            aborted.push((tag, status));
        });
        assert_eq!(res, Err(expected_err), "case {name}");
        assert!(aborted.is_empty(), "case {name}: 0 done callbacks expected");
        assert_eq!(hw.cc & 1, 0, "case {name}: CC.EN must be cleared best-effort");
        assert!(cid_busy[1], "case {name}: cid_busy must remain untouched");
        assert_eq!(reqs[0].pending, 1, "case {name}: reqs must remain untouched");
    }

    // No MSI-X path: succeeds without writing MSI-X entry 0.
    let mut no_msix_params = default_reset_params();
    no_msix_params.has_msix = false;
    let mut hw = MockResetHw::new(VIRTUAL_HZ / 10);
    let mut cid_busy = [false; 16];
    let mut free_cids = host::fixed::ArrayVec::<u16, 16>::new();
    let mut cohort = health::Cohort::new();
    let mut cohort_progressed = false;
    let mut last_sqhd = 0u16;
    let mut last_sqid = 0u16;
    let mut reqs = [nvme_reset::Request::default(); 8];
    reqs[0] = nvme_reset::Request { tag: 0x77, pending: 1, status: 0 };
    let mut free_reqs = host::fixed::ArrayVec::<u16, 8>::new();
    let mut aborted = Vec::new();
    let mut state = nvme_reset::ResetState {
        cid_busy: &mut cid_busy,
        free_cids: &mut free_cids,
        cohort: &mut cohort,
        cohort_progressed: &mut cohort_progressed,
        last_sqhd: &mut last_sqhd,
        last_sqid: &mut last_sqid,
        reqs: &mut reqs,
        free_reqs: &mut free_reqs,
    };
    let res = nvme_reset::run_reset(&mut hw, &no_msix_params, &mut state, &mut |tag, status| {
        aborted.push((tag, status));
    });
    assert_eq!(res, Ok(()));
    assert!(hw.msix_written.is_none(), "must not write MSI-X when has_msix == false");
    assert!(!hw.events.contains(&"write_msix"));
    assert_eq!(aborted, vec![(0x77, blk::STATUS_IOERR)]);
}

#[test]
fn zero_reset_abort_does_not_disable_write_zeroes_or_replay_write() {
    // Chunk 1 (2 MiB) completes normally; chunk 2 times out and is aborted by
    // an in-place reset; zero() must return (STATUS_IOERR, 2 MiB) without
    // disabling write_zeroes or replaying OP_WRITE. A follow-up zero() must
    // still use WRITE_ZEROES.
    let (answers, io) = run_zero(
        &[zero(16384, 4 * MIB_SECTORS), zero(24576, 2 * MIB_SECTORS)],
        |k| {
            k.zeroes = 2 * MIB_SECTORS as u32;
            // 10 ms per clock read: chunk 1 completes well within the 100 ms
            // ZERO_SLICE_MS budget, then chunk 2 stalls to the 5 s reset bound.
            k.clock_step = VIRTUAL_HZ / 100;
            k.provision_script = [0, u64::MAX, 0].into();
            k.reset_outcomes = [Ok(())].into();
        },
    );
    assert_eq!(
        answers,
        [
            Ok((blk::STATUS_IOERR as u64, 2 * MIB_SECTORS)),
            Ok((OK, 2 * MIB_SECTORS)),
        ]
    );
    assert_eq!(
        io,
        [
            (WRITE_ZEROES, 16384, 2 << 20),
            (WRITE_ZEROES, 16384 + 2 * MIB_SECTORS, 2 << 20),
            (WRITE_ZEROES, 24576, 2 << 20),
        ],
        "reset abort must never replay OP_WRITE or disable write_zeroes"
    );
}

#[test]
fn partial_cqe_completion_clears_consecutive_reset_budget() {
    let _lock = lock();
    // 2 resets -> 1 partial CQE completion (Driver::reap returns true without
    // calling done, simulating 1 command of a multi-command NVMe request) ->
    // 3 more resets succeed -> 4th refuses with reset-budget-exhausted.
    map_client();
    let reqs = [
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false), // triggers main-loop reap with partial CQE
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Flush { unit: 0 }), false),
        (post(Request::Flush { unit: 0 }), false),
    ];
    let r = run_paced(0, &reqs, |k, hz| {
        k.serve_one = true;
        k.clock_step = hz / 2;
        k.provision_ticks = u64::MAX;
        k.reset_outcomes = [Ok(()), Ok(()), Ok(()), Ok(()), Ok(()), Ok(())].into();
        k.partial_reap_after_resets = Some(2);
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Flush>(&r[0]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Flush>(&r[1]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Flush>(&r[3]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Flush>(&r[4]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Flush>(&r[5]), Ok(blk::STATUS_IOERR as u64));
    assert_eq!(wire::reply::<reply::Flush>(&r[6]), Ok(u64::MAX));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 5, "partial CQE must reset consecutive_resets so 3 more resets succeed");
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "reset-budget-exhausted"));
    });
}

#[test]
fn check_health_failed_reset_rejects_check_add_and_reserve() {
    let _lock = lock();
    map(0);
    map(1);
    let requests = [
        // 6 loop iterations with 1 s clock step drive check_health() past the
        // 5 s stall bound -> try_reset("stall") fails -> self.failed = true.
        (post(Request::Extent { client: 0, k: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false),
        (post(Request::Extent { client: 0, k: 0 }), false),
        // Once frozen, Check / Add / Reserve must all return wire::FAILED so
        // root quarantines the controller instead of attaching orphan clients.
        (post(Request::Check { unit: 0, start: 64, sectors: 8, read_only: false, dom0: false, n: 0 }), false),
        (post(Request::Add { client: 1, unit: 0, dom0: false, n: 0 }), false),
        (post(Request::Reserve { unit: 0, start: 128, sectors: 8, read_only: true }), false),
    ];
    let r = run_paced(1, &requests, |k, hz| {
        k.serve_one = true;
        k.stuck = true;
        k.clock_step = hz;
        k.reset_outcomes = [Err("disable-timeout")].into();
    });
    unmap(0);
    unmap(1);
    assert_eq!(wire::reply::<reply::Check>(&r[6]), Err(wire::FAILED));
    assert_eq!(wire::reply::<reply::Add>(&r[7]), Err(wire::FAILED));
    assert_eq!(wire::reply::<reply::Reserve>(&r[8]), Err(wire::FAILED));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "stall"));
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "reset-failed"));
    });
}

#[test]
fn zero_ticks_per_sec_healthy_flush_succeeds_without_false_reset() {
    let _lock = lock();
    // Both ticks_per_sec == 0 (poll-budget fallback) and 1 GHz must complete a
    // healthy 20-tick Flush with STATUS_OK and 0 resets.
    for hz in [0u64, VIRTUAL_HZ] {
        map_client();
        let r = run_paced_hz(hz, 0, &[(post(Request::Flush { unit: 0 }), false)], |k, _| {
            k.clock_step = 1;
            k.provision_ticks = 20;
            k.reset_outcomes = [Ok(())].into();
        });
        unmap_client();
        assert_eq!(
            wire::reply::<reply::Flush>(&r[0]),
            Ok(blk::STATUS_OK as u64),
            "healthy 20-tick flush must succeed for tsc_hz={hz}"
        );
        KERNEL.with_borrow(|k| {
            assert_eq!(k.reset_calls, 0, "healthy flush must not trigger reset for tsc_hz={hz}");
            assert!(k.diags.is_empty(), "healthy flush must not log timeout for tsc_hz={hz}");
        });
    }
}

#[test]
fn stalled_clock_bounds_remove_and_provision_io_without_spinning_forever() {
    let _lock = lock();

    // Unit-check PollWatch adjacent-sample behavior with small bounds:
    // (a) ticks_per_sec == 0: progress resets no-progress poll counter.
    let mut pw = health::PollWatch::new();
    pw.start(100, 0);
    assert!(!pw.observe(false, 100, 0, 4));
    assert!(!pw.observe(false, 100, 0, 4));
    assert!(!pw.observe(true, 100, 0, 4)); // progress clears counter
    for _ in 0..3 {
        assert!(!pw.observe(false, 100, 0, 4));
    }
    assert!(pw.observe(false, 100, 0, 4)); // 4th no-progress poll trips

    // (b) Single regression followed by monotonic advance (1000 -> 900 -> 901 -> 902)
    //     must NOT trip stalled-clock fallback once the clock resumes advancing.
    let mut pw_recover = health::PollWatch::new();
    pw_recover.start(1_000, 1_000);
    assert!(!pw_recover.observe(false, 900, 1_000, 3)); // 1st non-advancing step
    assert!(!pw_recover.observe(false, 901, 1_000, 3)); // 901 > 900 clears stalled_polls
    assert!(!pw_recover.observe(false, 902, 1_000, 3));
    assert!(!pw_recover.observe(false, 903, 1_000, 3));
    assert!(!pw_recover.observe(false, 904, 1_000, 3));

    // (c) Continuous clock regression (1000 -> 900 -> 800 -> 700) must trip
    //     the stalled-clock fallback at poll_limit.
    let mut pw_regress = health::PollWatch::new();
    pw_regress.start(1_000, 1_000);
    assert!(!pw_regress.observe(false, 900, 1_000, 3));
    assert!(!pw_regress.observe(false, 800, 1_000, 3));
    assert!(pw_regress.observe(false, 700, 1_000, 3));

    // (d) Constant clock (1000 -> 1000 -> ...) must trip stalled-clock fallback
    //     at poll_limit (after an advance resets the counter).
    let mut pw_const = health::PollWatch::new();
    pw_const.start(1_000, 1_000);
    assert!(!pw_const.observe(false, 1_000, 1_000, 3));
    assert!(!pw_const.observe(false, 1_000, 1_000, 3));
    assert!(!pw_const.observe(false, 1_001, 1_000, 3)); // clock advance clears counter
    assert!(!pw_const.observe(false, 1_001, 1_000, 3));
    assert!(!pw_const.observe(false, 1_001, 1_000, 3));
    assert!(pw_const.observe(false, 1_001, 1_000, 3)); // 3rd consecutive frozen poll trips

    // 1. Healthy 1 GHz Flush encountering a single clock regression then
    //    resuming monotonic ticks must complete STATUS_OK with 0 resets.
    map_client();
    let r_reg = run_paced(0, &[(post(Request::Flush { unit: 0 }), false)], |k, hz| {
        k.clock_step = 1;
        k.provision_ticks = 10;
        k.reset_outcomes = [Ok(())].into();
        // After Add + provision_io baseline + start, step backward once (-1000)
        // and then resume advancing (+1 per read).
        k.clock_jumps = [1, 1, 1, 1, -1_000, 1, 1, 1].into();
        let _ = hz;
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Flush>(&r_reg[0]), Ok(blk::STATUS_OK as u64));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 0, "single regression then advance must not trigger reset");
    });

    // 2. Frozen clock (clock_step = 0) + stuck device in remove(): yields
    //    EAGAIN for the first 4 slices (4 * 200k = 800k polls) and recovers
    //    via remove-timeout + in-place reset on the 5th call (1M polls).
    map_client();
    let removes = [(post(Request::Remove { client: 0 }), false); 5];
    let r = run_paced(1, &removes, |k, _| {
        k.stuck = true;
        k.clock_step = 0;
        k.reset_outcomes = [Ok(())].into();
        k.unstick_on_reset = true;
    });
    unmap_client();
    let replies: Vec<_> = r.iter().map(|w| wire::reply::<reply::Remove>(w)).collect();
    assert_eq!(
        replies,
        vec![
            Err(errno::EAGAIN),
            Err(errno::EAGAIN),
            Err(errno::EAGAIN),
            Err(errno::EAGAIN),
            Ok(()),
        ],
        "remove must yield EAGAIN for 4 slices then recover via reset on the 5th"
    );
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "remove-timeout"));
    });

    // 3. Frozen clock (clock_step = 0) + stuck device in provision_io():
    //    terminates via provision-timeout + in-place reset without spinning forever.
    map_client();
    let r = run_paced(0, &[(post(Request::Flush { unit: 0 }), false)], |k, _| {
        k.provision_ticks = u64::MAX;
        k.clock_step = 0;
        k.reset_outcomes = [Ok(())].into();
    });
    unmap_client();
    assert_eq!(wire::reply::<reply::Flush>(&r[0]), Ok(blk::STATUS_IOERR as u64));
    KERNEL.with_borrow(|k| {
        assert_eq!(k.reset_calls, 1);
        assert!(k.diags.iter().any(|(reason, _, _, _)| reason == "provision-timeout"));
    });
}
