//! blkd: drives one disk controller (virtio-blk, virtio-scsi or NVMe PCI
//! device) for multiple clients (a guest's l4h-vmm).  A virtio-scsi
//! controller has a unit per logical unit; the others have one.  A client's
//! disk is a window of a unit or a list of extents of one (blk::Volume).
//! Requests carry guest-physical segments, which are validated against the
//! client's I/O pool and its disk, mapped to one or two device requests and
//! handed to the device by physical address: the device reads and writes
//! the pool directly, never guest RAM (the guest bounces through the pool
//! with swiotlb).  blkd alone decides which clients may use which sectors
//! (blk::Reservations); l4h-root asks with `blk::call::check`.  See DESIGN.md §9.2.

#![no_std]
#![no_main]

mod ahci;
mod health;
mod nvme;
mod sas3008;
mod scsi;
mod virtio;

use core::ops::{Deref, DerefMut};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{Ordering, fence};

use l4h_rt::host::errno::{self, Errno};
use l4h_rt::host;
use l4h_rt::host::blk::{self, BlkdConfig, Channel, Pool};
use l4h_rt::host::fixed::ArrayVec;
use l4h_rt::host::spsc::{Consumer, Producer};
use l4h_rt::sel4;
use l4h_rt::{Info, cap};
use sel4::cap_type;

/// A physically contiguous piece of a request's data.
#[derive(Clone, Copy, Debug)]
pub struct Seg {
    pub pa: u64,
    pub len: u32,
}

/// Pieces of one request: one per guest segment (the pool is physically
/// contiguous).
pub const MAX_PIECES: usize = blk::MAX_SEGS;

/// Device requests up to this size are split into as many commands as the
/// device's limits need, whatever else is in flight: no client's request
/// is larger (blk::MAX_REQUEST_BYTES, which DiskWindow::check_request
/// holds them to), nor is a provisioning write (blk::STAGING_SIZE).
pub const MAX_REQUEST: u64 = 4 << 20;
const _: () = assert!(blk::MAX_REQUEST_BYTES <= MAX_REQUEST && blk::STAGING_SIZE as u64 <= MAX_REQUEST);

/// Requests in flight on the controller: as many as the driver that takes
/// most (NVMe) does.
const MAX_INFLIGHT: usize = 256;

/// Maximum consecutive in-place resets without any real hardware completion
/// before the controller is frozen.
const MAX_CONSECUTIVE_RESETS: u32 = 3;

/// Bounded poll budget for `remove()` and `provision_io()` when
/// `ticks_per_sec == 0` or the monotonic clock is stalled (`now <= prev`).
const STALL_POLL_LIMIT: u64 = 1_000_000;
/// Single-slice poll budget for `remove()` under `ticks_per_sec == 0` or a
/// stalled clock (1/5 of `STALL_POLL_LIMIT`, matching the 1 s / 5 s ratio).
const SLICE_POLL_LIMIT: u64 = 200_000;

#[derive(Clone, Copy)]
pub struct DevInfo {
    /// In 512-byte sectors.
    pub capacity: u64,
    pub block_size: u32,
    pub read_only: bool,
    pub flush: bool,
    /// Where the unit is on its controller (blk::PublishedUnit).
    pub address: u64,
    /// Data pieces of one request (`Driver::start`) the device takes:
    /// MAX_PIECES for a driver that cuts requests into commands itself.
    pub seg_max: usize,
}

/// A disk driver.  Requests are identified by the caller's tag.
pub trait Driver {
    /// Number of units (disks) the controller has.
    fn units(&self) -> usize;
    fn info(&self, unit: usize) -> DevInfo;
    /// Room for one more request.
    fn can_start(&self) -> bool;
    /// Start a request on `unit`: `op` is blk::OP_READ, OP_WRITE or
    /// OP_FLUSH, `sector` in 512-byte units, already checked against the
    /// capacity and aligned to the block size.  Errors are blk::STATUS_*.
    fn start(&mut self, tag: u64, unit: usize, op: u32, sector: u64, data: &[Seg]) -> Result<(), u32>;
    /// Maximum 512-byte sectors in one discard. Zero means unsupported.
    fn discard_max(&self, _unit: usize) -> u32 { 0 }
    fn start_discard(&mut self, _tag: u64, _unit: usize, _sector: u64, _sectors: u32) -> Result<(), u32> {
        Err(blk::STATUS_UNSUPP)
    }
    /// Maximum 512-byte sectors one write-zeroes request covers, a
    /// multiple of the block size (blkd uses a 4 KiB multiple of it, at
    /// most blk::ZERO_REQUEST_SECTORS).  Zero: the device has no command that
    /// zeroes without data, and blkd writes zeros instead.  A range a
    /// write-zeroes completed without error reads zero.
    fn write_zeroes_max(&self, _unit: usize) -> u32 { 0 }
    fn start_write_zeroes(&mut self, _tag: u64, _unit: usize, _sector: u64, _sectors: u32) -> Result<(), u32> {
        Err(blk::STATUS_UNSUPP)
    }
    /// Tell the device about started requests.
    fn kick(&mut self);
    /// Report completed requests. Returns `true` if at least one valid hardware
    /// completion was consumed (including partial completions of multi-command
    /// requests).
    fn reap(&mut self, done: &mut dyn FnMut(u64, u32)) -> bool;
    /// Record an interrupt delivery for diagnostics.
    fn note_irq(&mut self) {}
    /// Sample `(active, progressed)` for health monitoring, if the driver
    /// tracks per-command progress (such as NVMe CID cohorts).
    fn health_sample(&mut self) -> Option<(bool, bool)> { None }
    /// Log controller diagnostic state on stall or timeout.
    fn dump_diagnostics(&self, _reason: &str, _pending_count: usize, _draining: usize, _reaped: u64) {}
    /// Reset the controller in place and abort all in-flight requests once
    /// DMA is confirmed stopped.
    fn reset(&mut self, _ticks_per_sec: u64, _done: &mut dyn FnMut(u64, u32)) -> Result<(), &'static str> {
        Err("unsupported")
    }
}

/// The controller's driver.
enum Drv {
    Ahci(ahci::Ahci),
    Nvme(nvme::Nvme),
    Sas3008(sas3008::Sas3008),
    Scsi(scsi::VirtioScsi),
    Virtio(virtio::VirtioBlk),
}

impl Deref for Drv {
    type Target = dyn Driver;

    fn deref(&self) -> &(dyn Driver + 'static) {
        match self {
            Drv::Ahci(d) => d,
            Drv::Nvme(d) => d,
            Drv::Sas3008(d) => d,
            Drv::Scsi(d) => d,
            Drv::Virtio(d) => d,
        }
    }
}

impl DerefMut for Drv {
    fn deref_mut(&mut self) -> &mut (dyn Driver + 'static) {
        match self {
            Drv::Ahci(d) => d,
            Drv::Nvme(d) => d,
            Drv::Sas3008(d) => d,
            Drv::Scsi(d) => d,
            Drv::Virtio(d) => d,
        }
    }
}

struct Client {
    chan: *mut Channel,
    unit: usize,
    pool: Pool,
    /// In the client's table at extent_va(i), which only blkd maps.
    vol: blk::Volume<'static>,
    read_only: bool,
    /// Flushes complete at once (l4h_abi::BLK_VOLATILE).
    volatile: bool,
    done: sel4::cap::Notification,
    /// Our indices of the channel's rings: the client can write over the
    /// channel's copies.
    sq: Consumer,
    cq: Producer,
    outstanding: usize,
    notify_pending: bool,
}

/// A request in flight: its pieces have tags `t << 1` and `t << 1 | 1`
/// for pending slot t.
#[derive(Clone, Copy)]
struct Pending {
    client: usize,
    id: u64,
    /// Pieces not yet completed.
    left: u8,
    /// The first error of a piece.
    status: u32,
    /// Its number among the requests started (Blkd::seq).
    seq: u64,
}

/// The second piece of a split request, started as soon as the device has
/// room and before any new request.
struct Carry {
    t: usize,
    unit: usize,
    op: u32,
    piece: Piece,
}

#[derive(Default)]
struct Piece {
    sector: u64,
    discard_sectors: u32,
    segs: ArrayVec<Seg, MAX_PIECES>,
}

impl Piece {
    fn start(&self, drv: &mut dyn Driver, tag: u64, unit: usize, op: u32) -> Result<(), u32> {
        if op == blk::OP_DISCARD {
            drv.start_discard(tag, unit, self.sector, self.discard_sectors)
        } else {
            drv.start(tag, unit, op, self.sector, &self.segs)
        }
    }
}

/// A piece of pending request `t` completed with `status`: the client gets
/// the first error once all pieces have.
fn finish(pending: &mut [Option<Pending>], clients: &mut [Option<Client>], t: usize, status: u32) {
    let Some(slot) = pending.get_mut(t) else { return };
    let Some(p) = slot.as_mut() else { return };
    if p.status == blk::STATUS_OK { p.status = status; }
    p.left -= 1;
    if p.left == 0 {
        let p = slot.take().unwrap();
        if let Some(c) = clients[p.client].as_mut() {
            c.outstanding -= 1;
            c.respond(p.id, p.status);
        }
    }
}

/// Client slots, in .bss: too large for the stack.
static mut CLIENTS: [Option<Client>; blk::MAX_CLIENTS] = [const { None }; blk::MAX_CLIENTS];
/// dom0's boot ranges, in the same slots.
static mut RESERVED: blk::Reservations<{ blk::MAX_CLIENTS }> = blk::Reservations::new();
/// Where `check` builds the disk it checks.
static mut SCRATCH_ORDER: [u16; blk::MAX_EXTENTS] = [0; blk::MAX_EXTENTS];
static mut SCRATCH_EXTENTS: [blk::Extent; blk::MAX_EXTENTS] =
    [blk::Extent { start: 0, sectors: 0, offset: 0 }; blk::MAX_EXTENTS];

struct Blkd {
    clients: &'static mut [Option<Client>; blk::MAX_CLIENTS],
    reserved: &'static mut blk::Reservations<{ blk::MAX_CLIENTS }>,
    /// Indices of the attached clients, in attach order: the submit loop
    /// visits only these.
    active: ArrayVec<usize, { blk::MAX_CLIENTS }>,
    // Tags are allocated here, never taken from a client. Slots are not
    // reusable until the hardware has completed every command of a request.
    pending: [Option<Pending>; MAX_INFLIGHT],
    carry: Option<Carry>,
    drv: Drv,
    dev: ArrayVec<DevInfo, { blk::MAX_UNITS }>,
    next: usize,
    ticks_per_sec: u64,
    /// Requests started so far: the next one's Pending::seq.
    seq: u64,
    /// Completions the driver has reported so far.
    reaped: u64,
    /// The clients `remove` is draining, by slot: `submit` takes nothing
    /// more from their channels.
    drains: [Option<Drain>; blk::MAX_CLIENTS],
    /// Units whose write-zeroes failed once: zeroed by writing zeros since.
    no_write_zeroes: [bool; blk::MAX_UNITS],
    /// Controller failed a drain or provisioning timeout: frozen so no new
    /// client or provisioning requests are submitted until root quarantines it.
    failed: bool,
    /// Periodic stall detector for in-flight I/O.
    health: health::Watch,
    /// `reaped` at the last fallback health check (for non-cohort drivers).
    health_reaped: u64,
    /// Consecutive in-place resets attempted without any real CQE progress.
    consecutive_resets: u32,
}

/// A client's drain (`Blkd::remove`), which root asks for again until it
/// ends.
#[derive(Clone, Copy)]
struct Drain {
    /// Blkd::seq when it began: requests below it are the ones the device
    /// had then.
    first: u64,
    /// Of those, how many were pending at the last look.
    left: usize,
    /// Bounded-step stall watch for those requests (persists across slices).
    watch: health::PollWatch,
}

/// What `Blkd::remove` says of a drain.
const DRAINED: u64 = 0;
/// The slice ended with requests still in flight and the device
/// completing them: root asks again.
const DRAINING: u64 = 1;

/// What each slot's client holds, for blk::Reservations.
fn holds(clients: &[Option<Client>]) -> impl Fn(usize) -> Option<blk::Hold<'static>> + '_ {
    |i| clients[i].as_ref().map(|c| blk::Hold { unit: c.unit, extents: c.vol.extents, read_only: c.read_only })
}

impl Client {
    /// Room was reserved when the request was taken (`submit`).
    fn respond(&mut self, id: u64, status: u32) {
        unsafe {
            addr_of_mut!((*self.chan).resps[self.cq.slot()]).write_volatile(blk::Resp { id, status, reserved: 0 });
            self.cq.push(&(*self.chan).cq);
        }
        self.notify_pending = true;
    }

    /// Map a request to its device pieces. A flush has one empty piece.
    fn prepare(&self, req: &blk::Req, block_size: u32, groups: &mut [Piece; 2]) -> Result<usize, u32> {
        let (pieces, n) = self.vol.map(req, self.pool, block_size, self.read_only)?;
        for (group, (sector, bytes)) in groups.iter_mut().zip(pieces) {
            group.sector = sector;
            group.discard_sectors = if req.op == blk::OP_DISCARD { (bytes / 512) as u32 } else { 0 };
            group.segs.clear();
        }
        // map allows at most MAX_SEGS segments; splitting the one that
        // crosses the boundary leaves each piece at most MAX_SEGS.
        let (mut k, mut left) = (0, pieces[0].1);
        for s in &req.segs[..req.nr_segs as usize] {
            let (mut pa, mut len) = (self.pool.translate(s.gpa, s.len as u64).unwrap(), s.len as u64);
            while len > 0 {
                let take = len.min(left);
                let _ = groups[k].segs.push(Seg { pa, len: take as u32 });
                (pa, len, left) = (pa + take, len - take, left - take);
                if left == 0 && k + 1 < n {
                    k += 1;
                    left = pieces[k].1;
                }
            }
        }
        Ok(n)
    }
}

/// Result of a single provisioning I/O operation.
enum ProvisionResult {
    /// Device completed or synchronously rejected the command with `blk::STATUS_*`.
    Status(u32),
    /// In-flight provisioning command was aborted by a successful in-place reset.
    ResetAborted,
    /// Controller failed and was frozen.
    Failed,
}

impl ProvisionResult {
    fn into_status_u64(self) -> u64 {
        match self {
            ProvisionResult::Status(s) => s as u64,
            ProvisionResult::ResetAborted => blk::STATUS_IOERR as u64,
            ProvisionResult::Failed => u64::MAX,
        }
    }
}

impl Blkd {
    fn notify_completions(&mut self) {
        for &i in &self.active {
            if let Some(c) = self.clients[i].as_mut() {
                if core::mem::take(&mut c.notify_pending) { l4h_rt::mailbox::notify(c.done); }
            }
        }
    }

    fn reap(&mut self) -> Option<u32> {
        let Blkd { drv, pending, clients, reaped, .. } = self;
        let mut provision = None;
        let progressed = drv.reap(&mut |tag, status| {
            *reaped = reaped.wrapping_add(1);
            if tag == u64::MAX {
                // Provisioning is serialized by l4h-root. Keep its result
                // outside the IPC buffer: the driver may still invoke the
                // kernel after this callback (e.g. a legacy SCSI retry).
                provision = Some(status);
                return;
            }
            finish(&mut pending[..], &mut clients[..], (tag >> 1) as usize, status);
        });
        if progressed {
            self.consecutive_resets = 0;
        }
        self.notify_completions();
        provision
    }

    fn try_reset(&mut self, reason: &str) -> Result<bool, &'static str> {
        if self.failed {
            return Err("already-failed");
        }
        if self.consecutive_resets >= MAX_CONSECUTIVE_RESETS {
            self.failed = true;
            self.drv.dump_diagnostics("reset-budget-exhausted", self.pending_count(), self.draining_count(), self.reaped);
            l4h_rt::info!("blkd: reset budget exhausted ({}) after {}", MAX_CONSECUTIVE_RESETS, reason);
            return Err("reset-budget-exhausted");
        }
        let ticks_per_sec = self.ticks_per_sec;
        let mut aborted_provision = false;
        let res = {
            let Blkd { drv, pending, clients, .. } = self;
            drv.reset(ticks_per_sec, &mut |tag, status| {
                if tag == u64::MAX {
                    aborted_provision = true;
                    return;
                }
                finish(&mut pending[..], &mut clients[..], (tag >> 1) as usize, status);
            })
        };
        match res {
            Ok(()) => {
                self.consecutive_resets += 1;
                if let Some(c) = self.carry.take() {
                    finish(&mut self.pending[..], &mut self.clients[..], c.t, blk::STATUS_IOERR);
                }
                self.notify_completions();
                self.health.reset();
                Ok(aborted_provision)
            }
            Err("unsupported") => Err("unsupported"),
            Err(e) => {
                self.consecutive_resets += 1;
                self.failed = true;
                self.drv.dump_diagnostics("reset-failed", self.pending_count(), self.draining_count(), self.reaped);
                l4h_rt::info!("blkd: controller reset failed ({}): {}", reason, e);
                Err(e)
            }
        }
    }

    /// Start the carried piece if the device has room: whether it did.
    /// A piece of a client being drained (`remove`) is never started: root
    /// has already cut its pool off from the device, so it fails instead,
    /// and the request completes with the first piece.
    fn start_carry(&mut self) -> bool {
        let Some(t) = self.carry.as_ref().map(|c| c.t) else { return false };
        if self.pending[t].is_some_and(|p| self.drains[p.client].is_some()) {
            self.carry = None;
            finish(&mut self.pending[..], &mut self.clients[..], t, blk::STATUS_IOERR);
            return false;
        }
        if !self.drv.can_start() { return false; }
        let c = self.carry.take().unwrap();
        let r = c.piece.start(&mut *self.drv, (c.t as u64) << 1 | 1, c.unit, c.op);
        if let Err(status) = r { finish(&mut self.pending[..], &mut self.clients[..], c.t, status); }
        r.is_ok()
    }

    fn submit(&mut self) {
        if self.failed { return; }
        let mut groups = [Piece::default(), Piece::default()];
        let mut started = self.start_carry();
        // Bounded work per client and round-robin starting point. A busy
        // ring cannot occupy every hardware slot before others get a turn.
        let n = self.active.len();
        for _round in 0..blk::RING_SIZE / 4 {
            let mut progress = false;
            for off in 0..n {
                let i = self.active[(self.next + off) % n];
                if self.drains[i].is_some() { continue; }
                let Some(c) = self.clients[i].as_mut() else { continue };
                for _ in 0..4 {
                    if self.carry.is_some() || !self.drv.can_start() { break; }
                    let Some(t) = self.pending.iter().position(Option::is_none) else { break };
                    let req = unsafe {
                        // Reserve completion space for every in-flight
                        // request.  A ring whose index the client broke
                        // has nothing ready, or no room.
                        if c.sq.ready(&(*c.chan).sq) == 0
                            || (c.cq.used(&(*c.chan).cq) as usize).saturating_add(c.outstanding) >= blk::RING_SIZE { break; }
                        let req = addr_of!((*c.chan).reqs[c.sq.slot()]).read_volatile();
                        c.sq.pop(&(*c.chan).sq);
                        req
                    };
                    progress = true;
                    let dev = &self.dev[c.unit];
                    let n = match c.prepare(&req, dev.block_size, &mut groups) {
                        // A flush the device or the attachment does not need.
                        Ok(0) if !dev.flush || c.volatile => {
                            c.respond(req.id, blk::STATUS_OK);
                            continue;
                        }
                        Ok(p) => p,
                        Err(status) => {
                            c.respond(req.id, status);
                            continue;
                        }
                    };
                    // A flush is one device request without data.
                    if let Err(status) = groups[0].start(&mut *self.drv, (t as u64) << 1, c.unit, req.op) {
                        c.respond(req.id, status);
                        continue;
                    }
                    self.pending[t] = Some(Pending { client: i, id: req.id, left: n.max(1) as u8, status: blk::STATUS_OK, seq: self.seq });
                    self.seq = self.seq.wrapping_add(1);
                    c.outstanding += 1;
                    started = true;
                    if n == 2 {
                        let piece = core::mem::take(&mut groups[1]);
                        let carry = Carry { t, unit: c.unit, op: req.op, piece };
                        if !self.drv.can_start() {
                            self.carry = Some(carry);
                        } else if let Err(status) = carry.piece.start(&mut *self.drv, (t as u64) << 1 | 1, c.unit, req.op) {
                            // The first piece is still in flight.
                            let p = self.pending[t].as_mut().unwrap();
                            (p.status, p.left) = (status, 1);
                        }
                    }
                }
            }
            if !progress { break; }
        }
        self.next = if n == 0 { 0 } else { (self.next + 1) % n };
        if started { self.drv.kick(); }
        self.notify_completions();
    }

    /// How long the device may complete nothing before it is given up.
    /// Always non-zero (`>= 5 * stall_cap`) so a zero `ticks_per_sec` never
    /// triggers an immediate false timeout on the first observation.
    fn stall_timeout(&self) -> u64 { 5u64.saturating_mul(self.ticks_per_sec).max(5) }

    /// Maximum elapsed ticks credited to one observation (bounds preemption
    /// and forward clock jumps).
    fn stall_cap(&self) -> u64 { self.ticks_per_sec.max(1) }

    fn pending_count(&self) -> usize { self.pending.iter().flatten().count() }

    fn draining_count(&self) -> usize { self.drains.iter().flatten().count() }

    fn check_health(&mut self) {
        if self.failed || self.ticks_per_sec == 0 { return; }
        let pending = self.pending_count();
        let (active, progressed) = match self.drv.health_sample() {
            Some(sample) => sample,
            None => {
                let progressed = self.reaped != self.health_reaped;
                self.health_reaped = self.reaped;
                (pending > 0, progressed)
            }
        };
        let now = host::ticks::now();
        if self.health.observe(active, progressed, now, self.stall_cap(), self.stall_timeout()) {
            self.drv.dump_diagnostics("stall", pending, self.draining_count(), self.reaped);
            let _ = self.try_reset("stall");
        }
    }

    /// Drain client `i` and forget it: DRAINED; DRAINING if a slice was
    /// not enough, and root is to ask again; or u64::MAX if the device
    /// stopped completing what it had.
    ///
    /// The client's channel is no longer read from the first call on; the
    /// other clients are served meanwhile, and between the calls.  While the
    /// device keeps making progress, polling drains only submitted work without
    /// disrupting other clients.  If the device stalls past the bound on a
    /// controller that supports in-place reset (NVMe), `remove` attempts a
    /// synchronous controller reset that may span the controller's `CAP.TO`
    /// wait window and aborts in-flight requests of all clients on the same
    /// controller with `STATUS_IOERR`; if that clears the draining client,
    /// `remove` returns `DRAINED` and the controller stays live, otherwise it
    /// freezes fail-closed and returns `u64::MAX`.  One polling call lasts a
    /// slice at most when no reset is needed, so a slow drain does not keep
    /// root's other requests waiting for all of it.
    fn remove(&mut self, i: usize) -> u64 {
        if i >= self.clients.len() || self.failed { return u64::MAX; }
        let old = |b: &Blkd, first: u64| b.pending.iter().flatten().filter(|p| p.seq < first).count();
        let mut d = match self.drains[i] {
            Some(d) => d,
            None => {
                let mut watch = health::PollWatch::new();
                watch.start(host::ticks::now(), self.ticks_per_sec);
                Drain { first: self.seq, left: old(self, self.seq), watch }
            }
        };
        self.drains[i] = Some(d);
        let mut slice_prev = host::ticks::now();
        let mut slice_elapsed = 0u64;
        let mut slice_stalled_polls = 0u64;
        while self.clients[i].as_ref().is_some_and(|c| c.outstanding != 0) {
            self.reap();
            self.submit();
            if !self.clients[i].as_ref().is_some_and(|c| c.outstanding != 0) {
                break;
            }
            let still = old(self, d.first);
            let progressed = still < d.left;
            if progressed {
                d.left = still;
            }
            let now = host::ticks::now();
            if d.watch.observe(progressed, now, self.ticks_per_sec, STALL_POLL_LIMIT) {
                self.drv.dump_diagnostics("remove-timeout", self.pending_count(), self.draining_count(), self.reaped);
                if self.try_reset("remove-timeout").is_ok()
                    && !self.clients[i].as_ref().is_some_and(|c| c.outstanding != 0)
                {
                    break;
                }
                // Freeze the controller and keep drains[i] armed so submit()
                // never accepts new work while root quarantines it.
                self.failed = true;
                self.drains[i] = Some(d);
                return u64::MAX;
            }
            self.drains[i] = Some(d);
            let slice_expired = if self.ticks_per_sec == 0 {
                slice_stalled_polls = slice_stalled_polls.saturating_add(1);
                slice_stalled_polls >= SLICE_POLL_LIMIT
            } else {
                let prev = slice_prev;
                slice_prev = now;
                if now > prev {
                    slice_stalled_polls = 0;
                    slice_elapsed = slice_elapsed.saturating_add(now.saturating_sub(prev).min(self.ticks_per_sec));
                    slice_elapsed > self.ticks_per_sec
                } else {
                    slice_stalled_polls = slice_stalled_polls.saturating_add(1);
                    slice_stalled_polls >= SLICE_POLL_LIMIT
                }
            };
            if slice_expired { return DRAINING; }
            core::hint::spin_loop();
        }
        self.drains[i] = None;
        self.clients[i] = None;
        self.active.retain(|&a| a != i);
        DRAINED
    }

    /// A blk::STATUS_* (u64::MAX: the device failed), or the errno the
    /// range is refused with.
    fn provision(&mut self, cfg: &BlkdConfig, unit: usize, sector: u64, len: usize, flush: bool) -> Result<u64, Errno> {
        if self.failed { return Ok(u64::MAX); }
        let Some(&dev) = self.dev.get(unit) else { return Ok(u64::MAX) };
        if dev.read_only { return Err(errno::EPERM); }
        if flush {
            return Ok(if dev.flush {
                self.provision_io(|drv| drv.start(u64::MAX, unit, blk::OP_FLUSH, 0, &[])).into_status_u64()
            } else {
                blk::STATUS_OK as u64
            });
        }
        if len > blk::STAGING_SIZE || len % 512 != 0 { return Err(errno::EINVAL); }
        self.provision_window(unit, sector, (len / 512) as u64, dev.capacity)?;
        let data = [Seg { pa: cfg.dma_paddr + cfg.dma_size, len: len as u32 }];
        Ok(self.provision_io(|drv| drv.start(u64::MAX, unit, blk::OP_WRITE, sector, &data)).into_status_u64())
    }

    fn provision_window(&self, unit: usize, sector: u64, sectors: u64, capacity: u64) -> Result<(), Errno> {
        self.reserved.check_provision_range(&holds(&self.clients[..]), unit, sector, sectors, capacity)
    }

    fn discard(&mut self, unit: usize, sector: u64, sectors: u64) -> Result<u64, Errno> {
        if self.failed { return Ok(u64::MAX); }
        let Some(&dev) = self.dev.get(unit) else { return Ok(u64::MAX) };
        // Check the whole range before the device can discard any of it.
        self.provision_window(unit, sector, sectors, dev.capacity)?;
        if dev.read_only { return Err(errno::EPERM); }
        let max = u64::from(self.drv.discard_max(unit));
        if max == 0 { return Ok(blk::STATUS_UNSUPP as u64); }
        let mut offset = 0;
        while offset < sectors {
            let count = (sectors - offset).min(max) as u32;
            let status = self.provision_io(|drv| drv.start_discard(u64::MAX, unit, sector + offset, count)).into_status_u64();
            if status != blk::STATUS_OK as u64 { return Ok(status); }
            offset += u64::from(count);
            self.submit();
        }
        Ok(blk::STATUS_OK as u64)
    }

    /// Zero a prefix of `sector`, `sectors` (blk::call::Zero): (a
    /// blk::STATUS_*, u64::MAX if the device failed; the sectors zeroed),
    /// or the errno the range is refused with.  Staging holds zeros (root
    /// filled it for this request).
    fn zero(&mut self, cfg: &BlkdConfig, unit: usize, sector: u64, sectors: u64) -> Result<(u64, u64), Errno> {
        if self.failed { return Ok((u64::MAX, 0)); }
        let Some(&dev) = self.dev.get(unit) else { return Ok((u64::MAX, 0)) };
        if sectors == 0 || sectors > blk::ZERO_MAX_SECTORS || sector % 8 != 0 || sectors % 8 != 0 {
            return Err(errno::EINVAL);
        }
        // Check the whole range before the device can zero any of it.
        self.provision_window(unit, sector, sectors, dev.capacity)?;
        if dev.read_only { return Err(errno::EPERM); }
        let end = host::ticks::now().saturating_add(self.ticks_per_sec.saturating_mul(blk::ZERO_SLICE_MS) / 1000);
        let staging = cfg.dma_paddr + cfg.dma_size;
        let mut done = 0;
        while done < sectors {
            let (at, left) = (sector + done, sectors - done);
            // 4 KiB multiples: what a request zeroed is where dom0 goes on.
            let max = if self.no_write_zeroes[unit] { 0 } else {
                u64::from(self.drv.write_zeroes_max(unit)).min(blk::ZERO_REQUEST_SECTORS) & !7
            };
            let (count, res) = if max != 0 {
                let count = left.min(max);
                let res = self.provision_io(|drv| drv.start_write_zeroes(u64::MAX, unit, at, count as u32));
                match res {
                    ProvisionResult::Status(status) if status != blk::STATUS_OK => {
                        // The device would not (it may say it can and refuse the
                        // command): zeros are written instead, from now on.
                        l4h_rt::info!("blkd: unit {}: write zeroes failed (status {}): writing zeros instead", unit, status);
                        self.no_write_zeroes[unit] = true;
                        continue;
                    }
                    other => (count, other),
                }
            } else {
                let count = left.min((blk::STAGING_SIZE / 512) as u64);
                let data = [Seg { pa: staging, len: (count * 512) as u32 }];
                (count, self.provision_io(|drv| drv.start(u64::MAX, unit, blk::OP_WRITE, at, &data)))
            };
            let status = res.into_status_u64();
            if status != blk::STATUS_OK as u64 { return Ok((status, done)); }
            done += count;
            self.submit();
            if host::ticks::now() > end { break; }
        }
        Ok((blk::STATUS_OK as u64, done))
    }

    fn provision_io(&mut self, start: impl FnOnce(&mut dyn Driver) -> Result<(), u32>) -> ProvisionResult {
        if self.failed { return ProvisionResult::Failed; }
        // The device is given up only when it completes nothing for the
        // bound. No new client requests are started while this waits.
        let mut seen = self.reaped;
        let mut watch = health::PollWatch::new();
        watch.start(host::ticks::now(), self.ticks_per_sec);
        while !self.drv.can_start() {
            self.reap();
            if self.drv.can_start() { break; }
            let progressed = self.reaped != seen;
            if progressed { seen = self.reaped; }
            if watch.observe(progressed, host::ticks::now(), self.ticks_per_sec, STALL_POLL_LIMIT) {
                self.drv.dump_diagnostics("provision-timeout", self.pending_count(), self.draining_count(), self.reaped);
                if self.try_reset("provision-timeout").is_ok() && self.drv.can_start() {
                    seen = self.reaped;
                    watch.start(host::ticks::now(), self.ticks_per_sec);
                    break;
                }
                self.failed = true;
                return ProvisionResult::Failed;
            }
            core::hint::spin_loop();
        }
        if let Err(status) = start(&mut *self.drv) { return ProvisionResult::Status(status); }
        self.drv.kick();
        loop {
            if let Some(status) = self.reap() { return ProvisionResult::Status(status); }
            let progressed = self.reaped != seen;
            if progressed { seen = self.reaped; }
            if watch.observe(progressed, host::ticks::now(), self.ticks_per_sec, STALL_POLL_LIMIT) {
                self.drv.dump_diagnostics("provision-timeout", self.pending_count(), self.draining_count(), self.reaped);
                if self.try_reset("provision-timeout") == Ok(true) {
                    return ProvisionResult::ResetAborted;
                }
                self.failed = true;
                return ProvisionResult::Failed;
            }
            core::hint::spin_loop();
        }
    }

    /// Build the disk a client of `unit` would get, the window `start`,
    /// `sectors` (0: to the end) or the n extents in staging, into `order`
    /// and `extents`: the slot it may attach in (`at`, if that admits it),
    /// the disk and whether it is read-only, or the errno it is refused
    /// with.
    #[allow(clippy::too_many_arguments)]
    fn check<'a>(&self, cfg: &BlkdConfig, unit: usize, start: u64, sectors: u64, n: usize, read_only: bool, dom0: bool,
        at: Option<usize>, order: &'a mut [u16], extents: &'a mut [blk::Extent]) -> Result<(usize, blk::Volume<'a>, bool), u64> {
        let dev = self.dev.get(unit).ok_or(errno::EINVAL)?;
        let read_only = read_only || dev.read_only;
        let vol = if n == 0 {
            let w = blk::DiskWindow::new(start, sectors, dev.capacity).ok_or(errno::EINVAL)?;
            blk::Volume::build(core::iter::once((w.start, w.sectors)), &mut order[..1], &mut extents[..1], dev.capacity)?
        } else {
            if n > blk::MAX_EXTENTS { return Err(errno::EINVAL); }
            // Each pair is read once, into `extents`, before it is checked.
            let staging = (cfg.dma_va + cfg.dma_size) as *const [u64; 2];
            let raw = (0..n).map(|k| unsafe { staging.add(k).read_volatile() }).map(|[s, c]| (s, c));
            blk::Volume::build(raw, &mut order[..n], &mut extents[..n], dev.capacity)?
        };
        let hold = blk::Hold { unit, extents: vol.extents, read_only };
        let active = holds(&self.clients[..]);
        let slot = match at {
            None => self.reserved.slot(&active, &hold, dom0)?,
            Some(i) if self.reserved.admits(&active, &hold, dom0, i) => i,
            Some(_) => return Err(errno::EINVAL),
        };
        Ok((slot, vol, read_only))
    }
}

/// Root's requests, as l4h_host::blk::call declares them.  Arguments and
/// answers never pass through the message registers, which legacy virtio
/// kicks (IOPort invocations) overwrite.
struct Requests<'a> {
    b: &'a mut Blkd,
    cfg: &'a BlkdConfig,
    order: &'a mut [u16; blk::MAX_EXTENTS],
    extents: &'a mut [blk::Extent; blk::MAX_EXTENTS],
}

impl blk::call::Server for Requests<'_> {
    fn add(&mut self, _: blk::Sender, i: usize, unit: usize, dom0: bool, n: usize) -> Result<(), Errno> {
        let b = &mut *self.b;
        if b.failed {
            return Err(host::wire::FAILED);
        }
        if i >= blk::MAX_CLIENTS || b.clients[i].is_some() || unit >= b.dev.len() || n > blk::MAX_EXTENTS {
            return Err(errno::EINVAL);
        }
        let dev = b.dev[unit];
        let chan = blk::channel_va(i) as *mut Channel;
        let (start, count, ro, volatile, pool) = unsafe {
            (addr_of!((*chan).lba_start).read_volatile(), addr_of!((*chan).capacity_sectors).read_volatile(),
             addr_of!((*chan).read_only).read_volatile(), addr_of!((*chan).volatile).read_volatile() != 0,
             addr_of!((*chan).pool).read_volatile())
        };
        // Root mapped table_pages(n.max(1)) of the client's table for blkd
        // alone; they stay until `remove`.
        let table = blk::extent_va(i) as *mut blk::ExtentTable;
        let (order, extents) = unsafe {
            (core::slice::from_raw_parts_mut(addr_of_mut!((*table).order).cast(), n.max(1)),
             core::slice::from_raw_parts_mut(addr_of_mut!((*table).extents).cast(), n.max(1)))
        };
        // What `check` allowed, in the slot it gave: root serializes
        // checks and attachments, but not removals, which may since have
        // freed a lower slot.
        match b.check(self.cfg, unit, start, count, n, ro != 0, dom0, Some(i), order, extents) {
            Ok((_, vol, read_only)) => {
                b.clients[i] = Some(Client { chan, unit, pool, vol, read_only, volatile,
                    done: cap::<cap_type::Notification>(blk::BLKD_SLOT_CLIENT_DONE + i as u64),
                    // Root gave a fresh channel: both rings start empty.
                    sq: Consumer::new(blk::RING_SIZE), cq: Producer::new(blk::RING_SIZE), outstanding: 0, notify_pending: false });
                // Not attached yet, so not in active.
                let _ = b.active.push(i);
                unsafe {
                    addr_of_mut!((*chan).capacity_sectors).write_volatile(vol.sectors());
                    addr_of_mut!((*chan).read_only).write_volatile(read_only as u32);
                    addr_of_mut!((*chan).block_size).write_volatile(dev.block_size);
                    // A request cut where two extents meet has no more
                    // pieces on either side than it had segments.
                    addr_of_mut!((*chan).seg_max).write_volatile(dev.seg_max.clamp(1, blk::SEG_MAX) as u32);
                    addr_of_mut!((*chan).discard_max_sectors).write_volatile(
                        b.drv.discard_max(unit).min(blk::MAX_DISCARD_SECTORS)
                    );
                    fence(Ordering::Release);
                    addr_of_mut!((*chan).ready).write_volatile(1);
                }
                Ok(())
            }
            _ => Err(errno::EINVAL),
        }
    }

    fn remove(&mut self, _: blk::Sender, client: usize) -> Result<(), Errno> {
        match self.b.remove(client) {
            DRAINED => Ok(()),
            DRAINING => Err(errno::EAGAIN),
            _ => Err(errno::EBUSY),
        }
    }

    fn write(&mut self, _: blk::Sender, sector: u64, length: usize, unit: usize) -> Result<u64, Errno> {
        self.b.provision(self.cfg, unit, sector, length, false)
    }

    fn flush(&mut self, _: blk::Sender, unit: usize) -> Result<u64, Errno> {
        self.b.provision(self.cfg, unit, 0, 0, true)
    }

    fn discard(&mut self, _: blk::Sender, sector: u64, sectors: u64, unit: usize) -> Result<u64, Errno> {
        self.b.discard(unit, sector, sectors)
    }

    fn zero(&mut self, _: blk::Sender, sector: u64, sectors: u64, unit: usize) -> Result<(u64, u64), Errno> {
        self.b.zero(self.cfg, unit, sector, sectors)
    }

    fn reserve(&mut self, _: blk::Sender, unit: usize, start: u64, sectors: u64, read_only: bool) -> Result<usize, Errno> {
        if self.b.failed {
            return Err(host::wire::FAILED);
        }
        // Boot ranges may lie beyond an unknown or unaligned capacity:
        // they keep sectors from others, never address them.
        match blk::DiskWindow::new(start, sectors, u64::MAX & !7) {
            Some(window) if sectors != 0 && unit < blk::MAX_UNITS => {
                let r = blk::Reserved { unit, window, read_only };
                let b = &mut *self.b;
                b.reserved.reserve(&holds(&b.clients[..]), r)
            }
            _ => Err(errno::EINVAL),
        }
    }

    fn check(&mut self, _: blk::Sender, unit: usize, start: u64, sectors: u64, read_only: bool, dom0: bool, n: usize)
        -> Result<blk::Checked, Errno> {
        if self.b.failed {
            return Err(host::wire::FAILED);
        }
        let (slot, vol, read_only) = self.b.check(self.cfg, unit, start, sectors, n, read_only, dom0, None, self.order, self.extents)?;
        Ok(blk::Checked { slot, sectors: vol.sectors(), read_only })
    }

    fn extent(&mut self, _: blk::Sender, client: usize, k: usize) -> Result<(u64, u64), Errno> {
        let e = self.b.clients.get(client).and_then(|c| c.as_ref()?.vol.nth(k)).ok_or(errno::EINVAL)?;
        Ok((e.start, e.sectors))
    }

    fn test_hang(&mut self, _: blk::Sender) -> Result<(), Errno> {
        if host::TEST_INJECT {
            l4h_rt::test_hang();
        }
        Err(errno::EINVAL)
    }
}

fn main(info: &'static Info) -> ! {
    let cfg: &BlkdConfig = unsafe { info.config() };
    let id = info.header().id;
    let drv = match cfg.kind {
        blk::BLKD_AHCI => Drv::Ahci(ahci::Ahci::new(id, cfg, info.header().tsc_hz)),
        blk::BLKD_NVME => Drv::Nvme(nvme::Nvme::new(id, cfg)),
        blk::BLKD_SAS3008 => Drv::Sas3008(sas3008::Sas3008::new(id, cfg)),
        blk::BLKD_VIRTIO_SCSI => Drv::Scsi(scsi::VirtioScsi::new(id, cfg)),
        _ => Drv::Virtio(virtio::VirtioBlk::new(id, cfg)),
    };
    // A driver has at most blk::MAX_UNITS units.
    let mut dev = ArrayVec::new();
    for u in 0..drv.units() {
        // The device's capacity: sectors from 2^55 on have no byte offset
        // in a u64 (the drivers' `sector * 512`).
        let d = drv.info(u);
        let _ = dev.push(DevInfo { capacity: d.capacity.min(u64::MAX >> 9), ..d });
    }
    for (u, d) in dev.iter().enumerate() {
        l4h_rt::info!("blkd {:#x}: shared controller, unit {}: {} sectors, {}-byte blocks", id, u, d.capacity, d.block_size);
    }
    let mut b = Blkd {
        // The only reference to CLIENTS.
        clients: unsafe { &mut *addr_of_mut!(CLIENTS) },
        // The only reference to RESERVED.
        reserved: unsafe { &mut *addr_of_mut!(RESERVED) },
        active: ArrayVec::new(),
        pending: [None; MAX_INFLIGHT],
        carry: None,
        drv, dev, next: 0, ticks_per_sec: info.header().tsc_hz,
        seq: 0, reaped: 0, drains: [None; blk::MAX_CLIENTS], no_write_zeroes: [false; blk::MAX_UNITS],
        failed: false, health: health::Watch::new(), health_reaped: 0, consecutive_resets: 0,
    };
    // The only references to the scratch table.
    let scratch_order = unsafe { &mut *addr_of_mut!(SCRATCH_ORDER) };
    let scratch_extents = unsafe { &mut *addr_of_mut!(SCRATCH_EXTENTS) };
    // Nothing calls a driver: it waits on its notification, for root's
    // requests (badges::driver::CALL), interrupts and clients' kicks.
    let ntfn = cap::<cap_type::Notification>(host::SLOT_NTFN);
    let irq = cap::<cap_type::IrqHandler>(blk::BLKD_SLOT_IRQ);
    // Root reads the units here, and asks nothing before.
    let published = l4h_rt::mailbox::published::<blk::Published>();
    for (u, d) in b.dev.iter().enumerate() {
        let p = &published.unit[u];
        p.capacity.store(d.capacity, Ordering::Relaxed);
        p.block_size.store(d.block_size as u64, Ordering::Relaxed);
        p.read_only.store(d.read_only as u64, Ordering::Relaxed);
        p.address.store(d.address, Ordering::Relaxed);
    }
    published.units.store(b.dev.len() as u64, Ordering::Relaxed);
    published.ready.store(1, Ordering::Release);
    l4h_rt::mailbox::signal();
    let mut badge = ntfn.wait().1;
    loop {
        if badge & host::badges::blkd::IRQ != 0 {
            b.drv.note_irq();
            if cfg.msix_table.len == 0 && cfg.isr.len > 0 {
                // Read Virtio PCI ISR byte to deassert level-triggered INTx before reaping and acking.
                let _ = l4h_virtio::Mmio(cfg.isr.va as usize).r8(0);
            }
        }
        b.reap();
        b.submit();
        if badge & host::badges::blkd::IRQ != 0 {
            irq.irq_handler_ack().expect("blkd IRQ ack");
            b.reap();
            b.submit();
        }
        b.check_health();
        // Root's requests (host::mailbox), even if their signal was
        // coalesced.
        let answered = l4h_rt::mailbox::serve(|label, args, out| {
            let mut req = Requests { b: &mut b, cfg, order: &mut *scratch_order, extents: &mut *scratch_extents };
            let n = blk::call::serve(&mut req, label, args, blk::Sender::Root, out);
            // Service calls can have reaped completions while polling. A kick
            // may have been coalesced, so always revisit all pending channels.
            b.submit();
            n
        });
        if answered { l4h_rt::mailbox::signal(); }
        badge = ntfn.wait().1;
    }
}

l4h_rt::component!(main, no_heap);
