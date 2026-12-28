//! Bounded, non-panicking NVMe in-place reset (`CC.EN=0 -> CSTS.RDY=0`) and
//! one-shot `STATUS_IOERR` abort of in-flight requests.
//!
//! DMA safety invariant: no queue memory, CID, or in-flight request is touched
//! or completed until `CSTS.RDY == 0` is observed after clearing `CC.EN`, and
//! no in-flight request is aborted unless the controller is cleanly re-enabled
//! and its I/O queue pair is rebuilt.

use l4h_rt::host::blk;
use l4h_rt::host::fixed::ArrayVec;

pub const REG_CC: usize = 0x14;
pub const REG_CSTS: usize = 0x1c;
pub const REG_AQA: usize = 0x24;
pub const REG_ASQ: usize = 0x28;
pub const REG_ACQ: usize = 0x30;

pub const ADMIN_CREATE_SQ: u8 = 0x01;
pub const ADMIN_CREATE_CQ: u8 = 0x05;
pub const ADMIN_SET_FEATURES: u8 = 0x09;

/// 64-byte SQ entries, 16-byte CQ entries, 4 KiB pages, NVM command set, EN=1.
pub const CC_ENABLE: u32 = (4 << 20) | (6 << 16) | 1;

const MIN_TIMEOUT_MS: u64 = 500;
const MAX_TIMEOUT_MS: u64 = 30_000;
/// Bounded spin budget per millisecond when `ticks_per_sec == 0`.
const FALLBACK_SPINS_PER_MS: u64 = 1_000;
/// Maximum consecutive polls where `now() <= prev` before declaring a
/// broken/stalled clock timed out instead of spinning forever.
pub const MAX_STALLED_CLOCK_POLLS: u64 = 1_000_000;

#[derive(Clone, Copy, Default)]
pub struct Request {
    pub tag: u64,
    pub pending: u32,
    pub status: u32,
}

#[derive(Clone, Copy)]
pub struct ResetParams {
    pub cap: u64,
    pub ticks_per_sec: u64,
    pub admin_depth: u16,
    pub io_depth: u16,
    pub asq_pa: u64,
    pub acq_pa: u64,
    pub sq_pa: u64,
    pub cq_pa: u64,
    pub cids: u16,
    pub has_msix: bool,
    pub msi_address: u64,
    pub msi_data: u32,
}

pub trait ResetOps {
    fn r32(&self, reg: usize) -> u32;
    fn w32(&mut self, reg: usize, val: u32);
    fn w64(&mut self, reg: usize, val: u64);
    fn now(&mut self) -> u64;
    /// Zero all four DMA queues (with a release fence) and reset software
    /// cursors (`asq.tail=0, acq.head=0, acq.phase=1, sq.tail=0, cq.head=0,
    /// cq.phase=1`).
    fn reset_queues(&mut self);
    /// Rewrite MSI-X entry 0 (`address`, `data`, unmasked).
    fn write_msix(&mut self, address: u64, data: u32);
    /// Push an admin command (`cid = 0xffff`) and ring the admin SQ doorbell.
    fn admin_submit(&mut self, opcode: u8, prp1: u64, cdw10: u32, cdw11: u32);
    /// Poll one completion from the admin CQ; if present, ring the admin CQ
    /// doorbell and return its status field.
    fn admin_poll(&mut self) -> Option<u16>;
}

pub struct ResetState<'a, const IO_DEPTH: usize, const MAX_REQS: usize> {
    pub cid_busy: &'a mut [bool; IO_DEPTH],
    pub free_cids: &'a mut ArrayVec<u16, IO_DEPTH>,
    pub cohort: &'a mut crate::health::Cohort,
    pub cohort_progressed: &'a mut bool,
    pub last_sqhd: &'a mut u16,
    pub last_sqid: &'a mut u16,
    pub reqs: &'a mut [Request; MAX_REQS],
    pub free_reqs: &'a mut ArrayVec<u16, MAX_REQS>,
}

/// Convert `CAP.TO` (500 ms units, clamped to `[500 ms, 30 s]`) into a
/// `(step_cap, timeout)` pair for `health::Watch`, guaranteeing
/// `timeout >= 2` and `step_cap <= timeout / 2` so a single preemption jump
/// never expires the entire reset budget.
pub fn timeout_bounds(cap: u64, ticks_per_sec: u64) -> (u64, u64) {
    let to_units = ((cap >> 24) & 0xff).max(1);
    let timeout_ms = to_units.saturating_mul(500).clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    if ticks_per_sec == 0 {
        (1, timeout_ms.saturating_mul(FALLBACK_SPINS_PER_MS).max(2))
    } else {
        let timeout = ((u128::from(ticks_per_sec) * u128::from(timeout_ms)) / 1000)
            .clamp(2, u128::from(u64::MAX)) as u64;
        let step_cap = (timeout / 4).max(1);
        (step_cap, timeout)
    }
}

fn wait_bounded<O: ResetOps>(
    ops: &mut O,
    ticks_per_sec: u64,
    step_cap: u64,
    timeout: u64,
    mut pred: impl FnMut(&mut O) -> bool,
) -> bool {
    if pred(ops) {
        return true;
    }
    let mut watch = crate::health::Watch::new();
    let mut spins = 0u64;
    let t0 = if ticks_per_sec == 0 { 0 } else { ops.now() };
    let mut prev_clock = t0;
    let mut stalled_clock_polls = 0u64;
    watch.observe(true, false, t0, step_cap, timeout);
    loop {
        if pred(ops) {
            return true;
        }
        let now = if ticks_per_sec == 0 {
            spins = spins.saturating_add(1);
            spins
        } else {
            let cur = ops.now();
            let prev = prev_clock;
            prev_clock = cur;
            if cur > prev {
                stalled_clock_polls = 0;
            } else {
                stalled_clock_polls = stalled_clock_polls.saturating_add(1);
                if stalled_clock_polls >= MAX_STALLED_CLOCK_POLLS {
                    return pred(ops);
                }
            }
            cur
        };
        if watch.observe(true, false, now, step_cap, timeout) {
            return pred(ops);
        }
        core::hint::spin_loop();
    }
}

#[allow(clippy::too_many_arguments)]
fn admin_status_bounded<O: ResetOps>(
    ops: &mut O,
    ticks_per_sec: u64,
    step_cap: u64,
    timeout: u64,
    opcode: u8,
    prp1: u64,
    cdw10: u32,
    cdw11: u32,
) -> Option<u16> {
    ops.admin_submit(opcode, prp1, cdw10, cdw11);
    let mut status = None;
    if wait_bounded(ops, ticks_per_sec, step_cap, timeout, |o| {
        status = o.admin_poll();
        status.is_some()
    }) {
        status
    } else {
        None
    }
}

fn disable_best_effort<O: ResetOps>(ops: &mut O) {
    let cc = ops.r32(REG_CC);
    ops.w32(REG_CC, cc & !1);
}

/// Execute the full 4-step NVMe in-place reset state machine.
pub fn run_reset<O: ResetOps, const IO_DEPTH: usize, const MAX_REQS: usize>(
    ops: &mut O,
    p: &ResetParams,
    state: &mut ResetState<'_, IO_DEPTH, MAX_REQS>,
    done: &mut dyn FnMut(u64, u32),
) -> Result<(), &'static str> {
    let (step_cap, timeout) = timeout_bounds(p.cap, p.ticks_per_sec);

    // Step 1 (DMA halt — fail-closed redline): clear CC.EN and wait for
    // CSTS.RDY == 0. Never touch queues, CIDs, or in-flight requests if
    // DMA is not proven stopped.
    let cc = ops.r32(REG_CC);
    ops.w32(REG_CC, cc & !1);
    if !wait_bounded(ops, p.ticks_per_sec, step_cap, timeout, |o| o.r32(REG_CSTS) & 1 == 0) {
        return Err("disable-timeout");
    }

    // Step 2 (only after CSTS.RDY == 0): clear all 4 DMA queues, reset
    // software cursors, reprogram admin queue registers, and re-enable.
    ops.reset_queues();
    let aqa = ((u32::from(p.admin_depth) - 1) << 16) | (u32::from(p.admin_depth) - 1);
    ops.w32(REG_AQA, aqa);
    ops.w64(REG_ASQ, p.asq_pa);
    ops.w64(REG_ACQ, p.acq_pa);
    ops.w32(REG_CC, CC_ENABLE);
    if !wait_bounded(ops, p.ticks_per_sec, step_cap, timeout, |o| o.r32(REG_CSTS) & 3 != 0) {
        disable_best_effort(ops);
        return Err("enable-timeout");
    }
    if ops.r32(REG_CSTS) & 2 != 0 {
        disable_best_effort(ops);
        return Err("controller-fatal");
    }

    // Step 3: restore MSI-X entry 0 and rebuild the I/O queue pair with
    // bounded, non-panicking admin commands.
    if p.has_msix {
        ops.write_msix(p.msi_address, p.msi_data);
    }
    let admin_cmds: [(&'static str, &'static str, u8, u64, u32, u32); 3] = [
        ("set-features-timeout", "set-features-failed", ADMIN_SET_FEATURES, 0, 7, 0),
        (
            "create-cq-timeout",
            "create-cq-failed",
            ADMIN_CREATE_CQ,
            p.cq_pa,
            ((u32::from(p.io_depth) - 1) << 16) | 1,
            (1 << 1) | 1,
        ),
        (
            "create-sq-timeout",
            "create-sq-failed",
            ADMIN_CREATE_SQ,
            p.sq_pa,
            ((u32::from(p.io_depth) - 1) << 16) | 1,
            (1 << 16) | 1,
        ),
    ];
    for (timeout_err, status_err, opcode, prp1, cdw10, cdw11) in admin_cmds {
        match admin_status_bounded(ops, p.ticks_per_sec, step_cap, timeout, opcode, prp1, cdw10, cdw11) {
            Some(0) => {}
            Some(_) => {
                disable_best_effort(ops);
                return Err(status_err);
            }
            None => {
                disable_best_effort(ops);
                return Err(timeout_err);
            }
        }
    }

    // Step 4 (only after Step 3 succeeds): clear CID tracking, abort every
    // in-flight request once with STATUS_IOERR, and rebuild free lists.
    state.cid_busy.fill(false);
    state.free_cids.clear();
    for i in (0..p.cids).rev() {
        let _ = state.free_cids.push(i);
    }
    *state.cohort = crate::health::Cohort::new();
    *state.cohort_progressed = false;
    *state.last_sqhd = 0;
    *state.last_sqid = 0;

    for req in state.reqs.iter_mut() {
        if req.pending > 0 {
            let tag = req.tag;
            *req = Request::default();
            done(tag, blk::STATUS_IOERR);
        }
    }
    state.free_reqs.clear();
    for i in (0..MAX_REQS as u16).rev() {
        let _ = state.free_reqs.push(i);
    }
    Ok(())
}
