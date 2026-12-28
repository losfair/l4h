//! Bounded-step virtual-clock stall detection and in-flight command cohort
//! tracking.

/// Number of 64-bit words in a `Cohort` bitmap (128 bytes, 1024 CIDs).
pub const COHORT_WORDS: usize = 16;
pub const COHORT_BITS: usize = COHORT_WORDS * 64;

/// Tracks continuous silence while work is owed.
///
/// Each observation advances the silence counter by
/// `now.saturating_sub(prev).min(cap)`: backward clock steps contribute 0,
/// and a single preemption or forward clock jump contributes at most `cap`.
/// Triggers at most once per stall episode until progress resumes or work
/// becomes idle.
#[derive(Clone, Copy, Default)]
pub struct Watch {
    last: Option<u64>,
    stalled: u64,
    reported: bool,
}

impl Watch {
    pub const fn new() -> Self {
        Self { last: None, stalled: 0, reported: false }
    }

    pub fn reset(&mut self) {
        self.last = None;
        self.stalled = 0;
        self.reported = false;
    }

    /// Observe whether work is owed (`active`) and whether forward progress
    /// occurred since the last observation (`progressed`).
    ///
    /// Returns `true` once when accumulated silence reaches `timeout`.
    pub fn observe(&mut self, active: bool, progressed: bool, now: u64, cap: u64, timeout: u64) -> bool {
        if !active {
            self.reset();
            return false;
        }
        if progressed {
            self.last = Some(now);
            self.stalled = 0;
            self.reported = false;
            return false;
        }
        if let Some(prev) = self.last {
            let dt = now.saturating_sub(prev).min(cap);
            self.stalled = self.stalled.saturating_add(dt);
        }
        self.last = Some(now);
        if self.stalled >= timeout && !self.reported {
            self.reported = true;
            return true;
        }
        false
    }

    #[allow(dead_code)]
    pub fn stalled(&self) -> u64 {
        self.stalled
    }
}

/// Bounded poll-loop stall detector combining virtual-clock `Watch` with a
/// poll-count fallback for `ticks_per_sec == 0` or a stalled/frozen clock
/// (`now <= prev`).
#[derive(Clone, Copy, Default)]
pub struct PollWatch {
    watch: Watch,
    last_clock: Option<u64>,
    stalled_polls: u64,
}

impl PollWatch {
    pub const fn new() -> Self {
        Self { watch: Watch::new(), last_clock: None, stalled_polls: 0 }
    }

    /// Initialize the baseline clock reading without counting a poll.
    pub fn start(&mut self, now: u64, ticks_per_sec: u64) {
        self.watch.reset();
        self.stalled_polls = 0;
        if ticks_per_sec != 0 {
            self.last_clock = Some(now);
            let cap = ticks_per_sec;
            let timeout = 5u64.saturating_mul(ticks_per_sec);
            self.watch.observe(true, false, now, cap, timeout);
        } else {
            self.last_clock = None;
        }
    }

    /// Observe one poll iteration. Returns `true` when the stall bound is
    /// reached (by virtual clock or by no-progress/stalled-clock poll limit).
    pub fn observe(
        &mut self,
        progressed: bool,
        now: u64,
        ticks_per_sec: u64,
        poll_limit: u64,
    ) -> bool {
        let poll_limit = poll_limit.max(1);
        if ticks_per_sec == 0 {
            if progressed {
                self.stalled_polls = 0;
                return false;
            }
            self.stalled_polls = self.stalled_polls.saturating_add(1);
            return self.stalled_polls >= poll_limit;
        }
        if progressed {
            self.stalled_polls = 0;
            self.last_clock = Some(now);
        } else if let Some(prev) = self.last_clock {
            self.last_clock = Some(now);
            if now > prev {
                self.stalled_polls = 0;
            } else {
                self.stalled_polls = self.stalled_polls.saturating_add(1);
                if self.stalled_polls >= poll_limit {
                    return true;
                }
            }
        } else {
            self.last_clock = Some(now);
        }
        let cap = ticks_per_sec;
        let timeout = 5u64.saturating_mul(ticks_per_sec);
        self.watch.observe(true, progressed, now, cap, timeout)
    }
}

/// Fixed 128-byte bitmap of a snapshotted cohort of in-flight command IDs.
///
/// When empty, `snapshot` records all currently busy CIDs. Valid completions
/// clear their bit (`clear`); reusing a completed CID never re-adds it to the
/// current cohort. A new cohort starts only once every bit in the current
/// cohort has cleared, so a single permanently stuck CID is detected even
/// while other I/O keeps completing.
#[derive(Clone, Copy)]
pub struct Cohort {
    bits: [u64; COHORT_WORDS],
}

const _: () = assert!(core::mem::size_of::<Cohort>() == 128);

impl Default for Cohort {
    fn default() -> Self {
        Self::new()
    }
}

impl Cohort {
    pub const fn new() -> Self {
        Self { bits: [0; COHORT_WORDS] }
    }

    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&w| w == 0)
    }

    pub fn remaining(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Snapshot `busy` CIDs if the current cohort is empty. Returns whether
    /// the cohort is non-empty after the call.
    pub fn snapshot(&mut self, busy: &[bool]) -> bool {
        if !self.is_empty() {
            return true;
        }
        let mut any = false;
        for (i, &b) in busy.iter().take(COHORT_BITS).enumerate() {
            if b {
                self.bits[i >> 6] |= 1u64 << (i & 63);
                any = true;
            }
        }
        any
    }

    /// Clear `cid` from the current cohort. Returns `true` if `cid` was a
    /// member of the cohort (i.e. this completion advanced the cohort).
    pub fn clear(&mut self, cid: u16) -> bool {
        let idx = cid as usize;
        if idx >= COHORT_BITS {
            return false;
        }
        let mask = 1u64 << (idx & 63);
        let word = &mut self.bits[idx >> 6];
        let was_set = (*word & mask) != 0;
        *word &= !mask;
        was_set
    }
}
