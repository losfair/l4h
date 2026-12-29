//! Placement and migration decisions independent of seL4, for host-side
//! testing (tests/sched.rs, tests/dst-sched.rs).
//!
//! A guest sees each of its *virtual cores* (vCores: the vCPUs placed on
//! one physical core) as one SMT core (abi::BootInfo::vcpu_core). Moves
//! keep that true: a vCPU only changes logical CPU within its physical
//! core, and a vCore only moves to another physical core as a whole,
//! trading places with the guest's vCore there, if any.

use super::topology::{MAX_CPUS, Topology};

/// vCPUs a guest has at most (abi::MAX_VCPUS; sched.rs checks it).
pub const MAX_VCPUS: usize = 128;

/// Guests a sample may name (`Sample::guest` is below it): the host's
/// (l4h_host::memd::MAX_GUESTS), from the module that builds this one.
use super::MAX_GUESTS;
// A guest's CPUs, its vCPUs and the guests are bitmasks of a u128 each.
const _: () = assert!(MAX_CPUS <= 128 && MAX_GUESTS <= 128 && MAX_VCPUS <= 128);

const ACTIVE_PCT: u64 = 2;
const LIGHT_PCT: u64 = 50;
/// A CPU whose vCPUs and VMMs used this much of a period had no time to
/// spare: what a vCPU waited there, it waited for the others (Census::busy).
const FULL_PCT: u64 = 90;
/// A CPU's VMMs (an HVM guest's monitor, or PV VMMs) using this much of it
/// count as one busy vCPU there that cannot move: its vCPUs are crowded
/// as by another busy vCPU, and others are not brought to it.
const VMM_BUSY_PCT: u64 = 25;

/// Whether VMMs using `used` of a CPU over `elapsed_us` keep it busy.
fn vmm_busy(used: u64, elapsed_us: u64) -> bool {
    used * 100 >= elapsed_us * VMM_BUSY_PCT
}

pub struct Sample {
    pub guest: usize,
    /// Below MAX_VCPUS (swap_moves keeps a guest's moved vCPUs in a u128).
    pub vcpu: usize,
    pub vcore: usize,
    pub cpu: usize,
    pub used: u64,
    /// `used` plus what it waited for its CPU over the period (its steal
    /// time: neither running nor idle), at most the period; `used` for a
    /// capped vCPU, which waits for its own budget.
    pub wanted: u64,
    pub movable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Move one vCPU between SMT siblings of one physical core.
    IntraCore { guest: usize, vcpu: usize, src: usize, dst: usize },
    /// Move the guest's vCore on physical core `ps` to `pd`, and its vCore
    /// on `pd`, if any, to `ps` (swap_moves).
    VcoreSwap { guest: usize, ps: usize, pd: usize },
}

/// How a guest's vCPUs share physical cores with other guests' (DESIGN.md
/// §7.3).  SMT siblings share caches, buffers and execution ports: what
/// one thread runs can be observed from its sibling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Smt {
    /// The shared, overcommitted pool: every thread runs vCPUs, and a
    /// guest's vCPUs take the siblings of one physical core together
    /// before another core (`place`), so that two guests share a core only
    /// where one has an odd vCPU or the host is overcommitted.
    #[default]
    Shared,
    /// Only the first thread of each physical core runs vCPUs and VMMs;
    /// its siblings stay idle (a node-wide setting).
    NoSharing,
    /// Whole physical cores leased to the guest alone: no other guest's
    /// vCPU or VMM runs on any of their threads while it lives.  `paired`:
    /// two of its vCPUs on the siblings of each core (density); else one
    /// per core, the siblings idle (latency).
    Exclusive { paired: bool },
}

impl Smt {
    /// The guest's policy `own` (None: the node's) under the node's
    /// policy: a strict node keeps every sibling idle, a leased core's too.
    pub fn effective(node: Smt, own: Option<Smt>) -> Smt {
        match (node, own.unwrap_or(node)) {
            (Smt::NoSharing, Smt::Shared) => Smt::NoSharing,
            (Smt::NoSharing, Smt::Exclusive { .. }) => Smt::Exclusive { paired: false },
            (_, s) => s,
        }
    }

    pub fn exclusive(self) -> bool {
        matches!(self, Smt::Exclusive { .. })
    }
}

/// The CPUs guests may run on under the node's policy: the first thread
/// of each physical core on a strict node, else all.
pub fn usable(topology: &Topology, node: Smt) -> u128 {
    let cpus = topology.physical().len();
    (0..cpus).filter(|&c| node != Smt::NoSharing || topology.core(c) == c).fold(0, |m, c| m | 1 << c)
}

/// Every CPU of the physical cores that have a CPU in `cpus`.
pub fn whole_cores(topology: &Topology, cpus: u128) -> u128 {
    let n = topology.physical().len();
    let cores = (0..n).filter(|&c| cpus & 1 << c != 0).fold(0u128, |m, c| m | 1 << topology.core(c));
    (0..n).filter(|&c| cores & 1 << topology.core(c) != 0).fold(0, |m, c| m | 1 << c)
}

/// The CPUs a new guest of policy `smt` may be placed on: `usable` but
/// the cores leased to other guests (`leased`); for a lease of its own,
/// only cores none of whose threads carry anything (`load`) or are
/// `reserved` for the host's services.
pub fn candidates(topology: &Topology, load: &[usize; MAX_CPUS], usable: u128, leased: u128, reserved: u128, smt: Smt)
    -> u128 {
    let open = usable & !whole_cores(topology, leased);
    if !smt.exclusive() {
        return open;
    }
    let cpus = topology.physical().len();
    let busy = (0..cpus).filter(|&c| load[c] != 0).fold(0u128, |m, c| m | 1 << c);
    open & !whole_cores(topology, busy | reserved | leased)
}

/// CPUs for a new guest's vCPUs, with their vCores (numbered 0.. in
/// order of first use), into `out`, among the CPUs in `allowed`
/// (`candidates`).  `load` weighs what each CPU already carries.
///
/// Shared (and strict, where each core has one usable thread): a guest's
/// vCPUs fill the usable siblings of one physical core before the next,
/// the least loaded cores first, so that its vCores are whole cores and
/// other guests share them as little as possible (an odd guest's last
/// vCPU too takes the least loaded core, a free one while there is one).
/// Only when the guest has more vCPUs than the allowed threads do they
/// stack, evenly.  Exclusive: whole free cores, one vCPU each or both
/// siblings (`paired`); false if there are not enough of them, and `out`
/// means nothing then.  `stagger` rotates ties so that guests of equal
/// size do not all start on the same cores.
pub fn place(topology: &Topology, load: &[usize; MAX_CPUS], stagger: usize, allowed: u128, smt: Smt,
    out: &mut [(usize, usize)]) -> bool {
    let cpus = topology.physical().len();
    let ok = |c: usize| allowed & 1 << c != 0;
    let mut cpu_load = *load;
    let mut threads = [0usize; MAX_CPUS];
    let mut core_load = [0usize; MAX_CPUS];
    for c in (0..cpus).filter(|&c| ok(c)) {
        threads[topology.core(c)] += 1;
        core_load[topology.core(c)] += load[c];
    }
    let cores = (0..cpus).filter(|&p| topology.core(p) == p && threads[p] > 0).count();
    if cores == 0 {
        return out.is_empty();
    }
    // The vCPUs of the guest a core takes before the next one.
    let width = |p: usize| if smt == (Smt::Exclusive { paired: false }) { 1 } else { threads[p] };
    let mut depth = [0usize; MAX_CPUS];
    let mut own = [0usize; MAX_CPUS];
    let mut vcore = [usize::MAX; MAX_CPUS];
    let mut vcores = 0;
    let mut last = None;
    // Each vCPU's thread among the guest's on its core, to number them.
    let mut rank = [0usize; MAX_VCPUS];
    for (i, slot) in out.iter_mut().enumerate() {
        let p = match last.filter(|&p| depth[p] % width(p) != 0) {
            // Pair: the siblings of the core it began.
            Some(p) => p,
            None => {
                let mut best = None;
                // Physical cores in CPU order: `k` is the core's index among them.
                for (k, p) in (0..cpus).filter(|&c| topology.core(c) == c && threads[c] > 0).enumerate() {
                    if smt.exclusive() && (depth[p] != 0 || core_load[p] != 0) {
                        continue;
                    }
                    let w = threads[p];
                    let tier = if depth[p] < w { depth[p] } else { 1000 + depth[p] };
                    let key = (tier, core_load[p] * 100 / w, core_load[p], (k + cores - stagger % cores) % cores);
                    if best.is_none_or(|(b, _)| key < b) {
                        best = Some((key, p));
                    }
                }
                let Some((_, p)) = best else { return false };
                p
            }
        };
        let cpu = (0..cpus).filter(|&c| ok(c) && topology.core(c) == p).min_by_key(|&c| (own[c], cpu_load[c])).unwrap();
        if vcore[p] == usize::MAX {
            vcore[p] = vcores;
            vcores += 1;
        }
        if let Some(r) = rank.get_mut(i) {
            *r = depth[p];
        }
        depth[p] += 1;
        own[cpu] += 1;
        cpu_load[cpu] += 1;
        core_load[p] += 1;
        last = Some(p);
        *slot = (cpu, vcore[p]);
    }
    // Number the vCPUs as x86 firmware numbers CPUs: the first thread of
    // every vCore, then the second threads.  A guest that does not see
    // its topology (an older kernel, which fills its low vCPUs first)
    // then spreads over vCores before it pairs siblings, as it would on
    // a host; one that does sees the same vCores either way.
    let n = out.len().min(MAX_VCPUS);
    let out = &mut out[..n];
    let rank = &mut rank[..n];
    // Insertion sort by (rank, vCore), stable: at most MAX_VCPUS.
    for i in 1..n {
        let mut j = i;
        while j > 0 && (rank[j], out[j].1) < (rank[j - 1], out[j - 1].1) {
            out.swap(j, j - 1);
            rank.swap(j, j - 1);
            j -= 1;
        }
    }
    true
}

/// Each physical core's CPUs (bit c: CPU c), by its first CPU: as many
/// threads as the topology gives it, none assumed.
pub fn siblings(topology: &Topology) -> [u128; MAX_CPUS] {
    let mut s = [0u128; MAX_CPUS];
    for c in 0..topology.physical().len() {
        s[topology.core(c)] |= 1 << c;
    }
    s
}

/// The CPUs of `mask`, in ascending order.
fn each(mut mask: u128) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let c = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(c)
    })
}

/// Each guest's samples, `sample[start..end]`, in a sample list that keeps
/// a guest's samples together, as the balancer pushes them (guest by
/// guest); (0, 0) for a guest without.
pub fn spans(sample: &[Sample]) -> [(u32, u32); MAX_GUESTS] {
    let mut spans = [(0u32, 0u32); MAX_GUESTS];
    let mut i = 0;
    while i < sample.len() {
        let g = sample[i].guest;
        let start = i;
        while i < sample.len() && sample[i].guest == g {
            i += 1;
        }
        debug_assert!(spans[g] == (0, 0), "guest {g}'s samples are not together");
        spans[g] = (start as u32, i as u32);
    }
    spans
}

/// Reduce contention between physical cores first, then between their
/// logical CPUs, without breaking up a vCore. Each step strictly reduces
/// the sum of squared busy counts per physical core, else per logical CPU,
/// so equal loads do not trade vCPUs every cooldown.  `vmm_load` is what
/// VMMs used of each CPU over the period (their vCPUs' samples do not
/// say): it is load there, and a busy unit that stays (vmm_busy).
/// `allowed`: the CPUs each guest may run on (its policy's, Smt); a move
/// only ever takes a vCPU to one of them, and a guest with none to go to
/// (a leased core's vCPUs are not movable) is not looked at.  A guest's
/// samples are together in `sample` (spans).
pub fn choose(topology: &Topology, sample: &[Sample], elapsed_us: u64, vmm_load: &[u64; MAX_CPUS],
    allowed: &[u128; MAX_GUESTS]) -> Option<Action> {
    if elapsed_us == 0 {
        return None;
    }
    // Nothing that may move: no search (a host of leased cores only).
    if !sample.iter().any(|s| s.movable && allowed[s.guest] != 0) {
        return None;
    }
    let cpus = topology.physical().len();
    let sib = siblings(topology);
    let spans = spans(sample);
    let census = Census::new(sample, elapsed_us, vmm_load);
    let (load, is_busy) = (census.load, |s: &Sample| census.busy(s));
    let light = |c: usize| load[c] * 100 < elapsed_us * LIGHT_PCT;
    let mut busy = [0i64; MAX_CPUS];
    let mut physical_busy = [0i64; MAX_CPUS];
    let mut physical_load = [0u64; MAX_CPUS];
    for c in 0..cpus {
        let p = topology.core(c);
        physical_load[p] += vmm_load[c];
        if vmm_busy(vmm_load[c], elapsed_us) {
            busy[c] += 1;
            physical_busy[p] += 1;
        }
    }
    let mut guest_cpu = [0u128; MAX_GUESTS];
    let mut guests = 0u128;
    // The guests with vCPUs on each physical core.
    let mut tenants = [0u128; MAX_CPUS];
    for s in sample {
        let p = topology.core(s.cpu);
        physical_load[p] += s.used;
        guest_cpu[s.guest] |= 1 << s.cpu;
        guests |= 1 << s.guest;
        tenants[p] |= 1 << s.guest;
        if is_busy(s) {
            busy[s.cpu] += 1;
            physical_busy[p] += 1;
        }
    }
    // The physical cores, by their first CPU.
    let cores = (0..cpus).filter(|&c| topology.core(c) == c).fold(0u128, |m, c| m | 1 << c);

    // (physical gain, logical gain, no swap, fewer vCPUs moved, not onto
    // the guest's own CPU, no other guest on the destination core, idler
    // physical core, idler CPU, moved load)
    type Score = (i64, i64, bool, usize, bool, bool, u64, u64, u64);
    let mut best: Option<(Score, Action)> = None;
    let mut consider = |score: Score, action| {
        if best.as_ref().is_none_or(|(old, _)| score > *old) {
            best = Some((score, action));
        }
    };

    for g in each(guests).filter(|&g| allowed[g] != 0) {
        let may = allowed[g];
        // The CPUs of each physical core the guest may use.
        let room = |p: usize| (sib[p] & may).count_ones() as usize;
        // The guest's vCores, by physical core, and its busy vCPUs by CPU.
        let mut size = [0usize; MAX_CPUS];
        let mut vcore = [0usize; MAX_CPUS];
        let mut g_busy = [0i64; MAX_CPUS];
        let mut g_load = [0u64; MAX_CPUS];
        let mut movable = [true; MAX_CPUS];
        let mut cpu_busy = [0i64; MAX_CPUS];
        let (start, end) = spans[g];
        for s in &sample[start as usize..end as usize] {
            let p = topology.core(s.cpu);
            if size[p] == 0 {
                vcore[p] = s.vcore;
            }
            // A split vCore stays where it is.
            movable[p] &= s.movable && vcore[p] == s.vcore;
            size[p] += 1;
            g_load[p] += s.used;
            if is_busy(s) {
                g_busy[p] += 1;
                cpu_busy[s.cpu] += 1;
            }
        }
        // Logical sum-of-squares gain of the swap, the moved busy vCPUs
        // taking the least busy CPUs; whether a crowded source CPU sees a
        // lightly loaded destination.
        let logical = |ps: usize, pd: usize| {
            let mut b = busy;
            let mut old = 0;
            let mut lightly = false;
            for c in each(sib[ps] | sib[pd]) {
                old += busy[c] * busy[c];
                if topology.core(c) == ps && cpu_busy[c] > 0 && busy[c] >= 2 {
                    lightly |= each(sib[pd] & may).any(light);
                }
                b[c] -= cpu_busy[c];
            }
            for (from, to) in [(ps, pd), (pd, ps)] {
                for _ in 0..g_busy[from] {
                    let c = each(sib[to] & may).min_by_key(|&c| b[c]).unwrap();
                    b[c] += 1;
                }
            }
            let new: i64 = each(sib[ps] | sib[pd]).map(|c| b[c] * b[c]).sum();
            (old - new, lightly)
        };
        for ps in each(cores).filter(|&p| g_busy[p] > 0 && movable[p] && room(p) > 0) {
            for pd in each(cores).filter(|&p| p != ps && room(p) > 0) {
                if size[pd] > 0 && !movable[pd] {
                    continue;
                }
                // Hybrid CPUs (or a core the guest may use fewer threads
                // of): a vCore wider than a narrower core would stack SMT
                // siblings on one thread.
                if (size[ps] > room(pd) && room(pd) < room(ps))
                    || (size[pd] > room(ps) && room(ps) < room(pd)) {
                    continue;
                }
                let delta = g_busy[ps] - g_busy[pd];
                if delta <= 0 {
                    continue;
                }
                let physical_gain = delta * (physical_busy[ps] - physical_busy[pd] - delta);
                if physical_gain < 0 {
                    continue;
                }
                let (logical_gain, lightly) = logical(ps, pd);
                if physical_gain == 0 && !(logical_gain > 0 || (logical_gain == 0 && lightly)) {
                    continue;
                }
                let min_dst = each(sib[pd] & may).map(|c| load[c]).min().unwrap_or(0);
                consider(
                    (physical_gain, logical_gain, size[pd] == 0, usize::MAX - (size[ps] + size[pd]), true,
                        tenants[pd] & !(1 << g) == 0, u64::MAX - physical_load[pd], u64::MAX - min_dst, g_load[ps]),
                    Action::VcoreSwap { guest: g, ps, pd },
                );
            }
        }
    }

    for s in sample.iter().filter(|s| s.movable && is_busy(s)) {
        let src = s.cpu;
        let ps = topology.core(src);
        for dst in each(sib[ps] & allowed[s.guest] & !(1 << src)) {
            let logical_gain = busy[src] - busy[dst] - 1;
            if logical_gain < 0 || (logical_gain == 0 && !(busy[src] >= 2 && light(dst))) {
                continue;
            }
            consider(
                (0, 2 * logical_gain, true, usize::MAX - 1, guest_cpu[s.guest] & 1 << dst == 0, true,
                    u64::MAX - physical_load[ps], u64::MAX - load[dst], s.used),
                Action::IntraCore { guest: s.guest, vcpu: s.vcpu, src, dst },
            );
        }
    }
    best.map(|(_, action)| action)
}

/// The moves of `Action::VcoreSwap`, as `(vcpu, dst)`: the guest's vCPUs
/// on `ps`, busiest first, each to the CPU of `pd` with the fewest busy
/// vCPUs (as `choose` assumed), then the least load; then those on `pd`
/// to `ps` likewise.
#[allow(clippy::too_many_arguments)]
pub fn swap_moves(topology: &Topology, sample: &[Sample], elapsed_us: u64, vmm_load: &[u64; MAX_CPUS], guest: usize,
    allowed: u128, ps: usize, pd: usize, mut each_move: impl FnMut(usize, usize)) {
    let cpus = topology.physical().len();
    let sib = siblings(topology);
    let census = Census::new(sample, elapsed_us, vmm_load);
    let mut cpu_load = [0u64; MAX_CPUS];
    let mut busy = [0u64; MAX_CPUS];
    for c in 0..cpus {
        cpu_load[c] += vmm_load[c];
        busy[c] += u64::from(vmm_busy(vmm_load[c], elapsed_us));
    }
    for s in sample.iter().filter(|s| s.guest != guest || !on_either(topology, s.cpu, ps, pd)) {
        cpu_load[s.cpu] += s.used;
        busy[s.cpu] += u64::from(census.busy(s));
    }
    for (from, to) in [(ps, pd), (pd, ps)] {
        let mut moved = 0u128;
        loop {
            let mut next: Option<&Sample> = None;
            for s in sample.iter().filter(|s| s.guest == guest && topology.core(s.cpu) == from && moved & 1 << s.vcpu == 0) {
                if next.is_none_or(|n| s.used > n.used) {
                    next = Some(s);
                }
            }
            let Some(s) = next else { break };
            moved |= 1 << s.vcpu;
            let dst = each(sib[to] & allowed).min_by_key(|&c| (busy[c], cpu_load[c])).unwrap();
            cpu_load[dst] += s.used + 1;
            busy[dst] += u64::from(census.busy(s));
            each_move(s.vcpu, dst);
        }
    }
}

/// The capacity other guests leave a vCPU (abi::EventPage::host_cap),
/// smoothed from `old`, given their use of its CPU (`same`, VMMs
/// included) and of its SMT siblings (`sibling`) over `elapsed_us`: half
/// a CPU's worth for its own CPU, about a third for a busy sibling.
pub fn capacity(old: u32, same: u64, sibling: u64, elapsed_us: u64) -> u32 {
    if elapsed_us == 0 {
        return old;
    }
    let (same, sibling) = (same.min(elapsed_us), sibling.min(elapsed_us));
    let raw = 1024u32.saturating_sub((512 * same / elapsed_us) as u32 + (350 * sibling / elapsed_us) as u32)
        .clamp(128, 1024);
    (old + raw) / 2
}

/// Each CPU's load (its VMMs' included), active vCPUs and VMM use over a
/// period.
struct Census {
    load: [u64; MAX_CPUS],
    active: [u64; MAX_CPUS],
    vmm: [u64; MAX_CPUS],
    elapsed_us: u64,
}

impl Census {
    fn new(sample: &[Sample], elapsed_us: u64, vmm_load: &[u64; MAX_CPUS]) -> Self {
        let mut c = Census { load: *vmm_load, active: [0; MAX_CPUS], vmm: *vmm_load, elapsed_us };
        for s in sample {
            c.load[s.cpu] += s.used;
        }
        // After every load is in: demand depends on it.
        for s in sample {
            if c.is_active(s) {
                c.active[s.cpu] += 1;
            }
        }
        c
    }

    /// What `s` wanted of its CPU: its use, and on a CPU that was in use for
    /// the whole period (FULL_PCT) what it waited too.
    fn demand(&self, s: &Sample) -> u64 {
        let full = self.load[s.cpu] * 100 >= self.elapsed_us * FULL_PCT;
        if full { s.wanted.clamp(s.used, self.elapsed_us.max(s.used)) } else { s.used }
    }

    /// Whether `s` wanted enough of its CPU to count there.  By demand, not
    /// use: a PV guest's kernel runs above every guest's user threads
    /// (PRIO_KERNEL, PRIO_USER), so beside a busy one a vCPU with user work
    /// gets next to nothing, and by use would pass for idle and stay.
    fn is_active(&self, s: &Sample) -> bool {
        self.demand(s) * 100 >= self.elapsed_us * ACTIVE_PCT
    }

    /// Half a fair share still recognizes a starved vCPU on a crowded CPU:
    /// a share of what the CPU's VMMs left (a monitor that takes 76% of it
    /// leaves a vCPU using the other 24% busy).  The share is of what the
    /// vCPU wanted, not only of what it got: seL4 does not divide a CPU
    /// evenly between threads of one priority that are preempted and
    /// resumed at different rates (of two PV guests spinning in user mode
    /// on one CPU, one got 84% and the other 16%, for as long as they
    /// shared it), and the one left with less than half its share is the
    /// one that most needs another CPU.
    ///
    /// The wait counts only on a CPU that was in use for the whole period
    /// (FULL_PCT): nothing kept a vCPU off a CPU that had time to spare,
    /// and the steal estimate there is the tail of its wake-ups (a dom0
    /// that ran a command beside an idle guest's vCPU was busy by it, and
    /// was moved from CPU to CPU).
    fn busy(&self, s: &Sample) -> bool {
        let left = self.elapsed_us.saturating_sub(self.vmm[s.cpu]);
        self.is_active(s) && self.demand(s) * self.active[s.cpu] * 2 >= left
    }
}

fn on_either(topology: &Topology, cpu: usize, p: usize, q: usize) -> bool {
    topology.core(cpu) == p || topology.core(cpu) == q
}
