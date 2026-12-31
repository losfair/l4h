// Run with tests/run-schedtest.sh; no seL4 toolchain or QEMU needed.
extern crate alloc;

#[path = "../host/l4h-vmmgr/src/sched/policy.rs"]
mod policy;
#[path = "../host/l4h-task/src/topology.rs"]
mod topology;
#[path = "../host/l4h-vmmgr/src/sched/budget.rs"]
mod budget;

use policy::{Action, Sample, Smt, choose, swap_moves};
/// The host's guests (l4h_host::memd::MAX_GUESTS), which policy.rs takes
/// from the module that builds it.
const MAX_GUESTS: usize = 128;
/// Every guest may use every CPU (policy::choose's `allowed`).
const ALL: [u128; MAX_GUESTS] = [u128::MAX; MAX_GUESTS];
/// No VMM load on any CPU (policy::choose's `vmm_load`).
const NO_VMM: [u64; topology::MAX_CPUS] = [0; topology::MAX_CPUS];
use topology::Topology;

const PERIOD: u64 = 100_000;

#[test]
fn vmm_and_guest_share_caps_without_reserving_uncapped_cpu_time() {
    for has_vmm in [false, true] {
        for cap in 0..=100 {
            for (host_slice, minimum, guest_slice) in [
                (5_000, 0, 20_000),
                (5_000, 40_000, 20_000),
                (25_000, 0, 25_000),
            ] {
                for k in [0, 1, 250, 500, 750, 999, 1000] {
                    for v in [0, 1, 250, 500, 750, 999, 1000] {
                        let p = budget::plan(host_slice, minimum, cap, k, has_vmm.then_some(v), false);
                        assert!(p.kernel >= budget::MIN_US && p.user >= budget::MIN_US);
                        assert!(if has_vmm { p.vmm >= budget::MIN_US } else { p.vmm == 0 });
                        if cap > 0 && (cap < 100 || has_vmm) {
                            if has_vmm { assert_eq!(p.period, p.vmm_period); }
                            if cap == 100 { assert_eq!(p.period, host_slice.max(minimum)); }
                            assert_eq!(p.kernel + p.user + p.vmm, p.period * cap as u64 / 100);
                        } else {
                            assert_eq!((p.period, p.kernel, p.user), (guest_slice, guest_slice, guest_slice));
                            let vmm_slice = if has_vmm { host_slice } else { 0 };
                            assert_eq!((p.vmm, p.vmm_period), (vmm_slice, vmm_slice));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn capped_vmm_and_kernel_shares_follow_their_measured_demand() {
    let share = budget::VMM_SHARE_INIT;
    let old = budget::plan(5000, 0, 50, 500, Some(share), false);
    let (k, v) = budget::adapt(old, 500, share, [18_000, 18_000, 0], PERIOD).unwrap();
    let cpu = budget::plan(5000, 0, 50, k, Some(v), false);
    assert!(budget::changed(old, cpu));
    assert_eq!(cpu.vmm, budget::MIN_US);
    let (k, v) = budget::adapt(old, 500, share, [100, 100, 12_500], PERIOD).unwrap();
    let io = budget::plan(5000, 0, 50, k, Some(v), false);
    assert!(budget::changed(old, io));
    assert_eq!(io.vmm, io.period / 2 - 2 * budget::MIN_US);
    assert_eq!(io.kernel + io.user + io.vmm, io.period / 2);
    assert_eq!(budget::adapt(old, 500, share, [10, 10, 10], PERIOD), None);
    assert_eq!(budget::adapt(old, 500, share, [PERIOD, PERIOD, 0], PERIOD), None);
    assert!(!budget::changed(old, old));
}

#[test]
fn only_the_largest_contending_vmm_loses_its_boost() {
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let decide = |used, total, largest, contended, elapsed| {
        budget::BoostGuard::default().boost(true, used, total, largest, contended, elapsed, p)
    };
    assert!(decide(20_000, 20_000, 20_000, true, PERIOD));
    assert!(!decide(45_000, 90_000, 45_000, true, PERIOD));
    assert!(decide(90_000, 90_000, 90_000, false, PERIOD));
    assert!(decide(40_000, 100_000, 60_000, true, PERIOD));
    assert!(!decide(60_000, 100_000, 60_000, true, PERIOD));
    assert!(decide(0, 0, 0, true, 0));
    // Many spinning VMMs cannot evade the trigger by splitting the load.
    assert!(!decide(1000, 64_000, 1000, true, 80_000));
}

#[test]
fn recovery_requires_continuous_quiet_and_ignores_neighbour_pressure() {
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let mut guard = budget::BoostGuard::default();
    assert!(!guard.boost(true, 90_000, 90_000, 90_000, true, PERIOD, p));
    let p = budget::background(p, 1);
    for _ in 0..5 { assert!(!guard.boost(false, 0, 100_000, 100_000, true, PERIOD, p)); }
    // Saturation resets the quiet streak rather than accumulating idle gaps.
    assert!(!guard.boost(false, 50_000, 100_000, 50_000, true, PERIOD, p));
    for _ in 0..9 { assert!(!guard.boost(false, 0, 100_000, 100_000, true, PERIOD, p)); }
    assert!(guard.boost(false, 0, 100_000, 100_000, true, PERIOD, p));
}

#[test]
fn quiet_spin_cycles_back_off_instead_of_stalling_guests_every_other_sample() {
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let mut guard = budget::BoostGuard::default();
    let mut boosted = true;
    let mut bursts = 0;
    for _ in 0..10_000 {
        let used = if boosted { bursts += 1; PERIOD } else { 0 };
        let old = if boosted { p } else { budget::background(p, 1) };
        boosted = guard.boost(boosted, used, PERIOD, PERIOD, true, PERIOD, old);
    }
    assert!(bursts > 1 && bursts < 100, "repeated full-priority bursts must occupy under 1% of this long run: {bursts}");
}

#[test]
fn old_demotion_history_expires_after_a_minute_without_another_demotion() {
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let mut guard = budget::BoostGuard::default();
    for wait in [1, 2, 4, 8, 16, 16] {
        assert!(!guard.boost(true, PERIOD, PERIOD, PERIOD, true, PERIOD, p));
        for _ in 1..wait*10 { assert!(!guard.boost(false, 0, 0, 0, false, PERIOD, p)); }
        assert!(guard.boost(false, 0, 0, 0, false, PERIOD, p));
    }
    for _ in 0..600 { assert!(guard.boost(true, 0, 0, 0, false, PERIOD, p)); }
    assert!(!guard.boost(true, PERIOD, PERIOD, PERIOD, true, PERIOD, p));
    for _ in 0..9 { assert!(!guard.boost(false, 0, 0, 0, false, PERIOD, p)); }
    assert!(guard.boost(false, 0, 0, 0, false, PERIOD, p), "an old guest should recover like a new one");
}

#[test]
fn another_demotion_restarts_the_history_expiry_window() {
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let mut guard = budget::BoostGuard::default();
    assert!(!guard.boost(true, PERIOD, PERIOD, PERIOD, true, PERIOD, p));
    assert!(guard.boost(false, 0, 0, 0, false, 1_000_000, p));
    assert!(guard.boost(true, 0, 0, 0, false, 59_900_000, p));
    assert!(!guard.boost(true, PERIOD, PERIOD, PERIOD, true, PERIOD, p));
    // The short quiet intervals never reach a boosted minute, even over
    // a long-lived guest. They cannot reset the anti-cycling history.
    for _ in 0..19 { assert!(!guard.boost(false, 0, 0, 0, false, PERIOD, p)); }
    assert!(guard.boost(false, 0, 0, 0, false, PERIOD, p));
    assert!(guard.boost(true, 0, 0, 0, false, 59_900_000, p));
    assert!(!guard.boost(true, PERIOD, PERIOD, PERIOD, true, PERIOD, p));
    for _ in 0..39 { assert!(!guard.boost(false, 0, 0, 0, false, PERIOD, p)); }
    assert!(guard.boost(false, 0, 0, 0, false, PERIOD, p));
}

#[test]
fn background_vmms_share_half_a_core_without_exceeding_guest_caps() {
    for peers in 1..=64 {
        for cap in 0..=100 {
            for minimum in [0, 40_000] {
                let p = budget::plan(5000, minimum, cap, 500, Some(250), false);
                let q = budget::background(p, peers);
                assert!(q.vmm >= budget::MIN_US);
                assert!(q.vmm * 2 * peers as u64 <= q.vmm_period);
                assert!(q.vmm as u128 * p.vmm_period as u128 <= p.vmm as u128 * q.vmm_period as u128);
                assert_eq!((q.kernel, q.user, q.period), (p.kernel, p.user, p.period));
            }
        }
    }
}

#[test]
fn vcpus_without_a_vmm_keep_the_existing_two_context_budget() {
    for cap in 1..100 {
        let p = budget::plan(5000, 0, cap, 500, None, false);
        assert_eq!(p.kernel + p.user, p.period * cap as u64 / 100);
        assert_eq!(p.vmm, 0);
    }
    let p = budget::plan(5000, 0, 1, 500, None, false);
    assert_eq!((p.period, p.kernel, p.user), (40_000, 200, 200));
}

fn vcpu(guest: usize, vcpu: usize, cpu: usize, used: u64) -> Sample {
    Sample { guest, vcpu, vcore: 0, cpu, used, wanted: used, movable: true }
}

/// Number each guest's vCores by physical core, as placement would.
fn vcores(t: &Topology, mut s: Vec<Sample>) -> Vec<Sample> {
    for v in &mut s {
        v.vcore = t.core(v.cpu);
    }
    s
}

/// Apply `a` as sched.rs does; the `(src, dst)` CPUs of the moved vCPUs.
fn apply(t: &Topology, s: &mut [Sample], a: Action) -> Vec<(usize, usize)> {
    apply_in(t, s, a, &ALL)
}

/// `apply`, each guest's moves within its `allowed` CPUs.
fn apply_in(t: &Topology, s: &mut [Sample], a: Action, allowed: &[u128; MAX_GUESTS]) -> Vec<(usize, usize)> {
    let mut moves = Vec::new();
    match a {
        Action::IntraCore { guest, vcpu, dst, .. } => moves.push((guest, vcpu, dst)),
        Action::VcoreSwap { guest, ps, pd } =>
            swap_moves(t, s, PERIOD, &NO_VMM, guest, allowed[guest], ps, pd, |v, dst| moves.push((guest, v, dst))),
    }
    let mut cpus = Vec::new();
    for (g, v, dst) in moves {
        let x = s.iter_mut().find(|x| x.guest == g && x.vcpu == v).unwrap();
        cpus.push((x.cpu, dst));
        x.cpu = dst;
    }
    cpus
}

fn step(t: &Topology, s: &[Sample]) -> Option<(usize, usize)> {
    let a = choose(t, s, PERIOD, &NO_VMM, &ALL)?;
    let mut copy: Vec<_> = s.iter().map(|x| Sample { ..*x }).collect();
    let moved = apply(t, &mut copy, a);
    assert_eq!(moved.len(), 1, "{a:?}");
    Some(moved[0])
}

/// Each guest's vCores map one-to-one onto physical cores.
fn assert_vcores_whole(t: &Topology, s: &[Sample]) {
    let mut seen = std::collections::BTreeMap::new();
    let mut back = std::collections::BTreeMap::new();
    for v in s {
        assert_eq!(*seen.entry((v.guest, v.vcore)).or_insert(t.core(v.cpu)), t.core(v.cpu), "vCore split");
        assert_eq!(*back.entry((v.guest, t.core(v.cpu))).or_insert(v.vcore), v.vcore, "vCores share a core");
    }
}

#[test]
fn busy_smt_siblings_use_an_idle_physical_core() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = [vcpu(0, 0, 0, PERIOD), vcpu(1, 0, 1, PERIOD)];
    let (src, dst) = step(&t, &s).unwrap();
    assert!([0, 1].contains(&src));
    assert!([2, 3].contains(&dst));
}

#[test]
fn one_busy_vcpu_per_physical_core_stays_put() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = [vcpu(0, 0, 0, PERIOD), vcpu(1, 0, 2, PERIOD)];
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None);
}

#[test]
fn all_threads_busy_and_balanced_stay_put() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s: Vec<_> = (0..4).map(|cpu| vcpu(cpu, 0, cpu, PERIOD)).collect();
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None);
}

#[test]
fn balance_within_a_physical_core_when_no_spare_core() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = [vcpu(0, 0, 0, PERIOD / 2), vcpu(1, 0, 0, PERIOD / 2), vcpu(2, 0, 2, PERIOD), vcpu(3, 0, 3, PERIOD)];
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::IntraCore { src: 0, dst: 1, .. })));
}

#[test]
fn do_not_fill_a_sibling_when_another_physical_core_is_empty() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = [vcpu(0, 0, 0, PERIOD / 2), vcpu(1, 0, 0, PERIOD / 2)];
    assert!([2, 3].contains(&step(&t, &s).unwrap().1));
}

#[test]
fn cooldown_vcpus_are_counted_but_not_moved() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let mut s = [vcpu(0, 0, 0, PERIOD), vcpu(1, 0, 1, PERIOD)];
    s[0].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 1, ps: 0, pd: 2 }));
    s[1].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None);
}

#[test]
fn equivalent_destinations_prefer_moving_a_vcore_to_swapping_it() {
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2]);
    // Only guest 0 may move; trading places with its idle vCore on core 1
    // would gain as much as taking the empty core 2.
    let mut s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD), vcpu(0, 1, 2, 0), vcpu(1, 0, 1, PERIOD)]);
    s[2].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 0, ps: 0, pd: 4 }));
    assert_eq!(step(&t, &s), Some((0, 4)));
}

#[test]
fn lightly_loaded_targets_and_flat_topology_keep_working() {
    let t = Topology::flat(2);
    let s = [vcpu(0, 0, 0, PERIOD / 2), vcpu(1, 0, 0, PERIOD / 2), vcpu(2, 0, 1, PERIOD / 4)];
    assert_eq!(step(&t, &s), Some((0, 1)));
    let mut full = s;
    full[2].used = PERIOD;
    assert_eq!(choose(&t, &full, PERIOD, &NO_VMM, &ALL), None);
}

#[test]
fn starved_busy_vcpus_count_and_low_caps_do_not_trigger_migration() {
    let t = Topology::flat(2);
    let s: Vec<_> = (0..10).map(|g| vcpu(g, 0, 0, PERIOD / 10)).collect();
    assert_eq!(step(&t, &s), Some((0, 1)));
    let capped = [vcpu(0, 0, 0, PERIOD / 10), vcpu(1, 0, 0, PERIOD / 10)];
    assert_eq!(choose(&t, &capped, PERIOD, &NO_VMM, &ALL), None);
    assert_eq!(choose(&t, &s, 0, &NO_VMM, &ALL), None);
    assert_eq!(choose(&Topology::flat(1), &[vcpu(0, 0, 0, PERIOD)], PERIOD, &NO_VMM, &ALL), None);
    assert_eq!(choose(&t, &[], PERIOD, &NO_VMM, &ALL), None);
}

/// Two PV guests spinning on one CPU, which seL4 divided 84:16 (measured,
/// tests/run-smttest.sh): the one with less than half its share waited
/// for the rest, so both are busy and one moves to the idle core.  The
/// same use without the wait (a guest that idles) stays, and so does a
/// capped vCPU, whose `wanted` is its use.
#[test]
fn a_vcpu_starved_below_half_its_share_is_busy_by_what_it_waited() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let split = |wanted| {
        let mut s = [vcpu(0, 0, 1, PERIOD * 84 / 100), vcpu(1, 0, 1, PERIOD * 16 / 100), vcpu(2, 0, 3, PERIOD / 1000)];
        s[1].wanted = wanted;
        vcores(&t, s.into())
    };
    assert_eq!(choose(&t, &split(PERIOD * 16 / 100), PERIOD, &NO_VMM, &ALL), None);
    let s = split(PERIOD);
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { ps: 0, pd: 2, .. })));
    // More than the period, or less than the use (a guest's idle counters
    // are its own to write): the period, and the use.
    assert!(choose(&t, &split(u64::MAX), PERIOD, &NO_VMM, &ALL).is_some());
    assert_eq!(choose(&t, &split(0), PERIOD, &NO_VMM, &ALL), None);
}

/// A wait on a CPU with time to spare is not demand: a vCPU that used 10%
/// beside one that used 40%, whatever its steal estimate says, stays.
#[test]
fn a_wait_on_a_cpu_with_time_to_spare_does_not_make_a_vcpu_busy() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let mut s = vcores(&t, vec![vcpu(0, 0, 1, PERIOD * 40 / 100), vcpu(1, 0, 1, PERIOD * 10 / 100)]);
    s[1].wanted = PERIOD;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None);
    // The same vCPU beside one that used the rest of the CPU waited for it.
    s[0].used = PERIOD * 88 / 100;
    s[0].wanted = s[0].used;
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { ps: 0, pd: 2, .. })));
}

#[test]
fn use_an_available_source_when_the_busiest_cannot_move() {
    let t = Topology::flat(3);
    let mut s: Vec<_> = (0..3).map(|g| vcpu(g, 0, 0, PERIOD / 3)).collect();
    for v in &mut s {
        v.movable = false;
    }
    s.extend([vcpu(3, 0, 1, PERIOD / 2), vcpu(4, 0, 1, PERIOD / 2)]);
    assert_eq!(step(&t, &s), Some((1, 2)));
}

#[test]
fn a_busy_vcore_trades_places_with_the_guests_idle_one_as_a_whole() {
    // Guest 0: a busy vCore of two vCPUs on core 0, beside another guest's
    // busy vCPU, and an idle vCore on core 2. Core 4 runs two busy vCPUs
    // of guest 2, so core 2 is the only gain.
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2]);
    let s = vec![vcpu(0, 0, 0, PERIOD / 2), vcpu(0, 1, 1, PERIOD / 2), vcpu(0, 2, 2, 0), vcpu(0, 3, 3, 0),
        vcpu(1, 0, 0, PERIOD / 2), vcpu(2, 0, 4, PERIOD), vcpu(2, 1, 5, PERIOD)];
    let mut s = vcores(&t, s);
    s[4].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 0, ps: 0, pd: 2 }));
    let moved = apply(&t, &mut s, Action::VcoreSwap { guest: 0, ps: 0, pd: 2 });
    // All four vCPUs move; the busy ones each alone on a CPU of core 2,
    // the idle ones beside guest 1's vCPU, which keeps its CPU.
    assert_eq!(moved.len(), 4);
    assert_vcores_whole(&t, &s);
    let mut busy: Vec<_> = s.iter().filter(|v| v.guest == 0 && v.used > 0).map(|v| v.cpu).collect();
    busy.sort();
    assert_eq!(busy, [2, 3]);
    assert!(s.iter().filter(|v| v.guest == 0 && v.used == 0).all(|v| t.core(v.cpu) == 0));
}

#[test]
fn a_split_or_cooling_vcore_does_not_move() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let mut s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD), vcpu(0, 1, 1, PERIOD), vcpu(1, 0, 0, PERIOD)]);
    s[2].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 0, ps: 0, pd: 2 }));
    s[1].movable = false;
    assert!(!matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { .. })));
    s[1].movable = true;
    s[1].vcore = 7;
    assert!(!matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { .. })));
}

#[test]
fn hybrid_cores_do_not_take_a_wider_vcore() {
    // Core 0 has two threads, cores 2 and 3 one each.
    let t = Topology::from_ids(&[7, 7, 8, 9]);
    let mut s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD), vcpu(0, 1, 1, PERIOD), vcpu(1, 0, 0, PERIOD), vcpu(1, 1, 1, PERIOD)]);
    s[2].movable = false;
    s[3].movable = false;
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None);
    // One vCPU wide, it fits.
    s.remove(1);
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 0, ps: 0, pd: 2 | 3 })));
    // A narrow core's vCore may not trade places with a wide one either.
    let mut s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD), vcpu(0, 1, 1, 0), vcpu(0, 2, 2, 0), vcpu(1, 0, 0, PERIOD),
        vcpu(1, 1, 1, PERIOD), vcpu(2, 0, 3, PERIOD)]);
    for v in &mut s[3..] {
        v.movable = false;
    }
    assert!(!matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::VcoreSwap { guest: 0, pd: 2, .. })));
}

#[test]
fn siblings_balance_within_a_core_without_leaving_it() {
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD / 2), vcpu(0, 1, 0, PERIOD / 2), vcpu(0, 2, 2, PERIOD), vcpu(0, 3, 3, PERIOD)]);
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), Some(Action::IntraCore { guest: 0, src: 0, dst: 1, .. })));
}

#[test]
fn equal_vcores_do_not_ping_pong() {
    // Two 4-vCPU guests with two busy vCPUs each on 4 cores of 2 threads:
    // vCPUs 0 and 1 are the first threads of the guest's two vCores.
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3]);
    let mut s = Vec::new();
    let mut load = [0usize; topology::MAX_CPUS];
    for g in 0..2 {
        let mut out = [(0, 0); 4];
        assert!(policy::place(&t, &load, g, u128::MAX, Smt::Shared, &mut out));
        for (v, &(cpu, vcore)) in out.iter().enumerate() {
            load[cpu] += 1;
            s.push(Sample { guest: g, vcpu: v, vcore, cpu, used: 0, wanted: 0, movable: true });
        }
    }
    let mut moves = 0;
    for _ in 0..100 {
        let mut active = [0u64; topology::MAX_CPUS];
        for v in s.iter().filter(|v| v.vcpu < 2) {
            active[v.cpu] += 1;
        }
        for v in &mut s {
            v.used = if v.vcpu < 2 { PERIOD / active[v.cpu] } else { 0 };
        }
        let Some(a) = choose(&t, &s, PERIOD, &NO_VMM, &ALL) else { break };
        apply(&t, &mut s, a);
        assert_vcores_whole(&t, &s);
        moves += 1;
    }
    assert!(moves < 10, "{moves} moves");
    let mut busy = [0; topology::MAX_CPUS];
    for v in s.iter().filter(|v| v.vcpu < 2) {
        busy[t.core(v.cpu)] += 1;
    }
    assert_eq!((0..8).filter(|&c| t.core(c) == c).map(|c| busy[c]).collect::<Vec<_>>(), [1, 1, 1, 1]);
}

#[test]
fn placement_pairs_siblings_and_numbers_vcores_by_physical_core() {
    // run-smttest.sh: dom0's vCPU and VMM on CPU 0.  The guest's vCPUs
    // take both siblings of the idle core, then of dom0's, numbered first
    // threads first: (0, 2) and (1, 3) are the siblings.
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let mut load = [0usize; topology::MAX_CPUS];
    load[0] = 3;
    for stagger in 0..4 {
        let mut out = [(0, 0); 4];
        assert!(policy::place(&t, &load, stagger, u128::MAX, Smt::Shared, &mut out));
        assert_eq!(out, [(2, 0), (1, 1), (3, 0), (0, 1)]);
    }
    // Guests of equal size on an idle host start on different cores.
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3]);
    let mut load = [0usize; topology::MAX_CPUS];
    let mut first = Vec::new();
    for g in 0..4 {
        let mut out = [(0, 0); 1];
        assert!(policy::place(&t, &load, g, u128::MAX, Smt::Shared, &mut out));
        load[out[0].0] += 1;
        first.push(t.core(out[0].0));
    }
    first.sort();
    assert_eq!(first, [0, 2, 4, 6]);
    // More vCPUs than threads: every CPU of the guest's cores, then again.
    let mut out = [(0, 0); 10];
    assert!(policy::place(&t, &[0; topology::MAX_CPUS], 0, u128::MAX, Smt::Shared, &mut out));
    let mut per_cpu = [0; 8];
    for &(cpu, vcore) in &out {
        per_cpu[cpu] += 1;
        assert_eq!(vcore, out.iter().position(|o| t.core(o.0) == t.core(cpu)).map(|i| out[i].1).unwrap());
    }
    assert!(per_cpu.iter().all(|&n| (1..=2).contains(&n)));
}

#[test]
fn reserved_physical_core_is_absent_from_initial_worker_placement() {
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2]);
    let mut out = [(0, 0); 8];
    let allowed = policy::usable(&t, Smt::Shared) & !policy::whole_cores(&t, 1 << 2);
    assert!(policy::place(&t, &[0; topology::MAX_CPUS], 2, allowed, Smt::Shared, &mut out));
    let mut cpus = out.map(|(cpu, _)| cpu);
    cpus.sort_unstable();
    assert_eq!(cpus, [0, 0, 1, 1, 4, 4, 5, 5]);
}

#[test]
fn reserved_physical_core_is_not_a_balancer_destination() {
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2]);
    let s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD), vcpu(0, 1, 1, PERIOD), vcpu(1, 0, 0, PERIOD)]);
    let allowed = [policy::usable(&t, Smt::Shared) & !policy::whole_cores(&t, 1 << 2); MAX_GUESTS];
    let Some(Action::VcoreSwap { ps, pd, .. }) = choose(&t, &s, PERIOD, &NO_VMM, &allowed) else {
        panic!("expected to rebalance the crowded non-reserved core");
    };
    assert_eq!((ps, pd), (0, 4));
}

#[test]
fn capacity_hint_weighs_own_cpu_over_siblings_and_stays_in_range() {
    assert_eq!(policy::capacity(1024, 0, 0, PERIOD), 1024);
    // Half the CPU taken: 1024 - 256, averaged with the old value.
    assert_eq!(policy::capacity(768, PERIOD / 2, 0, PERIOD), 768);
    assert_eq!(policy::capacity(674, 0, PERIOD, PERIOD), 674);
    // Saturated neighbours, however long the period ran: 1024 - 512 - 350.
    let mut cap = 1024;
    for _ in 0..20 {
        cap = policy::capacity(cap, 3 * PERIOD, 3 * PERIOD, PERIOD);
        assert!((128..=1024).contains(&cap));
    }
    assert_eq!(cap, 162);
    assert_eq!(policy::capacity(500, PERIOD, PERIOD, 0), 500);
}

#[test]
fn repeated_steps_converge_on_smt_and_flat_hosts() {
    for ids in [&[0, 0, 1, 1, 2, 2][..], &[4, 9, 4, 12, 9][..], &[0, 1, 2, 3][..]] {
        let t = Topology::from_ids(ids);
        for count in 1..=24 {
            let mut s: Vec<_> = (0..count).map(|g| vcpu(g, 0, 0, 0)).collect();
            for step in 0..200 {
                let mut counts = vec![0; ids.len()];
                for v in &s {
                    counts[v.cpu] += 1;
                }
                for v in &mut s {
                    v.used = PERIOD / counts[v.cpu];
                }
                let Some(a) = choose(&t, &s, PERIOD, &NO_VMM, &ALL) else { break };
                assert!(step < 199, "balancer did not settle: {ids:?}, {count}");
                apply(&t, &mut s, a);
            }
            let mut physical = vec![0usize; ids.len()];
            for v in &s {
                physical[t.core(v.cpu)] += 1;
            }
            let counts: Vec<_> = (0..ids.len()).filter(|&c| t.core(c) == c).map(|c| physical[c]).collect();
            assert!(counts.iter().max().unwrap() - counts.iter().min().unwrap() <= 1);
        }
    }
}

#[test]
fn physical_cores_counts_distinct_cores() {
    // CTL_HOST_INFO reports this as the host's physical cores.
    for (ids, want) in [
        (&[0, 0, 1, 1][..], 2),
        (&[0, 0, 1, 1, 2, 2][..], 3),
        (&[4, 9, 4, 12, 9][..], 3),
        (&[42, 7, 42, 99, 7, 42][..], 3),
        (&[0, 1, 2, 3][..], 4),
        (&[5][..], 1),
    ] {
        let t = Topology::from_ids(ids);
        assert_eq!(t.physical_cores(), want, "{ids:?}");
        let (cpus, physical, order) = t.raw();
        assert_eq!(Topology::from_raw(cpus, physical, order).physical_cores(), want, "{ids:?}");
    }
    for cpus in [0, 1, 4, topology::MAX_CPUS] {
        assert_eq!(Topology::flat(cpus).physical_cores(), cpus);
    }
}

/// An HVM vCPU runs on SC_K alone: its plan reserves nothing for an SC_U
/// it does not have (a shorter period at low caps), and gives the guest's
/// whole part to SC_K.
#[test]
fn single_sc_plans_give_the_guest_one_context() {
    for has_vmm in [false, true] {
        for cap in 1..100 {
            let vmm = has_vmm.then_some(budget::VMM_SHARE_INIT);
            let p = budget::plan(5000, 0, cap, 500, vmm, true);
            assert_eq!(p.user, 0);
            assert!(p.kernel >= budget::MIN_US);
            assert!(if has_vmm { p.vmm >= budget::MIN_US } else { p.vmm == 0 });
            assert_eq!(p.kernel + p.vmm, p.period * cap as u64 / 100);
        }
    }
    // At 1%: one or two parts of MIN_US, not two or three.
    let min = budget::MIN_US;
    assert_eq!(budget::plan(5000, 0, 1, 500, None, true).period, min * 100);
    assert_eq!(budget::plan(5000, 0, 1, 500, None, false).period, 2 * min * 100);
    assert_eq!(budget::plan(5000, 0, 1, 500, Some(250), true).period, 2 * min * 100);
    assert_eq!(budget::plan(5000, 0, 1, 500, Some(250), false).period, 3 * min * 100);
}

/// budget::adapt for a single-SC vCPU: SC_K's use against the guest's
/// whole budget, so half of it is not saturation, and a saturated one
/// keeps its kernel share (there is no user part to split with).
#[test]
fn a_single_sc_vcpu_adapts_only_when_it_saturates() {
    let share = budget::VMM_SHARE_INIT;
    let old = budget::plan(5000, 0, 50, 500, Some(share), true);
    let full = |budget: u64| budget * PERIOD / old.period;
    // Half its budget, a little VMM: nothing to change (no SC_U to call
    // idle, so no spurious saturation either).
    assert_eq!(budget::adapt(old, 500, share, [full(old.kernel) / 2, 0, full(old.vmm) / 4], PERIOD), None);
    // Saturated: the VMM's share follows its use, SC_K keeps the split.
    let (k, v) = budget::adapt(old, 500, share, [full(old.kernel), 0, full(old.vmm) / 4], PERIOD).unwrap();
    assert_eq!(k, 500);
    let next = budget::plan(5000, 0, 50, k, Some(v), true);
    assert!(budget::changed(old, next));
    assert!(next.kernel > old.kernel && next.vmm < old.vmm);
    assert_eq!((next.user, next.kernel + next.vmm), (0, next.period / 2));
}

/// Beside an HVM vCPU, a PV vCPU's SC_K gets at most 1/divisor of its
/// period (the PV kernels there share a half or a quarter of the CPU); an
/// uncapped SC_U keeps its round-robin budget and timeslice, a capped one
/// takes what SC_K gives up, so the cap holds; a period too short for the
/// divisor grows, for SC_K and a capped SC_U.
#[test]
fn a_limited_kernel_gets_its_part_of_the_period_and_the_cap_holds() {
    let rr = budget::plan(5000, 0, 0, 500, None, false);
    assert_eq!(rr.user_period, rr.period);
    assert_eq!(budget::limit_kernel(rr, 0), rr, "0: no limit");
    for div in [2, 4, 6, 8, 16, 100, 101, 256, 400] {
        for vmm in [None, Some(250)] {
            let old = budget::plan(5000, 0, 0, 500, vmm, false);
            let p = budget::limit_kernel(old, div);
            assert_eq!(p.kernel, p.period / div);
            assert!(p.kernel >= budget::MIN_US && p.period >= old.period);
            assert_eq!((p.user, p.user_period), (old.user, old.user_period), "SC_U's round robin as it was");
            assert_eq!((p.vmm, p.vmm_period), (old.vmm, old.vmm_period), "the VMM is not limited");
        }
        for cap in 1..=100 {
            for k in [0, 250, 500, 750, 1000] {
                for vmm in [None, Some(250)] {
                    let old = budget::plan(5000, 0, cap, k, vmm, false);
                    if old.kernel == old.period { continue; }
                    let p = budget::limit_kernel(old, div);
                    assert!(p.kernel >= budget::MIN_US && p.user >= budget::MIN_US);
                    assert!(p.kernel <= p.period / div, "cap {cap} k {k} div {div}: {p:?}");
                    assert_eq!(p.user_period, p.period, "a capped SC_U's period follows");
                    assert_eq!((p.vmm, p.vmm_period), (old.vmm, old.vmm_period));
                    // The vCPU's part of the CPU is what it was, but for
                    // rounding where the period grew.
                    let (was, now) = ((old.kernel + old.user) as u128 * p.period as u128,
                        (p.kernel + p.user) as u128 * old.period as u128);
                    assert!(now <= was && was - now <= 2 * p.period as u128, "cap {cap} k {k} div {div}: {old:?} -> {p:?}");
                    if old.kernel <= old.period / div && old.period >= budget::MIN_US * div {
                        assert_eq!(p, old, "already within: unchanged");
                    }
                }
            }
        }
    }
    // 64 PV vCPUs and a VMM beside an HVM vCPU (a divisor of 256): SC_K
    // 200 us of 51.2 ms; an uncapped SC_U keeps its 20 ms round robin, no
    // longer turns than the HVM vCPU's beside it.
    let p = budget::limit_kernel(budget::plan(5000, 0, 0, 500, Some(250), false), 256);
    assert_eq!((p.kernel, p.period, p.user, p.user_period), (200, 51_200, 20_000, 20_000));
    // At 1% of 40 ms (200 us each) and a divisor of 400, the period grows
    // to 80 ms, both budgets with it.
    let p = budget::limit_kernel(budget::plan(5000, 0, 1, 500, None, false), 400);
    assert_eq!((p.period, p.kernel, p.user, p.user_period), (80_000, 200, 600, 80_000));
    // A single-SC (HVM) plan has no user part, capped or not.
    assert_eq!(budget::plan(5000, 0, 0, 500, Some(250), true).user, 0);
    assert_eq!(budget::plan(5000, 0, 100, 500, None, true).user, 0);
    // A changed SC_U period is a change.
    let mut q = p;
    q.user_period += 1;
    assert!(budget::changed(p, q));
}

/// What VMMs use of a CPU is load there, and from VMM_BUSY_PCT on one more
/// busy thread that stays; a vCPU's share is of what they leave: a PV
/// vCPU a busy HVM monitor holds down still counts as busy and moves to a
/// free CPU ...
#[test]
fn a_vcpu_crowded_by_a_busy_monitor_moves_to_a_free_cpu() {
    let t = Topology::flat(2);
    for (monitor, used) in [(60, 30), (76, 24), (90, 10)] {
        let s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD * used / 100)]);
        assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &ALL), None, "alone, {used}% is not busy");
        let mut vmm = NO_VMM;
        vmm[0] = PERIOD * monitor / 100;
        assert_eq!(choose(&t, &s, PERIOD, &vmm, &ALL), Some(Action::VcoreSwap { guest: 0, ps: 0, pd: 1 }),
            "{used}% beside a monitor at {monitor}%");
    }
    // Below VMM_BUSY_PCT the monitor is not a busy thread.
    let s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD * 3 / 10)]);
    let mut vmm = NO_VMM;
    vmm[0] = PERIOD / 5;
    assert_eq!(choose(&t, &s, PERIOD, &vmm, &ALL), None);
}

/// ... and no busy vCPU is brought to a CPU a busy monitor uses.
#[test]
fn busy_vcpus_are_not_brought_to_a_busy_monitors_cpu() {
    let t = Topology::flat(2);
    let s = vcores(&t, vec![vcpu(0, 0, 0, PERIOD / 2), vcpu(1, 0, 0, PERIOD / 2)]);
    assert!(choose(&t, &s, PERIOD, &NO_VMM, &ALL).is_some(), "an empty CPU takes one");
    let mut vmm = NO_VMM;
    vmm[1] = PERIOD * 9 / 10;
    assert_eq!(choose(&t, &s, PERIOD, &vmm, &ALL), None);
    vmm[1] = PERIOD / 5;
    assert!(choose(&t, &s, PERIOD, &vmm, &ALL).is_some(), "a monitor below VMM_BUSY_PCT leaves room");
}

/// Beside an HVM vCPU a core is crowded above three quarters (VMMs and PV
/// kernels together), so that PRIO_USER keeps a quarter; elsewhere VMMs
/// crowd it at 80%.
#[test]
fn crowding_beside_an_hvm_vcpu_starts_above_three_quarters() {
    use budget::Crowded;
    assert!(!Crowded::BesideHvm.at(75_000, PERIOD) && Crowded::BesideHvm.at(75_001, PERIOD));
    assert!(!Crowded::Vmms.at(79_999, PERIOD) && Crowded::Vmms.at(80_000, PERIOD));
    let p = budget::plan(5000, 0, 0, 500, Some(250), false);
    let demote = |crowd, how| budget::BoostGuard::default().boost_when(true, 52_000, crowd, 52_000, true, PERIOD, p, how);
    assert!(!demote(77_000, Crowded::BesideHvm), "52% and a PV kernel's 25%: demoted");
    assert!(demote(77_000, Crowded::Vmms), "elsewhere 77% is not crowded");
    assert!(demote(75_000, Crowded::BesideHvm), "exactly three quarters leaves a quarter");
}

/// Place guests of `sizes` one after another under `smt` as vmmgr does
/// (sched::place: each vCPU weighs one), the leases (Smt::Exclusive)
/// fencing the cores they take; the samples, and each guest's policy.
fn place_all(t: &Topology, node: Smt, sizes: &[(usize, Option<Smt>)], reserved: u128) -> (Vec<Sample>, Vec<Option<Smt>>) {
    let mut load = [0usize; topology::MAX_CPUS];
    let mut leased = 0u128;
    let mut s = Vec::new();
    let mut placed = Vec::new();
    let usable = policy::usable(t, node);
    for (g, &(n, own)) in sizes.iter().enumerate() {
        let smt = Smt::effective(node, own);
        let allowed = policy::candidates(t, &load, usable, leased, reserved, smt);
        let mut out = vec![(0, 0); n];
        if !policy::place(t, &load, g, allowed, smt, &mut out) {
            placed.push(None);
            continue;
        }
        placed.push(Some(smt));
        for (v, &(cpu, vcore)) in out.iter().enumerate() {
            assert!(allowed & 1 << cpu != 0, "guest {g} vCPU {v} on CPU {cpu}, not a candidate");
            load[cpu] += 1;
            if smt.exclusive() {
                leased |= 1 << cpu;
            }
            s.push(Sample { guest: g, vcpu: v, vcore, cpu, used: 0, wanted: 0, movable: !smt.exclusive() });
        }
    }
    (s, placed)
}

/// The guests on each physical core.
fn tenants(t: &Topology, s: &[Sample]) -> std::collections::BTreeMap<usize, std::collections::BTreeSet<usize>> {
    let mut m = std::collections::BTreeMap::<usize, std::collections::BTreeSet<usize>>::new();
    for v in s {
        m.entry(t.core(v.cpu)).or_default().insert(v.guest);
    }
    m
}

#[test]
fn shared_spread_uses_distinct_cores_then_siblings_then_stacks() {
    for n in [24, 32] {
        // Siblings can be half a machine apart, or adjacent.
        let split: Vec<u32> = (0..2 * n).map(|c| c % n).collect();
        let adjacent: Vec<u32> = (0..2 * n).map(|c| c / 2).collect();
        for ids in [split, adjacent] {
            let t = Topology::from_ids(&ids);
            let cores = n as usize;
            for size in [2, 4, cores, cores + 1, 2 * cores, 2 * cores + 1] {
                let (s, _) = place_all(&t, Smt::SharedSpread, &[(size, None)], 0);
                assert_eq!(s.len(), size);
                assert_vcores_whole(&t, &s);
                assert_eq!(tenants(&t, &s[..size.min(cores)]).len(), size.min(cores));
                let threads: std::collections::BTreeSet<_> = s.iter().map(|v| v.cpu).collect();
                assert_eq!(threads.len(), size.min(2 * cores));
            }
        }
    }
}

#[test]
fn shared_spread_fills_idle_cores_before_sharing_with_another_guest() {
    let t = Topology::from_ids(&[0, 1, 2, 3, 4, 0, 1, 2, 3, 4]);
    let sizes = [(1, Some(Smt::Exclusive { paired: false })), (2, None), (2, None), (4, None)];
    let (s, _) = place_all(&t, Smt::SharedSpread, &sizes, 0);
    assert_eq!(s.len(), 9);
    assert_eq!(tenants(&t, &s[..5]).len(), 5);
    // Only the four workers' siblings remain. The lease's sibling stays idle.
    let cpus: std::collections::BTreeSet<_> = s.iter().map(|v| v.cpu).collect();
    assert_eq!(cpus.len(), 9);
    assert!(s[1..].iter().all(|v| !t.same_core(s[0].cpu, v.cpu)));
}

#[test]
fn shared_pool_pairs_a_guests_vcpus_on_siblings() {
    // 8 cores of 2 threads: guests of 2, 4, 2, 1, 1 and 2 vCPUs fit on
    // whole cores of their own (the 1-vCPU guests take a free core each
    // while there is one), so that no core has two guests.
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7]);
    let sizes: Vec<_> = [2, 4, 2, 1, 1, 2].iter().map(|&n| (n, None)).collect();
    let (s, placed) = place_all(&t, Smt::Shared, &sizes, 0);
    assert!(placed.iter().all(|p| *p == Some(Smt::Shared)));
    assert_vcores_whole(&t, &s);
    for (core, guests) in tenants(&t, &s) {
        assert_eq!(guests.len(), 1, "core {core}: {guests:?}");
    }
    // A pair is one vCore on both siblings, never two threads apart.
    for g in [0, 2, 5] {
        let cpus: Vec<_> = s.iter().filter(|v| v.guest == g).map(|v| v.cpu).collect();
        assert_eq!(t.core(cpus[0]), t.core(cpus[1]));
        assert_ne!(cpus[0], cpus[1]);
    }
    // The host full: a 3-vCPU guest shares only what it must (its odd
    // vCPU), and the overcommitted host still spreads evenly.
    let sizes: Vec<_> = [2, 2, 2, 2, 2, 2, 2, 1, 3].iter().map(|&n| (n, None)).collect();
    let (s, _) = place_all(&t, Smt::Shared, &sizes, 0);
    assert_vcores_whole(&t, &s);
    let shared = tenants(&t, &s).values().filter(|g| g.len() > 1).count();
    assert!(shared <= 2, "{shared} cores with two guests");
    let mut per_cpu = [0; 16];
    for v in &s {
        per_cpu[v.cpu] += 1;
    }
    assert!(per_cpu.iter().all(|&n| (1..=2).contains(&n)), "{per_cpu:?}");
}

#[test]
fn strict_node_keeps_every_sibling_idle() {
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3]);
    assert_eq!(policy::usable(&t, Smt::NoSharing), 0b0101_0101);
    assert_eq!(policy::usable(&t, Smt::Shared), 0xff);
    // A guest's own request cannot undo it: a lease is one vCPU a core.
    assert_eq!(Smt::effective(Smt::NoSharing, None), Smt::NoSharing);
    assert_eq!(Smt::effective(Smt::NoSharing, Some(Smt::Shared)), Smt::NoSharing);
    assert_eq!(Smt::effective(Smt::NoSharing, Some(Smt::Exclusive { paired: true })), Smt::Exclusive { paired: false });
    assert_eq!(Smt::effective(Smt::Shared, Some(Smt::Exclusive { paired: true })), Smt::Exclusive { paired: true });
    // Overcommitted 3x: first threads only, evenly, one vCore each.
    let sizes: Vec<_> = [4, 4, 4].iter().map(|&n| (n, None)).collect();
    let (s, _) = place_all(&t, Smt::NoSharing, &sizes, 0);
    assert_vcores_whole(&t, &s);
    for v in &s {
        assert_eq!(t.core(v.cpu), v.cpu, "vCPU on a sibling: {}", v.cpu);
    }
    // The balancer keeps them there however busy they are.
    let allowed = [policy::usable(&t, Smt::NoSharing); MAX_GUESTS];
    let mut s = s;
    for step in 0..200 {
        let mut active = [0u64; topology::MAX_CPUS];
        for v in &s {
            active[v.cpu] += 1;
        }
        for v in &mut s {
            v.used = PERIOD / active[v.cpu];
            v.wanted = PERIOD;
        }
        let Some(a) = choose(&t, &s, PERIOD, &NO_VMM, &allowed) else { break };
        assert!(step < 199, "balancer did not settle");
        apply_in(&t, &mut s, a, &allowed);
        assert_vcores_whole(&t, &s);
        assert!(s.iter().all(|v| t.core(v.cpu) == v.cpu), "{a:?} moved a vCPU to a sibling");
    }
}

#[test]
fn leases_take_whole_free_cores_and_fence_them() {
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5]);
    // Core 0 (CPUs 0, 1) is the host's: never leased.
    let reserved = policy::whole_cores(&t, 1);
    assert_eq!(reserved, 0b11);
    let split = Some(Smt::Exclusive { paired: false });
    let paired = Some(Smt::Exclusive { paired: true });
    // dom0 (shared, 1 vCPU), a 2-vCPU latency lease, a 4-vCPU density
    // lease, then shared guests: the leases take cores nothing else uses.
    let sizes = [(1, None), (2, split), (4, paired), (2, None), (3, None)];
    let (s, placed) = place_all(&t, Smt::Shared, &sizes, reserved);
    assert!(placed.iter().all(|p| p.is_some()), "{placed:?}");
    assert_vcores_whole(&t, &s);
    let by_core = tenants(&t, &s);
    for g in [1, 2] {
        for v in s.iter().filter(|v| v.guest == g) {
            assert_ne!(t.core(v.cpu), 0, "a lease on the host's core");
            assert_eq!(by_core[&t.core(v.cpu)].len(), 1, "guest {g} shares core {}", t.core(v.cpu));
        }
    }
    // Latency: one vCPU a core, its sibling idle; density: both siblings.
    let cores = |g: usize| s.iter().filter(|v| v.guest == g).map(|v| t.core(v.cpu)).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(cores(1).len(), 2);
    assert_eq!(cores(2).len(), 2);
    // Another lease finds no whole free core left: refused, nothing taken.
    let (_, placed) = place_all(&t, Smt::Shared, &[(1, None), (2, split), (4, paired), (2, None), (1, split)], reserved);
    assert_eq!(placed[4], None);
    // On a strict node a density lease is a latency one.
    let (s, placed) = place_all(&t, Smt::NoSharing, &[(2, paired)], reserved);
    assert_eq!(placed[0], Some(Smt::Exclusive { paired: false }));
    assert!(s.iter().all(|v| t.core(v.cpu) == v.cpu));
    assert_eq!(cores_of(&t, &s).len(), 2);
}

fn cores_of(t: &Topology, s: &[Sample]) -> std::collections::BTreeSet<usize> {
    s.iter().map(|v| t.core(v.cpu)).collect()
}

#[test]
fn balancer_never_breaks_a_lease() {
    // Random loads on a host with leases: nothing moves onto a leased core,
    // and a lease's vCPUs stay where they are.
    let t = Topology::from_ids(&[0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7]);
    let reserved = policy::whole_cores(&t, 1);
    let split = Some(Smt::Exclusive { paired: false });
    let paired = Some(Smt::Exclusive { paired: true });
    let sizes = [(2, None), (2, split), (2, paired), (3, None), (1, None), (4, None), (2, None)];
    let (mut s, placed) = place_all(&t, Smt::Shared, &sizes, reserved);
    let leases: u128 = s.iter().filter(|v| placed[v.guest].is_some_and(Smt::exclusive)).fold(0, |m, v| m | 1 << v.cpu);
    let fence = policy::whole_cores(&t, leases);
    let mut allowed = [0u128; MAX_GUESTS];
    for (g, p) in placed.iter().enumerate() {
        allowed[g] = if p.is_some_and(Smt::exclusive) { 0 } else { 0xffff & !fence };
    }
    let start: Vec<_> = s.iter().map(|v| v.cpu).collect();
    let mut seed = 0x1234_5678u64;
    for _ in 0..400 {
        for v in &mut s {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            v.used = (seed >> 33) % (PERIOD + 1);
            v.wanted = v.used.max((seed >> 13) % (PERIOD + 1));
        }
        let Some(a) = choose(&t, &s, PERIOD, &NO_VMM, &allowed) else { continue };
        apply_in(&t, &mut s, a, &allowed);
        assert_vcores_whole(&t, &s);
        for (i, v) in s.iter().enumerate() {
            if placed[v.guest].is_some_and(Smt::exclusive) {
                assert_eq!(v.cpu, start[i], "{a:?} moved a lease");
            } else {
                assert_eq!(fence & 1 << v.cpu, 0, "{a:?} moved guest {} onto a leased core", v.guest);
            }
        }
    }
}

#[test]
fn no_legal_move_means_no_search() {
    // Two busy vCPUs on one CPU and an idle core: a move would help, but
    // neither guest may go anywhere.
    let t = Topology::from_ids(&[0, 0, 1, 1]);
    let s = [vcpu(0, 0, 0, PERIOD), vcpu(1, 0, 0, PERIOD)];
    assert!(choose(&t, &s, PERIOD, &NO_VMM, &ALL).is_some());
    assert_eq!(choose(&t, &s, PERIOD, &NO_VMM, &[0; MAX_GUESTS]), None);
    let pinned: Vec<_> = s.iter().map(|v| Sample { movable: false, ..*v }).collect();
    assert_eq!(choose(&t, &pinned, PERIOD, &NO_VMM, &ALL), None);
    // Only CPU 1 allowed: the intra-core move there, never to core 2.
    let mut only = [0b10u128; MAX_GUESTS];
    only[0] = 0b11;
    assert!(matches!(choose(&t, &s, PERIOD, &NO_VMM, &only), Some(Action::IntraCore { dst: 1, .. })));
}


#[test]
fn a_128_vcpu_guest_covers_every_core_with_its_first_64_vcpus() {
    // 64 cores of 2 threads, siblings numbered as Linux (CPU c and c + 64)
    // or adjacent (2k and 2k + 1).  policy::place numbered only 64 vCPUs
    // while abi::MAX_VCPUS is 128, so vCPUs 0..63 took 32 cores' siblings.
    let split: Vec<u32> = (0..128).map(|c| c % 64).collect();
    let adjacent: Vec<u32> = (0..128).map(|c| c / 2).collect();
    for ids in [split, adjacent] {
        let t = Topology::from_ids(&ids);
        let load = [0usize; topology::MAX_CPUS];
        let mut out = vec![(usize::MAX, usize::MAX); 128];
        assert!(policy::place(&t, &load, 0, policy::usable(&t, Smt::Shared), Smt::Shared, &mut out));
        let first: std::collections::BTreeSet<usize> = out[..64].iter().map(|&(cpu, _)| t.core(cpu)).collect();
        assert_eq!(first.len(), 64, "vCPUs 0..63 on {} cores", first.len());
        let cpus: std::collections::BTreeSet<usize> = out.iter().map(|&(cpu, _)| cpu).collect();
        assert_eq!(cpus.len(), 128);
        // First threads of vCores 0..63, then their second threads.
        for v in 0..64 {
            assert_eq!((out[v].1, out[v + 64].1), (v, v), "vCPU {v}");
            assert!(t.same_core(out[v].0, out[v + 64].0));
        }
    }
}
