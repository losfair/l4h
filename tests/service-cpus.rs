// Run with tests/run-acstest.sh; no seL4 runtime is needed.
// Service CPU selection and round-robin placement
// (host/l4h-root/src/service.rs, DESIGN.md §7.8).
#[path = "../host/l4h-root/src/service.rs"]
mod service;

use service::{auto_count, select, Placement, ServiceCpus, MAX_SERVICE_CPUS};

fn flat(n: usize) -> Vec<u8> {
    (0..n as u8).collect()
}

/// Linux/Intel numbering: CPU c and c + n/2 are siblings.
fn split_smt(cores: usize) -> Vec<u8> {
    (0..2 * cores).map(|c| (c % cores) as u8).collect()
}

/// Siblings adjacent: CPUs 2k and 2k + 1 share core 2k.
fn adjacent_smt(cores: usize) -> Vec<u8> {
    (0..2 * cores).map(|c| (c & !1) as u8).collect()
}

fn cpus(mask: u128) -> Vec<usize> {
    (0..128).filter(|&c| mask & 1 << c != 0).collect()
}

#[test]
fn small_hosts_get_none_by_default() {
    for n in 1..8 {
        assert_eq!(auto_count(n), 0, "{n} CPUs");
        assert_eq!(select(&flat(n), auto_count(n), |_| true), 0);
    }
    assert_eq!([8, 16, 31, 32, 48, 64, 128].map(auto_count), [1, 1, 1, 2, 3, 4, 4]);
}

#[test]
fn last_physical_cores_first_thread_only() {
    assert_eq!(cpus(select(&flat(16), 2, |_| true)), [14, 15]);
    // 32 cores, 64 threads: the first threads of cores 31 and 30, never
    // a sibling of one already taken.
    assert_eq!(cpus(select(&split_smt(32), 2, |_| true)), [30, 31]);
    assert_eq!(cpus(select(&adjacent_smt(32), 3, |_| true)), [58, 60, 62]);
}

#[test]
fn never_root_core_and_at_most_half_the_cores() {
    // 4 CPUs on 2 cores (run-smttest.sh's shape): one, on the other core.
    assert_eq!(cpus(select(&adjacent_smt(2), 4, |_| true)), [2]);
    assert_eq!(cpus(select(&split_smt(2), 4, |_| true)), [1]);
    assert_eq!(cpus(select(&flat(4), 4, |_| true)), [2, 3]);
    assert_eq!(select(&flat(1), 1, |_| true), 0);
    // A CPU whose core is CPU 0's is never one, even listed as a core's
    // first thread by an odd topology.
    assert_eq!(cpus(select(&[0, 0, 0, 3, 4, 5], 1, |_| true)), [5]);
    assert_eq!(select(&flat(128), 100, |_| true).count_ones() as usize, MAX_SERVICE_CPUS);
}

#[test]
fn ineligible_cpus_are_skipped() {
    // CPUs whose APIC ID an MSI cannot name are passed over, not counted.
    assert_eq!(cpus(select(&flat(16), 2, |c| c < 14)), [12, 13]);
    assert_eq!(select(&flat(16), 2, |_| false), 0);
}

#[test]
fn round_robin_over_the_selection() {
    let mask = select(&flat(64), auto_count(64), |_| true);
    assert_eq!(cpus(mask), [60, 61, 62, 63]);
    let s = ServiceCpus::new(mask, |c| 100 + c as u32);
    assert_eq!((s.count(), s.mask()), (4, mask));
    let got: Vec<_> = (0..6).map(|_| s.assign().unwrap()).collect();
    let at = |core: usize| Placement { core, dest: 100 + core as u32 };
    assert_eq!(got, [at(63), at(62), at(61), at(60), at(63), at(62)]);
    let none = ServiceCpus::new(0, |_| 0);
    assert_eq!((none.count(), none.mask(), none.assign()), (0, 0, None));
}

#[test]
fn the_broadcast_apic_id_is_never_a_service_cpu() {
    // 0xff in an 8-bit MSI destination reaches every CPU.
    assert!(service::MAX_MSI_APIC < 0xff);
}
