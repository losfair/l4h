// Run with tests/run-acstest.sh; no hardware is needed.
#[path = "../boot/l4h-mkshim/src/split.rs"]
mod split;

use split::{Ask, MAX_CPUS, Nodes, Refusal, UNLISTED, core_of, counts, smt_shift, split_core};

/// `left` CPUs, each a core of its own (no SMT).
fn split(asks: &[Ask], left: usize) -> Result<Vec<usize>, Refusal> {
    cores(asks, &vec![1; left])
}

/// Cores of these many threads each.
fn cores(asks: &[Ask], threads: &[usize]) -> Result<Vec<usize>, Refusal> {
    let mut out = vec![usize::MAX; asks.len()];
    counts(asks, threads, &mut out).map(|()| out)
}

#[test]
fn max_cpus_is_the_kernels() {
    // KernelMaxNumNodes in kernel/configs/l4h-x86_64.cmake: a partition
    // of more CPUs than its kernel starts loses the others.
    let cmake = include_str!("../kernel/configs/l4h-x86_64.cmake");
    assert!(cmake.contains(&format!("set(KernelMaxNumNodes \"{MAX_CPUS}\"")), "KernelMaxNumNodes is not {MAX_CPUS}");
}

#[test]
fn even_shares_spread_what_is_left_over() {
    use Ask::*;
    assert_eq!(split(&[Default, Default], 8), Ok(vec![4, 4]));
    // Partition 0 first, one more each until nothing is left over.
    assert_eq!(split(&[Default, Default, Default], 11), Ok(vec![4, 4, 3]));
    // Without a share for partition 0, the remainder is not lost.
    assert_eq!(split(&[Listed(4), Default, Default], 5), Ok(vec![0, 3, 2]));
    assert_eq!(split(&[Default, Count(2), Default], 9), Ok(vec![4, 2, 3]));
    assert_eq!(split(&[Count(2), Listed(3)], 7), Ok(vec![2, 0]));
}

#[test]
fn counts_beyond_what_is_left_are_refused() {
    assert_eq!(split(&[Ask::Count(4), Ask::Count(5)], 8), Err(Refusal::Short { asked: 9, left: 8 }));
}

#[test]
fn a_partition_has_at_most_max_cpus() {
    use Ask::*;
    assert_eq!(split(&[Listed(MAX_CPUS), Count(MAX_CPUS)], MAX_CPUS), Ok(vec![0, MAX_CPUS]));
    assert_eq!(split(&[Default, Default], 2 * MAX_CPUS), Ok(vec![MAX_CPUS, MAX_CPUS]));
    for (asks, left, part) in [
        (vec![Listed(MAX_CPUS + 1), Default], 4, 0),
        (vec![Default, Count(MAX_CPUS + 1)], 100, 1),
        // An even share too: 129 over two is 65 and 64.
        (vec![Default, Default], 2 * MAX_CPUS + 1, 0),
        (vec![Default], 256, 0),
        (vec![Listed(8), Default, Listed(8)], 96, 1),
    ] {
        match split(&asks, left) {
            Err(Refusal::TooMany { part: p, cpus, .. }) => assert!(p == part && cpus > MAX_CPUS, "{asks:?}: p{p} {cpus}"),
            r => panic!("{asks:?} over {left}: {r:?}"),
        }
    }
}

#[test]
fn refusals_name_the_partition_and_counts() {
    let r = split(&[Ask::Default, Ask::Listed(96)], 10).unwrap_err().to_string();
    assert_eq!(r, "p1.cpus: 96 CPUs, but its kernel starts at most 64 (KernelMaxNumNodes)");
    let r = split(&[Ask::Default], 128).unwrap_err().to_string();
    assert!(r.starts_with("partition 0 would get 128 CPUs as its even share"), "{r}");
    assert!(r.contains("p0.cpus"), "{r}");
}

#[test]
fn node_lists() {
    let n = Nodes::parse("0").unwrap();
    assert!(n.contains(0) && !n.contains(1));
    let n = Nodes::parse(" 1, 3 ,2").unwrap();
    assert!(n.contains(1) && n.contains(2) && n.contains(3) && !n.contains(0));
    for bad in ["", "1,", "1,,2", "a", "1,1", "-1", "0-3"] {
        assert_eq!(Nodes::parse(bad), None, "{bad:?}");
    }
    let many: Vec<String> = (0..split::MAX_NODES as u32 + 1).map(|n| n.to_string()).collect();
    assert!(Nodes::parse(&many[..split::MAX_NODES].join(",")).is_some());
    assert_eq!(Nodes::parse(&many.join(",")), None);
}

#[test]
fn shares_and_counts_are_whole_cores() {
    use Ask::*;
    // 16 cores of 2 threads: 8 cores each, never one thread of a core.
    assert_eq!(cores(&[Default, Default], &[2; 16]), Ok(vec![16, 16]));
    assert_eq!(cores(&[Default, Default, Default], &[2; 8]), Ok(vec![6, 6, 4]));
    assert_eq!(cores(&[Default, Count(4)], &[2; 8]), Ok(vec![12, 4]));
    // A count within a core is refused, wherever it starts.
    for asks in [vec![Default, Count(3)], vec![Count(3), Default], vec![Count(5)], vec![Listed(4), Count(1), Default]] {
        match cores(&asks, &[2; 8]) {
            Err(Refusal::PartCore { cpus, threads: 2, .. }) => assert!(cpus % 2 == 1, "{asks:?}"),
            r => panic!("{asks:?}: {r:?}"),
        }
    }
    let r = cores(&[Default, Count(3)], &[2; 8]).unwrap_err().to_string();
    assert!(r.starts_with("p1.cpus = 3: not a whole number of physical cores"), "{r}");
    // Cores of unequal threads (a hybrid CPU): counts end on cores, the
    // shares are the cores they leave, split evenly.
    assert_eq!(cores(&[Default, Count(3)], &[2, 2, 2, 1, 1, 1]), Ok(vec![6, 3]));
    assert_eq!(cores(&[Count(3), Default], &[2, 1, 2, 2]), Ok(vec![3, 4]));
    assert_eq!(cores(&[Default, Count(2), Default], &[2, 2, 1, 1, 1, 1]), Ok(vec![4, 2, 2]));
    assert!(matches!(cores(&[Count(3), Default], &[2, 2, 1, 1]), Err(Refusal::PartCore { part: 0, cpus: 3, threads: 2 })));
}

#[test]
fn no_partition_is_empty() {
    use Ask::*;
    // Two CPUs over three partitions.
    let r = split(&[Default, Default, Default], 2);
    assert_eq!(r, Err(Refusal::Empty { part: 0, ask: Default, cpus: 2, cores: 2, shares: 3 }));
    assert!(r.unwrap_err().to_string().starts_with("partition 0 would get no CPU: 2 CPUs (2 physical cores) are left for 3"));
    // Two threads of one core over two partitions.
    assert!(matches!(cores(&[Default, Default], &[2]), Err(Refusal::Empty { cores: 1, shares: 2, .. })));
    // The counts leave nothing for the shares.
    assert!(matches!(split(&[Default, Count(4)], 4), Err(Refusal::Empty { part: 0, cores: 0, .. })));
    // A count of none, a list that matches none.
    assert_eq!(split(&[Default, Count(0)], 4).unwrap_err().to_string(), "p1.cpus: no CPU");
    assert_eq!(split(&[Listed(0), Default], 4).unwrap_err().to_string(), "p0.cpus: no CPU");
}

#[test]
fn lists_take_whole_cores() {
    // APIC IDs 0-7 with 1 thread bit: cores 0-3.
    let core: Vec<u32> = (0..8).map(|a| core_of(a, 1)).collect();
    assert_eq!(core, [0, 0, 1, 1, 2, 2, 3, 3]);
    assert_eq!(split_core(&core, &[0, 0, 1, 1, UNLISTED, UNLISTED, 1, 1]), None);
    // CPU 3 in p1, its sibling CPU 2 in p0.
    assert_eq!(split_core(&core, &[0, 0, 0, 1, UNLISTED, UNLISTED, 1, 1]), Some((2, 3)));
    // A listed thread whose sibling no list names.
    assert_eq!(split_core(&core, &[UNLISTED, UNLISTED, UNLISTED, UNLISTED, UNLISTED, 1, UNLISTED, UNLISTED]), Some((5, 4)));
    // Package bits stay: 2 sockets of 4-bit core numbers.
    assert_ne!(core_of(0x10, 1), core_of(0x00, 1));
    assert_eq!(core_of(u32::MAX, 32), 0);
}

/// CPUID from a table: unlisted leaves are zero, as past the maximum.
fn cpuid(table: &[(u32, [u32; 4])]) -> impl Fn(u32, u32) -> [u32; 4] + '_ {
    move |leaf, _| table.iter().find(|e| e.0 == leaf).map_or([0; 4], |e| e.1)
}

#[test]
fn smt_width_from_cpuid() {
    const INTEL: [u32; 3] = [0x756e_6547, 0x4965_6e69, 0x6c65_746e];
    const AMD: [u32; 3] = [0x6874_7541, 0x6974_6e65, 0x444d_4163];
    let vendor = |max: u32, v: [u32; 3]| (0, [max, v[0], v[2], v[1]]);
    // Leaf 0B, SMT level (ECX[15:8] = 1), 1 bit of threads.
    assert_eq!(smt_shift(cpuid(&[vendor(0x16, INTEL), (0xb, [1, 2, 0x100, 5])])), Some(1));
    // 1F first; without SMT a width of 0.
    assert_eq!(smt_shift(cpuid(&[vendor(0x1f, INTEL), (0x1f, [2, 4, 0x100, 0]), (0xb, [1, 2, 0x100, 0])])), Some(2));
    assert_eq!(smt_shift(cpuid(&[vendor(0x16, INTEL), (0xb, [0, 1, 0x100, 3])])), Some(0));
    // A leaf past the maximum, or not at the SMT level, says nothing.
    assert_eq!(smt_shift(cpuid(&[vendor(0xa, INTEL), (0xb, [1, 2, 0x100, 0])])), None);
    assert_eq!(smt_shift(cpuid(&[vendor(0x16, INTEL), (0xb, [1, 2, 0x200, 0])])), None);
    // AMD Zen without 0B: 8000_001E's threads per core.
    let zen = |threads: u32| [vendor(0x10, AMD), (0x8000_0000, [0x8000_0020, 0, 0, 0]),
        (0x8000_0001, [0x00a0_0f00, 0, 1 << 22, 0]), (0x8000_001e, [6, (threads - 1) << 8, 0, 0])];
    assert_eq!(smt_shift(cpuid(&zen(2))), Some(1));
    assert_eq!(smt_shift(cpuid(&zen(1))), Some(0));
    // Pre-Zen AMD, or no topology extensions: unknown.
    let mut old = zen(2);
    old[2].1[0] = 0x0060_0f00;
    assert_eq!(smt_shift(cpuid(&old)), None);
    let mut no_topoext = zen(2);
    no_topoext[2].1[2] = 0;
    assert_eq!(smt_shift(cpuid(&no_topoext)), None);
    assert_eq!(smt_shift(cpuid(&[vendor(0x16, INTEL)])), None);
    // A hybrid CPU (07H EDX[15]): its E-cores may have another width than
    // the boot CPU's P-core, whatever 1F says here.
    let hybrid = [vendor(0x20, INTEL), (7, [0, 0, 0, 1 << 15]), (0x1f, [1, 2, 0x100, 0]), (0xb, [1, 2, 0x100, 0])];
    assert_eq!(smt_shift(cpuid(&hybrid)), None);
    let mut uniform = hybrid;
    uniform[1].1[3] = 0;
    assert_eq!(smt_shift(cpuid(&uniform)), Some(1));
}
