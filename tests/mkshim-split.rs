// The CPU split l4h-mkshim and l4hctl mk-check both compile.  Run with
// tests/run-acstest.sh; no hardware is needed.
#[path = "../tools/l4hctl/src/split.rs"]
mod split;

use split::{Apics, Ask, Boot, Cpu, Cpus, MAX_CPUS, MAX_MSI_APIC, Nodes, Refusal, UNLISTED, core_of, counts, smt_shift, split_core};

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
    // Read from KernelMaxNumNodes in kernel/configs/l4h-x86_64.cmake as
    // split.rs compiles: a partition of more CPUs than its kernel starts
    // loses the others.
    let cmake = include_str!("../kernel/configs/l4h-x86_64.cmake");
    assert!(cmake.contains(&format!("\nset(KernelMaxNumNodes \"{MAX_CPUS}\"")), "KernelMaxNumNodes is not {MAX_CPUS}");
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
    let r = split(&[Ask::Default, Ask::Listed(MAX_CPUS + 32)], 10).unwrap_err().to_string();
    assert_eq!(r, format!("p1.cpus: {} CPUs, but its kernel starts at most {MAX_CPUS} (KernelMaxNumNodes)", MAX_CPUS + 32));
    let r = split(&[Ask::Default], 2 * MAX_CPUS).unwrap_err().to_string();
    assert!(r.starts_with(&format!("partition 0 would get {} CPUs as its even share", 2 * MAX_CPUS)), "{r}");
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
fn cpus_lists() {
    assert_eq!(Cpus::parse(" 4 "), Some(Cpus::Count(4)));
    assert_eq!(Cpus::parse("0-15"), Some(Cpus::Range(0, 15)));
    assert_eq!(Cpus::parse("node:0,2"), Some(Cpus::Node(Nodes::parse("0,2").unwrap())));
    assert_eq!(Cpus::parse("apic:0, 2,4"), Some(Cpus::Apic(Apics::parse("0,2,4").unwrap())));
    for bad in ["", "x", "3-1", "node:", "apic:1,1", "node:a", "-1", "1-"] {
        assert_eq!(Cpus::parse(bad), None, "{bad:?}");
    }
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

/// CPUs of these APIC IDs, on these SRAT domains, in this MADT order.
fn madt(cpus: &[(u32, u32)]) -> Vec<Cpu> {
    cpus.iter().map(|&(apic, node)| Cpu { apic, node }).collect()
}

/// The APIC IDs of each partition's CPUs, its first first.
fn apics(asks: &[Cpus], cpus: &[Cpu], smt: u32, boot: Boot, xapic: bool) -> Result<Vec<Vec<u32>>, Refusal> {
    let s = split::split(asks, cpus, smt, boot, xapic)?;
    Ok((0..asks.len()).map(|k| s.cpus(k).map(|i| cpus[i].apic).collect()).collect())
}

fn parse(asks: &[&str]) -> Vec<Cpus> {
    asks.iter().map(|a| if a.is_empty() { Cpus::Default } else { Cpus::parse(a).unwrap() }).collect()
}

#[test]
fn the_boot_cpu_leads_partition_0() {
    // The boot CPU is APIC ID 6: neither the lowest nor the MADT's first.
    // Its core comes first, then the rest by APIC ID, whole cores of 2.
    let cpus = madt(&[(2, 0), (3, 0), (0, 0), (1, 0), (6, 0), (7, 0), (4, 0), (5, 0)]);
    let r = apics(&parse(&["", ""]), &cpus, 1, Boot::Known(4), false).unwrap();
    assert_eq!(r, [vec![6, 0, 1, 7], vec![2, 3, 4, 5]]);
    // A list leaving it out of partition 0 is refused, unless the boot CPU
    // is only assumed (mk-check without Linux's CPU 0).
    let asks = parse(&["apic:0,1", "apic:6,7"]);
    assert_eq!(apics(&asks, &cpus, 1, Boot::Known(4), false), Err(Refusal::BootCpu { apic: 6, part: Some(1) }));
    assert_eq!(apics(&asks, &cpus, 1, Boot::Assumed(0), false), Ok(vec![vec![0, 1], vec![6, 7]]));
    let r = apics(&parse(&["apic:0,1", "2"]), &cpus, 1, Boot::Known(4), false);
    assert_eq!(r.unwrap_err().to_string(), "partition 0 does not have the boot CPU (APIC ID 6), p1 does");
    let r = apics(&parse(&["apic:0,1", "apic:2,3"]), &cpus, 1, Boot::Known(4), false);
    assert_eq!(r.unwrap_err().to_string(), "partition 0 does not have the boot CPU (APIC ID 6)");
}

#[test]
fn nosmt_counts_the_madts_cpus() {
    // Two SRAT domains of 2 * MAX_CPUS enabled CPUs: what Linux has online
    // (half, under nosmt) does not matter, the MADT's count does.
    let n = 2 * MAX_CPUS as u32;
    let cpus: Vec<Cpu> = (0..2 * n).map(|a| Cpu { apic: a, node: a / n }).collect();
    let r = split::split(&parse(&["node:0", "node:1"]), &cpus, 1, Boot::Known(0), false);
    assert_eq!(r.map(|_| ()), Err(Refusal::TooMany { part: 0, cpus: 2 * MAX_CPUS, ask: Ask::Listed(2 * MAX_CPUS) }));
}

#[test]
fn sparse_srat_domains() {
    // Domains 0 and 4: node: lists name domains, not Linux's node numbers.
    let cpus = madt(&[(0, 0), (1, 0), (2, 4), (3, 4)]);
    assert_eq!(apics(&parse(&["node:0", "node:4"]), &cpus, 0, Boot::Known(0), false), Ok(vec![vec![0, 1], vec![2, 3]]));
    let r = split::split(&parse(&["node:0", "node:1"]), &cpus, 0, Boot::Known(0), false);
    assert_eq!(r.map(|_| ()), Err(Refusal::Empty { part: 1, ask: Ask::Listed(0), cpus: 0, cores: 0, shares: 0 }));
}

#[test]
fn lists_overlap_or_split_cores() {
    let cpus = madt(&(0..8).map(|a| (a, a / 4)).collect::<Vec<_>>());
    let r = split::split(&parse(&["node:0", "0-4"]), &cpus, 0, Boot::Known(0), false);
    assert_eq!(r.unwrap_err().to_string(), "CPU 0 (APIC ID 0) is in p0 and p1");
    let r = split::split(&parse(&["0-2", "3-7"]), &cpus, 1, Boot::Known(0), false);
    assert_eq!(r.unwrap_err().to_string(),
        "CPU 2 (APIC ID 2) and its SMT sibling CPU 3 (APIC ID 3) are in p0 and p1: list whole physical cores");
    // CPUs no list, count or share takes stay out of every partition.
    assert_eq!(apics(&parse(&["0-1", "2-3"]), &cpus, 1, Boot::Known(0), false), Ok(vec![vec![0, 1], vec![2, 3]]));
}

#[test]
fn apic_ids_the_kernels_start_and_msis_reach() {
    // p1: APIC IDs 250-253 and 300-303.
    let cpus = madt(&[(0, 0), (1, 0), (250, 1), (251, 1), (252, 1), (253, 1), (300, 1), (301, 1)]);
    let asks = parse(&["", "node:1"]);
    // The x2APIC kernel starts them all, and p1's first takes its MSIs.
    assert_eq!(apics(&asks, &cpus, 0, Boot::Known(0), false).unwrap()[1], [250, 251, 252, 253, 300, 301]);
    // An xAPIC kernel would not start 300.
    assert_eq!(apics(&asks, &cpus, 0, Boot::Known(0), true), Err(Refusal::Xapic { part: 1, cpu: 6, apic: 300 }));
    // The shim decides by its kernels' L4H_LAPIC_MODE as mk-check does by
    // --xapic: the same split, the same refusal, the boot CPU known or
    // assumed (mk-check without a known one).
    for (mode, xapic) in [(None, false), (Some("X2APIC"), false), (Some("XAPIC"), true)] {
        assert_eq!(split::xapic_mode(mode), xapic);
        let shim = apics(&asks, &cpus, 0, Boot::Known(0), split::xapic_mode(mode));
        assert_eq!(shim, apics(&asks, &cpus, 0, Boot::Assumed(0), xapic), "{mode:?}");
        assert_eq!(shim.is_err(), xapic, "{mode:?}");
    }
    // A first CPU past MAX_MSI_APIC, in any partition, the boot CPU's too.
    let cpus = madt(&[(0, 0), (1, 0), (255, 1), (256, 1)]);
    assert_eq!(apics(&asks, &cpus, 0, Boot::Known(0), false), Err(Refusal::MsiApic { part: 1, apic: 255 }));
    let cpus = madt(&[(300, 0), (1, 0), (2, 1), (3, 1)]);
    assert_eq!(apics(&asks, &cpus, 0, Boot::Known(0), false), Err(Refusal::MsiApic { part: 0, apic: 300 }));
    assert_eq!(MAX_MSI_APIC, 254);
}
