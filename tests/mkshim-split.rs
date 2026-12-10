// Run with tests/run-acstest.sh; no hardware is needed.
#[path = "../boot/l4h-mkshim/src/split.rs"]
mod split;

use split::{Ask, MAX_CPUS, Nodes, Refusal, counts};

fn split(asks: &[Ask], left: usize) -> Result<Vec<usize>, Refusal> {
    let mut out = vec![usize::MAX; asks.len()];
    counts(asks, left, &mut out).map(|()| out)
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
