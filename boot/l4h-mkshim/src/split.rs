//! How many CPUs each partition gets (assign_cpus), and the node lists of
//! `pN.cpus = node:...`.  No hardware access: tests/mkshim-split.rs runs it
//! on the host.

use core::fmt;

/// The most CPUs one partition's kernel starts: seL4 x86_64 is built with
/// `KernelMaxNumNodes=64` (kernel/configs/l4h-x86_64.cmake) and brings up
/// only that many of its MADT's CPUs.  A partition given more would leave
/// the rest halted, in no partition, so the shim refuses it instead.  Keep
/// in step with that setting and with l4hctl's mkcheck.rs.
pub const MAX_CPUS: usize = 64;

/// The most NUMA nodes one `node:` list names.
pub const MAX_NODES: usize = 32;

/// `node:0` or `node:0,2,3`: the CPUs of these SRAT proximity domains.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Nodes {
    list: [u32; MAX_NODES],
    len: usize,
}

impl Nodes {
    /// What follows `node:`; each node once.
    pub fn parse(s: &str) -> Option<Nodes> {
        let mut n = Nodes { list: [0; MAX_NODES], len: 0 };
        for v in s.split(',') {
            let v = v.trim().parse::<u32>().ok()?;
            if n.contains(v) || n.len == MAX_NODES {
                return None;
            }
            n.list[n.len] = v;
            n.len += 1;
        }
        Some(n)
    }

    pub fn contains(&self, node: u32) -> bool {
        self.list[..self.len].contains(&node)
    }
}

/// A partition's `pN.cpus`, as far as counting goes.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Ask {
    /// No `pN.cpus`: an even share of what the others leave.
    Default,
    /// `pN.cpus = 4`: that many of what the lists leave.
    Count(usize),
    /// A range, node or APIC list, matching this many CPUs.
    Listed(usize),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Refusal {
    /// The counts add up to more CPUs than the lists leave.
    Short { asked: usize, left: usize },
    /// Partition `part` would have `cpus` CPUs, more than its kernel starts.
    TooMany { part: usize, cpus: usize, ask: Ask },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Refusal::Short { asked, left } => write!(f, "{} CPUs asked for, {} left", asked, left),
            Refusal::TooMany { part, cpus, ask: Ask::Default } => write!(f,
                "partition {} would get {} CPUs as its even share, but its kernel starts at most {} (KernelMaxNumNodes): \
                 use more partitions or set p{}.cpus", part, cpus, MAX_CPUS, part),
            Refusal::TooMany { part, cpus, .. } => write!(f,
                "p{}.cpus: {} CPUs, but its kernel starts at most {} (KernelMaxNumNodes)", part, cpus, MAX_CPUS),
        }
    }
}

/// How many of the `left` CPUs no list names each partition takes, into
/// `out` (0 for a listed one): its count, or, without `pN.cpus`, an even
/// share, the first such partitions one more each until none is left over.
/// Refuses a partition of more than MAX_CPUS CPUs, listed, counted or
/// shared, rather than lose the CPUs its kernel would not start.
pub fn counts(asks: &[Ask], left: usize, out: &mut [usize]) -> Result<(), Refusal> {
    let counted: usize = asks.iter().map(|a| if let Ask::Count(c) = *a { c } else { 0 }).sum();
    if counted > left {
        return Err(Refusal::Short { asked: counted, left });
    }
    let defaults = asks.iter().filter(|&&a| a == Ask::Default).count();
    let rest = left - counted;
    let (share, mut extra) = (rest.checked_div(defaults).unwrap_or(0), rest.checked_rem(defaults).unwrap_or(0));
    for (k, &ask) in asks.iter().enumerate() {
        let (cpus, take) = match ask {
            Ask::Listed(c) => (c, 0),
            Ask::Count(c) => (c, c),
            Ask::Default => {
                let c = share + (extra > 0) as usize;
                extra = extra.saturating_sub(1);
                (c, c)
            }
        };
        if cpus > MAX_CPUS {
            return Err(Refusal::TooMany { part: k, cpus, ask });
        }
        out[k] = take;
    }
    Ok(())
}
