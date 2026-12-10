//! How many CPUs each partition gets (assign_cpus), in whole physical
//! cores, and the node lists of `pN.cpus = node:...`.  No hardware access:
//! tests/mkshim-split.rs runs it on the host.  l4hctl's mkcheck.rs applies
//! the same rules from Linux (a copy: l4hctl is BSD-licensed).

use core::fmt;

/// The most CPUs one partition's kernel starts: seL4 x86_64 is built with
/// `KernelMaxNumNodes=64` (kernel/configs/l4h-x86_64.cmake) and brings up
/// only that many of its MADT's CPUs.  A partition given more would leave
/// the rest halted, in no partition, so the shim refuses it instead.  Keep
/// in step with that setting and with l4hctl's mkcheck.rs.
pub const MAX_CPUS: usize = 64;

/// The most NUMA nodes one `node:` list names: also the installer's and
/// mk-check's limit of nodes per partition.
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

/// The SMT width of the CPU this runs on: how many low bits of an APIC ID
/// number the threads of one physical core.  Read as root reads it
/// (host/l4h-task/src/topology.rs): CPUID leaf 1F, else 0B, at the SMT
/// level (EAX[4:0]); else, on AMD Zen and later, 8000_001E's threads per
/// core.  None if CPUID does not say, or on a hybrid CPU (CPUID 07H
/// EDX[15]), whose other kind of core may have another SMT width than the
/// one this runs on: which CPUs are siblings is then unknown.
/// `cpuid(leaf, subleaf)` is [EAX, EBX, ECX, EDX].
pub fn smt_shift(cpuid: impl Fn(u32, u32) -> [u32; 4]) -> Option<u32> {
    let vendor = cpuid(0, 0);
    if vendor[0] >= 7 && cpuid(7, 0)[3] & 1 << 15 != 0 {
        return None;
    }
    for leaf in [0x1f, 0x0b] {
        if vendor[0] >= leaf {
            let [eax, ebx, ecx, _] = cpuid(leaf, 0);
            if ebx & 0xffff != 0 && (ecx >> 8) & 0xff == 1 {
                return Some(eax & 0x1f);
            }
        }
    }
    if (vendor[1], vendor[3], vendor[2]) == (0x6874_7541, 0x6974_6e65, 0x444d_4163) && cpuid(0x8000_0000, 0)[0] >= 0x8000_001e {
        let features = cpuid(0x8000_0001, 0);
        let family = ((features[0] >> 8) & 0xf) + ((features[0] >> 20) & 0xff);
        if family >= 0x17 && features[2] & (1 << 22) != 0 {
            let threads = ((cpuid(0x8000_001e, 0)[1] >> 8) & 0xff) + 1;
            return Some(threads.next_power_of_two().trailing_zeros());
        }
    }
    None
}

/// The physical core of APIC ID `apic`: the ID without its thread bits.
/// The package bits stay, so equal core numbers in two sockets differ.
pub fn core_of(apic: u32, shift: u32) -> u32 {
    apic.checked_shr(shift).unwrap_or(0)
}

/// `owner` of a CPU no list names.
pub const UNLISTED: u8 = u8::MAX;

/// Two CPUs of one core, `(i, j)`: the first listed for partition
/// `owner[i]`, the second not (another partition's, or UNLISTED); `cores[i]`
/// is CPU i's core.  A list must take whole cores: each partition's root
/// learns its topology from CPUID on its own CPUs only, so one holding a
/// single thread of a core would take it for a whole core and promise its
/// guests a core no other partition runs on.
pub fn split_core(cores: &[u32], owner: &[u8]) -> Option<(usize, usize)> {
    (0..cores.len()).filter(|&i| owner[i] != UNLISTED).find_map(|i| {
        (0..cores.len()).find(|&j| cores[j] == cores[i] && owner[j] != owner[i]).map(|j| (i, j))
    })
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
    /// `pN.cpus = cpus` ends within a core (of `threads` threads), whose
    /// other threads would be another partition's.
    PartCore { part: usize, cpus: usize, threads: usize },
    /// Partition `part` would have no CPU: its list or count names none,
    /// or (Default) `cores` cores of `cpus` CPUs are left for `shares`
    /// partitions without `pN.cpus`.
    Empty { part: usize, ask: Ask, cpus: usize, cores: usize, shares: usize },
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
            Refusal::PartCore { part, cpus, threads } => write!(f,
                "p{}.cpus = {}: not a whole number of physical cores (its last has {} threads), so another partition \
                 would run on that core's siblings", part, cpus, threads),
            Refusal::Empty { part, ask: Ask::Default, cpus, cores, shares } => write!(f,
                "partition {} would get no CPU: {} CPUs ({} physical cores) are left for {} partition(s) without pN.cpus",
                part, cpus, cores, shares),
            Refusal::Empty { part, .. } => write!(f, "p{}.cpus: no CPU", part),
        }
    }
}

/// Lay the counts and `d` cores of even shares out over `cores` in
/// partition order, into `out` (the CPUs each takes); returns the cores
/// used.
fn lay(asks: &[Ask], cores: &[usize], d: usize, out: &mut [usize]) -> Result<usize, Refusal> {
    let defaults = asks.iter().filter(|&&a| a == Ask::Default).count();
    let (share, mut extra) = (d.checked_div(defaults).unwrap_or(0), d.checked_rem(defaults).unwrap_or(0));
    let short = || Refusal::Short {
        asked: asks.iter().map(|a| if let Ask::Count(c) = *a { c } else { 0 }).sum(),
        left: cores.iter().sum(),
    };
    let mut next = 0;
    for (k, &ask) in asks.iter().enumerate() {
        out[k] = match ask {
            Ask::Listed(_) => 0,
            Ask::Count(c) => {
                let mut got = 0;
                while got < c {
                    got += *cores.get(next).ok_or_else(short)?;
                    next += 1;
                }
                if got != c {
                    return Err(Refusal::PartCore { part: k, cpus: c, threads: cores[next - 1] });
                }
                c
            }
            Ask::Default => {
                let take = share + (extra > 0) as usize;
                extra = extra.saturating_sub(1);
                let taken = cores.get(next..next + take).ok_or_else(short)?;
                next += take;
                taken.iter().sum()
            }
        };
    }
    Ok(next)
}

/// How many of the CPUs no list names each partition takes, into `out`
/// (0 for a listed one), in whole physical cores: `cores` holds the
/// threads of each core left, in the order they are handed out (the boot
/// CPU's core, then by APIC ID).  In partition order, a count takes cores
/// until it has its CPUs and must not end within one; a partition without
/// `pN.cpus` takes an even share of the cores, the first such partitions
/// one core more each until none is left over.  Refuses a partition of no
/// CPU, or of more than MAX_CPUS CPUs, listed, counted or shared, rather
/// than lose the CPUs its kernel would not start.
pub fn counts(asks: &[Ask], cores: &[usize], out: &mut [usize]) -> Result<(), Refusal> {
    let left: usize = cores.iter().sum();
    let counted: usize = asks.iter().map(|a| if let Ask::Count(c) = *a { c } else { 0 }).sum();
    if counted > left {
        return Err(Refusal::Short { asked: counted, left });
    }
    if let Some((part, &ask)) = asks.iter().enumerate().find(|&(_, &a)| matches!(a, Ask::Count(0) | Ask::Listed(0))) {
        return Err(Refusal::Empty { part, ask, cpus: 0, cores: 0, shares: 0 });
    }
    let shares = asks.iter().filter(|&&a| a == Ask::Default).count();
    if shares == 0 {
        lay(asks, cores, 0, out)?;
    } else {
        // The shares are the cores the counts leave, and where a count's
        // cores start depends on the shares before it: with cores of
        // unequal threads (a hybrid CPU, threads the firmware disabled),
        // try each total of shares, the largest first, for one that hands
        // out every core.  With equal cores just one total can.
        let Some(d) = (shares..=cores.len()).rev().find(|&d| lay(asks, cores, d, out) == Ok(cores.len())) else {
            // The counts alone (no shares) say why: past a core's end, or
            // leaving fewer cores than partitions to share them.
            let used = lay(asks, cores, 0, out)?;
            let part = asks.iter().position(|&a| a == Ask::Default).unwrap_or(0);
            return Err(Refusal::Empty { part, ask: Ask::Default, cpus: left - counted, cores: cores.len() - used, shares });
        };
        lay(asks, cores, d, out)?;
    }
    for (k, &ask) in asks.iter().enumerate() {
        let cpus = if let Ask::Listed(c) = ask { c } else { out[k] };
        if cpus > MAX_CPUS {
            return Err(Refusal::TooMany { part: k, cpus, ask });
        }
    }
    Ok(())
}
