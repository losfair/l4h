// SPDX-License-Identifier: BSD-2-Clause

//! The multikernel CPU split (DESIGN.md §11.4): which CPUs each partition
//! of l4h-mk.conf gets, in whole physical cores, and which CPU leads each.
//! The one copy of these rules: `l4hctl mk-check` (mkcheck.rs) applies
//! them to the machine as native Linux shows it, and l4h-mkshim includes
//! this file (`#[path]`) to apply them at boot, so that the split mk-check
//! accepts is the split the shim makes.  Hence only `core`, no allocation
//! and no hardware access (callers pass CPUID and the MADT in), and the
//! license of l4hctl (BSD-2-Clause): the GPL shim may include it, while
//! nothing of the shim's may flow back into l4hctl.  tests/mkshim-split.rs
//! runs it on the host.

use core::fmt;

/// The most CPUs one partition's kernel starts: seL4 x86_64 brings up only
/// `KernelMaxNumNodes` of its MADT's CPUs.  A partition given more would
/// leave the rest halted, in no partition, so the split is refused
/// instead.  Read from the kernels' configuration as this compiles, so
/// that it cannot drift from the kernels built with it.
pub const MAX_CPUS: usize = kernel_max_nodes(include_bytes!("../../../kernel/configs/l4h-x86_64.cmake"));

/// The value of the line `set(KernelMaxNumNodes "N" ...)`; fails the build
/// without one.
const fn kernel_max_nodes(cmake: &[u8]) -> usize {
    let key = b"set(KernelMaxNumNodes \"";
    let mut i = 0;
    while i + key.len() <= cmake.len() {
        let mut j = 0;
        while j < key.len() && cmake[i + j] == key[j] {
            j += 1;
        }
        if j == key.len() && (i == 0 || cmake[i - 1] == b'\n') {
            let (mut n, mut k) = (0, i + j);
            while k < cmake.len() && cmake[k].is_ascii_digit() {
                n = n * 10 + (cmake[k] - b'0') as usize;
                k += 1;
            }
            assert!(k > i + j && k < cmake.len() && cmake[k] == b'"', "KernelMaxNumNodes is not a number");
            return n;
        }
        i += 1;
    }
    panic!("kernel/configs/l4h-x86_64.cmake does not set KernelMaxNumNodes")
}

/// Partitions of one machine (l4h-partition's MAX_PARTITIONS).
pub const MAX_PARTITIONS: usize = 8;
/// The most NUMA nodes one `node:` list names: also the installer's limit
/// of nodes per partition.
pub const MAX_NODES: usize = 32;
/// The most APIC IDs one `apic:` list names.
pub const MAX_APICS: usize = 256;
/// The most enabled CPUs of a MADT the split takes (the shim's table).
pub const MAX_MADT: usize = 1024;

/// The highest APIC ID a device interrupt reaches: an MSI's destination,
/// and a VT-d or AMD-Vi remapping entry as root writes it, has 8 bits, and
/// 0xff is the xAPIC broadcast.  Each partition's first CPU takes its
/// device interrupts (root's service CPUs are chosen within this too).
pub const MAX_MSI_APIC: u32 = 254;

/// The highest APIC ID a kernel in xAPIC mode starts (the xapic-nopcid and
/// skim-xapic-nopcid variants): its INIT and STARTUP IPIs carry the 8-bit
/// xAPIC destination, so a CPU of a larger ID (listed in the MADT's x2APIC
/// entries) cannot be started.  The x2APIC kernel (generic) starts any.
pub const MAX_XAPIC_APIC: u32 = 254;

/// Whether kernels built with this seL4 `KernelLAPICMode`
/// (tools/build-kernel.sh's L4H_LAPIC_MODE; unset is X2APIC) run in xAPIC
/// mode: the shim is built with its slot kernels' mode, and mk-check is
/// told it (`--xapic`) by the installer, from the variant.
// l4h-mkshim's (l4hctl takes --xapic).
#[allow(dead_code)]
pub fn xapic_mode(lapic_mode: Option<&str>) -> bool {
    matches!(lapic_mode, Some("XAPIC"))
}

/// One enabled CPU of the MADT, in MADT order.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Cpu {
    pub apic: u32,
    /// Its SRAT proximity domain (0 without SRAT): what `node:` names.
    pub node: u32,
}

/// A `node:` or `apic:` list: at most N numbers, each once.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct List<const N: usize> {
    list: [u32; N],
    len: usize,
}

/// `node:0` or `node:0,2,3`: the CPUs of these SRAT proximity domains.
pub type Nodes = List<MAX_NODES>;
/// `apic:0,2,4`: the CPUs of these APIC IDs.
pub type Apics = List<MAX_APICS>;

impl<const N: usize> List<N> {
    /// What follows `node:` or `apic:`.
    pub fn parse(s: &str) -> Option<Self> {
        let mut l = List { list: [0; N], len: 0 };
        for v in s.split(',') {
            let v = v.trim().parse::<u32>().ok()?;
            if l.contains(v) || l.len == N {
                return None;
            }
            l.list[l.len] = v;
            l.len += 1;
        }
        Some(l)
    }

    pub fn contains(&self, v: u32) -> bool {
        self.list[..self.len].contains(&v)
    }
}

/// A partition's `pN.cpus`.  The `apic:` list is held inline, as the shim
/// has no allocator to box it in.
#[derive(Clone, Copy, PartialEq, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Cpus {
    /// None: an even share of what the lists and counts leave.
    Default,
    /// `4`: that many of what the lists leave.
    Count(usize),
    /// `0-15`: CPUs by their place in the MADT, first to last.
    Range(usize, usize),
    Node(Nodes),
    Apic(Apics),
}

impl Cpus {
    /// The value of `pN.cpus`.
    pub fn parse(s: &str) -> Option<Cpus> {
        let s = s.trim();
        Some(if let Some(l) = s.strip_prefix("node:") {
            Cpus::Node(Nodes::parse(l)?)
        } else if let Some(l) = s.strip_prefix("apic:") {
            Cpus::Apic(Apics::parse(l)?)
        } else if let Some((a, b)) = s.split_once('-') {
            let (a, b) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
            if a > b {
                return None;
            }
            Cpus::Range(a, b)
        } else {
            Cpus::Count(s.parse().ok()?)
        })
    }

    /// Whether this list names CPU `i` of the MADT.
    fn names(&self, i: usize, cpu: &Cpu) -> bool {
        match *self {
            Cpus::Default | Cpus::Count(_) => false,
            Cpus::Range(a, b) => (a..=b).contains(&i),
            Cpus::Node(ref l) => l.contains(cpu.node),
            Cpus::Apic(ref l) => l.contains(cpu.apic),
        }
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

/// The CPU that booted the machine, by its place in the MADT.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Boot {
    /// The CPU the shim runs on, or Linux's CPU 0: partition 0 must have
    /// it, and it leads partition 0.
    Known(usize),
    /// A guess, where Linux does not show its CPU 0: the shares are laid
    /// out as if it were the boot CPU, but nothing is refused for where it
    /// lands; the shim checks with the real one at boot.
    Assumed(usize),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Refusal {
    /// More enabled CPUs than the shim's table holds.
    Madt { cpus: usize },
    /// CPU `cpu` is in the lists of partitions `a` and `b`.
    Overlap { cpu: usize, apic: u32, a: usize, b: usize },
    /// CPU `cpu`, listed for `part`, has an SMT sibling `sibling` in
    /// partition `other` (None: in no list).
    SplitCore { cpu: usize, apic: u32, part: usize, sibling: usize, sibling_apic: u32, other: Option<usize> },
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
    /// The boot CPU is not partition 0's but `part`'s (None: no one's).
    BootCpu { apic: u32, part: Option<usize> },
    /// Partition `part`'s first CPU, which takes its device interrupts,
    /// has an APIC ID above MAX_MSI_APIC.
    MsiApic { part: usize, apic: u32 },
    /// CPU `cpu` of partition `part` has an APIC ID above MAX_XAPIC_APIC,
    /// which an xAPIC kernel does not start.
    Xapic { part: usize, cpu: usize, apic: u32 },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Refusal::Madt { cpus } => write!(f, "{} enabled CPUs in the MADT, the shim takes at most {}", cpus, MAX_MADT),
            Refusal::Overlap { cpu, apic, a, b } => write!(f, "CPU {} (APIC ID {}) is in p{} and p{}", cpu, apic, a, b),
            Refusal::SplitCore { cpu, apic, part, sibling, sibling_apic, other: None } => write!(f,
                "CPU {} (APIC ID {}) is in p{}, but its SMT sibling CPU {} (APIC ID {}) is not: list whole physical cores",
                cpu, apic, part, sibling, sibling_apic),
            Refusal::SplitCore { cpu, apic, part, sibling, sibling_apic, other: Some(other) } => write!(f,
                "CPU {} (APIC ID {}) and its SMT sibling CPU {} (APIC ID {}) are in p{} and p{}: list whole physical cores",
                cpu, apic, sibling, sibling_apic, part, other),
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
            Refusal::BootCpu { apic, part: None } => write!(f, "partition 0 does not have the boot CPU (APIC ID {})", apic),
            Refusal::BootCpu { apic, part: Some(part) } => write!(f,
                "partition 0 does not have the boot CPU (APIC ID {}), p{} does", apic, part),
            Refusal::MsiApic { part, apic } => write!(f,
                "partition {}: its first CPU has APIC ID {}, but device interrupts reach APIC IDs up to {} only",
                part, apic, MAX_MSI_APIC),
            Refusal::Xapic { part, cpu, apic } => write!(f,
                "p{}: CPU {} has APIC ID {}, which an xAPIC kernel does not start (up to {} only): use the generic variant",
                part, cpu, apic, MAX_XAPIC_APIC),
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

/// Each CPU's partition, as `split` makes it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Split {
    owner: [u8; MAX_MADT],
    first: [usize; MAX_PARTITIONS],
    cpus: usize,
}

impl Split {
    /// Partition `part`'s CPUs, by their place in the MADT: its first CPU
    /// (the boot CPU in partition 0, the lowest APIC ID in the others),
    /// then the rest in MADT order.
    pub fn cpus(&self, part: usize) -> impl Iterator<Item = usize> + '_ {
        let first = self.first[part];
        core::iter::once(first).chain((0..self.cpus).filter(move |&i| i != first && self.owner[i] as usize == part))
    }
}

/// Split the enabled CPUs of the MADT (`cpus`, in MADT order) among the
/// partitions `parts` asks for, in whole physical cores of `smt` thread
/// bits (core_of).  The lists take their CPUs first and must take whole
/// cores (split_core); counts and even shares take what is left, the boot
/// CPU's core first, then in APIC ID order, which keeps each core's
/// threads together (counts).  CPUs that no list, count or share takes
/// stay halted.  Partition 0 must have the boot CPU, which leads it; the
/// lowest APIC ID leads each other partition.  `xapic`: the partitions'
/// kernels run their local APICs in xAPIC mode, and must not be given a
/// CPU they cannot start.
pub fn split(parts: &[Cpus], cpus: &[Cpu], smt: u32, boot: Boot, xapic: bool) -> Result<Split, Refusal> {
    if cpus.len() > MAX_MADT {
        return Err(Refusal::Madt { cpus: cpus.len() });
    }
    let n = parts.len();
    let mut owner = [UNLISTED; MAX_MADT];
    let mut asks = [Ask::Default; MAX_PARTITIONS];
    for (k, p) in parts.iter().enumerate() {
        let mut listed = 0;
        for (i, c) in cpus.iter().enumerate().filter(|&(i, c)| p.names(i, c)) {
            if owner[i] != UNLISTED {
                return Err(Refusal::Overlap { cpu: i, apic: c.apic, a: owner[i] as usize, b: k });
            }
            owner[i] = k as u8;
            listed += 1;
        }
        asks[k] = match *p {
            Cpus::Default => Ask::Default,
            Cpus::Count(c) => Ask::Count(c),
            _ => Ask::Listed(listed),
        };
    }
    let mut core = [0; MAX_MADT];
    for (i, c) in cpus.iter().enumerate() {
        core[i] = core_of(c.apic, smt);
    }
    let (core, owner_of) = (&core[..cpus.len()], |o: u8| (o != UNLISTED).then_some(o as usize));
    if let Some((i, j)) = split_core(core, &owner[..cpus.len()]) {
        return Err(Refusal::SplitCore {
            cpu: i, apic: cpus[i].apic, part: owner[i] as usize, sibling: j, sibling_apic: cpus[j].apic, other: owner_of(owner[j]),
        });
    }
    let (Boot::Known(bsp) | Boot::Assumed(bsp)) = boot;
    let mut order = [0; MAX_MADT];
    let mut left = 0;
    for i in (0..cpus.len()).filter(|&i| owner[i] == UNLISTED) {
        order[left] = i;
        left += 1;
    }
    let order = &mut order[..left];
    order.sort_unstable_by_key(|&i| (core[i] != core[bsp], cpus[i].apic));
    let (mut threads, mut cores) = ([0; MAX_MADT], 0);
    for (x, &i) in order.iter().enumerate() {
        if x == 0 || core[order[x - 1]] != core[i] {
            cores += 1;
        }
        threads[cores - 1] += 1;
    }
    let mut taken = [0; MAX_PARTITIONS];
    counts(&asks[..n], &threads[..cores], &mut taken[..n])?;
    // Partition 0 first, so that it gets the boot CPU if it is left.
    for (&i, k) in order.iter().zip((0..n).flat_map(|k| core::iter::repeat_n(k, taken[k]))) {
        owner[i] = k as u8;
    }
    if let Boot::Known(bsp) = boot && owner[bsp] != 0 {
        return Err(Refusal::BootCpu { apic: cpus[bsp].apic, part: owner_of(owner[bsp]) });
    }
    let mut first = [0; MAX_PARTITIONS];
    for k in 0..n {
        let mut mine = (0..cpus.len()).filter(|&i| owner[i] as usize == k);
        // counts gives every partition a CPU.
        first[k] = if k == 0 && owner[bsp] == 0 { bsp } else { mine.clone().min_by_key(|&i| cpus[i].apic).unwrap() };
        // Partition 0's first CPU is a guess with an assumed boot CPU.
        if cpus[first[k]].apic > MAX_MSI_APIC && !(k == 0 && matches!(boot, Boot::Assumed(_))) {
            return Err(Refusal::MsiApic { part: k, apic: cpus[first[k]].apic });
        }
        if let Some(i) = mine.find(|&i| xapic && cpus[i].apic > MAX_XAPIC_APIC) {
            return Err(Refusal::Xapic { part: k, cpu: i, apic: cpus[i].apic });
        }
    }
    Ok(Split { owner, first, cpus: cpus.len() })
}
