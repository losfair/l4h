//! `l4hctl mk-check [l4h-mk.conf]`: check a multikernel split against this
//! machine before rebooting into it (DESIGN.md §11.4), from native Linux:
//! the same rules as l4h-mkshim's (boot/l4h-mkshim/src/main.rs), over the
//! ACPI tables and PCI functions Linux shows.  The shim checks again at
//! boot, with the firmware's memory map.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use l4hctl::{Error, Result};

const MAX_PARTITIONS: usize = 8;
/// The most CPUs one partition's kernel starts: seL4 x86_64 is built with
/// `KernelMaxNumNodes=64` (kernel/configs/l4h-x86_64.cmake), and the shim
/// refuses a partition of more (boot/l4h-mkshim/src/split.rs) rather than
/// leave the rest halted.
const MAX_CPUS: usize = 64;
/// The most NUMA nodes a `node:` list names (split::MAX_NODES).
const MAX_NODES: usize = 32;

#[derive(Clone, Default)]
struct Part {
    cpus: Option<String>,
    mem: Option<u64>,
    pci: Vec<u16>,
}

struct Cpu {
    apic: u32,
    node: u32,
}

struct Func {
    bdf: u16,
    vendor: u16,
    device: u16,
    class: u32,
    bridge: bool,
    /// Linux's IOMMU group: the functions that reach each other past the
    /// IOMMU (no ACS between them) or share a requester ID with it.  None
    /// without an IOMMU in Linux.
    group: Option<String>,
}

impl Func {
    fn is_disk(&self) -> bool {
        // Match the shim: GCE's legacy virtio-scsi reports class 0.
        self.class >> 16 == 0x01 || (self.vendor == 0x1af4 && matches!(self.device, 0x1001 | 0x1004 | 0x1042 | 0x1048))
    }
}

fn fail<T>(msg: String) -> Result<T> {
    Err(Error(msg))
}

fn bdf(s: &str) -> Option<u16> {
    let s = s.trim();
    let s = if s.matches(':').count() == 2 { s.split_once(':')?.1 } else { s };
    let (bus, rest) = s.split_once(':')?;
    let (dev, func) = rest.split_once('.')?;
    let (bus, dev, func) = (u16::from_str_radix(bus, 16).ok()?, u16::from_str_radix(dev, 16).ok()?, u16::from_str_radix(func, 16).ok()?);
    (bus < 256 && dev < 32 && func < 8).then_some(bus << 8 | dev << 3 | func)
}

fn fmt_bdf(b: u16) -> String {
    format!("0000:{:02x}:{:02x}.{}", b >> 8, (b >> 3) & 0x1f, b & 7)
}

fn size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, shift) = match v.chars().last()? {
        'G' | 'g' => (&v[..v.len() - 1], 30),
        'M' | 'm' => (&v[..v.len() - 1], 20),
        'T' | 't' => (&v[..v.len() - 1], 40),
        _ => (v, 0),
    };
    num.trim().parse::<u64>().ok().map(|n| n << shift)
}

fn parse(text: &str) -> Result<(usize, Vec<Part>, Vec<(usize, usize, bool)>)> {
    let mut n = 1;
    let mut parts = vec![Part::default(); MAX_PARTITIONS];
    let mut links = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bad = || Error(format!("l4h-mk.conf: cannot use '{line}'"));
        let (key, value) = line.split_once('=').ok_or_else(bad)?;
        let (key, value) = (key.trim(), value.trim());
        let index = |p: &str| p.strip_prefix('p').and_then(|n| n.parse::<usize>().ok()).filter(|&n| n < MAX_PARTITIONS);
        if key == "partitions" {
            n = value.parse().ok().filter(|n| (1..=MAX_PARTITIONS).contains(n)).ok_or_else(bad)?;
        } else if let Some(l) = key.strip_prefix("link.") {
            let (a, b) = l.split_once('-').ok_or_else(bad)?;
            let (a, b) = (index(a).ok_or_else(bad)?, index(b).ok_or_else(bad)?);
            if a == b {
                return Err(bad());
            }
            match value {
                "1" => links.push((a.min(b), a.max(b), false)),
                "uplink" => links.push((a.min(b), a.max(b), true)),
                "0" => {}
                _ => return Err(bad()),
            }
        } else {
            let (p, field) = key.split_once('.').ok_or_else(bad)?;
            let part = &mut parts[index(p).ok_or_else(bad)?];
            match field {
                "cpus" => part.cpus = Some(value.to_string()),
                "mem" => part.mem = Some(size(value).ok_or_else(bad)?),
                "pci" => {
                    for b in value.split(',').filter(|s| !s.trim().is_empty()) {
                        part.pci.push(bdf(b).ok_or_else(bad)?);
                    }
                }
                _ => return Err(bad()),
            }
        }
    }
    parts.truncate(n);
    Ok((n, parts, links))
}

/// The enabled CPUs in MADT order (the first is the boot CPU), with their
/// SRAT nodes.
fn cpus(root: &Path) -> Result<Vec<Cpu>> {
    let madt = fs::read(root.join("sys/firmware/acpi/tables/APIC")).map_err(|e| Error(format!("ACPI MADT: {e}")))?;
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let mut out = Vec::new();
    let mut off = 44;
    while off + 2 <= madt.len() {
        let (ty, len) = (madt[off], madt[off + 1] as usize);
        if len < 2 || off + len > madt.len() {
            break;
        }
        let e = &madt[off..off + len];
        match ty {
            0 if len >= 8 && u32_at(e, 4) & 1 != 0 => out.push(Cpu { apic: e[3] as u32, node: 0 }),
            9 if len >= 16 && u32_at(e, 8) & 1 != 0 => out.push(Cpu { apic: u32_at(e, 4), node: 0 }),
            _ => {}
        }
        off += len;
    }
    if let Ok(srat) = fs::read(root.join("sys/firmware/acpi/tables/SRAT")) {
        let mut off = 48;
        while off + 2 <= srat.len() {
            let (ty, len) = (srat[off], srat[off + 1] as usize);
            if len < 2 || off + len > srat.len() {
                break;
            }
            let e = &srat[off..off + len];
            let entry = match ty {
                0 if len >= 16 && u32_at(e, 4) & 1 != 0 => Some((e[3] as u32, e[2] as u32 | (e[9] as u32) << 8 | (e[10] as u32) << 16 | (e[11] as u32) << 24)),
                2 if len >= 24 && u32_at(e, 12) & 1 != 0 => Some((u32_at(e, 8), u32_at(e, 4))),
                _ => None,
            };
            if let Some((apic, node)) = entry {
                out.iter_mut().filter(|c| c.apic == apic).for_each(|c| c.node = node);
            }
            off += len;
        }
    }
    Ok(out)
}

fn funcs(root: &Path) -> Result<Vec<Func>> {
    let mut out = Vec::new();
    for e in fs::read_dir(root.join("sys/bus/pci/devices")).map_err(|e| Error(format!("PCI devices: {e}")))? {
        let e = e.map_err(|e| Error(e.to_string()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("0000:") else { continue };
        let Some(b) = bdf(rest) else { continue };
        let hex = |name: &str| fs::read_to_string(e.path().join(name)).ok()
            .and_then(|c| u32::from_str_radix(c.trim().trim_start_matches("0x"), 16).ok()).unwrap_or(0);
        let class = hex("class");
        let group = fs::read_link(e.path().join("iommu_group")).ok()
            .and_then(|g| g.file_name().map(|n| n.to_string_lossy().into_owned()));
        out.push(Func { bdf: b, vendor: hex("vendor") as u16, device: hex("device") as u16, class, bridge: class >> 8 == 0x0604, group });
    }
    out.sort_by_key(|f| f.bdf);
    Ok(out)
}

fn ram_bytes(root: &Path) -> u64 {
    fs::read_to_string(root.join("proc/meminfo")).ok()
        .and_then(|m| m.lines().find_map(|l| l.strip_prefix("MemTotal:").map(|v| v.trim().trim_end_matches(" kB").parse::<u64>().ok())))
        .flatten().map_or(0, |kb| kb << 10)
}

/// Each MADT CPU's physical core, as Linux shows it: /proc/cpuinfo's
/// `apicid` of each Linux CPU, and that CPU's package, die and core IDs in
/// sysfs.  None if Linux does not show every CPU's (one offline, or no
/// cpuinfo).  The shim takes the same cores from APIC IDs and the boot
/// CPU's CPUID SMT width.
fn cores(root: &Path, cpus: &[Cpu]) -> Option<Vec<u32>> {
    let info = fs::read_to_string(root.join("proc/cpuinfo")).ok()?;
    let mut keys: Vec<(u32, [u32; 3])> = Vec::new();
    let field = |block: &str, name: &str| block.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == name).then(|| v.trim().parse::<u32>().ok()).flatten()
    });
    for block in info.split("\n\n") {
        let (Some(cpu), Some(apic)) = (field(block, "processor"), field(block, "apicid")) else { continue };
        let topo = root.join(format!("sys/devices/system/cpu/cpu{cpu}/topology"));
        let id = |name: &str| fs::read_to_string(topo.join(name)).ok().and_then(|v| v.trim().parse::<i64>().ok()).map(|v| v as u32);
        keys.push((apic, [id("physical_package_id")?, id("die_id").unwrap_or(0), id("core_id")?]));
    }
    let key = |apic: u32| keys.iter().find(|k| k.0 == apic).map(|k| k.1);
    let all: Vec<[u32; 3]> = cpus.iter().map(|c| key(c.apic)).collect::<Option<_>>()?;
    Some(all.iter().map(|k| all.iter().position(|o| o == k).unwrap() as u32).collect())
}

// The shim's rules for splitting the CPUs (boot/l4h-mkshim/src/split.rs,
// which documents them), and its refusals word for word.  Keep in step.

/// `owner` of a CPU no list names.
const UNLISTED: usize = usize::MAX;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ask {
    Default,
    Count(usize),
    Listed(usize),
}

/// split::split_core.
fn split_core(cores: &[u32], owner: &[usize]) -> Option<(usize, usize)> {
    (0..cores.len()).filter(|&i| owner[i] != UNLISTED).find_map(|i| {
        (0..cores.len()).find(|&j| cores[j] == cores[i] && owner[j] != owner[i]).map(|j| (i, j))
    })
}

/// split::lay.
fn lay(asks: &[Ask], cores: &[usize], d: usize, out: &mut [usize]) -> std::result::Result<usize, String> {
    let defaults = asks.iter().filter(|&&a| a == Ask::Default).count();
    let (share, mut extra) = (d.checked_div(defaults).unwrap_or(0), d.checked_rem(defaults).unwrap_or(0));
    let short = || format!("{} CPUs asked for, {} left",
        asks.iter().map(|a| if let Ask::Count(c) = *a { c } else { 0 }).sum::<usize>(), cores.iter().sum::<usize>());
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
                    return Err(format!("p{k}.cpus = {c}: not a whole number of physical cores (its last has {} threads), so \
                        another partition would run on that core's siblings", cores[next - 1]));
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

/// split::counts.
fn counts(asks: &[Ask], cores: &[usize], out: &mut [usize]) -> std::result::Result<(), String> {
    let left: usize = cores.iter().sum();
    let counted: usize = asks.iter().map(|a| if let Ask::Count(c) = *a { c } else { 0 }).sum();
    if counted > left {
        return Err(format!("{counted} CPUs asked for, {left} left"));
    }
    if let Some(part) = asks.iter().position(|&a| matches!(a, Ask::Count(0) | Ask::Listed(0))) {
        return Err(format!("p{part}.cpus: no CPU"));
    }
    let shares = asks.iter().filter(|&&a| a == Ask::Default).count();
    if shares == 0 {
        lay(asks, cores, 0, out)?;
    } else {
        let Some(d) = (shares..=cores.len()).rev().find(|&d| lay(asks, cores, d, out) == Ok(cores.len())) else {
            let used = lay(asks, cores, 0, out)?;
            let part = asks.iter().position(|&a| a == Ask::Default).unwrap_or(0);
            return Err(format!("partition {part} would get no CPU: {} CPUs ({} physical cores) are left for {shares} \
                partition(s) without pN.cpus", left - counted, cores.len() - used));
        };
        lay(asks, cores, d, out)?;
    }
    for (k, &ask) in asks.iter().enumerate() {
        let cpus = if let Ask::Listed(c) = ask { c } else { out[k] };
        if cpus > MAX_CPUS {
            return Err(if ask == Ask::Default {
                format!("partition {k} would get {cpus} CPUs as its even share, but its kernel starts at most {MAX_CPUS} \
                    (KernelMaxNumNodes): use more partitions or set p{k}.cpus")
            } else {
                format!("p{k}.cpus: {cpus} CPUs, but its kernel starts at most {MAX_CPUS} (KernelMaxNumNodes)")
            });
        }
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<i32> {
    let path = args.first().map_or("/boot/efi/l4h/l4h-mk.conf", |s| s.as_str());
    check(Path::new("/"), path)
}

fn check(root: &Path, path: &str) -> Result<i32> {
    let text = fs::read_to_string(path).map_err(|e| Error(format!("{path}: {e}")))?;
    let (n, parts, links) = parse(&text)?;
    if fs::metadata(root.join("sys/kernel/l4h")).is_ok() {
        return fail("mk-check reads the machine's ACPI tables and PCI functions: run it from native Linux, not dom0".into());
    }
    let cpus_v = cpus(root)?;
    let cpus = &cpus_v;
    let funcs = funcs(root)?;
    // Without MCFG the shim and roots use shared PCI configuration ports;
    // Linux exposes the functions through sysfs either way.
    // CPUs: explicit ones first, then counts and even shares in whole
    // physical cores, the boot CPU's (the MADT's first) first, then in
    // APIC ID order.
    let mut owner: Vec<usize> = vec![UNLISTED; cpus.len()];
    let mut asks = vec![Ask::Default; n];
    for (k, p) in parts.iter().enumerate() {
        let Some(spec) = &p.cpus else { continue };
        let want: Box<dyn Fn(usize) -> bool + '_> = if let Some(list) = spec.strip_prefix("node:") {
            // node:0 or node:0,2: each node once, at most MAX_NODES, as
            // the shim takes them (split::Nodes).
            let mut nodes: Vec<u32> = Vec::new();
            for v in list.split(',') {
                let v = v.trim().parse().map_err(|_| Error(format!("p{k}.cpus: {spec}")))?;
                if nodes.contains(&v) {
                    return fail(format!("p{k}.cpus: {spec}"));
                }
                nodes.push(v);
            }
            if nodes.len() > MAX_NODES {
                return fail(format!("p{k}.cpus: {} NUMA nodes, the shim takes at most {MAX_NODES}", nodes.len()));
            }
            Box::new(move |i| nodes.contains(&cpus[i].node))
        } else if let Some(list) = spec.strip_prefix("apic:") {
            let list: Vec<u32> = list.split(',').map(|a| a.trim().parse().map_err(|_| Error(format!("p{k}.cpus: {spec}")))).collect::<Result<_>>()?;
            Box::new(move |i| list.contains(&cpus[i].apic))
        } else if let Some((a, b)) = spec.split_once('-') {
            let (a, b): (usize, usize) = (a.trim().parse().map_err(|_| Error(format!("p{k}.cpus: {spec}")))?,
                b.trim().parse().map_err(|_| Error(format!("p{k}.cpus: {spec}")))?);
            Box::new(move |i| (a..=b).contains(&i))
        } else {
            asks[k] = Ask::Count(spec.parse::<usize>().map_err(|_| Error(format!("p{k}.cpus: {spec}")))?);
            continue;
        };
        let mut listed = 0;
        for i in 0..cpus.len() {
            if want(i) {
                if owner[i] != UNLISTED {
                    return fail(format!("CPU {i} (APIC ID {}) is in p{} and p{k}", cpus[i].apic, owner[i]));
                }
                owner[i] = k;
                listed += 1;
            }
        }
        asks[k] = Ask::Listed(listed);
    }
    let core = cores(root, cpus).unwrap_or_else(|| {
        println!("warning: Linux does not show every CPU's physical core (an offline CPU, or no /proc/cpuinfo): \
            SMT siblings are not checked here; the shim checks with CPUID at boot");
        (0..cpus.len() as u32).collect()
    });
    if let Some((i, j)) = split_core(&core, &owner) {
        let (a, b) = (cpus[i].apic, cpus[j].apic);
        return fail(if owner[j] == UNLISTED {
            format!("CPU {i} (APIC ID {a}) is in p{}, but its SMT sibling CPU {j} (APIC ID {b}) is not: list whole physical cores", owner[i])
        } else {
            format!("CPU {i} (APIC ID {a}) and its SMT sibling CPU {j} (APIC ID {b}) are in p{} and p{}: list whole physical cores",
                owner[i], owner[j])
        });
    }
    let mut left: Vec<usize> = (0..cpus.len()).filter(|&i| owner[i] == UNLISTED).collect();
    left.sort_by_key(|&i| (core.first().is_some_and(|&c| core[i] != c), cpus[i].apic));
    let mut threads: Vec<usize> = Vec::new();
    for (x, &i) in left.iter().enumerate() {
        if x > 0 && core[left[x - 1]] == core[i] {
            *threads.last_mut().unwrap() += 1;
        } else {
            threads.push(1);
        }
    }
    let mut taken = vec![0; n];
    if let Err(why) = counts(&asks, &threads, &mut taken) {
        println!("{why}");
        println!("mk-check: not bootable");
        return Ok(1);
    }
    let mut next = 0;
    for (k, &c) in taken.iter().enumerate() {
        for _ in 0..c {
            owner[left[next]] = k;
            next += 1;
        }
    }
    let part_cpus = |k: usize| (0..cpus.len()).filter(|&i| owner[i] == k).collect::<Vec<_>>();
    if owner.first() != Some(&0) {
        return fail("partition 0 does not have the boot CPU (the MADT's first)".into());
    }
    // PCI functions.
    let mut fowner: BTreeMap<u16, usize> = funcs.iter().map(|f| (f.bdf, 0)).collect();
    for (k, p) in parts.iter().enumerate() {
        for &b in &p.pci {
            let Some(f) = funcs.iter().find(|f| f.bdf == b) else { return fail(format!("p{k}.pci: no PCI function {}", fmt_bdf(b))) };
            if f.bridge {
                return fail(format!("PCI function {} is a bridge", fmt_bdf(b)));
            }
            if k != 0 {
                if fowner[&b] != 0 {
                    return fail(format!("PCI function {} is in p{} and p{k}", fmt_bdf(b), fowner[&b]));
                }
                fowner.insert(b, k);
            }
        }
    }
    let ram = ram_bytes(root);
    let mut asked = 0;
    let mut ok = true;
    // One IOMMU group, one partition (the shim checks again at boot, with
    // root's rules: acs.rs): its functions reach each other past the
    // IOMMU, or share one requester ID.  Without an IOMMU in Linux there
    // are no groups to go by.
    let mut groups: BTreeMap<&str, (u16, usize)> = BTreeMap::new();
    for f in funcs.iter().filter(|f| !f.bridge) {
        let Some(g) = f.group.as_deref() else { continue };
        let k = fowner[&f.bdf];
        match groups.get(g) {
            Some(&(other, o)) if o != k => {
                println!("{} (p{o}) and {} (p{k}) are in one IOMMU group ({g}): they can reach each other without the IOMMU",
                    fmt_bdf(other), fmt_bdf(f.bdf));
                ok = false;
            }
            Some(_) => {}
            None => {
                groups.insert(g, (f.bdf, k));
            }
        }
    }
    if n > 1 && funcs.iter().all(|f| f.group.is_none()) {
        println!("no IOMMU groups (Linux has no IOMMU on): functions that reach each other cannot be checked here; the shim checks at boot");
    }
    for k in 0..n {
        let c = part_cpus(k);
        let fs: Vec<&Func> = funcs.iter().filter(|f| fowner[&f.bdf] == k).collect();
        // Its first CPU takes its device interrupts, whose destination
        // has 8 bits, 0xff the xAPIC broadcast: the boot CPU in partition
        // 0, the lowest APIC ID in the others (as the shim picks it).
        let first = if k == 0 { c.first().map(|&i| cpus[i].apic) } else { c.iter().map(|&i| cpus[i].apic).min() };
        if let Some(first) = first.filter(|&a| a >= 0xff) {
            println!("p{k}: its first CPU has APIC ID {first}, but device interrupts reach APIC IDs up to 254 only");
            ok = false;
        }
        if !fs.iter().any(|f| f.is_disk()) {
            println!("p{k}: no disk controller");
            ok = false;
        }
        asked += parts[k].mem.unwrap_or(0);
        let apics: Vec<String> = c.iter().map(|&i| cpus[i].apic.to_string()).collect();
        let nodes: std::collections::BTreeSet<u32> = c.iter().map(|&i| cpus[i].node).collect();
        println!("p{k}: {} CPU(s) (APIC IDs {}; node(s) {:?}), memory {}", c.len(), apics.join(" "), nodes,
            parts[k].mem.map_or(if k == 0 { "the rest".to_string() } else { "an even share".to_string() }, |m| format!("{} MiB", m >> 20)));
        for f in fs.iter().filter(|f| k != 0 || f.is_disk() || f.class >> 16 == 0x02) {
            println!("p{k}:   {} class {:06x}", fmt_bdf(f.bdf), f.class);
        }
    }
    for (a, b, uplink) in &links {
        if *b >= n {
            println!("link p{a}-p{b}: no partition {b}");
            ok = false;
        } else {
            println!("link p{a}-p{b}{}", if *uplink { " (on their uplink switches)" } else { "" });
        }
    }
    if ram != 0 && asked > ram {
        println!("{} MiB asked for, the machine has {} MiB", asked >> 20, ram >> 20);
        ok = false;
    }
    println!("{}", if ok { "mk-check: ok (the shim checks memory placement again at boot)" } else { "mk-check: not bootable" });
    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Machine(PathBuf);

    impl Machine {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!("l4h-mkcheck-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&root).unwrap();
            let m = Self(root);
            let mut madt = vec![0u8; 44];
            madt[..4].copy_from_slice(b"APIC");
            madt[8] = 1;
            madt[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
            madt[40] = 1;
            for id in 0..4 {
                madt.extend_from_slice(&[0, 8, id, id, 1, 0, 0, 0]);
            }
            let len = madt.len() as u32;
            madt[4..8].copy_from_slice(&len.to_le_bytes());
            madt[9] = 0u8.wrapping_sub(madt.iter().fold(0u8, |sum, &b| sum.wrapping_add(b)));
            m.write("sys/firmware/acpi/tables/APIC", &madt);
            m.write("proc/meminfo", b"MemTotal:       8388608 kB\n");
            m.write("l4h-mk.conf", b"partitions = 2\np1.cpus = 2\np1.pci = 00:06.0\n");
            m.pci("00:04.0", 0x010000, 0x1af4, 0x1042);
            m.pci("00:06.0", 0x010802, 0x1b36, 0x0010);
            m
        }

        /// Replace the CPUs: `count` x2APIC CPUs on each SRAT node in turn.
        fn cpus(&self, nodes: &[(u32, u32)]) {
            let table = |sig: &[u8; 4], header: usize, entries: &[u8]| {
                let mut t = vec![0u8; header];
                t[..4].copy_from_slice(sig);
                t.extend_from_slice(entries);
                let len = t.len() as u32;
                t[4..8].copy_from_slice(&len.to_le_bytes());
                t
            };
            let (mut madt, mut srat, mut id) = (Vec::new(), Vec::new(), 0u32);
            for &(count, node) in nodes {
                for _ in 0..count {
                    madt.extend_from_slice(&[9, 16, 0, 0]);
                    madt.extend_from_slice(&id.to_le_bytes());
                    madt.extend_from_slice(&1u32.to_le_bytes());
                    madt.extend_from_slice(&id.to_le_bytes());
                    srat.extend_from_slice(&[2, 24, 0, 0]);
                    srat.extend_from_slice(&node.to_le_bytes());
                    srat.extend_from_slice(&id.to_le_bytes());
                    srat.extend_from_slice(&1u32.to_le_bytes());
                    srat.extend_from_slice(&[0; 8]);
                    id += 1;
                }
            }
            self.write("sys/firmware/acpi/tables/APIC", &table(b"APIC", 44, &madt));
            self.write("sys/firmware/acpi/tables/SRAT", &table(b"SRAT", 48, &srat));
        }

        /// What Linux shows of APIC IDs 0..`cpus`: `threads` per core.
        fn smt(&self, cpus: u32, threads: u32) {
            let mut info = String::new();
            for apic in 0..cpus {
                info += &format!("processor\t: {apic}\nvendor_id\t: GenuineIntel\napicid\t\t: {apic}\n\n");
                let topo = format!("sys/devices/system/cpu/cpu{apic}/topology");
                self.write(&format!("{topo}/physical_package_id"), b"0\n");
                self.write(&format!("{topo}/core_id"), format!("{}\n", apic / threads).as_bytes());
            }
            self.write("proc/cpuinfo", info.as_bytes());
        }

        fn conf(&self, text: &str) {
            self.write("l4h-mk.conf", text.as_bytes());
        }

        fn write(&self, path: &str, data: &[u8]) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        }

        fn pci(&self, bdf: &str, class: u32, vendor: u16, device: u16) {
            for (name, value) in [("class", class), ("vendor", vendor as u32), ("device", device as u32)] {
                self.write(&format!("sys/bus/pci/devices/0000:{bdf}/{name}"), format!("0x{value:06x}\n").as_bytes());
            }
        }

        /// Put function `bdf` in IOMMU group `group`, as sysfs links it.
        fn group(&self, bdf: &str, group: u32) {
            let dir = self.0.join(format!("sys/kernel/iommu_groups/{group}"));
            fs::create_dir_all(&dir).unwrap();
            let link = self.0.join(format!("sys/bus/pci/devices/0000:{bdf}/iommu_group"));
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(&dir, link).unwrap();
        }

        fn check(&self) -> Result<i32> {
            super::check(&self.0, self.0.join("l4h-mk.conf").to_str().unwrap())
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn accepts_partitions_without_mcfg() {
        let m = Machine::new();
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn accepts_partitions_with_mcfg() {
        let m = Machine::new();
        m.write("sys/firmware/acpi/tables/MCFG", &[]);
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn accepts_unclassified_virtio_disks_without_mcfg() {
        let m = Machine::new();
        // GCE's boot disk controller is 1af4:1004 with class 0; the shim
        // also recognizes the other legacy/modern virtio disk IDs.
        for device in [0x1004, 0x1001, 0x1042, 0x1048] {
            m.pci("00:04.0", 0, 0x1af4, device);
            assert_eq!(m.check().unwrap(), 0);
        }
    }

    #[test]
    fn rejects_missing_disk_without_mcfg() {
        let m = Machine::new();
        // Neither an unrelated vendor nor a virtio NIC is a disk.
        for (vendor, device) in [(0x1234, 0x1004), (0x1af4, 0x1000)] {
            m.pci("00:06.0", 0, vendor, device);
            assert_eq!(m.check().unwrap(), 1);
        }
    }

    #[test]
    fn rejects_missing_cpu_without_mcfg() {
        let m = Machine::new();
        m.write("l4h-mk.conf", b"partitions = 2\np1.cpus = 0\np1.pci = 00:06.0\n");
        assert_eq!(m.check().unwrap(), 1);
    }

    #[test]
    fn rejects_a_split_iommu_group() {
        let m = Machine::new();
        // A dual-port NIC without ACS between its functions: function 0
        // is p0's, function 1 would be p1's.
        m.pci("00:05.0", 0x020000, 0x8086, 0x10fb);
        m.pci("00:05.1", 0x020000, 0x8086, 0x10fb);
        m.write("l4h-mk.conf", b"partitions = 2\np1.cpus = 2\np1.pci = 00:06.0, 00:05.1\n");
        m.group("00:04.0", 1);
        m.group("00:06.0", 2);
        m.group("00:05.0", 3);
        m.group("00:05.1", 3);
        assert_eq!(m.check().unwrap(), 1);
        // Both functions in p1: one group, one partition.
        m.write("l4h-mk.conf", b"partitions = 2\np1.cpus = 2\np1.pci = 00:06.0, 00:05.0, 00:05.1\n");
        assert_eq!(m.check().unwrap(), 0);
        // Functions that isolate with ACS are groups of their own.
        m.write("l4h-mk.conf", b"partitions = 2\np1.cpus = 2\np1.pci = 00:06.0, 00:05.1\n");
        m.group("00:05.1", 4);
        assert_eq!(m.check().unwrap(), 0);
        // A disk controller of p1 in p0's disk's group.
        m.group("00:06.0", 1);
        assert_eq!(m.check().unwrap(), 1);
    }

    #[test]
    fn rejects_dom0_without_mcfg() {
        let m = Machine::new();
        m.write("sys/kernel/l4h/present", &[]);
        assert!(m.check().unwrap_err().0.contains("run it from native Linux, not dom0"));
    }

    #[test]
    fn rejects_a_partition_beyond_the_kernels_cpus() {
        let m = Machine::new();
        // Even shares: 128 CPUs are 64 each, 129 one too many for p0.
        m.cpus(&[(128, 0)]);
        m.conf("partitions = 2\np1.pci = 00:06.0\n");
        assert_eq!(m.check().unwrap(), 0);
        m.cpus(&[(129, 0)]);
        assert_eq!(m.check().unwrap(), 1);
        // A count, a node and a range of more than 64.
        for conf in ["p1.cpus = 65", "p1.cpus = node:1", "p1.cpus = 10-74", "p0.cpus = 0-64\np1.cpus = 65-104"] {
            m.cpus(&[(40, 0), (65, 1)]);
            m.conf(&format!("partitions = 2\n{conf}\np1.pci = 00:06.0\n"));
            assert_eq!(m.check().unwrap(), 1, "{conf}");
        }
        m.conf("partitions = 2\np1.cpus = 64\np1.pci = 00:06.0\n");
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn node_lists() {
        let m = Machine::new();
        m.cpus(&[(16, 0), (16, 1), (16, 2), (16, 3)]);
        m.conf("partitions = 2\np0.cpus = node:0,1\np1.cpus = node:2, 3\np1.pci = 00:06.0\n");
        assert_eq!(m.check().unwrap(), 0);
        // Both partitions name node 1.
        m.conf("partitions = 2\np0.cpus = node:0,1\np1.cpus = node:1,2\np1.pci = 00:06.0\n");
        assert!(m.check().unwrap_err().0.contains("is in p0 and p1"));
        for bad in ["node:1,1", "node:1,", "node:"] {
            m.conf(&format!("partitions = 2\np1.cpus = {bad}\np1.pci = 00:06.0\n"));
            assert!(m.check().unwrap_err().0.contains("p1.cpus"), "{bad}");
        }
    }

    #[test]
    fn whole_physical_cores() {
        let m = Machine::new();
        m.cpus(&[(8, 0)]);
        m.smt(8, 2);
        // Even shares and counts of whole cores, lists of whole cores.
        for conf in ["", "p1.cpus = 2", "p1.cpus = 4", "p1.cpus = 2-3", "p1.cpus = apic:6,7", "p0.cpus = 0-3\np1.cpus = 4-7"] {
            m.conf(&format!("partitions = 2\n{conf}\np1.pci = 00:06.0\n"));
            assert_eq!(m.check().unwrap(), 0, "{conf}");
        }
        // A count within a core.
        for conf in ["p1.cpus = 3", "p1.cpus = 1"] {
            m.conf(&format!("partitions = 2\n{conf}\np1.pci = 00:06.0\n"));
            assert_eq!(m.check().unwrap(), 1, "{conf}");
        }
        // Lists that split a core, with another list or with what is left.
        m.conf("partitions = 2\np0.cpus = 0-2\np1.cpus = 3-7\np1.pci = 00:06.0\n");
        let e = m.check().unwrap_err().0;
        assert!(e.contains("CPU 2 (APIC ID 2) and its SMT sibling CPU 3 (APIC ID 3) are in p0 and p1"), "{e}");
        m.conf("partitions = 2\np1.cpus = apic:1\np1.pci = 00:06.0\n");
        let e = m.check().unwrap_err().0;
        assert!(e.contains("CPU 1 (APIC ID 1) is in p1, but its SMT sibling CPU 0 (APIC ID 0) is not"), "{e}");
        // Without SMT the same counts and lists are whole cores.
        m.smt(8, 1);
        m.conf("partitions = 2\np0.cpus = 0-2\np1.cpus = 3-7\np1.pci = 00:06.0\n");
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn split_rules_match_the_shims() {
        // The cases of tests/mkshim-split.rs, in mk-check's copy.
        use Ask::*;
        let split = |asks: &[Ask], threads: &[usize]| {
            let mut out = vec![usize::MAX; asks.len()];
            counts(asks, threads, &mut out).map(|()| out)
        };
        assert_eq!(split(&[Default, Default, Default], &[1; 11]), Ok(vec![4, 4, 3]));
        assert_eq!(split(&[Default, Count(2), Default], &[1; 9]), Ok(vec![4, 2, 3]));
        assert_eq!(split(&[Default, Default, Default], &[2; 8]), Ok(vec![6, 6, 4]));
        assert_eq!(split(&[Default, Count(4)], &[2; 8]), Ok(vec![12, 4]));
        assert_eq!(split(&[Default, Count(3)], &[2, 2, 2, 1, 1, 1]), Ok(vec![6, 3]));
        assert_eq!(split(&[Default, Count(2), Default], &[2, 2, 1, 1, 1, 1]), Ok(vec![4, 2, 2]));
        assert!(split(&[Default, Count(3)], &[2; 8]).unwrap_err().starts_with("p1.cpus = 3: not a whole number of physical cores"));
        assert!(split(&[Default, Default, Default], &[1; 2]).unwrap_err()
            .starts_with("partition 0 would get no CPU: 2 CPUs (2 physical cores) are left for 3"));
        assert!(split(&[Default, Default], &[2]).unwrap_err().starts_with("partition 0 would get no CPU"));
        assert_eq!(split(&[Default, Count(0)], &[1; 4]).unwrap_err(), "p1.cpus: no CPU");
        assert_eq!(split(&[Count(4), Count(5)], &[1; 8]).unwrap_err(), "9 CPUs asked for, 8 left");
        assert!(split(&[Default], &[1; 65]).unwrap_err().starts_with("partition 0 would get 65 CPUs as its even share"));
        assert_eq!(split(&[Default, Listed(96)], &[1; 10]).unwrap_err(),
            "p1.cpus: 96 CPUs, but its kernel starts at most 64 (KernelMaxNumNodes)");
    }

    #[test]
    fn rejects_an_empty_partition() {
        let m = Machine::new();
        m.cpus(&[(2, 0)]);
        m.pci("00:07.0", 0x010802, 0x1b36, 0x0010);
        m.conf("partitions = 3\np1.pci = 00:06.0\np2.pci = 00:07.0\n");
        assert_eq!(m.check().unwrap(), 1);
        m.cpus(&[(3, 0)]);
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn first_cpus_below_the_broadcast_apic_id() {
        let m = Machine::new();
        // p1's first CPU is APIC ID 254, then 255.
        for (before, code) in [(254, 0), (255, 1)] {
            m.cpus(&[(before, 0), (4, 1)]);
            m.conf("partitions = 2\np0.cpus = 0-3\np1.cpus = node:1\np1.pci = 00:06.0\n");
            assert_eq!(m.check().unwrap(), code, "{before}");
        }
    }

    #[test]
    fn node_lists_of_at_most_32_nodes() {
        let m = Machine::new();
        m.cpus(&(0..34).map(|n| (1, n)).collect::<Vec<_>>());
        let list = |nodes: std::ops::Range<u32>| nodes.map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        m.conf(&format!("partitions = 2\np0.cpus = node:{}\np1.cpus = node:32,33\np1.pci = 00:06.0\n", list(0..32)));
        assert_eq!(m.check().unwrap(), 0);
        m.conf(&format!("partitions = 2\np0.cpus = node:{}\np1.cpus = node:33\np1.pci = 00:06.0\n", list(0..33)));
        assert!(m.check().unwrap_err().0.contains("33 NUMA nodes"));
    }
}
