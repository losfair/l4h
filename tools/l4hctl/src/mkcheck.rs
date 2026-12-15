//! `l4hctl mk-check [--xapic] [l4h-mk.conf]`: check a multikernel split
//! against this machine before rebooting into it (DESIGN.md §11.4), from
//! native Linux: the shim's split of the CPUs (split.rs, which both
//! compile) and its other rules (boot/l4h-mkshim/src/main.rs), over the
//! ACPI tables and PCI functions Linux shows.  The shim checks again at
//! boot, with the firmware's memory map and the CPU that really booted.
//! `l4hctl mk-check --cpus` lists the CPUs as the split counts them, for
//! the installer.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use l4hctl::{Error, Result};

use crate::split::{self, Boot, Cpu, Cpus, MAX_APICS, MAX_CPUS, MAX_NODES, MAX_PARTITIONS};

#[derive(Clone)]
struct Part {
    cpus: Cpus,
    mem: Option<u64>,
    pci: Vec<u16>,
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
    let mut parts = vec![Part { cpus: Cpus::Default, mem: None, pci: Vec::new() }; MAX_PARTITIONS];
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
                "cpus" => part.cpus = Cpus::parse(value).ok_or_else(|| Error(format!(
                    "l4h-mk.conf: cannot use '{line}' (node: and apic: lists name each at most once, \
                     at most {MAX_NODES} nodes and {MAX_APICS} APIC IDs)")))?,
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

/// The enabled CPUs in MADT order, with their SRAT proximity domains, as
/// the shim reads them (boot/l4h-mkshim/src/acpi.rs).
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
    if out.is_empty() {
        return fail("the MADT lists no enabled CPU".into());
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

/// Each CPU Linux shows: /proc/cpuinfo's `processor` and `apicid`.  Not
/// those Linux has offline (`nosmt` turns SMT siblings off), which the
/// MADT still lists and the shim still splits.
fn linux_cpus(root: &Path) -> BTreeMap<u32, u32> {
    let info = fs::read_to_string(root.join("proc/cpuinfo")).unwrap_or_default();
    let field = |block: &str, name: &str| block.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == name).then(|| v.trim().parse::<u32>().ok()).flatten()
    });
    info.split("\n\n").filter_map(|b| Some((field(b, "processor")?, field(b, "apicid")?))).collect()
}

/// The boot CPU: Linux's CPU 0, which is the CPU the firmware started (the
/// shim's at boot too); without it, a guess of the MADT's first.
fn boot(cpus: &[Cpu], linux: &BTreeMap<u32, u32>) -> Result<Boot> {
    let Some(&apic) = linux.get(&0) else { return Ok(Boot::Assumed(0)) };
    match cpus.iter().position(|c| c.apic == apic) {
        Some(i) => Ok(Boot::Known(i)),
        None => fail(format!("the boot CPU (APIC ID {apic}) is not in the MADT")),
    }
}

/// The SMT width the shim takes cores by (split::smt_shift), from the CPU
/// this runs on, as the shim's from the boot CPU.
#[cfg(target_arch = "x86_64")]
// __cpuid_count is safe in newer Rust, unsafe in older.
#[allow(unused_unsafe)]
fn smt() -> Option<u32> {
    split::smt_shift(|leaf, sub| {
        let r = unsafe { std::arch::x86_64::__cpuid_count(leaf, sub) };
        [r.eax, r.ebx, r.ecx, r.edx]
    })
}

/// Multikernel boots are x86_64's alone.
#[cfg(not(target_arch = "x86_64"))]
fn smt() -> Option<u32> {
    None
}

/// `mk-check --cpus`: for the installer (tools/install/install.py), the
/// split's limits, the SRAT proximity domain of the boot CPU if Linux
/// shows which it is (partition 0 must have it: `boot-domain`), then each
/// enabled CPU of the MADT, in MADT order, with
/// its APIC ID, SRAT proximity domain (what `node:` names) and the Linux
/// NUMA node of the Linux CPU of that APIC ID (`-` if Linux does not show
/// it): Linux numbers its nodes its own way, and PCI devices say theirs.
fn cpu_table(root: &Path) -> Result<String> {
    native(root)?;
    let cpus = cpus(root)?;
    let linux = linux_cpus(root);
    let mut node_of = BTreeMap::new();
    if let Ok(dir) = fs::read_dir(root.join("sys/devices/system/node")) {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(node) = name.strip_prefix("node").and_then(|n| n.parse::<u32>().ok()) else { continue };
            let list = fs::read_to_string(e.path().join("cpulist")).unwrap_or_default();
            for range in list.trim().split(',').filter(|r| !r.is_empty()) {
                let (a, b) = range.split_once('-').unwrap_or((range, range));
                let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) else { return fail(format!("{name}/cpulist: {list}")) };
                for cpu in a..=b {
                    node_of.insert(cpu, node);
                }
            }
        }
    }
    let linux_node = |apic: u32| linux.iter().find(|&(_, &a)| a == apic).and_then(|(cpu, _)| node_of.get(cpu));
    let mut out = format!("max-cpus {MAX_CPUS}\nmax-nodes {MAX_NODES}\n");
    if let Boot::Known(b) = boot(&cpus, &linux)? {
        out += &format!("boot-domain {}\n", cpus[b].node);
    }
    for (i, c) in cpus.iter().enumerate() {
        let node = linux_node(c.apic).map_or("-".to_string(), |n| n.to_string());
        out += &format!("cpu {i} apic {} domain {} linux-node {node}\n", c.apic, c.node);
    }
    Ok(out)
}

pub fn run(args: &[String]) -> Result<i32> {
    let usage = || Error("mk-check [--xapic] [L4H-MK.CONF] | mk-check --cpus".into());
    let root = Path::new("/");
    let (mut list, mut xapic, mut path) = (false, false, None);
    for a in args {
        match a.as_str() {
            "--cpus" => list = true,
            "--xapic" => xapic = true,
            p if !p.starts_with('-') && path.is_none() => path = Some(p),
            _ => return Err(usage()),
        }
    }
    if list {
        if xapic || path.is_some() {
            return Err(usage());
        }
        print!("{}", cpu_table(root)?);
        return Ok(0);
    }
    check(root, path.unwrap_or("/boot/efi/l4h/l4h-mk.conf"), smt(), xapic)
}

/// The split the shim makes with the boot CPU it has (split::split with
/// Boot::Known).  Unknown here (Boot::Assumed), each CPU of the MADT is
/// tried as the shim would take it, the MADT's first first: the split
/// passes if one of them does (a note says when not every one would), and
/// is refused, with the MADT's first CPU's refusal, if none does.  The
/// assumed split alone would not do: it neither asks that partition 0 has
/// the boot CPU nor that its first CPU takes MSIs, which every real boot
/// CPU must meet.
fn split_cpus(asks: &[Cpus], cpus: &[Cpu], smt: u32, boot: Boot, xapic: bool) -> std::result::Result<split::Split, split::Refusal> {
    let Boot::Assumed(first) = boot else { return split::split(asks, cpus, smt, boot, xapic) };
    let order = core::iter::once(first).chain((0..cpus.len()).filter(|&i| i != first));
    let mut refusal = None;
    for i in order {
        match split::split(asks, cpus, smt, Boot::Known(i), xapic) {
            Ok(s) => {
                if let Some(r) = refusal {
                    println!("note: with the MADT's first CPU booting, the shim would refuse this ({r}); with APIC ID {} \
                        booting it would not: the shim decides at boot, by the CPU that boots", cpus[i].apic);
                }
                return Ok(s);
            }
            Err(r) => { refusal.get_or_insert(r); }
        }
    }
    Err(refusal.expect("the MADT lists a CPU"))
}

fn native(root: &Path) -> Result<()> {
    if fs::metadata(root.join("sys/kernel/l4h")).is_ok() {
        return fail("mk-check reads the machine's ACPI tables and PCI functions: run it from native Linux, not dom0".into());
    }
    Ok(())
}

/// Check l4h-mk.conf at `path`: `smt` is the SMT width (None: unknown),
/// `xapic` whether the kernels are an xAPIC variant.  Refuses (Err) what
/// the shim would refuse in splitting the CPUs; reports the rest, and
/// returns 1 if not bootable.
fn check(root: &Path, path: &str, smt: Option<u32>, xapic: bool) -> Result<i32> {
    let text = fs::read_to_string(path).map_err(|e| Error(format!("{path}: {e}")))?;
    let (n, parts, links) = parse(&text)?;
    native(root)?;
    let cpus_v = cpus(root)?;
    let cpus = &cpus_v;
    // Without MCFG the shim and roots use shared PCI configuration ports;
    // Linux exposes the functions through sysfs either way.
    let funcs = funcs(root)?;
    let boot = boot(cpus, &linux_cpus(root))?;
    if let Boot::Assumed(b) = boot {
        println!("note: Linux does not show its CPU 0's APIC ID, so the boot CPU is unknown here: checked with each CPU \
            booting, the MADT's first (APIC ID {}) first; the shim checks the real one at boot", cpus[b].apic);
    }
    if smt.is_none() {
        println!("note: CPUID gives no SMT width (a hybrid CPU, or one that does not say): physical cores are \
            unknown, here and to the shim, which then does not promise partitions whole cores");
    }
    if !xapic && cpus.iter().any(|c| c.apic > split::MAX_XAPIC_APIC) {
        println!("note: CPUs of APIC ID above {}: the xAPIC variants (xapic-nopcid, skim-xapic-nopcid) do not \
            start them (check with --xapic)", split::MAX_XAPIC_APIC);
    }
    let asks: Vec<Cpus> = parts.iter().map(|p| p.cpus).collect();
    let s = split_cpus(&asks, cpus, smt.unwrap_or(0), boot, xapic).map_err(|r| Error(r.to_string()))?;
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
        let c: Vec<usize> = s.cpus(k).collect();
        let fs: Vec<&Func> = funcs.iter().filter(|f| fowner[&f.bdf] == k).collect();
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
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A fake machine root; `smt` the SMT width CPUID gives (None: none).
    struct Machine(PathBuf, Cell<Option<u32>>);

    impl Machine {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!("l4h-mkcheck-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&root).unwrap();
            let m = Self(root, Cell::new(Some(0)));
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

        /// Replace the CPUs: x2APIC CPUs of these (APIC ID, SRAT domain),
        /// in this MADT order.
        fn madt(&self, cpus: &[(u32, u32)]) {
            let table = |sig: &[u8; 4], header: usize, entries: &[u8]| {
                let mut t = vec![0u8; header];
                t[..4].copy_from_slice(sig);
                t.extend_from_slice(entries);
                let len = t.len() as u32;
                t[4..8].copy_from_slice(&len.to_le_bytes());
                t
            };
            let (mut madt, mut srat) = (Vec::new(), Vec::new());
            for &(id, node) in cpus {
                madt.extend_from_slice(&[9, 16, 0, 0]);
                madt.extend_from_slice(&id.to_le_bytes());
                madt.extend_from_slice(&1u32.to_le_bytes());
                madt.extend_from_slice(&id.to_le_bytes());
                srat.extend_from_slice(&[2, 24, 0, 0]);
                srat.extend_from_slice(&node.to_le_bytes());
                srat.extend_from_slice(&id.to_le_bytes());
                srat.extend_from_slice(&1u32.to_le_bytes());
                srat.extend_from_slice(&[0; 8]);
            }
            self.write("sys/firmware/acpi/tables/APIC", &table(b"APIC", 44, &madt));
            self.write("sys/firmware/acpi/tables/SRAT", &table(b"SRAT", 48, &srat));
        }

        /// `count` CPUs on each SRAT domain in turn, APIC IDs from 0.
        fn cpus(&self, nodes: &[(u32, u32)]) {
            let mut id = 0;
            let mut cpus = Vec::new();
            for &(count, node) in nodes {
                for _ in 0..count {
                    cpus.push((id, node));
                    id += 1;
                }
            }
            self.madt(&cpus);
        }

        /// What Linux shows: its CPU i has APIC ID `cpus[i].0`, on Linux
        /// NUMA node `cpus[i].1`.
        fn linux(&self, cpus: &[(u32, u32)]) {
            let mut info = String::new();
            let mut nodes: BTreeMap<u32, Vec<String>> = BTreeMap::new();
            for (i, &(apic, node)) in cpus.iter().enumerate() {
                info += &format!("processor\t: {i}\nvendor_id\t: GenuineIntel\napicid\t\t: {apic}\n\n");
                nodes.entry(node).or_default().push(i.to_string());
            }
            self.write("proc/cpuinfo", info.as_bytes());
            for (node, list) in nodes {
                self.write(&format!("sys/devices/system/node/node{node}/cpulist"), format!("{}\n", list.join(",")).as_bytes());
            }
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
            super::check(&self.0, self.0.join("l4h-mk.conf").to_str().unwrap(), self.1.get(), false)
        }

        fn check_xapic(&self) -> Result<i32> {
            super::check(&self.0, self.0.join("l4h-mk.conf").to_str().unwrap(), self.1.get(), true)
        }

        /// What the shared split makes of this machine and l4h-mk.conf,
        /// called as the shim calls it.
        fn split(&self) -> std::result::Result<split::Split, split::Refusal> {
            let (_, parts, _) = parse(&fs::read_to_string(self.0.join("l4h-mk.conf")).unwrap()).unwrap();
            let cpus = cpus(&self.0).unwrap();
            let asks: Vec<Cpus> = parts.iter().map(|p| p.cpus).collect();
            split::split(&asks, &cpus, self.1.get().unwrap_or(0), boot(&cpus, &linux_cpus(&self.0)).unwrap(), false)
        }

        /// The APIC IDs of partition `k`'s CPUs, its first first.
        fn apics(&self, k: usize) -> Vec<u32> {
            let cpus = cpus(&self.0).unwrap();
            self.split().unwrap().cpus(k).map(|i| cpus[i].apic).collect()
        }

        fn refused(&self) -> String {
            self.check().unwrap_err().0
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// `partitions = 2` with these lines, p1 with its own disk.
    fn two(lines: &str) -> String {
        format!("partitions = 2\n{lines}\np1.pci = 00:06.0\n")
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
        m.conf(&two("p1.cpus = 0"));
        assert_eq!(m.refused(), "p1.cpus: no CPU");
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
        assert!(cpu_table(&m.0).unwrap_err().0.contains("run it from native Linux, not dom0"));
    }

    #[test]
    fn rejects_a_partition_beyond_the_kernels_cpus() {
        let m = Machine::new();
        let max = MAX_CPUS as u32;
        // Even shares: twice the limit is the limit each, one more too many for p0.
        m.cpus(&[(2 * max, 0)]);
        m.conf(&two(""));
        assert_eq!(m.check().unwrap(), 0);
        m.cpus(&[(2 * max + 1, 0)]);
        assert!(m.refused().starts_with(&format!("partition 0 would get {} CPUs as its even share", max + 1)));
        // A count, a node and a range of more than the limit.
        for conf in [format!("p1.cpus = {}", max + 1), "p1.cpus = node:1".into(), format!("p1.cpus = 10-{}", max + 10),
                     format!("p0.cpus = 0-{max}\np1.cpus = {}-{}", max + 1, max + 40)] {
            m.cpus(&[(40, 0), (max + 1, 1)]);
            m.conf(&two(&conf));
            let e = m.refused();
            assert!(e.contains(&format!("{} CPUs, but its kernel starts at most {max} (KernelMaxNumNodes)", max + 1)), "{conf}: {e}");
        }
        m.conf(&two(&format!("p1.cpus = {max}")));
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn nosmt_is_refused_by_the_madts_count() {
        // Two NUMA nodes of 2 * MAX_CPUS enabled CPUs each, every other
        // one offline in Linux (nosmt): Linux shows MAX_CPUS a node, but
        // the shim splits what the MADT enables, and refuses node:0.
        let m = Machine::new();
        let max = MAX_CPUS as u32;
        m.cpus(&[(2 * max, 0), (2 * max, 1)]);
        m.linux(&(0..4 * max).step_by(2).map(|a| (a, a / (2 * max))).collect::<Vec<_>>());
        m.1.set(Some(1));
        m.conf(&two("p0.cpus = node:0\np1.cpus = node:1"));
        assert_eq!(m.refused(), format!("p0.cpus: {} CPUs, but its kernel starts at most {max} (KernelMaxNumNodes)", 2 * max));
        // What the installer counts them by: every enabled CPU, the
        // offline ones without a Linux node.
        let table = cpu_table(&m.0).unwrap();
        assert!(table.starts_with(&format!("max-cpus {max}\nmax-nodes {MAX_NODES}\nboot-domain 0\ncpu 0 apic 0 domain 0 linux-node 0\n\
            cpu 1 apic 1 domain 0 linux-node -\n")), "{table}");
        assert_eq!(table.lines().filter(|l| l.contains(" domain 1 ")).count(), 2 * max as usize);
        // Four partitions of whole cores fit.
        m.conf("partitions = 4\np1.pci = 00:06.0\np2.pci = 00:06.0\np3.pci = 00:06.0\n");
        assert_eq!(m.split().map(|_| ()), Ok(()));
    }

    #[test]
    fn sparse_srat_domains() {
        // SRAT domains 0 and 4, which Linux numbers nodes 0 and 1: node:
        // lists name the domains, as the shim reads them.
        let m = Machine::new();
        m.madt(&[(0, 0), (1, 0), (2, 4), (3, 4)]);
        m.linux(&[(0, 0), (1, 0), (2, 1), (3, 1)]);
        assert_eq!(cpu_table(&m.0).unwrap(), "max-cpus 64\nmax-nodes 32\nboot-domain 0\ncpu 0 apic 0 domain 0 linux-node 0\n\
            cpu 1 apic 1 domain 0 linux-node 0\ncpu 2 apic 2 domain 4 linux-node 1\ncpu 3 apic 3 domain 4 linux-node 1\n"
            .replace("max-cpus 64", &format!("max-cpus {MAX_CPUS}")));
        m.conf(&two("p0.cpus = node:0\np1.cpus = node:4"));
        assert_eq!(m.check().unwrap(), 0);
        assert_eq!(m.apics(1), [2, 3]);
        m.conf(&two("p0.cpus = node:0\np1.cpus = node:1"));
        assert_eq!(m.refused(), "p1.cpus: no CPU");
        // The installer puts the boot CPU's domain in partition 0: Linux's
        // CPU 0 is APIC ID 2, in domain 4.
        m.linux(&[(2, 1), (3, 1), (0, 0), (1, 0)]);
        assert!(cpu_table(&m.0).unwrap().contains("\nboot-domain 4\n"));
        // Without Linux's CPU 0 it says nothing of it.
        fs::remove_file(m.0.join("proc/cpuinfo")).unwrap();
        assert!(!cpu_table(&m.0).unwrap().contains("boot-domain"));
    }

    #[test]
    fn the_boot_cpu_is_linuxs_cpu_0() {
        // The MADT lists APIC IDs 4-7 first, and Linux's CPU 0 (the boot
        // CPU) is APIC ID 2: neither the lowest nor the MADT's first.
        let m = Machine::new();
        m.madt(&[(4, 0), (5, 0), (6, 0), (7, 0), (0, 0), (1, 0), (2, 0), (3, 0)]);
        m.linux(&[(2, 0), (3, 0), (0, 0), (1, 0), (4, 0), (5, 0), (6, 0), (7, 0)]);
        m.1.set(Some(1));
        m.conf(&two(""));
        assert_eq!(m.check().unwrap(), 0);
        // Its core first, then by APIC ID: p0 has cores 1 and 0, p1 2 and 3.
        assert_eq!(m.apics(0), [2, 0, 1, 3]);
        assert_eq!(m.apics(1), [4, 5, 6, 7]);
        // Partition 0 must have it.
        m.conf(&two("p0.cpus = apic:0,1\np1.cpus = apic:2,3"));
        assert_eq!(m.refused(), "partition 0 does not have the boot CPU (APIC ID 2), p1 does");
        // Without Linux's CPU 0 the boot CPU is unknown: laid out as if the
        // MADT's first, but left to the shim to refuse.
        fs::remove_file(m.0.join("proc/cpuinfo")).unwrap();
        assert_eq!(m.check().unwrap(), 0);
        m.conf(&two(""));
        assert_eq!(m.apics(0), [4, 5, 0, 1]);
    }

    #[test]
    fn an_unknown_boot_cpu_is_left_to_the_shim() {
        // SMT2 cores {0, 1}, {5} (4 disabled) and {255} (254 disabled),
        // the MADT listing APIC ID 5 first, two CPUs each.  With 5 booting,
        // partition 0 takes its one-thread core and then would split core
        // 0: refused.  With 0 or 1 booting the split is whole cores.
        let m = Machine::new();
        m.madt(&[(5, 0), (1, 0), (255, 1), (0, 1)]);
        m.1.set(Some(1));
        m.conf(&two("p0.cpus = 2\np1.cpus = 2"));
        m.linux(&[(5, 0), (1, 0), (255, 1), (0, 1)]);
        assert!(m.check().is_err(), "the boot CPU is known to be 5");
        m.linux(&[(1, 0), (5, 0), (255, 1), (0, 1)]);
        assert_eq!(m.check().unwrap(), 0);
        assert_eq!(m.apics(0), [1, 0]);
        // Unknown: the MADT's first (5) would be refused, another would
        // not, so the shim decides at boot.
        fs::remove_file(m.0.join("proc/cpuinfo")).unwrap();
        assert_eq!(m.check().unwrap(), 0);
        // Refused whichever CPU boots (a CPU more than there are): still
        // refused.
        m.conf(&two("p0.cpus = 2\np1.cpus = 3"));
        assert!(m.check().is_err());
    }

    #[test]
    fn an_unknown_boot_cpu_is_not_assumed_to_suit() {
        // Two domains of one CPU each: p0 has only APIC ID 300, p1 only 0.
        // The boot CPU is one of them: 0 is p1's, and 300 would lead p0
        // but takes no MSIs.  The shim refuses either, so mk-check does,
        // though the assumed split (which asks neither) passes.
        let m = Machine::new();
        m.madt(&[(300, 0), (0, 1)]);
        m.conf(&two("p0.cpus = node:0\np1.cpus = node:1"));
        fs::remove_file(m.0.join("proc/cpuinfo")).ok();
        assert!(m.split().is_ok(), "the assumed split");
        assert_eq!(m.refused(), "partition 0: its first CPU has APIC ID 300, but device interrupts reach APIC IDs up to 254 only");
        // Known to be either, refused too.
        m.linux(&[(0, 1), (300, 0)]);
        assert_eq!(m.refused(), "partition 0 does not have the boot CPU (APIC ID 0), p1 does");
        m.linux(&[(300, 0), (0, 1)]);
        assert!(m.refused().contains("APIC ID 300"));
    }

    #[test]
    fn apic_ids_by_variant_and_msi() {
        // p1's CPUs are APIC IDs 250-253 and 300-303: its first can take
        // MSIs, and the x2APIC kernel starts them all.
        let m = Machine::new();
        let cpus: Vec<(u32, u32)> = (0..4).map(|a| (a, 0)).chain((250..254).chain(300..304).map(|a| (a, 1))).collect();
        m.madt(&cpus);
        m.linux(&cpus);
        m.conf(&two("p1.cpus = node:1"));
        assert_eq!(m.check().unwrap(), 0);
        // An xAPIC kernel would not start 300-303.
        assert_eq!(m.check_xapic().unwrap_err().0,
            "p1: CPU 8 has APIC ID 300, which an xAPIC kernel does not start (up to 254 only): use the generic variant");
        // A first CPU of APIC ID 255 cannot take MSIs, whatever the variant.
        let cpus: Vec<(u32, u32)> = (0..4).map(|a| (a, 0)).chain((255..259).map(|a| (a, 1))).collect();
        m.madt(&cpus);
        m.linux(&cpus);
        assert_eq!(m.refused(), "partition 1: its first CPU has APIC ID 255, but device interrupts reach APIC IDs up to 254 only");
        m.madt(&(0..4).map(|a| (a, 0)).chain((254..258).map(|a| (a, 1))).collect::<Vec<_>>());
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn node_lists() {
        let m = Machine::new();
        m.cpus(&[(16, 0), (16, 1), (16, 2), (16, 3)]);
        m.conf(&two("p0.cpus = node:0,1\np1.cpus = node:2, 3"));
        assert_eq!(m.check().unwrap(), 0);
        // Both partitions name node 1.
        m.conf(&two("p0.cpus = node:0,1\np1.cpus = node:1,2"));
        assert!(m.refused().contains("is in p0 and p1"));
        for bad in ["node:1,1", "node:1,", "node:"] {
            m.conf(&two(&format!("p1.cpus = {bad}")));
            assert!(m.refused().contains("p1.cpus"), "{bad}");
        }
    }

    #[test]
    fn whole_physical_cores() {
        let m = Machine::new();
        m.cpus(&[(8, 0)]);
        m.1.set(Some(1));
        // Even shares and counts of whole cores, lists of whole cores.
        for conf in ["", "p1.cpus = 2", "p1.cpus = 4", "p1.cpus = 2-3", "p1.cpus = apic:6,7", "p0.cpus = 0-3\np1.cpus = 4-7"] {
            m.conf(&two(conf));
            assert_eq!(m.check().unwrap(), 0, "{conf}");
        }
        // A count within a core.
        for conf in ["p1.cpus = 3", "p1.cpus = 1"] {
            m.conf(&two(conf));
            assert!(m.refused().contains("not a whole number of physical cores"), "{conf}");
        }
        // Lists that split a core, with another list or with what is left.
        m.conf(&two("p0.cpus = 0-2\np1.cpus = 3-7"));
        assert_eq!(m.refused(), "CPU 2 (APIC ID 2) and its SMT sibling CPU 3 (APIC ID 3) are in p0 and p1: list whole physical cores");
        m.conf(&two("p1.cpus = apic:1"));
        assert_eq!(m.refused(), "CPU 1 (APIC ID 1) is in p1, but its SMT sibling CPU 0 (APIC ID 0) is not: list whole physical cores");
        // Without SMT the same counts and lists are whole cores, and so
        // they are where CPUID does not say (the shim promises nothing).
        for smt in [Some(0), None] {
            m.1.set(smt);
            m.conf(&two("p0.cpus = 0-2\np1.cpus = 3-7"));
            assert_eq!(m.check().unwrap(), 0);
        }
    }

    #[test]
    fn mk_check_splits_as_the_shim() {
        // mk-check refuses exactly what the shared split refuses, in its
        // words, and reports the split it makes.
        let m = Machine::new();
        m.cpus(&[(8, 0), (8, 1)]);
        m.linux(&(0..16).map(|a| (a, a / 8)).collect::<Vec<_>>());
        m.1.set(Some(1));
        for conf in ["", "p1.cpus = node:1", "p1.cpus = 3", "p1.cpus = 0-7", "p0.cpus = apic:2,3\np1.cpus = 4",
                     "p0.cpus = node:0\np1.cpus = node:0", "p1.cpus = 15"] {
            m.conf(&two(conf));
            match m.split() {
                Ok(_) => assert_eq!(m.check().unwrap(), 0, "{conf}"),
                Err(r) => assert_eq!(m.refused(), r.to_string(), "{conf}"),
            }
        }
    }

    #[test]
    fn rejects_an_empty_partition() {
        let m = Machine::new();
        m.cpus(&[(2, 0)]);
        m.pci("00:07.0", 0x010802, 0x1b36, 0x0010);
        m.conf("partitions = 3\np1.pci = 00:06.0\np2.pci = 00:07.0\n");
        assert!(m.refused().starts_with("partition 0 would get no CPU"));
        m.cpus(&[(3, 0)]);
        assert_eq!(m.check().unwrap(), 0);
    }

    #[test]
    fn node_lists_of_at_most_32_nodes() {
        let m = Machine::new();
        m.cpus(&(0..34).map(|n| (1, n)).collect::<Vec<_>>());
        let list = |nodes: std::ops::Range<u32>| nodes.map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        m.conf(&two(&format!("p0.cpus = node:{}\np1.cpus = node:32,33", list(0..32))));
        assert_eq!(m.check().unwrap(), 0);
        m.conf(&two(&format!("p0.cpus = node:{}\np1.cpus = node:33", list(0..33))));
        assert!(m.refused().contains("at most 32 nodes"));
    }
}
