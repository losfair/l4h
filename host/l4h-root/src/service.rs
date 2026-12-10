//! Service CPUs (DESIGN.md §7.8): on a large host, a few CPUs root runs
//! the disk drivers (blkd), netd and the NIC drivers (nicd) on, each
//! device's MSI routed to its driver's CPU, instead of piling all of them
//! and their interrupts on CPU 0 beside root, memd, vmmgr and logd.  vmmgr
//! learns the set (`VmmgrConfig::service_cpus`) to keep guests off them.
//!
//! No `crate::` paths: tests/service-cpus.rs builds this file on the host.

use core::cell::Cell;

/// Service CPUs, at most.
pub const MAX_SERVICE_CPUS: usize = 8;
/// Fewer CPUs than this: none by default, which is how root placed its
/// drivers before (and keeps the QEMU tests' small hosts as they were).
pub const AUTO_MIN_CPUS: usize = 8;
/// Without MSI remapping in x2APIC format (vtd.rs, amdvi.rs) or extended
/// destination IDs, an MSI names an 8-bit APIC ID, and 0xff is the
/// broadcast: a service CPU's APIC ID is at most 254.
pub const MAX_MSI_APIC: u32 = 254;

/// The default count (`service_cpus=auto`): none below AUTO_MIN_CPUS, then
/// one per 16 CPUs, from 1 to 4.
pub fn auto_count(cpus: usize) -> usize {
    if cpus < AUTO_MIN_CPUS { 0 } else { (cpus / 16).clamp(1, 4) }
}

/// The service CPUs as a mask (bit n: CPU n): the first thread of each of
/// the last `want` physical cores (`physical[cpu]` is its core's first
/// CPU) that `eligible` accepts, never CPU 0's core (root's), and never
/// more than half the physical cores, so guests keep most of the host.
/// A service CPU takes its whole physical core: its driver runs on the
/// thread chosen here, and vmmgr keeps guests off that thread's SMT
/// siblings too (sched::host_policy, whole_cores), so that no guest shares
/// a core with a driver and its interrupts.  On an SMT2 host 4 service
/// CPUs thus take 8 logical CPUs from guests; the siblings stay idle
/// rather than host a second driver, so one driver per core.
pub fn select(physical: &[u8], want: usize, eligible: impl Fn(usize) -> bool) -> u128 {
    let cpus = physical.len().min(128);
    let cores = (0..cpus).filter(|&c| physical[c] as usize == c).count();
    let limit = want.min(MAX_SERVICE_CPUS).min(cores / 2);
    let root_core = physical.first().copied().unwrap_or(0);
    let mut mask = 0u128;
    for cpu in (1..cpus).rev() {
        if mask.count_ones() as usize == limit {
            break;
        }
        if physical[cpu] as usize == cpu && physical[cpu] != root_core && eligible(cpu) {
            mask |= 1 << cpu;
        }
    }
    mask
}

/// Where one driver runs and its device's MSIs go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    /// seL4 CPU of the driver's thread.
    pub core: usize,
    /// APIC ID of that CPU: the MSI destination (x86).
    pub dest: u32,
}

/// The selected CPUs, handed out round-robin in the order `select` chose
/// them (from the last core down).
pub struct ServiceCpus {
    cpus: [Placement; MAX_SERVICE_CPUS],
    n: usize,
    next: Cell<usize>,
}

impl ServiceCpus {
    /// The CPUs of `mask`, each with its APIC ID (`dest`).
    pub fn new(mask: u128, dest: impl Fn(usize) -> u32) -> Self {
        let mut s = ServiceCpus { cpus: [Placement { core: 0, dest: 0 }; MAX_SERVICE_CPUS], n: 0, next: Cell::new(0) };
        for cpu in (0..128).rev().filter(|&c| mask & 1 << c != 0).take(MAX_SERVICE_CPUS) {
            s.cpus[s.n] = Placement { core: cpu, dest: dest(cpu) };
            s.n += 1;
        }
        s
    }

    pub fn mask(&self) -> u128 {
        self.cpus[..self.n].iter().fold(0, |m, p| m | 1 << p.core)
    }

    pub fn count(&self) -> usize {
        self.n
    }

    /// The next service CPU, round-robin; None without any (the caller
    /// keeps its driver where it was).
    pub fn assign(&self) -> Option<Placement> {
        if self.n == 0 {
            return None;
        }
        let i = self.next.get();
        self.next.set(i + 1);
        Some(self.cpus[i % self.n])
    }
}
