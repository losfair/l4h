//! Device DMA and interrupt confinement, selected from the firmware tables.

use crate::{amdvi, mem::Alloc, pci};
#[cfg(target_arch = "x86_64")]
use crate::vtd;

pub mod mappings;
pub mod shared;
pub mod tables;


// One pool per guest device, one DMA allocation per controller/NIC, and
// the balloon. Backends keep these records out of root's stack.
pub const MAX_MAPPINGS: usize = crate::MAX_GUESTS * crate::vmmgr::MAX_GUEST_DEVICES
    + pci::MAX_DISK_CTRLS + l4h_host::net::MAX_UPLINKS + l4h_host::usb::MAX_USB_CTRLS + 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    None,
    Amd(amdvi::Domain),
    #[cfg(target_arch = "x86_64")]
    Intel(vtd::Domain),
}

impl Domain {
    pub const NONE: Self = Self::None;
}

pub enum Iommu {
    Amd(amdvi::AmdVi),
    #[cfg(target_arch = "x86_64")]
    Intel(vtd::Vtd),
}

impl Iommu {
    #[cfg(not(target_arch = "x86_64"))]
    pub fn none() -> Self { Self::Amd(amdvi::AmdVi::none()) }
    pub fn off() -> Self { Self::Amd(amdvi::AmdVi::off()) }

    /// `enabled` is `iommu`, `intremap` `iommu_intremap`. With several
    /// partitions the primary decides both for all (shared.rs).
    #[cfg(target_arch = "x86_64")]
    pub fn init(bootinfo: &sel4::BootInfoPtr, phys: &mut crate::acpi::Phys, pci: &pci::Pci,
        ticks_per_ms: u64, enabled: bool, intremap: bool) -> Self {
        let shared = shared::get();
        let (mut enabled, mut intremap) = (enabled, intremap);
        if let Some(s) = shared.filter(|s| !s.primary) {
            let (ready, units, remap) = s.wait_ready();
            match ready {
                l4h_partition::IOMMU_READY_ON => {
                    if !enabled {
                        log!("l4h-root: iommu=0 ignored: partition 0 enabled the IOMMU for every partition");
                    }
                    info!("l4h-root: partition 0 enabled {} IOMMU unit(s), interrupts {}remapped",
                        units, if remap { "" } else { "not " });
                    (enabled, intremap) = (true, remap);
                }
                l4h_partition::IOMMU_READY_ABSENT => {
                    info!("l4h-root: no IOMMU (partition 0): DMA is not confined");
                    return Self::Amd(amdvi::AmdVi::none());
                }
                _ => {
                    log!("l4h-root: partition 0 left the IOMMU off: DMA is not confined");
                    return Self::off();
                }
            }
        }
        let me = if !enabled {
            log!("l4h-root: iommu=0: DMA is not confined");
            Self::off()
        } else if let Some(vtd) = vtd::Vtd::init(bootinfo, phys, pci, ticks_per_ms, intremap, shared) {
            Self::Intel(vtd)
        } else {
            Self::Amd(amdvi::AmdVi::init(bootinfo, phys, pci, ticks_per_ms, intremap, shared))
        };
        me
    }

    /// Tell the other partitions, which wait for it in `init`, what the
    /// primary made of the IOMMU: once it has also set ACS in the bridges,
    /// which are all its (main.rs), so that no partition enables a device
    /// below a port that does not yet isolate it.
    #[cfg(target_arch = "x86_64")]
    pub fn publish(&self) {
        if let Some(s) = shared::get().filter(|s| s.primary) {
            let [state, remap, units, ..] = self.info();
            s.set_ready(state, units as usize, remap != 0);
        }
    }

    /// The requester ID function `bdf`'s DMA is translated as: its own,
    /// or one it shares with others (a conventional PCI bridge's, a
    /// firmware alias), whose functions then share one domain.
    pub fn requester(&self, bdf: u16) -> u16 {
        match self {
            Self::Amd(a) => a.requester(bdf),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.requester(bdf),
        }
    }

    pub fn info(&self) -> [u64; 6] {
        match self {
            Self::Amd(a) => a.info(),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.info(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.info()[0] == l4h_abi::IOMMU_ON
    }

    /// None selects a legacy entry; Some contains a VT-d remapping index.
    #[cfg(target_arch = "x86_64")]
    pub fn ioapic_irq(&mut self, index: usize, vector: u64) -> Result<Option<u16>, &'static str> {
        match self {
            Self::Intel(i) => i.ioapic_irq(index, vector),
            _ => Ok(None),
        }
    }

    /// Make sure that `pages` page-table pages (`attach_pages`,
    /// `map_pages`) can be had besides those held, before an operation
    /// that maps: false if root has not the memory for them, which the
    /// operation refuses (attach and map would panic).
    #[must_use]
    pub fn reserve(&mut self, alloc: &mut Alloc, pages: usize) -> bool {
        match self {
            Self::Amd(a) => a.reserve(alloc, pages),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.reserve(alloc, pages),
        }
    }

    /// Keep `pages` pages `reserve` made for a mapping made later, until
    /// `unhold`: other reservations do not count them.
    pub fn hold(&mut self, pages: usize) {
        self.pages().hold(pages);
    }

    pub fn unhold(&mut self, pages: usize) {
        self.pages().unhold(pages);
    }

    fn pages(&mut self) -> &mut tables::Pages {
        match self {
            Self::Amd(a) => a.pages(),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.pages(),
        }
    }

    /// Page-table pages `attach` of `device` may take, at most.
    pub fn attach_pages(&self, device: &pci::Device) -> usize {
        match self {
            Self::Amd(a) => a.attach_pages(device),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.attach_pages(),
        }
    }

    /// Page-table pages mapping `len` bytes in a domain not known yet (of
    /// a device not attached yet) may take, at most.
    pub fn table_pages(&self, len: usize) -> usize {
        match self {
            Self::Amd(a) => a.table_pages(len),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.table_pages(len),
        }
    }

    /// Page-table pages `map` of `len` bytes in `domain` may take, at most.
    pub fn map_pages(&self, domain: Domain, len: usize) -> usize {
        if domain == Domain::None { 0 } else { self.table_pages(len) }
    }

    pub fn attach(&mut self, alloc: &mut Alloc, device: &pci::Device) -> Domain {
        match self {
            Self::Amd(a) => match a.attach(alloc, device) {
                amdvi::Domain::NONE => Domain::None,
                d => Domain::Amd(d),
            },
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.attach(alloc, device).map_or(Domain::None, Domain::Intel),
        }
    }

    pub fn map(&mut self, alloc: &mut Alloc, domain: Domain, pa: usize, len: usize, write: bool) {
        match (self, domain) {
            (_, Domain::None) => {},
            (Self::Amd(a), Domain::Amd(d)) => a.map(alloc, d, pa, len, write),
            #[cfg(target_arch = "x86_64")]
            (Self::Intel(i), Domain::Intel(d)) => i.map(alloc, d, pa, len, write),
            #[cfg(target_arch = "x86_64")]
            _ => panic!("IOMMU domain belongs to another backend"),
        }
    }

    pub fn unmap(&mut self, domain: Domain, pa: usize, len: usize) {
        match (self, domain) {
            (_, Domain::None) => {},
            (Self::Amd(a), Domain::Amd(d)) => a.unmap(d, pa, len),
            #[cfg(target_arch = "x86_64")]
            (Self::Intel(i), Domain::Intel(d)) => i.unmap(d, pa, len),
            #[cfg(target_arch = "x86_64")]
            _ => panic!("IOMMU domain belongs to another backend"),
        }
    }

    /// The address AND data to put in an MSI/MSI-X entry. Intel carries
    /// the remapping index in the address; AMD carries it in the data.
    pub fn msi(&mut self, domain: Domain, vector: u64) -> (u64, u32) {
        self.msi_to(domain, vector, crate::partition::msi_dest())
    }

    /// The same, to APIC ID `dest` (a service CPU's, service.rs): in the
    /// address, or with remapping in the remapping entry.
    pub fn msi_to(&mut self, domain: Domain, vector: u64, dest: u32) -> (u64, u32) {
        match (self, domain) {
            (_, Domain::None) => (pci::msi_address_to(dest), pci::msi_data(vector)),
            (Self::Amd(a), Domain::Amd(d)) => (pci::msi_address_to(dest), a.msi_data(d, vector, dest)),
            #[cfg(target_arch = "x86_64")]
            (Self::Intel(i), Domain::Intel(d)) => i.msi(d, vector, dest),
            #[cfg(target_arch = "x86_64")]
            _ => panic!("IOMMU domain belongs to another backend"),
        }
    }

    pub fn poll(&mut self) {
        match self {
            Self::Amd(a) => a.poll(),
            #[cfg(target_arch = "x86_64")]
            Self::Intel(i) => i.poll(),
        }
    }
}
