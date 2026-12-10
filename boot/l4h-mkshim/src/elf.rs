//! The ELF spans the shim places kernels and root by.  No hardware
//! access: tests/mkshim-elf.rs runs it on the host.

const PAGE: u64 = 4096;
const PT_LOAD: u32 = 1;

fn rd16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn rd32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn rd64(b: &[u8], i: usize) -> u64 {
    rd32(b, i) as u64 | (rd32(b, i + 4) as u64) << 32
}

/// Whether `elf` starts like an ELF file with program headers to read.
pub fn valid(elf: &[u8]) -> bool {
    elf.len() >= 64 && &elf[..4] == b"\x7fELF"
}

#[derive(Clone, Copy)]
pub struct Segment {
    pub paddr: u64,
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
}

/// The loadable (PT_LOAD) segments of a 32- or 64-bit ELF file.
pub fn segments(elf: &[u8]) -> impl Iterator<Item = Segment> + '_ {
    let is64 = elf[4] == 2;
    let (phoff, phentsize, phnum) = if is64 {
        (rd64(elf, 32), rd16(elf, 54) as u64, rd16(elf, 56) as u64)
    } else {
        (rd32(elf, 28) as u64, rd16(elf, 42) as u64, rd16(elf, 44) as u64)
    };
    (0..phnum).filter_map(move |i| {
        let h = &elf[(phoff + i * phentsize) as usize..];
        if rd32(h, 0) != PT_LOAD {
            return None;
        }
        Some(if is64 {
            Segment { offset: rd64(h, 8), vaddr: rd64(h, 16), paddr: rd64(h, 24), filesz: rd64(h, 32), memsz: rd64(h, 40) }
        } else {
            Segment { offset: rd32(h, 4) as u64, vaddr: rd32(h, 8) as u64, paddr: rd32(h, 12) as u64,
                filesz: rd32(h, 16) as u64, memsz: rd32(h, 20) as u64 }
        })
    })
}

/// A kernel's physical span, where the shim loads its segments: (lowest
/// address, size in memory).
pub fn phys_span(elf: &[u8]) -> (u64, u64) {
    let (lo, hi) = segments(elf).fold((u64::MAX, 0), |(lo, hi), s| (lo.min(s.paddr), hi.max(s.paddr.saturating_add(s.memsz))));
    (lo, hi.saturating_sub(lo))
}

/// The bytes seL4 moves root's image into, as its boot code counts them
/// (elf_getMemoryBounds and load_boot_module in src/arch/x86/kernel):
/// the virtual span of the PT_LOAD segments that take memory, its end
/// rounded up to a page.  The physical addresses do not count, and nor
/// does a segment of no size wherever it says it is.  None for an image
/// seL4 refuses: no such segment, or one past the address space.
pub fn root_size(elf: &[u8]) -> Option<u64> {
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for s in segments(elf).filter(|s| s.memsz > 0) {
        lo = lo.min(s.vaddr);
        hi = hi.max(s.vaddr.checked_add(s.memsz)?);
    }
    if hi == 0 {
        return None;
    }
    hi.checked_next_multiple_of(PAGE)?.checked_sub(lo)
}

/// Where root's image ends when seL4 moves it to the page after a kernel
/// at `kernel_lo`, `kernel_size` bytes, if that is within `slot_end`:
/// None when it would run past the slot (or past the address space).
pub fn root_end_in_slot(kernel_lo: u64, kernel_size: u64, root_size: u64, slot_end: u64) -> Option<u64> {
    let end = kernel_lo.checked_add(kernel_size)?.checked_next_multiple_of(PAGE)?.checked_add(root_size)?;
    (end <= slot_end).then_some(end)
}
