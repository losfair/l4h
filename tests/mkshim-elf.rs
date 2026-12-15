// The spans l4h-mkshim places kernels and root by.  Run with
// tests/run-acstest.sh; no hardware is needed.
#[path = "../boot/l4h-mkshim/src/elf.rs"]
mod elf;

const PAGE: u64 = 4096;
const MIB: u64 = 1 << 20;

/// A 64-bit ELF file of these (type, vaddr, paddr, memsz) program headers.
fn elf64(phdrs: &[(u32, u64, u64, u64)]) -> Vec<u8> {
    let mut b = vec![0u8; 64 + 56 * phdrs.len()];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (i, &(ty, vaddr, paddr, memsz)) in phdrs.iter().enumerate() {
        let h = &mut b[64 + 56 * i..];
        h[..4].copy_from_slice(&ty.to_le_bytes());
        h[16..24].copy_from_slice(&vaddr.to_le_bytes());
        h[24..32].copy_from_slice(&paddr.to_le_bytes());
        h[40..48].copy_from_slice(&memsz.to_le_bytes());
    }
    b
}

const LOAD: u32 = 1;

/// seL4 moves root by its virtual span, so a root linked with physical
/// addresses (LMAs) packed closer than its virtual ones (VMAs) needs the
/// virtual span's room: the shim counted the physical one.
#[test]
fn root_is_sized_by_its_virtual_span_as_sel4_moves_it() {
    let root = elf64(&[(LOAD, 0x20_0000, 0x20_0000, 0x10_0000), (LOAD, 0x80_0000, 0x30_0000, 0x1234)]);
    assert_eq!(elf::phys_span(&root), (0x20_0000, 0x10_1234));
    assert_eq!(elf::root_size(&root), Some(0x80_2000 - 0x20_0000));
}

/// A segment that takes no memory is skipped wherever it says it is, and
/// other program headers do not count.
#[test]
fn segments_of_no_size_and_other_types_do_not_count() {
    let root = elf64(&[(LOAD, 0x20_0000, 0x20_0000, 0x3000), (LOAD, 0x7000_0000, 0x7000_0000, 0), (6, 0x10_0000, 0x10_0000, 0x40)]);
    assert_eq!(elf::root_size(&root), Some(0x3000));
    assert_eq!(elf::root_size(&elf64(&[(LOAD, 0x20_0000, 0x20_0000, 0)])), None, "no image to load");
    assert_eq!(elf::root_size(&elf64(&[(LOAD, u64::MAX - 0xfff, 0, 0x2000)])), None, "past the address space");
}

/// The end rounds up to a page: a byte past one takes the next.
#[test]
fn the_end_rounds_up_to_a_page() {
    assert_eq!(elf::root_size(&elf64(&[(LOAD, 0x20_0000, 0x20_0000, PAGE + 1)])), Some(2 * PAGE));
    assert_eq!(elf::root_size(&elf64(&[(LOAD, 0x20_0000, 0x20_0000, PAGE)])), Some(PAGE));
}

/// Kernel 1's slot (64 MiB from 80 MiB): a kernel and root that exactly
/// fill it fit, a page more does not, and a kernel ending within a page
/// pushes root to the next.
#[test]
fn a_kernel_and_root_fit_their_slot_exactly_or_not_at_all() {
    let (lo, end) = (80 * MIB, 144 * MIB);
    let kernel = 9 * MIB + 0x8_000;
    let room = end - lo - kernel;
    assert_eq!(elf::root_end_in_slot(lo, kernel, room, end), Some(end));
    assert_eq!(elf::root_end_in_slot(lo, kernel, room + PAGE, end), None);
    assert_eq!(elf::root_end_in_slot(lo, kernel - 1, room, end), Some(end), "rounded up to the same page");
    assert_eq!(elf::root_end_in_slot(lo, kernel + 1, room, end), None, "root starts a page later");
    // The run that overran 32 MiB slots: a 9.3 MiB kernel, a 27.85 MiB root.
    assert_eq!(elf::root_end_in_slot(48 * MIB, 0x94_2000, 0x1bd_a000, 80 * MIB), None);
    assert_eq!(elf::root_end_in_slot(80 * MIB, 0x94_2000, 0x1bd_a000, 144 * MIB), Some(80 * MIB + 0x94_2000 + 0x1bd_a000));
    assert_eq!(elf::root_end_in_slot(u64::MAX - PAGE, PAGE, PAGE, u64::MAX), None, "no overflow");
}

/// A 32-bit ELF file's headers are read too (the shim's own kernels are
/// 64-bit, a loader's may not be).
#[test]
fn a_32_bit_file_is_read() {
    let mut b = vec![0u8; 52 + 32];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 1;
    b[28..32].copy_from_slice(&52u32.to_le_bytes());
    b[42..44].copy_from_slice(&32u16.to_le_bytes());
    b[44..46].copy_from_slice(&1u16.to_le_bytes());
    let h = &mut b[52..];
    h[..4].copy_from_slice(&LOAD.to_le_bytes());
    h[8..12].copy_from_slice(&0x40_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&0x10_0000u32.to_le_bytes());
    h[20..24].copy_from_slice(&0x1800u32.to_le_bytes());
    assert!(elf::valid(&b));
    assert_eq!(elf::phys_span(&b), (0x10_0000, 0x1800));
    assert_eq!(elf::root_size(&b), Some(0x2000));
}
