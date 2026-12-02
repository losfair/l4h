// SPDX-License-Identifier: GPL-2.0-only
//! AArch64 FL4 UEFI handoff for `l4h-fl4-efi` using the pinned `fl4-bootinfo`
//! protocol (`kernel/fl4/REVISION`), without patching FL4.

use alloc::string::String;
use core::arch::asm;
use core::ffi::{CStr, c_void};
use core::fmt::Write as _;
use core::marker::PhantomData;
use core::ptr::NonNull;

use fl4_bootinfo::elf::{self, Layout};
use fl4_bootinfo::{
    BootInfo, CMDLINE_LEN, KERNEL_REGION_TOP, KERNEL_VBASE, LOAD_TOP, MAGIC, MAX_MODULES,
    MemRegion, Module, NAME_LEN, ROOT_TAIL_MIN, RootTask, USER_END, VERSION, mem,
};
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryAttribute;
use uefi::{CString16, Guid, Status, guid};

const PAGE: u64 = 4096;
const MB2: u64 = 2 << 20;
const TABLE_PAGES: u64 = 10;
const DESCRIPTOR_MIN: usize = 40;

const ACPI2_GUID: Guid = guid!("8868e871-e4f1-11d3-bc22-0080c73c8881");
const ACPI_GUID: Guid = guid!("eb9d2d30-2d88-11d3-9a16-0090273fc14d");
const DTB_GUID: Guid = guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
const EFI_TCG2_PROTOCOL_GUID: Guid = guid!("607f766c-7455-42be-930b-e4d76db2720f");
const EFI_TCG2_FINAL_EVENTS_TABLE_GUID: Guid = guid!("1e2ed096-30e2-4254-bd89-863bbef82325");

const MAX_EVENT_LOG: usize = 1 << 20;
const FINAL_SLACK: usize = 64 << 10;
const EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2: u32 = 1;
const EFI_TCG2_EVENT_LOG_FORMAT_TCG_2: u32 = 2;
const TPM_LOG_TRUNCATED: u64 = 1 << 0;
const TPM_LOG_TCG_1_2: u64 = 1 << 1;
const MAX_ALGS: usize = 16;
const EV_NO_ACTION: u32 = 3;
const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";
const PCR_EVENT_LEN: usize = 32;
const FINAL_HEADER: usize = 16;

pub struct Firmware<'a> {
    image: *mut c_void,
    _marker: PhantomData<&'a ()>,
}

pub unsafe fn with_firmware(
    image: *mut c_void,
    _system: *mut c_void,
    load: impl FnOnce(&Firmware<'_>) -> usize,
) -> usize {
    let _ = boot::set_watchdog_timer(0, 0x10000, None);
    load(&Firmware {
        image,
        _marker: PhantomData,
    })
}

impl Firmware<'_> {
    pub fn is_tdx(&self) -> bool {
        false
    }

    pub fn measure_cc_file(&self, _name: &[u8], _bytes: &[u8]) -> Result<(), usize> {
        Ok(())
    }

    pub fn print(&self, args: core::fmt::Arguments<'_>) {
        let mut s = String::new();
        let _ = s.write_fmt(args);
        let mut units = alloc::vec::Vec::with_capacity(s.len() + 3);
        for ch in s.chars() {
            if ch == '\n' {
                units.push(b'\r' as u16);
                units.push(b'\n' as u16);
            } else {
                let code = ch as u32;
                units.push(if code != 0 && code <= 0xffff {
                    code as u16
                } else {
                    b'?' as u16
                });
            }
        }
        units.push(b'\r' as u16);
        units.push(b'\n' as u16);
        units.push(0);
        if let Ok(msg) = CString16::try_from(units) {
            uefi::system::with_stdout(|out| {
                let _ = out.output_string(&msg);
            });
        }
    }

    pub unsafe fn boot_with_cmdline(
        &self,
        kernel: &[u8],
        modules: &[(&[u8], &[u8])],
        cmdline: &CStr,
    ) -> ! {
        if modules.is_empty() || modules.len() - 1 > MAX_MODULES {
            fail(self, "invalid number of boot modules");
        }
        let kl = match elf::check(kernel, KERNEL_VBASE, KERNEL_REGION_TOP) {
            Some(l) => Layout {
                v_start: KERNEL_VBASE,
                ..l
            },
            None => fail(self, "invalid AArch64 FL4 kernel image"),
        };
        let Some((tables_off, bi_off, region_len)) = fl4_bootinfo::kernel_region_layout(
            kl.size(),
            TABLE_PAGES * PAGE,
            core::mem::size_of::<BootInfo>() as u64,
            PAGE,
            MB2,
        ) else {
            fail(self, "kernel region past level-0 entry 510");
        };
        let region = alloc_aligned(self, region_len);
        load_segments(kernel, &kl, region);
        let (ttbr0, ttbr1) = build_tables(self, region + tables_off, region, region_len);
        let bi = unsafe { &mut *((region + bi_off) as *mut BootInfo) };
        unsafe {
            core::ptr::write_bytes(
                bi as *mut BootInfo as *mut u8,
                0,
                core::mem::size_of::<BootInfo>(),
            );
        }
        bi.magic = MAGIC;
        bi.version = VERSION;
        bi.region_paddr = region;
        bi.region_len = region_len;
        bi.ttbr0 = ttbr0;
        bi.ttbr1 = ttbr1;

        let cmd = cmdline.to_bytes();
        if cmd.len() >= CMDLINE_LEN {
            fail(self, "kernel command line too long");
        }
        bi.cmdline[..cmd.len()].copy_from_slice(cmd);

        let root_file = modules[0].1;
        let rl = match elf::check(root_file, 0, USER_END - ROOT_TAIL_MIN) {
            Some(l) => l,
            None => fail(self, "invalid AArch64 root task image"),
        };
        let root_pa = alloc_pages(self, rl.size() / PAGE);
        load_segments(root_file, &rl, root_pa);
        bi.root = RootTask {
            p_start: root_pa,
            p_end: root_pa + rl.size(),
            v_start: rl.v_start,
            entry: rl.entry,
        };

        for (i, &(name, bytes)) in modules[1..].iter().enumerate() {
            let pages = (bytes.len() as u64).div_ceil(PAGE).max(1);
            let pa = alloc_pages(self, pages);
            unsafe {
                core::ptr::write_bytes(pa as *mut u8, 0, (pages * PAGE) as usize);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), pa as *mut u8, bytes.len());
            }
            let mut mod_name = [0u8; NAME_LEN];
            for (dst, &src) in mod_name.iter_mut().take(NAME_LEN - 1).zip(name) {
                *dst = src;
            }
            bi.modules[i] = Module {
                paddr: pa,
                size: bytes.len() as u64,
                name: mod_name,
            };
            bi.n_modules += 1;
        }

        let (rsdp, dtb) = uefi::system::with_config_table(|tables| {
            let mut acpi2 = 0u64;
            let mut acpi1 = 0u64;
            let mut fdt = 0u64;
            for entry in tables {
                if entry.guid == ACPI2_GUID {
                    acpi2 = entry.address as u64;
                } else if entry.guid == ACPI_GUID {
                    acpi1 = entry.address as u64;
                } else if entry.guid == DTB_GUID {
                    fdt = entry.address as u64;
                }
            }
            (if acpi2 != 0 { acpi2 } else { acpi1 }, fdt)
        });
        bi.rsdp = rsdp;
        bi.dtb = dtb;
        if bi.dtb != 0 {
            let h = unsafe { core::slice::from_raw_parts(bi.dtb as *const u8, 8) };
            bi.dtb_len = u32::from_be_bytes(h[4..8].try_into().unwrap()) as u64;
        }

        // Copy the TPM event log out of boot services memory before
        // ExitBootServices, leaving room for final events appended below.
        let tpm = collect_tpm_log(self).and_then(|t| {
            let pages = t.capacity().div_ceil(PAGE);
            match try_alloc_pages(pages) {
                Ok(pa) => {
                    // Whole pages go to user space: clear any prior contents.
                    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, (pages * PAGE) as usize) };
                    t.copy_main(pa);
                    let (size, flags) = t.record();
                    bi.tpm_log_paddr = pa;
                    bi.tpm_log_size = size;
                    bi.tpm_log_flags = flags;
                    Some((t, pa))
                }
                Err(_) => {
                    self.print(format_args!(
                        "l4h-efi: no memory for the TPM event log: not passed on"
                    ));
                    None
                }
            }
        });

        // Explicit GetMemoryMap -> convert_mmap -> ExitBootServices retry loop
        // per UEFI 2.10 §7.4: after the first failed ExitBootServices call, no
        // boot services other than GetMemoryMap / ExitBootServices may be called.
        let st = uefi::table::system_table_raw()
            .unwrap_or_else(|| fail(self, "missing UEFI system table"))
            .as_ptr();
        let bs = unsafe { (*st).boot_services };
        if bs.is_null() {
            fail(self, "missing UEFI boot services");
        }
        let mut size = 0usize;
        let mut key = 0usize;
        let mut dsize = 0usize;
        let mut dver = 0u32;
        let r = unsafe {
            ((*bs).get_memory_map)(
                &mut size,
                core::ptr::null_mut(),
                &mut key,
                &mut dsize,
                &mut dver,
            )
        };
        if r != Status::BUFFER_TOO_SMALL && r != Status::SUCCESS {
            fail(self, "GetMemoryMap");
        }
        let cap = mmap_capacity(size, dsize).unwrap_or_else(|| fail(self, "GetMemoryMap"));
        let buf = alloc_pages(self, (cap as u64).div_ceil(PAGE));
        let mut tries = 0usize;
        loop {
            size = cap;
            let r = unsafe {
                ((*bs).get_memory_map)(&mut size, buf as *mut _, &mut key, &mut dsize, &mut dver)
            };
            if r != Status::SUCCESS || size > cap {
                handoff_failed(self, tries, "GetMemoryMap");
            }
            let map = unsafe { core::slice::from_raw_parts(buf as *const u8, size) };
            bi.n_mmap = match convert_mmap_raw(map, dsize, &mut bi.mmap) {
                Some(n) => n as u64,
                None => handoff_failed(
                    self,
                    tries,
                    "invalid EFI memory map (descriptor size, overflow, or too many entries)",
                ),
            };
            if unsafe { ((*bs).exit_boot_services)(self.image, key) } == Status::SUCCESS {
                break;
            }
            tries += 1;
            if tries > 8 {
                handoff_failed(self, tries, "ExitBootServices");
            }
        }

        // No boot services from here on. Append events logged during
        // ExitBootServices before cleaning the buffer to PoC.
        if let Some((t, pa)) = &tpm {
            let (size, flags) = t.finish(*pa);
            bi.tpm_log_size = size;
            bi.tpm_log_flags = flags;
        }

        clean(region, region_len);
        clean(bi.root.p_start, bi.root.p_end - bi.root.p_start);
        for i in 0..bi.n_modules as usize {
            let clean_len = bi.modules[i].size.div_ceil(PAGE).max(1) * PAGE;
            clean(bi.modules[i].paddr, clean_len);
        }
        if bi.tpm_log_paddr != 0 {
            clean(bi.tpm_log_paddr, bi.tpm_log_size.div_ceil(PAGE) * PAGE);
        }
        unsafe { enter(region, bi_off) }
    }
}

fn fail(fw: &Firmware<'_>, msg: &str) -> ! {
    fw.print(format_args!("l4h-efi: {msg}"));
    halt_forever()
}

fn handoff_failed(fw: &Firmware<'_>, tries: usize, msg: &str) -> ! {
    if tries == 0 {
        fail(fw, msg);
    }
    halt_forever()
}

fn halt_forever() -> ! {
    loop {
        unsafe { asm!("msr daifset, #0xf", "wfi", options(nomem, nostack)) };
    }
}

fn try_alloc_pages(pages: u64) -> Result<u64, Status> {
    boot::allocate_pages(
        AllocateType::MaxAddress(LOAD_TOP - 1),
        MemoryType::LOADER_DATA,
        pages as usize,
    )
    .map(|ptr| ptr.as_ptr() as u64)
    .map_err(|e| e.status())
}

fn alloc_pages(fw: &Firmware<'_>, pages: u64) -> u64 {
    match try_alloc_pages(pages) {
        Ok(pa) => pa,
        Err(_) => fail(fw, "out of memory"),
    }
}

fn alloc_aligned(fw: &Firmware<'_>, len: u64) -> u64 {
    let pages = len / PAGE;
    let extra = MB2 / PAGE;
    let p = alloc_pages(fw, pages + extra);
    let a = (p + MB2 - 1) & !(MB2 - 1);
    if a > p {
        let _ = unsafe {
            boot::free_pages(NonNull::new_unchecked(p as *mut u8), ((a - p) / PAGE) as usize)
        };
    }
    let tail = (p + (pages + extra) * PAGE) - (a + len);
    if tail > 0 {
        let _ = unsafe {
            boot::free_pages(
                NonNull::new_unchecked((a + len) as *mut u8),
                (tail / PAGE) as usize,
            )
        };
    }
    a
}

fn load_segments(elf: &[u8], l: &Layout, dest: u64) {
    let d = unsafe { core::slice::from_raw_parts_mut(dest as *mut u8, l.size() as usize) };
    elf::load(elf, l, d);
}

fn build_tables(fw: &Firmware<'_>, tables: u64, pa: u64, len: u64) -> (u64, u64) {
    unsafe { core::ptr::write_bytes(tables as *mut u8, 0, (TABLE_PAGES * PAGE) as usize) };
    let mut used = 2;
    let mut alloc = || {
        if used == TABLE_PAGES {
            fail(fw, "boot page tables exhausted");
        }
        used += 1;
        tables + (used - 1) * PAGE
    };
    let slot = |table: u64, va: u64, shift: u64| (table + ((va >> shift) & 511) * 8) as *mut u64;
    let block = |p: u64| p | 1 | (3 << 8) | (1 << 10);
    let mut next = |table: u64, va: u64, shift: u64| {
        let e = slot(table, va, shift);
        let v = unsafe { e.read_volatile() };
        if v & 1 != 0 {
            return v & 0x0000_ffff_ffff_f000;
        }
        let t = alloc();
        unsafe { e.write_volatile(t | 3) };
        t
    };
    for (root, va) in [(tables, pa), (tables + PAGE, KERNEL_VBASE)] {
        let mut off = 0;
        while off < len {
            let v = va + off;
            let l1 = next(root, v, 39);
            let l2 = next(l1, v, 30);
            unsafe { slot(l2, v, 21).write_volatile(block(pa + off)) };
            off += MB2;
        }
    }
    (tables, tables + PAGE)
}

fn mmap_capacity(size: usize, stride: usize) -> Option<usize> {
    size.checked_add(stride.max(48).checked_mul(16)?)
}

fn mem_kind(ty: u32) -> u32 {
    match ty {
        // Loader code/data, boot services code/data, conventional.
        1 | 2 | 3 | 4 | 7 => mem::FREE,
        // Runtime services, ACPI, persistent memory.
        5 | 6 | 9 | 10 | 14 => mem::FIRMWARE,
        _ => mem::OTHER,
    }
}

fn convert_mmap_raw(map: &[u8], stride: usize, out: &mut [MemRegion]) -> Option<usize> {
    if stride < DESCRIPTOR_MIN || map.len() % stride != 0 {
        return None;
    }
    let mut n = 0usize;
    for chunk in map.chunks_exact(stride) {
        let ty = u32::from_le_bytes(chunk[0..4].try_into().ok()?);
        let base = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
        let pages = u64::from_le_bytes(chunk[24..32].try_into().ok()?);
        let att = u64::from_le_bytes(chunk[32..40].try_into().ok()?);
        let len = pages.checked_mul(PAGE)?;
        base.checked_add(len)?;
        let e = MemRegion {
            base,
            len,
            kind: mem_kind(ty),
            cacheable: u32::from((att & MemoryAttribute::WRITE_BACK.bits()) != 0),
        };
        if n > 0 {
            let p = &mut out[n - 1];
            if p.kind == e.kind && p.cacheable == e.cacheable && p.base + p.len == e.base {
                p.len += e.len;
                continue;
            }
        }
        *out.get_mut(n)? = e;
        n += 1;
    }
    Some(n)
}

#[repr(C)]
struct Tcg2Protocol {
    get_capability: usize,
    get_event_log: extern "efiapi" fn(*mut Tcg2Protocol, u32, *mut u64, *mut u64, *mut u8) -> Status,
}

struct RawMem {
    base: u64,
    limit: usize,
}

impl RawMem {
    fn bytes(&self, off: usize, n: usize) -> Option<&[u8]> {
        let end = off.checked_add(n)?;
        if self.base == 0 || end > self.limit {
            return None;
        }
        let p = self.base.checked_add(off as u64)?;
        p.checked_add(n as u64)?;
        Some(unsafe { core::slice::from_raw_parts(p as *const u8, n) })
    }

    fn rd16(&self, off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(off, 2)?.try_into().ok()?))
    }

    fn rd32(&self, off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(off, 4)?.try_into().ok()?))
    }

    fn rd64(&self, off: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(off, 8)?.try_into().ok()?))
    }
}

#[derive(Clone, Copy)]
struct AlgTable {
    n: usize,
    algs: [(u16, u16); MAX_ALGS],
}

impl AlgTable {
    const EMPTY: AlgTable = AlgTable {
        n: 0,
        algs: [(0, 0); MAX_ALGS],
    };

    fn digest_size(&self, alg: u16) -> Option<usize> {
        self.algs[..self.n]
            .iter()
            .find(|a| a.0 == alg)
            .map(|a| a.1 as usize)
    }
}

#[derive(Clone, Copy)]
struct LogInfo {
    len: usize,
    algs: AlgTable,
}

#[derive(Clone, Copy)]
struct FinalSnapshot {
    nr_events: u64,
    bytes: usize,
}

struct TpmLog {
    location: u64,
    log: LogInfo,
    flags: u64,
    final_table: u64,
    snap: Option<FinalSnapshot>,
}

impl TpmLog {
    fn capacity(&self) -> u64 {
        (self.log.len + FINAL_SLACK).min(MAX_EVENT_LOG) as u64
    }

    fn copy_main(&self, dst: u64) {
        unsafe {
            core::ptr::copy_nonoverlapping(self.location as *const u8, dst as *mut u8, self.log.len);
        }
    }

    fn record(&self) -> (u64, u64) {
        (self.log.len as u64, self.flags)
    }

    fn finish(&self, dst: u64) -> (u64, u64) {
        let mut flags = self.flags;
        let mut len = self.log.len;
        if let Some(snap) = &self.snap {
            let m = RawMem {
                base: self.final_table,
                limit: MAX_EVENT_LOG,
            };
            let buf = unsafe {
                core::slice::from_raw_parts_mut(dst as *mut u8, self.capacity() as usize)
            };
            let (l, lost) = append_final(&m, &self.log.algs, snap, buf, len);
            len = l;
            if lost {
                flags |= TPM_LOG_TRUNCATED;
            }
        }
        (len as u64, flags)
    }
}

fn spec_id(m: &RawMem) -> Option<(usize, AlgTable)> {
    if m.rd32(4)? != EV_NO_ACTION {
        return None;
    }
    let size = m.rd32(28)? as usize;
    let len = PCR_EVENT_LEN.checked_add(size)?;
    if len > MAX_EVENT_LOG {
        return None;
    }
    let ev = m.bytes(PCR_EVENT_LEN, size)?;
    if ev.len() < 28 || &ev[..16] != SPEC_ID_SIGNATURE {
        return None;
    }
    let n = u32::from_le_bytes(ev[24..28].try_into().ok()?) as usize;
    if n == 0 || n > MAX_ALGS || 28 + 4 * n > ev.len() {
        return None;
    }
    let mut t = AlgTable::EMPTY;
    for i in 0..n {
        let e = &ev[28 + 4 * i..32 + 4 * i];
        t.algs[i] = (
            u16::from_le_bytes([e[0], e[1]]),
            u16::from_le_bytes([e[2], e[3]]),
        );
    }
    t.n = n;
    Some((len, t))
}

fn event2_len(m: &RawMem, off: usize, algs: &AlgTable) -> Option<usize> {
    let ty = m.rd32(off.checked_add(4)?)?;
    let count = m.rd32(off.checked_add(8)?)? as usize;
    if count > algs.n {
        return None;
    }
    let mut p = off.checked_add(12)?;
    for _ in 0..count {
        let size = algs.digest_size(m.rd16(p)?)?;
        p = p.checked_add(2)?.checked_add(size)?;
    }
    let size = m.rd32(p)?;
    if ty == 0 && size == 0 {
        return None;
    }
    let end = p.checked_add(4)?.checked_add(size as usize)?;
    let len = end - off;
    if len > MAX_EVENT_LOG {
        return None;
    }
    m.bytes(off, len)?;
    Some(len)
}

fn event1_len(m: &RawMem, off: usize) -> Option<usize> {
    let size = m.rd32(off.checked_add(28)?)? as usize;
    let len = PCR_EVENT_LEN.checked_add(size)?;
    if len > MAX_EVENT_LOG {
        return None;
    }
    m.bytes(off, len)?;
    Some(len)
}

fn main_log(m: &RawMem, location: u64, last_entry: u64, tcg_1_2: bool) -> Option<LogInfo> {
    if location == 0 || last_entry == 0 || last_entry < location {
        return None;
    }
    let last = last_entry - location;
    if last >= MAX_EVENT_LOG as u64 {
        return None;
    }
    let last = last as usize;
    let (algs, last_len) = if tcg_1_2 {
        (AlgTable::EMPTY, event1_len(m, last)?)
    } else {
        let (header, algs) = spec_id(m)?;
        if last == 0 {
            (algs, header)
        } else if last < header {
            return None;
        } else {
            (algs, event2_len(m, last, &algs)?)
        }
    };
    let len = last.checked_add(last_len)?;
    if len > MAX_EVENT_LOG {
        return None;
    }
    Some(LogInfo { len, algs })
}

fn final_snapshot(m: &RawMem, algs: &AlgTable) -> Option<FinalSnapshot> {
    if m.rd64(0)? != 1 {
        return None;
    }
    let nr_events = m.rd64(8)?;
    let mut off = FINAL_HEADER;
    let mut i = 0;
    while i < nr_events {
        off = off.checked_add(event2_len(m, off, algs)?)?;
        i += 1;
    }
    Some(FinalSnapshot {
        nr_events,
        bytes: off - FINAL_HEADER,
    })
}

fn append_final(
    m: &RawMem,
    algs: &AlgTable,
    snap: &FinalSnapshot,
    buf: &mut [u8],
    len: usize,
) -> (usize, bool) {
    let nr = match (m.rd64(0), m.rd64(8)) {
        (Some(1), Some(nr)) => nr,
        _ => return (len, true),
    };
    if nr == snap.nr_events {
        return (len, false);
    }
    if nr < snap.nr_events {
        return (len, true);
    }
    let Some(mut off) = FINAL_HEADER.checked_add(snap.bytes) else {
        return (len, true);
    };
    let mut len = len;
    let mut i = snap.nr_events;
    while i < nr {
        let Some(l) = event2_len(m, off, algs) else {
            return (len, true);
        };
        let Some(end) = len.checked_add(l).filter(|&e| e <= buf.len()) else {
            return (len, true);
        };
        let Some(ev) = m.bytes(off, l) else {
            return (len, true);
        };
        buf[len..end].copy_from_slice(ev);
        len = end;
        off += l;
        i += 1;
    }
    (len, false)
}

fn locate_tcg2() -> Option<*mut Tcg2Protocol> {
    let st = uefi::table::system_table_raw()?.as_ptr();
    let bs = unsafe { (*st).boot_services };
    if bs.is_null() {
        return None;
    }
    let mut p = core::ptr::null_mut();
    let r = unsafe { ((*bs).locate_protocol)(&EFI_TCG2_PROTOCOL_GUID, core::ptr::null_mut(), &mut p) };
    (r == Status::SUCCESS && !p.is_null()).then_some(p as *mut Tcg2Protocol)
}

fn config_table_addr(guid: Guid) -> u64 {
    uefi::system::with_config_table(|tables| {
        for entry in tables {
            if entry.guid == guid {
                return entry.address as u64;
            }
        }
        0
    })
}

fn collect_tpm_log(fw: &Firmware<'_>) -> Option<TpmLog> {
    let Some(tcg) = locate_tcg2() else {
        return None;
    };
    for (format, tcg_1_2) in [
        (EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, false),
        (EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2, true),
    ] {
        let (mut location, mut last, mut truncated) = (0u64, 0u64, 0u8);
        let r = unsafe { ((*tcg).get_event_log)(tcg, format, &mut location, &mut last, &mut truncated) };
        if r != Status::SUCCESS {
            continue;
        }
        if location == 0 || last == 0 {
            fw.print(format_args!("l4h-efi: TPM event log is empty"));
            return None;
        }
        let final_table = if tcg_1_2 {
            0
        } else {
            config_table_addr(EFI_TCG2_FINAL_EVENTS_TABLE_GUID)
        };
        let m = RawMem {
            base: location,
            limit: MAX_EVENT_LOG,
        };
        let Some(log) = main_log(&m, location, last, tcg_1_2) else {
            fw.print(format_args!(
                "l4h-efi: TPM event log at {location:#x} does not parse: not passed on"
            ));
            return None;
        };
        let mut flags = if tcg_1_2 { TPM_LOG_TCG_1_2 } else { 0 };
        if truncated != 0 {
            flags |= TPM_LOG_TRUNCATED;
        }
        let mut snap = None;
        if final_table != 0 {
            snap = final_snapshot(
                &RawMem {
                    base: final_table,
                    limit: MAX_EVENT_LOG,
                },
                &log.algs,
            );
            if snap.is_none() {
                fw.print(format_args!(
                    "l4h-efi: TPM final events table does not parse: the log may end early"
                ));
                flags |= TPM_LOG_TRUNCATED;
            }
        } else if !tcg_1_2 {
            flags |= TPM_LOG_TRUNCATED;
        }
        return Some(TpmLog {
            location,
            log,
            flags,
            final_table,
            snap,
        });
    }
    fw.print(format_args!(
        "l4h-efi: TPM GetEventLog failed, no TPM event log"
    ));
    None
}

fn clean(start: u64, len: u64) {
    let line = 4u64
        << ((unsafe {
            let v: u64;
            asm!("mrs {}, ctr_el0", out(reg) v);
            v
        } >> 16)
            & 0xf);
    let mut a = start & !(line - 1);
    while a < start + len {
        unsafe { asm!("dc cvac, {}", in(reg) a) };
        a += line;
    }
    unsafe { asm!("dsb sy") };
}

unsafe fn enter(entry: u64, arg: u64) -> ! {
    unsafe {
        asm!(
            "msr daifset, #0xf",
            "mrs x9, CurrentEL",
            "lsr x9, x9, #2",
            "cmp x9, #2",
            "b.eq 2f",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "bic x9, x9, #(1 << 2)",
            "bic x9, x9, #(1 << 12)",
            "msr sctlr_el1, x9",
            "b 3f",
            "2:",
            "mrs x9, sctlr_el2",
            "bic x9, x9, #1",
            "bic x9, x9, #(1 << 2)",
            "bic x9, x9, #(1 << 12)",
            "msr sctlr_el2, x9",
            "3:",
            "isb",
            "ic iallu",
            "dsb sy",
            "isb",
            "mov x0, x11",
            "br x10",
            in("x10") entry,
            in("x11") arg,
            options(noreturn)
        );
    }
}
