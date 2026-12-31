// SPDX-License-Identifier: GPL-2.0-only
//! The flags service's permission, instance and ordering contract.
use l4h_host::trust::*;
use std::sync::Arc;

fn bits(ns: &[usize]) -> [u64; 4] {
    let mut b = [0; 4];
    for &n in ns { b[n / 64] |= 1 << (n % 64); }
    b
}
/// An update for `instance`, the guest's registered one.
fn update(e: &mut FlagsEntry, from: Sender, op: u64, instance: u64, ns: &[usize], flags: u64) -> Result<Flags, l4h_host::errno::Errno> {
    registered(e, from, op, instance, instance, ns, flags)
}
fn registered(e: &mut FlagsEntry, from: Sender, op: u64, instance: u64, registered: u64, ns: &[usize], flags: u64)
    -> Result<Flags, l4h_host::errno::Errno> {
    // Exclusive reference serializes writers as the endpoint does.
    unsafe { e.update(from, op, instance, registered, bits(ns), flags) }
}

#[test]
fn ranges_and_badges_cannot_be_bypassed() {
    let mut e = FlagsEntry::new();
    for n in 0..256 {
        let b = bits(&[n]);
        let before = e.read();
        let guest = unsafe { e.update(Sender::Trustd, FLAGS_ACT, 1, 1, b, 0) };
        assert_eq!(guest.is_ok(), n >= 64);
        if n < 64 { assert_eq!(e.read(), before); }
        let seal = update(&mut e, Sender::Trustd, FLAGS_SEAL, 1, &[n], 0);
        // Of the host bits only 0 (CONSOLE_IN) is defined; 1 (once
        // CONSOLE_OUT) to 63 are reserved.
        assert_eq!(seal.is_ok(), n == 0 || n >= 128);
        if (1..64).contains(&n) { assert_eq!(seal, Err(22)); }
    }
    // An unknown caller never reaches update: the endpoint refuses it.
    assert_eq!(Sender::of_badge(99), None);
    for (badge, op, ns, flags) in [
        (Sender::Vmmgr, FLAGS_SEAL, vec![0], 0),
        (Sender::Vmmgr, FLAGS_ACT, vec![0], 1),
        (Sender::Vmmgr, FLAGS_ACT, vec![128], 0),
        // Root only says hello.
        (Sender::Root, FLAGS_ACT, vec![0], 0),
        (Sender::Root, FLAGS_SEAL, vec![0], 0),
        (Sender::Trustd, FLAGS_ACT, vec![64, 140], 1),
        (Sender::Trustd, FLAGS_ACT, vec![140], 2),
        (Sender::Trustd, FLAGS_SEAL, vec![140], 1),
        (Sender::Trustd, 99, vec![], 0),
    ] {
        let before = e.read();
        assert_eq!(update(&mut e, badge, op, 99, &ns, flags), Err(22));
        assert_eq!(e.read(), before, "invalid call replaced a live instance");
    }
}

#[test]
fn all_or_nothing_and_at_most_once() {
    let mut e = FlagsEntry::new();
    update(&mut e, Sender::Trustd, FLAGS_SEAL, 1, &[130], 0).unwrap();
    let before = e.read();
    assert_eq!(update(&mut e, Sender::Trustd, FLAGS_ACT, 1, &[131, 130], 0), Err(1));
    assert_eq!(e.read(), before);
    let f = update(&mut e, Sender::Trustd, FLAGS_ACT, 1, &[140, 255], 1).unwrap();
    assert_eq!(f.taint, bits(&[140, 255]));
    assert_eq!(f.seal, bits(&[130, 140, 255]));
    assert_eq!(update(&mut e, Sender::Trustd, FLAGS_ACT, 1, &[140], 1), Err(1));
    assert_eq!(update(&mut e, Sender::Trustd, FLAGS_ACT, 1, &[255], 0), Err(1));
    assert_eq!(e.read(), f);
    assert_eq!(f.bytes().taint[31], 0x80);
}

#[test]
fn instances_are_monotonic_and_reset_only_on_replacement() {
    let mut e = FlagsEntry::new();
    update(&mut e, Sender::Vmmgr, FLAGS_ACT, 8, &[0], 0).unwrap();
    update(&mut e, Sender::Trustd, FLAGS_SEAL, 8, &[0], 0).unwrap();
    let before = e.read();
    assert_eq!(update(&mut e, Sender::Trustd, FLAGS_ACT, 7, &[], 0), Err(3));
    assert_eq!(update(&mut e, Sender::Vmmgr, FLAGS_ACT, 0, &[0], 0), Err(22));
    assert_eq!(e.read(), before);
    assert_eq!(before.for_instance(9).taint, [0; 4]);
    let next = update(&mut e, Sender::Trustd, FLAGS_ACT, 9, &[], 0).unwrap();
    assert_eq!(next, Flags { instance: 9, ..Flags::default() });
    assert_eq!(update(&mut e, Sender::Vmmgr, FLAGS_ACT, 8, &[0], 0), Err(3));
}

#[test]
fn only_the_registered_instance_replaces_an_entry() {
    let mut e = FlagsEntry::new();
    update(&mut e, Sender::Trustd, FLAGS_SEAL, 5, &[0, 130], 0).unwrap();
    let sealed = e.read();
    // Another instance than the running guest's, from either caller,
    // neither empties the entry nor answers for it.
    for from in [Sender::Trustd, Sender::Vmmgr] {
        assert_eq!(registered(&mut e, from, FLAGS_ACT, u64::MAX - 1, 5, &[], 0), Err(3));
        // The instance readers take an unreadable entry for is no guest's.
        assert_eq!(registered(&mut e, from, FLAGS_ACT, u64::MAX, 5, &[], 0), Err(22));
        assert_eq!(registered(&mut e, from, FLAGS_ACT, u64::MAX, 0, &[], 0), Err(22));
        assert_eq!(registered(&mut e, from, FLAGS_ACT, 6, 5, &[], 0), Err(3));
        assert_eq!(e.read(), sealed);
    }
    // trustd answers only running guests: none registered, none answered.
    assert_eq!(registered(&mut e, Sender::Trustd, FLAGS_ACT, 6, 0, &[], 0), Err(3));
    assert_eq!(registered(&mut e, Sender::Trustd, FLAGS_SEAL, 5, 0, &[130], 0), Err(3));
    // vmmgr acts before the guest starts (console input queued then).
    let f = registered(&mut e, Sender::Vmmgr, FLAGS_ACT, 6, 0, &[0], 0).unwrap();
    assert_eq!((f.instance, f.taint[0]), (6, 1));
    // The host actor acts on defined host bits only: bit 1 is reserved.
    assert_eq!(registered(&mut e, Sender::Vmmgr, FLAGS_ACT, 6, 6, &[1], 0).map(|f| f.taint[0]), Err(22));
    assert_eq!(registered(&mut e, Sender::Vmmgr, FLAGS_ACT, 6, 6, &[0], 0).unwrap().taint[0], 1);
    assert_eq!(registered(&mut e, Sender::Vmmgr, FLAGS_ACT, 6, 6, &[0, 1], 0).map(|f| f.taint[0]), Err(22));
}

#[test]
fn cached_host_actions_check_the_seal_first() {
    let mut e = FlagsEntry::new();
    assert_eq!(e.read().acted(1), Ok(false));
    update(&mut e, Sender::Vmmgr, FLAGS_ACT, 1, &[0], 0).unwrap();
    assert_eq!(e.read().acted(1), Ok(true));
    assert_eq!(update(&mut e, Sender::Trustd, FLAGS_SEAL, 1, &[0, 1], 0).map(|f| f.seal[0]), Err(22));
    let f = update(&mut e, Sender::Trustd, FLAGS_SEAL, 1, &[0], 0).unwrap();
    assert_eq!(f.acted(1), Err(1));
    // An in-flight action checked before the seal already has its taint
    // in the answer. A clean seal cannot have passed an action.
    assert_eq!(f.taint[0] & f.seal[0], 1);
}

#[test]
fn readers_never_mix_instances_or_see_a_seal_before_its_taint() {
    let e = Arc::new(FlagsEntry::new());
    let w = e.clone();
    let writer = std::thread::spawn(move || {
        for instance in 1..100_000 {
            let b = [0, 0, instance, !instance];
            // This thread is the sole writer.
            unsafe { w.update(Sender::Trustd, FLAGS_ACT, instance, instance, b, 1) }.unwrap();
        }
    });
    let mut read = 0;
    while !writer.is_finished() {
        // A reader gives up on an entry that stays in the middle of a write
        // (this writer never rests); what it does read is consistent.
        let Some(f) = e.try_read() else { continue };
        read += 1;
        assert_eq!(f.taint, f.seal);
        if f.instance != 0 { assert_eq!(f.taint, [0, 0, f.instance, !f.instance]); }
    }
    writer.join().unwrap();
    assert!(read > 0);
    assert_eq!(e.try_read().unwrap().instance, 99_999);
}

#[test]
fn tdx_mode_and_acpi_start_boundary() {
    // Non-TD, TD with usable resources, and TD whose resources failed:
    // the last keeps its TD identity instead of collapsing into TDX_NONE.
    assert_eq!(tdx_mode(false, false), TDX_NONE);
    assert_eq!(tdx_mode(false, true), TDX_NONE);
    assert_eq!(tdx_mode(true, true), TDX_ENABLED);
    assert_eq!(tdx_mode(true, false), TDX_UNAVAILABLE);
    assert_ne!(tdx_mode(true, false), TDX_NONE);

    // In a TD, all TPM start methods are refused (TDX ignores TPM completely);
    // outside a TD, all supported start methods remain allowed.
    assert!(!tpm_start_allowed(true, START_ACPI));
    assert!(!tpm_start_allowed(true, START_CRB));
    assert!(!tpm_start_allowed(true, START_PLUTON));
    assert!(tpm_start_allowed(false, START_ACPI));
    assert!(tpm_start_allowed(false, START_CRB));
    assert!(tpm_start_allowed(false, START_PLUTON));
}

#[test]
fn tpm_mmio_range_isolation() {
    let pci_bars = [(0xfe00_0000u64, 0x20_000u64), (0x80_0000_0000, 0x4000)];
    // Standard CRB/TIS, 64 KiB buffer, unaligned 64 KiB (68 KiB), and fTPM in reserved memory.
    assert!(tpm_range_allowed(0xfed4_0000, 0x1000, &pci_bars));
    assert!(tpm_range_allowed(0xfed4_0000, TPM_CRB_BUF_MAX, &pci_bars));
    assert!(tpm_range_allowed(0xfed4_0000, TPM_RANGE_MAX, &pci_bars));
    assert!(tpm_range_allowed(0x7f80_0000, 0x1000, &pci_bars));
    // Adjacent to PCI BARs without overlapping.
    assert!(tpm_range_allowed(0xfdff_f000, 0x1000, &pci_bars));
    assert!(tpm_range_allowed(0xfe02_0000, 0x1000, &pci_bars));

    // Empty, oversized (> TPM_RANGE_MAX), or wrapping ranges are refused.
    assert!(!tpm_range_allowed(0xfed4_0000, 0, &pci_bars));
    assert!(!tpm_range_allowed(0xfed4_0000, TPM_RANGE_MAX + 0x1000, &pci_bars));
    assert!(!tpm_range_allowed(0xfed4_0000, RANGE_STRIDE, &pci_bars));
    assert!(!tpm_range_allowed(usize::MAX - 0xfff, 0x2000, &pci_bars));

    // Overlapping HPET, I/O APIC, or local APIC / MSI window are refused
    // on x86_64 (whatever the architecture these tests run on).
    let x86 = |base: usize, size: usize| tpm_range_allowed_in(base, size, &X86_TPM_FORBIDDEN, &pci_bars);
    assert!(!x86(HPET_DEFAULT.0 as usize, 0x1000));
    assert!(!x86(IOAPIC_DEFAULT.0 as usize, 0x1000));
    assert!(!x86(LAPIC_MSI.0 as usize, 0x1000));
    assert!(!x86((LAPIC_MSI.0 as usize) - 0x1000, 0x2000));
    assert!(x86(0xfed4_0000, 0x1000));
    #[cfg(target_arch = "x86_64")]
    assert_eq!(TPM_FORBIDDEN, &X86_TPM_FORBIDDEN[..]);

    // Overlapping any PCI memory BAR is refused.
    assert!(!tpm_range_allowed(0xfe00_0000, 0x1000, &pci_bars));
    assert!(!tpm_range_allowed(0xfe01_f000, 0x2000, &pci_bars));
    assert!(!tpm_range_allowed(0x80_0000_2000, 0x1000, &pci_bars));
}

/// trustd's candidates from its kick bits, guest g on bit g % 64: of 128
/// ids, those of the bits kicked, existing or not.
fn kicked(bits: &[usize]) -> u128 {
    let mut c = 0u128;
    for &b in bits {
        for g in kicked_by(b) {
            c |= 1 << g;
        }
    }
    c
}

#[test]
fn only_guests_that_ask_contend_for_trustd() {
    assert_eq!(MAX_RECORDS, 128);
    // Guest 5 asks for a quote; 69 shares its kick bit but does not exist.
    // 70 exists and shares bit 6 with 6, which asks, but has nothing new.
    let exists = |g: usize| [5, 6, 70].contains(&g);
    // Page seq, and the seq answered, per guest (all the same instance).
    let seq = |g: usize| match g { 5 => 3, 6 => 1, 70 => 4, _ => 0 };
    let answered = |g: usize| match g { 5 => 2, 70 => 4, _ => 0 };
    let waiting = |g: usize| exists(g) && new_request(seq(g), 1, 1, answered(g));
    let candidates = kicked(&[5, 6]);
    assert_eq!(candidates, 1 << 5 | 1 << 69 | 1 << 6 | 1 << 70);
    let c = contenders(candidates, waiting);
    assert_eq!(c, 1 << 5 | 1 << 6);
    // trustd's others_waiting for guest 5, as the others were still to be
    // looked at: 6 waits.
    let others = |id: usize, c: u128| c & !(1 << id) != 0;
    assert!(others(5, c));
    // Alone with ids that share its bit and ask nothing, 5 keeps the slot;
    // counting candidates would have made it give way.
    let c = contenders(kicked(&[5]), waiting);
    assert_eq!(c, 1 << 5);
    assert!(!others(5, c));
    assert!(others(5, kicked(&[5])), "what the candidate count did");
    // Every bit kicked, none of the others there: nobody contends.
    let c = contenders(u128::MAX, |g| g == 127);
    assert_eq!(c, 1 << 127);
    assert!(!others(127, c));
    // Only candidates are asked about, once each.
    let mut asked = Vec::new();
    contenders(kicked(&[63]), |g| { asked.push(g); true });
    assert_eq!(asked, [63, 127]);
}

#[test]
fn a_request_is_new_by_its_instance() {
    // Answered seq 4 of instance 7: 4 again is not new, 5 is.
    assert!(!new_request(4, 7, 7, 4));
    assert!(new_request(5, 7, 7, 4));
    // A new guest on the id (instance 8) starts from seq 1: its page's 0 is
    // no request, whatever the last instance was answered.
    assert!(!new_request(0, 8, 7, 4));
    assert!(new_request(4, 8, 7, 4));
    assert!(new_request(1, 8, 7, 4));
}

/// An AArch64 MADT (header, then entries) as QEMU virt with GICv3 and an
/// ITS has it, or with GICv2 and a GICv2m frame.
fn madt(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut t = vec![0u8; 44];
    t[..4].copy_from_slice(b"APIC");
    for e in entries {
        t.extend_from_slice(e);
    }
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    t
}
fn gicc(cpu_if: u64, gicv: u64, gich: u64, gicr: u64) -> Vec<u8> {
    let mut e = vec![0u8; 80];
    e[0] = 0xb;
    e[1] = 80;
    e[32..40].copy_from_slice(&cpu_if.to_le_bytes());
    e[40..48].copy_from_slice(&gicv.to_le_bytes());
    e[48..56].copy_from_slice(&gich.to_le_bytes());
    e[60..68].copy_from_slice(&gicr.to_le_bytes());
    e
}
fn at8(ty: u8, len: u8, base: u64) -> Vec<u8> {
    let mut e = vec![0u8; len as usize];
    e[0] = ty;
    e[1] = len;
    let n = e.len().min(16);
    e[8..n].copy_from_slice(&base.to_le_bytes()[..n - 8]);
    e
}
fn gicr_range(base: u64, len: u32) -> Vec<u8> {
    let mut e = vec![0u8; 16];
    e[0] = 0xe;
    e[1] = 16;
    e[4..12].copy_from_slice(&base.to_le_bytes());
    e[12..16].copy_from_slice(&len.to_le_bytes());
    e
}

#[test]
fn madt_gic_frames() {
    // QEMU virt, GICv3 with an ITS: the distributor, a redistributor range
    // for its CPUs (GICC's GICR 0), the ITS.
    let t = madt(&[
        gicc(0, 0, 0, 0),
        gicc(0, 0, 0, 0),
        at8(0xc, 24, 0x0800_0000),
        gicr_range(0x080a_0000, 0x00f6_0000),
        at8(0xf, 20, 0x0808_0000),
    ]);
    let (r, complete) = madt_gic_ranges(&t, t.len());
    assert!(complete);
    let mut r: Vec<_> = r.iter().copied().collect();
    r.sort();
    assert_eq!(r, vec![(0x0800_0000, GICD_SIZE), (0x0808_0000, 0x0100_0000 - 0x0008_0000)]);
    // GICv2 with per-CPU interfaces and a GICv2m frame, and per-CPU
    // redistributors back to back: merged.
    let t = madt(&[
        gicc(0x0801_0000, 0x0804_0000, 0x0803_0000, 0x1000_0000),
        gicc(0x0801_0000, 0x0804_0000, 0x0803_0000, 0x1000_0000 + GICR_SIZE),
        at8(0xc, 24, 0x0800_0000),
        at8(0xd, 24, 0x0802_0000),
    ]);
    let (r, complete) = madt_gic_ranges(&t, t.len());
    assert!(complete);
    let mut r: Vec<_> = r.iter().copied().collect();
    r.sort();
    assert_eq!(r, vec![
        (0x0800_0000, GICD_SIZE + GICC_SIZE),
        (0x0802_0000, GIC_MSI_SIZE),
        (0x0803_0000, GICC_SIZE),
        (0x0804_0000, GICC_SIZE),
        (0x1000_0000, 2 * GICR_SIZE),
    ]);
    // A truncated table, an entry past its end, an entry too short for
    // its fields: incomplete.
    assert!(!madt_gic_ranges(&t[..t.len() - 1], t.len()).1);
    let mut bad = t.clone();
    bad[44 + 1] = 200;
    assert!(!madt_gic_ranges(&bad, bad.len()).1);
    let short = madt(&[at8(0xc, 12, 0)]);
    assert!(!madt_gic_ranges(&short, short.len()).1);
    // Too short for its type, by a byte (GICC 76, GICD and MSI frame 24,
    // GICR 16, ITS 20); a GICC of 76 bytes (ACPI 5.1) is whole.
    let gicd = at8(0xc, 24, 0x0800_0000);
    for (ty, len) in [(0xbu8, 76u8), (0xc, 24), (0xd, 24), (0xe, 16), (0xf, 20)] {
        let mut e = vec![0u8; len as usize - 1];
        e[0] = ty;
        e[1] = len - 1;
        let t = madt(&[gicd.clone(), e]);
        assert!(!madt_gic_ranges(&t, t.len()).1, "type {ty:#x}");
    }
    let mut c76 = gicc(0, 0, 0, 0x1000_0000);
    c76.truncate(76);
    c76[1] = 76;
    let t = madt(&[gicd.clone(), c76]);
    assert!(madt_gic_ranges(&t, t.len()).1);
    // A redistributor range without its length, or of length 0.
    let mut r12 = gicr_range(0x080a_0000, 0x10_0000);
    r12.truncate(12);
    r12[1] = 12;
    let t = madt(&[gicd.clone(), r12]);
    assert!(!madt_gic_ranges(&t, t.len()).1);
    let t = madt(&[gicd.clone(), gicr_range(0x080a_0000, 0)]);
    assert!(!madt_gic_ranges(&t, t.len()).1);
    let t = madt(&[gicd.clone(), gicr_range(0, 0)]);
    assert!(madt_gic_ranges(&t, t.len()).1);
    // No distributor.
    let t = madt(&[gicc(0, 0, 0, 0x1000_0000), at8(0xf, 20, 0x0808_0000)]);
    assert!(!madt_gic_ranges(&t, t.len()).1);
    let t = madt(&[at8(0xc, 24, 0)]);
    assert!(!madt_gic_ranges(&t, t.len()).1);
    // More frames, apart, than root keeps: incomplete.
    let mut many: Vec<_> = (0..MAX_GIC_RANGES as u64).map(|i| at8(0xf, 20, 0x1_0000_0000 + i * 0x100_0000)).collect();
    many.push(gicd.clone());
    let t = madt(&many);
    assert!(!madt_gic_ranges(&t, t.len()).1);
}

#[test]
fn aarch64_tpm_ranges() {
    // root_devices on QEMU virt (GICv3, ITS): the MADT's GIC frames, the
    // MCFG's ECAM (all 256 buses of segment 0 from bus 0, beyond the 16
    // buses root maps), and PL011, PL031, root's ECAM window, no GICv2m.
    let t = madt(&[
        gicc(0, 0, 0, 0),
        at8(0xc, 24, 0x0800_0000),
        at8(0xf, 20, 0x0808_0000),
        gicr_range(0x080a_0000, 0x00f6_0000),
    ]);
    let (gic, complete) = madt_gic_ranges(&t, t.len());
    assert!(complete);
    let ecam = [
        Ecam { base: 0x40_1000_0000, segment: 0, bus_lo: 0, bus_hi: 255 },
        Ecam { base: 0x50_0000_0000, segment: 1, bus_lo: 0x10, bus_hi: 0x1f },
    ];
    let devices = [(0x0900_0000, 0x1000), (0x0901_0000, 0x1000), (0x3f00_0000, 1 << 24), (0, 0)];
    let forbidden = arm_tpm_forbidden(&gic, &ecam, &devices).unwrap();
    let arm = |base: u64, size: usize| tpm_range_allowed_in(base as usize, size, &[], &forbidden);
    // QEMU virt's platform bus (tpm-crb-device, tpm-tis-device), and the
    // PC's TPM address, which is nothing special on Arm.
    assert!(arm(0x0c00_0000, 0x1000));
    assert!(arm(0x0c00_0000, TPM_RANGE_MAX));
    assert!(arm(0xfed4_0000, 0x1000));
    // The GIC distributor, ITS, a redistributor, the UART, the RTC, ECAM.
    assert!(!arm(0x0800_0000, 0x1000));
    assert!(!arm(0x0800_f000, 0x2000));
    assert!(!arm(0x0809_0000, 0x1000));
    assert!(!arm(0x08a0_0000, 0x1000));
    assert!(!arm(0x0900_0000, 0x1000));
    assert!(!arm(0x0901_0000, 0x1000));
    assert!(!arm(0x3f80_0000, 0x1000));
    // The MCFG's windows, whole: bus 255 of segment 0, segment 1's buses
    // from 0x10 (not below), up to 0x1f.
    assert!(!arm(0x40_1000_0000 + (255 << 20), 0x1000));
    assert!(arm(0x40_1000_0000 + (256 << 20), 0x1000));
    assert!(arm(0x50_0000_0000 + (0xf << 20), 0x1000));
    assert!(!arm(0x50_0000_0000 + (0x10 << 20), 0x1000));
    assert!(!arm(0x50_0000_0000 + (0x1f << 20) + 0xf000, 0x1000));
    assert!(arm(0x50_0000_0000 + (0x20 << 20), 0x1000));
    // HPET, I/O APIC and LAPIC addresses are not refused for themselves.
    assert!(arm(HPET_DEFAULT.0, 0x1000));
    assert!(arm(LAPIC_MSI.0, 0x1000));
    // More than root keeps: none.
    let many = [(0x1000u64, 0x1000u64); MAX_ARM_FORBIDDEN + 1];
    assert!(arm_tpm_forbidden(&many, &[], &[]).is_none());
}

#[test]
fn tpm_fifo_address() {
    // A FIFO TPM's control area address, its page.
    assert_eq!(tpm_tis_base(0x0c00_0040, None), Some(0x0c00_0000));
    assert_eq!(tpm_tis_base(0xfed4_0000, Some(TPM_TIS_PC_BASE)), Some(0xfed4_0000));
    // None: the PC's standard address on x86, never guessed on Arm.
    assert_eq!(tpm_tis_base(0, Some(TPM_TIS_PC_BASE)), Some(0xfed4_0000));
    assert_eq!(tpm_tis_base(0, None), None);
    // An address in page 0 is none.
    assert_eq!(tpm_tis_base(0x40, None), None);
    assert_eq!(tpm_tis_base(0xfff, Some(TPM_TIS_PC_BASE)), Some(0xfed4_0000));
    assert_eq!(tpm_tis_base(0x1000, None), Some(0x1000));
}

#[test]
fn tpm_crb_start_methods() {
    assert_eq!(tpm_crb_start(7, true), Ok(START_CRB));
    assert_eq!(tpm_crb_start(7, false), Ok(START_CRB));
    assert_eq!(tpm_crb_start(2, true), Ok(START_ACPI));
    assert_eq!(tpm_crb_start(8, true), Ok(START_ACPI));
    assert_eq!(tpm_crb_start(13, true), Ok(START_PLUTON));
    // AML and Pluton stay x86's; Arm SMC (11) and FF-A (15) are unsupported.
    for m in [2, 8, 13, 11, 15, 0, 1, 3, 9, 12] {
        assert!(tpm_crb_start(m, false).is_err(), "method {m}");
    }
    for m in [11, 15, 0, 1, 3, 9, 12] {
        assert!(tpm_crb_start(m, true).is_err(), "method {m}");
    }
}

#[test]
fn tpm_register_alignment() {
    assert!(tpm_regs_aligned(&[0x0c00_0040, 0x0c00_0080, 0x0c00_0880]));
    assert!(tpm_regs_aligned(&[]));
    for bad in [0x0c00_0041, 0x0c00_0042, 0x0c00_0043, 0x0c00_0082] {
        assert!(!tpm_regs_aligned(&[0x0c00_0040, bad]), "{bad:#x}");
    }
}

#[test]
fn ranges_merge() {
    let mut r = l4h_host::fixed::ArrayVec::<(u64, u64), 2>::new();
    assert!(push_range(&mut r, 0x1000, 0x1000));
    assert!(push_range(&mut r, 0x3000, 0x1000));
    // Touching both: one range.
    assert!(push_range(&mut r, 0x2000, 0x1000));
    assert_eq!(r.len(), 1);
    assert_eq!(r[0], (0x1000, 0x3000));
    assert!(push_range(&mut r, 0x10_0000, 0x1000));
    assert!(!push_range(&mut r, 0x20_0000, 0x1000));
    assert!(push_range(&mut r, 0x0, 0));
}
