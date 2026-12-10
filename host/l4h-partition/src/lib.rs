//! The multikernel partition descriptor and the memory shared between
//! partitions (DESIGN.md §11.4).
//!
//! `l4h-mkshim` boots several seL4 kernels on one x86_64 machine, one per
//! partition, and gives each partition's root task a [`Descriptor`] as the
//! boot module `l4h-partition`: which partition it is, the PCI functions it
//! owns, the clock rates and wall clock the shim measured, the console
//! ring its kernel prints to, its channels to other partitions and its
//! share of the IOMMU.  Without the module root runs as the only kernel on
//! the machine, as before.
//!
//! Everything here is `repr(C)`, fixed-size and little-endian; the shim
//! and root build from this one definition.

#![no_std]

/// `Descriptor::magic`.
pub const MAGIC: [u8; 8] = *b"L4HPART1";
/// `Descriptor::version`: bumped on any incompatible change.
pub const VERSION: u32 = 3;

/// Partitions on one machine, at most.
pub const MAX_PARTITIONS: usize = 8;
/// PCI functions of one partition, at most.  Partition 0 has every
/// function no other partition lists, bridges included.
pub const MAX_FUNCS: usize = 256;
/// Functions a partition reads but does not own, at most (`upstream`).
pub const MAX_UPSTREAM: usize = 64;
/// Channels of one partition, at most: a control channel and a link to
/// each other partition.
pub const MAX_CHANNELS: usize = 2 * (MAX_PARTITIONS - 1);

/// Each kernel's slot: kernel K is linked at `SLOT_BASE + K * SLOT_STRIDE`
/// (tools/build-kernel.sh, L4H_KERNEL_SLOT) and its root task image follows
/// it there, so a slot holds the kernel and root's whole image (a debug
/// root at 128 guests is 28 MiB, a debug kernel 9 MiB); the shim refuses
/// a kernel and root that do not fit (load_kernel).
/// Above 16 MiB: firmware keeps ranges below it (OVMF has ACPI NVS at 8 MiB),
/// and the slots end where the shim is loaded (528 MiB, its link.ld).
pub const SLOT_BASE: u64 = 16 << 20;
pub const SLOT_STRIDE: u64 = 64 << 20;

/// The page below 1 MiB where partition K's kernel starts its APs (and the
/// shim its first CPU): seL4's usual 0x1000 for partition 0.
pub const fn ap_boot_page(k: usize) -> u64 {
    0x1000 * (k as u64 + 1)
}

/// `Descriptor::flags`: this is partition 0, which owns the machine-global
/// devices (I/O APICs, serial port, RTC, reset, TPM, framebuffer).
pub const FLAG_PRIMARY: u32 = 1;
/// `Descriptor::flags`: the shim gave this partition whole physical cores,
/// every SMT sibling of each of its CPUs, having read the SMT width on a
/// CPU that is not hybrid (split::smt_shift).  Without it (that could not
/// be told, or an older shim, which never sets it) the partition's cores
/// may be shared with another, and its root promises no guest a core of
/// its own.  Older roots ignore it.
pub const FLAG_WHOLE_CORES: u32 = 2;

/// `Bar::flags`.
pub const BAR_IO: u32 = 1;
pub const BAR_64: u32 = 2;
pub const BAR_PREFETCH: u32 = 4;

/// A base address register, sized by the shim before any kernel ran.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Bar {
    pub addr: u64,
    /// 0: not implemented.
    pub size: u64,
    pub flags: u32,
    pub _pad: u32,
}

/// A PCI function of the partition (segment 0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Func {
    /// bus << 8 | device << 3 | function.
    pub bdf: u16,
    /// Header type (0 endpoint, 1 bridge), without the multi-function bit.
    pub header: u8,
    pub _pad: u8,
    pub vendor: u16,
    pub device: u16,
    /// class << 16 | subclass << 8 | prog_if.
    pub class: u32,
    pub _pad2: u32,
    pub bars: [Bar; 6],
}

/// A ring in memory reserved from every partition's RAM.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ring {
    pub paddr: u64,
    pub size: u64,
}

/// A channel between this partition and `peer`: `size` bytes at `paddr`,
/// two `MsgRing`s of `size / 2`, the first written by the partition with
/// the lower index.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Channel {
    pub paddr: u64,
    pub size: u64,
    pub peer: u32,
    /// CHANNEL_* bits: what the channel carries.
    pub kind: u32,
    /// The user vector (as for an MSI handler) this partition's doorbell
    /// arrives on.
    pub vector: u32,
    /// The peer's entry in this kernel's peers= list
    /// (seL4_IRQControl_SendPeer), and the vector to ring it on.
    pub peer_slot: u32,
    pub peer_vector: u32,
    pub _pad: u32,
}

/// `Channel::kind`: control traffic (heartbeat, console, clock, RTC,
/// TPM) between the primary and a secondary, which the roots read and
/// write.
pub const CHANNEL_CONTROL: u32 = 1;
/// A virtual wire between the two partitions' netds (`link.pA-pB = 1` in
/// l4h-mk.conf): MSG_FRAME messages, which the netds write and read
/// themselves.  A channel of its own, never CHANNEL_CONTROL: a flood of
/// frames must not overwrite control messages.
pub const CHANNEL_LINK: u32 = 2;
/// With CHANNEL_LINK: the link joins both partitions' switch 0, where an
/// uplink NIC is, instead of a switch of its own (`link.pA-pB = uplink`):
/// a partition without a NIC of its own shares the other's.
pub const CHANNEL_LINK_UPLINK: u32 = 4;

/// The IOMMU state shared by all partitions (DESIGN.md §11.4): `size`
/// bytes at `paddr`, laid out as the IOMMU_* constants say.  Of each
/// unit's domain IDs and interrupt remapping entries, this partition owns
/// part `share` of `shares` equal parts.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Iommu {
    pub paddr: u64,
    pub size: u64,
    pub share: u32,
    pub shares: u32,
    pub _pad: [u32; 2],
}

impl Iommu {
    /// This partition's part of `0..n`.
    pub fn part(&self, n: u32) -> core::ops::Range<u32> {
        let shares = self.shares.max(1);
        (n / shares * self.share)..(n / shares * (self.share + 1))
    }
}

/// One partition, as the primary sees the machine.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PartInfo {
    pub boot_apic: u32,
    pub cpus: u32,
    pub mem_mib: u64,
    /// The partition's kernel console ring (none for the primary).
    pub console: Ring,
    /// The partition's serial ring (none for the primary, whose ring is
    /// its own).
    pub serial: Ring,
}

/// Which partition owns a PCI function (the primary's table).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Owner {
    pub bdf: u16,
    pub partition: u8,
    pub _pad: u8,
}

/// The descriptor, the boot module `l4h-partition`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Descriptor {
    pub magic: [u8; 8],
    pub version: u32,
    /// size_of::<Descriptor>().
    pub size: u32,
    pub index: u32,
    pub count: u32,
    pub flags: u32,
    /// APIC ID of the partition's first CPU, where MSIs go.
    pub boot_apic: u32,
    /// TSC and APIC timer rates the shim measured (also on the kernel's
    /// command line).
    pub tsc_khz: u64,
    pub apic_khz: u64,
    /// Wall clock at boot (ns since the epoch, 0 if unknown) and the TSC
    /// when the shim read it.
    pub epoch_ns: u64,
    pub epoch_tsc: u64,
    /// PCI ECAM (MCFG) for segment 0, buses [bus_start, bus_end].
    pub ecam_base: u64,
    pub ecam_bus_start: u8,
    pub ecam_bus_end: u8,
    pub _pad: [u8; 6],
    /// The lowest physical address of the partition's RAM.
    pub mem_base: u64,
    /// This partition's kernel console ring (none for the primary).
    pub console: Ring,
    /// This partition's serial ring (none for the primary): what its host
    /// code prints, which the primary's logd reads (`l4h_host::serial`).
    pub serial: Ring,
    pub iommu: Iommu,
    pub nchannels: u32,
    pub nfuncs: u32,
    pub nowners: u32,
    pub _pad2: u32,
    pub channels: [Channel; MAX_CHANNELS],
    /// The primary only: every partition.
    pub parts: [PartInfo; MAX_PARTITIONS],
    pub funcs: [Func; MAX_FUNCS],
    /// The primary only: the owner of every assigned function.
    pub owners: [Owner; MAX_PARTITIONS * MAX_FUNCS],
    pub nupstream: u32,
    pub _pad3: u32,
    /// Functions another partition owns whose configuration space this
    /// one may read, never write (bus << 8 | device << 3 | function): the
    /// bridges above its own functions, and function 0 of their devices,
    /// which say how its requester IDs reach an IOMMU and which IOMMU
    /// unit's device scope covers them; and the IOMMUs' own functions.
    pub upstream: [u16; MAX_UPSTREAM],
}

impl Descriptor {
    pub const fn zeroed() -> Self {
        // All fields are integers.
        unsafe { core::mem::zeroed() }
    }

    pub fn is_primary(&self) -> bool {
        self.flags & FLAG_PRIMARY != 0
    }

    pub fn whole_cores(&self) -> bool {
        self.flags & FLAG_WHOLE_CORES != 0
    }

    /// The descriptor in `bytes` (a boot module), if it is one this build
    /// understands.
    pub fn from_bytes(bytes: &[u8]) -> Option<&Descriptor> {
        if bytes.len() < core::mem::size_of::<Descriptor>()
            || (bytes.as_ptr() as usize) % core::mem::align_of::<Descriptor>() != 0
        {
            return None;
        }
        let d = unsafe { &*(bytes.as_ptr() as *const Descriptor) };
        (d.magic == MAGIC && d.version == VERSION && d.size as usize == core::mem::size_of::<Descriptor>()
            && d.count as usize <= MAX_PARTITIONS && d.index < d.count
            && d.nchannels as usize <= MAX_CHANNELS && d.nfuncs as usize <= MAX_FUNCS
            && d.nowners as usize <= MAX_PARTITIONS * MAX_FUNCS && d.nupstream as usize <= MAX_UPSTREAM)
            .then_some(d)
    }

    pub fn funcs(&self) -> &[Func] {
        &self.funcs[..self.nfuncs as usize]
    }

    pub fn channels(&self) -> &[Channel] {
        &self.channels[..self.nchannels as usize]
    }

    pub fn owners(&self) -> &[Owner] {
        &self.owners[..self.nowners as usize]
    }

    pub fn upstream(&self) -> &[u16] {
        &self.upstream[..self.nupstream as usize]
    }

    pub fn parts(&self) -> &[PartInfo] {
        &self.parts[..self.count as usize]
    }
}

/// The kernel console ring (kernel patch 0035, console_ring=): a 64-byte
/// header whose first word counts the bytes ever written, then the bytes,
/// as a circle.  The reader keeps its own count and skips what the kernel
/// overwrote.
pub const CONSOLE_RING_HEADER: usize = 64;
pub const CONSOLE_RING_SIZE: u64 = 64 << 10;

/// Size of a serial ring, aligned to it.
pub const SERIAL_RING_SIZE: u64 = 256 << 10;

/// Size of a control channel: two message rings.
pub const CHANNEL_SIZE: u64 = 256 << 10;
/// Two 1 MiB rings. Each can carry a full-size GSO frame in one record.
pub const LINK_CHANNEL_SIZE: u64 = 2 << 20;

/// The user vectors (as for an MSI handler) of the doorbells from
/// partition P: CONTROL_VECTOR_BASE + P on its control channel,
/// LINK_VECTOR_BASE + P on its link.
pub const CONTROL_VECTOR_BASE: u32 = 96;
pub const LINK_VECTOR_BASE: u32 = 88;

/// The size of the shared IOMMU region.
pub const IOMMU_REGION_SIZE: u64 = 8 << 20;

/// Layout of the shared IOMMU region (DESIGN.md §11.4), from its start:
/// the control page; then for each unit (at most `IOMMU_MAX_UNITS`, in
/// DMAR/IVRS order) `IOMMU_UNIT_SIZE` bytes at `IOMMU_UNIT_BASE + unit *
/// IOMMU_UNIT_SIZE` for its command queue, event log, VT-d root table and
/// interrupt remapping table; then from `IOMMU_TABLES_BASE` to the end the
/// AMD device table (all units share one) or the VT-d context tables,
/// which the primary hands out in order.
pub const IOMMU_MAX_UNITS: usize = 16;
pub const IOMMU_UNIT_BASE: u64 = 64 << 10;
pub const IOMMU_UNIT_SIZE: u64 = 64 << 10;
pub const IOMMU_TABLES_BASE: u64 = 2 << 20;

/// The control page at the start of the shared IOMMU region.
#[repr(C)]
pub struct IommuControl {
    /// IOMMU_READY_* once the primary initialized the IOMMUs (or found
    /// none); 0 before.
    pub ready: core::sync::atomic::AtomicU32,
    /// The units the primary enabled, and whether it remaps interrupts
    /// (every partition must then send remappable MSIs).
    pub units: core::sync::atomic::AtomicU32,
    pub intremap: core::sync::atomic::AtomicU32,
    pub _pad: [u32; 13],
    pub locks: [IommuLock; IOMMU_MAX_UNITS],
    /// Around PCI configuration through ports 0xcf8/0xcfc, an address
    /// then the data, on machines without ECAM (no MCFG, e.g. GCE's
    /// i440FX): every partition's root takes it for each access.
    pub pci: IommuLock,
}

pub const IOMMU_READY_ON: u32 = 1;
pub const IOMMU_READY_ABSENT: u32 = 2;
/// There is an IOMMU, but the primary does not confine DMA with it
/// (`iommu=0`, or it could not be used): neither does anyone else.
pub const IOMMU_READY_OFF: u32 = 3;

/// A ticket lock around one unit's command queue, in its own cache line.
#[repr(C, align(64))]
pub struct IommuLock {
    pub next: core::sync::atomic::AtomicU32,
    pub serving: core::sync::atomic::AtomicU32,
    /// The partition holding the lock, for a waiter that times out.
    pub holder: core::sync::atomic::AtomicU32,
    /// Completion word for the unit's wait descriptors (VT-d) or
    /// COMPLETION_WAIT (AMD), written by the IOMMU.
    pub done: core::sync::atomic::AtomicU64,
}

/// A message ring of a channel: one writer, one reader, both in the
/// header's partitions.  The writer never waits for the reader: a header
/// word counts the bytes ever written, and a reader that falls behind by
/// more than the ring loses messages (and knows it).  Messages are
/// `[u32 length][u32 type][payload]`, the length counting the 8 header
/// bytes and the payload but not the padding to 8 bytes; a message never
/// wraps: type 0 fills the rest of the ring instead.  A message takes at
/// most an eighth of the ring (`MsgRing::max_room`), so that a reader can
/// tell where the writer may be writing before it publishes.
pub const MSG_RING_HEADER: usize = 64;
pub const MSG_PAD: u32 = 0;
/// Header words: the bytes ever written (u64, the writer's), and the
/// reader's "wake me" flag (u32), which a reader that sleeps between
/// messages sets just before it sleeps and the writer clears when it
/// rings the doorbell (`MsgReader::arm`, `MsgRing::take_wake`).  Root's
/// control channels ring every time and leave it alone.
pub const MSG_RING_HEAD: usize = 0;
pub const MSG_RING_WAKE: usize = 8;

/// One ring of a mapped channel: its header at `va`, then `cap` bytes.
/// The writer keeps its count of bytes written, `written`, itself and
/// only publishes it: the peer can write the header too.
pub struct MsgRing {
    pub va: usize,
    pub cap: u64,
    written: core::cell::Cell<u64>,
}

impl MsgRing {
    /// The two rings of a channel of `size` bytes mapped at `va`, as
    /// (written, read) by partition `me`: the lower index writes the
    /// first.
    pub fn pair(va: usize, size: u64, me: u32, peer: u32) -> (MsgRing, MsgRing) {
        let half = size as usize / 2;
        let cap = (half - MSG_RING_HEADER) as u64;
        let (tx, rx) = if me < peer { (va, va + half) } else { (va + half, va) };
        let ring = |va| {
            let r = MsgRing { va, cap, written: core::cell::Cell::new(0) };
            // A ring is never reset: the writer goes on from the count
            // published (counts are multiples of 8, as cap is).
            r.written.set(r.head() & !7);
            r
        };
        (ring(tx), ring(rx))
    }

    pub fn head(&self) -> u64 {
        unsafe { ((self.va + MSG_RING_HEAD) as *const u64).read_volatile() }
    }

    fn wake(&self) -> &core::sync::atomic::AtomicU32 {
        unsafe { &*((self.va + MSG_RING_WAKE) as *const core::sync::atomic::AtomicU32) }
    }

    fn data(&self, off: u64) -> *mut u8 {
        (self.va + MSG_RING_HEADER + off as usize) as *mut u8
    }

    /// The most a message takes, padding included.
    pub const fn max_room(cap: u64) -> u64 {
        cap / 8 & !7
    }

    /// Whether a reader at `tail` may find its next message overwritten,
    /// with the writer at `head`.  Before it publishes, the writer writes
    /// up to `head` + the padding at the end of the ring (less than a
    /// message) + its message: past `tail` + `cap` it is writing over
    /// what is at `tail`.
    fn overrun(&self, head: u64, tail: u64) -> bool {
        head.wrapping_sub(tail) > self.cap - 2 * Self::max_room(self.cap)
    }

    /// Write one message: never waits, never fails (a slow reader loses
    /// old messages instead).
    pub fn send(&self, ty: u32, payload: &[&[u8]]) {
        let n: usize = payload.iter().map(|p| p.len()).sum();
        let len = 8 + n as u64;
        let room = len.next_multiple_of(8);
        assert!(room <= Self::max_room(self.cap), "channel message too large");
        // Our own count, not the header's (the peer can write it): the
        // message (and padding) stays inside the ring.
        let mut head = self.written.get();
        let mut pos = head % self.cap;
        if pos + room > self.cap {
            // The rest of the ring is padding.
            unsafe {
                (self.data(pos) as *mut u32).write_volatile((self.cap - pos) as u32);
                (self.data(pos + 4) as *mut u32).write_volatile(MSG_PAD);
            }
            head = head.wrapping_add(self.cap - pos);
            pos = 0;
        }
        unsafe {
            (self.data(pos) as *mut u32).write_volatile(len as u32);
            (self.data(pos + 4) as *mut u32).write_volatile(ty);
            let mut at = self.data(pos + 8);
            for p in payload {
                copy_volatile(p.as_ptr(), at, p.len());
                at = at.add(p.len());
            }
        }
        // The message before the count that covers it (x86 orders stores).
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
        self.written.set(head.wrapping_add(room));
        unsafe { ((self.va + MSG_RING_HEAD) as *mut u64).write_volatile(self.written.get()) };
    }

    /// For the writer, after it published messages: whether the reader
    /// asked to be woken.  This clears the flag, so one doorbell answers
    /// it; a reader that keeps finding messages never sets it, and then
    /// no doorbell rings at all.
    pub fn take_wake(&self) -> bool {
        use core::sync::atomic::Ordering;
        // The head store before the flag load, as `MsgReader::arm` orders
        // the flag store before the head load: of a writer publishing and
        // a reader going to sleep, at least one sees the other.
        core::sync::atomic::fence(Ordering::SeqCst);
        self.wake().load(Ordering::Relaxed) != 0 && self.wake().swap(0, Ordering::AcqRel) != 0
    }
}

/// Copy `n` bytes from or into a ring, which the other partition may
/// write meanwhile: volatile accesses, eight bytes at a time, so that the
/// compiler neither assumes the bytes stay put nor reads them twice.
///
/// # Safety
/// `src` and `dst` must be valid for `n` bytes.
unsafe fn copy_volatile(src: *const u8, dst: *mut u8, n: usize) {
    let mut i = 0;
    // Eight bytes at a time, aligned or not: one load and one store each.
    while i + 8 <= n {
        unsafe { (dst.add(i) as *mut [u8; 8]).write_volatile((src.add(i) as *const [u8; 8]).read_volatile()) };
        i += 8;
    }
    while i < n {
        unsafe { dst.add(i).write_volatile(src.add(i).read_volatile()) };
        i += 1;
    }
}

/// The reader's side of a ring.
pub struct MsgReader {
    pub ring: MsgRing,
    pub tail: u64,
}

impl MsgReader {
    /// Start at what the writer already wrote: a ring is never reset.
    pub fn new(ring: MsgRing) -> MsgReader {
        MsgReader { tail: ring.head(), ring }
    }

    pub fn is_empty(&self) -> bool {
        self.ring.head() == self.tail
    }

    /// What the writer published up to `head` is lost (overwritten, or a
    /// broken writer's): go on from there.
    fn lose(&mut self, head: u64, lost: &mut u64) -> Option<(u32, usize)> {
        *lost = lost.saturating_add(head.wrapping_sub(self.tail));
        self.tail = head;
        None
    }

    /// The next message, copied into `buf` (cut to fit): (type, length),
    /// or None.  `lost` counts the bytes the writer overwrote unread.
    ///
    /// One call reads at most two records, whatever the writer (the other
    /// partition) put in the ring: a message, or the padding at the ring's
    /// end and the message at its start.  A caller that bounds its calls
    /// bounds its work.
    pub fn recv(&mut self, buf: &mut [u8], lost: &mut u64) -> Option<(u32, usize)> {
        let mut padded = false;
        loop {
            let head = self.ring.head();
            // The head before the message it covers (x86 orders loads).
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Acquire);
            if self.tail == head {
                return None;
            }
            if self.ring.overrun(head, self.tail) {
                return self.lose(head, lost);
            }
            let pos = self.tail % self.ring.cap;
            // The peer's count places the header.  Counts are multiples of
            // 8 (`MsgRing::send` pads to it), which keeps every header
            // aligned and inside the ring: one that is not is a broken
            // writer's.  The reader then waits at that count, and goes on
            // from the next one that is aligned.
            if head % 8 != 0 || pos % 8 != 0 || self.ring.cap - pos < 8 {
                return self.lose(head, lost);
            }
            let (len, ty) = unsafe {
                ((self.ring.data(pos) as *const u32).read_volatile() as u64, (self.ring.data(pos + 4) as *const u32).read_volatile())
            };
            let room = len.next_multiple_of(8);
            // The record lies inside the ring and inside what the writer
            // published (a longer one would take the tail past the head,
            // and every later count for a lap behind); padding fills
            // the rest of the ring exactly (`MsgRing::send`).
            if len < 8 || pos + room > self.ring.cap || room > head.wrapping_sub(self.tail)
                || (ty == MSG_PAD && pos + room != self.ring.cap) {
                return self.lose(head, lost);
            }
            let n = (len as usize - 8).min(buf.len());
            if ty != MSG_PAD {
                unsafe { copy_volatile(self.ring.data(pos + 8), buf.as_mut_ptr(), n) };
            }
            // Overwritten while it was copied, or being overwritten: lost.
            // The copy before the head that says so.
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            let now = self.ring.head();
            if self.ring.overrun(now, self.tail) {
                return self.lose(now, lost);
            }
            // The peer writes head: counts compare wrapping (`overrun`).
            self.tail = self.tail.wrapping_add(room);
            if ty != MSG_PAD {
                return Some((ty, n));
            }
            // Padding fills the rest of the ring, and the message that did
            // not fit follows at its start: padding after padding is a
            // broken writer's, not read record by record.
            if padded {
                return self.lose(head, lost);
            }
            padded = true;
        }
    }

    /// Before sleeping: ask the writer for a doorbell.  True if the ring
    /// is still empty, so sleeping loses nothing; false if a message came
    /// in meanwhile, which the caller reads first (the flag then costs at
    /// most one doorbell for nothing).
    pub fn arm(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.ring.wake().store(1, Ordering::Relaxed);
        // See `MsgRing::take_wake`.
        core::sync::atomic::fence(Ordering::SeqCst);
        self.is_empty()
    }
}

/// Message types on a control channel.
pub const MSG_HEARTBEAT: u32 = 1;
/// Secondary → primary: please set the RTC to payload u64 ns.
pub const MSG_RTC_SET: u32 = 2;
/// Primary → secondary: wall clock now, u64 ns and the TSC it was read at.
pub const MSG_CLOCK: u32 = 3;
/// Secondary → primary: a request for the primary's trustd
/// (payload: u64 id, then the request); the reply has the same id.
pub const MSG_TPM_REQUEST: u32 = 4;
pub const MSG_TPM_REPLY: u32 = 5;
/// On a link channel: the payload is one whole Ethernet frame of at most
/// LINK_FRAME_MAX bytes (checksums complete, no segmentation offload).
pub const MSG_FRAME: u32 = 6;
/// A virtio-net header followed by a TCP GSO frame.
pub const MSG_FRAME_GSO: u32 = 7;
pub const LINK_FRAME_MAX: usize = 9216;

/// The ECAM of PCI segment 0 the shim gives the partitions
/// (`Descriptor::ecam_base`, `ecam_bus_start`, `ecam_bus_end`), from the
/// MCFG's `entries` (base, segment, first bus, last bus): the window as
/// (base, first bus, last bus), and how many of segment 0's entries it
/// leaves out.  An entry whose buses are none, or whose base is not 1 MiB
/// aligned or puts its last bus past the address space, is no window: a
/// function's page is at base + (bdf << 12), and only the entry's buses
/// decode.  Entries with one base (bus 0's) whose buses meet or overlap
/// are one window; of windows that stay apart, the first.
pub fn segment0_ecam(entries: impl Iterator<Item = (u64, u16, u8, u8)> + Clone) -> (Option<(u64, u8, u8)>, usize) {
    let valid = |&(base, segment, lo, hi): &(u64, u16, u8, u8)| {
        segment == 0 && lo <= hi && base % (1 << 20) == 0 && base.checked_add((hi as u64 + 1) << 20).is_some()
    };
    let Some((base, _, mut lo, mut hi)) = entries.clone().find(valid) else {
        return (None, entries.filter(|e| e.1 == 0).count());
    };
    // Grow it by what meets it, until nothing more does.
    loop {
        let (was_lo, was_hi) = (lo, hi);
        for (_, _, l, h) in entries.clone().filter(valid).filter(|e| e.0 == base) {
            if l as u16 <= hi as u16 + 1 && lo as u16 <= h as u16 + 1 {
                (lo, hi) = (lo.min(l), hi.max(h));
            }
        }
        if (lo, hi) == (was_lo, was_hi) {
            break;
        }
    }
    let inside = |e: &(u64, u16, u8, u8)| valid(e) && e.0 == base && lo <= e.2 && e.3 <= hi;
    (Some((base, lo, hi)), entries.filter(|e| e.1 == 0 && !inside(e)).count())
}

#[cfg(test)]
mod tests {
    use super::segment0_ecam;

    #[test]
    fn segment0_ecam_takes_only_what_decodes() {
        let ecam = |e: &[(u64, u16, u8, u8)]| segment0_ecam(e.iter().copied());
        assert_eq!(ecam(&[]), (None, 0));
        assert_eq!(ecam(&[(0xe000_0000, 0, 0, 0xff)]), (Some((0xe000_0000, 0, 0xff)), 0));
        // Another segment's is not segment 0's, and leaves nothing out.
        assert_eq!(ecam(&[(0x8_0000_0000, 1, 0, 0xff), (0xe000_0000, 0, 0x10, 0x3f)]), (Some((0xe000_0000, 0x10, 0x3f)), 0));
        // No buses, a base not 1 MiB aligned, a last bus past the address
        // space: no window.
        assert_eq!(ecam(&[(0xe000_0000, 0, 9, 3)]), (None, 1));
        assert_eq!(ecam(&[(0xe008_0000, 0, 0, 0xff), (0xf000_0000, 0, 0, 0x7f)]), (Some((0xf000_0000, 0, 0x7f)), 1));
        assert_eq!(ecam(&[(u64::MAX << 20, 0, 0, 1)]), (None, 1));
        // A segment split in entries of one base, in any order: one window.
        assert_eq!(ecam(&[(0xe000_0000, 0, 0x80, 0xff), (0xe000_0000, 0, 0x40, 0x7f), (0xe000_0000, 0, 0, 0x3f)]),
            (Some((0xe000_0000, 0, 0xff)), 0));
        assert_eq!(ecam(&[(0xe000_0000, 0, 0, 0x7f), (0xe000_0000, 0, 0x10, 0x20)]), (Some((0xe000_0000, 0, 0x7f)), 0));
        // Windows apart (another base, or a bus between): the first, and
        // the others counted out.
        assert_eq!(ecam(&[(0xe000_0000, 0, 0, 0x7f), (0x3_8000_0000, 0, 0x80, 0xff)]), (Some((0xe000_0000, 0, 0x7f)), 1));
        assert_eq!(ecam(&[(0xe000_0000, 0, 0, 0x3f), (0xe000_0000, 0, 0x41, 0xff)]), (Some((0xe000_0000, 0, 0x3f)), 1));
    }
}

const _: () = assert!(core::mem::size_of::<Func>() == 160);
const _: () = assert!(LINK_VECTOR_BASE as usize + MAX_PARTITIONS <= CONTROL_VECTOR_BASE as usize);
const _: () = assert!(8 + LINK_FRAME_MAX as u64 <= MsgRing::max_room(LINK_CHANNEL_SIZE / 2 - MSG_RING_HEADER as u64));
const _: () = assert!(core::mem::size_of::<IommuControl>() <= 4096);
const _: () = assert!(IOMMU_UNIT_BASE + IOMMU_MAX_UNITS as u64 * IOMMU_UNIT_SIZE <= IOMMU_TABLES_BASE);
const _: () = assert!(IOMMU_TABLES_BASE + (2 << 20) <= IOMMU_REGION_SIZE);
