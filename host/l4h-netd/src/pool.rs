//! Frames netd holds: for a guest whose RX ring is full, or for an uplink
//! whose channel has no room.  They live in one pool of fixed chunks,
//! sized here, each frame a chain of chunks; a backlog is a FIFO of such
//! frames.  Every backlog takes from the same pool, so its limits are
//! checks against it, and running out drops a frame instead of growing a
//! heap (DESIGN.md §10).  Free of seL4 dependencies, like offload.rs.
//!
//! Backlogs that stop draining (a guest that stops reading, a stuck
//! uplink) must not take the room of the others.  The pool keeps RESERVED
//! chunks for each backlog, whatever the others hold, and backlogs share
//! the rest: a backlog may take more of it only while what it holds of it
//! stays no more than what is left of it.  However many stall, then, each
//! other backlog has its reserve, and a share of what remains.
//!
//! The pool in the image has the reserves of net::POOL_BASE_PORTS ports
//! and every uplink, and SHARED.  More ports need more reserves: root maps
//! one more reserve's chunks for each (net::pool_grow_va) before netd adds
//! it, `grow` adds them, and SHARED stays what it is.

use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, Ordering};

pub use crate::offload::Frame;
use crate::offload::HDR_SIZE;
use l4h_rt::host::net;

pub const CHUNK: usize = net::POOL_CHUNK;
/// Bytes of the pool in the image, guest ports' and NICs' backlogs
/// together.
pub const BYTES: usize = 16 << 20;
pub const CHUNKS: usize = BYTES / CHUNK;
/// Chunks once root has mapped every step (net::POOL_MAX_STEPS).
pub const MAX_CHUNKS: usize = CHUNKS + net::POOL_MAX_STEPS * RESERVED;
const NIL: u16 = u16::MAX;
const _: () = assert!(MAX_CHUNKS < NIL as usize);
/// Backlogs the pool in the image has reserves for: each NIC's and the
/// first ports'.
pub const BACKLOGS: usize = net::POOL_BASE_PORTS + net::MAX_UPLINKS;
/// Chunks kept for each backlog: two frames of any size.
pub const RESERVED: usize = net::POOL_RESERVE;
/// Chunks the backlogs share beyond their reserves.
pub const SHARED: usize = CHUNKS - BACKLOGS * RESERVED;
const _: () = assert!(BACKLOGS * RESERVED < CHUNKS);

/// A held frame's length, header and successor in its FIFO, kept with
/// its first chunk.
#[derive(Clone, Copy)]
struct Meta {
    len: u32,
    hdr: [u8; HDR_SIZE],
    next: u16,
}

pub struct Pool {
    /// Chunks 0..CHUNKS; those from CHUNKS on are at net::pool_grow_va.
    data: [[u8; CHUNK]; CHUNKS],
    /// The next chunk of a frame, or of the free list.
    next: [u16; MAX_CHUNKS],
    meta: [Meta; MAX_CHUNKS],
    /// Chunks there are: CHUNKS, and RESERVED for each step grown.
    chunks: usize,
    free: u16,
    nfree: usize,
    /// Chunks the backlogs hold beyond their reserves, of SHARED.
    over: usize,
}

/// Zero, so that it takes no room in the image (.bss); take() links it.
static mut POOL: Pool = Pool {
    data: [[0; CHUNK]; CHUNKS],
    next: [0; MAX_CHUNKS],
    meta: [Meta { len: 0, hdr: [0; HDR_SIZE], next: 0 }; MAX_CHUNKS],
    // take() sets it: all zero, the pool stays in .bss.
    chunks: 0,
    free: 0,
    nfree: 0,
    over: 0,
};
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Frames held for one port or NIC, oldest first.
#[derive(Clone, Copy)]
pub struct Fifo {
    head: u16,
    tail: u16,
    pub frames: usize,
    pub chunks: usize,
}

impl Fifo {
    pub const EMPTY: Fifo = Fifo { head: NIL, tail: NIL, frames: 0, chunks: 0 };

    pub fn is_empty(&self) -> bool {
        self.head == NIL
    }
}

/// The frame at the front of a FIFO.
pub struct Held<'a> {
    pool: &'a Pool,
    first: u16,
    pub hdr: [u8; HDR_SIZE],
}

impl Frame for Held<'_> {
    fn len(&self) -> usize {
        self.pool.meta[self.first as usize].len as usize
    }

    fn copy_to(&self, dst: &mut [u8]) {
        let mut c = self.first;
        for part in dst.chunks_mut(CHUNK) {
            part.copy_from_slice(&self.pool.chunk(c)[..part.len()]);
            c = self.pool.next[c as usize];
        }
    }

    unsafe fn copy_to_shared(&self, dst: *mut u8) {
        let (mut c, mut at) = (self.first, 0);
        while at < self.len() {
            let n = (self.len() - at).min(CHUNK);
            unsafe { crate::offload::copy_volatile(self.pool.chunk(c).as_ptr(), dst.add(at), n) };
            c = self.pool.next[c as usize];
            at += n;
        }
    }
}

/// The pool, all chunks free.  There is one, taken once.
pub fn take() -> &'static mut Pool {
    assert!(!TAKEN.swap(true, Ordering::Relaxed), "netd: frame pool taken twice");
    let p = unsafe { &mut *addr_of_mut!(POOL) };
    for (i, n) in p.next.iter_mut().enumerate() {
        *n = if i + 1 < CHUNKS { (i + 1) as u16 } else { NIL };
    }
    p.free = 0;
    p.nfree = CHUNKS;
    p.over = 0;
    p.chunks = CHUNKS;
    p
}

impl Pool {
    fn chunk(&self, c: u16) -> &[u8; CHUNK] {
        let c = c as usize;
        match c.checked_sub(CHUNKS) {
            None => &self.data[c],
            // Mapped by root before `grow` counted it.
            Some(k) => unsafe { &*((net::pool_grow_va(0) + k * CHUNK) as *const [u8; CHUNK]) },
        }
    }

    fn chunk_mut(&mut self, c: u16) -> &mut [u8; CHUNK] {
        let c = c as usize;
        match c.checked_sub(CHUNKS) {
            None => &mut self.data[c],
            Some(k) => unsafe { &mut *((net::pool_grow_va(0) + k * CHUNK) as *mut [u8; CHUNK]) },
        }
    }

    /// Backlogs the pool has reserves for.
    pub fn backlogs(&self) -> usize {
        BACKLOGS + (self.chunks - CHUNKS) / RESERVED
    }

    /// Whether the pool has reserves for `ports` guest ports' backlogs and
    /// every uplink's: netd adds a port only if so.
    pub fn has_room_for(&self, ports: usize) -> bool {
        ports + net::MAX_UPLINKS <= self.backlogs()
    }

    /// Root has mapped `steps` steps of chunks (net::pool_grow_va): add
    /// those not added yet to the free list, each a reserve more.  The
    /// steps are root's word, bounded here; the pool never shrinks.
    pub fn grow(&mut self, steps: usize) {
        let to = CHUNKS + steps.min(net::POOL_MAX_STEPS) * RESERVED;
        while self.chunks < to {
            self.next[self.chunks] = self.free;
            self.free = self.chunks as u16;
            self.nfree += 1;
            self.chunks += 1;
        }
    }

    /// Append a frame to `q` if it fits: in `q`'s limits (frames, chunks),
    /// in its reserve or its share of the shared chunks, and in the chunks
    /// free.  There are at most `backlogs()` FIFOs (netd adds no port the
    /// pool has no reserve for).
    pub fn push(&mut self, q: &mut Fifo, frame: &[u8], hdr: &[u8; HDR_SIZE], max_frames: usize, max_chunks: usize) -> bool {
        let need = frame.len().div_ceil(CHUNK).max(1);
        let held = q.chunks.saturating_sub(RESERVED);
        let after = (q.chunks + need).saturating_sub(RESERVED);
        // With more of the shared chunks, q may hold no more of them than
        // are left: SHARED - (self.over + after - held) >= after.
        let shared_ok = after == held || self.over - held + 2 * after <= SHARED;
        if q.frames >= max_frames || q.chunks + need > max_chunks || !shared_ok || need > self.nfree {
            return false;
        }
        // The free list's first `need` chunks are already a chain.
        let first = self.free;
        let mut c = first;
        for (k, part) in frame.chunks(CHUNK).enumerate() {
            self.chunk_mut(c)[..part.len()].copy_from_slice(part);
            if k + 1 < need {
                c = self.next[c as usize];
            }
        }
        self.free = self.next[c as usize];
        self.next[c as usize] = NIL;
        self.nfree -= need;
        self.meta[first as usize] = Meta { len: frame.len() as u32, hdr: *hdr, next: NIL };
        if q.tail == NIL {
            q.head = first;
        } else {
            self.meta[q.tail as usize].next = first;
        }
        q.tail = first;
        q.frames += 1;
        q.chunks += need;
        self.over += after - held;
        true
    }

    pub fn front(&self, q: &Fifo) -> Option<Held<'_>> {
        (q.head != NIL).then(|| Held { pool: self, first: q.head, hdr: self.meta[q.head as usize].hdr })
    }

    /// Drop the frame at the front of `q`, if any.
    pub fn pop(&mut self, q: &mut Fifo) {
        let first = q.head;
        if first == NIL {
            return;
        }
        let m = self.meta[first as usize];
        let need = (m.len as usize).div_ceil(CHUNK).max(1);
        let mut last = first;
        for _ in 1..need {
            last = self.next[last as usize];
        }
        self.next[last as usize] = self.free;
        self.free = first;
        self.nfree += need;
        q.head = m.next;
        if q.head == NIL {
            q.tail = NIL;
        }
        let held = q.chunks.saturating_sub(RESERVED);
        q.frames -= 1;
        q.chunks -= need;
        self.over -= held - q.chunks.saturating_sub(RESERVED);
    }

    /// Drop every frame of `q`.
    pub fn clear(&mut self, q: &mut Fifo) {
        while !q.is_empty() {
            self.pop(q);
        }
    }
}
