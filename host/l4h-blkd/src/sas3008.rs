// SPDX-License-Identifier: GPL-2.0-only
//! MPI 2.5 initiator for the SAS3008. The IOC translates SCSI commands
//! for SAS and SATA targets. Only LUN 0 of present end devices is exported.
//! MPI layouts follow Linux v6.8 drivers/scsi/mpt3sas/mpi/mpi2*.h.

use crate::{DevInfo, Driver, MAX_PIECES, Seg};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::Ordering;
use l4h_rt::host::{
    blk::{self, BlkdConfig},
    fixed::ArrayVec,
};
use l4h_virtio::{Dma, Mmio, dma_fence};

const DOORBELL: usize = 0;
const INT_STATUS: usize = 0x30;
const INT_MASK: usize = 0x34;
const REPLY_FREE_INDEX: usize = 0x48;
const REPLY_POST_INDEX: usize = 0x6c;
const REQUEST_POST: usize = 0xc0;
const DOORBELL_USED: u32 = 1 << 27;
const IOC_DOORBELL: u32 = 1;
const HOST_DOORBELL: u32 = 1 << 31;
const REPLY_INTERRUPT: u32 = 1 << 3;

const IOC_INIT: u8 = 2;
const IOC_FACTS: u8 = 3;
const CONFIG: u8 = 4;
const PORT_ENABLE: u8 = 6;
const EVENT_NOTIFICATION: u8 = 7;
const SCSI_IO: u8 = 0;
const TOPOLOGY_CHANGE: u16 = 0x1c;
const CONFIG_INVALID_PAGE: u16 = 0x22;
const SCSI_DATA_UNDERRUN: u16 = 0x45;

const SLOTS: usize = 16;
const SENSE_BYTES: usize = 96;
const SGL: usize = 0x60;
const SGE: usize = 16;

type Failure = &'static str;

fn wait(ms: u64, mut ready: impl FnMut() -> bool) -> Result<(), Failure> {
    let mut expired = l4h_rt::timeout_ms(ms);
    while !ready() {
        if expired() {
            return Err("IOC timeout");
        }
        core::hint::spin_loop();
    }
    Ok(())
}

fn handshake(reg: &Mmio, request: &[u8], reply: &mut [u8]) -> Result<usize, Failure> {
    if reg.r32(DOORBELL) & DOORBELL_USED != 0 {
        return Err("IOC doorbell busy");
    }
    let interrupt = || reg.r32(INT_STATUS) & IOC_DOORBELL != 0;
    let ack = || reg.r32(INT_STATUS) & HOST_DOORBELL == 0;
    reg.w32(INT_STATUS, 0);
    reg.w32(DOORBELL, 0x4200_0000 | ((request.len() as u32 / 4) << 16));
    wait(5000, interrupt)?;
    reg.w32(INT_STATUS, 0);
    wait(5000, ack)?;
    for word in request.chunks_exact(4) {
        reg.w32(DOORBELL, u32::from_le_bytes(word.try_into().unwrap()));
        wait(5000, ack)?;
    }
    let mut length = 4;
    let mut offset = 0;
    while offset < length {
        wait(5000, interrupt)?;
        let word = (reg.r32(DOORBELL) as u16).to_le_bytes();
        reg.w32(INT_STATUS, 0);
        if offset == 2 {
            length = word[0] as usize * 4;
        }
        if let Some(dst) = reply.get_mut(offset..offset + 2) {
            dst.copy_from_slice(&word);
        }
        offset += 2;
    }
    wait(5000, interrupt)?;
    wait(5000, || reg.r32(DOORBELL) & DOORBELL_USED == 0)?;
    reg.w32(INT_STATUS, 0);
    if length < 20
        || length > reply.len()
        || reply[3] != request[3]
        || u16::from_le_bytes([reply[14], reply[15]]) & 0x7fff != 0
    {
        return Err("IOC rejected handshake");
    }
    Ok(length)
}

#[derive(Clone, Copy)]
struct Unit {
    handle: u16,
    location: (u8, u8, u16, u64),
    info: DevInfo,
}

#[derive(Clone, Copy)]
struct Reply {
    smid: usize,
    status: u16,
    scsi: u8,
    scsi_state: u8,
    bytes: u32,
    function: Option<u8>,
    header: u32,
    page_words: u16,
}

impl Reply {
    fn scsi_ok(&self, bytes: u32, allow_short: bool) -> bool {
        self.function.is_none()
            || (self.function == Some(SCSI_IO)
                && self.scsi == 0
                && self.scsi_state & 0x1e == 0
                && ((self.status == 0 && self.bytes == bytes)
                    || (allow_short && self.status == SCSI_DATA_UNDERRUN && self.bytes < bytes)))
    }
}

struct Ioc {
    reg: Mmio,
    requests: usize,
    request_bytes: usize,
    seg_max: usize,
    post: usize,
    post_depth: usize,
    post_index: usize,
    free: Mmio,
    free_depth: usize,
    free_index: usize,
    replies: (usize, u64),
    reply_bytes: usize,
    sense: u64,
    chains: (usize, u64),
    scratch: (usize, u64),
    topology_live: bool,
    invalidated: bool,
}

fn put16(msg: &mut [u8], offset: usize, value: u16) {
    msg[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put64(msg: &mut [u8], offset: usize, value: u64) {
    msg[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn sge(mem: &Mmio, offset: usize, pa: u64, size: u32, flags: u8) {
    mem.w64(offset, pa);
    mem.w32(offset + 8, size);
    mem.w32(offset + 12, (flags as u32) << 24);
}

fn config_sge(msg: &Mmio, pa: u64, size: u32) {
    // CONFIG takes an MPI SGE even when SCSI_IO uses IEEE SGEs.
    // A single 64-bit, IOC-to-host simple element ends the buffer and list.
    msg.w32(0x1c, (0xd3 << 24) | size);
    msg.w64(0x20, pa);
}

impl Ioc {
    fn new(cfg: &BlkdConfig) -> Result<Self, Failure> {
        let reg = Mmio(cfg.bar0.va as usize);
        reg.w32(INT_MASK, 0x4000_0009);
        let mut facts = [0; 128];
        let mut request = [0; 12];
        request[3] = IOC_FACTS;
        if handshake(&reg, &request, &mut facts)? < 0x38 {
            return Err("short IOC facts");
        }
        let field = |n| u16::from_le_bytes([facts[n], facts[n + 1]]);
        let version = field(0);
        let request_bytes = field(0x24) as usize * 4;
        let reply_bytes = facts[0x36] as usize * 4;
        // MPI 2.5 counts the chain capacity in IEEE SGEs. A zero field
        // uses the original 128-byte limit. This driver emits one chain.
        let chain_segments = match field(0x26) {
            0 => 128 / SGE,
            n => n as usize,
        };
        let inline_segments = request_bytes.saturating_sub(SGL) / SGE;
        let seg_max = chain_segments.max(inline_segments).min(MAX_PIECES);
        let credits = (field(0x18) as usize).min(1024);
        let free_depth = credits + 64;
        let post_depth = (credits + free_depth + 1).next_multiple_of(16);
        if version != 0x0205
            || request_bytes < SGL + SGE
            || request_bytes > 1024
            || !(0x1c..=512).contains(&reply_bytes)
            || credits <= SLOTS
            || post_depth > field(0x34) as usize
        {
            return Err("unsupported IOC facts");
        }
        let mut dma = Dma::new(cfg.dma_va as usize, cfg.dma_paddr, cfg.dma_size as usize);
        let (requests, request_pa) = dma.alloc((SLOTS + 1) * request_bytes, 16);
        let (post, post_pa) = dma.alloc(post_depth * 8, 16);
        let (free, free_pa) = dma.alloc(free_depth * 4, 16);
        let free = Mmio(free);
        let replies = dma.alloc(free_depth * reply_bytes, 16);
        let (_, sense) = dma.alloc(SLOTS * SENSE_BYTES, 16);
        let same_window =
            |start: u64, bytes: usize| start >> 32 == (start + bytes as u64 - 1) >> 32;
        if !same_window(replies.1, free_depth * reply_bytes)
            || !same_window(sense, SLOTS * SENSE_BYTES)
        {
            return Err("reply or sense frames cross a 4 GiB boundary");
        }
        // Firmware owns every reply frame except the free ring's sentinel.
        for i in 0..free_depth {
            if i < free_depth - 1 {
                free.w32(i * 4, (replies.1 + (i * reply_bytes) as u64) as u32);
            }
        }
        unsafe {
            core::ptr::write_bytes(post as *mut u8, 0xff, post_depth * 8);
        }

        let mut init = [0; 0x48];
        init[0] = 4; // Host driver
        init[3] = IOC_INIT;
        put16(&mut init, 0xc, version);
        put16(&mut init, 0xe, field(4));
        init[0x16] = 12; // 4 KiB host pages
        init[0x17] = 1; // MSI-X vector 0
        put16(&mut init, 0x1a, (request_bytes / 4) as u16);
        put16(&mut init, 0x1c, post_depth as u16);
        put16(&mut init, 0x1e, free_depth as u16);
        init[0x20..0x24].copy_from_slice(&((sense >> 32) as u32).to_le_bytes());
        init[0x24..0x28].copy_from_slice(&((replies.1 >> 32) as u32).to_le_bytes());
        put64(&mut init, 0x28, request_pa);
        put64(&mut init, 0x30, post_pa);
        put64(&mut init, 0x38, free_pa);
        dma_fence(Ordering::SeqCst);
        handshake(&reg, &init, &mut [0; 64])?;
        wait(5000, || reg.r32(DOORBELL) >> 28 == 2)?;
        reg.w32(REPLY_FREE_INDEX, (free_depth - 1) as u32);
        reg.w32(REPLY_POST_INDEX, 0);

        Ok(Self {
            reg,
            requests,
            request_bytes,
            seg_max,
            post,
            post_depth,
            post_index: 0,
            free,
            free_depth,
            free_index: free_depth - 1,
            replies,
            reply_bytes,
            sense,
            chains: dma.alloc(SLOTS * MAX_PIECES * SGE, 16),
            scratch: dma.alloc(4096, 4096),
            topology_live: false,
            invalidated: false,
        })
    }

    fn frame(&self, smid: usize) -> Mmio {
        let ptr = self.requests + smid * self.request_bytes;
        unsafe {
            core::ptr::write_bytes(ptr as *mut u8, 0, self.request_bytes);
        }
        Mmio(ptr)
    }

    fn submit(&self, smid: usize, kind: u8, handle: u16) {
        dma_fence(Ordering::SeqCst);
        self.reg.w64(
            REQUEST_POST,
            kind as u64 | ((smid as u64) << 16) | ((handle as u64) << 48),
        );
    }

    fn next(&mut self) -> Option<Reply> {
        let entry = (self.post + self.post_index * 8) as *mut u64;
        let desc = unsafe { read_volatile(entry) };
        let kind = (desc & 0xf) as u8;
        if kind == 0xf || desc >> 32 == u32::MAX as u64 {
            return None;
        }
        dma_fence(Ordering::Acquire);
        let smid = ((desc >> 16) & 0xffff) as usize;
        let mut result = Reply {
            smid,
            status: 0,
            scsi: 0,
            scsi_state: 0,
            bytes: 0,
            function: None,
            header: 0,
            page_words: 0,
        };
        match kind {
            0 | 6 => {}
            1 => {
                let low = (desc >> 32) as u32;
                let offset = low.wrapping_sub(self.replies.1 as u32) as usize;
                if offset < (self.free_depth - 1) * self.reply_bytes
                    && offset % self.reply_bytes == 0
                {
                    let msg = Mmio(self.replies.0 + offset);
                    let function = msg.r8(3);
                    result.function = Some(function);
                    result.status = msg.r16(0xe) & 0x7fff;
                    result.scsi = msg.r8(0xc);
                    result.scsi_state = msg.r8(0xd);
                    result.bytes = msg.r32(0x14);
                    result.header = msg.r32(0x14);
                    result.page_words = msg.r16(4);
                    if smid == 0
                        && self.topology_live
                        && function == EVENT_NOTIFICATION
                        && (msg.r16(0x14) == TOPOLOGY_CHANGE || msg.r8(6) != 0)
                    {
                        self.invalidated = true;
                    }
                    self.free_index = (self.free_index + 1) % self.free_depth;
                    self.free.w32(self.free_index * 4, low);
                    dma_fence(Ordering::SeqCst);
                    self.reg.w32(REPLY_FREE_INDEX, self.free_index as u32);
                } else {
                    self.invalidated = true;
                    result.status = u16::MAX;
                    result.function = Some(0xff);
                }
            }
            _ => {
                self.invalidated = true;
                result.status = u16::MAX;
                result.function = Some(0xff);
            }
        }
        unsafe {
            write_volatile(entry, u64::MAX);
        }
        self.post_index = (self.post_index + 1) % self.post_depth;
        dma_fence(Ordering::SeqCst);
        self.reg.w32(REPLY_POST_INDEX, self.post_index as u32);
        Some(result)
    }

    fn completion(&mut self, ms: u64) -> Result<Reply, Failure> {
        let mut expired = l4h_rt::timeout_ms(ms);
        loop {
            if let Some(reply) = self.next() {
                if reply.smid == 1 {
                    return Ok(reply);
                }
            }
            if expired() {
                return Err("IOC command timeout");
            }
            core::hint::spin_loop();
        }
    }

    fn admin(&mut self, msg: &Mmio, function: u8, timeout: u64) -> Result<Reply, Failure> {
        msg.w8(3, function);
        self.submit(1, 8, 0); // Default request descriptor
        let reply = self.completion(timeout)?;
        if reply.function == Some(function) {
            Ok(reply)
        } else {
            Err("unexpected IOC reply")
        }
    }

    fn discover(&mut self) -> Result<(), Failure> {
        let msg = self.frame(1);
        // Keep discovery events masked, except topology changes. A runtime
        // topology change invalidates boot-time handles and stops new I/O.
        for off in [0x14, 0x18, 0x1c, 0x20] {
            msg.w32(off, u32::MAX);
        }
        msg.w32(0x14, !(1 << TOPOLOGY_CHANGE));
        if self.admin(&msg, EVENT_NOTIFICATION, 5000)?.status != 0 {
            return Err("IOC rejected event mask");
        }
        let msg = self.frame(1);
        if self.admin(&msg, PORT_ENABLE, 45_000)?.status != 0 {
            return Err("IOC port enable failed");
        }
        Ok(())
    }

    fn device_page_header(&self) -> Mmio {
        let msg = self.frame(1);
        msg.w8(6, 0x12); // SAS device extended page type
        msg.w32(0x14, 0x0f00_0009); // Version 9, page 0, extended type
        config_sge(&msg, u64::MAX, 0);
        msg
    }

    fn device_page_read(&self, previous: u16, header: Reply) -> Mmio {
        let msg = self.frame(1);
        msg.w8(0, 1); // Read current
        msg.w16(4, header.page_words);
        msg.w8(6, 0x12);
        msg.w32(0x14, header.header);
        msg.w32(0x18, previous as u32);
        config_sge(&msg, self.scratch.1, header.page_words as u32 * 4);
        msg
    }

    fn device_page(&mut self, previous: u16) -> Result<Option<u16>, Failure> {
        let msg = self.device_page_header();
        let header = self.admin(&msg, CONFIG, 3000)?;
        if header.status != 0 || !(9..=1024).contains(&header.page_words) {
            return Err("bad SAS device page header");
        }
        let msg = self.device_page_read(previous, header);
        let reply = self.admin(&msg, CONFIG, 3000)?;
        if reply.status == CONFIG_INVALID_PAGE {
            return Ok(None);
        }
        if reply.status != 0 {
            return Err("SAS device page read failed");
        }
        let handle = Mmio(self.scratch.0).r16(0x18);
        if handle == 0 || handle == previous {
            return Err("invalid next SAS handle");
        }
        Ok(Some(handle))
    }

    fn scsi(&self, smid: usize, handle: u16, cdb: &[u8], direction: u32, data: &[Seg]) -> u32 {
        let msg = self.frame(smid);
        let bytes = data.iter().map(|s| s.len).sum();
        msg.w16(0, handle);
        msg.w32(0xc, (self.sense + ((smid - 1) * SENSE_BYTES) as u64) as u32);
        msg.w8(0x12, SENSE_BYTES as u8);
        msg.w8(0x14, (SGL / 4) as u8);
        msg.w32(0x1c, bytes);
        msg.w16(0x24, cdb.len() as u16);
        msg.w32(0x3c, direction);
        for (i, byte) in cdb.iter().enumerate() {
            msg.w8(0x40 + i, *byte);
        }
        let inline = (self.request_bytes - SGL) / SGE;
        if data.is_empty() {
            sge(&msg, SGL, u64::MAX, 0, 0x40);
        } else if data.len() <= inline {
            Self::scatter(&msg, SGL, data);
        } else {
            let offset = (smid - 1) * MAX_PIECES * SGE;
            let chain = Mmio(self.chains.0 + offset);
            Self::scatter(&chain, 0, data);
            msg.w8(2, (SGL / SGE) as u8);
            sge(
                &msg,
                SGL,
                self.chains.1 + offset as u64,
                (data.len() * SGE) as u32,
                0x80,
            );
        }
        self.submit(smid, 0, handle);
        bytes
    }

    fn scatter(mem: &Mmio, offset: usize, data: &[Seg]) {
        for (i, part) in data.iter().enumerate() {
            sge(
                mem,
                offset + i * SGE,
                part.pa,
                part.len,
                if i + 1 == data.len() { 0x40 } else { 0 },
            );
        }
    }

    fn probe(&mut self, handle: u16) -> Result<Option<DevInfo>, Failure> {
        let scratch = Mmio(self.scratch.0);
        let scratch_pa = self.scratch.1;
        let data = |len| {
            [Seg {
                pa: scratch_pa,
                len,
            }]
        };
        let inquiry = data(36);
        self.scsi(1, handle, &[0x12, 0, 0, 0, 36, 0], 2 << 24, &inquiry);
        if !self.completion(3000)?.scsi_ok(36, true) || scratch.r8(0) != 0 {
            return Ok(None);
        }
        for _ in 0..4 {
            self.scsi(1, handle, &[0; 6], 0, &[]);
            if self.completion(3000)?.scsi_ok(0, false) {
                break;
            }
        }
        let capacity = data(32);
        let mut cdb = [0; 16];
        cdb[0] = 0x9e;
        cdb[1] = 0x10;
        cdb[13] = 32;
        self.scsi(1, handle, &cdb, 2 << 24, &capacity);
        if !self.completion(3000)?.scsi_ok(32, false) {
            return Ok(None);
        }
        let last = (scratch.r32(0).swap_bytes() as u64) << 32 | scratch.r32(4).swap_bytes() as u64;
        let block_size = scratch.r32(8).swap_bytes();
        if !matches!(block_size, 512 | 4096) || scratch.r8(12) & 1 != 0 {
            return Ok(None);
        }
        let Some(sectors) = last
            .checked_add(1)
            .and_then(|n| n.checked_mul(block_size as u64 / 512))
        else {
            return Ok(None);
        };
        let mode = data(4);
        self.scsi(1, handle, &[0x1a, 8, 8, 0, 4, 0], 2 << 24, &mode);
        let result = self.completion(3000)?;
        let read_only = result.scsi_ok(4, false) && scratch.r8(2) & 0x80 != 0;
        Ok(Some(DevInfo {
            capacity: sectors,
            block_size,
            read_only,
            flush: true,
            address: handle as u64,
            seg_max: self.seg_max,
        }))
    }

    fn scan(&mut self) -> Result<ArrayVec<Unit, { blk::MAX_UNITS }>, Failure> {
        self.discover()?;
        let mut units = ArrayVec::new();
        let mut previous = u16::MAX;
        // The controller can have devices other than disk LUNs on its ports.
        // Bound enumeration even if firmware cycles through handles.
        for _ in 0..256 {
            let Some(handle) = self.device_page(previous)? else {
                return Ok(units);
            };
            previous = handle;
            let page = Mmio(self.scratch.0);
            let info = page.r32(0x1c);
            if page.r16(0x20) & 1 == 0 || info & 7 != 1 || info & 0x680 == 0 {
                continue;
            }
            let location = (page.r8(0x22), page.r8(0x16), page.r16(8), page.r64(0xc));
            if let Some(info) = self.probe(handle)? {
                if units
                    .push(Unit {
                        handle,
                        location,
                        info,
                    })
                    .is_err()
                {
                    return Ok(units);
                }
            }
        }
        Err("SAS device enumeration did not terminate")
    }
}

pub struct Sas3008 {
    ioc: Option<Ioc>,
    units: ArrayVec<Unit, { blk::MAX_UNITS }>,
    active: [Option<(u64, u32)>; SLOTS],
    id: u32,
}

impl Sas3008 {
    pub fn new(id: u32, cfg: &BlkdConfig) -> Self {
        let mut driver = Self {
            ioc: None,
            units: ArrayVec::new(),
            active: [None; SLOTS],
            id,
        };
        let result = (|| {
            let mut ioc = Ioc::new(cfg)?;
            let mut units = ioc.scan()?;
            units.as_mut_slice().sort_unstable_by_key(|u| u.location);
            ioc.topology_live = true;
            let msix = Mmio(cfg.msix_table.va as usize);
            msix.w64(0, cfg.msi_address);
            msix.w32(8, cfg.msi_data);
            msix.w32(12, 0);
            ioc.reg
                .w32(INT_MASK, ioc.reg.r32(INT_MASK) & !REPLY_INTERRUPT);
            driver.ioc = Some(ioc);
            driver.units = units;
            Ok::<_, Failure>(())
        })();
        if let Err(why) = result {
            l4h_rt::log!("blkd {:#x}: SAS3008: {}", id, why);
        }
        driver
    }
}

impl Driver for Sas3008 {
    fn units(&self) -> usize {
        self.units.len()
    }

    fn info(&self, unit: usize) -> DevInfo {
        self.units[unit].info
    }

    fn can_start(&self) -> bool {
        self.active.iter().any(Option::is_none)
    }

    fn start(
        &mut self,
        tag: u64,
        unit: usize,
        op: u32,
        sector: u64,
        data: &[Seg],
    ) -> Result<(), u32> {
        let ioc = self.ioc.as_mut().ok_or(blk::STATUS_IOERR)?;
        if ioc.invalidated {
            return Err(blk::STATUS_IOERR);
        }
        let slot = self
            .active
            .iter()
            .position(Option::is_none)
            .ok_or(blk::STATUS_IOERR)?;
        let disk = &self.units[unit];
        let (cdb, cdb_len, direction) = match op {
            blk::OP_READ | blk::OP_WRITE => {
                if data.len() > disk.info.seg_max {
                    return Err(blk::STATUS_IOERR);
                }
                let block = disk.info.block_size as u64;
                let bytes: u64 = data.iter().map(|s| s.len as u64).sum();
                let mut cdb = [0; 16];
                let write = op == blk::OP_WRITE;
                cdb[0] = if write { 0x8a } else { 0x88 };
                cdb[2..10].copy_from_slice(&(sector / (block / 512)).to_be_bytes());
                cdb[10..14].copy_from_slice(&((bytes / block) as u32).to_be_bytes());
                (cdb, 16, if write { 1 << 24 } else { 2 << 24 })
            }
            blk::OP_FLUSH => {
                let mut cdb = [0; 16];
                cdb[0] = 0x35; // SYNCHRONIZE CACHE (10), whole disk
                (cdb, 10, 0)
            }
            _ => return Err(blk::STATUS_UNSUPP),
        };
        let bytes = ioc.scsi(slot + 1, disk.handle, &cdb[..cdb_len], direction, data);
        self.active[slot] = Some((tag, bytes));
        Ok(())
    }

    fn kick(&mut self) {}

    fn reap(&mut self, done: &mut dyn FnMut(u64, u32)) -> bool {
        let Some(ioc) = self.ioc.as_mut() else {
            return false;
        };
        let mut any = false;
        let was_valid = !ioc.invalidated;
        while let Some(reply) = ioc.next() {
            if let Some(slot) = reply
                .smid
                .checked_sub(1)
                .and_then(|i| self.active.get_mut(i))
                && let Some((tag, bytes)) = slot.take()
            {
                let status = if !ioc.invalidated && reply.scsi_ok(bytes, false) {
                    blk::STATUS_OK
                } else {
                    blk::STATUS_IOERR
                };
                any = true;
                done(tag, status);
            }
        }
        if was_valid && ioc.invalidated {
            l4h_rt::log!(
                "blkd {:#x}: SAS3008 topology changed; stop using boot-time handles",
                self.id
            );
        }
        any
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        regs: [u64; 32],
        requests: [u64; 32],
        chain: [u64; MAX_PIECES * 2],
        replies: [u64; 8],
        free: [u32; 2],
        post: [u64; 2],
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                regs: [0; 32],
                requests: [0; 32],
                chain: [0; MAX_PIECES * 2],
                replies: [0; 8],
                free: [0; 2],
                post: [u64::MAX; 2],
            }
        }

        fn ioc(&mut self) -> Ioc {
            Ioc {
                reg: Mmio(self.regs.as_mut_ptr() as usize),
                requests: self.requests.as_mut_ptr() as usize,
                request_bytes: 128,
                seg_max: 8,
                post: self.post.as_mut_ptr() as usize,
                post_depth: 2,
                post_index: 0,
                free: Mmio(self.free.as_mut_ptr() as usize),
                free_depth: 2,
                free_index: 1,
                replies: (self.replies.as_mut_ptr() as usize, 0x10000),
                reply_bytes: 64,
                sense: 0x20000,
                chains: (self.chain.as_mut_ptr() as usize, 0x30000),
                scratch: (0, 0),
                topology_live: true,
                invalidated: false,
            }
        }
    }

    #[test]
    fn sas_device_page_uses_mpi_scatter_gather_and_addresses_only_the_read() {
        let mut f = Fixture::new();
        let mut ioc = f.ioc();
        ioc.scratch.1 = 0x1234_5678_8765_4321;
        let msg = ioc.device_page_header();
        assert_eq!(msg.r8(0), 0);
        assert_eq!(msg.r8(6), 0x12);
        assert_eq!(msg.r32(0x14), 0x0f00_0009);
        assert_eq!(msg.r32(0x18), 0);
        assert_eq!(msg.r32(0x1c), 0xd300_0000);
        assert_eq!(msg.r64(0x20), u64::MAX);

        let header = Reply {
            smid: 1,
            status: 0,
            scsi: 0,
            scsi_state: 0,
            bytes: 0,
            function: Some(CONFIG),
            header: 0x0f00_0008,
            page_words: 14,
        };
        let msg = ioc.device_page_read(u16::MAX, header);
        assert_eq!(msg.r8(0), 1);
        assert_eq!(msg.r16(4), 14);
        assert_eq!(msg.r8(6), 0x12);
        assert_eq!(msg.r32(0x14), header.header);
        assert_eq!(msg.r32(0x18), u16::MAX as u32);
        assert_eq!(msg.r32(0x1c), 0xd300_0038);
        assert_eq!(msg.r64(0x20), ioc.scratch.1);
    }

    #[test]
    fn multi_segment_read_uses_the_slot_chain_with_the_original_dma_ranges() {
        let mut f = Fixture::new();
        let ioc = f.ioc();
        let data = [
            Seg {
                pa: 0x1000,
                len: 512,
            },
            Seg {
                pa: 0x8000,
                len: 1024,
            },
            Seg {
                pa: 0x1_0000_0000,
                len: 2048,
            },
        ];
        assert_eq!(ioc.scsi(1, 7, &[0x88; 16], 2 << 24, &data), 3584);
        assert_eq!(ioc.reg.r64(REQUEST_POST), (7u64 << 48) | (1 << 16));
        let request = Mmio(ioc.requests + ioc.request_bytes);
        assert_eq!(request.r8(2) as usize * SGE, SGL);
        assert_eq!(request.r64(SGL), 0x30000);
        assert_eq!(request.r32(SGL + 8), 48);
        let chain = Mmio(ioc.chains.0);
        for (i, part) in data.iter().enumerate() {
            assert_eq!(chain.r64(i * SGE), part.pa);
            assert_eq!(chain.r32(i * SGE + 8), part.len);
        }
        assert_eq!(chain.r8(2 * SGE + 15), 0x40);
    }

    #[test]
    fn a_topology_event_prevents_submissions_to_old_handles() {
        let mut f = Fixture::new();
        f.post[0] = (0x10000 << 32) | 1;
        let ioc = f.ioc();
        let msg = Mmio(ioc.replies.0);
        msg.w8(3, EVENT_NOTIFICATION);
        msg.w16(0x14, TOPOLOGY_CHANGE);
        let mut driver = Sas3008 {
            ioc: Some(ioc),
            units: ArrayVec::new(),
            active: [None; SLOTS],
            id: 0,
        };
        driver.reap(&mut |_, _| panic!("event is not an I/O completion"));
        assert_eq!(
            driver.start(1, 0, blk::OP_FLUSH, 0, &[]),
            Err(blk::STATUS_IOERR)
        );
        assert_eq!(f.regs[REQUEST_POST / 8], 0);
        assert_eq!(f.free[0], 0x10000);
    }
}
