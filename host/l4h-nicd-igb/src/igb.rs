//! Intel I350 copper PFs, using one RX and one TX queue of advanced
//! descriptors. The MAC reset is function-local; the PHY and the sibling
//! ports retain their settings. This driver offers ordinary Ethernet frames.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::Ordering;

use l4h_rt::host::ticks;
use l4h_virtio::{Mmio, dma_fence};

use crate::sdk::{HDR, Hw, LinkState, Manifest, NicDriver, Offer, PciMatch, nicd, offload};

pub const MANIFEST: Manifest = Manifest {
    bars: 1,
    msix_min: 2,
    dma_bits: 21,
    flags: nicd::F_TIMER,
    ..Manifest::empty().with_name("igb").with_matches(&[PciMatch::id(0x8086, 0x1521)])
};

// BAR 0 registers (queue 0).
const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const EECD: usize = 0x0010;
const CTRL_EXT: usize = 0x0018;
const ICR: usize = 0x00c0;
const IMC: usize = 0x00d8;
const RCTL: usize = 0x0100;
const TCTL: usize = 0x0400;
const TIPG: usize = 0x0410;
const PHPM: usize = 0x0e14;
const GPIE: usize = 0x1514;
const EIMS: usize = 0x1524;
const EIMC: usize = 0x1528;
const EIAC: usize = 0x152c;
const EIAM: usize = 0x1530;
const EICR: usize = 0x1580;
const EITR0: usize = 0x1680;
const EITR1: usize = 0x1684;
const IVAR0: usize = 0x1700;
const RDBAL: usize = 0x2800;
const RDBAH: usize = 0x2804;
const RDLEN: usize = 0x2808;
const SRRCTL: usize = 0x280c;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;
const RXDCTL: usize = 0x2828;
const TDBAL: usize = 0x3800;
const TDBAH: usize = 0x3804;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
const TXDCTL: usize = 0x3828;
const RXCSUM: usize = 0x5000;
const RLPML: usize = 0x5004;
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;
const MRQC: usize = 0x5818;
const VMOLR0: usize = 0x5ad0;

const CTRL_GIO_DISABLE: u32 = 1 << 2;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_FRCSPD: u32 = 1 << 11;
const CTRL_FRCDPX: u32 = 1 << 12;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const STATUS_LU: u32 = 1 << 1;
const STATUS_GIO: u32 = 1 << 19;
const STATUS_PF_RST_DONE: u32 = 1 << 21;
const EECD_AUTO_RD: u32 = 1 << 9;
const CTRL_EXT_LINK_MODE: u32 = 3 << 22;
const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
const PHPM_GO_LINK_DISCONNECT: u32 = 1 << 5;
const GPIE_MSIX: u32 = (1 << 31) | (1 << 30) | (1 << 4) | 1;
const IVAR_VALID: u32 = 1 << 7;
const RX_IRQ: u32 = 1;
const TX_IRQ: u32 = 2;
const RCTL_EN: u32 = 1 << 1;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_LPE: u32 = 1 << 5;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_COLLISION_THRESHOLD: u32 = 15 << 4;
const TCTL_RTLC: u32 = 1 << 24;
const QUEUE_ENABLE: u32 = 1 << 25;
const SRRCTL_ADV_ONEBUF: u32 = 1 << 25;
const VMOLR_UNTAGGED: u32 = 1 << 24;
const VMOLR_BROADCAST: u32 = 1 << 27;

const DESCRIPTOR: usize = 16;
const ENTRIES: usize = 256;
const BUFFER: usize = 2048;
const FRAME_MAX: usize = 1518; // Includes a VLAN tag, before the appended FCS.
const DD: u32 = 1;
const RX_EOP: u32 = 1 << 1;
const RX_FRAME_ERROR: u32 = 0x9700_0000;
const TX_CMD: u32 = (3 << 20) | (1 << 24) | (1 << 25) | (1 << 27) | (1 << 29);
const TX_PAYLEN_SHIFT: u32 = 14;

fn read32(addr: usize) -> u32 {
    unsafe { read_volatile(addr as *const u32) }
}

fn write64(addr: usize, value: u64) {
    unsafe { write_volatile(addr as *mut u64, value) }
}

fn next(index: usize) -> usize {
    (index + 1) % ENTRIES
}

fn link_of(status: u32) -> LinkState {
    let speed = match (status >> 6) & 3 {
        0 => 10,
        1 => 100,
        _ => 1000,
    };
    LinkState::ethernet(status & STATUS_LU != 0, speed)
}

pub struct Igb {
    regs: Mmio,
    mac: [u8; 6],
    link: LinkState,
    rx_ring: usize,
    rx_buf: usize,
    rx_pa: u64,
    rx_next: usize,
    rx_kick: bool,
    rx_partial: bool,
    tx_ring: usize,
    tx_buf: usize,
    tx_pa: u64,
    tx_head: usize,
    tx_tail: usize,
    tx_kick: bool,
}

impl Igb {
    fn rx_status(&self) -> u32 {
        read32(self.rx_ring + self.rx_next * DESCRIPTOR + 8)
    }

    fn tx_clean(&mut self) -> bool {
        let before = self.tx_head;
        while self.tx_head != self.tx_tail {
            let d = self.tx_ring + self.tx_head * DESCRIPTOR;
            if read32(d + 12) & DD == 0 {
                break;
            }
            dma_fence(Ordering::Acquire);
            self.tx_head = next(self.tx_head);
        }
        self.tx_head != before
    }
}

impl NicDriver for Igb {
    fn start(hw: &Hw) -> Result<Self, &'static str> {
        let regs = Mmio(hw.bar(0).va as usize);
        let wait_us = |us: u64| {
            let end = ticks::now() + us * hw.tsc_hz / 1_000_000;
            while ticks::now() < end {
                core::hint::spin_loop();
            }
        };
        let poll = |reg, mask, value, ms| {
            for _ in 0..ms * 10 {
                if regs.r32(reg) & mask == value {
                    return true;
                }
                wait_us(100);
            }
            regs.r32(reg) & mask == value
        };

        regs.w32(EIMC, u32::MAX);
        regs.w32(IMC, u32::MAX);
        regs.w32(RCTL, 0);
        regs.w32(TCTL, TCTL_PSP);
        regs.r32(STATUS);
        wait_us(10_000);
        let ctrl = regs.r32(CTRL) & !CTRL_GIO_DISABLE;
        regs.w32(CTRL, ctrl | CTRL_GIO_DISABLE);
        if !poll(STATUS, STATUS_GIO, 0, 80) {
            return Err("I350 PCIe DMA did not quiesce");
        }
        // CTRL.RST resets only this function, unlike CTRL.DEV_RST.
        regs.w32(CTRL, ctrl | CTRL_RST);
        // Intel I350 datasheet §4.3.1: leave registers alone for at least
        // 3 ms, then wait for the EEPROM and the function to finish reset.
        wait_us(5_000);
        if !poll(EECD, EECD_AUTO_RD, EECD_AUTO_RD, 80)
            || !poll(STATUS, STATUS_PF_RST_DONE, STATUS_PF_RST_DONE, 80)
        {
            return Err("I350 MAC reset or NVM read did not complete");
        }
        regs.w32(EIMC, u32::MAX);
        regs.w32(IMC, u32::MAX);
        regs.r32(EICR);
        regs.r32(ICR);

        let ext = regs.r32(CTRL_EXT);
        if ext & CTRL_EXT_LINK_MODE != 0 {
            return Err("I350 port is not configured for copper");
        }
        let ralah = regs.r32(RAH0);
        let mut mac = [0; 6];
        mac[..4].copy_from_slice(&regs.r32(RAL0).to_le_bytes());
        mac[4..].copy_from_slice(&ralah.to_le_bytes()[..2]);
        if ralah >> 31 == 0 || mac[0] & 1 != 0 || mac == [0; 6] {
            return Err("I350 NVM did not provide a unicast MAC");
        }
        regs.w32(CTRL_EXT, ext | CTRL_EXT_DRV_LOAD);
        regs.w32(PHPM, regs.r32(PHPM) & !PHPM_GO_LINK_DISCONNECT);
        regs.w32(CTRL, (regs.r32(CTRL) | CTRL_SLU) & !(CTRL_FRCSPD | CTRL_FRCDPX | CTRL_VME));

        let mut dma = hw.dma();
        let (rx_ring, rx_ring_pa) = dma.alloc(ENTRIES * DESCRIPTOR, 4096);
        let (tx_ring, tx_ring_pa) = dma.alloc(ENTRIES * DESCRIPTOR, 4096);
        let (rx_buf, rx_pa) = dma.alloc(ENTRIES * BUFFER, BUFFER);
        let (tx_buf, tx_pa) = dma.alloc(ENTRIES * BUFFER, BUFFER);
        for index in 0..ENTRIES {
            let d = rx_ring + index * DESCRIPTOR;
            write64(d, rx_pa + (index * BUFFER) as u64);
            write64(d + 8, 0);
        }

        hw.program_msix(2);
        regs.w32(GPIE, GPIE_MSIX);
        regs.w32(IVAR0, IVAR_VALID | ((IVAR_VALID | 1) << 8));
        // A pushed MSI-X cause clears and masks itself until the loop arms it.
        regs.w32(EIAC, RX_IRQ | TX_IRQ);
        regs.w32(EIAM, RX_IRQ | TX_IRQ);
        regs.w32(EITR0, 196);
        regs.w32(EITR1, 196);

        regs.w32(TXDCTL, 0);
        regs.w32(TDBAL, tx_ring_pa as u32);
        regs.w32(TDBAH, (tx_ring_pa >> 32) as u32);
        regs.w32(TDLEN, (ENTRIES * DESCRIPTOR) as u32);
        regs.w32(TDH, 0);
        regs.w32(TDT, 0);
        regs.w32(TIPG, 8 | (8 << 10) | (6 << 20));
        let tx_control = TCTL_PSP | TCTL_COLLISION_THRESHOLD | TCTL_RTLC;
        regs.w32(TCTL, tx_control);
        // Write back every reported status; one more completion may be needed
        // to wake netd while it waits for room.
        regs.w32(TXDCTL, QUEUE_ENABLE | (1 << 16));

        regs.w32(RXDCTL, 0);
        regs.w32(RDBAL, rx_ring_pa as u32);
        regs.w32(RDBAH, (rx_ring_pa >> 32) as u32);
        regs.w32(RDLEN, (ENTRIES * DESCRIPTOR) as u32);
        regs.w32(RDH, 0);
        regs.w32(RDT, 0);
        regs.w32(SRRCTL, SRRCTL_ADV_ONEBUF | (BUFFER as u32 >> 10));
        regs.w32(RXCSUM, 0);
        regs.w32(MRQC, 0);
        regs.w32(VMOLR0, regs.r32(VMOLR0) | VMOLR_UNTAGGED | VMOLR_BROADCAST);
        regs.w32(RLPML, (FRAME_MAX + 4) as u32);
        let rx_control = RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_BAM | RCTL_SECRC;
        regs.w32(RCTL, rx_control);
        regs.w32(RXDCTL, QUEUE_ENABLE | 8 | (8 << 8) | (1 << 16));
        if !poll(RXDCTL, QUEUE_ENABLE, QUEUE_ENABLE, 50) || !poll(TXDCTL, QUEUE_ENABLE, QUEUE_ENABLE, 50) {
            regs.w32(RCTL, 0);
            regs.w32(TCTL, TCTL_PSP);
            return Err("I350 queue did not enable");
        }
        // The entry at the tail stays unused. Release its preceding buffers
        // before the device can fetch any descriptor from the ring.
        dma_fence(Ordering::Release);
        regs.w32(RDT, (ENTRIES - 1) as u32);
        regs.w32(TCTL, tx_control | TCTL_EN);
        regs.w32(RCTL, rx_control | RCTL_EN);
        regs.w32(EIMS, RX_IRQ);
        let link = link_of(regs.r32(STATUS));
        Ok(Self {
            regs, mac, link, rx_ring, rx_buf, rx_pa, tx_ring, tx_buf, tx_pa,
            rx_next: 0, rx_kick: false, rx_partial: false,
            tx_head: 0, tx_tail: 0, tx_kick: false,
        })
    }

    fn offer(&self) -> Offer {
        let mut offer = Offer::plain(self.mac);
        offer.tx_frame_max = FRAME_MAX as u32;
        offer
    }

    fn rx_begin(&mut self) {
        self.regs.w32(EIMC, RX_IRQ);
    }

    fn rx_done(&mut self) -> bool {
        if core::mem::take(&mut self.rx_kick) {
            dma_fence(Ordering::Release);
            self.regs.w32(RDT, ((self.rx_next + ENTRIES - 1) % ENTRIES) as u32);
        }
        self.regs.w32(EIMS, RX_IRQ);
        if self.rx_status() & DD != 0 {
            self.regs.w32(EIMC, RX_IRQ);
            return false;
        }
        true
    }

    fn receive(&mut self, out: &mut [u8], hdr: &mut [u8; HDR]) -> Option<usize> {
        loop {
            let status = self.rx_status();
            if status & DD == 0 {
                return None;
            }
            dma_fence(Ordering::Acquire);
            let offset = self.rx_next * BUFFER;
            let d = self.rx_ring + self.rx_next * DESCRIPTOR;
            let length = (read32(d + 12) & 0xffff) as usize;
            let eop = status & RX_EOP != 0;
            let good = eop && !self.rx_partial && status & RX_FRAME_ERROR == 0
                && (14..=FRAME_MAX.min(out.len())).contains(&length);
            self.rx_partial = !eop;
            if good {
                let buf = unsafe { core::slice::from_raw_parts((self.rx_buf + offset) as *const u8, length) };
                out[..length].copy_from_slice(buf);
            }
            write64(d, self.rx_pa + offset as u64);
            write64(d + 8, 0);
            self.rx_next = next(self.rx_next);
            self.rx_kick = true;
            if good {
                *hdr = [0; HDR];
                return Some(length);
            }
        }
    }

    fn transmit(&mut self, frame: &[u8], hdr: &[u8; HDR]) -> bool {
        self.tx_clean();
        let tail = next(self.tx_tail);
        if tail == self.tx_head {
            return false;
        }
        let offset = self.tx_tail * BUFFER;
        let buf = unsafe { core::slice::from_raw_parts_mut((self.tx_buf + offset) as *mut u8, frame.len()) };
        buf.copy_from_slice(frame);
        let mut header = *hdr;
        offload::complete_csum(buf, &mut header);
        let d = self.tx_ring + self.tx_tail * DESCRIPTOR;
        write64(d, self.tx_pa + offset as u64);
        let command = TX_CMD | frame.len() as u32;
        let offload = (frame.len() as u32) << TX_PAYLEN_SHIFT;
        write64(d + 8, command as u64 | ((offload as u64) << 32));
        self.tx_tail = tail;
        self.tx_kick = true;
        true
    }

    fn tx_interrupts(&mut self, on: bool) -> bool {
        self.regs.w32(if on { EIMS } else { EIMC }, TX_IRQ);
        self.tx_clean()
    }

    fn kick_tx(&mut self) {
        if core::mem::take(&mut self.tx_kick) {
            dma_fence(Ordering::Release);
            self.regs.w32(TDT, self.tx_tail as u32);
        }
    }

    fn link(&self) -> LinkState {
        self.link
    }

    fn timer(&mut self) {
        self.link = link_of(self.regs.r32(STATUS));
    }

    fn stop(&mut self) {
        self.regs.w32(EIMC, u32::MAX);
        self.regs.w32(IMC, u32::MAX);
        self.regs.w32(RCTL, 0);
        self.regs.w32(TCTL, TCTL_PSP);
        self.regs.w32(CTRL_EXT, self.regs.r32(CTRL_EXT) & !CTRL_EXT_DRV_LOAD);
        self.regs.r32(STATUS);
    }
}
