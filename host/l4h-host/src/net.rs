//! netd: the L2 virtual switches.  Uplink NICs are driven outside it, by
//! nicds (crate::nicd), each joined to netd by an uplink channel
//! (crate::uplink).
//!
//! A port channel is one shared region between netd and a client (a
//! guest's l4h-vmm, one per virtio-net device) with a TX ring (client ->
//! switch) and an RX ring (switch -> client) of fixed-size frame slots.
//! Frames are copied into and out of the slots.  Each frame carries its
//! virtio-net header (struct virtio_net_hdr_v1): offloads (checksum, TSO)
//! travel through the switch as metadata, so a slot holds a whole 64 KiB
//! TSO frame.

pub const RING_SIZE: usize = 24;
pub const SLOT_SIZE: usize = 68 * 1024;
pub const HDR_SIZE: usize = 12;
pub const MAX_FRAME: usize = SLOT_SIZE - 32;
/// Ethernet header + 1500 bytes of payload.
pub const MTU_FRAME: usize = 1514;

/// virtio_net_hdr_v1 flags and GSO types.
pub const HDR_F_NEEDS_CSUM: u8 = 1;
pub const GSO_NONE: u8 = 0;

#[repr(C)]
pub struct Slot {
    pub len: u32,
    pub reserved: u32,
    pub hdr: [u8; HDR_SIZE],
    pub pad: [u8; 12],
    pub data: [u8; MAX_FRAME],
}

#[repr(C)]
pub struct Port {
    /// Frames the client sends (it produces, netd consumes), and those it
    /// receives.  Each side keeps its own index (crate::spsc).
    pub tx: crate::spsc::RingIdx,
    pub rx: crate::spsc::RingIdx,
    pub mac: [u8; 8],
    /// netd publishes one packed LinkState, so carrier, speed and duplex
    /// change together. This field grants no port permissions.
    pub link_state: u32,
    /// Set by the client: its guest accepts frames with checksum offload
    /// (NEEDS_CSUM) and TSO (GSO types); otherwise netd completes the
    /// checksum and segments TSO frames for it.
    pub rx_csum: u32,
    pub rx_gso: u32,
    /// Set by netd while it holds frames for a full RX ring: the client
    /// kicks netd after freeing RX slots.
    pub rx_wanted: u32,
    /// The client's kick (`kick_port`): non-zero while netd has work here
    /// it has not taken (`take_kicks`).  Only a hint: netd checks the
    /// rings whatever it says.
    pub kick: core::sync::atomic::AtomicU32,
    pub reserved: [u32; 9],
    pub tx_slots: [Slot; RING_SIZE],
    pub rx_slots: [Slot; RING_SIZE],
}

pub const PORT_PAGES: usize = core::mem::size_of::<Port>().div_ceil(4096);
// The kick took a reserved word: the layout the VMMs and netd share is as before.
const _: () = assert!(core::mem::offset_of!(Port, tx_slots) == 320 && core::mem::offset_of!(Port, kick) == 280);

/// Ports netd serves.  They kick netd in groups of PORT_GROUP: port p
/// with badges::netd::PORT bit p / PORT_GROUP, after it set its kick word
/// (`kick_port`), which netd takes back for each port of a group it was
/// signalled for (`take_kicks`).  At most 256: root's generated MACs hold
/// the port in a byte.
pub const MAX_PORTS: usize = 256;
/// A signal costs netd a take of each kick word of the group, raised or
/// not: groups of 8 keep one busy port's wakeup to 8 takes.  The 32 bits
/// they need fit below the uplinks' (badges::netd); groups of 4 would need
/// 64.  A group is not a word of PortSet.
pub const PORT_GROUP: usize = 8;
pub const PORT_GROUPS: usize = MAX_PORTS / PORT_GROUP;
const _: () = assert!(MAX_PORTS.is_multiple_of(PORT_GROUP) && MAX_PORTS <= 256 && PORT_GROUPS <= 32);
/// Uplinks: channels to nicds.  Any of them signals badges::netd::UPLINK,
/// and netd looks at them all.
pub const MAX_UPLINKS: usize = 16;
/// Links to other partitions' netds (multikernel, DESIGN.md §11.4): one
/// to each other partition.  Link l's doorbell (and netd's own kick to
/// read on later) signals badges::netd::LINK bit l.
pub const MAX_LINKS: usize = 7;
/// Room for a link's channel in netd's address space: a channel is
/// l4h_partition::LINK_CHANNEL_SIZE bytes, which root and netd check.
pub const LINK_CHANNEL_MAX: usize = 2 << 20;
/// Switches: one per port and NIC is the most that can carry traffic at
/// once.  Root refuses to create more, so netd keeps a fixed table of them
/// indexed by switch number.
pub const MAX_SWITCHES: usize = MAX_PORTS + MAX_UPLINKS;

/// netd address space: port p at port_va(p), link l's channel, uplink n's.
/// The ports have the first 4 GiB of SHARED_VA (room for 1024), the links
/// what follows.
pub const fn port_va(p: usize) -> usize {
    crate::SHARED_VA + p * 0x40_0000
}
/// Link l's channel.
pub const fn link_va(l: usize) -> usize {
    crate::SHARED_VA + 0x1_0000_0000 + l * LINK_CHANNEL_MAX
}

/// netd's frame pool (l4h-netd's pool.rs): chunks of POOL_CHUNK bytes, of
/// which every backlog (a guest port's, an uplink's) keeps a reserve of
/// POOL_RESERVE (two frames of any size) whatever the others hold.  The
/// pool in netd's image covers POOL_BASE_PORTS ports and every uplink, as
/// before there were more ports; for each guest port beyond them root
/// maps a reserve's worth of fresh frames more (POOL_STEP_PAGES at
/// pool_grow_va(step), AddPort's `pool`) before it adds the port.  They
/// stay netd's, as a port's page tables do: a host pays for the most ports
/// it has had at once, and one that never has more than 48 nothing.
pub const POOL_CHUNK: usize = 2048;
pub const POOL_RESERVE: usize = 2 * MAX_FRAME.div_ceil(POOL_CHUNK);
pub const POOL_BASE_PORTS: usize = 48;
pub const POOL_STEP_PAGES: usize = POOL_RESERVE * POOL_CHUNK / 4096;
pub const POOL_MAX_STEPS: usize = MAX_PORTS - POOL_BASE_PORTS;
pub const fn pool_grow_va(step: usize) -> usize {
    crate::SHARED_VA + 0x2_0000_0000 + step * POOL_STEP_PAGES * 4096
}
const _: () = assert!((POOL_RESERVE * POOL_CHUNK).is_multiple_of(4096)
    && link_va(MAX_LINKS) <= pool_grow_va(0) && pool_grow_va(POOL_MAX_STEPS) <= crate::MMIO_VA);
pub const fn uplink_va(n: usize) -> usize {
    crate::MMIO_VA + n * UPLINK_CHANNEL_MAX
}
pub const UPLINK_CHANNEL_MAX: usize = crate::uplink::MAX_CHANNEL_SIZE.next_power_of_two();

/// netd CSpace: uplink n's nicd's notification (badged
/// badges::nicd::NETD), notification of the client of port p (badged with
/// its "done" bit).
pub const NETD_SLOT_UPLINK_BASE: u64 = 32;
/// Link l: the IRQ handler of its doorbell; root's notification, badged
/// for the link, which asks root to ring the peer's doorbell (netd cannot:
/// only root holds IRQControl); and netd's own, badged as the doorbell.
pub const NETD_SLOT_LINK_IRQ_BASE: u64 = 48;
pub const NETD_SLOT_LINK_RING_BASE: u64 = 56;
pub const NETD_SLOT_CLIENT_BASE: u64 = 64;
pub const NETD_SLOT_LINK_KICK_BASE: u64 = NETD_SLOT_CLIENT_BASE + MAX_PORTS as u64;

/// Flags of `add_port`.
pub const NETD_PORT_MAC_LOCK: u64 = 1 << 0;
pub const NETD_PORT_ISOLATED: u64 = 1 << 1;
/// Root-selected dom0 port of the physical uplink, whose `alias` is its one
/// additional allowed source MAC (0: none).  Ordinary guests cannot set it.
pub const NETD_PORT_UPLINK: u64 = 1 << 2;
/// The port sends only from the addresses IpSet gives it (DESIGN.md §9.3,
/// L3 filtering); it starts with none.
pub const NETD_PORT_IP_FILTER: u64 = 1 << 3;
/// Prefixes a filtered port may send from.
pub const MAX_PORT_IPS: usize = 16;

/// Whether IpSet's (`prefix`, `ip_hi`, `ip_lo`) is an IPv4 or IPv6 prefix
/// with no bits set past its length.
pub fn ip_prefix_ok(prefix: u64, ip_hi: u64, ip_lo: u64) -> bool {
    let (family, len) = (prefix as u8, (prefix >> 8) as u8 as u32);
    let ip = (ip_hi as u128) << 64 | ip_lo as u128;
    let bits = match family {
        4 if ip >> 32 == 0 => 32,
        6 => 128,
        _ => return false,
    };
    // The host part: its bits shifted out of the top must be all there is.
    prefix >> 16 == 0 && len <= bits && (len == bits || ip << (128 - (bits - len)) == 0)
}

use crate::badges::driver as recv;

crate::senders! {
    /// Who posts in the mailbox: l4h-root alone.
    pub enum Sender in recv {
        Root: mailbox;
    }
}

crate::protocol! {
    /// Commands from l4h-root (crate::mailbox, crate::wire::protocol),
    /// which netd carries out in order.  Root has validated them, keeps
    /// their state, and reads only the answers' count: they are done.
    /// Label 10 is unused: netd publishes its counters and uplinks' MACs
    /// instead (Published).
    pub mod call (from: Sender) {
        /// Port `port` on `switch`, with MAC `mac` (low 48 bits) and
        /// NETD_PORT_* `flags`.  Root has mapped `pool` steps of frames for
        /// the frame pool (pool_grow_va), enough for the reserves of every
        /// port netd has then: netd refuses a port its pool cannot cover.
        AddPort / add_port = 1 from [Root] (port: usize, switch: usize, mac: u64, flags: u64, alias: u64, pool: usize) -> ();
        /// netd no longer touches the port's memory, nor signals its
        /// client, once it has counted this done.
        RemovePort / remove_port = 2 from [Root] (port: usize) -> ();
        /// Put uplink `nic` on `switch`.  It stays there across its nicd's
        /// restarts (RemoveUplink, AddUplink).
        AttachUplink / attach_uplink = 3 from [Root] (nic: usize, switch: usize) -> ();
        /// Steering (DESIGN.md §9.3).  Root allocates the ids and
        /// validates; netd checks bounds and that targets exist, and
        /// ignores a command that fails them.  Setting an endpoint with the
        /// same switch and MAC changes only its peer.
        EpSet / ep_set = 6 from [Root] (ep: usize, switch: usize, mac: u64, peer: u64) -> ();
        /// Delete an endpoint, and its rules.
        EpDel / ep_del = 7 from [Root] (ep: usize) -> ();
        /// `matches` is abi::CTL_STEER_SET's args[1]; `targets` a port mask.
        SteerSet / steer_set = 8 from [Root] (rule: usize, ep: usize, matches: u64, ip_hi: u64, ip_lo: u64, targets: u64) -> ();
        SteerDel / steer_del = 9 from [Root] (rule: usize) -> ();
        /// L3 filtering: port `port` may send from the prefix in slot
        /// `slot` (below MAX_PORT_IPS).  `prefix` is family | length << 8,
        /// the address as SteerSet's.  netd ignores it for a port without
        /// NETD_PORT_IP_FILTER.
        IpSet / ip_set = 12 from [Root] (port: usize, slot: usize, prefix: u64, ip_hi: u64, ip_lo: u64) -> ();
        IpDel / ip_del = 13 from [Root] (port: usize, slot: usize) -> ();
        /// Link `link` to partition `peer`, on `switch`, with a channel of
        /// `size` bytes (l4h_partition::LINK_CHANNEL_SIZE: netd refuses
        /// another) mapped at link_va(link) and the NETD_SLOT_LINK_*
        /// capabilities given.  Links last until the machine reboots.
        AddLink / add_link = 11 from [Root] (link: usize, switch: usize, size: u64, me: u32, peer: u32) -> ();
        /// Uplink `nic`'s channel is mapped at uplink_va(nic), fresh (all
        /// zeros), with data areas of 2^data_bits, and its nicd's
        /// notification is at NETD_SLOT_UPLINK_BASE + nic.  netd reads the
        /// offer once the nicd sets ready.
        AddUplink / add_uplink = 4 from [Root] (nic: usize, data_bits: u32) -> ();
        /// netd no longer touches uplink `nic`'s channel, nor signals its
        /// nicd, once it has counted this done.  Its switch stays.
        RemoveUplink / remove_uplink = 5 from [Root] (nic: usize) -> ();
        /// `crate::TEST_INJECT` only: panic.
        TestPanic / test_panic = 0x7e57 from [Root] () -> ();
        /// `crate::TEST_INJECT` only: stop for good without failing, as a
        /// compromised netd might.
        TestHang / test_hang = 0x7e58 from [Root] () -> ();
    }
}
const _: () = assert!(call::Request::MAX_WORDS <= crate::mailbox::ARGS
    && call::Request::MAX_REPLY_WORDS <= crate::mailbox::ANSWER);

/// Endpoints and rules netd holds.
pub const MAX_STEER_ENDPOINTS: usize = 16;
pub const MAX_STEER_RULES: usize = 128;
/// Steering keeps switches and target ports in 64-bit masks (and dom0
/// names targets so, abi::CTL_STEER_SET): an endpoint is on one of the
/// first 64 switches, a rule's target one of the first 64 ports.  Root
/// refuses others; netd ignores them.
pub const MAX_STEER_SWITCHES: usize = 64;
pub const MAX_STEER_TARGETS: usize = 64;

/// What netd publishes for root (host::mailbox::PUBLISHED_OFFSET).  The
/// counters are netd's word: root only reports them.
#[repr(C)]
pub struct Published {
    /// Non-zero once netd serves.
    pub ready: core::sync::atomic::AtomicU64,
    /// Per uplink (UPLINK_*): state | generation << 8 (AddUplinks seen),
    /// the MAC of its offer (low 48 bits) | mac_mode << 48, its link state,
    /// and rx frames, tx frames, drops.  The offer is the nicd's, as netd
    /// checked it (uplink::Offer::checked): root checks the MAC again
    /// before it uses it.
    pub uplinks: [[core::sync::atomic::AtomicU64; 6]; MAX_UPLINKS],
    /// Per port: rx frames, tx frames, drops.
    pub ports: [[core::sync::atomic::AtomicU64; 3]; MAX_PORTS],
    /// Per rule: inbound frames, return frames.
    pub rules: [[core::sync::atomic::AtomicU64; 2]; MAX_STEER_RULES],
}
const _: () = assert!(core::mem::size_of::<Published>() <= crate::mailbox::PUBLISHED_PAGES * 4096);

/// Published::uplinks state: none, waiting for the offer, up (offer
/// read), refused (the offer), broken (the nicd broke the channel).
pub const UPLINK_NONE: u64 = 0;
pub const UPLINK_WAITING: u64 = 1;
pub const UPLINK_UP: u64 = 2;
pub const UPLINK_REFUSED: u64 = 3;
pub const UPLINK_BROKEN: u64 = 4;
/// Published::uplinks words.
pub const UPLINK_STATE: usize = 0;
pub const UPLINK_MAC: usize = 1;
pub const UPLINK_LINK: usize = 2;
pub const UPLINK_RX: usize = 3;
pub const UPLINK_TX: usize = 4;
pub const UPLINK_DROPS: usize = 5;

/// A set of ports, a bit each: netd's ports to serve, root's ports netd
/// has not let go of yet.  Port p is bit p % 64 of word p / 64, whatever
/// its kick group.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PortSet(pub [u64; MAX_PORTS / 64]);
const _: () = assert!(MAX_PORTS.is_multiple_of(64));

impl PortSet {
    pub const EMPTY: PortSet = PortSet([0; MAX_PORTS / 64]);

    pub const fn has(&self, p: usize) -> bool {
        p < MAX_PORTS && self.0[p / 64] & 1 << (p % 64) != 0
    }

    pub fn add(&mut self, p: usize) {
        self.0[p / 64] |= 1 << (p % 64);
    }

    pub fn remove(&mut self, p: usize) {
        if p < MAX_PORTS {
            self.0[p / 64] &= !(1 << (p % 64));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|&w| w == 0)
    }

    pub fn len(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// The lowest port in the set.
    pub fn first(&self) -> Option<usize> {
        self.iter_from(0).next()
    }

    /// The ports of the set from `start` up, then from 0 below it: the
    /// order of a pass of netd's that starts there (l4h-netd's turns.rs).
    /// Only the set's words are looked at, not every port.
    pub fn iter_from(self, start: usize) -> impl Iterator<Item = usize> {
        let start = start % MAX_PORTS;
        self.bits(start, MAX_PORTS).chain(self.bits(0, start))
    }

    fn bits(self, lo: usize, hi: usize) -> impl Iterator<Item = usize> {
        (lo / 64..hi.div_ceil(64)).flat_map(move |w| {
            // The word's ports in [lo, hi).
            let from = lo.saturating_sub(w * 64).min(64);
            let to = (hi - w * 64).min(64);
            let below = |n: usize| if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
            let mut m = self.0[w] & below(to) & !below(from);
            core::iter::from_fn(move || {
                let b = m.trailing_zeros() as usize;
                (m != 0).then(|| {
                    m &= m - 1;
                    w * 64 + b
                })
            })
        })
    }
}

impl core::ops::BitOr for PortSet {
    type Output = PortSet;
    fn bitor(mut self, o: PortSet) -> PortSet {
        self |= o;
        self
    }
}

impl core::ops::BitOrAssign for PortSet {
    fn bitor_assign(&mut self, o: PortSet) {
        for (a, b) in self.0.iter_mut().zip(o.0) {
            *a |= b;
        }
    }
}

/// The client's kick of its port: raise the port's kick word, after the
/// ring indices it published (Release, here or before).  Returns whether
/// to signal netd (badges::netd::PORT, the port's group): only if the word
/// was clear.  Raised, netd has not taken it yet, and takes it after the
/// signal that raised it: the take (Acquire, on the same word) sees all
/// this client published before either raise.
pub fn kick_port(kick: &core::sync::atomic::AtomicU32) -> bool {
    kick.swap(1, core::sync::atomic::Ordering::AcqRel) == 0
}

/// netd's take of one port's kick word: clear it, and whether it was
/// raised.  The clear reads the word (KICK_TAKE, Acquire) so that a raise
/// it takes synchronizes with it: the ring indices the client published
/// before raising are then visible to netd's service of the port.  A plain
/// store, even Release, would take the raise without that, and the service
/// could see the old head while the client, its word raised, does not
/// signal again.  `take_kicks` and netd's adding a port both use it.
pub fn take_kick(kick: &core::sync::atomic::AtomicU32) -> bool {
    kick.swap(0, KICK_TAKE) != 0
}

/// The ordering of `take_kick`'s clear (tests/net-ports.rs models it).
pub const KICK_TAKE: core::sync::atomic::Ordering = core::sync::atomic::Ordering::AcqRel;

/// netd's side, for the port groups signalled (`groups`, bit g: group g,
/// as badges::netd::PORT): clear the kick word of each port of theirs that
/// `kick` gives (the ports netd serves; None for others, whose memory it
/// must not touch) and add the ports whose word was raised to `into`.  A
/// word is cleared before the port is served, so a kick that comes while
/// netd serves it raises the word again and signals, and is not lost.
/// Bounded: a word per port of the groups, whatever the clients write;
/// bits past PORT_GROUPS are ignored.
pub fn take_kicks<'a>(groups: u64, kick: impl Fn(usize) -> Option<&'a core::sync::atomic::AtomicU32>, into: &mut PortSet) {
    let mut m = groups & ((1 << PORT_GROUPS) - 1);
    while m != 0 {
        let g = m.trailing_zeros() as usize;
        m &= m - 1;
        for p in g * PORT_GROUP..(g + 1) * PORT_GROUP {
            if kick(p).is_some_and(take_kick) {
                into.add(p);
            }
        }
    }
}

/// A single-word link snapshot. Speed 0 and duplex 0 mean unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LinkState(pub u32);

impl LinkState {
    pub const VIRTUAL: Self = Self(1);
    pub const DOWN: Self = Self(0);
    pub const fn ethernet(up: bool, speed_mbps: u32) -> Self {
        Self(up as u32 | (speed_mbps << 1) | (2 << 29))
    }
    pub const fn up(self) -> bool { self.0 & 1 != 0 }
    pub const fn speed(self) -> u32 {
        let speed = (self.0 >> 1) & 0x0fff_ffff;
        if speed == 0 { u32::MAX } else { speed }
    }
    pub const fn duplex(self) -> u8 {
        match self.0 >> 29 & 3 { 1 => 0, 2 => 1, _ => 0xff }
    }
}

const _: () = assert!(PORT_PAGES * 4096 <= 0x40_0000 - 0x1_0000);
const _: () = assert!(port_va(MAX_PORTS) <= link_va(0) && link_va(0) >= port_va(1024) && link_va(MAX_LINKS) <= crate::MMIO_VA
    && uplink_va(MAX_UPLINKS) <= crate::DMA_VA);
const _: () = assert!(
    NETD_SLOT_UPLINK_BASE as usize + MAX_UPLINKS <= NETD_SLOT_LINK_IRQ_BASE as usize
        && NETD_SLOT_LINK_IRQ_BASE as usize + MAX_LINKS <= NETD_SLOT_LINK_RING_BASE as usize
        && NETD_SLOT_LINK_RING_BASE as usize + MAX_LINKS <= NETD_SLOT_CLIENT_BASE as usize
        && NETD_SLOT_LINK_KICK_BASE as usize + MAX_LINKS <= 1 << crate::CNODE_BITS
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_prefixes() {
        assert!(ip_prefix_ok(4 | 32 << 8, 0, 0x0a00_0005));
        assert!(ip_prefix_ok(4 | 24 << 8, 0, 0x0a00_0000));
        assert!(!ip_prefix_ok(4 | 24 << 8, 0, 0x0a00_0001));
        assert!(ip_prefix_ok(4, 0, 0));
        assert!(!ip_prefix_ok(4, 0, 1));
        assert!(!ip_prefix_ok(4 | 33 << 8, 0, 0));
        assert!(!ip_prefix_ok(4 | 32 << 8, 0, 1 << 32));
        assert!(!ip_prefix_ok(4 | 32 << 8, 1, 0));
        assert!(ip_prefix_ok(6 | 128 << 8, u64::MAX, u64::MAX));
        assert!(ip_prefix_ok(6 | 64 << 8, 0x2001_0db8_0000_0001, 0));
        assert!(!ip_prefix_ok(6 | 64 << 8, 0x2001_0db8_0000_0001, 1));
        assert!(ip_prefix_ok(6, 0, 0));
        assert!(!ip_prefix_ok(6, 1 << 63, 0));
        assert!(!ip_prefix_ok(6 | 129 << 8, 0, 0));
        assert!(!ip_prefix_ok(5, 0, 0));
        assert!(!ip_prefix_ok(4 | 1 << 16, 0, 0));
    }
}
