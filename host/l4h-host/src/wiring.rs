//! The wiring: every capability by which one party can call, signal or
//! fault to another, declared once (DESIGN.md §10, "Wiring declarations").
//! Each edge is typed by its holder, target, object and protocol (E), a
//! capability's minter makes it from its edge and an object of the
//! target's (l4h_task::edge: slot, rights and badge come from here, the
//! object's type must be the edge's), a client calls an endpoint made from
//! a call edge (l4h_ipc::Endpoint<P>), and the checks
//! at the bottom hold at compile time: no two capabilities share a slot or
//! a notification bit unless declared `shared`, every call's badge is a
//! sender its protocol accepts, every signal's bit is in its receiver's
//! badge space, root calls no driver and no VMM, and exactly the
//! components callers block on have a keeper (host::has_keeper).
//!
//! Capabilities that pass resources (CNodes, frames, IRQ handlers, I/O
//! ports, TCBs) are no IPC and are not here; nor are a guest's own vCPUs'
//! (the guest ABI, abi.h).

use crate::badges;
use crate::wire::{Bits, Protocol};
use core::marker::PhantomData;
use crate::{blk, hvm, mailbox, net, nicd, trust, usb, vmmgr};
use l4h_abi as abi;

/// Who holds a capability, or is its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    Root,
    Vmmgr,
    Memd,
    Trustd,
    /// trustd's flags server (host::KIND_FLAGS).
    Flags,
    Blkd,
    Netd,
    Usbd,
    Nicd,
    Logd,
    Vmm,
    /// A guest's l4h-hvm (crate::hvm), in place of its VMM.
    Hvm,
    Guest,
    /// An IRQ handler (a device's interrupt or another partition's
    /// doorbell), which signals the notification it is bound to.
    Irq,
}

impl Party {
    /// The component kind (host::KIND_*), if the party is one.
    pub const fn kind(self) -> Option<u32> {
        Some(match self {
            Party::Vmmgr => crate::KIND_VMMGR,
            Party::Memd => crate::KIND_MEMD,
            Party::Trustd => crate::KIND_TRUSTD,
            Party::Flags => crate::KIND_FLAGS,
            Party::Blkd => crate::KIND_BLKD,
            Party::Netd => crate::KIND_NETD,
            Party::Usbd => crate::KIND_USBD,
            Party::Nicd => crate::KIND_NICD,
            Party::Logd => crate::KIND_LOGD,
            Party::Vmm => crate::KIND_VMM,
            Party::Hvm => crate::KIND_HVM,
            Party::Root | Party::Guest | Party::Irq => return None,
        })
    }
}

/// Which object of the target a capability names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// Its endpoint: a component's service endpoint, root's or vmmgr's,
    /// the flags server's, a VMM's hypercall endpoint.
    Endpoint,
    /// The notification bound to its thread.
    Notification,
    /// trustd's kick notification (trust::SLOT_KICK).
    Kick,
    /// A guest vCPU's notification (abi::BADGE_*), or an l4h-hvm vCPU
    /// thread's (badges::hvm_vcpu).
    Vcpu,
}

/// What the holder can do with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rights {
    /// Call the endpoint (write, grant reply).
    Call,
    /// Post in the target's mailbox, then signal its notification
    /// (write). The edge carries the mailbox's protocol.
    Post,
    /// Signal the notification (write).
    Signal,
    /// Bind the notification to an IRQ handler, which then signals it:
    /// write, which is all seL4 asks of a handler's notification.
    Bind,
    /// Receive the holder's main thread's faults (the TCB's fault
    /// endpoint).
    Fault,
    /// Receive its keeper thread's faults (host::has_keeper), which nothing
    /// answers.
    KeeperFault,
}

/// Where the holder has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// Slots [base, base + len) of the holder's CSpace; instance i in base
    /// + i (or base, if len is 1).
    Slots(u64, usize),
    /// A slot the minter chooses: its own, or a guest's device CNode.
    Chosen,
    /// Bound to an IRQ handler.
    Bound,
    /// The holder's TCB's fault endpoint.
    Fault,
}

/// The badge: one value, a value with a field (instance i: base |
/// field.put(i)), one bit of a range of signals (instance i: the range's
/// bit i), or one bit a group of instances shares (instance i: the
/// range's bit i / n, Group(range, n)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Badge {
    Fixed(u64),
    Field(u64, Bits),
    Bit(Bits),
    Group(Bits, usize),
}

impl Badge {
    pub const fn at(self, i: usize) -> u64 {
        match self {
            Badge::Fixed(b) => b,
            Badge::Field(base, f) => base | f.put(i as u64),
            Badge::Bit(r) => r.nth(i),
            Badge::Group(r, n) => r.nth(i / n),
        }
    }

    /// Every bit any instance can have.
    pub const fn mask(self) -> u64 {
        match self {
            Badge::Fixed(b) => b,
            Badge::Field(base, f) => base | f.mask(),
            Badge::Bit(r) | Badge::Group(r, _) => r.mask(),
        }
    }
}

/// One capability (of as many instances as `instances`).
#[derive(Clone, Copy, Debug)]
pub struct Edge {
    pub name: &'static str,
    pub holder: Party,
    pub at: At,
    pub target: Party,
    pub object: Object,
    pub rights: Rights,
    pub badge: Badge,
    /// Instances: the badge's index runs below it.
    pub instances: usize,
    /// Who mints it, root or vmmgr: no other task's mint of it goes
    /// through (l4h_task::edge::minter).  A holder that got it from
    /// another passes it on (l4h_task::edge::pass).
    pub minted_by: Party,
    /// A call's protocol (wire::Protocol::NAME; "" for no call), from E.
    pub protocol: &'static str,
    /// It shares slots or notification bits with other `shared` edges, by
    /// design (a device's kick slot holds one of several kicks; a bit two
    /// sources signal the same news on).
    pub shared: bool,
    /// A call edge whose capabilities are copies of this other edge's,
    /// passed on (its name; "" if none): only such a pair may share a
    /// badge on an endpoint.
    pub copy_of: &'static str,
    /// What it is for, in the words a failed mint reports.
    pub what: &'static str,
}

impl Edge {
    /// Slot of instance i in the holder's CSpace.
    pub const fn slot(&self, i: usize) -> u64 {
        match self.at {
            At::Slots(base, 1) => base,
            At::Slots(base, len) => {
                assert!(i < len, "edge slot out of range");
                base + i as u64
            }
            _ => panic!("the edge is not in a slot of its holder's"),
        }
    }

    /// The badge of instance i (any i, for a fixed badge: a component's
    /// whose id is its instance).
    pub const fn badge(&self, i: usize) -> u64 {
        assert!(matches!(self.badge, Badge::Fixed(_)) || i < self.instances, "edge instance out of range");
        self.badge.at(i)
    }
}

/// The parties as types, for E and the objects it mints from
/// (l4h_task::edge::Obj).
pub mod p {
    use super::Party;

    /// A party, as a type.
    pub trait IsParty: Copy {
        const PARTY: Party;
    }

    macro_rules! parties {
        ($($p:ident),*) => {$(
            #[derive(Clone, Copy, Debug)]
            pub struct $p;
            impl IsParty for $p {
                const PARTY: Party = Party::$p;
            }
        )*};
    }
    parties!(Root, Vmmgr, Memd, Trustd, Flags, Blkd, Netd, Usbd, Nicd, Logd, Vmm, Hvm, Guest, Irq);
}

/// The objects as types.
pub mod o {
    use super::Object;

    /// An object, as a type.
    pub trait IsObject: Copy {
        const OBJECT: Object;
    }

    macro_rules! objects {
        ($($o:ident),*) => {$(
            #[derive(Clone, Copy, Debug)]
            pub struct $o;
            impl IsObject for $o {
                const OBJECT: Object = Object::$o;
            }
        )*};
    }
    objects!(Endpoint, Notification, Kick, Vcpu);
}

/// An edge with its holder H, its target T's object O and, for a call,
/// its protocol P as types, which E::new checks against the edge at
/// compile time: what is minted from it must be T's O
/// (l4h_task::edge::Obj<T, O>), and an endpoint called through it serves P
/// (l4h_ipc::Endpoint<P>).
pub struct E<H, T, O, P = ()>(Edge, PhantomData<(H, T, O, P)>);

impl<H, T, O, P> E<H, T, O, P> {
    /// The checked declaration, which cannot be replaced without going
    /// through `new` and checking its holder, target, object and protocol.
    pub const fn edge(&self) -> &Edge {
        &self.0
    }
}

impl<H, T, O, P> Clone for E<H, T, O, P> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<H, T, O, P> Copy for E<H, T, O, P> {}

impl<H, T, O, P> core::ops::Deref for E<H, T, O, P> {
    type Target = Edge;
    fn deref(&self) -> &Edge {
        &self.0
    }
}

impl<H: p::IsParty, T: p::IsParty, O: o::IsObject, P: Protocol> E<H, T, O, P> {
    pub const fn new(e: Edge) -> Self {
        assert!(
            e.holder as u8 == H::PARTY as u8 && e.target as u8 == T::PARTY as u8 && e.object as u8 == O::OBJECT as u8,
            "an edge's type names another holder, target or object"
        );
        let served = match e.rights {
            Rights::Call => served(e.target, e.object),
            Rights::Post => {
                assert!(matches!(e.holder, Party::Root) && matches!(e.object, Object::Notification), "a mailbox post is root's notification");
                served(e.target, e.object)
            }
            _ => "",
        };
        assert!(same_str(P::NAME, served), "an edge's protocol is not its target's");
        E(Edge { protocol: P::NAME, ..e }, PhantomData)
    }
}

/// The protocol the target's object serves.
const fn served(target: Party, object: Object) -> &'static str {
    match (target, object) {
        (Memd, Endpoint) => <crate::memd::call::Proto as Protocol>::NAME,
        (Root, Endpoint) => <crate::root::call::Proto as Protocol>::NAME,
        (Vmmgr, Endpoint) => <vmmgr::call::Proto as Protocol>::NAME,
        (Flags, Endpoint) => <trust::call::Proto as Protocol>::NAME,
        (Vmm, Endpoint) => <crate::hypercall::call::Proto as Protocol>::NAME,
        (Hvm, Endpoint) => <hvm::call::Proto as Protocol>::NAME,
        (Blkd, Notification) => <blk::call::Proto as Protocol>::NAME,
        (Netd, Notification) => <net::call::Proto as Protocol>::NAME,
        (Usbd, Notification) => <usb::call::Proto as Protocol>::NAME,
        (Nicd, Notification) => <nicd::call::Proto as Protocol>::NAME,
        (Vmmgr, Notification) => <vmmgr::call::Proto as Protocol>::NAME,
        _ => "none",
    }
}

const fn same_str(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn edge(name: &'static str, holder: Party, at: At, target: Party, object: Object, rights: Rights, badge: Badge,
    instances: usize, minted_by: Party, what: &'static str) -> Edge {
    Edge { name, holder, at, target, object, rights, badge, instances, minted_by, protocol: "", shared: false, copy_of: "", what }
}

/// `e`, whose capabilities are copies of edge `of`'s.
const fn copy(e: Edge, of: &'static str) -> Edge {
    Edge { copy_of: of, ..e }
}

const fn shared(e: Edge) -> Edge {
    Edge { shared: true, ..e }
}

use At::{Bound, Chosen, Fault as AtFault, Slots};
use Badge::{Bit, Field, Fixed, Group};
use Object::{Endpoint, Kick, Notification, Vcpu};
use Party::*;
use Rights::{Bind, Call, Fault, KeeperFault, Post, Signal};

const MAX_GUESTS: usize = crate::memd::MAX_GUESTS;
const COMPONENT_FAULT: u64 = badges::parent::COMPONENT | badges::parent::FAULT;
const fn id_fixed(id: u32) -> Badge {
    Fixed(COMPONENT_FAULT | id as u64)
}

// ---- Calls.
pub const ROOT_MEMD: E<p::Root, p::Memd, o::Endpoint, crate::memd::call::Proto> = E::new(edge("ROOT_MEMD", Root, Chosen, Memd, Endpoint, Call,
    Fixed(crate::memd::Sender::Root.badge()), 1, Root, "root's own memory (memd::call)"));
pub const VMMGR_MEMD: E<p::Vmmgr, p::Memd, o::Endpoint, crate::memd::call::Proto> = E::new(edge("VMMGR_MEMD", Vmmgr, Slots(vmmgr::SLOT_MEMD_EP, 1), Memd, Endpoint, Call,
    Fixed(crate::memd::Sender::Vmmgr.badge()), 1, Root, "vmmgr's memory and guests' RAM"));
pub const VMMGR_VMM_MEMD: E<p::Vmmgr, p::Memd, o::Endpoint, crate::memd::call::Proto> = E::new(edge("VMMGR_VMM_MEMD", Vmmgr, Slots(vmmgr::SLOT_VMM_MEMD_EP, MAX_GUESTS), Memd, Endpoint, Call,
    Field(badges::memd::VMM, badges::memd::GUEST), MAX_GUESTS, Root,
    "guest g's VMM's, which vmmgr cannot mint and copies to it (VMM_MEMD)"));
pub const VMM_MEMD: E<p::Vmm, p::Memd, o::Endpoint, crate::memd::call::Proto> = E::new(copy(edge("VMM_MEMD", Vmm, Slots(crate::VMM_SLOT_MEMD_EP, 1), Memd, Endpoint, Call,
    Field(badges::memd::VMM, badges::memd::GUEST), MAX_GUESTS, Root, "a VMM's memory hotplug (VMMGR_VMM_MEMD's copy)"), "VMMGR_VMM_MEMD"));
pub const TRUSTD_ROOT: E<p::Trustd, p::Root, o::Endpoint, crate::root::call::Proto> = E::new(edge("TRUSTD_ROOT", Trustd, Slots(crate::SLOT_ROOT_EP, 1), Root, Endpoint, Call,
    Fixed(crate::root::Sender::Trustd.badge()), 1, Root, "trustd's calls to root (root::call)"));
pub const VMMGR_ROOT: E<p::Vmmgr, p::Root, o::Endpoint, crate::root::call::Proto> = E::new(edge("VMMGR_ROOT", Vmmgr, Slots(crate::SLOT_ROOT_EP, 1), Root, Endpoint, Call,
    Fixed(crate::root::Sender::Vmmgr.badge()), 1, Root, "vmmgr's calls to root (root::call)"));
pub const VMM_VMMGR: E<p::Vmm, p::Vmmgr, o::Endpoint, vmmgr::call::Proto> = E::new(edge("VMM_VMMGR", Vmm, Slots(crate::SLOT_ROOT_EP, 1), Vmmgr, Endpoint, Call,
    Field(badges::vmmgr::COMPONENT, badges::vmmgr::ID), MAX_GUESTS, Vmmgr, "a VMM's calls to vmmgr (vmmgr::call)"));
pub const ROOT_FLAGS: E<p::Root, p::Flags, o::Endpoint, trust::call::Proto> = E::new(edge("ROOT_FLAGS", Root, Chosen, Flags, Endpoint, Call,
    Fixed(trust::Sender::Root.badge()), 1, Root, "the flags server's start-up handshake (trust::call)"));
pub const VMMGR_FLAGS: E<p::Vmmgr, p::Flags, o::Endpoint, trust::call::Proto> = E::new(edge("VMMGR_FLAGS", Vmmgr, Slots(vmmgr::SLOT_FLAGS_EP, 1), Flags, Endpoint, Call,
    Fixed(trust::Sender::Vmmgr.badge()), 1, Root, "the host actor's flags, for the console"));
pub const TRUSTD_FLAGS: E<p::Trustd, p::Flags, o::Endpoint, trust::call::Proto> = E::new(edge("TRUSTD_FLAGS", Trustd, Slots(trust::SLOT_FLAGS_CALL, 1), Flags, Endpoint, Call,
    Fixed(trust::Sender::Trustd.badge()), 1, Root, "trustd's main thread's flags for guests"));
pub const GUEST_VMM: E<p::Guest, p::Vmm, o::Endpoint, crate::hypercall::call::Proto> = E::new(edge("GUEST_VMM", Guest, Slots(abi::SLOT_HYP_EP as u64, 1), Vmm, Endpoint, Call,
    Fixed(crate::hypercall::Sender::Guest.badge()), 1, Vmmgr, "the guest's hypercalls (hypercall::call)"));
/// A guest has an l4h-vmm or an l4h-hvm, never both: vmmgr knows which,
/// and both call it as the guest's VMM, with its id.
pub const HVM_VMMGR: E<p::Hvm, p::Vmmgr, o::Endpoint, vmmgr::call::Proto> = E::new(copy(edge("HVM_VMMGR", Hvm, Slots(crate::SLOT_ROOT_EP, 1), Vmmgr, Endpoint, Call,
    Field(badges::vmmgr::COMPONENT, badges::vmmgr::ID), MAX_GUESTS, Vmmgr, "an l4h-hvm's calls to vmmgr, as its guest's VMM (vmmgr::call)"), "VMM_VMMGR"));
pub const HVM_CALL: E<p::Hvm, p::Hvm, o::Endpoint, hvm::call::Proto> = E::new(edge("HVM_CALL", Hvm, Slots(hvm::SLOT_SELF_CALL, 1), Hvm, Endpoint, Call,
    Fixed(hvm::Sender::Vcpu.badge()), 1, Vmmgr, "an l4h-hvm's vCPU threads' calls to its I/O thread (hvm::call)"));

// ---- Faults.
pub const TRUSTD_FAULT: E<p::Trustd, p::Root, o::Endpoint> = E::new(edge("TRUSTD_FAULT", Trustd, AtFault, Root, Endpoint, Fault,
    id_fixed(crate::root::TRUSTD_ID), 1, Root, "trustd's main thread's faults"));
pub const BLKD_FAULT: E<p::Blkd, p::Root, o::Endpoint> = E::new(edge("BLKD_FAULT", Blkd, AtFault, Root, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "a blkd's faults: root quarantines it"));
pub const NETD_FAULT: E<p::Netd, p::Root, o::Endpoint> = E::new(edge("NETD_FAULT", Netd, AtFault, Root, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "netd's faults: root suspends it"));
pub const USBD_FAULT: E<p::Usbd, p::Root, o::Endpoint> = E::new(edge("USBD_FAULT", Usbd, AtFault, Root, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "a usbd's faults: root quarantines it"));
pub const NICD_FAULT: E<p::Nicd, p::Root, o::Endpoint> = E::new(edge("NICD_FAULT", Nicd, AtFault, Root, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "a nicd's faults: root stops it and may restart it"));
pub const LOGD_FAULT: E<p::Logd, p::Root, o::Endpoint> = E::new(edge("LOGD_FAULT", Logd, AtFault, Root, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "logd's faults"));
pub const VMM_FAULT: E<p::Vmm, p::Vmmgr, o::Endpoint> = E::new(edge("VMM_FAULT", Vmm, AtFault, Vmmgr, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), MAX_GUESTS, Vmmgr, "a VMM's faults"));
pub const HVM_FAULT: E<p::Hvm, p::Vmmgr, o::Endpoint> = E::new(edge("HVM_FAULT", Hvm, AtFault, Vmmgr, Endpoint, Fault,
    Field(COMPONENT_FAULT, badges::parent::ID), MAX_GUESTS, Vmmgr, "an l4h-hvm's faults, its vCPU threads' too: the guest stops"));
pub const MEMD_KEEPER_FAULT: E<p::Memd, p::Root, o::Endpoint> = E::new(edge("MEMD_KEEPER_FAULT", Memd, AtFault, Root, Endpoint, KeeperFault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "memd's keeper's faults"));
pub const VMMGR_KEEPER_FAULT: E<p::Vmmgr, p::Root, o::Endpoint> = E::new(edge("VMMGR_KEEPER_FAULT", Vmmgr, AtFault, Root, Endpoint, KeeperFault,
    Field(COMPONENT_FAULT, badges::parent::ID), 1 << 16, Root, "vmmgr's keeper's faults"));
pub const FLAGS_KEEPER_FAULT: E<p::Flags, p::Root, o::Endpoint> = E::new(edge("FLAGS_KEEPER_FAULT", Flags, AtFault, Root, Endpoint, KeeperFault,
    id_fixed(crate::root::FLAGS_ID), 1, Root, "the flags server's keeper's faults"));
/// Guest g's vCPU v: ID and VCPU are adjacent, one field.
const GUEST_VCPU: Bits = Bits::new(badges::vmmgr::ID.lo, badges::vmmgr::VCPU.hi);
pub const GUEST_FAULT: E<p::Guest, p::Vmmgr, o::Endpoint> = E::new(edge("GUEST_FAULT", Guest, AtFault, Vmmgr, Endpoint, Fault,
    Field(badges::vmmgr::FAULT, GUEST_VCPU), abi::MAX_VCPUS << badges::vmmgr::ID.width(), Vmmgr,
    "guest g's vCPU v's kernel's faults (instance guest_fault(g, v))"));

/// GUEST_FAULT's instance for guest g's vCPU v.
pub const fn guest_fault(g: usize, v: usize) -> usize {
    assert!(g < MAX_GUESTS && v < abi::MAX_VCPUS);
    v << badges::vmmgr::ID.width() | g
}
const _: () = assert!(badges::vmmgr::ID.hi == badges::vmmgr::VCPU.lo);

// ---- Mailboxes (crate::mailbox).
pub const ROOT_BLKD_CALL: E<p::Root, p::Blkd, o::Notification, blk::call::Proto> = E::new(edge("ROOT_BLKD_CALL", Root, Chosen, Blkd, Notification, Post,
    Fixed(badges::driver::CALL), 1, Root, "root posted in blkd's mailbox (blk::call)"));
pub const ROOT_NETD_CALL: E<p::Root, p::Netd, o::Notification, net::call::Proto> = E::new(edge("ROOT_NETD_CALL", Root, Chosen, Netd, Notification, Post,
    Fixed(badges::driver::CALL), 1, Root, "root posted in netd's mailbox (net::call)"));
pub const ROOT_USBD_CALL: E<p::Root, p::Usbd, o::Notification, usb::call::Proto> = E::new(edge("ROOT_USBD_CALL", Root, Chosen, Usbd, Notification, Post,
    Fixed(badges::driver::CALL), 1, Root, "root posted in usbd's mailbox (usb::call)"));
pub const ROOT_NICD_CALL: E<p::Root, p::Nicd, o::Notification, nicd::call::Proto> = E::new(edge("ROOT_NICD_CALL", Root, Chosen, Nicd, Notification, Post,
    Fixed(badges::driver::CALL), 1, Root, "root posted in a nicd's mailbox, or answered its configuration request (nicd::call)"));
pub const ROOT_VMMGR_CALL: E<p::Root, p::Vmmgr, o::Notification, vmmgr::call::Proto> = E::new(edge("ROOT_VMMGR_CALL", Root, Chosen, Vmmgr, Notification, Post,
    Fixed(badges::vmmgr::MAILBOX), 1, Root, "root posted notices in vmmgr's mailbox (vmmgr::call)"));
pub const BLKD_DONE: E<p::Blkd, p::Root, o::Notification> = E::new(shared(edge("BLKD_DONE", Blkd, Slots(mailbox::SLOT_MAILBOX_DONE, 1), Root, Notification, Signal,
    Fixed(badges::root::MAILBOX), 1, Root, "blkd answered in its mailbox (root polls every mailbox on the bit)")));
pub const NETD_DONE: E<p::Netd, p::Root, o::Notification> = E::new(shared(edge("NETD_DONE", Netd, Slots(mailbox::SLOT_MAILBOX_DONE, 1), Root, Notification, Signal,
    Fixed(badges::root::MAILBOX), 1, Root, "netd answered in its mailbox")));
pub const USBD_DONE: E<p::Usbd, p::Root, o::Notification> = E::new(shared(edge("USBD_DONE", Usbd, Slots(mailbox::SLOT_MAILBOX_DONE, 1), Root, Notification, Signal,
    Fixed(badges::root::MAILBOX), 1, Root, "usbd answered in its mailbox")));
pub const NICD_DONE: E<p::Nicd, p::Root, o::Notification> = E::new(shared(edge("NICD_DONE", Nicd, Slots(mailbox::SLOT_MAILBOX_DONE, 1), Root, Notification, Signal,
    Fixed(badges::root::MAILBOX), 1, Root, "a nicd answered in its mailbox, or made a configuration request")));
pub const VMMGR_DONE: E<p::Vmmgr, p::Root, o::Notification> = E::new(shared(edge("VMMGR_DONE", Vmmgr, Slots(mailbox::SLOT_MAILBOX_DONE, 1), Root, Notification, Signal,
    Fixed(badges::root::MAILBOX), 1, Root, "vmmgr took root's notices")));

// ---- Device data paths: a VMM's kicks to its backends, and theirs back.
const VMM_KICKS: At = Slots(crate::VMM_KICK_SLOT_BASE, crate::MAX_GUEST_DEVICES);
pub const VMM_BLKD_KICK: E<p::Vmm, p::Blkd, o::Notification> = E::new(shared(edge("VMM_BLKD_KICK", Vmm, VMM_KICKS, Blkd, Notification, Signal,
    Fixed(badges::blkd::KICK), 1, Root, "a disk channel has requests (in its device's kick slot)")));
pub const VMM_NETD_KICK: E<p::Vmm, p::Netd, o::Notification> = E::new(shared(edge("VMM_NETD_KICK", Vmm, VMM_KICKS, Netd, Notification, Signal,
    Group(badges::netd::PORT, net::PORT_GROUP), net::MAX_PORTS, Root, "port p has frames to send or freed room, in its kick word (in its device's kick slot)")));
pub const HVM_BLKD_KICK: E<p::Hvm, p::Blkd, o::Notification> = E::new(shared(edge("HVM_BLKD_KICK", Hvm, VMM_KICKS, Blkd, Notification, Signal,
    Fixed(badges::blkd::KICK), 1, Root, "a disk channel has requests (in its device's kick slot; root mints it for the guest's VMM)")));
pub const HVM_NETD_KICK: E<p::Hvm, p::Netd, o::Notification> = E::new(shared(edge("HVM_NETD_KICK", Hvm, VMM_KICKS, Netd, Notification, Signal,
    Group(badges::netd::PORT, net::PORT_GROUP), net::MAX_PORTS, Root, "port p has frames to send or freed room, in its kick word (in its device's kick slot)")));
pub const GUEST_USBD_KICK: E<p::Guest, p::Usbd, o::Notification> = E::new(shared(edge("GUEST_USBD_KICK", Guest, Chosen, Usbd, Notification, Signal,
    Fixed(badges::usbd::KICK), 1, Root, "the guest's USB queues have requests (in its device CNode, passed on by vmmgr)")));
pub const BLKD_VMM_DONE: E<p::Blkd, p::Vmm, o::Notification> = E::new(shared(edge("BLKD_VMM_DONE", Blkd, Slots(blk::BLKD_SLOT_CLIENT_DONE, blk::MAX_CLIENTS), Vmm,
    Notification, Signal, Fixed(badges::vmm::DONE), 1, Root, "client i's channel has completions")));
pub const NETD_VMM_DONE: E<p::Netd, p::Vmm, o::Notification> = E::new(shared(edge("NETD_VMM_DONE", Netd, Slots(net::NETD_SLOT_CLIENT_BASE, net::MAX_PORTS), Vmm,
    Notification, Signal, Fixed(badges::vmm::DONE), 1, Root, "port p has frames or room")));
pub const USBD_VMM: E<p::Usbd, p::Vmm, o::Notification> = E::new(edge("USBD_VMM", Usbd, Slots(usb::USBD_SLOT_CLIENT_IRQ, usb::AREAS), Vmm, Notification, Signal,
    Bit(badges::vmm::USB), usb::MAX_GUEST_USB, Root, "the guest's USB controller n has completions"));

// ---- Uplink channels (crate::uplink).
pub const NETD_NICD: E<p::Netd, p::Nicd, o::Notification> = E::new(edge("NETD_NICD", Netd, Slots(net::NETD_SLOT_UPLINK_BASE, net::MAX_UPLINKS), Nicd,
    Notification, Signal, Fixed(badges::nicd::NETD), 1, Root, "uplink n's channel has frames to send or room"));
pub const NICD_NETD: E<p::Nicd, p::Netd, o::Notification> = E::new(edge("NICD_NETD", Nicd, Slots(nicd::NICD_SLOT_NETD, 1), Netd,
    Notification, Signal, Fixed(badges::netd::UPLINK), 1, Root, "its channel has received frames or room"));

// ---- Interrupts and doorbells.
pub const IRQ_BLKD: E<p::Irq, p::Blkd, o::Notification> = E::new(edge("IRQ_BLKD", Irq, Bound, Blkd, Notification, Bind,
    Fixed(badges::blkd::IRQ), 1, Root, "its controller's interrupt"));
pub const IRQ_NICD: E<p::Irq, p::Nicd, o::Notification> = E::new(edge("IRQ_NICD", Irq, Bound, Nicd, Notification, Bind,
    Fixed(badges::nicd::IRQ), 1, Root, "its device's interrupt"));
pub const ROOT_NICD_TIMER: E<p::Root, p::Nicd, o::Notification> = E::new(edge("ROOT_NICD_TIMER", Root, Chosen, Nicd, Notification, Signal,
    Fixed(badges::nicd::TIMER), 1, Root, "root's tick, for a driver that asked for a timer"));
pub const IRQ_USBD: E<p::Irq, p::Usbd, o::Notification> = E::new(edge("IRQ_USBD", Irq, Bound, Usbd, Notification, Bind,
    Fixed(badges::usbd::IRQ), 1, Root, "its xHCI's interrupt"));
pub const IRQ_MONITOR: E<p::Irq, p::Root, o::Notification> = E::new(edge("IRQ_MONITOR", Irq, Bound, Root, Notification, Bind,
    Fixed(badges::root::MONITOR), 1, Root, "the serial monitor's input"));
pub const DOORBELL_ROOT: E<p::Irq, p::Root, o::Notification> = E::new(edge("DOORBELL_ROOT", Irq, Bound, Root, Notification, Bind,
    Fixed(badges::root::CHANNEL), 1, Root, "another partition rang (its control channel)"));
pub const DOORBELL_NETD: E<p::Irq, p::Netd, o::Notification> = E::new(shared(edge("DOORBELL_NETD", Irq, Bound, Netd, Notification, Bind,
    Bit(badges::netd::LINK), net::MAX_LINKS, Root, "link l's peer rang")));
pub const NETD_LINK_SELF: E<p::Netd, p::Netd, o::Notification> = E::new(shared(edge("NETD_LINK_SELF", Netd, Slots(net::NETD_SLOT_LINK_KICK_BASE, net::MAX_LINKS), Netd,
    Notification, Signal, Bit(badges::netd::LINK), net::MAX_LINKS, Root, "netd's reminder to read link l again (as its doorbell)")));
pub const NETD_LINK_RING: E<p::Netd, p::Root, o::Notification> = E::new(edge("NETD_LINK_RING", Netd, Slots(net::NETD_SLOT_LINK_RING_BASE, net::MAX_LINKS), Root,
    Notification, Signal, Bit(badges::root::LINK), net::MAX_LINKS, Root, "ring link l's peer's doorbell (only root holds IRQControl)"));

// ---- Attestation.
pub const GUEST_TRUSTD: E<p::Guest, p::Trustd, o::Kick> = E::new(shared(edge("GUEST_TRUSTD", Guest, Chosen, Trustd, Kick, Signal,
    Bit(badges::trustd_kick::GUEST), trust::KICK_BITS, Root, "guest g made a request in its attestation page (instance trust::kick_bit(g))")));
pub const HVM_TRUSTD: E<p::Hvm, p::Trustd, o::Kick> = E::new(shared(copy(edge("HVM_TRUSTD", Hvm, Slots(hvm::SLOT_TRUSTD_KICK, 1), Trustd, Kick, Signal,
    Bit(badges::trustd_kick::GUEST), trust::KICK_BITS, Root, "HVM guest g's attestation port took a request (GUEST_TRUSTD's copy, which vmmgr passes on)"), "GUEST_TRUSTD")));
pub const ROOT_TRUSTD_RELAY: E<p::Root, p::Trustd, o::Kick> = E::new(shared(edge("ROOT_TRUSTD_RELAY", Root, Chosen, Trustd, Kick, Signal,
    Fixed(trust::RELAY_BADGE), 1, Root, "another partition's trustd answered or asked, or root's timer while trustd waits (trust::Status::wake; guests 63's and 127's bit too)")));

// ---- vmmgr, the VMMs and the guests.
pub const GUEST_CTL: E<p::Guest, p::Vmmgr, o::Notification> = E::new(edge("GUEST_CTL", Guest, Chosen, Vmmgr, Notification, Signal,
    Fixed(badges::vmmgr::CTL_KICK), 1, Vmmgr, "dom0 made a control request (its control device's kick)"));
pub const GUEST_VMM_KICK: E<p::Guest, p::Vmm, o::Notification> = E::new(edge("GUEST_VMM_KICK", Guest, Chosen, Vmm, Notification, Signal,
    Fixed(badges::vmm::KICK), 1, Vmmgr, "a guest device was kicked (its device CNode)"));
pub const GUEST_VMM_MEM: E<p::Guest, p::Vmm, o::Notification> = E::new(edge("GUEST_VMM_MEM", Guest, Chosen, Vmm, Notification, Signal,
    Fixed(badges::vmm::MEM_REQ), 1, Vmmgr, "a hotplug request in the memory device page"));
pub const GUEST_VMM_CONSOLE: E<p::Guest, p::Vmm, o::Notification> = E::new(edge("GUEST_VMM_CONSOLE", Guest, Slots(abi::SLOT_CONSOLE_KICK as u64, 1), Vmm,
    Notification, Signal, Fixed(badges::vmm::CONSOLE), 1, Vmmgr, "the guest wrote to its console ring"));
pub const VMMGR_VMM: E<p::Vmmgr, p::Vmm, o::Notification> = E::new(edge("VMMGR_VMM", Vmmgr, Chosen, Vmm, Notification, Signal,
    Fixed(badges::vmm::MEM), 1, Vmmgr, "the guest's hotplug target changed"));
pub const VMMGR_HVM: E<p::Vmmgr, p::Hvm, o::Notification> = E::new(edge("VMMGR_HVM", Vmmgr, Chosen, Hvm, Notification, Signal,
    Fixed(badges::hvm::CTL), 1, Vmmgr, "console input or a power request for the guest (its console page)"));
pub const VMMGR_HVM_ATTEST: E<p::Vmmgr, p::Hvm, o::Notification> = E::new(edge("VMMGR_HVM_ATTEST", Vmmgr, Chosen, Hvm, Notification, Signal,
    Fixed(badges::hvm::ATTEST), 1, Vmmgr, "trustd answered the guest's attestation request (root's notice)"));
pub const HVM_KICK: E<p::Hvm, p::Hvm, o::Notification> = E::new(edge("HVM_KICK", Hvm, Slots(hvm::SLOT_SELF_KICK, 1), Hvm, Notification, Signal,
    Fixed(badges::hvm::KICK), 1, Vmmgr, "a vCPU thread wrote a virtio queue notification"));
pub const HVM_CONSOLE: E<p::Hvm, p::Hvm, o::Notification> = E::new(edge("HVM_CONSOLE", Hvm, Slots(hvm::SLOT_SELF_CONSOLE, 1), Hvm, Notification, Signal,
    Fixed(badges::hvm::CONSOLE), 1, Vmmgr, "a vCPU thread wrote console output"));
pub const HVM_VCPU: E<p::Hvm, p::Hvm, o::Vcpu> = E::new(edge("HVM_VCPU", Hvm, Slots(crate::VCPU_NTFN_SLOT_BASE, hvm::MAX_VCPUS), Hvm, Vcpu, Signal,
    Fixed(badges::hvm_vcpu::EVENT), 1, Vmmgr, "raise interrupts, IPIs, INIT and SIPI on vCPU v"));
pub const VMM_VCPU: E<p::Vmm, p::Guest, o::Vcpu> = E::new(shared(edge("VMM_VCPU", Vmm, Slots(crate::VCPU_NTFN_SLOT_BASE, abi::MAX_VCPUS), Guest, Vcpu, Signal,
    Fixed(abi::BADGE_EVENT), 1, Vmmgr, "raise device events on vCPU v")));
pub const GUEST_IPI: E<p::Guest, p::Guest, o::Vcpu> = E::new(edge("GUEST_IPI", Guest, Chosen, Guest, Vcpu, Signal,
    Fixed(abi::BADGE_IPI), 1, Vmmgr, "a guest's IPIs to its own vCPUs (abi::VCPU_IPI of each)"));
pub const VMMGR_VCPU: E<p::Vmmgr, p::Guest, o::Vcpu> = E::new(shared(edge("VMMGR_VCPU", Vmmgr, Chosen, Guest, Vcpu, Signal,
    Fixed(abi::BADGE_EVENT), 1, Vmmgr, "raise events vmmgr serves (attestation, control) on vCPU 0")));

/// Every edge.
pub const EDGES: &[Edge] = &[
    ROOT_MEMD.0, VMMGR_MEMD.0, VMMGR_VMM_MEMD.0, VMM_MEMD.0, TRUSTD_ROOT.0, VMMGR_ROOT.0, VMM_VMMGR.0, ROOT_FLAGS.0, VMMGR_FLAGS.0,
    TRUSTD_FLAGS.0, GUEST_VMM.0,
    TRUSTD_FAULT.0, BLKD_FAULT.0, NETD_FAULT.0, USBD_FAULT.0, NICD_FAULT.0, LOGD_FAULT.0, VMM_FAULT.0, MEMD_KEEPER_FAULT.0,
    VMMGR_KEEPER_FAULT.0, FLAGS_KEEPER_FAULT.0, GUEST_FAULT.0,
    ROOT_BLKD_CALL.0, ROOT_NETD_CALL.0, ROOT_USBD_CALL.0, ROOT_NICD_CALL.0, ROOT_VMMGR_CALL.0, BLKD_DONE.0, NETD_DONE.0, USBD_DONE.0,
    NICD_DONE.0, VMMGR_DONE.0, NETD_NICD.0, NICD_NETD.0,
    VMM_BLKD_KICK.0, VMM_NETD_KICK.0, GUEST_USBD_KICK.0, BLKD_VMM_DONE.0, NETD_VMM_DONE.0, USBD_VMM.0,
    IRQ_BLKD.0, IRQ_NICD.0, ROOT_NICD_TIMER.0, IRQ_USBD.0, IRQ_MONITOR.0, DOORBELL_ROOT.0, DOORBELL_NETD.0, NETD_LINK_SELF.0, NETD_LINK_RING.0,
    GUEST_TRUSTD.0, HVM_TRUSTD.0, ROOT_TRUSTD_RELAY.0,
    GUEST_CTL.0, GUEST_VMM_KICK.0, GUEST_VMM_MEM.0, GUEST_VMM_CONSOLE.0, VMMGR_VMM.0, VMM_VCPU.0, GUEST_IPI.0, VMMGR_VCPU.0,
    HVM_VMMGR.0, HVM_CALL.0, HVM_FAULT.0, HVM_BLKD_KICK.0, HVM_NETD_KICK.0, VMMGR_HVM.0, VMMGR_HVM_ATTEST.0, HVM_KICK.0, HVM_CONSOLE.0, HVM_VCPU.0,
];

/// A slot where a component keeps an IPC object of its own, which no
/// edge gives it: with the edges it holds, all it may have in its CSpace
/// that calls or signals (l4h_task's audit of each component, in debug
/// builds).
#[derive(Clone, Copy, Debug)]
pub struct Own {
    /// host::KIND_*, or every kind.
    pub kind: Option<u32>,
    /// Slots [slot, slot + len).
    pub slot: u64,
    pub len: usize,
    pub object: Object,
    pub what: &'static str,
}

pub const OWN: &[Own] = &[
    Own { kind: None, slot: crate::SLOT_NTFN, len: 1, object: Notification, what: "its notification" },
    Own { kind: None, slot: crate::SLOT_SERVICE_EP, len: 1, object: Endpoint, what: "its endpoint" },
    Own { kind: None, slot: crate::SLOT_FAULT_EP, len: 1, object: Endpoint, what: "its keeper's: the main thread's faults" },
    Own { kind: Some(crate::KIND_TRUSTD), slot: trust::SLOT_KICK, len: 1, object: Kick, what: "its kick notification" },
    Own { kind: Some(crate::KIND_HVM), slot: hvm::SLOT_VCPU_WAIT, len: hvm::MAX_VCPUS, object: Vcpu,
        what: "its vCPU threads' bound notifications, which they wait on" },
];

/// What a component of `kind` may have in slot `slot` that calls or
/// signals: the object of the edge it holds there, or of its own.
pub fn expected(kind: u32, slot: u64) -> Option<Object> {
    let held = EDGES.iter().find(|e| {
        e.holder.kind() == Some(kind)
            && matches!(e.at, At::Slots(base, len) if slot >= base && slot < base + len as u64)
    });
    held.map(|e| e.object).or_else(|| {
        OWN.iter().find(|o| slot >= o.slot && slot < o.slot + o.len as u64 && o.kind.is_none_or(|k| k == kind)).map(|o| o.object)
    })
}

/// seL4's cap tags (seL4_DebugCapIdentify), the same on every
/// architecture, of the capabilities that call and signal.
pub const CAP_ENDPOINT: u32 = 4;
pub const CAP_NOTIFICATION: u32 = 6;

/// The tag of a capability to `object`.
pub const fn cap_tag(object: Object) -> u32 {
    match object {
        Endpoint => CAP_ENDPOINT,
        Notification | Kick | Vcpu => CAP_NOTIFICATION,
    }
}

/// seL4's tags of a CNode and of a TCB, the same on every architecture,
/// and of x86-64's VCPU and EPT PML4 (structures.bf of x86-64's mode).
pub const CAP_NULL: u32 = 0;
pub const CAP_CNODE: u32 = 10;
pub const CAP_THREAD: u32 = 12;
pub const CAP_X86_VCPU: u32 = 21;
pub const CAP_X86_EPT_PML4: u32 = 29;

/// What an HVM monitor's capability that is no edge is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    CNode,
    Thread,
    Vcpu,
    EptPml4,
}

/// The capabilities vmmgr gives an l4h-hvm besides its edges and the
/// standard slots: (first slot, count, what, for what).  Anything else
/// there that does not call or signal is refused by `audit`.
pub const HVM_HELD: [(u64, usize, Held, &str); 6] = [
    (hvm::SLOT_EPT, 1, Held::EptPml4, "the guest's EPT root"),
    (hvm::SLOT_BLOCKS, 1, Held::CNode, "the CNode of its RAM blocks' Untypeds"),
    (hvm::SLOT_KEEP_EPT, 1, Held::CNode, "the CNode of its RAM blocks' EPT frames"),
    (hvm::SLOT_KEEP_HVM, 1, Held::CNode, "the CNode of its RAM blocks' own mappings"),
    (hvm::SLOT_VCPU_TCB, hvm::MAX_VCPUS, Held::Thread, "its vCPU threads"),
    (hvm::SLOT_VCPU_OBJ, hvm::MAX_VCPUS, Held::Vcpu, "its VCPUs"),
];

/// The HVM_HELD entry slot `slot` is in.
const fn hvm_held(slot: u64) -> Option<Held> {
    let mut i = 0;
    while i < HVM_HELD.len() {
        let (first, n, held, _) = HVM_HELD[i];
        if slot >= first && slot < first + n as u64 {
            return Some(held);
        }
        i += 1;
    }
    None
}

/// HVM_HELD's slots are the monitor's own: past the standard slots, in its
/// CNode, apart from one another and from every slot an edge or its own
/// objects (OWN) have in a monitor.
const fn hvm_held_check() -> Result<(), &'static str> {
    let mut i = 0;
    while i < HVM_HELD.len() {
        let (first, n, _, what) = HVM_HELD[i];
        if first < crate::SLOT_FIRST_FREE || first + n as u64 > 1 << crate::CNODE_BITS {
            return Err(what);
        }
        let mut j = 0;
        while j < HVM_HELD.len() {
            let (f2, n2, _, _) = HVM_HELD[j];
            if i != j && first < f2 + n2 as u64 && f2 < first + n as u64 {
                return Err(what);
            }
            j += 1;
        }
        let mut k = 0;
        while k < EDGES.len() {
            let e = &EDGES[k];
            let mine = match e.holder.kind() {
                Some(h) => h == crate::KIND_HVM,
                None => false,
            };
            if mine && matches!(e.at, At::Slots(base, len) if first < base + len as u64 && base < first + n as u64) {
                return Err(e.name);
            }
            k += 1;
        }
        let mut o = 0;
        while o < OWN.len() {
            let w = &OWN[o];
            let mine = match w.kind {
                None => true,
                Some(k) => k == crate::KIND_HVM,
            };
            if mine && first < w.slot + w.len as u64 && w.slot < first + n as u64 {
                return Err(w.what);
            }
            o += 1;
        }
        i += 1;
    }
    Ok(())
}
const _: () = assert!(hvm_held_check().is_ok(), "an HVM monitor's held capabilities overlap");

/// What is wrong with a capability tagged `tag` in slot `slot` of a
/// component of `kind`, if anything: one that calls or signals must be one
/// the wiring gives it (expected), of its object's type.  An HVM monitor's
/// others past the standard slots are only those of HVM_HELD, each of its
/// type.
pub fn audit(kind: u32, slot: u64, tag: u32) -> Result<(), &'static str> {
    if tag != CAP_ENDPOINT && tag != CAP_NOTIFICATION {
        if kind != crate::KIND_HVM || slot < crate::SLOT_FIRST_FREE || tag == CAP_NULL {
            return Ok(());
        }
        return match (hvm_held(slot), tag) {
            (Some(Held::CNode), CAP_CNODE)
            | (Some(Held::Thread), CAP_THREAD)
            | (Some(Held::Vcpu), CAP_X86_VCPU)
            | (Some(Held::EptPml4), CAP_X86_EPT_PML4) => Ok(()),
            (Some(_), _) => Err("of another type than an HVM monitor has there"),
            (None, _) => Err("that an HVM monitor has nowhere there"),
        };
    }
    if kind == crate::KIND_HVM && hvm_held(slot).is_some() {
        return Err("where an HVM monitor holds no edge");
    }
    match expected(kind, slot) {
        Some(o) if cap_tag(o) == tag => Ok(()),
        Some(_) => Err("of another type than the wiring has there"),
        None => Err("that no edge gives it"),
    }
}

/// No component keeps its own object where it holds an edge.
const fn own_check() -> Result<(), &'static str> {
    let mut i = 0;
    while i < OWN.len() {
        let o = &OWN[i];
        let mut j = 0;
        while j < EDGES.len() {
            let e = &EDGES[j];
            let kind_ok = match (o.kind, e.holder.kind()) {
                (None, Some(_)) => true,
                (Some(k), Some(h)) => k == h,
                _ => false,
            };
            if kind_ok && matches!(e.at, At::Slots(base, len) if o.slot < base + len as u64 && base < o.slot + o.len as u64) {
                return Err(e.name);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// The edge by which a component of `kind` calls its parent, if it does:
/// only those get a capability to the parent's endpoint.
pub const fn parent_call(kind: u32) -> Option<&'static Edge> {
    let mut i = 0;
    while i < EDGES.len() {
        let e = &EDGES[i];
        if matches!(e.rights, Rights::Call) && matches!(e.at, At::Slots(crate::SLOT_ROOT_EP, 1)) {
            if let Some(k) = e.holder.kind() {
                if k == kind {
                    return Some(e);
                }
            }
        }
        i += 1;
    }
    None
}

/// The edge by which a component of `kind`'s main thread faults to its
/// parent, if it has no keeper.
pub const fn parent_fault(kind: u32) -> Option<&'static Edge> {
    fault_of(kind, Rights::Fault)
}

/// The edge by which a component of `kind`'s keeper faults to its parent,
/// if it has one.
pub const fn keeper_fault(kind: u32) -> Option<&'static Edge> {
    fault_of(kind, Rights::KeeperFault)
}

const fn fault_of(kind: u32, rights: Rights) -> Option<&'static Edge> {
    let mut i = 0;
    while i < EDGES.len() {
        let e = &EDGES[i];
        if e.rights as u8 == rights as u8 {
            if let Some(k) = e.holder.kind() {
                if k == kind {
                    return Some(e);
                }
            }
        }
        i += 1;
    }
    None
}

// ---- The checks.

/// The badge space of an object, if the host declares one.
const fn space(target: Party, object: Object) -> Option<(&'static [Bits], u64)> {
    Some(match (target, object) {
        (Root, Endpoint | Notification) => (badges::root::OWN, badges::root::SIGNALS),
        (Vmmgr, Endpoint | Notification) => (badges::vmmgr::OWN, badges::vmmgr::SIGNALS),
        (Memd, Endpoint | Notification) => (badges::memd::OWN, badges::memd::SIGNALS),
        (Blkd, Notification) => (badges::blkd::OWN, badges::blkd::SIGNALS),
        (Netd, Notification) => (badges::netd::OWN, badges::netd::SIGNALS),
        (Usbd, Notification) => (badges::usbd::OWN, badges::usbd::SIGNALS),
        (Nicd, Notification) => (badges::nicd::OWN, badges::nicd::SIGNALS),
        (Vmm, Endpoint | Notification) => (badges::vmm::OWN, badges::vmm::SIGNALS),
        (Hvm, Endpoint | Notification) => (badges::hvm::OWN, badges::hvm::SIGNALS),
        (Hvm, Vcpu) => (badges::hvm_vcpu::OWN, badges::hvm_vcpu::SIGNALS),
        (Trustd, Notification) => (badges::trustd::OWN, badges::trustd::SIGNALS),
        (Trustd, Kick) => (badges::trustd_kick::OWN, badges::trustd_kick::SIGNALS),
        (Flags, Endpoint) => (badges::flags::OWN, badges::flags::SIGNALS),
        (Logd, Notification) => (badges::logd::OWN, badges::logd::SIGNALS),
        _ => return None,
    })
}

/// Whether the protocol of a call's target accepts the badge as a sender.
const fn accepts(target: Party, object: Object, badge: u64) -> bool {
    match (target, object) {
        (Root, Endpoint) => crate::root::Sender::of_badge(badge).is_some(),
        (Vmmgr, Endpoint) => crate::vmmgr::Sender::of_badge(badge).is_some(),
        (Memd, Endpoint) => crate::memd::Sender::of_badge(badge).is_some(),
        (Flags, Endpoint) => trust::Sender::of_badge(badge).is_some(),
        (Vmm, Endpoint) => crate::hypercall::Sender::of_badge(badge).is_some(),
        (Hvm, Endpoint) => hvm::Sender::of_badge(badge).is_some(),
        _ => false,
    }
}

const fn same(a: Party, b: Party) -> bool {
    a as u8 == b as u8
}

const fn same_object(a: &Edge, b: &Edge) -> bool {
    same(a.target, b.target) && a.object as u8 == b.object as u8
}

const fn check(edges: &[Edge]) -> Result<(), &'static str> {
    let mut i = 0;
    while i < edges.len() {
        let e = &edges[i];
        let last = e.instances - 1;
        // Every instance's bit is in its range (Bits::nth).
        let _ = e.badge.at(last);
        match e.rights {
            Rights::Call => {
                if !accepts(e.target, e.object, e.badge.at(0)) || !accepts(e.target, e.object, e.badge.at(last)) {
                    return Err(e.name);
                }
                // Root never waits on a driver, nor on vmmgr or a VMM.
                if same(e.holder, Root) && matches!(e.target, Blkd | Netd | Usbd | Nicd | Vmmgr | Vmm | Hvm) {
                    return Err(e.name);
                }
            }
            Rights::Signal | Rights::Bind | Rights::Post => match space(e.target, e.object) {
                Some((_, signals)) => {
                    if e.badge.mask() & !signals != 0 {
                        return Err(e.name);
                    }
                }
                None => {}
            },
            Rights::Fault | Rights::KeeperFault => {
                if e.badge.mask() & badges::parent::FAULT == 0 {
                    return Err(e.name);
                }
            }
        }
        let mut j = i + 1;
        while j < edges.len() {
            let f = &edges[j];
            let both_shared = e.shared && f.shared;
            // No two capabilities in the same slots of the same holder.
            if let (At::Slots(a, n), At::Slots(b, m)) = (e.at, f.at) {
                if same(e.holder, f.holder) && a < b + m as u64 && b < a + n as u64 && !both_shared {
                    return Err(e.name);
                }
            }
            // No two signals on the same bits of the same notification.
            let signals = matches!(e.rights, Rights::Signal | Rights::Bind | Rights::Post)
                && matches!(f.rights, Rights::Signal | Rights::Bind | Rights::Post);
            if signals && same_object(e, f) && e.badge.mask() & f.badge.mask() != 0 && !both_shared {
                return Err(e.name);
            }
            // No two calls with the same badge on the same endpoint, but for
            // an edge whose capabilities are copies of the other's.
            if matches!(e.rights, Rights::Call) && matches!(f.rights, Rights::Call) && same_object(e, f)
                && badges_meet(e, f) && !same_str(e.copy_of, f.name) && !same_str(f.copy_of, e.name) {
                return Err(e.name);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Whether call edge `e` can have badge `x`.
const fn has_badge(e: &Edge, x: u64) -> bool {
    match e.badge {
        Badge::Fixed(b) => b == x,
        Badge::Field(base, f) => x & !f.mask() == base && f.get(x) < e.instances as u64,
        Badge::Bit(r) | Badge::Group(r, _) => x & !r.mask() == 0 && x.count_ones() == 1,
    }
}

/// Whether two call edges can have the same badge (two fields: if they
/// agree outside both).
const fn badges_meet(a: &Edge, b: &Edge) -> bool {
    match (a.badge, b.badge) {
        (Badge::Fixed(x), _) => has_badge(b, x),
        (_, Badge::Fixed(y)) => has_badge(a, y),
        _ => {
            let fields = field_mask(a.badge) | field_mask(b.badge);
            a.badge.mask() & !fields == b.badge.mask() & !fields
        }
    }
}

/// The bits that vary between a badge's instances.
const fn field_mask(b: Badge) -> u64 {
    match b {
        Badge::Fixed(_) => 0,
        Badge::Field(_, f) => f.mask(),
        Badge::Bit(r) | Badge::Group(r, _) => r.mask(),
    }
}

/// Whether a host component calls into `p` (so a caller blocks on it).
const fn called(p: Party) -> bool {
    let mut i = 0;
    while i < EDGES.len() {
        let e = &EDGES[i];
        if matches!(e.rights, Rights::Call) && same(e.target, p) && !same(e.holder, p) && !matches!(e.holder, Guest) {
            return true;
        }
        i += 1;
    }
    false
}

/// The keeper rule (host::has_keeper): a component host callers block on
/// has a keeper to answer them if it fails, and has no fault edge to its
/// parent; one they do not, faults to its parent.
const fn keepers() -> Result<(), &'static str> {
    let kinds = [Vmmgr, Memd, Trustd, Flags, Blkd, Netd, Usbd, Nicd, Logd, Vmm, Hvm];
    let mut i = 0;
    while i < kinds.len() {
        let p = kinds[i];
        let Some(kind) = p.kind() else { return Err("party without a kind") };
        let keeper = crate::has_keeper(kind);
        if keeper != called(p) || keeper == parent_fault(kind).is_some()
            || keeper != keeper_fault(kind).is_some() {
            return Err("host::has_keeper does not follow the wiring");
        }
        i += 1;
    }
    Ok(())
}

const _: () = match check(EDGES) {
    Ok(()) => {}
    Err(_) => panic!("the wiring does not check: an edge's slot, badge or rights"),
};
const _: () = match own_check() {
    Ok(()) => {}
    Err(_) => panic!("a component's own object is in an edge's slot"),
};
const _: () = match keepers() {
    Ok(()) => {}
    Err(e) => panic!("{}", e),
};

/// What became of a capability put into a slot of a component that is
/// running (l4h_task's `give_*_live`): it holds its own CNode, so it may
/// have filled the slot, and may fill it again at any time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Live<E> {
    /// Into an empty slot.
    Given,
    /// The slot was full: emptied, and given.
    Replaced,
    /// Emptied, and full again before the second try: the component
    /// misbehaves.
    Refilled,
    /// `put` failed otherwise: the giver's own mistake, as for a give into
    /// a component that has not started.
    Failed(E),
}

/// Put a capability with `put` into a running component's slot, whose
/// error `full` means the slot is occupied: then `empty` it and try once
/// more.  Only a full slot is the component's doing.
pub fn put_live<E: PartialEq>(full: &E, mut put: impl FnMut() -> Result<(), E>, empty: impl FnOnce()) -> Live<E> {
    match put() {
        Ok(()) => Live::Given,
        Err(e) if e != *full => Live::Failed(e),
        Err(_) => {
            empty();
            match put() {
                Ok(()) => Live::Replaced,
                Err(e) if e != *full => Live::Failed(e),
                Err(_) => Live::Refilled,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_hvm_monitors_held_capabilities_are_audited_by_slot_and_type() {
        let h = crate::KIND_HVM;
        assert_eq!(audit(h, hvm::SLOT_EPT, CAP_X86_EPT_PML4), Ok(()));
        // Each architecture object only where it belongs: a VCPU is no EPT
        // root, nor any other odd tag.
        for t in [CAP_X86_VCPU, 19, 23, 1] {
            assert!(audit(h, hvm::SLOT_EPT, t).is_err(), "tag {t} as the EPT root");
        }
        for t in [CAP_X86_EPT_PML4, 19, 23, 1] {
            assert!(audit(h, hvm::SLOT_VCPU_OBJ, t).is_err(), "tag {t} as a VCPU");
        }
        for s in [hvm::SLOT_BLOCKS, hvm::SLOT_KEEP_EPT, hvm::SLOT_KEEP_HVM] {
            assert_eq!(audit(h, s, CAP_CNODE), Ok(()));
            assert!(audit(h, s, CAP_THREAD).is_err() && audit(h, s, 1).is_err());
        }
        for v in [0, hvm::MAX_VCPUS as u64 - 1] {
            assert_eq!(audit(h, hvm::SLOT_VCPU_TCB + v, CAP_THREAD), Ok(()));
            assert_eq!(audit(h, hvm::SLOT_VCPU_OBJ + v, CAP_X86_VCPU), Ok(()));
            assert!(audit(h, hvm::SLOT_VCPU_OBJ + v, CAP_CNODE).is_err());
            // Its waits' notifications, and the vCPUs' badged ones.
            assert_eq!(audit(h, hvm::SLOT_VCPU_WAIT + v, CAP_NOTIFICATION), Ok(()));
            assert_eq!(audit(h, crate::VCPU_NTFN_SLOT_BASE + v, CAP_NOTIFICATION), Ok(()));
        }
        // No call or signal where it holds objects; nothing else past the
        // standard slots: an Untyped, a CNode or a TCB anywhere else.
        assert!(audit(h, hvm::SLOT_EPT, CAP_ENDPOINT).is_err());
        assert!(audit(h, hvm::SLOT_VCPU_TCB, CAP_NOTIFICATION).is_err());
        assert_eq!(audit(h, hvm::SLOT_SCRATCH_UT, CAP_NULL), Ok(()), "empty");
        for (s, tag) in [(hvm::SLOT_SCRATCH_UT, 2), (hvm::SLOT_SCRATCH_EPT, CAP_CNODE), (hvm::SLOT_VCPU_WAIT, CAP_THREAD), (4095, 1)] {
            assert!(audit(h, s, tag).is_err(), "slot {s} tag {tag}");
        }
        // Standard slots, and other kinds, as before.
        assert_eq!(audit(h, crate::SLOT_CNODE, CAP_CNODE), Ok(()));
        assert_eq!(audit(crate::KIND_VMM, hvm::SLOT_BLOCKS, CAP_CNODE), Ok(()));
        assert_eq!(hvm_held_check(), Ok(()));
    }

    #[test]
    fn put_live_blames_only_a_full_slot() {
        use core::cell::Cell;
        // Each case: put's answers in turn; the outcome, and whether the slot
        // was emptied.
        let cases: [(&[Result<(), u8>], Live<u8>, bool); 6] = [
            (&[Ok(())], Live::Given, false),
            (&[Err(1), Ok(())], Live::Replaced, true),
            (&[Err(1), Err(1)], Live::Refilled, true),
            (&[Err(2)], Live::Failed(2), false),
            (&[Err(1), Err(3)], Live::Failed(3), true),
            (&[Err(1), Err(1), Ok(())], Live::Refilled, true),
        ];
        for (answers, want, emptied) in cases {
            let (calls, empties) = (Cell::new(0), Cell::new(0));
            let r = put_live(&1, || { calls.set(calls.get() + 1); answers[calls.get() - 1] }, || empties.set(empties.get() + 1));
            assert_eq!(r, want, "{answers:?}");
            assert_eq!(empties.get(), emptied as usize, "{answers:?}");
            assert!(calls.get() <= 2, "{answers:?}: at most one retry");
        }
    }

    #[test]
    fn edges_check() {
        assert_eq!(check(EDGES), Ok(()));
        assert_eq!(keepers(), Ok(()));
        // Who calls its parent: trustd and vmmgr root, the VMMs vmmgr.
        assert!(parent_call(crate::KIND_TRUSTD).is_some() && parent_call(crate::KIND_VMMGR).is_some()
            && parent_call(crate::KIND_VMM).is_some() && parent_call(crate::KIND_HVM).is_some());
        // An l4h-hvm calls vmmgr as its guest's VMM, and faults to it.
        assert_eq!(HVM_VMMGR.badge(7), VMM_VMMGR.badge(7));
        assert!(parent_fault(crate::KIND_HVM).is_some() && !crate::has_keeper(crate::KIND_HVM));
        for k in [crate::KIND_MEMD, crate::KIND_FLAGS, crate::KIND_BLKD, crate::KIND_NETD, crate::KIND_USBD, crate::KIND_NICD, crate::KIND_LOGD] {
            assert!(parent_call(k).is_none());
        }
        assert_eq!(VMM_VMMGR.badge(7), badges::parent::COMPONENT | 7);
        // The flags server has a keeper; trustd's main thread, which nobody
        // calls, faults to root.
        assert!(crate::has_keeper(crate::KIND_FLAGS) && !crate::has_keeper(crate::KIND_TRUSTD));
        assert!(keeper_fault(crate::KIND_FLAGS).is_some() && parent_fault(crate::KIND_FLAGS).is_none());
        assert!(parent_fault(crate::KIND_TRUSTD).is_some());
        assert_eq!(VMMGR_VMM_MEMD.slot(3), vmmgr::SLOT_VMM_MEMD_EP + 3);
    }

    #[test]
    fn checks_refuse() {
        // Two edges in one slot, a call no sender matches, root calling a
        // driver, a signal outside its space.
        let mut twice = VMMGR_MEMD.0;
        twice.name = "TWICE";
        assert_eq!(check(&[VMMGR_MEMD.0, twice]), Err("VMMGR_MEMD"));
        let mut stranger = TRUSTD_ROOT.0;
        stranger.badge = Fixed(badges::root::COMPONENT | 0x123);
        assert!(check(&[stranger]).is_err());
        let mut to_driver = ROOT_MEMD.0;
        to_driver.target = Blkd;
        assert!(check(&[to_driver]).is_err());
        // Two holders with one badge on an endpoint, unless declared a copy
        // of the other: vmmgr's flags capability is its own.
        let mut borrowed = VMMGR_FLAGS.0;
        borrowed.badge = ROOT_FLAGS.badge;
        assert_eq!(check(&[ROOT_FLAGS.0, borrowed]), Err("ROOT_FLAGS"));
        assert_eq!(check(&[ROOT_FLAGS.0, copy(borrowed, "ROOT_FLAGS")]), Ok(()));
        let mut stray = VMM_MEMD.0;
        stray.copy_of = "";
        assert!(check(&[VMMGR_VMM_MEMD.0, stray]).is_err());
        assert_eq!(check(&[VMMGR_VMM_MEMD.0, VMM_MEMD.0]), Ok(()));
        let mut odd = IRQ_BLKD.0;
        odd.badge = Fixed(1 << 50);
        assert!(check(&[odd]).is_err());
    }

    #[test]
    fn own_and_held() {
        assert_eq!(expected(crate::KIND_VMMGR, crate::SLOT_ROOT_EP), Some(Endpoint));
        assert_eq!(expected(crate::KIND_BLKD, crate::SLOT_ROOT_EP), None);
        assert_eq!(expected(crate::KIND_TRUSTD, trust::SLOT_KICK), Some(Kick));
        assert_eq!(expected(crate::KIND_BLKD, trust::SLOT_KICK), None);
        assert_eq!(expected(crate::KIND_NETD, crate::SLOT_NTFN), Some(Notification));
        // An l4h-hvm's vCPU threads' own notifications, and nobody else's.
        assert_eq!(expected(crate::KIND_HVM, hvm::SLOT_VCPU_WAIT + 3), Some(Vcpu));
        assert_eq!(expected(crate::KIND_VMM, hvm::SLOT_VCPU_WAIT + 3), None);
        assert_eq!(expected(crate::KIND_HVM, crate::VCPU_NTFN_SLOT_BASE + 1), Some(Vcpu));
        assert_eq!(expected(crate::KIND_HVM, hvm::SLOT_SELF_CALL), Some(Endpoint));
        assert_eq!(expected(crate::KIND_HVM, crate::VMM_KICK_SLOT_BASE + 2), Some(Notification));
        assert_eq!(expected(crate::KIND_HVM, hvm::SLOT_VCPU_TCB), None);
    }

    #[test]
    fn types_must_match() {
        extern crate std;
        // Another target, or another protocol, than the edge's.
        assert!(std::panic::catch_unwind(|| E::<p::Root, p::Vmmgr, o::Endpoint, crate::memd::call::Proto>::new(ROOT_MEMD.0)).is_err());
        assert!(std::panic::catch_unwind(|| E::<p::Root, p::Memd, o::Endpoint, crate::root::call::Proto>::new(ROOT_MEMD.0)).is_err());
        assert!(std::panic::catch_unwind(|| E::<p::Root, p::Memd, o::Endpoint>::new(ROOT_MEMD.0)).is_err());
        assert_eq!(VMMGR_ROOT.protocol, <crate::root::call::Proto as Protocol>::NAME);
    }
}
