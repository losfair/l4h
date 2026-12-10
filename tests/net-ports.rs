// SPDX-License-Identifier: GPL-2.0-only
//! netd's port kicks (l4h_host::net::{kick_port, take_kicks}): a kick word
//! per port and a notification bit per group of 64.  No kick is lost
//! however the client's raise and netd's take interleave, netd takes only
//! the ports whose own words were raised, and passes over more than 64
//! ports still take turns going first (l4h-netd's turns.rs).  netd's frame
//! pool has reserves for the ports root grew it for, no more.
#![allow(dead_code)]
extern crate self as l4h_rt;
pub use l4h_host as host;
use host::net::{self, MAX_PORTS, PORT_GROUP, PORT_GROUPS, PortSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[path = "../host/l4h-netd/src/turns.rs"] mod turns;
#[path = "../host/l4h-netcore/src/offload.rs"] mod offload;
#[path = "../host/l4h-netd/src/pool.rs"] mod pool;

fn words() -> Vec<AtomicU32> {
    (0..MAX_PORTS).map(|_| AtomicU32::new(0)).collect()
}

fn set(ports: &[usize]) -> PortSet {
    let mut s = PortSet::EMPTY;
    for &p in ports {
        s.add(p);
    }
    s
}

/// The group bit a port's kick capability carries, as root mints it.
fn group_bit(p: usize) -> u64 {
    let b = host::wiring::VMM_NETD_KICK.badge(p);
    assert_eq!(b, host::wiring::HVM_NETD_KICK.badge(p));
    host::badges::netd::PORT.get(b)
}

#[test]
fn badges_are_groups_of_64() {
    assert!(MAX_PORTS >= 256 && PORT_GROUPS * PORT_GROUP == MAX_PORTS);
    for p in 0..MAX_PORTS {
        assert_eq!(group_bit(p), 1 << (p / 64), "port {p}");
    }
    // The groups leave the uplink's, the links' and root's bits alone.
    let ports = host::badges::netd::PORT.mask();
    assert_eq!(ports & (host::badges::netd::UPLINK | host::badges::netd::LINK.mask() | host::badges::driver::CALL), 0);
}

#[test]
fn port_set_orders_like_a_scan() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rand = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..2000 {
        let mut s = PortSet::EMPTY;
        let density = rand() % 64;
        let mut model = Vec::new();
        for p in 0..MAX_PORTS {
            if rand() % 64 < density {
                s.add(p);
                model.push(p);
            }
        }
        let cursor = (rand() % MAX_PORTS as u64) as usize;
        let want: Vec<_> = (0..MAX_PORTS).map(|k| (cursor + k) % MAX_PORTS).filter(|p| model.contains(p)).collect();
        assert_eq!(turns::order(s, cursor).collect::<Vec<_>>(), want, "cursor {cursor}");
        assert_eq!(s.first(), model.first().copied());
        assert_eq!(s.is_empty(), model.is_empty());
        let next = want.first().map_or(cursor, |&p| (p + 1) % MAX_PORTS);
        assert_eq!(turns::next(cursor, s), next);
    }
    let mut s = set(&[0, 63, 64, 127, 128, 255]);
    assert!(s.has(255) && !s.has(256) && !s.has(usize::MAX));
    s.remove(64);
    s.remove(1 << 20);
    assert_eq!(turns::order(s, 64).collect::<Vec<_>>(), [127, 128, 255, 0, 63]);
}

/// The interleavings around one port, step by step.
#[test]
fn a_kick_during_service_is_not_lost() {
    let w = words();
    let p = 70;
    let mut ntfn = 0u64;
    // A first kick signals; a second before netd takes the word does not
    // need to, and the one take sees both.
    assert!(net::kick_port(&w[p]));
    ntfn |= group_bit(p);
    assert!(!net::kick_port(&w[p]));
    let badge = core::mem::take(&mut ntfn);
    let mut ports = PortSet::EMPTY;
    net::take_kicks(badge, |i| Some(&w[i]), &mut ports);
    assert_eq!(ports, set(&[p]));
    // netd serves the port; the client kicks meanwhile.  The word was
    // cleared before the service, so the kick signals again.
    assert!(net::kick_port(&w[p]), "cleared before service: the client signals");
    ntfn |= group_bit(p);
    let badge = core::mem::take(&mut ntfn);
    assert_ne!(badge, 0, "netd will wake");
    let mut ports = PortSet::EMPTY;
    net::take_kicks(badge, |i| Some(&w[i]), &mut ports);
    assert_eq!(ports, set(&[p]), "the kick during service is served");
    // Nothing raised, nothing taken: a spurious group signal costs a scan.
    let mut ports = PortSet::EMPTY;
    net::take_kicks(group_bit(p), |i| Some(&w[i]), &mut ports);
    assert!(ports.is_empty());

    // The order this replaces would lose it: serve, then clear.
    let w = words();
    assert!(net::kick_port(&w[p]));
    // netd serves port p (reads its ring) ...; the client queues and kicks:
    // the word is still raised, so it does not signal ...
    assert!(!net::kick_port(&w[p]));
    // ... and netd clears it after its service: the kick is gone, and no
    // signal comes.
    w[p].store(0, Ordering::SeqCst);
    let mut ports = PortSet::EMPTY;
    net::take_kicks(0, |i| Some(&w[i]), &mut ports);
    assert!(ports.is_empty(), "the lost wakeup the clear-first order prevents");
}

/// netd takes the ports whose own words were raised, in the groups it was
/// signalled for, and never looks at a port it does not serve.
#[test]
fn takes_only_raised_words_of_served_ports() {
    let w = words();
    // A client in group 1 signals its group; others raised words in
    // groups 0 and 3 without a signal netd has seen yet.
    for p in [5, 64, 100, 127, 200] {
        assert!(net::kick_port(&w[p]));
    }
    // A hostile client writes any value: its own port, no other.
    w[90].store(0xdead_beef, Ordering::SeqCst);
    let looked = std::cell::RefCell::new(Vec::new());
    let mut ports = PortSet::EMPTY;
    net::take_kicks(1 << 1, |i| {
        looked.borrow_mut().push(i);
        (i != 127).then(|| &w[i])
    }, &mut ports);
    assert_eq!(ports, set(&[64, 90, 100]));
    assert_eq!(*looked.borrow(), (64..128).collect::<Vec<_>>(), "one look per port of the group");
    // Port 127 is not served (no memory): its word is left as it is.
    assert_eq!(w[127].load(Ordering::SeqCst), 1);
    // The others wait for their groups' signals.
    assert_eq!(w[5].load(Ordering::SeqCst), 1);
    assert_eq!(w[200].load(Ordering::SeqCst), 1);
    let mut ports = PortSet::EMPTY;
    net::take_kicks(u64::MAX, |i| Some(&w[i]), &mut ports);
    assert_eq!(ports, set(&[5, 127, 200]), "bits past the groups are ignored");
}

/// Ports in all four groups, kicked every pass, take turns going first;
/// so do sparse ones across groups.
#[test]
fn passes_over_more_than_64_ports_are_fair() {
    let all = {
        let mut s = PortSet::EMPTY;
        (0..MAX_PORTS).for_each(|p| s.add(p));
        s
    };
    let mut firsts = vec![0; MAX_PORTS];
    let mut cursor = 0;
    for _ in 0..MAX_PORTS * 3 {
        let order: Vec<_> = turns::order(all, cursor).collect();
        assert_eq!(order.len(), MAX_PORTS, "every kicked port is served each pass");
        firsts[order[0]] += 1;
        cursor = turns::next(cursor, all);
    }
    assert!(firsts.iter().all(|&n| n == 3), "{firsts:?}");
    let sparse = set(&[3, 70, 140, 255]);
    let mut cursor = 0;
    let mut seen = Vec::new();
    for _ in 0..8 {
        seen.push(turns::order(sparse, cursor).next().unwrap());
        cursor = turns::next(cursor, sparse);
    }
    assert_eq!(seen, [3, 70, 140, 255, 3, 70, 140, 255]);
}

/// Threads kick ports of every group while a netd thread waits on a model
/// of its notification, takes kicks and consumes: every frame queued is
/// consumed, though clients signal only when their words were clear.  A
/// lost kick leaves netd waiting with frames queued, which the test sees.
#[test]
fn concurrent_kicks_are_never_lost() {
    const CLIENTS: usize = 8;
    const ROUNDS: u64 = 20_000;
    let ports: Vec<usize> = (0..MAX_PORTS).filter(|p| p % 3 != 1).collect();
    let w: Arc<Vec<AtomicU32>> = Arc::new(words());
    // A ring's head per port (the client's, published before its kick).
    let heads: Arc<Vec<AtomicU64>> = Arc::new((0..MAX_PORTS).map(|_| AtomicU64::new(0)).collect());
    let ntfn = Arc::new(AtomicU64::new(0));
    let signals = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let netd = {
        let (w, heads, ntfn, done) = (w.clone(), heads.clone(), ntfn.clone(), done.clone());
        std::thread::spawn(move || {
            let mut consumed = vec![0u64; MAX_PORTS];
            let mut cursor = 0;
            loop {
                let badge = ntfn.swap(0, Ordering::AcqRel);
                if badge == 0 {
                    if done.load(Ordering::Acquire) && ntfn.load(Ordering::Acquire) == 0 {
                        return consumed;
                    }
                    std::thread::yield_now();
                    continue;
                }
                let mut pending = PortSet::EMPTY;
                net::take_kicks(badge, |i| Some(&w[i]), &mut pending);
                let mut served = PortSet::EMPTY;
                for i in turns::order(pending, cursor) {
                    // Serve: everything published so far.
                    let head = heads[i].load(Ordering::Acquire);
                    assert!(head >= consumed[i]);
                    if head > consumed[i] {
                        served.add(i);
                    }
                    consumed[i] = head;
                }
                cursor = turns::next(cursor, served);
            }
        })
    };
    let clients: Vec<_> = (0..CLIENTS)
        .map(|c| {
            let mine: Vec<usize> = ports.iter().copied().filter(|p| p % CLIENTS == c).collect();
            let (w, heads, ntfn, signals) = (w.clone(), heads.clone(), ntfn.clone(), signals.clone());
            std::thread::spawn(move || {
                for r in 0..ROUNDS {
                    let p = mine[(r as usize * 7) % mine.len()];
                    heads[p].fetch_add(1, Ordering::Release);
                    if net::kick_port(&w[p]) {
                        signals.fetch_add(1, Ordering::Relaxed);
                        ntfn.fetch_or(group_bit(p), Ordering::AcqRel);
                    }
                }
            })
        })
        .collect();
    for c in clients {
        c.join().unwrap();
    }
    done.store(true, Ordering::Release);
    let consumed = netd.join().unwrap();
    for p in 0..MAX_PORTS {
        assert_eq!(consumed[p], heads[p].load(Ordering::SeqCst), "port {p}: a kick was lost");
        assert_eq!(w[p].load(Ordering::SeqCst), 0, "port {p}: a raised word was never taken");
    }
    let total = CLIENTS as u64 * ROUNDS;
    assert!(signals.load(Ordering::Relaxed) <= total);
    eprintln!("{} signals for {} kicks", signals.load(Ordering::Relaxed), total);
}

/// The pool in netd's image keeps today's 16 MiB: reserves for 48 ports
/// and the uplinks, and what they share.  Each step root maps adds a
/// reserve, never shared room, and the pool never shrinks.
#[test]
fn the_pool_grows_a_reserve_per_port_beyond_the_first() {
    assert_eq!(pool::BYTES, 16 << 20);
    assert_eq!(net::POOL_BASE_PORTS + net::POOL_MAX_STEPS, MAX_PORTS);
    assert_eq!(net::POOL_STEP_PAGES * 4096, pool::RESERVED * pool::CHUNK);
    // 136 KiB a port beyond 48: 27.6 MiB more at 256 ports.
    assert_eq!(net::POOL_STEP_PAGES, 34);
    let p = pool::take();
    assert_eq!(p.backlogs(), 48 + net::MAX_UPLINKS);
    // Growing only links chunks (it does not touch their memory, which
    // root maps in netd).
    p.grow(3);
    assert_eq!(p.backlogs(), 48 + 3 + net::MAX_UPLINKS);
    p.grow(1);
    assert_eq!(p.backlogs(), 48 + 3 + net::MAX_UPLINKS, "never shrinks");
    p.grow(usize::MAX);
    assert_eq!(p.backlogs(), MAX_PORTS + net::MAX_UPLINKS, "bounded by the ports there can be");
    assert_eq!(pool::SHARED, pool::CHUNKS - (48 + net::MAX_UPLINKS) * pool::RESERVED);
}
