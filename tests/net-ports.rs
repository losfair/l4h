// SPDX-License-Identifier: GPL-2.0-only
//! netd's port kicks (l4h_host::net::{kick_port, take_kicks}): a kick word
//! per port and a notification bit per group of 8.  No kick is lost
//! however the client's raise and netd's take interleave, netd takes only
//! the ports whose own words were raised, one busy port costs it 9 atomic
//! read-modify-writes, and passes over more than 64 ports still take turns
//! going first (l4h-netd's turns.rs).  A port added after its client
//! kicked sees what the kick published.  netd publishes for root before it
//! waits, after root's commands, on an uplink's change and every 10 ms,
//! not on every pass.  netd's frame pool has reserves for the ports root
//! grew it for, no more, and refuses frames beyond them.
#![allow(dead_code)]
extern crate self as l4h_rt;
pub use l4h_host as host;
use host::net::{self, MAX_PORTS, PORT_GROUP, PORT_GROUPS, PortSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[path = "../host/l4h-netd/src/turns.rs"] mod turns;
#[path = "../host/l4h-netcore/src/offload.rs"] mod offload;
#[path = "../host/l4h-netd/src/pool.rs"] mod pool;
#[path = "../host/l4h-netd/src/publish.rs"] mod publish;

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
fn badges_are_32_groups_of_8() {
    assert_eq!((MAX_PORTS, PORT_GROUP, PORT_GROUPS), (256, 8, 32));
    for p in 0..MAX_PORTS {
        assert_eq!(group_bit(p), 1 << (p / 8), "port {p}");
    }
    // The groups take bits 0-31, and leave the uplink's, the links' and
    // root's bits alone.
    let ports = host::badges::netd::PORT.mask();
    assert_eq!(ports, 0xffff_ffff);
    assert_eq!(ports & (host::badges::netd::UPLINK | host::badges::netd::LINK.mask() | host::badges::driver::CALL), 0);
    // A group is not a word of PortSet: the set still has a bit a port.
    assert_eq!(core::mem::size_of::<PortSet>() * 8, MAX_PORTS);
}

/// One client kicks over and over while the 7 others of its group, which
/// netd serves too, are idle: each signal costs netd the take of the
/// group's bit (its notification's) and a swap of each of the group's 8
/// kick words, 9 read-modify-writes, where groups of 64 cost 65.
#[test]
fn one_busy_port_in_a_full_group_costs_9_rmws() {
    let w = words();
    let ntfn = AtomicU64::new(0);
    let rmws = std::cell::Cell::new(0);
    let busy = 8 * 13 + 5;
    for round in 0..100 {
        assert!(net::kick_port(&w[busy]), "round {round}: taken, so the kick signals");
        ntfn.fetch_or(group_bit(busy), Ordering::AcqRel);
        rmws.set(0);
        // netd's wait takes the notification word.
        let badge = ntfn.swap(0, Ordering::AcqRel);
        rmws.set(rmws.get() + 1);
        let mut ports = PortSet::EMPTY;
        // Every port is served: each the closure gives costs a take_kick.
        net::take_kicks(badge, |i| {
            rmws.set(rmws.get() + 1);
            Some(&w[i])
        }, &mut ports);
        assert_eq!(ports, set(&[busy]));
        assert_eq!(rmws.get(), 9, "round {round}");
        assert_eq!(rmws.get(), 1 + PORT_GROUP);
    }
    assert!(w.iter().all(|w| w.load(Ordering::SeqCst) == 0));
    eprintln!("one busy port in a full group: {} RMWs a signal (groups of 64: {})", 1 + PORT_GROUP, 1 + 64);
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
    // A client in group 8 signals its group; others raised words in
    // groups 0 and 25 without a signal netd has seen yet.
    for p in [5, 64, 68, 71, 200] {
        assert!(net::kick_port(&w[p]));
    }
    // A hostile client writes any value: its own port, no other.
    w[66].store(0xdead_beef, Ordering::SeqCst);
    let looked = std::cell::RefCell::new(Vec::new());
    let mut ports = PortSet::EMPTY;
    net::take_kicks(1 << 8, |i| {
        looked.borrow_mut().push(i);
        (i != 71).then(|| &w[i])
    }, &mut ports);
    assert_eq!(ports, set(&[64, 66, 68]));
    assert_eq!(*looked.borrow(), (64..72).collect::<Vec<_>>(), "one look per port of the group");
    // Port 71 is not served (no memory): its word is left as it is.
    assert_eq!(w[71].load(Ordering::SeqCst), 1);
    // The others wait for their groups' signals.
    assert_eq!(w[5].load(Ordering::SeqCst), 1);
    assert_eq!(w[200].load(Ordering::SeqCst), 1);
    let mut ports = PortSet::EMPTY;
    net::take_kicks(u64::MAX, |i| Some(&w[i]), &mut ports);
    assert_eq!(ports, set(&[5, 71, 200]), "bits past the groups are ignored");
}

/// Ports in every group, kicked every pass, take turns going first;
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

/// A vector clock of the model below: what each of its two threads
/// (0: the client, 1: netd) has done that the holder happens after.
type Clock = [u32; 2];

fn join(a: Clock, b: Clock) -> Clock {
    [a[0].max(b[0]), a[1].max(b[1])]
}

/// How netd clears a port's kick word when root adds the port.
#[derive(Clone, Copy, Debug)]
enum Clear {
    /// The clear before the fix: `store(0, Release)`.
    Store,
    /// A read-modify-write clear, as net::take_kick.
    Swap(Ordering),
}

/// The happens-before of a port added while its client already transmits
/// (C11's, by vector clocks; the hardware netd runs on is stronger, so
/// threads cannot show the difference).  The client publishes its TX head
/// (Release) and kicks (net::kick_port: a swap, AcqRel), signalling netd if
/// the word was clear; root's adding the port clears the word (`clear`);
/// netd serves the added port (loads the head, Acquire), and takes the
/// kicks of a signal later (net::take_kicks), serving the port again if its
/// word was raised.  Returns whether, in the interleaving where the client's
/// two steps come at positions `client` of the four, either service is
/// guaranteed to see the head: if neither is, the frames wait for a kick
/// the client, its word raised, never sends.
fn added_port_sees_tx(clear: Clear, client: [usize; 2]) -> bool {
    let (mut c, mut n): (Clock, Clock) = ([0; 2], [0; 2]);
    // The kick word: its value and the clock its release sequence carries.
    let (mut word, mut word_clock) = (0u32, None::<Clock>);
    let mut head_clock = None;
    let (mut signal, mut seen) = (false, false);
    let acquires = |o: Ordering| matches!(o, Ordering::Acquire | Ordering::AcqRel | Ordering::SeqCst);
    let releases = |o: Ordering| matches!(o, Ordering::Release | Ordering::AcqRel | Ordering::SeqCst);
    // The head store is visible to netd once it happens before the load.
    let visible = |head: Option<Clock>, n: Clock| head.is_some_and(|h: Clock| h[0] <= n[0]);
    let (mut cs, mut ns) = (0, 0);
    for step in 0..4 {
        if client.contains(&step) {
            c[0] += 1;
            if cs == 0 {
                head_clock = Some(c);
            } else {
                // kick_port: AcqRel swap of 1, continuing the release sequence.
                if let Some(w) = word_clock {
                    c = join(c, w);
                }
                signal = net::kick_port(&AtomicU32::new(word));
                word = 1;
                word_clock = Some(word_clock.map_or(c, |w| join(w, c)));
            }
            cs += 1;
        } else {
            n[1] += 1;
            if ns == 0 {
                match clear {
                    // A store reads nothing and starts a new release sequence.
                    Clear::Store => word_clock = Some(n),
                    Clear::Swap(o) => {
                        if acquires(o) && word != 0 {
                            n = join(n, word_clock.unwrap());
                        }
                        if releases(o) {
                            word_clock = Some(word_clock.map_or(n, |w| join(w, n)));
                        }
                    }
                }
                word = 0;
            } else {
                seen |= visible(head_clock, n);
            }
            ns += 1;
        }
    }
    // The signal's later take: the swap reads the client's raise, if the
    // word still holds it, and the head it published with it.
    if signal && word != 0 {
        n = join(n, word_clock.unwrap());
        seen |= visible(head_clock, n);
    }
    seen
}

/// A port's client may publish TX entries and kick before netd adds the
/// port (root hands out its channel first).  Adding clears the word and
/// serves the port as kicked; in every interleaving one of netd's services
/// sees the entries, with the clear net::take_kick does (KICK_TAKE).  The
/// Release store it replaces takes the raise without synchronizing with
/// it: when the client kicked first, the added port's service may read the
/// old head and the client, which signalled, finds a clear word at netd's
/// take: the frames wait for the client's next kick.
#[test]
fn an_added_port_sees_the_tx_its_kick_published() {
    let interleavings: Vec<[usize; 2]> = (0..4).flat_map(|a| (a + 1..4).map(move |b| [a, b])).collect();
    assert_eq!(interleavings.len(), 6);
    for &i in &interleavings {
        assert!(added_port_sees_tx(Clear::Swap(net::KICK_TAKE), i), "KICK_TAKE, client at {i:?}");
        assert!(added_port_sees_tx(Clear::Swap(Ordering::SeqCst), i));
    }
    let lost = |clear| interleavings.iter().filter(|&&i| !added_port_sees_tx(clear, i)).copied().collect::<Vec<_>>();
    // Client first (head, kick), then the clear, then the service.
    assert_eq!(lost(Clear::Store), [[0, 1]], "the old clear loses the kick before the port was added");
    assert_eq!(lost(Clear::Swap(Ordering::Release)), [[0, 1]]);
    assert_eq!(lost(Clear::Swap(Ordering::Relaxed)), [[0, 1]]);
    assert!(lost(Clear::Swap(Ordering::Acquire)).is_empty());
    // And on real atomics: the take returns the raise, and clears it.
    let w = AtomicU32::new(0);
    assert!(net::kick_port(&w));
    assert!(net::take_kick(&w));
    assert!(!net::take_kick(&w));
    assert!(net::kick_port(&w), "cleared: the client's next kick signals");
}

/// netd publishes what root reports before it waits (idle: no
/// notification pending after the pass, nothing deferred), after it served
/// root's commands and as soon as an uplink changed; a netd whose clients
/// keep kicking (every pass finds a notification) publishes every 10 ms,
/// not on each of its passes.
#[test]
fn netd_publishes_at_its_moments_not_every_pass() {
    use publish::{Pass, due};
    let hz = 3_000_000_000;
    let busy = Pass::default();
    assert!(!due(busy, 0, hz));
    assert!(!due(busy, hz / 100 - 1, hz), "within 10 ms of the last");
    assert!(due(busy, hz / 100, hz), "10 ms after the last");
    assert!(due(Pass { idle: true, ..busy }, 0, hz), "before netd waits");
    assert!(due(Pass { commands: true, ..busy }, 0, hz), "after root's commands");
    assert!(due(Pass { uplinks: true, ..busy }, 0, hz), "an uplink's change at once");
    // A loop that never waits, a pass every microsecond for a second:
    // 100 publishes, not a million.
    let (mut last, mut publishes) = (0, 0);
    for now in (0..=hz).step_by((hz / 1_000_000) as usize) {
        if due(busy, now - last, hz) {
            (last, publishes) = (now, publishes + 1);
        }
    }
    assert_eq!(publishes, 100);
    // Without a known tick rate it publishes on every pass, as before.
    assert!(due(busy, 0, 0));
}

unsafe extern "C" {
    fn mmap(addr: usize, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
}

/// Every one of `backlogs` backlogs stalls: each in turn is given frames
/// of the largest size until the pool takes no more.  Each then holds its
/// reserve, and the pool refuses more (backpressure: the frame is
/// dropped, the pool does not grow); one that drains has its reserve
/// again.
fn stall_every_backlog(p: &mut pool::Pool, backlogs: usize) {
    let frame = vec![0xa5; net::MAX_FRAME];
    let hdr = [0; offload::HDR_SIZE];
    let mut q = vec![pool::Fifo::EMPTY; backlogs];
    while q.iter_mut().fold(false, |took, f| p.push(f, &frame, &hdr, usize::MAX, usize::MAX) | took) {}
    for (i, f) in q.iter().enumerate() {
        assert!(f.chunks >= pool::RESERVED, "backlog {i} of {backlogs}: {} chunks, short of its reserve", f.chunks);
    }
    let held: usize = q.iter().map(|f| f.chunks).sum();
    assert!(held <= pool::CHUNKS + (p.backlogs() - pool::BACKLOGS) * pool::RESERVED);
    assert!(!p.push(&mut q[0], &frame, &hdr, usize::MAX, usize::MAX), "full: refused");
    // A backlog that drains has its reserve again, the others stalled.
    p.clear(&mut q[0]);
    while p.push(&mut q[0], &frame, &hdr, usize::MAX, usize::MAX) {}
    assert!(q[0].chunks >= pool::RESERVED);
    for f in &mut q {
        p.clear(f);
    }
}

/// The pool in netd's image keeps today's 16 MiB: reserves for 48 ports
/// and the uplinks, and what they share.  Each step root maps adds a
/// reserve, never shared room, and the pool never shrinks.  netd adds a
/// port only with a reserve for it: the 49th after one step, the 256th
/// after 208.  However many ports there are, each backlog keeps its
/// reserve when all stall.
#[test]
fn the_pool_grows_a_reserve_per_port_beyond_the_first() {
    assert_eq!(pool::BYTES, 16 << 20);
    assert_eq!(net::POOL_BASE_PORTS + net::POOL_MAX_STEPS, MAX_PORTS);
    assert_eq!(net::POOL_STEP_PAGES * 4096, pool::RESERVED * pool::CHUNK);
    // 136 KiB a port beyond 48: 27.6 MiB more at 256.
    assert_eq!(net::POOL_STEP_PAGES, 34);
    assert_eq!(pool::SHARED, pool::CHUNKS - (48 + net::MAX_UPLINKS) * pool::RESERVED);
    // Root maps the steps' frames in netd (net::pool_grow_va); here,
    // anonymous memory (MAP_FIXED_NOREPLACE).
    let (va, len) = (net::pool_grow_va(0), net::POOL_MAX_STEPS * net::POOL_STEP_PAGES * 4096);
    assert_eq!(unsafe { mmap(va, len, 3, 0x100022, -1, 0) }, va);
    let p = pool::take();
    assert_eq!(p.backlogs(), 48 + net::MAX_UPLINKS);
    assert!(p.has_room_for(48) && !p.has_room_for(49));
    stall_every_backlog(p, 48 + net::MAX_UPLINKS);
    // 48 -> 49 ports: one step.
    p.grow(1);
    assert!(p.has_room_for(49) && !p.has_room_for(50));
    stall_every_backlog(p, 49 + net::MAX_UPLINKS);
    p.grow(0);
    assert!(p.has_room_for(49), "never shrinks");
    // 255 -> 256 ports.
    p.grow(255 - 48);
    assert!(p.has_room_for(255) && !p.has_room_for(256));
    p.grow(256 - 48);
    assert!(p.has_room_for(256));
    assert_eq!(p.backlogs(), MAX_PORTS + net::MAX_UPLINKS);
    stall_every_backlog(p, MAX_PORTS + net::MAX_UPLINKS);
    p.grow(usize::MAX);
    assert_eq!(p.backlogs(), MAX_PORTS + net::MAX_UPLINKS, "bounded by the ports there can be");
}
