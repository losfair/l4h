//! The control API for dom0 (DESIGN.md §10.1): requests arrive in dom0's
//! control page (struct l4h_ctl_req), the response is written next to it.
//! vmmgr serves the guests' ops; root those on the host's disks, switches
//! and NICs, which vmmgr passes on as integers (root.rs,
//! l4h_host::root::call::host_op).

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{Ordering, fence};

use l4h_abi as abi;
use l4h_host as host;

use crate::guest::{GuestConfig, State};
use crate::root::Later;
use crate::{MAX_GUESTS, Then, Vmmgr, root};

pub use l4h_host::errno::{EAGAIN, EBUSY, EINVAL, EIO, ENODEV, ENOENT, ENOMEM, ENOSPC, ENOSYS, EOPNOTSUPP, EPERM, Errno};
/// Not an errno: the request waits for root, which answers it later
/// (`answer`).
const DEFER: Errno = 1 << 32;

const HOST_VERSION: &str = env!("L4H_HOST_VERSION");
const _: () = assert!(!HOST_VERSION.is_empty() && HOST_VERSION.len() <= abi::CTL_DATA_MAX);

/// Execute the request in the control page of guest `caller` (dom0):
/// whether it is answered, or waits for root (`answer`).
pub fn handle(h: &mut Vmmgr, caller: usize) -> bool {
    let Some(page) = h.guest(caller).and_then(|g| g.ctl_page()) else { return true };
    let req = unsafe { (page as *const abi::CtlReq).read_volatile() };
    let mut resp = abi::CtlResp { status: 0, vals: [0; 6], data: [0; abi::CTL_DATA_MAX] };
    resp.status = if req.version != abi::CTL_VERSION {
        l4h_host::errno::negative(EINVAL)
    } else {
        match execute(h, caller, &req, &mut resp) {
            Ok(()) => 0,
            Err(DEFER) => return false,
            Err(e) => l4h_host::errno::negative(e),
        }
    };
    unsafe { (page.add(abi::CTL_RESP_OFF) as *mut abi::CtlResp).write_volatile(resp) };
    true
}

/// dom0 kicked: execute the request of each dom0 whose control page has a
/// new seq (abi::CtlSync), then mark it done and raise the device's event.
/// One that waits for root is answered later (`answer`); dom0 may make
/// another meanwhile, which takes its place.  Either way vmmgr has taken
/// the request, and its data, as `taken` says.
pub fn kicked(h: &mut Vmmgr) {
    for id in 0..MAX_GUESTS {
        let Some((page, instance, taken)) = h.guest(id).filter(|g| g.dom0)
            .and_then(|g| Some((g.ctl_page()?, g.instance, g.ctl_taken))) else { continue };
        let sync = unsafe { page.add(abi::CTL_SYNC_OFF) as *mut abi::CtlSync };
        let seq = unsafe { addr_of!((*sync).seq).read_volatile() };
        if seq == taken {
            continue;
        }
        fence(Ordering::Acquire);
        h.guests[id].as_mut().unwrap().ctl_taken = seq;
        h.ctl_now = Some((id, seq));
        let answered = handle(h, id);
        h.ctl_now = None;
        // The request may have restarted dom0: the page is a new one then,
        // and no one waits.
        if h.guests[id].as_ref().is_none_or(|g| g.instance != instance) {
            continue;
        }
        unsafe { (page.add(abi::CTL_TAKEN_OFF) as *mut u32).write_volatile(seq) };
        if answered {
            done(h, id, seq);
        } else {
            raise(h, id);
        }
    }
}

/// Answer the control request `waits` (dom0 `caller`'s, of `instance`,
/// its `seq`) with `r`, as root answered it later: unless dom0 has made
/// another since.
pub fn answer(h: &mut Vmmgr, waits: crate::CtlWait, r: Result<[u64; 6], Errno>) {
    let crate::CtlWait { caller, instance, seq } = waits;
    let Some(page) = h.guest(caller).filter(|g| g.instance == instance && g.ctl_taken == seq).and_then(|g| g.ctl_page()) else { return };
    let resp = abi::CtlResp { status: r.err().map_or(0, l4h_host::errno::negative), vals: r.unwrap_or_default(), data: [0; abi::CTL_DATA_MAX] };
    unsafe { (page.add(abi::CTL_RESP_OFF) as *mut abi::CtlResp).write_volatile(resp) };
    done(h, caller, seq);
}

/// Mark request `seq` of dom0 `id` answered.
fn done(h: &mut Vmmgr, id: usize, seq: u32) {
    let Some(page) = h.guest(id).and_then(|g| g.ctl_page()) else { return };
    let sync = unsafe { page.add(abi::CTL_SYNC_OFF) as *mut abi::CtlSync };
    fence(Ordering::Release);
    unsafe { addr_of_mut!((*sync).done).write_volatile(seq) };
    raise(h, id);
}

/// Raise dom0 `id`'s control device's event.
fn raise(h: &mut Vmmgr, id: usize) {
    let Some(g) = h.guests[id].as_ref() else { return };
    let Some(d) = g.devices.iter().position(|d| d.kind == crate::guest::DevKind::Ctl) else { return };
    g.raise_event(&mut h.alloc, crate::guest::dev_event(d));
}

/// The control request being executed, which root answers later.
fn waiting(h: &Vmmgr) -> crate::CtlWait {
    let (caller, seq) = h.ctl_now.expect("a control request");
    crate::CtlWait { caller, instance: h.guests[caller].as_ref().map_or(0, |g| g.instance), seq }
}

/// What answers the control request being executed, when root answers
/// later.
fn later(h: &Vmmgr) -> Then {
    Then::Ctl(waiting(h))
}

/// Root's answer to a host op of the control request being executed: now,
/// or later, which defers the request.
fn host_op(h: &mut Vmmgr, op: u32, a: &[u64; 6]) -> Result<[u64; 6], Errno> {
    match root::host_op(op, a)? {
        Later::Now(vals) => Ok(vals),
        Later::Token(t) => {
            h.root_ops[t] = Some(crate::RootOp::HostOp { waits: waiting(h) });
            Err(DEFER)
        }
    }
}

// Request words narrowed to usize (`as usize`) keep every bit; narrower
// ones are taken with try_from and the op's errno for a bad argument.
const _: () = assert!(usize::BITS == u64::BITS);

fn vm_arg(a: u64) -> Result<usize, Errno> {
    usize::try_from(a).ok().filter(|&id| id < MAX_GUESTS).ok_or(ENOENT)
}

fn cstr(data: &[u8]) -> &[u8] {
    let n = data.iter().position(|&c| c == 0).unwrap_or(data.len());
    &data[..n]
}

fn execute(h: &mut Vmmgr, caller: usize, req: &abi::CtlReq, resp: &mut abi::CtlResp) -> Result<(), Errno> {
    let a = &req.args;
    match req.op {
        abi::CTL_LOG_READ => {
            // Every lane, as root mapped them for us, read-only.
            let ring = unsafe { &*(host::log::READ_VA as *const host::log::Ring) };
            let r = ring.read(a[0], a[1], &mut resp.data).ok_or(EINVAL)?;
            resp.vals = [r.next, r.len as u64, r.lost, r.end, 0, 0];
            Ok(())
        }
        abi::CTL_HOST_VERSION => {
            let version = HOST_VERSION.as_bytes();
            resp.vals[0] = version.len() as u64;
            resp.data[..version.len()].copy_from_slice(version);
            Ok(())
        }
        abi::CTL_HOST_INFO => {
            resp.vals = host_op(h, req.op, a)?;
            // Root's free memory and memd's, and ours; the guests are ours.
            resp.vals[1] += h.alloc.local_free_bytes() as u64;
            resp.vals[4] = h.guests.iter().flatten().count() as u64;
            resp.data[..8].copy_from_slice(&(h.info.topology.physical_cores() as u64).to_le_bytes());
            resp.data[8..16].copy_from_slice(&abi::host_caps(&h.info.cpu_id, crate::provider::has_arm_pac()).to_le_bytes());
            resp.data[16..24].copy_from_slice(&crate::sched::smt_abi(h.info.smt).to_le_bytes());
            resp.data[24..32].copy_from_slice(&(l4h_host::net::MAX_PORTS as u64).to_le_bytes());
            Ok(())
        }
        abi::CTL_IOMMU_INFO | abi::CTL_DISK_INFO | abi::CTL_BLK_INFO | abi::CTL_SWITCH_CREATE | abi::CTL_SWITCH_ATTACH_UPLINK
        | abi::CTL_NIC_INFO | abi::CTL_SWITCH_INFO | abi::CTL_HOST_REBOOT | abi::CTL_RTC_SET
        | abi::CTL_EP_SET | abi::CTL_EP_DEL | abi::CTL_EP_LIST | abi::CTL_STEER_SET | abi::CTL_STEER_DEL
        | abi::CTL_STEER_LIST | abi::CTL_PARTITION_INFO | abi::CTL_USB_INFO | abi::CTL_PCI_LIST
        | abi::CTL_NIC_BIND | abi::CTL_NIC_UNBIND | abi::CTL_NIC_RESTART | abi::CTL_NIC_CTL_READ | abi::CTL_DRIVER_INFO
        | abi::CTL_NIC_TEST | abi::CTL_FIRMWARE_INFO | abi::CTL_FIRMWARE_WANTED | abi::CTL_IP_ADD | abi::CTL_IP_DEL
        | abi::CTL_IP_LIST | abi::CTL_DASHBOARD_TITLE => {
            resp.vals = host_op(h, req.op, a)?;
            resp.data = *root::result_data();
            Ok(())
        }
        abi::CTL_BLK_DISCARD => {
            resp.vals = host_op(h, req.op, a)?;
            Ok(())
        }
        abi::CTL_BLK_WRITE | abi::CTL_NIC_CTL | abi::CTL_DRIVER_LOAD | abi::CTL_FIRMWARE_LOAD => {
            // From dom0's control data area, which root maps too.
            if h.guest(caller).and_then(|g| g.ctl_data()).is_none() { return Err(EINVAL); }
            resp.vals = host_op(h, req.op, a)?;
            Ok(())
        }
        abi::CTL_VM_CREATE => {
            let name = core::str::from_utf8(cstr(&req.data[..abi::CTL_NAME_MAX])).map_err(|_| EINVAL)?;
            let (ram, vcpus) = (a[0] as usize, a[1] as usize);
            // What guest::create would refuse for its value, which is no
            // lack of memory.
            if vcpus == 0 || vcpus > h.info.cores * 4 || vcpus > abi::MAX_VCPUS {
                return Err(EINVAL);
            }
            if !(crate::guest::RAM_MIN..=crate::guest::RAM_MAX).contains(&ram) {
                return Err(EINVAL);
            }
            if a[5] & !(abi::VM_CREATE_HVM | abi::VM_CREATE_SMT) != 0 {
                return Err(EINVAL);
            }
            let hvm = a[5] & abi::VM_CREATE_HVM != 0;
            // Its own SMT policy (0: the node's); keeping siblings idle is
            // the node's to say, a VM leases whole cores instead.
            let smt = match (a[5] & abi::VM_CREATE_SMT) >> abi::VM_CREATE_SMT_SHIFT {
                0 => None,
                v => Some(crate::sched::smt_of(v - 1).filter(|&s| s != crate::sched::Smt::NoSharing).ok_or(EINVAL)?),
            };
            let io_pool = if a[4] != 0 {
                a[4] as usize
            } else if hvm {
                l4h_host::hvm::IO_POOL_DEFAULT as usize
            } else {
                crate::guest::IO_POOL_DEFAULT
            };
            if !io_pool.is_power_of_two() || !(crate::guest::IO_POOL_MIN..=crate::guest::IO_POOL_MAX).contains(&io_pool) {
                return Err(EINVAL);
            }
            if hvm {
                // Its own bounds: it boots unmodified kernels.
                if a[2] != 0 || !(l4h_host::hvm::RAM_MIN..=l4h_host::hvm::RAM_MAX).contains(&(ram as u64)) || vcpus > l4h_host::hvm::MAX_VCPUS {
                    return Err(EINVAL);
                }
                if !crate::hvm::available(&h.info) {
                    return Err(ENODEV);
                }
                let cfg = GuestConfig { name, ram, vcpus, io_pool, vspaces: 0, ram_base: 0, dom0: false, hvm: true, smt };
                resp.vals[0] = h.create_guest(&cfg)? as u64;
                return Ok(());
            }
            // a[2]: optional VSpace pool size (0 = default: max(64, vcpus),
            // less when ASIDs run short, Vmmgr::default_vspaces; else
            // 64..=512 and at least vcpus).  a[3] is unused (guests'
            // objects come from their own RAM).
            let vspaces = if a[2] == 0 {
                h.default_vspaces(vcpus)
            } else {
                usize::try_from(a[2])
                    .ok()
                    .filter(|&n| (crate::guest::DEFAULT_VSPACES..=crate::guest::MAX_VSPACES).contains(&n) && n >= vcpus)
                    .ok_or(EINVAL)?
            };
            let kernel = h.kernel.as_ref().ok_or(ENOSYS)?;
            let (ram_base, initrd_gpa) = (kernel.ram_base, kernel.initrd_gpa());
            let cfg = GuestConfig {
                name,
                ram,
                vcpus,
                io_pool,
                vspaces,
                ram_base,
                dom0: false,
                hvm: false,
                smt,
            };
            let id = h.create_guest(&cfg)?;
            resp.vals[0] = id as u64;
            resp.vals[1] = initrd_gpa as u64;
            Ok(())
        }
        abi::CTL_VM_LOAD => {
            let id = vm_arg(a[0])?;
            let (dst, src, len) = (a[1] as usize, a[2] as usize, a[3] as usize);
            if id == caller || len as u64 > abi::CTL_LOAD_MAX {
                return Err(EINVAL);
            }
            // The source is dom0's control data area, which belongs to
            // the host: vmmgr never reads a guest's RAM.
            let from = h.guest(caller).and_then(|d0| d0.ctl_data()).ok_or(EINVAL)?;
            if src.checked_add(len).is_none_or(|end| end > abi::CTL_LOAD_MAX as usize) {
                return Err(EINVAL);
            }
            h.with_guest(id, |h, g| {
                if g.state != State::Created || g.vmm.is_some() {
                    return Err(EBUSY);
                }
                // Check the arena's fixed tables as well as host memory
                // before block_frames makes any objects.
                let (bytes, slots) = g.load_cost(dst, len).ok_or(EINVAL)?;
                if !h.can_afford(bytes, 0, slots) || !g.reserve(&mut h.alloc, bytes) {
                    return Err(ENOMEM);
                }
                // dom0 may change the bytes meanwhile: it only corrupts the
                // image it loads.
                let from = unsafe { from.add(src) };
                if g.load_ram(&mut h.alloc, &mut h.wins.a, dst, from, len) { Ok(()) } else { Err(EINVAL) }
            })
            .ok_or(ENOENT)?
        }
        abi::CTL_VM_START => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EINVAL);
            }
            let initrd = (a[1] as usize, a[2] as usize);
            let cmdline = cstr(&req.data);
            if h.guest(id).is_some_and(|g| g.hvm.is_some()) {
                return h.with_guest(id, |h, g| {
                    if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                        return Err(EBUSY);
                    }
                    // Its l4h-hvm, reserved before anything is filled, so
                    // that nothing after boot can be refused: its memory
                    // and the slots of its objects.
                    let bytes = g.start_bytes();
                    h.check_afford(bytes, 1, crate::hvm::start_slots(g))?;
                    if !g.reserve(&mut h.alloc, bytes) {
                        return Err(ENOMEM);
                    }
                    crate::hvm::boot(g, &mut h.alloc, (a[3], a[4]), (a[1], a[2]), a[5], cmdline)?;
                    h.spawn_vmm(g)
                })
                .ok_or(ENOENT)?;
            }
            h.with_guest(id, |h, g| {
                let kernel = h.kernel.as_ref().expect("guests run the host's kernel");
                // As the attach paths: not once it has a VMM, nor while
                // root attaches a device for it (it can start once that is
                // answered).  Before boot prepares it.
                if g.state != State::Created || g.vmm.is_some() || g.root_pending {
                    return Err(EBUSY);
                }
                // The boot blocks it fills with frames (as many as dom0
                // asks for) and its l4h-vmm: all of it reserved before
                // boot, which is done once, so that nothing after it can
                // be refused.
                let (bytes, slots) = g.boot_cost(kernel.end, initrd).ok_or(EINVAL)?;
                let bytes = bytes + g.start_bytes();
                h.check_afford(bytes, 1, slots)?;
                if !g.reserve(&mut h.alloc, bytes) {
                    return Err(ENOMEM);
                }
                if !crate::guest::boot(g, &mut h.alloc, &mut h.wins.a, &h.info, kernel, initrd, cmdline) {
                    return Err(EINVAL);
                }
                h.spawn_vmm(g)
            })
            .ok_or(ENOENT)?
        }
        abi::CTL_VM_DESTROY => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EPERM);
            }
            h.destroy_guest(id)
        }
        abi::CTL_VM_LIST => {
            let first = a[0] as usize;
            let per = abi::CTL_DATA_MAX / core::mem::size_of::<abi::CtlVm>();
            let mut n = 0;
            for g in h.guests.iter().skip(first).flatten() {
                if n == per {
                    break;
                }
                let mut vm = abi::CtlVm {
                    id: g.id as u32,
                    state: match g.state {
                        State::Created => abi::VM_CREATED,
                        State::Running => abi::VM_RUNNING,
                        State::Stopped => abi::VM_STOPPED,
                    },
                    vcpus: g.vcpus.len() as u32,
                    flags: if g.state == State::Stopped { g.stop_reason << abi::VM_FLAG_STOP_SHIFT } else { 0 }
                        | if g.hvm.is_some() { abi::VM_FLAG_HVM } else { 0 }
                        | (crate::sched::smt_abi(g.smt) as u32) << abi::VM_FLAG_SMT_SHIFT,
                    ram: (g.owned_ram() + crate::memd::hotplug(g.id).plugged as usize * abi::HP_SIZE) as u64,
                    name: [0; abi::CTL_NAME_MAX],
                };
                let nb = g.name.as_bytes();
                let k = nb.len().min(abi::CTL_NAME_MAX - 1);
                vm.name[..k].copy_from_slice(&nb[..k]);
                let sz = core::mem::size_of::<abi::CtlVm>();
                unsafe {
                    core::ptr::copy_nonoverlapping(&vm as *const abi::CtlVm as *const u8, resp.data.as_mut_ptr().add(n * sz), sz);
                }
                n += 1;
            }
            resp.vals[0] = n as u64;
            Ok(())
        }
        abi::CTL_BLK_ATTACH => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EINVAL);
            }
            if a[2] & !(abi::BLK_RO | abi::BLK_VOLATILE) != 0 {
                return Err(EINVAL);
            }
            let then = later(h);
            h.attach_disk(id, a[1] as usize, a[2], a[3], a[4], (0, 0), then).and(Err(DEFER))
        }
        abi::CTL_BLK_ATTACH_EXTENTS => {
            let id = vm_arg(a[0])?;
            // Zero is the internal sentinel for a window, so forwarding an
            // empty list would attach the whole disk instead.
            if id == caller || a[2] & !(abi::BLK_RO | abi::BLK_VOLATILE) != 0
                || !(1..=host::blk::MAX_EXTENTS as u64).contains(&a[4]) {
                return Err(EINVAL);
            }
            // Root reads the list from the data area.
            let then = later(h);
            h.attach_disk(id, a[1] as usize, a[2], 0, 0, (a[4], a[3]), then).and(Err(DEFER))
        }
        abi::CTL_CONSOLE_READ => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            let ring = g.console_ring();
            // The VMM's to write: taken once, and the bytes after it.
            let head = unsafe { (*ring).head.load(Ordering::Acquire) };
            let off = a[1].min(head);
            let start = off.max(head.saturating_sub(host::CONSOLE_RING_DATA as u64));
            let n = (head - start).min(abi::CTL_DATA_MAX as u64) as usize;
            // Not gated by a flag: a guest's console output is diagnostic,
            // not secret (DESIGN.md §10.2, Flags), and logd has it anyway.
            for i in 0..n {
                let idx = (start as usize + i) % host::CONSOLE_RING_DATA;
                resp.data[i] = unsafe { addr_of!((*ring).data[idx]).read_volatile() };
            }
            resp.vals = [start + n as u64, n as u64, start - off, 0, 0, 0];
            Ok(())
        }
        abi::CTL_USB_ATTACH => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EINVAL);
            }
            h.attach_usb(id, a[1] as usize)
        }
        abi::CTL_GPU_ATTACH => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EINVAL);
            }
            h.attach_gpu(id, a[1], a[2])
        }
        abi::CTL_GPU_READ => {
            // Into dom0's control data area, which belongs to the host.
            let to = h.guest(caller).and_then(|d0| d0.ctl_data()).ok_or(EINVAL)? as *mut u8;
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            resp.vals = crate::gpu::read(g, a[1], to)?;
            Ok(())
        }
        abi::CTL_CONSOLE_WRITE => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            let len = (a[1] as usize).min(abi::CTL_DATA_MAX);
            if let Some(t) = &h.flags { t.act(g, caller, abi::FLAG_CONSOLE_IN, len != 0)?; }
            let hvm = g.hvm.is_some();
            let p = g.console_page();
            unsafe {
                let mut head = addr_of!((*p).in_head).read_volatile();
                let tail = addr_of!((*p).in_tail).read_volatile();
                // Both indices are in the guest's page: the guest may have
                // written anything there.
                let room = abi::CONSOLE_IN_SIZE.saturating_sub(head.wrapping_sub(tail) as usize);
                let n = len.min(room);
                for &c in &req.data[..n] {
                    addr_of_mut!((*p).input[head as usize % abi::CONSOLE_IN_SIZE]).write_volatile(c);
                    head = head.wrapping_add(1);
                }
                fence(Ordering::Release);
                addr_of_mut!((*p).in_head).write_volatile(head);
                resp.vals[0] = n as u64;
            }
            // An HVM guest's UART takes it in from its l4h-hvm.
            if hvm && len != 0 {
                let id = vm_arg(a[0])?;
                h.with_guest(id, |h, g| crate::hvm::signal(g, &mut h.alloc));
            }
            Ok(())
        }
        abi::CTL_VM_TRUST => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            let t = h.flags.as_ref().ok_or(ENOSYS)?;
            let flags = t.flags(g);
            // An entry the flags server was writing at every look says
            // nothing of the guest: not "all tainted and sealed".
            if flags.unavailable() {
                return Err(EAGAIN);
            }
            resp.vals[0] = flags.taint[0];
            resp.vals[1] = flags.seal[0];
            Ok(())
        }
        abi::CTL_NIC_CREATE => {
            let id = vm_arg(a[0])?;
            if id == caller {
                return Err(EINVAL);
            }
            let switch = u32::try_from(a[1]).map_err(|_| EINVAL)?;
            resp.vals[0] = h.create_nic(id, switch, a[2], a[3], false)?;
            Ok(())
        }
        abi::CTL_VM_SET_SCHED => {
            let id = vm_arg(a[0])?;
            let cap = u32::try_from(a[1]).ok().filter(|&c| c <= 100).ok_or(EINVAL)?;
            crate::sched::set_cap(h, id, cap)
        }
        abi::CTL_VM_SHUTDOWN => {
            let id = vm_arg(a[0])?;
            let how = u32::try_from(a[1]).ok().filter(|&p| p as u64 == abi::POWER_OFF || p as u64 == abi::POWER_REBOOT).ok_or(EINVAL)?;
            let g = h.guests.get(id).and_then(|g| g.as_ref()).ok_or(ENOENT)?;
            if g.state != State::Running {
                return Err(EBUSY);
            }
            unsafe { addr_of_mut!((*g.console_page()).power_request).write_volatile(how + 1) };
            if g.hvm.is_some() {
                // Its l4h-hvm presses the guest's ACPI power button.
                h.with_guest(id, |h, g| crate::hvm::signal(g, &mut h.alloc));
            } else {
                // The console is device 0.
                g.raise_event(&mut h.alloc, crate::guest::dev_event(0));
            }
            Ok(())
        }
        abi::CTL_VM_STATS => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            resp.vals[0] = g.vcpus.iter().map(|v| v.usage as u64).sum::<u64>() + g.vmm_usage as u64;
            resp.vals[1] = g.cpu_cap_pct as u64;
            Ok(())
        }
        abi::CTL_VM_SET_MEM => {
            let id = vm_arg(a[0])?;
            h.with_guest(id, |h, g| {
                if g.hvm.is_some() {
                    return Err(EOPNOTSUPP);
                }
                if g.mem_dev.is_none() {
                    return Err(EINVAL);
                }
                // In hotplug blocks above its boot RAM.
                let above = a[1].saturating_sub(g.owned_ram() as u64);
                let blocks = above.div_ceil(abi::HP_SIZE as u64).min(g.hp_count as u64) as usize;
                if !crate::memd::set_target(&h.alloc, id, blocks) {
                    return Err(EINVAL);
                }
                // Before it runs, its VMM reads the target when it starts.
                if g.vmm.is_some() {
                    g.signal_vmm(&mut h.alloc, &l4h_host::wiring::VMMGR_VMM);
                }
                Ok(())
            })
            .ok_or(ENOENT)?
        }
        abi::CTL_VM_MEM_INFO => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            let hp = crate::memd::hotplug(g.id);
            let hp_size = abi::HP_SIZE as u64;
            resp.vals[0] = g.owned_ram() as u64;
            resp.vals[1] = g.hp_count as u64 * hp_size;
            resp.vals[2] = hp.target as u64 * hp_size;
            resp.vals[3] = hp.plugged as u64 * hp_size;
            // The host's free pool, the same for every VM.
            let (reported, clean) = crate::memd::pool();
            resp.vals[4] = reported;
            resp.vals[5] = clean;
            Ok(())
        }
        abi::CTL_VM_VCPU_STATS => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            let first = usize::try_from(a[1]).map_err(|_| EINVAL)?;
            let sz = core::mem::size_of::<abi::CtlVcpuStat>();
            let mut n = 0;
            for v in g.vcpus.iter().skip(first).take(abi::CTL_DATA_MAX / sz) {
                let s = abi::CtlVcpuStat { core: v.core as u32, usage: v.usage, steal_ns: v.steal_ns };
                unsafe {
                    core::ptr::copy_nonoverlapping(&s as *const abi::CtlVcpuStat as *const u8, resp.data.as_mut_ptr().add(n * sz), sz);
                }
                n += 1;
            }
            resp.vals[0] = n as u64;
            (resp.vals[1], resp.vals[2]) = match (g.vmm.is_some() && g.state != State::Stopped, g.vmm_limits) {
                (true, Some((core, _))) => (core as u64, g.vmm_usage as u64),
                _ => (u64::MAX, u64::MAX),
            };
            Ok(())
        }
        abi::CTL_VM_INFO => {
            let g = h.guest(vm_arg(a[0])?).ok_or(ENOENT)?;
            for (v, vcpu) in g.vcpus.iter().take(6).enumerate() {
                resp.vals[v] = vcpu.core as u64;
            }
            Ok(())
        }
        _ => Err(ENOSYS),
    }
}
