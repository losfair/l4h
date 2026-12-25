// SPDX-License-Identifier: BSD-2-Clause

//! l4hctl: command-line client of the l4h control API (DESIGN.md §10.1).

use std::io::{self, Write};
use std::process::exit;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use l4hctl::*;

mod mkcheck;
mod split;

struct CreateOpts {
    name: String,
    mem: u64,
    vcpus: u64,
    initrd: Option<String>,
    cmdline: String,
    disks: Vec<(u64, u64, u64, u64)>,
    volumes: Vec<(u64, u64, Vec<(u64, u64)>)>,
    io_pool: u64,
    vspaces: u64,
    nics: Vec<NicSpec>,
    gpu: Option<(u64, u64)>,
    usbs: Vec<u64>,
    /// An HVM guest's kernel (--hvm --kernel).
    kernel: Option<String>,
    /// Its own SMT policy (--smt), SMT_*; None: the host's.
    smt: Option<u64>,
}

/// Where the PV on `disk` starts: dom0's only window on it, which holds
/// the PV's label and metadata.
fn dom0_pv_start(ctl: &Ctl, disk: u64) -> Result<u64> {
    let windows: Vec<_> = ctl.disk_attachments(disk)?.into_iter().filter(|a| a.vm == 0).collect();
    match &windows[..] {
        [w] => Ok(w.start),
        _ => err(format!("disk {disk}: dom0 has {} windows on it; give the PV's start (pv-start=)", windows.len())),
    }
}

fn cmd_create(ctl: &Ctl, o: &CreateOpts) -> Result<u64> {
    let initrd = match &o.initrd {
        Some(p) => read_file(p)?,
        None => Vec::new(),
    };
    let kernel = match &o.kernel {
        Some(p) => Some(read_file(p)?),
        None => None,
    };
    let (vm, macs) = ctl.create_vm_smt(&VmSpec {
        name: &o.name,
        mem: o.mem,
        vcpus: o.vcpus,
        initrd: &initrd,
        cmdline: &o.cmdline,
        disks: o.disks.clone(),
        volumes: o.volumes.clone(),
        io_pool: o.io_pool,
        vspaces: o.vspaces,
        nics: o.nics.clone(),
        gpu: o.gpu,
        usbs: o.usbs.clone(),
        kernel: kernel.as_deref(),
    }, o.smt)?;
    for (n, mac) in o.nics.iter().zip(macs) {
        eprintln!("vm {vm}: nic on switch {}, mac {}", n.switch, fmt_mac(mac));
    }
    Ok(vm)
}

/// A USB controller named by its PCI address (bus:dev.fn) or index.
fn usb_index(ctl: &Ctl, v: &str) -> Result<u64> {
    if !v.contains(':') {
        return parse_num(v);
    }
    let bdf = (|| {
        let (bus, rest) = v.split_once(':')?;
        let (dev, func) = rest.split_once('.')?;
        let (b, d, f) = (u16::from_str_radix(bus, 16).ok()?, u16::from_str_radix(dev, 16).ok()?, u16::from_str_radix(func, 16).ok()?);
        (b < 256 && d < 32 && f < 8).then_some(b << 8 | d << 3 | f)
    })().ok_or(Error(format!("--usb: {v}: not a PCI address")))?;
    let list = ctl.usbs()?;
    list.iter().position(|u| u.bdf == bdf).map(|i| i as u64).ok_or(Error(format!("--usb: no xHCI controller at {v}")))
}

fn cmd_console(ctl: &Ctl, vm: u64, follow: bool, until: Option<&str>, timeout: Option<Duration>) -> Result<bool> {
    if ctl.vm_trust(vm).is_ok_and(|(_, seal)| seal & 1 != 0) {
        eprintln!("input sealed by the guest");
    }
    let start = Instant::now();
    let mut off = 0u64;
    let mut seen = Vec::new();
    let out = io::stdout();
    loop {
        let r = ctl.call(CTL_CONSOLE_READ, &[vm, off], &[], &[])?;
        let n = r.vals[1] as usize;
        if r.vals[2] != 0 {
            eprintln!("[l4hctl: {} console bytes lost]", r.vals[2]);
        }
        off = r.vals[0];
        let mut o = out.lock();
        let _ = o.write_all(&r.data[..n]);
        let _ = o.flush();
        if let Some(u) = until {
            seen.extend_from_slice(&r.data[..n]);
            if seen.windows(u.len()).any(|w| w == u.as_bytes()) {
                return Ok(true);
            }
            if seen.len() > 2 * u.len() + 4096 {
                seen.drain(..seen.len() - u.len());
            }
        }
        if n == 0 {
            if !follow && until.is_none() {
                return Ok(true);
            }
            if timeout.is_some_and(|t| start.elapsed() > t) {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn cmd_logs(ctl: &Ctl, follow: bool) -> Result<()> {
    let (mut cursor, mut end) = (0, 0);
    let out = io::stdout();
    loop {
        let (next, data, lost, snapshot) = ctl.logs_read(cursor, end)?;
        if lost != 0 {
            eprintln!("[l4hctl: {lost} host log records unavailable (overwritten or incomplete)]");
        }
        let mut o = out.lock();
        o.write_all(&data).and_then(|_| o.flush()).map_err(|e| Error(e.to_string()))?;
        drop(o);
        cursor = next;
        if !follow {
            if cursor == snapshot { return Ok(()); }
            end = snapshot;
            // Short of the snapshot's end with nothing read: a record of it
            // is still being written (DESIGN.md §10, "Host log").  Read on
            // once it can be done, not in a loop of empty reads meanwhile.
            if data.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        } else if cursor == snapshot {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

const USAGE: &str = "usage: l4hctl <command>
  version                      running host's build version
  logs [--follow]              retained host diagnostics, faults and VM stops
  info [--free-bytes]          host resources (or only the free bytes)
  iommu                        IOMMU state: DMA and interrupts confined,
                               devices, logged faults
  host-reboot                  reset the machine (every guest stops; sync
                               dom0's disks first); on a multikernel
                               machine, partition 0's dom0 only
  hvm-layout KERNEL [--initrd F] --mem MB
                               where `create --hvm` loads these files in a
                               VM of MB: the addresses in its launch digest
                               (tools/l4h-attest.py measure --hvm)
  mk-check [--xapic] [L4H-MK.CONF]
                               check a multikernel split against this
                               machine, from native Linux (default
                               /boot/efi/l4h/l4h-mk.conf); --xapic for the
                               xAPIC kernel variants
  mk-check --cpus              the machine's CPUs as the split counts them
                               (MADT order, APIC ID, SRAT domain, Linux node)
  rtc-set [UNIX_SECONDS]       set the machine RTC in UTC (default: dom0's
                               current time, e.g. after NTP synchronizes)
  dashboard-title [TITLE]      text of the title bar on the host's screen
                               (up to 32 printable ASCII characters;
                               default: l4h again), until the host reboots
  disks                        host disks, owners, capacities and attachments
  pci [--json]                 host PCI functions, IDs, class and service owner
  usb [--json]                 host xHCI controllers: ports, state (firmware
                               until a VM is given one, then idle or vm N)
  disk-discard DISK START SECTORS discard an unattached region
  disk-zero DISK START SECTORS zero an unattached region
  disk-write DISK START FILE   seed an unattached region, then flush
  lv-extents DISK VG/LV [--pv-start SECTOR]
                               extents of a linear LVM volume on DISK, whose
                               PV starts at SECTOR (default: dom0's only
                               window on DISK, the PV's metadata)
  list (or vms)                VMs and their host seals
  create NAME [--initrd F] [--mem MB] [--vcpus N]
         [--cmdline S] [--disk I[,ro][,volatile][,start=SECTOR][,sectors=N]]...
                               create and start a VM, which runs the
                               host's kernel; prints its id (volatile: the
                               guest sees no write cache and never flushes)
         [--smt shared|exclusive-core|exclusive-core-paired]
                               how its vCPUs share physical cores (default:
                               the host's l4h.conf smt_policy); exclusive-core
                               leases whole cores no other VM uses, one vCPU
                               each (-paired: two, on the siblings), and fails
                               when too few cores are free
         [--hvm --kernel F]    an HVM VM (x86-64, VT-x or AMD-V), which runs
                               the unmodified kernel F (a bzImage or an ELF
                               vmlinux) with virtio-pci disks and NICs and a
                               16550 UART for its console (default cmdline
                               console=ttyS0); no --gpu, --usb or mem
         [--disk I[,ro][,volatile],extents=START:N+START:N...]...
                               a disk made of extents of disk I, in order
         [--lv I:VG/LV[,ro][,volatile][,pv-start=SECTOR]]...
                               a linear LVM volume on disk I (see
                               lv-extents); disks of extents come last
         [--nic SWITCH[,mac=MAC][,nolock][,isolated][,ipfilter][,ip=PREFIX]...]...
                               ipfilter: send only IP and ARP from the
                               addresses given (ip=, which implies it, or
                               ip add), and act as no router or DHCP server
         [--io-pool MB]        device I/O buffer pool (power of two, 1-256;
                               default 4, or room for the GPU's buffers)
         [--vspaces N]         process VSpace pool size for a PV guest (64-512;
                               default 64)
         [--gpu WxH]           a virtio-gpu display of W x H pixels
         [--usb BUS:DEV.FN|I]... a whole xHCI controller, its ports and
                               every device behind them (see usb); the
                               default I/O pool grows 4 MiB for each
  shutdown VM [--reboot]       ask the VM to shut down (or reboot) cleanly
  destroy VM                   stop a VM and free its resources
  sched VM CAP                 cap each vCPU of VM at CAP% of a core (0: none)
  mem VM [MB] [--wait[=SECS]]  memory of VM (boot/target/plugged/region, MiB);
                               with MB, plug or unplug 128 MiB hotplug blocks
                               until it has MB; --wait for the guest to get
                               there (default 60 s)
  cores VM                     host core of each vCPU of VM
  top                          CPU use of each VM
  cpus                         CPU use of each host core, by the VMs on it
  nics | nic list              host NICs: driver, state, trust
  nic bind NIC [DRIVER]        drive NIC with DRIVER (default: the first
                               driver that matches); rebinds a bound NIC
  nic unbind NIC | nic restart NIC
  nic ctl NIC HEX              a control message for NIC's driver (bytes
                               in hex); prints the answer in hex
  driver list                  NIC drivers: name, origin, SHA-256
  driver load FILE             load a NIC driver image (refused unless the
                               host confines NIC drivers)
  firmware list                firmware blobs dom0 loaded: name, size, SHA-256
  firmware wanted              firmware the NICs' drivers ask for and the
                               host lacks, a name a line
  firmware load NAME FILE      give the drivers firmware NAME (refused unless
                               the host confines NIC drivers; drivers that
                               ask for it restart)
  switch-create                create an L2 switch; prints its id
  uplink SWITCH NIC            make host NIC the uplink of SWITCH
  switch SWITCH                ports and counters of SWITCH
  ep set SWITCH MAC|VM:NIC|uplink [--peer MAC|gw]
                               a steering endpoint: an address on SWITCH
                               and the gateway (default: dom0's) its
                               steered traffic comes from; prints its id
  ep del EP | ep list
  steer set EP IP[/PROTO[:PORT]] --to VM:NIC|PORT
                               send EP's traffic for IP (PROTO: tcp, udp,
                               icmp, esp or a number) to a guest port,
                               rewriting only MACs; prints the rule's id
  steer del RULE | steer list
  ip add|del VM:NIC|PORT PREFIX...
                               let a filtered port (--nic ...,ipfilter) send
                               from IP[/LEN] (default: the one address), or
                               no longer
  ip list [VM:NIC|PORT]        filtered ports and their prefixes
  console VM [--follow] [--until STR] [--timeout SECS]
                               print the VM's console output
  screenshot VM FILE           save the VM's display as a PPM image
  send VM [--wait PAT [--timeout SECS]] TEXT
                               type TEXT (plus newline) on the VM's console;
                               with --wait, print the time until PAT appears
In any guest:
  kernel [--json] [--key KEY]  what the host's kernel found and chose at
                               boot (FL4's seL4_KernelConfig): cores,
                               virtualization, mitigations and their MSRs,
                               CPU features; KEY one key, by its libsel4
                               name (VirtBackend) or number (0x0100)
In any guest (flags work without a TPM):
  attest flags                show taint and seal bit lists
  attest seal FLAG...         seal console-in or bits 128-255
  attest act [--seal] BIT...   act on bits 128-255; --seal takes them once;
                               a refusal exits with status 1
  attest report [HEX] [-o F]   report on this guest with HEX (up to 64
                               bytes) as its data; hex, or binary to F
  attest evidence [-o F]       the host evidence; hex, or binary to F
  attest event-log [-o F]      the host's UEFI TPM event log (raw TCG2
                               format); hex, or binary to F
  attest activate F            decrypt the credential F (tpm2_makecredential
                               format) for the host's attestation key
  attest providers             what reports are bound to: tpm, tdx,
                               tpm,tdx or none
  attest tdx-evidence [-o F]   the host's Intel TDX evidence; hex, or
                               binary to F
  attest tdx-event-log [-o F]  the host's CC event log (CCEL, SHA-384);
                               hex, or binary to F
  attest tdx-quote [HEX] [-o F]
                               a fresh TDX quote over a report on this
                               guest with HEX (up to 64 bytes); hex, or
                               binary to F";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return err(format!("bad hex: {s}"));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error(format!("bad hex: {s}")))).collect()
}

/// `kernel [--json] [--key KEY]`: needs no /dev/l4hctl.
fn cmd_kernel(args: &[String]) -> Result<i32> {
    let usage = "kernel [--json] [--key KEY]";
    let (mut json, mut key) = (false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--key" => key = Some(kernel::parse_key(it.next().ok_or(Error(usage.into()))?)?),
            _ => return err(usage),
        }
    }
    let mut dev = kernel::Dev::open()?;
    let Some(id) = key else {
        let answers = dev.all()?;
        if json {
            println!("{}", kernel::render_json(&answers));
        } else {
            print!("{}", kernel::render(&answers));
        }
        return Ok(0);
    };
    let Some(v) = dev.get(id)? else {
        return err(format!("the host's kernel has no key {id:#06x} (one it does not know, or of the other architecture)"));
    };
    // What decides how it reads: the architecture, the MSRs read.
    let mut context = Vec::new();
    for k in [0x0001, 0x030b] {
        if let Some(c) = dev.get(k)? {
            context.push((k, c));
        }
    }
    if json {
        println!("{}", kernel::json_key(id, v, &context));
    } else {
        match kernel::find(id) {
            Some(k) => println!("{} {}", k.name, kernel::describe(k, v, &context)),
            None => println!("{id:#06x} {v:#x}"),
        }
    }
    Ok(0)
}

/// `attest ...`: these need no /dev/l4hctl.
fn cmd_attest(args: &[String]) -> Result<i32> {
    let (mut out, mut pos) = (None, Vec::new());
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "-o" {
            out = Some(it.next().ok_or(Error("-o: missing file".into()))?.clone());
        } else {
            pos.push(a.as_str());
        }
    }
    let action = args.first().map(String::as_str);
    if action == Some("providers") {
        if out.is_some() || !pos.is_empty() { return err("attest providers takes no arguments"); }
        println!("{}", attest::providers()?);
        return Ok(0);
    }
    if matches!(action, Some("flags" | "seal" | "act")) {
        if out.is_some() { return err("flags commands print bit lists; -o is for reports, evidence and the event log"); }
        let f = match action {
            Some("flags") if pos.is_empty() => attest::flags()?,
            Some("seal") if !pos.is_empty() => attest::seal(&attest::bitmap(&pos)?)?,
            Some("act") => {
                let seal = pos.first() == Some(&"--seal");
                let bits = if seal { &pos[1..] } else { &pos[..] };
                if bits.is_empty() { return err("act: missing bits"); }
                attest::act(&attest::bitmap(bits)?, seal)?
            }
            _ => return err("attest flags | seal FLAG... | act [--seal] BIT..."),
        };
        println!("taint={} seal={}", attest::format_bits(&f.taint), attest::format_bits(&f.seal));
        return Ok(0);
    }
    let result = match (args.first().map(|s| s.as_str()), pos.as_slice()) {
        (Some("report"), []) => attest::report(&[])?,
        (Some("report"), [data]) => attest::report(&unhex(data)?)?,
        (Some("evidence"), []) => attest::evidence()?,
        (Some("event-log"), []) => attest::event_log()?,
        (Some("activate"), [file]) => attest::activate(&read_file(file)?)?,
        (Some("tdx-evidence"), []) => attest::tdx_evidence()?,
        (Some("tdx-event-log"), []) => attest::tdx_event_log()?,
        (Some("tdx-quote"), []) => attest::tdx_quote(&[])?,
        (Some("tdx-quote"), [data]) => attest::tdx_quote(&unhex(data)?)?,
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    };
    match out {
        Some(f) => std::fs::write(&f, &result).map_err(|e| Error(format!("{f}: {e}")))?,
        None => println!("{}", hex(&result)),
    }
    Ok(0)
}

/// Every guest port: (port, vm, switch, MAC), by port.
fn all_ports(ctl: &Ctl) -> Result<Vec<(u64, u64, u64, u64)>> {
    let mut out = Vec::new();
    // Switches are numbered from 0 and never deleted.
    for sw in 0.. {
        let Ok((ports, _)) = ctl.switch_info(sw) else { break };
        out.extend(ports.iter().map(|p| (p.port as u64, p.vm as u64, sw, p.mac)));
    }
    out.sort();
    Ok(out)
}

/// `VM:NIC`: the VM's NIC-th port, in port order.
fn vm_port(ctl: &Ctl, s: &str) -> Result<Option<(u64, u64, u64)>> {
    let Some((vm, nic)) = s.split_once(':') else { return Ok(None) };
    let (vm, nic) = (parse_num(vm)?, parse_num(nic)? as usize);
    let ports: Vec<_> = all_ports(ctl)?.into_iter().filter(|p| p.1 == vm).collect();
    let p = ports.get(nic).ok_or(Error(format!("{s}: vm {vm} has no nic {nic}")))?;
    Ok(Some((p.0, p.2, p.3)))
}

/// The MAC of dom0's default gateway, on its interface with one of `macs`
/// (from /proc/net/route and /proc/net/arp).
fn gateway_mac(macs: &[u64]) -> Result<u64> {
    let read = |f: &str| std::fs::read_to_string(f).map_err(|e| Error(format!("{f}: {e}")));
    let route = read("/proc/net/route")?;
    let arp = read("/proc/net/arp")?;
    for l in route.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            continue;
        }
        let ifmac = read(&format!("/sys/class/net/{}/address", f[0])).and_then(|m| parse_mac(m.trim()));
        if !ifmac.is_ok_and(|m| macs.contains(&m)) {
            continue;
        }
        let gw = u32::from_str_radix(f[2], 16).map_err(|_| Error("bad /proc/net/route".into()))?;
        let gw = std::net::Ipv4Addr::from(gw.swap_bytes()).to_string();
        for a in arp.lines().skip(1) {
            let g: Vec<&str> = a.split_whitespace().collect();
            if g.len() >= 6 && g[0] == gw && g[5] == f[0] && g[3] != "00:00:00:00:00:00" {
                return parse_mac(g[3]);
            }
        }
        return err(format!("no neighbour entry for gateway {gw} on {}: reach it once, or give --peer MAC", f[0]));
    }
    err("dom0 has no default route on that switch: give --peer MAC")
}

/// A NUL-terminated string at the start of `b`.
fn cstr_at(b: &[u8]) -> &str {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    std::str::from_utf8(&b[..n]).unwrap_or("?")
}

fn cmd_nic(ctl: &Ctl, args: &[String]) -> Result<()> {
    let nic = |i: usize| -> Result<u64> { parse_num(args.get(i).ok_or(Error("nic: missing NIC".into()))?) };
    match args.first().map(String::as_str) {
        Some("list") => {
            let n = ctl.call(CTL_HOST_INFO, &[], &[], &[])?.vals[5];
            for i in 0..n {
                let r = ctl.call(CTL_NIC_INFO, &[i], &[], &[])?;
                let (bdf, s) = (r.vals[0], r.vals[3]);
                let sw = if r.vals[1] == u64::MAX { "-".to_string() } else { format!("switch {}", r.vals[1]) };
                let state = ["unbound", "starting", "up", "restarting", "failed"].get((s & 0xff) as usize).copied().unwrap_or("?");
                let trust = match s >> 8 & 0xff { 1 => "confined", 2 => "trusted (not confined)", _ => "-" };
                let driver = cstr_at(&r.data);
                let why = cstr_at(&r.data[driver.len() + 1..]);
                println!(
                    "nic {i}: pci {:02x}:{:02x}.{} {:04x}:{:04x}, driver {}, {state}, {trust}, mac {}, uplink of {sw}, {} restarts{}",
                    bdf >> 8, (bdf >> 3) & 0x1f, bdf & 7, r.vals[4] & 0xffff, r.vals[4] >> 16 & 0xffff,
                    if driver.is_empty() { "-" } else { driver }, fmt_mac(r.vals[2]), s >> 32 & 0xffff,
                    if why.is_empty() { String::new() } else { format!(" (last: {why})") }
                );
            }
        }
        Some("bind") => {
            let mut name = [0u8; 16];
            let d = args.get(2).map_or("", String::as_str).as_bytes();
            if d.len() > 15 {
                return err("nic bind: driver name too long");
            }
            name[..d.len()].copy_from_slice(d);
            let w = |k: usize| u64::from_le_bytes(name[k..k + 8].try_into().unwrap());
            ctl.call(CTL_NIC_BIND, &[nic(1)?, w(0), w(8)], &[], &[])?;
        }
        Some("unbind") => {
            ctl.call(CTL_NIC_UNBIND, &[nic(1)?], &[], &[])?;
        }
        Some("restart") => {
            ctl.call(CTL_NIC_RESTART, &[nic(1)?], &[], &[])?;
        }
        Some("test-panic") => {
            ctl.call(CTL_NIC_TEST, &[nic(1)?, 1], &[], &[])?;
        }
        Some("test-hang") => {
            ctl.call(CTL_NIC_TEST, &[nic(1)?, 2], &[], &[])?;
        }
        Some("ctl") => {
            let hex = args.get(2).ok_or(Error("nic ctl: missing HEX".into()))?;
            let bytes = (0..hex.len() / 2)
                .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16))
                .collect::<std::result::Result<Vec<u8>, _>>()
                .map_err(|_| Error("nic ctl: not hex".into()))?;
            let n = nic(1)?;
            ctl.call(CTL_NIC_CTL, &[n, 0, bytes.len() as u64], &[], &bytes)?;
            let r = ctl.call(CTL_NIC_CTL_READ, &[n], &[], &[])?;
            let out: String = r.data[..r.vals[0] as usize].iter().map(|b| format!("{b:02x}")).collect();
            println!("{out}");
        }
        _ => return err("nic list | nic bind NIC [DRIVER] | nic unbind NIC | nic restart NIC | nic ctl NIC HEX"),
    }
    Ok(())
}

/// A firmware name as dom0 may look it up under /lib/firmware: no empty,
/// `.` or `..` component, no absolute path, plain characters.
fn firmware_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() < FIRMWARE_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+/".contains(&b))
        && name.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn cmd_firmware(ctl: &Ctl, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") => {
            for i in 0.. {
                let Ok(r) = ctl.call(CTL_FIRMWARE_INFO, &[i], &[], &[]) else { break };
                let sha: String = r.data[FIRMWARE_NAME..FIRMWARE_NAME + 32].iter().map(|b| format!("{b:02x}")).collect();
                println!("firmware {i}: {}, {} bytes, sha256 {sha}", cstr_at(&r.data[..FIRMWARE_NAME]), r.vals[0]);
            }
        }
        Some("wanted") => {
            for i in 0.. {
                let Ok(r) = ctl.call(CTL_FIRMWARE_WANTED, &[i], &[], &[]) else { break };
                let name = cstr_at(&r.data[..FIRMWARE_NAME]);
                // The name comes from a driver's manifest: dom0 opens it as
                // a path, so only plain ones are printed.
                if firmware_name_ok(name) {
                    println!("{name}");
                } else {
                    eprintln!("l4hctl: firmware name {name:?} skipped: not a plain path");
                }
            }
        }
        Some("load") => {
            let (Some(name), Some(path)) = (args.get(1), args.get(2)) else {
                return err("firmware load: NAME FILE");
            };
            if !firmware_name_ok(name) {
                return err(format!("firmware load: {name:?} is not a firmware name"));
            }
            let blob = std::fs::read(path).map_err(|e| Error(format!("{path}: {e}")))?;
            if blob.is_empty() || FIRMWARE_NAME + blob.len() > CTL_LOAD_MAX {
                return err(format!("{path}: empty, or larger than {} bytes", CTL_LOAD_MAX - FIRMWARE_NAME));
            }
            let mut buf = vec![0u8; FIRMWARE_NAME];
            buf[..name.len()].copy_from_slice(name.as_bytes());
            buf.extend_from_slice(&blob);
            let r = ctl.call(CTL_FIRMWARE_LOAD, &[0, buf.len() as u64], &[], &buf)?;
            println!("{}", r.vals[0]);
        }
        _ => return err("firmware list | firmware wanted | firmware load NAME FILE"),
    }
    Ok(())
}

fn cmd_driver(ctl: &Ctl, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") => {
            for i in 0.. {
                let Ok(r) = ctl.call(CTL_DRIVER_INFO, &[i], &[], &[]) else { break };
                let sha: String = r.data[16..48].iter().map(|b| format!("{b:02x}")).collect();
                let origin = if r.vals[0] & 1 != 0 { "boot bundle" } else { "loaded" };
                let class = match r.vals[0] >> 8 & 0xff { 1 => "ethernet", 2 => "wifi", _ => "?" };
                println!("driver {i}: {}, {class}, {origin}, {} devices, sha256 {sha}", cstr_at(&r.data[..16]), r.vals[0] >> 16 & 0xffff);
            }
        }
        Some("load") => {
            let path = args.get(1).ok_or(Error("driver load: missing FILE".into()))?;
            let image = std::fs::read(path).map_err(|e| Error(format!("{path}: {e}")))?;
            if image.len() > CTL_LOAD_MAX {
                return err(format!("{path}: larger than {} bytes", CTL_LOAD_MAX));
            }
            let r = ctl.call(CTL_DRIVER_LOAD, &[0, image.len() as u64], &[], &image)?;
            println!("{}", r.vals[0]);
        }
        _ => return err("driver list | driver load FILE"),
    }
    Ok(())
}

fn cmd_ep(ctl: &Ctl, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("set") if args.len() >= 3 => {
            let sw = parse_num(&args[1])?;
            let (ports, uplink) = ctl.switch_info(sw)?;
            let uplink_mac = match uplink {
                Some(n) => Some(ctl.call(CTL_NIC_INFO, &[n], &[], &[])?.vals[2]),
                None => None,
            };
            let mac = match args[2].as_str() {
                "uplink" => uplink_mac.ok_or(Error(format!("switch {sw} has no uplink")))?,
                a if a.matches(':').count() == 1 => {
                    let (_, psw, mac) = vm_port(ctl, a)?.unwrap();
                    if psw != sw {
                        return err(format!("{a} is on switch {psw}, not {sw}"));
                    }
                    mac
                }
                a => parse_mac(a)?,
            };
            let peer = match &args[3..] {
                [] => None,
                [p, v] if p == "--peer" && v == "gw" => None,
                [p, v] if p == "--peer" => Some(parse_mac(v)?),
                _ => return err("ep set SWITCH MAC|VM:NIC|uplink [--peer MAC|gw]"),
            };
            let peer = match peer {
                Some(p) => p,
                None => {
                    let macs: Vec<u64> = ports.iter().map(|p| p.mac).chain(uplink_mac).collect();
                    gateway_mac(&macs)?
                }
            };
            println!("{}", ctl.ep_set(sw, mac, peer)?);
        }
        Some("del") if args.len() == 2 => ctl.ep_del(parse_num(&args[1])?)?,
        Some("list") if args.len() == 1 => {
            println!("{:>3} {:>6} {:<17} {:<17}", "EP", "SWITCH", "MAC", "PEER");
            for e in ctl.ep_list()? {
                println!("{:>3} {:>6} {:<17} {:<17}", e.id, e.sw, fmt_mac(e.mac), fmt_mac(e.peer));
            }
        }
        _ => return err("ep set SWITCH MAC|VM:NIC|uplink [--peer MAC|gw] | ep del EP | ep list"),
    }
    Ok(())
}

/// A guest port: `VM:NIC` or its number.
fn port_arg(ctl: &Ctl, s: &str) -> Result<u64> {
    match vm_port(ctl, s)? {
        Some((port, _, _)) => Ok(port),
        None => parse_num(s),
    }
}

fn cmd_ip(ctl: &Ctl, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some(op @ ("add" | "del")) if args.len() >= 3 => {
            let port = port_arg(ctl, &args[1])?;
            for a in &args[2..] {
                let p = IpPrefix::parse(a)?;
                if op == "add" { ctl.ip_add(port, &p)? } else { ctl.ip_del(port, &p)? }
            }
        }
        Some("list") if args.len() <= 2 => {
            let ports = all_ports(ctl)?;
            let only = args.get(1).map(|a| port_arg(ctl, a)).transpose()?;
            println!("{:>4} {:>3} {:<17} PREFIXES", "PORT", "VM", "MAC");
            for &(port, vm, _, mac) in ports.iter().filter(|p| only.is_none_or(|o| o == p.0)) {
                let (on, ips) = ctl.ip_list(port)?;
                if !on {
                    if only.is_some() {
                        println!("{port:>4} {vm:>3} {:<17} (not filtered)", fmt_mac(mac));
                    }
                    continue;
                }
                let ips: Vec<String> = ips.iter().map(|p| p.to_string()).collect();
                let ips = if ips.is_empty() { "(none)".to_string() } else { ips.join(" ") };
                println!("{port:>4} {vm:>3} {:<17} {ips}", fmt_mac(mac));
            }
        }
        _ => return err("ip add|del VM:NIC|PORT PREFIX... | ip list [VM:NIC|PORT]"),
    }
    Ok(())
}

fn cmd_steer(ctl: &Ctl, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("set") if args.len() == 5 && args[3] == "--to" => {
            let ep = parse_num(&args[1])?;
            let m = SteerMatch::parse(&args[2])?;
            let port = match vm_port(ctl, &args[4])? {
                Some((port, _, _)) => port,
                None => parse_num(&args[4])?,
            };
            println!("{}", ctl.steer_set(ep, &m, port)?);
        }
        Some("del") if args.len() == 2 => ctl.steer_del(parse_num(&args[1])?)?,
        Some("list") if args.len() == 1 => {
            let ports = all_ports(ctl)?;
            println!("{:>4} {:>3} {:<32} {:>4} {:>3} {:>10} {:>10}", "RULE", "EP", "MATCH", "PORT", "VM", "IN", "OUT");
            for r in ctl.steer_list()? {
                let port = r.targets.trailing_zeros() as u64;
                let vm = ports.iter().find(|p| p.0 == port).map_or("-".to_string(), |p| p.1.to_string());
                let m = SteerMatch::from_words(r.matches, r.ip_hi, r.ip_lo);
                println!(
                    "{:>4} {:>3} {:<32} {:>4} {:>3} {:>10} {:>10}",
                    r.id, r.ep, m.to_string(), port, vm, r.in_frames, r.out_frames
                );
            }
        }
        _ => return err("steer set EP IP[/PROTO[:PORT]] --to VM:NIC|PORT | steer del RULE | steer list"),
    }
    Ok(())
}

fn run(args: &[String]) -> Result<i32> {
    let Some(cmd) = args.first() else {
        eprintln!("{USAGE}");
        return Ok(2);
    };
    if cmd == "attest" {
        return cmd_attest(&args[1..]);
    }
    if cmd == "kernel" {
        return cmd_kernel(&args[1..]);
    }
    if cmd == "mk-check" {
        return mkcheck::run(&args[1..]);
    }
    if cmd == "hvm-layout" {
        // No host needed: where `create --hvm` loads the files, which a
        // verifier computing the launch digest must know.
        let usage = "hvm-layout KERNEL [--initrd F] --mem MB";
        let (mut kernel, mut initrd, mut mem) = (None, None, None);
        let mut it = args[1..].iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--initrd" => initrd = Some(it.next().ok_or(Error(usage.into()))?),
                "--mem" => mem = Some(parse_mib(it.next().ok_or(Error(usage.into()))?)?),
                k if kernel.is_none() && !k.starts_with("--") => kernel = Some(a),
                _ => return err(usage),
            }
        }
        let (Some(kernel), Some(mem)) = (kernel, mem) else { return err(usage) };
        let image = std::fs::read(kernel).map_err(|e| Error(format!("{kernel}: {e}")))?;
        let initrd_len = match initrd {
            Some(f) => std::fs::metadata(f).map_err(|e| Error(format!("{f}: {e}")))?.len(),
            None => 0,
        };
        let (kernel_gpa, initrd_gpa) = hvm_layout(&image, initrd_len, mem)?;
        // As the launch digest has them: no initrd is nowhere.
        let initrd_gpa = if initrd_len == 0 { 0 } else { initrd_gpa };
        println!("kernel-gpa={kernel_gpa:#x} initrd-gpa={initrd_gpa:#x}");
        return Ok(0);
    }
    if cmd == "lv-extents" {
        // Only the default PV start needs the host.
        let (disk, lv, pv_start) = match &args[1..] {
            [d, lv] => (parse_num(d)?, lv, None),
            [d, lv, flag, p] if flag == "--pv-start" => (parse_num(d)?, lv, Some(parse_num(p)?)),
            _ => return err("lv-extents DISK VG/LV [--pv-start SECTOR]"),
        };
        let pv_start = match pv_start {
            Some(p) => p,
            None => dom0_pv_start(&Ctl::open()?, disk)?,
        };
        println!("{}", fmt_extents(&lv_extents(lv, pv_start)?));
        return Ok(0);
    }
    let ctl = Ctl::open()?;
    match cmd.as_str() {
        "version" => println!("{}", ctl.host_version()?),
        "logs" => {
            let follow = match &args[1..] {
                [] => false,
                [arg] if arg == "--follow" => true,
                _ => return err("logs [--follow]"),
            };
            cmd_logs(&ctl, follow)?;
        }
        "info" => {
            let free_bytes = match &args[1..] {
                [] => false,
                [arg] if arg == "--free-bytes" => true,
                _ => return err("info [--free-bytes]"),
            };
            let info = ctl.host_info()?;
            if free_bytes {
                println!("{}", info.free);
                return Ok(0);
            }
            // install.py and the cloud test inits parse this line.
            println!("cores:  {}", info.cores);
            if info.physical_cores != info.cores {
                println!("physical cores: {}", info.physical_cores);
            }
            println!("memory: {} MiB free of {} MiB", info.free >> 20, info.total >> 20);
            println!("disks:  {}", info.disks);
            println!("vms:    {}", info.vms);
            println!("smt:    {}", smt_name(info.smt));
            println!("max ports: {}", info.max_ports);
            if info.caps != 0 {
                let mut names = Vec::new();
                if info.caps & HOST_CAP_ARM64_PAUTH_FULL != 0 {
                    names.push("arm64-pauth-full");
                }
                if !names.is_empty() {
                    println!("caps:   {}", names.join(", "));
                }
            }
            // A host that predates CTL_IOMMU_INFO: no line.
            if let Ok(i) = ctl.iommu_info() {
                let irq = if i.state != IOMMU_ON { "" } else if i.intremap { ", interrupts remapped" } else { ", interrupts not remapped" };
                println!("iommu:  {}{irq}", i.state_name());
            }
            // One of several kernels on the machine (DESIGN.md §11.4); a
            // host that predates CTL_PARTITION_INFO: no line.
            if let Ok(r) = ctl.call(CTL_PARTITION_INFO, &[], &[], &[]) {
                if r.vals[1] > 1 {
                    let role = if r.vals[0] == 0 { "primary" } else { "secondary" };
                    println!("partition: {} of {} ({role}, first CPU APIC ID {})", r.vals[0], r.vals[1], r.vals[2]);
                }
            }
            // What the host's kernel says of virtualization and its
            // mitigations (FL4); seL4, or an older guest kernel: no lines.
            if let Ok(answers) = kernel::Dev::open().and_then(|mut d| d.all()) {
                for line in kernel::summary(&answers) {
                    println!("{line}");
                }
            }
        }
        "iommu" => {
            let i = ctl.iommu_info()?;
            println!("state:      {}", i.state_name());
            if i.state == IOMMU_ON {
                println!("iommus:     {}", i.units);
                println!("interrupts: {}", if i.intremap { "remapped" } else { "not remapped (disabled or unavailable)" });
                println!("devices:    {} confined, {} behind no IOMMU", i.confined, i.unconfined);
                println!("events:     {}", i.events);
            }
        }
        "host-reboot" => {
            ctl.host_reboot()?;
        }
        "rtc-set" => {
            let seconds = match &args[1..] {
                [] => SystemTime::now().duration_since(UNIX_EPOCH)
                    .map_err(|_| Error("dom0's clock is before the Unix epoch".into()))?.as_secs(),
                [seconds] => parse_num(seconds)?,
                _ => return err("rtc-set [UNIX_SECONDS]"),
            };
            ctl.rtc_set(seconds)?;
        }
        "dashboard-title" => match &args[1..] {
            [] => ctl.dashboard_title("")?,
            [title] => ctl.dashboard_title(title)?,
            _ => return err("dashboard-title [TITLE]"),
        },
        "disks" => {
            let n = ctl.call(CTL_HOST_INFO, &[], &[], &[])?.vals[3];
            for d in 0..n {
                let r = ctl.call(CTL_DISK_INFO, &[d], &[], &[])?;
                let (bdf, addr) = (r.vals[0] & 0xffff, r.vals[0] >> 16);
                let owner = if r.vals[1] == u64::MAX { "-".to_string() } else { format!("vm {}", r.vals[1]) };
                let kind = match r.vals[3] {
                    1 => "nvme".to_string(),
                    // Target and LUN.
                    2 => format!("virtio-scsi {}:{}", addr & 0xff, addr >> 8),
                    3 => format!("ahci port {addr}"),
                    4 => format!("sas3008 handle {addr:#06x}"),
                    _ => "virtio-blk".to_string(),
                };
                let failed = if r.vals[2] != 0 { ", failed (quarantined)" } else { "" };
                println!("disk {d}: pci {:02x}:{:02x}.{} {kind}, owner {owner}{failed}, sectors {}, attachments {}", bdf >> 8, (bdf >> 3) & 0x1f, bdf & 7, r.vals[4], r.vals[5]);
            }
        }
        "pci" => {
            let json = match &args[1..] {
                [] => false,
                [arg] if arg == "--json" => true,
                _ => return err("pci [--json]"),
            };
            let list = ctl.pci_list()?;
            if json {
                let rows: Vec<String> = list.iter().map(|p| format!(
                    "{{\"pci\":\"{:02x}:{:02x}.{}\",\"vendor\":{},\"device\":{},\"subsystem_vendor\":{},\"subsystem_device\":{},\"class\":{},\"subclass\":{},\"prog_if\":{},\"revision\":{},\"owner\":\"{}\"}}",
                    p.bdf >> 8, (p.bdf >> 3) & 0x1f, p.bdf & 7, p.vendor, p.device, p.subsystem_vendor,
                    p.subsystem_device, p.class, p.subclass, p.prog_if, p.revision, p.owner_name())).collect();
                println!("[{}]", rows.join(","));
            } else {
                for p in list {
                    println!("pci {:02x}:{:02x}.{} {:04x}:{:04x} subsystem {:04x}:{:04x} class {:02x}{:02x}{:02x} revision {:02x}, owner {}",
                        p.bdf >> 8, (p.bdf >> 3) & 0x1f, p.bdf & 7, p.vendor, p.device, p.subsystem_vendor,
                        p.subsystem_device, p.class, p.subclass, p.prog_if, p.revision, p.owner_name());
                }
            }
        }
        "usb" => {
            let json = args.get(1).map(|s| s.as_str()) == Some("--json");
            let list = ctl.usbs()?;
            if json {
                let rows: Vec<String> = list.iter().enumerate().map(|(i, u)| format!(
                    "{{\"index\":{i},\"pci\":\"{:02x}:{:02x}.{}\",\"id\":\"{:04x}:{:04x}\",\"usb2_ports\":{},\"usb3_ports\":{},\"state\":\"{}\",\"vm\":{},\"refused\":{},\"reason\":\"{}\"}}",
                    u.bdf >> 8, (u.bdf >> 3) & 0x1f, u.bdf & 7, u.vendor, u.device, u.usb2_ports, u.usb3_ports, u.state,
                    u.owner.map_or("null".to_string(), |v| v.to_string()), u.refused, u.reason.replace('"', "'"))).collect();
                println!("[{}]", rows.join(","));
            } else {
                for (i, u) in list.iter().enumerate() {
                    let state = match (u.state, u.owner) {
                        ("vm", Some(vm)) => format!("vm {vm}"),
                        ("unsupported", _) => format!("unsupported: {}", u.reason),
                        (s, _) => s.to_string(),
                    };
                    let ports = if u.state == "firmware" { String::new() } else { format!(", {} USB 2 + {} USB 3 ports", u.usb2_ports, u.usb3_ports) };
                    println!("usb {i}: pci {:02x}:{:02x}.{} {:04x}:{:04x}, {state}{ports}, refused {}",
                        u.bdf >> 8, (u.bdf >> 3) & 0x1f, u.bdf & 7, u.vendor, u.device, u.refused);
                }
            }
        }
        "disk-discard" => {
            if args.len() != 4 { return err("disk-discard DISK START SECTORS"); }
            ctl.blk_discard(parse_num(&args[1])?, parse_num(&args[2])?, parse_num(&args[3])?)?;
        }
        "disk-zero" => {
            if args.len() != 4 { return err("disk-zero DISK START SECTORS"); }
            let disk = parse_num(&args[1])?;
            ctl.disk_zero(disk, parse_num(&args[2])?, parse_num(&args[3])?)?;
            ctl.disk_flush(disk)?;
        }
        "disk-write" => {
            use std::io::Read;
            if args.len() != 4 { return err("disk-write DISK START FILE"); }
            let disk = parse_num(&args[1])?;
            let mut sector = parse_num(&args[2])?;
            let mut f = std::fs::File::open(&args[3]).map_err(|e| Error(e.to_string()))?;
            let mut data = vec![0; CTL_LOAD_MAX];
            loop {
                let mut len = 0;
                while len < data.len() {
                    let n = f.read(&mut data[len..]).map_err(|e| Error(e.to_string()))?;
                    if n == 0 { break; }
                    len += n;
                }
                if len == 0 { break; }
                ctl.disk_write(disk, sector, &data[..len])?;
                sector = sector.checked_add((len / 512) as u64).ok_or_else(|| Error("sector overflow".into()))?;
            }
            ctl.disk_flush(disk)?;
        }
        "list" | "vms" => {
            println!("{:>3} {:<16} {:>5} {:>8} {}", "ID", "NAME", "VCPUS", "MEM", "STATE [hvm] / SEAL");
            let mut first = 0u64;
            loop {
                let r = ctl.call(CTL_VM_LIST, &[first], &[], &[])?;
                let n = r.vals[0] as usize;
                if n == 0 {
                    break;
                }
                for i in 0..n {
                    let vm: CtlVm = unsafe {
                        std::ptr::read_unaligned(r.data.as_ptr().add(i * std::mem::size_of::<CtlVm>()) as *const CtlVm)
                    };
                    let name_len = vm.name.iter().position(|&c| c == 0).unwrap_or(CTL_NAME_MAX);
                    let state = match vm.state {
                        1 => "created",
                        2 => "running",
                        3 => "stopped",
                        _ => "?",
                    };
                    let seal = ctl.vm_trust(vm.id as u64).map(|(_, seal)| seal).unwrap_or(0);
                    let seal = if seal != 0 { format!(" seal={}", attest::format_bits(&seal.to_le_bytes())) } else { String::new() };
                    let mode = if vm.flags & VM_FLAG_HVM != 0 { " hvm" } else { "" };
                    // Only a lease is worth a word: shared is the default.
                    let mode = match u64::from((vm.flags & VM_FLAG_SMT) >> VM_FLAG_SMT_SHIFT) {
                        SMT_EXCLUSIVE => format!("{mode} exclusive-core"),
                        SMT_EXCLUSIVE_PAIRED => format!("{mode} exclusive-core-paired"),
                        _ => mode.to_string(),
                    };
                    let reason = match vm.stop_reason() {
                        None => "",
                        Some(StopReason::PowerOff) => " reason=poweroff",
                        Some(StopReason::Reboot) => " reason=reboot",
                        Some(StopReason::Crash) => " reason=crash",
                        Some(StopReason::KernelFault) => " reason=kernel-fault",
                        Some(StopReason::VmmFault) => " reason=vmm-fault",
                        Some(StopReason::Other) => " reason=other",
                    };
                    println!(
                        "{:>3} {:<16} {:>5} {:>7}M {}{}{}{}",
                        vm.id,
                        String::from_utf8_lossy(&vm.name[..name_len]),
                        vm.vcpus,
                        vm.ram >> 20,
                        state, mode, seal, reason
                    );
                    first = vm.id as u64 + 1;
                }
            }
        }
        "create" => {
            let name = args.get(1).ok_or(Error("create: missing NAME".into()))?.clone();
            let mut o = CreateOpts {
                name,
                mem: 128 << 20,
                vcpus: 1,
                initrd: None,
                cmdline: "console=hvc0".into(),
                disks: Vec::new(),
                volumes: Vec::new(),
                io_pool: 0,
                vspaces: 0,
                nics: Vec::new(),
                gpu: None,
                usbs: Vec::new(),
                kernel: None,
                smt: None,
            };
            let mut hvm = false;
            let mut cmdline = None;
            let mut it = args[2..].iter();
            while let Some(a) = it.next() {
                let mut val = || it.next().cloned().ok_or(Error(format!("{a}: missing value")));
                match a.as_str() {
                    "--initrd" => o.initrd = Some(val()?),
                    "--mem" => o.mem = parse_mib(&val()?)?,
                    "--vcpus" => o.vcpus = parse_num(&val()?)?,
                    "--io-pool" => o.io_pool = parse_mib(&val()?)?,
                    "--vspaces" => o.vspaces = parse_num(&val()?)?,
                    "--cmdline" => cmdline = Some(val()?),
                    "--hvm" => hvm = true,
                    "--kernel" => o.kernel = Some(val()?),
                    "--smt" => {
                        let v = val()?;
                        o.smt = Some(smt_policy(&v).ok_or(Error(format!("--smt: {v}: not one of {}", SMT_NAMES.join(", "))))?);
                    }
                    "--disk" => {
                        // DISK[,ro][,volatile][,start=SECTOR][,sectors=N] (or DISK:ro),
                        // or DISK[,ro][,volatile],extents=START:N+...
                        let v = val()?.replace(":ro", ",ro");
                        let mut it = v.split(',');
                        let d = parse_num(it.next().unwrap())?;
                        let (mut flags, mut start, mut sectors, mut extents) = (0, 0, 0, None);
                        for opt in it {
                            if opt == "ro" {
                                flags |= BLK_RO;
                            } else if opt == "volatile" {
                                flags |= BLK_VOLATILE;
                            } else if let Some(n) = opt.strip_prefix("start=") {
                                start = parse_num(n)?;
                            } else if let Some(n) = opt.strip_prefix("sectors=") {
                                sectors = parse_num(n)?;
                            } else if let Some(e) = opt.strip_prefix("extents=") {
                                extents = Some(parse_extents(e)?);
                            } else {
                                return err(format!("--disk: unknown option {opt}"));
                            }
                        }
                        match extents {
                            Some(_) if start != 0 || sectors != 0 => return err("--disk: extents= or start=/sectors="),
                            Some(e) => o.volumes.push((d, flags, e)),
                            None => o.disks.push((d, flags, start, sectors)),
                        }
                    }
                    "--lv" => {
                        // DISK:VG/LV[,ro][,volatile][,pv-start=SECTOR]
                        let v = val()?;
                        let (d, rest) = v.split_once(':').ok_or(Error("--lv DISK:VG/LV".into()))?;
                        let d = parse_num(d)?;
                        let mut it = rest.split(',');
                        let lv = it.next().unwrap().to_string();
                        let (mut flags, mut pv_start) = (0, None);
                        for opt in it {
                            if opt == "ro" {
                                flags |= BLK_RO;
                            } else if opt == "volatile" {
                                flags |= BLK_VOLATILE;
                            } else if let Some(n) = opt.strip_prefix("pv-start=") {
                                pv_start = Some(parse_num(n)?);
                            } else {
                                return err(format!("--lv: unknown option {opt}"));
                            }
                        }
                        let pv_start = match pv_start {
                            Some(p) => p,
                            None => dom0_pv_start(&ctl, d)?,
                        };
                        o.volumes.push((d, flags, lv_extents(&lv, pv_start)?));
                    }
                    "--nic" => {
                        // SWITCH[,mac=MAC][,nolock][,isolated][,ipfilter][,ip=PREFIX]...
                        let v = val()?;
                        let mut it = v.split(',');
                        let mut n = NicSpec { switch: parse_num(it.next().unwrap())?, ..NicSpec::default() };
                        for opt in it {
                            if let Some(m) = opt.strip_prefix("mac=") {
                                n.mac = parse_mac(m)?;
                            } else if opt == "nolock" {
                                n.flags |= NIC_NO_MAC_LOCK;
                            } else if opt == "isolated" {
                                n.flags |= NIC_ISOLATED;
                            } else if opt == "ipfilter" {
                                n.flags |= NIC_IP_FILTER;
                            } else if let Some(p) = opt.strip_prefix("ip=") {
                                n.flags |= NIC_IP_FILTER;
                                n.ips.push(IpPrefix::parse(p)?);
                            } else {
                                return err(format!("--nic: unknown option {opt}"));
                            }
                        }
                        if n.flags & NIC_IP_FILTER != 0 && n.flags & NIC_NO_MAC_LOCK != 0 {
                            return err("--nic: ipfilter needs the MAC lock (no nolock)".to_string());
                        }
                        o.nics.push(n);
                    }
                    "--usb" => {
                        let v = val()?;
                        o.usbs.push(usb_index(&ctl, &v)?);
                    }
                    "--gpu" => {
                        let v = val()?;
                        let (w, h) = v.split_once('x').ok_or(Error(format!("--gpu: {v}: not WxH")))?;
                        o.gpu = Some((parse_num(w)?, parse_num(h)?));
                    }
                    _ => return err(format!("create: unknown option {a}")),
                }
            }
            match (hvm, o.kernel.is_some()) {
                (true, false) => return err("create: --hvm needs --kernel"),
                (false, true) => return err("create: --kernel needs --hvm"),
                _ => {}
            }
            o.cmdline = cmdline.unwrap_or_else(|| if hvm { "console=ttyS0".into() } else { o.cmdline });
            println!("{}", cmd_create(&ctl, &o)?);
        }
        "sched" => {
            let vm = parse_num(args.get(1).ok_or(Error("sched: missing VM".into()))?)?;
            let cap = parse_num(args.get(2).ok_or(Error("sched: missing CAP".into()))?)?;
            ctl.call(CTL_VM_SET_SCHED, &[vm, cap], &[], &[])?;
        }
        "top" => {
            // CPU use of every VM over the last balancer period.
            let mut first = 0u64;
            println!("{:>3} {:<16} {:>6} {:>5}", "ID", "NAME", "CPU%", "CAP%");
            loop {
                let r = ctl.call(CTL_VM_LIST, &[first], &[], &[])?;
                let n = r.vals[0] as usize;
                if n == 0 {
                    break;
                }
                for i in 0..n {
                    let vm: CtlVm = unsafe {
                        std::ptr::read_unaligned(r.data.as_ptr().add(i * std::mem::size_of::<CtlVm>()) as *const CtlVm)
                    };
                    let s = ctl.call(CTL_VM_STATS, &[vm.id as u64], &[], &[])?;
                    let name_len = vm.name.iter().position(|&c| c == 0).unwrap_or(CTL_NAME_MAX);
                    println!(
                        "{:>3} {:<16} {:>6.1} {:>5}",
                        vm.id,
                        String::from_utf8_lossy(&vm.name[..name_len]),
                        s.vals[0] as f64 / 10.0,
                        s.vals[1]
                    );
                    first = vm.id as u64 + 1;
                }
            }
        }
        "cpus" => {
            // Each host core's guest load over the last balancer period:
            // the vCPUs and VMMs placed on it, by VM.
            let cores = ctl.host_info()?.cores as usize;
            let mut by_core: Vec<Vec<(String, u64)>> = vec![Vec::new(); cores];
            for vm in ctl.vm_list()?.into_iter().filter(|v| v.state == VM_RUNNING) {
                let stats = ctl.vm_vcpu_stats(vm.id)?;
                for (core, used) in stats.per_core(cores).into_iter().enumerate() {
                    if used > 0 {
                        by_core[core].push((vm.name.clone(), used));
                    }
                }
            }
            println!("{:>4} {:>6}  {}", "CORE", "CPU%", "VMS");
            for (core, vms) in by_core.iter_mut().enumerate() {
                vms.sort_by(|a, b| b.1.cmp(&a.1));
                let total: u64 = vms.iter().map(|v| v.1).sum();
                let list: Vec<String> = vms.iter().map(|(n, u)| format!("{n}:{:.1}", *u as f64 / 10.0)).collect();
                println!("{:>4} {:>6.1}  {}", core, total as f64 / 10.0, list.join(" "));
            }
        }
        "cores" => {
            let vm = parse_num(args.get(1).ok_or(Error("cores: missing VM".into()))?)?;
            let r = ctl.call(CTL_VM_INFO, &[vm], &[], &[])?;
            let n = ctl.call(CTL_VM_LIST, &[vm], &[], &[])?;
            let vcpus = if n.vals[0] > 0 {
                unsafe { std::ptr::read_unaligned(n.data.as_ptr() as *const CtlVm) }.vcpus as usize
            } else {
                0
            };
            let cores: Vec<String> = r.vals[..vcpus.min(6)].iter().map(|c| c.to_string()).collect();
            println!("{}", cores.join(" "));
        }
        "nics" => cmd_nic(&ctl, &["list".to_string()])?,
        "nic" => cmd_nic(&ctl, &args[1..])?,
        "driver" => cmd_driver(&ctl, &args[1..])?,
        "firmware" => cmd_firmware(&ctl, &args[1..])?,
        "switch-create" => {
            println!("{}", ctl.call(CTL_SWITCH_CREATE, &[], &[], &[])?.vals[0]);
        }
        "uplink" => {
            let sw = parse_num(args.get(1).ok_or(Error("uplink: missing SWITCH".into()))?)?;
            let nic = parse_num(args.get(2).ok_or(Error("uplink: missing NIC".into()))?)?;
            ctl.call(CTL_SWITCH_ATTACH_UPLINK, &[sw, nic], &[], &[])?;
        }
        "switch" => {
            let sw = parse_num(args.get(1).ok_or(Error("switch: missing SWITCH".into()))?)?;
            let r = ctl.call(CTL_SWITCH_INFO, &[sw], &[], &[])?;
            if r.vals[1] != u64::MAX {
                println!("switch {sw}: uplink nic {}", r.vals[1]);
            } else {
                println!("switch {sw}: no uplink");
            }
            println!("{:>4} {:>3} {:<17} {:>8} {:>8} {:>6}", "PORT", "VM", "MAC", "RX", "TX", "DROPS");
            for i in 0..r.vals[0] as usize {
                let p: CtlPort = unsafe {
                    std::ptr::read_unaligned(r.data.as_ptr().add(i * std::mem::size_of::<CtlPort>()) as *const CtlPort)
                };
                println!("{:>4} {:>3} {:<17} {:>8} {:>8} {:>6}", p.port, p.vm, fmt_mac(p.mac), p.rx_frames, p.tx_frames, p.drops);
            }
        }
        "ep" => cmd_ep(&ctl, &args[1..])?,
        "steer" => cmd_steer(&ctl, &args[1..])?,
        "ip" => cmd_ip(&ctl, &args[1..])?,
        "shutdown" => {
            let vm = parse_num(args.get(1).ok_or(Error("shutdown: missing VM".into()))?)?;
            let how = if args.get(2).map(|s| s.as_str()) == Some("--reboot") { 1 } else { 0 };
            ctl.call(CTL_VM_SHUTDOWN, &[vm, how], &[], &[])?;
        }
        "mem" => {
            let vm = parse_num(args.get(1).ok_or(Error("mem: missing VM".into()))?)?;
            let (mut size, mut wait) = (None, None);
            for a in &args[2..] {
                match a.as_str() {
                    "--wait" => wait = Some(60),
                    w if w.starts_with("--wait=") => wait = Some(parse_num(&w[7..])?),
                    s => size = Some(parse_mib(s)?),
                }
            }
            if let Some(bytes) = size {
                ctl.set_mem(vm, bytes)?;
            }
            let mut m = ctl.mem_info(vm)?;
            if let Some(secs) = wait {
                let until = std::time::Instant::now() + Duration::from_secs(secs);
                while m.plugged != m.target && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(100));
                    m = ctl.mem_info(vm)?;
                }
            }
            println!("{}/{}/{}/{} MiB", m.boot >> 20, (m.boot + m.target) >> 20, (m.boot + m.plugged) >> 20, (m.boot + m.region) >> 20);
            if wait.is_some() && m.plugged != m.target {
                let why = if m.plugged > m.target { "the guest cannot give back more" } else { "the host is short of memory" };
                return err(format!("mem: {} MiB plugged, target {} MiB: {why}", m.plugged >> 20, m.target >> 20));
            }
        }
        "destroy" => {
            let vm = parse_num(args.get(1).ok_or(Error("destroy: missing VM".into()))?)?;
            ctl.call(CTL_VM_DESTROY, &[vm], &[], &[])?;
        }
        "console" => {
            let vm = parse_num(args.get(1).ok_or(Error("console: missing VM".into()))?)?;
            let (mut follow, mut until, mut timeout) = (false, None, None);
            let mut it = args[2..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--follow" | "-f" => follow = true,
                    "--until" => until = Some(it.next().filter(|s| !s.is_empty()).cloned().ok_or(Error("--until: missing pattern".into()))?),
                    "--timeout" => {
                        let s = parse_num(it.next().ok_or(Error("--timeout: missing value".into()))?)?;
                        timeout = Some(Duration::from_secs(s));
                    }
                    _ => return err(format!("console: unknown option {a}")),
                }
            }
            if !cmd_console(&ctl, vm, follow, until.as_deref(), timeout)? {
                eprintln!("l4hctl: timed out");
                return Ok(1);
            }
        }
        "screenshot" => {
            let vm = parse_num(args.get(1).ok_or(Error("screenshot: missing VM".into()))?)?;
            let path = args.get(2).ok_or(Error("screenshot: missing FILE".into()))?;
            let s = ctl.screenshot(vm)?;
            std::fs::write(path, s.ppm()?).map_err(|e| Error(format!("{path}: {e}")))?;
            eprintln!("vm {vm}: {}x{}, frame {}", s.width, s.height, s.frame);
        }
        "send" => {
            let vm = parse_num(args.get(1).ok_or(Error("send: missing VM".into()))?)?;
            // send VM [--wait PATTERN [--timeout SECS]] TEXT...
            let mut rest = &args[2..];
            let (mut wait, mut timeout) = (None, Duration::from_secs(30));
            loop {
                match rest.first().map(|s| s.as_str()) {
                    Some("--wait") if rest.len() > 1 => {
                        if rest[1].is_empty() {
                            return err("--wait: empty pattern");
                        }
                        wait = Some(rest[1].clone());
                        rest = &rest[2..];
                    }
                    Some("--timeout") if rest.len() > 1 => {
                        timeout = Duration::from_secs(parse_num(&rest[1])?);
                        rest = &rest[2..];
                    }
                    _ => break,
                }
            }
            // Skip output so far, so that only the answer is matched.
            let mut con = 0u64;
            if wait.is_some() {
                loop {
                    let r = ctl.call(CTL_CONSOLE_READ, &[vm, con], &[], &[])?;
                    con = r.vals[0];
                    if r.vals[1] == 0 {
                        break;
                    }
                }
            }
            let start = Instant::now();
            let mut text = rest.join(" ").into_bytes();
            text.push(b'\n');
            let mut off = 0;
            while off < text.len() {
                let chunk = &text[off..(off + CTL_DATA_MAX).min(text.len())];
                let r = ctl.call(CTL_CONSOLE_WRITE, &[vm, chunk.len() as u64], chunk, &[])?;
                off += r.vals[0] as usize;
                if r.vals[0] == 0 {
                    // The guest is not reading its console.
                    if start.elapsed() > timeout {
                        eprintln!("l4hctl: timed out writing to the console");
                        return Ok(1);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            if let Some(pat) = wait {
                let mut seen = Vec::new();
                loop {
                    let r = ctl.call(CTL_CONSOLE_READ, &[vm, con], &[], &[])?;
                    con = r.vals[0];
                    seen.extend_from_slice(&r.data[..r.vals[1] as usize]);
                    if seen.windows(pat.len()).any(|w| w == pat.as_bytes()) {
                        println!("{:.1} ms", start.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                    if start.elapsed() > timeout {
                        eprintln!("l4hctl: timed out");
                        return Ok(1);
                    }
                    if r.vals[1] == 0 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    }
    Ok(0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => exit(code),
        Err(Error(e)) => {
            eprintln!("l4hctl: {e}");
            exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::firmware_name_ok;

    #[test]
    fn firmware_names_are_plain_paths() {
        for ok in ["rtl_nic/rtl8125b-2.fw", "l4h-test/e1000e.fw", "a+b.bin"] {
            assert!(firmware_name_ok(ok), "{ok}");
        }
        let long = "a".repeat(48);
        for bad in ["", "/etc/shadow", "../x", "rtl_nic/../../x", "a//b", "./a", "a/", "a b", "a\nb", &long] {
            assert!(!firmware_name_ok(bad), "{bad:?}");
        }
    }
}
