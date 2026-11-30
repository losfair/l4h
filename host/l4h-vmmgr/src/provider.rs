//! The microkernel-specific guest ABI provider, embedded in this host build.
//! Immutable code is mapped RX in the guest kernel VSpace. Its mutable state
//! and TLS live in the guest's own RAM; no code is mapped in process VSpaces.

use l4h_abi as abi;
use sel4::{CapRights, VmAttributes, cap_type};

use crate::guest::{Guest, abs};
use crate::mem::Alloc;
use crate::vspace::{FRAME_BP, map_frame};
use crate::window::Window;

pub static IMAGE: &[u8] = include_bytes!(env!("L4H_GUEST_PROVIDER"));

/// Whether the embedded guest provider was built with per-thread AArch64 PAC
/// key support (`L4H_PROVIDER_ARM_PAC`, offset 24 of `struct l4h_provider`).
pub fn has_arm_pac() -> bool {
    IMAGE
        .get(24..32)
        .and_then(|b| b.try_into().ok())
        .is_some_and(|b| u64::from_le_bytes(b) & abi::PROVIDER_ARM_PAC != 0)
}

/// False, with nothing mapped, if the guest's arena cannot grow to hold
/// the frames and page tables: reserved first, as mapping panics.
#[must_use]
pub fn map(g: &mut Guest, alloc: &mut Alloc, win: &mut Window) -> bool {
    assert!(IMAGE.len() <= abi::PROVIDER_MAX as usize && IMAGE.len() >= 32);
    if !g.reserve(alloc, IMAGE.len().next_multiple_of(4096) + 3 * 4096) {
        return false;
    }
    for (i, data) in IMAGE.chunks(4096).enumerate() {
        let frame = g.arena.object_cap::<cap_type::Granule>(alloc, FRAME_BP);
        win.with_frame(&abs(frame), |p| unsafe {
            core::ptr::write_bytes(p, 0, 4096);
            core::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
        });
        let vspace = g.vspace;
        map_frame(&mut g.ctx(alloc), vspace, frame, abi::PROVIDER_VA as usize + i * 4096,
            CapRights::read_only(), VmAttributes::DEFAULT);
    }
    true
}
