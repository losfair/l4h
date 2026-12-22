//! Device status and TX progress on root's timer.
const RESET_REQUEST: u32 = 1 << 1;
const LINK: u32 = 1 << 2;
pub(super) const IS_RESET: u32 = 1 << 4;

/// None means the device requests a reset or has already reset.
pub(super) fn link(status: u32) -> Option<bool> {
    (status & (RESET_REQUEST | IS_RESET) == 0).then_some(status & LINK != 0)
}

#[derive(Default)]
pub(super) struct TxWatch {
    pending: Option<(u32, u64)>,
}

impl TxWatch {
    /// Sample the completion cursor only while the device owes a packet
    /// completion. A backward clock step starts a fresh interval.
    pub fn stalled(&mut self, cursor: Option<u32>, now: u64, timeout: u64) -> bool {
        let Some(cursor) = cursor else {
            self.pending = None;
            return false;
        };
        if let Some((last, since)) = self.pending {
            if cursor == last && now >= since {
                return now - since >= timeout;
            }
        }
        self.pending = Some((cursor, now));
        false
    }
}
