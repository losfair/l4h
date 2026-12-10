//! The order guest ports take turns in each pass of netd's loop: the
//! ports first in a pass go first at what they all share (uplink and
//! peer rings, the frame pool).

use l4h_rt::host::net::{MAX_PORTS, PortSet};

/// The ports of `set` in the order of a pass that starts at `cursor`:
/// from it up, then from 0.
pub fn order(set: PortSet, cursor: usize) -> impl Iterator<Item = usize> {
    set.iter_from(cursor)
}

/// Where the next pass starts: after the first port this pass served
/// (`served`), so that the ports with work take turns going first, as
/// many as there are, whatever their numbers (and groups); where it was
/// if none was served.
pub fn next(cursor: usize, served: PortSet) -> usize {
    order(served, cursor).next().map_or(cursor, |i| (i + 1) % MAX_PORTS)
}
