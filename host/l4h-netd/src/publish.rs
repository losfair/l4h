//! When netd publishes for root (net::Published).  Root only reports the
//! counters, when asked: they need not be fresh after every pass of netd's
//! loop, and writing them all (a word per port, uplink and rule, over a
//! thousand) on every pass would cost a busy loop more than most of its
//! passes.  An uplink's state root acts on as soon as it sees it.  Free of
//! seL4 dependencies, like turns.rs.

/// What a pass of netd's loop did that may call for a publish.
#[derive(Clone, Copy, Default)]
pub struct Pass {
    /// netd waits for its notification next: nothing signalled it since
    /// the pass began and nothing is deferred.  What root reads of a netd
    /// with nothing to do is all it has counted; a netd a client keeps
    /// kicking is never idle, and publishes on the clock.
    pub idle: bool,
    /// It served root's commands: their ports, uplinks and rules are
    /// published before root hears that they are done.
    pub commands: bool,
    /// An uplink's state, generation or link is not what netd last
    /// published.
    pub uplinks: bool,
}

/// A netd that never waits still publishes this often: every 10 ms.
pub const PER_SECOND: u64 = 100;

/// Whether netd publishes after `pass`, `since` ticks (host::ticks, `hz`
/// a second) after it last did.
pub fn due(pass: Pass, since: u64, hz: u64) -> bool {
    pass.idle || pass.commands || pass.uplinks || since >= hz / PER_SECOND
}
