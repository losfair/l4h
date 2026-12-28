//! Run the MPI request and reply handling against regular memory.
#![allow(dead_code)]
extern crate self as l4h_rt;
pub use l4h_host as host;

#[macro_export]
macro_rules! log { ($($arg:tt)*) => {{ let _ = format_args!($($arg)*); }}; }

pub fn timeout_ms(_: u64) -> impl FnMut() -> bool {
    || true
}

#[derive(Clone, Copy)]
pub struct Seg {
    pub pa: u64,
    pub len: u32,
}
#[derive(Clone, Copy)]
pub struct DevInfo {
    pub capacity: u64,
    pub block_size: u32,
    pub read_only: bool,
    pub flush: bool,
    pub address: u64,
    pub seg_max: usize,
}
pub const MAX_PIECES: usize = host::blk::MAX_SEGS;

pub trait Driver {
    fn units(&self) -> usize;
    fn info(&self, unit: usize) -> DevInfo;
    fn can_start(&self) -> bool;
    fn start(
        &mut self,
        tag: u64,
        unit: usize,
        op: u32,
        sector: u64,
        data: &[Seg],
    ) -> Result<(), u32>;
    fn kick(&mut self);
    fn reap(&mut self, done: &mut dyn FnMut(u64, u32)) -> bool;
}

#[path = "../host/l4h-blkd/src/sas3008.rs"]
mod sas3008;
