//! Runtime infrastructure: task lifecycle, cancellation and
//! per-engine scope/clock (Phase 1a extraction from `common`,
//! pure move; blueprint `runtime` crate).

pub mod tasks;
pub mod time;

pub use tasks::{udp_dispatch_permit, CancellationToken, TaskTracker, UdpGate, UdpPermit};
pub use time::{
    current_engine_scope, spawn_local_scoped, spawn_scoped, time_now, time_offset_nanos,
    unix_now_nanos, unix_now_secs, with_engine_scope, with_engine_scope_opt,
    with_engine_scope_opt_local, CertRootsProvider, EngineScope, TimeOffsetState,
};
