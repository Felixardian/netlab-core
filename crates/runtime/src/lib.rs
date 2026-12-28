//! Runtime infrastructure: task lifecycle, cancellation and
//! per-engine scope/clock (Phase 1a extraction from `common`,
//! pure move; blueprint `runtime` crate).

pub mod scope;
pub mod tasks;
/// Former name of `scope` (layout batch6b rename); kept so
/// `runtime::time::...` paths keep resolving.
pub use scope as time;

pub use scope::{
    current_engine_scope, current_scope_tasks_closed, spawn_local_scoped, spawn_scoped, time_now,
    time_offset_nanos, unix_now_nanos, unix_now_secs, with_engine_scope, with_engine_scope_opt,
    with_engine_scope_opt_local, CertRootsProvider, EngineScope, TimeOffsetState,
};
pub use tasks::{
    accept_permit, udp_dispatch_permit, AdmissionGate, AdmissionPermit, CancellationToken,
    TaskTracker, UdpGate, UdpPermit, ACCEPT_GLOBAL_LIMIT, ACCEPT_PER_INBOUND_LIMIT,
    UDP_GLOBAL_LIMIT, UDP_PER_INBOUND_LIMIT,
};
