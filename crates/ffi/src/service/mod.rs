//! Service lifecycle and FFI access helpers. Implementations
//! stay in this crate (C-class move to service crate not
//! approved); split by responsibility only.

mod access;
mod engine;
mod hooks;
mod lifecycle;

#[allow(unused_imports)]
pub(crate) use access::{service_ref, with_service, FfiError};
pub(crate) use lifecycle::{
    acquire_lifecycle, check_lifecycle_reentry, reset_active_engine_network,
};
