//! Group domain: selector/urltest/loadbalance selection,
//! URLTest health checking, and provider dynamic nodes.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/group/selector.go`: selection semantics,
//!   SelectOutbound interrupt, RealTag.
//! - `protocol/group/urltest.go` + `common/urltest/`:
//!   health checking (see `urltest.rs`).
//! - `protocol/group/loadbalance.go`: loadbalance group
//!   (SBR extension, see `urltest.rs`).
//! - `common/interrupt`: selection-switch connection
//!   interruption (registration contract in
//!   `adapter::group`).
//! - Provider injection (SBR/reF1nd extension):
//!   `option/provider.go`, `adapter/provider/`,
//!   `provider/{local,remote}/`, `protocol/group/
//!   provider_members.go` (see `provider.rs`).
//!
//! Phase 3d assembly: the group state (former Engine GroupState,
//! 18 fields) plus urltest/provider moved whole into
//! this crate as [`GroupManager`]; the engine is the
//! composition root. It injects the configured outbounds
//! (group states built from their kinds) and itself
//! weakly as the host contract — `adapter::GroupContext`
//! (leaf dial/log/scope/member-network narrow contract)
//! plus [`GroupHost`] (configuration-typed queries and
//! the dynamic-node registry/factory build interface).
//! Provider dynamic node bodies are built and stored by
//! the engine registry, never in this crate; parsed
//! nodes are transient configuration values inside one
//! update. The manager holds the host weakly — the
//! engine owns the manager, never the reverse — while
//! detached work that formerly captured Arc<Engine>
//! (probe batches, provider fetches) holds the host
//! strong for its lifetime, preserving the old keep-alive
//! semantics; background loops hold the manager weakly
//! and exit when the engine is dropped, as before.
//! Selection, URLTest, provider dynamic-node, health
//! check, and cancellation lifecycle semantics are
//! unchanged from the former `impl Engine` code.

pub mod host;
pub mod loadbalance;
pub mod manager;
pub mod probe;
pub mod provider;
pub mod provider_apply;
mod provider_cache;
pub mod provider_fetch;
pub mod urltest;

pub use host::{
    DynamicNodeFactory, DynamicNodeRegistry, GroupHost, PreparedDynamicNode, RegistryApply,
};
pub use manager::GroupManager;
pub use provider::{ProviderCancel, ProviderState};
pub use urltest::{
    history_delay, member_bucket, member_descriptor, member_multiplex_enabled, probe_error_summary,
    LoadBalanceState, ProbeOutcome, ProbeOutcomes, UrlTestState,
};
