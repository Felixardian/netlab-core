//! Selector/urltest/loadbalance group semantics live in the
//! engine dispatch (they need provider membership + health
//! state); this module re-exports the group option types so
//! proto code has one import site (official:
//! `protocol/group/{selector,urltest,loadbalance}.go`).

pub use option::GroupProviders;
