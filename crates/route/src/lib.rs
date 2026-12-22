//! Route domain: rule matching, rule-sets, geo
//! databases, and the reference manager.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `route/route.go` matchRule first-match, then the
//!   default outbound from `adapter/outbound/manager.go`
//!   Initialize; `route/rule/rule_default.go` /
//!   `rule_abstract.go` logical rules and disabled state
//!   (see `route.rs`).
//! - `route/rule/rule_set.go`, `rule_set_local.go`,
//!   `rule_set_remote.go`, `rule_headless.go` and
//!   `rule_item_*.go` matching semantics (see
//!   `ruleset.rs`); SRS binary format `common/srs/`
//!   (see `srs.rs`); legacy geoip/geosite databases
//!   `route/rule/rule_item_geoip.go` /
//!   `rule_item_geosite.go` (see `geo.rs`).
//! - Reference manager (reF1nd extension):
//!   `route/reference.go` + `route/reference_rule.go`
//!   (see `reference.rs`).
//!
//! Phase 3e assembly (docs/architecture-phase3-audit.md
//! §4/§6): the route state (former Engine RouteState,
//! 14 fields) plus route/ruleset/srs/geo/reference
//! moved whole into this crate as [`RouteManager`]; the
//! engine is the composition root. It injects the
//! configuration snapshot, rule UUID/disabled state and
//! static find-process/gateway-MAC levels at
//! construction, then itself weakly as the host
//! contract — `adapter::RouteContext` (group
//! resolution, DNS queries, FakeIP reverse mapping,
//! host-environment filling, cache file, log/scope
//! narrow contract) plus [`RouteHost`]
//! (configuration-typed kind/endpoint clones and
//! http-client resolution for rule-set fetches). DNS and
//! Route never hold each other's state: DNS queries and
//! rule-set metadata validation cross the contract
//! through the engine, and the DNS conditions matcher
//! stays an injected closure (Phase 3c). The manager
//! holds the host weakly — the engine owns the manager,
//! never the reverse — while detached work that
//! formerly captured Arc<Engine> (rule-set initial
//! loads, background refresh) holds the host strong for
//! its lifetime, preserving the old keep-alive
//! semantics; background loops hold the manager weakly
//! and exit when the engine is dropped, as before.
//! Route matching priority, rule-set load/update, geo,
//! sniff/resolve decisions, reject triggering, and
//! error semantics are unchanged from the former
//! `impl Engine` code.

pub mod geo;
pub mod host;
pub mod manager;
pub mod reference;
pub mod route;
pub mod ruleset;
pub mod srs;

pub use host::RouteHost;
pub use manager::{
    conditions_find_process_level, dns_rule_find_process_level, dns_rule_needs_gateway_mac,
    headless_find_process_level, new_rule_uuid, rule_find_process_level, rule_needs_gateway_mac,
    RouteManager,
};
pub use reference::ReferenceSet;
pub use ruleset::{match_headless, rule_set_metadata_of_rules, RuleSetState};
