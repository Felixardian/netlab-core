//! Host interface contract (official: `experimental/libbox`
//! `CommandServer`/`CommandClient` commands and
//! `PlatformInterface` callbacks; SBR branch adds provider /
//! rule-set / module UI commands in `ui_*.go`).
//!
//! Phase 3g-2: the CommandServer contract the ffi
//! crate consumes lives in the contract layer. Snapshot
//! records and host callback types are primitive-typed
//! here (adapter sees no option/platform/http-client
//! types, Phase 1b); the implementation lives in the
//! service domain (`crates/service` command snapshots +
//! ui runtime diagnostics), the engine only assembles it
//! and owns the host-hook registry (freeze §4). Error and
//! callback semantics are unchanged from the former
//! the former engine host module.

use std::collections::HashMap;
use std::sync::Arc;

/// Host callback fired after the clash mode actually changes
/// (libbox `UpdateClashMode`).
pub type ClashModeHook = Arc<dyn Fn(&str) + Send + Sync>;
/// Host callback fired after a selector selection changes
/// (libbox `WriteGroups` push, narrowed to the changed group).
pub type SelectHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
/// adapter.ConfigChecker: re-read + precheck the config files
/// the process was started with (clashapi/reload.go). Only the
/// CLI `run` host installs one; libbox hosts leave PUT
/// /configs unmounted (405), as upstream embed mode.
pub type ConfigReloadChecker = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
/// Owner lookup cache key (route/process_cache.go
/// processCacheKey): (network, source ip, source port,
/// destination host, destination port, find level 0=owner/1=path).
pub type OwnerCacheKey = (String, String, u16, String, u16, u8);
/// Cached owner with insertion time; entries expire after
/// 200ms and the cache holds at most 256 entries
/// (route/router.go processCache freelru lifetime/capacity).
pub type OwnerCacheValue = (std::time::Instant, Option<ConnectionOwner>);

/// `experimental/libbox/platform.go` `ConnectionOwner`,
/// consumed by `route/rule/rule_item_process*.go` /
/// `rule_item_package_name.go`.
#[derive(Debug, Clone, Default)]
pub struct ConnectionOwner {
    pub user_id: i32,
    pub user_name: String,
    pub process_path: String,
    pub package_names: Vec<String>,
}

impl ConnectionOwner {
    /// Process name derived from the path basename, as upstream
    /// process search reports both name and path.
    pub fn process_name(&self) -> Option<String> {
        let base = self
            .process_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default();
        if base.is_empty() {
            None
        } else {
            Some(base.to_string())
        }
    }
}

/// Per-connection owner lookup (libbox `FindConnectionOwner`):
/// (ip_protocol 6/17, source ip, source port, destination host,
/// destination port) -> owner, `None` when unknown.
pub type OwnerFinder =
    Arc<dyn Fn(i32, &str, i32, &str, i32) -> Option<ConnectionOwner> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct OutboundInfo {
    pub tag: String,
    /// Official type name (`constant/proxy.go`).
    pub outbound_type: String,
}

#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub tag: String,
    /// "selector" | "urltest" | "loadbalance" (SBR extension).
    pub group_type: String,
    pub members: Vec<String>,
    /// Currently selected member (selector pick / urltest TCP pick;
    /// loadbalance reports its first member, selection is per-dial).
    pub selected: Option<String>,
    /// urltest/provider-health delays in ms, reachable members only.
    pub delays: HashMap<String, u16>,
}

/// subscription-userinfo snapshot (provider/remote/remote.go
/// parseInfo) as carried by [`ProviderInfo`]; primitive copy
/// of the http-client record so the contract stays typed
/// without that crate.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProviderSubscription {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

#[derive(Debug, Clone)]
pub struct ProviderInfo {
    pub tag: String,
    /// "local" | "remote" | "inline" (SBR `constant/provider.go`).
    pub provider_type: String,
    pub nodes: Vec<String>,
    pub updated_at_unix: Option<u64>,
    pub subscription: Option<ProviderSubscription>,
}

#[derive(Debug, Clone)]
pub struct RuleSetInfo {
    pub tag: String,
    /// "inline" | "local" | "remote".
    pub rule_set_type: String,
    pub loaded: bool,
    pub rule_count: usize,
    pub updated_at_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub inbound: String,
    pub network: String,
    pub host: String,
    pub destination_port: u16,
    pub source: Option<String>,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: u64,
    pub download: u64,
    /// Resolved destination IP when known (the host
    /// resolves the owning app from the
    /// source/destination four-tuple, e.g. Android
    /// `getConnectionOwnerUid`).
    pub destination_ip: Option<String>,
    pub source_ip: Option<String>,
    pub source_port: Option<u16>,
    /// Process/package attribution as recorded at route
    /// time; empty when the kernel could not attribute
    /// (the host then resolves it from the four-tuple).
    pub process_path: String,
    pub package_name: String,
    pub user: String,
    pub user_id: Option<i32>,
}
