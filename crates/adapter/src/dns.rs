//! DNS router boundary (official: `adapter.DNSRouter`).
//! The raw-exchange entry point lives on
//! [`crate::context::DialContext`] so inbounds need one handle.
//!
//! Phase 3c: the dns
//! domain lives in `crates/dns`; everything it needs from the
//! assembled engine — detour dials, group resolution, endpoint
//! nodes, route rule-set metadata, host environment, the
//! persistent cache file, logging — crosses this narrow
//! contract. The engine implements it; the dns crate depends
//! only on the trait and never on the engine, and DNS/Route
//! never hold each other's state. Signatures use
//! common/primitive types only (adapter sees no option types,
//! Phase 1b); the one option-typed callback (route conditions
//! matching) is injected by the engine as a closure typed in
//! the dns crate, which already carries the transitional
//! option dependency.

use crate::context::BoxFuture;
use crate::endpoint::Endpoint;
use crate::outbound::PacketConn;
use common::{BoxStream, CoreError, LogLevel, RejectMethod, Target, UdpAddr};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub use crate::context::DialContext as DnsRouter;

/// Rule-set metadata as seen by the DNS router
/// (route/rule/rule_set.go buildRuleSetMetadata): which item
/// classes a loaded headless rule-set contains. Computed by
/// the route domain from its loaded rules; DNS only reads the
/// flags for legacy-mode resolution and address limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleSetMetadata {
    pub contains_ip_cidr: bool,
    pub contains_dns_query_type: bool,
    pub contains_non_ip_cidr: bool,
}

/// Tailscale netmap DNS configuration as seen by the
/// endpoint-bound DNS transport
/// (protocol/tailscale/dns_transport.go): MagicDNS suffix,
/// split-DNS routes and default resolvers. A snapshot value;
/// the endpoint domain owns the live node.
#[derive(Debug, Clone, Default)]
pub struct TailscaleDnsStatus {
    pub dns_name: String,
    pub magic_dns_suffix: String,
    pub dns_resolvers: Vec<String>,
    /// Exact local owners (including reverse names), never wildcard routes.
    pub dns_hosts: std::collections::BTreeSet<String>,
    /// Control-specified bootstrap addresses, scoped to one resolver position.
    pub dns_bootstrap: std::collections::BTreeMap<(Option<String>, usize), Vec<IpAddr>>,
    pub search_domains: Vec<String>,
    /// Split-DNS routes: suffix -> resolver addresses (empty
    /// resolver list = handled by MagicDNS itself).
    pub dns_routes: Vec<(String, Vec<String>)>,
}

/// Tailscale endpoint node as seen by the DNS transport:
/// fresh/cached netmap DNS status, MagicDNS raw exchange,
/// and a packet connection for plain UDP resolvers.
pub trait TailscaleDnsNode: Send + Sync {
    /// Endpoint-bound stream for a numeric upstream. TLS verification stays in DNS.
    fn dial_tcp(&self, dst: std::net::SocketAddr) -> BoxFuture<'_, Result<BoxStream, CoreError>>;
    fn status<'a>(&'a self) -> BoxFuture<'a, Result<TailscaleDnsStatus, CoreError>>;
    fn cached_status(&self) -> TailscaleDnsStatus;
    fn dns_exchange<'a>(
        &'a self,
        query: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;
    fn listen_packet<'a>(&'a self) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
}

/// Narrow host contract for the dns domain (Phase 3c
/// extraction). All dials are depth-0 leaf dials; group-chain
/// interrupt registration and exchange-dial guarding stay
/// engine-side, exactly as the former `impl Engine` methods
/// behaved.
pub trait DnsContext: Send + Sync {
    /// This engine's per-box scope (certificate store + NTP
    /// clock), carried into detached refresh threads.
    fn scope(&self) -> runtime::EngineScope;
    /// Tagged log point (logFactory.NewLogger(tag)).
    fn log_tagged(&self, level: LogLevel, tag: &str, message: String);
    /// True when an entry at `level` would be emitted
    /// somewhere; lazy call sites check before formatting.
    fn log_enabled(&self, level: LogLevel) -> bool {
        let _ = level;
        true
    }
    /// Filter first, format only when emitted.
    fn log_tagged_lazy(&self, level: LogLevel, tag: &str, message: &dyn Fn() -> String) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }
    /// DNS server logger tag (`dns/<type>[<tag>]` form).
    fn dns_server_log_tag(&self, tag: &str) -> String;
    /// Resolve a selector/urltest/loadbalance group (or a
    /// plain outbound/endpoint tag) to its current leaf, TCP
    /// network, depth 0.
    fn resolve_group(&self, tag: &str) -> Result<String, CoreError>;
    /// `resolve_group` for a named network ("udp" detours).
    fn resolve_group_network(&self, tag: &str, network: &str) -> Result<String, CoreError>;
    /// Dial TCP through a resolved leaf outbound/endpoint
    /// (depth 0).
    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Open a packet connection through a resolved leaf
    /// (UDP detour; depth 0).
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
    /// Endpoint node by tag (endpoint-bound DNS servers),
    /// starting it if needed.
    fn endpoint_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> BoxFuture<'a, Result<Arc<dyn Endpoint>, CoreError>>;
    /// Consult only a live DNS view. Rule evaluation must never dial or start a node.
    fn tailscale_preferred(&self, _tag: &str, _domain: &str, _search: bool) -> bool {
        false
    }

    /// Tailscale endpoint node by tag, with the usual type checks.
    fn tailscale_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> BoxFuture<'a, Result<Arc<dyn TailscaleDnsNode>, CoreError>>;
    /// True when `tag` is a configured client endpoint of
    /// the named type ("ikev2"/"openconnect"/"openvpn"/
    /// "sstp"); unknown tag errors with the former lookup
    /// message.
    fn endpoint_is_client_type(&self, tag: &str, type_name: &str) -> Result<bool, CoreError>;
    /// True when a resolved service with this tag is
    /// configured (endpoint-bound resolved DNS server).
    fn resolved_service_exists(&self, tag: &str) -> bool;
    /// Loaded rule-set metadata; `None` = tag not defined, a
    /// defined but not yet loaded set reports zero metadata.
    fn rule_set_metadata(&self, tag: &str) -> Option<RuleSetMetadata>;
    /// Fill host-environment fields (wifi/process/owner)
    /// into a match target.
    fn with_host_environment(&self, target: &Target) -> Target;
    /// Host wifi SSID/BSSID for the network-environment hash.
    fn host_wifi(&self) -> (Option<String>, Option<String>);
    /// route.default_domain_resolver as a narrow value.
    fn default_domain_resolver(&self) -> Option<common::DomainResolver>;
    /// The outbound's configured domain_resolver (static or
    /// provider-dynamic), for ECH query handling.
    fn domain_resolver_for(&self, tag: &str) -> Option<common::DomainResolver>;
    /// True when `tag` resolves to a direct outbound kind
    /// (QUIC/H3 detour restriction).
    fn outbound_is_direct(&self, tag: &str) -> bool;
    /// Route reject method with drop-rate limiting
    /// (route/rule reject action); `kind` namespaces the
    /// trigger window ("dns" vs "route").
    fn reject_effective_method(
        &self,
        kind: &'static str,
        rule_index: usize,
        method: RejectMethod,
        no_drop: bool,
    ) -> RejectMethod;
    /// Persistent cache file (experimental/cachefile):
    /// rejected-response (RDRC) lookup. Default: no cache
    /// file configured.
    fn cache_rdrc_rejected(&self, _tag: &str, _qname: &str, _qtype: u16) -> bool {
        false
    }
    /// Persistent cache file: record a rejected response.
    fn cache_store_rdrc(&self, _tag: &str, _qname: &str, _qtype: u16) {}
    /// Persistent cache file: store one DNS cache entry
    /// (store_dns bucket). The raw wire message is produced
    /// lazily, only when a cache file with store_dns is
    /// actually configured (the former code encoded only
    /// inside that check).
    fn cache_store_dns_entry(
        &self,
        _transport: &str,
        _qname: &str,
        _qtype: u16,
        _expire_unix: u64,
        _raw_message: &dyn Fn() -> Vec<u8>,
    ) {
    }
    /// Persistent cache file: load one DNS cache entry on
    /// an in-memory miss (dns/client.go
    /// loadPersistentResponseWithOptions is per-key lazy
    /// upstream; entries are not restored wholesale at
    /// startup). Returns (raw wire message, expire unix).
    /// Default: no cache file / store_dns off.
    fn cache_load_dns_entry(
        &self,
        _transport: &str,
        _qname: &str,
        _qtype: u16,
    ) -> Option<(Vec<u8>, u64)> {
        None
    }
    /// Evict only the exact persisted version that failed validation.
    fn cache_delete_dns_entry(
        &self,
        _transport: &str,
        _qname: &str,
        _qtype: u16,
        _expire: u64,
        _wire: &[u8],
    ) {
    }
    /// Persistent cache file: lease one durable fakeip
    /// address (store_fakeip). `None` = no durable store
    /// configured, allocate ephemerally in memory.
    /// `Some(Ok(ip))` = the lease (both index directions,
    /// cursor, generation/fingerprint) is committed and
    /// fsynced; only then may the DNS answer carry `ip`.
    /// `Some(Err(_))` = commit failed / queue full / pool
    /// exhausted / startup recovery barrier still closed
    /// (batch 3: store_fakeip configured but recovery
    /// has not proved the persisted state consistent):
    /// the caller must SERVFAIL and must not answer with
    /// an unpersisted or unverified address. Default: no
    /// cache file configured.
    fn cache_lease_fakeip<'a>(
        &'a self,
        _domain: &'a str,
        _qtype: u16,
        _base: u128,
        _prefix: u32,
        _bits: u32,
    ) -> BoxFuture<'a, Option<Result<IpAddr, CoreError>>> {
        Box::pin(async { None })
    }
    /// Durable fakeip mapping epoch (lease batch 4):
    /// bumps when persisted mappings are recycled,
    /// cleared, or dropped by recovery repair. The DNS
    /// layer records it at insert; a hit recorded under
    /// an older epoch revalidates through
    /// cache_lease_fakeip instead of answering an
    /// address that may have been reassigned. `None` =
    /// no durable store (ephemeral, never revalidates).
    fn cache_fakeip_mapping_epoch(&self) -> Option<u64> {
        None
    }
}

/// Durable FakeIP lease lifetime (batch 2 ownership): a
/// lease expires this long after its last renewal
/// (allocation, re-lease/adopt, or a DNS hit past the
/// renewal threshold). Only an expired lease with no
/// active connection reference may be recycled, and only
/// under pool pressure; unexpired or referenced leases
/// are never reused (the request SERVFAILs instead).
/// Seven days is far beyond the 600s DNS answer TTL, so
/// a client holding a cached answer cannot be stranded
/// by recycling while the domain is still being
/// resolved; the trade-off is that a small pool recovers
/// addresses slowly (registered in docs/parity).
pub const FAKEIP_LEASE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// A DNS hit renews the persisted lease once it is this
/// old (half the TTL), so an actively resolved domain
/// never expires; the renewal is one group-committed
/// adopt per domain per threshold period.
pub const FAKEIP_LEASE_RENEW_AFTER_MS: u64 = FAKEIP_LEASE_TTL_MS / 2;

tokio::task_local! {
    /// Count DNS exchanges only. A resolver that re-enters DNS still
    /// consumes the budget, while an ordinary outbound detour does not.
    /// Engine poll segments propagate this value across task boundaries.
    pub static EXCHANGE_DIAL_DEPTH: usize;
}

pub const EXCHANGE_DIAL_MAX_DEPTH: usize = 48;

/// Run `future` one recursion level deeper; error explicitly
/// past the cap. `what` names the leg for the error message.
pub async fn with_exchange_dial_guard<F>(what: &str, future: F) -> Result<F::Output, CoreError>
where
    F: std::future::Future,
{
    let depth = EXCHANGE_DIAL_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth >= EXCHANGE_DIAL_MAX_DEPTH {
        return Err(common::msg(format!(
            "dns/dial recursion too deep (>{EXCHANGE_DIAL_MAX_DEPTH} at {what}): possible dns detour/domain_resolver cycle"
        )));
    }
    Ok(EXCHANGE_DIAL_DEPTH.scope(depth + 1, future).await)
}
