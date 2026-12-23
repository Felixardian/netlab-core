//! Host contract for the service domain (Phase 3g-1).
//!
//! The primitive-typed tailscale node piece is
//! `adapter::TailscaleServiceNode`; this trait carries
//! everything else the service domain needs back from
//! the assembled engine, typed here because the
//! service crate already carries the transitional
//! option dependency and adapter must not depend on
//! option (Phase 1b; same split as dns/group/route/
//! tunnel). The engine implements it and injects
//! itself weakly at assembly; the service domain
//! never depends on the engine and never holds
//! another domain's mutable state: tunnel/group/
//! route/dns state is consumed read-only through
//! these narrow queries and snapshots (connection
//! records, delay/history maps, rule UUID/disabled
//! flags, geo status), and cross-domain effects are
//! explicit commands (select/refresh/close/restore)
//! executed by the owning domain behind the engine.
//! Signatures and error strings preserve the former
//! `impl Engine` behavior.

use adapter::BoxFuture;
use common::{BoxStream, CoreError, Target, UdpAddr};
use common::{Endpoint, OutboundKind};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Narrow host contract for the service domain.
pub trait ServiceHost: Send + Sync {
    // -- Assembly / host hooks (engine-owned) --
    /// Host platform interface present (libbox ffi):
    /// clash API /restart is not mounted then.
    fn platform_host(&self) -> bool;
    /// Logger construction error deferred to
    /// start_services (Engine::new is infallible).
    fn logger_error(&self) -> Option<String>;
    /// Certificate store construction error deferred
    /// to start_services, same shape.
    fn cert_store_error(&self) -> Option<String>;
    fn fire_clash_mode_hook(&self, mode: &str);
    fn update_references(&self);
    fn has_config_reload_checker(&self) -> bool;
    fn check_config_reload(&self) -> Option<Result<(), String>>;
    fn request_config_reload(&self);
    // -- Startup stages owned by other domains,
    //    invoked in the former start_services order --
    fn validate_dns_startup(&self) -> Result<(), CoreError>;
    fn start_network_namespaces(&self) -> Result<(), CoreError>;
    fn start_http_client_manager(&self) -> Result<(), CoreError>;
    // -- Outbound/endpoint/group queries (snapshots)
    //    and commands --
    fn kind_clone(&self, tag: &str) -> Option<OutboundKind>;
    fn endpoint_clone(&self, tag: &str) -> Option<Endpoint>;
    fn all_endpoints(&self) -> Vec<Endpoint>;
    fn dynamic_endpoint_clone(&self, tag: &str) -> Option<Endpoint>;
    fn dynamic_endpoint_exists(&self, tag: &str) -> bool;
    fn dynamic_outbound_tags(&self) -> Vec<String>;
    fn dynamic_endpoint_tags(&self) -> Vec<String>;
    /// Provider-injected dynamic nodes as (tag, official
    /// type name) pairs for the CommandServer outbound
    /// snapshot (Phase 3g-2; ordering/sorting stays in
    /// the service implementation).
    fn dynamic_outbounds_info(&self) -> Vec<(String, String)>;
    fn dynamic_endpoints_info(&self) -> Vec<(String, String)>;
    fn real_tag(&self, tag: &str) -> String;
    fn group_members(&self, tag: &str) -> Vec<String>;
    fn select(&self, group_tag: &str, member: &str) -> Result<(), CoreError>;
    fn urltest_check<'a>(
        &'a self,
        group_tag: &'a str,
    ) -> BoxFuture<'a, Result<HashMap<String, u16>, CoreError>>;
    fn record_urltest_history(&self, tag: &str, delay: Option<u16>);
    fn urltest_history_entry(&self, tag: &str) -> Option<Option<(i64, u16)>>;
    fn urltest_latencies(&self, group_tag: &str) -> HashMap<String, u16>;
    fn loadbalance_latencies(&self, group_tag: &str) -> HashMap<String, u16>;
    fn provider_nodes(&self, tag: &str) -> Vec<String>;
    fn provider_subscription_info(&self, tag: &str) -> Option<http_client::SubscriptionInfo>;
    fn refresh_provider<'a>(&'a self, tag: &'a str) -> BoxFuture<'a, Result<(), CoreError>>;
    fn provider_health_check<'a>(
        &'a self,
        tag: &'a str,
    ) -> BoxFuture<'a, Result<HashMap<String, u16>, CoreError>>;
    fn provider_health(&self, tag: &str) -> HashMap<String, u16>;
    fn providers_initial_loaded(&self) -> bool;
    fn wait_providers_initial_loaded<'a>(&'a self) -> BoxFuture<'a, ()>;
    fn member_supports_network(&self, tag: &str, network: &str) -> bool;
    fn default_outbound_tag(&self) -> String;
    fn group_test_link(&self, group_tag: &str) -> Option<String>;
    fn group_delay_check<'a>(
        &'a self,
        group_tag: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<HashMap<String, u16>, CoreError>>;
    fn probe_timeout<'a>(
        &'a self,
        member: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<u16, CoreError>>;
    fn member_descriptor(&self, member: &str) -> String;
    fn probe_error_summary(&self, error: &str) -> String;
    fn extend_selections(&self, restored: HashMap<String, String>);
    fn selection(&self, group: &str) -> Option<String>;
    fn urltest_selected(&self, group: &str) -> Option<String>;
    fn manual_delays(&self, group: &str) -> HashMap<String, u16>;
    fn provider_updated_at(&self, tag: &str) -> Option<SystemTime>;
    fn record_manual_delay(&self, group: &str, member: &str, delay: Option<u16>);
    fn manual_delay_any(&self, member: &str) -> Option<u16>;
    fn manual_delays_flat(&self) -> Vec<(String, u16)>;
    fn urltest_history_snapshot(&self) -> HashMap<String, Option<(i64, u16)>>;
    // -- Route/DNS rule queries and commands --
    fn dns_rule_disabled(&self, index: usize) -> bool;
    fn dns_rule_uuid(&self, index: usize) -> Option<String>;
    fn rule_disabled(&self, index: usize) -> bool;
    fn route_rule_uuid(&self, index: usize) -> Option<String>;
    fn toggle_rule_status(&self, uuid: &str) -> bool;
    /// UI route-match diagnostics (Phase 3g-2): host
    /// environment injection, rule condition matching and
    /// the pass-outbound check, exactly as the live router
    /// evaluates them.
    fn with_host_environment(&self, target: &Target) -> Target;
    fn rule_matches(&self, rule: &common::Rule, target: &Target) -> bool;
    fn is_pass_outbound(&self, tag: &str) -> bool;
    fn rule_set_loaded(&self, tag: &str) -> bool;
    fn rule_set_rule_count(&self, tag: &str) -> usize;
    fn rule_set_last_updated(&self, tag: &str) -> Option<SystemTime>;
    fn refresh_rule_set<'a>(&'a self, tag: &'a str) -> BoxFuture<'a, Result<(), CoreError>>;
    fn reload_geo_db(&self);
    fn geo_db_status(&self) -> (bool, bool);
    fn dns_clear_cache_state(&self);
    fn dns_flush_fakeip(&self);
    fn dns_restore_fakeip(&self, map: HashMap<String, String>, next4: u32, next6: u128) -> usize;
    fn dns_restore_dns_cache(
        &self,
        key: common::CacheKey,
        expiry: Instant,
        message: common::Message,
        capacity: usize,
    );
    fn dns_optimistic_window(&self) -> Option<Duration>;
    // -- resolved SetLink* commands: the link table
    //    stays in the dns domain (official
    //    updateCallback/deleteCallback), service only
    //    issues the writes --
    fn resolved_link_interface_name(&self, if_index: i32) -> Option<String>;
    fn resolved_set_link_dns(&self, if_index: i32, name: String, dns: Vec<(i32, Vec<u8>)>);
    fn resolved_set_link_dns_ex(
        &self,
        if_index: i32,
        name: String,
        dns_ex: Vec<(i32, Vec<u8>, u16, String)>,
    );
    fn resolved_set_link_domains(&self, if_index: i32, name: String, domains: Vec<(String, bool)>);
    fn resolved_set_link_default_route(&self, if_index: i32, name: String, enabled: bool);
    fn resolved_set_link_dns_over_tls(&self, if_index: i32, name: String, enabled: bool);
    fn resolved_revert_link(&self, if_index: i32);
    // -- Tunnel connection statistics: snapshot reads
    //    plus registration/close commands --
    fn next_connection_seq(&self) -> u64;
    fn insert_connection(&self, info: Arc<adapter::ConnectionInfo>);
    fn finish_connection(
        &self,
        info: &Arc<adapter::ConnectionInfo>,
        limit: usize,
        ttl: Option<Duration>,
        now_ms: u64,
    );
    fn traffic_totals(&self) -> (u64, u64);
    fn traffic_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>);
    fn connection_count(&self) -> usize;
    fn connections_snapshot(&self) -> Vec<Arc<adapter::ConnectionInfo>>;
    fn recent_connections_snapshot(&self) -> Vec<Arc<adapter::ConnectionInfo>>;
    fn close_connection(&self, id: &str) -> bool;
    fn close_all_connections(&self);
    /// route/router.go ResetNetwork: close all connections,
    /// close idle HTTP transports, reset DNS transports,
    /// force urltest recheck. Clash DELETE /connections
    /// calls CloseAllConnections + ResetNetwork
    /// (experimental/clashapi/connections.go).
    fn reset_network(&self);
    fn stat_counter(&self, name: &str) -> Arc<AtomicU64>;
    fn stat_counter_existing(&self, name: &str) -> Option<Arc<AtomicU64>>;
    fn stats_counters_snapshot(&self) -> Vec<(String, Arc<AtomicU64>)>;
    // -- Dial / DNS exchange / HTTP client --
    /// Routed dial through the live router (UI endpoint
    /// probe / routed WARP transport, Phase 3g-2),
    /// including the former Engine::dial scope and group
    /// interruption registration.
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn dial_detour<'a>(
        &'a self,
        detour: Option<&'a str>,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn dial_context(&self) -> Arc<dyn adapter::DialContext>;
    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
        depth: usize,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>>;
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> BoxFuture<'a, Result<adapter::PacketConn, CoreError>>;
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError>;
    fn dns_exchange<'a>(
        &'a self,
        query: &'a common::Message,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<common::Message, CoreError>>;
    /// UI DNS query (Phase 3g-2): exchange with the full
    /// query context (forced server, cache bypass).
    fn dns_exchange_ctx<'a>(
        &'a self,
        query: &'a common::Message,
        ctx: &'a common::QueryCtx<'a>,
    ) -> BoxFuture<'a, Result<common::Message, CoreError>>;
    fn resolve_http_client(
        &self,
        reference: &Option<common::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError>;
    fn resolve_http_client_direct(
        &self,
        reference: &Option<common::HttpClientRef>,
    ) -> Result<http_client::HttpTransport, CoreError>;
    fn http_get<'a>(
        &'a self,
        url: &'a str,
        user_agent: Option<&'a str>,
        etag: &'a str,
        transport: &'a http_client::HttpTransport,
    ) -> BoxFuture<'a, Result<http_client::HttpResponse, CoreError>>;
    fn http_post_json<'a>(
        &'a self,
        url: &'a str,
        transport: &'a http_client::HttpTransport,
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<http_client::HttpResponse, CoreError>>;
    fn http_request_raw<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        transport: &'a http_client::HttpTransport,
        headers: &'a [(String, String)],
        body: Option<Vec<u8>>,
    ) -> BoxFuture<'a, Result<http_client::HttpResponse, CoreError>>;
    // -- Tailscale node + service listener TLS --
    fn tailscale_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> BoxFuture<'a, Result<Arc<dyn adapter::TailscaleServiceNode>, CoreError>>;
    /// Optional TLS accept for service listeners
    /// (proto inbound server accept, incl. REALITY);
    /// plaintext passes through when TLS is disabled.
    fn accept_service_tls<'a>(
        &'a self,
        stream: BoxStream,
        tls: &'a Option<common::InboundTlsConfig>,
        alpn: Vec<String>,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
}
