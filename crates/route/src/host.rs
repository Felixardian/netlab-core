//! Host contract for the route domain (Phase 3e).
//!
//! The primitive-typed half (group resolution, DNS
//! queries, FakeIP reverse mapping, host-environment
//! filling, cache file, logging, scope) is
//! `adapter::RouteContext`; this trait adds the queries
//! that are typed in configuration types — outbound kind
//! clones, endpoint clones (static + provider-dynamic),
//! and http-client resolution for rule-set fetches. It is
//! typed here because the route crate already carries
//! the transitional option dependency and adapter must
//! not depend on option (Phase 1b; same split as the
//! dns/group domains). The engine implements it and
//! injects itself weakly at assembly; the route domain
//! never depends on the engine and never holds its
//! state, and DNS/Route never hold each other's state —
//! cross-domain queries ride this contract through the
//! engine assembly.

use adapter::BoxFuture;
use common::CoreError;
use common::{Endpoint, OutboundKind};

/// Narrow host contract for the route domain: the
/// adapter primitive half plus the configuration-typed
/// queries. The engine implements it; signatures and
/// error strings preserve the former `impl Engine`
/// behavior.
pub trait RouteHost: adapter::RouteContext {
    /// Outbound kind by tag: static, provider-dynamic,
    /// implicit Compatible/direct; `None` when unknown.
    fn kind_clone(&self, tag: &str) -> Option<OutboundKind>;
    /// Endpoint by tag (static or provider-dynamic).
    fn endpoint_clone(&self, tag: &str) -> Option<Endpoint>;
    /// Provider-injected dynamic endpoints (the reference
    /// manager merges them after the configured ones,
    /// sorted by tag, as before).
    fn dynamic_endpoints(&self) -> Vec<Endpoint>;
    /// Resolve the http client for a rule-set fetch
    /// (download detour / named http_client).
    fn resolve_http_client(
        &self,
        reference: &Option<common::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError>;
    /// Parse a source-format rule-set document (Builder
    /// convergence B8: headless-rule parsing is option
    /// config parsing, injected by the engine; error text
    /// preserved).
    fn parse_plain_rule_set(&self, content: &[u8]) -> Result<Vec<common::HeadlessRule>, String>;
    /// One rule-set GET through the resolved transport
    /// (ETag revalidation in the http-client domain).
    fn http_get<'a>(
        &'a self,
        url: &'a str,
        user_agent: Option<&'a str>,
        etag: &'a str,
        transport: &'a http_client::HttpTransport,
    ) -> BoxFuture<'a, Result<http_client::HttpResponse, CoreError>>;
}
