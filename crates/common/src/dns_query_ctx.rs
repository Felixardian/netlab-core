//! DNS exchange query context (dns/router.go /
//! dns/client.go exchange options). Sunk from dns
//! (Builder convergence B9): the service host contract
//! carries it; dns re-exports the old paths.

use crate::dns_message::Message;
use crate::parse_signed_timeout;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Legacy address-limit response checker
/// (dns/router.go addressLimitResponseCheck): returns
/// false when the response is rejected for the matched
/// rule, continuing the legacy walk.
pub type ResponseChecker = Arc<dyn Fn(&Message) -> bool + Send + Sync>;

/// dns/client.go ErrResponseRejected /
/// ErrResponseRejectedCached, as exact error strings the
/// legacy walk matches on.
pub const RESPONSE_REJECTED: &str = "dns: response rejected";
pub const RESPONSE_REJECTED_CACHED: &str = "dns: response rejected (cached)";

pub struct QueryCtx<'a> {
    pub inbound: &'a str,
    /// Original flow of a hijacked DNS query (route/dns.go). Internal
    /// lookups have no incoming socket and must not fabricate one.
    pub flow: Option<Arc<crate::Target>>,
    /// Force a specific server tag (domain_resolver / route action).
    pub server: Option<&'a str>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    /// Skip fakeip servers (real resolution for direct dial).
    pub skip_fakeip: bool,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
    pub disable_optimistic_cache: bool,
    pub timeout: Option<Duration>,
    /// Total exchange deadline (dial/TLS/read/group share it),
    /// set by exchange_via from `timeout`/dns timeout; nested
    /// exchanges inherit it instead of each getting a fresh
    /// per-stage timeout.
    pub deadline: Option<tokio::time::Instant>,
    /// Actual server tag the exchange reached, for failure
    /// logs (rule routing otherwise hides it behind a
    /// placeholder).
    pub used_server: Option<Arc<Mutex<Option<String>>>>,
    /// Lookup path (dns/router.go Lookup): no reverse-mapping
    /// recording, unlike Exchange.
    pub lookup: bool,
    /// Effective rule-action strategy the exchange ran with,
    /// reported back for Lookup family ordering (legacy mode
    /// client.Lookup sortAddresses).
    pub used_strategy: Option<Arc<Mutex<Option<String>>>>,
    /// Effective strategy for this exchange (rule action,
    /// else global `dns.strategy`), carried into
    /// exchange_via so HTTPS hints are stripped before the
    /// response enters the cache, mirroring
    /// dns/client.go finishExchange: applyResponseOptions
    /// runs before storeCache (and before the persistent
    /// dns_cache write), so a later unrestricted query
    /// hitting the same entry sees the stripped form,
    /// exactly like upstream.
    pub strategy: Option<String>,
    /// Legacy responseChecker for this exchange, if the
    /// matched rule has an address limit.
    pub response_checker: Option<ResponseChecker>,
    /// Per-instance logger tag of the DNS server this exchange
    /// reached (dns/<type>[<tag>], box.go), set by
    /// exchange_via_upstream; transport-owned log lines use
    /// it, router-owned lines keep "dns".
    pub server_log_tag: Option<String>,
}

impl<'a> QueryCtx<'a> {
    pub fn server_log_tag(&self) -> &str {
        self.server_log_tag.as_deref().unwrap_or("dns")
    }
    pub fn for_flow(flow: &'a crate::Target) -> Self {
        Self {
            flow: Some(Arc::new(flow.clone())),
            ..Self::basic(&flow.inbound)
        }
    }

    pub fn basic(inbound: &'a str) -> Self {
        Self {
            inbound,
            flow: None,
            server: None,
            disable_cache: false,
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
            deadline: None,
            used_server: None,
            lookup: false,
            used_strategy: None,
            strategy: None,
            response_checker: None,
            server_log_tag: None,
        }
    }
    pub fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self {
            inbound: self.inbound,
            flow: self.flow.clone(),
            server: self.server,
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: Some(deadline),
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            strategy: self.strategy.clone(),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
}

/// Owned form of `QueryCtx` plus the rule-action strategy,
/// for exchanges launched as concurrent futures (evaluate /
/// race / speculative / group members): each future owns its
/// context instead of borrowing the rule walk's stack frame.
/// The launching wrapper (`launch_exchange`) resolves the
/// effective strategy and passes it down through
/// `QueryCtx::strategy` so hint stripping happens inside
/// exchange_via, before caching.
#[derive(Clone)]
pub struct OwnedQueryCtx {
    pub inbound: String,
    pub flow: Option<Arc<crate::Target>>,
    pub server: Option<String>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub skip_fakeip: bool,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
    pub disable_optimistic_cache: bool,
    pub timeout: Option<Duration>,
    pub deadline: Option<tokio::time::Instant>,
    pub used_server: Option<Arc<Mutex<Option<String>>>>,
    pub lookup: bool,
    pub used_strategy: Option<Arc<Mutex<Option<String>>>>,
    /// Rule-action strategy (AbstractDNSRouteActionOptions);
    /// `None` falls back to the global `dns.strategy`
    /// (dns/router.go finalizeExchangeOptions).
    pub strategy: Option<String>,
    pub response_checker: Option<ResponseChecker>,
    pub server_log_tag: Option<String>,
}

impl OwnedQueryCtx {
    pub fn from_ctx(ctx: &QueryCtx<'_>) -> Self {
        Self {
            inbound: ctx.inbound.to_string(),
            flow: ctx.flow.clone(),
            server: ctx.server.map(str::to_string),
            disable_cache: ctx.disable_cache,
            rewrite_ttl: ctx.rewrite_ttl,
            skip_fakeip: ctx.skip_fakeip,
            client_subnet: ctx.client_subnet.clone(),
            remove_client_subnet: ctx.remove_client_subnet,
            disable_optimistic_cache: ctx.disable_optimistic_cache,
            timeout: ctx.timeout,
            deadline: ctx.deadline,
            used_server: ctx.used_server.clone(),
            lookup: ctx.lookup,
            used_strategy: ctx.used_strategy.clone(),
            strategy: ctx.strategy.clone(),
            response_checker: ctx.response_checker.clone(),
            server_log_tag: ctx.server_log_tag.clone(),
        }
    }
    pub fn with_options(&self, options: &crate::DnsActionOptions) -> Self {
        Self {
            inbound: self.inbound.clone(),
            flow: self.flow.clone(),
            server: self.server.clone(),
            disable_cache: self.disable_cache || options.disable_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.rewrite_ttl),
            skip_fakeip: self.skip_fakeip,
            client_subnet: options
                .client_subnet
                .clone()
                .or_else(|| self.client_subnet.clone()),
            // dns/router.go applyDNSRouteOptions: setting a
            // client subnet clears remove_client_subnet and
            // vice versa; the later action wins.
            remove_client_subnet: if options.remove_client_subnet {
                true
            } else if options.client_subnet.is_some() {
                false
            } else {
                self.remove_client_subnet
            },
            disable_optimistic_cache: self.disable_optimistic_cache
                || options.disable_optimistic_cache,
            // An action timeout overrides only when > 0;
            // 0/negative keep the inherited (dns) timeout.
            timeout: options
                .timeout
                .as_deref()
                .and_then(parse_signed_timeout)
                .filter(|(negative, magnitude)| !negative && !magnitude.is_zero())
                .map(|(_, magnitude)| magnitude)
                .or(self.timeout),
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            // Action strategy wins over the accumulated one;
            // as_is (None) leaves it unchanged, mirroring
            // matchDNS only assigning a non-AsIS strategy.
            strategy: options.strategy.clone().or_else(|| self.strategy.clone()),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
    pub fn query_ctx(&self) -> QueryCtx<'_> {
        QueryCtx {
            inbound: &self.inbound,
            flow: self.flow.clone(),
            server: self.server.as_deref(),
            disable_cache: self.disable_cache,
            rewrite_ttl: self.rewrite_ttl,
            skip_fakeip: self.skip_fakeip,
            client_subnet: self.client_subnet.clone(),
            remove_client_subnet: self.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache,
            timeout: self.timeout,
            deadline: self.deadline,
            used_server: self.used_server.clone(),
            lookup: self.lookup,
            used_strategy: self.used_strategy.clone(),
            strategy: self.strategy.clone(),
            response_checker: self.response_checker.clone(),
            server_log_tag: self.server_log_tag.clone(),
        }
    }
}
