// Phase 3c assembly:
// the dns domain state (former EngineDnsState, 6 fields)
// plus the injected host contract. The engine is the
// composition root: it constructs the router with the DNS
// options and TUN interface names, then installs itself as
// the adapter::DnsContext (dial/detour/resolve/log/cache
// narrow contract) and the route conditions matcher. The
// router holds the context weakly — the engine owns the
// router, never the reverse — while detached work that
// formerly captured Arc<Engine> (optimistic refresh thread,
// ECH query handlers) holds the context strong for its
// lifetime, preserving the old keep-alive semantics.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Weak;

/// Route conditions matcher injected by the engine
/// (route/rule conditions_match). Typed here because
/// `common::Conditions` is a configuration type and adapter
/// must not depend on option (Phase 1b); the dns crate
/// already carries the transitional option dependency.
/// DNS and Route never hold each other's state: matching
/// crosses only this callback and the adapter contract.
pub type ConditionsMatcher = Arc<dyn Fn(&common::Conditions, &Target, bool) -> bool + Send + Sync>;

/// DNS router: rule pipeline, transports, cache and fakeip
/// state for one engine instance (official dns.Router +
/// dns.Client state, plus the SBR/reF1nd group server).
pub struct DnsRouter {
    /// The shared configuration snapshot (same Arc the
    /// engine and the other domain managers hold); the dns
    /// subtree is `options.dns`. Immutable after construct.
    pub options: Arc<common::Options>,
    /// TUN inbound interface names from the config
    /// (my-interface exclusion for mdns/local-resolved).
    pub tun_interface_names: Vec<String>,
    pub dns_state: DnsState,
    /// DNS rule UUIDs + disabled state, same abstractRule
    /// mechanism (clash API lists DNS rules before route
    /// rules and PUT /rules/{uuid} searches both).
    pub dns_rule_uuids: Vec<String>,
    pub dns_rule_disabled: Vec<AtomicBool>,
    /// resolved service per-link DNS state (SetLink* writes,
    /// resolved DNS transport reads; service/resolved).
    pub resolved_links: Arc<ResolvedLinksState>,
    /// libbox LocalDNSTransport host callback (Android local
    /// DNS must not loop into the TUN through the system
    /// resolver).
    pub local_dns_transport: Mutex<Option<common::LocalDnsTransport>>,
    /// Host requires the platform local DNS transport (ffi
    /// sets this on Android); a local server without the
    /// callback then fails explicitly instead of self-looping.
    pub require_local_dns_transport: AtomicBool,
    ctx: Mutex<Option<Weak<dyn adapter::DnsContext>>>,
    conditions_matcher: Mutex<Option<ConditionsMatcher>>,
}

impl DnsRouter {
    pub fn new(
        options: Arc<common::Options>,
        tun_interface_names: Vec<String>,
        dns_rule_uuids: Vec<String>,
        dns_rule_disabled: Vec<AtomicBool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            options,
            tun_interface_names,
            dns_state: DnsState::new(),
            dns_rule_uuids,
            dns_rule_disabled,
            resolved_links: Arc::new(ResolvedLinksState::default()),
            local_dns_transport: Mutex::new(None),
            require_local_dns_transport: AtomicBool::new(false),
            ctx: Mutex::new(None),
            conditions_matcher: Mutex::new(None),
        })
    }

    /// Install the host contract. Called by the engine once,
    /// immediately after its own Arc exists and before the
    /// engine is handed out, so no exchange can observe a
    /// router without a context.
    pub fn set_context(
        &self,
        ctx: Weak<dyn adapter::DnsContext>,
        conditions_matcher: ConditionsMatcher,
    ) {
        *self.ctx.lock().unwrap() = Some(ctx);
        *self.conditions_matcher.lock().unwrap() = Some(conditions_matcher);
    }

    /// The host contract. Panics only if the engine was
    /// dropped while detached router work still runs without
    /// holding the context strong — every detached capture
    /// site holds it, as the former Arc<Engine> captures did.
    pub fn ctx(&self) -> Arc<dyn adapter::DnsContext> {
        self.ctx
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .expect("dns router used after engine dropped")
    }

    /// Tagged log point (former Engine::log_tagged shape).
    pub fn log_tagged(&self, level: common::LogLevel, tag: &str, message: impl Into<String>) {
        self.ctx().log_tagged(level, tag, message.into());
    }

    pub fn log_enabled(&self, level: common::LogLevel) -> bool {
        self.ctx().log_enabled(level)
    }

    /// Filter first, format only when emitted.
    pub fn log_tagged_lazy(
        &self,
        level: common::LogLevel,
        tag: &str,
        message: impl FnOnce() -> String,
    ) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }

    /// Route conditions matching via the injected matcher.
    pub fn conditions_match(
        &self,
        conditions: &common::Conditions,
        target: &Target,
        match_source: bool,
    ) -> bool {
        let matcher = self
            .conditions_matcher
            .lock()
            .unwrap()
            .clone()
            .expect("dns router used before engine assembly");
        matcher(conditions, target, match_source)
    }

    pub fn dns_rule_disabled(&self, index: usize) -> bool {
        self.dns_rule_disabled
            .get(index)
            .is_some_and(|disabled| disabled.load(Ordering::Relaxed))
    }
}
