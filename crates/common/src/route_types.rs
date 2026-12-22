//! Route-action value types shared by config parsing
//! (option) and runtime contracts (adapter). Definitions
//! live in common (Phase 1b) so adapter need not depend on
//! option; option re-exports them unchanged.

/// Reject action method (constant/rule.go
/// RuleActionRejectMethod*, option/rule_action.go
/// RejectActionOptions): route rules accept default/drop/reply,
/// DNS rules default/drop only. `default` replies (TCP RST / ICMP
/// port-unreachable for route, REFUSED for DNS), `drop` silently
/// discards, `reply` answers ICMP echo requests. Unless `no_drop`
/// is set, 50 triggers within 30s temporarily overwrite the method
/// to `drop` (flood protection, engine side).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RejectMethod {
    #[default]
    Default,
    Drop,
    Reply,
}

impl RejectMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            RejectMethod::Default => "default",
            RejectMethod::Drop => "drop",
            RejectMethod::Reply => "reply",
        }
    }
}

/// RawRouteOptionsActionOptions (option/rule_action.go), shared
/// by the route, route-options and bypass actions. Zero values =
/// unset, exactly as upstream: a later action only overwrites a
/// field it actually sets (route/route.go matchRule).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RouteOptionsFields {
    pub override_address: Option<String>,
    pub override_port: u16,
    pub network_strategy: Option<String>,
    pub fallback_delay: Option<std::time::Duration>,
    pub udp_disable_domain_unmapping: bool,
    pub udp_connect: bool,
    pub udp_timeout: Option<std::time::Duration>,
    /// option/rule_action.go TLSFragment method split into
    /// mutually exclusive flags (segment/record/disorder),
    /// legacy tls_record_fragment merged into record.
    pub tls_fragment: bool,
    pub tls_fragment_fallback_delay: Option<std::time::Duration>,
    pub tls_record_fragment: bool,
    pub tls_disorder_fragment: bool,
    pub tls_spoof: Option<String>,
    pub tls_spoof_method: Option<String>,
}

impl RouteOptionsFields {
    pub fn is_empty(&self) -> bool {
        *self == RouteOptionsFields::default()
    }

    /// Merge a later action's fields over earlier ones
    /// (route/route.go matchRule applyRouteOptionsOverride plus
    /// the metadata assignments): only set fields overwrite.
    pub fn merge(&mut self, other: &RouteOptionsFields) {
        if other.override_address.is_some() {
            self.override_address = other.override_address.clone();
        }
        if other.override_port != 0 {
            self.override_port = other.override_port;
        }
        if other.network_strategy.is_some() {
            self.network_strategy = other.network_strategy.clone();
        }
        if other.fallback_delay.is_some() {
            self.fallback_delay = other.fallback_delay;
        }
        self.udp_disable_domain_unmapping |= other.udp_disable_domain_unmapping;
        self.udp_connect |= other.udp_connect;
        if other.udp_timeout.is_some() {
            self.udp_timeout = other.udp_timeout;
        }
        // route/route.go: a set TLSFragment replaces the
        // earlier method wholesale (not OR-ed per flag).
        if other.tls_fragment || other.tls_record_fragment || other.tls_disorder_fragment {
            self.tls_fragment = other.tls_fragment;
            self.tls_record_fragment = other.tls_record_fragment;
            self.tls_disorder_fragment = other.tls_disorder_fragment;
            self.tls_fragment_fallback_delay = other.tls_fragment_fallback_delay;
        }
        if other.tls_spoof.is_some() {
            self.tls_spoof = other.tls_spoof.clone();
            self.tls_spoof_method = other.tls_spoof_method.clone();
        }
    }
}
