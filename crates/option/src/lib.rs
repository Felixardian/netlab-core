//! sing-box configuration parsing and strict validation.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Top-level structure and `DisallowUnknownFields`: `option/options.go`
//!   (`_Options`, `Options.UnmarshalJSONContext`, `checkOptions`).
//! - Outbound/inbound type names: `constant/proxy.go`.
//! - Selector/urltest fields: `option/group.go`.
//! - Socks outbound / mixed inbound fields: `option/simple.go`
//!   (`SOCKSOutboundOptions`, `HTTPMixedInboundOptions`).
//! - Direct outbound deprecated override rejection: `option/direct.go`.
//! - Listen fields: `option/inbound.go` (`ListenOptions`).
//! - Dialer/server fields: `option/outbound.go`
//!   (`DialerOptions`, `ServerOptions`).
//! - Route fields: `option/route.go` (`RouteOptions`); rule conditions and
//!   actions: `option/rule.go`, `option/rule_action.go`; rule-sets:
//!   `option/rule_set.go` (plus SBR remote `path` cache field,
//!   `domain_is_ech`, listable `clash_mode`, `domain_match_strategy`).
//! - DNS options/servers: `option/dns.go` (`RawDNSOptions`,
//!   `DNSClientOptions`, typed server options; group server is an
//!   SBR/reF1nd extension, `GroupDNSServerOptions` in the SBR branch).
//! - DNS rules: `option/rule_dns.go` (`RawDefaultDNSRule`,
//!   `RawLogicalDNSRule`); DNS actions: `option/rule_action.go`
//!   (`DNSRouteActionOptions`, `DNSRouteActionPredefined`).
//! - Shadowsocks/VLESS/Trojan/VMess outbound fields:
//!   `option/shadowsocks.go`, `option/vless.go` (plus SBR `encryption`
//!   extension), `option/trojan.go`, `option/vmess.go`.
//! - TUN inbound fields: `option/tun.go` (`TunInboundOptions`, plus SBR
//!   `auto_redirect_disable_mark_mode`), `option/tun_platform.go`,
//!   `option/inbound.go` (`UDPNATBehavior`, `UDPTimeoutCompat`, legacy
//!   `InboundOptions`); construction/defaults: `protocol/tun/inbound.go`
//!   (MTU defaults, legacy-field rejection, auto_redirect requires
//!   auto_route, uid range parsing, MAC parsing); stack names and DNS
//!   mode/address derivation: sagernet/sing-tun `stack.go`, `tun.go`
//!   (`DNSModeOrDefault`, `Inet4DNSAddress`/`Inet6DNSAddress`);
//!   `constant/timeout.go` (UDPTimeout 5m, ICMPTimeout 10s).
//! - AnyTLS/ShadowTLS outbound fields: `option/anytls.go`
//!   (`AnyTLSOutboundOptions`), `option/shadowtls.go`
//!   (`ShadowTLSOutboundOptions`; note: official outbound has no
//!   `handshake` field, that is inbound-only).
//! - Outbound TLS fields: `option/tls.go` (`OutboundTLSOptions`);
//!   transport fields: `option/v2ray_transport.go`; multiplex:
//!   `option/multiplex.go`.
//! - Providers (SBR/reF1nd extension, Felixardian/sing-box branch SBR):
//!   `option/provider.go` (local/remote/inline, health_check, overrides),
//!   `option/group.go` `GroupCommonOption` (providers/exclude/include/
//!   use_all_providers), `constant/provider.go` type names,
//!   `provider/parser/{parser,sing_box,raw,link}.go` subscription formats.
//! - Endpoints: `option/wireguard.go` (`WireGuardEndpointOptions`,
//!   `WireGuardPeer`), `protocol/wireguard/endpoint.go` (detour vs
//!   listen_port conflict), `transport/wireguard/endpoint.go`
//!   (key decoding, missing allowed ips, reserved length, MTU
//!   default 1408), `transport/wireguard/client_bind.go` (reserved
//!   bytes patched at the bind layer). Other endpoint types are
//!   modeled for validation from `option/tailscale.go`,
//!   `option/masque.go`, `option/openvpn.go`,
//!   `option/openconnect.go`, `option/ikev2.go` and error
//!   explicitly as unimplemented.
//! - Domain resolver: `option/outbound.go` (`DomainResolveOptions`,
//!   string-or-object form), `option/route.go` (`default_domain_resolver`).
//! - Strategy names: `option/types.go` (`DomainStrategy`); server type
//!   names: `constant/dns.go`.
//!
//! Deviation policy: known-but-unimplemented sections/types/fields are
//! collected and reported as errors, never silently accepted. Official
//! sing-box would accept them; this is intentional until each is ported.
pub mod build_tags;
pub(crate) mod certificate;
pub mod dns;
pub mod endpoint;
pub(crate) mod experimental;
pub(crate) mod helpers;
pub(crate) mod http_client;
pub mod inbound;
pub(crate) mod inbound_parse_tun;
pub(crate) mod inout_validate;
pub mod outbound;
pub mod provider;
pub(crate) mod reference;
pub mod route;
pub mod rule_set;
pub mod service;
pub(crate) mod shared;
pub(crate) mod top;
pub(crate) mod transport;
mod validate;
mod wire;

pub use build_tags::*;
pub use common::{
    base64_decode_strict, parse_uuid, EchOptions, Hy2Realm, InboundMultiplexOptions,
    MultiplexOptions, QuicOptions, RealityOptions, TlsOptions, Transport, UtlsOptions,
    XHttpDownloadOptions, XHttpOptions, XHttpXmuxOptions,
};
pub use dns::*;
pub use endpoint::*;
pub(crate) use helpers::*;
pub use inbound::*;
pub use outbound::*;
pub use provider::*;
pub(crate) use reference::{
    get_ref, get_ref_list, resolve_parameterized_refs, take_current_refs, with_ref_scope,
};
pub use route::*;
pub use rule_set::*;
pub use service::*;
pub(crate) use shared::*;
pub use top::*;
pub use transport::*;
pub(crate) use validate::validate;

pub use common::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_detour,
    outbound_domain_resolver_mut, rewrite_inline_detour, rewrite_inline_endpoint_detour,
    set_outbound_detour, CacheFileOptions, ClashApiOptions, DebugOptions, DerpMeshWith,
    DerpVerifyClientUrl, EchOverride, ExperimentalOptions, FailedSubscriptionNode, HealthCheck,
    Inbound, InboundKind, LogOptions, NtpOptions, ObservabilityOptions, Options, Outbound,
    OutboundKind, Provider, ProviderKind, ProviderOverrides, RealityOverride, Service,
    SubscriptionNodes, TlsFragmentOverride, UsbipDeviceMatch, UtlsOverride, V2RayApiOptions,
    LOG_LEVELS,
};

#[cfg(test)]
mod beta6_tests;
