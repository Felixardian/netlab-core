//! Core trait definitions (official: `adapter/`).
//! Route/inbound/outbound/endpoint code depends only on these
//! traits, never on each other's concrete implementations.

pub mod config_parser;
pub mod connection;
pub mod context;
pub mod dns;
pub mod endpoint;
pub mod experimental;
pub mod flow;
pub mod group;
pub mod host;
pub mod inbound;
pub mod outbound;
pub mod provider;
pub mod route;
pub mod service;
pub mod tunnel;
pub mod vpn_auth;

pub use config_parser::{parse_config, register_config_parser, ConfigParser};
pub use connection::ConnectionInfo;
pub use context::{BoxFuture, DialContext, HttpClientContext, ResolvedHttpClient};
pub use dns::{
    with_exchange_dial_guard, DnsContext, RuleSetMetadata, TailscaleDnsNode, TailscaleDnsStatus,
    EXCHANGE_DIAL_DEPTH, EXCHANGE_DIAL_MAX_DEPTH, FAKEIP_LEASE_RENEW_AFTER_MS, FAKEIP_LEASE_TTL_MS,
};
pub use endpoint::{Endpoint, EndpointDnsConfig, EndpointDnsResolver};
pub use experimental::{SavedBinary, MAX_SAVED_BINARY_CONTENT};
pub use flow::{
    FakeIpHold, FlowAction, FlowCloseReason, FlowHandle, FlowJudgeRequest, FlowPort, FlowReturn,
    FlowTracker, FlowVerdict,
};
pub use group::{
    group_chain_snapshot, record_group_chain, GroupConnectionRegistry, GroupContext,
    InterruptHandle, InterruptPacket, InterruptStream, GROUP_CHAIN,
};
pub use host::{
    ClashModeHook, ConfigReloadChecker, ConnectionOwner, ConnectionSnapshot, GroupInfo,
    OutboundInfo, OwnerCacheKey, OwnerCacheValue, OwnerFinder, ProviderInfo, ProviderSubscription,
    RuleSetInfo, SelectHook,
};
pub use inbound::{
    AutoRedirectContext, AutoRedirectJudge, PacketChannel, PacketQueue, TunPlatform,
};
pub use outbound::{
    channel_pair, ConnectedPacket, DatagramTransport, PacketConn, PacketConnection,
};
pub use provider::ProviderMembers;
pub use route::{
    record_dns_hijack_failed, record_socks_batch_failed, record_ss_udp_concurrency_dropped,
    record_ss_udp_forward_failed, record_stream_udp_packet_failed,
    record_vless_udp_reply_encode_failed, record_vmess_udp_reply_encode_failed, reply_sink_stats,
    NatBehavior, ReplySink, ReplySinkStats, ResolveRequest, RouteContext, RouteDecision, RoutePlan,
    SniffRequest, UDP_REPLY_QUEUE_CAPACITY,
};
pub use service::{
    TailscaleServiceNode, TailscaleServiceStatus, TailscaleSession, TailscaleSessionReader,
    TailscaleSessionWriter,
};
pub use tunnel::{EndpointRegistrySession, EndpointStatus, TunnelContext, TunnelDataPlane};
pub use vpn_auth::{
    AuthChallengeBroker, NoPendingChallenge, VpnAuthChallenge, VpnAuthForm, VpnAuthFormChoice,
    VpnAuthFormField, VpnAuthResponse, VpnBrowserRequest, VpnBrowserResult,
};

/// Inclusive hop limit for group resolution and each outbound detour
/// traversal. A leaf at this depth is valid. This is a local safety bound.
pub const OUTBOUND_CHAIN_MAX_DEPTH: usize = 32;

/// Traffic accounting hook (official `service/ssmapi`
/// TrafficManager): the engine installs one per managed
/// shadowsocks inbound; proto wraps accepted streams / counts
/// UDP packets through it.
pub trait TrafficTracker: Send + Sync {
    /// Wrap an accepted TCP stream; reads count as uplink,
    /// writes as downlink, one TCP session per call.
    fn wrap_tcp(&self, user: &str, stream: common::BoxStream) -> common::BoxStream;
    /// Count one UDP packet (`up` = client -> target).
    fn count_udp(&self, user: &str, up: bool, bytes: usize);
    /// One UDP session started for `user`.
    fn udp_session(&self, user: &str);
}

pub use context::InboundReplay;
