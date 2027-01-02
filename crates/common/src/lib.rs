//! Common network primitives shared by every layer
//! (official: `common/`, `adapter/` address types).

pub mod addr;
pub mod buffer_pool;
pub mod buffer_profile;
pub mod cert_options;
pub mod config_options;

pub mod dial_gate;
pub mod dialer;
pub mod dns_cache_key;
pub mod dns_message;
pub mod dns_query_ctx;
pub mod domain_set;
pub mod egress_schedule;
pub mod endpoint_options;
pub mod error;
pub mod flow;
pub mod framing;
pub mod headers;
pub mod http_client_options;
pub mod inbound;
pub mod listen_options;
pub mod local_dns;
pub mod log;
pub mod memory_trim;
pub mod netns_options;
pub mod packet;
pub mod power;
pub mod proto_options;
pub mod route_types;
pub mod rule_options;
pub mod session_gate;
pub mod stream;
pub mod tls_options;
pub mod transport_options;
pub mod tun_options;
pub mod util;
pub mod utls_catalog;
pub mod vision;
pub mod vless_encryption;
pub mod x_forwarded_for;

pub use addr::{
    build_icmp_echo_packet, build_icmp_echo_reply, build_icmp_fragment_time_exceeded,
    build_icmp_info_reply, build_icmp_packet, build_icmp_protocol_unreachable,
    build_icmp_unreachable, build_udp_packet, format_host, format_host_port, is_ip,
    normalize_mac_address, normalize_network_type, parse_socksaddr, socks_udp_decode,
    socks_udp_encode, socksaddr, split_host_port, HostEnvironment, Target, TargetMeta, UdpAddr,
};

pub use buffer_pool::{
    acquire_buffer, buffer_pool_stats, trim_buffer_pool, trim_buffer_pool_level, PooledBuffer,
};
pub use buffer_profile::{BufferProfile, ProfileParams};
pub use cert_options::{
    AcmeDns01Options, CertificateProvider, CertificateProviderRef, SecretString,
};
pub use config_options::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_detour,
    outbound_domain_resolver_mut, rewrite_inline_detour, rewrite_inline_endpoint_detour,
    set_outbound_detour, CacheFileOptions, ClashApiOptions, DebugOptions, DerpMeshWith,
    DerpVerifyClientUrl, EchOverride, ExperimentalOptions, FailedSubscriptionNode, HealthCheck,
    Inbound, InboundKind, LogOptions, NtpOptions, ObservabilityOptions, Options, Outbound,
    OutboundKind, Provider, ProviderKind, ProviderOverrides, RealityOverride, Service,
    SubscriptionNodes, TlsFragmentOverride, UsbipDeviceMatch, UtlsOverride, V2RayApiOptions,
    VmessLengthMode, LOG_LEVELS,
};
pub use endpoint_options::{
    build_masque_allowed_routes, build_vpn_address_pools, DerivedEndpoint, DerpServerOptions,
    Endpoint, EndpointKind, IkeV2ClientEapTlsOptions, IkeV2ClientOptions, IkeV2ServerEapTlsOptions,
    IkeV2ServerOptions, MasqueClientOptions, MasqueServerOptions, MasqueWarpOptions,
    NestedDialerOptions, OpenConnectFormEntry, OpenConnectOptions, OpenVpnClientOptions,
    OpenVpnPushDnsServer, OpenVpnRemote, OpenVpnServerOptions, OpenVpnTlsOptions,
    SstpClientEapTlsOptions, SstpClientOptions, SstpServerEapTlsOptions, SstpServerOptions,
    TailscaleOptions, VpnCommon, VpnUser, WireGuardOptions, WireGuardPeer,
};
pub use error::{is_closed_or_canceled, msg, CoreError};
pub use framing::{
    append_checked, frame_stats, record_uot_malformed, record_uot_oversized_dropped,
    record_uot_reply_dropped, record_ws_ignored_frame_dropped, record_ws_malformed_frame,
    record_ws_oversized_frame, record_ws_pong_dropped, record_ws_relay_cancelled, FrameBudget,
    FrameReject, FrameStats, PendingBuffer,
};
pub use headers::sanitize_h2_headers;
pub use http_client_options::{HttpClient, HttpClientRef};
pub use listen_options::{socket_addr_of, InboundTlsConfig, ListenOptions};
pub use local_dns::{LocalDnsExchangeFn, LocalDnsLookupFn, LocalDnsTransport};
pub use log::{
    instance_log_tag, Level as LogLevel, LogEntry, LogSink, LogStats, Logger,
    LOG_BROADCAST_CAPACITY, LOG_ENTRY_MAX_BYTES, LOG_PENDING_MAX_BYTES, LOG_PENDING_MAX_ENTRIES,
    LOG_RING_MAX_BYTES, LOG_RING_MAX_ENTRIES, LOG_RING_RESERVED_BYTES, LOG_RING_RESERVED_ENTRIES,
};
pub use memory_trim::{
    allocator_collect, next_deadline, trim_gate_decide, MemoryTrimLevel, TrimGate, WakeBackoff,
};
pub use netns_options::{
    validate_network_namespaces, validate_network_namespaces_on, NetworkNamespace,
};
pub use session_gate::SessionDialGate;
pub use stream::{
    box_stream_raw_fd, counting_stream, prefixed_stream, preserve_raw_fd, relay_bidirectional,
    set_tcp_brutal, tag_stream, BoxStream, FdTaggedStream, Io, TransparentStream,
};
pub use vision::{
    current_vision_splice, vision_splice_capture, with_vision_splice, with_vision_splice_capture,
    without_vision_splice, VisionSplice, VisionSpliceCapture,
};
pub use vless_encryption::{parse_vless_encryption, VlessEncryptionConfig};
pub use x_forwarded_for::XForwardedForOptions;

pub use dialer::{BindAddress, DialerOptions};

pub use dns_cache_key::{cache_capacity, parse_persistent_cache_key, CacheKey};
pub use dns_message::{
    decode_name, encode_name, try_encode_name, validate_svcb_rdata, Edns, Message, Question,
    Record, TYPE_A, TYPE_AAAA, TYPE_CNAME,
};
pub use dns_query_ctx::{
    OwnedQueryCtx, QueryCtx, ResponseChecker, RESPONSE_REJECTED, RESPONSE_REJECTED_CACHED,
};
pub use domain_set::{reverse_bytes, AdguardSet, DomainSet, IpRanges};
pub use packet::{
    channel_pair, BoxFuture, ConnectedPacket, DatagramTransport, PacketConn, PacketConnection,
};
pub use proto_options::{
    base64_decode_strict, parse_uuid, CloudflaredDialer, CloudflaredOptions, GroupProviders,
    Hy2Realm, Masquerade, NamedUser, SsDestination, TailcatDerpOptions, TailcatInboundOptions,
    TailcatOutboundOptions, TailcatUser, User,
};
pub use route_types::{RejectMethod, RouteOptionsFields};
pub use rule_options::{
    default_format, parse_port_range, Conditions, DnsAction, DnsActionOptions, DnsOptions,
    DnsResponseMatch, DnsRule, DnsServer, DnsServerKind, GeoDbOptions, HeadlessRule,
    HostsPredefined, RemoteDns, Route, Rule, RuleAction, RuleSet, RuleSetKind, DNS_CONDITION_KEYS,
    HEADLESS_CONDITION_KEYS, ROUTE_CONDITION_KEYS, UNMATCHABLE_KEYS,
};
pub use tls_options::{
    h2_receive_windows, normalize_tls_handshake_timeout, rand_bytes, resolve_tls_handshake_timeout,
    CertificateOptions, DomainResolver, EchOptions, InboundRealityOptions, InboundTlsOptions,
    QuicOptions, RealityOptions, TlsOptions, UtlsOptions, H2_SERVER_IDLE_TIMEOUT,
    H2_SERVER_MAX_CONCURRENT_STREAMS, TLS_HANDSHAKE_TIMEOUT_DEFAULT,
};
pub use transport_options::{
    InboundMultiplexOptions, MultiplexOptions, Transport, XHttpDownloadOptions, XHttpOptions,
    XHttpXmuxOptions,
};
pub use tun_options::{TunHttpProxyOptions, TunOptions, TunPlatformOptions};
pub use util::*;
