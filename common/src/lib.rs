//! Common network primitives shared by every layer
//! (official: `common/`, `adapter/` address types).

pub mod addr;
pub mod egress;
pub mod error;
pub mod local_dns;
pub mod log;
pub mod platform;
pub mod stream;
pub mod tasks;
pub mod time;

pub use addr::{
    build_icmp_echo_packet, build_icmp_echo_reply, build_icmp_fragment_time_exceeded,
    build_icmp_info_reply, build_icmp_packet, build_icmp_protocol_unreachable,
    build_icmp_unreachable, build_udp_packet, is_ip, normalize_mac_address, parse_socksaddr,
    socks_udp_decode, socks_udp_encode, socksaddr, split_host_port, HostEnvironment, Target,
    TargetMeta, UdpAddr,
};
pub use egress::{
    classify_egress, classify_in, egress_class_alive, egress_prefixes, egress_snapshot,
    interface_addresses, is_global_unicast, select_source_address, EgressPrefix, InterfaceAddress,
};
pub use error::{msg, CoreError};
pub use local_dns::{LocalDnsExchangeFn, LocalDnsLookupFn, LocalDnsTransport};
pub use log::{instance_log_tag, Level as LogLevel, LogEntry, LogSink, Logger};
pub use platform::{
    auto_detect_interface, bind_interface, bind_tcp_listener, bind_tcp_listener_str,
    bind_tcp_listener_str_with_options, bind_tproxy_tcp, bind_tproxy_udp, bind_tproxy_writeback,
    bind_udp, bind_udp_exact, bind_udp_exact_std, bind_udp_listener, bind_udp_listener_host,
    bind_udp_listener_host_with_options, bind_udp_std, clear_socket_protector_if, connect_tcp,
    connect_tcp_any, connect_tcp_resolved, connect_tcp_std, current_dialer_options,
    current_route_destination_ips, current_route_dialer_override, current_udp_connect,
    default_interface, default_mark, format_os_error, host_interfaces, original_destination,
    protect_fd, protect_fd_for, protect_std_udp, recv_tproxy_udp, resolve_netns,
    resolve_netns_path, send_udp_batch, set_auto_detect_interface, set_bind_interface,
    set_default_interface, set_default_mark, set_host_interfaces, set_network_namespace_paths,
    set_socket_protector, set_vpn_lifecycle, set_vpn_starting_wait_timeout, socket_protector,
    udp_gso_disabled, udp_gso_groups, update_network_namespace_path, vpn_lifecycle,
    with_dialer_options, with_route_destination_ips, with_route_dialer_override, with_udp_connect,
    BindAddress, ConnectionOwner, DefaultInterface, DialerOptions, HostInterface,
    RouteDialerOverride, SocketProtector, VpnLifecycle, VpnProtectState,
};
pub use stream::{
    box_stream_raw_fd, current_vision_splice, preserve_raw_fd, set_tcp_brutal, tag_stream,
    vision_splice_capture, with_vision_splice, with_vision_splice_capture, without_vision_splice,
    BoxStream, FdTaggedStream, Io, VisionSplice, VisionSpliceCapture,
};

/// Standard base64 (RFC 4648, padded). Moved here from the
/// removed MitM processing module; ui_nodes still needs it.
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
pub use tasks::{udp_dispatch_permit, CancellationToken, TaskTracker, UdpGate, UdpPermit};
pub use time::{
    current_engine_scope, spawn_local_scoped, spawn_scoped, time_now, time_offset_nanos,
    unix_now_nanos, unix_now_secs, with_engine_scope, with_engine_scope_opt,
    with_engine_scope_opt_local, CertRootsProvider, EngineScope, TimeOffsetState,
};
