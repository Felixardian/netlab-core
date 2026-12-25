//! Network primitives (blueprint `net` crate, Phase 2a):
//! TCP/UDP socket construction with egress protection,
//! UDP batch/GSO sending, dialer task-local scopes, and
//! packet-IO offload helpers. Host hooks stay in
//! `platform`; protocol handshakes stay in `proto`.

/// Packet-IO offload primitives live in `platform`
/// (Phase 3h, avoids a platform->net cycle for the Linux
/// TUN pump); re-exported so `net::packet_io` paths stay.
pub use platform::packet_io;
pub mod socket;
pub mod udp_batch;

pub use socket::{
    apply_udp_socket_buffer, apply_udp_socket_buffer_to, bind_tcp_listener,
    bind_tcp_listener_str, bind_tcp_listener_str_with_options, bind_tproxy_tcp, bind_tproxy_udp,
    bind_tproxy_writeback, bind_udp, bind_udp_exact, bind_udp_exact_std, bind_udp_listener,
    bind_udp_listener_host, bind_udp_listener_host_with_options, bind_udp_std, connect_tcp,
    connect_tcp_any, connect_tcp_resolved, connect_tcp_std, current_dialer_options,
    current_route_destination_ips, current_route_dialer_override, current_udp_connect,
    effective_netns_path, original_destination, protect_std_udp, recv_tproxy_udp, send_udp_batch,
    udp_gso_disabled, udp_gso_groups, udp_socket_buffers, with_dialer_options,
    with_route_destination_ips, with_route_dialer_override, with_udp_connect, RouteDialerOverride,
    UdpSocketBuffers, UDP_SOCKET_BUFFER_SIZE,
};
pub use udp_batch::{
    gro_segment_ranges, is_capability_rejection, poll_recv_udp_batch, record_udp_gso_result,
    try_send_udp_segmented, udp_gso_latched_off, CapabilityLatch, UdpRecvBatch, UDP_BATCH_MAX,
};
