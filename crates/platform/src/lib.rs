//! Platform capability: host socket hooks, egress protection
//! and interface classification (Phase 1a extraction from
//! `common`, pure move; blueprint `platform` crate).

pub mod egress;
pub mod platform;
pub mod tun_platform;

pub use egress::{
    classify_egress, classify_in, egress_class_alive, egress_prefixes, egress_snapshot,
    interface_addresses, is_global_unicast, select_source_address, EgressPrefix, InterfaceAddress,
};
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
