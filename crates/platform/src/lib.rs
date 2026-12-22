//! Platform capability: host socket hooks, egress protection
//! and interface classification (Phase 1a extraction from
//! `common`, pure move; blueprint `platform` crate).
//! Socket construction moved to `net` in Phase 2a;
//! `DialerOptions`/`BindAddress` definitions sank to
//! `common` (re-exported here for compatibility).

pub mod dbus;
pub mod egress;
pub mod platform;
pub mod tun_platform;

pub use common::{BindAddress, DialerOptions};
pub use egress::{
    classify_egress, classify_in, egress_class_alive, egress_prefixes, egress_snapshot,
    interface_addresses, is_global_unicast, select_source_address, EgressPrefix, InterfaceAddress,
};
pub use platform::{
    auto_detect_interface, bind_interface, bind_to_interface, clear_socket_protector_if,
    default_interface, default_mark, format_os_error, host_interfaces, interface_for_type,
    interface_index, protect_fd, protect_fd_for, resolve_netns, resolve_netns_path,
    set_auto_detect_interface, set_bind_interface, set_default_interface, set_default_mark,
    set_host_interfaces, set_network_namespace_paths, set_socket_mark, set_socket_protector,
    set_vpn_lifecycle, set_vpn_starting_wait_timeout, socket_protector,
    update_network_namespace_path, vpn_lifecycle, ConnectionOwner, DefaultInterface, HostInterface,
    SocketProtector, VpnLifecycle, VpnProtectState,
};
