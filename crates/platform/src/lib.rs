//! Platform capability: host socket hooks, egress protection
//! and interface classification (Phase 1a extraction from
//! `common`, pure move; blueprint `platform` crate).
//! Socket construction moved to `net` in Phase 2a;
//! `DialerOptions`/`BindAddress` definitions sank to
//! `common` (re-exported here for compatibility).
//!
//! Phase 3h: the platform residuals left in `engine` moved
//! here as pure platform operations — Linux TUN device /
//! routes (`linux_tun`), `auto_redirect` netfilter stage,
//! network-namespace holder operations (`netns`),
//! `set_system_proxy` (`system_proxy`), neighbor/DHCP-lease
//! lookup (`neighbor`) and the packet-IO offload primitives
//! (`packet_io`, sank from `net` so `linux_tun` does not
//! create a platform->net cycle; `net::packet_io` re-exports
//! it). Orchestration (when to start, holder registry,
//! guard restore order, logging) stays in `engine`.
//! Builder convergence B2: the TUN/auto_redirect/netns
//! code consumes common stable types only (TunOptions,
//! inbound/flow contracts, NetworkNamespace); no adapter
//! or option dependency remains (option is dev-only, for
//! parsing test fixtures).

#[cfg(target_os = "linux")]
pub mod auto_redirect;
pub mod dbus;
pub mod egress;
pub mod host;
#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod neighbor;
pub mod netns;
pub mod packet_io;
/// Compatibility alias: the module was `platform` before the
/// layout batch-2 rename to `host`.
pub use host as platform;
pub mod system_proxy;
pub mod tun_platform;
pub mod tun_routes;

pub use common::{BindAddress, DialerOptions};
pub use egress::{
    classify_egress, classify_in, egress_class_alive, egress_prefixes, egress_snapshot,
    interface_addresses, is_global_unicast, select_source_address, EgressPrefix, InterfaceAddress,
};
pub use host::{
    auto_detect_interface, bind_interface, bind_to_interface, claim_vpn_generation,
    clear_gate_logger, clear_host_storage_crypto_if, clear_socket_protector_if, default_interface,
    default_mark, format_os_error, host_interfaces, host_storage_crypto, interface_for_type,
    interface_index, protect_fd, protect_fd_for, resolve_netns, resolve_netns_path,
    set_auto_detect_interface, set_bind_interface, set_default_interface, set_default_mark,
    set_gate_logger, set_host_interfaces, set_host_storage_crypto, set_network_namespace_paths,
    set_socket_mark, set_socket_protector, set_vpn_lifecycle, set_vpn_starting_wait_timeout,
    socket_protector, sync_default_host_interface, update_network_namespace_path, vpn_generation,
    vpn_lifecycle, DefaultInterface, HostInterface, HostStorageCrypto, SocketProtector,
    VpnLifecycle, VpnProtectState,
};
pub use neighbor::interface_name_by_index;

// Compile the same pure Linux route planner on desktop test hosts.
#[cfg(all(test, not(target_os = "linux")))]
mod linux_rule_tests {
    use common::{msg, CoreError, TunOptions};
    use std::net::IpAddr;
    const USER_END: u32 = 0xffff_fffe;
    #[allow(dead_code)]
    mod auto_redirect {
        use super::*;
        include!("auto_redirect/options.rs");
        use common::inbound::AutoRedirectContext;
        use std::{io::Write, process::Command};
        mod run_helpers {
            include!("auto_redirect/run_helpers.rs");
        }
        use run_helpers::*;
        mod nft {
            include!("auto_redirect/nft.rs");
        }
        use nft::*;
        mod iptables {
            include!("auto_redirect/iptables.rs");
        }
        include!("auto_redirect/rule_tests.rs");
    }
    #[allow(dead_code)]
    mod routes {
        include!("linux_tun/routes.rs");
    }
}
