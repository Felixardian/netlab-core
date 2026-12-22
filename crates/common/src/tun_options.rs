//! TUN inbound value types (Phase 1b: moved from option
//! so adapter/platform contracts do not depend on option;
//! option re-exports unchanged).

/// `option/tun.go` TunInboundOptions (all fields; SBR branch adds
/// `auto_redirect_disable_mark_mode`). Platform side-effect fields
/// (auto_route/strict_route/include_*/...) are modeled and validated
/// here; the runtime errors explicitly when they are set without a
/// platform implementation (see singbox-core `tun.rs`).
#[derive(Debug, Clone, Default)]
pub struct TunOptions {
    pub interface_name: Option<String>,
    pub netns: Option<String>,
    /// 0 = official default (protocol/tun/inbound.go: Android 9000,
    /// NetworkExtension 4064, otherwise 65535; host may override).
    pub mtu: u32,
    pub address: Vec<String>,
    /// "", "disabled", "native" or "hijack" (sing-tun tun.go).
    pub dns_mode: String,
    pub dns_address: Vec<String>,
    pub auto_route: bool,
    pub iproute2_table_index: i64,
    pub iproute2_rule_index: i64,
    pub auto_redirect: bool,
    /// SBR/reF1nd extension (not in official sing-box).
    pub auto_redirect_disable_mark_mode: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_reset_mark: u32,
    pub auto_redirect_nfqueue: u16,
    pub auto_redirect_iproute2_fallback_rule_index: i64,
    pub exclude_mptcp: bool,
    pub loopback_address: Vec<String>,
    pub strict_route: bool,
    pub route_address: Vec<String>,
    pub route_address_set: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub include_uid_range: Vec<String>,
    pub exclude_uid: Vec<u32>,
    pub exclude_uid_range: Vec<String>,
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub include_mac_address: Vec<String>,
    pub exclude_mac_address: Vec<String>,
    /// Normalized Go duration string; a bare number means seconds
    /// (`UDPTimeoutCompat`, option/inbound.go). None = 5m default
    /// (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// "", "endpoint_independent", "address_dependent" or
    /// "address_and_port_dependent" (`UDPNATBehavior`).
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub multi_queue: bool,
    pub platform: Option<TunPlatformOptions>,
    /// Deprecated upstream but still parsed: "", "go", "system",
    /// "gvisor" or "mixed" (sing-tun stack.go NewStack).
    pub stack: String,
}

impl TunOptions {
    /// protocol/tun/inbound.go MTU defaults: NetworkExtension
    /// 4064, Android 9000, otherwise 65535.
    pub fn effective_mtu(&self) -> u32 {
        if self.mtu > 0 {
            self.mtu
        } else if cfg!(target_os = "android") {
            9000
        } else if cfg!(any(target_os = "ios", target_os = "macos")) {
            4064
        } else {
            65535
        }
    }
    /// Stack as configured. Official built without gVisor
    /// falls back from gvisor/mixed to the default stack
    /// (protocol/tun); this kernel implements all four
    /// stacks (gvisor/mixed on the own engine / system NAT,
    /// see docs/TUN.md), so no fallback applies.
    pub fn effective_stack(&self) -> &str {
        &self.stack
    }
}

/// `option/tun_platform.go` TunPlatformOptions.
#[derive(Debug, Clone, Default)]
pub struct TunPlatformOptions {
    pub http_proxy: Option<TunHttpProxyOptions>,
}

#[derive(Debug, Clone, Default)]
pub struct TunHttpProxyOptions {
    pub enabled: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub bypass_domain: Vec<String>,
    pub match_domain: Vec<String>,
}
