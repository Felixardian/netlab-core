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
    /// protocol/tun.NewInbound: a desktop Darwin utun is not a Network Extension.
    pub fn effective_mtu(&self) -> u32 {
        self.mtu_for_platform(cfg!(target_os = "android"), cfg!(target_os = "ios"))
    }

    pub fn mtu_for_platform(&self, android: bool, network_extension: bool) -> u32 {
        if self.mtu > 0 {
            self.mtu
        } else if network_extension {
            4064
        } else if android {
            9000
        } else {
            65535
        }
    }

    pub fn effective_udp_timeout(&self) -> std::time::Duration {
        self.udp_timeout
            .as_deref()
            .and_then(crate::parse_duration)
            .filter(|t| !t.is_zero())
            .unwrap_or(std::time::Duration::from_secs(300))
    }

    pub fn effective_dns_mode(&self) -> &str {
        match self.dns_mode.as_str() {
            "" if self.auto_route => "hijack",
            "" => "disabled",
            mode => mode,
        }
    }

    /// sing-tun HasNextAddress. Use the first prefix of each family.
    /// A /0 has a zero mask; shifting by the address width would panic.
    pub fn next_address(&self, ipv6: bool) -> Option<std::net::IpAddr> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let prefix = self.address.iter().find(|s| s.contains(':') == ipv6)?;
        let (ip, bits, _) = crate::parse_cidr(prefix)?;
        let width = if ipv6 { 128 } else { 32 };
        let next = ip.checked_add(1)?;
        if (!ipv6 && next > u32::MAX as u128) || (bits != 0 && ((next ^ ip) >> (width - bits)) != 0)
        {
            return None;
        }
        Some(if ipv6 {
            IpAddr::V6(Ipv6Addr::from(next))
        } else {
            IpAddr::V4(Ipv4Addr::from(next as u32))
        })
    }

    /// sing-tun DNSServerAddress: explicit servers are grouped by configured
    /// family. Never synthesize the other family for an explicit list.
    pub fn dns_servers(&self) -> Result<Vec<std::net::IpAddr>, crate::CoreError> {
        use std::net::IpAddr;
        let mut out = Vec::new();
        for ipv6 in [false, true] {
            if !self.address.iter().any(|p| p.contains(':') == ipv6) {
                continue;
            }
            if self.dns_address.is_empty() {
                if let Some(next) = self.next_address(ipv6) {
                    out.push(next);
                }
            } else {
                for text in &self.dns_address {
                    let addr = text
                        .parse::<IpAddr>()
                        .map_err(|_| crate::msg("invalid TUN DNS address"))?;
                    if addr.is_ipv6() == ipv6 {
                        out.push(addr);
                    }
                }
            }
        }
        if self.dns_address.is_empty() && !self.address.is_empty() && out.is_empty() {
            return Err(crate::msg(
                "no usable next address for TUN DNS; specify dns_address",
            ));
        }
        Ok(out)
    }

    /// protocol/tun.StartStateInitialize: only synthesized destinations
    /// receive implicit DNS handling. Explicit servers follow routing rules.
    pub fn dns_hijack_addresses(&self) -> Vec<std::net::IpAddr> {
        if self.effective_dns_mode() == "disabled" || !self.dns_address.is_empty() {
            return Vec::new();
        }
        [false, true]
            .into_iter()
            .filter_map(|v6| self.next_address(v6))
            .collect()
    }

    /// reF1nd protocol/tun.NewInbound registers a host mark only
    /// when the redirector operates in this network namespace.
    pub fn host_redirect_mark(&self) -> Option<u32> {
        if !self.auto_redirect
            || self.auto_redirect_disable_mark_mode
            || self.netns.as_deref().is_some_and(|s| !s.is_empty())
        {
            return None;
        }
        Some(match self.auto_redirect_output_mark {
            0 => 0x2024,
            m => m,
        })
    }

    pub fn redirect_conflict(&self, android: bool) -> Option<&'static str> {
        if android && self.auto_redirect_disable_mark_mode {
            return Some("`auto_redirect_disable_mark_mode` is not supported on Android");
        }
        if self.auto_redirect
            && self.auto_redirect_disable_mark_mode
            && (!self.route_address_set.is_empty() || !self.route_exclude_address_set.is_empty())
        {
            return Some("`auto_redirect` mark mode cannot be disabled with `route_address_set` or `route_exclude_address_set`");
        }
        None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_servers_never_become_implicit_destinations() {
        let mut tun = TunOptions {
            auto_route: true,
            address: vec!["0.0.0.0/0".into(), "::/0".into()],
            ..Default::default()
        };
        let expected: Vec<std::net::IpAddr> =
            vec!["0.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        assert_eq!(tun.dns_hijack_addresses(), expected);
        tun.dns_address.push("192.0.2.2".into());
        assert!(tun.dns_hijack_addresses().is_empty());
        assert_eq!(tun.dns_servers().unwrap().len(), 1);
    }

    #[test]
    fn tun_defaults_apply_to_stack_and_device() {
        let tun = TunOptions {
            udp_timeout: Some("0s".into()),
            ..Default::default()
        };
        assert_eq!(tun.effective_udp_timeout().as_secs(), 300);
        assert_eq!(tun.mtu_for_platform(false, false), 65535);
        assert_eq!(tun.mtu_for_platform(true, false), 9000);
        assert_eq!(tun.mtu_for_platform(false, true), 4064);
    }
}

#[test]
fn batch115_redirect_mark_and_platform_boundaries() {
    let mut t = TunOptions {
        auto_redirect_disable_mark_mode: true,
        ..Default::default()
    };
    assert!(t.redirect_conflict(true).unwrap().contains("Android"));
    assert!(t.redirect_conflict(false).is_none());
    t.auto_redirect = true;
    t.auto_route = true;
    assert_eq!(t.host_redirect_mark(), None);
    t.route_exclude_address_set.push("lab".into());
    assert!(t.redirect_conflict(false).is_some());
    t.auto_redirect_disable_mark_mode = false;
    assert_eq!(t.host_redirect_mark(), Some(0x2024));
    t.auto_redirect_output_mark = 31;
    assert_eq!(t.host_redirect_mark(), Some(31));
    t.netns = Some("lab".into());
    assert_eq!(t.host_redirect_mark(), None);
    t.netns = None;
    t.auto_redirect = false;
    assert_eq!(t.host_redirect_mark(), None);
}
