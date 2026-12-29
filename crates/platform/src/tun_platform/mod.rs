//! Darwin/Windows TUN platform + bridge backends (IN-32 /
//! OUT-12), following sing-tun `tun_darwin.go` /
//! `tun_windows.go` and sing-box `protocol/bridge/`
//! backend_darwin.go / backend_windows.go structure.
//!
//! What is implemented here, honestly scoped:
//! - Pure command plans (unit-tested on every OS): darwin
//!   `ifconfig`/`route`/`sysctl`/`pfctl` and windows `netsh`
//!   argument lists for TUN address+auto_route and for the
//!   bridge NAT/forwarding setup, including the matching
//!   teardown commands. Plans are data; executors run them
//!   in order and roll back on failure.
//! - Darwin device: utun via PF_SYSTEM/SYSPROTO_CONTROL
//!   (com.apple.net.utun_control), 4-byte address-family
//!   header stripped/added on the packet channel. Requires
//!   root for utun creation + route/pf changes.
//! - Windows device: Wintun via runtime-loaded `wintun.dll`
//!   (no link-time dependency; the DLL must sit next to the
//!   executable, as upstream ships it). Session ring
//!   receive/send with the read-wait event. Requires
//!   administrator for adapter creation + netsh changes.
//! - Bridge: second TUN device (utun/wintun) with the same
//!   port addresses as the Linux backend (192.0.2.1+index /
//!   2001:db8::1+index), kernel forwarding + NAT masquerade
//!   (darwin pf anchor `sing-box-bridge-<if>`; windows
//!   `netsh routing ip nat`, which needs the Routing and
//!   Remote Access role — on desktop Windows without it the
//!   NAT install fails and bridge start errors explicitly
//!   instead of pretending to forward).
//!
//! Explicitly NOT implemented (start-time errors, never
//! silent): darwin/windows `strict_route` (pf anchor /
//! WFP kill-switch), include/exclude interface/uid/package/
//! mac filters, `auto_redirect`, `netns`, `multi_queue`,
//! dns_mode=native system-DNS takeover, platform http_proxy.
//! Egress-interface resync on network change (Linux backend
//! polls; here the NAT egress is bound at start), IPv6 NAT
//! on windows (netsh routing NAT is IPv4-only; the v6 port
//! is disabled, mirroring the Linux v6-failure fallback).
//! None of this has run on a real darwin/windows host yet:
//! verification is cfg compile-checks for
//! aarch64-apple-darwin / x86_64-pc-windows-msvc plus the
//! plan unit tests on Linux.

use common::flow::{FlowPort, FlowReturn};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use common::inbound::{PacketChannel, TunPlatform};
use common::TunOptions;
use common::{msg, CoreError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

mod bridge;
#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
mod darwin_io;
mod plan;
#[cfg(target_os = "windows")]
mod windows;

pub use bridge::*;
#[cfg(target_os = "macos")]
pub use darwin::{start_bridge as darwin_start_bridge, DarwinTunPlatform};
pub use plan::*;
#[cfg(target_os = "windows")]
pub use windows::{start_bridge as windows_start_bridge, WindowsTunPlatform};

#[cfg(test)]
mod tests {
    use super::*;

    fn tun_options() -> TunOptions {
        TunOptions {
            address: vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()],
            auto_route: true,
            mtu: 9000,
            ..Default::default()
        }
    }

    fn rendered(plan: &PlatformPlan) -> Vec<String> {
        plan.setup
            .iter()
            .map(|c| format!("{} {}", c.program, c.args.join(" ")))
            .collect()
    }

    #[test]
    fn darwin_tun_plan_split_default() {
        let plan = darwin_tun_plan("utun7", &tun_options(), None).unwrap();
        let setup = rendered(&plan);
        assert!(setup.iter().any(|c| c
            == "ifconfig utun7 inet 172.19.0.1 172.19.0.1 netmask 255.255.255.252 mtu 9000 up"));
        assert!(setup
            .iter()
            .any(|c| c == "route -n add -inet -net 0.0.0.0/1 -interface utun7"));
        assert!(setup
            .iter()
            .any(|c| c == "route -n add -inet -net 128.0.0.0/1 -interface utun7"));
        assert!(setup
            .iter()
            .any(|c| c == "route -n add -inet6 -net ::/1 -interface utun7"));
        assert!(setup
            .iter()
            .any(|c| c == "route -n add -inet6 -net 8000::/1 -interface utun7"));
        // Teardown deletes routes before addresses.
        let first = &plan.teardown[0];
        assert_eq!(first.program, "route");
        assert!(plan.teardown.iter().all(|c| c.best_effort));
    }

    #[test]
    fn darwin_tun_plan_exclude_needs_gateway() {
        let mut options = tun_options();
        options.route_exclude_address = vec!["192.168.0.0/16".into()];
        assert!(darwin_tun_plan("utun7", &options, None).is_err());
        let plan = darwin_tun_plan(
            "utun7",
            &options,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        )
        .unwrap();
        assert!(rendered(&plan)
            .iter()
            .any(|c| c == "route -n add -inet -net 192.168.0.0/16 192.168.1.1"));
    }

    #[test]
    fn windows_tun_plan_netsh() {
        let plan = windows_tun_plan("sing-box", &tun_options(), None).unwrap();
        let setup = rendered(&plan);
        assert!(setup.iter().any(|c| c
            == "netsh interface ipv4 set address name=sing-box source=static address=172.19.0.1/30 store=active"));
        assert!(setup.iter().any(|c| c
            == "netsh interface ipv4 add route prefix=0.0.0.0/1 interface=sing-box nexthop=172.19.0.1 metric=0 store=active"));
        assert!(setup.iter().any(|c| c
            == "netsh interface ipv6 add route prefix=8000::/1 interface=sing-box nexthop=fdfe:dcba:9876::1 metric=0 store=active"));
    }

    #[test]
    fn bridge_plans_and_addresses() {
        let (v4, v6) = bridge_port_addresses(1);
        assert_eq!(v4, Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(v6.to_string(), "2001:db8::2");
        let plan = darwin_bridge_plan("utun9", "en0", v4, Some(v6));
        let pf = plan
            .setup
            .iter()
            .find(|c| c.program == "pfctl" && c.stdin.is_some())
            .unwrap();
        let rules = pf.stdin.as_ref().unwrap();
        assert!(rules.contains("nat on en0 inet from 192.0.2.2 to any -> (en0)"));
        assert!(rules.contains("nat on en0 inet6 from 2001:db8::2 to any -> (en0)"));
        assert!(rendered(&plan)
            .iter()
            .any(|c| c == "sysctl -w net.inet.ip.forwarding=1"));
        let plan = windows_bridge_plan("sing-box-bridge", "Ethernet", v4);
        let setup = rendered(&plan);
        assert!(setup
            .iter()
            .any(|c| c == "netsh routing ip nat add interface Ethernet full"));
        assert!(setup
            .iter()
            .any(|c| c == "netsh routing ip nat add interface sing-box-bridge private"));
    }

    #[test]
    fn unsupported_fields_listed() {
        let mut options = tun_options();
        options.strict_route = true;
        options.include_uid = vec![501];
        assert_eq!(
            unsupported_tun_fields(&options),
            vec!["strict_route", "include_uid"]
        );
        assert!(unsupported_tun_fields(&tun_options()).is_empty());
    }

    #[test]
    fn parse_addresses_validation() {
        assert!(parse_addresses(&["not-an-ip".into()]).is_err());
        assert!(parse_addresses(&["10.0.0.1/33".into()]).is_err());
        assert_eq!(
            parse_addresses(&["10.0.0.1".into()]).unwrap(),
            vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32)]
        );
    }
}
