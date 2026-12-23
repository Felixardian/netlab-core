//! Linux desktop TUN platform, following sing-tun
//! `tun_linux.go` (`NativeTun.start`/`routes`/`rules`/
//! `setRoute`/`setRules`/`unsetRoute`/`unsetRules`/`Close`),
//! `tun_rules.go` (`BuildAutoRouteRanges`, `ExcludedRanges`)
//! and sing-box `protocol/tun/inbound.go` (table/rule index
//! defaults 2022/9000, uid range parsing) module by module.
//!
//! Deviations, stated explicitly:
//! - netlink is driven through iproute2 (`ip`) and nftables
//!   through the `nft` CLI instead of raw netlink messages;
//!   the installed routes/rules are the same.
//! - GSO/GRO offload (batch 4): IFF_VNET_HDR +
//!   TUNSETOFFLOAD (CSUM|TSO4|TSO6|USO4|USO6, sing-tun
//!   `tun_linux_flags.go`) when `protocol/tun/inbound.go`
//!   enables it — Linux, no platform interface, stack
//!   ""/"go"/"gvisor", MTU < 49152. Ingress aggregates split
//!   to MTU packets, egress batches GRO-coalesce; transmit
//!   offload is probed on first use and disabled on
//!   EINVAL/EIO/EOPNOTSUPP (sing-tun
//!   `stack_go_io_linux.go`).
//! - `netns`: the interface is created and configured inside
//!   the named namespace (sing-tun `netns_linux.go`
//!   runInNetworkNamespace around start/close); packet pumps
//!   run in the host namespace on the returned fd.
//! - `multi_queue`: IFF_MULTI_QUEUE with one queue fd per CPU
//!   (sing-tun `tun_linux.go` open/openQueue,
//!   `stack_go_io_linux.go` queueCount=GOMAXPROCS), EINVAL on a
//!   persistent single-queue device falls back to one queue,
//!   as upstream. Each queue is its own packet channel; the
//!   stack runs an engine per queue with flow hashing
//!   (batch 4).
//! - `auto_redirect` (batch 6, `crate::auto_redirect`):
//!   nfqueue pre-match verdicts (true kernel bypass without
//!   an outbound, reject/reset, flow/hijack into the tun),
//!   mark mode and disable-mark mode, nftables with dynamic
//!   route/local/loopback sets, MAC/uid/interface matching,
//!   Docker DOCKER-USER + bridge-ingress return, iptables
//!   fallback (DISABLE_NFTABLES / nft probe failure), DNS
//!   hijack DNAT and DNS native systemd-resolved takeover.
//!   Remaining explicit errors: include/exclude package and
//!   android_user on desktop Linux.
//!
//! Anti-loop is the official one, not fwmark: locally generated
//! egress has iif=lo and a non-tun source, so it falls through
//! to the main table; only iif=lo with a tun source, forwarded
//! traffic (not iif lo), and traffic to the tun subnet are
//! policy-routed into the tun table. DNS (dport 53) is forced
//! into the tun table by the `not dport 53 lookup main
//! suppress_prefixlength 0` rule ordering.

use crate::auto_redirect::{self, RedirectState};
use crate::packet_io::{
    gro_coalesce, gso_split, SlabPool, VirtioNetHdr, GSO_MAX_SIZE, PACKET_BATCH_SIZE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use common::inbound::{AutoRedirectContext, PacketChannel, PacketQueue, TunPlatform};
use common::BufferProfile;
use common::TunOptions;
use common::{msg, CoreError};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// sing-tun `tun.go` DefaultIPRoute2TableIndex.
const DEFAULT_TABLE: i64 = 2022;
/// sing-tun `tun.go` DefaultIPRoute2RuleIndex.
const DEFAULT_RULE_INDEX: i64 = 9000;
/// sing-tun `tun_rules.go` userEnd.
const USER_END: u32 = 0xFFFF_FFFE;

#[derive(Default)]
pub struct LinuxTunPlatform {
    context: std::sync::Mutex<Option<AutoRedirectContext>>,
    redirect: std::sync::Mutex<Option<Arc<RedirectState>>>,
}

/// Run `f` inside the named network namespace (sing-tun
/// `netns_linux.go` execInNetworkNamespace: LockOSThread +
/// setns; here a dedicated thread, since setns is per-thread
/// and `ip`/`nft` subprocesses inherit it).
fn run_in_netns<T, F>(netns: Option<&str>, f: F) -> Result<T, CoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CoreError> + Send + 'static,
{
    let Some(netns) = netns else {
        return f();
    };
    let path = crate::resolve_netns_path(netns);
    let netns = netns.to_string();
    std::thread::spawn(move || -> Result<T, CoreError> {
        use std::os::fd::AsRawFd;
        let origin = std::fs::File::open("/proc/self/ns/net")
            .map_err(|e| msg(format!("linux tun netns {netns}: open origin ns: {e}")))?;
        let target = std::fs::File::open(&path)
            .map_err(|e| msg(format!("linux tun netns {netns}: open {path}: {e}")))?;
        // SAFETY: both fds are live namespace handles.
        if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(msg(format!(
                "linux tun netns {netns}: setns: {} (CAP_SYS_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        let result = f();
        // SAFETY: origin fd kept open across the call.
        unsafe { libc::setns(origin.as_raw_fd(), libc::CLONE_NEWNET) };
        result
    })
    .join()
    .map_err(|_| msg("linux tun netns thread panicked".to_string()))?
}

fn ip(args: &[&str]) -> Result<(), CoreError> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| msg(format!("linux tun: run `ip {}`: {e}", args.join(" "))))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(msg(format!(
            "linux tun: `ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn ip_best_effort(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

mod device;
mod routes;

#[cfg(test)]
use device::*;
use routes::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn options(json: &str) -> TunOptions {
        let parsed = option::parse(json).unwrap();
        parsed
            .inbounds
            .iter()
            .find_map(|inbound| match &inbound.kind {
                option::InboundKind::Tun(options) => Some((**options).clone()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn route_ranges_subtract_exclude() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"auto_route":true,
              "route_exclude_address":["10.0.0.0/8"]}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let ranges = build_route_ranges(&options).unwrap();
        assert!(ranges
            .iter()
            .all(|r| !r.overlaps(&Prefix::parse("10.0.0.0/8").unwrap())));
        // netipx RemovePrefix decomposition of 0.0.0.0/0 minus
        // 10.0.0.0/8: 0.0.0.0/1 contains the exclusion, so it
        // must be split further and cannot survive as a range.
        let expected: Vec<Prefix> = [
            "0.0.0.0/5",
            "8.0.0.0/7",
            "11.0.0.0/8",
            "12.0.0.0/6",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
            "128.0.0.0/1",
        ]
        .iter()
        .map(|p| Prefix::parse(p).unwrap())
        .collect();
        assert_eq!(ranges, expected);
    }

    #[test]
    fn rules_match_official_priority_layout() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24","fdfe:dcba:9876::1/126"],
              "auto_route":true,"strict_route":true}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let rules = build_rules(&options, "tun0", 2022, 9000).unwrap();
        let rendered: Vec<String> = rules.iter().map(|r| r.args("add").join(" ")).collect();
        // strict_route with both families: no unreachable rule.
        assert!(!rendered.iter().any(|r| r.contains("unreachable")));
        assert!(
            rendered.contains(&"-4 rule add priority 9000 to 172.19.0.0/24 table 2022".to_string())
        );
        assert!(rendered
            .contains(&"-4 rule add priority 9001 table 2022 suppress_prefixlength 0".to_string()));
        assert!(rendered.contains(
            &"-4 rule add priority 9002 not dport 53 table main suppress_prefixlength 0"
                .to_string()
        ));
        assert!(rendered.contains(&"-4 rule add priority 9003 not iif lo table 2022".to_string()));
        assert!(rendered.contains(&"-6 rule add priority 9004 table 2022".to_string()));
        assert!(rendered.contains(&"-4 rule add priority 9010 nop".to_string()));
        assert!(rendered.contains(&"-6 rule add priority 9010 nop".to_string()));
    }

    #[test]
    fn strict_route_blocks_missing_family_only() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],
              "auto_route":true,"strict_route":true}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let rules = build_rules(&options, "tun0", 2022, 9000).unwrap();
        let rendered: Vec<String> = rules.iter().map(|r| r.args("add").join(" ")).collect();
        assert!(rendered.contains(&"-6 rule add priority 9000 unreachable".to_string()));
        assert!(!rendered
            .iter()
            .any(|r| r.starts_with("-4") && r.contains("unreachable")));
    }

    #[test]
    fn gso_enablement_matches_inbound_rule() {
        // protocol/tun/inbound.go: Linux, stack ""/"go"/
        // "gvisor", MTU < 49152.
        let base = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"mtu":1500}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        assert!(gso_enabled(&base));
        let mut big_mtu = base.clone();
        big_mtu.mtu = 65535;
        assert!(!gso_enabled(&big_mtu));
        let mut edge = base.clone();
        edge.mtu = 49152;
        assert!(!gso_enabled(&edge));
        edge.mtu = 49151;
        assert!(gso_enabled(&edge));
        let mut system = base.clone();
        system.stack = "system".into();
        assert!(!gso_enabled(&system));
        let mut mixed = base.clone();
        mixed.stack = "mixed".into();
        assert!(!gso_enabled(&mixed));
        let mut gvisor = base;
        gvisor.stack = "gvisor".into();
        assert!(gso_enabled(&gvisor));
    }

    #[test]
    fn egress_fragmentation_ipv4_ipv6() {
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&2020u16.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 17, 0, 0]);
        packet.extend_from_slice(&[10, 0, 0, 1]);
        packet.extend_from_slice(&[10, 0, 0, 2]);
        packet.extend(std::iter::repeat_n(7u8, 2000));
        let fragments = fragment_egress(&packet, 1500);
        assert_eq!(fragments.len(), 2);
        assert!(fragments.iter().all(|f| f.len() <= 1500));
        let field = u16::from_be_bytes([fragments[1][6], fragments[1][7]]);
        assert_eq!(field & 0x2000, 0, "last fragment MF clear");
        assert_eq!((field & 0x1fff) as usize * 8, 1480);
        assert_eq!(fragment_egress(&packet[..100], 1500).len(), 1);
        let mut packet6 = vec![0x60, 0, 0, 0];
        packet6.extend_from_slice(&2000u16.to_be_bytes());
        packet6.extend_from_slice(&[17, 64]);
        packet6.extend_from_slice(&[0xfd; 16]);
        packet6.extend_from_slice(&[0xfd; 16]);
        packet6.extend(std::iter::repeat_n(9u8, 2000));
        let fragments = fragment_egress(&packet6, 1500);
        assert_eq!(fragments.len(), 2);
        assert!(fragments
            .iter()
            .all(|f| f.len() <= 1500 && f[6] == 44 && f[40] == 17));
    }

    #[test]
    fn excluded_uid_ranges_revert_include() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"auto_route":true,
              "include_uid":[1000],"exclude_uid":[1000]}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        assert_eq!(excluded_uid_ranges(&options).unwrap(), vec![(0, USER_END)]);
    }
}
