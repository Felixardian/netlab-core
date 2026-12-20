//! Linux `auto_redirect` platform stage (batch 6), following
//! sing-tun `redirect_linux.go` (backend selection, mark
//! mode), `redirect_nftables.go` / `redirect_nftables_rules.go`
//! (pre-match chains, address/loopback/local sets, exclude
//! rules, DNS hijack DNAT, redirect-port/reset reject),
//! `redirect_nftables_docker.go` (DOCKER-USER compatibility),
//! `redirect_iptables.go` (iptables fallback chains),
//! `nfqueue_linux.go` (pre-match packet parse, judging dedup,
//! verdict mapping, iptables DNS destination rewrite and
//! address filter), `redirect_route_linux.go` (fwmark policy
//! rules; connected-route table approximated by the output-
//! mark goto-nop rule in `linux_tun.rs`) and sing-box
//! `protocol/tun/inbound.go` (DISABLE_NFTABLES env, mark-mode
//! disable validation). Semantics compared, not copied;
//! netfilter state is installed through the `nft` /
//! `iptables` CLIs like the rest of the Linux platform, and
//! the nfqueue itself is raw NFNL netlink.
//!
//! Deviations, stated explicitly:
//! - Marks are exact-match (no output-mark mask algebra);
//!   conntrack marks carry the verdict to later packets of a
//!   flow instead of re-queueing them.
//! - DNS hijack DNAT (nft) covers UDP; TCP DNS is judged and
//!   redirected, the L4 hijack-dns rule decides. The
//!   iptables DNS source check approximates
//!   `isIPTablesDNSHijackSource` with loopback / link-local /
//!   private / tun-prefix sources.
//! - Docker compatibility and the local-address set are
//!   reconciled by a 5s poll instead of an nftables monitor /
//!   interface callback.
//! - No OpenWRT firewall4, Android VPN-service, TPROXY or
//!   bypass-route-table variants (desktop Linux only).

use adapter::{AutoRedirectContext, AutoRedirectJudge, FlowAction, FlowJudgeRequest};
use common::{msg, CoreError};
use option::TunOptions;
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const DEFAULT_INPUT_MARK: u32 = 0x2023;
pub const DEFAULT_OUTPUT_MARK: u32 = 0x2024;
pub const DEFAULT_RESET_MARK: u32 = 0x2025;
pub const DEFAULT_NFQUEUE: u16 = 100;

pub fn effective_marks(options: &TunOptions) -> (u32, u32, u32) {
    (
        if options.auto_redirect_input_mark != 0 {
            options.auto_redirect_input_mark
        } else {
            DEFAULT_INPUT_MARK
        },
        if options.auto_redirect_output_mark != 0 {
            options.auto_redirect_output_mark
        } else {
            DEFAULT_OUTPUT_MARK
        },
        if options.auto_redirect_reset_mark != 0 {
            options.auto_redirect_reset_mark
        } else {
            DEFAULT_RESET_MARK
        },
    )
}

pub fn effective_nfqueue(options: &TunOptions) -> u16 {
    if options.auto_redirect_nfqueue != 0 {
        options.auto_redirect_nfqueue
    } else {
        DEFAULT_NFQUEUE
    }
}

/// sing-tun `DNSModeOrDefault`.
pub fn dns_mode(options: &TunOptions) -> &str {
    if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        &options.dns_mode
    }
}

/// sing-tun `Inet4DNSAddress` / `Inet6DNSAddress`.
pub fn dns_servers(options: &TunOptions) -> (Option<IpAddr>, Option<IpAddr>) {
    let mut v4 = None;
    let mut v6 = None;
    for text in &options.dns_address {
        if let Ok(addr) = text.parse::<IpAddr>() {
            if addr.is_ipv4() {
                v4.get_or_insert(addr);
            } else {
                v6.get_or_insert(addr);
            }
        }
    }
    for prefix in &options.address {
        let Some((addr, bits)) = prefix.split_once('/') else {
            continue;
        };
        let (Ok(addr), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u32>()) else {
            continue;
        };
        let next = match addr {
            IpAddr::V4(a) if bits < 32 => {
                let next = u32::from(a).wrapping_add(1);
                let mask = u32::MAX << (32 - bits);
                (next & mask == u32::from(a) & mask).then(|| IpAddr::V4(next.into()))
            }
            IpAddr::V6(a) if bits < 128 => {
                let next = u128::from(a).wrapping_add(1);
                let mask = u128::MAX << (128 - bits);
                (next & mask == u128::from(a) & mask).then(|| IpAddr::V6(next.into()))
            }
            _ => None,
        };
        if let Some(next) = next {
            if next.is_ipv4() {
                v4.get_or_insert(next);
            } else {
                v6.get_or_insert(next);
            }
        }
    }
    (v4, v6)
}

fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String, CoreError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| msg(format!("auto_redirect: run `{program}`: {e}")))?;
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .map_err(|e| msg(format!("auto_redirect: write {program} input: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| msg(format!("auto_redirect: wait {program}: {e}")))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(msg(format!(
            "auto_redirect: `{program} {}` failed: {} (CAP_NET_ADMIN required)",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn run_ok(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ip_best_effort(args: &[&str]) -> bool {
    run_ok("ip", args)
}

/// Interface addresses for the local-address set
/// (`nftablesCreateLocalAddressSets`): every assigned prefix
/// except the tun's own, as CIDR strings split by family.
fn local_addresses(tun_name: &str) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(out) = run("ip", &["-o", "addr", "show"], None) {
        for line in out.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // "2: eth0    inet 10.0.0.1/24 brd ... scope global eth0"
            if fields.len() < 4 {
                continue;
            }
            let iface = fields[1];
            if iface == tun_name {
                continue;
            }
            match fields[2] {
                "inet" => v4.push(fields[3].to_string()),
                "inet6" => v6.push(fields[3].to_string()),
                _ => {}
            }
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    (v4, v6)
}

fn split_family(prefixes: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for prefix in prefixes {
        if prefix.contains(':') {
            v6.push(prefix.clone());
        } else {
            v4.push(prefix.clone());
        }
    }
    (v4, v6)
}

/// Route address configuration merged from static fields and
/// the dynamic `route_*_set` prefixes.
#[derive(Clone, Default)]
pub struct RouteAddresses {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub has_include: bool,
    pub has_exclude: bool,
}

fn route_addresses(options: &TunOptions, context: &AutoRedirectContext) -> RouteAddresses {
    let mut include = options.route_address.clone();
    include.extend(context.route_include.iter().cloned());
    let mut exclude = options.route_exclude_address.clone();
    exclude.extend(context.route_exclude.iter().cloned());
    RouteAddresses {
        has_include: !options.route_address.is_empty() || !options.route_address_set.is_empty(),
        has_exclude: !options.route_exclude_address.is_empty()
            || !options.route_exclude_address_set.is_empty(),
        include,
        exclude,
    }
}

fn uid_ranges(uids: &[u32], range_list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = uids.iter().map(|u| u.to_string()).collect();
    for text in range_list {
        if let Some((start, end)) = text.split_once(':') {
            out.push(format!("{start}-{end}"));
        }
    }
    out
}

fn skip_output_chain(options: &TunOptions) -> bool {
    (!options.include_interface.is_empty() && !options.include_interface.iter().any(|i| i == "lo"))
        || options.exclude_interface.iter().any(|i| i == "lo")
}

fn set_block(name: &str, family: &str, elements: &[String]) -> String {
    if elements.is_empty() {
        format!("  set {name} {{ type {family}_addr; flags interval; }}\n")
    } else {
        format!(
            "  set {name} {{ type {family}_addr; flags interval; elements = {{ {} }} }}\n",
            elements.join(", ")
        )
    }
}

/// Exclude/return rules shared by the pre-match and NAT/mark
/// chains (`nftablesCreateExcludeRules`, simplified per the
/// module docs). `hook` is "prerouting" or "output".
#[allow(clippy::too_many_arguments)]
fn nft_exclude_rules(
    options: &TunOptions,
    name: &str,
    context: &AutoRedirectContext,
    addresses: &RouteAddresses,
    hook: &str,
    prematch: bool,
) -> String {
    let (input_mark, output_mark, reset_mark) = effective_marks(options);
    let mut out = String::new();
    if prematch {
        out.push_str(&format!(
            "    meta mark {reset_mark:#x} meta l4proto tcp counter reject with tcp reset\n"
        ));
        out.push_str(&format!(
            "    ct mark {reset_mark:#x} meta l4proto tcp counter reject with tcp reset\n"
        ));
    }
    out.push_str(&format!(
        "    meta mark {output_mark:#x} ct mark set {output_mark:#x} return\n"
    ));
    out.push_str(&format!(
        "    meta mark {input_mark:#x} ct mark set {input_mark:#x} return\n"
    ));
    out.push_str(&format!(
        "    ct mark {output_mark:#x} meta mark set {output_mark:#x} return\n"
    ));
    out.push_str(&format!(
        "    ct mark {input_mark:#x} meta mark set {input_mark:#x} return\n"
    ));
    if hook == "prerouting" {
        out.push_str(&format!("    iifname \"{name}\" return\n"));
        for bridge in &context.bridge_interfaces {
            out.push_str(&format!("    iifname \"{bridge}\" return\n"));
        }
        if !options.include_interface.is_empty() {
            out.push_str(&format!(
                "    iifname != {{ {} }} return\n",
                options
                    .include_interface
                    .iter()
                    .map(|i| i.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !options.exclude_interface.is_empty() {
            out.push_str(&format!(
                "    iifname {{ {} }} return\n",
                options
                    .exclude_interface
                    .iter()
                    .map(|i| i.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !options.include_mac_address.is_empty() {
            out.push_str("    meta iiftype != ether return\n");
            out.push_str(&format!(
                "    ether saddr != {{ {} }} return\n",
                options.include_mac_address.join(", ")
            ));
        }
        if !options.exclude_mac_address.is_empty() {
            out.push_str(&format!(
                "    ether saddr {{ {} }} return\n",
                options.exclude_mac_address.join(", ")
            ));
        }
    } else {
        if !options.exclude_interface.is_empty() {
            out.push_str(&format!(
                "    oifname {{ {} }} return\n",
                options
                    .exclude_interface
                    .iter()
                    .map(|i| i.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let include_uid = uid_ranges(&options.include_uid, &options.include_uid_range);
        if !include_uid.is_empty() {
            out.push_str(&format!(
                "    meta skuid != {{ {} }} return\n",
                include_uid.join(", ")
            ));
        }
        let exclude_uid = uid_ranges(&options.exclude_uid, &options.exclude_uid_range);
        if !exclude_uid.is_empty() {
            out.push_str(&format!(
                "    meta skuid {{ {} }} return\n",
                exclude_uid.join(", ")
            ));
        }
    }
    // Loopback-address destinations reroute into the tun
    // (hairpin); never judged/redirected.
    let (loop4, loop6) = split_family(&options.loopback_address);
    if !loop4.is_empty() {
        out.push_str("    ip daddr @inet4_loopback_address_set return\n");
    }
    if !loop6.is_empty() {
        out.push_str("    ip6 daddr @inet6_loopback_address_set return\n");
    }
    if addresses.has_exclude {
        out.push_str("    ip daddr @inet4_route_exclude_address_set return\n");
        out.push_str("    ip6 daddr @inet6_route_exclude_address_set return\n");
    }
    if addresses.has_include {
        out.push_str("    ip daddr != @inet4_route_address_set return\n");
        out.push_str("    ip6 daddr != @inet6_route_address_set return\n");
    }
    // Link-local / multicast / broadcast / local destinations
    // stay kernel-routed; DNS (port 53) still hijacks.
    out.push_str(
        "    ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } th dport != 53 return\n",
    );
    out.push_str("    ip6 daddr { fe80::/10, ff00::/8 } th dport != 53 return\n");
    out.push_str("    meta l4proto { icmp, ipv6-icmp } ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
    out.push_str("    meta l4proto { icmp, ipv6-icmp } ip6 daddr { fe80::/10, ff00::/8 } return\n");
    out.push_str("    ip daddr @inet4_local_address_set th dport != 53 return\n");
    out.push_str("    ip6 daddr @inet6_local_address_set th dport != 53 return\n");
    out.push_str("    fib daddr type local th dport != 53 return\n");
    if options.exclude_mptcp {
        out.push_str("    tcp option multipath exists return\n");
    }
    out
}

/// Full nftables ruleset for auto_redirect (pure rendering,
/// unit-testable). Mark mode queues TCP/UDP/ICMP-echo for
/// pre-match; without mark mode only forwarded TCP is queued
/// and local TCP is redirected on tun egress.
pub fn render_nft(
    options: &TunOptions,
    name: &str,
    port: u16,
    context: &AutoRedirectContext,
    local: &(Vec<String>, Vec<String>),
) -> String {
    let (input_mark, _, _) = effective_marks(options);
    let queue = effective_nfqueue(options);
    let mark_mode = !options.auto_redirect_disable_mark_mode;
    let addresses = route_addresses(options, context);
    let (include4, include6) = split_family(&addresses.include);
    let (exclude4, exclude6) = split_family(&addresses.exclude);
    let (loop4, loop6) = split_family(&options.loopback_address);
    let (dns4, dns6) = dns_servers(options);
    let hijack = dns_mode(options) == "hijack";
    let enable4 = options.address.iter().any(|a| !a.contains(':'));
    let enable6 = options.address.iter().any(|a| a.contains(':'));

    let mut out = String::from("table inet sing-box {\n");
    if addresses.has_include {
        out.push_str(&set_block("inet4_route_address_set", "ipv4", &include4));
        out.push_str(&set_block("inet6_route_address_set", "ipv6", &include6));
    }
    if addresses.has_exclude {
        out.push_str(&set_block(
            "inet4_route_exclude_address_set",
            "ipv4",
            &exclude4,
        ));
        out.push_str(&set_block(
            "inet6_route_exclude_address_set",
            "ipv6",
            &exclude6,
        ));
    }
    out.push_str(&set_block("inet4_local_address_set", "ipv4", &local.0));
    out.push_str(&set_block("inet6_local_address_set", "ipv6", &local.1));
    if !loop4.is_empty() {
        out.push_str(&set_block("inet4_loopback_address_set", "ipv4", &loop4));
    }
    if !loop6.is_empty() {
        out.push_str(&set_block("inet6_loopback_address_set", "ipv6", &loop6));
    }

    let prematch_rules = |hook: &str| -> String {
        let mut rules = String::new();
        if hook == "output" {
            // Reply traffic of tun flows keeps the input mark.
            rules.push_str(&format!(
                "    ct direction reply ct mark {input_mark:#x} meta mark set {input_mark:#x} return\n"
            ));
        }
        rules.push_str("    ct direction reply return\n");
        if enable4 != enable6 {
            rules.push_str(&format!(
                "    meta nfproto {} return\n",
                if enable4 { "ipv6" } else { "ipv4" }
            ));
        }
        if mark_mode {
            rules.push_str("    meta l4proto != { tcp, udp, icmp, ipv6-icmp } return\n");
        } else {
            rules.push_str("    meta l4proto != tcp return\n");
        }
        rules
            .push_str("    meta l4proto tcp ct state { established, invalid, untracked } return\n");
        rules.push_str(&nft_exclude_rules(
            options, name, context, &addresses, hook, true,
        ));
        rules.push_str(&format!(
            "    meta l4proto tcp counter queue num {queue} bypass\n"
        ));
        if mark_mode {
            rules.push_str(&format!(
                "    meta l4proto udp counter queue num {queue} bypass\n"
            ));
            rules.push_str(&format!(
                "    meta l4proto icmp icmp type echo-request counter queue num {queue} bypass\n"
            ));
            rules.push_str(&format!(
                "    meta l4proto ipv6-icmp icmpv6 type echo-request counter queue num {queue} bypass\n"
            ));
        }
        rules
    };

    out.push_str(&format!(
        "  chain prerouting_prematch {{\n    type filter hook prerouting priority dstnat - 1; policy accept;\n{}  }}\n",
        prematch_rules("prerouting")
    ));
    if mark_mode && !skip_output_chain(options) {
        out.push_str(&format!(
            "  chain output_prematch {{\n    type route hook output priority mangle + 1; policy accept;\n{}  }}\n",
            prematch_rules("output")
        ));
    }

    // NAT chains: DNS DNAT (UDP hijack) + TCP redirect.
    let nat_rules = |hook: &str| -> String {
        let mut rules = nft_exclude_rules(options, name, context, &addresses, hook, false);
        if !options.exclude_mptcp {
            // REDIRECT breaks MPTCP; drop unless excluded
            // (nftablesCreateExcludeRules NAT verdict).
            rules.push_str("    tcp option multipath exists counter drop\n");
        }
        if hijack {
            if let Some(dns) = dns4 {
                rules.push_str(&format!(
                    "    meta nfproto ipv4 meta l4proto udp th dport 53 ip daddr != {dns} counter dnat ip to {dns}\n"
                ));
            }
            if let Some(dns) = dns6 {
                rules.push_str(&format!(
                    "    meta nfproto ipv6 meta l4proto udp th dport 53 ip6 daddr != {dns} counter dnat ip6 to {dns}\n"
                ));
            }
        }
        if hook == "output" && !mark_mode {
            rules.push_str(&format!(
                "    oifname \"{name}\" meta l4proto tcp ct mark set {input_mark:#x} counter redirect to :{port}\n"
            ));
        } else {
            rules.push_str(&format!(
                "    meta l4proto tcp ct mark set {input_mark:#x} counter redirect to :{port}\n"
            ));
        }
        rules
    };
    out.push_str(&format!(
        "  chain prerouting {{\n    type nat hook prerouting priority dstnat + 2; policy accept;\n{}  }}\n",
        nat_rules("prerouting")
    ));
    if !skip_output_chain(options) {
        out.push_str(&format!(
            "  chain output {{\n    type nat hook output priority mangle + 2; policy accept;\n{}  }}\n",
            nat_rules("output")
        ));
    }

    if mark_mode {
        // Mark chains: UDP/ICMP into the tun stack.
        let mark_rules = |hook: &str| -> String {
            let mut rules = String::new();
            let (loop4, loop6) = split_family(&options.loopback_address);
            if !loop4.is_empty() {
                rules.push_str(&format!(
                    "    ip daddr @inet4_loopback_address_set meta mark set {input_mark:#x} ct mark set {input_mark:#x} return\n"
                ));
            }
            if !loop6.is_empty() {
                rules.push_str(&format!(
                    "    ip6 daddr @inet6_loopback_address_set meta mark set {input_mark:#x} ct mark set {input_mark:#x} return\n"
                ));
            }
            rules.push_str(&nft_exclude_rules(
                options, name, context, &addresses, hook, false,
            ));
            rules.push_str(&format!(
                "    meta l4proto {{ udp, icmp, ipv6-icmp }} counter meta mark set {input_mark:#x} ct mark set {input_mark:#x}\n"
            ));
            rules
        };
        out.push_str(&format!(
            "  chain prerouting_mark {{\n    type filter hook prerouting priority mangle; policy accept;\n{}  }}\n",
            mark_rules("prerouting")
        ));
        if !skip_output_chain(options) {
            out.push_str(&format!(
                "  chain output_mark {{\n    type route hook output priority mangle + 2; policy accept;\n{}  }}\n",
                mark_rules("output")
            ));
        }
    }

    // Input: redirect port is not a public service; reset
    // mark rejects. Forward: reset mark + tun/bridge accept
    // (survives Docker's FORWARD drop for our own interfaces).
    let (_, _, reset_mark) = effective_marks(options);
    out.push_str(&format!(
        "  chain input {{\n    type filter hook input priority 0; policy accept;\n    meta mark {reset_mark:#x} meta l4proto tcp counter reject with tcp reset\n    meta l4proto tcp th dport {port} ct status & dnat == 0 counter reject with tcp reset\n  }}\n"
    ));
    let mut forward = format!(
        "    meta mark {reset_mark:#x} meta l4proto tcp counter reject with tcp reset\n    iifname \"{name}\" accept\n    oifname \"{name}\" accept\n"
    );
    for bridge in &context.bridge_interfaces {
        forward.push_str(&format!(
            "    iifname \"{bridge}\" accept\n    oifname \"{bridge}\" accept\n"
        ));
    }
    out.push_str(&format!(
        "  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n{forward}  }}\n"
    ));
    out.push_str("}\n");
    out
}

fn nft_set_update(set: &str, elements: &[String]) -> Result<(), CoreError> {
    let mut script = format!("flush set inet sing-box {set}\n");
    if !elements.is_empty() {
        script.push_str(&format!(
            "add element inet sing-box {set} {{ {} }}\n",
            elements.join(", ")
        ));
    }
    run("nft", &["-f", "-"], Some(&script)).map(|_| ())
}

/// Docker DOCKER-USER compatibility (redirect_nftables_docker.go):
/// accept tun ingress/egress ahead of Docker's drops, tagged
/// with the upstream comment shape for reconcile/cleanup.
fn docker_nft_reconcile(name: &str, cleanup: bool) {
    for family in ["ip", "ip6"] {
        let Ok(listing) = run(
            "nft",
            &["-a", "list", "chain", family, "filter", "DOCKER-USER"],
            None,
        ) else {
            continue;
        };
        let mut has_output = false;
        let mut has_input = false;
        for line in listing.lines() {
            if line.contains("!sing-box: Docker compatibility output to tun") {
                has_output = true;
            }
            if line.contains("!sing-box: Docker compatibility input from tun") {
                has_input = true;
            }
            if cleanup && line.contains("!sing-box: Docker compatibility") {
                if let Some(handle) = line.rsplit("handle ").next() {
                    let handle = handle.trim();
                    let _ = run(
                        "nft",
                        &[
                            "delete",
                            "rule",
                            family,
                            "filter",
                            "DOCKER-USER",
                            "handle",
                            handle,
                        ],
                        None,
                    );
                }
            }
        }
        if cleanup {
            continue;
        }
        if !has_output {
            let _ = run(
                "nft",
                &[
                    "insert",
                    "rule",
                    family,
                    "filter",
                    "DOCKER-USER",
                    "oifname",
                    name,
                    "counter",
                    "accept",
                    "comment",
                    "\"!sing-box: Docker compatibility output to tun\"",
                ],
                None,
            );
        }
        if !has_input {
            let _ = run(
                "nft",
                &[
                    "insert",
                    "rule",
                    family,
                    "filter",
                    "DOCKER-USER",
                    "iifname",
                    name,
                    "counter",
                    "accept",
                    "comment",
                    "\"!sing-box: Docker compatibility input from tun\"",
                ],
                None,
            );
        }
    }
}

fn docker_iptables_reconcile(name: &str, cleanup: bool) {
    for binary in ["iptables", "ip6tables"] {
        if !run_ok(binary, &["-w", "-t", "filter", "-L", "DOCKER-USER", "-n"]) {
            continue;
        }
        for (flag, comment) in [
            ("-o", "!sing-box: Docker compatibility output to tun"),
            ("-i", "!sing-box: Docker compatibility input from tun"),
        ] {
            let exists = run_ok(
                binary,
                &[
                    "-w",
                    "-t",
                    "filter",
                    "-C",
                    "DOCKER-USER",
                    flag,
                    name,
                    "-m",
                    "comment",
                    "--comment",
                    comment,
                    "-j",
                    "ACCEPT",
                ],
            );
            if cleanup {
                if exists {
                    let _ = run(
                        binary,
                        &[
                            "-w",
                            "-t",
                            "filter",
                            "-D",
                            "DOCKER-USER",
                            flag,
                            name,
                            "-m",
                            "comment",
                            "--comment",
                            comment,
                            "-j",
                            "ACCEPT",
                        ],
                        None,
                    );
                }
            } else if !exists {
                let _ = run(
                    binary,
                    &[
                        "-w",
                        "-t",
                        "filter",
                        "-I",
                        "DOCKER-USER",
                        flag,
                        name,
                        "-m",
                        "comment",
                        "--comment",
                        comment,
                        "-j",
                        "ACCEPT",
                    ],
                    None,
                );
            }
        }
    }
}

// ----------------------------------------------------------------
// iptables fallback (redirect_iptables.go structure)
// ----------------------------------------------------------------

const IPT_CHAINS: &[(&str, &str)] = &[
    ("mangle", "sing-box-prematch"),
    ("mangle", "sing-box-prematch-out"),
    ("mangle", "sing-box-include"),
    ("mangle", "sing-box-mac"),
    ("mangle", "sing-box-mark"),
    ("nat", "sing-box-nat"),
    ("filter", "sing-box-reset"),
    ("filter", "sing-box-forward"),
];

fn iptables_cleanup() {
    for binary in ["iptables", "ip6tables"] {
        for (table, base, chain) in [
            ("mangle", "PREROUTING", "sing-box-prematch"),
            ("mangle", "OUTPUT", "sing-box-prematch-out"),
            ("mangle", "PREROUTING", "sing-box-mark"),
            ("mangle", "OUTPUT", "sing-box-mark"),
            ("nat", "PREROUTING", "sing-box-nat"),
            ("nat", "OUTPUT", "sing-box-nat"),
            ("filter", "INPUT", "sing-box-reset"),
            ("filter", "OUTPUT", "sing-box-reset"),
            ("filter", "FORWARD", "sing-box-reset"),
            ("filter", "FORWARD", "sing-box-forward"),
        ] {
            while run_ok(binary, &["-w", "-t", table, "-D", base, "-j", chain]) {}
        }
        for (table, chain) in IPT_CHAINS {
            let _ = run(binary, &["-w", "-t", table, "-F", chain], None);
            let _ = run(binary, &["-w", "-t", table, "-X", chain], None);
        }
    }
}

fn iptables_install(
    options: &TunOptions,
    name: &str,
    port: u16,
    context: &AutoRedirectContext,
) -> Result<(), CoreError> {
    let (input_mark, output_mark, reset_mark) = effective_marks(options);
    let queue = effective_nfqueue(options).to_string();
    let mark_mode = !options.auto_redirect_disable_mark_mode;
    let hijack = dns_mode(options) == "hijack";
    let (dns4, dns6) = dns_servers(options);
    iptables_cleanup();
    let enable4 = options.address.iter().any(|a| !a.contains(':'));
    let enable6 = options.address.iter().any(|a| a.contains(':'));
    for (binary, v6, dns) in [("iptables", false, dns4), ("ip6tables", true, dns6)] {
        if (v6 && !enable6) || (!v6 && !enable4) {
            continue;
        }
        let add = |table: &str, chain: &str, args: &[&str]| -> Result<(), CoreError> {
            let mut full: Vec<&str> = vec!["-w", "-t", table, "-A", chain];
            full.extend_from_slice(args);
            run(binary, &full, None).map(|_| ())
        };
        for (table, chain) in IPT_CHAINS {
            run(binary, &["-w", "-t", table, "-N", chain], None)?;
        }
        // Pre-match chain (mangle): returns, then NFQUEUE.
        // Two prematch chains: owner matches are OUTPUT-only and
        // mac matches PREROUTING-only in iptables, so a shared
        // chain cannot be jumped from both hooks.
        for (pre, output_hook) in [
            ("sing-box-prematch", false),
            ("sing-box-prematch-out", true),
        ] {
            add(
                "mangle",
                pre,
                &[
                    "-p",
                    "tcp",
                    "-m",
                    "mark",
                    "--mark",
                    &format!("{reset_mark:#x}"),
                    "-j",
                    "RETURN",
                ],
            )?;
            for mark in [output_mark, input_mark] {
                add(
                    "mangle",
                    pre,
                    &[
                        "-m",
                        "mark",
                        "--mark",
                        &format!("{mark:#x}"),
                        "-j",
                        "RETURN",
                    ],
                )?;
                add(
                    "mangle",
                    pre,
                    &[
                        "-m",
                        "connmark",
                        "--mark",
                        &format!("{mark:#x}"),
                        "-j",
                        "MARK",
                        "--set-xmark",
                        &format!("{mark:#x}"),
                    ],
                )?;
                add(
                    "mangle",
                    pre,
                    &[
                        "-m",
                        "connmark",
                        "--mark",
                        &format!("{mark:#x}"),
                        "-j",
                        "RETURN",
                    ],
                )?;
            }
            add("mangle", pre, &["-i", name, "-j", "RETURN"])?;
            for bridge in &context.bridge_interfaces {
                add("mangle", pre, &["-i", bridge, "-j", "RETURN"])?;
            }
            add(
                "mangle",
                pre,
                &["-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"],
            )?;
            // Interface / MAC / UID excludes. OUTPUT-only matches
            // (owner) and PREROUTING-only matches (mac) are added
            // to the shared chain guarded by hook-specific
            // conditions iptables tolerates: owner matches nothing
            // for forwarded packets, mac matches nothing locally.
            for iface in &options.exclude_interface {
                add("mangle", pre, &["-i", iface, "-j", "RETURN"])?;
                add("mangle", pre, &["-o", iface, "-j", "RETURN"])?;
            }
            if !output_hook && !options.include_interface.is_empty() {
                // Included interfaces jump over the return via a
                // negated match per interface is not expressible;
                // approximate with one return per non-included
                // known interface is wrong, so use the upstream
                // includeOnly shape: a sub-chain.
                run(
                    binary,
                    &["-w", "-t", "mangle", "-N", "sing-box-include"],
                    None,
                )?;
                for iface in &options.include_interface {
                    add("mangle", pre, &["-i", iface, "-j", "sing-box-include"])?;
                    add("mangle", pre, &["-o", iface, "-j", "sing-box-include"])?;
                }
                add("mangle", pre, &["-j", "RETURN"])?;
                // Continue judging inside the include chain by
                // falling through to the queue rules appended
                // there below (chain switch).
                let queue_args: Vec<&str> =
                    vec!["-j", "NFQUEUE", "--queue-num", &queue, "--queue-bypass"];
                add(
                    "mangle",
                    "sing-box-include",
                    &[
                        "-p",
                        "tcp",
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &queue,
                        "--queue-bypass",
                    ],
                )?;
                if mark_mode {
                    add(
                        "mangle",
                        "sing-box-include",
                        &[
                            "-p",
                            "udp",
                            "-j",
                            "NFQUEUE",
                            "--queue-num",
                            &queue,
                            "--queue-bypass",
                        ],
                    )?;
                    let icmp = if v6 { "ipv6-icmp" } else { "icmp" };
                    let icmp_type = "echo-request";
                    add(
                        "mangle",
                        "sing-box-include",
                        &[
                            "-p",
                            icmp,
                            if v6 { "--icmpv6-type" } else { "--icmp-type" },
                            icmp_type,
                            "-j",
                            "NFQUEUE",
                            "--queue-num",
                            &queue,
                            "--queue-bypass",
                        ],
                    )?;
                }
                let _ = queue_args;
            }
            if output_hook && !options.include_interface.is_empty() {
                // Output-side include gate into the same
                // sub-chain (populated in the prerouting pass).
                for iface in &options.include_interface {
                    add("mangle", pre, &["-o", iface, "-j", "sing-box-include"])?;
                }
                add("mangle", pre, &["-j", "RETURN"])?;
            }
            for mac in if output_hook {
                &[][..]
            } else {
                &options.exclude_mac_address[..]
            } {
                add(
                    "mangle",
                    pre,
                    &["-m", "mac", "--mac-source", mac, "-j", "RETURN"],
                )?;
            }
            if !output_hook && !options.include_mac_address.is_empty() {
                run(binary, &["-w", "-t", "mangle", "-N", "sing-box-mac"], None)?;
                for mac in &options.include_mac_address {
                    add(
                        "mangle",
                        pre,
                        &["-m", "mac", "--mac-source", mac, "-j", "sing-box-mac"],
                    )?;
                }
                // Locally generated packets have no MAC; let them
                // through the gate (output hook), forwarded
                // non-matching sources return.
                add("mangle", pre, &["-i", "lo", "-j", "sing-box-mac"])?;
                add("mangle", pre, &["-j", "RETURN"])?;
                add(
                    "mangle",
                    "sing-box-mac",
                    &[
                        "-p",
                        "tcp",
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &queue,
                        "--queue-bypass",
                    ],
                )?;
                if mark_mode {
                    add(
                        "mangle",
                        "sing-box-mac",
                        &[
                            "-p",
                            "udp",
                            "-j",
                            "NFQUEUE",
                            "--queue-num",
                            &queue,
                            "--queue-bypass",
                        ],
                    )?;
                }
            }
            let exclude_uid = uid_ranges(&options.exclude_uid, &options.exclude_uid_range);
            for uid in if output_hook {
                &exclude_uid[..]
            } else {
                &[][..]
            } {
                add(
                    "mangle",
                    pre,
                    &["-m", "owner", "--uid-owner", uid, "-j", "RETURN"],
                )?;
            }
            // Local / link-local / multicast destinations.
            let local_dests: &[&str] = if v6 {
                &["fe80::/10", "ff00::/8", "::1/128"]
            } else {
                &[
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32",
                    "127.0.0.0/8",
                ]
            };
            for dest in local_dests {
                add(
                    "mangle",
                    pre,
                    &[
                        "-d", dest, "-p", "tcp", "!", "--dport", "53", "-j", "RETURN",
                    ],
                )?;
                add(
                    "mangle",
                    pre,
                    &[
                        "-d", dest, "-p", "udp", "!", "--dport", "53", "-j", "RETURN",
                    ],
                )?;
                let icmp = if v6 { "ipv6-icmp" } else { "icmp" };
                add("mangle", pre, &["-d", dest, "-p", icmp, "-j", "RETURN"])?;
            }
            add(
                "mangle",
                pre,
                &[
                    "-p",
                    "tcp",
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &queue,
                    "--queue-bypass",
                ],
            )?;
            if mark_mode {
                add(
                    "mangle",
                    pre,
                    &[
                        "-p",
                        "udp",
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &queue,
                        "--queue-bypass",
                    ],
                )?;
                let icmp = if v6 { "ipv6-icmp" } else { "icmp" };
                add(
                    "mangle",
                    pre,
                    &[
                        "-p",
                        icmp,
                        if v6 { "--icmpv6-type" } else { "--icmp-type" },
                        "echo-request",
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &queue,
                        "--queue-bypass",
                    ],
                )?;
            }
        }

        // Mark chain: UDP/ICMP into the tun stack.
        if mark_mode {
            for proto in ["udp", if v6 { "ipv6-icmp" } else { "icmp" }] {
                add(
                    "mangle",
                    "sing-box-mark",
                    &[
                        "-p",
                        proto,
                        "-m",
                        "mark",
                        "!",
                        "--mark",
                        &format!("{output_mark:#x}"),
                        "-m",
                        "mark",
                        "!",
                        "--mark",
                        &format!("{input_mark:#x}"),
                        "-j",
                        "MARK",
                        "--set-xmark",
                        &format!("{input_mark:#x}"),
                    ],
                )?;
            }
            add(
                "mangle",
                "sing-box-mark",
                &[
                    "-m",
                    "mark",
                    "--mark",
                    &format!("{input_mark:#x}"),
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    &format!("{input_mark:#x}"),
                ],
            )?;
        }
        // NAT chain: DNS DNAT + TCP redirect.
        add(
            "nat",
            "sing-box-nat",
            &[
                "-m",
                "mark",
                "--mark",
                &format!("{output_mark:#x}"),
                "-j",
                "RETURN",
            ],
        )?;
        add("nat", "sing-box-nat", &["-i", name, "-j", "RETURN"])?;
        if hijack {
            if let Some(dns) = dns {
                let dns = dns.to_string();
                add(
                    "nat",
                    "sing-box-nat",
                    &[
                        "-p",
                        "udp",
                        "--dport",
                        "53",
                        "!",
                        "-d",
                        &dns,
                        "-j",
                        "DNAT",
                        "--to-destination",
                        &dns,
                    ],
                )?;
            }
        }
        let port_s = port.to_string();
        if mark_mode {
            add(
                "nat",
                "sing-box-nat",
                &["-p", "tcp", "-j", "REDIRECT", "--to-ports", &port_s],
            )?;
        } else {
            add(
                "nat",
                "sing-box-nat",
                &[
                    "-o",
                    name,
                    "-p",
                    "tcp",
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &port_s,
                ],
            )?;
            add(
                "nat",
                "sing-box-nat",
                &[
                    "-p",
                    "tcp",
                    "-m",
                    "mark",
                    "--mark",
                    &format!("{input_mark:#x}"),
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &port_s,
                ],
            )?;
        }
        // Reset / forward filter chains.
        add(
            "filter",
            "sing-box-reset",
            &[
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &format!("{reset_mark:#x}"),
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
        )?;
        add(
            "filter",
            "sing-box-reset",
            &[
                "-p",
                "tcp",
                "--dport",
                &port_s,
                "-m",
                "conntrack",
                "!",
                "--ctstate",
                "DNAT",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
        )?;
        add("filter", "sing-box-forward", &["-i", name, "-j", "ACCEPT"])?;
        add("filter", "sing-box-forward", &["-o", name, "-j", "ACCEPT"])?;
        for bridge in &context.bridge_interfaces {
            add(
                "filter",
                "sing-box-forward",
                &["-i", bridge, "-j", "ACCEPT"],
            )?;
            add(
                "filter",
                "sing-box-forward",
                &["-o", bridge, "-j", "ACCEPT"],
            )?;
        }
        // Hook inserts (head of each base chain).
        let insert = |table: &str, base: &str, chain: &str| -> Result<(), CoreError> {
            run(binary, &["-w", "-t", table, "-I", base, "-j", chain], None).map(|_| ())
        };
        insert("filter", "FORWARD", "sing-box-forward")?;
        insert("filter", "FORWARD", "sing-box-reset")?;
        insert("filter", "OUTPUT", "sing-box-reset")?;
        insert("filter", "INPUT", "sing-box-reset")?;
        insert("nat", "PREROUTING", "sing-box-nat")?;
        if !skip_output_chain(options) {
            insert("nat", "OUTPUT", "sing-box-nat")?;
        }
        if mark_mode {
            insert("mangle", "PREROUTING", "sing-box-mark")?;
            if !skip_output_chain(options) {
                insert("mangle", "OUTPUT", "sing-box-mark")?;
            }
        }
        insert("mangle", "PREROUTING", "sing-box-prematch")?;
        if mark_mode && !skip_output_chain(options) {
            insert("mangle", "OUTPUT", "sing-box-prematch-out")?;
        }
    }
    Ok(())
}

// ----------------------------------------------------------------
// nfqueue handler (nfqueue_linux.go)
// ----------------------------------------------------------------

#[derive(Clone, Default)]
pub struct AddressFilter {
    include: Vec<(IpAddr, u8)>,
    exclude: Vec<(IpAddr, u8)>,
    has_include: bool,
    has_exclude: bool,
}

impl AddressFilter {
    fn build(addresses: &RouteAddresses) -> Self {
        let parse = |list: &[String]| -> Vec<(IpAddr, u8)> {
            list.iter()
                .filter_map(|text| {
                    let (addr, bits) = text.split_once('/')?;
                    Some((addr.parse().ok()?, bits.parse().ok()?))
                })
                .collect()
        };
        AddressFilter {
            include: parse(&addresses.include),
            exclude: parse(&addresses.exclude),
            has_include: addresses.has_include,
            has_exclude: addresses.has_exclude,
        }
    }
    fn allow(&self, destination: IpAddr) -> bool {
        let contains = |list: &[(IpAddr, u8)]| {
            list.iter().any(|(addr, bits)| {
                addr.is_ipv6() == destination.is_ipv6()
                    && prefix_contains(*addr, *bits, destination)
            })
        };
        if self.has_include
            && !self
                .include
                .iter()
                .any(|(addr, _)| addr.is_ipv6() == destination.is_ipv6())
        {
            return false;
        }
        if self.has_include && !contains(&self.include) {
            return false;
        }
        if self.has_exclude && contains(&self.exclude) {
            return false;
        }
        true
    }
}

fn prefix_contains(network: IpAddr, bits: u8, addr: IpAddr) -> bool {
    match (network, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            bits == 0 || (u32::from(n) ^ u32::from(a)) >> (32 - bits.min(32)) == 0
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            bits == 0 || (u128::from(n) ^ u128::from(a)) >> (128 - bits.min(128)) == 0
        }
        _ => false,
    }
}

struct ParsedPacket {
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
    first_payload: Vec<u8>,
}

/// `parsePreMatchPacket`: TCP/UDP/ICMP-echo only.
fn parse_packet(packet: &[u8]) -> Option<ParsedPacket> {
    let version = packet.first()? >> 4;
    let (protocol, offset, source, destination) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if ihl < 20 || ihl > packet.len() || total < ihl || frag != 0 {
                return None;
            }
            (
                packet[9],
                ihl,
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[12..16]).ok()?,
                )),
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[16..20]).ok()?,
                )),
            )
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let source = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).ok()?,
            ));
            let destination = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).ok()?,
            ));
            let mut next = packet[6];
            let mut offset = 40usize;
            loop {
                match next {
                    0 | 43 | 60 => {
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        next = packet[offset];
                        offset += (packet[offset + 1] as usize + 1) * 8;
                        if offset > packet.len() {
                            return None;
                        }
                    }
                    44 => {
                        if packet.len() < offset + 8 {
                            return None;
                        }
                        let frag = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        if frag >> 3 != 0 {
                            return None;
                        }
                        next = packet[offset];
                        offset += 8;
                    }
                    51 => {
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        next = packet[offset];
                        offset += (packet[offset + 1] as usize + 2) * 4;
                        if offset > packet.len() {
                            return None;
                        }
                    }
                    59 => return None,
                    _ => break,
                }
            }
            (next, offset, source, destination)
        }
        _ => return None,
    };
    let transport = &packet[offset..];
    match protocol {
        6 => {
            if transport.len() < 20 {
                return None;
            }
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, u16::from_be_bytes([transport[0], transport[1]])),
                destination: SocketAddr::new(
                    destination,
                    u16::from_be_bytes([transport[2], transport[3]]),
                ),
                first_payload: Vec::new(),
            })
        }
        17 => {
            if transport.len() < 8 {
                return None;
            }
            let length = u16::from_be_bytes([transport[4], transport[5]]) as usize;
            if length < 8 {
                return None;
            }
            let end = length.min(transport.len());
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, u16::from_be_bytes([transport[0], transport[1]])),
                destination: SocketAddr::new(
                    destination,
                    u16::from_be_bytes([transport[2], transport[3]]),
                ),
                first_payload: transport[8..end].to_vec(),
            })
        }
        1 | 58 => {
            if transport.len() < 8 {
                return None;
            }
            let echo = if protocol == 1 { 8 } else { 128 };
            if transport[0] != echo || transport[1] != 0 {
                return None;
            }
            if (protocol == 1) != source.is_ipv4() {
                return None;
            }
            let identifier = u16::from_be_bytes([transport[4], transport[5]]);
            Some(ParsedPacket {
                protocol,
                source: SocketAddr::new(source, identifier),
                destination: SocketAddr::new(destination, identifier),
                first_payload: Vec::new(),
            })
        }
        _ => None,
    }
}

const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NF_REPEAT: u32 = 4;

fn nl_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn nl_message(msg_type: u16, queue: u16, seq: u32, attrs: &[u8]) -> Vec<u8> {
    // nlmsghdr + nfgenmsg (family AF_UNSPEC, version 0,
    // res_id = queue number big-endian).
    let len = 16 + 4 + attrs.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.push(0); // AF_UNSPEC
    out.push(0); // NFNETLINK_V0
    out.extend_from_slice(&queue.to_be_bytes());
    out.extend_from_slice(attrs);
    out
}

fn nfqueue_config(queue: u16, seq: u32, command: u8, pf: u16) -> Vec<u8> {
    let mut attrs = Vec::new();
    let mut cmd = vec![command, 0];
    cmd.extend_from_slice(&pf.to_be_bytes());
    nl_attr(&mut attrs, 1, &cmd); // NFQA_CFG_CMD
    nl_message((3 << 8) | 2, queue, seq, &attrs) // NFQNL_MSG_CONFIG
}

struct NfqueueSocket {
    fd: i32,
    seq: u32,
}

impl NfqueueSocket {
    fn open(queue: u16) -> Result<Self, CoreError> {
        // SAFETY: plain socket creation; fd owned by self.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                12, // NETLINK_NETFILTER
            )
        };
        if fd < 0 {
            return Err(msg(format!(
                "auto_redirect nfqueue: socket: {} (CAP_NET_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        let mut socket = NfqueueSocket { fd, seq: 1 };
        let setup = (|| -> Result<(), CoreError> {
            // PF_BIND both families, BIND queue, copy packet
            // 0xffff, maxlen 4096, GSO flag (nfqueueHandler.Start).
            for pf in [libc::AF_INET as u16, libc::AF_INET6 as u16] {
                {
                    let seq = socket.next_seq();
                    socket.send(&nfqueue_config(queue, seq, 3, pf))?;
                }
            }
            {
                let seq = socket.next_seq();
                socket.send(&nfqueue_config(queue, seq, 1, 0))?;
            }
            let mut attrs = Vec::new();
            let mut params = Vec::new();
            params.extend_from_slice(&0xffffu32.to_be_bytes());
            params.push(2); // NFQNL_COPY_PACKET
            nl_attr(&mut attrs, 2, &params); // NFQA_CFG_PARAMS
            nl_attr(&mut attrs, 3, &4096u32.to_be_bytes()); // QUEUE_MAXLEN
            nl_attr(&mut attrs, 4, &4u32.to_be_bytes()); // CFG_MASK = GSO
            nl_attr(&mut attrs, 5, &4u32.to_be_bytes()); // CFG_FLAGS = GSO
            let message = nl_message((3 << 8) | 2, queue, socket.next_seq(), &attrs);
            socket.send(&message)?;
            // Drain setup acks/errors briefly; an NLMSG_ERROR
            // with a negative errno fails the bind.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
            let mut buf = vec![0u8; 4096];
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: socket.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd valid for owned fd.
                let rc = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis().min(50) as i32) };
                if rc <= 0 {
                    continue;
                }
                // SAFETY: buf is writable for its length.
                let n = unsafe {
                    libc::recv(
                        socket.fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n < 20 {
                    continue;
                }
                let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
                if msg_type == 2 {
                    // NLMSG_ERROR: i32 errno at offset 16.
                    let errno = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
                    if errno < 0 {
                        return Err(msg(format!(
                            "auto_redirect nfqueue {queue}: bind failed: {} (CAP_NET_ADMIN / nft_queue required)",
                            std::io::Error::from_raw_os_error(-errno)
                        )));
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = setup {
            // SAFETY: fd owned, closed once here.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        Ok(socket)
    }

    fn next_seq(&mut self) -> u32 {
        let seq = self.seq;
        self.seq += 1;
        seq
    }

    fn send(&self, message: &[u8]) -> Result<(), CoreError> {
        // SAFETY: message buffer live for the call.
        let rc = unsafe {
            libc::send(
                self.fd,
                message.as_ptr() as *const libc::c_void,
                message.len(),
                0,
            )
        };
        if rc < 0 {
            return Err(msg(format!(
                "auto_redirect nfqueue: send: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn verdict(&mut self, queue: u16, id: u32, verdict: u32, mark: Option<u32>) {
        let mut attrs = Vec::new();
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&verdict.to_be_bytes());
        hdr.extend_from_slice(&id.to_be_bytes());
        nl_attr(&mut attrs, 2, &hdr); // NFQA_VERDICT_HDR
        if let Some(mark) = mark {
            nl_attr(&mut attrs, 3, &mark.to_be_bytes()); // NFQA_MARK
        }
        let message = nl_message((3 << 8) | 1, queue, self.next_seq(), &attrs);
        let _ = self.send(&message);
    }
}

impl Drop for NfqueueSocket {
    fn drop(&mut self) {
        // SAFETY: fd owned; closing unbinds the queue so a
        // leftover queue rule bypasses instead of dropping
        // (nfqueueHandler.Close).
        unsafe { libc::close(self.fd) };
    }
}

type FlowKey = (u8, SocketAddr, SocketAddr);

pub struct NfqueueHandler {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub filter: Arc<RwLock<AddressFilter>>,
}

impl NfqueueHandler {
    #[allow(clippy::too_many_arguments)]
    fn start(
        queue: u16,
        marks: (u32, u32, u32),
        judge: AutoRedirectJudge,
        tag: String,
        repeat_on_accept: bool,
        dns_rewrite: Option<(Option<IpAddr>, Option<IpAddr>)>,
        addresses: &RouteAddresses,
        tun_prefixes: Vec<(IpAddr, u8)>,
    ) -> Result<Self, CoreError> {
        let socket = NfqueueSocket::open(queue)?;
        let stop = Arc::new(AtomicBool::new(false));
        let filter = Arc::new(RwLock::new(AddressFilter::build(addresses)));
        let thread = {
            let stop = stop.clone();
            let filter = filter.clone();
            std::thread::spawn(move || {
                nfqueue_loop(
                    socket,
                    queue,
                    marks,
                    judge,
                    tag,
                    repeat_on_accept,
                    dns_rewrite,
                    filter,
                    tun_prefixes,
                    stop,
                )
            })
        };
        Ok(NfqueueHandler {
            stop,
            thread: Some(thread),
            filter,
        })
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for NfqueueHandler {
    fn drop(&mut self) {
        self.close();
    }
}

#[allow(clippy::too_many_arguments)]
fn nfqueue_loop(
    mut socket: NfqueueSocket,
    queue: u16,
    marks: (u32, u32, u32),
    judge: AutoRedirectJudge,
    tag: String,
    repeat_on_accept: bool,
    dns_rewrite: Option<(Option<IpAddr>, Option<IpAddr>)>,
    filter: Arc<RwLock<AddressFilter>>,
    tun_prefixes: Vec<(IpAddr, u8)>,
    stop: Arc<AtomicBool>,
) {
    let (input_mark, output_mark, reset_mark) = marks;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => Arc::new(runtime),
        Err(_) => return,
    };
    let (verdict_tx, verdict_rx) =
        std::sync::mpsc::channel::<(FlowKey, ParsedPacket, Option<FlowAction>)>();
    let mut judging: HashMap<FlowKey, Vec<(u32, u32)>> = HashMap::new();
    let mut buf = vec![0u8; 65536 + 4096];
    while !stop.load(Ordering::Relaxed) {
        // Completed judgements first.
        while let Ok((key, packet, action)) = verdict_rx.try_recv() {
            let Some(queued) = judging.remove(&key) else {
                continue;
            };
            let (verdict, mark) = verdict_for(
                action.as_ref(),
                &packet,
                repeat_on_accept,
                input_mark,
                output_mark,
                reset_mark,
            );
            for (id, _) in queued {
                socket.verdict(queue, id, verdict, mark);
            }
        }
        let mut pfd = libc::pollfd {
            fd: socket.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd valid for owned fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc <= 0 {
            continue;
        }
        // SAFETY: buf writable for its length.
        let n = unsafe {
            libc::recv(
                socket.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 20 {
            continue;
        }
        let data = &buf[..n as usize];
        let mut offset = 0usize;
        while offset + 16 <= data.len() {
            let len = u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            if len < 20 || offset + len > data.len() {
                break;
            }
            let message = &data[offset..offset + len];
            offset += (len + 3) & !3;
            let msg_type = u16::from_ne_bytes([message[4], message[5]]);
            if msg_type != (3 << 8) {
                continue; // not NFQNL_MSG_PACKET
            }
            // attrs after nlmsghdr(16) + nfgenmsg(4)
            let mut id = None;
            let mut mark = 0u32;
            let mut payload: &[u8] = &[];
            let mut attr_offset = 20usize;
            while attr_offset + 4 <= message.len() {
                let attr_len =
                    u16::from_ne_bytes(message[attr_offset..attr_offset + 2].try_into().unwrap())
                        as usize;
                let attr_type = u16::from_ne_bytes(
                    message[attr_offset + 2..attr_offset + 4]
                        .try_into()
                        .unwrap(),
                );
                if attr_len < 4 || attr_offset + attr_len > message.len() {
                    break;
                }
                let value = &message[attr_offset + 4..attr_offset + attr_len];
                match attr_type {
                    1 if value.len() >= 4 => {
                        id = Some(u32::from_be_bytes(value[..4].try_into().unwrap()));
                    }
                    3 if value.len() >= 4 => {
                        mark = u32::from_be_bytes(value[..4].try_into().unwrap());
                    }
                    10 => payload = value,
                    _ => {}
                }
                attr_offset += (attr_len + 3) & !3;
            }
            let Some(id) = id else { continue };
            let Some(packet) = parse_packet(payload) else {
                socket.verdict(queue, id, NF_ACCEPT, None);
                continue;
            };
            // iptables address filter (route_*_set has no
            // ipset): filtered destinations bypass.
            if repeat_on_accept && !filter.read().unwrap().allow(packet.destination.ip()) {
                socket.verdict(queue, id, NF_REPEAT, Some(output_mark));
                continue;
            }
            let key: FlowKey = (packet.protocol, packet.source, packet.destination);
            if let Some(queued) = judging.get_mut(&key) {
                queued.push((id, mark));
                continue;
            }
            judging.insert(key, vec![(id, mark)]);
            // Judge destination: iptables DNS hijack rewrites
            // to the tun DNS server (dnsHijackDestination).
            let mut judge_destination = packet.destination;
            let mut dns_hijack_address = false;
            if let Some((dns4, dns6)) = dns_rewrite {
                if packet.destination.port() == 53
                    && matches!(packet.protocol, 6 | 17)
                    && dns_hijack_source(packet.source.ip(), &tun_prefixes)
                {
                    let server = if packet.source.is_ipv4() { dns4 } else { dns6 };
                    if let Some(server) = server {
                        judge_destination = SocketAddr::new(server, 53);
                        dns_hijack_address = true;
                    }
                }
            }
            let request = FlowJudgeRequest {
                inbound: tag.clone(),
                network: match packet.protocol {
                    6 => "tcp".to_string(),
                    17 => "udp".to_string(),
                    _ => "icmp".to_string(),
                },
                source: packet.source,
                destination: judge_destination,
                dns_hijack_address,
                local_address: false,
                first_payload: packet.first_payload.clone(),
            };
            let judge = judge.clone();
            let verdict_tx = verdict_tx.clone();
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                let action = runtime
                    .block_on(judge(request))
                    .map(|verdict| {
                        // Bypass with a flow port (bridge /
                        // endpoint) forwards through the stack
                        // dispatcher; only bypass without an
                        // outbound is the kernel verdict.
                        if verdict.action == FlowAction::Bypass && verdict.port.is_some() {
                            FlowAction::Flow
                        } else {
                            verdict.action
                        }
                    })
                    .ok();
                let _ = verdict_tx.send((key, packet, action));
            });
        }
    }
    // Closing: accept anything still queued so shutdown does
    // not blackhole flows (queue rules are removed first by
    // the caller; bypass flag covers the rest).
    for (_, queued) in judging {
        for (id, _) in queued {
            socket.verdict(queue, id, NF_ACCEPT, None);
        }
    }
}

fn dns_hijack_source(source: IpAddr, tun_prefixes: &[(IpAddr, u8)]) -> bool {
    let local = match source {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_private(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || (a.segments()[0] & 0xfe00) == 0xfc00
        }
    };
    local
        || tun_prefixes.iter().any(|(addr, bits)| {
            addr.is_ipv6() == source.is_ipv6() && prefix_contains(*addr, *bits, source)
        })
}

/// `applyVerdict` + `acceptVerdict` (nfqueue_linux.go).
fn verdict_for(
    action: Option<&FlowAction>,
    packet: &ParsedPacket,
    repeat_on_accept: bool,
    input_mark: u32,
    output_mark: u32,
    reset_mark: u32,
) -> (u32, Option<u32>) {
    match action {
        Some(FlowAction::Bypass) => (NF_REPEAT, Some(output_mark)),
        Some(FlowAction::Reject {
            method: option::RejectMethod::Drop,
            ..
        }) => (NF_DROP, None),
        Some(FlowAction::Reject { .. }) => {
            if packet.protocol == 6 {
                (NF_REPEAT, Some(reset_mark))
            } else {
                (NF_REPEAT, Some(input_mark))
            }
        }
        Some(FlowAction::Drop) => (NF_DROP, None),
        Some(FlowAction::Flow) | Some(FlowAction::HijackDns) => (NF_REPEAT, Some(input_mark)),
        // Accept (and judge failure, fail-open into the
        // stack/redirect path).
        _ => {
            if !repeat_on_accept || (packet.protocol == 6 && packet.destination.is_ipv4()) {
                (NF_ACCEPT, None)
            } else {
                (NF_REPEAT, Some(input_mark))
            }
        }
    }
}

// ----------------------------------------------------------------
// Install / state / DNS native
// ----------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend {
    Nftables,
    Iptables,
}

pub struct RedirectState {
    options: TunOptions,
    name: String,
    table: i64,
    rule_start: i64,
    backend: Backend,
    nfqueue: Mutex<Option<NfqueueHandler>>,
    addresses: Mutex<RouteAddresses>,
    local: Mutex<(Vec<String>, Vec<String>)>,
    stop_monitor: Arc<AtomicBool>,
    netns: bool,
}

impl RedirectState {
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Live route_*_set update (UpdateRouteAddressSet).
    pub fn update_sets(&self, context: &AutoRedirectContext) -> Result<(), CoreError> {
        let addresses = route_addresses(&self.options, context);
        match self.backend {
            Backend::Nftables => {
                let (include4, include6) = split_family(&addresses.include);
                let (exclude4, exclude6) = split_family(&addresses.exclude);
                if addresses.has_include {
                    nft_set_update("inet4_route_address_set", &include4)?;
                    nft_set_update("inet6_route_address_set", &include6)?;
                }
                if addresses.has_exclude {
                    nft_set_update("inet4_route_exclude_address_set", &exclude4)?;
                    nft_set_update("inet6_route_exclude_address_set", &exclude6)?;
                }
            }
            Backend::Iptables => {
                if let Some(handler) = self.nfqueue.lock().unwrap().as_ref() {
                    *handler.filter.write().unwrap() = AddressFilter::build(&addresses);
                }
            }
        }
        *self.addresses.lock().unwrap() = addresses;
        Ok(())
    }

    pub fn close(&self) {
        self.stop_monitor.store(true, Ordering::Relaxed);
        // Rules first (queue bypass covers packets in
        // flight), then unbind the queue.
        match self.backend {
            Backend::Nftables => {
                let _ = run("nft", &["delete", "table", "inet", "sing-box"], None);
                if !self.netns {
                    docker_nft_reconcile(&self.name, true);
                }
            }
            Backend::Iptables => {
                iptables_cleanup();
                if !self.netns {
                    docker_iptables_reconcile(&self.name, true);
                }
            }
        }
        remove_fwmark_rules(&self.options, self.table, self.rule_start);
        if let Some(mut handler) = self.nfqueue.lock().unwrap().take() {
            handler.close();
        }
    }
}

impl Drop for RedirectState {
    fn drop(&mut self) {
        self.close();
    }
}

fn fwmark_priorities(options: &TunOptions, rule_start: i64) -> (i64, i64) {
    // (input, output-goto) priorities. The configured
    // fallback index replaces the input rule priority
    // (existing behavior); output goto sits just above it.
    let input = if options.auto_redirect_iproute2_fallback_rule_index != 0 {
        options.auto_redirect_iproute2_fallback_rule_index
    } else {
        rule_start - 1
    };
    (input, input - 1)
}

fn install_fwmark_rules(
    options: &TunOptions,
    table: i64,
    rule_start: i64,
) -> Result<(), CoreError> {
    let (input_mark, output_mark, _) = effective_marks(options);
    let (input_priority, output_priority) = fwmark_priorities(options, rule_start);
    let nop = rule_start + 10;
    for family in ["-4", "-6"] {
        // Bypass/output-marked traffic skips the tun rules
        // entirely (true kernel bypass): goto the nop rule,
        // then main-table routing decides.
        run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                &output_priority.to_string(),
                "fwmark",
                &format!("{output_mark:#x}"),
                "goto",
                &nop.to_string(),
            ],
            None,
        )?;
        run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                &input_priority.to_string(),
                "fwmark",
                &format!("{input_mark:#x}"),
                "table",
                &table.to_string(),
            ],
            None,
        )?;
    }
    Ok(())
}

fn remove_fwmark_rules(options: &TunOptions, table: i64, rule_start: i64) {
    let (input_mark, output_mark, _) = effective_marks(options);
    let (input_priority, output_priority) = fwmark_priorities(options, rule_start);
    let nop = rule_start + 10;
    for family in ["-4", "-6"] {
        ip_best_effort(&[
            family,
            "rule",
            "del",
            "priority",
            &output_priority.to_string(),
            "fwmark",
            &format!("{output_mark:#x}"),
            "goto",
            &nop.to_string(),
        ]);
        ip_best_effort(&[
            family,
            "rule",
            "del",
            "priority",
            &input_priority.to_string(),
            "fwmark",
            &format!("{input_mark:#x}"),
            "table",
            &table.to_string(),
        ]);
    }
}

/// Install auto_redirect: nfqueue handler first (queue rules
/// bypass until bound), then netfilter + fwmark rules.
/// Backend: nftables unless DISABLE_NFTABLES or the nft
/// probe fails and iptables exists (initializeBackend).
pub fn install(
    options: &TunOptions,
    name: &str,
    table: i64,
    rule_start: i64,
    port: u16,
    context: &AutoRedirectContext,
    tag: &str,
) -> Result<Arc<RedirectState>, CoreError> {
    let judge = context.judge.clone().ok_or_else(|| {
        msg("linux tun auto_redirect: judge callback not set (engine must provide JudgeFlow)")
    })?;
    let disable_nftables = std::env::var("DISABLE_NFTABLES")
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "True"))
        .unwrap_or(false);
    let addresses = route_addresses(options, context);
    let local = local_addresses(name);
    let mut backend = if disable_nftables {
        Backend::Iptables
    } else {
        Backend::Nftables
    };
    if backend == Backend::Nftables {
        let ruleset = render_nft(options, name, port, context, &local);
        let probe = run("nft", &["-c", "-f", "-"], Some(&ruleset));
        if let Err(error) = probe {
            if options.netns.is_some() || options.exclude_mptcp {
                return Err(msg(format!(
                    "auto_redirect: missing nftables support: {error}"
                )));
            }
            if run_ok("iptables", &["-w", "-t", "nat", "-S"]) {
                eprintln!("auto_redirect: nftables not available, fallback to iptables: {error}");
                backend = Backend::Iptables;
            } else {
                return Err(error);
            }
        }
    }
    if backend == Backend::Iptables {
        if options.exclude_mptcp {
            return Err(msg("exclude_mptcp requires nftables"));
        }
        if options.netns.is_some() {
            return Err(msg("auto_redirect in network namespace requires nftables"));
        }
        let enable4 = options.address.iter().any(|a| !a.contains(':'));
        let enable6 = options.address.iter().any(|a| a.contains(':'));
        if enable4 && !run_ok("iptables", &["-w", "-t", "nat", "-S"]) {
            return Err(msg("auto_redirect: iptables is required"));
        }
        if enable6 && !run_ok("ip6tables", &["-w", "-t", "nat", "-S"]) {
            return Err(msg("auto_redirect: ip6tables is required"));
        }
    }
    // Forwarding for forwarded (gateway) traffic
    // (enableForwarding; best-effort sysctls).
    if options.address.iter().any(|a| !a.contains(':')) {
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    }
    if options.address.iter().any(|a| a.contains(':')) {
        overrule_accept_ra();
        let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    }
    let dns_rewrite = if backend == Backend::Iptables && dns_mode(options) == "hijack" {
        Some(dns_servers(options))
    } else {
        None
    };
    let tun_prefixes: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|text| {
            let (addr, bits) = text.split_once('/')?;
            Some((addr.parse().ok()?, bits.parse().ok()?))
        })
        .collect();
    let handler = NfqueueHandler::start(
        effective_nfqueue(options),
        effective_marks(options),
        judge,
        tag.to_string(),
        backend == Backend::Iptables,
        dns_rewrite,
        &addresses,
        tun_prefixes,
    )?;
    let state = Arc::new(RedirectState {
        options: options.clone(),
        name: name.to_string(),
        table,
        rule_start,
        backend,
        nfqueue: Mutex::new(Some(handler)),
        addresses: Mutex::new(addresses),
        local: Mutex::new(local),
        stop_monitor: Arc::new(AtomicBool::new(false)),
        netns: options.netns.is_some(),
    });
    let setup = (|| -> Result<(), CoreError> {
        match backend {
            Backend::Nftables => {
                let _ = run("nft", &["delete", "table", "inet", "sing-box"], None);
                let local = state.local.lock().unwrap().clone();
                run(
                    "nft",
                    &["-f", "-"],
                    Some(&render_nft(options, name, port, context, &local)),
                )?;
                if !state.netns {
                    docker_nft_reconcile(name, false);
                }
            }
            Backend::Iptables => {
                iptables_install(options, name, port, context)?;
                if !state.netns {
                    docker_iptables_reconcile(name, false);
                }
            }
        }
        install_fwmark_rules(options, table, rule_start)
    })();
    if let Err(error) = setup {
        state.close();
        return Err(error);
    }
    // Monitor: Docker DOCKER-USER + local-address set
    // reconcile (poll instead of nftables monitor).
    {
        let weak = Arc::downgrade(&state);
        let stop = state.stop_monitor.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Some(state) = weak.upgrade() else {
                    break;
                };
                if !state.netns {
                    match state.backend {
                        Backend::Nftables => docker_nft_reconcile(&state.name, false),
                        Backend::Iptables => docker_iptables_reconcile(&state.name, false),
                    }
                }
                if state.backend == Backend::Nftables {
                    let current = local_addresses(&state.name);
                    let mut stored = state.local.lock().unwrap();
                    if *stored != current {
                        let _ = nft_set_update("inet4_local_address_set", &current.0);
                        let _ = nft_set_update("inet6_local_address_set", &current.1);
                        *stored = current;
                    }
                }
            }
        });
    }
    eprintln!(
        "auto_redirect: backend={backend:?} mark_mode={} nfqueue={} port={port}",
        !options.auto_redirect_disable_mark_mode,
        effective_nfqueue(options)
    );
    Ok(state)
}

fn overrule_accept_ra() {
    if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
        for entry in entries.flatten() {
            if entry.file_name() == "all" {
                continue;
            }
            let path = entry.path().join("accept_ra");
            if std::fs::read_to_string(&path)
                .map(|content| content.trim() == "1")
                .unwrap_or(false)
            {
                let _ = std::fs::write(&path, "2");
            }
        }
    }
}

/// DNS native/hijack system-resolver setup
/// (`setSearchDomainForSystemdResolved`): point
/// systemd-resolved at the tun DNS servers for all domains.
/// No resolvectl = no-op, as upstream. Native mode differs
/// from hijack only in interception: native relies on this
/// resolver takeover, hijack additionally DNATs port 53.
pub fn dns_resolved_setup(options: &TunOptions, name: &str) {
    if dns_mode(options) == "disabled" || options.netns.is_some() {
        return;
    }
    if !run_ok("resolvectl", &["--version"])
        && Command::new("resolvectl")
            .arg("--version")
            .output()
            .is_err()
    {
        return;
    }
    let (dns4, dns6) = dns_servers(options);
    let servers: Vec<String> = [dns4, dns6]
        .into_iter()
        .flatten()
        .map(|addr| addr.to_string())
        .collect();
    if servers.is_empty() {
        return;
    }
    let name = name.to_string();
    std::thread::spawn(move || {
        let _ = run("resolvectl", &["dnsovertls", &name, "no"], None);
        let _ = run("resolvectl", &["domain", &name, "~."], None);
        let _ = run("resolvectl", &["default-route", &name, "true"], None);
        let mut args: Vec<&str> = vec!["dns", &name];
        args.extend(servers.iter().map(|s| s.as_str()));
        let _ = run("resolvectl", &args, None);
    });
}

pub fn dns_resolved_teardown(options: &TunOptions, name: &str) {
    if dns_mode(options) == "disabled" || options.netns.is_some() {
        return;
    }
    let _ = run("resolvectl", &["revert", name], None);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(json: &str) -> TunOptions {
        let parsed = option::parse(json).unwrap();
        match &parsed.inbounds[0].kind {
            option::InboundKind::Tun(options) => (**options).clone(),
            _ => panic!("tun inbound expected"),
        }
    }

    #[test]
    fn parse_prematch_packets() {
        // IPv4 UDP DNS query.
        let mut packet = vec![0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&[10, 0, 0, 2]);
        packet.extend_from_slice(&[8, 8, 8, 8]);
        packet.extend_from_slice(&12345u16.to_be_bytes());
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&12u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&[1, 2, 3, 4]);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(parsed.protocol, 17);
        assert_eq!(parsed.destination.port(), 53);
        assert_eq!(parsed.first_payload, vec![1, 2, 3, 4]);
        // Fragmented / non-echo ICMP rejected.
        packet[6] = 0x20;
        packet[7] = 0x01;
        assert!(parse_packet(&packet).is_none());
    }

    #[test]
    fn verdict_mapping() {
        let packet = ParsedPacket {
            protocol: 6,
            source: "10.0.0.2:1234".parse().unwrap(),
            destination: "10.99.0.2:80".parse().unwrap(),
            first_payload: Vec::new(),
        };
        assert_eq!(
            verdict_for(Some(&FlowAction::Bypass), &packet, false, 1, 2, 3),
            (NF_REPEAT, Some(2))
        );
        assert_eq!(
            verdict_for(
                Some(&FlowAction::Reject {
                    method: option::RejectMethod::Default,
                    no_drop: false
                }),
                &packet,
                false,
                1,
                2,
                3
            ),
            (NF_REPEAT, Some(3))
        );
        assert_eq!(
            verdict_for(Some(&FlowAction::Accept), &packet, false, 1, 2, 3),
            (NF_ACCEPT, None)
        );
        assert_eq!(
            verdict_for(Some(&FlowAction::Accept), &packet, true, 1, 2, 3),
            (NF_ACCEPT, None)
        );
        let udp = ParsedPacket {
            protocol: 17,
            ..ParsedPacket {
                protocol: 17,
                source: packet.source,
                destination: packet.destination,
                first_payload: Vec::new(),
            }
        };
        assert_eq!(
            verdict_for(Some(&FlowAction::Accept), &udp, true, 1, 2, 3),
            (NF_REPEAT, Some(1))
        );
    }

    #[test]
    fn nft_render_mark_and_no_mark() {
        let context = AutoRedirectContext {
            route_include: vec!["203.0.113.0/24".into()],
            bridge_interfaces: vec!["bridge0".into()],
            ..Default::default()
        };
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24","fdfe::1/126"],"auto_route":true,
              "auto_redirect":true,"route_address_set":["geo"],
              "include_mac_address":["aa:bb:cc:dd:ee:ff"],
              "exclude_uid":[1000],"exclude_mptcp":true,
              "loopback_address":["192.0.2.99"]}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let rendered = render_nft(
            &options,
            "sbtun0",
            12345,
            &context,
            &(vec!["10.99.0.1/24".into()], Vec::new()),
        );
        for needle in [
            "set inet4_route_address_set",
            "203.0.113.0/24",
            "chain prerouting_prematch",
            "chain output_prematch",
            "queue num 100 bypass",
            "ether saddr != { aa:bb:cc:dd:ee:ff }",
            "meta skuid { 1000 }",
            "tcp option multipath exists return",
            "iifname \"bridge0\" return",
            "dnat ip to 172.19.0.2",
            "redirect to :12345",
            "inet4_loopback_address_set",
        ] {
            assert!(rendered.contains(needle), "missing {needle}:\n{rendered}");
        }
        let mut no_mark = options.clone();
        no_mark.auto_redirect_disable_mark_mode = true;
        let rendered = render_nft(
            &no_mark,
            "sbtun0",
            12345,
            &context,
            &(Vec::new(), Vec::new()),
        );
        assert!(!rendered.contains("output_prematch"), "{rendered}");
        assert!(!rendered.contains("prerouting_mark"), "{rendered}");
        assert!(
            rendered.contains("oifname \"sbtun0\" meta l4proto tcp"),
            "{rendered}"
        );
        assert_eq!(rendered.matches("queue num").count(), 1, "{rendered}");
    }

    #[test]
    fn address_filter_include_exclude() {
        let addresses = RouteAddresses {
            include: vec!["10.0.0.0/8".into()],
            exclude: vec!["10.99.0.0/24".into()],
            has_include: true,
            has_exclude: true,
        };
        let filter = AddressFilter::build(&addresses);
        assert!(filter.allow("10.1.2.3".parse().unwrap()));
        assert!(!filter.allow("10.99.0.2".parse().unwrap()));
        assert!(!filter.allow("192.168.1.1".parse().unwrap()));
        assert!(!filter.allow("fd99::2".parse().unwrap()));
    }
}
