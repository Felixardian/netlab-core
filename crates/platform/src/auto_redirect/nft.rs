// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Exclude/return rules shared by the pre-match and NAT/mark
/// chains (`nftablesCreateExcludeRules`, simplified per the
/// module docs). `hook` is "prerouting" or "output".
#[allow(clippy::too_many_arguments)]
pub(crate) fn nft_exclude_rules(
    options: &TunOptions,
    name: &str,
    context: &AutoRedirectContext,
    addresses: &RouteAddresses,
    hook: &str,
    prematch: bool,
) -> String {
    let (input_mark, output_mark, reset_mark) = effective_marks(options);
    let masks = MarkMasks::new(effective_marks(options));
    let out_mask = masks.output;
    let out_keep = !out_mask;
    let ct_output = masks.ct_set(output_mark);
    let ct_input = masks.ct_set(input_mark);
    let is_output = masks.ct_is(output_mark);
    let is_input = masks.ct_is(input_mark);
    let mut out = String::new();
    if prematch {
        out.push_str(&format!(
            "    meta mark {reset_mark:#x} meta l4proto tcp counter reject with tcp reset\n"
        ));
    }
    out.push_str(&format!(
        "    meta mark & {out_mask:#x} == {output_mark:#x} {ct_output} return\n"
    ));
    out.push_str(&format!(
        "    {is_output} meta mark set (meta mark & {out_keep:#x}) | {output_mark:#x} return\n"
    ));
    // DNS goes through the same interface, user and route exclusions even
    // when NFQUEUE already assigned the input verdict. The NAT hook owns it.
    let dns = dns_mode(options) == "hijack"
        && (hook == "prerouting" || !options.auto_redirect_disable_mark_mode);
    let skip_dns = if dns {
        "meta l4proto { tcp, udp } th dport != 53 "
    } else {
        ""
    };
    out.push_str(&format!(
        "    {skip_dns}meta mark {input_mark:#x} {ct_input} return\n"
    ));
    out.push_str(&format!(
        "    {skip_dns}{is_input} meta mark set {input_mark:#x} return\n"
    ));
    if dns {
        out.push_str(&format!(
            "    meta l4proto {{ icmp, ipv6-icmp }} meta mark {input_mark:#x} {ct_input} return\n"
        ));
        out.push_str(&format!("    meta l4proto {{ icmp, ipv6-icmp }} {is_input} meta mark set {input_mark:#x} return\n"));
    }
    if hook == "prerouting" {
        out.push_str(&format!("    iifname \"{name}\" return\n"));
        for bridge in &context.bridge_interfaces {
            out.push_str(&format!("    iifname \"{bridge}\" return\n"));
        }
        if !options.include_interface.is_empty() {
            out.push_str(&format!(
                "    iifname != {{ {} }} return\n",
                options.include_interface.join(", ")
            ));
        }
        if !options.exclude_interface.is_empty() {
            out.push_str(&format!(
                "    iifname {{ {} }} return\n",
                options.exclude_interface.join(", ")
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
                options.exclude_interface.join(", ")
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
        out.push_str("    tcp option mptcp exists return\n");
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
    let masks = MarkMasks::new(effective_marks(options));
    let ct_input = masks.ct_set(input_mark);
    let is_input = masks.ct_is(input_mark);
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
                "    ct direction reply {is_input} meta mark set {input_mark:#x} return\n"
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
        if hijack && (hook == "prerouting" || mark_mode) {
            rules.push_str("    meta l4proto { tcp, udp } th dport 53 return\n");
        }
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

    // NAT chains: DNS DNAT precedes the generic TCP redirect.
    let nat_rules = |hook: &str| -> String {
        let mut rules = nft_exclude_rules(options, name, context, &addresses, hook, false);
        if !options.exclude_mptcp {
            // REDIRECT breaks MPTCP; drop unless excluded
            // (nftablesCreateExcludeRules NAT verdict).
            rules.push_str("    tcp option mptcp exists counter drop\n");
        }
        if hijack && (hook == "prerouting" || mark_mode) {
            let mark = if mark_mode {
                format!("meta mark set {input_mark:#x} {ct_input} ")
            } else {
                String::new()
            };
            for (enabled, family, ip, dns) in [
                (enable4, "ipv4", "ip", dns4),
                (enable6, "ipv6", "ip6", dns6),
            ] {
                let Some(dns) = dns.filter(|_| enabled) else {
                    continue;
                };
                let scope = if hook == "output" {
                    "oifname \"lo\" return\n".to_owned()
                } else if ip == "ip" {
                    "ip saddr 169.254.0.0/16 return\n".to_owned()
                } else {
                    "ip6 saddr fe80::/10 return\n".to_owned()
                };
                let prefix =
                    format!("    meta nfproto {family} meta l4proto {{ tcp, udp }} th dport 53 ");
                rules.push_str(&format!("{prefix}{scope}"));
                rules.push_str(&format!("{prefix}{ip} daddr {dns} return\n"));
                rules.push_str(&format!("{prefix}counter {mark}dnat {ip} to {dns}\n"));
            }
        }
        if hook == "output" && !mark_mode {
            rules.push_str(&format!(
                "    oifname \"{name}\" meta l4proto tcp {ct_input} counter redirect to :{port}\n"
            ));
        } else {
            rules.push_str(&format!(
                "    meta l4proto tcp {ct_input} counter redirect to :{port}\n"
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
                    "    ip daddr @inet4_loopback_address_set meta mark set {input_mark:#x} {ct_input} return\n"
                ));
            }
            if !loop6.is_empty() {
                rules.push_str(&format!(
                    "    ip6 daddr @inet6_loopback_address_set meta mark set {input_mark:#x} {ct_input} return\n"
                ));
            }
            rules.push_str(&nft_exclude_rules(
                options, name, context, &addresses, hook, false,
            ));
            if hijack {
                rules.push_str("    meta l4proto { tcp, udp } th dport 53 return\n");
            }
            rules.push_str(&format!(
                "    meta l4proto {{ udp, icmp, ipv6-icmp }} counter meta mark set {input_mark:#x} {ct_input}\n"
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

pub(crate) fn nft_set_update(set: &str, elements: &[String]) -> Result<(), CoreError> {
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
pub(crate) fn docker_nft_reconcile(name: &str, cleanup: bool) {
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

pub(crate) fn docker_iptables_reconcile(name: &str, cleanup: bool) {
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
