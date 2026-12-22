// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// iptables fallback (redirect_iptables.go structure)
// ----------------------------------------------------------------

pub(crate) const IPT_CHAINS: &[(&str, &str)] = &[
    ("mangle", "sing-box-prematch"),
    ("mangle", "sing-box-prematch-out"),
    ("mangle", "sing-box-include"),
    ("mangle", "sing-box-mac"),
    ("mangle", "sing-box-mark"),
    ("nat", "sing-box-nat"),
    ("filter", "sing-box-reset"),
    ("filter", "sing-box-forward"),
];

pub(crate) fn iptables_cleanup() {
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

pub(crate) fn iptables_install(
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
