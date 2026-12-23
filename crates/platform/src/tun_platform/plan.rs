use super::*;

/// One external command in a platform plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// stdin payload (pfctl anchor rules), when needed.
    pub stdin: Option<String>,
    /// Best-effort commands (teardown, stale-state cleanup)
    /// do not fail the plan when they error.
    pub best_effort: bool,
}

impl CommandSpec {
    pub(super) fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            stdin: None,
            best_effort: false,
        }
    }
    pub(super) fn best_effort(mut self) -> Self {
        self.best_effort = true;
        self
    }
    pub(super) fn with_stdin(mut self, stdin: String) -> Self {
        self.stdin = Some(stdin);
        self
    }
}

/// Ordered setup/teardown command lists for one platform
/// state change. Teardown runs in listed order (already
/// reversed relative to setup where that matters).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformPlan {
    pub setup: Vec<CommandSpec>,
    pub teardown: Vec<CommandSpec>,
}

impl PlatformPlan {
    /// Run setup; on failure run teardown best-effort and
    /// return the setup error (no half-installed state).
    pub fn apply(&self, what: &str) -> Result<(), CoreError> {
        for command in &self.setup {
            if let Err(error) = run_command(command) {
                if command.best_effort {
                    continue;
                }
                self.teardown_best_effort();
                return Err(msg(format!("{what}: {error}")));
            }
        }
        Ok(())
    }

    pub fn teardown_best_effort(&self) {
        for command in &self.teardown {
            let _ = run_command(command);
        }
    }
}

pub(super) fn run_command(command: &CommandSpec) -> Result<(), CoreError> {
    use std::io::Write;
    let mut child = std::process::Command::new(&command.program)
        .args(&command.args)
        .stdin(if command.stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| {
            msg(format!(
                "run `{} {}`: {error}",
                command.program,
                command.args.join(" ")
            ))
        })?;
    if let Some(stdin) = &command.stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(stdin.as_bytes());
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| msg(format!("wait `{}`: {error}", command.program)))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(msg(format!(
            "`{} {}` failed: {} (administrator/root required)",
            command.program,
            command.args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Parse `address` entries ("172.19.0.1/30", "fdfe:dcba::1/126")
/// into (ip, prefix) pairs; bare IPs get host prefixes.
pub fn parse_addresses(addresses: &[String]) -> Result<Vec<(IpAddr, u8)>, CoreError> {
    let mut out = Vec::new();
    for entry in addresses {
        let (ip_text, prefix_text) = match entry.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (entry.as_str(), None),
        };
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| msg(format!("tun address {entry:?} is not an IP prefix")))?;
        let max = if ip.is_ipv6() { 128 } else { 32 };
        let prefix = match prefix_text {
            Some(text) => text
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= max)
                .ok_or_else(|| msg(format!("tun address {entry:?}: bad prefix length")))?,
            None => max,
        };
        out.push((ip, prefix));
    }
    Ok(out)
}

pub(super) fn netmask_v4(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    };
    Ipv4Addr::from(bits)
}

/// Split-default ranges used by auto_route when no explicit
/// route_address is configured (sing-tun BuildAutoRouteRanges
/// with no include ranges: two /1s per family so the original
/// default route stays for egress binding).
pub fn auto_route_ranges(options: &TunOptions) -> Vec<(IpAddr, u8)> {
    if !options.route_address.is_empty() {
        return parse_addresses(&options.route_address).unwrap_or_default();
    }
    let mut ranges = Vec::new();
    let has_v4 = options.address.iter().any(|a| !a.contains(':'));
    let has_v6 = options.address.iter().any(|a| a.contains(':'));
    if has_v4 {
        ranges.push((IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1));
        ranges.push((IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1));
    }
    if has_v6 {
        ranges.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1));
        ranges.push((
            IpAddr::V6(Ipv6Addr::from([
                0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ])),
            1,
        ));
    }
    ranges
}

/// Fields these backends refuse explicitly (checked before
/// any device is opened, all listed at once).
pub fn unsupported_tun_fields(options: &TunOptions) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut push = |cond: bool, name: &'static str| {
        if cond {
            out.push(name);
        }
    };
    push(options.strict_route, "strict_route");
    push(options.auto_redirect, "auto_redirect");
    push(options.netns.is_some(), "netns");
    push(options.multi_queue, "multi_queue");
    push(!options.include_interface.is_empty(), "include_interface");
    push(!options.exclude_interface.is_empty(), "exclude_interface");
    push(!options.include_uid.is_empty(), "include_uid");
    push(!options.include_uid_range.is_empty(), "include_uid_range");
    push(!options.exclude_uid.is_empty(), "exclude_uid");
    push(!options.exclude_uid_range.is_empty(), "exclude_uid_range");
    push(!options.include_package.is_empty(), "include_package");
    push(!options.exclude_package.is_empty(), "exclude_package");
    push(
        !options.include_mac_address.is_empty(),
        "include_mac_address",
    );
    push(
        !options.exclude_mac_address.is_empty(),
        "exclude_mac_address",
    );
    push(options.dns_mode == "native", "dns_mode=native");
    push(
        options
            .platform
            .as_ref()
            .and_then(|p| p.http_proxy.as_ref())
            .is_some_and(|p| p.enabled),
        "platform.http_proxy",
    );
    out
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) fn check_supported(tag: &str, options: &TunOptions) -> Result<(), CoreError> {
    let unsupported = unsupported_tun_fields(options);
    if unsupported.is_empty() {
        Ok(())
    } else {
        Err(msg(format!(
            "tun inbound {tag}: unimplemented platform fields on this OS: {}",
            unsupported.join(", ")
        )))
    }
}

/// Darwin TUN plan (sing-tun tun_darwin.go start/setRoute):
/// ifconfig address+mtu+up, split-default (or route_address)
/// routes via the utun, route_exclude_address via the
/// pre-existing default gateway when one was resolved.
pub fn darwin_tun_plan(
    interface: &str,
    options: &TunOptions,
    exclude_gateway: Option<IpAddr>,
) -> Result<PlatformPlan, CoreError> {
    let addresses = parse_addresses(&options.address)?;
    let mtu = options.effective_mtu().to_string();
    let mut plan = PlatformPlan::default();
    for (ip, prefix) in &addresses {
        match ip {
            IpAddr::V4(v4) => {
                // Point-to-point form: local == peer, as
                // sing-tun darwin configures utun addresses.
                plan.setup.push(CommandSpec::new(
                    "ifconfig",
                    &[
                        interface,
                        "inet",
                        &v4.to_string(),
                        &v4.to_string(),
                        "netmask",
                        &netmask_v4(*prefix).to_string(),
                        "mtu",
                        &mtu,
                        "up",
                    ],
                ));
                plan.teardown.push(
                    CommandSpec::new("ifconfig", &[interface, "inet", &v4.to_string(), "delete"])
                        .best_effort(),
                );
            }
            IpAddr::V6(v6) => {
                plan.setup.push(CommandSpec::new(
                    "ifconfig",
                    &[
                        interface,
                        "inet6",
                        &v6.to_string(),
                        "prefixlen",
                        &prefix.to_string(),
                        "mtu",
                        &mtu,
                        "up",
                    ],
                ));
                plan.teardown.push(
                    CommandSpec::new("ifconfig", &[interface, "inet6", &v6.to_string(), "delete"])
                        .best_effort(),
                );
            }
        }
    }
    if options.auto_route {
        for (range_ip, prefix) in auto_route_ranges(options) {
            let family = if range_ip.is_ipv6() {
                "-inet6"
            } else {
                "-inet"
            };
            let destination = format!("{range_ip}/{prefix}");
            plan.setup.push(CommandSpec::new(
                "route",
                &[
                    "-n",
                    "add",
                    family,
                    "-net",
                    &destination,
                    "-interface",
                    interface,
                ],
            ));
            plan.teardown.push(
                CommandSpec::new(
                    "route",
                    &[
                        "-n",
                        "delete",
                        family,
                        "-net",
                        &destination,
                        "-interface",
                        interface,
                    ],
                )
                .best_effort(),
            );
        }
        // Excluded ranges keep going out the physical
        // gateway (more specific than the /1s). Without a
        // resolved gateway this is an explicit error at plan
        // time, not a silently un-excluded range.
        let excludes = parse_addresses(&options.route_exclude_address)?;
        if !excludes.is_empty() {
            let gateway = exclude_gateway.ok_or_else(|| {
                msg(
                    "tun route_exclude_address: no default gateway resolved for exclude routes"
                        .to_string(),
                )
            })?;
            for (range_ip, prefix) in excludes {
                let family = if range_ip.is_ipv6() {
                    "-inet6"
                } else {
                    "-inet"
                };
                let destination = format!("{range_ip}/{prefix}");
                plan.setup.push(CommandSpec::new(
                    "route",
                    &[
                        "-n",
                        "add",
                        family,
                        "-net",
                        &destination,
                        &gateway.to_string(),
                    ],
                ));
                plan.teardown.push(
                    CommandSpec::new(
                        "route",
                        &[
                            "-n",
                            "delete",
                            family,
                            "-net",
                            &destination,
                            &gateway.to_string(),
                        ],
                    )
                    .best_effort(),
                );
            }
        }
    }
    // Teardown: routes before addresses (reverse of setup
    // groups); the vectors above appended addresses first.
    plan.teardown.reverse();
    Ok(plan)
}

/// Windows TUN plan (sing-tun tun_windows.go): netsh address,
/// subinterface MTU, split-default routes bound to the
/// wintun adapter name with the tun address as nexthop.
pub fn windows_tun_plan(
    interface: &str,
    options: &TunOptions,
    exclude_gateway: Option<IpAddr>,
) -> Result<PlatformPlan, CoreError> {
    let addresses = parse_addresses(&options.address)?;
    let mtu = options.effective_mtu().to_string();
    let mut plan = PlatformPlan::default();
    for (ip, prefix) in &addresses {
        let family = if ip.is_ipv6() { "ipv6" } else { "ipv4" };
        plan.setup.push(CommandSpec::new(
            "netsh",
            &[
                "interface",
                family,
                "set",
                "address",
                &format!("name={interface}"),
                "source=static",
                &format!("address={ip}/{prefix}"),
                "store=active",
            ],
        ));
        plan.setup.push(CommandSpec::new(
            "netsh",
            &[
                "interface",
                family,
                "set",
                "subinterface",
                interface,
                &format!("mtu={mtu}"),
                "store=active",
            ],
        ));
        plan.teardown.push(
            CommandSpec::new(
                "netsh",
                &[
                    "interface",
                    family,
                    "delete",
                    "address",
                    &format!("name={interface}"),
                    &format!("address={ip}"),
                    "store=active",
                ],
            )
            .best_effort(),
        );
    }
    if options.auto_route {
        for (range_ip, prefix) in auto_route_ranges(options) {
            let family = if range_ip.is_ipv6() { "ipv6" } else { "ipv4" };
            // Nexthop is the tun's own address of that family
            // (on-link route into the adapter).
            let nexthop = addresses
                .iter()
                .find(|(ip, _)| ip.is_ipv6() == range_ip.is_ipv6())
                .map(|(ip, _)| ip.to_string())
                .unwrap_or_else(|| range_ip.to_string());
            plan.setup.push(CommandSpec::new(
                "netsh",
                &[
                    "interface",
                    family,
                    "add",
                    "route",
                    &format!("prefix={range_ip}/{prefix}"),
                    &format!("interface={interface}"),
                    &format!("nexthop={nexthop}"),
                    "metric=0",
                    "store=active",
                ],
            ));
            plan.teardown.push(
                CommandSpec::new(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "delete",
                        "route",
                        &format!("prefix={range_ip}/{prefix}"),
                        &format!("interface={interface}"),
                        &format!("nexthop={nexthop}"),
                        "store=active",
                    ],
                )
                .best_effort(),
            );
        }
        let excludes = parse_addresses(&options.route_exclude_address)?;
        if !excludes.is_empty() {
            let gateway = exclude_gateway.ok_or_else(|| {
                msg(
                    "tun route_exclude_address: no default gateway resolved for exclude routes"
                        .to_string(),
                )
            })?;
            for (range_ip, prefix) in excludes {
                let family = if range_ip.is_ipv6() { "ipv6" } else { "ipv4" };
                plan.setup.push(CommandSpec::new(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "add",
                        "route",
                        &format!("prefix={range_ip}/{prefix}"),
                        &format!("nexthop={gateway}"),
                        "metric=0",
                        "store=active",
                    ],
                ));
                plan.teardown.push(
                    CommandSpec::new(
                        "netsh",
                        &[
                            "interface",
                            family,
                            "delete",
                            "route",
                            &format!("prefix={range_ip}/{prefix}"),
                            &format!("nexthop={gateway}"),
                            "store=active",
                        ],
                    )
                    .best_effort(),
                );
            }
        }
    }
    plan.teardown.reverse();
    Ok(plan)
}
