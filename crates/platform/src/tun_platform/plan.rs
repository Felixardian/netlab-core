use super::*;
use crate::tun_routes::{route_ranges, RouteTarget};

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

    /// TUN plans pair each address and route with one undo in reverse
    /// order. A Windows MTU update has no undo on the disposable adapter.
    /// Commit only successfully installed resources to the drop guard.
    #[cfg(any(test, target_os = "macos", target_os = "windows"))]
    pub(super) fn apply_tun(&mut self, what: &str) -> Result<(), CoreError> {
        self.apply_with(what, run_command)
    }

    #[cfg(any(test, target_os = "macos", target_os = "windows"))]
    fn apply_with(
        &mut self,
        what: &str,
        mut run: impl FnMut(&CommandSpec) -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        let mut undo = self.teardown.iter().rev();
        let mut installed = Vec::new();
        for command in &self.setup {
            let mtu = command.program == "netsh"
                && command.args.get(3).is_some_and(|v| v == "subinterface");
            let rollback = if mtu { None } else { undo.next() };
            if let Err(error) = run(command) {
                // Interface routes have no gateway. On Darwin EEXIST
                // means another interface owns this entry.
                if command.program == "route"
                    && command.args.iter().any(|x| x == "-interface")
                    && error.to_string().contains("File exists")
                {
                    continue;
                }
                for cmd in installed.iter().rev() {
                    let _ = run(cmd);
                }
                return Err(msg(format!("{what}: {error}")));
            }
            if let Some(cmd) = rollback {
                installed.push(cmd.clone());
            }
        }
        installed.reverse();
        self.teardown = installed;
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
    let mut process = std::process::Command::new(&command.program);
    if command.program == "route" {
        process.env("LC_ALL", "C");
    }
    let mut child = process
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
            "`{} {}` failed ({}): {} {}",
            command.program,
            command.args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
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
    push(options.iproute2_table_index != 0, "iproute2_table_index");
    push(options.iproute2_rule_index != 0, "iproute2_rule_index");
    push(
        !options.include_android_user.is_empty(),
        "include_android_user",
    );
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

/// Darwin routes are computed per family, after subtracting exclusions.
/// The legacy gateway argument is retained for existing plan callers.
pub fn darwin_tun_plan(
    interface: &str,
    options: &TunOptions,
    _exclude_gateway: Option<IpAddr>,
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
    for (range_ip, prefix) in route_ranges(options, RouteTarget::Darwin)? {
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
    // Teardown: routes before addresses (reverse of setup
    // groups); the vectors above appended addresses first.
    plan.teardown.reverse();
    Ok(plan)
}

/// Windows TUN plan (sing-tun tun_windows.go): netsh address,
/// subinterface MTU and a per-family next hop.
pub fn windows_tun_plan(
    interface: &str,
    options: &TunOptions,
    _exclude_gateway: Option<IpAddr>,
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
    for (range_ip, prefix) in route_ranges(options, RouteTarget::Windows)? {
        let family = if range_ip.is_ipv6() { "ipv6" } else { "ipv4" };
        let nexthop = options
            .next_address(range_ip.is_ipv6())
            .or_else(|| {
                addresses
                    .iter()
                    .find(|(ip, _)| ip.is_ipv6() == range_ip.is_ipv6())
                    .map(|(ip, _)| *ip)
            })
            .ok_or_else(|| msg("missing Windows TUN gateway address"))?;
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
    plan.teardown.reverse();
    Ok(plan)
}

#[cfg(test)]
mod batch115 {
    use super::*;

    #[test]
    fn duplicate_darwin_route_is_not_owned_and_windows_errors_are_fatal() {
        let t = TunOptions {
            address: vec!["192.0.2.1/30".into()],
            auto_route: true,
            ..Default::default()
        };
        let mut mac = darwin_tun_plan("lab", &t, None).unwrap();
        let skip = mac.setup[1].args[4].clone();
        let count = mac.teardown.len();
        mac.apply_with("lab", |c| {
            if c.args.contains(&skip) {
                Err(msg("File exists"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(mac.teardown.len(), count - 1);
        assert!(!mac.teardown.iter().any(|c| c.args.contains(&skip)));
        let mut windows = windows_tun_plan("lab", &t, None).unwrap();
        let mut undone = Vec::new();
        let result = windows.apply_with("lab", |c| {
            if c.args.iter().any(|a| a == "prefix=0.0.0.0/1") {
                return Err(msg("File exists"));
            }
            if c.args.iter().any(|a| a == "delete") {
                undone.push(c.clone());
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(undone.len(), 2);
        assert!(undone[0].args.contains(&"prefix=0.0.0.0/0".to_string()));
        assert!(undone[1].args.contains(&"address".to_string()));
    }

    #[test]
    fn failure_keeps_unowned_routes_out_of_rollback() {
        let t = TunOptions {
            address: vec!["192.0.2.1/30".into()],
            auto_route: true,
            ..Default::default()
        };
        for mut plan in [
            darwin_tun_plan("lab", &t, None).unwrap(),
            windows_tun_plan("lab", &t, None).unwrap(),
        ] {
            let mut calls = Vec::new();
            let result = plan.apply_with("lab", |c| {
                calls.push(c.clone());
                if c.args.iter().any(|s| s == "add") {
                    return Err(msg("synthetic collision"));
                }
                Ok(())
            });
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("synthetic collision"));
            assert!(calls.iter().all(|c| !(c.args.iter().any(|a| a == "delete")
                && (c.program == "route" || c.args.iter().any(|a| a == "route")))));
            assert_eq!(calls.last(), plan.teardown.last());
        }
    }
}
