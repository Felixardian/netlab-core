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
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            stdin: None,
            best_effort: false,
        }
    }
    fn best_effort(mut self) -> Self {
        self.best_effort = true;
        self
    }
    fn with_stdin(mut self, stdin: String) -> Self {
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

fn run_command(command: &CommandSpec) -> Result<(), CoreError> {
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

fn netmask_v4(prefix: u8) -> Ipv4Addr {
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
fn check_supported(tag: &str, options: &TunOptions) -> Result<(), CoreError> {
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

/// Bridge port addresses, same allocation as the Linux
/// backend (protocol/bridge backend_*.go instance index).
pub fn bridge_port_addresses(index: usize) -> (Ipv4Addr, Ipv6Addr) {
    let v4 = Ipv4Addr::from(u32::from(Ipv4Addr::new(192, 0, 2, 1)) + index as u32);
    let v6 = Ipv6Addr::from(
        u128::from(Ipv6Addr::from([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])) + index as u128,
    );
    (v4, v6)
}

/// Darwin bridge plan: utun address, host routes to the port
/// addresses via the utun, IP forwarding on (restored by the
/// caller, which reads the old value first), pf NAT anchor
/// masquerading the port addresses out the egress interface
/// (all interfaces when `egress` is empty).
pub fn darwin_bridge_plan(
    interface: &str,
    egress: &str,
    v4: Ipv4Addr,
    v6: Option<Ipv6Addr>,
) -> PlatformPlan {
    let mut plan = PlatformPlan::default();
    plan.setup.push(CommandSpec::new(
        "ifconfig",
        &[
            interface,
            "inet",
            &v4.to_string(),
            &v4.to_string(),
            "netmask",
            "255.255.255.255",
            "mtu",
            "65535",
            "up",
        ],
    ));
    if let Some(v6) = v6 {
        plan.setup.push(CommandSpec::new(
            "ifconfig",
            &[
                interface,
                "inet6",
                &v6.to_string(),
                "prefixlen",
                "128",
                "mtu",
                "65535",
                "up",
            ],
        ));
    }
    plan.setup.push(CommandSpec::new(
        "sysctl",
        &["-w", "net.inet.ip.forwarding=1"],
    ));
    if v6.is_some() {
        plan.setup.push(CommandSpec::new(
            "sysctl",
            &["-w", "net.inet6.ip6.forwarding=1"],
        ));
    }
    let anchor = format!("sing-box-bridge-{interface}");
    let egress_clause = if egress.is_empty() {
        String::new()
    } else {
        format!(" on {egress}")
    };
    let mut rules = format!("nat{egress_clause} inet from {v4} to any -> ({})\n", {
        if egress.is_empty() {
            "egress".to_string()
        } else {
            egress.to_string()
        }
    });
    if let Some(v6) = v6 {
        rules.push_str(&format!(
            "nat{egress_clause} inet6 from {v6} to any -> ({})\n",
            if egress.is_empty() {
                "egress".to_string()
            } else {
                egress.to_string()
            }
        ));
    }
    // MSS clamp to a conservative egress MTU (pf scrub).
    rules.push_str(&format!(
        "scrub on {interface} all max-mss 1380\npass on {interface} all\n"
    ));
    plan.setup
        .push(CommandSpec::new("pfctl", &["-a", &anchor, "-f", "-"]).with_stdin(rules));
    plan.setup
        .push(CommandSpec::new("pfctl", &["-e"]).best_effort());
    plan.teardown
        .push(CommandSpec::new("pfctl", &["-a", &anchor, "-F", "all"]).best_effort());
    plan
}

/// Windows bridge plan: wintun adapter address, forwarding
/// on both interfaces, `netsh routing ip nat` masquerade
/// (IPv4; needs RRAS — failure is an explicit start error).
pub fn windows_bridge_plan(interface: &str, egress: &str, v4: Ipv4Addr) -> PlatformPlan {
    let mut plan = PlatformPlan::default();
    plan.setup.push(CommandSpec::new(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={interface}"),
            "source=static",
            &format!("address={v4}/32"),
            "store=active",
        ],
    ));
    plan.setup.push(CommandSpec::new(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "interface",
            interface,
            "forwarding=enabled",
            "store=active",
        ],
    ));
    if !egress.is_empty() {
        plan.setup.push(CommandSpec::new(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "interface",
                egress,
                "forwarding=enabled",
                "store=active",
            ],
        ));
        plan.setup.push(CommandSpec::new(
            "netsh",
            &["routing", "ip", "nat", "install"],
        ));
        plan.setup.push(CommandSpec::new(
            "netsh",
            &["routing", "ip", "nat", "add", "interface", egress, "full"],
        ));
        plan.setup.push(CommandSpec::new(
            "netsh",
            &[
                "routing",
                "ip",
                "nat",
                "add",
                "interface",
                interface,
                "private",
            ],
        ));
        plan.teardown.push(
            CommandSpec::new(
                "netsh",
                &["routing", "ip", "nat", "delete", "interface", interface],
            )
            .best_effort(),
        );
        plan.teardown.push(
            CommandSpec::new(
                "netsh",
                &["routing", "ip", "nat", "delete", "interface", egress],
            )
            .best_effort(),
        );
    }
    plan
}

/// Blocking packet writer for a bridge device.
pub type PacketWriter = Box<dyn FnMut(&[u8]) -> Result<(), CoreError> + Send>;

/// Generic packet-device bridge port shared by the darwin
/// and windows backends: writes go to the device writer,
/// device reads are offered to attached return paths.
pub struct DeviceBridgePort {
    interface: String,
    v4: Ipv4Addr,
    v6: Option<Ipv6Addr>,
    returns: Mutex<Vec<Arc<dyn FlowReturn>>>,
    writer: Mutex<PacketWriter>,
    closed: AtomicBool,
    teardown: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DeviceBridgePort {
    pub fn new(
        interface: String,
        v4: Ipv4Addr,
        v6: Option<Ipv6Addr>,
        writer: PacketWriter,
        teardown: Box<dyn FnOnce() + Send>,
    ) -> Arc<Self> {
        Arc::new(Self {
            interface,
            v4,
            v6,
            returns: Mutex::new(Vec::new()),
            writer: Mutex::new(writer),
            closed: AtomicBool::new(false),
            teardown: Mutex::new(Some(teardown)),
        })
    }

    /// Offer one device-read packet to the return paths.
    pub fn deliver_return(&self, packet: &[u8]) {
        let returns = self.returns.lock().unwrap().clone();
        for return_path in &returns {
            if return_path.return_packet(packet) {
                break;
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

impl FlowPort for DeviceBridgePort {
    fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        (Some(IpAddr::V4(self.v4)), self.v6.map(IpAddr::V6))
    }
    fn interface_name(&self) -> Option<String> {
        Some(self.interface.clone())
    }
    fn attach_return(&self, return_path: Arc<dyn FlowReturn>) -> Result<(), CoreError> {
        let mut returns = self.returns.lock().unwrap();
        if !returns.iter().any(|path| Arc::ptr_eq(path, &return_path)) {
            returns.push(return_path);
        }
        Ok(())
    }
    fn detach_return(&self, return_path: &Arc<dyn FlowReturn>) {
        self.returns
            .lock()
            .unwrap()
            .retain(|path| !Arc::ptr_eq(path, return_path));
    }
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), CoreError> {
        let mut writer = self.writer.lock().unwrap();
        for packet in packets {
            if packet.is_empty() || packet.len() > 65535 {
                continue;
            }
            writer(packet)?;
        }
        Ok(())
    }
    fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Some(teardown) = self.teardown.lock().unwrap().take() {
            teardown();
        }
    }
}

impl Drop for DeviceBridgePort {
    fn drop(&mut self) {
        self.close();
    }
}

/// Pump a blocking packet reader into a PacketChannel.
/// `read` returns one bare IP packet per call.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pump_reader<F>(mut read: F, tx: tokio::sync::mpsc::Sender<Vec<u8>>)
where
    F: FnMut() -> Option<Vec<u8>> + Send + 'static,
{
    std::thread::spawn(move || {
        while let Some(packet) = read() {
            if tx.blocking_send(packet).is_err() {
                break;
            }
        }
    });
}

/// Pump PacketChannel writes into a blocking packet writer.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn pump_writer<F>(mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>, mut write: F)
where
    F: FnMut(&[u8]) -> bool + Send + 'static,
{
    std::thread::spawn(move || {
        while let Some(packet) = rx.blocking_recv() {
            if !write(&packet) {
                break;
            }
        }
    });
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;

    const PF_SYSTEM: i32 = 32;
    const SYSPROTO_CONTROL: i32 = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const UTUN_OPT_IFNAME: i32 = 2;
    const AF_INET6_DARWIN: u32 = 30;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    /// Open a utun device (sing-tun tun_darwin.go openTun):
    /// `requested` is "" (auto unit) or "utunN".
    pub fn open_utun(requested: &str) -> Result<(std::fs::File, String), CoreError> {
        let unit: u32 = if requested.is_empty() {
            0
        } else if let Some(number) = requested.strip_prefix("utun") {
            number
                .parse::<u32>()
                .map(|n| n + 1)
                .map_err(|_| msg(format!("invalid utun interface name {requested:?}")))?
        } else {
            return Err(msg(format!(
                "darwin tun interface_name must be utunN, got {requested:?}"
            )));
        };
        // SAFETY: plain socket creation; fd owned by the File.
        let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(msg(format!(
                "open utun socket: {} (root required)",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: fd just created and owned here.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        let name = b"com.apple.net.utun_control";
        for (slot, byte) in info.ctl_name.iter_mut().zip(name.iter()) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: info is a valid ctl_info buffer.
        if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) } != 0 {
            return Err(msg(format!(
                "utun CTLIOCGINFO: {}",
                std::io::Error::last_os_error()
            )));
        }
        let address = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: PF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: unit,
            sc_reserved: [0; 5],
        };
        // SAFETY: address is a valid sockaddr_ctl.
        if unsafe {
            libc::connect(
                fd,
                &address as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(msg(format!(
                "connect utun control: {} (root required)",
                std::io::Error::last_os_error()
            )));
        }
        let mut ifname = [0u8; 64];
        let mut len = ifname.len() as libc::socklen_t;
        // SAFETY: ifname/len are valid out-params.
        if unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        } != 0
        {
            return Err(msg(format!(
                "utun UTUN_OPT_IFNAME: {}",
                std::io::Error::last_os_error()
            )));
        }
        let end = ifname.iter().position(|b| *b == 0).unwrap_or(ifname.len());
        Ok((file, String::from_utf8_lossy(&ifname[..end]).into_owned()))
    }

    pub fn read_packet(file: &mut std::fs::File) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 65535 + 4];
        match file.read(&mut buf) {
            Ok(n) if n > 4 => Some(buf[4..n].to_vec()),
            _ => None,
        }
    }

    pub fn write_packet(file: &mut std::fs::File, packet: &[u8]) -> bool {
        let family: u32 = if packet.first().map(|b| b >> 4) == Some(6) {
            AF_INET6_DARWIN
        } else {
            libc::AF_INET as u32
        };
        let mut framed = Vec::with_capacity(packet.len() + 4);
        framed.extend_from_slice(&family.to_be_bytes());
        framed.extend_from_slice(packet);
        file.write_all(&framed).is_ok()
    }

    /// Default gateway from `route -n get default`.
    pub fn default_gateway(v6: bool) -> Option<IpAddr> {
        let output = std::process::Command::new("route")
            .args(["-n", "get", if v6 { "-inet6" } else { "-inet" }, "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((_, value)) = line.trim().split_once("gateway:") {
                if let Ok(ip) = value.trim().parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
        None
    }

    pub fn default_interface_name() -> String {
        let output = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output();
        if let Ok(output) = output {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if let Some((_, value)) = line.trim().split_once("interface:") {
                    return value.trim().to_string();
                }
            }
        }
        String::new()
    }

    fn sysctl_get(key: &str) -> Option<String> {
        let output = std::process::Command::new("sysctl")
            .args(["-n", key])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    pub struct DarwinTunPlatform;

    impl TunPlatform for DarwinTunPlatform {
        fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
            check_supported(tag, options)?;
            let requested = options.interface_name.clone().unwrap_or_default();
            let (file, interface) = open_utun(&requested)?;
            let gateway = if options
                .route_exclude_address
                .iter()
                .any(|a| a.contains(':'))
            {
                default_gateway(true).or_else(|| default_gateway(false))
            } else {
                default_gateway(false)
            };
            let plan = darwin_tun_plan(&interface, options, gateway)?;
            plan.apply(&format!("tun inbound {tag}"))?;
            let read_file = file
                .try_clone()
                .map_err(|e| msg(format!("tun inbound {tag}: dup utun fd: {e}")))?;
            let (host_tx, stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
            let (stack_tx, host_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
            let mut reader = read_file;
            pump_reader(move || read_packet(&mut reader), host_tx);
            let mut writer = file;
            pump_writer(host_rx, move |packet| write_packet(&mut writer, packet));
            struct Guard(PlatformPlan);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.teardown_best_effort();
                }
            }
            Ok(PacketChannel {
                tx: stack_tx,
                rx: stack_rx,
                extra_queues: Vec::new(),
                memory_pressure: None,
                close_guard: Some(Box::new(Guard(plan))),
            })
        }
    }

    /// Bridge backend (protocol/bridge backend_darwin.go):
    /// utun + pf NAT + forwarding, sysctls restored on close.
    pub fn start_bridge(
        tag: &str,
        bound_interface: &str,
        bridge_name: &str,
        index: usize,
    ) -> Result<Arc<dyn FlowPort>, CoreError> {
        let (v4, v6) = bridge_port_addresses(index);
        let requested = if bridge_name.is_empty() {
            String::new()
        } else {
            bridge_name.to_string()
        };
        let (file, interface) =
            open_utun(&requested).map_err(|e| msg(format!("bridge outbound {tag}: {e}")))?;
        let egress = if bound_interface.is_empty() {
            default_interface_name()
        } else {
            bound_interface.to_string()
        };
        let restore: Vec<(String, String)> = ["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"]
            .iter()
            .filter_map(|key| sysctl_get(key).map(|value| (key.to_string(), value)))
            .collect();
        let plan = darwin_bridge_plan(&interface, &egress, v4, Some(v6));
        plan.apply(&format!("bridge outbound {tag}"))?;
        let read_file = file
            .try_clone()
            .map_err(|e| msg(format!("bridge outbound {tag}: dup utun fd: {e}")))?;
        let mut writer = file;
        let port = DeviceBridgePort::new(
            interface,
            v4,
            Some(v6),
            Box::new(move |packet| {
                if write_packet(&mut writer, packet) {
                    Ok(())
                } else {
                    Err(msg("bridge utun write failed".to_string()))
                }
            }),
            Box::new(move || {
                plan.teardown_best_effort();
                for (key, value) in restore {
                    let _ = std::process::Command::new("sysctl")
                        .args(["-w", &format!("{key}={value}")])
                        .output();
                }
            }),
        );
        let weak = Arc::downgrade(&port);
        let mut reader = read_file;
        std::thread::spawn(move || {
            while let Some(packet) = read_packet(&mut reader) {
                match weak.upgrade() {
                    Some(port) if !port.is_closed() => port.deliver_return(&packet),
                    _ => break,
                }
            }
        });
        Ok(port as Arc<dyn FlowPort>)
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut std::ffi::c_void;
    type AdapterHandle = Handle;
    type SessionHandle = Handle;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    type WintunCreateAdapter =
        unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> AdapterHandle;
    type WintunCloseAdapter = unsafe extern "system" fn(AdapterHandle);
    type WintunStartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
    type WintunEndSession = unsafe extern "system" fn(SessionHandle);
    type WintunGetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> Handle;
    type WintunReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
    type WintunReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
    type WintunAllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
    type WintunSendPacket = unsafe extern "system" fn(SessionHandle, *const u8);

    extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn GetLastError() -> u32;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    /// Runtime-loaded wintun.dll API (sing-tun tun_windows.go
    /// loads the same DLL; it is not linked).
    struct Wintun {
        create_adapter: WintunCreateAdapter,
        close_adapter: WintunCloseAdapter,
        start_session: WintunStartSession,
        end_session: WintunEndSession,
        get_read_wait_event: WintunGetReadWaitEvent,
        receive_packet: WintunReceivePacket,
        release_receive_packet: WintunReleaseReceivePacket,
        allocate_send_packet: WintunAllocateSendPacket,
        send_packet: WintunSendPacket,
    }

    // SAFETY: function pointers into a loaded DLL; the module
    // handle is intentionally leaked for the process lifetime
    // (upstream keeps wintun.dll loaded likewise).
    unsafe impl Send for Wintun {}
    unsafe impl Sync for Wintun {}

    fn load_wintun() -> Result<Arc<Wintun>, CoreError> {
        use std::sync::OnceLock;
        static WINTUN: OnceLock<Result<Arc<Wintun>, String>> = OnceLock::new();
        let result = WINTUN.get_or_init(|| {
            // SAFETY: LoadLibraryW with a NUL-terminated name.
            let module = unsafe { LoadLibraryW(wide("wintun.dll").as_ptr()) };
            if module.is_null() {
                return Err(format!(
                    "load wintun.dll failed (error {}); wintun.dll must sit next to the executable",
                    unsafe { GetLastError() }
                ));
            }
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {{
                    // SAFETY: GetProcAddress on the loaded module.
                    let proc = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                    if proc.is_null() {
                        return Err(format!("wintun.dll missing export {}", $name));
                    }
                    // SAFETY: export signature per wintun.h.
                    unsafe { std::mem::transmute::<*mut std::ffi::c_void, $ty>(proc) }
                }};
            }
            Ok(Arc::new(Wintun {
                create_adapter: symbol!("WintunCreateAdapter", WintunCreateAdapter),
                close_adapter: symbol!("WintunCloseAdapter", WintunCloseAdapter),
                start_session: symbol!("WintunStartSession", WintunStartSession),
                end_session: symbol!("WintunEndSession", WintunEndSession),
                get_read_wait_event: symbol!("WintunGetReadWaitEvent", WintunGetReadWaitEvent),
                receive_packet: symbol!("WintunReceivePacket", WintunReceivePacket),
                release_receive_packet: symbol!(
                    "WintunReleaseReceivePacket",
                    WintunReleaseReceivePacket
                ),
                allocate_send_packet: symbol!("WintunAllocateSendPacket", WintunAllocateSendPacket),
                send_packet: symbol!("WintunSendPacket", WintunSendPacket),
            }))
        });
        match result {
            Ok(wintun) => Ok(wintun.clone()),
            Err(error) => Err(msg(error.clone())),
        }
    }

    /// One wintun adapter+session. Handles are raw pointers;
    /// ownership is exclusive and teardown is explicit.
    pub struct WintunDevice {
        wintun: Arc<Wintun>,
        adapter: AdapterHandle,
        session: SessionHandle,
        pub name: String,
    }

    // SAFETY: session send/receive are documented thread-safe
    // for one reader + one writer; adapter close happens only
    // in teardown after pumps stop using it via the guard.
    unsafe impl Send for WintunDevice {}
    unsafe impl Sync for WintunDevice {}

    impl WintunDevice {
        pub fn open(name: &str) -> Result<Arc<Self>, CoreError> {
            let wintun = load_wintun()?;
            let name = if name.is_empty() {
                "sing-box".to_string()
            } else {
                name.to_string()
            };
            // SAFETY: wide NUL-terminated strings; null GUID =
            // random adapter GUID.
            let adapter = unsafe {
                (wintun.create_adapter)(
                    wide(&name).as_ptr(),
                    wide("sing-box").as_ptr(),
                    std::ptr::null(),
                )
            };
            if adapter.is_null() {
                return Err(msg(format!(
                    "WintunCreateAdapter {name} failed (error {}; administrator required)",
                    unsafe { GetLastError() }
                )));
            }
            // Ring capacity 8 MiB (power of two within
            // WINTUN_MIN/MAX_RING_CAPACITY).
            // SAFETY: adapter just created.
            let session = unsafe { (wintun.start_session)(adapter, 0x80_0000) };
            if session.is_null() {
                // SAFETY: adapter owned here, no session.
                unsafe { (wintun.close_adapter)(adapter) };
                return Err(msg(format!(
                    "WintunStartSession {name} failed (error {})",
                    unsafe { GetLastError() }
                )));
            }
            Ok(Arc::new(Self {
                wintun,
                adapter,
                session,
                name,
            }))
        }

        pub fn read_packet(&self) -> Option<Vec<u8>> {
            loop {
                let mut size: u32 = 0;
                // SAFETY: session live while device Arc held.
                let packet = unsafe { (self.wintun.receive_packet)(self.session, &mut size) };
                if !packet.is_null() {
                    // SAFETY: packet points to `size` bytes in
                    // the ring until released.
                    let bytes =
                        unsafe { std::slice::from_raw_parts(packet, size as usize) }.to_vec();
                    // SAFETY: releasing the received packet.
                    unsafe { (self.wintun.release_receive_packet)(self.session, packet) };
                    return Some(bytes);
                }
                // ERROR_NO_MORE_ITEMS: wait for the read event.
                // SAFETY: event handle owned by the session.
                let event = unsafe { (self.wintun.get_read_wait_event)(self.session) };
                if event.is_null() {
                    return None;
                }
                // SAFETY: waiting on the session read event.
                let waited = unsafe { WaitForSingleObject(event, 1000) };
                if waited != 0 {
                    // Timeout: loop so a closed device (session
                    // ended by teardown) is re-checked by the
                    // caller's closed flag between packets; a
                    // hard wait failure ends the pump.
                    if waited == 0xFFFF_FFFF {
                        return None;
                    }
                }
            }
        }

        pub fn write_packet(&self, packet: &[u8]) -> bool {
            if packet.len() > 0xFFFF {
                return true; // drop oversize, keep pumping
            }
            // SAFETY: session live while device Arc held.
            let buffer =
                unsafe { (self.wintun.allocate_send_packet)(self.session, packet.len() as u32) };
            if buffer.is_null() {
                return true; // ring full: drop frame (sing-tun)
            }
            // SAFETY: buffer holds packet.len() bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
                (self.wintun.send_packet)(self.session, buffer);
            }
            true
        }

        pub fn close(&self) {
            // SAFETY: teardown is once-only via the guard/port
            // closed flag; pumps hold Arc clones but only call
            // receive/send, which fail harmlessly after end.
            unsafe {
                (self.wintun.end_session)(self.session);
                (self.wintun.close_adapter)(self.adapter);
            }
        }
    }

    /// Default gateway via `netsh interface ipv4 show route`
    /// is locale-dependent; use PowerShell Get-NetRoute,
    /// whose output fields are stable.
    pub fn default_gateway() -> Option<IpAddr> {
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<IpAddr>()
            .ok()
    }

    pub struct WindowsTunPlatform;

    impl TunPlatform for WindowsTunPlatform {
        fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
            check_supported(tag, options)?;
            let requested = options.interface_name.clone().unwrap_or_default();
            let device = WintunDevice::open(&requested)
                .map_err(|e| msg(format!("tun inbound {tag}: {e}")))?;
            let plan = windows_tun_plan(&device.name, options, default_gateway())?;
            if let Err(error) = plan.apply(&format!("tun inbound {tag}")) {
                device.close();
                return Err(error);
            }
            let (host_tx, stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
            let (stack_tx, host_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
            let reader = device.clone();
            pump_reader(move || reader.read_packet(), host_tx);
            let writer = device.clone();
            pump_writer(host_rx, move |packet| writer.write_packet(packet));
            struct Guard {
                plan: PlatformPlan,
                device: Arc<WintunDevice>,
            }
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.plan.teardown_best_effort();
                    self.device.close();
                }
            }
            Ok(PacketChannel {
                tx: stack_tx,
                rx: stack_rx,
                extra_queues: Vec::new(),
                memory_pressure: None,
                close_guard: Some(Box::new(Guard { plan, device })),
            })
        }
    }

    /// Bridge backend (protocol/bridge backend_windows.go):
    /// wintun + forwarding + netsh NAT. IPv6 port disabled
    /// (netsh routing NAT is IPv4-only).
    pub fn start_bridge(
        tag: &str,
        bound_interface: &str,
        bridge_name: &str,
        index: usize,
    ) -> Result<Arc<dyn FlowPort>, CoreError> {
        let (v4, _v6) = bridge_port_addresses(index);
        if bound_interface.is_empty() {
            return Err(msg(format!(
                "bridge outbound {tag}: windows bridge requires an explicit egress `interface` for netsh NAT (auto egress selection not ported)"
            )));
        }
        let device = WintunDevice::open(bridge_name)
            .map_err(|e| msg(format!("bridge outbound {tag}: {e}")))?;
        let plan = windows_bridge_plan(&device.name, bound_interface, v4);
        if let Err(error) = plan.apply(&format!("bridge outbound {tag}")) {
            device.close();
            return Err(msg(format!(
                "{error} (windows bridge NAT needs the Routing and Remote Access role; desktop Windows without RRAS cannot NAT — explicit failure, no fake forwarding)"
            )));
        }
        let writer = device.clone();
        let teardown_device = device.clone();
        let port = DeviceBridgePort::new(
            device.name.clone(),
            v4,
            None,
            Box::new(move |packet| {
                writer.write_packet(packet);
                Ok(())
            }),
            Box::new(move || {
                plan.teardown_best_effort();
                teardown_device.close();
            }),
        );
        let weak = Arc::downgrade(&port);
        let reader = device.clone();
        std::thread::spawn(move || {
            while let Some(packet) = reader.read_packet() {
                match weak.upgrade() {
                    Some(port) if !port.is_closed() => port.deliver_return(&packet),
                    _ => break,
                }
            }
        });
        Ok(port as Arc<dyn FlowPort>)
    }
}

#[cfg(target_os = "macos")]
pub use darwin::{start_bridge as darwin_start_bridge, DarwinTunPlatform};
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
