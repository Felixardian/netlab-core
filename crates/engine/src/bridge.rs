//! Bridge outbound backend (official: `protocol/bridge/`
//! outbound.go, backend_linux.go, netfilter_linux.go,
//! packet.go): a second TUN whose forwarded packets are
//! kernel-routed out the egress interface with NAT
//! masquerade, so pre-match flow traffic is forwarded at
//! packet level without terminating TCP.
//!
//! Linux subset implemented here, following the reference
//! structure with iproute2/nft CLI instead of netlink/nftables
//! APIs (same installed state, as in `linux_tun.rs`):
//! - instance index 0..253, port addresses 192.0.2.1+index /
//!   2001:db8::1+index, rule index default 100, route table
//!   default 2200+index, bridge TUN MTU 65535;
//! - nft inet table `sing-box-<tun>`: postrouting masquerade
//!   for the port addresses, forward-chain MSS clamp to the
//!   egress MTU;
//! - IPv4/IPv6 forwarding sysctls enabled and restored
//!   (accept_ra raised to 2 before enabling IPv6 forwarding);
//! - policy rules ahead of auto_route's 9000 range: optional
//!   prefer-main `iif <bridge> lookup main` (unbound egress),
//!   `iif <bridge> lookup <table>`, `to <port> lookup main`;
//!   main-table host route to the port address via the bridge;
//! - egress route table synced from the bound/default
//!   interface: connected routes copied, default via the
//!   resolved gateway (onlink when needed), unreachable
//!   (auto) / blackhole (bound) fallback;
//! - return packets checksum-fixed and offered to attached
//!   dispatcher return paths until consumed.
//!
//! Deviations, stated explicitly:
//! - iptables fallback (batch 6, netfilter_linux.go):
//!   DISABLE_NFTABLES or nft failure installs nat
//!   masquerade / mangle TCPMSS clamp / filter forward-accept
//!   chains. Full-cone NAT is probed (out-of-tree `fullcone`
//!   nft verb, probe table like upstream) and used instead
//!   of masquerade when the kernel module exists; stock
//!   kernels masquerade. No platform bridge session
//!   (Android/host-provided fd). Darwin (utun + pf NAT) and
//!   Windows (wintun + netsh NAT, RRAS required) backends
//!   live in `platform::tun_platform`; other OSes error
//!   explicitly at start.
//!   Packet IO is burst-batched (batch 4); GSO stays off —
//!   the bridge MTU is 65535, above the upstream
//!   `tunMTU < 49152` GSO threshold.
//! - Egress resync is a 5s poll comparing desired vs kernel
//!   route counts, not an interface-monitor callback.
//! - IPv6 setup failure disables the IPv6 port instead of
//!   failing the bridge, as upstream.

use crate::Engine;
use adapter::{FlowPort, FlowReturn};
use common::{msg, CoreError};
use option::OutboundKind;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

impl Engine {
    /// Start every bridge outbound backend (official Start
    /// stages: outbound lifecycle before inbounds). Idempotent.
    pub(crate) fn start_bridges(&self) -> Result<(), CoreError> {
        let mut started = self.tunnel.bridge_started.lock().unwrap();
        if *started {
            return Ok(());
        }
        let mut bridges: Vec<(String, OutboundKind)> = self
            .options
            .outbounds
            .iter()
            .filter(|outbound| matches!(outbound.kind, OutboundKind::Bridge { .. }))
            .map(|outbound| (outbound.tag.clone(), outbound.kind.clone()))
            .collect();
        for (tag, outbound) in self.dynamic_nodes.outbounds.lock().unwrap().iter() {
            if matches!(outbound.kind, OutboundKind::Bridge { .. }) {
                bridges.push((tag.clone(), outbound.kind.clone()));
            }
        }
        let mut ports: HashMap<String, Arc<dyn FlowPort>> = HashMap::new();
        for (tag, kind) in bridges {
            let OutboundKind::Bridge {
                interface,
                bridge_name,
                iproute2_table_index,
                iproute2_rule_index,
                ..
            } = kind
            else {
                continue;
            };
            match linux::start_bridge(
                self.logger.clone(),
                &tag,
                &interface,
                &bridge_name,
                iproute2_table_index,
                iproute2_rule_index,
            ) {
                Ok(port) => {
                    ports.insert(tag, port);
                }
                Err(error) => {
                    // Drop already-started backends (cleanup
                    // runs in Drop) and fail startup.
                    drop(ports);
                    return Err(error);
                }
            }
        }
        *self.tunnel.bridge_ports.lock().unwrap() = ports;
        *started = true;
        Ok(())
    }

    /// Explicit bridge teardown on shutdown: dispatcher
    /// sessions may still hold port Arcs, so Drop alone does
    /// not guarantee kernel-state cleanup before exit.
    pub fn shutdown_bridges(&self) {
        // Allow a same-engine restart to start bridges again;
        // the latched flag otherwise skipped them silently.
        *self.tunnel.bridge_started.lock().unwrap() = false;
        let ports: Vec<Arc<dyn FlowPort>> = self
            .tunnel
            .bridge_ports
            .lock()
            .unwrap()
            .drain()
            .map(|(_, port)| port)
            .collect();
        for port in ports {
            port.close();
        }
    }

    pub(crate) fn bridge_port(&self, tag: &str) -> Option<Arc<dyn FlowPort>> {
        self.tunnel.bridge_ports.lock().unwrap().get(tag).cloned()
    }

    /// Bridge TUN interface names for auto_redirect ingress
    /// return rules (networkManager.BridgeInterfaces).
    pub(crate) fn bridge_interface_names(&self) -> Vec<String> {
        self.tunnel
            .bridge_ports
            .lock()
            .unwrap()
            .values()
            .filter_map(|port| port.interface_name())
            .collect()
    }
}

/// Non-Linux bridge backends (platform::tun_platform):
/// darwin utun + pf NAT + forwarding, windows wintun +
/// netsh NAT (RRAS required, explicit failure without it).
/// Instance indexes share the Linux allocation scheme via a
/// process-local counter (bridge_port_addresses).
#[cfg(not(target_os = "linux"))]
mod linux {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_INDEX: AtomicUsize = AtomicUsize::new(0);

    pub fn start_bridge(
        _logger: std::sync::Arc<common::Logger>,
        tag: &str,
        interface: &str,
        bridge_name: &str,
        _table_index: i64,
        _rule_index: i64,
    ) -> Result<Arc<dyn FlowPort>, CoreError> {
        let index = NEXT_INDEX.fetch_add(1, Ordering::Relaxed);
        if index >= 254 {
            return Err(msg("too many bridge outbounds: limit is 254".to_string()));
        }
        #[cfg(target_os = "macos")]
        {
            platform::tun_platform::darwin_start_bridge(tag, interface, bridge_name, index)
        }
        #[cfg(target_os = "windows")]
        {
            platform::tun_platform::windows_start_bridge(tag, interface, bridge_name, index)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = (interface, bridge_name);
            Err(msg(format!(
                "bridge outbound {tag}: platform backend unimplemented on this OS (Linux nftables/iptables, darwin pf, windows netsh NAT backends only)"
            )))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    const MAX_INSTANCES: usize = 254;
    const BRIDGE_MTU: u32 = 65535;

    fn index_registry() -> &'static Mutex<[bool; MAX_INSTANCES]> {
        static REGISTRY: OnceLock<Mutex<[bool; MAX_INSTANCES]>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new([false; MAX_INSTANCES]))
    }

    fn allocate_index() -> Result<usize, CoreError> {
        let mut registry = index_registry().lock().unwrap();
        for (index, used) in registry.iter_mut().enumerate() {
            if !*used {
                *used = true;
                return Ok(index);
            }
        }
        Err(msg(format!(
            "too many bridge outbounds: limit is {MAX_INSTANCES}"
        )))
    }

    fn release_index(index: usize) {
        if let Some(used) = index_registry().lock().unwrap().get_mut(index) {
            *used = false;
        }
    }

    fn run(program: &str, args: &[&str]) -> Result<String, CoreError> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| msg(format!("bridge: run `{program} {}`: {e}", args.join(" "))))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(msg(format!(
                "bridge: `{program} {}` failed: {} (CAP_NET_ADMIN required)",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    fn run_best_effort(program: &str, args: &[&str]) -> bool {
        Command::new(program)
            .args(args)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    fn ip(args: &[&str]) -> Result<String, CoreError> {
        run("ip", args)
    }

    fn nft_stdin(ruleset: &str) -> Result<(), CoreError> {
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| msg(format!("bridge: run `nft`: {e} (nftables required)")))?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(ruleset.as_bytes())
            .map_err(|e| msg(format!("bridge: write nft ruleset: {e}")))?;
        let output = child
            .wait_with_output()
            .map_err(|e| msg(format!("bridge: wait nft: {e}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(msg(format!(
                "bridge: nft ruleset failed: {} (CAP_NET_ADMIN required)",
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    /// sing-tun CalculateInterfaceName: base + (max existing
    /// numeric suffix + 1).
    fn calculate_interface_name(base: &str) -> String {
        let base = if base.is_empty() { "bridge" } else { base };
        let mut index = 0usize;
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(suffix) = name.strip_prefix(base) {
                    if let Ok(existing) = suffix.parse::<usize>() {
                        index = index.max(existing + 1);
                    }
                }
            }
        }
        format!("{base}{index}")
    }

    pub struct BridgePort {
        logger: std::sync::Arc<common::Logger>,
        log_tag: String,
        index: usize,
        tun_name: String,
        table_name: String,
        route_table: i64,
        rule_index: i64,
        bound_interface: String,
        prefer_main: bool,
        v4: Ipv4Addr,
        v6: Mutex<Option<Ipv6Addr>>,
        returns: Mutex<Vec<Arc<dyn FlowReturn>>>,
        write_file: Mutex<std::fs::File>,
        closed: Arc<AtomicBool>,
        /// State-wait signal for the egress resync thread:
        /// cleanup sets it and notifies, so the thread wakes
        /// on close instead of after a fixed sleep.
        closed_signal: Arc<(Mutex<bool>, std::sync::Condvar)>,
        sysctl_restore: Mutex<Vec<(String, String)>>,
        clamp_mtu: Mutex<u32>,
        last_routes: Mutex<Vec<String>>,
        iptables_backend: Mutex<bool>,
    }

    pub fn start_bridge(
        logger: std::sync::Arc<common::Logger>,
        tag: &str,
        interface: &str,
        bridge_name: &str,
        table_index: i64,
        rule_index: i64,
    ) -> Result<Arc<dyn FlowPort>, CoreError> {
        let index = allocate_index()?;
        let result = start_bridge_inner(
            logger,
            tag,
            interface,
            bridge_name,
            table_index,
            rule_index,
            index,
        );
        if result.is_err() {
            release_index(index);
        }
        result
    }

    fn start_bridge_inner(
        logger: std::sync::Arc<common::Logger>,
        tag: &str,
        interface: &str,
        bridge_name: &str,
        table_index: i64,
        rule_index: i64,
        index: usize,
    ) -> Result<Arc<dyn FlowPort>, CoreError> {
        let tun_name = calculate_interface_name(bridge_name);
        if tun_name.len() >= 16 || tun_name.contains(['/', '\0']) {
            return Err(msg(format!(
                "bridge outbound {tag}: invalid bridge_name {bridge_name:?}"
            )));
        }
        let v4 = Ipv4Addr::from(u32::from(Ipv4Addr::new(192, 0, 2, 1)) + index as u32);
        let v6 = Ipv6Addr::from(
            u128::from(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])) + index as u128,
        );
        let route_table = if table_index != 0 {
            table_index
        } else {
            2200 + index as i64
        };
        let rule_index = if rule_index != 0 { rule_index } else { 100 };
        let table_name = format!("sing-box-{tun_name}");

        // Create the bridge TUN.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| {
                msg(format!(
                    "bridge outbound {tag}: open /dev/net/tun: {e} (root/CAP_NET_ADMIN required)"
                ))
            })?;
        let mut ifr = [0u8; 40];
        ifr[..tun_name.len()].copy_from_slice(tun_name.as_bytes());
        let flags: i16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: ifr is a valid ifreq buffer for the owned fd.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) };
        if rc != 0 {
            return Err(msg(format!(
                "bridge outbound {tag}: TUNSETIFF {tun_name}: {} (root/CAP_NET_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        // Nonblocking for burst reads (batch 4).
        // SAFETY: fcntl on the owned fd.
        unsafe {
            let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let read_file = file
            .try_clone()
            .map_err(|e| msg(format!("bridge outbound {tag}: dup fd: {e}")))?;

        let port = Arc::new(BridgePort {
            logger,
            log_tag: common::instance_log_tag("outbound", "bridge", tag),
            index,
            tun_name: tun_name.clone(),
            table_name: table_name.clone(),
            route_table,
            rule_index,
            bound_interface: interface.to_string(),
            prefer_main: interface.is_empty(),
            v4,
            v6: Mutex::new(Some(v6)),
            returns: Mutex::new(Vec::new()),
            write_file: Mutex::new(file),
            closed: Arc::new(AtomicBool::new(false)),
            closed_signal: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
            sysctl_restore: Mutex::new(Vec::new()),
            clamp_mtu: Mutex::new(0),
            last_routes: Mutex::new(Vec::new()),
            iptables_backend: Mutex::new(false),
        });

        let setup = (|| -> Result<(), CoreError> {
            let _ = ip(&[
                "link",
                "set",
                "dev",
                &tun_name,
                "mtu",
                &BRIDGE_MTU.to_string(),
            ]);
            ip(&["link", "set", "dev", &tun_name, "up"])
                .map_err(|e| msg(format!("bridge outbound {tag}: link up: {e}")))?;
            // Netfilter: masquerade/full-cone + forward clamp
            // (netfilter_linux.go backend selection). IPv6
            // failure disables the v6 port, as upstream.
            port.install_netfilter()
                .map_err(|e| msg(format!("bridge outbound {tag}: netfilter: {e}")))?;
            port.enable_forwarding();
            port.sync_egress();
            // Policy routing per family; v6 failure disables v6.
            port.setup_family(false)
                .map_err(|e| msg(format!("bridge outbound {tag}: routing: {e}")))?;
            if port.v6.lock().unwrap().is_some() && port.setup_family(true).is_err() {
                port.remove_family(true);
                *port.v6.lock().unwrap() = None;
            }
            port.sync_egress();
            Ok(())
        })();
        if let Err(error) = setup {
            // Drop runs cleanup (rules/table/nft/sysctls).
            drop(port);
            return Err(error);
        }

        // Return read loop.
        let weak = Arc::downgrade(&port);
        let closed = port.closed.clone();
        std::thread::spawn(move || {
            let mut read_file = read_file;
            let mut buf = vec![0u8; 65535];
            loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: read_file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd is a valid pollfd for the owned fd.
                let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
                if rc <= 0 {
                    continue;
                }
                // Burst drain (fd is nonblocking).
                for _ in 0..net::packet_io::PACKET_BATCH_SIZE {
                    match read_file.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => {
                            let mut packet = buf[..n].to_vec();
                            fix_return_checksum(&mut packet);
                            if let Some(port) = weak.upgrade() {
                                let returns = port.returns.lock().unwrap().clone();
                                for return_path in &returns {
                                    if return_path.return_packet(&packet) {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    }
                }
            }
        });
        // Egress resync (interface-monitor substitute): the
        // 5s cadence is the resync interval, waited on the
        // close signal so teardown wakes the thread at once
        // instead of after a fixed sleep.
        let weak = Arc::downgrade(&port);
        let closed_signal = port.closed_signal.clone();
        std::thread::spawn(move || loop {
            let (lock, signal) = &*closed_signal;
            let closed = lock.lock().unwrap();
            let (closed, _) = signal
                .wait_timeout_while(closed, std::time::Duration::from_secs(5), |closed| !*closed)
                .unwrap();
            if *closed {
                break;
            }
            drop(closed);
            match weak.upgrade() {
                Some(port) => port.sync_egress(),
                None => break,
            }
        });
        Ok(port as Arc<dyn FlowPort>)
    }

    impl BridgePort {
        fn enable_forwarding(&self) {
            let mut restore = Vec::new();
            let mut enable = |path: &str, prepare: &mut dyn FnMut() -> Vec<(String, String)>| {
                let Ok(content) = std::fs::read_to_string(path) else {
                    return;
                };
                let value = content.trim().to_string();
                if value == "1" {
                    return;
                }
                let prepared = prepare();
                if std::fs::write(path, "1").is_ok() {
                    restore.push((path.to_string(), value));
                    restore.extend(prepared);
                } else {
                    for (path, value) in prepared {
                        let _ = std::fs::write(path, value);
                    }
                }
            };
            enable("/proc/sys/net/ipv4/ip_forward", &mut || Vec::new());
            if self.v6.lock().unwrap().is_some() {
                enable("/proc/sys/net/ipv6/conf/all/forwarding", &mut || {
                    // Raise accept_ra 1 -> 2 first so SLAAC
                    // default routes survive forwarding=1.
                    let mut prepared = Vec::new();
                    if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
                        for entry in entries.flatten() {
                            if entry.file_name() == "all" {
                                continue;
                            }
                            let path = format!(
                                "/proc/sys/net/ipv6/conf/{}/accept_ra",
                                entry.file_name().to_string_lossy()
                            );
                            if let Ok(content) = std::fs::read_to_string(&path) {
                                if content.trim() == "1" && std::fs::write(&path, "2").is_ok() {
                                    prepared.push((path, "1".to_string()));
                                }
                            }
                        }
                    }
                    prepared
                });
            }
            let _ = std::fs::write(
                format!("/proc/sys/net/ipv4/conf/{}/rp_filter", self.tun_name),
                "2",
            );
            *self.sysctl_restore.lock().unwrap() = restore;
        }

        fn family_rules(&self, v6: bool) -> Vec<Vec<String>> {
            let family = if v6 { "-6" } else { "-4" };
            let port_addr = if v6 {
                self.v6
                    .lock()
                    .unwrap()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default()
            } else {
                self.v4.to_string()
            };
            let mut rules = Vec::new();
            let mut priority = self.rule_index;
            if self.prefer_main {
                rules.push(vec![
                    family.into(),
                    "rule".into(),
                    "add".into(),
                    "priority".into(),
                    priority.to_string(),
                    "iif".into(),
                    self.tun_name.clone(),
                    "lookup".into(),
                    "main".into(),
                ]);
                priority += 1;
            }
            rules.push(vec![
                family.into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
                "iif".into(),
                self.tun_name.clone(),
                "lookup".into(),
                self.route_table.to_string(),
            ]);
            priority += 1;
            rules.push(vec![
                family.into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
                "to".into(),
                format!("{port_addr}/{}", if v6 { 128 } else { 32 }),
                "lookup".into(),
                "main".into(),
            ]);
            rules
        }

        fn setup_family(&self, v6: bool) -> Result<(), CoreError> {
            let family = if v6 { "-6" } else { "-4" };
            let port_addr = if v6 {
                self.v6
                    .lock()
                    .unwrap()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default()
            } else {
                self.v4.to_string()
            };
            let prefix = format!("{port_addr}/{}", if v6 { 128 } else { 32 });
            let mut route_args = vec![
                family,
                "route",
                "replace",
                &prefix,
                "dev",
                &self.tun_name,
                "table",
                "main",
            ];
            if !v6 {
                route_args.extend(["scope", "link"]);
            }
            ip(&route_args)?;
            for rule in self.family_rules(v6) {
                // Delete stale copy first, then add.
                let mut delete = rule.clone();
                delete[2] = "del".to_string();
                let refs: Vec<&str> = delete.iter().map(|s| s.as_str()).collect();
                let _ = run_best_effort("ip", &refs);
                let refs: Vec<&str> = rule.iter().map(|s| s.as_str()).collect();
                ip(&refs)?;
            }
            Ok(())
        }

        fn remove_family(&self, v6: bool) {
            let family = if v6 { "-6" } else { "-4" };
            let port_addr = if v6 {
                self.v6
                    .lock()
                    .unwrap()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default()
            } else {
                self.v4.to_string()
            };
            if !port_addr.is_empty() {
                let _ = run_best_effort(
                    "ip",
                    &[
                        family,
                        "route",
                        "del",
                        &format!("{port_addr}/{}", if v6 { 128 } else { 32 }),
                        "dev",
                        &self.tun_name,
                        "table",
                        "main",
                    ],
                );
            }
            for rule in self.family_rules(v6) {
                let mut delete = rule;
                delete[2] = "del".to_string();
                let refs: Vec<&str> = delete.iter().map(|s| s.as_str()).collect();
                let _ = run_best_effort("ip", &refs);
            }
        }

        fn resolve_egress(&self) -> String {
            if !self.bound_interface.is_empty() {
                return self.bound_interface.clone();
            }
            let pushed = platform::default_interface().name;
            if !pushed.is_empty() {
                return pushed;
            }
            for family in ["-4", "-6"] {
                if let Ok(output) = ip(&[family, "route", "show", "default"]) {
                    for line in output.lines() {
                        let mut parts = line.split_whitespace();
                        while let Some(part) = parts.next() {
                            if part == "dev" {
                                if let Some(dev) = parts.next() {
                                    if dev != self.tun_name {
                                        return dev.to_string();
                                    }
                                }
                            }
                        }
                    }
                }
            }
            String::new()
        }

        fn egress_mtu(&self, egress: &str) -> u32 {
            // ip link, not /sys/class/net (not per-netns).
            if let Ok(output) = ip(&["-j", "link", "show", "dev", egress]) {
                if let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(&output) {
                    if let Some(mtu) = entries.first().and_then(|entry| entry["mtu"].as_u64()) {
                        let mtu = mtu as u32;
                        if (576..=BRIDGE_MTU).contains(&mtu) {
                            return mtu;
                        }
                    }
                }
            }
            BRIDGE_MTU
        }

        fn iptables_chain(&self) -> String {
            format!("sb-bridge-{}", self.tun_name)
        }

        /// Full-cone NAT probe (netfilter_linux.go
        /// fullConeAvailable): the `fullcone` verb is an
        /// out-of-tree nft module; a throwaway table with a
        /// fake-interface rule proves the kernel accepts it.
        fn fullcone_available() -> bool {
            static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *PROBE.get_or_init(|| {
                let ruleset = "table inet sing-box-fullcone-probe {\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n    oifname \"sing-box-fullcone-probe\" fullcone\n  }\n}\n";
                let ok = nft_stdin(ruleset).is_ok();
                let _ = run_best_effort(
                    "nft",
                    &["delete", "table", "inet", "sing-box-fullcone-probe"],
                );
                ok
            })
        }

        /// netfilter_linux.go backend selection: nftables
        /// unless DISABLE_NFTABLES, iptables on nft failure.
        fn install_netfilter(&self) -> Result<(), CoreError> {
            let v6 = *self.v6.lock().unwrap();
            if std::env::var_os("DISABLE_NFTABLES").is_none() {
                let _ = run_best_effort("nft", &["delete", "table", "inet", &self.table_name]);
                let nat = if Self::fullcone_available() {
                    "fullcone"
                } else {
                    "masquerade"
                };
                let render = |with_v6: bool| {
                    let v6_rule = match (with_v6, v6) {
                        (true, Some(v6)) => format!("    ip6 saddr {v6} {nat}\n"),
                        _ => String::new(),
                    };
                    format!(
                        "table inet {} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr {} {nat}\n{v6_rule}  }}\n  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n  }}\n}}\n",
                        self.table_name, self.v4
                    )
                };
                if nft_stdin(&render(true)).is_ok() {
                    return Ok(());
                }
                if v6.is_some() && nft_stdin(&render(false)).is_ok() {
                    *self.v6.lock().unwrap() = None;
                    return Ok(());
                }
                self.logger.log_tagged(
                    common::LogLevel::Warn,
                    &self.log_tag,
                    format!(
                        "bridge {}: nftables unavailable, falling back to iptables",
                        self.tun_name
                    ),
                );
            }
            *self.iptables_backend.lock().unwrap() = true;
            self.remove_iptables();
            let chain = self.iptables_chain();
            let install_family = |program: &str, source: &str| -> Result<(), CoreError> {
                for (table, hook) in [
                    ("nat", "POSTROUTING"),
                    ("mangle", "FORWARD"),
                    ("filter", "FORWARD"),
                ] {
                    run(program, &["-w", "-t", table, "-N", &chain])?;
                    run(program, &["-w", "-t", table, "-I", hook, "1", "-j", &chain])?;
                }
                run(
                    program,
                    &[
                        "-w",
                        "-t",
                        "nat",
                        "-A",
                        &chain,
                        "-s",
                        source,
                        "-j",
                        "MASQUERADE",
                    ],
                )?;
                for direction in ["-i", "-o"] {
                    run(
                        program,
                        &[
                            "-w",
                            "-t",
                            "filter",
                            "-A",
                            &chain,
                            direction,
                            &self.tun_name,
                            "-j",
                            "ACCEPT",
                        ],
                    )?;
                }
                Ok(())
            };
            install_family("iptables", &self.v4.to_string())?;
            if let Some(v6) = v6 {
                if install_family("ip6tables", &v6.to_string()).is_err() {
                    *self.v6.lock().unwrap() = None;
                }
            }
            Ok(())
        }

        fn remove_iptables(&self) {
            let chain = self.iptables_chain();
            for program in ["iptables", "ip6tables"] {
                for (table, hook) in [
                    ("nat", "POSTROUTING"),
                    ("mangle", "FORWARD"),
                    ("filter", "FORWARD"),
                ] {
                    while run_best_effort(program, &["-w", "-t", table, "-D", hook, "-j", &chain]) {
                    }
                    let _ = run_best_effort(program, &["-w", "-t", table, "-F", &chain]);
                    let _ = run_best_effort(program, &["-w", "-t", table, "-X", &chain]);
                }
            }
        }

        fn update_clamp(&self, egress: &str) {
            let mtu = if egress.is_empty() {
                BRIDGE_MTU
            } else {
                self.egress_mtu(egress)
            };
            if *self.clamp_mtu.lock().unwrap() == mtu {
                return;
            }
            let v6_active = self.v6.lock().unwrap().is_some();
            if *self.iptables_backend.lock().unwrap() {
                // mangle FORWARD TCPMSS clamp (netfilter_linux.go).
                let chain = self.iptables_chain();
                let mut ok = true;
                for (program, overhead, active) in
                    [("iptables", 40u32, true), ("ip6tables", 60, v6_active)]
                {
                    let _ = run_best_effort(program, &["-w", "-t", "mangle", "-F", &chain]);
                    if active && mtu > overhead {
                        let mss = (mtu - overhead).to_string();
                        ok &= run_best_effort(
                            program,
                            &[
                                "-w",
                                "-t",
                                "mangle",
                                "-A",
                                &chain,
                                "-i",
                                &self.tun_name,
                                "-p",
                                "tcp",
                                "--tcp-flags",
                                "SYN,RST",
                                "SYN",
                                "-m",
                                "tcpmss",
                                "--mss",
                                &format!("{}:", mtu - overhead + 1),
                                "-j",
                                "TCPMSS",
                                "--set-mss",
                                &mss,
                            ],
                        );
                    }
                }
                if ok {
                    *self.clamp_mtu.lock().unwrap() = mtu;
                }
                return;
            }
            let mut ruleset = format!("flush chain inet {} forward\n", self.table_name);
            if mtu > 40 {
                ruleset.push_str(&format!(
                    "add rule inet {} forward iifname \"{}\" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > {} tcp option maxseg size set {}\n",
                    self.table_name,
                    self.tun_name,
                    mtu - 40,
                    mtu - 40
                ));
            }
            if v6_active && mtu > 60 {
                ruleset.push_str(&format!(
                    "add rule inet {} forward iifname \"{}\" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > {} tcp option maxseg size set {}\n",
                    self.table_name,
                    self.tun_name,
                    mtu - 60,
                    mtu - 60
                ));
            }
            if nft_stdin(&ruleset).is_ok() {
                *self.clamp_mtu.lock().unwrap() = mtu;
            }
        }

        /// Desired egress route specs (ip route replace args
        /// without the leading family flag) per family.
        fn desired_routes(&self, egress: &str) -> Vec<(bool, Vec<String>)> {
            let fallback = if self.bound_interface.is_empty() {
                "unreachable"
            } else {
                "blackhole"
            };
            let mut routes = Vec::new();
            for v6 in [false, true] {
                if v6 && self.v6.lock().unwrap().is_none() {
                    continue;
                }
                let default_dst = if v6 { "::/0" } else { "0.0.0.0/0" };
                // No /sys/class/net existence check: sysfs is
                // not per-netns, so a netns egress interface is
                // invisible there. Route queries below fail
                // cleanly for a missing interface.
                if egress.is_empty() {
                    routes.push((v6, vec![fallback.to_string(), default_dst.to_string()]));
                    continue;
                }
                // Connected routes from every table.
                let family = if v6 { "-6" } else { "-4" };
                if let Ok(output) = ip(&[family, "-j", "route", "show", "dev", egress]) {
                    if let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(&output) {
                        for entry in entries {
                            let dst = entry["dst"].as_str().unwrap_or_default();
                            let gateway = entry["gateway"].as_str();
                            let table = entry["table"].as_str().unwrap_or_default();
                            let route_type = entry["type"].as_str().unwrap_or("unicast");
                            if dst.is_empty()
                                || dst == "default"
                                || gateway.is_some()
                                || table == "local"
                                || table == self.route_table.to_string()
                                || route_type != "unicast"
                            {
                                continue;
                            }
                            let mut spec = vec![
                                dst.to_string(),
                                "dev".to_string(),
                                egress.to_string(),
                                "scope".to_string(),
                                "link".to_string(),
                            ];
                            if let Some(prefsrc) = entry["prefsrc"].as_str() {
                                spec.push("src".to_string());
                                spec.push(prefsrc.to_string());
                            }
                            routes.push((v6, spec));
                        }
                    }
                }
                // Default via resolved gateway for a probe.
                let probe = if v6 { "2000::" } else { "1.1.1.1" };
                let resolved = ip(&[family, "route", "get", probe, "oif", egress]);
                match resolved {
                    Ok(output) => {
                        let mut gateway = None;
                        let mut parts = output.split_whitespace();
                        while let Some(part) = parts.next() {
                            if part == "via" {
                                gateway = parts.next().map(|s| s.to_string());
                            }
                        }
                        let mut interface_addrs: Vec<String> = Vec::new();
                        if let Ok(output) = ip(&["-j", "addr", "show", "dev", egress]) {
                            if let Ok(entries) =
                                serde_json::from_str::<Vec<serde_json::Value>>(&output)
                            {
                                for entry in entries {
                                    if let Some(infos) = entry["addr_info"].as_array() {
                                        for info in infos {
                                            if let Some(local) = info["local"].as_str() {
                                                interface_addrs.push(local.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        match gateway {
                            Some(gateway) if !interface_addrs.contains(&gateway) => {
                                routes.push((
                                    v6,
                                    vec![
                                        default_dst.to_string(),
                                        "via".to_string(),
                                        gateway,
                                        "dev".to_string(),
                                        egress.to_string(),
                                        "onlink".to_string(),
                                    ],
                                ));
                            }
                            _ => routes.push((
                                v6,
                                vec![
                                    default_dst.to_string(),
                                    "dev".to_string(),
                                    egress.to_string(),
                                ],
                            )),
                        }
                    }
                    Err(_) => {
                        routes.push((v6, vec![fallback.to_string(), default_dst.to_string()]))
                    }
                }
            }
            routes
        }

        fn sync_egress(&self) {
            if self.closed.load(Ordering::Relaxed) {
                return;
            }
            let egress = self.resolve_egress();
            self.update_clamp(&egress);
            let desired = self.desired_routes(&egress);
            let rendered: Vec<String> = desired
                .iter()
                .map(|(v6, spec)| format!("{} {}", if *v6 { "-6" } else { "-4" }, spec.join(" ")))
                .collect();
            // Skip when unchanged and the kernel still holds
            // the same number of routes in the table.
            let current_count = ["-4", "-6"]
                .iter()
                .filter_map(|family| {
                    ip(&[
                        family,
                        "route",
                        "show",
                        "table",
                        &self.route_table.to_string(),
                    ])
                    .ok()
                })
                .map(|output| {
                    output
                        .lines()
                        .filter(|line| !line.trim().is_empty())
                        .count()
                })
                .sum::<usize>();
            if *self.last_routes.lock().unwrap() == rendered && current_count == desired.len() {
                return;
            }
            for family in ["-4", "-6"] {
                let _ = run_best_effort(
                    "ip",
                    &[
                        family,
                        "route",
                        "flush",
                        "table",
                        &self.route_table.to_string(),
                    ],
                );
            }
            for (v6, spec) in &desired {
                let family = if *v6 { "-6" } else { "-4" };
                let table = self.route_table.to_string();
                let mut args = vec![family, "route", "replace"];
                args.extend(spec.iter().map(|s| s.as_str()));
                args.extend(["table", table.as_str()]);
                let refs: Vec<&str> = args.to_vec();
                if let Err(error) = ip(&refs) {
                    self.logger.log_tagged(
                        common::LogLevel::Warn,
                        &self.log_tag,
                        format!("bridge: egress route {} failed: {error}", spec.join(" ")),
                    );
                    // Default route failed: install fallback.
                    let fallback = if self.bound_interface.is_empty() {
                        "unreachable"
                    } else {
                        "blackhole"
                    };
                    let default_dst = if *v6 { "::/0" } else { "0.0.0.0/0" };
                    let _ = run_best_effort(
                        "ip",
                        &[
                            family,
                            "route",
                            "replace",
                            fallback,
                            default_dst,
                            "table",
                            &self.route_table.to_string(),
                        ],
                    );
                }
            }
            *self.last_routes.lock().unwrap() = rendered;
        }
    }

    impl FlowPort for BridgePort {
        fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>) {
            (
                Some(IpAddr::V4(self.v4)),
                self.v6.lock().unwrap().map(IpAddr::V6),
            )
        }
        fn port_mtu(&self) -> u32 {
            0
        }
        fn interface_name(&self) -> Option<String> {
            Some(self.tun_name.clone())
        }
        fn close(&self) {
            self.cleanup();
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
            let mut file = self.write_file.lock().unwrap();
            for packet in packets {
                if packet.is_empty() || packet.len() > 65535 {
                    continue;
                }
                match file.write_all(packet) {
                    Ok(()) => {}
                    // Backlog full: drop the frame, keep the
                    // batch going (sing-tun frame-drop path).
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(error) => {
                        return Err(msg(format!("bridge tun write: {error}")));
                    }
                }
            }
            Ok(())
        }
    }

    impl BridgePort {
        /// Idempotent kernel-state teardown; explicit close
        /// (engine shutdown) and Drop both land here. The
        /// closed flag doubles as the once-guard: read/egress
        /// threads poll it, and a second call is a no-op.
        fn cleanup(&self) {
            if self.closed.swap(true, Ordering::Relaxed) {
                return;
            }
            {
                let (lock, signal) = &*self.closed_signal;
                *lock.lock().unwrap() = true;
                signal.notify_all();
            }
            self.remove_family(false);
            if self.v6.lock().unwrap().is_some() {
                self.remove_family(true);
            }
            for family in ["-4", "-6"] {
                let _ = run_best_effort(
                    "ip",
                    &[
                        family,
                        "route",
                        "flush",
                        "table",
                        &self.route_table.to_string(),
                    ],
                );
            }
            let _ = run_best_effort("nft", &["delete", "table", "inet", &self.table_name]);
            self.remove_iptables();
            for (path, value) in self.sysctl_restore.lock().unwrap().drain(..) {
                let _ = std::fs::write(path, value);
            }
            release_index(self.index);
        }
    }

    impl Drop for BridgePort {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// Kernel forwarding to a TUN can leave L4 checksums
    /// incomplete (virtio NEEDS_CSUM); recompute before the
    /// dispatcher validates/rewrites.
    fn fix_return_checksum(packet: &mut [u8]) {
        let Some(parsed) = netstack::stack::parse_ip(packet) else {
            return;
        };
        if parsed.fragmented {
            return;
        }
        let offset = parsed.payload_offset;
        if packet.len() <= offset {
            return;
        }
        if packet.first().map(|b| b >> 4) == Some(4) {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl >= 20 && packet.len() >= ihl {
                packet[10..12].copy_from_slice(&[0, 0]);
                let sum = checksum(&packet[..ihl]);
                packet[10..12].copy_from_slice(&sum.to_be_bytes());
            }
        }
        let checksum_offset = match parsed.protocol {
            6 => offset + 16,
            17 => offset + 6,
            1 | 58 => offset + 2,
            _ => return,
        };
        if packet.len() < checksum_offset + 2 {
            return;
        }
        packet[checksum_offset..checksum_offset + 2].copy_from_slice(&[0, 0]);
        let segment_len = packet.len() - offset;
        let mut pseudo = Vec::with_capacity(40 + segment_len);
        match (parsed.src, parsed.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                if parsed.protocol != 1 {
                    pseudo.extend_from_slice(&src.octets());
                    pseudo.extend_from_slice(&dst.octets());
                    pseudo.extend_from_slice(&[0, parsed.protocol]);
                    pseudo.extend_from_slice(&(segment_len as u16).to_be_bytes());
                }
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                pseudo.extend_from_slice(&src.octets());
                pseudo.extend_from_slice(&dst.octets());
                pseudo.extend_from_slice(&(segment_len as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, parsed.protocol]);
            }
            _ => return,
        }
        pseudo.extend_from_slice(&packet[offset..]);
        let mut sum = checksum(&pseudo);
        if parsed.protocol == 17 && sum == 0 {
            sum = 0xffff;
        }
        packet[checksum_offset..checksum_offset + 2].copy_from_slice(&sum.to_be_bytes());
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        if let Some(&last) = remainder.first() {
            sum += (last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}
