use super::*;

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
pub(super) fn pump_reader<F>(mut read: F, tx: tokio::sync::mpsc::Sender<Vec<u8>>)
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
pub(super) fn pump_writer<F>(mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>, mut write: F)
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
