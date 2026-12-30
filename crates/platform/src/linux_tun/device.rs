use super::*;

/// Self-pipe waking reader threads out of an indefinite
/// poll on channel close (level-triggered: the read end is
/// only polled, never drained, so one write wakes every
/// queue reader). Returns (read, write); `None` on failure,
/// in which case readers keep a poll timeout.
pub(super) fn wake_pipe() -> Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds is a valid two-element array for pipe().
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: pipe() returned two owned fds.
    let read = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    for fd in [&read, &write] {
        // SAFETY: fcntl on valid fds with integer arguments.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    Some((read, write))
}

/// Teardown guard parked in the returned `PacketChannel`:
/// dropping the channel (stack task end/abort on shutdown)
/// runs unsetRoute + unsetRules synchronously, like
/// `NativeTun.Close`. Pump threads alone cannot guarantee
/// this — a reader blocked in `read()` on an idle interface
/// never notices the channel closing.
pub(super) struct CleanupGuard {
    options: TunOptions,
    name: String,
    table: i64,
    rule_start: i64,
    routes: Vec<Prefix>,
    redirect: Option<Arc<RedirectState>>,
    /// Wake-pipe write end: dropping the guard wakes the
    /// per-queue reader threads out of their indefinite
    /// poll so they observe the closed channel and exit
    /// (no periodic idle wakeups). `None` when pipe
    /// creation failed; readers then poll on a timeout.
    wake_write: Option<std::os::fd::OwnedFd>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(wake_write) = &self.wake_write {
            let byte = [1u8; 1];
            // SAFETY: owned nonblocking write end; a full
            // pipe (already woken) just errors.
            unsafe {
                libc::write(
                    wake_write.as_raw_fd(),
                    byte.as_ptr() as *const libc::c_void,
                    1,
                )
            };
        }
        // Teardown runs in the tun's namespace when netns is
        // set (sing-tun Close under runInNetworkNamespace).
        let options = self.options.clone();
        let name = self.name.clone();
        let table = self.table;
        let rule_start = self.rule_start;
        let routes = std::mem::take(&mut self.routes);
        let redirect = self.redirect.take();
        let netns = options.netns.clone();
        let _ = run_in_netns(netns.as_deref(), move || {
            if let Some(redirect) = redirect {
                redirect.close();
            }
            auto_redirect::dns_resolved_teardown(&options, &name);
            for route in &routes {
                ip_best_effort(&[
                    if route.is_v6() { "-6" } else { "-4" },
                    "route",
                    "del",
                    &route.to_string(),
                    "dev",
                    &name,
                    "table",
                    &table.to_string(),
                ]);
            }
            unset_rules(&options, &name, table, rule_start);
            Ok(())
        });
    }
}

impl TunPlatform for LinuxTunPlatform {
    fn handled_fields(&self) -> &'static [&'static str] {
        &[
            "netns",
            "multi_queue",
            "auto_redirect",
            "auto_redirect_disable_mark_mode",
            "auto_redirect_input_mark",
            "auto_redirect_output_mark",
            "auto_redirect_reset_mark",
            "auto_redirect_nfqueue",
            "auto_redirect_iproute2_fallback_rule_index",
            "exclude_mptcp",
            "route_address_set",
            "route_exclude_address_set",
            "include_mac_address",
            "exclude_mac_address",
        ]
    }

    fn set_auto_redirect_context(&self, context: AutoRedirectContext) {
        *self.context.lock().unwrap() = Some(context);
    }

    fn update_route_address_set(
        &self,
        include: &[String],
        exclude: &[String],
    ) -> Result<(), CoreError> {
        let mut context = self.context.lock().unwrap().clone().unwrap_or_default();
        context.route_include = include.to_vec();
        context.route_exclude = exclude.to_vec();
        *self.context.lock().unwrap() = Some(context.clone());
        if let Some(redirect) = self.redirect.lock().unwrap().as_ref() {
            redirect.update_sets(&context)?;
        }
        Ok(())
    }

    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        let context = self.context.lock().unwrap().clone().unwrap_or_default();
        let options = options.clone();
        let tag = tag.to_string();
        let netns = options.netns.clone();
        let (channel, redirect) = run_in_netns(netns.as_deref(), move || {
            open_tun_inner(&tag, &options, &context)
        })?;
        *self.redirect.lock().unwrap() = redirect;
        Ok(channel)
    }
}

/// GSO enablement, `protocol/tun/inbound.go`: Linux without
/// a platform interface, stack ""/"go"/"gvisor", MTU < 49152.
pub(super) fn gso_enabled(options: &TunOptions) -> bool {
    matches!(options.stack.as_str(), "" | "go" | "gvisor") && options.effective_mtu() < 49152
}

/// TUNSETOFFLOAD (sing-tun `tun_linux_flags.go` setTCPOffload
/// / setUDPOffload): try TCP+UDP offloads, fall back to TCP
/// only. Failure keeps the vnet header (zero-header writes,
/// GSONone reads) without kernel aggregates.
pub(super) fn set_offload(fd: std::os::fd::RawFd) -> bool {
    // TUN_F_CSUM|TSO4|TSO6 and TUN_F_USO4|USO6
    // (include/uapi/linux/if_tun.h).
    const TCP_OFFLOADS: libc::c_int = 0x01 | 0x02 | 0x04;
    const UDP_OFFLOADS: libc::c_int = 0x20 | 0x40;
    for flags in [TCP_OFFLOADS | UDP_OFFLOADS, TCP_OFFLOADS] {
        // SAFETY: TUNSETOFFLOAD takes an int by value.
        let rc = unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, flags) };
        if rc == 0 {
            return true;
        }
    }
    false
}

/// Open one tun queue fd (sing-tun `tun_linux.go` openTun).
pub(super) fn open_queue(
    name: &str,
    multi_queue: bool,
    vnet_hdr: bool,
) -> Result<(std::fs::File, String), CoreError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| {
            msg(format!(
                "linux tun: open /dev/net/tun: {e} (root/CAP_NET_ADMIN required, run with sudo)"
            ))
        })?;
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    let mut flags: i16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
    if multi_queue {
        flags |= 0x0100; // IFF_MULTI_QUEUE
    }
    if vnet_hdr {
        flags |= 0x4000; // IFF_VNET_HDR
    }
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    // SAFETY: ifr is a valid ifreq buffer for the owned fd.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) };
    if rc != 0 {
        return Err(msg(format!(
            "linux tun: TUNSETIFF {name}: {} (root/CAP_NET_ADMIN required, run with sudo)",
            std::io::Error::last_os_error()
        )));
    }
    let name_end = ifr.iter().position(|b| *b == 0).unwrap_or(16);
    let actual = String::from_utf8_lossy(&ifr[..name_end]).into_owned();
    // Burst reads need a nonblocking fd (sing-tun openTun
    // SetNonblock); writers treat EAGAIN/ENOBUFS as a dropped
    // frame, as upstream.
    // SAFETY: fcntl on the owned fd.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    Ok((file, actual))
}

/// Fragment an egress packet larger than the interface MTU
/// (synthesized UDP/ICMP replies bypass the stack's MTU
/// handling; writing them whole to the tun fd fails with
/// EMSGSIZE and would kill the writer thread). IPv4: RFC 791
/// fragmentation with DF cleared. IPv6: Fragment header
/// inserted after the fixed header (RFC 8200 section 4.5);
/// packets already carrying extension headers are returned
/// whole (the kernel then decides).
pub(super) fn fragment_egress(packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    if packet.len() <= mtu || mtu < 576 {
        return vec![packet.to_vec()];
    }
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || ihl >= packet.len() {
                return vec![packet.to_vec()];
            }
            let payload = &packet[ihl..];
            let chunk = (mtu - ihl) / 8 * 8;
            if chunk == 0 {
                return vec![packet.to_vec()];
            }
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + chunk).min(payload.len());
                let more = end < payload.len();
                let mut fragment = packet[..ihl].to_vec();
                let total = ihl + (end - offset);
                fragment[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                let field = ((more as u16) << 13) | ((offset / 8) as u16);
                fragment[6..8].copy_from_slice(&field.to_be_bytes());
                fragment[10..12].copy_from_slice(&[0, 0]);
                let mut sum: u32 = 0;
                let (chunks, _) = fragment.as_chunks::<2>();
                for c in chunks {
                    sum += u16::from_be_bytes(*c) as u32;
                }
                while sum >> 16 != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                fragment[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                fragment.extend_from_slice(&payload[offset..end]);
                out.push(fragment);
                offset = end;
            }
            out
        }
        Some(6) if packet.len() >= 40 => {
            let payload = &packet[40..];
            let chunk = (mtu - 48) / 8 * 8;
            if chunk == 0 {
                return vec![packet.to_vec()];
            }
            let id = u32::from_be_bytes([
                packet[8] ^ packet[24],
                packet[9] ^ packet[25],
                packet[10] ^ packet[26],
                packet[11] ^ packet[27],
            ]) ^ (payload.len() as u32);
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + chunk).min(payload.len());
                let more = end < payload.len();
                let mut fragment = packet[..40].to_vec();
                fragment[4..6].copy_from_slice(&((8 + end - offset) as u16).to_be_bytes());
                let upper = fragment[6];
                fragment[6] = 44;
                fragment.push(upper);
                fragment.push(0);
                let field = (((offset / 8) as u16) << 3) | (more as u16);
                fragment.extend_from_slice(&field.to_be_bytes());
                fragment.extend_from_slice(&id.to_be_bytes());
                fragment.extend_from_slice(&payload[offset..end]);
                out.push(fragment);
                offset = end;
            }
            out
        }
        _ => vec![packet.to_vec()],
    }
}

/// Write one frame to a TUN fd: virtio header prefix (zero
/// header for plain packets) + packet in one writev when
/// IFF_VNET_HDR is on, plain write otherwise (sing-tun
/// `transmitFrame`).
pub(super) fn write_frame(
    file: &std::fs::File,
    vnet_hdr: bool,
    hdr: Option<VirtioNetHdr>,
    packet: &[u8],
) -> std::io::Result<()> {
    if !vnet_hdr {
        let mut file = file;
        return file.write_all(packet);
    }
    let mut prefix = [0u8; VIRTIO_NET_HDR_LEN];
    if let Some(hdr) = hdr {
        hdr.encode(&mut prefix);
    }
    let iovecs = [
        libc::iovec {
            iov_base: prefix.as_ptr() as *mut libc::c_void,
            iov_len: prefix.len(),
        },
        libc::iovec {
            iov_base: packet.as_ptr() as *mut libc::c_void,
            iov_len: packet.len(),
        },
    ];
    // SAFETY: iovecs point at live buffers for the call.
    let rc = unsafe { libc::writev(file.as_raw_fd(), iovecs.as_ptr(), iovecs.len() as i32) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (rc as usize) < prefix.len() + packet.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short tun write",
        ));
    }
    Ok(())
}

/// Transmit-offload probe (sing-tun `probeTransmitOffload`):
/// a two-segment loopback TCP aggregate with TTL 0 and port
/// 0; success means the kernel segments GRO aggregates as
/// expected, failure disables GRO writes for the device.
pub(super) fn probe_transmit_offload(file: &std::fs::File) -> bool {
    let fingerprint = b"sing-tun-probe-tun-gro";
    let segment = fingerprint.len();
    let total = 40 + 2 * segment;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 0; // TTL 0: must not leak past loopback.
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
    // IPv4 header checksum.
    let mut sum: u32 = 0;
    for chunk in packet[..20].as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20 + 4..20 + 8].copy_from_slice(&1u32.to_be_bytes()); // seq
    packet[20 + 8..20 + 12].copy_from_slice(&1u32.to_be_bytes()); // ack
    packet[20 + 12] = 5 << 4;
    packet[20 + 13] = 0x10; // ACK
    packet[20 + 14..20 + 16].copy_from_slice(&3000u16.to_be_bytes());
    packet[40..40 + segment].copy_from_slice(fingerprint);
    packet[40 + segment..].copy_from_slice(fingerprint);
    // TCP checksum field carries the pseudo-header partial
    // sum; NEEDS_CSUM asks the kernel to complete it.
    let mut pseudo: u32 = 6 + (20 + 2 * segment) as u32;
    for chunk in packet[12..20].as_chunks::<2>().0 {
        pseudo += u16::from_be_bytes(*chunk) as u32;
    }
    while pseudo >> 16 != 0 {
        pseudo = (pseudo & 0xffff) + (pseudo >> 16);
    }
    packet[36..38].copy_from_slice(&(pseudo as u16).to_be_bytes());
    let hdr = VirtioNetHdr {
        flags: crate::packet_io::VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: segment as u16,
        csum_start: 20,
        csum_offset: 16,
    };
    write_frame(file, true, Some(hdr), &packet).is_ok()
}

pub(super) fn open_tun_inner(
    tag: &str,
    options: &TunOptions,
    context: &AutoRedirectContext,
) -> Result<(PacketChannel, Option<Arc<RedirectState>>), CoreError> {
    {
        // Fields this platform cannot honor: explicit error.
        // Package/android-user filters are Android host
        // surface (protocol/tun/inbound.go BuildAndroidRules);
        // desktop Linux has no package manager to match.
        let mut unsupported = Vec::new();
        if !options.include_package.is_empty() {
            unsupported.push("include_package");
        }
        if !options.exclude_package.is_empty() {
            unsupported.push("exclude_package");
        }
        if !options.include_android_user.is_empty() {
            unsupported.push("include_android_user");
        }
        if options.auto_redirect {
            for (name, filters) in [
                ("include_mac_address", &options.include_mac_address),
                ("exclude_mac_address", &options.exclude_mac_address),
            ] {
                if filters.iter().any(|mac| mac.len() != 17) {
                    unsupported.push(name);
                }
            }
            if !options.auto_route {
                return Err(msg("`auto_route` is required by `auto_redirect`"));
            }
            let (input, output, reset) = auto_redirect::effective_marks(options);
            if input == output || input == reset || output == reset {
                return Err(msg("auto_redirect marks must be distinct"));
            }
            if context.port == 0 {
                return Err(msg(
                    "linux tun auto_redirect: redirect listener port not set (engine must bind redirect listeners first)",
                ));
            }
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "linux tun: unsupported field(s): {}",
                unsupported.join(", ")
            )));
        }
        // address may be empty (official: no default, no
        // requirement outside the system stack).

        let name = options
            .interface_name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "tun0".to_string());
        if name.len() >= 16 || name.contains(['/', '\0']) {
            return Err(msg(format!("linux tun: invalid interface_name {name:?}")));
        }

        // protocol/tun/inbound.go defaults.
        let table = if options.iproute2_table_index != 0 {
            options.iproute2_table_index
        } else if options.auto_route {
            DEFAULT_TABLE
        } else {
            // tun_linux.go start(): table 0 chooses a random
            // unoccupied index; the non-auto_route path only
            // needs it for the IPv6 oif rule/table route, where
            // the default index is equivalent and deterministic.
            DEFAULT_TABLE
        };
        let rule_start = if options.iproute2_rule_index != 0 {
            options.iproute2_rule_index
        } else {
            DEFAULT_RULE_INDEX
        };
        // protocol/tun.Start: dynamic sets belong to the redirector.
        // Baking a snapshot into its routing table leaves stale routes after reload.
        let mut effective_options = options.clone();
        if !options.auto_redirect {
            effective_options
                .route_address
                .extend(context.route_include.iter().cloned());
            effective_options
                .route_exclude_address
                .extend(context.route_exclude.iter().cloned());
        }
        let routes = build_route_ranges(&effective_options)?;
        let rules = build_rules(options, &name, table, rule_start)?;

        // /dev/net/tun + TUNSETIFF. multi_queue: one queue fd
        // per CPU (sing-tun queueCount=GOMAXPROCS); a persistent
        // device created without IFF_MULTI_QUEUE refuses with
        // EINVAL and stays single-queue, as upstream.
        let vnet_hdr = gso_enabled(options);
        let (first_file, name) = if options.multi_queue {
            match open_queue(&name, true, vnet_hdr) {
                Ok(opened) => (opened.0, opened.1),
                Err(error) if error.to_string().contains("Invalid argument") => {
                    open_queue(&name, false, vnet_hdr)?
                }
                Err(error) => return Err(error),
            }
        } else {
            open_queue(&name, false, vnet_hdr)?
        };
        let offload = vnet_hdr && set_offload(first_file.as_raw_fd());
        let mut queue_files = vec![first_file];
        if options.multi_queue {
            let queues = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 64);
            for _ in 1..queues {
                match open_queue(&name, true, vnet_hdr) {
                    Ok((file, _)) => queue_files.push(file),
                    // Fewer queues than CPUs is still correct;
                    // upstream propagates openQueue errors from
                    // its per-engine IO setup instead.
                    Err(_) => break,
                }
            }
        }

        // configure(): MTU (EPERM tolerated upstream), addresses
        // (EEXIST tolerated). start(): link up, rp_filter,
        // setRoute, unsetRules (stale cleanup), setRules.
        let setup = (|| -> Result<Option<Arc<RedirectState>>, CoreError> {
            let _ = ip(&[
                "link",
                "set",
                "dev",
                &name,
                "mtu",
                &options.effective_mtu().to_string(),
            ]);
            for addr in &options.address {
                let family = if addr.contains(':') { "-6" } else { "-4" };
                // AddrAdd tolerates EEXIST upstream.
                ip_best_effort(&[family, "addr", "add", addr, "dev", &name]);
            }
            ip(&["link", "set", "dev", &name, "up"])?;

            // rp_filter: kernel uses max(all, interface); relax
            // an inherited strict mode (1) to loose (2) on the
            // tun interface only.
            let read_rp = |path: &str| -> i64 {
                std::fs::read_to_string(path)
                    .ok()
                    .and_then(|c| c.trim().parse().ok())
                    .unwrap_or(0)
            };
            let rp_filter = read_rp("/proc/sys/net/ipv4/conf/all/rp_filter").max(read_rp(
                &format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"),
            ));
            if rp_filter == 1 {
                let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "2");
            }

            // setRoute
            for route in &routes {
                ip(&[
                    if route.is_v6() { "-6" } else { "-4" },
                    "route",
                    "add",
                    &route.to_string(),
                    "dev",
                    &name,
                    "table",
                    &table.to_string(),
                ])
                .map_err(|e| msg(format!("linux tun: set routes: {e}")))?;
            }
            // unsetRules (cleanup stale) then setRules
            unset_rules(options, &name, table, rule_start);
            for rule in &rules {
                let args = rule.args("add");
                let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                ip(&refs).map_err(|e| msg(format!("linux tun: set rules: {e}")))?;
            }
            let redirect = if options.auto_redirect {
                Some(auto_redirect::install(
                    options,
                    &name,
                    table,
                    rule_start,
                    context.port,
                    context,
                    tag,
                )?)
            } else {
                None
            };
            // DNS native/hijack resolver takeover
            // (setSearchDomainForSystemdResolved).
            auto_redirect::dns_resolved_setup(options, &name);
            Ok(redirect)
        })();
        let redirect = match setup {
            Ok(redirect) => redirect,
            Err(e) => {
                // Close() equivalent: unsetRoute + unsetRules; the
                // fd drop below deletes the interface.
                for route in &routes {
                    ip_best_effort(&[
                        if route.is_v6() { "-6" } else { "-4" },
                        "route",
                        "del",
                        &route.to_string(),
                        "dev",
                        &name,
                        "table",
                        &table.to_string(),
                    ]);
                }
                unset_rules(options, &name, table, rule_start);
                return Err(e);
            }
        };

        // Packet pumps: one reader + one writer thread per
        // queue fd (sing-tun per-queue platform IO). Readers
        // poll indefinitely on the fd plus a wake pipe the
        // cleanup guard fires on channel close, watching
        // tx.is_closed(): a plain blocking read() on an idle
        // interface would leak the thread and keep the fd
        // (and interface) alive across stop/reload, and a
        // poll timeout would wake an idle TUN forever. Burst
        // reads drain up to
        // PACKET_BATCH_SIZE frames per poll (sing-tun
        // readBurst); virtio aggregates split to MTU packets
        // before the stack channel. Writers batch-drain the
        // queue channel and GRO-coalesce consecutive
        // same-flow packets into one aggregate write.
        let mtu = options.effective_mtu() as usize;
        let gro_enabled = Arc::new(AtomicBool::new(offload));
        let (wake_read, wake_write) = match wake_pipe() {
            Some((read, write)) => (Some(read), Some(write)),
            None => (None, None),
        };
        let mut queues: Vec<PacketQueue> = Vec::new();
        for file in queue_files {
            let read_file = file
                .try_clone()
                .map_err(|e| msg(format!("linux tun: dup fd: {e}")))?;
            let (to_kernel_tx, mut to_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
            let (from_kernel_tx, from_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
            queues.push(PacketQueue {
                tx: to_kernel_tx,
                rx: from_kernel_rx,
            });
            {
                let from_kernel_tx = from_kernel_tx;
                // Each queue reader polls its own dup of the
                // wake pipe read end.
                let wake_read = wake_read.as_ref().and_then(|wake| {
                    // SAFETY: wake is a valid fd; dup gives an
                    // owned handle for this reader thread.
                    let dup = unsafe { libc::dup(wake.as_raw_fd()) };
                    if dup < 0 {
                        None
                    } else {
                        use std::os::fd::FromRawFd;
                        // SAFETY: dup is owned by us.
                        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) })
                    }
                });
                std::thread::spawn(move || {
                    let profile = BufferProfile::platform_default().params();
                    let mut slab = SlabPool::new(profile.slab_pool_low_water);
                    let mut last_read = std::time::Instant::now();
                    let mut wake_fallback = false;
                    'outer: loop {
                        if from_kernel_tx.is_closed() {
                            break;
                        }
                        // Sleep indefinitely when idle: the
                        // wake pipe fires on channel close,
                        // and the only timer is the idle slab
                        // trim while the pool holds buffers
                        // above the low-water mark. Without a
                        // wake pipe (creation failed) keep the
                        // 200ms closure-check cadence.
                        let timeout_ms = if wake_read.is_none() || wake_fallback {
                            200
                        } else if slab.pooled() > slab.low_water() {
                            let idle =
                                std::time::Duration::from_millis(profile.read_buffer_idle_ms);
                            idle.saturating_sub(last_read.elapsed())
                                .as_millis()
                                .min(i32::MAX as u128) as i32
                        } else {
                            -1
                        };
                        let mut pfds = [
                            libc::pollfd {
                                fd: read_file.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: wake_read
                                    .as_ref()
                                    .map(|wake| wake.as_raw_fd())
                                    .unwrap_or(-1),
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        ];
                        // SAFETY: pfds are valid pollfds for the
                        // owned fds (fd -1 is ignored by poll).
                        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
                        if rc < 0 {
                            if std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::Interrupted
                            {
                                continue;
                            }
                            break;
                        }
                        if rc == 0 {
                            // Idle buffer release (profile
                            // readBufferIdle).
                            if last_read.elapsed()
                                >= std::time::Duration::from_millis(profile.read_buffer_idle_ms)
                            {
                                slab.trim_idle(false);
                            }
                            continue;
                        }
                        if pfds[1].revents & libc::POLLIN != 0 {
                            if from_kernel_tx.is_closed() {
                                break;
                            }
                            // Teardown race: guard dropped
                            // before the channel close was
                            // observed; poll on a cadence
                            // instead of spinning on the
                            // level-triggered wake pipe.
                            wake_fallback = true;
                            if pfds[0].revents & libc::POLLIN == 0 {
                                continue;
                            }
                        }
                        let pfd = pfds[0];
                        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                            && pfd.revents & libc::POLLIN == 0
                        {
                            break;
                        }
                        if pfd.revents & libc::POLLIN == 0 {
                            continue;
                        }
                        // Burst: fd is nonblocking, drain until
                        // EAGAIN or the batch cap.
                        for _ in 0..PACKET_BATCH_SIZE {
                            let mut slot = slab.acquire(VIRTIO_NET_HDR_LEN + GSO_MAX_SIZE);
                            // Read into spare capacity without
                            // zeroing 64KiB per packet.
                            let capacity = slot.capacity();
                            // SAFETY: spare capacity is valid
                            // for `capacity` bytes; the kernel
                            // writes at most that many.
                            let rc = unsafe {
                                libc::read(
                                    read_file.as_raw_fd(),
                                    slot.as_mut_ptr() as *mut libc::c_void,
                                    capacity,
                                )
                            };
                            let read_result = if rc < 0 {
                                Err(std::io::Error::last_os_error())
                            } else {
                                Ok(rc as usize)
                            };
                            match read_result {
                                Ok(0) => break 'outer,
                                Ok(n) => {
                                    last_read = std::time::Instant::now();
                                    // SAFETY: read filled n bytes
                                    // of the spare capacity.
                                    unsafe { slot.set_len(n) };
                                    let packets = if vnet_hdr {
                                        match VirtioNetHdr::decode(&slot) {
                                            Some(hdr) if n > VIRTIO_NET_HDR_LEN => {
                                                gso_split(&slot[VIRTIO_NET_HDR_LEN..], &hdr)
                                            }
                                            // Malformed virtio read:
                                            // skip, as upstream.
                                            _ => Vec::new(),
                                        }
                                    } else {
                                        vec![slot.clone()]
                                    };
                                    slab.release(slot, false);
                                    for packet in packets {
                                        if from_kernel_tx.blocking_send(packet).is_err() {
                                            break 'outer;
                                        }
                                    }
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    slab.release(slot, false);
                                    break;
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                    slab.release(slot, false);
                                    continue;
                                }
                                Err(_) => break 'outer,
                            }
                        }
                    }
                });
            }
            {
                let gro_enabled = gro_enabled.clone();
                std::thread::spawn(move || {
                    let mut probed = false;
                    while let Some(first) = to_kernel_rx.blocking_recv() {
                        let mut batch = vec![first];
                        while batch.len() < PACKET_BATCH_SIZE {
                            match to_kernel_rx.try_recv() {
                                Ok(packet) => batch.push(packet),
                                Err(_) => break,
                            }
                        }
                        // Control-first within the batch
                        // (common::egress_schedule): a pure ACK queued
                        // behind bulk data in the channel is
                        // written before the burst, not after
                        // it. Bulk order is preserved, so GRO
                        // coalescing runs are unaffected.
                        let batch = common::egress_schedule::reorder_batch(batch);
                        // Fragment oversized synthesized
                        // packets before coalescing (GRO
                        // candidates are MTU-sized segments).
                        let mut packets = Vec::with_capacity(batch.len());
                        for packet in batch {
                            if packet.len() > mtu {
                                packets.extend(fragment_egress(&packet, mtu));
                            } else {
                                packets.push(packet);
                            }
                        }
                        if vnet_hdr && gro_enabled.load(Ordering::Relaxed) && !probed {
                            probed = true;
                            if !probe_transmit_offload(&file) {
                                gro_enabled.store(false, Ordering::Relaxed);
                            }
                        }
                        let frames = if vnet_hdr && gro_enabled.load(Ordering::Relaxed) {
                            gro_coalesce(packets)
                        } else {
                            packets
                                .into_iter()
                                .map(|packet| crate::packet_io::GroPacket {
                                    packet,
                                    hdr: None,
                                    coalesced: 1,
                                })
                                .collect()
                        };
                        for frame in frames {
                            match write_frame(&file, vnet_hdr, frame.hdr, &frame.packet) {
                                Ok(()) => {}
                                Err(error) if frame.hdr.is_some() => {
                                    // Aggregate rejected: disable
                                    // GRO device-wide and resend
                                    // the segments plain
                                    // (sing-tun writePacketBatch
                                    // EINVAL/EIO/EOPNOTSUPP path).
                                    gro_enabled.store(false, Ordering::Relaxed);
                                    if let Some(hdr) = frame.hdr {
                                        for segment in gso_split(&frame.packet, &hdr) {
                                            let _ = write_frame(&file, vnet_hdr, None, &segment);
                                        }
                                    }
                                    let _ = error;
                                }
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::Interrupted
                                    ) =>
                                {
                                    // Backlog full: drop the frame
                                    // rather than stall the queue
                                    // (sing-tun errGoFrameDropped).
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                    }
                });
            }
        }
        let mut queues = queues.into_iter();
        let first_queue = queues.next().expect("at least one tun queue");
        Ok((
            PacketChannel {
                tx: first_queue.tx,
                rx: first_queue.rx,
                extra_queues: queues.collect(),
                memory_pressure: None,
                close_guard: Some(Box::new(CleanupGuard {
                    options: options.clone(),
                    name,
                    table,
                    rule_start,
                    routes,
                    redirect: redirect.clone(),
                    wake_write,
                })),
            },
            redirect,
        ))
    }
}
