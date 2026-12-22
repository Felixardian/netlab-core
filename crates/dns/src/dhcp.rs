// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsRouter {
    // ---- dhcp (dns/transport/dhcp) ----

    pub async fn exchange_dhcp(
        self: &Arc<Self>,
        query: &Message,
        interface: Option<&str>,
        detour: Option<&str>,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        validate_question_name(&question.name)?;
        let state = self
            .dhcp_state(interface, ctx.server_log_tag())
            .await
            .map_err(|e| msg(format!("dhcp: fetch DNS servers: {e}")))?;
        if state.servers.is_empty() {
            return Err(msg("dhcp: empty DNS servers from response"));
        }
        let timeout = self.ctx_remaining(ctx);
        // dhcp_shared.go exchangeWithTransports + ExchangeNames:
        // search-domain candidates for single-label names, each
        // tried with attempts=2 sequential rounds over the
        // discovered servers; first non-NXDOMAIN answer wins, a
        // remembered NXDOMAIN beats a transport error.
        let mut name_error: Option<Message> = None;
        let mut last_err: Option<CoreError> = None;
        for fqdn in dhcp_name_list(&state.search, &question.name) {
            let mut fanout = query.clone();
            fanout.flags = 0x0120; // RD + AD (NewFanOutRequest)
            fanout.questions[0].name = fqdn.clone();
            fanout.answers.clear();
            fanout.authority.clear();
            fanout.additional.clear();
            fanout.edns = Some(Edns {
                udp_size: 4096,
                ..Default::default()
            });
            let mut attempt_result: Result<Message, CoreError> = Err(msg("dhcp: no servers"));
            'attempts: for _ in 0..2 {
                for server in &state.servers {
                    let addr = SocketAddr::new(IpAddr::V4(*server), 53);
                    let result = match detour {
                        Some(detour) => {
                            self.udp_exchange_detour(detour, addr, &fanout, timeout, ctx.inbound)
                                .await
                        }
                        None => {
                            net::with_dialer_options(
                                common::DialerOptions::default(),
                                udp_exchange(addr, &fanout, timeout),
                            )
                            .await
                        }
                    };
                    match result {
                        Ok(resp) => {
                            attempt_result = Ok(resp);
                            break 'attempts;
                        }
                        Err(e) => attempt_result = Err(e),
                    }
                }
            }
            match attempt_result {
                Ok(mut resp) => {
                    restore_original_question(&mut resp, &fqdn, question);
                    if resp.rcode() != 3 {
                        return Ok(resp);
                    }
                    if name_error.is_none() || fqdn == question.name {
                        name_error = Some(resp);
                    }
                }
                Err(e) => last_err = Some(msg(format!("{fqdn}: {e}"))),
            }
        }
        match (name_error, last_err) {
            (Some(resp), _) => Ok(resp),
            (None, Some(e)) => Err(e),
            (None, None) => Err(msg("dhcp: missing name candidates")),
        }
    }

    /// Cached DHCP discovery (dhcp.go fetch/shouldRefresh):
    /// success cached DHCPTTL (1h), failure retried after
    /// DHCPTimeout (5s).
    pub async fn dhcp_state(
        self: &Arc<Self>,
        interface: Option<&str>,
        log_tag: &str,
    ) -> Result<DhcpState, CoreError> {
        let key = interface.unwrap_or_default().to_string();
        if let Some(state) = self.dns_state.dhcp.lock().unwrap().get(&key).cloned() {
            let age = state.updated_at.elapsed();
            match &state.error {
                None if age < DHCP_TTL => return Ok(state),
                Some(error) if age < DHCP_TIMEOUT => return Err(msg(error.clone())),
                _ => {}
            }
        }
        let result = self.dhcp_discover(interface, log_tag).await;
        let state = match &result {
            Ok(state) => state.clone(),
            Err(e) => DhcpState {
                updated_at: Instant::now(),
                servers: Vec::new(),
                search: Vec::new(),
                error: Some(e.to_string()),
            },
        };
        self.dns_state
            .dhcp
            .lock()
            .unwrap()
            .insert(key, state.clone());
        result.map(|_| state)
    }

    /// One DISCOVER/OFFER round (dhcp.go fetchInterface +
    /// fetchServers0 + recreateServersLocked).
    pub async fn dhcp_discover(
        self: &Arc<Self>,
        interface: Option<&str>,
        log_tag: &str,
    ) -> Result<DhcpState, CoreError> {
        let interfaces = list_interfaces();
        let iface = match interface {
            Some(name) => {
                let found = interfaces.iter().find(|i| i.name == name).ok_or_else(|| {
                    msg(format!(
                        "prepare interface: interface {name} not found (enumeration via /sys/class/net; dhcp needs Linux/Android)"
                    ))
                })?;
                if found.flags & IFF_UP == 0 {
                    return Err(msg(format!("prepare interface: interface {name} is down")));
                }
                found.clone()
            }
            None => {
                // Official auto mode needs the interface monitor
                // (route.auto_detect_interface) and refuses
                // cellular defaults on platform interfaces. Here:
                // host-pushed default interface, else the
                // default-route interface.
                let pushed = platform::default_interface().name;
                let name = if !pushed.is_empty() {
                    Some(pushed)
                } else {
                    default_route_interface()
                }
                .ok_or_else(|| {
                    msg("prepare interface: missing monitor for auto DHCP, set route.auto_detect_interface")
                })?;
                if platform::host_interfaces()
                    .iter()
                    .any(|i| i.name == name && i.interface_type == "cellular")
                {
                    return Err(msg("prepare interface: interface is cellular"));
                }
                interfaces
                    .iter()
                    .find(|i| i.name == name)
                    .cloned()
                    .ok_or_else(|| {
                        msg(format!(
                            "prepare interface: missing default interface {name}"
                        ))
                    })?
            }
        };
        let mac = iface.mac.ok_or_else(|| {
            msg(format!(
                "dhcp: interface {} has no MAC address for DISCOVER",
                iface.name
            ))
        })?;
        self.log_tagged(
            common::LogLevel::Info,
            log_tag,
            format!("dhcp: query DNS servers on {}", iface.name),
        );
        // Bind :68 bound to the interface, SO_REUSEADDR, retry
        // EADDRINUSE 5x1s (dhcp.go fetchServers0). Linux/Android
        // bind the broadcast address.
        let bind_addr: SocketAddr = if cfg!(any(target_os = "linux", target_os = "android")) {
            "255.255.255.255:68".parse().unwrap()
        } else {
            "0.0.0.0:68".parse().unwrap()
        };
        let dialer = common::DialerOptions {
            bind_interface: Some(iface.name.clone()),
            reuse_addr: true,
            ..Default::default()
        };
        let mut socket = None;
        let mut last_err = None;
        for attempt in 0..5 {
            match net::with_dialer_options(dialer.clone(), net::bind_udp(bind_addr)).await {
                Ok(bound) => {
                    socket = Some(bound);
                    break;
                }
                Err(e) => {
                    let in_use = e.kind() == std::io::ErrorKind::AddrInUse;
                    last_err = Some(e);
                    if !in_use || attempt == 4 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        let socket = socket.ok_or_else(|| {
            msg(format!(
                "dhcp: bind {bind_addr} on {}: {}",
                iface.name,
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            ))
        })?;
        socket
            .set_broadcast(true)
            .map_err(|e| msg(format!("dhcp: set broadcast: {e}")))?;
        let xid = dhcp_xid();
        let discovery = build_dhcp_discovery(mac, xid);
        socket
            .send_to(&discovery, "255.255.255.255:67")
            .await
            .map_err(|e| msg(format!("dhcp: send DISCOVER: {e}")))?;
        let deadline = Instant::now() + DHCP_TIMEOUT;
        let mut buf = vec![0u8; 1500];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(msg("dhcp: fetch DNS servers timeout"));
            }
            let (n, _src) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| msg("dhcp: fetch DNS servers timeout"))?
                .map_err(|e| msg(format!("dhcp: read response: {e}")))?;
            match parse_dhcp_offer(&buf[..n], xid, mac) {
                DhcpParse::Offer { servers, search } => {
                    if servers.is_empty() {
                        return Err(msg("dhcp: empty DNS servers response"));
                    }
                    self.log_tagged(
                        common::LogLevel::Info,
                        log_tag,
                        format!(
                            "dhcp: updated DNS servers from {}: [{}], search: [{}]",
                            iface.name,
                            servers
                                .iter()
                                .map(|s| format!("{s}:53"))
                                .collect::<Vec<_>>()
                                .join(","),
                            search.join(",")
                        ),
                    );
                    return Ok(DhcpState {
                        updated_at: Instant::now(),
                        servers,
                        search,
                        error: None,
                    });
                }
                // Not an OFFER for our transaction: keep waiting
                // (dhcp.go fetchServersResponse).
                DhcpParse::Ignore => continue,
                DhcpParse::Invalid(e) => {
                    return Err(msg(format!("dhcp: parse DHCP response: {e}")))
                }
            }
        }
    }

    /// UDP DNS exchange through a detour outbound (dhcp server
    /// transports use the local dialer, detour included).
    pub fn udp_exchange_detour<'a>(
        self: &'a Arc<Self>,
        detour: &'a str,
        addr: SocketAddr,
        query: &'a Message,
        timeout: Duration,
        inbound: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Message, CoreError>> + Send + 'a>>
    {
        Box::pin(self.udp_exchange_detour_inner(detour, addr, query, timeout, inbound))
    }

    pub async fn udp_exchange_detour_inner(
        self: &Arc<Self>,
        detour: &str,
        addr: SocketAddr,
        query: &Message,
        timeout: Duration,
        inbound: &str,
    ) -> Result<Message, CoreError> {
        let leaf = self.ctx().resolve_group_network(detour, "udp")?;
        async {
            let dst = common::UdpAddr::new(addr.ip().to_string(), addr.port());
            let conn = Box::pin(self.ctx().listen_packet_leaf(&leaf, &dst, inbound)).await?;
            conn.send_to(&query.encode(), &dst).await?;
            let deadline = Instant::now() + timeout.saturating_sub(Duration::from_millis(50));
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(msg("dns: udp timeout"));
                }
                let (_src, payload) = tokio::time::timeout(remaining, conn.recv_from())
                    .await
                    .map_err(|_| msg("dns: udp timeout"))??;
                // A1: same identity validation as the direct
                // path (ID + QR + Question), not ID alone;
                // malformed/mismatched datagrams are discarded
                // and the wait continues to the deadline.
                if let Ok(mut resp) = Message::decode(&payload) {
                    if validate_remote_response(query, &resp).is_ok() {
                        mark_tc_if_oversize(query, payload.len(), &mut resp);
                        return Ok(resp);
                    }
                }
            }
        }
        .await
    }
}
