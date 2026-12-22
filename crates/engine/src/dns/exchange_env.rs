// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub fn dns_timeout(&self) -> Duration {
        // dns/client.go: timeout 0/unset becomes DNSTimeout
        // (10s, constant/timeout.go); a negative timeout stays
        // negative, so context.WithTimeout expires at once —
        // represented here as ZERO (distinct from the 0->10s
        // default above).
        match self
            .options
            .dns
            .timeout
            .as_deref()
            .and_then(parse_signed_timeout)
        {
            Some((true, _)) => Duration::ZERO,
            Some((false, magnitude)) if !magnitude.is_zero() => magnitude,
            _ => Duration::from_secs(10),
        }
    }

    /// Remaining budget of an exchange: the shared deadline
    /// when set, else the action/dns timeout.
    pub(crate) fn ctx_remaining(&self, ctx: &QueryCtx<'_>) -> Duration {
        match ctx.deadline {
            Some(deadline) => deadline.saturating_duration_since(tokio::time::Instant::now()),
            None => ctx.timeout.unwrap_or_else(|| self.dns_timeout()),
        }
    }

    /// dns/router.go optimistic timeout: 0/unset becomes 3
    /// days; negative disables the stale window (client.go
    /// only serves stale while the timeout is > 0). None when
    /// optimistic is off entirely.
    pub(crate) fn optimistic_window(&self) -> Option<Duration> {
        if !self.options.dns.optimistic {
            return None;
        }
        Some(
            match self
                .options
                .dns
                .optimistic_timeout
                .as_deref()
                .and_then(parse_signed_timeout)
            {
                Some((true, _)) => Duration::ZERO,
                Some((false, magnitude)) if !magnitude.is_zero() => magnitude,
                _ => Duration::from_secs(3 * 24 * 3600),
            },
        )
    }

    /// Effective client subnet for the cache key
    /// (dns/client.go newCacheKey): remove_client_subnet
    /// clears it, the action subnet wins over the global one,
    /// and the ECS already on the query is the fallback.
    pub(crate) fn effective_client_subnet(
        &self,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Option<String> {
        if ctx.remove_client_subnet {
            return None;
        }
        match ctx
            .client_subnet
            .as_deref()
            .or(self.options.dns.client_subnet.as_deref())
        {
            Some(subnet) => normalize_client_subnet(subnet),
            None => client_subnet_from_message(query),
        }
    }

    /// route/network_environment.go NetworkEnvironment:
    /// FNV-1a over "gateway ...", "ssid ..." and
    /// "gateway_mac ..." option strings (SSID from the host
    /// environment, gateways/MACs from /proc on Linux).
    /// Cached for a second like the official debounce.
    pub(crate) fn network_environment(&self) -> u64 {
        {
            let cache = self.dns.dns_state.network_env.lock().unwrap();
            if let Some((at, value)) = *cache {
                if at.elapsed() < Duration::from_secs(1) {
                    return value;
                }
            }
        }
        let gateways = system_gateways();
        let (ssid, bssid) = {
            let env = self.route.host_environment.lock().unwrap();
            (env.wifi_ssid.clone(), env.wifi_bssid.clone())
        };
        let mut options: Vec<String> = Vec::new();
        if !gateways.is_empty() {
            options.push(format!(
                "gateway {}",
                gateways
                    .iter()
                    .map(|gateway| gateway.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if let Some(ssid) = ssid.filter(|ssid| !ssid.is_empty()) {
            options.push(format!("ssid {ssid}"));
        } else if let Some(bssid) = bssid.filter(|bssid| !bssid.is_empty()) {
            options.push(format!("gateway_mac {bssid}"));
        } else {
            let macs = gateway_macs(&gateways);
            if !macs.is_empty() {
                options.push(format!("gateway_mac {}", macs.join(",")));
            }
        }
        let value = if options.is_empty() {
            0
        } else {
            environment_hash(&options, 0)
        };
        *self.dns.dns_state.network_env.lock().unwrap() = Some((Instant::now(), value));
        value
    }

    /// resolv.conf signature entries (systemconfig
    /// Config.Signature): server addresses then search
    /// domains, nothing else.
    pub(crate) fn resolv_signature(&self) -> Vec<String> {
        self.dns.dns_state.resolv_config().signature()
    }

    /// local.go Environment: the resolved scope signature
    /// when systemd-resolved serves the local transport
    /// (prefer_go off and the scope set is loaded),
    /// otherwise the resolv.conf signature. Official reads
    /// the set loaded at Start; the lazy load here means
    /// the signature flips once after the first resolved
    /// exchange, which only partitions the cache.
    pub(crate) fn local_environment(&self, prefer_go: bool) -> Vec<String> {
        if !prefer_go {
            let config = self.dns.dns_state.resolv_config();
            if config.systemd_resolved {
                if let Some(set) = &self
                    .dns
                    .dns_state
                    .resolved_client
                    .lock()
                    .unwrap()
                    .server_set
                {
                    return set.signature.clone();
                }
            }
        }
        self.resolv_signature()
    }

    /// Transport environment for the cache key
    /// (adapter.DNSTransportWithEnvironment: local, dhcp,
    /// mdns and resolved report one; other transports have
    /// no environment and hash to 0). The network
    /// environment term mixes into every reported one
    /// (dns/client.go environmentHash).
    pub(crate) fn transport_environment(&self, kind: &DnsServerKind) -> u64 {
        let entries: Vec<String> = match kind {
            // local.go Environment: resolv.conf signature on
            // Linux (system-resolver interface form is Darwin).
            DnsServerKind::Local { prefer_go, .. } => self.local_environment(*prefer_go),
            DnsServerKind::Dhcp { interface, .. } => {
                let key = interface.as_deref().unwrap_or_default();
                match self.dns.dns_state.dhcp.lock().unwrap().get(key) {
                    Some(state) if state.error.is_none() => state
                        .servers
                        .iter()
                        .map(|server| server.to_string())
                        .chain(state.search.iter().cloned())
                        .collect(),
                    _ => Vec::new(),
                }
            }
            // mdns.go Environment: resolv.conf signature.
            DnsServerKind::Mdns { .. } => self.resolv_signature(),
            DnsServerKind::Resolved { .. } => self.resolved_environment(),
            _ => return 0,
        };
        environment_hash(&entries, self.network_environment())
    }

    /// resolved transport Environment (service/resolved/
    /// transport.go): per-link entries sorted by ifindex.
    pub(crate) fn resolved_environment(&self) -> Vec<String> {
        let links = self.dns.resolved_links.links.lock().unwrap();
        let mut indexes: Vec<i32> = links.keys().copied().collect();
        indexes.sort_unstable();
        let mut entries = Vec::new();
        for index in indexes {
            let link = &links[&index];
            let mut entry = format!("link:{index}");
            if link.dns_over_tls {
                entry.push_str(":tls");
            }
            entries.push(entry);
            for (_, address) in &link.dns {
                if let Ok(ip) = <[u8; 16]>::try_from(address.as_slice())
                    .map(Ipv6Addr::from)
                    .map(IpAddr::V6)
                    .or_else(|_| {
                        <[u8; 4]>::try_from(address.as_slice())
                            .map(Ipv4Addr::from)
                            .map(IpAddr::V4)
                    })
                {
                    entries.push(ip.to_string());
                }
            }
            for (_, address, port, name) in &link.dns_ex {
                entries.push(format!("{address:?}:{port}:{name}"));
            }
            for (domain, routing_only) in &link.domains {
                entries.push(if *routing_only {
                    format!("~{domain}")
                } else {
                    domain.clone()
                });
            }
        }
        entries
    }

    /// Resolved DNS transport (service/resolved/transport.go
    /// ExchangeAsync): pick the link whose routing/search
    /// domain longest-matches the question ("." routing-only
    /// only with accept_default_resolvers), else the latest
    /// default-route link with servers when
    /// accept_default_resolvers; no link or no servers is
    /// NXDOMAIN. Servers are tried sequentially, two
    /// attempts, 5s each (UDP, or DoT when the link set
    /// DNSOverTLS). Servers dial with the link interface as
    /// bind_interface (transport.go updateTransports
    /// BindInterface: link.iif.Name, S3).
    pub(crate) async fn exchange_resolved(
        self: &Arc<Self>,
        query: &Message,
        service: &str,
        accept_default_resolvers: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        if !self
            .options
            .services
            .iter()
            .any(|s| s.tag == service && s.service_type == "resolved")
        {
            if accept_default_resolvers {
                return self.exchange_local(query, &[], None, false, ctx).await;
            }
            return Err(msg(format!(
                "dns resolved server: service {service} not found"
            )));
        }
        let question = query
            .questions
            .first()
            .map(|q| q.name.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();
        let selected: Option<ResolvedLinkState> = {
            let links = self.dns.resolved_links.links.lock().unwrap();
            let mut best: Option<(usize, &ResolvedLinkState)> = None;
            for link in links.values() {
                for (domain, routing_only) in &link.domains {
                    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                    if domain.is_empty() || domain == "." {
                        if *routing_only && !accept_default_resolvers {
                            continue;
                        }
                        if best.is_none() {
                            best = Some((0, link));
                        }
                        continue;
                    }
                    if question == domain
                        || question
                            .strip_suffix(&domain)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                    {
                        let labels = domain.matches('.').count() + 1;
                        if best.is_none_or(|(best_labels, _)| labels > best_labels) {
                            best = Some((labels, link));
                        }
                    }
                }
            }
            match best {
                Some((_, link)) => Some(link.clone()),
                None if accept_default_resolvers => {
                    let sequence = self
                        .dns
                        .resolved_links
                        .default_route_sequence
                        .lock()
                        .unwrap()
                        .clone();
                    sequence.iter().rev().find_map(|index| {
                        links
                            .get(index)
                            .filter(|link| !link.dns.is_empty() || !link.dns_ex.is_empty())
                            .cloned()
                    })
                }
                None => None,
            }
        };
        let Some(link) = selected else {
            return Ok(query.response_to(3));
        };
        // Server list: plain addresses then Ex addresses,
        // (ip, port, tls server name).
        let mut servers: Vec<(IpAddr, u16, String)> = Vec::new();
        let decode_ip = |bytes: &[u8]| -> Option<IpAddr> {
            match bytes.len() {
                4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
                16 => Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes).ok()?,
                ))),
                _ => None,
            }
        };
        for (_, address) in &link.dns {
            if let Some(ip) = decode_ip(address) {
                servers.push((ip, if link.dns_over_tls { 853 } else { 53 }, ip.to_string()));
            }
        }
        for (_, address, port, name) in &link.dns_ex {
            if let Some(ip) = decode_ip(address) {
                let port = if *port == 0 {
                    if link.dns_over_tls {
                        853
                    } else {
                        53
                    }
                } else {
                    *port
                };
                servers.push((
                    ip,
                    port,
                    if name.is_empty() {
                        ip.to_string()
                    } else {
                        name.clone()
                    },
                ));
            }
        }
        if servers.is_empty() {
            return Ok(query.response_to(3));
        }
        let dialer = common::DialerOptions {
            bind_interface: (!link.interface_name.is_empty()).then(|| link.interface_name.clone()),
            ..Default::default()
        };
        let mut last_error: Option<CoreError> = None;
        for _attempt in 0..2 {
            for (ip, port, server_name) in &servers {
                let timeout = self.ctx_remaining(ctx).min(Duration::from_secs(5));
                if timeout.is_zero() {
                    break;
                }
                let result = if link.dns_over_tls {
                    let remote = option::RemoteDns {
                        server: ip.to_string(),
                        server_port: Some(*port),
                        detour: None,
                        domain_resolver: None,
                        tls: Some(option::TlsOptions {
                            enabled: true,
                            server_name: Some(server_name.clone()),
                            ..Default::default()
                        }),
                        dialer: dialer.clone(),
                    };
                    match self.dial_remote(&remote, 853, ctx).await {
                        Ok(stream) => {
                            match tokio::time::timeout(
                                timeout.saturating_sub(Duration::from_millis(50)),
                                self.dns_tls_connect(stream, &remote, &[]),
                            )
                            .await
                            {
                                Ok(Ok((mut tls, _alpn))) => {
                                    tcp_exchange(&mut tls, query, timeout).await
                                }
                                Ok(Err(e)) => Err(e),
                                Err(_) => Err(msg("dns: tls handshake timeout")),
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    net::with_dialer_options(
                        dialer.clone(),
                        udp_exchange(SocketAddr::new(*ip, *port), query, timeout),
                    )
                    .await
                };
                match result {
                    Ok(response) => return Ok(response),
                    Err(e) => last_error = Some(e),
                }
            }
        }
        Err(last_error.unwrap_or_else(|| msg("dns resolved: no servers")))
    }
}
