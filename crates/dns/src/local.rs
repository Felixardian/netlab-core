// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// local_neighbor.go extractNeighborHost: the name must
/// end with a neighbor suffix (canonical, leading dot)
/// and the remaining host part is a single label.
pub fn extract_neighbor_host(name: &str, neighbor_domain: &[String]) -> Option<String> {
    let canonical = format!("{}.", canonical_name(name));
    for suffix in neighbor_domain {
        let suffix = format!("{}.", canonical_name(suffix));
        if !canonical.ends_with(&suffix) || canonical.len() <= suffix.len() {
            continue;
        }
        let host = &canonical[..canonical.len() - suffix.len()];
        if !host.contains('.') && !host.is_empty() {
            return Some(host.to_string());
        }
    }
    None
}

/// transport.NewFanOutRequest: a fresh request carrying
/// only id/question, RD set, AD from trust-ad, EDNS0 with
/// the UDP buffer size and DO clear. The caller's ECS/OPT
/// and flags do not leak to the resolv.conf servers.
pub fn fan_out_request(query: &Message, trust_ad: bool) -> Message {
    let mut request = Message::query(query.id, &query.questions[0].name, query.questions[0].qtype);
    request.questions[0].qclass = query.questions[0].qclass;
    request.flags = 0x0100 | if trust_ad { 0x0020 } else { 0 };
    request.edns = Some(Edns {
        // buf.UDPBufferSize (standard build).
        udp_size: 16 * 1024,
        extended_rcode: 0,
        version: 0,
        flags: 0,
        options: Vec::new(),
    });
    request
}

impl DnsRouter {
    pub async fn exchange_local_platform(
        &self,
        query: &Message,
        transport: &common::LocalDnsTransport,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // spawn_blocking callbacks cannot be cancelled by the
        // timeout below (dropping the JoinHandle leaves the
        // host callback running), so cap in-flight local
        // exchanges: a query flood against a hung platform
        // resolver must not exhaust the blocking pool. The
        // permit moves into the blocking closure (batch 2):
        // a caller timeout must not free the slot while the
        // host callback still runs, or the 32 cap counts
        // only un-timed-out callers and a hung resolver
        // accumulates unbounded callbacks.
        let permit = local_platform_try_acquire()
            .ok_or_else(|| msg("local dns: too many in-flight platform exchanges"))?;
        let timeout = self.ctx_remaining(ctx);
        if transport.raw {
            let exchange = transport.exchange.clone().ok_or_else(|| {
                msg("dns local server: LocalDNSTransport raw=true but no exchange callback")
            })?;
            let wire = query.encode();
            let result = tokio::time::timeout(
                timeout,
                spawn_blocking_holding_permit(permit, move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exchange(&wire)))
                        .unwrap_or_else(|_| Err("LocalDNSTransport exchange panicked".to_string()))
                }),
            )
            .await;
            let bytes = match result {
                Ok(Ok(Ok(bytes))) => bytes,
                Ok(Ok(Err(e))) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        ctx.server_log_tag(),
                        format!("local transport exchange failed: {e}"),
                    );
                    return Err(msg(format!("local dns: {e}")));
                }
                Ok(Err(e)) => return Err(msg(format!("local dns: exchange task failed: {e}"))),
                Err(_) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        ctx.server_log_tag(),
                        "local transport exchange timeout",
                    );
                    return Err(msg("local dns: exchange timeout"));
                }
            };
            return Message::decode(&bytes)
                .map_err(|e| msg(format!("local dns: parse response: {e}")));
        }
        let question = &query.questions[0];
        let network = match question.qtype {
            TYPE_A => "ip4",
            TYPE_AAAA => "ip6",
            // libbox dns.go platformTransport non-raw branch.
            _ => {
                return Err(msg(
                    "only IP queries are supported by current version of Android",
                ))
            }
        };
        let lookup = transport.lookup.clone().ok_or_else(|| {
            msg("dns local server: LocalDNSTransport raw=false but no lookup callback")
        })?;
        let domain = question.name.clone();
        let result = tokio::time::timeout(
            timeout,
            spawn_blocking_holding_permit(permit, move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lookup(network, &domain)))
                    .unwrap_or_else(|_| Err("LocalDNSTransport lookup panicked".to_string()))
            }),
        )
        .await;
        let addrs = match result {
            Ok(Ok(Ok(addrs))) => addrs,
            Ok(Ok(Err(e))) => {
                self.log_tagged(
                    common::LogLevel::Warn,
                    ctx.server_log_tag(),
                    format!("local transport lookup failed: {e}"),
                );
                return Err(msg(format!("local dns: {e}")));
            }
            Ok(Err(e)) => return Err(msg(format!("local dns: lookup task failed: {e}"))),
            Err(_) => {
                self.log_tagged(
                    common::LogLevel::Warn,
                    ctx.server_log_tag(),
                    "local transport lookup timeout",
                );
                return Err(msg("local dns: lookup timeout"));
            }
        };
        let mut resp = query.response_to(0);
        for ip in addrs {
            match (question.qtype, ip) {
                (TYPE_A, IpAddr::V4(v4)) => resp.answers.push(Record::a(&question.name, 600, v4)),
                (TYPE_AAAA, IpAddr::V6(v6)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, v6))
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    pub async fn exchange_local(
        self: &Arc<Self>,
        query: &Message,
        neighbor_domain: &[String],
        detour: Option<&str>,
        prefer_go: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // libbox platformTransport.Exchange: host
        // LocalDNSTransport wins over the system resolver; on
        // Android the system resolver would loop into the TUN.
        let transport = self.local_dns_transport.lock().unwrap().clone();
        if let Some(transport) = transport {
            return self.exchange_local_platform(query, &transport, ctx).await;
        }
        if self
            .require_local_dns_transport
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let error = "dns local server: host did not register a LocalDNSTransport callback (libbox PlatformInterface.LocalDNSTransport); refusing system resolver to avoid TUN self-loop";
            self.log_tagged(common::LogLevel::Error, ctx.server_log_tag(), error);
            return Err(msg(error));
        }
        let question = &query.questions[0];
        // PreferredDomainResolver.Lookup (local_preferred.go):
        // the system hosts file answers A/AAAA before any
        // resolver exchange; a hit with only the opposite
        // family is an empty NOERROR (FixedResponse). The
        // neighbor_domain lookup follows (local_neighbor.go
        // extractNeighborHost; the neighbor table itself is
        // approximated by a system lookup of the bare host
        // label, see module deviations).
        if question.qtype == TYPE_A || question.qtype == TYPE_AAAA {
            let addrs = self
                .dns_state
                .hosts_lookup(&default_hosts_path(), &question.name);
            if !addrs.is_empty() {
                return Ok(fixed_ip_response(query, &addrs, 600));
            }
            if let Some(host) = extract_neighbor_host(&question.name, neighbor_domain) {
                if let Ok(Ok(found)) = tokio::time::timeout(
                    self.ctx_remaining(ctx),
                    tokio::net::lookup_host((host.as_str(), 0)),
                )
                .await
                {
                    let addrs: Vec<IpAddr> = found.map(|addr| addr.ip()).collect();
                    if !addrs.is_empty() {
                        return Ok(fixed_ip_response(query, &addrs, 600));
                    }
                }
            }
        }
        // Transport.ExchangeAsync (local.go): on Darwin the
        // system resolver serves everything (including
        // .local) unless prefer_go selects the raw path on
        // macOS; elsewhere .local and the link-local
        // reverse zones go to mDNS, systemd-resolved
        // configs go to the D-Bus scope exchange when
        // prefer_go is off, and everything else is the raw
        // resolv.conf exchange. The detour only rides the
        // raw path (the local dialer); mDNS and the
        // resolved scope dialers ignore it, like official.
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            if !prefer_go || cfg!(target_os = "ios") {
                return self.exchange_local_system(query, ctx).await;
            }
            if mdns_is_local_domain(&question.name) {
                return self.exchange_local_system(query, ctx).await;
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        {
            if mdns_is_local_domain(&question.name) {
                return Box::pin(self.exchange_mdns(query, &[], ctx)).await;
            }
            if !prefer_go {
                let config = self.dns_state.resolv_config();
                if config.systemd_resolved {
                    if let Some(response) = self.exchange_local_resolved(query, ctx).await? {
                        return Ok(response);
                    }
                    // System bus unreachable: official never
                    // creates the resolved resolver and the
                    // stub address is queried raw below.
                }
            }
        }
        self.exchange_local_raw(query, detour, ctx).await
    }

    /// Darwin system resolver (local_darwin.go
    /// systemExchangeAsync approximation): A/AAAA only,
    /// synthesized from the OS resolver at the default
    /// TTL. Non-Darwin builds never reach this.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub async fn exchange_local_system(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return self.exchange_local_raw(query, None, ctx).await;
        }
        let found = tokio::time::timeout(
            self.ctx_remaining(ctx),
            tokio::net::lookup_host((question.name.as_str(), 0)),
        )
        .await
        .map_err(|_| msg("local dns lookup timeout"))?
        .map_err(|error| msg(format!("local dns: {error}")))?;
        let addrs: Vec<IpAddr> = found.map(|addr| addr.ip()).collect();
        Ok(fixed_ip_response(query, &addrs, 600))
    }

    /// Raw local exchange against the resolv.conf servers
    /// (local_shared.go): sequential attempts x servers
    /// (rotate offset applied), per-attempt timeout from
    /// resolv.conf options, use-vc selects TCP, a truncated
    /// UDP answer retries over TCP, first non-error
    /// response wins. The detour, when set, carries both
    /// UDP (packet connection) and TCP (dial_leaf) through
    /// the detour outbound — the local dialer of
    /// dns/transport_dialer.go NewLocalDialer.
    pub async fn exchange_local_raw(
        self: &Arc<Self>,
        query: &Message,
        detour: Option<&str>,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        // transport.ValidateQuestionName.
        if question.name.len() > 254 || canonical_name(&question.name).ends_with(".onion") {
            return Err(msg(format!("dns: invalid domain: {}", question.name)));
        }
        let config = self.dns_state.resolv_config();
        let offset = self.dns_state.resolv_server_offset(&config);
        let request = fan_out_request(query, config.trust_ad);
        let query = &request;
        let mut last_err: Option<CoreError> = None;
        for _attempt in 0..config.attempts {
            for index in 0..config.servers.len() {
                let server = config.servers[(offset + index) % config.servers.len()];
                let timeout = config.timeout.min(self.ctx_remaining(ctx));
                if timeout.is_zero() {
                    return Err(msg("local dns: exchange timeout"));
                }
                let result = if config.use_tcp {
                    self.local_tcp_exchange(server, detour, query, ctx).await
                } else {
                    let remote = RemoteDns {
                        server: server.ip().to_string(),
                        server_port: Some(server.port()),
                        detour: detour.map(str::to_string),
                        domain_resolver: None,
                        tls: None,
                        dialer: common::DialerOptions::default(),
                    };
                    let udp_result = self
                        .pooled_udp_exchange(&remote, server, query, timeout, ctx)
                        .await;
                    match udp_result {
                        // TC bit: retry over TCP
                        // (dns/transport/udp.go truncation).
                        Ok(resp) if resp.flags & 0x0200 != 0 => {
                            self.local_tcp_exchange(server, detour, query, ctx).await
                        }
                        other => other,
                    }
                };
                match result {
                    Ok(resp) => return Ok(resp),
                    Err(error) => last_err = Some(error),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| msg("local dns: no resolv.conf servers")))
    }

    pub async fn local_tcp_exchange(
        self: &Arc<Self>,
        server: SocketAddr,
        detour: Option<&str>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let remote = RemoteDns {
            server: server.ip().to_string(),
            server_port: Some(server.port()),
            detour: detour.map(str::to_string),
            domain_resolver: None,
            tls: None,
            dialer: common::DialerOptions::default(),
        };
        self.pooled_stream_exchange(&remote, 53, false, query, self.ctx_remaining(ctx), ctx)
            .await
    }

    /// Hosts transport (dns/transport/hosts hosts.go
    /// Exchange): predefined addresses, then predefined
    /// alias domains (recursive), then hosts files (the
    /// system hosts file when no path is configured); a
    /// miss — including non-IP qtypes — is NXDOMAIN, while
    /// a hit with only the opposite family is empty
    /// NOERROR (FixedResponse family filtering).
    pub async fn exchange_hosts(
        self: &Arc<Self>,
        query: &Message,
        path: &[String],
        predefined: &[(String, HostsPredefined)],
        ctx: &QueryCtx<'_>,
        alias_chain: &[String],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Ok(query.response_to(3));
        }
        let domain = canonical_name(&question.name);
        // Predefined is a map upstream: the last entry for a
        // name wins.
        if let Some((_, value)) = predefined
            .iter()
            .rev()
            .find(|(name, _)| canonical_name(name) == domain)
        {
            return match value {
                HostsPredefined::Addresses(list) => {
                    let addrs: Vec<IpAddr> =
                        list.iter().filter_map(|text| text.parse().ok()).collect();
                    Ok(fixed_ip_response(query, &addrs, 600))
                }
                HostsPredefined::Domain(target) => {
                    self.exchange_hosts_alias(
                        query,
                        path,
                        predefined,
                        ctx,
                        alias_chain,
                        &domain,
                        target,
                    )
                    .await
                }
            };
        }
        for file in hosts_paths(path) {
            let addrs = self.dns_state.hosts_lookup(&file, &domain);
            if !addrs.is_empty() {
                return Ok(fixed_ip_response(query, &addrs, 600));
            }
        }
        Ok(query.response_to(3))
    }

    /// Predefined alias resolution (hosts.go
    /// exchangePredefinedDomain): loop detection over the
    /// alias chain (SERVFAIL), local recursion when the
    /// target is itself preferred (predefined or in a
    /// hosts file), otherwise a full DNS-router exchange;
    /// the answer keeps the original question name with
    /// the minimum answer TTL.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_hosts_alias(
        self: &Arc<Self>,
        query: &Message,
        path: &[String],
        predefined: &[(String, HostsPredefined)],
        ctx: &QueryCtx<'_>,
        alias_chain: &[String],
        domain: &str,
        target: &str,
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        let target = canonical_name(target);
        if target == domain || alias_chain.iter().any(|seen| seen == &target) {
            return Ok(query.response_to(2));
        }
        let mut chain = alias_chain.to_vec();
        chain.push(domain.to_string());
        chain.push(target.clone());
        let target_query = Message::query(query.id, &target, question.qtype);
        let preferred = predefined
            .iter()
            .any(|(name, _)| canonical_name(name) == target)
            || hosts_paths(path)
                .iter()
                .any(|file| !self.dns_state.hosts_lookup(file, &target).is_empty());
        let response = if preferred {
            Box::pin(self.exchange_hosts(&target_query, path, predefined, ctx, &chain)).await?
        } else {
            let mut owned = OwnedQueryCtx::from_ctx(ctx);
            owned.server = None;
            owned.disable_optimistic_cache = true;
            let follow_ctx = owned.query_ctx();
            Box::pin(self.dns_exchange_ctx_inner(&target_query, &follow_ctx, chain, None)).await?
        };
        if response.rcode() != 0 {
            return Ok(query.response_to(response.rcode()));
        }
        if response.answers.is_empty() {
            let mut resp = query.response_to(0);
            resp.authority = response.authority;
            resp.additional = response.additional;
            return Ok(resp);
        }
        let ttl = response
            .answers
            .iter()
            .map(|record| record.ttl)
            .min()
            .unwrap_or(600);
        let addrs: Vec<IpAddr> = response
            .answers
            .iter()
            .filter_map(|record| record.ip())
            .collect();
        Ok(fixed_ip_response(query, &addrs, ttl))
    }
}
