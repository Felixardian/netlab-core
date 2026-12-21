// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) async fn exchange_local_platform(
        &self,
        query: &Message,
        transport: &common::LocalDnsTransport,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        if transport.raw {
            let exchange = transport.exchange.clone().ok_or_else(|| {
                msg("dns local server: LocalDNSTransport raw=true but no exchange callback")
            })?;
            let wire = query.encode();
            let result = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || {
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
            tokio::task::spawn_blocking(move || {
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

    pub(crate) async fn exchange_local(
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
        // family is an empty NOERROR (FixedResponse).
        if question.qtype == TYPE_A || question.qtype == TYPE_AAAA {
            let addrs = self
                .dns_state
                .hosts_lookup(&default_hosts_path(), &question.name);
            if !addrs.is_empty() {
                return Ok(fixed_ip_response(query, &addrs, 600));
            }
        }
        // Raw resolv.conf exchange (local_shared.go
        // exchangeAsync) when prefer_go selects the Go-style
        // resolver, a detour must carry the query (the
        // system resolver cannot be detoured), or the qtype
        // is not IP (the system resolver synthesizes only
        // A/AAAA). Residual: official Linux also uses this
        // path by default (or systemd-resolved D-Bus when
        // prefer_go is off); the default A/AAAA path below
        // keeps the OS resolver. See module deviations.
        if prefer_go
            || detour.is_some()
            || (question.qtype != TYPE_A && question.qtype != TYPE_AAAA)
        {
            return self.exchange_local_raw(query, detour, ctx).await;
        }
        let mut resp = query.response_to(0);
        // neighbor_domain: try search-domain suffixes for
        // single-label names (approximation of the official
        // neighbor-table resolver, see module deviations).
        let mut candidates = vec![question.name.clone()];
        if !question.name.contains('.') {
            for suffix in neighbor_domain {
                candidates.push(format!("{}.{}", question.name, suffix.trim_matches('.')));
            }
        }
        let mut addrs = Vec::new();
        let mut last_err = None;
        for candidate in &candidates {
            match tokio::time::timeout(
                self.ctx_remaining(ctx),
                tokio::net::lookup_host((candidate.as_str(), 0)),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "local dns lookup timeout")
            })
            .and_then(|result| result)
            {
                Ok(found) => {
                    addrs = found.collect();
                    if !addrs.is_empty() {
                        break;
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if addrs.is_empty() {
            if let Some(e) = last_err {
                return Err(msg(format!("local dns: {e}")));
            }
        }
        for addr in addrs {
            match (question.qtype, addr.ip()) {
                (TYPE_A, IpAddr::V4(ip)) => resp.answers.push(Record::a(&question.name, 600, ip)),
                (TYPE_AAAA, IpAddr::V6(ip)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, ip))
                }
                _ => {}
            }
        }
        Ok(resp)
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
    pub(crate) async fn exchange_local_raw(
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
        let (config, offset) = self.dns_state.resolv_config();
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
                    let udp_result = match detour {
                        Some(detour) => {
                            self.udp_exchange_detour(detour, server, query, timeout, ctx.inbound)
                                .await
                        }
                        None => udp_exchange(server, query, timeout).await,
                    };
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

    pub(crate) async fn local_tcp_exchange(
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
        let mut stream = self.dial_remote(&remote, 53, ctx).await?;
        tcp_exchange(&mut stream, query, self.ctx_remaining(ctx)).await
    }

    /// Hosts transport (dns/transport/hosts hosts.go
    /// Exchange): predefined addresses, then predefined
    /// alias domains (recursive), then hosts files (the
    /// system hosts file when no path is configured); a
    /// miss — including non-IP qtypes — is NXDOMAIN, while
    /// a hit with only the opposite family is empty
    /// NOERROR (FixedResponse family filtering).
    pub(crate) async fn exchange_hosts(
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
    pub(crate) async fn exchange_hosts_alias(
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
