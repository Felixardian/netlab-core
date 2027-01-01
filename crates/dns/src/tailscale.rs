// Tailscale DNS transport (official:
// protocol/tailscale/dns_transport.go).
//
// Semantics mirrored from upstream: a missing endpoint tag
// and a non-tailscale endpoint are explicit errors;
// accept_search_domain expands single-label names through
// the tailnet search domains sequentially until a
// non-NXDOMAIN answer, restoring the original question;
// split-DNS routes and (only with accept_default_resolvers)
// the tailnet default resolvers are queried through the
// endpoint; tailnet names go to MagicDNS. The sidecar
// exposes the netmap DNS config through endpoint status, so
// selection happens here instead of inside a Go resolver:
// a name with no route and no accepted default resolvers is
// an explicit error. With opt-in and no tailnet upstream the configured
// kernel resolver handles public names. Never forward a MagicDNS miss.

use super::*;
mod secure;
#[cfg(test)]
mod tests;

impl DnsRouter {
    pub async fn exchange_tailscale(
        self: &Arc<Self>,
        query: &Message,
        endpoint: Option<&str>,
        accept_default_resolvers: bool,
        accept_search_domain: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timed = ctx.with_deadline(tokio::time::Instant::now() + self.ctx_remaining(ctx));
        let ctx = &timed;
        let tag = endpoint.unwrap_or_default();
        let node = self.ctx().tailscale_node(tag).await?;
        if query.questions.len() != 1 || query.flags & 0xf800 != 0 || query.questions[0].qclass != 1
        {
            return Err(msg("dns tailscale server: expected one question"));
        }
        // Fresh status: the netmap DNS config may land after
        // endpoint start (authentication), and the cached copy
        // only refreshes periodically.
        let status = node.status().await.unwrap_or_else(|_| node.cached_status());
        let question = &query.questions[0];
        let name = question.name.trim_end_matches('.').to_string();
        if accept_search_domain && !name.contains('.') && !status.search_domains.is_empty() {
            // exchangeWithSearchDomains: sequential expansion,
            // first non-NXDOMAIN wins; 136: all-NXDOMAIN/error
            // falls back to the original name below.
            let mut last_error = msg(format!(
                "dns tailscale server: no search domains for {name}"
            ));
            for domain in &status.search_domains {
                let expanded = format!("{name}.{}", domain.trim_end_matches('.'));
                let mut rewritten = query.clone();
                rewritten.questions[0].name = expanded.clone();
                match self
                    .exchange_tailscale_once(&node, &status, &rewritten, false, ctx)
                    .await
                {
                    Ok(mut response) => {
                        if response.rcode() == 3 {
                            last_error = msg(format!("dns tailscale server: NXDOMAIN {expanded}"));
                            continue;
                        }
                        // restoreOriginalQuestion.
                        response.questions = query.questions.clone();
                        for record in &mut response.answers {
                            if record.name.eq_ignore_ascii_case(&expanded) {
                                record.name = question.name.clone();
                            }
                        }
                        return Ok(response);
                    }
                    Err(error) => last_error = error,
                }
            }
            let _ = last_error;
        }
        self.exchange_tailscale_once(&node, &status, query, accept_default_resolvers, ctx)
            .await
    }

    async fn exchange_tailscale_once(
        self: &Arc<Self>,
        node: &Arc<dyn adapter::TailscaleDnsNode>,
        status: &adapter::TailscaleDnsStatus,
        query: &Message,
        accept_default_resolvers: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let name = query.questions[0]
            .name
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let timeout = self.ctx_remaining(ctx);
        // Tailnet names are answered by MagicDNS itself.
        let magic_suffix = status
            .magic_dns_suffix
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if status.dns_hosts.contains(&name)
            || tailnet_reverse(&name)
            || (!magic_suffix.is_empty()
                && (name == magic_suffix || name.ends_with(&format!(".{magic_suffix}"))))
            || (!status.dns_name.is_empty()
                && name.eq_ignore_ascii_case(status.dns_name.trim_end_matches('.')))
        {
            return self.exchange_magicdns(node, query, timeout).await;
        }
        // Split-DNS routes, longest suffix first (status
        // parsing sorts them).
        for (suffix, resolvers) in &status.dns_routes {
            let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
            if suffix.is_empty() || name == suffix || name.ends_with(&format!(".{suffix}")) {
                if resolvers.is_empty() {
                    // Empty route = handled by MagicDNS
                    // (tailcfg.DNSConfig.Routes).
                    return self.exchange_magicdns(node, query, timeout).await;
                }
                return self
                    .exchange_via_resolvers(node, query, status, Some(&suffix), resolvers, ctx)
                    .await;
            }
        }
        if accept_default_resolvers {
            if status.dns_resolvers.is_empty() {
                // Never retry search candidates, private MagicDNS names, or a
                // failed explicit split resolver through a public transport.
                if !name.contains('.') {
                    return Err(msg("tailscale DNS: no upstream for single-label name"));
                }
                let tag = self.tailscale_fallback()?;
                return Box::pin(self.exchange_via(query, &tag, ctx)).await;
            }
            return self
                .exchange_via_resolvers(node, query, status, None, &status.dns_resolvers, ctx)
                .await;
        }
        Err(msg(format!(
            "dns tailscale server: no resolver route for {name} (set accept_default_resolvers to use the tailnet default resolvers)"
        )))
    }

    fn tailscale_fallback(&self) -> Result<String, CoreError> {
        let configured = self
            .ctx()
            .default_domain_resolver()
            .and_then(|resolver| resolver.server_tag().map(str::to_owned))
            .or_else(|| self.default_dns_server(true))
            .ok_or_else(|| msg("tailscale DNS: no kernel resolver configured"))?;
        let Some(server) = self
            .options
            .dns
            .servers
            .iter()
            .find(|s| s.tag == configured)
        else {
            return Err(msg("tailscale DNS: missing kernel resolver"));
        };
        if matches!(&server.kind,DnsServerKind::Endpoint { type_name, .. } if type_name=="tailscale")
            || matches!(&server.kind, DnsServerKind::FakeIp { .. })
        {
            return Err(msg("tailscale DNS: recursive or synthetic kernel resolver"));
        }
        Ok(configured)
    }

    async fn exchange_magicdns(
        &self,
        node: &Arc<dyn adapter::TailscaleDnsNode>,
        query: &Message,
        timeout: Duration,
    ) -> Result<Message, CoreError> {
        let raw = node.dns_exchange(&query.try_encode()?, timeout).await?;
        let response = Message::decode(&raw)?;
        validate_remote_response(query, &response)?;
        Ok(response)
    }

    /// Share one deadline across address resolution, dialing and all replies.
    /// After selecting an encrypted resolver never retry the question in clear.
    async fn exchange_via_resolvers(
        self: &Arc<Self>,
        node: &Arc<dyn adapter::TailscaleDnsNode>,
        query: &Message,
        status: &adapter::TailscaleDnsStatus,
        route: Option<&str>,
        resolvers: &[String],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let end = tokio::time::Instant::now() + self.ctx_remaining(ctx);
        let mut encrypted = false;
        let mut last = msg("tailscale DNS: no usable resolver");
        for (index, resolver) in resolvers.iter().enumerate() {
            let remaining = end.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let budget = remaining / (resolvers.len() - index) as u32;
            let leg = ctx.with_deadline(tokio::time::Instant::now() + budget);
            let attempt = async {
                if let Some((host, port)) = parse_resolver(resolver) {
                    if encrypted {
                        return Err(msg("tailscale DNS: refusing plaintext retry"));
                    }
                    let dst = common::UdpAddr::new(host, port);
                    let conn = node.listen_packet().await?;
                    conn.send_to(&query.try_encode()?, &dst).await?;
                    loop {
                        let (src, payload) = conn.recv_from().await?;
                        let Ok(mut response) = Message::decode(&payload) else {
                            continue;
                        };
                        if dns_udp_response_matches(query, &response, &src, &dst) {
                            mark_tc_if_oversize(query, payload.len(), &mut response);
                            return Ok(response);
                        }
                    }
                }
                encrypted = true;
                let hints = status
                    .dns_bootstrap
                    .get(&(route.map(str::to_owned), index))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let upstream = secure::Upstream::parse(resolver)?;
                upstream.exchange(self, node, query, hints, &leg).await
            };
            match tokio::time::timeout(budget, attempt).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(e)) => last = e,
                Err(_) => last = msg("tailscale DNS: upstream timeout"),
            }
        }
        Err(last)
    }
}

// Keep misses for both Tailscale address spaces local even on stale maps.
fn tailnet_reverse(name: &str) -> bool {
    if name.ends_with(".0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa") {
        return true;
    }
    name.strip_suffix(".100.in-addr.arpa")
        .and_then(|s| s.rsplit('.').next())
        .and_then(|s| s.parse::<u8>().ok())
        .is_some_and(|octet| (64..128).contains(&octet))
}

fn parse_resolver(resolver: &str) -> Option<(String, u16)> {
    if resolver.contains("://") {
        return None;
    }
    if let Ok(addr) = resolver.parse::<SocketAddr>() {
        return (addr.port() != 0).then(|| (addr.ip().to_string(), addr.port()));
    }
    if let Ok(ip) = resolver.parse::<IpAddr>() {
        return Some((ip.to_string(), 53));
    }
    None
}
