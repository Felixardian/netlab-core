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

impl DnsRouter {
    pub async fn exchange_tailscale(
        self: &Arc<Self>,
        query: &Message,
        endpoint: Option<&str>,
        accept_default_resolvers: bool,
        accept_search_domain: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let tag = endpoint.unwrap_or_default();
        let node = self.ctx().tailscale_node(tag).await?;
        if query.questions.len() != 1 {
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
        if (!magic_suffix.is_empty()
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
                    .exchange_via_resolvers(node, query, resolvers, timeout)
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
                .exchange_via_resolvers(node, query, &status.dns_resolvers, timeout)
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
        let raw = node.dns_exchange(&query.encode(), timeout).await?;
        let response = Message::decode(&raw)?;
        if response.id != query.id {
            return Err(msg("dns tailscale server: response id mismatch"));
        }
        Ok(response)
    }

    /// Query plain UDP resolvers through the endpoint packet
    /// conn, sequentially (transport.ExchangeSequential).
    /// DoH resolver URLs are an explicit error, not a silent
    /// skip, when nothing else can answer.
    async fn exchange_via_resolvers(
        &self,
        node: &Arc<dyn adapter::TailscaleDnsNode>,
        query: &Message,
        resolvers: &[String],
        timeout: Duration,
    ) -> Result<Message, CoreError> {
        let conn = node.listen_packet().await?;
        let wire = query.encode();
        let mut last_error = msg("dns tailscale server: no usable resolvers");
        for resolver in resolvers {
            let Some((host, port)) = parse_resolver(resolver) else {
                last_error = msg(format!(
                    "dns tailscale server: DoH resolver {resolver} is unimplemented (only plain UDP resolvers are queried through the endpoint)"
                ));
                continue;
            };
            let dst = common::UdpAddr::new(host, port);
            let attempt = async {
                conn.send_to(&wire, &dst).await?;
                loop {
                    let (src, payload) = conn.recv_from().await?;
                    let Ok(mut response) = Message::decode(&payload) else {
                        continue;
                    };
                    if dns_udp_response_matches(query, &response, &src, &dst) {
                        mark_tc_if_oversize(query, payload.len(), &mut response);
                        return Ok::<Message, CoreError>(response);
                    }
                }
            };
            match tokio::time::timeout(timeout, attempt).await {
                Ok(Ok(response)) => return Ok(response),
                Ok(Err(error)) => last_error = error,
                Err(_) => {
                    last_error = msg(format!("dns tailscale server: resolver {resolver} timeout"))
                }
            }
        }
        Err(last_error)
    }
}

fn parse_resolver(resolver: &str) -> Option<(String, u16)> {
    if resolver.contains("://") {
        return None;
    }
    if let Ok(addr) = resolver.parse::<SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    if let Ok(ip) = resolver.parse::<IpAddr>() {
        return Some((ip.to_string(), 53));
    }
    None
}
