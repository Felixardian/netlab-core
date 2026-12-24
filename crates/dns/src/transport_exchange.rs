// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsRouter {
    pub async fn transport_exchange(
        self: &Arc<Self>,
        query: &Message,
        kind: &DnsServerKind,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        match kind {
            DnsServerKind::Udp(remote) => {
                let addr = self.remote_addr(remote, 53, ctx).await?;
                // Detour rides the detour outbound's packet
                // connection (previously ignored: the query went
                // direct regardless of the configured detour).
                let resp = match &remote.detour {
                    Some(detour) => self
                        .udp_exchange_detour(detour, addr, query, timeout, ctx.inbound)
                        .await
                        .map_err(|e| {
                            msg(format!(
                                "detour {detour} -> {}:{}: {e}",
                                remote.server,
                                remote.server_port.filter(|port| *port != 0).unwrap_or(53)
                            ))
                        })?,
                    None => {
                        net::with_dialer_options(
                            remote.dialer.clone(),
                            udp_exchange(addr, query, timeout),
                        )
                        .await?
                    }
                };
                if resp.flags & 0x0200 != 0 {
                    // TC bit: retry over TCP (dns/transport/udp.go
                    // truncation handling).
                    let mut stream = self.dial_remote(remote, 53, ctx).await?;
                    return tcp_exchange(&mut stream, query, timeout).await;
                }
                Ok(resp)
            }
            DnsServerKind::Tcp(remote) => {
                let mut stream = self.dial_remote(remote, 53, ctx).await?;
                tcp_exchange(&mut stream, query, timeout).await
            }
            DnsServerKind::Tls(remote) => {
                let stream = self.dial_remote(remote, 853, ctx).await?;
                // dns/transport/tls.go: no default ALPN; a
                // user-configured tls.alpn is sent as-is (D5).
                let (mut tls, _alpn) = tokio::time::timeout(
                    self.ctx_remaining(ctx)
                        .saturating_sub(Duration::from_millis(50)),
                    self.dns_tls_connect(stream, remote, &[]),
                )
                .await
                .map_err(|_| msg("dns: tls handshake timeout"))??;
                tcp_exchange(&mut tls, query, timeout).await
            }
            DnsServerKind::Https {
                remote,
                path,
                method,
                headers,
            } => {
                self.https_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Quic(remote) => self.quic_exchange(query, remote, ctx).await,
            DnsServerKind::H3 {
                remote,
                path,
                method,
                headers,
            } => {
                self.h3_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Local {
                detour,
                prefer_go,
                neighbor_domain,
            } => {
                self.exchange_local(query, neighbor_domain, detour.as_deref(), *prefer_go, ctx)
                    .await
            }
            DnsServerKind::Dhcp {
                interface, detour, ..
            } => {
                // Boxed: dhcp detour re-enters the packet dial
                // graph, which can resolve back through DNS;
                // erasing the future type breaks the opaque
                // Send-inference cycle.
                Box::pin(self.exchange_dhcp(query, interface.as_deref(), detour.as_deref(), ctx))
                    .await
            }
            DnsServerKind::Mdns { interface, .. } => {
                // Official mdns ignores the local dialer
                // entirely (dns/transport/mdns NewTransport
                // never builds one): detour/prefer_go/
                // neighbor_domain are accepted and unused,
                // multicast goes direct per interface.
                Box::pin(self.exchange_mdns(query, interface, ctx)).await
            }
            DnsServerKind::Endpoint {
                type_name,
                endpoint,
                accept_default_resolvers,
                accept_search_domain,
            } => {
                if type_name == "tailscale" {
                    // protocol/tailscale/dns_transport.go via
                    // the tsnet sidecar endpoint.
                    Box::pin(self.exchange_tailscale(
                        query,
                        endpoint.as_deref(),
                        *accept_default_resolvers,
                        *accept_search_domain,
                        ctx,
                    ))
                    .await
                } else {
                    // protocol/{ikev2,openconnect,openvpn,
                    // sstp}/dns_transport.go: pushed resolvers
                    // through the endpoint.
                    Box::pin(self.exchange_endpoint_dns(
                        query,
                        type_name,
                        endpoint.as_deref(),
                        *accept_default_resolvers,
                        *accept_search_domain,
                        ctx,
                    ))
                    .await
                }
            }
            DnsServerKind::Resolved {
                service,
                accept_default_resolvers,
            } => {
                self.exchange_resolved(query, service, *accept_default_resolvers, ctx)
                    .await
            }
            DnsServerKind::Hosts { path, predefined } => {
                self.exchange_hosts(query, path, predefined, ctx, &[]).await
            }
            DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } => self.exchange_fakeip(query, inet4_range.as_deref(), inet6_range.as_deref()),
            DnsServerKind::Group { servers } => {
                // dns/transport/group.go ExchangeAsync: all
                // members race concurrently, the first success
                // wins and the rest are cancelled (dropped);
                // when every member fails the first error by
                // completion order is returned. A group/fakeip
                // member (rejected at validation) fails
                // immediately instead of recursing.
                if servers.is_empty() {
                    return Err(msg("missing servers"));
                }
                let mut members: Vec<(String, PendingExchange)> = Vec::new();
                for member in servers {
                    let kind = self
                        .options
                        .dns
                        .servers
                        .iter()
                        .find(|server| &server.tag == member)
                        .map(|server| &server.kind);
                    let exchange = match kind {
                        None => PendingExchange::failed(format!("DNS server not found: {member}")),
                        Some(DnsServerKind::Group { .. }) => PendingExchange::failed(format!(
                            "group cannot contain another group: {member}"
                        )),
                        Some(DnsServerKind::FakeIp { .. }) => PendingExchange::failed(format!(
                            "group cannot contain fakeip server: {member}"
                        )),
                        Some(_) => PendingExchange::launched(self.launch_member_exchange(
                            query,
                            member.clone(),
                            OwnedQueryCtx::from_ctx(ctx),
                        )),
                    };
                    members.push((member.clone(), exchange));
                }
                // First success / first error are by completion
                // order (wake timestamp + sequence), not config
                // order: several members can finish between two
                // scans, and scan order must not rewrite which
                // one finished first.
                let mut first_err: Option<(CompletionKey, String)> = None;
                let mut logged_failures: Vec<usize> = Vec::new();
                loop {
                    poll_exchanges_once(members.iter_mut().map(|(_, exchange)| exchange)).await;
                    let mut pending = false;
                    let mut best_success: Option<(CompletionKey, &String, &Message)> = None;
                    for (index, (tag, exchange)) in members.iter().enumerate() {
                        match &exchange.result {
                            Some(Ok(resp)) => {
                                let key = exchange.completion_key();
                                if best_success
                                    .as_ref()
                                    .is_none_or(|(best_key, _, _)| key < *best_key)
                                {
                                    best_success = Some((key, tag, resp));
                                }
                            }
                            Some(Err(error)) => {
                                // Member failures are otherwise
                                // invisible: only the first error
                                // surfaces, and a member failing
                                // after its dial (TLS/DoH/pool)
                                // logs nothing itself, which made
                                // a working-detour member look
                                // like it never ran.
                                if !logged_failures.contains(&index) {
                                    logged_failures.push(index);
                                    self.log_tagged(
                                        common::LogLevel::Debug,
                                        ctx.server_log_tag(),
                                        format!("group member {tag} failed: {error}"),
                                    );
                                }
                                let key = exchange.completion_key();
                                if first_err
                                    .as_ref()
                                    .is_none_or(|(best_key, _)| key < *best_key)
                                {
                                    first_err = Some((key, error.clone()));
                                }
                            }
                            None => pending = true,
                        }
                    }
                    if let Some((_, tag, resp)) = best_success {
                        if let Some(slot) = &ctx.used_server {
                            *slot.lock().unwrap() = Some(tag.clone());
                        }
                        return Ok(resp.clone());
                    }
                    if !pending {
                        break;
                    }
                    wait_any_exchange(members.iter_mut().map(|(_, exchange)| exchange)).await;
                }
                Err(msg(first_err
                    .map(|(_, error)| error)
                    .unwrap_or_else(|| "all DNS servers failed".to_string())))
            }
        }
    }

    /// Resolve a remote DNS server address. Domain servers need a
    /// domain_resolver (official: DialerOptions.domain_resolver) or detour.
    pub async fn remote_addr(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<SocketAddr, CoreError> {
        let port = remote
            .server_port
            .filter(|port| *port != 0)
            .unwrap_or(default_port);
        if let Ok(ip) = remote.server.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let resolver = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.server_tag())
            .or(ctx.server);
        let strategy = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.strategy.as_deref());
        let ips = self
            .resolve_domain(&remote.server, resolver, strategy, ctx.inbound, true)
            .await?;
        ips.first()
            .map(|ip| SocketAddr::new(*ip, port))
            .ok_or_else(|| {
                msg(format!(
                    "dns server domain {} did not resolve",
                    remote.server
                ))
            })
    }

    /// Dial a remote DNS server. A detour dials per exchange
    /// with only the dialer/DNS timeouts, like official
    /// (dns/transport/*.go, common/dialer): no circuit
    /// breaker, a dead detour is re-dialed by the next query.
    pub async fn dial_remote(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<common::BoxStream, CoreError> {
        let port = remote
            .server_port
            .filter(|port| *port != 0)
            .unwrap_or(default_port);
        let target = Target {
            host: remote.server.clone(),
            port,
            network: "tcp".into(),
            inbound: ctx.inbound.to_string(),
            meta: Default::default(),
        };
        if let Some(detour) = &remote.detour {
            let leaf = self.ctx().resolve_group(detour)?;
            // Inner timeout fires before the exchange deadline
            // so the dial failure surfaces with its cause
            // instead of the outer timeout dropping this
            // future first.
            let result = tokio::time::timeout(
                self.ctx_remaining(ctx)
                    .saturating_sub(Duration::from_millis(50)),
                Box::pin(self.ctx().dial_leaf(&leaf, &target)),
            )
            .await
            .map_err(|_| msg("dns connect timeout".to_string()))
            .and_then(|result| result.map_err(|e| msg(e.to_string())));
            return match result {
                Ok(stream) => Ok(stream),
                Err(error) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        ctx.server_log_tag(),
                        format!(
                            "detour dial failed network=tcp class={}",
                            error_class(&error.to_string())
                        ),
                    );
                    Err(msg(format!(
                        "detour {leaf} -> {}:{port}: {error}",
                        remote.server
                    )))
                }
            };
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let stream = tokio::time::timeout(
            self.ctx_remaining(ctx),
            net::with_dialer_options(remote.dialer.clone(), net::connect_tcp(addr)),
        )
        .await
        .map_err(|_| msg(format!("dns: connect {}:{port} timeout", remote.server)))?
        .map_err(|e| msg(format!("{}:{port}: {e}", remote.server)))?;
        Ok(Box::pin(stream))
    }
}
