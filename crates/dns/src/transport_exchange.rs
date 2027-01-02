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
        match kind {
            DnsServerKind::Udp(remote) => {
                let addr = self.remote_packet_destination(remote, 53, ctx).await?;
                // Shared multiplexing socket / detour packet
                // connection (conn_pool.rs): concurrent queries
                // ride one connection with remapped IDs instead
                // of a fresh socket (or detour session) each.
                let resp = self
                    .pooled_udp_exchange(remote, addr, query, self.ctx_remaining(ctx), ctx)
                    .await?;
                if resp.flags & 0x0200 != 0 {
                    // TC bit: retry over TCP (dns/transport/udp.go
                    // truncation handling), pooled likewise.
                    return self
                        .pooled_stream_exchange(
                            remote,
                            53,
                            false,
                            query,
                            self.ctx_remaining(ctx),
                            ctx,
                        )
                        .await;
                }
                Ok(resp)
            }
            DnsServerKind::Tcp(remote) => {
                self.pooled_stream_exchange(remote, 53, false, query, self.ctx_remaining(ctx), ctx)
                    .await
            }
            DnsServerKind::Tls(remote) => {
                self.pooled_stream_exchange(remote, 853, true, query, self.ctx_remaining(ctx), ctx)
                    .await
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
                    // the Rust Tailscale endpoint.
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
            } => {
                self.exchange_fakeip(query, inet4_range.as_deref(), inet6_range.as_deref())
                    .await
            }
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
                // Boundedness batch 2: a member SERVFAIL —
                // the exchange gate's fail-fast answer, or
                // an upstream SERVFAIL — does not win the
                // race while another member is pending; it
                // is only returned when nothing better
                // completes. (Official group.go treats any
                // response as success; with a gate, the
                // fastest member would otherwise be the
                // overloaded one.)
                let mut first_servfail: Option<(CompletionKey, String, Message)> = None;
                let mut logged_failures: Vec<usize> = Vec::new();
                loop {
                    poll_exchanges_once(members.iter_mut().map(|(_, exchange)| exchange)).await;
                    let mut pending = false;
                    let mut best_success: Option<(CompletionKey, &String, &Message)> = None;
                    for (index, (tag, exchange)) in members.iter().enumerate() {
                        match &exchange.result {
                            Some(Ok(resp)) if resp.rcode() == 2 => {
                                if !logged_failures.contains(&index) {
                                    logged_failures.push(index);
                                    self.log_tagged_lazy(
                                        common::LogLevel::Debug,
                                        ctx.server_log_tag(),
                                        || format!("group member {tag} SERVFAIL"),
                                    );
                                }
                                let key = exchange.completion_key();
                                if first_servfail
                                    .as_ref()
                                    .is_none_or(|(best_key, _, _)| key < *best_key)
                                {
                                    first_servfail = Some((key, tag.clone(), resp.clone()));
                                }
                            }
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
                                    self.log_tagged_lazy(
                                        common::LogLevel::Debug,
                                        ctx.server_log_tag(),
                                        || format!("group member {tag} failed: {error}"),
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
                    // A SERVFAIL alone does not end the race
                    // while members are still pending.
                    wait_any_exchange(members.iter_mut().map(|(_, exchange)| exchange)).await;
                }
                if let Some((_, tag, resp)) = first_servfail {
                    if let Some(slot) = &ctx.used_server {
                        *slot.lock().unwrap() = Some(tag);
                    }
                    return Ok(resp);
                }
                Err(msg(first_err
                    .map(|(_, error)| error)
                    .unwrap_or_else(|| "all DNS servers failed".to_string())))
            }
        }
    }

    /// Pool identity for a remote DNS server: server, port,
    /// detour + resolved leaf (selector switch = new key),
    /// and hashes of the dialer / domain-resolver / ambient
    /// dialer identity (plus full TLS identity for DoT) so
    /// connections never cross configurations differing only
    /// in sub-fields.
    fn dns_pool_key(&self, remote: &RemoteDns, default_port: u16, kind: &str) -> String {
        let port = remote
            .server_port
            .filter(|port| *port != 0)
            .unwrap_or(default_port);
        let leaf = remote
            .detour
            .as_deref()
            .map(|detour| {
                let resolved = if kind == "udp" {
                    self.ctx().resolve_group_network(detour, "udp")
                } else {
                    self.ctx().resolve_group(detour)
                };
                resolved.unwrap_or_else(|_| detour.to_string())
            })
            .unwrap_or_default();
        let tls_identity = if kind == "tls" {
            pool_key_hash(&remote.effective_tls(&[], false))
        } else {
            0
        };
        format!(
            "{kind}:{}:{port}:{}:{leaf}:{:x}:{:x}:{:x}:{tls_identity:x}",
            remote.server,
            remote.detour.as_deref().unwrap_or(""),
            pool_key_hash(&remote.dialer),
            pool_key_hash(&remote.domain_resolver),
            pool_key_hash(&net::current_dialer_options()),
        )
    }

    /// UDP exchange over the shared multiplexing connection
    /// for this server (direct socket or detour packet conn).
    /// A dead reused connection is evicted and the query
    /// retries once on a fresh connection; timeouts do not
    /// retry (the deadline is spent).
    pub async fn pooled_udp_exchange(
        self: &Arc<Self>,
        remote: &RemoteDns,
        addr: impl Into<common::UdpAddr>,
        query: &Message,
        timeout: Duration,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let addr = addr.into();
        let key = format!(
            "{}:[{}]:{}",
            self.dns_pool_key(remote, 53, "udp"),
            addr.host,
            addr.port
        );
        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_err = msg("dns: udp exchange failed");
        for attempt in 0..2 {
            let router = self.clone();
            let remote_owned = remote.clone();
            let dst = addr.clone();
            let inbound = ctx.inbound.to_string();
            let dial = move || async move {
                match &remote_owned.detour {
                    Some(detour) => {
                        let leaf = router.ctx().resolve_group_network(detour, "udp")?;
                        let conn = Box::pin(router.ctx().listen_packet_leaf(&leaf, &dst, &inbound))
                            .await?;
                        Ok(UdpMux::new(UdpMuxTransport::Detour { conn, dst }))
                    }
                    None => {
                        let addr = SocketAddr::new(
                            dst.host.parse().map_err(|_| {
                                msg("dns udp: expected a resolved direct destination")
                            })?,
                            dst.port,
                        );
                        let bind: SocketAddr = if addr.is_ipv6() {
                            "[::]:0".parse().unwrap()
                        } else {
                            "0.0.0.0:0".parse().unwrap()
                        };
                        let socket = net::with_dialer_options(
                            remote_owned.dialer.clone(),
                            net::bind_udp(bind),
                        )
                        .await?;
                        socket.connect(addr).await?;
                        Ok(UdpMux::new(UdpMuxTransport::Direct(Arc::new(socket))))
                    }
                }
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (mux, reused) = tokio::time::timeout(
                remaining,
                self.dns_state.conn_pools.get_or_dial_udp(&key, dial),
            )
            .await
            .map_err(|_| msg("dns: udp timeout"))?
            .map_err(|e| match &remote.detour {
                Some(detour) => msg(format!(
                    "detour {detour} -> {}:{}: {e}",
                    remote.server,
                    remote.server_port.filter(|port| *port != 0).unwrap_or(53)
                )),
                None => e,
            })?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match mux.exchange(query, remaining).await {
                Ok(resp) => return Ok(resp),
                Err(MuxError::Dead(message)) => {
                    self.dns_state.conn_pools.evict_udp(&key, mux.id);
                    last_err = match &remote.detour {
                        Some(detour) => msg(format!(
                            "detour {detour} -> {}:{}: {message}",
                            remote.server,
                            remote.server_port.filter(|port| *port != 0).unwrap_or(53)
                        )),
                        None => msg(message),
                    };
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(last_err);
                }
                Err(error) => {
                    // Timeout evicts too: the pooled socket
                    // just blackholed a query (network gone
                    // under it); the next query must dial
                    // fresh instead of timing out on the
                    // same connection again.
                    if matches!(error, MuxError::Timeout) {
                        self.dns_state.conn_pools.evict_udp(&key, mux.id);
                    }
                    let error = error.into_core("dns: udp timeout");
                    return Err(match &remote.detour {
                        Some(detour) => msg(format!(
                            "detour {detour} -> {}:{}: {error}",
                            remote.server,
                            remote.server_port.filter(|port| *port != 0).unwrap_or(53)
                        )),
                        None => error,
                    });
                }
            }
        }
        Err(last_err)
    }

    /// A separate TCP detour connection checks both query IDs, without
    /// competing with the foreground request on a one-frame server.
    fn start_detour_probe(
        self: &Arc<Self>,
        key: &str,
        started: Instant,
        remote: &RemoteDns,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) {
        let Some(question) = query.questions.first() else {
            return;
        };
        let Some(permit) = self.dns_state.bounded.try_acquire_refresh() else {
            return;
        };
        let router = self.clone();
        let host = self.ctx();
        let remote = remote.clone();
        let key = key.to_owned();
        let name = question.name.clone();
        let mut owned = OwnedQueryCtx::from_ctx(ctx);
        let timeout = Duration::from_secs(5);
        owned.deadline = Some(tokio::time::Instant::now() + timeout);
        let _task = runtime::spawn_scoped(async move {
            let _permit = permit;
            let _host = host;
            let check = async {
                let mut stream = router.dial_remote(&remote, 53, &owned.query_ctx()).await?;
                let questions = [
                    Message::query(1, &name, TYPE_A),
                    Message::query(2, &name, TYPE_AAAA),
                ];
                for q in &questions {
                    stream
                        .write_all(&frame_dns_message(&q.try_encode()?)?)
                        .await?;
                    common::power::DNS_STREAM.inc();
                    common::power::DNS_PROBE.inc();
                }
                let mut seen = [false; 2];
                while !seen.iter().all(|v| *v) {
                    let len = stream.read_u16().await?;
                    let mut buf = vec![0; usize::from(len)];
                    stream.read_exact(&mut buf).await?;
                    let resp = Message::decode(&buf)?;
                    if matches!(resp.id, 1 | 2) {
                        let i = usize::from(resp.id - 1);
                        validate_remote_response(&questions[i], &resp)?;
                        seen[i] = true;
                    }
                }
                Ok::<_, CoreError>(())
            };
            let ok = matches!(tokio::time::timeout(timeout, check).await, Ok(Ok(())));
            router.dns_state.conn_pools.finish_probe(&key, started, ok);
        });
    }

    /// TCP / DoT exchange over the shared multiplexing stream
    /// connection for this server. Establishment (dial + TLS
    /// handshake) is single-flighted per pool key; a dead
    /// reused connection is evicted and the query retries
    /// once on a fresh connection.
    pub async fn pooled_stream_exchange(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        tls: bool,
        query: &Message,
        timeout: Duration,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let kind = if tls { "tls" } else { "tcp" };
        let key = self.dns_pool_key(remote, default_port, kind);
        let deadline = tokio::time::Instant::now() + timeout;
        let detour_probe = !tls && remote.detour.is_some();
        if detour_probe {
            let decision = self
                .dns_state
                .conn_pools
                .reuse_decision(&key, Instant::now());
            if !matches!(decision, ReuseDecision::Pool) {
                if let ReuseDecision::Probe(started) = decision {
                    self.start_detour_probe(&key, started, remote, query, ctx);
                }
                return tokio::time::timeout_at(deadline, async {
                    let mut stream = self.dial_remote(remote, default_port, ctx).await?;
                    tcp_exchange(&mut stream, query, timeout).await
                })
                .await
                .map_err(|_| msg("dns: tcp timeout"))?;
            }
        }
        let mut last_err = msg("dns: tcp exchange failed");
        for attempt in 0..2 {
            let router = self.clone();
            let remote_owned = remote.clone();
            let owned_ctx = OwnedQueryCtx::from_ctx(ctx);
            let dial = move || async move {
                let dial_ctx = owned_ctx.query_ctx();
                let stream = router
                    .dial_remote(&remote_owned, default_port, &dial_ctx)
                    .await?;
                let stream = if tls {
                    // dns/transport/tls.go: no default ALPN; a
                    // user-configured tls.alpn is sent as-is (D5).
                    let (tls_stream, _alpn) = tokio::time::timeout(
                        router
                            .ctx_remaining(&dial_ctx)
                            .saturating_sub(Duration::from_millis(50)),
                        router.dns_tls_connect(stream, &remote_owned, &[]),
                    )
                    .await
                    .map_err(|_| msg("dns: tls handshake timeout"))??;
                    tls_stream
                } else {
                    stream
                };
                Ok(StreamMux::new(stream))
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (mux, reused) = tokio::time::timeout(
                remaining,
                self.dns_state
                    .conn_pools
                    .get_or_dial_stream(&key, dial.clone()),
            )
            .await
            .map_err(|_| msg("dns: tcp timeout"))??;
            // A one-frame peer can reset the first reply if we pipeline
            // another frame before it answers. Probed TCP detours can
            // pipeline. Preserve cold direct/DoT behavior otherwise.
            let (mux, reused) = if !detour_probe && reused && mux.awaiting_first_response() {
                (
                    tokio::time::timeout_at(deadline, dial())
                        .await
                        .map_err(|_| msg("dns: tcp timeout"))??,
                    false,
                )
            } else {
                (mux, reused)
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match mux.exchange(query, remaining).await {
                Ok(resp) => {
                    if detour_probe {
                        self.dns_state.conn_pools.note_reuse(&key, true);
                    }
                    return Ok(resp);
                }
                Err(MuxError::Dead(message)) => {
                    if detour_probe {
                        self.dns_state.conn_pools.note_reuse(&key, false);
                    }
                    self.dns_state.conn_pools.evict_stream(&key, mux.id);
                    last_err = msg(message);
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(last_err);
                }
                Err(error) => {
                    // Timeout evicts too (see udp path): a
                    // pooled stream that blackholed a query
                    // must not serve the next one.
                    if matches!(error, MuxError::Timeout) {
                        self.dns_state.conn_pools.evict_stream(&key, mux.id);
                    }
                    return Err(error.into_core("dns: tcp timeout"));
                }
            }
        }
        Err(last_err)
    }

    /// dns/transport_dialer.go: without a named resolver the detour
    /// owns the DNS server's domain. The direct branch always needs an IP.
    pub(crate) async fn remote_packet_destination(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<common::UdpAddr, CoreError> {
        if remote.detour.is_some()
            && !common::is_ip(&remote.server)
            && remote.bootstrap_resolver().is_none()
        {
            let port = remote
                .server_port
                .filter(|&p| p != 0)
                .unwrap_or(default_port);
            return Ok(common::UdpAddr::new(remote.server.clone(), port));
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        Ok(common::UdpAddr::new(addr.ip().to_string(), addr.port()))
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
        // A bare domain must never re-enter the default DNS rule
        // pipeline. A detour without an explicit resolver keeps its name.
        let resolver = remote
            .bootstrap_resolver()
            .ok_or_else(|| msg("missing domain resolver for domain server address"))?;
        let ips = self
            .resolve_detour_server(&remote.server, resolver, ctx.inbound)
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
            // common/dialer/dialer.go NewWithOptions: a configured resolver
            // applies before the detour. Otherwise leave a domain for the
            // selected outbound. Keep the original name for TLS and HTTP.
            let addresses = match remote.bootstrap_resolver() {
                Some(resolver) if !common::is_ip(&remote.server) => self
                    .resolve_detour_server(&remote.server, resolver, ctx.inbound)
                    .await?
                    .into_iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>(),
                _ => vec![remote.server.clone()],
            };
            let leaf = self.ctx().resolve_group(detour)?;
            // Inner timeout fires before the exchange deadline
            // so the dial failure surfaces with its cause
            // instead of the outer timeout dropping this
            // future first.
            let result = tokio::time::timeout(
                self.ctx_remaining(ctx)
                    .saturating_sub(Duration::from_millis(50)),
                async {
                    let mut last = None;
                    let mut target = target;
                    for host in addresses {
                        target.host = host;
                        match Box::pin(self.ctx().dial_leaf(&leaf, &target)).await {
                            Ok(stream) => return Ok(stream),
                            Err(error) => last = Some(error),
                        }
                    }
                    Err(last.unwrap_or_else(|| msg("dns: empty detour resolution")))
                },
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
        let permit = self.dns_state.dial_gate.enter("", &remote.server, port)?;
        let stream = permit
            .run(async {
                common::power::DIAL.inc();
                let stream = tokio::time::timeout(
                    self.ctx_remaining(ctx),
                    net::with_dialer_options(remote.dialer.clone(), net::connect_tcp(addr)),
                )
                .await
                .map_err(|_| {
                    common::power::dial_failed(&std::io::ErrorKind::TimedOut.into());
                    msg(format!("dns: connect {}:{port} timeout", remote.server))
                })?
                .inspect_err(common::power::dial_failed)
                .map_err(|e| msg(format!("{}:{port}: {e}", remote.server)))?;
                Ok(stream)
            })
            .await?;
        Ok(Box::pin(stream))
    }
}
