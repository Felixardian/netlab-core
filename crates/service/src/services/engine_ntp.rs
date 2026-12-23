// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    /// sing `common/ntp` Service.Start: first sync blocks
    /// (failure only logs "initialize time"), then the ticker
    /// loop re-syncs every interval on a fixed grid.
    ///
    /// Exception: a detour resolving through provider nodes
    /// (selector/urltest/loadbalance bound to a local/remote
    /// provider, a `<provider>/<node>` tag, or a chain ending
    /// in one) cannot sync during the services stage, because
    /// providers initial-load after services in startup order
    /// and the group would resolve to Compatible/unknown.
    /// The first sync (and ticker) then wait for the provider
    /// initial load instead of failing and only recovering on
    /// the first interval tick. Inline providers load at
    /// construction, so they never defer. Waiting here would
    /// deadlock the sequential startup, hence the spawn; in
    /// the full startup the sync runs as soon as the provider
    /// stage finishes, before inbounds accept traffic in
    /// practice. close_ntp cancels the wait.
    pub async fn start_ntp(self: &Arc<Self>) {
        // Fresh Close generation; a previous ticker (restart
        // without an intervening close) is stopped first.
        let close = Arc::new(NtpClose::new());
        if let Some(previous) = self.ntp_close.lock().unwrap().replace(close.clone()) {
            previous.close();
        }
        if !self.host().providers_initial_loaded() && self.ntp_detour_waits_for_providers() {
            self.log_tagged(
                LogLevel::Info,
                "ntp",
                "first sync deferred until provider initial load (detour resolves through provider nodes)",
            );
            let engine = self.clone();
            runtime::spawn_scoped(async move {
                // Host keep-alive: former Arc<Engine> capture
                let _host_keepalive = engine.host();
                tokio::select! {
                    _ = close.closed_wait() => return,
                    _ = _host_keepalive.wait_providers_initial_loaded() => {}
                }
                if close.is_closed() {
                    return;
                }
                engine.ntp_first_sync_and_ticker(close).await;
            });
            return;
        }
        self.ntp_first_sync_and_ticker(close).await;
    }

    /// Whether the configured NTP detour can only resolve
    /// once local/remote providers have initial-loaded.
    pub fn ntp_detour_waits_for_providers(&self) -> bool {
        let Some(detour) = self.options.ntp.detour.as_deref() else {
            return false;
        };
        fn waits(engine: &ServiceManager, tag: &str, visited: &mut Vec<String>) -> bool {
            if visited.iter().any(|seen| seen == tag) {
                return false;
            }
            visited.push(tag.to_string());
            let pending = |provider: &common::Provider| {
                !matches!(provider.kind, common::ProviderKind::Inline { .. })
            };
            // `<provider>/<node>` (or the provider tag itself)
            // of a not-yet-loaded provider.
            if engine.options.providers.iter().any(|provider| {
                pending(provider)
                    && (tag == provider.tag
                        || tag
                            .strip_prefix(&provider.tag)
                            .is_some_and(|rest| rest.starts_with('/')))
            }) {
                return true;
            }
            match engine.host().kind_clone(tag) {
                Some(
                    OutboundKind::Selector {
                        outbounds, group, ..
                    }
                    | OutboundKind::UrlTest {
                        outbounds, group, ..
                    }
                    | OutboundKind::LoadBalance {
                        outbounds, group, ..
                    },
                ) => {
                    let bound_pending = engine.options.providers.iter().any(|provider| {
                        pending(provider)
                            && (group.use_all_providers
                                || group.providers.iter().any(|bound| bound == &provider.tag))
                    });
                    bound_pending
                        || outbounds
                            .iter()
                            .any(|member| waits(engine, member, visited))
                }
                Some(kind) => {
                    common::outbound_detour(&kind).is_some_and(|next| waits(engine, next, visited))
                }
                None => match engine.host().endpoint_clone(tag) {
                    Some(endpoint) => endpoint
                        .detour()
                        .is_some_and(|next| waits(engine, next, visited)),
                    // Unknown tag: could be a provider node that
                    // does not exist until initial load.
                    None => engine.options.providers.iter().any(pending),
                },
            }
        }
        waits(self, detour, &mut Vec::new())
    }

    /// One sync raced against close: first sync and periodic
    /// sync share this, so close during either aborts promptly
    /// instead of waiting out the exchange deadline. `None`
    /// when closed mid-sync (caller exits silently).
    async fn ntp_update_cancellable(
        self: &Arc<Self>,
        close: &Arc<NtpClose>,
    ) -> Option<Result<NtpStatus, CoreError>> {
        tokio::select! {
            _ = close.closed_wait() => None,
            result = self.ntp_update() => Some(result),
        }
    }

    async fn ntp_first_sync_and_ticker(self: &Arc<Self>, close: Arc<NtpClose>) {
        let Some(first) = self.ntp_update_cancellable(&close).await else {
            return;
        };
        match first {
            Ok(_) => self.log_tagged(
                LogLevel::Info,
                "ntp",
                format!("updated time: {}", format_ntp_time(self.time_now())),
            ),
            Err(e) => self.log_tagged(LogLevel::Error, "ntp", format!("initialize time: {e}")),
        }
        if close.is_closed() {
            return;
        }
        let interval = self.options.ntp.interval_or_default();
        // Weak so the loop never leaks the engine; the
        // NtpClose token (close_ntp / engine Drop) stops it
        // promptly like upstream Service.Close.
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let start = Instant::now();
            let mut tick: u128 = 1;
            loop {
                // Wait for the next grid tick (start + tick *
                // interval), waking at least once a minute to
                // notice engine drop. Go time.Ticker grid: a
                // slow sync does not shift later ticks, and
                // ticks missed during a sync collapse into one
                // immediate re-sync (channel buffer 1).
                loop {
                    let target = interval
                        .checked_mul(u32::try_from(tick).unwrap_or(u32::MAX))
                        .unwrap_or(Duration::MAX);
                    let elapsed = start.elapsed();
                    if elapsed >= target {
                        break;
                    }
                    if close.is_closed() || weak.upgrade().is_none() {
                        return;
                    }
                    tokio::select! {
                        _ = close.closed_wait() => return,
                        _ = tokio::time::sleep(
                            (target - elapsed).min(Duration::from_secs(60)),
                        ) => {}
                    }
                }
                if close.is_closed() {
                    return;
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                // Close also aborts an in-flight periodic
                // sync instead of letting it run to its 5s
                // exchange deadline (shared with first sync).
                let Some(update) = engine.ntp_update_cancellable(&close).await else {
                    return;
                };
                match update {
                    Ok(_) => engine.log_tagged(
                        LogLevel::Info,
                        "ntp",
                        format!("updated time: {}", format_ntp_time(engine.time_now())),
                    ),
                    Err(e) => {
                        engine.log_tagged(LogLevel::Error, "ntp", format!("update time: {e}"))
                    }
                }
                tick = ntp_next_tick(tick, start.elapsed(), interval);
            }
        });
    }

    /// sing `common/ntp` Service.Close: stop the periodic
    /// ticker loop (and abort an in-flight periodic sync)
    /// now. Idempotent; a later start_ntp installs a fresh
    /// generation. Wired into host stop and engine Drop.
    pub fn close_ntp(&self) {
        if let Some(close) = self.ntp_close.lock().unwrap().as_ref() {
            close.close();
        }
    }

    /// Drop-path variant: a poisoned lock must not
    /// panic while the engine is being dropped
    /// (former Engine Drop inline behavior).
    pub fn close_ntp_if_unpoisoned(&self) {
        if let Ok(guard) = self.ntp_close.lock() {
            if let Some(close) = guard.as_ref() {
                close.close();
            }
        }
    }

    /// Whether the current NTP ticker generation was
    /// closed (host/tests).
    pub fn ntp_closed(&self) -> bool {
        self.ntp_close
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|close| close.is_closed())
    }

    /// One NTP sync, logged like the periodic update (sing
    /// `common/ntp` updateOnce). Public for host/tests; the
    /// startup sync goes through ntp_update directly so its
    /// failure logs as "initialize time".
    pub async fn ntp_sync_once(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        self.scoped(Box::pin(self.ntp_sync_once_entry())).await
    }

    async fn ntp_sync_once_entry(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        match self.ntp_update().await {
            Ok(status) => {
                self.log_tagged(
                    LogLevel::Info,
                    "ntp",
                    format!("updated time: {}", format_ntp_time(self.time_now())),
                );
                Ok(status)
            }
            Err(e) => {
                self.log_tagged(LogLevel::Error, "ntp", format!("update time: {e}"));
                Err(e)
            }
        }
    }

    /// sing `common/ntp` Service.update: exchange, store the
    /// clock offset, then write_to_system if configured (a
    /// write failure only logs, upstream behavior). No
    /// response validation: upstream Exchange/update never
    /// call Response.Validate, so kiss-of-death/stratum/mode
    /// are not checked.
    pub(crate) async fn ntp_update(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        let server = self.options.ntp.server_or_default().to_string();
        let port = self.options.ntp.server_port_or_default();
        let result = self.ntp_exchange(&server, port).await;
        {
            let mut status = self.ntp_status.lock().unwrap();
            status.server = Some(format!("{server}:{port}"));
            match &result {
                Ok(offset_nanos) => {
                    // Publish to this engine's scope
                    // (box.go TimeServiceWrapper registered in
                    // the box context) so this engine's
                    // TLS/REALITY/vmess/ss2022/urltest see the
                    // correction — and no other engine does.
                    self.scope.set_time_offset_nanos(Some(*offset_nanos));
                    status.last_sync_unix = Some(unix_now());
                    status.offset_nanos = Some(*offset_nanos);
                    status.offset_ms = Some(offset_nanos / 1_000_000);
                    status.last_error = None;
                }
                Err(e) => {
                    status.last_error = Some(e.to_string());
                }
            }
        }
        let _ = result?;
        if self.options.ntp.write_to_system {
            if let Err(e) = set_system_time(self.time_now()) {
                self.log_tagged(LogLevel::Error, "ntp", format!("write time to system: {e}"));
            }
        }
        Ok(self.ntp_status())
    }

    /// sing `common/ntp` Exchange over the configured dialer:
    /// detour outbound UDP, or direct UDP with dialer socket
    /// options. Returns the clock offset in nanoseconds.
    pub(crate) async fn ntp_exchange(
        self: &Arc<Self>,
        server: &str,
        port: u16,
    ) -> Result<i64, CoreError> {
        // Total bound covering DNS resolution and dialing as
        // well as the 5s write+read exchange deadline below:
        // resolution alone can spend the full DNS timeout
        // (10s default) and a detour dial its own connect
        // timeout, so without an outer bound first sync could
        // block startup far past the exchange deadline.
        tokio::time::timeout(
            Duration::from_secs(10),
            self.ntp_exchange_inner(server, port),
        )
        .await
        .map_err(|_| msg("ntp: sync timeout"))?
    }

    async fn ntp_exchange_inner(
        self: &Arc<Self>,
        server: &str,
        port: u16,
    ) -> Result<i64, CoreError> {
        if let Some(detour) = self.options.ntp.detour.as_deref() {
            // common/dialer NewWithOptions: with a detour, a
            // domain server is resolved locally only when an
            // explicit domain_resolver is set; otherwise the
            // domain is passed to the detour outbound. Other
            // dialer socket options are ignored with a detour
            // upstream too (only udp_gso is carried over).
            let dst =
                if ntp_detour_resolves_locally(server, self.options.ntp.domain_resolver.as_deref())
                {
                    let ip = self.ntp_resolve(server).await?;
                    common::UdpAddr::new(ip.to_string(), port)
                } else {
                    common::UdpAddr::new(server.to_string(), port)
                };
            let leaf = self.host().resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(self.host().listen_packet_leaf(&leaf, &dst, "", 0)).await?;
            let request = ntp_request();
            // Exchange sets a 5s deadline covering write+read.
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                conn.send_to(&request, &dst).await?;
                let (_src, payload) = conn.recv_from().await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&payload, sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        } else {
            let ip = self.ntp_resolve(server).await?;
            let socket = net::with_dialer_options(
                self.options.ntp.dialer.clone(),
                net::bind_udp(
                    if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
                        .parse()
                        .unwrap(),
                ),
            )
            .await?;
            socket.connect((ip, port)).await?;
            let request = ntp_request();
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                socket.send(&request).await?;
                let mut buf = [0u8; 512];
                let n = socket.recv(&mut buf).await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&buf[..n], sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        }
    }

    pub(crate) async fn ntp_resolve(
        self: &Arc<Self>,
        server: &str,
    ) -> Result<std::net::IpAddr, CoreError> {
        let ips = self
            .host()
            .resolve_domain(
                server,
                self.options
                    .ntp
                    .domain_resolver
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                self.options
                    .ntp
                    .domain_strategy
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                "",
                true,
            )
            .await?;
        ips.first()
            .copied()
            .ok_or_else(|| msg("ntp: no server address"))
    }
}
