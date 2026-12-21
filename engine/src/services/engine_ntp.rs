// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// sing `common/ntp` Service.Start: first sync blocks
    /// (failure only logs "initialize time"), then the ticker
    /// loop re-syncs every interval on a fixed grid.
    pub(crate) async fn start_ntp(self: &Arc<Self>) {
        // Fresh Close generation; a previous ticker (restart
        // without an intervening close) is stopped first.
        let close = Arc::new(NtpClose::new());
        if let Some(previous) = self.ntp_close.lock().unwrap().replace(close.clone()) {
            previous.close();
        }
        match self.ntp_update().await {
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
        common::spawn_scoped(async move {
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
                // exchange deadline.
                let update = tokio::select! {
                    _ = close.closed_wait() => return,
                    result = engine.ntp_update() => result,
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
            let leaf = self.resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(self.listen_packet_leaf(&leaf, &dst, "", 0)).await?;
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
            let socket = common::with_dialer_options(
                self.options.ntp.dialer.clone(),
                common::bind_udp(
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
