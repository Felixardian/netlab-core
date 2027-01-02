// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Start all mixed inbounds; returns bound addresses by tag.
    pub async fn start_inbounds(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, SocketAddr>, CoreError> {
        let (addrs, _tun_handles) = self.start_with_platform(None).await?;
        Ok(addrs)
    }

    /// Full service start (official `box.go` Start stages +
    /// libbox `CommandServer.StartOrReloadService`): services,
    /// rule-sets, providers, endpoints, then inbounds. Tun
    /// inbounds go through the host platform (`OpenTun`) when one
    /// is supplied; without a platform they error explicitly
    /// listing the host-owned fields. Returns mixed listen
    /// addresses and tun handles (host keeps them for shutdown).
    /// Desensitized startup stage log: stage, elapsed, result
    /// and error class only. Raw startup errors embed tags,
    /// listen addresses, provider/rule-set URLs and paths, so
    /// they stay in the returned error for the host UI, not in
    /// exported logs.
    pub(crate) fn log_startup_stage(
        &self,
        stage: &str,
        started: std::time::Instant,
        result: &Result<(), CoreError>,
    ) {
        match result {
            Ok(()) => self.log_tagged(
                common::LogLevel::Info,
                "router",
                format!(
                    "startup stage {stage}: ok {}ms",
                    started.elapsed().as_millis()
                ),
            ),
            Err(error) => self.log_tagged(
                common::LogLevel::Error,
                "router",
                format!(
                    "startup stage {stage}: FAILED {}ms class={}",
                    started.elapsed().as_millis(),
                    dns::error_class(&error.to_string())
                ),
            ),
        }
    }

    pub async fn start_with_platform(
        self: &Arc<Self>,
        platform: Option<Arc<dyn adapter::TunPlatform>>,
    ) -> Result<
        (
            HashMap<String, SocketAddr>,
            HashMap<String, tunnel::tun_shell::TunHandle>,
        ),
        CoreError,
    > {
        if self
            .startup_claimed
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(msg("engine already started"));
        }
        let result = self
            .start_generation(platform, &runtime::CancellationToken::new())
            .await;
        self.finish_provider_start(result.is_ok()).await;
        if let Err(error) = result {
            // Box.Start closes the scope even when failure follows successful
            // early binds. CLI and direct Engine users have no FFI stop guard.
            self.close_providers();
            self.close_rule_sets();
            self.close_ntp();
            self.close_all_connections();
            self.stop_system_proxies();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());
            self.close_tasks();
            let providers = self.close_providers_joined(remaining()).await;
            let endpoints = tokio::time::timeout_at(deadline, self.close_endpoints())
                .await
                .is_ok();
            let tasks = self.wait_tasks(remaining()).await;
            self.shutdown_bridges();
            if !(providers && endpoints && tasks) {
                return Err(msg(format!("{error}; rollback timed out (providers={providers}, endpoints={endpoints}, tasks={tasks})")));
            }
            return Err(error);
        }
        result
    }

    /// The managed caller also checks host cancellation before committing.
    pub async fn finish_provider_start(&self, success: bool) {
        self.scoped(Box::pin(async {
            self.group.finish_provider_start(success);
            if success {
                self.log(common::LogLevel::Info, "sing-box started");
            }
        }))
        .await
    }

    /// The caller owns teardown on both success and error. Used by the
    /// FFI lifecycle guard to close callback gates before draining resources.
    pub async fn start_managed(
        self: &Arc<Self>,
        platform: Option<Arc<dyn adapter::TunPlatform>>,
        cancel: &runtime::CancellationToken,
    ) -> Result<
        (
            HashMap<String, SocketAddr>,
            HashMap<String, tunnel::tun_shell::TunHandle>,
        ),
        CoreError,
    > {
        if self
            .startup_claimed
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(msg("engine already started"));
        }
        self.start_generation(platform, cancel).await
    }

    async fn start_generation(
        self: &Arc<Self>,
        platform: Option<Arc<dyn adapter::TunPlatform>>,
        cancel: &runtime::CancellationToken,
    ) -> Result<
        (
            HashMap<String, SocketAddr>,
            HashMap<String, tunnel::tun_shell::TunHandle>,
        ),
        CoreError,
    > {
        // Install the new task generation before capturing the scoped binding.
        self.scope.reset_tasks();
        self.scoped(Box::pin(self.start_with_platform_entry(platform, cancel)))
            .await
    }

    async fn start_with_platform_entry(
        self: &Arc<Self>,
        platform: Option<Arc<dyn adapter::TunPlatform>>,
        cancel: &runtime::CancellationToken,
    ) -> Result<
        (
            HashMap<String, SocketAddr>,
            HashMap<String, tunnel::tun_shell::TunHandle>,
        ),
        CoreError,
    > {
        // route.auto_detect_interface: egress control through the
        // host platform (protect callback / default-interface
        // binding, common::platform). Set before any service or
        // provider dial.
        platform::set_auto_detect_interface(self.options.route.auto_detect_interface);
        platform::set_bind_interface(self.options.route.default_interface.clone());
        platform::set_default_mark(self.options.route.default_mark);
        // Desensitized config summary + stage timing: "startup
        // stuck/failed" reports need the stage and shape, not
        // tags, servers or subscription URLs.
        self.log_tagged(
            common::LogLevel::Info, "router",
            format!(
                "startup begin inbounds={} outbounds={} endpoints={} providers={} services={} dns_servers={} dns_rules={} route_rules={} rule_sets={} platform={}",
                self.options.inbounds.len(),
                self.options.outbounds.len(),
                self.options.endpoints.len(),
                self.options.providers.len(),
                self.options.services.len(),
                self.options.dns.servers.len(),
                self.options.dns.rules.len(),
                self.options.route.rules.len(),
                self.options.route.rule_sets.len(),
                if platform.is_some() { "host" } else { "none" }
            ),
        );
        let stage = std::time::Instant::now();
        self.log_tagged(
            common::LogLevel::Info,
            "router",
            "startup stage services: begin".to_string(),
        );
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(msg("service start interrupted")),
            result = self.start_services() => result,
        };
        self.log_startup_stage("services", stage, &result);
        result?;
        // Providers before rule-sets: a remote rule-set's
        // download_detour is commonly a selector over provider
        // nodes (use_all_providers). Starting rule-sets first
        // resolved that selector to its static default (usually
        // direct, since no provider nodes existed yet), so the
        // first uncached rule-set (e.g. a newly added
        // category-ads-all) fetched direct, failed on networks
        // where the rule-set host is unreachable direct, and
        // killed startup even though the intended proxy node
        // was available in the provider cache.
        let stage = std::time::Instant::now();
        self.log_tagged(
            common::LogLevel::Info,
            "router",
            "startup stage providers: begin".to_string(),
        );
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(msg("service start interrupted")),
            result = self.group.start_required_providers() => result,
        };
        self.log_startup_stage("providers", stage, &result);
        result?;
        let stage = std::time::Instant::now();
        self.log_tagged(
            common::LogLevel::Info,
            "router",
            "startup stage rule-sets: begin".to_string(),
        );
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(msg("service start interrupted")),
            result = self.start_rule_sets() => result,
        };
        self.log_startup_stage("rule-sets", stage, &result);
        result?;
        // DNS legacy mode resolves with rule-set metadata
        // loaded and freezes here (dns/router.go Start);
        // later metadata updates are validated against it.
        self.finalize_dns_legacy_mode()?;
        let stage = std::time::Instant::now();
        self.log_tagged(
            common::LogLevel::Info,
            "router",
            "startup stage endpoints: begin".to_string(),
        );
        let result = self.start_endpoints().await;
        self.log_startup_stage("endpoints", stage, &result);
        result?;
        // Bridge backends (protocol/bridge Start stage) before
        // TUN inbounds judge flows towards them.
        let stage = std::time::Instant::now();
        // Do not drop a partially acquired TUN or endpoint future.
        if cancel.is_cancelled() {
            return Err(msg("service start interrupted"));
        }
        let result = self.start_bridges();
        self.log_startup_stage("bridge", stage, &result);
        result?;
        // urltest groups are PostStart upstream (box.go
        // postStart stage, after inbounds): touching here spawned
        // probes that dialed outbounds before the TUN interface
        // was established, racing VpnService.establish(). A probe
        // socket created in that window can be routed into the
        // TUN and blackholed; for session-pooling outbounds
        // (anytls) the dead session was then pooled and reused
        // for real traffic, so anytls stayed broken while
        // fresh-dial protocols (vless/direct) worked.
        let tun_tags: Vec<&str> = self
            .options
            .inbounds
            .iter()
            .filter(|i| matches!(i.kind, InboundKind::Tun(_)))
            .map(|i| i.tag.as_str())
            .collect();
        let mut tun_handles = HashMap::new();
        if !tun_tags.is_empty()
            && cfg!(target_os = "android")
            && platform::socket_protector().is_none()
        {
            // Without VpnService.protect, kernel egress sockets
            // loop back into the tun and every direct/DoH dial
            // times out. Warn loudly, do not block startup
            // (host may register late / route may not need it).
            self.log_tagged(
                common::LogLevel::Warn, "router",
                "platform: tun inbound on Android but no socket protector registered; egress sockets will loop into the tun (host must provide protect_socket)",
            );
        }
        if !tun_tags.is_empty() {
            let stage = std::time::Instant::now();
            self.log_tagged(
                common::LogLevel::Info,
                "router",
                format!("startup stage tun: begin count={}", tun_tags.len()),
            );
            match platform {
                Some(platform) => {
                    let result = self.start_tun_with_platform(platform).await;
                    match result {
                        Ok(handles) => {
                            tun_handles = handles;
                            self.log_startup_stage("tun", stage, &Ok(()));
                        }
                        Err(error) => {
                            self.log_startup_stage("tun", stage, &Err(msg(error.to_string())));
                            return Err(error);
                        }
                    }
                }
                None => {
                    self.log_tagged(
                        common::LogLevel::Error,
                        "router",
                        "startup stage tun: FAILED class=no-platform".to_string(),
                    );
                    return Err(msg(format!(
                        "tun inbound(s) {} require a host platform open_tun callback (libbox PlatformInterface.OpenTun): auto_route/strict_route/package filters are host-owned",
                        tun_tags.join(", ")
                    )));
                }
            }
        }
        let stage = std::time::Instant::now();
        self.log_tagged(
            common::LogLevel::Info,
            "router",
            "startup stage inbounds: begin".to_string(),
        );
        let addrs = match self.start_all_inbounds().await {
            Ok(addrs) => {
                self.log_startup_stage("inbounds", stage, &Ok(()));
                addrs
            }
            Err(error) => {
                self.log_startup_stage("inbounds", stage, &Err(msg(error.to_string())));
                // TUN is already established at this point; shut
                // its stack down explicitly instead of dropping
                // the handles (drop neither aborts the task nor
                // closes the host fd channel, so a failed start
                // left a live TUN data plane behind a Stopped UI
                // and the next start fought the old interface).
                for (_, handle) in tun_handles.drain() {
                    handle.shutdown().await;
                }
                return Err(error);
            }
        };
        // PostStart: reF1nd performs the initial URLTest check
        // after inbounds are ready. Await the bounded URLTest-only
        // fan-out so the first routed dial sees the measured member.
        // LoadBalance remains lazy on first use (D03).
        let stage = std::time::Instant::now();
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(msg("service start interrupted")),
            result = self.urltest_post_start() => Ok(result),
        };
        self.log_startup_stage("urltest", stage, &result);
        result?;
        // C-level measurement: periodic resource sample log
        // (60s INFO, default on; docs/perf-c-measurement.md).
        // Scope-registered, aborted on engine stop.
        self.service.start_resource_sampler();
        Ok((addrs, tun_handles))
    }
}
